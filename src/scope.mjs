/**
 * Scope normalization and overlap detection for file paths, directories,
 * simple globs (*, **), and logical task scopes (e.g., "task:auth-refactor").
 */

export function normalizeScope(raw) {
  if (typeof raw !== 'string') {
    throw new Error('Scope must be a non-empty string');
  }
  let s = raw.trim();
  if (!s) {
    throw new Error('Scope must be a non-empty string');
  }

  // Normalize Windows path separators and strip leading ./ or /
  s = s.replace(/\\/g, '/');
  s = s.replace(/^\.\//, '');
  s = s.replace(/^\/+/, '');
  // Collapse repeated slashes
  s = s.replace(/\/{2,}/g, '/');
  // Strip trailing slash unless it's just "*"
  if (s.length > 1 && s.endsWith('/')) {
    s = s.slice(0, -1);
  }
  return s;
}

/**
 * Convert a normalized glob pattern into a RegExp.
 * Supports `*` (single segment) and `**` (any depth).
 */
function globToRegex(pattern) {
  const escaped = pattern
    .replace(/[.+^${}()|[\]\\]/g, '\\$&')
    .replace(/\*\*\//g, '(?:.*/)?')
    .replace(/\*\*/g, '.*')
    .replace(/\*/g, '[^/]*');
  return new RegExp(`^${escaped}$`);
}

function hasWildcard(scope) {
  return scope.includes('*');
}

/**
 * Returns the static prefix before the first wildcard segment, e.g.:
 *   "src/auth/*"     -> "src/auth"
 *   "src/auth/**"    -> "src/auth"
 *   "src/*.ts"       -> "src"
 *   "*"              -> ""
 */
function staticPrefix(scope) {
  const parts = scope.split('/');
  const prefix = [];
  for (const part of parts) {
    if (part.includes('*')) break;
    prefix.push(part);
  }
  return prefix.join('/');
}

function isDescendantOrSame(parent, child) {
  if (!parent) return true;
  if (parent === child) return true;
  return child.startsWith(`${parent}/`);
}

/**
 * Determines whether two scopes overlap (i.e., could refer to the same file,
 * directory, or task area).
 */
export function scopesOverlap(rawA, rawB) {
  const a = normalizeScope(rawA);
  const b = normalizeScope(rawB);

  if (a === b) return true;

  // Logical namespace isolation (e.g., "task:billing" vs "src/billing")
  const nsA = a.includes(':') ? a.slice(0, a.indexOf(':')) : null;
  const nsB = b.includes(':') ? b.slice(0, b.indexOf(':')) : null;
  if (nsA !== nsB) return false;

  const wildA = hasWildcard(a);
  const wildB = hasWildcard(b);

  // Neither has wildcards: overlap if one is a parent directory of the other
  if (!wildA && !wildB) {
    return isDescendantOrSame(a, b) || isDescendantOrSame(b, a);
  }

  // One has wildcards, the other is concrete
  if (wildA && !wildB) {
    if (globToRegex(a).test(b)) return true;
    // Also overlap if concrete path `b` is a parent directory of `a`'s prefix
    // (e.g., claiming `src/auth` overlaps with `src/auth/*.ts`)
    const prefA = staticPrefix(a);
    if (prefA && isDescendantOrSame(b, prefA)) return true;
    // Or if `a` ends with `**` / `/*` and covers `b` as a subtree
    if (a.endsWith('/**') && isDescendantOrSame(a.slice(0, -3), b)) return true;
    return false;
  }

  if (!wildA && wildB) {
    return scopesOverlap(b, a);
  }

  // Both have wildcards: check if prefixes are related and patterns could intersect
  const prefA = staticPrefix(a);
  const prefB = staticPrefix(b);

  if (!isDescendantOrSame(prefA, prefB) && !isDescendantOrSame(prefB, prefA)) {
    return false;
  }

  // If either is a recursive wildcard (**), any related prefix overlaps
  if (a.includes('**') || b.includes('**')) {
    return true;
  }

  // If both are single-level globs in the same directory (e.g. src/*.ts vs src/*.css),
  // compare extensions when both specify a literal suffix after `*`.
  const segsA = a.split('/');
  const segsB = b.split('/');
  if (segsA.length !== segsB.length) {
    // Different depth with single-level `*` only (no `**`) cannot match the same path
    return false;
  }

  // Compare segment by segment
  for (let i = 0; i < segsA.length; i++) {
    const sa = segsA[i];
    const sb = segsB[i];
    if (sa === sb || sa === '*' || sb === '*') continue;
    if (!sa.includes('*') && !sb.includes('*')) return false;
    // Both have literal parts around `*`, e.g., `*.ts` vs `*.md`
    const extA = sa.includes('*') ? sa.slice(sa.lastIndexOf('*') + 1) : '';
    const extB = sb.includes('*') ? sb.slice(sb.lastIndexOf('*') + 1) : '';
    if (extA && extB && !extA.endsWith(extB) && !extB.endsWith(extA)) {
      return false;
    }
    const headA = sa.includes('*') ? sa.slice(0, sa.indexOf('*')) : '';
    const headB = sb.includes('*') ? sb.slice(0, sb.indexOf('*')) : '';
    if (headA && headB && !headA.startsWith(headB) && !headB.startsWith(headA)) {
      return false;
    }
  }

  return true;
}
