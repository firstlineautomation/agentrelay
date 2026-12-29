/**
 * v2.7.0 — Spend Spike & Quota Anomaly Detector + Circuit-Breaker Evaluator
 * (zero external dependencies, zero network calls, 100% read-only).
 *
 * Analyzes real SQLite ledger rows (read-only `{ readOnly: true }` + `PRAGMA query_only = ON`,
 * bounded <= 250,000 rows, lookback 1..90 days) OR deterministic synthetic profiles
 * (`clean`, `runaway-loop`, `tier-drift`):
 *
 *   1. Rolling Daily Spend & Token Baselines:
 *      - Median + MAD (Median Absolute Deviation) + Robust Z-score (`0.6745 * (x - median) / MAD`)
 *        so a single extreme spike never corrupts its own baseline.
 *   2. 5 Concrete Anomaly Classes:
 *      - `DAILY_SPEND_SPIKE`      : daily USD spend > zThreshold (default 3.0) robust-Z above rolling
 *                                   median (or > 2.5x median with $0.50 floor).
 *      - `RUNAWAY_RETRY_LOOP`     : burst of >= 10 requests to the same `(workspace, tier)` within a
 *                                   5-minute sliding window.
 *      - `CLOUD_TIER_DRIFT`       : recent 3-day cloud spend share jumped >= +15pp over prior baseline
 *                                   share (silent fallback / misrouted bulk traffic).
 *      - `TOKEN_BLOAT_OUTLIER`    : individual requests exceeding 5x median output or input tokens
 *                                   (runaway context or uncapped thinking).
 *      - `BUDGET_VELOCITY_BREACH` : trailing 24h burn rate >= 2x sustainable daily pace
 *                                   (`monthlyBudgetUsd / 30`).
 *   3. Circuit-Breaker Evaluator & Risk Score (0..100):
 *      - `CLOSED`    : healthy — normal 3-tier routing active.
 *      - `HALF_OPEN` : medium anomaly warning — monitor closely / canary throttle.
 *      - `OPEN`      : high/critical runaway spend, loop, or velocity breach — immediate throttle.
 *   4. Renderers:
 *      - `formatAnomaliesText()`, `formatAnomaliesJson()`, `formatAnomaliesMarkdown()`
 *      - `formatAnomaliesHtml()` — Standalone 100% airgapped dark-mode executive SVG HTML report
 *        with exact SHA-256 `<meta>` CSP, inline SVG Daily Spend & Anomaly Threshold chart
 *        (`#anomalyDailyChart`), zero external URLs, `escHtml()`, `defangUrls()`, and `cleanSecretSafe()`.
 */
import crypto from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { scrubSecrets } from './audit.mjs';
import { isSecretKey, sanitizeUrl } from './hub.mjs';
import { defangUrls, escHtml } from './report-html.mjs';
import { DEFAULT_BUDGET } from './router.mjs';

export const ANOMALIES_FORMAT = 'agentrelay-spend-anomalies';
export const ANOMALIES_SCHEMA_VERSION = 1;
export const ANOMALIES_MIN_DAYS = 1;
export const ANOMALIES_MAX_DAYS = 90;
export const ANOMALIES_DEFAULT_DAYS = 30;
export const ANOMALIES_MAX_ROWS = 250_000;
export const ANOMALIES_MIN_BUDGET_USD = 0.01;
export const ANOMALIES_MAX_BUDGET_USD = 1_000_000;
export const ANOMALIES_MAX_WORKSPACE_LENGTH = 128;

export const ANOMALIES_MIN_Z_THRESHOLD = 1.0;
export const ANOMALIES_MAX_Z_THRESHOLD = 20.0;
export const ANOMALIES_DEFAULT_Z_THRESHOLD = 3.0;

export const ANOMALIES_SPIKE_RATIO_THRESHOLD = 2.5;
export const ANOMALIES_SPIKE_FLOOR_USD = 0.5;
export const ANOMALIES_LOOP_WINDOW_MS = 5 * 60_000;
export const ANOMALIES_LOOP_MIN_REQUESTS = 10;
export const ANOMALIES_DRIFT_RECENT_DAYS = 3;
export const ANOMALIES_DRIFT_MIN_DELTA_PP = 15;
export const ANOMALIES_BLOAT_MULTIPLIER = 5;
export const ANOMALIES_VELOCITY_MULTIPLIER = 2;

export const ANOMALIES_PROFILES = Object.freeze(['ledger', 'clean', 'runaway-loop', 'tier-drift']);
export const ANOMALIES_DEFAULT_PROFILE = 'ledger';
export const ANOMALIES_BREAKER_STATES = Object.freeze(['CLOSED', 'HALF_OPEN', 'OPEN']);
export const ANOMALIES_SEVERITIES = Object.freeze(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']);
export const ANOMALIES_CLASSES = Object.freeze([
  'DAILY_SPEND_SPIKE',
  'RUNAWAY_RETRY_LOOP',
  'CLOUD_TIER_DRIFT',
  'TOKEN_BLOAT_OUTLIER',
  'BUDGET_VELOCITY_BREACH',
]);
export const ANOMALIES_QUERY_PARAMS = Object.freeze([
  'days',
  'profile',
  'workspace',
  'monthlyBudgetUsd',
  'zThreshold',
]);

const DAY = 86_400_000;
const MINUTE = 60_000;
const MAX_ENTRY_COST_USD = 1e9;
const MAX_TOTAL_COST_USD = MAX_ENTRY_COST_USD * ANOMALIES_MAX_ROWS;
const MAX_ENTRY_TOKENS = 1e12;
export const MAX_ANOMALIES_PREVIEW = 50;
const MAX_VELOCITY_RATIO = 1e6;
const MAX_SAFE_DATE_MS = 8.64e15;
const MAD_SCALE = 1.4826; // 1 / 0.67448975 consistency factor for normal distribution

const TIER_ALIASES = Object.assign(Object.create(null), {
  local: 'local',
  tier1: 'local',
  t1: 'local',
  overflow: 'overflow',
  tier2: 'overflow',
  t2: 'overflow',
  cloud: 'cloud',
  primary: 'cloud',
  tier3: 'cloud',
  t3: 'cloud',
});

const SEVERITY_RANK = Object.assign(Object.create(null), {
  CRITICAL: 0,
  HIGH: 1,
  MEDIUM: 2,
  LOW: 3,
});

const SEVERITY_WEIGHT = Object.assign(Object.create(null), {
  CRITICAL: 45,
  HIGH: 30,
  MEDIUM: 15,
  LOW: 5,
});

const BREAKER_ACTIONS = Object.assign(Object.create(null), {
  CLOSED: 'Circuit CLOSED: spend velocity, token sizing, and tier mix are within robust baseline bounds.',
  HALF_OPEN: 'Circuit HALF_OPEN: medium anomaly detected; monitor burn closely and canary-throttle drifted workspaces.',
  OPEN: 'Circuit OPEN: high/critical runaway spend, retry loop, or budget velocity breach detected; throttle paid tiers to local-only immediately.',
});

// eslint-disable-next-line no-control-regex
const ANSI_CSI_RE = /\u001b\[[0-?]*[ -/]*[@-~]/g;
// eslint-disable-next-line no-control-regex
const ANSI_C1_CSI_RE = /\u009b[0-?]*[ -/]*[@-~]/g;
// eslint-disable-next-line no-control-regex
const ANSI_OSC_RE = /(?:\u001b\]|\u009d)[^\u0007\u001b\u009c]{0,4096}(?:\u0007|\u001b\\|\u009c)/g;
// eslint-disable-next-line no-control-regex
const ANSI_STR_SEQ_RE = /(?:\u001b[PX^_]|[\u0090\u0098\u009e\u009f])[^\u001b\u009c]{0,4096}(?:\u001b\\|\u009c)/g;
// eslint-disable-next-line no-control-regex
const CONTROL_CHARS_RE = /[\u0000-\u001f\u007f-\u009f\u2028\u2029]/;
// eslint-disable-next-line no-control-regex
const CONTROL_CHARS_GLOBAL_RE = /[\u0000-\u001f\u007f-\u009f\u2028\u2029]/g;
// eslint-disable-next-line no-control-regex
const NON_WS_CONTROL_RE = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f\u2028\u2029]/g;
export const INVISIBLE_FORMAT_RE = /[\u00ad\u034f\u061c\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]/g;
const BEARER_CTRL_BEFORE_RE = /([\t\r\n]+)(Bearer)(?=[\t\r\n ]+[A-Za-z0-9._~+/=-])/gi;
const BEARER_CTRL_AFTER_RE = /(?<![A-Za-z0-9])(Bearer)[\t\r\n]+/gi;

const stripAnsiAndNonWsControl = (s) => {
  let out = String(s ?? '');
  for (let pass = 0; pass < 3; pass++) {
    const next = out
      .replace(ANSI_OSC_RE, '')
      .replace(ANSI_STR_SEQ_RE, '')
      .replace(ANSI_CSI_RE, '')
      .replace(ANSI_C1_CSI_RE, '');
    if (next === out) break;
    out = next;
  }
  return out.replace(NON_WS_CONTROL_RE, '').replace(INVISIBLE_FORMAT_RE, '');
};

const collapseControlForScrub = (pre) =>
  pre
    .replace(BEARER_CTRL_BEFORE_RE, ' $2')
    .replace(BEARER_CTRL_AFTER_RE, '$1 ')
    .replace(CONTROL_CHARS_GLOBAL_RE, '');

const EMBEDDED_URL_RE = /(?<![a-z0-9+.-])[0-9+.-]*[a-z][a-z0-9+.-]*:\/\/[^\s"'<>]+/gi;
const MALFORMED_URL_USERINFO_RE = /^([0-9+.-]*[a-z][a-z0-9+.-]*:\/\/)[^/?#\s]+@/i;
const MALFORMED_SECRET_QUERY_PARAMS = new Set([
  'key',
  'apikey',
  'api_key',
  'access_token',
  'token',
  'auth',
  'password',
  'passwd',
  'secret',
  'sig',
  'signature',
  'credential',
  'credentials',
  'private_key',
  'access_key',
  'authorization',
  'cookie',
]);

// Linear O(N) trailing punctuation splitter (zero regex backtracking).
function splitTrailingUrlPunct(token) {
  let end = token.length;
  while (end > 0) {
    const ch = token.charCodeAt(end - 1);
    if (ch === 44 || ch === 46 || ch === 59 || ch === 58 || ch === 41) {
      // , . ; : )
      end -= 1;
    } else {
      break;
    }
  }
  if (end === token.length || end === 0) return { core: token, trail: '' };
  return { core: token.slice(0, end), trail: token.slice(end) };
}

function isMalformedSecretParamName(rawKey) {
  let decodedKey = rawKey;
  try {
    decodedKey = decodeURIComponent(rawKey.replace(/\+/g, ' '));
  } catch {
    // Keep raw key on malformed percent-encoding
  }
  const normKey = decodedKey.trim().toLowerCase();
  const rawNormKey = rawKey.trim().toLowerCase();
  return (
    MALFORMED_SECRET_QUERY_PARAMS.has(normKey) ||
    MALFORMED_SECRET_QUERY_PARAMS.has(rawNormKey) ||
    isSecretKey(decodedKey) ||
    isSecretKey(rawKey)
  );
}

function scrubMalformedParamPairs(body, counter, { requireEquals = false } = {}) {
  if (!body) return { value: body, changed: false };
  const parts = body.split(/([&;])/);
  const kept = [];
  let changed = false;
  for (let i = 0; i < parts.length; i += 2) {
    const seg = parts[i];
    if (seg === '') continue;
    const delim = i > 0 ? parts[i - 1] : '';
    const eqIdx = seg.indexOf('=');
    const hasEq = eqIdx !== -1;
    const rawKey = hasEq ? seg.slice(0, eqIdx) : seg;
    if ((hasEq || !requireEquals) && rawKey && isMalformedSecretParamName(rawKey)) {
      counter.count += 1;
      changed = true;
    } else {
      if (kept.length > 0) kept.push(delim || '&');
      kept.push(seg);
    }
  }
  if (!changed) return { value: body, changed: false };
  return { value: kept.join(''), changed: true };
}

function scrubMalformedPathMatrixParams(pathBody, counter) {
  if (!pathBody || !pathBody.includes(';')) return { value: pathBody, changed: false };
  const segments = pathBody.split('/');
  let changed = false;
  const outSegs = segments.map((seg) => {
    if (!seg.includes(';')) return seg;
    const parts = seg.split(';');
    const kept = [parts[0]];
    for (let i = 1; i < parts.length; i++) {
      const param = parts[i];
      if (!param) continue;
      const eqIdx = param.indexOf('=');
      const hasEq = eqIdx !== -1;
      const rawKey = hasEq ? param.slice(0, eqIdx) : param;
      if (hasEq && rawKey && isMalformedSecretParamName(rawKey)) {
        counter.count += 1;
        changed = true;
      } else {
        kept.push(param);
      }
    }
    return kept.join(';');
  });
  if (!changed) return { value: pathBody, changed: false };
  return { value: outSegs.join('/'), changed: true };
}

function scrubMalformedUrlToken(token, counter) {
  const split = splitTrailingUrlPunct(token);
  let core = split.core;
  const trail = split.trail;
  let changed = false;

  if (MALFORMED_URL_USERINFO_RE.test(core)) {
    core = core.replace(MALFORMED_URL_USERINFO_RE, '$1');
    counter.count += 1;
    changed = true;
  }

  const hashIdx = core.indexOf('#');
  let beforeHash = hashIdx !== -1 ? core.slice(0, hashIdx) : core;
  let hashPart = hashIdx !== -1 ? core.slice(hashIdx) : '';

  const qIdx = beforeHash.indexOf('?');
  let beforeQuery = qIdx !== -1 ? beforeHash.slice(0, qIdx) : beforeHash;
  let queryPart = qIdx !== -1 ? beforeHash.slice(qIdx) : '';

  const schemeEnd = beforeQuery.indexOf('://');
  const afterScheme = schemeEnd !== -1 ? schemeEnd + 3 : -1;
  if (afterScheme !== -1 && beforeQuery.includes(';', afterScheme)) {
    const schemePrefix = beforeQuery.slice(0, afterScheme);
    const restBody = beforeQuery.slice(afterScheme);
    const pRes = scrubMalformedPathMatrixParams(restBody, counter);
    if (pRes.changed) {
      beforeQuery = schemePrefix + pRes.value;
      changed = true;
    }
  }

  if (qIdx !== -1) {
    const query = queryPart.slice(1);
    const qRes = scrubMalformedParamPairs(query, counter, { requireEquals: false });
    if (qRes.changed) {
      queryPart = qRes.value ? `?${qRes.value}` : '';
      changed = true;
    }
  }
  if (changed) {
    beforeHash = beforeQuery + queryPart;
  }

  if (hashPart && hashPart.length > 1) {
    const fragBody = hashPart.slice(1);
    const fqIdx = fragBody.indexOf('?');
    if (fqIdx !== -1) {
      const preRes = scrubMalformedParamPairs(fragBody.slice(0, fqIdx), counter, { requireEquals: true });
      const postRes = scrubMalformedParamPairs(fragBody.slice(fqIdx + 1), counter, { requireEquals: false });
      if (preRes.changed || postRes.changed) {
        const rebuilt = preRes.value + (postRes.value ? `?${postRes.value}` : '');
        hashPart = rebuilt ? `#${rebuilt}` : '';
        changed = true;
      }
    } else {
      const fRes = scrubMalformedParamPairs(fragBody, counter, { requireEquals: true });
      if (fRes.changed) {
        hashPart = fRes.value ? `#${fRes.value}` : '';
        changed = true;
      }
    }
  }

  if (changed) {
    core = beforeHash + hashPart;
  }

  return changed ? core + trail : token;
}

function hasAuthorityMatrixParam(urlStr) {
  const se = urlStr.indexOf('://');
  if (se === -1) return false;
  let end = urlStr.length;
  for (const ch of ['/', '?', '#']) {
    const idx = urlStr.indexOf(ch, se + 3);
    if (idx !== -1 && idx < end) end = idx;
  }
  return urlStr.slice(se + 3, end).includes(';');
}

/**
 * Redacts credentials (`user:pass@` and secret query params via `sanitizeUrl`) inside all
 * embedded URL tokens across any scheme (`http(s)://`, `postgres://`, `redis://`, `mongodb+srv://`, `wss://`, etc.).
 * Leaves clean credential-free URLs byte-for-byte unchanged.
 */
export function scrubUrlCredentials(str, counter = { count: 0 }) {
  return String(str ?? '').replace(EMBEDDED_URL_RE, (token) => {
    if (hasAuthorityMatrixParam(token)) {
      return scrubMalformedUrlToken(token, counter);
    }
    let parsedOk = false;
    try {
      new URL(token);
      parsedOk = true;
    } catch {
      parsedOk = false;
    }
    if (parsedOk) {
      const c1 = { count: 0 };
      const cleaned = sanitizeUrl(token, c1);
      if (c1.count > 0) {
        counter.count += c1.count;
        return cleaned;
      }
      return token;
    }
    const { core: strippedCore, trail } = splitTrailingUrlPunct(token);
    if (trail && strippedCore) {
      let coreParsedOk = false;
      try {
        new URL(strippedCore);
        coreParsedOk = true;
      } catch {
        coreParsedOk = false;
      }
      if (coreParsedOk) {
        const c2 = { count: 0 };
        const cleaned = sanitizeUrl(strippedCore, c2);
        if (c2.count > 0) {
          counter.count += c2.count;
          return cleaned + trail;
        }
        return token;
      }
    }
    return scrubMalformedUrlToken(token, counter);
  });
}

const scrubSinglePass = (str) => scrubUrlCredentials(scrubSecrets(str));

function scrubControlSegment(seg) {
  if (!/[\r\n\t]/.test(seg)) return scrubSinglePass(seg);
  const collapsed = scrubSinglePass(collapseControlForScrub(seg));
  const spaced = scrubSinglePass(seg.replace(/[\r\n\t]+/g, ' '));
  const collapsedNoSp = collapsed.replace(/ +/g, '');
  const spacedNoSp = spaced.replace(/ +/g, '');
  if (collapsedNoSp === spacedNoSp) {
    return collapsed;
  }
  let merged = collapsed;
  let patched = false;
  for (const piece of seg.split(/[\r\n\t]+/)) {
    if (!piece) continue;
    const scrubbedPiece = scrubSinglePass(piece);
    if (scrubbedPiece !== piece && merged.includes(piece)) {
      let candidate = scrubSinglePass(merged.split(piece).join(` ${piece}`));
      if (candidate.includes(piece)) {
        candidate = scrubSinglePass(merged.split(piece).join(` ${piece} `));
      }
      if (candidate.includes(piece)) {
        candidate = scrubSinglePass(merged.split(piece).join(` ${scrubbedPiece} `));
      }
      merged = candidate;
      patched = true;
    }
  }
  if (patched) {
    return merged.replace(/ {2,}/g, ' ').replace(CONTROL_CHARS_GLOBAL_RE, '').trim();
  }
  const rawNoSp = seg.replace(/[\r\n\t ]+/g, '');
  if (collapsedNoSp === rawNoSp && spacedNoSp !== rawNoSp) {
    return spaced.replace(CONTROL_CHARS_GLOBAL_RE, '');
  }
  return collapsed;
}

export const cleanSecretSafe = (s) => {
  const pre = stripAnsiAndNonWsControl(s);
  if (!/[\r\n\t]/.test(pre)) {
    return scrubSinglePass(pre);
  }
  // Preserve Bearer boundaries before scrubbing space-delimited segments independently,
  // so boundary-delimited secrets (AKIA/ASIA/hf_) are always redacted alongside mid-token splits or URL creds.
  const preBearer = pre.replace(BEARER_CTRL_BEFORE_RE, ' $2').replace(BEARER_CTRL_AFTER_RE, '$1 ');
  const parts = preBearer.split(/( +)/);
  const scrubbedParts = parts.map((part, idx) => (idx % 2 === 1 ? part : scrubControlSegment(part)));
  return scrubSinglePass(scrubbedParts.join('')).replace(CONTROL_CHARS_GLOBAL_RE, '');
};

/**
 * Normalize whitespace delimiters to spaces for benign text while checking the control-collapsed
 * form BEFORE pre-strip splitting so mid-token \r/\n/\t/invisible-format secrets & URL credentials
 * never leak their tails.
 */
export function cleanWhitespaceSafe(value) {
  const pre = stripAnsiAndNonWsControl(value);
  if (!/[\r\n\t]/.test(pre)) return scrubSinglePass(pre);
  const collapsed = cleanSecretSafe(pre);
  const spaced = scrubSinglePass(pre.replace(/[\r\n\t]+/g, ' '));
  return spaced.replace(/ +/g, '') === collapsed.replace(/ +/g, '') ? spaced : collapsed;
}

const sanitizeLabel = (s, maxLen = ANOMALIES_MAX_WORKSPACE_LENGTH, fallback = 'default') => {
  // Scrub secrets -> strip ANSI/control chars -> re-scrub secrets BEFORE truncation
  const cleaned = cleanSecretSafe(String(s ?? '').trim())
    .slice(0, maxLen)
    .trim();
  return cleaned || fallback;
};

const hashTag = (s) => crypto.createHash('sha256').update(String(s ?? ''), 'utf8').digest('hex').slice(0, 8);

const finiteNum = (n) => {
  const v = Number(n);
  return Number.isFinite(v) ? v : 0;
};
const safeNonNeg = (v, max = Infinity) => {
  const n = Number(v);
  if (!Number.isFinite(n) || n <= 0) return 0;
  return Number.isFinite(max) ? Math.min(n, max) : n;
};
const round6 = (n) => {
  const v = finiteNum(n);
  const scaled = v * 1e6;
  return Number.isFinite(scaled) ? Math.round(scaled) / 1e6 : 0;
};
const round2 = (n) => {
  const v = finiteNum(n);
  const scaled = v * 100;
  return Number.isFinite(scaled) ? Math.round(scaled) / 100 : 0;
};
const pct = (part, whole) =>
  Number.isFinite(part) && Number.isFinite(whole) && whole > 0 ? round2((part / whole) * 100) : 0;
const cmpStr = (a, b) => (a < b ? -1 : a > b ? 1 : 0);
const badRequest = (message) => Object.assign(new Error(message), { statusCode: 400 });
const isBlank = (v) => v === undefined || v === null || v === '' || v === true;

const utcDayKey = (ms) => new Date(ms).toISOString().slice(0, 10);

/* ------------------------------------------------------------------------- */
/* Option Validation & Strict Query Allowlist                                */
/* ------------------------------------------------------------------------- */

function parseDays(days) {
  if (isBlank(days)) return ANOMALIES_DEFAULT_DAYS;
  const n =
    typeof days === 'number'
      ? days
      : typeof days === 'string' && /^\s*\d+\s*$/.test(days)
        ? Number(days)
        : NaN;
  if (!Number.isInteger(n) || n < ANOMALIES_MIN_DAYS || n > ANOMALIES_MAX_DAYS) {
    throw badRequest(`days must be a whole number between ${ANOMALIES_MIN_DAYS} and ${ANOMALIES_MAX_DAYS}`);
  }
  return n;
}

function parseProfile(profile) {
  if (isBlank(profile)) return ANOMALIES_DEFAULT_PROFILE;
  if (typeof profile !== 'string') {
    throw badRequest(`profile must be one of: ${ANOMALIES_PROFILES.join(', ')}`);
  }
  const normalized = profile.trim().toLowerCase();
  if (!ANOMALIES_PROFILES.includes(normalized)) {
    throw badRequest(`profile must be one of: ${ANOMALIES_PROFILES.join(', ')}`);
  }
  return normalized;
}

function parseWorkspace(workspace) {
  if (isBlank(workspace)) return null;
  if (typeof workspace !== 'string') throw badRequest('workspace must be a string');
  if (workspace.length > ANOMALIES_MAX_WORKSPACE_LENGTH) {
    throw badRequest(`workspace must be ${ANOMALIES_MAX_WORKSPACE_LENGTH} characters or fewer`);
  }
  if (CONTROL_CHARS_RE.test(workspace)) throw badRequest('workspace must contain printable characters only');
  const trimmed = workspace.trim();
  if (!trimmed || trimmed.toLowerCase() === 'all') return null;
  return trimmed;
}

function parseMonthlyBudget(val) {
  if (isBlank(val)) return null;
  const n =
    typeof val === 'number'
      ? val
      : typeof val === 'string' && /^\s*\d+(?:\.\d+)?\s*$/.test(val)
        ? Number(val)
        : NaN;
  if (!Number.isFinite(n) || n < ANOMALIES_MIN_BUDGET_USD || round6(n) <= 0 || n > ANOMALIES_MAX_BUDGET_USD) {
    throw badRequest(`monthlyBudgetUsd must be a finite number between ${ANOMALIES_MIN_BUDGET_USD} and ${ANOMALIES_MAX_BUDGET_USD}`);
  }
  return round6(n);
}

function parseZThreshold(val) {
  if (isBlank(val)) return ANOMALIES_DEFAULT_Z_THRESHOLD;
  const n =
    typeof val === 'number'
      ? val
      : typeof val === 'string' && /^\s*\d+(?:\.\d+)?\s*$/.test(val)
        ? Number(val)
        : NaN;
  if (!Number.isFinite(n) || n < ANOMALIES_MIN_Z_THRESHOLD || n > ANOMALIES_MAX_Z_THRESHOLD) {
    throw badRequest(`zThreshold must be a finite number between ${ANOMALIES_MIN_Z_THRESHOLD} and ${ANOMALIES_MAX_Z_THRESHOLD}`);
  }
  return round2(n);
}

/**
 * Validate & normalize anomaly detector options.
 * Throws Error with `statusCode: 400` on invalid input.
 */
export function normalizeAnomaliesOptions({
  days,
  profile,
  workspace,
  monthlyBudgetUsd,
  zThreshold,
} = {}) {
  return {
    days: parseDays(days),
    profile: parseProfile(profile),
    workspace: parseWorkspace(workspace),
    monthlyBudgetUsd: parseMonthlyBudget(monthlyBudgetUsd),
    zThreshold: parseZThreshold(zThreshold),
  };
}

/**
 * Validate URLSearchParams for GET /api/anomalies.
 * Strict 5-param allowlist: unknown, duplicate, blank, or out-of-bounds params throw 400
 * without reflecting untrusted input.
 */
export function parseAnomaliesQuery(searchParams) {
  const raw = Object.create(null);
  for (const name of new Set(searchParams.keys())) {
    if (!ANOMALIES_QUERY_PARAMS.includes(name)) {
      throw badRequest(`unknown query parameter (allowed: ${ANOMALIES_QUERY_PARAMS.join(', ')})`);
    }
    if (searchParams.getAll(name).length > 1) {
      throw badRequest(`${name} may only be given once`);
    }
    const val = searchParams.get(name);
    if (name !== 'workspace' && (val === null || !String(val).trim())) {
      throw badRequest(`${name} must not be blank`);
    }
    raw[name] = val;
  }
  return normalizeAnomaliesOptions(raw);
}

/* ------------------------------------------------------------------------- */
/* Deterministic Synthetic Profiles (clean | runaway-loop | tier-drift)      */
/* ------------------------------------------------------------------------- */

/**
 * Build deterministic synthetic ledger rows anchored at `nowMs` (zero randomness).
 * - `clean`        : steady 3-tier traffic -> 0 anomalies -> CLOSED
 * - `runaway-loop` : burst of 14 cloud retries in 4 min + token bloat + spend spike + velocity breach -> OPEN
 * - `tier-drift`   : recent 3-day cloud spend share jumps +30pp over prior baseline -> HALF_OPEN
 */
export function generateSyntheticAnomalyRows(profile, { days = ANOMALIES_DEFAULT_DAYS, nowMs = Date.now() } = {}) {
  const span = Math.max(1, Math.min(ANOMALIES_MAX_DAYS, Math.floor(Number(days) || ANOMALIES_DEFAULT_DAYS)));
  const rawNow = Number(nowMs);
  const safeNow =
    Number.isFinite(rawNow) && Math.abs(rawNow) <= MAX_SAFE_DATE_MS - span * DAY ? rawNow : Date.now();
  const rows = [];
  const workspaces = ['hq', 'api', 'docs'];

  const addSteadyDay = (dayOffsetFromToday, opts = {}) => {
    // dayOffsetFromToday: 0 = today (within last 24h), 1 = yesterday, ...
    const dayEnd = safeNow - dayOffsetFromToday * DAY - 30 * MINUTE;
    const jitter = ((dayOffsetFromToday * 7) % 5) - 2; // deterministic -2..+2
    const cloudCostScale = opts.cloudCostScale ?? 1;
    const driftToCloud = Boolean(opts.driftToCloud);

    // 12 requests per day spaced 90 minutes apart (never triggers 5-min loop)
    // Scaled cleanly for DEFAULT_BUDGET.monthlyCapUsd ($10/mo -> $0.3333/day sustainable pace)
    for (let i = 0; i < 12; i++) {
      const ts = dayEnd - i * 90 * MINUTE;
      if (ts < safeNow - span * DAY || ts > safeNow) continue;
      const ws = workspaces[(dayOffsetFromToday + i) % workspaces.length];

      let tier;
      if (driftToCloud) {
        // Silent fallback: 9 of 12 go to cloud, 2 overflow, 1 local
        tier = i === 0 ? 'local' : i <= 2 ? 'overflow' : 'cloud';
      } else {
        // Healthy 3-tier split: 7 local, 3 overflow, 2 cloud
        tier = i < 7 ? 'local' : i < 10 ? 'overflow' : 'cloud';
      }

      const inputTokens = 900 + ((i * 173 + dayOffsetFromToday * 53) % 600);
      const outputTokens = 180 + ((i * 47 + dayOffsetFromToday * 19) % 140);
      let actualCostUsd = 0;
      if (tier === 'overflow') {
        actualCostUsd = round6(0.02 + (jitter + 2) * 0.002);
      } else if (tier === 'cloud') {
        actualCostUsd = round6((0.05 + (jitter + 2) * 0.003) * cloudCostScale);
      }

      rows.push({
        workspace: ws,
        tier,
        inputTokens,
        outputTokens,
        actualCostUsd,
        createdAt: ts,
      });
    }
  };

  if (profile === 'clean') {
    for (let d = span - 1; d >= 0; d--) {
      addSteadyDay(d, { cloudCostScale: 1, driftToCloud: false });
    }
    return rows;
  }

  if (profile === 'runaway-loop') {
    // Baseline steady days before today (~$0.18/day)
    for (let d = span - 1; d >= 1; d--) {
      addSteadyDay(d, { cloudCostScale: 1, driftToCloud: false });
    }
    // Normal traffic earlier today
    addSteadyDay(0, { cloudCostScale: 1, driftToCloud: false });

    // Inject runaway retry loop: 14 rapid cloud calls on workspace 'billing' within 4 minutes
    // with token bloat (4800..6200 output tokens) and high cost pushing trailing 24h > $8.50
    const burstStart = safeNow - 6 * MINUTE;
    for (let i = 0; i < 14; i++) {
      const ts = burstStart + i * 16_000; // 16s apart -> 14 calls in 3m 28s
      const bloated = i >= 10;
      rows.push({
        workspace: 'billing',
        tier: 'cloud',
        inputTokens: bloated ? 18_500 + i * 400 : 2_100 + i * 90,
        outputTokens: bloated ? 4_800 + (i - 10) * 450 : 320 + i * 15,
        actualCostUsd: bloated ? 1.15 : 0.42,
        createdAt: ts,
      });
    }
    return rows;
  }

  if (profile === 'tier-drift') {
    // Prior days: healthy overflow-heavy paid spend (~30% cloud share, ~$0.20/day)
    // Recent 3 days: bulk traffic silently falls back to cloud (~84% cloud share, ~$0.26/day)
    // Stays below $0.50 spike floor and below 2x sustainable daily pace ($0.6667/day) -> HALF_OPEN
    for (let d = span - 1; d >= 0; d--) {
      const isRecent = d < ANOMALIES_DRIFT_RECENT_DAYS;
      if (isRecent) {
        addSteadyDay(d, { cloudCostScale: 0.45, driftToCloud: true });
      } else {
        // Prior baseline: 6 local, 4 overflow ($0.035 each = $0.14), 2 cloud ($0.03 each = $0.06) -> 30% cloud share, $0.20/day
        const dayEnd = safeNow - d * DAY - 30 * MINUTE;
        for (let i = 0; i < 12; i++) {
          const ts = dayEnd - i * 90 * MINUTE;
          if (ts < safeNow - span * DAY || ts > safeNow) continue;
          const ws = workspaces[(d + i) % workspaces.length];
          const tier = i < 6 ? 'local' : i < 10 ? 'overflow' : 'cloud';
          rows.push({
            workspace: ws,
            tier,
            inputTokens: 1000 + ((i * 131 + d * 41) % 500),
            outputTokens: 200 + ((i * 37 + d * 17) % 120),
            actualCostUsd: tier === 'local' ? 0 : tier === 'overflow' ? 0.035 : 0.03,
            createdAt: ts,
          });
        }
      }
    }
    return rows;
  }

  return rows;
}

/* ------------------------------------------------------------------------- */
/* Statistical Primitives (Median, MAD, Robust Z-Score)                      */
/* ------------------------------------------------------------------------- */

export function computeMedian(values) {
  if (!Array.isArray(values) || !values.length) return 0;
  const sorted = values
    .map((v) => Number(v))
    .filter((v) => Number.isFinite(v))
    .sort((a, b) => a - b);
  if (!sorted.length) return 0;
  const mid = Math.floor(sorted.length / 2);
  return sorted.length % 2 === 1 ? sorted[mid] : sorted[mid - 1] + (sorted[mid] - sorted[mid - 1]) / 2;
}

export function computeMad(values, med = computeMedian(values)) {
  if (!Array.isArray(values) || !values.length) return 0;
  const devs = values
    .map((v) => Number(v))
    .filter((v) => Number.isFinite(v))
    .map((v) => Math.abs(v - med));
  return computeMedian(devs);
}

/**
 * Compute robust Z-score using Median + MAD (`0.6745 * (x - median) / MAD`).
 * When MAD === 0 (flat baseline where >= 50% of points are identical), falls back to
 * Mean Absolute Deviation (`meanAD * 1.2533`), or `0.25 * median` / `$0.10` floor,
 * capped cleanly so spikes on flat baselines stay finite and meaningful.
 */
export function computeRobustZ(value, med, madVal, fallbackScale = 0) {
  const x = finiteNum(value);
  const m = finiteNum(med);
  const mad = finiteNum(madVal);
  const fb = finiteNum(fallbackScale);
  const diff = x - m;
  if (Math.abs(diff) < 1e-12) return 0;
  const sigma = mad > 1e-9 ? MAD_SCALE * mad : fb > 1e-9 ? fb : m > 1e-9 ? 0.25 * m : 0.1;
  const z = diff / sigma;
  if (!Number.isFinite(z)) return diff > 0 ? 100 : -100;
  return round2(Math.max(-100, Math.min(100, z)));
}

/* ------------------------------------------------------------------------- */
/* Row Normalization & Core Detection Engine                                 */
/* ------------------------------------------------------------------------- */

function normalizeLedgerRow(row) {
  if (!row || typeof row !== 'object') return null;
  const rawTs = row.createdAt ?? row.created_at;
  const ts = typeof rawTs === 'number' ? rawTs : Date.parse(rawTs);
  if (!Number.isFinite(ts)) return null;

  const rawTier = String(row.tier ?? '').trim().toLowerCase();
  if (!Object.hasOwn(TIER_ALIASES, rawTier)) return null;
  const tier = TIER_ALIASES[rawTier];

  const workspace = sanitizeLabel(row.workspace || 'default', ANOMALIES_MAX_WORKSPACE_LENGTH, 'default');
  const inputTokens = Math.round(safeNonNeg(row.inputTokens ?? row.input_tokens_est, MAX_ENTRY_TOKENS));
  const outputTokens = Math.round(safeNonNeg(row.outputTokens ?? row.output_tokens_est, MAX_ENTRY_TOKENS));
  const actualCostUsd = round6(safeNonNeg(row.actualCostUsd ?? row.actual_cost_usd, MAX_ENTRY_COST_USD));

  return {
    workspace,
    tier,
    inputTokens,
    outputTokens,
    actualCostUsd,
    ts,
  };
}

function buildDailySeries(rows, days, nowMs, zThreshold) {
  const endDayUtc = Date.parse(`${utcDayKey(nowMs)}T00:00:00.000Z`);
  const dayMap = Object.create(null);
  const orderedDates = [];

  for (let i = days - 1; i >= 0; i--) {
    const key = utcDayKey(endDayUtc - i * DAY);
    orderedDates.push(key);
    dayMap[key] = {
      date: key,
      requests: 0,
      spendUsd: 0,
      cloudSpendUsd: 0,
      overflowSpendUsd: 0,
      localRequests: 0,
      overflowRequests: 0,
      cloudRequests: 0,
      robustZ: 0,
      isSpike: false,
    };
  }

  for (const r of rows) {
    const key = utcDayKey(r.ts);
    if (!Object.hasOwn(dayMap, key)) {
      dayMap[key] = {
        date: key,
        requests: 0,
        spendUsd: 0,
        cloudSpendUsd: 0,
        overflowSpendUsd: 0,
        localRequests: 0,
        overflowRequests: 0,
        cloudRequests: 0,
        robustZ: 0,
        isSpike: false,
      };
      orderedDates.push(key);
    }
    const bucket = dayMap[key];
    bucket.requests += 1;
    bucket.spendUsd = round6(Math.min(MAX_TOTAL_COST_USD, bucket.spendUsd + r.actualCostUsd));
    if (r.tier === 'local') {
      bucket.localRequests += 1;
    } else if (r.tier === 'overflow') {
      bucket.overflowRequests += 1;
      bucket.overflowSpendUsd = round6(Math.min(MAX_TOTAL_COST_USD, bucket.overflowSpendUsd + r.actualCostUsd));
    } else {
      bucket.cloudRequests += 1;
      bucket.cloudSpendUsd = round6(Math.min(MAX_TOTAL_COST_USD, bucket.cloudSpendUsd + r.actualCostUsd));
    }
  }

  orderedDates.sort(cmpStr);
  const series = orderedDates.map((k) => dayMap[k]);
  const active = series.filter((d) => d.requests > 0);
  const activeSpends = active.map((d) => d.spendUsd);

  const med = round6(computeMedian(activeSpends));
  const madVal = round6(computeMad(activeSpends, med));
  const meanAd = activeSpends.length
    ? activeSpends.reduce((acc, v) => acc + Math.abs(v - med), 0) / activeSpends.length
    : 0;
  const fallbackScale = meanAd > 1e-9 ? 1.2533 * meanAd : med > 1e-9 ? 0.25 * med : 0.1;
  const robustSigmaUsd = round6(madVal > 1e-9 ? MAD_SCALE * madVal : fallbackScale);

  const zCutoff = round6(med + zThreshold * robustSigmaUsd);
  const ratioCutoff = round6(Math.max(ANOMALIES_SPIKE_FLOOR_USD, med * ANOMALIES_SPIKE_RATIO_THRESHOLD));
  const spendSpikeCutoffUsd = round6(
    Math.max(ANOMALIES_SPIKE_FLOOR_USD, med > 0 ? Math.min(zCutoff, ratioCutoff) : zCutoff)
  );

  for (const d of series) {
    if (d.requests > 0 && active.length >= 2) {
      d.robustZ = computeRobustZ(d.spendUsd, med, madVal, fallbackScale);
      const zTriggered = active.length >= 3 && d.robustZ > zThreshold;
      const ratioTriggered = med > 0 && d.spendUsd > ANOMALIES_SPIKE_RATIO_THRESHOLD * med;
      d.isSpike = d.spendUsd >= ANOMALIES_SPIKE_FLOOR_USD && (zTriggered || ratioTriggered);
    }
  }

  return {
    series,
    activeDays: active.length,
    medianDailySpendUsd: med,
    madDailySpendUsd: madVal,
    robustSigmaUsd,
    spendSpikeCutoffUsd,
  };
}

function detectDailySpendSpikes(dailyInfo, zThreshold) {
  const spikes = dailyInfo.series.filter((d) => d.isSpike);
  if (!spikes.length) return [];

  // Sort by spend descending, then date descending; report up to top 3 spike days
  spikes.sort((a, b) => b.spendUsd - a.spendUsd || cmpStr(b.date, a.date));
  const med = dailyInfo.medianDailySpendUsd;

  return spikes.slice(0, 3).map((d) => {
    const ratio = med > 0 ? round2(d.spendUsd / med) : 0;
    const severity =
      d.robustZ >= zThreshold * 2 || (med > 0 && d.spendUsd >= 5 * med) || d.spendUsd >= 25
        ? 'CRITICAL'
        : d.robustZ >= zThreshold * 1.25 || (med > 0 && d.spendUsd >= 3 * med)
          ? 'HIGH'
          : 'MEDIUM';

    const detail =
      med > 0
        ? `Daily spend $${d.spendUsd.toFixed(4)} on ${d.date} (${ratio.toFixed(2)}x median $${med.toFixed(4)}, robust Z=${d.robustZ.toFixed(2)} > ${zThreshold.toFixed(1)}).`
        : `Daily spend $${d.spendUsd.toFixed(4)} on ${d.date} exceeded $0.00 median baseline (robust Z=${d.robustZ.toFixed(2)} > ${zThreshold.toFixed(1)}).`;

    return {
      id: `DAILY_SPEND_SPIKE:${d.date}`,
      code: 'DAILY_SPEND_SPIKE',
      severity,
      workspace: 'all',
      tier: d.cloudSpendUsd >= d.overflowSpendUsd ? 'cloud' : 'overflow',
      metricValue: round6(d.spendUsd),
      threshold: round6(dailyInfo.spendSpikeCutoffUsd),
      unit: 'USD',
      observedAt: `${d.date}T00:00:00.000Z`,
      title: `Daily spend spike on ${d.date}`,
      detail,
      remediation: 'Inspect top paid workspaces for that day and enforce workspace monthly caps or preferLocal.',
    };
  });
}

function detectRunawayRetryLoops(rows) {
  const groups = Object.create(null);
  for (const r of rows) {
    const key = `${r.workspace}\u0000${r.tier}`;
    if (!Object.hasOwn(groups, key)) {
      groups[key] = { workspace: r.workspace, tier: r.tier, entries: [] };
    }
    groups[key].entries.push(r);
  }

  const findings = [];
  for (const key of Object.keys(groups).sort(cmpStr)) {
    const g = groups[key];
    if (g.entries.length < ANOMALIES_LOOP_MIN_REQUESTS) continue;
    g.entries.sort((a, b) => a.ts - b.ts);

    let left = 0;
    let bestCount = 0;
    let bestStart = 0;
    let bestEnd = 0;
    let windowCost = 0;
    let bestCost = 0;

    for (let right = 0; right < g.entries.length; right++) {
      windowCost += g.entries[right].actualCostUsd;
      while (g.entries[right].ts - g.entries[left].ts > ANOMALIES_LOOP_WINDOW_MS) {
        windowCost -= g.entries[left].actualCostUsd;
        left += 1;
      }
      const count = right - left + 1;
      if (count > bestCount || (count === bestCount && g.entries[right].ts > bestEnd)) {
        bestCount = count;
        bestStart = g.entries[left].ts;
        bestEnd = g.entries[right].ts;
        bestCost = Math.max(0, windowCost);
      }
    }

    if (bestCount >= ANOMALIES_LOOP_MIN_REQUESTS) {
      const severity =
        bestCount >= 25 || (g.tier === 'cloud' && bestCount >= 12)
          ? 'CRITICAL'
          : g.tier !== 'local' || bestCount >= 15
            ? 'HIGH'
            : 'MEDIUM';
      const durSec = Math.max(1, Math.round((bestEnd - bestStart) / 1000));
      const costRounded = round6(bestCost);
      findings.push({
        _cost: costRounded,
        item: {
          id: `RUNAWAY_RETRY_LOOP:${hashTag(g.workspace)}:${g.tier}`,
          code: 'RUNAWAY_RETRY_LOOP',
          severity,
          workspace: g.workspace,
          tier: g.tier,
          metricValue: bestCount,
          threshold: ANOMALIES_LOOP_MIN_REQUESTS,
          unit: 'req/5m',
          observedAt: new Date(bestEnd).toISOString(),
          title: `Runaway retry burst on ${g.workspace} (${g.tier})`,
          detail: `${bestCount} requests to (${g.workspace}, ${g.tier}) within ${durSec}s (<= 5m window), burning $${costRounded.toFixed(4)}.`,
          remediation: `Halt retry loop in workspace "${g.workspace}", add exponential backoff, and enable circuit-breaker throttling.`,
        },
      });
    }
  }

  findings.sort(
    (a, b) =>
      (SEVERITY_RANK[a.item.severity] ?? 9) - (SEVERITY_RANK[b.item.severity] ?? 9) ||
      b.item.metricValue - a.item.metricValue ||
      b._cost - a._cost ||
      cmpStr(a.item.id, b.item.id)
  );

  const counts = { total: findings.length, critical: 0, high: 0, medium: 0, low: 0 };
  for (const f of findings) {
    if (f.item.severity === 'CRITICAL') counts.critical += 1;
    else if (f.item.severity === 'HIGH') counts.high += 1;
    else if (f.item.severity === 'MEDIUM') counts.medium += 1;
    else counts.low += 1;
  }

  return {
    anomalies: findings.slice(0, MAX_ANOMALIES_PREVIEW).map((f) => f.item),
    counts,
    truncated: findings.length > MAX_ANOMALIES_PREVIEW,
  };
}

function detectCloudTierDrift(rows, days, nowMs) {
  const cutoff = nowMs - ANOMALIES_DRIFT_RECENT_DAYS * DAY;
  let priorReqs = 0;
  let recentReqs = 0;
  let priorTotalSpend = 0;
  let priorCloudSpend = 0;
  let recentTotalSpend = 0;
  let recentCloudSpend = 0;

  for (const r of rows) {
    if (r.ts >= cutoff) {
      recentReqs += 1;
      recentTotalSpend += r.actualCostUsd;
      if (r.tier === 'cloud') recentCloudSpend += r.actualCostUsd;
    } else {
      priorReqs += 1;
      priorTotalSpend += r.actualCostUsd;
      if (r.tier === 'cloud') priorCloudSpend += r.actualCostUsd;
    }
  }

  const priorCloudSharePct = priorTotalSpend > 0 ? pct(priorCloudSpend, priorTotalSpend) : 0;
  const recentCloudSharePct = recentTotalSpend > 0 ? pct(recentCloudSpend, recentTotalSpend) : 0;
  const cloudDriftDeltaPp =
    days >= ANOMALIES_DRIFT_RECENT_DAYS + 1 && priorReqs > 0 && recentReqs > 0
      ? round2(recentCloudSharePct - priorCloudSharePct)
      : 0;

  const anomalies = [];
  if (
    days >= ANOMALIES_DRIFT_RECENT_DAYS + 1 &&
    priorReqs > 0 &&
    recentReqs > 0 &&
    recentCloudSpend > 0 &&
    cloudDriftDeltaPp >= ANOMALIES_DRIFT_MIN_DELTA_PP
  ) {
    const severity = cloudDriftDeltaPp >= 35 && recentCloudSpend >= 5.0 ? 'HIGH' : 'MEDIUM';
    anomalies.push({
      id: 'CLOUD_TIER_DRIFT:global',
      code: 'CLOUD_TIER_DRIFT',
      severity,
      workspace: 'all',
      tier: 'cloud',
      metricValue: cloudDriftDeltaPp,
      threshold: ANOMALIES_DRIFT_MIN_DELTA_PP,
      unit: 'pp',
      observedAt: new Date(nowMs).toISOString(),
      title: `Cloud spend share drifted +${cloudDriftDeltaPp.toFixed(1)}pp over recent 3d`,
      detail: `Recent 3d cloud spend share rose to ${recentCloudSharePct.toFixed(1)}% ($${round6(recentCloudSpend).toFixed(4)}) vs prior baseline ${priorCloudSharePct.toFixed(1)}% (+${cloudDriftDeltaPp.toFixed(1)}pp >= +${ANOMALIES_DRIFT_MIN_DELTA_PP}pp).`,
      remediation: 'Verify Tier 1 local health (LM Studio / Ollama) and Tier 2 overflow availability to stop silent cloud fallback.',
    });
  }

  return {
    priorCloudSharePct,
    recentCloudSharePct,
    cloudDriftDeltaPp,
    anomalies,
  };
}

function detectTokenBloatOutliers(rows) {
  if (rows.length < 4) {
    return {
      medianInputTokens: Math.round(computeMedian(rows.map((r) => r.inputTokens))),
      medianOutputTokens: Math.round(computeMedian(rows.map((r) => r.outputTokens))),
      anomalies: [],
    };
  }

  const medianInputTokens = Math.round(computeMedian(rows.map((r) => r.inputTokens)));
  const medianOutputTokens = Math.round(computeMedian(rows.map((r) => r.outputTokens)));
  const inCutoff = medianInputTokens >= 10 ? medianInputTokens * ANOMALIES_BLOAT_MULTIPLIER : Infinity;
  const outCutoff = medianOutputTokens >= 10 ? medianOutputTokens * ANOMALIES_BLOAT_MULTIPLIER : Infinity;

  const outliers = [];
  for (const r of rows) {
    const outRatio = medianOutputTokens >= 10 ? r.outputTokens / medianOutputTokens : 0;
    const inRatio = medianInputTokens >= 10 ? r.inputTokens / medianInputTokens : 0;
    if (r.outputTokens > outCutoff || r.inputTokens > inCutoff) {
      const ratio = round2(Math.max(outRatio, inRatio));
      const axis = outRatio >= inRatio ? 'output' : 'input';
      outliers.push({ row: r, ratio, axis });
    }
  }

  if (!outliers.length) {
    return { medianInputTokens, medianOutputTokens, anomalies: [] };
  }

  outliers.sort((a, b) => b.ratio - a.ratio || b.row.ts - a.row.ts);
  const worst = outliers[0];
  const paidOutliers = outliers.filter((o) => o.row.tier !== 'local').length;
  const severity = worst.ratio >= 15 || (paidOutliers >= 5 && worst.row.tier !== 'local') ? 'HIGH' : 'MEDIUM';

  const worstTokens = worst.axis === 'output' ? worst.row.outputTokens : worst.row.inputTokens;
  const medTokens = worst.axis === 'output' ? medianOutputTokens : medianInputTokens;

  return {
    medianInputTokens,
    medianOutputTokens,
    anomalies: [
      {
        id: `TOKEN_BLOAT_OUTLIER:${hashTag(worst.row.workspace)}:${worst.row.tier}`,
        code: 'TOKEN_BLOAT_OUTLIER',
        severity,
        workspace: worst.row.workspace,
        tier: worst.row.tier,
        metricValue: worst.ratio,
        threshold: ANOMALIES_BLOAT_MULTIPLIER,
        unit: 'x_median',
        observedAt: new Date(worst.row.ts).toISOString(),
        title: `${outliers.length} token-bloat outlier request(s) (peak ${worst.ratio.toFixed(1)}x median)`,
        detail: `Peak request in "${worst.row.workspace}" (${worst.row.tier}) used ${worstTokens} ${worst.axis} tokens (${worst.ratio.toFixed(1)}x median ${medTokens}, > ${ANOMALIES_BLOAT_MULTIPLIER}x threshold).`,
        remediation: 'Enforce max_tokens caps, disable uncapped thinking on routine prompts, and chunk contexts > 15k chars to Tier 2 overflow.',
      },
    ],
  };
}

function detectBudgetVelocityBreach(rows, monthlyBudgetUsd, nowMs) {
  const trailingCutoff = nowMs - DAY;
  let trailing24hSpendUsd = 0;
  for (const r of rows) {
    if (r.ts >= trailingCutoff && r.ts <= nowMs) {
      trailing24hSpendUsd = Math.min(MAX_TOTAL_COST_USD, trailing24hSpendUsd + r.actualCostUsd);
    }
  }
  trailing24hSpendUsd = round6(trailing24hSpendUsd);

  const rawDailyPace = monthlyBudgetUsd > 0 ? monthlyBudgetUsd / 30 : 0;
  const sustainableDailyPaceUsd = rawDailyPace > 0 ? round6(rawDailyPace) : 0;
  const rawVelocity = rawDailyPace > 0 ? trailing24hSpendUsd / rawDailyPace : 0;
  const velocityRatio =
    rawDailyPace > 0
      ? round2(Math.min(MAX_VELOCITY_RATIO, Number.isFinite(rawVelocity) ? rawVelocity : MAX_VELOCITY_RATIO))
      : 0;

  const anomalies = [];
  if (monthlyBudgetUsd > 0 && trailing24hSpendUsd > 0 && velocityRatio >= ANOMALIES_VELOCITY_MULTIPLIER) {
    const severity =
      velocityRatio >= 3.5 || trailing24hSpendUsd >= monthlyBudgetUsd * 0.25 ? 'CRITICAL' : 'HIGH';
    anomalies.push({
      id: 'BUDGET_VELOCITY_BREACH:24h',
      code: 'BUDGET_VELOCITY_BREACH',
      severity,
      workspace: 'all',
      tier: 'cloud',
      metricValue: velocityRatio,
      threshold: ANOMALIES_VELOCITY_MULTIPLIER,
      unit: 'x_pace',
      observedAt: new Date(nowMs).toISOString(),
      title: `24h spend velocity at ${velocityRatio.toFixed(2)}x sustainable daily pace`,
      detail: `Trailing 24h burn $${trailing24hSpendUsd.toFixed(4)} is ${velocityRatio.toFixed(2)}x the $${sustainableDailyPaceUsd.toFixed(4)}/day sustainable pace ($${monthlyBudgetUsd.toFixed(2)}/mo budget).`,
      remediation: 'Trip circuit breaker to local-only auto-downgrade mode or tighten daily/monthly caps immediately.',
    });
  }

  return {
    trailing24hSpendUsd,
    sustainableDailyPaceUsd,
    velocityRatio,
    anomalies,
  };
}

/**
 * Pure, deterministic Spend Spike & Quota Anomaly + Circuit-Breaker evaluation.
 */
export function computeSpendAnomalies({
  rows = [],
  days = ANOMALIES_DEFAULT_DAYS,
  profile = ANOMALIES_DEFAULT_PROFILE,
  workspace = null,
  monthlyBudgetUsd = null,
  zThreshold = ANOMALIES_DEFAULT_Z_THRESHOLD,
  budget = null,
  nowMs = Date.now(),
  truncated = false,
  appVersion = '',
} = {}) {
  const opts = normalizeAnomaliesOptions({ days, profile, workspace, monthlyBudgetUsd, zThreshold });
  const rawNow = Number(nowMs);
  const nowTs =
    Number.isFinite(rawNow) && Math.abs(rawNow) <= MAX_SAFE_DATE_MS - opts.days * DAY ? rawNow : Date.now();
  const windowStart = nowTs - opts.days * DAY;

  const rawRows =
    opts.profile === 'ledger'
      ? Array.isArray(rows)
        ? rows
        : []
      : generateSyntheticAnomalyRows(opts.profile, { days: opts.days, nowMs: nowTs });

  const normalized = [];
  for (const r of rawRows) {
    const item = normalizeLedgerRow(r);
    if (!item) continue;
    if (item.ts < windowStart || item.ts > nowTs) continue;
    if (opts.workspace && item.workspace.toLowerCase() !== opts.workspace.toLowerCase()) continue;
    normalized.push(item);
    if (normalized.length >= ANOMALIES_MAX_ROWS) break;
  }

  const rawConfiguredMonthly =
    budget && typeof budget === 'object' ? Number(budget.monthlyCapUsd) : NaN;
  const configuredMonthly =
    Number.isFinite(rawConfiguredMonthly) && rawConfiguredMonthly > 0
      ? Math.max(ANOMALIES_MIN_BUDGET_USD, Math.min(ANOMALIES_MAX_BUDGET_USD, rawConfiguredMonthly))
      : DEFAULT_BUDGET.monthlyCapUsd;
  const effectiveMonthlyBudgetUsd = round6(opts.monthlyBudgetUsd ?? configuredMonthly);

  const totalSpendUsd = round6(
    normalized.reduce((acc, r) => Math.min(MAX_TOTAL_COST_USD, acc + r.actualCostUsd), 0)
  );

  const dailyInfo = buildDailySeries(normalized, opts.days, nowTs, opts.zThreshold);
  const spikeAnomalies = detectDailySpendSpikes(dailyInfo, opts.zThreshold);
  const loopInfo = detectRunawayRetryLoops(normalized);
  const driftInfo = detectCloudTierDrift(normalized, opts.days, nowTs);
  const bloatInfo = detectTokenBloatOutliers(normalized);
  const velocityInfo = detectBudgetVelocityBreach(normalized, effectiveMonthlyBudgetUsd, nowTs);

  const nonLoopAnomalies = [
    ...spikeAnomalies,
    ...driftInfo.anomalies,
    ...bloatInfo.anomalies,
    ...velocityInfo.anomalies,
  ];

  const counts = {
    total: loopInfo.counts.total + nonLoopAnomalies.length,
    critical: loopInfo.counts.critical,
    high: loopInfo.counts.high,
    medium: loopInfo.counts.medium,
    low: loopInfo.counts.low,
  };
  for (const a of nonLoopAnomalies) {
    if (a.severity === 'CRITICAL') counts.critical += 1;
    else if (a.severity === 'HIGH') counts.high += 1;
    else if (a.severity === 'MEDIUM') counts.medium += 1;
    else counts.low += 1;
  }

  const allCombined = [...nonLoopAnomalies, ...loopInfo.anomalies].sort(
    (a, b) =>
      (SEVERITY_RANK[a.severity] ?? 9) - (SEVERITY_RANK[b.severity] ?? 9) ||
      cmpStr(a.code, b.code) ||
      b.metricValue - a.metricValue ||
      cmpStr(a.id, b.id)
  );
  const anomalies = allCombined.slice(0, MAX_ANOMALIES_PREVIEW);
  const anomaliesTruncated = loopInfo.truncated || allCombined.length > MAX_ANOMALIES_PREVIEW;

  const rawRisk =
    counts.critical * SEVERITY_WEIGHT.CRITICAL +
    counts.high * SEVERITY_WEIGHT.HIGH +
    counts.medium * SEVERITY_WEIGHT.MEDIUM +
    counts.low * SEVERITY_WEIGHT.LOW;
  const riskScore = Math.max(0, Math.min(100, Math.round(rawRisk)));

  const status =
    counts.critical > 0 || counts.high > 0 || riskScore >= 60
      ? 'OPEN'
      : counts.medium > 0 || counts.low > 0
        ? 'HALF_OPEN'
        : 'CLOSED';

  const action = BREAKER_ACTIONS[status];
  const advice =
    normalized.length === 0
      ? 'No ledger entries in lookback window; circuit breaker remains CLOSED. Try --profile runaway-loop or tier-drift to test detection.'
      : action;

  return {
    format: ANOMALIES_FORMAT,
    schemaVersion: ANOMALIES_SCHEMA_VERSION,
    generatedAt: new Date(nowTs).toISOString(),
    appVersion: cleanSecretSafe(appVersion || ''),
    profile: opts.profile,
    workspace: opts.workspace ? sanitizeLabel(opts.workspace, ANOMALIES_MAX_WORKSPACE_LENGTH, 'all') : 'all',
    lookbackDays: opts.days,
    truncated: Boolean(truncated),
    circuitBreaker: {
      status,
      riskScore,
      action,
      throttleRecommended: status === 'OPEN',
      counts,
    },
    thresholds: {
      zThreshold: opts.zThreshold,
      spikeRatioThreshold: ANOMALIES_SPIKE_RATIO_THRESHOLD,
      spikeFloorUsd: ANOMALIES_SPIKE_FLOOR_USD,
      loopWindowMinutes: Math.round(ANOMALIES_LOOP_WINDOW_MS / MINUTE),
      loopMinRequests: ANOMALIES_LOOP_MIN_REQUESTS,
      driftRecentDays: ANOMALIES_DRIFT_RECENT_DAYS,
      driftMinDeltaPp: ANOMALIES_DRIFT_MIN_DELTA_PP,
      tokenBloatMultiplier: ANOMALIES_BLOAT_MULTIPLIER,
      velocityMultiplier: ANOMALIES_VELOCITY_MULTIPLIER,
      monthlyBudgetUsd: effectiveMonthlyBudgetUsd,
      sustainableDailyPaceUsd: velocityInfo.sustainableDailyPaceUsd,
    },
    baseline: {
      totalRequests: normalized.length,
      activeDays: dailyInfo.activeDays,
      totalSpendUsd,
      trailing24hSpendUsd: velocityInfo.trailing24hSpendUsd,
      velocityRatio: velocityInfo.velocityRatio,
      medianDailySpendUsd: dailyInfo.medianDailySpendUsd,
      madDailySpendUsd: dailyInfo.madDailySpendUsd,
      robustSigmaUsd: dailyInfo.robustSigmaUsd,
      spendSpikeCutoffUsd: dailyInfo.spendSpikeCutoffUsd,
      medianInputTokens: bloatInfo.medianInputTokens,
      medianOutputTokens: bloatInfo.medianOutputTokens,
      priorCloudSharePct: driftInfo.priorCloudSharePct,
      recentCloudSharePct: driftInfo.recentCloudSharePct,
      cloudDriftDeltaPp: driftInfo.cloudDriftDeltaPp,
    },
    dailySeries: dailyInfo.series,
    anomalies,
    anomaliesTruncated,
    advice,
  };
}

/* ------------------------------------------------------------------------- */
/* Read-Only SQLite & Hub Loaders                                            */
/* ------------------------------------------------------------------------- */

function readSettingsFromSqlite(db) {
  let budget = { ...DEFAULT_BUDGET };
  const isNumericSetting = (v) => typeof v === 'number' || (typeof v === 'string' && v.trim() !== '');
  try {
    const bRow = db.prepare("SELECT value_json FROM settings WHERE key = 'budget'").get();
    if (bRow && typeof bRow.value_json === 'string') {
      const parsed = JSON.parse(bRow.value_json);
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        for (const k of ['overflowInputPerM', 'overflowOutputPerM', 'cloudInputPerM', 'cloudOutputPerM', 'dailyCapUsd', 'monthlyCapUsd']) {
          if (Object.hasOwn(parsed, k) && isNumericSetting(parsed[k])) {
            const num = Number(parsed[k]);
            if (Number.isFinite(num) && num >= 0) {
              budget[k] = k === 'monthlyCapUsd' ? Math.min(ANOMALIES_MAX_BUDGET_USD, num) : num;
            }
          }
        }
      }
    }
  } catch {
    // Minimal SQLite schema without settings table — use defaults
  }
  return { budget };
}

function readFromSqlite(db, sinceIso, untilIso, { readRows = true } = {}) {
  let prevQueryOnly = 0;
  try {
    const row = db.prepare('PRAGMA query_only;').get();
    prevQueryOnly = Number(row && (row.query_only ?? Object.values(row)[0])) || 0;
  } catch {
    prevQueryOnly = 0;
  }
  db.exec('PRAGMA query_only = ON;');
  try {
    const settings = readSettingsFromSqlite(db);
    if (!readRows) {
      return { rows: [], truncated: false, ...settings };
    }
    let raw = [];
    try {
      raw = db
        .prepare(
          `SELECT workspace, tier, input_tokens_est, output_tokens_est, actual_cost_usd, created_at
           FROM savings_ledger WHERE created_at >= ? AND created_at <= ?
           ORDER BY created_at DESC, id DESC LIMIT ?`
        )
        .all(sinceIso, untilIso, ANOMALIES_MAX_ROWS + 1);
    } catch {
      raw = [];
    }
    const truncated = raw.length > ANOMALIES_MAX_ROWS;
    const rows = raw
      .slice(0, ANOMALIES_MAX_ROWS)
      .reverse()
      .map((r) => ({
        workspace: r.workspace,
        tier: r.tier,
        inputTokens: Number(r.input_tokens_est || 0),
        outputTokens: Number(r.output_tokens_est || 0),
        actualCostUsd: Number(r.actual_cost_usd || 0),
        createdAt: r.created_at,
      }));
    return { rows, truncated, ...settings };
  } finally {
    if (!prevQueryOnly) {
      try {
        db.exec('PRAGMA query_only = OFF;');
      } catch {
        // Ignore if database was opened with { readOnly: true }
      }
    }
  }
}

function loadSourceData(source, opts, now) {
  const fromHub = (hub) => {
    const budget = hub && typeof hub.getBudget === 'function' ? hub.getBudget() : null;
    return { budget };
  };

  if (opts.profile !== 'ledger') {
    if (source && typeof source.getBudget === 'function') {
      return { rows: [], nowMs: now(), truncated: false, ...fromHub(source) };
    }
    if (source && typeof source.prepare === 'function') {
      return { rows: [], nowMs: now(), truncated: false, ...readFromSqlite(source, '', '', { readRows: false }) };
    }
    if (typeof source === 'string' && source.trim()) {
      const db = new DatabaseSync(source.trim(), { readOnly: true });
      try {
        return { rows: [], nowMs: now(), truncated: false, ...readFromSqlite(db, '', '', { readRows: false }) };
      } finally {
        db.close();
      }
    }
    return { rows: [], nowMs: now(), truncated: false, budget: null };
  }

  // profile === 'ledger'
  if (source && typeof source.getLedgerCompareRows === 'function') {
    const snap = source.getLedgerCompareRows({ days: opts.days, limit: ANOMALIES_MAX_ROWS });
    const meta = fromHub(source);
    return {
      rows: snap.rows,
      nowMs: snap.nowMs,
      truncated: snap.truncated,
      budget: meta.budget || snap.pricing || null,
    };
  }

  if (source && typeof source.prepare === 'function') {
    const nowMs = now();
    const sinceIso = new Date(nowMs - opts.days * DAY).toISOString();
    const untilIso = new Date(nowMs).toISOString();
    const loaded = readFromSqlite(source, sinceIso, untilIso);
    return { nowMs, ...loaded };
  }

  if (typeof source === 'string' && source.trim()) {
    const nowMs = now();
    const sinceIso = new Date(nowMs - opts.days * DAY).toISOString();
    const untilIso = new Date(nowMs).toISOString();
    const db = new DatabaseSync(source.trim(), { readOnly: true });
    try {
      const loaded = readFromSqlite(db, sinceIso, untilIso);
      return { nowMs, ...loaded };
    } finally {
      db.close();
    }
  }

  throw new Error('Spend anomaly ledger scan requires an AgentRelay hub, a SQLite database, or a SQLite path');
}

/**
 * Run Spend Spike & Quota Anomaly Detector against a live AgentRelay hub,
 * raw SQLite DatabaseSync, SQLite path (opened read-only), or `null` (for synthetic profiles).
 */
export function buildSpendAnomalies(source, options = {}, { now = () => Date.now() } = {}) {
  const opts = normalizeAnomaliesOptions(options);
  const { appVersion = '' } = options || {};
  const loaded = loadSourceData(source, opts, now);
  return computeSpendAnomalies({
    ...opts,
    rows: loaded.rows,
    nowMs: loaded.nowMs,
    truncated: loaded.truncated,
    budget: loaded.budget,
    appVersion,
  });
}

/* ------------------------------------------------------------------------- */
/* Renderers: JSON, Text, Markdown                                           */
/* ------------------------------------------------------------------------- */

const usd = (n, dp = 4) => {
  const v = finiteNum(n);
  return `${v < 0 ? '-' : ''}$${Math.abs(v).toFixed(dp)}`;
};
const pctStr = (n) => `${round2(n).toFixed(1)}%`;
const ppStr = (n) => {
  const v = round2(n);
  return `${v >= 0 ? '+' : ''}${v.toFixed(1)}pp`;
};
const safeText = (s) => cleanSecretSafe(s);
const md = (s) =>
  cleanSecretSafe(s)
    .replace(/[\r\n\t]+/g, ' ')
    .replace(/([\\|`*_[\]<>])/g, '\\$1');
const safeCode = (s) => safeText(s).replace(/[\r\n\t`|]+/g, '');

function formatMetric(val, unit) {
  const v = finiteNum(val);
  if (unit === 'USD') return usd(v);
  if (unit === 'req/5m') return `${Math.round(v)} req/5m`;
  if (unit === 'pp') return ppStr(v);
  if (unit === 'x_median') return `${v.toFixed(1)}x median`;
  if (unit === 'x_pace') return `${v.toFixed(2)}x pace`;
  return String(round2(v));
}

export function formatAnomaliesJson(report) {
  return `${JSON.stringify(report, null, 2)}\n`;
}

export function formatAnomaliesText(report) {
  const r = report && typeof report === 'object' ? report : computeSpendAnomalies();
  const cb = r.circuitBreaker && typeof r.circuitBreaker === 'object' ? r.circuitBreaker : {};
  const b = r.baseline && typeof r.baseline === 'object' ? r.baseline : {};
  const t = r.thresholds && typeof r.thresholds === 'object' ? r.thresholds : {};
  const c = cb.counts && typeof cb.counts === 'object' ? cb.counts : {};
  const list = Array.isArray(r.anomalies) ? r.anomalies : [];

  const lines = [
    `AgentRelay Spend Anomaly & Circuit-Breaker Report [${safeText(cb.status || 'CLOSED')} · Risk ${Math.round(finiteNum(cb.riskScore))}/100]`,
    `Profile  : ${safeText(r.profile || 'ledger')} | Workspace: ${safeText(r.workspace || 'all')} | Lookback: ${Math.max(0, Math.round(finiteNum(r.lookbackDays)))}d | Requests: ${Math.max(0, Math.round(finiteNum(b.totalRequests)))} (${Math.max(0, Math.round(finiteNum(b.activeDays)))} active days)`,
    `Baseline : Total ${usd(b.totalSpendUsd)} | Median/day ${usd(b.medianDailySpendUsd)} | MAD ${usd(b.madDailySpendUsd)} | Spike cutoff ${usd(b.spendSpikeCutoffUsd)} (z>${round2(t.zThreshold).toFixed(1)})`,
    `Velocity : Trailing 24h ${usd(b.trailing24hSpendUsd)} (${round2(b.velocityRatio).toFixed(2)}x pace of ${usd(t.sustainableDailyPaceUsd)}/day on $${round2(t.monthlyBudgetUsd).toFixed(2)}/mo)`,
    `Drift    : Cloud share ${pctStr(b.recentCloudSharePct)} recent 3d vs ${pctStr(b.priorCloudSharePct)} prior (${ppStr(b.cloudDriftDeltaPp)}) | Median tokens: ${Math.round(finiteNum(b.medianInputTokens))} in / ${Math.round(finiteNum(b.medianOutputTokens))} out`,
    `Findings : ${Math.round(finiteNum(c.total))} total (${Math.round(finiteNum(c.critical))} critical, ${Math.round(finiteNum(c.high))} high, ${Math.round(finiteNum(c.medium))} medium, ${Math.round(finiteNum(c.low))} low)`,
    '',
  ];

  if (!list.length) {
    lines.push('Anomalies: none detected (all spend, loop, drift, token, and velocity checks clear).');
  } else {
    lines.push('Detected Anomalies:');
    for (const a of list.slice(0, MAX_ANOMALIES_PREVIEW)) {
      if (!a || typeof a !== 'object') continue;
      lines.push(
        `  - [${safeText(a.severity || 'LOW')}] ${safeText(a.code || 'UNKNOWN')} (${safeText(a.workspace || 'all')}/${safeText(a.tier || 'all')}): ${safeText(a.title)} | ${formatMetric(a.metricValue, a.unit)} vs ${formatMetric(a.threshold, a.unit)}`
      );
      lines.push(`      Detail: ${safeText(a.detail)}`);
      lines.push(`      Action: ${safeText(a.remediation)}`);
    }
  }

  lines.push('');
  lines.push(`Action   : ${safeText(r.advice || cb.action || '')}`);
  return `${lines.join('\n')}\n`;
}

export function formatAnomaliesMarkdown(report) {
  const r = report && typeof report === 'object' ? report : computeSpendAnomalies();
  const cb = r.circuitBreaker && typeof r.circuitBreaker === 'object' ? r.circuitBreaker : {};
  const b = r.baseline && typeof r.baseline === 'object' ? r.baseline : {};
  const t = r.thresholds && typeof r.thresholds === 'object' ? r.thresholds : {};
  const c = cb.counts && typeof cb.counts === 'object' ? cb.counts : {};
  const list = Array.isArray(r.anomalies) ? r.anomalies : [];

  const lines = [
    '# AgentRelay Spend Spike & Quota Anomaly Report',
    '',
    `- **Circuit Breaker:** \`${safeCode(cb.status || 'CLOSED')}\` (**Risk Score:** ${Math.round(finiteNum(cb.riskScore))}/100) — ${md(r.advice || cb.action || '')}`,
    `- **Profile:** \`${safeCode(r.profile || 'ledger')}\` · **Workspace:** ${md(r.workspace || 'all')} · **Lookback:** ${Math.max(0, Math.round(finiteNum(r.lookbackDays)))}d · **Requests:** ${Math.max(0, Math.round(finiteNum(b.totalRequests)))} (${Math.max(0, Math.round(finiteNum(b.activeDays)))} active days)`,
    `- **Robust Baseline:** Median **${usd(b.medianDailySpendUsd)}/day** · MAD **${usd(b.madDailySpendUsd)}** · Spike Cutoff **${usd(b.spendSpikeCutoffUsd)}** (\`z > ${round2(t.zThreshold).toFixed(1)}\`)`,
    `- **24h Velocity:** **${usd(b.trailing24hSpendUsd)}** (**${round2(b.velocityRatio).toFixed(2)}x** sustainable pace of ${usd(t.sustainableDailyPaceUsd)}/day on $${round2(t.monthlyBudgetUsd).toFixed(2)}/mo)`,
    `- **Cloud Tier Drift:** ${pctStr(b.recentCloudSharePct)} recent 3d vs ${pctStr(b.priorCloudSharePct)} prior (**${ppStr(b.cloudDriftDeltaPp)}**) · **Findings:** ${Math.round(finiteNum(c.total))} (${Math.round(finiteNum(c.critical))} critical, ${Math.round(finiteNum(c.high))} high, ${Math.round(finiteNum(c.medium))} medium, ${Math.round(finiteNum(c.low))} low)`,
    '',
    '## Ranked Anomalies',
    '',
  ];

  if (!list.length) {
    lines.push('_No spend, retry-loop, tier-drift, token-bloat, or budget-velocity anomalies detected._');
  } else {
    lines.push('| Severity | Class | Scope | Observed | Threshold | Detail & Remediation |');
    lines.push('|---|---|---|---|---|---|');
    for (const a of list.slice(0, MAX_ANOMALIES_PREVIEW)) {
      if (!a || typeof a !== 'object') continue;
      lines.push(
        `| \`${safeCode(a.severity || 'LOW')}\` | \`${safeCode(a.code || 'UNKNOWN')}\` | \`${safeCode(a.workspace || 'all')}/${safeCode(a.tier || 'all')}\` | ${md(formatMetric(a.metricValue, a.unit))} | ${md(formatMetric(a.threshold, a.unit))} | ${md(a.detail)} _Action:_ ${md(a.remediation)} |`
      );
    }
  }

  lines.push('');
  return `${lines.join('\n')}\n`;
}

/* ------------------------------------------------------------------------- */
/* Standalone Airgapped Dark-Mode Executive SVG HTML Report                  */
/* ------------------------------------------------------------------------- */

export const ANOMALIES_HTML_CSS = `
:root {
  color-scheme: dark;
  --bg: #070b14;
  --surface: #0f172a;
  --surface-2: #162033;
  --ink: #f1f5f9;
  --muted: #94a3b8;
  --line: #23304a;
  --accent: #6366f1;
  --green: #34d399;
  --green-soft: rgba(52, 211, 153, 0.16);
  --amber: #fbbf24;
  --amber-soft: rgba(251, 191, 36, 0.16);
  --red: #f87171;
  --red-soft: rgba(248, 113, 113, 0.16);
  --cyan: #38bdf8;
  --font: system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
  --mono: ui-monospace, "SFMono-Regular", Menlo, Consolas, monospace;
}
* { box-sizing: border-box; }
body { margin: 0; background: var(--bg); color: var(--ink); font: 14px/1.55 var(--font); }
main { max-width: 1120px; margin: 0 auto; padding: 28px 24px 40px; }
header { display: flex; justify-content: space-between; align-items: flex-start; gap: 16px; flex-wrap: wrap; border-bottom: 2px solid var(--accent); padding-bottom: 14px; margin-bottom: 20px; }
h1 { margin: 0 0 4px; font-size: 24px; letter-spacing: -0.02em; }
h2 { margin: 0 0 10px; font-size: 16px; letter-spacing: 0.01em; color: var(--ink); }
.meta { margin: 0; color: var(--muted); font-size: 13px; }
.badge { display: inline-block; padding: 3px 10px; border-radius: 999px; font: 800 12px/1.5 var(--mono); letter-spacing: 0.05em; border: 1px solid currentColor; }
.b-closed { color: var(--green); background: var(--green-soft); }
.b-half_open { color: var(--amber); background: var(--amber-soft); }
.b-open { color: var(--red); background: var(--red-soft); }
.b-critical { color: var(--red); background: var(--red-soft); }
.b-high { color: var(--red); background: var(--red-soft); }
.b-medium { color: var(--amber); background: var(--amber-soft); }
.b-low { color: var(--cyan); background: rgba(56, 189, 248, 0.14); }
.b-neutral { color: var(--muted); background: var(--surface-2); }
section { background: var(--surface); border: 1px solid var(--line); border-radius: 10px; padding: 18px 20px; margin: 0 0 18px; break-inside: avoid; }
.kpis { display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 10px; margin-top: 10px; }
.kpi { background: var(--surface-2); border: 1px solid var(--line); border-radius: 8px; padding: 10px 12px; }
.kpi-label { color: var(--muted); font-size: 11px; text-transform: uppercase; letter-spacing: 0.06em; }
.kpi-value { font: 700 19px/1.3 var(--mono); margin-top: 2px; }
.kpi-note { color: var(--muted); font-size: 12px; margin-top: 2px; }
.chart-wrap { background: var(--surface-2); border: 1px solid var(--line); border-radius: 8px; padding: 14px; }
.chart-title { font-weight: 700; font-size: 13px; margin: 0 0 4px; }
.chart-sub { color: var(--muted); font-size: 12px; margin: 0 0 10px; }
svg.chart { width: 100%; max-width: 1040px; height: auto; display: block; }
.svg-grid { stroke: #23304a; stroke-width: 1; }
.svg-axis { stroke: #475569; stroke-width: 1.2; }
.svg-label { fill: #94a3b8; font-family: ui-monospace, "SFMono-Regular", Menlo, Consolas, monospace; font-size: 10.5px; }
.svg-val { fill: #e2e8f0; font-family: ui-monospace, "SFMono-Regular", Menlo, Consolas, monospace; font-size: 10.5px; font-weight: 700; }
.bar-normal { fill: #38bdf8; fill-opacity: 0.78; }
.bar-spike { fill: #f87171; fill-opacity: 0.92; }
.line-spark { fill: none; stroke: #a5b4fc; stroke-width: 2; }
.line-median { stroke: #34d399; stroke-width: 1.4; stroke-dasharray: 4 3; }
.line-cutoff { stroke: #fbbf24; stroke-width: 1.6; stroke-dasharray: 6 4; }
.legend { display: flex; gap: 14px; flex-wrap: wrap; margin-top: 8px; font-size: 12px; color: var(--muted); }
.leg-item { display: inline-flex; align-items: center; gap: 6px; }
.leg-swatch { display: inline-block; width: 10px; height: 10px; border-radius: 2px; }
.sw-normal { background: #38bdf8; }
.sw-spike { background: #f87171; }
.sw-median { background: #34d399; }
.sw-cutoff { background: #fbbf24; }
.sw-spark { background: #a5b4fc; }
table { width: 100%; border-collapse: collapse; margin-top: 10px; font-size: 13px; }
th, td { border-bottom: 1px solid var(--line); padding: 7px 8px; text-align: left; vertical-align: top; }
th { color: var(--muted); font-weight: 600; font-size: 12px; text-transform: uppercase; letter-spacing: 0.04em; }
td.num, th.num { text-align: right; font-family: var(--mono); white-space: nowrap; }
.sub { display: block; color: var(--muted); font-size: 12px; margin-top: 2px; }
footer { color: var(--muted); font-size: 12px; text-align: center; margin-top: 20px; }
@media print {
  :root { color-scheme: light; --bg: #ffffff; --surface: #ffffff; --surface-2: #f8fafc; --ink: #0f172a; --muted: #475569; --line: #cbd5e1; }
  body { font-size: 10.5pt; }
  main { max-width: none; padding: 0; }
}
`;

export const ANOMALIES_HTML_STYLE_HASH = `sha256-${crypto.createHash('sha256').update(ANOMALIES_HTML_CSS, 'utf8').digest('base64')}`;
export const ANOMALIES_HTML_CSP = `default-src 'none'; style-src '${ANOMALIES_HTML_STYLE_HASH}'; img-src 'none'; font-src 'none'; script-src 'none'; connect-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'`;

const ALLOWED_HTML_STATES = Object.assign(Object.create(null), {
  CLOSED: 'closed',
  HALF_OPEN: 'half_open',
  OPEN: 'open',
});

const ALLOWED_HTML_SEVERITIES = Object.assign(Object.create(null), {
  CRITICAL: 'critical',
  HIGH: 'high',
  MEDIUM: 'medium',
  LOW: 'low',
});

const escAnomalyHtml = (v) => escHtml(defangUrls(cleanSecretSafe(v)));

const stateBadgeHtml = (s) => {
  const k = String(s ?? '').toUpperCase();
  const safeKey = Object.hasOwn(ALLOWED_HTML_STATES, k) ? k : 'CLOSED';
  const cls = ALLOWED_HTML_STATES[safeKey];
  return `<span class="badge b-${cls}">${escAnomalyHtml(safeKey)}</span>`;
};

const severityBadgeHtml = (s) => {
  const k = String(s ?? '').toUpperCase();
  const safeKey = Object.hasOwn(ALLOWED_HTML_SEVERITIES, k) ? k : 'LOW';
  const cls = ALLOWED_HTML_SEVERITIES[safeKey];
  return `<span class="badge b-${cls}">${escAnomalyHtml(safeKey)}</span>`;
};

function fmtCoord(n) {
  return Number.isFinite(n) ? n.toFixed(1) : '0.0';
}

function renderDailySpendChartSvg(report) {
  const W = 960;
  const H = 260;
  const padL = 62;
  const padR = 20;
  const padT = 22;
  const padB = 40;
  const plotW = W - padL - padR;
  const plotH = H - padT - padB;

  const rawSeries = Array.isArray(report && report.dailySeries) ? report.dailySeries : [];
  const series = rawSeries
    .filter((d) => d && typeof d === 'object')
    .slice(-45); // keep bars crisp even on 90-day spans
  const b = (report && report.baseline) || {};
  const medianVal = safeNonNeg(b.medianDailySpendUsd, MAX_TOTAL_COST_USD);
  const cutoffVal = safeNonNeg(b.spendSpikeCutoffUsd, MAX_TOTAL_COST_USD);

  const maxSpend = Math.max(
    1,
    cutoffVal * 1.15,
    medianVal * 1.5,
    ...series.map((d) => safeNonNeg(d.spendUsd, MAX_TOTAL_COST_USD))
  );
  const yScale = (v) => padT + plotH - (Math.min(maxSpend, safeNonNeg(v, maxSpend)) / maxSpend) * plotH;

  const gridLines = [];
  for (let i = 0; i <= 4; i++) {
    const val = (maxSpend * (4 - i)) / 4;
    const y = padT + (plotH * i) / 4;
    gridLines.push(
      `<line class="svg-grid" x1="${fmtCoord(padL)}" y1="${fmtCoord(y)}" x2="${fmtCoord(W - padR)}" y2="${fmtCoord(y)}"/>` +
        `<text class="svg-label" x="${fmtCoord(padL - 8)}" y="${fmtCoord(y + 4)}" text-anchor="end">$${val.toFixed(2)}</text>`
    );
  }

  const bars = [];
  const sparkPts = [];
  const n = Math.max(1, series.length);
  const slotW = plotW / n;
  const barW = Math.max(4, Math.min(28, slotW * 0.68));
  const labelStep = Math.max(1, Math.ceil(n / 8));

  series.forEach((d, idx) => {
    const spend = safeNonNeg(d.spendUsd, MAX_TOTAL_COST_USD);
    const bh = Math.max(1.5, Math.min(plotH, (spend / maxSpend) * plotH));
    const cx = padL + idx * slotW + slotW / 2;
    const x = cx - barW / 2;
    const y = padT + plotH - bh;
    const cls = d.isSpike ? 'bar-spike' : 'bar-normal';
    bars.push(
      `<rect class="${cls}" x="${fmtCoord(x)}" y="${fmtCoord(y)}" width="${fmtCoord(barW)}" height="${fmtCoord(bh)}" rx="2"/>`
    );
    sparkPts.push(`${fmtCoord(cx)},${fmtCoord(yScale(spend))}`);

    if (idx % labelStep === 0 || idx === series.length - 1) {
      const shortDate = cleanSecretSafe(String(d.date || '')).slice(5, 10) || String(idx + 1);
      bars.push(
        `<text class="svg-label" x="${fmtCoord(cx)}" y="${fmtCoord(H - 14)}" text-anchor="middle">${escAnomalyHtml(shortDate)}</text>`
      );
    }
  });

  const medY = yScale(medianVal);
  const cutoffY = yScale(cutoffVal);
  const sparkline =
    sparkPts.length >= 2 ? `<polyline class="line-spark" points="${sparkPts.join(' ')}"/>` : '';

  return `<svg class="chart" id="anomalyDailyChart" viewBox="0 0 ${W} ${H}" role="img" aria-label="Daily USD spend bars, trend sparkline, median baseline, and anomaly spike threshold">
${gridLines.join('\n')}
<line class="svg-axis" x1="${fmtCoord(padL)}" y1="${fmtCoord(padT)}" x2="${fmtCoord(padL)}" y2="${fmtCoord(padT + plotH)}"/>
<line class="svg-axis" x1="${fmtCoord(padL)}" y1="${fmtCoord(padT + plotH)}" x2="${fmtCoord(W - padR)}" y2="${fmtCoord(padT + plotH)}"/>
${bars.join('\n')}
${sparkline}
<line class="line-median" x1="${fmtCoord(padL)}" y1="${fmtCoord(medY)}" x2="${fmtCoord(W - padR)}" y2="${fmtCoord(medY)}"/>
<line class="line-cutoff" x1="${fmtCoord(padL)}" y1="${fmtCoord(cutoffY)}" x2="${fmtCoord(W - padR)}" y2="${fmtCoord(cutoffY)}"/>
</svg>`;
}

/**
 * Render a standalone, 100% airgapped dark-mode executive HTML report with inline SVG
 * Daily Spend & Anomaly Threshold chart (`#anomalyDailyChart`).
 * Zero <script>, zero on*= handlers, zero inline style=, zero <form>, zero external URLs.
 */
export function formatAnomaliesHtml(report) {
  const r = report && typeof report === 'object' ? report : computeSpendAnomalies();
  const cb = (r.circuitBreaker && typeof r.circuitBreaker === 'object' ? r.circuitBreaker : null) || {};
  const b = (r.baseline && typeof r.baseline === 'object' ? r.baseline : null) || {};
  const t = (r.thresholds && typeof r.thresholds === 'object' ? r.thresholds : null) || {};
  const c = (cb.counts && typeof cb.counts === 'object' ? cb.counts : null) || {};

  const rawState = String(cb.status ?? '').toUpperCase();
  const safeState = Object.hasOwn(ALLOWED_HTML_STATES, rawState) ? rawState : 'CLOSED';
  const safeRisk = Math.max(0, Math.min(100, Math.round(finiteNum(cb.riskScore))));
  const safeDays = Math.max(0, Math.round(finiteNum(r.lookbackDays)));
  const safeReqs = Math.max(0, Math.round(finiteNum(b.totalRequests)));
  const safeActiveDays = Math.max(0, Math.round(finiteNum(b.activeDays)));
  const safeGenAt = cleanSecretSafe(String(r.generatedAt || '').replace('T', ' ').replace(/\.\d+Z$/, ' UTC'));

  const kpi = (label, value, note = '') =>
    `<div class="kpi"><div class="kpi-label">${escAnomalyHtml(label)}</div><div class="kpi-value">${escAnomalyHtml(value)}</div>${note ? `<div class="kpi-note">${escAnomalyHtml(note)}</div>` : ''}</div>`;

  const list = Array.isArray(r.anomalies) ? r.anomalies.filter((a) => a && typeof a === 'object') : [];
  const anomalyRows = list.length
    ? list
        .slice(0, MAX_ANOMALIES_PREVIEW)
        .map(
          (a) =>
            `<tr><td>${severityBadgeHtml(a.severity)}</td>` +
            `<td><strong>${escAnomalyHtml(a.code || 'UNKNOWN')}</strong><span class="sub">${escAnomalyHtml(a.workspace || 'all')} / ${escAnomalyHtml(a.tier || 'all')}</span></td>` +
            `<td class="num">${escAnomalyHtml(formatMetric(a.metricValue, a.unit))}</td>` +
            `<td class="num">${escAnomalyHtml(formatMetric(a.threshold, a.unit))}</td>` +
            `<td><strong>${escAnomalyHtml(a.title || '')}</strong><span class="sub">${escAnomalyHtml(a.detail || '')}</span><span class="sub">Action: ${escAnomalyHtml(a.remediation || '')}</span></td></tr>`
        )
        .join('\n')
    : '<tr><td colspan="5">No spend, retry-loop, tier-drift, token-bloat, or velocity anomalies detected in this window.</td></tr>';

  const recentDays = (Array.isArray(r.dailySeries) ? r.dailySeries : [])
    .filter((d) => d && typeof d === 'object' && finiteNum(d.requests) > 0)
    .slice(-14)
    .reverse();

  const dailyRows = recentDays.length
    ? recentDays
        .map(
          (d) =>
            `<tr><td><strong>${escAnomalyHtml(d.date || '')}</strong></td>` +
            `<td class="num">${escAnomalyHtml(String(Math.max(0, Math.round(finiteNum(d.requests)))))}</td>` +
            `<td class="num">${escAnomalyHtml(usd(safeNonNeg(d.spendUsd, MAX_TOTAL_COST_USD)))}</td>` +
            `<td class="num">${escAnomalyHtml(usd(safeNonNeg(d.cloudSpendUsd, MAX_TOTAL_COST_USD)))}</td>` +
            `<td class="num">${escAnomalyHtml(round2(d.robustZ).toFixed(2))}</td>` +
            `<td>${d.isSpike ? severityBadgeHtml('HIGH') : stateBadgeHtml('CLOSED')}</td></tr>`
        )
        .join('\n')
    : '<tr><td colspan="6">No active days recorded in this lookback window.</td></tr>';

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="${ANOMALIES_HTML_CSP}">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<meta name="color-scheme" content="dark">
<title>AgentRelay Spend Anomalies · ${escAnomalyHtml(safeState)}</title>
<style>${ANOMALIES_HTML_CSS}</style>
</head>
<body>
<main>
<header>
  <div>
    <h1>AgentRelay Spend Spike &amp; Quota Anomaly Report</h1>
    <p class="meta">Profile: ${escAnomalyHtml(r.profile || 'ledger')} · Workspace: ${escAnomalyHtml(r.workspace || 'all')} · Lookback: ${escAnomalyHtml(String(safeDays))}d · Requests: ${escAnomalyHtml(String(safeReqs))} (${escAnomalyHtml(String(safeActiveDays))} active days) · Generated ${escAnomalyHtml(safeGenAt)}${r.appVersion ? ` · AgentRelay v${escAnomalyHtml(r.appVersion)}` : ''}</p>
  </div>
  <div>${stateBadgeHtml(safeState)}</div>
</header>

<section id="summary">
  <h2>Circuit-Breaker Evaluation &amp; Robust Baseline</h2>
  <p class="meta">${escAnomalyHtml(r.advice || cb.action || BREAKER_ACTIONS[safeState])}</p>
  <div class="kpis">
    ${kpi('Circuit Breaker', safeState, `Risk score ${safeRisk}/100`)}
    ${kpi('Trailing 24h Burn', usd(safeNonNeg(b.trailing24hSpendUsd, MAX_TOTAL_COST_USD)), `${round2(b.velocityRatio).toFixed(2)}x pace (${usd(safeNonNeg(t.sustainableDailyPaceUsd, MAX_TOTAL_COST_USD))}/d)`)}
    ${kpi('Median Daily Spend', usd(safeNonNeg(b.medianDailySpendUsd, MAX_TOTAL_COST_USD)), `MAD ${usd(safeNonNeg(b.madDailySpendUsd, MAX_TOTAL_COST_USD))} · Cutoff ${usd(safeNonNeg(b.spendSpikeCutoffUsd, MAX_TOTAL_COST_USD))}`)}
    ${kpi('Cloud Tier Drift', ppStr(b.cloudDriftDeltaPp), `Recent 3d ${pctStr(b.recentCloudSharePct)} vs prior ${pctStr(b.priorCloudSharePct)}`)}
    ${kpi('Active Anomalies', String(Math.max(0, Math.round(finiteNum(c.total)))), `${Math.round(finiteNum(c.critical))} crit · ${Math.round(finiteNum(c.high))} high · ${Math.round(finiteNum(c.medium))} med`)}
    ${kpi('Median Token Size', `${Math.round(finiteNum(b.medianInputTokens))} / ${Math.round(finiteNum(b.medianOutputTokens))}`, `in / out · bloat > ${Math.round(finiteNum(t.tokenBloatMultiplier || ANOMALIES_BLOAT_MULTIPLIER))}x`)}
  </div>
</section>

<section id="chartSection">
  <h2>Daily Spend &amp; Anomaly Threshold Sparkline</h2>
  <div class="chart-wrap">
    <p class="chart-title">Daily USD Spend vs. Robust Median &amp; Spike Cutoff (z &gt; ${escAnomalyHtml(round2(t.zThreshold || ANOMALIES_DEFAULT_Z_THRESHOLD).toFixed(1))})</p>
    <p class="chart-sub">Cyan bars show normal spend days; red bars flag statistical daily spend spikes above the robust threshold.</p>
    ${renderDailySpendChartSvg(r)}
    <div class="legend">
      <span class="leg-item"><span class="leg-swatch sw-normal"></span>Normal Daily Spend</span>
      <span class="leg-item"><span class="leg-swatch sw-spike"></span>Anomaly Spike Day</span>
      <span class="leg-item"><span class="leg-swatch sw-spark"></span>Spend Trend Sparkline</span>
      <span class="leg-item"><span class="leg-swatch sw-median"></span>Rolling Median (${escAnomalyHtml(usd(safeNonNeg(b.medianDailySpendUsd, MAX_TOTAL_COST_USD)))})</span>
      <span class="leg-item"><span class="leg-swatch sw-cutoff"></span>Spike Cutoff (${escAnomalyHtml(usd(safeNonNeg(b.spendSpikeCutoffUsd, MAX_TOTAL_COST_USD)))})</span>
    </div>
  </div>
</section>

<section id="anomalies">
  <h2>Ranked Anomaly Findings</h2>
  <table>
    <thead>
      <tr>
        <th scope="col">Severity</th>
        <th scope="col">Class / Scope</th>
        <th scope="col" class="num">Observed</th>
        <th scope="col" class="num">Threshold</th>
        <th scope="col">Detail &amp; Remediation</th>
      </tr>
    </thead>
    <tbody>
${anomalyRows}
    </tbody>
  </table>
</section>

<section id="dailyRollup">
  <h2>Recent Active Daily Rollup</h2>
  <table>
    <thead>
      <tr>
        <th scope="col">UTC Day</th>
        <th scope="col" class="num">Requests</th>
        <th scope="col" class="num">Total Spend</th>
        <th scope="col" class="num">Cloud Spend</th>
        <th scope="col" class="num">Robust Z</th>
        <th scope="col">Status</th>
      </tr>
    </thead>
    <tbody>
${dailyRows}
    </tbody>
  </table>
</section>

<footer>Generated offline by AgentRelay: 100% airgapped zero-CDN HTML with inline SVG chart, zero JavaScript, zero inline style attributes, secrets scrubbed and URLs defanged.</footer>
</main>
</body>
</html>
`;
}

/** Convenience wrapper: build anomaly report + render standalone airgapped dark-mode HTML report. */
export function buildAnomaliesHtmlReport(source, options = {}, extra = {}) {
  return formatAnomaliesHtml(buildSpendAnomalies(source, options, extra));
}
