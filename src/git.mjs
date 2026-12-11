import { execFileSync } from 'node:child_process';
import path from 'node:path';

function runGit(args, cwd) {
  return execFileSync('git', args, {
    cwd: path.resolve(cwd),
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
  });
}

function truncatePatch(text, maxChars) {
  const clean = String(text || '').trimEnd();
  if (clean.length <= maxChars) return clean;
  return `${clean.slice(0, maxChars)}\n... [diff truncated at ${maxChars} chars]`;
}

/**
 * Captures current Git branch, short commit hash, changed files, diff stat,
 * and a compact unified diff patch for peer review evidence.
 *
 * Inspects working tree + staged changes first; if the working tree is clean,
 * falls back to the latest commit (`HEAD~1..HEAD` or `git show HEAD`).
 */
export function captureGitEvidence({ cwd = process.cwd(), maxPatchChars = 8000 } = {}) {
  const repoDir = path.resolve(cwd);
  let gitBranch = '';
  let gitCommit = '';

  try {
    gitBranch = runGit(['rev-parse', '--abbrev-ref', 'HEAD'], repoDir).trim();
  } catch {
    throw new Error(`"${repoDir}" is not a Git repository or git is unavailable.`);
  }

  try {
    gitCommit = runGit(['rev-parse', '--short', 'HEAD'], repoDir).trim();
  } catch {
    gitCommit = '';
  }

  // Check uncommitted (staged + unstaged) diff against HEAD first
  let gitDiffStat = '';
  let gitDiffPatch = '';
  let changedFiles = [];

  if (gitCommit) {
    try {
      const workFiles = runGit(['diff', 'HEAD', '--name-only'], repoDir)
        .split(/\r?\n/)
        .map((s) => s.trim())
        .filter(Boolean);

      if (workFiles.length) {
        changedFiles = workFiles;
        gitDiffStat = runGit(['diff', 'HEAD', '--stat'], repoDir).trim();
        gitDiffPatch = truncatePatch(runGit(['diff', 'HEAD', '--unified=2'], repoDir), maxPatchChars);
      } else {
        // Working tree is clean: capture the latest commit's diff
        changedFiles = runGit(['show', '--pretty=format:', '--name-only', 'HEAD'], repoDir)
          .split(/\r?\n/)
          .map((s) => s.trim())
          .filter(Boolean);
        gitDiffStat = runGit(['show', '--stat', '--format=%s', 'HEAD'], repoDir).trim();
        gitDiffPatch = truncatePatch(runGit(['show', '--format=', '--unified=2', 'HEAD'], repoDir), maxPatchChars);
      }
    } catch {
      // Leave diff fields empty if repo has no comparable commits
    }
  } else {
    // Repo has no commits yet: inspect staged changes
    try {
      changedFiles = runGit(['diff', '--cached', '--name-only'], repoDir)
        .split(/\r?\n/)
        .map((s) => s.trim())
        .filter(Boolean);
      gitDiffStat = runGit(['diff', '--cached', '--stat'], repoDir).trim();
      gitDiffPatch = truncatePatch(runGit(['diff', '--cached', '--unified=2'], repoDir), maxPatchChars);
    } catch {
      // ignore
    }
  }

  return {
    gitBranch,
    gitCommit,
    gitDiffStat,
    gitDiffPatch,
    changedFiles,
  };
}
