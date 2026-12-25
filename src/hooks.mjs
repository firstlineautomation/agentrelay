import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CLI_ENTRY = path.resolve(__dirname, '..', 'bin', 'agentrelay.mjs');
const HOOK_SIGNATURE = '# agentrelay-managed-pre-commit-hook';

function toPosixPath(p) {
  return p.replace(/\\/g, '/');
}

function posixSingleQuote(value, label = 'value') {
  const str = String(value ?? '');
  if (/[\0\r\n]/.test(str)) {
    throw new Error(`Invalid ${label}: control characters (NUL/CR/LF) are not allowed.`);
  }
  return `'${str.replace(/'/g, "'\\''")}'`;
}

function resolveGitDir(repoDir) {
  const resolved = path.resolve(repoDir);
  const dotGit = path.join(resolved, '.git');
  if (fs.existsSync(dotGit)) {
    const stat = fs.statSync(dotGit);
    if (stat.isDirectory()) return dotGit;
    // Handle worktrees/submodules where .git is a file pointing to gitdir:
    const raw = fs.readFileSync(dotGit, 'utf8').trim();
    const match = raw.match(/^gitdir:\s*(.+)$/i);
    if (match) return path.resolve(resolved, match[1].trim());
  }
  throw new Error(`No .git directory found in "${resolved}". Initialize a Git repository first.`);
}

export function getStagedFiles(repoDir = process.cwd()) {
  const out = execFileSync('git', ['diff', '--cached', '--name-only', '--diff-filter=ACMRD'], {
    cwd: path.resolve(repoDir),
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  return out
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean);
}

export function checkStagedConflicts({ hub, dir = process.cwd(), workspace, agentId, files }) {
  const ws = (typeof workspace === 'string' && workspace.trim()) || path.basename(path.resolve(dir)) || 'default';
  const staged = Array.isArray(files) ? files.filter(Boolean) : getStagedFiles(dir);

  if (!staged.length) {
    return {
      ok: true,
      workspace: ws,
      checkedFiles: [],
      conflicts: [],
      message: 'No staged files to check.',
    };
  }

  const effectiveAgentId = agentId || process.env.AGENTRELAY_AGENT_ID || undefined;
  const { hasConflicts, conflicts } = hub.checkConflicts({
    agentId: effectiveAgentId,
    scopes: staged,
    workspace: ws,
  });

  if (hasConflicts) {
    const details = conflicts.map(
      (c) => `  - ${c.requestedScope} is locked by ${c.conflictingClaim.agentId} (${c.conflictingClaim.scope})${c.conflictingClaim.reason ? ` — ${c.conflictingClaim.reason}` : ''}`
    );
    return {
      ok: false,
      workspace: ws,
      checkedFiles: staged,
      conflicts,
      message: `AgentRelay pre-commit guardrail blocked commit due to active scope locks:\n${details.join('\n')}`,
    };
  }

  return {
    ok: true,
    workspace: ws,
    checkedFiles: staged,
    conflicts: [],
    message: `AgentRelay pre-commit check passed (${staged.length} staged file${staged.length === 1 ? '' : 's'} clear).`,
  };
}

export function installPreCommitHook({ dir = process.cwd(), workspace, dbPath, force = false } = {}) {
  const rootDir = path.resolve(dir);
  const gitDir = resolveGitDir(rootDir);
  const hooksDir = path.join(gitDir, 'hooks');
  fs.mkdirSync(hooksDir, { recursive: true });

  const hookPath = path.join(hooksDir, 'pre-commit');
  if (fs.existsSync(hookPath)) {
    const existing = fs.readFileSync(hookPath, 'utf8');
    if (!existing.includes(HOOK_SIGNATURE) && !force) {
      throw new Error(
        `A custom pre-commit hook already exists at "${hookPath}". Re-run with --force to overwrite it.`
      );
    }
  }

  const ws = (typeof workspace === 'string' && workspace.trim()) || path.basename(rootDir) || 'default';
  const cliQuoted = posixSingleQuote(toPosixPath(CLI_ENTRY), 'CLI path');
  const wsQuoted = posixSingleQuote(ws, 'workspace');
  const dbFlag = dbPath ? ` --db ${posixSingleQuote(toPosixPath(path.resolve(dbPath)), 'dbPath')}` : '';

  const script = `#!/bin/sh
${HOOK_SIGNATURE}
# Checks staged files against active AgentRelay scope locks before committing.
# Set AGENTRELAY_AGENT_ID=<your-agent-id> so your own locks are allowed.
node ${cliQuoted} hook check --dir '.' --workspace ${wsQuoted}${dbFlag}
`;

  fs.writeFileSync(hookPath, script, { encoding: 'utf8', mode: 0o755 });
  return {
    installed: true,
    hookPath,
    workspace: ws,
  };
}

export function uninstallPreCommitHook({ dir = process.cwd() } = {}) {
  const gitDir = resolveGitDir(path.resolve(dir));
  const hookPath = path.join(gitDir, 'hooks', 'pre-commit');
  if (!fs.existsSync(hookPath)) {
    return { removed: false, hookPath, message: 'No pre-commit hook found.' };
  }
  const existing = fs.readFileSync(hookPath, 'utf8');
  if (!existing.includes(HOOK_SIGNATURE)) {
    throw new Error(`Refusing to remove "${hookPath}" because it is not managed by AgentRelay.`);
  }
  fs.unlinkSync(hookPath);
  return { removed: true, hookPath };
}
