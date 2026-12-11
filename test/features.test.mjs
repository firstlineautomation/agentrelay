import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { captureGitEvidence } from '../src/git.mjs';
import { checkStagedConflicts, installPreCommitHook, uninstallPreCommitHook } from '../src/hooks.mjs';
import { createHub } from '../src/hub.mjs';
import { initProjectRules } from '../src/init.mjs';
import { probeLocalProvider } from '../src/watchers.mjs';

test('Feature 1: initProjectRules creates and idempotently updates agent rule files', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-init-'));
  try {
    // Seed an existing AGENTS.md to verify non-destructive marked block insertion
    fs.writeFileSync(path.join(tmpDir, 'AGENTS.md'), '# Project Rules\n\nKeep code clean.\n', 'utf8');

    const first = initProjectRules({ dir: tmpDir, workspace: 'my-repo', targets: ['all'] });
    assert.equal(first.files.length, 4);
    assert.equal(first.files.find((f) => f.target === 'agents').action, 'updated');
    assert.equal(first.files.find((f) => f.target === 'cursor').action, 'created');

    const agentsContent = fs.readFileSync(path.join(tmpDir, 'AGENTS.md'), 'utf8');
    assert.match(agentsContent, /# Project Rules/);
    assert.match(agentsContent, /workspace: `my-repo`/);

    // Re-running init updates the marked block cleanly without duplicating it
    initProjectRules({ dir: tmpDir, workspace: 'my-repo-v2', targets: ['agents'] });
    const updated = fs.readFileSync(path.join(tmpDir, 'AGENTS.md'), 'utf8');
    assert.equal(updated.split('<!-- agentrelay:start -->').length - 1, 1);
    assert.match(updated, /workspace: `my-repo-v2`/);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Feature 1: Git pre-commit hook installs, blocks conflicting staged files, and uninstalls safely', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-hook-'));
  const hub = createHub({ dbPath: ':memory:' });
  try {
    fs.mkdirSync(path.join(tmpDir, '.git', 'hooks'), { recursive: true });
    const installed = installPreCommitHook({ dir: tmpDir, workspace: 'guard-ws' });
    assert.equal(installed.installed, true);
    assert.equal(fs.existsSync(installed.hookPath), true);

    hub.claimScope({ agentId: 'claude-1', scope: 'src/auth/**', reason: 'Auth work', workspace: 'guard-ws' });

    const blocked = checkStagedConflicts({
      hub,
      dir: tmpDir,
      workspace: 'guard-ws',
      agentId: 'cursor-2',
      files: ['src/auth/login.ts', 'README.md'],
    });
    assert.equal(blocked.ok, false);
    assert.equal(blocked.conflicts.length, 1);

    // Same agent holding the lock is allowed
    const allowedOwn = checkStagedConflicts({
      hub,
      dir: tmpDir,
      workspace: 'guard-ws',
      agentId: 'claude-1',
      files: ['src/auth/login.ts'],
    });
    assert.equal(allowedOwn.ok, true);

    const removed = uninstallPreCommitHook({ dir: tmpDir });
    assert.equal(removed.removed, true);
    assert.equal(fs.existsSync(installed.hookPath), false);
  } finally {
    hub.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Feature 2: reportRateLimit marks 0% blocked and auto-rebalances open tasks; probeLocalProvider tracks online/offline', async () => {
  const hub = createHub({ dbPath: ':memory:' });
  try {
    hub.checkIn({ agentId: 'claude-1', provider: 'claude-code', role: 'backend', workspace: 'w', quotaRemainingPct: 80 });
    hub.checkIn({ agentId: 'antigravity-2', provider: 'antigravity', role: 'backend', workspace: 'w', quotaRemainingPct: 90 });

    const { task } = hub.createTask({ title: 'Refactor billing', requiredRole: 'backend', scopes: ['src/billing.ts'], workspace: 'w' });
    hub.updateTask({ taskId: task.id, status: 'assigned', assignedAgentId: 'claude-1' });
    hub.claimScope({ agentId: 'claude-1', scope: 'src/billing.ts', workspace: 'w' });

    const rl = hub.reportRateLimit({
      agentId: 'claude-1',
      retryAfterSeconds: 1800,
      reason: '429 RESOURCE_EXHAUSTED',
      workspace: 'w',
      autoRebalance: true,
    });
    assert.equal(rl.agent.status, 'blocked');
    assert.equal(rl.agent.quotaRemainingPct, 0);
    assert.equal(rl.rebalance.assignedCount, 1);
    assert.equal(rl.rebalance.assigned[0].agent.id, 'antigravity-2');

    // Mock local LM Studio probe (online then offline)
    const onlineRes = await probeLocalProvider({
      hub,
      url: 'http://192.168.1.109:1235',
      agentId: 'qwen-local',
      provider: 'lm-studio',
      workspace: 'w',
      fetchImpl: async () => ({
        ok: true,
        status: 200,
        json: async () => ({ data: [{ id: 'qwen3.5-9b' }] }),
      }),
    });
    assert.equal(onlineRes.online, true);
    assert.deepEqual(onlineRes.models, ['qwen3.5-9b']);
    assert.equal(onlineRes.agent.quotaUnit, 'unlimited');
    assert.equal(onlineRes.agent.costTier, 'free');

    const offlineRes = await probeLocalProvider({
      hub,
      url: 'http://192.168.1.109:1235',
      agentId: 'qwen-local',
      provider: 'lm-studio',
      workspace: 'w',
      fetchImpl: async () => {
        throw new Error('ECONNREFUSED');
      },
    });
    assert.equal(offlineRes.online, false);
    assert.equal(offlineRes.checkedOut, true);
  } finally {
    hub.close();
  }
});

test('Feature 3 & 4: Git diff capture attaches to handoff, and peer-review approval triggers automatic baton-passing', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-git-'));
  const hub = createHub({ dbPath: ':memory:' });
  try {
    // Initialize a tiny temporary git repo with a real diff
    execFileSync('git', ['init', '-b', 'feat/demo'], { cwd: tmpDir, stdio: 'ignore' });
    execFileSync('git', ['config', 'user.email', 'test@agentrelay.local'], { cwd: tmpDir, stdio: 'ignore' });
    execFileSync('git', ['config', 'user.name', 'AgentRelay Test'], { cwd: tmpDir, stdio: 'ignore' });
    fs.writeFileSync(path.join(tmpDir, 'app.js'), 'export const v = 1;\n', 'utf8');
    execFileSync('git', ['add', 'app.js'], { cwd: tmpDir, stdio: 'ignore' });
    execFileSync('git', ['commit', '-m', 'init'], { cwd: tmpDir, stdio: 'ignore' });
    fs.writeFileSync(path.join(tmpDir, 'app.js'), 'export const v = 2;\nexport const ok = true;\n', 'utf8');

    const gitEvidence = captureGitEvidence({ cwd: tmpDir });
    assert.equal(gitEvidence.gitBranch, 'feat/demo');
    assert.match(gitEvidence.gitDiffPatch, /\+export const ok = true;/);

    hub.checkIn({ agentId: 'dev-a', role: 'backend', workspace: 'relay', quotaRemainingPct: 80 });
    hub.checkIn({ agentId: 'qa-b', role: 'reviewer', workspace: 'relay', quotaRemainingPct: 90, capabilities: ['tests'] });

    const { workItem } = hub.submitWork({
      agentId: 'dev-a',
      title: 'Bump version export',
      summary: 'Updated app.js export to v2',
      gitDir: tmpDir,
      workspace: 'relay',
    });
    assert.equal(workItem.gitBranch, 'feat/demo');
    assert.match(workItem.gitDiffPatch, /\+export const ok = true;/);

    // Downstream task waits on peer-review approval of workItem
    const { task: downstream } = hub.createTask({
      title: 'Write smoke tests for v2 export',
      requiredRole: 'reviewer',
      dependsOn: [workItem.id],
      workspace: 'relay',
    });
    assert.equal(downstream.status, 'waiting');

    // distributeTasks must NOT prematurely assign a waiting task
    const premature = hub.distributeTasks({ workspace: 'relay' });
    assert.equal(premature.assignedCount, 0);

    // Approving workItem automatically unlocks and routes downstream task!
    const reviewRes = hub.submitReview({
      workItemId: workItem.id,
      reviewerAgentId: 'qa-b',
      verdict: 'approved',
      notes: 'Verified diff cleanly.',
    });
    assert.deepEqual(reviewRes.unlocked.unlockedIds, [downstream.id]);
    assert.equal(reviewRes.unlocked.distribution.assignedCount, 1);
    assert.equal(reviewRes.unlocked.distribution.assigned[0].agent.id, 'qa-b');
  } finally {
    hub.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Feature 5: persistent inbox routes @mentions and role notes, surfaces unread on checkIn, and tracks ack', () => {
  const hub = createHub({ dbPath: ':memory:' });
  try {
    hub.checkIn({ agentId: 'claude-be', role: 'backend', workspace: 'team' });
    hub.checkIn({ agentId: 'cursor-fe', role: 'frontend', workspace: 'team' });

    const { message: m1 } = hub.postMessage({
      fromAgentId: 'claude-be',
      to: 'role:frontend',
      subject: 'API response shape',
      body: 'Hey @cursor-fe, /api/sessions returns { items, nextCursor }.',
      workspace: 'team',
    });
    assert.deepEqual(m1.mentions, ['cursor-fe']);

    // Checking in as cursor-fe immediately surfaces unread message
    const checkIn = hub.checkIn({ agentId: 'cursor-fe', role: 'frontend', workspace: 'team' });
    assert.equal(checkIn.context.unreadMessages.length, 1);
    assert.equal(checkIn.context.unreadMessages[0].id, m1.id);

    // Acknowledge clears unread for cursor-fe
    const ack = hub.markMessagesRead({ agentId: 'cursor-fe', workspace: 'team' });
    assert.equal(ack.acknowledgedCount, 1);

    const remaining = hub.listMessages({ workspace: 'team', forAgentId: 'cursor-fe', unreadOnly: true });
    assert.equal(remaining.length, 0);
  } finally {
    hub.close();
  }
});
