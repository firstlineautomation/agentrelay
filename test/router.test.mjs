import assert from 'node:assert/strict';
import test from 'node:test';
import { createHub } from '../src/hub.mjs';
import { computeQuotaRemainingPct } from '../src/router.mjs';

test('computeQuotaRemainingPct computes from percent, used/limit, and unlimited', () => {
  assert.equal(computeQuotaRemainingPct({ quotaRemainingPct: 42.5 }), 42.5);
  assert.equal(computeQuotaRemainingPct({ quotaUsed: 40, quotaLimit: 50 }), 20);
  assert.equal(computeQuotaRemainingPct({ quotaUnit: 'unlimited' }), 100);
  assert.equal(computeQuotaRemainingPct({}), null);
});

test('quota-aware workflow distribution skips low-quota agents, matches tiers/roles, and rebalances', () => {
  const hub = createHub({ dbPath: ':memory:' });
  try {
    // Low-quota flagship agent (8% left — below default 10% reserve)
    hub.checkIn({
      agentId: 'claude-low',
      provider: 'claude-code',
      role: 'backend',
      workspace: 'proj',
      quotaUsed: 46,
      quotaLimit: 50,
      quotaUnit: 'requests',
      costTier: 'high',
      capabilities: ['backend', 'security'],
    });

    // High-headroom cloud agent (85% left)
    hub.checkIn({
      agentId: 'antigravity-high',
      provider: 'antigravity',
      role: 'backend',
      workspace: 'proj',
      quotaRemainingPct: 85,
      costTier: 'medium',
      capabilities: ['backend', 'security', 'tests'],
    });

    // Local unlimited free agent
    hub.checkIn({
      agentId: 'qwen-local',
      provider: 'lm-studio',
      role: 'docs',
      workspace: 'proj',
      quotaUnit: 'unlimited',
      costTier: 'free',
      capabilities: ['docs', 'summaries'],
    });

    // Queue a heavy backend task and a light docs task
    const { task: heavyTask } = hub.createTask({
      title: 'Implement OAuth PKCE flow',
      requiredRole: 'backend',
      requiredCapabilities: ['security'],
      scopes: ['src/auth/pkce.ts'],
      complexity: 'heavy',
      priority: 'high',
      workspace: 'proj',
    });

    const { task: lightTask } = hub.createTask({
      title: 'Draft API changelog',
      requiredRole: 'docs',
      requiredCapabilities: ['docs'],
      scopes: ['docs/changelog.md'],
      complexity: 'light',
      priority: 'normal',
      workspace: 'proj',
    });

    const dist = hub.distributeTasks({ workspace: 'proj', reservePct: 10, autoClaim: true });
    assert.equal(dist.assignedCount, 2);
    assert.equal(dist.unassignedCount, 0);

    const heavyAssigned = dist.assigned.find((a) => a.task.id === heavyTask.id);
    const lightAssigned = dist.assigned.find((a) => a.task.id === lightTask.id);

    // Heavy backend task must skip claude-low (8% <= 10% reserve) and go to antigravity-high
    assert.equal(heavyAssigned.agent.id, 'antigravity-high');
    // Light docs task must route to free local qwen-local
    assert.equal(lightAssigned.agent.id, 'qwen-local');

    // Auto-claim should have claimed src/auth/pkce.ts for antigravity-high
    const conflictCheck = hub.checkConflicts({
      agentId: 'claude-low',
      scope: 'src/auth/pkce.ts',
      workspace: 'proj',
    });
    assert.equal(conflictCheck.hasConflicts, true);
    assert.equal(conflictCheck.conflicts[0].conflictingClaim.agentId, 'antigravity-high');

    // Now suppose antigravity-high drops to 6% quota and claude-low resets back to 95%!
    const lowReport = hub.reportUsage({ agentId: 'antigravity-high', quotaRemainingPct: 6 });
    assert.equal(lowReport.lowQuota, true);
    assert.equal(lowReport.openAssignedTasks, 1);

    hub.reportUsage({ agentId: 'claude-low', quotaRemainingPct: 95 });

    // Rebalance automatically moves the unfinished heavy task off antigravity-high to claude-low!
    const reb = hub.rebalanceTasks({ workspace: 'proj', reservePct: 10, autoClaim: true });
    assert.equal(reb.requeuedCount, 1);
    assert.equal(reb.assignedCount, 1);
    assert.equal(reb.assigned[0].task.id, heavyTask.id);
    assert.equal(reb.assigned[0].agent.id, 'claude-low');
  } finally {
    hub.close();
  }
});

test('all lower-end / simple tasks route to free local Qwen laptop even across multiple consecutive tasks', () => {
  const hub = createHub({ dbPath: ':memory:' });
  try {
    hub.checkIn({ agentId: 'claude', provider: 'claude-code', role: 'general', workspace: 'home', quotaRemainingPct: 90, costTier: 'high' });
    hub.checkIn({ agentId: 'cursor', provider: 'cursor', role: 'general', workspace: 'home', quotaRemainingPct: 95, costTier: 'medium' });
    hub.checkIn({ agentId: 'qwen-laptop', name: 'Qwen Laptop (Free)', provider: 'lm-studio', role: 'general', workspace: 'home', quotaUnit: 'unlimited', costTier: 'free' });

    hub.createTask({ title: 'Summarize meeting notes', complexity: 'light', workspace: 'home' });
    hub.createTask({ title: 'Clean up CSV headers', complexity: 'light', workspace: 'home' });
    hub.createTask({ title: 'Draft quick email reply', complexity: 'light', workspace: 'home' });

    const dist = hub.distributeTasks({ workspace: 'home' });
    assert.equal(dist.assignedCount, 3);
    for (const item of dist.assigned) {
      assert.equal(item.agent.id, 'qwen-laptop');
    }

    // Complex tasks should still route to healthy paid AI rather than small free local AI
    hub.createTask({ title: 'Compare 3 vendor quotes and flag hidden fees', complexity: 'heavy', workspace: 'home' });
    const heavyDist = hub.distributeTasks({ workspace: 'home' });
    assert.equal(heavyDist.assignedCount, 1);
    assert.notEqual(heavyDist.assigned[0].agent.id, 'qwen-laptop');
  } finally {
    hub.close();
  }
});
