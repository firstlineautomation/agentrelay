import assert from 'node:assert/strict';
import test from 'node:test';
import { createHub } from '../src/hub.mjs';

test('multi-agent check-in, overlap prevention, handoff, and cross-agent peer review', () => {
  let fakeNow = Date.parse('2026-12-10T12:00:00.000Z');
  const hub = createHub({ dbPath: ':memory:', now: () => fakeNow });

  try {
    // 1. Agent A checks in and claims src/auth/**
    const aCheckIn = hub.checkIn({
      agentId: 'claude-backend',
      name: 'Claude Backend',
      provider: 'claude-code',
      role: 'backend',
      currentTask: 'Build auth refresh tokens',
      workspace: 'shop-app',
    });
    assert.equal(aCheckIn.agent.status, 'active');

    const claimA = hub.claimScope({
      agentId: 'claude-backend',
      scope: 'src/auth/**',
      reason: 'Auth rewrite',
      workspace: 'shop-app',
      ttlSeconds: 600,
    });
    assert.equal(claimA.ok, true);
    assert.equal(claimA.claims.length, 1);

    // 2. Agent B checks in and sees Agent A's active claim
    const bCheckIn = hub.checkIn({
      agentId: 'cursor-ui',
      name: 'Cursor UI',
      provider: 'cursor',
      role: 'frontend',
      currentTask: 'Build login page',
      workspace: 'shop-app',
    });
    assert.equal(bCheckIn.context.otherActiveAgents.length, 1);
    assert.equal(bCheckIn.context.activeClaims.length, 1);

    // 3. Agent B tries to claim an overlapping file -> blocked!
    const overlapAttempt = hub.claimScope({
      agentId: 'cursor-ui',
      scope: 'src/auth/token.ts',
      workspace: 'shop-app',
    });
    assert.equal(overlapAttempt.ok, false);
    assert.equal(overlapAttempt.conflict, true);
    assert.equal(overlapAttempt.conflicts[0].conflictingClaim.agentId, 'claude-backend');

    // 4. Agent A submits work (auto-releases claims)
    const { workItem, releasedClaims } = hub.submitWork({
      agentId: 'claude-backend',
      title: 'Implement refresh token rotation',
      summary: 'Added rotating refresh tokens and session revocation.',
      files: ['src/auth/token.ts', 'src/auth/routes.ts'],
      checksRun: 'npm test passed',
      openQuestions: 'Should mobile tokens have a longer TTL?',
      workspace: 'shop-app',
    });
    assert.equal(releasedClaims, 1);
    assert.equal(workItem.status, 'pending_review');

    // 5. Self-review is rejected
    assert.throws(
      () =>
        hub.submitReview({
          workItemId: workItem.id,
          reviewerAgentId: 'claude-backend',
          verdict: 'approved',
          notes: 'Looks great to me!',
        }),
      /Self-review blocked/
    );

    // 6. Agent B reviews and flags a missed requirement
    const review1 = hub.submitReview({
      workItemId: workItem.id,
      reviewerAgentId: 'cursor-ui',
      verdict: 'changes_requested',
      notes: 'Good structure, missing rate limiter.',
      missingItems: ['Add rate limiting to /api/auth/refresh'],
    });
    assert.equal(review1.workItem.status, 'changes_requested');

    const board = hub.getBoard({ workspace: 'shop-app' });
    assert.equal(board.stats.conflictsPrevented, 1);
    assert.equal(board.attention.openMissingItems.length, 1);
    assert.equal(board.attention.openMissingItems[0].item, 'Add rate limiting to /api/auth/refresh');

    // 7. After fix, Agent B approves
    const review2 = hub.submitReview({
      workItemId: workItem.id,
      reviewerAgentId: 'cursor-ui',
      verdict: 'approved',
      notes: 'Rate limiter verified, ready to ship.',
    });
    assert.equal(review2.workItem.status, 'approved');

    // 8. TTL expiry sweeps stale claims automatically
    hub.claimScope({
      agentId: 'cursor-ui',
      scope: 'src/ui/login.tsx',
      workspace: 'shop-app',
      ttlSeconds: 120,
    });
    fakeNow += 121 * 1000;
    const afterExpiry = hub.checkConflicts({
      agentId: 'claude-backend',
      scope: 'src/ui/login.tsx',
      workspace: 'shop-app',
    });
    assert.equal(afterExpiry.hasConflicts, false);
  } finally {
    hub.close();
  }
});
