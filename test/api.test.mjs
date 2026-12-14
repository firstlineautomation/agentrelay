import assert from 'node:assert/strict';
import test from 'node:test';
import { createHub } from '../src/hub.mjs';
import { startServer } from '../src/server.mjs';

test('REST API and Web Dashboard end-to-end flow', async () => {
  const hub = createHub({ dbPath: ':memory:' });
  const srv = await startServer({ hub, host: '127.0.0.1', port: 0 });

  try {
    // Dashboard HTML loads
    const htmlRes = await fetch(`${srv.url}/`);
    assert.equal(htmlRes.status, 200);
    const html = await htmlRes.text();
    assert.match(html, /AgentRelay/);

    // At-a-glance screen loads
    const glanceRes = await fetch(`${srv.url}/simple`);
    assert.equal(glanceRes.status, 200);
    assert.match(glanceRes.headers.get('content-type') || '', /text\/html/);
    assert.match(await glanceRes.text(), /Your AI helpers/);

    // Health check
    const healthRes = await fetch(`${srv.url}/api/health`);
    assert.equal(healthRes.status, 200);
    const health = await healthRes.json();
    assert.equal(health.ok, true);

    // Check in two agents
    const c1 = await fetch(`${srv.url}/api/agents/checkin`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ agentId: 'agent-1', provider: 'claude-code', workspace: 'demo' }),
    });
    assert.equal(c1.status, 200);

    // Claim scope
    const claimOk = await fetch(`${srv.url}/api/claims`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ agentId: 'agent-1', scope: 'src/api/*', workspace: 'demo' }),
    });
    assert.equal(claimOk.status, 201);
    const claimBody = await claimOk.json();
    const claimId = claimBody.claims[0].id;

    // Conflicting claim returns 409
    const claimConflict = await fetch(`${srv.url}/api/claims`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ agentId: 'agent-2', scope: 'src/api/users.ts', workspace: 'demo' }),
    });
    assert.equal(claimConflict.status, 409);

    // Release claim
    const releaseRes = await fetch(`${srv.url}/api/claims/${claimId}`, { method: 'DELETE' });
    assert.equal(releaseRes.status, 200);

    // Submit work
    const workRes = await fetch(`${srv.url}/api/work`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        agentId: 'agent-1',
        title: 'Users endpoint',
        summary: 'Implemented GET /users with pagination',
        files: ['src/api/users.ts'],
        workspace: 'demo',
      }),
    });
    assert.equal(workRes.status, 201);
    const { workItem } = await workRes.json();

    // Self-review returns 409
    const selfRev = await fetch(`${srv.url}/api/work/${workItem.id}/reviews`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        reviewerAgentId: 'agent-1',
        verdict: 'approved',
        notes: 'Self-approving',
      }),
    });
    assert.equal(selfRev.status, 409);

    // Peer review by agent-2 succeeds
    const peerRev = await fetch(`${srv.url}/api/work/${workItem.id}/reviews`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        reviewerAgentId: 'agent-2',
        verdict: 'approved',
        notes: 'Verified pagination bounds and tests.',
      }),
    });
    assert.equal(peerRev.status, 201);

    // Demo endpoint populates board including queued tasks & quotas
    const demoRes = await fetch(`${srv.url}/api/demo`, { method: 'POST' });
    assert.equal(demoRes.status, 200);
    const demoData = await demoRes.json();
    assert.ok(demoData.board.agents.length >= 4);
    assert.ok(demoData.board.tasks.length >= 3);

    // Update usage via REST
    const usageRes = await fetch(`${srv.url}/api/agents/cursor-frontend/usage`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ quotaRemainingPct: 72 }),
    });
    assert.equal(usageRes.status, 200);
    const usageBody = await usageRes.json();
    assert.equal(usageBody.agent.quotaRemainingPct, 72);

    // Distribute queued demo tasks by quota via REST (2 queued now; 1 waits on auth handoff peer-review approval)
    const distRes = await fetch(`${srv.url}/api/tasks/distribute`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ workspace: 'acme-webapp' }),
    });
    assert.equal(distRes.status, 200);
    const distBody = await distRes.json();
    assert.equal(distBody.assignedCount, 2);

    // Trigger instant 429 rate-limit rebalance via REST
    const rlRes = await fetch(`${srv.url}/api/agents/cursor-frontend/rate-limit`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ retryAfterSeconds: 1800, reason: '429 test' }),
    });
    assert.equal(rlRes.status, 200);
    const rlBody = await rlRes.json();
    assert.equal(rlBody.agent.quotaRemainingPct, 0);
    assert.equal(rlBody.agent.status, 'blocked');

    // Post and acknowledge inbox message via REST
    const msgRes = await fetch(`${srv.url}/api/messages`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        fromAgentId: 'antigravity-qa',
        to: 'claude-backend',
        subject: 'Check rate limit',
        body: 'Ping @claude-backend about 10 req/min limit',
        workspace: 'acme-webapp',
      }),
    });
    assert.equal(msgRes.status, 201);
    const inboxRes = await fetch(`${srv.url}/api/messages?workspace=acme-webapp&forAgentId=claude-backend&unreadOnly=true`);
    assert.equal(inboxRes.status, 200);
    const inboxBody = await inboxRes.json();
    assert.ok(inboxBody.messages.length >= 1);

    const ackRes = await fetch(`${srv.url}/api/messages/ack`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ agentId: 'claude-backend', workspace: 'acme-webapp' }),
    });
    assert.equal(ackRes.status, 200);

    // Export review.md via REST
    const demoWorkId = demoData.board.workItems[0].id;
    const mdRes = await fetch(`${srv.url}/api/work/${demoWorkId}/review.md`);
    assert.equal(mdRes.status, 200);
    const mdText = await mdRes.text();
    assert.match(mdText, /# Review Report:/);
  } finally {
    await srv.close();
    hub.close();
  }
});

test('REST API optional password protection (cookie + bearer auth)', async () => {
  const hub = createHub({ dbPath: ':memory:' });
  const srv = await startServer({ hub, host: '127.0.0.1', port: 0, password: 'relay-secret-password' });

  try {
    // Health endpoint stays public and advertises authRequired
    const healthBefore = await fetch(`${srv.url}/api/health`);
    assert.equal(healthBefore.status, 200);
    const healthJson = await healthBefore.json();
    assert.equal(healthJson.ok, true);
    assert.equal(healthJson.authRequired, true);
    assert.equal(healthJson.authenticated, false);

    // Unauthenticated API requests are rejected with 401
    const unauthBoard = await fetch(`${srv.url}/api/board`);
    assert.equal(unauthBoard.status, 401);

    // Bearer header works for CLI/scripts
    const bearerBoard = await fetch(`${srv.url}/api/board`, {
      headers: { Authorization: 'Bearer relay-secret-password' },
    });
    assert.equal(bearerBoard.status, 200);

    // Wrong password rejected
    const badLogin = await fetch(`${srv.url}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password: 'wrong-password' }),
    });
    assert.equal(badLogin.status, 401);

    // Correct password sets HttpOnly session cookie
    const goodLogin = await fetch(`${srv.url}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password: 'relay-secret-password' }),
    });
    assert.equal(goodLogin.status, 200);
    const setCookie = goodLogin.headers.get('set-cookie') || '';
    assert.match(setCookie, /agentrelay_session=/);
    assert.match(setCookie, /HttpOnly/i);
    assert.match(setCookie, /SameSite=Strict/i);
    const cookieHeader = setCookie.split(';')[0];

    // Cookie unlocks /api/board and marks /api/health authenticated
    const authedBoard = await fetch(`${srv.url}/api/board`, {
      headers: { Cookie: cookieHeader },
    });
    assert.equal(authedBoard.status, 200);

    const healthAfter = await fetch(`${srv.url}/api/health`, {
      headers: { Cookie: cookieHeader },
    });
    const healthAfterJson = await healthAfter.json();
    assert.equal(healthAfterJson.authenticated, true);

    // Logout clears session cookie
    const logoutRes = await fetch(`${srv.url}/api/auth/logout`, {
      method: 'POST',
      headers: { Cookie: cookieHeader },
    });
    assert.equal(logoutRes.status, 200);
    const clearCookie = logoutRes.headers.get('set-cookie') || '';
    assert.match(clearCookie, /Max-Age=0/i);
  } finally {
    await srv.close();
    hub.close();
  }
});
