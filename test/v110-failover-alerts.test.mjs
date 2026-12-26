import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  dispatchBudgetAlert,
  maskWebhookUrl,
  sendAlertWebhook,
  validateAlertWebhookUrl,
} from '../src/alerts.mjs';
import { DEFAULT_FAILOVER_SCENARIOS, verifyFailoverChain } from '../src/failover.mjs';
import { APP_VERSION, createHub } from '../src/hub.mjs';
import { MCP_TOOLS, handleMcpRequest } from '../src/mcp.mjs';
import { startServer } from '../src/server.mjs';
import { exportConfigSnapshot, verifyConfigSnapshot, computeSnapshotDigest } from '../src/snapshot.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const CLI = path.join(ROOT, 'bin', 'agentrelay.mjs');

const SECRET_PATH = '/services/T0SECRET/B0SECRET/xoxSecretPath';
const SECRET_QUERY = 'token=sup3r-s3cret-q';
const WEBHOOK_URL = `https://hooks.example.com${SECRET_PATH}?${SECRET_QUERY}`;

function tableCounts(hub) {
  const d = hub.checkDatabaseIntegrity();
  return JSON.stringify(d.counts ?? d.tables ?? d);
}

async function withServer(opts, fn) {
  const hub = createHub({ dbPath: ':memory:' });
  const srv = await startServer({ hub, host: '127.0.0.1', port: 0, alertDispatch: false, ...opts });
  try {
    return await fn(srv, hub);
  } finally {
    await srv.close();
    hub.close();
  }
}

function mcpCall(hub, name, args = {}, id = 1) {
  return handleMcpRequest(hub, { jsonrpc: '2.0', id, method: 'tools/call', params: { name, arguments: args } });
}

function mcpPayload(resp) {
  return JSON.parse(resp.result.content[0].text);
}

/* ------------------------------------------------------------------------- */
/* 1. Failover chain verifier                                                 */
/* ------------------------------------------------------------------------- */

test('v1.1.0 failover: default run passes every built-in scenario with a structured report', async () => {
  const report = await verifyFailoverChain();
  assert.equal(report.ok, true, JSON.stringify(report.scenarios.filter((s) => !s.passed), null, 2));
  assert.equal(report.total, DEFAULT_FAILOVER_SCENARIOS.length);
  assert.ok(report.total >= 6);
  assert.equal(report.passed, report.total);
  assert.equal(report.failed, 0);
  assert.equal(report.realNetworkCalls, 0);
  assert.equal(report.dbMutations, 0);
  assert.equal(report.sideEffects, 'none');
  const ids = report.scenarios.map((s) => s.id);
  for (const id of ['tier1-healthy', 'tier1-cold-start', 'tier1-down-tier2-zdr', 'tier2-budget-exceeded-auto-downgrade', 'tier2-down-tier3-cloud', 'interactive-coding-tier3']) {
    assert.ok(ids.includes(id), `scenario ${id} present`);
  }
  for (const s of report.scenarios) {
    assert.equal(typeof s.passed, 'boolean');
    assert.ok(Array.isArray(s.checks) && s.checks.length > 0);
    assert.ok(['local', 'overflow', 'cloud'].includes(s.expectedTier));
    assert.equal(s.actualTier, s.expectedTier);
  }
});

test('v1.1.0 failover: Tier 1 healthy stays local; cold-start HTTP 400 sends exactly ONE wake-up then retries once', async () => {
  const report = await verifyFailoverChain(['tier1-healthy', 'tier1-cold-start']);
  const [healthy, cold] = report.scenarios;
  assert.equal(healthy.actualTier, 'local');
  assert.equal(healthy.detail.failover, false);
  assert.deepEqual(healthy.trace.map((c) => c.status), [200]);

  assert.equal(cold.actualTier, 'local');
  assert.equal(cold.detail.coldStart.coldStartDetected, true);
  assert.equal(cold.detail.coldStart.wakeAttempts, 1);
  assert.equal(cold.detail.coldStart.recovered, true);
  assert.deepEqual(
    cold.trace.map((c) => `${c.endpoint}:${c.status}`),
    ['/v1/completions:400', '/v1/responses (wake-up):200', '/v1/completions:200']
  );
  assert.equal(cold.trace.filter((c) => c.target === 'tier2').length, 0, 'never touched Tier 2');
});

test('v1.1.0 failover: Tier 1 down fails over to Tier 2 with provider.data_collection = "deny" (ZDR)', async () => {
  const { scenarios: [s] } = await verifyFailoverChain(['tier1-down-tier2-zdr']);
  assert.equal(s.passed, true);
  assert.equal(s.actualTier, 'overflow');
  assert.equal(s.detail.failover, true);
  assert.equal(s.detail.zdrDeny, true);
  const t2 = s.trace.filter((c) => c.target === 'tier2');
  assert.equal(t2.length, 1);
  assert.equal(t2[0].dataCollection, 'deny');
});

test('v1.1.0 failover: monthly budget exceeded auto-downgrades to Tier 1; without auto-downgrade it goes to Tier 3', async () => {
  const report = await verifyFailoverChain(['tier2-budget-exceeded-auto-downgrade', 'tier2-budget-exceeded-no-downgrade']);
  const [down, noDown] = report.scenarios;
  assert.equal(down.actualTier, 'local');
  assert.equal(down.detail.downgradedToLocal, true);
  assert.equal(down.detail.budgetStatus, 'exceeded');
  assert.ok(down.detail.rulesTriggered.includes('auto-downgrade-local'));
  assert.equal(noDown.actualTier, 'cloud');
  assert.equal(noDown.detail.downgradedToLocal, false);
});

test('v1.1.0 failover: Tier 2 down hands off to Tier 3 cloud; interactive coding is always Tier 3', async () => {
  const report = await verifyFailoverChain(['tier2-down-tier3-cloud', 'interactive-coding-tier3']);
  const [handoff, coding] = report.scenarios;
  assert.equal(handoff.actualTier, 'cloud');
  assert.equal(handoff.detail.handoff, true);
  assert.deepEqual(handoff.trace.map((c) => `${c.target}:${c.status}`), ['tier1:null', 'tier2:503']);
  assert.equal(coding.actualTier, 'cloud');
  assert.equal(coding.actualTierNumber, 3);
  assert.equal(coding.detail.taskType, 'interactive_coding');
});

test('v1.1.0 failover: zero real network calls (global fetch is never used) and deterministic output', async () => {
  const realFetch = globalThis.fetch;
  let globalCalls = 0;
  globalThis.fetch = async () => {
    globalCalls++;
    throw new Error('real network is forbidden in this test');
  };
  try {
    const a = await verifyFailoverChain();
    const b = await verifyFailoverChain();
    assert.equal(globalCalls, 0);
    assert.equal(a.ok, true);
    assert.deepEqual(a, b, 'two runs produce identical reports');
    for (const s of a.scenarios) assert.equal(s.trace.filter((c) => c.target === 'unexpected').length, 0);
  } finally {
    globalThis.fetch = realFetch;
  }
});

test('v1.1.0 failover: zero DB mutation through hub, REST and MCP', async () => {
  await withServer({}, async (srv, hub) => {
    hub.seedDemo({ preset: 'coding' });
    const beforeVersion = hub.getStateVersion();
    const beforeCounts = tableCounts(hub);
    const beforeBoard = JSON.stringify(hub.getBoard({}).agents);

    const res = await fetch(`${srv.url}/api/failover/verify`);
    assert.equal(res.status, 200);
    const report = await res.json();
    assert.equal(report.ok, true);
    assert.equal(report.total, DEFAULT_FAILOVER_SCENARIOS.length);

    const mcp = await mcpCall(hub, 'verify_failover_chain');
    assert.equal(mcp.result.isError, false);
    assert.equal(mcpPayload(mcp).passed, DEFAULT_FAILOVER_SCENARIOS.length);

    assert.equal(hub.getStateVersion(), beforeVersion);
    assert.equal(tableCounts(hub), beforeCounts);
    assert.equal(JSON.stringify(hub.getBoard({}).agents), beforeBoard);
  });
});

test('v1.1.0 failover: custom scenarios report real failures; unknown ids are rejected', async () => {
  const report = await verifyFailoverChain([
    { id: 'wrong-on-purpose', mode: 'execution', tier1: 'healthy', tier2: 'healthy', expect: { tier: 'cloud' } },
    { id: 'local-500-to-overflow', mode: 'execution', tier1: 'error', tier2: 'healthy', expect: { tier: 'overflow', zdrDeny: true } },
  ]);
  assert.equal(report.ok, false);
  assert.equal(report.passed, 1);
  assert.equal(report.failed, 1);
  assert.equal(report.scenarios[0].passed, false);
  assert.equal(report.scenarios[0].actualTier, 'local');
  assert.equal(report.scenarios[1].passed, true);
  await assert.rejects(() => verifyFailoverChain(['nope']), /Unknown failover scenario/);
  await assert.rejects(() => verifyFailoverChain([{ expect: { tier: 'mars' } }]), /expect\.tier/);
});

/* ------------------------------------------------------------------------- */
/* 2. SSRF guard                                                              */
/* ------------------------------------------------------------------------- */

test('v1.1.0 SSRF guard: rejects metadata, file://, plain http to remote hosts, credentials, 0.0.0.0/8, fe80::/10', () => {
  const bad = [
    'http://169.254.169.254/latest/meta-data/',
    'https://169.254.169.254/latest/meta-data/',
    'https://169.254.10.20/hook',
    'https://2852039166/hook', // decimal form of 169.254.169.254
    'https://[::ffff:169.254.169.254]/hook',
    'https://metadata.google.internal/computeMetadata/v1/',
    'https://METADATA.GOOGLE.INTERNAL./x',
    'https://100.100.100.200/latest',
    'file:///etc/passwd',
    'http://evil.com/hook',
    'ftp://hooks.example.com/x',
    'javascript:alert(1)',
    'https://user:pass@hooks.example.com/x',
    'https://user@hooks.example.com/x',
    'https://0.0.0.0/hook',
    'https://0.1.2.3/hook',
    'https://[fe80::1]/hook',
    'https://[febf::abcd]/hook',
    'https://[::]/hook',
    'https://127.0.0.2/hook',
    'https://[::1]/hook',
    'http://hooks.example.com.localhost/x',
    'not a url',
    '',
  ];
  for (const url of bad) {
    const v = validateAlertWebhookUrl(url);
    assert.equal(v.ok, false, `should reject ${url}`);
    assert.match(v.error, /^Alert webhook URL rejected: /);
    if (url) {
      for (const fragment of ['evil.com', 'passwd', 'meta-data', 'user:pass', 'computeMetadata']) {
        assert.ok(!v.error.includes(fragment), `error for ${url} must not echo the URL: ${v.error}`);
      }
    }
  }
  assert.match(validateAlertWebhookUrl('https://169.254.169.254/').error, /metadata/);
  assert.match(validateAlertWebhookUrl('https://[fe80::1]/').error, /fe80::\/10/);
  assert.match(validateAlertWebhookUrl('https://u:p@hooks.example.com/').error, /credentials/);
  assert.match(validateAlertWebhookUrl('http://evil.com/').error, /https:\/\//);
});

test('v1.1.0 SSRF guard: accepts https endpoints and explicit http://127.0.0.1 / http://localhost for local testing', () => {
  for (const url of [
    WEBHOOK_URL,
    'https://hooks.slack.com/services/A/B/C',
    'https://n8n.lan.example:5678/webhook/abc',
    'https://10.0.0.5/hook',
    'http://127.0.0.1:8080/hook',
    'http://localhost:5678/webhook/test',
  ]) {
    const v = validateAlertWebhookUrl(url);
    assert.equal(v.ok, true, `should accept ${url}: ${v.error}`);
  }
  assert.equal(validateAlertWebhookUrl('https://hooks.example.com/x#frag').url, 'https://hooks.example.com/x');
});

/* ------------------------------------------------------------------------- */
/* 3. Redaction: GET, snapshots, health, logs, errors                         */
/* ------------------------------------------------------------------------- */

test('v1.1.0 redaction: GET /api/alerts/webhook masks path/query; health, board and activity never contain the URL', async () => {
  await withServer({}, async (srv, hub) => {
    const post = await fetch(`${srv.url}/api/alerts/webhook`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url: WEBHOOK_URL, enabled: true, events: ['exceeded'], cooldownMinutes: 15 }),
    });
    assert.equal(post.status, 200);
    const postText = await post.text();
    const get = await fetch(`${srv.url}/api/alerts/webhook`);
    assert.equal(get.status, 200);
    const getText = await get.text();
    const body = JSON.parse(getText);
    assert.equal(body.webhook.url, 'https://hooks.example.com/***');
    assert.equal(body.webhook.enabled, true);
    assert.equal(body.webhook.urlRedacted, true);
    assert.deepEqual(body.webhook.events, ['exceeded']);
    assert.equal(body.webhook.cooldownMinutes, 15);

    const health = await (await fetch(`${srv.url}/api/health`)).text();
    const board = await (await fetch(`${srv.url}/api/board`)).text();
    const activity = JSON.stringify(hub.getBoard({}));
    for (const text of [postText, getText, health, board, activity]) {
      assert.ok(!text.includes('T0SECRET'), 'secret path never exposed');
      assert.ok(!text.includes('sup3r-s3cret-q'), 'secret query never exposed');
    }
    assert.equal(maskWebhookUrl(WEBHOOK_URL), 'https://hooks.example.com/***');
    assert.equal(maskWebhookUrl('https://hooks.example.com'), 'https://hooks.example.com/');
  });
});

test('v1.1.0 redaction: snapshots carry only a urlConfigured flag; a snapshot that smuggles a webhook URL is rejected', () => {
  const hub = createHub({ dbPath: ':memory:' });
  try {
    const plain = exportConfigSnapshot(hub);
    assert.equal(plain.config.alertWebhook, undefined, 'no section when no webhook is configured');

    mcpCall(hub, 'configure_alert_webhook', { url: WEBHOOK_URL, enabled: true });
    const snap = exportConfigSnapshot(hub);
    const text = JSON.stringify(snap);
    assert.ok(!text.includes('hooks.example.com'));
    assert.ok(!text.includes('T0SECRET') && !text.includes('sup3r-s3cret-q'));
    assert.deepEqual(snap.config.alertWebhook, { enabled: true, events: ['warning', 'exceeded'], cooldownMinutes: 60, urlConfigured: true });
    const ok = verifyConfigSnapshot(snap, { hub });
    assert.equal(ok.ok, true, ok.errors.join('; '));

    const tampered = JSON.parse(text);
    tampered.config.alertWebhook.url = WEBHOOK_URL;
    tampered.integrity.digest = computeSnapshotDigest(tampered);
    const bad = verifyConfigSnapshot(tampered, { hub });
    assert.equal(bad.ok, false);
    assert.ok(bad.errors.some((e) => /alertWebhook\.url is not allowed/.test(e)), bad.errors.join('; '));
    assert.ok(!bad.errors.join(' ').includes('T0SECRET'));
  } finally {
    hub.close();
  }
});

test('v1.1.0 redaction: rejected URLs never appear in REST or MCP error messages', async () => {
  const evil = 'https://169.254.169.254/latest/meta-data/iam/security-credentials/admin?X-Token=leak';
  await withServer({}, async (srv, hub) => {
    const res = await fetch(`${srv.url}/api/alerts/webhook`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url: evil, enabled: true }),
    });
    assert.equal(res.status, 400);
    const text = await res.text();
    assert.match(text, /rejected/);
    assert.ok(!text.includes('security-credentials') && !text.includes('leak') && !text.includes('169.254.169.254'));

    const mcp = mcpCall(hub, 'configure_alert_webhook', { url: 'https://admin:hunter2@hooks.example.com/x' });
    assert.equal(mcp.result.isError, true);
    const mtext = mcp.result.content[0].text;
    assert.match(mtext, /credentials/);
    assert.ok(!mtext.includes('hunter2') && !mtext.includes('hooks.example.com'));
    assert.equal(hub.getAlertWebhookSettings().url, '', 'nothing stored');
  });
});

/* ------------------------------------------------------------------------- */
/* 4. CSRF / Host / Content-Type / auth on the new routes                     */
/* ------------------------------------------------------------------------- */

test('v1.1.0 CSRF: POST /api/alerts/webhook rejects cross-site, cross-origin, bad Host and non-JSON requests', async () => {
  await withServer({}, async (srv, hub) => {
    const body = JSON.stringify({ url: WEBHOOK_URL, enabled: true });
    const cases = [
      [{ 'Content-Type': 'application/json', 'Sec-Fetch-Site': 'cross-site' }, 403],
      [{ 'Content-Type': 'application/json', Origin: 'https://evil.example' }, 403],
      [{ 'Content-Type': 'text/plain' }, 415],
      [{ 'Content-Type': 'application/x-www-form-urlencoded' }, 415],
    ];
    for (const [headers, status] of cases) {
      const res = await fetch(`${srv.url}/api/alerts/webhook`, { method: 'POST', headers, body });
      assert.equal(res.status, status, JSON.stringify(headers));
      await res.text();
    }
    // DNS-rebinding style Host header (raw request: fetch cannot override Host)
    const status = await new Promise((resolve, reject) => {
      const req = http.request(
        { host: '127.0.0.1', port: srv.port, path: '/api/alerts/webhook', method: 'POST', headers: { Host: 'evil.example', 'Content-Type': 'application/json' } },
        (r) => {
          r.resume();
          resolve(r.statusCode);
        }
      );
      req.on('error', reject);
      req.end(body);
    });
    assert.equal(status, 403);
    assert.equal(hub.getAlertWebhookSettings().url, '', 'no rejected request stored anything');

    const okRes = await fetch(`${srv.url}/api/alerts/webhook`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: srv.url, 'Sec-Fetch-Site': 'same-origin' },
      body,
    });
    assert.equal(okRes.status, 200);
    await okRes.text();
  });
});

test('v1.1.0 auth: /api/failover/verify and /api/alerts/webhook require auth when a password is set', async () => {
  await withServer({ password: 'pw-110' }, async (srv) => {
    for (const [method, route] of [['GET', '/api/failover/verify'], ['GET', '/api/alerts/webhook'], ['POST', '/api/alerts/webhook']]) {
      const res = await fetch(`${srv.url}${route}`, {
        method,
        headers: { 'Content-Type': 'application/json' },
        ...(method === 'POST' ? { body: JSON.stringify({ url: WEBHOOK_URL }) } : {}),
      });
      assert.equal(res.status, 401, `${method} ${route}`);
      await res.text();
    }
    const auth = { Authorization: 'Bearer pw-110' };
    const v = await fetch(`${srv.url}/api/failover/verify`, { headers: auth });
    assert.equal(v.status, 200);
    assert.equal((await v.json()).ok, true);
    const g = await fetch(`${srv.url}/api/alerts/webhook`, { headers: auth });
    assert.equal(g.status, 200);
    assert.equal((await g.json()).webhook.configured, false);
  });
});

/* ------------------------------------------------------------------------- */
/* 5. Dispatcher                                                              */
/* ------------------------------------------------------------------------- */

function startHookServer(handler) {
  return new Promise((resolve) => {
    const received = [];
    const server = http.createServer((req, res) => {
      let data = '';
      req.on('data', (c) => (data += c));
      req.on('end', () => {
        received.push({ method: req.method, url: req.url, headers: req.headers, body: data });
        handler(req, res);
      });
    });
    server.listen(0, '127.0.0.1', () => resolve({ server, received, port: server.address().port }));
  });
}

function exceedBudget(hub) {
  hub.setBudget({ monthlyCapUsd: 0.5, dailyCapUsd: 0 });
  hub.logSavings({ tier: 'overflow', provider: 'openrouter', inputTokensEst: 1000, outputTokensEst: 100, actualCostUsd: 1 });
}

test('v1.1.0 dispatcher: budget exceeded posts a secret-free payload to the webhook (via POST /api/ledger) and honours the cooldown', async () => {
  const hook = await startHookServer((req, res) => res.writeHead(204).end());
  try {
    const hookUrl = `http://127.0.0.1:${hook.port}/hook/secret-path-123?k=zzz`;
    await withServer({ alertDispatch: true }, async (srv, hub) => {
      mcpCall(hub, 'configure_alert_webhook', { url: hookUrl, enabled: true, events: ['exceeded'], cooldownMinutes: 30 });
      hub.setBudget({ monthlyCapUsd: 0.5, dailyCapUsd: 0 });
      const res = await fetch(`${srv.url}/api/ledger`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ tier: 'overflow', provider: 'openrouter', inputTokensEst: 1000, outputTokensEst: 100, actualCostUsd: 1 }),
      });
      assert.equal(res.status, 201);
      await res.text();
      for (let i = 0; i < 50 && hook.received.length === 0; i++) await new Promise((r) => setTimeout(r, 20));
      assert.equal(hook.received.length, 1);
      const payload = JSON.parse(hook.received[0].body);
      assert.equal(payload.event, 'exceeded');
      assert.equal(payload.type, 'budget_alert');
      assert.equal(payload.appVersion, APP_VERSION);
      assert.ok(!hook.received[0].body.includes('secret-path-123') && !hook.received[0].body.includes('zzz'));

      // A second trigger inside the cooldown window is skipped
      const again = await dispatchBudgetAlert(hub, { appVersion: APP_VERSION });
      assert.equal(again.skipped, 'cooldown');
      assert.equal(hook.received.length, 1);

      const status = await (await fetch(`${srv.url}/api/alerts/webhook`)).json();
      assert.equal(status.lastResult.ok, true);
      assert.equal(status.lastResult.status, 204);
      assert.ok(status.cooldownRemainingSeconds.exceeded > 0);
      assert.equal(status.webhook.url, `http://127.0.0.1:${hook.port}/***`);
    });
  } finally {
    hook.server.close();
  }
});

test('v1.1.0 dispatcher: redirects are refused, HTTP errors and timeouts never leak the URL, DNS to metadata is blocked', async () => {
  const hook = await startHookServer((req, res) => res.writeHead(302, { Location: 'http://169.254.169.254/latest/meta-data/' }).end());
  try {
    const config = { enabled: true, url: `http://127.0.0.1:${hook.port}/redir/tok-abc`, events: ['warning', 'exceeded'], cooldownMinutes: 0 };
    const r1 = await sendAlertWebhook({ config, event: 'exceeded', budget: { status: 'exceeded' } });
    assert.equal(r1.ok, false);
    assert.match(r1.error, /redirect blocked/);
    assert.ok(!JSON.stringify(r1).includes('tok-abc') && !JSON.stringify(r1).includes('169.254'));

    let seenInit;
    const r2 = await sendAlertWebhook({
      config: { ...config, url: 'https://hooks.example.com/p/tok-xyz' },
      event: 'warning',
      lookupImpl: async () => [{ address: '93.184.216.34', family: 4 }],
      fetchImpl: async (_url, init) => {
        seenInit = init;
        return new Response('nope', { status: 500 });
      },
    });
    assert.equal(r2.error, 'webhook returned HTTP 500');
    assert.equal(seenInit.redirect, 'error');
    assert.ok(seenInit.signal instanceof AbortSignal);
    assert.ok(!JSON.stringify(r2).includes('tok-xyz'));

    const r3 = await sendAlertWebhook({
      config: { ...config, url: 'https://hooks.example.com/p/tok-xyz' },
      event: 'warning',
      lookupImpl: async () => [{ address: '93.184.216.34', family: 4 }],
      fetchImpl: async () => {
        throw Object.assign(new Error('connect to https://hooks.example.com/p/tok-xyz failed'), { name: 'TimeoutError' });
      },
    });
    assert.match(r3.error, /timed out after 5s/);
    assert.ok(!JSON.stringify(r3).includes('tok-xyz'));

    let fetched = false;
    const r4 = await sendAlertWebhook({
      config: { ...config, url: 'https://rebind.example.com/p' },
      event: 'warning',
      lookupImpl: async () => [{ address: '169.254.169.254', family: 4 }],
      fetchImpl: async () => {
        fetched = true;
        return new Response('', { status: 200 });
      },
    });
    assert.equal(fetched, false, 'never connects to a host that resolves to metadata');
    assert.match(r4.error, /blocked address/);
  } finally {
    hook.server.close();
  }
});

test('v1.1.0 dispatcher: disabled / unsubscribed / budget-ok states never send', async () => {
  const hub = createHub({ dbPath: ':memory:' });
  let calls = 0;
  const fetchImpl = async () => {
    calls++;
    return new Response('', { status: 200 });
  };
  try {
    assert.equal((await dispatchBudgetAlert(hub, { fetchImpl })).skipped, 'not-configured');
    mcpCall(hub, 'configure_alert_webhook', { url: 'http://127.0.0.1:9/hook', enabled: false });
    assert.equal((await dispatchBudgetAlert(hub, { fetchImpl })).skipped, 'disabled');
    mcpCall(hub, 'configure_alert_webhook', { enabled: true, events: ['warning'] });
    assert.equal((await dispatchBudgetAlert(hub, { fetchImpl })).skipped, 'budget-ok');
    exceedBudget(hub);
    assert.equal((await dispatchBudgetAlert(hub, { fetchImpl })).skipped, 'event-not-subscribed');
    assert.equal(calls, 0);
  } finally {
    hub.close();
  }
});

/* ------------------------------------------------------------------------- */
/* 6. MCP tools & CLI                                                         */
/* ------------------------------------------------------------------------- */

test('v1.1.0 MCP: verify_failover_chain, configure_alert_webhook and get_alert_status are listed and strictly validated', async () => {
  const hub = createHub({ dbPath: ':memory:' });
  try {
    const names = MCP_TOOLS.map((t) => t.name);
    for (const n of ['verify_failover_chain', 'configure_alert_webhook', 'get_alert_status']) assert.ok(names.includes(n), n);

    const subset = await mcpCall(hub, 'verify_failover_chain', { scenarios: ['interactive-coding-tier3'] });
    const rep = mcpPayload(subset);
    assert.equal(rep.total, 1);
    assert.equal(rep.scenarios[0].actualTier, 'cloud');

    const bad = mcpCall(hub, 'verify_failover_chain', { scenarios: ['nope'] });
    assert.equal(bad.result.isError, true);
    const unknownArg = mcpCall(hub, 'get_alert_status', { url: 'x' });
    assert.equal(unknownArg.result.isError, true);

    const inspect = mcpPayload(mcpCall(hub, 'configure_alert_webhook'));
    assert.equal(inspect.action, 'inspect');
    assert.equal(inspect.webhook.configured, false);

    const set = mcpCall(hub, 'configure_alert_webhook', { url: WEBHOOK_URL, enabled: true, cooldownMinutes: 5 });
    assert.equal(set.result.isError, false);
    const setText = set.result.content[0].text;
    assert.ok(!setText.includes('T0SECRET') && !setText.includes('sup3r-s3cret-q'));
    assert.equal(JSON.parse(setText).webhook.url, 'https://hooks.example.com/***');

    const st = mcpCall(hub, 'get_alert_status');
    const status = mcpPayload(st);
    assert.equal(status.webhook.enabled, true);
    assert.equal(status.budgetStatus, 'ok');
    assert.equal(status.wouldDispatch, false);
    assert.ok(!st.result.content[0].text.includes('T0SECRET'));

    const cleared = mcpPayload(mcpCall(hub, 'configure_alert_webhook', { url: null }));
    assert.equal(cleared.webhook.configured, false);
    assert.equal(cleared.webhook.enabled, false);
  } finally {
    hub.close();
  }
});

test('v1.1.0 CLI: `agentrelay verify-failover --json` passes offline and never creates a database', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'ar110-'));
  const dbFile = path.join(tmp, 'never-created.db');
  try {
    const json = spawnSync(process.execPath, [CLI, 'verify-failover', '--json', '--db', dbFile], { encoding: 'utf8', env: { ...process.env, AGENTRELAY_DB: dbFile } });
    assert.equal(json.status, 0, json.stderr);
    const report = JSON.parse(json.stdout);
    assert.equal(report.ok, true);
    assert.equal(report.passed, report.total);
    assert.equal(fs.existsSync(dbFile), false, 'no database file was opened or created');

    const text = spawnSync(process.execPath, [CLI, 'verify-failover'], { encoding: 'utf8', env: { ...process.env, AGENTRELAY_DB: dbFile } });
    assert.equal(text.status, 0, text.stderr);
    assert.match(text.stdout, /PASS {2}Tier 1 cold-start HTTP 400 wake-up/);
    assert.match(text.stdout, /Result: \d+\/\d+ scenarios passed/);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

/* ------------------------------------------------------------------------- */
/* 7. Preserved hardening + version bump                                      */
/* ------------------------------------------------------------------------- */

test('v1.1.0 hardening preserved: strict per-request CSP nonce and zero inline handlers', async () => {
  const html = fs.readFileSync(path.join(ROOT, 'src', 'ui', 'index.html'), 'utf8');
  assert.equal((html.match(/\son[a-z]+\s*=/gi) || []).length, 0, 'zero inline on*= handlers');
  assert.doesNotMatch(html, /\bnonce\s*=/i);
  await withServer({}, async (srv) => {
    const a = await fetch(`${srv.url}/`);
    const b = await fetch(`${srv.url}/`);
    const csp = a.headers.get('content-security-policy');
    const nonceA = csp.match(/'nonce-([^']+)'/)[1];
    const nonceB = b.headers.get('content-security-policy').match(/'nonce-([^']+)'/)[1];
    assert.notEqual(nonceA, nonceB);
    assert.ok(!/script-src[^;]*'unsafe-inline'/.test(csp));
    const body = await a.text();
    await b.text();
    for (const tag of body.match(/<script\b[^>]*>/gi)) assert.ok(tag.includes(`nonce="${nonceA}"`), tag);
    // JSON API routes keep the locked-down API CSP
    const api = await fetch(`${srv.url}/api/failover/verify`);
    assert.equal(api.headers.get('content-security-policy'), "default-src 'none'; frame-ancestors 'none'");
    await api.text();
  });
});

test('v1.1.0 version bump: package.json, APP_VERSION, MCP, README, CHANGELOG; zero runtime dependencies', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  const [major, minor] = pkg.version.split('.').map(Number);
  assert.ok(major > 1 || (major === 1 && minor >= 1), `version ${pkg.version} is at least 1.1.0`);
  assert.equal(APP_VERSION, pkg.version);
  assert.deepEqual(pkg.dependencies ?? {}, {});
  assert.deepEqual(pkg.devDependencies ?? {}, {});
  const hub = createHub({ dbPath: ':memory:' });
  try {
    const init = handleMcpRequest(hub, { jsonrpc: '2.0', id: 1, method: 'initialize', params: {} });
    assert.equal(init.result.serverInfo.version, pkg.version);
  } finally {
    hub.close();
  }
  const readme = fs.readFileSync(path.join(ROOT, 'README.md'), 'utf8');
  assert.match(readme, /## What's new in v1\.1\.0/);
  assert.match(readme, /## What's new in v1\.0\.2/);
  const changelog = fs.readFileSync(path.join(ROOT, 'CHANGELOG.md'), 'utf8');
  assert.match(changelog, /## \[1\.1\.0\]/);
  assert.ok(changelog.indexOf('[1.1.0]') < changelog.indexOf('[1.0.2]'));
  for (const file of ['failover.mjs', 'alerts.mjs']) {
    const src = fs.readFileSync(path.join(ROOT, 'src', file), 'utf8');
    for (const m of src.matchAll(/^import .* from '([^']+)';$/gm)) {
      assert.ok(m[1].startsWith('node:') || m[1].startsWith('./'), `${file} imports only built-ins / local modules: ${m[1]}`);
    }
  }
});
