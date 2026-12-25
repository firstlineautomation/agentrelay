import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import readline from 'node:readline';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { APP_VERSION, createHub } from '../src/hub.mjs';
import { MCP_TOOLS, handleMcpRequest, validateToolArguments } from '../src/mcp.mjs';
import { DEFAULT_COLD_START_POLICY } from '../src/providers.mjs';
import { startServer } from '../src/server.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const CLI_PATH = path.join(ROOT, 'bin', 'agentrelay.mjs');
const NEW_TOOLS = ['get_savings_report', 'configure_zdr', 'configure_cold_start'];

function makeTmpDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v070-'));
}

function seedLedger(hub) {
  hub.checkIn({ agentId: 'or-qwen', provider: 'openrouter', costTier: 'low', tier: 'overflow', inputCostPerM: 0.024, outputCostPerM: 0.144 });
  hub.logSavings({ tier: 'local', provider: 'lm-studio', inputTokensEst: 20000, outputTokensEst: 1000, taskType: 'routine' });
  hub.logSavings({ agentId: 'or-qwen', inputTokensEst: 100000, outputTokensEst: 2000, taskType: 'long_context' });
  hub.logSavings({ tier: 'cloud', provider: 'claude-code', inputTokensEst: 10000, outputTokensEst: 500, taskType: 'interactive_coding' });
}

/** In-process MCP caller returning { isError, text, payload }. */
function mcpCaller(hub) {
  let nextId = 1;
  return (name, args = {}) => {
    const res = handleMcpRequest(hub, { jsonrpc: '2.0', id: nextId++, method: 'tools/call', params: { name, arguments: args } });
    assert.ok(res.result, `tools/call ${name} returned a result (got ${JSON.stringify(res.error)})`);
    const text = res.result.content[0].text;
    let payload = null;
    try {
      payload = JSON.parse(text);
    } catch {
      payload = null;
    }
    return { isError: res.result.isError, text, payload };
  };
}

/** Real stdio JSON-RPC client for `agentrelay mcp --db <path>`. */
function startMcpChild(dbPath) {
  const child = spawn(process.execPath, [CLI_PATH, 'mcp', '--db', dbPath], {
    stdio: ['pipe', 'pipe', 'pipe'],
    env: { ...process.env, AGENTRELAY_NO_OPEN: '1' },
  });
  const pending = new Map();
  const stray = [];
  let stderr = '';
  child.stderr.on('data', (d) => {
    stderr += d;
  });
  const rl = readline.createInterface({ input: child.stdout, crlfDelay: Infinity });
  rl.on('line', (line) => {
    let msg;
    try {
      msg = JSON.parse(line);
    } catch {
      return; // ignore any non-JSON banner output
    }
    const waiter = pending.get(msg.id);
    if (!waiter) {
      stray.push(msg);
      return;
    }
    pending.delete(msg.id);
    clearTimeout(waiter.timer);
    waiter.resolve(msg);
  });
  child.on('exit', () => {
    for (const [, waiter] of pending) {
      clearTimeout(waiter.timer);
      waiter.reject(new Error(`MCP server exited early. stderr: ${stderr}`));
    }
    pending.clear();
  });

  let nextId = 1;
  const send = (msg) => child.stdin.write(`${JSON.stringify(msg)}\n`);
  const request = (method, params = {}) =>
    new Promise((resolve, reject) => {
      const id = nextId++;
      const timer = setTimeout(() => {
        pending.delete(id);
        reject(new Error(`MCP ${method} timed out. stderr: ${stderr}`));
      }, 15000);
      pending.set(id, { resolve, reject, timer });
      send({ jsonrpc: '2.0', id, method, params });
    });
  const callTool = async (name, args = {}) => {
    const res = await request('tools/call', { name, arguments: args });
    assert.ok(res.result, `stdio tools/call ${name} returned a result (got ${JSON.stringify(res.error)})`);
    const text = res.result.content[0].text;
    let payload = null;
    try {
      payload = JSON.parse(text);
    } catch {
      payload = null;
    }
    return { isError: res.result.isError, text, payload };
  };
  const close = () =>
    new Promise((resolve) => {
      if (child.exitCode !== null || child.signalCode !== null) {
        resolve();
        return;
      }
      child.once('exit', () => resolve());
      child.stdin.end();
      setTimeout(() => child.kill(), 500).unref();
    });
  return { child, send, request, callTool, close, stray };
}

/* ------------------------------------------------------------------------- */
/* 1. tools/list registration + schemas                                       */
/* ------------------------------------------------------------------------- */

test('v0.7.0 MCP: tools/list registers get_savings_report, configure_zdr, configure_cold_start with strict schemas', () => {
  const hub = createHub({ dbPath: ':memory:' });
  try {
    const list = handleMcpRequest(hub, { jsonrpc: '2.0', id: 1, method: 'tools/list' });
    const names = list.result.tools.map((t) => t.name);
    for (const name of NEW_TOOLS) assert.ok(names.includes(name), `${name} is listed`);
    for (const legacy of ['agent_check_in', 'relay_log_savings', 'relay_savings_summary', 'get_coordination_board', 'submit_review']) {
      assert.ok(names.includes(legacy), `existing tool ${legacy} preserved`);
    }
    assert.equal(new Set(names).size, names.length, 'no duplicate tool names');

    const byName = Object.fromEntries(list.result.tools.map((t) => [t.name, t]));
    for (const name of NEW_TOOLS) {
      const tool = byName[name];
      assert.equal(tool.inputSchema.type, 'object');
      assert.equal(tool.inputSchema.additionalProperties, false, `${name} rejects unknown arguments`);
      assert.ok(tool.description.length > 40, `${name} has a useful description`);
    }
    assert.deepEqual(byName.get_savings_report.inputSchema.properties.format.enum, ['json', 'markdown']);
    assert.deepEqual(byName.configure_zdr.inputSchema.properties.zdrTiers.items.enum, ['local', 'overflow', 'cloud']);
    assert.equal(byName.configure_cold_start.inputSchema.properties.wakeTimeoutMs.type, 'integer');

    // Unknown tools still return a JSON-RPC method error
    const unknown = handleMcpRequest(hub, { jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'nope', arguments: {} } });
    assert.equal(unknown.error.code, -32601);
  } finally {
    hub.close();
  }
});

/* ------------------------------------------------------------------------- */
/* 2. All three tools end-to-end over real stdio JSON-RPC                     */
/* ------------------------------------------------------------------------- */

test('v0.7.0 MCP stdio: savings report (json + markdown), ZDR and cold-start round-trips persist to the shared database', async () => {
  const dir = makeTmpDir();
  const dbPath = path.join(dir, 'relay.db');
  const seed = createHub({ dbPath });
  try {
    seedLedger(seed);
  } finally {
    seed.close();
  }

  const mcp = startMcpChild(dbPath);
  try {
    const init = await mcp.request('initialize', { protocolVersion: '2024-11-05' });
    assert.equal(init.result.serverInfo.name, 'agentrelay');
    assert.equal(init.result.serverInfo.version, APP_VERSION);
    mcp.send({ jsonrpc: '2.0', method: 'notifications/initialized' }); // notification: no reply expected

    const list = await mcp.request('tools/list');
    const names = list.result.tools.map((t) => t.name);
    for (const name of NEW_TOOLS) assert.ok(names.includes(name));

    // --- get_savings_report -------------------------------------------------
    const json = await mcp.callTool('get_savings_report', { format: 'json', days: 30 });
    assert.equal(json.isError, false);
    assert.equal(json.payload.format, 'agentrelay-tier-report');
    assert.deepEqual(json.payload.tiers.map((t) => t.key), ['local_free', 'low_cost_overflow', 'primary_cloud']);
    assert.equal(json.payload.totals.requests, 3);
    assert.equal(json.payload.totals.savingsPct, 90.92);
    assert.equal(json.payload.byKey.local_free.savingsPct, 100);
    assert.equal(json.payload.byKey.low_cost_overflow.savingsPct, 99.19);
    assert.equal(json.payload.byKey.primary_cloud.netSavingsUsd, 0);

    const dflt = await mcp.callTool('get_savings_report');
    assert.equal(dflt.payload.days, 30, 'defaults to JSON, 30 days');

    const md = await mcp.callTool('get_savings_report', { format: 'markdown' });
    assert.equal(md.isError, false);
    assert.equal(md.payload, null, 'markdown is returned as plain text, not JSON');
    assert.match(md.text, /^# AgentRelay Per-Tier Cost & Savings Report/);
    assert.ok(md.text.includes('| `low_cost_overflow` (Tier 2 · Low-cost overflow) | 1 |'));
    assert.match(md.text, /\| \*\*Total\*\* \| 3 \|/);

    const empty = await mcp.callTool('get_savings_report', { workspace: 'nothing-here' });
    assert.equal(empty.payload.totals.requests, 0);

    // --- configure_zdr ------------------------------------------------------
    const zdr0 = await mcp.callTool('configure_zdr');
    assert.equal(zdr0.isError, false);
    assert.equal(zdr0.payload.action, 'inspect');
    assert.equal(zdr0.payload.privacy.denyDataCollection, true, 'ZDR on by default');
    assert.deepEqual(zdr0.payload.privacy.zdrTiers, ['overflow']);
    assert.equal(zdr0.payload.guard.field, 'provider.data_collection');
    assert.equal(zdr0.payload.guard.value, 'deny');

    const off = await mcp.callTool('configure_zdr', { denyDataCollection: false });
    assert.equal(off.payload.action, 'updated');
    assert.deepEqual(off.payload.changes, ['global.denyDataCollection']);
    assert.equal(off.payload.privacy.denyDataCollection, false);
    assert.equal(off.payload.guard.value, 'allow');

    const agentOn = await mcp.callTool('configure_zdr', { agentId: 'or-qwen', denyDataCollection: true });
    assert.equal(agentOn.payload.privacy.denyDataCollection, false, 'per-AI change leaves the global policy alone');
    assert.equal(agentOn.payload.privacy.agentOverrides['or-qwen'], true);
    assert.equal(agentOn.payload.agent.agentId, 'or-qwen');
    assert.equal(agentOn.payload.agent.deny, true);
    assert.equal(agentOn.payload.agent.source, 'agent');

    const agentInspect = await mcp.callTool('configure_zdr', { agentId: 'or-qwen' });
    assert.equal(agentInspect.payload.action, 'inspect');
    assert.equal(agentInspect.payload.agent.deny, true);

    const cleared = await mcp.callTool('configure_zdr', { agentId: 'or-qwen', clearAgentOverride: true });
    assert.deepEqual(cleared.payload.privacy.agentOverrides, {});
    assert.equal(cleared.payload.agent.source, 'policy');
    assert.equal(cleared.payload.agent.deny, false, 'falls back to the (off) global policy');

    const back = await mcp.callTool('configure_zdr', { denyDataCollection: true, zdrTiers: ['overflow', 'cloud'] });
    assert.equal(back.payload.privacy.denyDataCollection, true);
    assert.deepEqual(back.payload.privacy.zdrTiers, ['overflow', 'cloud']);

    // --- configure_cold_start -----------------------------------------------
    const cs0 = await mcp.callTool('configure_cold_start');
    assert.equal(cs0.isError, false);
    assert.equal(cs0.payload.action, 'inspect');
    assert.equal(cs0.payload.maxWakeAttempts, 1);
    assert.equal(cs0.payload.coldStart.wakeEndpoint, '/v1/responses');
    assert.equal(cs0.payload.coldStart.enabled, true);

    const cs1 = await mcp.callTool('configure_cold_start', {
      wakeEndpoint: '/api/v0/load',
      wakeTimeoutMs: 45000,
      statuses: [400, 503],
      wakePayload: { ttl: 300 },
    });
    assert.equal(cs1.isError, false);
    assert.equal(cs1.payload.action, 'updated');
    assert.equal(cs1.payload.coldStart.wakeEndpoint, '/api/v0/load');
    assert.equal(cs1.payload.coldStart.wakeTimeoutMs, 45000);
    assert.deepEqual(cs1.payload.coldStart.statuses, [400, 503]);
    assert.deepEqual(cs1.payload.coldStart.wakePayload, { ttl: 300 });
    assert.match(cs1.payload.summary, /POST \/api\/v0\/load once, then retry once/);

    // Non-local wake endpoint is rejected over stdio and nothing changes
    const evil = await mcp.callTool('configure_cold_start', { wakeEndpoint: 'http://169.254.169.254/latest' });
    assert.equal(evil.isError, true);
    assert.match(evil.payload.error, /wakeEndpoint/);
    assert.match(evil.payload.error, /local AI server/);
    const still = await mcp.callTool('configure_cold_start');
    assert.equal(still.payload.coldStart.wakeEndpoint, '/api/v0/load');

    const disabled = await mcp.callTool('configure_cold_start', { enabled: false });
    assert.equal(disabled.payload.coldStart.enabled, false);
    assert.match(disabled.payload.summary, /OFF/);

    const reset = await mcp.callTool('configure_cold_start', { reset: true });
    assert.equal(reset.payload.action, 'reset');
    assert.equal(reset.payload.coldStart.wakeEndpoint, DEFAULT_COLD_START_POLICY.wakeEndpoint);
    assert.equal(reset.payload.coldStart.enabled, true);

    assert.equal(mcp.stray.length, 0, 'no unsolicited replies (notification got none)');
  } finally {
    await mcp.close();
  }

  // Changes made through MCP are persisted for the dashboard/CLI to see
  const after = createHub({ dbPath });
  try {
    assert.deepEqual(after.getPrivacyPolicy().zdrTiers, ['overflow', 'cloud']);
    assert.equal(after.getPrivacyPolicy().denyDataCollection, true);
    assert.equal(after.getColdStartPolicy().wakeEndpoint, '/v1/responses');
    assert.ok(after.getBoard({}).activity.some((e) => e.eventType === 'cold_start_updated'));
  } finally {
    after.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

/* ------------------------------------------------------------------------- */
/* 3. Argument validation & error handling                                    */
/* ------------------------------------------------------------------------- */

test('v0.7.0 MCP validation: schema errors and non-local wake URLs return isError without changing policy', () => {
  const hub = createHub({ dbPath: ':memory:' });
  const call = mcpCaller(hub);
  try {
    const privacyBefore = hub.getPrivacyPolicy();
    const coldBefore = hub.getColdStartPolicy();

    const expectError = (name, args, pattern) => {
      const res = call(name, args);
      assert.equal(res.isError, true, `${name} ${JSON.stringify(args)} should fail`);
      assert.match(res.payload.error, pattern, `${name} ${JSON.stringify(args)} error message`);
    };

    // Non-local / malformed wake endpoints
    for (const wakeEndpoint of [
      'http://169.254.169.254/latest',
      'https://evil.example/load',
      'http://127.0.0.1:1234/v1/responses',
      '//evil.example/x',
      'file:///etc/passwd',
      'v1/responses',
      '/v1/responses with spaces',
    ]) {
      expectError('configure_cold_start', { wakeEndpoint }, /wakeEndpoint/);
    }
    expectError('configure_cold_start', { wakeEndpoint: '' }, /must not be empty/);
    expectError('configure_cold_start', { wakeTimeoutMs: 10 }, /must be >= 1000/);
    expectError('configure_cold_start', { wakeTimeoutMs: 1500.5 }, /integer/);
    expectError('configure_cold_start', { statuses: [200] }, /must be >= 400/);
    expectError('configure_cold_start', { statuses: [] }, /at least 1/);
    expectError('configure_cold_start', { patterns: ['('] }, /invalid regular expression/);
    expectError('configure_cold_start', { wakePayload: [] }, /type object/);
    expectError('configure_cold_start', { enabled: 'yes' }, /type boolean/);
    expectError('configure_cold_start', { reset: true, enabled: false }, /cannot be combined/);
    expectError('configure_cold_start', { wakeUrl: '/x' }, /unknown argument\(s\): wakeUrl/);

    expectError('configure_zdr', { denyDataCollection: 'no' }, /type boolean/);
    expectError('configure_zdr', { zdrTiers: ['bogus'] }, /one of: local, overflow, cloud/);
    expectError('configure_zdr', { zdrTiers: 'overflow' }, /type array/);
    expectError('configure_zdr', { clearAgentOverride: true }, /requires agentId/);
    expectError('configure_zdr', { agentId: 'x', denyDataCollection: true, clearAgentOverride: true }, /not both/);
    expectError('configure_zdr', { agentId: '   ', denyDataCollection: true }, /must not be empty/);
    expectError('configure_zdr', { zdr: false }, /unknown argument/);

    expectError('get_savings_report', { format: 'xml' }, /one of: json, markdown/);
    expectError('get_savings_report', { days: 0 }, /must be >= 1/);
    expectError('get_savings_report', { days: '30' }, /type number/);

    // Non-object arguments
    const arr = handleMcpRequest(hub, { jsonrpc: '2.0', id: 99, method: 'tools/call', params: { name: 'configure_zdr', arguments: [] } });
    assert.equal(arr.result.isError, true);
    assert.match(JSON.parse(arr.result.content[0].text).error, /arguments must be an object/);

    assert.deepEqual(hub.getPrivacyPolicy(), privacyBefore, 'failed calls never change the privacy policy');
    assert.deepEqual(hub.getColdStartPolicy(), coldBefore, 'failed calls never change the cold-start policy');

    // Existing tools keep their lenient (pre-0.7) argument handling
    const legacy = call('agent_check_in', { agentId: 'legacy-agent', someFutureField: 123 });
    assert.equal(legacy.isError, false);

    // Validator is usable on its own
    const tool = MCP_TOOLS.find((t) => t.name === 'configure_cold_start');
    assert.equal(validateToolArguments(tool, { enabled: true, statuses: [400, 503] }), true);
    assert.throws(() => validateToolArguments(tool, { statuses: [400.5] }), /integer/);
  } finally {
    hub.close();
  }
});

/* ------------------------------------------------------------------------- */
/* 4. Dashboard card + REST integration                                        */
/* ------------------------------------------------------------------------- */

test('v0.7.0 dashboard: Privacy (ZDR), cold-start & per-tier savings card renders and its REST endpoints agree with MCP', async () => {
  const hub = createHub({ dbPath: ':memory:' });
  const srv = await startServer({ hub, host: '127.0.0.1', port: 0 });
  const call = mcpCaller(hub);
  const post = (route, body) =>
    fetch(`${srv.url}${route}`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
  try {
    seedLedger(hub);

    // --- HTML rendering ----------------------------------------------------
    const res = await fetch(`${srv.url}/`);
    assert.equal(res.status, 200);
    const html = await res.text();
    assert.match(html, /id="v070PrivacySection"/);
    assert.match(html, /Privacy \(ZDR\), cold-start &amp; per-tier savings/);
    assert.match(html, /id="v070ZdrToggle"/);
    assert.match(html, /id="v070ColdStartForm"/);
    assert.match(html, /id="v070TierTable"/);
    assert.match(html, /href="\/api\/ledger\/report\?format=markdown"/);
    assert.ok(html.includes("api('/api/privacy')"), 'panel reads GET /api/privacy');
    assert.ok(html.includes("api('/api/ledger/report?days=30')"), 'panel reads GET /api/ledger/report');
    assert.ok(html.includes("api('/api/privacy', { method: 'POST'"), 'panel writes POST /api/privacy');
    assert.doesNotMatch(html, /<script[^>]*\bsrc\s*=/i, 'zero external scripts');
    // Escaping helper covers all HTML-significant characters, and dynamic values go through it
    assert.ok(html.includes(`{ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }`));
    assert.ok(html.includes('data-agent-id="${esc(id)}"'));
    assert.ok(html.includes('${esc(cs.wakeEndpoint)}'));
    // Existing v0.5.0 savings card is still there (backwards compatible)
    assert.match(html, /Savings &amp; overflow budget/);
    // Section order: new card sits right after the v0.5 savings card in Simple Home
    assert.ok(html.indexOf('id="tierSavingsSection"') < html.indexOf('id="v070PrivacySection"'));
    assert.ok(html.indexOf('id="v070PrivacySection"') < html.indexOf('id="technicalView"'));

    // --- REST ⇄ MCP consistency (what the panel shows == what agents see) ---
    const restReport = await (await fetch(`${srv.url}/api/ledger/report?days=30`)).json();
    const mcpReport = call('get_savings_report', { days: 30 }).payload;
    // generatedAt / since are computed per call (millisecond timestamps), everything else must match
    const strip = ({ generatedAt, since, ...rest }) => rest;
    assert.deepEqual(strip(mcpReport), strip(restReport));

    const restMd = await (await fetch(`${srv.url}/api/ledger/report?format=markdown&days=30`)).text();
    assert.equal(call('get_savings_report', { format: 'markdown', days: 30 }).text, restMd);

    // Panel "Turn ZDR off" → visible to MCP
    let r = await post('/api/privacy', { privacy: { denyDataCollection: false } });
    assert.equal(r.status, 200);
    assert.equal((await r.json()).privacy.denyDataCollection, false);
    assert.equal(call('configure_zdr').payload.guard.value, 'allow');

    // MCP per-AI override (with HTML-hostile id) → visible to the panel's GET, rendered escaped client-side
    const hostileId = '<img src=x onerror=alert(1)>';
    call('configure_zdr', { agentId: hostileId, denyDataCollection: true });
    let body = await (await fetch(`${srv.url}/api/privacy`)).json();
    assert.equal(body.privacy.agentOverrides[hostileId], true);

    // Panel "Clear" button payload removes it
    r = await post('/api/privacy', { privacy: { agentOverrides: { [hostileId]: null } } });
    assert.deepEqual((await r.json()).privacy.agentOverrides, {});

    // Panel cold-start toggle + save path, and MCP sees it
    r = await post('/api/privacy', { coldStart: { enabled: false } });
    assert.equal((await r.json()).coldStart.enabled, false);
    r = await post('/api/privacy', { coldStart: { wakeEndpoint: '/api/v0/load', enabled: true } });
    body = await r.json();
    assert.equal(body.coldStart.wakeEndpoint, '/api/v0/load');
    const mcpCs = call('configure_cold_start').payload.coldStart;
    assert.deepEqual(mcpCs, body.coldStart);

    // Non-local wake URL rejected on both surfaces, policy unchanged
    r = await post('/api/privacy', { coldStart: { wakeEndpoint: 'http://evil.example/load' } });
    assert.equal(r.status, 400);
    assert.match((await r.json()).error, /wakeEndpoint/);
    assert.equal(call('configure_cold_start', { wakeEndpoint: 'http://evil.example/load' }).isError, true);
    assert.equal(hub.getColdStartPolicy().wakeEndpoint, '/api/v0/load');

    // Panel "Reset to default"
    r = await post('/api/privacy', { coldStart: { reset: true } });
    assert.equal((await r.json()).coldStart.wakeEndpoint, '/v1/responses');
  } finally {
    await srv.close();
    hub.close();
  }
});

test('v0.7.0 dashboard: password-protected board keeps privacy & report endpoints behind auth', async () => {
  const hub = createHub({ dbPath: ':memory:' });
  const srv = await startServer({ hub, host: '127.0.0.1', port: 0, password: 'pw-test-123' });
  try {
    const html = await (await fetch(`${srv.url}/`)).text();
    assert.match(html, /id="v070PrivacySection"/, 'static card HTML is served (data stays locked)');
    assert.equal((await fetch(`${srv.url}/api/privacy`)).status, 401);
    assert.equal((await fetch(`${srv.url}/api/ledger/report`)).status, 401);
    const authed = await fetch(`${srv.url}/api/privacy`, { headers: { Authorization: 'Bearer pw-test-123' } });
    assert.equal(authed.status, 200);
    assert.equal((await authed.json()).privacy.denyDataCollection, true);
  } finally {
    await srv.close();
    hub.close();
  }
});

/* ------------------------------------------------------------------------- */
/* 5. Version consistency                                                      */
/* ------------------------------------------------------------------------- */

test('v0.7.0 version is bumped consistently (package.json, APP_VERSION, MCP serverInfo, export, README)', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  const [major, minor] = pkg.version.split('.').map(Number);
  assert.ok(major > 0 || minor >= 7, `version ${pkg.version} is at least 0.7.0`);
  assert.equal(APP_VERSION, pkg.version);
  assert.deepEqual(pkg.dependencies ?? {}, {}, 'still zero runtime dependencies');

  const hub = createHub({ dbPath: ':memory:' });
  try {
    const init = handleMcpRequest(hub, { jsonrpc: '2.0', id: 1, method: 'initialize', params: {} });
    assert.equal(init.result.serverInfo.version, pkg.version);
    assert.equal(hub.exportConfig().appVersion, pkg.version);
  } finally {
    hub.close();
  }

  const readme = fs.readFileSync(path.join(ROOT, 'README.md'), 'utf8');
  assert.match(readme, /## What's new in v0\.7\.0/);
  for (const name of NEW_TOOLS) assert.ok(readme.includes(`\`${name}\``), `README documents ${name}`);
});
