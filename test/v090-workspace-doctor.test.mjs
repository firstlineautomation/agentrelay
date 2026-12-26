import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';
import { formatDoctorText, isNodeVersionSupported, redactDoctorReport, runDoctor, selfTestSsrfGuard } from '../src/doctor.mjs';
import { APP_VERSION, createHub } from '../src/hub.mjs';
import { handleMcpRequest, validateToolArguments, MCP_TOOLS } from '../src/mcp.mjs';
import { runRoutineCompletion } from '../src/providers.mjs';
import { evaluateWorkspaceCap, recommendTier } from '../src/router.mjs';
import { startServer } from '../src/server.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const CLI = path.join(ROOT, 'bin', 'agentrelay.mjs');
const NEW_TOOLS = ['get_workspace_report', 'configure_workspace_policy'];
const LONG_DOC = 'x'.repeat(40000);

/** Fixed mid-month clock so the month-to-date window is deterministic. */
function makeClock(iso = '2026-12-15T12:00:00.000Z') {
  let t = Date.parse(iso);
  const now = () => t;
  now.set = (nextIso) => {
    t = Date.parse(nextIso);
  };
  return now;
}

function tmpDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v090-'));
}

function seedRoutingTeam(hub, workspace = 'default') {
  hub.checkIn({ agentId: 'lm-local', provider: 'lm-studio', costTier: 'free', tier: 'local', workspace });
  hub.checkIn({ agentId: 'or-qwen', provider: 'openrouter', costTier: 'low', tier: 'overflow', inputCostPerM: 0.024, outputCostPerM: 0.144, workspace });
  hub.checkIn({ agentId: 'claude-main', provider: 'claude-code', costTier: 'high', tier: 'cloud', workspace });
}

function mcpCaller(hub) {
  let nextId = 1;
  return (name, args = {}) => {
    const res = handleMcpRequest(hub, { jsonrpc: '2.0', id: nextId++, method: 'tools/call', params: { name, arguments: args } });
    assert.ok(res.result, `tools/call ${name} returned a result (got ${JSON.stringify(res.error)})`);
    const text = res.result.content[0].text;
    return { isError: res.result.isError, text, payload: JSON.parse(text) };
  };
}

function rawHttpRequest({ port, method = 'GET', reqPath = '/', headers = {}, body = '' }) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port, method, path: reqPath, headers }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => resolve({ status: res.statusCode, text: Buffer.concat(chunks).toString('utf8') }));
    });
    req.on('error', reject);
    if (body) req.write(body);
    req.end();
  });
}

function runCli(args, env = {}) {
  const cleanEnv = { ...process.env, ...env };
  delete cleanEnv.AGENTRELAY_PASSWORD;
  delete cleanEnv.LMSTUDIO_HOST;
  return spawnSync(process.execPath, ['--no-warnings', CLI, ...args], { encoding: 'utf8', env: cleanEnv, timeout: 20000 });
}

function fetchSpy(handler) {
  const calls = [];
  const impl = async (url, init = {}) => {
    calls.push({ url: String(url), init });
    return handler(String(url), init);
  };
  return { impl, calls };
}

/* ------------------------------------------------------------------------- */
/* 1. Workspace policy validation & persistence                               */
/* ------------------------------------------------------------------------- */

test('v0.9.0 policy: validation rejects bad workspace names, caps, booleans and notes; accepts null/0/string caps', () => {
  const hub = createHub({ dbPath: ':memory:' });
  try {
    const bad = [
      [{ workspace: '' }, /workspace is required/],
      [{ workspace: '   ' }, /workspace is required/],
      [{ workspace: 'all', preferLocal: true }, /reserved/],
      [{ workspace: 'a\nb', preferLocal: true }, /control characters/],
      [{ workspace: 'x'.repeat(121), preferLocal: true }, /120 characters/],
      [{ workspace: 'w', monthlyCapUsd: -1 }, /monthlyCapUsd/],
      [{ workspace: 'w', monthlyCapUsd: 'abc' }, /monthlyCapUsd/],
      [{ workspace: 'w', monthlyCapUsd: Infinity }, /monthlyCapUsd/],
      [{ workspace: 'w', monthlyCapUsd: 2000000 }, /monthlyCapUsd/],
      [{ workspace: 'w', monthlyCapUsd: true }, /monthlyCapUsd/],
      [{ workspace: 'w', preferLocal: 'maybe' }, /preferLocal must be true or false/],
      [{ workspace: 'w', requireZdr: 2 }, /requireZdr must be true or false/],
      [{ workspace: 'w', notes: 'n'.repeat(201) }, /200 characters/],
      [{ workspace: 'w', notes: 'line1\u0007bell' }, /plain text/],
      [{ workspace: 'w', notes: 42 }, /notes must be a string/],
    ];
    for (const [patch, re] of bad) assert.throws(() => hub.setWorkspacePolicy(patch), re, JSON.stringify(patch));
    assert.equal(hub.listWorkspacePolicies().length, 0, 'rejected patches never persist');

    // Unconfigured workspaces report safe defaults (requireZdr: true, no cap)
    assert.deepEqual(
      (({ preferLocal, requireZdr, monthlyCapUsd, notes, configured }) => ({ preferLocal, requireZdr, monthlyCapUsd, notes, configured }))(
        hub.getWorkspacePolicy('client-a')
      ),
      { preferLocal: false, requireZdr: true, monthlyCapUsd: null, notes: '', configured: false }
    );

    const created = hub.setWorkspacePolicy({ workspace: ' client-a ', preferLocal: 'true', monthlyCapUsd: '2.5', notes: '  Client A <b>billable</b> ', bogus: 1 });
    assert.equal(created.action, 'created');
    assert.deepEqual(created.ignoredKeys, ['bogus']);
    assert.equal(created.policy.workspace, 'client-a');
    assert.equal(created.policy.preferLocal, true);
    assert.equal(created.policy.requireZdr, true);
    assert.equal(created.policy.monthlyCapUsd, 2.5);
    assert.equal(created.policy.notes, 'Client A <b>billable</b>', 'notes stored verbatim as plain text (escaped on render)');

    // Partial update keeps other fields; null / "" clears the cap; 0 is a real cap
    let p = hub.setWorkspacePolicy({ workspace: 'client-a', requireZdr: false }).policy;
    assert.equal(p.preferLocal, true);
    assert.equal(p.monthlyCapUsd, 2.5);
    assert.equal(p.requireZdr, false);
    assert.equal(hub.setWorkspacePolicy({ workspace: 'client-a', monthlyCapUsd: null }).policy.monthlyCapUsd, null);
    assert.equal(hub.setWorkspacePolicy({ workspace: 'client-a', monthlyCapUsd: 0 }).policy.monthlyCapUsd, 0);
    assert.equal(hub.setWorkspacePolicy({ workspace: 'client-a', monthlyCapUsd: '' }).policy.monthlyCapUsd, null);
  } finally {
    hub.close();
  }
});

test('v0.9.0 policy: stored in its own SQLite table, survives reopen, and reset removes the override', () => {
  const dir = tmpDir();
  const dbPath = path.join(dir, 'relay.db');
  let hub = createHub({ dbPath });
  hub.setWorkspacePolicy({ workspace: 'client-a', preferLocal: true, monthlyCapUsd: 5, notes: 'Client A' });
  hub.setWorkspacePolicy({ workspace: 'internal', requireZdr: false });
  hub.close();

  hub = createHub({ dbPath });
  try {
    const list = hub.listWorkspacePolicies();
    assert.deepEqual(list.map((p) => p.workspace), ['client-a', 'internal']);
    assert.equal(list[0].monthlyCapUsd, 5);
    assert.equal(list[0].preferLocal, true);
    assert.equal(list[1].requireZdr, false);
    assert.equal(hub.checkDatabaseIntegrity().counts.workspacePolicies, 2);

    const reset = hub.setWorkspacePolicy({ workspace: 'internal', reset: true });
    assert.equal(reset.action, 'reset');
    assert.equal(reset.policy.configured, false);
    assert.equal(reset.policy.requireZdr, true);
    assert.deepEqual(hub.listWorkspacePolicies().map((p) => p.workspace), ['client-a']);
    assert.equal(hub.setWorkspacePolicy({ workspace: 'internal', reset: true }).action, 'unchanged');
  } finally {
    hub.close();
  }
});

test('v0.9.0 policy: workspace policies round-trip through export / import (dry-run, validation, restore)', () => {
  const src = createHub({ dbPath: ':memory:' });
  const dst = createHub({ dbPath: ':memory:' });
  try {
    src.setWorkspacePolicy({ workspace: 'client-a', preferLocal: true, monthlyCapUsd: 3, notes: 'Client A' });
    src.setWorkspacePolicy({ workspace: 'client-b', requireZdr: false, monthlyCapUsd: 0 });
    const snap = src.exportConfig();
    assert.equal(snap.appVersion, APP_VERSION);
    assert.deepEqual(snap.workspacePolicies, [
      { workspace: 'client-a', preferLocal: true, requireZdr: true, monthlyCapUsd: 3, notes: 'Client A' },
      { workspace: 'client-b', preferLocal: false, requireZdr: false, monthlyCapUsd: 0, notes: '' },
    ]);

    const dry = dst.importConfig(snap, { dryRun: true });
    assert.equal(dry.ok, true);
    assert.equal(dry.applied, false);
    assert.deepEqual(dry.plan.workspacePolicies.map((p) => [p.workspace, p.action]), [['client-a', 'create'], ['client-b', 'create']]);
    assert.equal(dst.listWorkspacePolicies().length, 0, 'dry run writes nothing');

    const applied = dst.importConfig(JSON.parse(JSON.stringify(snap)));
    assert.equal(applied.applied, true, JSON.stringify(applied.errors));
    assert.deepEqual(
      dst.listWorkspacePolicies().map(({ workspace, preferLocal, requireZdr, monthlyCapUsd, notes }) => ({ workspace, preferLocal, requireZdr, monthlyCapUsd, notes })),
      snap.workspacePolicies
    );

    // Invalid entries are rejected atomically
    const before = JSON.stringify(dst.listWorkspacePolicies());
    for (const bad of [
      { workspacePolicies: 'nope' },
      { workspacePolicies: [{ workspace: 'x', monthlyCapUsd: -5 }] },
      { workspacePolicies: [{ workspace: 'all' }] },
      { workspacePolicies: [{ workspace: 'dup' }, { workspace: 'dup' }] },
      { workspacePolicies: [{ workspace: 'ok', notes: 'x'.repeat(500) }] },
    ]) {
      const r = dst.importConfig({ format: 'agentrelay-config', ...bad });
      assert.equal(r.ok, false, JSON.stringify(bad));
      assert.equal(r.applied, false);
    }
    assert.equal(JSON.stringify(dst.listWorkspacePolicies()), before);
  } finally {
    src.close();
    dst.close();
  }
});

/* ------------------------------------------------------------------------- */
/* 2. Workspace report & cap enforcement                                       */
/* ------------------------------------------------------------------------- */

test('v0.9.0 report: getWorkspaceReport computes calls, tier split, overflow USD, savings and cap state month-to-date', () => {
  const now = makeClock('2026-11-20T12:00:00.000Z');
  const hub = createHub({ dbPath: ':memory:', now });
  try {
    // Last month's spend must not count toward this month
    hub.logSavings({ tier: 'overflow', workspace: 'client-a', actualCostUsd: 50, estimatedCloudCostUsd: 60 });
    now.set('2026-12-15T12:00:00.000Z');
    hub.setWorkspacePolicy({ workspace: 'client-a', monthlyCapUsd: 1 });
    hub.setWorkspacePolicy({ workspace: 'empty', notes: 'policy only' });
    hub.logSavings({ tier: 'local', workspace: 'client-a', inputTokensEst: 1000, outputTokensEst: 100, estimatedCloudCostUsd: 0.5 });
    hub.logSavings({ tier: 'local', workspace: 'client-a', estimatedCloudCostUsd: 0.25 });
    hub.logSavings({ tier: 'overflow', workspace: 'client-a', actualCostUsd: 0.6, estimatedCloudCostUsd: 2 });
    hub.logSavings({ tier: 'cloud', workspace: 'client-a', actualCostUsd: 1, estimatedCloudCostUsd: 1 });
    hub.logSavings({ tier: 'overflow', workspace: 'client-b', actualCostUsd: 0.1, estimatedCloudCostUsd: 0.4 });

    const all = hub.getWorkspaceReport();
    assert.equal(all.period.start, '2026-12-01T00:00:00.000Z');
    assert.equal(all.period.end, '2027-01-01T00:00:00.000Z');
    assert.deepEqual(all.workspaces.map((w) => w.workspace), ['client-a', 'client-b', 'empty']);

    const a = all.workspaces[0];
    assert.equal(a.calls, 4);
    assert.deepEqual(a.tiers.local, { calls: 2, costUsd: 0, savedUsd: 0.75 });
    assert.equal(a.tiers.overflow.calls, 1);
    assert.equal(a.tiers.cloud.calls, 1);
    assert.deepEqual(a.tierSplitPct, { local: 50, overflow: 25, cloud: 25 });
    assert.equal(a.overflowSpendUsd, 0.6);
    assert.equal(a.estimatedSavingsUsd, 2.15);
    assert.equal(a.monthlyCapUsd, 1);
    assert.equal(a.pctUsed, 60);
    assert.equal(a.capStatus, 'ok');
    assert.equal(a.capExceeded, false);

    const b = all.workspaces[1];
    assert.equal(b.policy.configured, false);
    assert.equal(b.capStatus, 'none');
    assert.equal(all.workspaces[2].calls, 0);
    assert.deepEqual(all.totals, { calls: 5, overflowSpendUsd: 0.7, estimatedSavingsUsd: 2.45 });

    // Cross the soft threshold, then the hard cap
    hub.logSavings({ tier: 'overflow', workspace: 'client-a', actualCostUsd: 0.25, estimatedCloudCostUsd: 1 });
    let one = hub.getWorkspaceReport('client-a');
    assert.equal(one.workspaces.length, 1);
    assert.equal(one.workspaces[0].capStatus, 'warning');
    assert.match(one.alerts[0], /client-a.*85% of its \$1\.00 monthly cap/);
    hub.logSavings({ tier: 'overflow', workspace: 'client-a', actualCostUsd: 0.2, estimatedCloudCostUsd: 1 });
    one = hub.getWorkspaceReport('client-a');
    assert.equal(one.workspaces[0].capExceeded, true);
    assert.deepEqual(one.workspacesOverCap, ['client-a']);

    // Feeds budget alerts without changing the global status
    const status = hub.getBudgetStatus();
    assert.deepEqual(status.workspacesOverCap, ['client-a']);
    assert.match(status.workspaceAlerts.join(' '), /client-a" monthly cap reached/);
    assert.equal(status.status, hub.getBudgetStatus().status);

    // Unknown workspace still reports a zeroed row
    assert.equal(hub.getWorkspaceReport('nobody').workspaces[0].calls, 0);
  } finally {
    hub.close();
  }
});

test('v0.9.0 routing: a workspace over its own cap stops paid overflow (cloud fallback, or local with preferLocal) while other workspaces keep Tier 2', () => {
  const now = makeClock();
  const hub = createHub({ dbPath: ':memory:', now });
  try {
    seedRoutingTeam(hub, 'client-a');
    hub.setBudget({ dailyCapUsd: 0, monthlyCapUsd: 0 }); // no global caps — only the workspace cap applies
    hub.setWorkspacePolicy({ workspace: 'client-a', monthlyCapUsd: 0.5 });

    let rec = hub.recommendRoute({ workspace: 'client-a', title: 'Summarize report', inputText: LONG_DOC });
    assert.equal(rec.tier, 'overflow', 'under the workspace cap → Tier 2');
    assert.equal(rec.workspacePolicy.capStatus, 'ok');
    assert.deepEqual(rec.zdr, { required: true, denyDataCollection: true, source: 'workspace' });

    hub.logSavings({ tier: 'overflow', workspace: 'client-a', actualCostUsd: 0.5, estimatedCloudCostUsd: 2 });
    rec = hub.recommendRoute({ workspace: 'client-a', title: 'Summarize report', inputText: LONG_DOC });
    assert.equal(rec.tier, 'cloud');
    assert.equal(rec.fallback, true);
    assert.match(rec.fallbackReason, /workspace "client-a" monthly cap reached/);
    assert.equal(rec.workspacePolicy.capExceeded, true);
    assert.equal(rec.workspacePolicy.blockedOverflow, true);
    assert.equal(rec.budgetAlert.status, 'exceeded');
    assert.equal(rec.budgetAlert.scope, 'workspace');
    assert.equal(rec.zdr, null);

    // preferLocal downgrades the blocked workspace to free Tier 1
    hub.setWorkspacePolicy({ workspace: 'client-a', preferLocal: true });
    rec = hub.recommendRoute({ workspace: 'client-a', title: 'Summarize report', inputText: LONG_DOC });
    assert.equal(rec.tier, 'local');
    assert.equal(rec.downgradedToLocal, true);

    // Global routing (no workspace) and an unconfigured workspace are unaffected
    assert.equal(hub.recommendRoute({ title: 'Summarize report', inputText: LONG_DOC }).tier, 'overflow');
    seedRoutingTeam(hub, 'client-b');
    const other = hub.recommendRoute({ workspace: 'client-b', title: 'Summarize report', inputText: LONG_DOC });
    assert.equal(other.tier, 'overflow');
    assert.equal(other.workspacePolicy, null);

    // A $0 cap means "never pay for overflow" in that workspace
    hub.setWorkspacePolicy({ workspace: 'client-b', monthlyCapUsd: 0 });
    const zero = hub.recommendRoute({ workspace: 'client-b', title: 'Audit the contract for compliance', inputText: 'short' });
    assert.notEqual(zero.tier, 'overflow');
    assert.match(zero.fallbackReason, /does not allow paid Tier 2 overflow/);
  } finally {
    hub.close();
  }
});

test('v0.9.0 routing: preferLocal keeps heavy self-contained work on Tier 1 but never interactive coding; pure helpers agree', () => {
  const hub = createHub({ dbPath: ':memory:' });
  try {
    seedRoutingTeam(hub, 'docs');
    hub.setWorkspacePolicy({ workspace: 'docs', preferLocal: true });
    const review = hub.recommendRoute({ workspace: 'docs', title: 'Second opinion review of the plan', inputText: 'plan' });
    assert.equal(review.tier, 'local');
    assert.match(review.reason, /prefers free local AI/);
    assert.equal(review.fallback, false);
    const coding = hub.recommendRoute({ workspace: 'docs', title: 'Refactor the multi-file architecture' });
    assert.equal(coding.tier, 'cloud', 'interactive coding stays on Tier 3');
  } finally {
    hub.close();
  }

  assert.deepEqual(
    (({ capStatus, capExceeded, blocksTask }) => ({ capStatus, capExceeded, blocksTask }))(evaluateWorkspaceCap({ monthlyCapUsd: null, spentMonthUsd: 99 })),
    { capStatus: 'none', capExceeded: false, blocksTask: false }
  );
  assert.equal(evaluateWorkspaceCap({ monthlyCapUsd: 0 }).capExceeded, true);
  assert.equal(evaluateWorkspaceCap({ monthlyCapUsd: 1, spentMonthUsd: 0.95, estimatedCostUsd: 0.1 }).blocksTask, true, 'task that would cross the cap is blocked');
  assert.equal(evaluateWorkspaceCap({ monthlyCapUsd: 1, spentMonthUsd: 0.8, alertThresholdPct: 80 }).capStatus, 'warning');

  const agents = [
    { id: 'l', tier: 'local', status: 'idle', quotaUnit: 'unlimited' },
    { id: 'o', tier: 'overflow', status: 'idle', quotaUnit: 'unlimited' },
    { id: 'c', tier: 'cloud', status: 'idle', quotaUnit: 'unlimited' },
  ];
  const blocked = recommendTier({
    task: { title: 'Summarize', inputText: LONG_DOC },
    agents,
    budget: { dailyCapUsd: 0, monthlyCapUsd: 0 },
    workspacePolicy: { workspace: 'w', monthlyCapUsd: 1, spentMonthUsd: 1 },
  });
  assert.equal(blocked.tier, 'cloud');
  assert.equal(blocked.workspacePolicy.capExceeded, true);
});

test('v0.9.0 ZDR: a requireZdr workspace excludes Tier 2 providers that are not on a ZDR route; requireZdr: false allows them', () => {
  const hub = createHub({ dbPath: ':memory:' });
  try {
    hub.checkIn({ agentId: 'cheap-api', provider: 'some-vendor', costTier: 'low', tier: 'overflow', workspace: 'w' });
    hub.checkIn({ agentId: 'claude-main', provider: 'claude-code', costTier: 'high', tier: 'cloud', workspace: 'w' });
    hub.setPrivacyPolicy({ zdrTiers: [] }); // overflow is no longer a ZDR-marked tier; some-vendor is not OpenRouter
    hub.setWorkspacePolicy({ workspace: 'w', requireZdr: true, notes: 'Client data' });
    let rec = hub.recommendRoute({ workspace: 'w', title: 'Summarize', inputText: LONG_DOC });
    assert.equal(rec.tier, 'cloud');
    assert.deepEqual(rec.workspacePolicy.zdrExcluded, ['cheap-api']);
    assert.match(rec.fallbackReason, /requires Zero Data Retention/);

    hub.setWorkspacePolicy({ workspace: 'w', requireZdr: false });
    rec = hub.recommendRoute({ workspace: 'w', title: 'Summarize', inputText: LONG_DOC });
    assert.equal(rec.tier, 'overflow');
    assert.equal(rec.agentId, 'cheap-api');
    assert.equal(rec.zdr, null);
  } finally {
    hub.close();
  }
});

test('v0.9.0 runtime: runRoutineCompletion forces data_collection "deny" for requireZdr workspaces and blocks the paid call over the workspace cap', async () => {
  const hub = createHub({ dbPath: ':memory:' });
  try {
    hub.setPrivacyPolicy({ denyDataCollection: false }); // global ZDR off
    hub.setWorkspacePolicy({ workspace: 'client-a', requireZdr: true, monthlyCapUsd: 0.5 });
    const ok = () => new Response(JSON.stringify({ choices: [{ message: { content: 'done' } }], usage: { prompt_tokens: 10, completion_tokens: 2, cost: 0.5 } }), { status: 200 });

    const f1 = fetchSpy(ok);
    const r1 = await runRoutineCompletion({ hub, prompt: 'hi', workspace: 'client-a', overflow: { model: 'qwen', denyDataCollection: false }, fetchImpl: f1.impl });
    assert.equal(r1.tier, 'overflow');
    assert.equal(r1.zdr, true, 'workspace requireZdr overrides global OFF and the per-request allow');
    assert.equal(r1.zdrSource, 'workspace');
    assert.equal(JSON.parse(f1.calls[0].init.body).provider.data_collection, 'deny');

    // That $0.50 call used the whole workspace cap → next paid call is refused before any fetch
    const f2 = fetchSpy(ok);
    await assert.rejects(
      runRoutineCompletion({ hub, prompt: 'hi', workspace: 'client-a', overflow: { model: 'qwen' }, fetchImpl: f2.impl }),
      /Tier 2 overflow is blocked: workspace "client-a" monthly cap reached/
    );
    assert.equal(f2.calls.length, 0, 'no paid request was sent');

    // Unconfigured workspace keeps the v0.6.0 global behaviour (ZDR off → allow)
    const f3 = fetchSpy(ok);
    const r3 = await runRoutineCompletion({ hub, prompt: 'hi', workspace: 'other', overflow: { model: 'qwen' }, fetchImpl: f3.impl });
    assert.equal(r3.zdr, false);
  } finally {
    hub.close();
  }
});

/* ------------------------------------------------------------------------- */
/* 3. MCP tools                                                                */
/* ------------------------------------------------------------------------- */

test('v0.9.0 MCP: get_workspace_report and configure_workspace_policy are listed with strict schemas and round-trip', () => {
  const hub = createHub({ dbPath: ':memory:' });
  const call = mcpCaller(hub);
  try {
    const list = handleMcpRequest(hub, { jsonrpc: '2.0', id: 1, method: 'tools/list' });
    for (const name of NEW_TOOLS) {
      const tool = list.result.tools.find((t) => t.name === name);
      assert.ok(tool, `${name} listed`);
      assert.equal(tool.inputSchema.additionalProperties, false);
    }

    let r = call('configure_workspace_policy');
    assert.equal(r.isError, false);
    assert.deepEqual(r.payload, { action: 'list', policies: [] });

    r = call('configure_workspace_policy', { workspace: 'client-a', preferLocal: true, monthlyCapUsd: 2, notes: 'Client A' });
    assert.equal(r.isError, false);
    assert.equal(r.payload.action, 'created');
    assert.deepEqual(r.payload.changes.sort(), ['monthlyCapUsd', 'notes', 'preferLocal']);
    assert.equal(r.payload.policy.monthlyCapUsd, 2);

    r = call('configure_workspace_policy', { workspace: 'client-a' });
    assert.equal(r.payload.action, 'inspect');
    assert.equal(r.payload.policy.preferLocal, true);

    r = call('configure_workspace_policy', { workspace: 'client-a', monthlyCapUsd: null });
    assert.equal(r.payload.policy.monthlyCapUsd, null, 'null clears the cap through the strict schema');

    hub.logSavings({ tier: 'overflow', workspace: 'client-a', actualCostUsd: 0.3, estimatedCloudCostUsd: 1 });
    r = call('get_workspace_report', { workspace: 'client-a' });
    assert.equal(r.isError, false);
    assert.equal(r.payload.workspaces[0].overflowSpendUsd, 0.3);
    assert.equal(r.payload.workspaces[0].calls, 1);
    assert.ok(Array.isArray(call('get_workspace_report').payload.workspaces));

    // Strict validation
    for (const [name, args, re] of [
      ['configure_workspace_policy', { workspace: 'w', monthlyCapUsd: -1 }, />= 0/],
      ['configure_workspace_policy', { workspace: 'w', preferLocal: 'yes' }, /boolean/],
      ['configure_workspace_policy', { workspace: 'w', notes: 'n'.repeat(201) }, /200 characters/],
      ['configure_workspace_policy', { workspace: 'w', evil: 1 }, /unknown argument/],
      ['configure_workspace_policy', { preferLocal: true }, /workspace is required/],
      ['get_workspace_report', { workspace: 'w', days: 3 }, /unknown argument/],
    ]) {
      const bad = call(name, args);
      assert.equal(bad.isError, true, JSON.stringify(args));
      assert.match(bad.payload.error, re);
    }
    assert.throws(() => validateToolArguments(MCP_TOOLS.find((t) => t.name === 'configure_workspace_policy'), { workspace: 'w', monthlyCapUsd: 'abc' }), /number \| null/);

    r = call('configure_workspace_policy', { workspace: 'client-a', reset: true });
    assert.equal(r.payload.action, 'reset');
    assert.equal(hub.listWorkspacePolicies().length, 0);

    const budget = call('get_budget_status');
    assert.ok(Array.isArray(budget.payload.workspaceAlerts));
  } finally {
    hub.close();
  }
});

/* ------------------------------------------------------------------------- */
/* 4. REST endpoints + CSRF                                                    */
/* ------------------------------------------------------------------------- */

test('v0.9.0 HTTP: /api/workspaces/policy works same-origin and rejects hostile Host, Origin, Sec-Fetch-Site and Content-Type', async () => {
  const hub = createHub({ dbPath: ':memory:' });
  const srv = await startServer({ hub, host: '127.0.0.1', port: 0 });
  const json = JSON.stringify({ workspace: 'evil', monthlyCapUsd: 0, requireZdr: false });
  try {
    const ok = await fetch(`${srv.url}/api/workspaces/policy`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: srv.url, 'Sec-Fetch-Site': 'same-origin' },
      body: JSON.stringify({ workspace: 'client-a', preferLocal: true, monthlyCapUsd: 4, notes: 'Client A' }),
    });
    assert.equal(ok.status, 200);
    const okBody = await ok.json();
    assert.equal(okBody.policy.monthlyCapUsd, 4);
    assert.equal(okBody.report.workspace, 'client-a');

    const get = await (await fetch(`${srv.url}/api/workspaces/policies`)).json();
    assert.deepEqual(get.policies.map((p) => p.workspace), ['client-a']);
    assert.equal(get.report.workspaces[0].workspace, 'client-a');
    const one = await (await fetch(`${srv.url}/api/workspaces/report?workspace=client-a`)).json();
    assert.equal(one.workspaces.length, 1);

    for (const body of [{ workspace: 'x', monthlyCapUsd: -1 }, { workspace: '' }, { workspace: 'all', preferLocal: true }, []]) {
      const r = await fetch(`${srv.url}/api/workspaces/policy`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
      assert.equal(r.status, 400, `rejects ${JSON.stringify(body)}`);
    }
    for (const badOrigin of ['http://evil.com', 'null', 'http://127.0.0.1:1']) {
      const r = await fetch(`${srv.url}/api/workspaces/policy`, { method: 'POST', headers: { 'Content-Type': 'application/json', Origin: badOrigin }, body: json });
      assert.equal(r.status, 403, `rejects Origin ${badOrigin}`);
    }
    for (const site of ['cross-site', 'same-site']) {
      const r = await fetch(`${srv.url}/api/workspaces/policy`, { method: 'POST', headers: { 'Content-Type': 'application/json', 'Sec-Fetch-Site': site }, body: json });
      assert.equal(r.status, 403, `rejects Sec-Fetch-Site ${site}`);
    }
    for (const ct of ['text/plain', 'application/x-www-form-urlencoded', 'multipart/form-data; boundary=x']) {
      const r = await fetch(`${srv.url}/api/workspaces/policy`, { method: 'POST', headers: { 'Content-Type': ct }, body: json });
      assert.equal(r.status, 415, `rejects Content-Type ${ct}`);
    }
    for (const reqPath of ['/api/workspaces/policies', '/api/doctor']) {
      const rebinding = await rawHttpRequest({ port: srv.port, reqPath, headers: { Host: 'evil.com' } });
      assert.equal(rebinding.status, 403, `DNS rebinding Host rejected on ${reqPath}`);
    }
    const rebindPost = await rawHttpRequest({
      port: srv.port,
      method: 'POST',
      reqPath: '/api/workspaces/policy',
      headers: { Host: 'evil.com', 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(json) },
      body: json,
    });
    assert.equal(rebindPost.status, 403);

    assert.deepEqual(hub.listWorkspacePolicies().map((p) => p.workspace), ['client-a'], 'no rejected request created a policy');
  } finally {
    await srv.close();
    hub.close();
  }
});

test('v0.9.0 HTTP: password-protected server keeps /api/workspaces/* behind auth', async () => {
  const hub = createHub({ dbPath: ':memory:' });
  const srv = await startServer({ hub, host: '127.0.0.1', port: 0, password: 'pw-v090' });
  try {
    assert.equal((await fetch(`${srv.url}/api/workspaces/policies`)).status, 401);
    assert.equal((await fetch(`${srv.url}/api/workspaces/report`)).status, 401);
    const post = await fetch(`${srv.url}/api/workspaces/policy`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ workspace: 'w', monthlyCapUsd: 0 }),
    });
    assert.equal(post.status, 401);
    assert.equal(hub.listWorkspacePolicies().length, 0);
    const authed = await fetch(`${srv.url}/api/workspaces/policies`, { headers: { Authorization: 'Bearer pw-v090' } });
    assert.equal(authed.status, 200);
  } finally {
    await srv.close();
    hub.close();
  }
});

/* ------------------------------------------------------------------------- */
/* 5. doctor                                                                   */
/* ------------------------------------------------------------------------- */

test('v0.9.0 doctor: runDoctor reports runtime, integrity, auth, ZDR, SSRF and budget — and never touches the network by default', async () => {
  const hub = createHub({ dbPath: ':memory:' });
  try {
    const spy = fetchSpy(() => assert.fail('doctor must not fetch without probeLocal'));
    const report = await runDoctor({ hub, appVersion: APP_VERSION, fetchImpl: spy.impl });
    assert.equal(spy.calls.length, 0);
    assert.equal(report.status, 'ok');
    assert.equal(report.ok, true);
    const byId = Object.fromEntries(report.checks.map((c) => [c.id, c]));
    for (const id of ['node_runtime', 'sqlite_integrity', 'dashboard_auth', 'zdr', 'ssrf_guard', 'budget', 'local_probe']) assert.ok(byId[id], id);
    assert.equal(byId.sqlite_integrity.status, 'pass');
    assert.deepEqual(byId.sqlite_integrity.data.integrity, ['ok']);
    assert.equal(byId.dashboard_auth.data.localOnly, true);
    assert.equal(byId.zdr.data.denyDataCollection, true);
    assert.equal(byId.ssrf_guard.data.active, true);
    assert.equal(byId.local_probe.status, 'skip');
    assert.match(formatDoctorText(report), /AgentRelay doctor v\d+\.\d+\.\d+ — overall: OK/);

    // Posture changes are surfaced
    hub.setPrivacyPolicy({ denyDataCollection: false });
    hub.setWorkspacePolicy({ workspace: 'w', monthlyCapUsd: 0 });
    hub.logSavings({ tier: 'overflow', workspace: 'w', actualCostUsd: 0.01, estimatedCloudCostUsd: 1 });
    const exposed = await runDoctor({ hub, host: '0.0.0.0', passwordEnabled: false });
    const ex = Object.fromEntries(exposed.checks.map((c) => [c.id, c]));
    assert.equal(ex.zdr.status, 'warn');
    assert.equal(ex.dashboard_auth.status, 'fail');
    assert.equal(ex.budget.status, 'warn');
    assert.deepEqual(ex.budget.data.workspacesOverCap, ['w']);
    assert.equal(exposed.status, 'fail');
    assert.equal((await runDoctor({ hub, host: '0.0.0.0', passwordEnabled: true })).checks.find((c) => c.id === 'dashboard_auth').status, 'pass');

    // Helpers
    assert.equal(isNodeVersionSupported('22.13.0'), true);
    assert.equal(isNodeVersionSupported('22.12.9'), false);
    assert.equal(isNodeVersionSupported('v24.0.0'), true);
    assert.equal(selfTestSsrfGuard().active, true);
    assert.equal(selfTestSsrfGuard(() => true).active, false, 'a disabled guard is detected');
  } finally {
    hub.close();
  }
});

test('v0.9.0 doctor: --probe-local goes through the SSRF-guarded probeLocalProvider (mocked fetch; public URLs refused)', async () => {
  const hub = createHub({ dbPath: ':memory:' });
  try {
    const spy = fetchSpy(() => new Response(JSON.stringify({ data: [{ id: 'qwen3.5-9b' }] }), { status: 200 }));
    const online = await runDoctor({ hub, probeLocal: true, localUrl: 'http://192.168.1.109:1235', fetchImpl: spy.impl });
    const probe = online.checks.find((c) => c.id === 'local_probe');
    assert.equal(probe.status, 'pass');
    assert.deepEqual(probe.data.models, ['qwen3.5-9b']);
    assert.equal(spy.calls.length, 1);
    assert.equal(spy.calls[0].url, 'http://192.168.1.109:1235/v1/models');
    assert.equal(spy.calls[0].init.redirect, 'error');

    const ssrf = fetchSpy(() => assert.fail('SSRF target must never be fetched'));
    for (const url of ['http://169.254.169.254', 'http://evil.example.com:1234']) {
      const r = await runDoctor({ hub, probeLocal: true, localUrl: url, fetchImpl: ssrf.impl });
      const c = r.checks.find((x) => x.id === 'local_probe');
      assert.equal(c.status, 'fail', url);
      assert.match(c.detail, /localhost or private LAN/);
    }
    assert.equal(ssrf.calls.length, 0);
  } finally {
    hub.close();
  }
});

test('v0.9.0 doctor CLI: --json and text output, PRAGMA integrity_check, and exit code 2 on a corrupt ledger', () => {
  const dir = tmpDir();
  const dbPath = path.join(dir, 'relay.db');
  const seed = createHub({ dbPath });
  seed.setWorkspacePolicy({ workspace: 'client-a', monthlyCapUsd: 1 });
  seed.close();

  const json = runCli(['doctor', '--json', '--db', dbPath]);
  assert.equal(json.status, 0, json.stderr);
  const report = JSON.parse(json.stdout);
  assert.equal(report.version, APP_VERSION);
  assert.equal(report.ok, true);
  const integrity = report.checks.find((c) => c.id === 'sqlite_integrity');
  assert.equal(integrity.status, 'pass');
  assert.deepEqual(integrity.data.integrity, ['ok']);
  assert.equal(integrity.data.counts.workspacePolicies, 1);
  assert.equal(integrity.data.dbPath, dbPath);
  assert.equal(report.checks.find((c) => c.id === 'local_probe').status, 'skip', 'no network without --probe-local');

  const text = runCli(['doctor', '--db', dbPath]);
  assert.equal(text.status, 0, text.stderr);
  assert.match(text.stdout, /AgentRelay doctor v\d+\.\d+\.\d+ — overall: OK/);
  assert.match(text.stdout, /\[PASS\] SQLite ledger integrity: PRAGMA integrity_check: ok/);
  assert.match(text.stdout, /\[SKIP\] Local Tier 1 provider/);

  const exposed = runCli(['doctor', '--json', '--db', dbPath, '--host', '0.0.0.0']);
  assert.equal(exposed.status, 2);
  assert.equal(JSON.parse(exposed.stdout).checks.find((c) => c.id === 'dashboard_auth').status, 'fail');
  const withPw = runCli(['doctor', '--json', '--db', dbPath, '--host', '0.0.0.0'], { AGENTRELAY_PASSWORD: 'x' });
  assert.equal(withPw.status, 2, 'runCli strips AGENTRELAY_PASSWORD from the env');

  const badPath = path.join(dir, 'corrupt.db');
  fs.writeFileSync(badPath, 'this is not a sqlite database '.repeat(40));
  const bad = runCli(['doctor', '--json', '--db', badPath]);
  assert.equal(bad.status, 2);
  const badReport = JSON.parse(bad.stdout);
  assert.equal(badReport.ok, false);
  assert.equal(badReport.checks.find((c) => c.id === 'sqlite_integrity').status, 'fail');
});

test('v0.9.0 doctor HTTP: /api/doctor redacts paths and details when unauthenticated, full report when authenticated or local-only', async () => {
  const dir = tmpDir();
  const dbPath = path.join(dir, 'secret-location.db');
  const hub = createHub({ dbPath });
  hub.setWorkspacePolicy({ workspace: 'secret-client', monthlyCapUsd: 1, notes: 'confidential' });
  const locked = await startServer({ hub, host: '127.0.0.1', port: 0, password: 'pw-doctor' });
  try {
    const res = await fetch(`${locked.url}/api/doctor`);
    assert.equal(res.status, 200);
    const text = await res.text();
    const body = JSON.parse(text);
    assert.equal(body.authRequired, true);
    assert.equal(body.authenticated, false);
    assert.equal(body.redacted, true);
    assert.ok(body.checks.length >= 6);
    for (const c of body.checks) assert.deepEqual(Object.keys(c).sort(), ['id', 'label', 'status']);
    for (const leak of [dir, 'secret-location', 'secret-client', 'confidential', os.homedir()]) {
      assert.ok(!text.includes(leak), `unauthenticated /api/doctor must not leak ${leak}`);
    }

    const authed = await (await fetch(`${locked.url}/api/doctor`, { headers: { Authorization: 'Bearer pw-doctor' } })).json();
    assert.equal(authed.authenticated, true);
    assert.equal(authed.redacted, false);
    assert.equal(authed.checks.find((c) => c.id === 'sqlite_integrity').data.dbPath, dbPath);
    assert.equal(authed.checks.find((c) => c.id === 'dashboard_auth').data.passwordEnabled, true);
    assert.equal(authed.checks.find((c) => c.id === 'local_probe').status, 'skip', 'HTTP doctor never probes the network');
  } finally {
    await locked.close();
  }
  const open = await startServer({ hub, host: '127.0.0.1', port: 0 });
  try {
    const body = await (await fetch(`${open.url}/api/doctor`)).json();
    assert.equal(body.authRequired, false);
    assert.equal(body.checks.find((c) => c.id === 'dashboard_auth').data.localOnly, true);
    assert.equal(body.checks.find((c) => c.id === 'sqlite_integrity').data.dbPath, dbPath);
    const post = await fetch(`${open.url}/api/doctor`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' });
    assert.equal(post.status, 404, 'doctor is GET-only');
  } finally {
    await open.close();
    hub.close();
  }
  assert.deepEqual(Object.keys(redactDoctorReport({ ok: true, status: 'ok', version: '1', generatedAt: 'x', summary: {}, checks: [] })).sort(), [
    'checks',
    'generatedAt',
    'ok',
    'redacted',
    'status',
    'summary',
    'version',
  ]);
});

/* ------------------------------------------------------------------------- */
/* 6. Dashboard XSS guard                                                      */
/* ------------------------------------------------------------------------- */

test('v0.9.0 dashboard: Workspace Spend & Policy card escapes every value and uses only delegated data-action / data-change-action listeners', () => {
  const html = fs.readFileSync(path.join(ROOT, 'src', 'ui', 'index.html'), 'utf8');
  const start = html.indexOf('<section class="sheet" id="v090WorkspaceSection"');
  assert.ok(start > 0, 'card markup present');
  const markup = html.slice(start, html.indexOf('</section>', start));
  const scriptMatch = html.match(/<script id="v090WorkspacePanelScript">([\s\S]*?)<\/script>/);
  assert.ok(scriptMatch, 'card script present');
  const script = scriptMatch[1];

  for (const [label, src] of [
    ['markup', markup],
    ['script', script],
  ]) {
    const inline = src.match(/\son[a-z]+\s*=\s*["'`]/gi) || [];
    assert.deepEqual(inline, [], `no inline on* handlers in v0.9.0 ${label}`);
  }
  assert.doesNotThrow(() => new vm.Script(script, { filename: 'v090WorkspacePanelScript' }));

  for (const action of ['workspace-refresh', 'workspace-policy-save', 'workspace-policy-reset']) assert.ok(markup.includes(`data-action="${action}"`), action);
  assert.ok(markup.includes('data-change-action="workspace-select"'));
  assert.match(script, /data-action="workspace-edit" data-workspace="\$\{esc\(w\.workspace\)\}"/);
  assert.match(script, /document\.addEventListener\('click'/);
  assert.match(script, /document\.addEventListener\('change'/);
  assert.match(script, /const esc = /);
  assert.doesNotMatch(script, /style="[^"]*\$\{/);
  assert.match(script, /api\('\/api\/workspaces\/policy', \{ method: 'POST'/);

  // Every ${...} interpolation inside an HTML template string goes through esc() / a helper that does
  const allowedHelpers = /^\$\{(esc\(|capCell\(|policyCell\(|cls\}|tags\.join|notes\}|workspaces\s*\.map)/;
  const htmlTemplates = script.match(/`[^`]*<[a-z][^`]*`/gi) || [];
  assert.ok(htmlTemplates.length >= 5);
  for (const tpl of htmlTemplates) {
    for (const interp of tpl.match(/\$\{[^}]*\}?/g) || []) {
      assert.match(interp, allowedHelpers, `unescaped interpolation ${interp} in ${tpl.slice(0, 80)}`);
    }
  }

  // Behavioural check: a hostile workspace name / note renders inert
  const hostile = '<img src=x onerror=alert(1)>"\'&';
  const escFn = new Function(`${script.match(/const HTML_ESCAPES = [^\n]+/)[0]}\n${script.match(/const esc = [^\n]+/)[0]}\nreturn esc;`)();
  const out = escFn(hostile);
  assert.ok(!/[<>"']/.test(out));
  assert.equal(out, '&lt;img src=x onerror=alert(1)&gt;&quot;&#39;&amp;');
});

/* ------------------------------------------------------------------------- */
/* 7. Version consistency                                                     */
/* ------------------------------------------------------------------------- */

test('v0.9.0 version is bumped consistently (package.json, APP_VERSION, MCP serverInfo, export, README) with zero dependencies', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  const [major, minor] = pkg.version.split('.').map(Number);
  assert.ok(major > 0 || minor >= 9, `version ${pkg.version} is at least 0.9.0`);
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

  // doctor.mjs uses only node: built-ins and local modules
  const doctorSrc = fs.readFileSync(path.join(ROOT, 'src', 'doctor.mjs'), 'utf8');
  for (const [, spec] of doctorSrc.matchAll(/^import .* from '([^']+)';$/gm)) assert.ok(spec.startsWith('./') || spec.startsWith('node:'), spec);

  const readme = fs.readFileSync(path.join(ROOT, 'README.md'), 'utf8');
  assert.match(readme, /## What's new in v0\.9\.0/);
  for (const name of NEW_TOOLS) assert.ok(readme.includes(`\`${name}\``), `README documents ${name}`);
  for (const s of ['agentrelay doctor', '/api/workspaces/policy', '/api/doctor']) assert.ok(readme.includes(s), s);
});
