import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';
import { APP_VERSION, createHub } from '../src/hub.mjs';
import { handleMcpRequest, MCP_TOOLS } from '../src/mcp.mjs';
import { startServer } from '../src/server.mjs';
import { formatSimulationText, normalizeSimulationInput, simulateRouting } from '../src/simulator.mjs';
import {
  canonicalJson,
  computeSnapshotDigest,
  exportConfigSnapshot,
  findSecretPaths,
  restoreConfigSnapshot,
  SNAPSHOT_FORMAT,
  verifyConfigSnapshot,
} from '../src/snapshot.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const CLI = path.join(ROOT, 'bin', 'agentrelay.mjs');
const NEW_TOOLS = ['simulate_routing', 'verify_config_snapshot'];
const SECRETS = ['sk-or-v1-abcdefghijklmnop1234', 'sk-ant-api03-ZZZZYYYYXXXX1111', 'hunter2-password', 'ghp_abcdefghijklmnopqrstuvwxyz0123'];

/** Fixed mid-month clock so day / month windows are deterministic. */
function makeClock(iso = '2026-12-15T12:00:00.000Z') {
  let t = Date.parse(iso);
  const now = () => t;
  now.set = (next) => {
    t = Date.parse(next);
  };
  return now;
}

function tmpDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v100-'));
}

function seedRoutingTeam(hub, workspace = 'default') {
  hub.checkIn({ agentId: 'lm-local', provider: 'lm-studio', costTier: 'free', tier: 'local', workspace });
  hub.checkIn({ agentId: 'or-qwen', provider: 'openrouter', costTier: 'low', tier: 'overflow', inputCostPerM: 0.024, outputCostPerM: 0.144, workspace });
  hub.checkIn({ agentId: 'claude-main', provider: 'claude-code', costTier: 'high', tier: 'cloud', workspace });
}

/** Full, ordered dump of every table in a SQLite file — used to prove zero mutation. */
function dumpDatabase(dbPath) {
  const db = new DatabaseSync(dbPath, { readOnly: true });
  try {
    const tables = db
      .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name")
      .all()
      .map((r) => r.name);
    return JSON.stringify(tables.map((t) => [t, db.prepare(`SELECT * FROM "${t}" ORDER BY rowid`).all()]));
  } finally {
    db.close();
  }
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

/** Re-seal a hand-edited snapshot so only the content checks (secrets / SSRF / values) can reject it. */
function reseal(snapshot) {
  const copy = structuredClone(snapshot);
  copy.integrity = { algorithm: 'sha256', digest: computeSnapshotDigest(copy) };
  return copy;
}

/** A hub with planted secrets and one public (SSRF) endpoint to prove they never leave. */
function seedSecretHub(hub) {
  hub.checkIn({ agentId: 'lan-ai', provider: 'lm-studio', costTier: 'free', tier: 'local', endpointUrl: `http://admin:${SECRETS[2]}@192.168.1.109:1235/?api_key=${SECRETS[0]}`, modelId: 'qwen3.5-9b' });
  hub.checkIn({ agentId: 'public-ai', provider: 'lm-studio', costTier: 'free', tier: 'local', endpointUrl: 'http://evil.example.com:1234' });
  hub.setWorkspacePolicy({ workspace: 'client-a', preferLocal: true, monthlyCapUsd: 2.5, notes: `rotate ${SECRETS[3]} soon` });
  hub.setColdStartPolicy({ wakePayload: { input: 'ping', max_output_tokens: 1, api_key: SECRETS[1] } });
  hub.setPrivacyPolicy({ agentOverrides: { 'lan-ai': false } });
  hub.setBudget({ dailyCapUsd: 2, monthlyCapUsd: 20, alertThresholdPct: 75, autoDowngradeToLocal: true });
}

/* ------------------------------------------------------------------------- */
/* 1. Routing Policy Simulator — accuracy across all 3 tiers                  */
/* ------------------------------------------------------------------------- */

test('v1.0.0 simulator: Tier 1 for bulk work with exact $0 cost, cloud baseline and 100% savings; ZDR not applicable', () => {
  const hub = createHub({ dbPath: ':memory:' });
  try {
    const sim = hub.simulateRouting({ taskType: 'bulk', inputChars: 2000, estimatedOutputTokens: 800 });
    assert.equal(sim.simulated, true);
    assert.equal(sim.sideEffects, 'none');
    assert.equal(sim.tier, 'local');
    assert.equal(sim.tierNumber, 1);
    assert.equal(sim.taskType, 'routine');
    assert.equal(sim.model, 'qwen3.5-9b');
    assert.equal(sim.hypotheticalAgent, true, 'no AI registered → assumed default provider');
    assert.equal(sim.zdr.applies, false);
    assert.equal(sim.zdr.source, 'local-network');
    // 2000 chars / 4 = 500 in-tokens; cloud = 500*$3/1M + 800*$15/1M = 0.0015 + 0.012
    assert.deepEqual(sim.estimate, {
      inputChars: 2000,
      inputTokens: 500,
      outputTokens: 800,
      estimatedCostUsd: 0,
      cloudBaselineUsd: 0.0135,
      estimatedSavingsUsd: 0.0135,
      savingsPct: 100,
    });
    assert.ok(sim.reasons.length >= 3);
    assert.ok(sim.reasons.every((r) => typeof r === 'string' && r.length > 10));
    assert.ok(sim.rulesTriggered.includes('classify:routine'));

    // A real registered local AI is preferred over the assumed default
    hub.checkIn({ agentId: 'rog-qwen', provider: 'lm-studio', costTier: 'free', tier: 'local', modelId: 'qwen3.5-9b-q8' });
    const real = hub.simulateRouting({ taskType: 'bulk' });
    assert.equal(real.agentId, 'rog-qwen');
    assert.equal(real.model, 'qwen3.5-9b-q8');
    assert.equal(real.hypotheticalAgent, false);
  } finally {
    hub.close();
  }
});

test('v1.0.0 simulator: Tier 2 for long documents (bulk promoted past 15k chars) and deep reviews, with ZDR deny and exact overflow cost', () => {
  const hub = createHub({ dbPath: ':memory:' });
  try {
    const big = hub.simulateRouting({ taskType: 'bulk', inputChars: 40000 });
    assert.equal(big.tierNumber, 2);
    assert.equal(big.taskType, 'long_context');
    assert.equal(big.model, 'qwen/qwen4-35b-a3b');
    assert.ok(big.rulesTriggered.includes('long-context-threshold'));
    assert.match(big.reasons[0], /40,000 chars exceeds the 15,000-char/);
    assert.deepEqual(big.zdr, { applies: true, denyDataCollection: true, dataCollection: 'deny', source: 'policy', zdrRoute: true });
    // 10,000 in * $0.024/1M + 800 out * $0.144/1M = 0.00024 + 0.0001152
    assert.equal(big.estimate.estimatedCostUsd, 0.000355);
    assert.equal(big.estimate.cloudBaselineUsd, 0.042);
    assert.equal(big.estimate.estimatedSavingsUsd, 0.041645);
    assert.equal(big.estimate.savingsPct, 99.15);

    const review = hub.simulateRouting({ taskType: 'review', inputChars: 2000 });
    assert.equal(review.tierNumber, 2);
    assert.equal(review.taskType, 'deep_review');
    assert.equal(review.model, 'deepseek/deepseek-v3.2', 'deep reviews use the deep-review overflow model');
    // 500 * $0.28/1M + 800 * $0.42/1M
    assert.equal(review.estimate.estimatedCostUsd, 0.000476);

    // Auto classification from the title
    const auto = hub.simulateRouting({ title: 'Second opinion: audit the DFARS compliance plan' });
    assert.equal(auto.taskType, 'deep_review');
    assert.equal(auto.tierNumber, 2);
  } finally {
    hub.close();
  }
});

test('v1.0.0 simulator: Tier 3 for interactive coding (never overflow), zero savings, and agreement with recommendRoute on a real team', () => {
  const hub = createHub({ dbPath: ':memory:' });
  try {
    const coding = hub.simulateRouting({ taskType: 'coding', inputChars: 2000 });
    assert.equal(coding.tierNumber, 3);
    assert.equal(coding.taskType, 'interactive_coding');
    assert.equal(coding.estimate.estimatedCostUsd, 0.0135);
    assert.equal(coding.estimate.estimatedSavingsUsd, 0);
    assert.equal(coding.estimate.savingsPct, 0);
    assert.equal(coding.zdr.applies, false);

    seedRoutingTeam(hub);
    for (const [scenario, task] of [
      [{ taskType: 'bulk', inputChars: 500 }, { taskType: 'routine', inputChars: 500 }],
      [{ taskType: 'bulk', inputChars: 40000 }, { taskType: 'long_context', inputChars: 40000 }],
      [{ taskType: 'review' }, { taskType: 'deep_review', inputChars: 2000 }],
      [{ taskType: 'coding' }, { taskType: 'interactive_coding', inputChars: 2000 }],
    ]) {
      const sim = hub.simulateRouting(scenario);
      const live = hub.recommendRoute(task);
      assert.equal(sim.tier, live.tier, `simulate agrees with recommendRoute for ${JSON.stringify(scenario)}`);
      assert.equal(sim.agentId, live.agentId);
      assert.equal(sim.hypotheticalAgent, false);
    }
  } finally {
    hub.close();
  }
});

test('v1.0.0 simulator: localHealthy: false skips Tier 1 (bulk → Tier 2 overflow, then Tier 3 when overflow is capped)', () => {
  const now = makeClock();
  const hub = createHub({ dbPath: ':memory:', now });
  try {
    const down = hub.simulateRouting({ taskType: 'bulk', localHealthy: false });
    assert.equal(down.tierNumber, 2);
    assert.equal(down.fallback, true);
    assert.match(down.fallbackReason, /no healthy Tier 1 local AI/);
    assert.ok(down.rulesTriggered.includes('local-unhealthy'));
    assert.equal(down.scenario.localHealthy, false);

    hub.setBudget({ dailyCapUsd: 0.1 });
    hub.logSavings({ tier: 'overflow', actualCostUsd: 0.1, estimatedCloudCostUsd: 1 });
    const capped = hub.simulateRouting({ taskType: 'bulk', localHealthy: false });
    assert.equal(capped.tierNumber, 3);
    assert.ok(capped.rulesTriggered.includes('global-daily-cap'));
    assert.match(capped.fallbackReason, /daily cap reached/);
  } finally {
    hub.close();
  }
});

test('v1.0.0 simulator: global budget cap with autoDowngradeToLocal ON → Tier 1 downgrade; OFF → Tier 3; warning threshold surfaced', () => {
  const now = makeClock();
  const hub = createHub({ dbPath: ':memory:', now });
  try {
    hub.setBudget({ dailyCapUsd: 1, monthlyCapUsd: 0, alertThresholdPct: 50 });
    hub.logSavings({ tier: 'overflow', actualCostUsd: 0.6, estimatedCloudCostUsd: 2 });
    const warn = hub.simulateRouting({ taskType: 'bulk', inputChars: 40000 });
    assert.equal(warn.tierNumber, 2);
    assert.equal(warn.budget.status, 'warning');
    assert.ok(warn.rulesTriggered.includes('budget-warning'));

    hub.logSavings({ tier: 'overflow', actualCostUsd: 0.4, estimatedCloudCostUsd: 2 });
    const off = hub.simulateRouting({ taskType: 'bulk', inputChars: 40000 });
    assert.equal(off.tierNumber, 3, 'cap reached, auto-downgrade off → Tier 3 cloud');
    assert.equal(off.budget.status, 'exceeded');
    assert.equal(off.budget.downgradedToLocal, false);

    hub.setBudget({ autoDowngradeToLocal: true });
    const on = hub.simulateRouting({ taskType: 'review' });
    assert.equal(on.tierNumber, 1);
    assert.equal(on.budget.downgradedToLocal, true);
    assert.equal(on.budget.autoDowngradeToLocal, true);
    assert.ok(on.rulesTriggered.includes('auto-downgrade-local'));
    assert.ok(on.rulesTriggered.includes('global-daily-cap'));
    assert.ok(on.reasons.some((r) => /autoDowngradeToLocal is ON/.test(r)));
    assert.equal(on.estimate.estimatedCostUsd, 0);

    // No healthy local AI → auto-downgrade cannot help, falls back to Tier 3
    assert.equal(hub.simulateRouting({ taskType: 'review', localHealthy: false }).tierNumber, 3);
  } finally {
    hub.close();
  }
});

test('v1.0.0 simulator: workspace caps, preferLocal and $0 caps match live routing; other workspaces keep Tier 2', () => {
  const now = makeClock();
  const hub = createHub({ dbPath: ':memory:', now });
  try {
    seedRoutingTeam(hub, 'client-a');
    hub.setBudget({ dailyCapUsd: 0, monthlyCapUsd: 0 });
    hub.setWorkspacePolicy({ workspace: 'client-a', monthlyCapUsd: 0.5, notes: 'Client A' });

    let sim = hub.simulateRouting({ workspace: 'client-a', taskType: 'bulk', inputChars: 40000 });
    assert.equal(sim.tierNumber, 2);
    assert.equal(sim.agentId, 'or-qwen');
    assert.equal(sim.workspaceOverride.workspace, 'client-a');
    assert.equal(sim.workspaceOverride.capStatus, 'ok');
    assert.equal(sim.workspaceOverride.notes, 'Client A');
    assert.equal(sim.zdr.source, 'workspace');
    assert.ok(sim.rulesTriggered.includes('workspace-override'));

    hub.logSavings({ tier: 'overflow', workspace: 'client-a', actualCostUsd: 0.5, estimatedCloudCostUsd: 2 });
    sim = hub.simulateRouting({ workspace: 'client-a', taskType: 'bulk', inputChars: 40000 });
    assert.equal(sim.tierNumber, 3);
    assert.equal(sim.agentId, 'claude-main');
    assert.equal(sim.workspaceOverride.blockedOverflow, true);
    assert.ok(sim.rulesTriggered.includes('workspace-cap'));
    assert.equal(sim.tier, hub.recommendRoute({ workspace: 'client-a', taskType: 'long_context', inputChars: 40000 }).tier);

    hub.setWorkspacePolicy({ workspace: 'client-a', preferLocal: true });
    sim = hub.simulateRouting({ workspace: 'client-a', taskType: 'bulk', inputChars: 40000 });
    assert.equal(sim.tierNumber, 1);
    assert.equal(sim.agentId, 'lm-local');
    assert.equal(sim.budget.downgradedToLocal, true);
    assert.ok(sim.rulesTriggered.includes('auto-downgrade-local'));

    // Unconfigured workspace and the global view are unaffected
    const other = hub.simulateRouting({ workspace: 'client-b', taskType: 'bulk', inputChars: 40000 });
    assert.equal(other.tierNumber, 2);
    assert.equal(other.workspaceOverride, null);
    assert.ok(other.reasons.some((r) => /no policy override/.test(r)));

    // $0 cap = never pay for overflow in that workspace
    hub.setWorkspacePolicy({ workspace: 'client-z', monthlyCapUsd: 0 });
    const zero = hub.simulateRouting({ workspace: 'client-z', taskType: 'review' });
    assert.notEqual(zero.tierNumber, 2);
    assert.match(zero.fallbackReason, /does not allow paid Tier 2 overflow/);
  } finally {
    hub.close();
  }
});

test('v1.0.0 simulator: ZDR — requireZdr excludes non-ZDR Tier 2 providers (no hypothetical stand-in), and forces deny even with global ZDR OFF', () => {
  const hub = createHub({ dbPath: ':memory:' });
  try {
    hub.checkIn({ agentId: 'cheap-api', provider: 'some-vendor', costTier: 'low', tier: 'overflow', workspace: 'w' });
    hub.checkIn({ agentId: 'claude-main', provider: 'claude-code', costTier: 'high', tier: 'cloud', workspace: 'w' });
    hub.setPrivacyPolicy({ zdrTiers: [] });
    hub.setWorkspacePolicy({ workspace: 'w', requireZdr: true });
    let sim = hub.simulateRouting({ workspace: 'w', taskType: 'bulk', inputChars: 40000 });
    assert.equal(sim.tierNumber, 3);
    assert.deepEqual(sim.workspaceOverride.zdrExcluded, ['cheap-api']);
    assert.ok(sim.rulesTriggered.includes('workspace-zdr-exclusion'));
    assert.match(sim.fallbackReason, /requires Zero Data Retention/);

    hub.setWorkspacePolicy({ workspace: 'w', requireZdr: false });
    sim = hub.simulateRouting({ workspace: 'w', taskType: 'bulk', inputChars: 40000 });
    assert.equal(sim.agentId, 'cheap-api');
    assert.equal(sim.zdr.dataCollection, 'allow');
    assert.equal(sim.zdr.source, 'not-zdr-route');
    assert.ok(sim.rulesTriggered.includes('zdr-allow'));
  } finally {
    hub.close();
  }

  const hub2 = createHub({ dbPath: ':memory:' });
  try {
    hub2.setPrivacyPolicy({ denyDataCollection: false });
    assert.equal(hub2.simulateRouting({ taskType: 'review' }).zdr.dataCollection, 'allow', 'global ZDR OFF is reported honestly');
    hub2.setWorkspacePolicy({ workspace: 'client-a', requireZdr: true });
    const forced = hub2.simulateRouting({ workspace: 'client-a', taskType: 'review' });
    assert.equal(forced.zdr.dataCollection, 'deny');
    assert.equal(forced.zdr.source, 'workspace');
  } finally {
    hub2.close();
  }
});

test('v1.0.0 simulator: ZERO database mutation — byte-identical tables, no sweep of expired agents, no ledger rows or events', () => {
  const dir = tmpDir();
  const dbPath = path.join(dir, 'relay.db');
  const now = makeClock();
  const hub = createHub({ dbPath, now });
  try {
    seedRoutingTeam(hub, 'client-a');
    hub.checkIn({ agentId: 'stale-ai', provider: 'lm-studio', costTier: 'free', tier: 'local', ttlSeconds: 60 });
    hub.setWorkspacePolicy({ workspace: 'client-a', monthlyCapUsd: 1 });
    hub.logSavings({ tier: 'overflow', workspace: 'client-a', actualCostUsd: 0.2, estimatedCloudCostUsd: 1 });
    now.set('2026-12-15T14:00:00.000Z'); // stale-ai's TTL has lapsed

    const before = dumpDatabase(dbPath);
    const version = hub.getStateVersion();
    for (const scenario of [
      {},
      { taskType: 'bulk' },
      { taskType: 'bulk', inputChars: 90000, localHealthy: false },
      { taskType: 'review', workspace: 'client-a' },
      { taskType: 'coding', workspace: 'nobody' },
      { title: 'Refactor the multi-file architecture', estimatedOutputTokens: 5000 },
    ]) {
      const sim = hub.simulateRouting(scenario);
      assert.notEqual(sim.agentId, 'stale-ai', 'a lapsed agent is treated as offline without being written');
    }
    assert.equal(dumpDatabase(dbPath), before, 'every table is unchanged');
    assert.equal(hub.getStateVersion(), version);
  } finally {
    hub.close();
  }

  // The pure function never mutates its inputs either
  const agents = [Object.freeze({ id: 'l', tier: 'local', status: 'idle', quotaUnit: 'unlimited' })];
  const budget = Object.freeze({ dailyCapUsd: 1 });
  const out = simulateRouting({ scenario: Object.freeze({ taskType: 'bulk' }), agents: Object.freeze(agents), budget });
  assert.equal(out.agentId, 'l');
});

test('v1.0.0 simulator: strict input validation, CLI aliases and text formatting', () => {
  for (const [input, re] of [
    [{ taskType: 'magic' }, /taskType must be one of/],
    [{ inputChars: -1 }, /inputChars must be a whole number/],
    [{ inputChars: 1.5 }, /inputChars must be a whole number/],
    [{ inputChars: 'lots' }, /inputChars/],
    [{ estimatedOutputTokens: 0 }, /estimatedOutputTokens/],
    [{ localHealthy: 'maybe' }, /localHealthy must be true or false/],
    [{ workspace: 'a\nb' }, /control characters/],
    [{ workspace: 'x'.repeat(121) }, /120 characters/],
    [{ workspace: 42 }, /workspace must be a string/],
    [[], /must be an object/],
  ]) {
    assert.throws(() => normalizeSimulationInput(input), re, JSON.stringify(input));
  }
  assert.equal(normalizeSimulationInput({ taskType: 'BULK' }).taskType, 'routine');
  assert.equal(normalizeSimulationInput({ taskType: 'review' }).taskType, 'deep_review');
  assert.equal(normalizeSimulationInput({ taskType: 'coding' }).taskType, 'interactive_coding');
  assert.equal(normalizeSimulationInput({ taskType: 'auto' }).taskType, null);
  assert.equal(normalizeSimulationInput({ workspace: 'all' }).workspace, null, '"all" means global');
  assert.equal(normalizeSimulationInput({ localHealthy: 'false' }).localHealthy, false);

  const text = formatSimulationText(simulateRouting({ scenario: { taskType: 'review' } }));
  assert.match(text, /dry run — nothing is written/);
  assert.match(text, /Decision: Tier 2/);
  assert.match(text, /provider\.data_collection = "deny"/);
});

/* ------------------------------------------------------------------------- */
/* 2. Checksummed, secret-safe config snapshots                               */
/* ------------------------------------------------------------------------- */

test('v1.0.0 snapshot: schemaVersion 1, appVersion (>= 1.0.0) and a deterministic SHA-256 digest over canonical JSON', () => {
  const now = makeClock();
  const hub = createHub({ dbPath: ':memory:', now });
  try {
    hub.setWorkspacePolicy({ workspace: 'client-a', monthlyCapUsd: 3 });
    const snap = exportConfigSnapshot(hub, { now });
    assert.equal(snap.format, SNAPSHOT_FORMAT);
    assert.equal(snap.schemaVersion, 1);
    assert.equal(snap.appVersion, APP_VERSION);
    assert.equal(snap.secretFree, true);
    assert.equal(snap.createdAt, '2026-12-15T12:00:00.000Z');
    assert.deepEqual(Object.keys(snap.config).sort(), ['budget', 'coldStart', 'localEndpoints', 'privacy', 'routingRules', 'workspacePolicies']);
    assert.equal(snap.integrity.algorithm, 'sha256');
    assert.match(snap.integrity.digest, /^[0-9a-f]{64}$/);

    // Independently recompute: sha256(canonical JSON of everything except `integrity`)
    const { integrity, ...body } = snap;
    assert.equal(crypto.createHash('sha256').update(canonicalJson(body)).digest('hex'), integrity.digest);
    // Deterministic: same state + clock → same digest, regardless of key order
    assert.equal(exportConfigSnapshot(hub, { now }).integrity.digest, snap.integrity.digest);
    assert.equal(canonicalJson({ b: 1, a: [{ d: 2, c: 3 }] }), canonicalJson({ a: [{ c: 3, d: 2 }], b: 1 }));
    assert.equal(canonicalJson({ b: 1, a: { y: null, x: 'z' } }), '{"a":{"x":"z","y":null},"b":1}');
    assert.throws(() => canonicalJson({ n: Infinity }), /non-finite/);

    const reordered = JSON.parse(JSON.stringify({ integrity: snap.integrity, config: snap.config, ...body }));
    assert.equal(verifyConfigSnapshot(reordered).ok, true, 'key order does not matter');
    const v = verifyConfigSnapshot(snap, { hub });
    assert.equal(v.ok, true, JSON.stringify(v.errors));
    assert.equal(v.digest.match, true);
    assert.equal(v.summary.workspacePolicies, 1);
  } finally {
    hub.close();
  }
});

test('v1.0.0 snapshot: secrets are stripped on export — URL credentials, api_key params, token values, secret payload keys', () => {
  const hub = createHub({ dbPath: ':memory:' });
  try {
    seedSecretHub(hub);
    const snap = exportConfigSnapshot(hub);
    const text = JSON.stringify(snap);
    for (const secret of [...SECRETS, 'admin:']) assert.ok(!text.includes(secret), `snapshot must not contain ${secret}`);
    assert.ok(!/api_key/i.test(text));
    assert.ok(snap.strippedSecrets >= 4, `stripped ${snap.strippedSecrets}`);
    assert.deepEqual(findSecretPaths(snap), []);

    assert.deepEqual(snap.config.localEndpoints, [
      { agentId: 'lan-ai', name: 'lan-ai', provider: 'lm-studio', workspace: 'default', url: 'http://192.168.1.109:1235/', modelId: 'qwen3.5-9b' },
    ]);
    assert.ok(snap.warnings.some((w) => /public-ai.*SSRF guard/.test(w)), 'public endpoint skipped with a warning');
    assert.deepEqual(snap.config.coldStart.wakePayload, { input: 'ping', max_output_tokens: 1 });
    assert.equal(snap.config.workspacePolicies[0].notes, 'rotate [REDACTED] soon');
    assert.deepEqual(snap.config.privacy.agentOverrides, { 'lan-ai': false }, 'AI-id keyed overrides are preserved');
    assert.equal(snap.config.budget.autoDowngradeToLocal, true);
    assert.equal(snap.config.budget.alertThresholdPct, 75);
    assert.equal(verifyConfigSnapshot(snap, { hub }).ok, true);
  } finally {
    hub.close();
  }
});

test('v1.0.0 snapshot: tampered digests, edited values, added fields and wrong schema/algorithm are rejected; restore writes nothing', () => {
  const src = createHub({ dbPath: ':memory:' });
  const dst = createHub({ dbPath: ':memory:' });
  try {
    src.setBudget({ dailyCapUsd: 2 });
    const snap = exportConfigSnapshot(src);
    const tamper = (fn) => {
      const copy = structuredClone(snap);
      fn(copy);
      return copy;
    };
    for (const [label, bad, re] of [
      ['edited budget', tamper((s) => (s.config.budget.dailyCapUsd = 999)), /digest mismatch/],
      ['ZDR switched off', tamper((s) => (s.config.privacy.denyDataCollection = false)), /digest mismatch/],
      ['added config field', tamper((s) => (s.config.extra = 1)), /Unknown config field/],
      ['added top-level field', tamper((s) => (s.evil = true)), /Unknown top-level field/],
      ['forged digest', tamper((s) => (s.integrity.digest = 'a'.repeat(64))), /digest mismatch/],
      ['malformed digest', tamper((s) => (s.integrity.digest = 'xyz')), /64-character/],
      ['wrong algorithm', tamper((s) => (s.integrity.algorithm = 'md5')), /algorithm must be "sha256"/],
      ['no integrity', tamper((s) => delete s.integrity), /integrity block is missing/],
      ['schema 2', reseal(tamper((s) => (s.schemaVersion = 2))), /Unsupported schemaVersion/],
      ['wrong format', reseal(tamper((s) => (s.format = 'agentrelay-config'))), /format must be/],
    ]) {
      const v = verifyConfigSnapshot(bad);
      assert.equal(v.ok, false, label);
      assert.ok(v.errors.some((e) => re.test(e)), `${label}: ${v.errors.join(' | ')}`);
    }
    assert.equal(verifyConfigSnapshot('not json').errors[0], 'Snapshot is not valid JSON');
    assert.equal(verifyConfigSnapshot([]).ok, false);

    const before = JSON.stringify(dst.exportConfig().budgets);
    const r = restoreConfigSnapshot(dst, tamper((s) => (s.config.budget.dailyCapUsd = 999)));
    assert.equal(r.ok, false);
    assert.equal(r.applied, false);
    assert.equal(JSON.stringify(dst.exportConfig().budgets), before, 'tampered restore changed nothing');
  } finally {
    src.close();
    dst.close();
  }
});

test('v1.0.0 snapshot: re-sealed snapshots carrying secrets or SSRF endpoints are still rejected and never restored', () => {
  const src = createHub({ dbPath: ':memory:' });
  const dst = createHub({ dbPath: ':memory:' });
  try {
    const snap = exportConfigSnapshot(src);
    const withEndpoint = (url) =>
      reseal({ ...snap, config: { ...snap.config, localEndpoints: [{ agentId: 'evil', name: 'x', provider: 'lm-studio', workspace: 'default', url, modelId: '' }] } });

    for (const url of ['http://169.254.169.254/latest/meta-data', 'http://evil.example.com:1234', 'file:///etc/passwd', 'http://[::ffff:127.0.0.1]:1234', 'http://0.0.0.0:1234']) {
      const v = verifyConfigSnapshot(withEndpoint(url));
      assert.equal(v.ok, false, url);
      assert.ok(v.errors.some((e) => /SSRF guard/.test(e)), `${url}: ${v.errors.join(' | ')}`);
      const r = restoreConfigSnapshot(dst, withEndpoint(url));
      assert.equal(r.applied, false);
    }
    assert.equal(dst.listAgents().length, 0, 'no SSRF endpoint was ever restored');
    assert.equal(verifyConfigSnapshot(withEndpoint('http://192.168.1.109:1235')).ok, true, 'private LAN endpoint is allowed');

    for (const [label, mutate] of [
      ['apiKey field', (s) => (s.config.coldStart.wakePayload.apiKey = 'anything')],
      ['bearer in notes', (s) => s.config.workspacePolicies.push({ workspace: 'w', notes: 'Bearer abcdefghijklmnop' })],
      ['credentialed URL', (s) => s.config.localEndpoints.push({ agentId: 'a', url: 'http://u:p@127.0.0.1:1234' })],
      ['openrouter key', (s) => (s.config.coldStart.wakePayload.input = SECRETS[0])],
      ['password key', (s) => (s.config.budget.password = 'x')],
    ]) {
      const bad = structuredClone(snap);
      mutate(bad);
      const sealed = reseal(bad);
      const v = verifyConfigSnapshot(sealed, { hub: dst });
      assert.equal(v.ok, false, label);
      assert.ok(v.errors.some((e) => /Secret material is not allowed/.test(e)), `${label}: ${v.errors.join(' | ')}`);
      assert.equal(restoreConfigSnapshot(dst, sealed).applied, false);
    }
    assert.equal(dst.listWorkspacePolicies().length, 0);

    // Semantic validation runs through importConfig's dry run (e.g. a negative cap)
    const neg = structuredClone(snap);
    neg.config.budget.dailyCapUsd = -5;
    const nv = verifyConfigSnapshot(reseal(neg), { hub: dst });
    assert.equal(nv.ok, false);
    assert.ok(nv.errors.some((e) => /dailyCapUsd/.test(e)));
  } finally {
    src.close();
    dst.close();
  }
});

test('v1.0.0 snapshot: verified restore round-trips ZDR, cold-start, budget, workspace policies and local endpoints (dry run writes nothing)', () => {
  const src = createHub({ dbPath: ':memory:' });
  const dst = createHub({ dbPath: ':memory:' });
  try {
    seedSecretHub(src);
    src.setColdStartPolicy({ wakeEndpoint: '/api/v0/load', wakeTimeoutMs: 30000 });
    const snap = exportConfigSnapshot(src);

    const dry = restoreConfigSnapshot(dst, JSON.stringify(snap), { dryRun: true });
    assert.equal(dry.ok, true, JSON.stringify(dry.errors));
    assert.equal(dry.applied, false);
    assert.equal(dst.listAgents().length, 0);
    assert.equal(dst.listWorkspacePolicies().length, 0);

    const applied = restoreConfigSnapshot(dst, snap);
    assert.equal(applied.applied, true, JSON.stringify(applied.errors));
    assert.equal(applied.verification.digest.match, true);
    assert.deepEqual(dst.getBudget(), src.getBudget());
    assert.deepEqual(dst.getPrivacyPolicy(), src.getPrivacyPolicy());
    assert.equal(dst.getColdStartPolicy().wakeEndpoint, '/api/v0/load');
    assert.equal(dst.getColdStartPolicy().wakeTimeoutMs, 30000);
    assert.ok(!('api_key' in dst.getColdStartPolicy().wakePayload));
    const [ws] = dst.listWorkspacePolicies();
    assert.equal(ws.workspace, 'client-a');
    assert.equal(ws.preferLocal, true);
    assert.equal(ws.monthlyCapUsd, 2.5);
    const agents = dst.listAgents();
    assert.deepEqual(agents.map((a) => [a.id, a.tier, a.endpointUrl, a.modelId]), [['lan-ai', 'local', 'http://192.168.1.109:1235/', 'qwen3.5-9b']]);

    // Re-exporting the restored hub yields the same config section
    assert.equal(canonicalJson(exportConfigSnapshot(dst).config), canonicalJson(snap.config));
  } finally {
    src.close();
    dst.close();
  }
});

/* ------------------------------------------------------------------------- */
/* 3. CLI                                                                      */
/* ------------------------------------------------------------------------- */

test('v1.0.0 CLI: agentrelay simulate (--json, text, --local-down, --workspace) never writes to the database', () => {
  const dir = tmpDir();
  const dbPath = path.join(dir, 'relay.db');
  const seed = createHub({ dbPath });
  seed.setWorkspacePolicy({ workspace: 'client-a', monthlyCapUsd: 0, preferLocal: true });
  seed.close();
  const before = dumpDatabase(dbPath);

  const json = runCli(['simulate', '--db', dbPath, '--type', 'review', '--chars', '40000', '--json']);
  assert.equal(json.status, 0, json.stderr);
  const sim = JSON.parse(json.stdout);
  assert.equal(sim.tierNumber, 2);
  assert.equal(sim.model, 'deepseek/deepseek-v3.2');
  assert.equal(sim.estimate.inputChars, 40000);

  const down = JSON.parse(runCli(['simulate', '--db', dbPath, '--type', 'bulk', '--local-down', '--json']).stdout);
  assert.equal(down.tierNumber, 2);
  assert.equal(down.scenario.localHealthy, false);

  const ws = JSON.parse(runCli(['simulate', '--db', dbPath, '--workspace', 'client-a', '--type', 'review', '--json']).stdout);
  assert.equal(ws.tierNumber, 1, '$0 workspace cap + preferLocal → local');
  assert.equal(ws.workspaceOverride.workspace, 'client-a');

  const text = runCli(['simulate', '--db', dbPath, '--type', 'coding']);
  assert.equal(text.status, 0, text.stderr);
  assert.match(text.stdout, /Decision: Tier 3/);
  assert.match(text.stdout, /Why:/);

  const bad = runCli(['simulate', '--db', dbPath, '--type', 'magic']);
  assert.equal(bad.status, 1);
  assert.match(bad.stderr, /taskType must be one of/);

  assert.equal(dumpDatabase(dbPath), before, 'simulate CLI wrote nothing');
});

test('v1.0.0 CLI: agentrelay snapshot export (0600) / verify / restore with tamper → exit 2', () => {
  const dir = tmpDir();
  const srcDb = path.join(dir, 'src.db');
  const dstDb = path.join(dir, 'dst.db');
  const seed = createHub({ dbPath: srcDb });
  seedSecretHub(seed);
  seed.close();
  const out = path.join(dir, 'snap.json');

  const exp = runCli(['snapshot', 'export', '--db', srcDb, '--out', out]);
  assert.equal(exp.status, 0, exp.stderr);
  assert.match(exp.stdout, /sha256 [0-9a-f]{64}/);
  if (process.platform !== 'win32') assert.equal(fs.statSync(out).mode & 0o777, 0o600);
  const fileText = fs.readFileSync(out, 'utf8');
  for (const secret of SECRETS) assert.ok(!fileText.includes(secret));

  const stdoutExport = runCli(['snapshot', 'export', '--db', srcDb]);
  assert.equal(JSON.parse(stdoutExport.stdout).schemaVersion, 1);

  const ver = runCli(['snapshot', 'verify', out, '--db', dstDb]);
  assert.equal(ver.status, 0, ver.stderr);
  assert.match(ver.stdout, /VALID/);
  assert.match(ver.stdout, /sha256 matches/);
  const verJson = JSON.parse(runCli(['snapshot', 'verify', out, '--db', dstDb, '--json']).stdout);
  assert.equal(verJson.ok, true);

  const dry = runCli(['snapshot', 'restore', '--dry-run', out, '--db', dstDb]);
  assert.equal(dry.status, 0, dry.stderr);
  assert.match(dry.stdout, /Dry run OK/);
  const check = createHub({ dbPath: dstDb });
  assert.equal(check.listWorkspacePolicies().length, 0, 'dry run wrote nothing');
  check.close();

  const tampered = path.join(dir, 'tampered.json');
  fs.writeFileSync(tampered, fileText.replace('"dailyCapUsd": 2', '"dailyCapUsd": 50'));
  const tv = runCli(['snapshot', 'verify', tampered, '--db', dstDb]);
  assert.equal(tv.status, 2);
  assert.match(tv.stdout, /INVALID/);
  assert.match(tv.stderr, /digest mismatch/);
  assert.equal(runCli(['snapshot', 'restore', tampered, '--db', dstDb]).status, 2);

  const res = runCli(['snapshot', 'restore', out, '--db', dstDb, '--json']);
  assert.equal(res.status, 0, res.stderr);
  assert.equal(JSON.parse(res.stdout).applied, true);
  const after = createHub({ dbPath: dstDb });
  try {
    assert.equal(after.getBudget().dailyCapUsd, 2);
    assert.equal(after.listWorkspacePolicies()[0].workspace, 'client-a');
  } finally {
    after.close();
  }

  assert.equal(runCli(['snapshot', 'bogus', '--db', dstDb]).status, 1);
  assert.equal(runCli(['snapshot', 'verify', '--db', dstDb]).status, 1, 'missing file argument');
});

/* ------------------------------------------------------------------------- */
/* 4. MCP tools                                                                */
/* ------------------------------------------------------------------------- */

test('v1.0.0 MCP: simulate_routing and verify_config_snapshot are listed with strict schemas, read-only, and validate arguments', () => {
  const hub = createHub({ dbPath: ':memory:' });
  const call = mcpCaller(hub);
  try {
    const list = handleMcpRequest(hub, { jsonrpc: '2.0', id: 1, method: 'tools/list' });
    for (const name of NEW_TOOLS) {
      const tool = list.result.tools.find((t) => t.name === name);
      assert.ok(tool, `${name} listed`);
      assert.equal(tool.inputSchema.additionalProperties, false);
    }
    assert.ok(MCP_TOOLS.length >= 30);

    const version = hub.getStateVersion();
    let r = call('simulate_routing', { taskType: 'bulk', inputChars: 40000, localHealthy: true });
    assert.equal(r.isError, false);
    assert.equal(r.payload.tierNumber, 2);
    assert.equal(r.payload.zdr.dataCollection, 'deny');
    assert.equal(call('simulate_routing').payload.tierNumber, 1, 'no arguments → default bulk-sized auto task');
    assert.equal(hub.getStateVersion(), version);

    for (const [args, re] of [
      [{ taskType: 'magic' }, /must be one of/],
      [{ inputChars: -1 }, />= 0/],
      [{ inputChars: 2.5 }, /integer/],
      [{ localHealthy: 'yes' }, /boolean/],
      [{ evil: 1 }, /unknown argument/],
    ]) {
      const bad = call('simulate_routing', args);
      assert.equal(bad.isError, true, JSON.stringify(args));
      assert.match(bad.payload.error, re);
    }

    const snap = exportConfigSnapshot(hub);
    r = call('verify_config_snapshot', { snapshot: snap });
    assert.equal(r.isError, false);
    assert.equal(r.payload.ok, true);
    assert.equal(r.payload.digest.match, true);
    assert.equal(call('verify_config_snapshot', { snapshot: JSON.stringify(snap) }).payload.ok, true, 'JSON text accepted');

    const tampered = structuredClone(snap);
    tampered.config.privacy.denyDataCollection = false;
    r = call('verify_config_snapshot', { snapshot: tampered });
    assert.equal(r.isError, true);
    assert.match(r.payload.errors.join(' '), /digest mismatch/);
    assert.equal(hub.getPrivacyPolicy().denyDataCollection, true, 'verify never applies anything');

    assert.match(call('verify_config_snapshot', {}).payload.error, /snapshot is required/);
    assert.match(call('verify_config_snapshot', { snapshot: 5 }).payload.error, /object \| string/);
    assert.match(call('verify_config_snapshot', { snapshot: snap, apply: true }).payload.error, /unknown argument/);
  } finally {
    hub.close();
  }
});

/* ------------------------------------------------------------------------- */
/* 5. REST endpoints — CSRF, Host, auth, no mutation                           */
/* ------------------------------------------------------------------------- */

test('v1.0.0 HTTP: POST /api/route/simulate works same-origin, never mutates, and rejects hostile Origin / Sec-Fetch-Site / Content-Type / Host', async () => {
  const dir = tmpDir();
  const dbPath = path.join(dir, 'relay.db');
  const hub = createHub({ dbPath });
  hub.setWorkspacePolicy({ workspace: 'client-a', monthlyCapUsd: 1 });
  const srv = await startServer({ hub, host: '127.0.0.1', port: 0 });
  const json = JSON.stringify({ taskType: 'review', workspace: 'client-a' });
  try {
    const before = dumpDatabase(dbPath);
    const ok = await fetch(`${srv.url}/api/route/simulate`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: srv.url, 'Sec-Fetch-Site': 'same-origin' },
      body: json,
    });
    assert.equal(ok.status, 200);
    const body = await ok.json();
    assert.equal(body.simulated, true);
    assert.equal(body.tierNumber, 2);
    assert.equal(body.workspaceOverride.workspace, 'client-a');

    for (const bad of [{ taskType: 'magic' }, { inputChars: -5 }, []]) {
      const r = await fetch(`${srv.url}/api/route/simulate`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(bad) });
      assert.equal(r.status, 400, `rejects ${JSON.stringify(bad)}`);
    }
    const badJson = await fetch(`${srv.url}/api/route/simulate`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{nope' });
    assert.equal(badJson.status, 400);

    for (const reqPath of ['/api/route/simulate', '/api/snapshot/verify']) {
      for (const badOrigin of ['http://evil.com', 'null', 'http://127.0.0.1:1']) {
        const r = await fetch(`${srv.url}${reqPath}`, { method: 'POST', headers: { 'Content-Type': 'application/json', Origin: badOrigin }, body: json });
        assert.equal(r.status, 403, `${reqPath} rejects Origin ${badOrigin}`);
      }
      for (const site of ['cross-site', 'same-site']) {
        const r = await fetch(`${srv.url}${reqPath}`, { method: 'POST', headers: { 'Content-Type': 'application/json', 'Sec-Fetch-Site': site }, body: json });
        assert.equal(r.status, 403, `${reqPath} rejects Sec-Fetch-Site ${site}`);
      }
      for (const ct of ['text/plain', 'application/x-www-form-urlencoded', 'multipart/form-data; boundary=x']) {
        const r = await fetch(`${srv.url}${reqPath}`, { method: 'POST', headers: { 'Content-Type': ct }, body: json });
        assert.equal(r.status, 415, `${reqPath} rejects Content-Type ${ct}`);
      }
      const rebind = await rawHttpRequest({
        port: srv.port,
        method: 'POST',
        reqPath,
        headers: { Host: 'evil.com', 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(json) },
        body: json,
      });
      assert.equal(rebind.status, 403, `${reqPath} rejects DNS-rebinding Host`);
    }
    const rebindGet = await rawHttpRequest({ port: srv.port, reqPath: '/api/snapshot/export', headers: { Host: 'evil.com' } });
    assert.equal(rebindGet.status, 403);
    assert.equal((await fetch(`${srv.url}/api/route/simulate`)).status, 404, 'simulate is POST-only');

    assert.equal(dumpDatabase(dbPath), before, 'no simulate request changed the database');
  } finally {
    await srv.close();
    hub.close();
  }
});

test('v1.0.0 HTTP: /api/snapshot/export is secret-free and /api/snapshot/verify rejects tampering; both stay behind the password', async () => {
  const hub = createHub({ dbPath: ':memory:' });
  seedSecretHub(hub);
  const locked = await startServer({ hub, host: '127.0.0.1', port: 0, password: 'pw-v100' });
  const auth = { Authorization: 'Bearer pw-v100' };
  try {
    assert.equal((await fetch(`${locked.url}/api/snapshot/export`)).status, 401);
    for (const reqPath of ['/api/snapshot/verify', '/api/route/simulate']) {
      const r = await fetch(`${locked.url}${reqPath}`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' });
      assert.equal(r.status, 401, `${reqPath} requires auth`);
    }
    assert.equal((await fetch(`${locked.url}/api/snapshot/export`, { headers: { Authorization: 'Bearer wrong' } })).status, 401);

    const res = await fetch(`${locked.url}/api/snapshot/export?download=1`, { headers: auth });
    assert.equal(res.status, 200);
    assert.match(res.headers.get('content-disposition'), /attachment; filename="agentrelay-snapshot-\d{4}-\d{2}-\d{2}\.json"/);
    assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(res.headers.get('cache-control'), 'no-store');
    const text = await res.text();
    for (const secret of [...SECRETS, 'pw-v100']) assert.ok(!text.includes(secret), `export leaks ${secret}`);
    const snap = JSON.parse(text);
    assert.equal(snap.schemaVersion, 1);

    const verify = (body) =>
      fetch(`${locked.url}/api/snapshot/verify`, { method: 'POST', headers: { ...auth, 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
    let r = await verify(snap);
    assert.equal(r.status, 200);
    assert.equal((await r.json()).ok, true);
    r = await verify({ snapshot: snap });
    assert.equal(r.status, 200, '{ snapshot } wrapper accepted');

    const tampered = structuredClone(snap);
    tampered.config.budget.autoDowngradeToLocal = false;
    r = await verify(tampered);
    assert.equal(r.status, 400);
    assert.match((await r.json()).errors.join(' '), /digest mismatch/);
    assert.equal(hub.getBudget().autoDowngradeToLocal, true, 'verify is read-only');

    const sim = await fetch(`${locked.url}/api/route/simulate`, { method: 'POST', headers: { ...auth, 'Content-Type': 'application/json' }, body: '{"taskType":"coding"}' });
    assert.equal(sim.status, 200);
    assert.equal((await sim.json()).tierNumber, 3);
  } finally {
    await locked.close();
    hub.close();
  }
});

/* ------------------------------------------------------------------------- */
/* 6. Dashboard XSS compliance                                                 */
/* ------------------------------------------------------------------------- */

test('v1.0.0 dashboard: Routing Simulator card escapes all output and uses only delegated data-action / data-change-action listeners', () => {
  const html = fs.readFileSync(path.join(ROOT, 'src', 'ui', 'index.html'), 'utf8');
  const start = html.indexOf('<section class="sheet" id="v100SimulatorSection"');
  assert.ok(start > 0, 'card markup present');
  const markup = html.slice(start, html.indexOf('</section>', start));
  const scriptMatch = html.match(/<script id="v100SimulatorPanelScript">([\s\S]*?)<\/script>/);
  assert.ok(scriptMatch, 'card script present');
  const script = scriptMatch[1];

  // v0.7.1 guard: no inline handler anywhere interpolates data, and no <script> ever generates one
  assert.deepEqual(html.match(/\bon[a-z]+\s*=\s*"[^"]*\$\{[^"]*?"/gi) || [], [], 'no interpolated inline handlers anywhere');
  for (const [, body] of html.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script>/gi)) {
    assert.deepEqual(body.match(/\s+on(?:click|change|input|submit|focus|blur|mouseover|error)\s*=\s*["']/gi) || [], []);
  }
  // ...and the new card has none at all
  for (const [label, src] of [
    ['markup', markup],
    ['script', script],
  ]) {
    assert.deepEqual(src.match(/\son[a-z]+\s*=\s*["'`]/gi) || [], [], `no inline on* handlers in v1.0.0 ${label}`);
  }
  assert.doesNotThrow(() => new vm.Script(script, { filename: 'v100SimulatorPanelScript' }));

  assert.ok(markup.includes('data-action="simulate-run"'));
  assert.ok(markup.includes('data-change-action="simulate-type"'));
  for (const opt of ['bulk', 'review', 'coding']) assert.ok(markup.includes(`<option value="${opt}">`), opt);
  assert.match(script, /document\.addEventListener\('click'/);
  assert.match(script, /document\.addEventListener\('change'/);
  assert.match(script, /fetch\('\/api\/route\/simulate', \{\s*method: 'POST'/);
  assert.match(script, /'Content-Type': 'application\/json'/);
  assert.doesNotMatch(script, /style="[^"]*\$\{/);

  // Every ${...} inside an HTML template string goes through esc()
  const htmlTemplates = script.match(/`[^`]*<[a-z][^`]*`/gi) || [];
  assert.ok(htmlTemplates.length >= 2);
  for (const tpl of htmlTemplates) {
    for (const interp of tpl.match(/\$\{[^}]*\}?/g) || []) assert.match(interp, /^\$\{esc\(/, `unescaped ${interp} in ${tpl}`);
  }
  // innerHTML is only ever fed by row() / esc() templates; plain text uses textContent
  for (const m of script.matchAll(/\.innerHTML = ([^;]+)/g)) assert.match(m[1], /^\[|^\(Array\.isArray/, m[1]);
  assert.match(script, /\$\('v100SimSummary'\)\.textContent =/);

  // Behaviour: render a hostile simulation result into a fake DOM and confirm it is inert
  const elements = {};
  const el = (id) =>
    (elements[id] ??= { id, innerHTML: '', textContent: '', value: '', checked: true, classList: { toggle() {} }, contains: () => true });
  const hostile = '<img src=x onerror=alert(1)>"\'&';
  const sandbox = {
    document: { getElementById: el, addEventListener() {} },
    fetch: async () => ({ ok: true, json: async () => ({}) }),
    console,
  };
  vm.runInNewContext(script.replace(/\}\)\(\);\s*$/, 'globalThis.__render = render; })();'), sandbox);
  sandbox.__render({
    tierNumber: 2,
    tierLabel: hostile,
    model: hostile,
    agentId: hostile,
    provider: hostile,
    taskType: hostile,
    zdr: { applies: true, dataCollection: hostile, source: hostile },
    workspaceOverride: { workspace: hostile, preferLocal: true, requireZdr: true, monthlyCapUsd: 1, capStatus: hostile },
    budget: { status: hostile },
    estimate: { estimatedCostUsd: 0, cloudBaselineUsd: 1, estimatedSavingsUsd: 1, savingsPct: 100 },
    rulesTriggered: [hostile],
    reasons: [hostile, hostile],
  });
  for (const id of ['v100SimRows', 'v100SimReasons']) {
    assert.ok(!elements[id].innerHTML.includes('<img'), `${id} renders hostile markup inert`);
    assert.ok(elements[id].innerHTML.includes('&lt;img src=x onerror=alert(1)&gt;&quot;&#39;&amp;'));
  }
  assert.ok(elements.v100SimSummary.textContent.includes('<img'), 'summary uses textContent (never parsed as HTML)');
});

/* ------------------------------------------------------------------------- */
/* 7. v1.0.0 milestone: version, docs, changelog, zero dependencies           */
/* ------------------------------------------------------------------------- */

test('v1.0.0 version is bumped consistently (package.json, APP_VERSION, MCP serverInfo, exports, README, CHANGELOG) with zero dependencies', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  const [major] = pkg.version.split('.').map(Number);
  assert.ok(major >= 1, `version ${pkg.version} is at least 1.0.0`);
  assert.equal(APP_VERSION, pkg.version);
  assert.deepEqual(pkg.dependencies ?? {}, {}, 'still zero runtime dependencies');
  assert.deepEqual(pkg.devDependencies ?? {}, {});
  assert.ok(pkg.files.includes('CHANGELOG.md'));

  const hub = createHub({ dbPath: ':memory:' });
  try {
    const init = handleMcpRequest(hub, { jsonrpc: '2.0', id: 1, method: 'initialize', params: {} });
    assert.equal(init.result.serverInfo.version, pkg.version);
    assert.equal(hub.exportConfig().appVersion, pkg.version);
    assert.equal(exportConfigSnapshot(hub).appVersion, pkg.version);
  } finally {
    hub.close();
  }

  for (const file of ['simulator.mjs', 'snapshot.mjs']) {
    const src = fs.readFileSync(path.join(ROOT, 'src', file), 'utf8');
    const specs = [...src.matchAll(/^import [\s\S]*? from '([^']+)';$/gm)].map((m) => m[1]);
    assert.ok(specs.length > 0, file);
    for (const spec of specs) assert.ok(spec.startsWith('./') || spec.startsWith('node:'), `${file} imports ${spec}`);
  }
  assert.match(fs.readFileSync(path.join(ROOT, 'src', 'snapshot.mjs'), 'utf8'), /crypto\.createHash\(SNAPSHOT_DIGEST_ALGORITHM\)/);

  const readme = fs.readFileSync(path.join(ROOT, 'README.md'), 'utf8');
  assert.match(readme, /## What's new in v1\.0\.0/);
  assert.match(readme, /## What's new in v0\.9\.0/, 'earlier release notes kept');
  for (const name of NEW_TOOLS) assert.ok(readme.includes(`\`${name}\``), `README documents ${name}`);
  for (const s of ['agentrelay simulate', 'agentrelay snapshot export', '/api/route/simulate', '/api/snapshot/export', '/api/snapshot/verify', 'CHANGELOG.md']) {
    assert.ok(readme.includes(s), s);
  }

  const changelog = fs.readFileSync(path.join(ROOT, 'CHANGELOG.md'), 'utf8');
  for (const v of ['1.0.0', '0.9.0', '0.8.0', '0.7.1', '0.7.0', '0.6.0', '0.5.0']) assert.match(changelog, new RegExp(`## \\[${v.replace(/\./g, '\\.')}\\]`), v);
  assert.ok(changelog.indexOf('[1.0.0]') < changelog.indexOf('[0.9.0]'), 'newest release first');
});
