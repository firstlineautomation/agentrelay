import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';
import { APP_VERSION, createHub } from '../src/hub.mjs';
import { handleMcpRequest } from '../src/mcp.mjs';
import { startServer } from '../src/server.mjs';
import {
  SIMULATE_DEFAULT_DAYS,
  SIMULATE_DEFAULT_FALLBACK_TIER,
  SIMULATE_DEFAULT_PROFILE,
  SIMULATE_DEFAULT_SCENARIO,
  SIMULATE_DEFAULT_SLA_MS,
  SIMULATE_FALLBACK_TIERS,
  SIMULATE_FORMAT,
  SIMULATE_GRADES,
  SIMULATE_MATRIX_FORMAT,
  SIMULATE_MAX_BUDGET_USD,
  SIMULATE_MAX_DAYS,
  SIMULATE_MAX_ROWS,
  SIMULATE_MAX_SLA_MS,
  SIMULATE_MAX_WORKSPACE_LENGTH,
  SIMULATE_MIN_DAYS,
  SIMULATE_MIN_SLA_MS,
  SIMULATE_PROFILES,
  SIMULATE_QUERY_PARAMS,
  SIMULATE_SCENARIOS,
  SIMULATE_SCHEMA_VERSION,
  buildChaosSimulation,
  compareSimulationScenarios,
  computeChaosSimulation,
  computeScenarioComparison,
  formatChaosSimulationJson,
  formatChaosSimulationMarkdown,
  formatChaosSimulationText,
  generateSyntheticWorkload,
  normalizeSimulationOptions,
  parseSimulateQuery,
} from '../src/simulate.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const CLI = path.join(ROOT, 'bin', 'agentrelay.mjs');
const HTML_PATH = path.join(ROOT, 'src', 'ui', 'index.html');
const html = fs.readFileSync(HTML_PATH, 'utf8');

const DAY = 86_400_000;
const HOUR = 3_600_000;
const NOW = Date.UTC(2026, 11, 20, 12, 0, 0);
const SECRET_KEY = 'sk-or-v1-99887766554433221100aabbccddeeff001122334455';
const EVIL_STR = '"><img src=x onerror=alert(1)>';
const SECTION = 'v240SimulateSection';

function scriptBlocks(doc) {
  return [...doc.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)].map((m) => ({
    attrs: m[1],
    id: (m[1].match(/\bid\s*=\s*"([^"]+)"/) || [])[1] || '',
    body: m[2],
  }));
}

function sectionHtml(id) {
  const m = html.match(new RegExp(`<section[^>]*\\bid="${id}"[\\s\\S]*?<\\/section>`));
  assert.ok(m, `section #${id} exists`);
  return m[0];
}

const scripts = scriptBlocks(html);
const panelScript = scripts.find((s) => s.id === 'v240SimulatePanelScript');

function runCli(cmd, args = [], extraEnv = {}) {
  return spawnSync(process.execPath, [CLI, cmd, ...args], {
    encoding: 'utf8',
    timeout: 20_000,
    env: { ...process.env, ...extraEnv },
  });
}

function withTempDb(fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v240-'));
  const dbPath = path.join(dir, 'relay.db');
  try {
    return fn(dir, dbPath);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

function rawRequest(srv, { path: reqPath, method = 'GET', host, headers = {} }) {
  const u = new URL(srv.url);
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        hostname: u.hostname,
        port: u.port,
        path: reqPath,
        method,
        headers: { Host: host || `${u.hostname}:${u.port}`, ...headers },
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks).toString('utf8') }));
      }
    );
    req.on('error', reject);
    req.end();
  });
}

async function withServer(opts, fn) {
  const hub = createHub({ dbPath: ':memory:' });
  if (opts?.seed) opts.seed(hub);
  const srv = await startServer({ hub, host: '127.0.0.1', port: 0, password: opts?.password || '' });
  try {
    return await fn(srv, hub);
  } finally {
    await srv.close();
    hub.close();
  }
}

/* ========================================================================= */
/* 1. Constants, Option Validation & Strict Query Allowlisting               */
/* ========================================================================= */

test('v2.4.0 simulate: exported vocabulary, bounds, and frozen constants', () => {
  assert.equal(SIMULATE_FORMAT, 'agentrelay-chaos-simulation');
  assert.equal(SIMULATE_MATRIX_FORMAT, 'agentrelay-chaos-matrix');
  assert.equal(SIMULATE_SCHEMA_VERSION, 1);
  assert.equal(SIMULATE_MIN_DAYS, 1);
  assert.equal(SIMULATE_MAX_DAYS, 90);
  assert.equal(SIMULATE_DEFAULT_DAYS, 30);
  assert.equal(SIMULATE_MAX_ROWS, 250_000);
  assert.equal(SIMULATE_MAX_BUDGET_USD, 1_000_000);
  assert.equal(SIMULATE_MIN_SLA_MS, 100);
  assert.equal(SIMULATE_MAX_SLA_MS, 300_000);
  assert.equal(SIMULATE_DEFAULT_SLA_MS, 15_000);
  assert.equal(SIMULATE_MAX_WORKSPACE_LENGTH, 128);
  assert.deepEqual(SIMULATE_SCENARIOS, ['baseline', 'local-down', 'local-cold-start', 'overflow-quota-hit', 'budget-cap-enforced']);
  assert.equal(SIMULATE_DEFAULT_SCENARIO, 'local-down');
  assert.deepEqual(SIMULATE_FALLBACK_TIERS, ['overflow', 'cloud']);
  assert.equal(SIMULATE_DEFAULT_FALLBACK_TIER, 'overflow');
  assert.deepEqual(SIMULATE_PROFILES, ['ledger', 'balanced', 'bulk-heavy', 'deep-review']);
  assert.equal(SIMULATE_DEFAULT_PROFILE, 'ledger');
  assert.deepEqual(SIMULATE_GRADES, ['RESILIENT', 'DEGRADED', 'EXPOSED']);
  assert.deepEqual(SIMULATE_QUERY_PARAMS, [
    'days',
    'scenario',
    'allScenarios',
    'fallbackTier',
    'monthlyBudgetUsd',
    'slaMs',
    'profile',
    'workspace',
  ]);
  assert.ok(Object.isFrozen(SIMULATE_SCENARIOS));
  assert.ok(Object.isFrozen(SIMULATE_QUERY_PARAMS));
});

test('v2.4.0 simulate: normalizeSimulationOptions & parseSimulateQuery strict allowlist (400 without echoing input)', () => {
  const def = normalizeSimulationOptions();
  assert.deepEqual(def, {
    days: 30,
    scenario: 'local-down',
    allScenarios: false,
    fallbackTier: 'overflow',
    monthlyBudgetUsd: null,
    slaMs: 15_000,
    profile: 'ledger',
    workspace: null,
  });

  const q = parseSimulateQuery(
    new URLSearchParams(
      'days=14&scenario=overflow-quota-hit&allScenarios=1&fallbackTier=cloud&monthlyBudgetUsd=42.5&slaMs=8000&profile=deep-review&workspace=alpha'
    )
  );
  assert.deepEqual(q, {
    days: 14,
    scenario: 'overflow-quota-hit',
    allScenarios: true,
    fallbackTier: 'cloud',
    monthlyBudgetUsd: 42.5,
    slaMs: 8000,
    profile: 'deep-review',
    workspace: 'alpha',
  });

  const badQueries = [
    ['evil=INJECT_TAG', /unknown query parameter/],
    ['__proto__=pollute', /unknown query parameter/],
    ['constructor=bad', /unknown query parameter/],
    ['days=7&days=14', /may only be given once/],
    ['days=0', /days must be/],
    ['days=91', /days must be/],
    ['days=7.5', /days must be/],
    ['scenario=chaos-magic', /scenario must be one of/],
    ['fallbackTier=local', /fallbackTier must be one of/],
    ['profile=unknown', /profile must be one of/],
    ['allScenarios=maybe', /allScenarios must be/],
    ['monthlyBudgetUsd=-1', /monthlyBudgetUsd must be/],
    ['monthlyBudgetUsd=1000001', /monthlyBudgetUsd must be/],
    ['monthlyBudgetUsd=NaN', /monthlyBudgetUsd must be/],
    ['slaMs=99', /slaMs must be/],
    ['slaMs=300001', /slaMs must be/],
    [`workspace=${' '.repeat(129)}`, /workspace must be/],
    ['workspace=ok\x00bad', /workspace must be/],
    ['workspace=ok\u0085bad', /workspace must be/],
    ['workspace=ok\u2028bad', /workspace must be/],
  ];
  for (const [qs, re] of badQueries) {
    assert.throws(
      () => parseSimulateQuery(new URLSearchParams(qs)),
      (err) => {
        assert.equal(err.statusCode, 400);
        assert.match(err.message, re);
        assert.ok(!err.message.includes('INJECT_TAG'), 'never reflects untrusted input');
        assert.ok(!err.message.includes('chaos-magic'), 'never reflects untrusted scenario');
        return true;
      },
      `rejects ${qs}`
    );
  }
});

/* ========================================================================= */
/* 2. Synthetic Profiles & All 5 Fault Scenarios                             */
/* ========================================================================= */

test('v2.4.0 simulate: deterministic synthetic profiles (balanced, bulk-heavy, deep-review)', () => {
  const b1 = generateSyntheticWorkload('balanced', { days: 30, nowMs: NOW });
  const b2 = generateSyntheticWorkload('balanced', { days: 30, nowMs: NOW });
  assert.deepEqual(b1, b2, 'synthetic workload is byte-identical across calls');
  assert.equal(b1.length, 60);
  assert.equal(b1.filter((r) => r.tier === 'local').length, 30);
  assert.equal(b1.filter((r) => r.tier === 'overflow').length, 18);
  assert.equal(b1.filter((r) => r.tier === 'cloud').length, 12);

  const bulk = generateSyntheticWorkload('bulk-heavy', { days: 30, nowMs: NOW });
  assert.equal(bulk.filter((r) => r.tier === 'local').length, 45);
  assert.equal(bulk.filter((r) => r.tier === 'overflow').length, 9);
  assert.equal(bulk.filter((r) => r.tier === 'cloud').length, 6);

  const deep = generateSyntheticWorkload('deep-review', { days: 30, nowMs: NOW });
  assert.equal(deep.filter((r) => r.tier === 'local').length, 12);
  assert.equal(deep.filter((r) => r.tier === 'overflow').length, 30);
  assert.equal(deep.filter((r) => r.tier === 'cloud').length, 18);
});

test('v2.4.0 simulate: baseline scenario preserves exact cost, latency, tier mix -> RESILIENT', () => {
  const r = computeChaosSimulation({ profile: 'balanced', scenario: 'baseline', nowMs: NOW });
  assert.equal(r.format, SIMULATE_FORMAT);
  assert.equal(r.workloadSource, 'synthetic');
  assert.equal(r.grade, 'RESILIENT');
  assert.equal(r.delta.costUsd, 0);
  assert.equal(r.delta.costPct, 0);
  assert.equal(r.delta.p50LatencyMs, 0);
  assert.equal(r.delta.p95LatencyMs, 0);
  assert.equal(r.simulated.reroutedRequests, 0);
  assert.equal(r.simulated.slaBreachCount, 0);
  assert.deepEqual(r.simulated.tiers, r.baseline.tiers);
});

test('v2.4.0 simulate: local-down reroutes Tier 1 to overflow vs cloud with accurate cost & grade transition', () => {
  const toOverflow = computeChaosSimulation({
    profile: 'bulk-heavy',
    scenario: 'local-down',
    fallbackTier: 'overflow',
    slaMs: 15_000,
    nowMs: NOW,
  });
  assert.equal(toOverflow.simulated.tiers.local.requests, 0, 'no requests remain on local');
  assert.equal(toOverflow.simulated.tiers.overflow.requests, 54, '45 local + 9 overflow');
  assert.equal(toOverflow.simulated.reroutedRequests, 45);
  assert.equal(toOverflow.simulated.reroutedPct, 75);
  assert.ok(toOverflow.delta.costUsd > 0);
  assert.equal(toOverflow.grade, 'DEGRADED', 'low-cost overflow absorbs bulk-heavy outage without EXPOSED spike');

  const toCloud = computeChaosSimulation({
    profile: 'bulk-heavy',
    scenario: 'local-down',
    fallbackTier: 'cloud',
    slaMs: 15_000,
    nowMs: NOW,
  });
  assert.equal(toCloud.simulated.tiers.local.requests, 0);
  assert.equal(toCloud.simulated.tiers.cloud.requests, 51, '45 local + 6 cloud');
  assert.ok(toCloud.delta.costUsd > toOverflow.delta.costUsd * 10, 'cloud fallback delta costs >10x more than overflow delta');
  assert.ok(toCloud.simulated.totalCostUsd > toOverflow.simulated.totalCostUsd * 2, 'cloud fallback total spend >2x overflow');
  assert.ok(toCloud.delta.costPct >= 100, 'bulk-heavy -> cloud doubles+ spend');
  assert.equal(toCloud.grade, 'EXPOSED');
});

test('v2.4.0 simulate: local-cold-start adds VRAM wake-up latency on bursts while keeping local cost at $0', () => {
  const rows = [
    { workspace: 'dev', tier: 'local', inputTokens: 800, outputTokens: 200, actualCostUsd: 0, latencyMs: 1200, createdAt: NOW - 10 * HOUR },
    { workspace: 'dev', tier: 'local', inputTokens: 800, outputTokens: 200, actualCostUsd: 0, latencyMs: 1200, createdAt: NOW - 10 * HOUR + 30_000 },
    { workspace: 'dev', tier: 'local', inputTokens: 800, outputTokens: 200, actualCostUsd: 0, latencyMs: 1200, createdAt: NOW - 10 * HOUR + 60_000 },
    { workspace: 'dev', tier: 'local', inputTokens: 800, outputTokens: 200, actualCostUsd: 0, latencyMs: 1200, createdAt: NOW - 10 * HOUR + 90_000 },
    // Idle > 2 hours -> second cold-start wake-up!
    { workspace: 'dev', tier: 'local', inputTokens: 800, outputTokens: 200, actualCostUsd: 0, latencyMs: 1200, createdAt: NOW - 1 * HOUR },
  ];
  const r = computeChaosSimulation({ rows, scenario: 'local-cold-start', slaMs: 15_000, nowMs: NOW });
  assert.equal(r.simulated.totalCostUsd, 0, 'cold-start never spills to paid quota');
  assert.equal(r.simulated.tiers.local.requests, 5);
  assert.equal(r.simulated.slaBreachCount, 2, '2 idle cold-start requests (15700ms) exceed 15000ms SLA');
  assert.equal(r.simulated.p95LatencyMs, 15_700);
  assert.equal(r.grade, 'EXPOSED', '40% SLA breach rate grades EXPOSED');

  // With generous 20s SLA, zero breaches -> RESILIENT
  const relaxed = computeChaosSimulation({ rows, scenario: 'local-cold-start', slaMs: 20_000, nowMs: NOW });
  assert.equal(relaxed.simulated.slaBreachCount, 0);
  assert.equal(relaxed.grade, 'RESILIENT');
});

test('v2.4.0 simulate: overflow-quota-hit spills Tier 2 to Tier 3 cloud and flags EXPOSED on deep-review', () => {
  const r = computeChaosSimulation({
    profile: 'deep-review',
    scenario: 'overflow-quota-hit',
    slaMs: 15_000,
    nowMs: NOW,
  });
  assert.equal(r.simulated.tiers.overflow.requests, 0, 'zero requests remain on overflow');
  assert.equal(r.simulated.tiers.cloud.requests, 48, '30 overflow + 18 cloud');
  assert.equal(r.simulated.reroutedRequests, 30);
  assert.ok(r.delta.costUsd > 0);
  assert.ok(r.delta.costPct >= 100);
  assert.equal(r.grade, 'EXPOSED');
});

test('v2.4.0 simulate: budget-cap-enforced hard-downgrades paid requests to local once monthly cap is reached', () => {
  const r = computeChaosSimulation({
    profile: 'deep-review',
    scenario: 'budget-cap-enforced',
    monthlyBudgetUsd: 0.1,
    slaMs: 15_000,
    nowMs: NOW,
  });
  assert.equal(r.config.effectiveBudgetCapUsd, 0.1);
  assert.equal(r.config.budgetCapSource, 'override');
  assert.ok(r.simulated.totalCostUsd <= 0.1, `simulated spend ${r.simulated.totalCostUsd} stays <= $0.10 cap`);
  assert.ok(r.simulated.downgradedRequests > 0, 'paid calls downgraded to local');
  assert.ok(r.simulated.tiers.local.requests > r.baseline.tiers.local.requests);
  assert.ok(r.simulated.p95LatencyMs > r.baseline.p95LatencyMs, 'local downgrade adds congestion latency');

  // Without explicit cap or configured cap, falls back to stress-50pct of baseline spend
  const stress = computeChaosSimulation({
    profile: 'balanced',
    scenario: 'budget-cap-enforced',
    nowMs: NOW,
  });
  assert.equal(stress.config.budgetCapSource, 'stress-50pct');
  assert.ok(stress.simulated.totalCostUsd <= stress.config.effectiveBudgetCapUsd);
});

test('v2.4.0 simulate: compareSimulationScenarios runs all 5 scenarios in one pass -> deterministic Resilience Matrix', () => {
  const m1 = computeScenarioComparison({ profile: 'balanced', fallbackTier: 'overflow', slaMs: 15_000, nowMs: NOW });
  const m2 = computeScenarioComparison({ profile: 'balanced', fallbackTier: 'overflow', slaMs: 15_000, nowMs: NOW });
  assert.equal(formatChaosSimulationJson(m1), formatChaosSimulationJson(m2), 'matrix output is byte-identical');
  assert.equal(m1.format, SIMULATE_MATRIX_FORMAT);
  assert.equal(m1.scenarios.length, 5);
  assert.deepEqual(
    m1.scenarios.map((s) => s.scenario),
    ['baseline', 'local-down', 'local-cold-start', 'overflow-quota-hit', 'budget-cap-enforced']
  );
  assert.equal(m1.scenarios[0].grade, 'RESILIENT');
  assert.equal(m1.gradeCounts.RESILIENT + m1.gradeCounts.DEGRADED + m1.gradeCounts.EXPOSED, 5);
  assert.ok(SIMULATE_GRADES.includes(m1.grade));
  assert.equal(m1.selected.scenario, SIMULATE_DEFAULT_SCENARIO);
});

/* ========================================================================= */
/* 3. Read-Only SQLite (PRAGMA query_only = ON) & Hub Integration            */
/* ========================================================================= */

test('v2.4.0 simulate: read-only SQLite (PRAGMA query_only = ON) via Hub, raw DatabaseSync, and file path', () => {
  withTempDb((_dir, dbPath) => {
    const hub = createHub({ dbPath, now: () => NOW });
    try {
      hub.setBudget({ monthlyCapUsd: 25 });
      hub.logSavings({ workspace: 'ops', tier: 'local', inputTokens: 1200, outputTokens: 250, actualCostUsd: 0, estimatedCloudCostUsd: 0.008, latencyMs: 1100 });
      hub.logSavings({ workspace: 'ops', tier: 'overflow', inputTokens: 6000, outputTokens: 900, actualCostUsd: 0.002, estimatedCloudCostUsd: 0.0315, latencyMs: 2200 });
      hub.logSavings({ workspace: 'ops', tier: 'cloud', inputTokens: 3000, outputTokens: 1000, actualCostUsd: 0.024, estimatedCloudCostUsd: 0.024, latencyMs: 2600 });

      const beforeCount = hub.getLedgerCompareRows({ days: 90 }).rows.length;
      const fromHub = buildChaosSimulation(hub, { days: 30, scenario: 'local-down', fallbackTier: 'overflow', workspace: 'ops' });
      assert.equal(fromHub.workloadSource, 'ledger');
      assert.equal(fromHub.baseline.requests, 3);
      assert.equal(fromHub.config.monthlyBudgetUsd, 25);
      assert.equal(fromHub.config.budgetCapSource, 'configured');
      assert.equal(hub.getLedgerCompareRows({ days: 90 }).rows.length, beforeCount, 'hub read-only');

      const matrixFromHub = compareSimulationScenarios(hub, { days: 30, workspace: 'ops' });
      assert.equal(matrixFromHub.scenarios.length, 5);
      assert.equal(matrixFromHub.baseline.requests, 3);
    } finally {
      hub.close();
    }

    // Raw DatabaseSync: verifies PRAGMA query_only is toggled ON during query and restored afterward
    const rawDb = new DatabaseSync(dbPath);
    try {
      assert.equal(Number(rawDb.prepare('PRAGMA query_only').get().query_only), 0);
      const fromDb = buildChaosSimulation(rawDb, { days: 30, scenario: 'overflow-quota-hit' }, { now: () => NOW });
      assert.equal(fromDb.baseline.requests, 3);
      assert.equal(fromDb.simulated.tiers.overflow.requests, 0);
      assert.equal(fromDb.simulated.tiers.cloud.requests, 2);
      assert.equal(Number(rawDb.prepare('PRAGMA query_only').get().query_only), 0, 'query_only restored cleanly');
    } finally {
      rawDb.close();
    }

    // File path: opened { readOnly: true } + PRAGMA query_only = ON
    const fromPath = buildChaosSimulation(dbPath, { days: 30, scenario: 'baseline' }, { now: () => NOW });
    assert.equal(fromPath.baseline.requests, 3);
    assert.equal(fromPath.grade, 'RESILIENT');
  });
});

test('v2.4.0 simulate: empty ledger handled cleanly with zero NaN/Infinity', () => {
  const r = computeChaosSimulation({ rows: [], days: 30, scenario: 'local-down', nowMs: NOW });
  assert.equal(r.baseline.requests, 0);
  assert.equal(r.grade, 'RESILIENT');
  assert.equal(r.delta.costUsd, 0);
  assert.equal(r.delta.costPct, 0);
  const txt = formatChaosSimulationText(r);
  const md = formatChaosSimulationMarkdown(r);
  const js = formatChaosSimulationJson(r);
  for (const out of [txt, md, js]) {
    assert.doesNotMatch(out, /\bNaN\b|\bInfinity\b/);
  }
});

/* ========================================================================= */
/* 4. Renderers & Secret Scrubbing                                           */
/* ========================================================================= */

test('v2.4.0 simulate: Text, JSON, and Markdown renderers for single-scenario and 5-scenario matrix + secret scrubbing', () => {
  const single = computeChaosSimulation({
    rows: [
      { workspace: `ws-${SECRET_KEY}`, tier: 'local', inputTokens: 1000, outputTokens: 200, actualCostUsd: 0, createdAt: NOW - DAY },
      { workspace: `ws-${SECRET_KEY}`, tier: 'overflow', inputTokens: 5000, outputTokens: 800, actualCostUsd: 0.002, createdAt: NOW - DAY },
    ],
    scenario: 'local-down',
    fallbackTier: 'overflow',
    nowMs: NOW,
    appVersion: APP_VERSION,
  });
  const matrix = compareSimulationScenarios(null, { profile: 'balanced', fallbackTier: 'overflow', nowMs: NOW, appVersion: APP_VERSION });

  for (const report of [single, matrix]) {
    const jsonStr = formatChaosSimulationJson(report);
    const textStr = formatChaosSimulationText(report);
    const mdStr = formatChaosSimulationMarkdown(report);
    assert.doesNotThrow(() => JSON.parse(jsonStr));
    for (const out of [jsonStr, textStr, mdStr]) {
      assert.ok(!out.includes(SECRET_KEY), 'secret key scrubbed everywhere');
      assert.doesNotMatch(out, /\bNaN\b|\bInfinity\b/);
    }
  }
  assert.match(formatChaosSimulationText(matrix), /Resilience Matrix/);
  assert.match(formatChaosSimulationMarkdown(matrix), /## 5-Scenario Resilience Matrix/);
  assert.match(formatChaosSimulationMarkdown(single), /## Baseline vs Simulated/);
});

/* ========================================================================= */
/* 5. Security Hardening Regression Tests                                    */
/* ========================================================================= */

test('v2.4.0 security #1: finite numeric bounds clamp Infinity/NaN/1e303 costs, tokens & latencies -> zero NaN/Infinity', () => {
  const rows = [
    { workspace: 'inf', tier: 'cloud', inputTokens: Infinity, outputTokens: -Infinity, actualCostUsd: Infinity, estimatedCloudCostUsd: -Infinity, latencyMs: Infinity, createdAt: NOW - DAY },
    { workspace: 'huge', tier: 'local', inputTokens: 1e303, outputTokens: 5e15, actualCostUsd: 1e303, estimatedCloudCostUsd: 1e303, latencyMs: 1e20, createdAt: NOW - 2 * DAY },
    { workspace: 'nan', tier: 'overflow', inputTokens: NaN, outputTokens: NaN, actualCostUsd: NaN, estimatedCloudCostUsd: NaN, latencyMs: NaN, createdAt: NOW - 3 * DAY },
  ];
  for (const sc of SIMULATE_SCENARIOS) {
    const r = computeChaosSimulation({ rows, scenario: sc, nowMs: NOW });
    for (const out of [formatChaosSimulationJson(r), formatChaosSimulationText(r), formatChaosSimulationMarkdown(r)]) {
      assert.doesNotMatch(out, /\bNaN\b|\bInfinity\b/, `no NaN/Infinity in ${sc}`);
    }
    assert.ok(Number.isFinite(r.simulated.totalCostUsd));
    assert.ok(Number.isFinite(r.simulated.p95LatencyMs));
    assert.ok(r.simulated.p95LatencyMs <= 3_600_000);
  }
});

test('v2.4.0 security #2: secret scrubbing happens BEFORE 128-char workspace truncation', () => {
  const longWs = `${'a'.repeat(110)}-${SECRET_KEY}`;
  assert.ok(longWs.length > 128);
  const r = computeChaosSimulation({
    rows: [{ workspace: longWs, tier: 'local', actualCostUsd: 0, createdAt: NOW - DAY }],
    scenario: 'baseline',
    nowMs: NOW,
  });
  const out = formatChaosSimulationJson(r);
  assert.ok(!out.includes('sk-or-v1-'), 'prefix of secret key never survives truncation');
  assert.ok(!out.includes(SECRET_KEY.slice(0, 18)), 'partial secret token scrubbed before slicing');
  assert.ok(r.workspaces[0].length <= 128);
});

test('v2.4.0 security #3: CLI --out rejects symlinks (O_NOFOLLOW), enforces 0o600, and rejects blank --out / --__proto__', () => {
  withTempDb((dir, dbPath) => {
    const outFile = path.join(dir, 'sim-report.json');
    const ok = runCli('simulate', ['--db', dbPath, '--profile', 'balanced', '--all-scenarios', '--json', '--out', outFile]);
    assert.equal(ok.status, 0, ok.stderr);
    assert.ok(fs.existsSync(outFile));
    if (process.platform !== 'win32') {
      assert.equal(fs.statSync(outFile).mode & 0o777, 0o600, '--out written with mode 0o600');
    }

    // Symlink target must be rejected with O_NOFOLLOW
    const target = path.join(dir, 'victim.txt');
    const link = path.join(dir, 'symlink-out.json');
    fs.writeFileSync(target, 'UNTOUCHED', 'utf8');
    fs.symlinkSync(target, link);
    const symRes = runCli('simulate', ['--db', dbPath, '--profile', 'balanced', '--json', '--out', link]);
    assert.equal(symRes.status, 1, 'symlink --out rejected');
    assert.equal(fs.readFileSync(target, 'utf8'), 'UNTOUCHED', 'symlink target untouched');

    // Blank --out="" and prototype key --__proto__=x rejected
    assert.equal(runCli('simulate', ['--db', dbPath, '--profile', 'balanced', '--out=']).status, 1);
    assert.equal(runCli('simulate', ['--db', dbPath, '--profile', 'balanced', '--out', '   ']).status, 1);
    assert.equal(runCli('simulate', ['--db', dbPath, '--__proto__=pollute']).status, 1);
    assert.equal(runCli('simulate', ['--db', dbPath, '--constructor=bad']).status, 1);
  });
});

/* ========================================================================= */
/* 6. CLI Contract & Exit Codes (0, 1, 2) + v1.0.0 Backwards Compatibility   */
/* ========================================================================= */

test('v2.4.0 CLI: agentrelay simulate --all-scenarios / --scenario / --text / --json / --markdown / --strict (exit 0, 1, 2)', () => {
  withTempDb((_dir, dbPath) => {
    // JSON single scenario (baseline -> RESILIENT -> --strict exits 0)
    const base = runCli('simulate', ['--db', dbPath, '--profile', 'balanced', '--scenario', 'baseline', '--json', '--strict']);
    assert.equal(base.status, 0, base.stderr);
    const baseJson = JSON.parse(base.stdout);
    assert.equal(baseJson.format, SIMULATE_FORMAT);
    assert.equal(baseJson.grade, 'RESILIENT');

    // EXPOSED scenario with --strict exits 2
    const exp = runCli('simulate', [
      '--db', dbPath,
      '--profile', 'bulk-heavy',
      '--scenario', 'local-down',
      '--fallback-tier', 'cloud',
      '--text',
      '--strict',
    ]);
    assert.equal(exp.status, 2, 'strict exits 2 on EXPOSED');
    assert.match(exp.stdout, /\[EXPOSED\]/);

    // --all-scenarios Markdown + --strict exits 2 when any scenario is EXPOSED
    const mat = runCli('simulate', ['--db', dbPath, '--profile', 'deep-review', '--all-scenarios', '--markdown', '--strict']);
    assert.equal(mat.status, 2, 'all-scenarios strict exits 2 when worst grade is EXPOSED');
    assert.match(mat.stdout, /## 5-Scenario Resilience Matrix/);
    assert.match(mat.stdout, /`overflow-quota-hit`/);

    // Invalid / conflicting / unknown flags -> exit 1
    for (const badArgs of [
      ['--db', dbPath, '--unknown-flag'],
      ['--db', dbPath, 'stray-positional'],
      ['--db', dbPath, '--json', '--markdown'],
      ['--db', dbPath, '--scenario', 'invalid-chaos'],
      ['--db', dbPath, '--fallback-tier', 'local'],
      ['--db', dbPath, '--sla-ms', '50'],
      ['--db', dbPath, '--days', '999'],
      ['--db', dbPath, '--strict=yes'],
      ['--db', dbPath, '--days'],
      ['--db', dbPath, '--workspace', '   '],
      ['--db', dbPath, '--type', 'bulk', '--all-scenarios'],
    ]) {
      const r = runCli('simulate', badArgs);
      assert.equal(r.status, 1, `expected exit 1 for ${badArgs.join(' ')}`);
    }

    // Backwards-compatible v1.0.0 single-task mode still works
    const legacy = runCli('simulate', ['--db', dbPath, '--type', 'bulk', '--json']);
    assert.equal(legacy.status, 0, legacy.stderr);
    assert.equal(JSON.parse(legacy.stdout).tierNumber, 1);
  });
});

/* ========================================================================= */
/* 7. REST GET /api/simulate (Auth, Loopback Host, Headers, Strict Query)    */
/* ========================================================================= */

test('v2.4.0 REST: GET /api/simulate enforces auth, loopback Host, security headers, strict query allowlist, and read-only DB', async () => {
  await withServer(
    {
      password: 'secret-pass-v240',
      seed: (hub) => {
        hub.logSavings({ workspace: 'prod', tier: 'local', inputTokens: 1000, outputTokens: 200, actualCostUsd: 0, estimatedCloudCostUsd: 0.006, latencyMs: 1200 });
        hub.logSavings({ workspace: 'prod', tier: 'overflow', inputTokens: 5000, outputTokens: 800, actualCostUsd: 0.002, estimatedCloudCostUsd: 0.027, latencyMs: 2100 });
      },
    },
    async (srv, hub) => {
      const before = hub.getLedgerCompareRows({ days: 90 }).rows.length;

      // 401 without auth
      const unauth = await fetch(`${srv.url}/api/simulate?profile=balanced`);
      assert.equal(unauth.status, 401);

      // 403 on non-loopback Host header (DNS rebinding guard)
      const rebind = await rawRequest(srv, {
        path: '/api/simulate?profile=balanced',
        host: 'evil.example.com',
        headers: { Authorization: 'Bearer secret-pass-v240' },
      });
      assert.equal(rebind.status, 403);

      // 200 single scenario + all required security headers
      const ok = await fetch(`${srv.url}/api/simulate?scenario=local-down&fallbackTier=overflow&slaMs=15000`, {
        headers: { Authorization: 'Bearer secret-pass-v240' },
      });
      assert.equal(ok.status, 200);
      assert.equal(ok.headers.get('x-content-type-options'), 'nosniff');
      assert.equal(ok.headers.get('cache-control'), 'no-store');
      assert.equal(ok.headers.get('x-frame-options'), 'DENY');
      assert.equal(ok.headers.get('referrer-policy'), 'no-referrer');
      assert.equal(ok.headers.get('content-security-policy'), "default-src 'none'; frame-ancestors 'none'");
      const single = await ok.json();
      assert.equal(single.format, SIMULATE_FORMAT);
      assert.equal(single.baseline.requests, 2);

      // 200 allScenarios=1 matrix
      const matRes = await fetch(`${srv.url}/api/simulate?profile=balanced&scenario=local-down&allScenarios=1`, {
        headers: { Authorization: 'Bearer secret-pass-v240' },
      });
      assert.equal(matRes.status, 200);
      const mat = await matRes.json();
      assert.equal(mat.format, SIMULATE_MATRIX_FORMAT);
      assert.equal(mat.scenarios.length, 5);

      // 400 on unknown / duplicate / out-of-bounds params without echoing untrusted input
      for (const qs of [
        'bogus=REFLECT_ME_NOT',
        'scenario=local-down&scenario=baseline',
        'days=0',
        'days=91',
        'slaMs=10',
        'fallbackTier=local',
        'profile=nope',
        'monthlyBudgetUsd=-5',
        '__proto__=x',
      ]) {
        const bad = await fetch(`${srv.url}/api/simulate?${qs}`, {
          headers: { Authorization: 'Bearer secret-pass-v240' },
        });
        assert.equal(bad.status, 400, `400 for ?${qs}`);
        const body = await bad.text();
        assert.ok(!body.includes('REFLECT_ME_NOT'), 'error body never reflects untrusted input');
      }

      assert.equal(hub.getLedgerCompareRows({ days: 90 }).rows.length, before, 'GET /api/simulate is strictly read-only');
    }
  );
});

/* ========================================================================= */
/* 8. Dashboard HTML, CSP, Safe DOM (Zero innerHTML) & VM Sandbox            */
/* ========================================================================= */

test('v2.4.0 HTML & CSP: #v240SimulateSection has zero <form>, zero style=, zero on*=, zero innerHTML, still 13 forms, nonce-free on disk', () => {
  const s = sectionHtml(SECTION);
  assert.match(s, /<h2 id="v240SimulateHeading">Routing Chaos &amp; Fallback Resilience<\/h2>/);
  for (const id of [
    'v240SimScenario',
    'v240SimFallback',
    'v240SimSlaMs',
    'v240SimProfile',
    'v240SimRunBtn',
    'v240SimGrade',
    'v240SimMatrixPill',
    'v240SimWorkloadPill',
    'v240SimMeta',
    'v240SimKpis',
    'v240SimMatrixTable',
    'v240SimMatrixRows',
    'v240SimError',
  ]) {
    assert.ok(s.includes(`id="${id}"`), `element #${id} present`);
  }
  assert.doesNotMatch(s, /<form\b|data-submit-action|\sstyle\s*=|\son[a-z]+\s*=|javascript:/i);
  assert.equal((html.match(/<form\s[^>]*>/gi) || []).length, 13, 'still exactly 13 <form> tags total (12 delegated + cold-start)');
  assert.doesNotMatch(html, /\bnonce\s*=/i, 'on-disk index.html stays nonce-free');
  assert.ok(panelScript, '#v240SimulatePanelScript exists');
  assert.doesNotMatch(panelScript.body, /\binnerHTML\b/, 'zero innerHTML sink in #v240SimulatePanelScript');
  assert.match(panelScript.body, /Object\.create\(null\)/, 'uses null-prototype lookup maps');
  assert.match(panelScript.body, /Object\.hasOwn\(/, 'uses Object.hasOwn guards');
  assert.doesNotThrow(() => new vm.Script(panelScript.body, { filename: 'index.html#v240SimulatePanelScript' }));
});

function createMockDom() {
  const byId = new Map();
  const listeners = new Map();
  const makeEl = (tag = 'div', id = '') => {
    const attrs = new Map();
    const classes = new Set();
    const el = {
      tagName: tag.toUpperCase(),
      id,
      value: '',
      textContent: '',
      children: [],
      dataset: {},
      get className() {
        return [...classes].join(' ');
      },
      set className(v) {
        classes.clear();
        for (const c of String(v || '').split(/\s+/).filter(Boolean)) classes.add(c);
      },
      classList: {
        toggle: (c, force) => (force ? classes.add(c) : classes.delete(c)),
        contains: (c) => classes.has(c),
      },
      setAttribute: (k, v) => attrs.set(k, String(v)),
      getAttribute: (k) => (attrs.has(k) ? attrs.get(k) : null),
      appendChild: (child) => {
        el.children.push(child);
        return child;
      },
      replaceChildren: (...nodes) => {
        el.children = [...nodes];
      },
      contains: (other) => other === el || byId.has(other?.id),
      closest: (sel) => {
        if (sel === '[data-action]' && el.dataset.action) return el;
        if (sel === '[data-change-action]' && el.dataset.changeAction) return el;
        return null;
      },
    };
    if (id) byId.set(id, el);
    return el;
  };

  for (const id of [
    SECTION,
    'v240SimScenario',
    'v240SimFallback',
    'v240SimSlaMs',
    'v240SimProfile',
    'v240SimRunBtn',
    'v240SimError',
    'v240SimGrade',
    'v240SimMatrixPill',
    'v240SimWorkloadPill',
    'v240SimMeta',
    'v240KpiBaselineSpend',
    'v240KpiSimSpend',
    'v240KpiDelta',
    'v240KpiP95',
    'v240KpiSlaBreaches',
    'v240KpiRerouted',
    'v240SimMatrixRows',
  ]) {
    makeEl('div', id);
  }
  byId.get('v240SimScenario').value = 'local-down';
  byId.get('v240SimScenario').dataset.changeAction = 'v240-sim-scenario';
  byId.get('v240SimFallback').value = 'overflow';
  byId.get('v240SimFallback').dataset.changeAction = 'v240-sim-fallback';
  byId.get('v240SimSlaMs').value = '15000';
  byId.get('v240SimSlaMs').dataset.changeAction = 'v240-sim-sla';
  byId.get('v240SimProfile').value = 'ledger';
  byId.get('v240SimProfile').dataset.changeAction = 'v240-sim-profile';
  byId.get('v240SimRunBtn').dataset.action = 'v240-sim-run';

  const document = {
    getElementById: (id) => byId.get(id) || null,
    createElement: (tag) => makeEl(tag),
    addEventListener: (type, fn) => {
      if (!listeners.has(type)) listeners.set(type, []);
      listeners.get(type).push(fn);
    },
  };
  const fire = (type, target) => {
    for (const fn of listeners.get(type) || []) fn({ target });
  };
  return { document, els: (id) => byId.get(id), fire };
}

test('v2.4.0 VM sandbox: #v240SimulatePanelScript renders safely, neutralizes prototype keys, drops stale responses, handles 401', async () => {
  // 1. Prototype keys + XSS strings in API response
  const dom = createMockDom();
  const calls = [];
  const maliciousPayload = {
    format: SIMULATE_MATRIX_FORMAT,
    grade: 'constructor',
    worstScenario: '__proto__',
    profile: 'balanced',
    workspace: EVIL_STR,
    config: { fallbackTier: 'overflow', slaMs: 15000 },
    selected: {
      scenario: 'toString',
      grade: 'valueOf',
      advice: EVIL_STR,
      baseline: { requests: 10, totalCostUsd: 1.5 },
      simulated: { totalCostUsd: 2.5, p95LatencyMs: 4200, slaBreachCount: 0, slaBreachPct: 0, reroutedRequests: 5, reroutedPct: 50 },
      delta: { costUsd: 1.0, costPct: 66.7 },
    },
    scenarios: [
      { scenario: 'constructor', grade: 'toString', totalCostUsd: 1, deltaCostUsd: 0, p50LatencyMs: 1000, p95LatencyMs: 2000, slaBreachCount: 0, slaBreachPct: 0, reroutedRequests: 0, reroutedPct: 0, tiers: { local: { pct: 50 }, overflow: { pct: 30 }, cloud: { pct: 20 } } },
    ],
  };
  const ctx = vm.createContext({
    document: dom.document,
    URLSearchParams,
    fetch: async (url) => {
      calls.push(url);
      return { ok: true, status: 200, text: async () => JSON.stringify(maliciousPayload) };
    },
  });
  new vm.Script(panelScript.body).runInContext(ctx);
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(dom.els('v240SimGrade').textContent, 'RESILIENT', 'prototype key grade falls back to RESILIENT');
  assert.equal(dom.els('v240SimGrade').className, 'v240-grade resilient');
  assert.equal(dom.els('v240SimMatrixRows').children.length, 1);
  assert.equal(dom.els('v240SimMatrixRows').children[0].getAttribute('data-simulate-scenario'), 'baseline');
  assert.equal(dom.els('v240SimMatrixRows').children[0].getAttribute('data-simulate-grade'), 'RESILIENT');

  // Control interactions issue expected URLs
  dom.els('v240SimFallback').value = 'cloud';
  dom.fire('change', dom.els('v240SimFallback'));
  await new Promise((r) => setTimeout(r, 20));
  assert.match(calls.at(-1), /fallbackTier=cloud/);
  assert.match(calls.at(-1), /allScenarios=1/);

  // 2. 401 shows unlock hint
  const lockedDom = createMockDom();
  const lockedCtx = vm.createContext({
    document: lockedDom.document,
    URLSearchParams,
    fetch: async () => ({ ok: false, status: 401, text: async () => JSON.stringify({ error: 'Unauthorized' }) }),
  });
  new vm.Script(panelScript.body).runInContext(lockedCtx);
  await new Promise((r) => setTimeout(r, 20));
  assert.match(lockedDom.els('v240SimMeta').textContent, /Unlock the board/);
});

test('v2.4.0 server: served dashboard injects per-request CSP nonce on #v240SimulatePanelScript', async () => {
  await withServer({}, async (srv) => {
    const res = await fetch(`${srv.url}/`);
    assert.equal(res.status, 200);
    const csp = res.headers.get('content-security-policy') || '';
    const m = csp.match(/'nonce-([^']+)'/);
    assert.ok(m, 'CSP has script nonce');
    const body = await res.text();
    assert.match(body, new RegExp(`<script nonce="${m[1].replace(/[+/=]/g, '\\$&')}" id="v240SimulatePanelScript">`));
    assert.match(body, /id="v240SimulateSection"/);
  });
});

/* ========================================================================= */
/* 9. Real Headless google-chrome Dashboard UI Verification                  */
/* ========================================================================= */

function findChrome() {
  const candidates = [
    process.env.CHROME_PATH,
    'google-chrome',
    'google-chrome-stable',
    'chromium',
    'chromium-browser',
    '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
  ].filter(Boolean);
  for (const c of candidates) {
    try {
      if (spawnSync(c, ['--version'], { encoding: 'utf8', timeout: 10_000 }).status === 0) return c;
    } catch {
      /* not found */
    }
  }
  return null;
}

async function waitFor(fn, timeoutMs, label) {
  const start = Date.now();
  for (;;) {
    const v = await fn();
    if (v) return v;
    if (Date.now() - start > timeoutMs) throw new Error(`timed out waiting for ${label}`);
    await new Promise((r) => setTimeout(r, 100));
  }
}

async function withChromePage(chromePath, url, fn) {
  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v240-chrome-'));
  const proc = spawn(
    chromePath,
    [
      '--headless=new',
      '--disable-gpu',
      '--no-first-run',
      '--no-default-browser-check',
      '--disable-extensions',
      '--remote-debugging-port=0',
      `--user-data-dir=${userDataDir}`,
      ...(process.getuid?.() === 0 ? ['--no-sandbox'] : []),
      'about:blank',
    ],
    { stdio: 'ignore' }
  );
  let ws;
  try {
    const portFile = path.join(userDataDir, 'DevToolsActivePort');
    const port = await waitFor(() => {
      try {
        return fs.readFileSync(portFile, 'utf8').split('\n')[0].trim() || null;
      } catch {
        return null;
      }
    }, 20_000, 'DevToolsActivePort');
    const page = (await (await fetch(`http://127.0.0.1:${port}/json/list`)).json()).find((t) => t.type === 'page');
    ws = new WebSocket(page.webSocketDebuggerUrl);
    await new Promise((resolve, reject) => {
      ws.onopen = resolve;
      ws.onerror = reject;
    });
    let nextId = 1;
    const pending = new Map();
    const errors = [];
    const responses = [];
    const requests = [];
    let loaded = false;
    ws.onmessage = (ev) => {
      const msg = JSON.parse(ev.data);
      if (msg.id && pending.has(msg.id)) {
        pending.get(msg.id)(msg);
        pending.delete(msg.id);
        return;
      }
      if (msg.method === 'Page.loadEventFired') loaded = true;
      if (msg.method === 'Network.requestWillBeSent') requests.push(msg.params.request.url);
      if (msg.method === 'Network.responseReceived') {
        responses.push({ url: msg.params.response.url, status: msg.params.response.status });
        if (msg.params.response.status >= 400) errors.push(`network ${msg.params.response.status}: ${msg.params.response.url}`);
      }
      if (msg.method === 'Network.loadingFailed' && !msg.params.canceled && msg.params.errorText !== 'net::ERR_ABORTED') {
        errors.push(`network failed: ${msg.params.errorText} (${msg.params.type})`);
      }
      if (msg.method === 'Log.entryAdded' && (msg.params.entry.level === 'error' || /Content Security Policy/i.test(msg.params.entry.text))) {
        errors.push(`log: ${msg.params.entry.text}`);
      }
      if (msg.method === 'Runtime.consoleAPICalled' && (msg.params.type === 'error' || msg.params.type === 'assert')) {
        errors.push(`console.${msg.params.type}: ${msg.params.args.map((a) => a.value ?? a.description).join(' ')}`);
      }
      if (msg.method === 'Runtime.exceptionThrown') errors.push(`exception: ${JSON.stringify(msg.params.exceptionDetails)}`);
    };
    const send = (method, params = {}) =>
      new Promise((resolve) => {
        const id = nextId++;
        pending.set(id, resolve);
        ws.send(JSON.stringify({ id, method, params }));
      });
    await send('Page.enable');
    await send('Log.enable');
    await send('Runtime.enable');
    await send('Network.enable');
    await send('Page.addScriptToEvaluateOnNewDocument', {
      source: `window.__cspViolations = []; window.__xss = 0; window.alert = () => { window.__xss += 1; };
        document.addEventListener('securitypolicyviolation', (e) => window.__cspViolations.push(e.violatedDirective + ' ' + (e.blockedURI || 'inline')));`,
    });
    await send('Page.navigate', { url });
    await waitFor(() => loaded, 20_000, 'page load');
    const evaluate = async (expr) => {
      const r = await send('Runtime.evaluate', {
        expression: `(async () => JSON.stringify(await (${expr})))()`,
        awaitPromise: true,
        returnByValue: true,
      });
      if (r.result.exceptionDetails) throw new Error(`evaluate failed: ${JSON.stringify(r.result.exceptionDetails)}`);
      return r.result.result.value === undefined ? undefined : JSON.parse(r.result.result.value);
    };
    const until = (expr, label) => waitFor(() => evaluate(expr), 15_000, label);
    return await fn({ evaluate, until, errors, responses, requests });
  } finally {
    try {
      ws?.close();
    } catch {
      /* ignore */
    }
    proc.kill('SIGKILL');
    await new Promise((r) => setTimeout(r, 200));
    fs.rmSync(userDataDir, { recursive: true, force: true });
  }
}

test('v2.4.0 headless Chrome: Routing Chaos & Fallback Resilience card controls & 5-scenario matrix — zero CSP/console/404/third-party/XSS errors', { timeout: 90_000 }, async (t) => {
  const chromePath = findChrome();
  if (!chromePath) {
    t.diagnostic('Chrome not found (set CHROME_PATH); browser verification skipped');
    return;
  }
  t.diagnostic(`using ${chromePath}`);
  await withServer(
    {
      seed: (hub) => {
        hub.logSavings({ workspace: EVIL_STR, tier: 'local', provider: 'lm-studio', inputTokens: 1500, outputTokens: 250, actualCostUsd: 0, estimatedCloudCostUsd: 0.008, latencyMs: 1400 });
        hub.logSavings({ workspace: EVIL_STR, tier: 'overflow', provider: 'openrouter', inputTokens: 8000, outputTokens: 1200, actualCostUsd: 0.003, estimatedCloudCostUsd: 0.042, latencyMs: 2600 });
        hub.logSavings({ workspace: EVIL_STR, tier: 'cloud', provider: 'anthropic', inputTokens: 3000, outputTokens: 1000, actualCostUsd: 0.024, estimatedCloudCostUsd: 0.024, latencyMs: 2800 });
      },
    },
    async (srv) => {
      await withChromePage(chromePath, `${srv.url}/`, async ({ evaluate, until, errors, responses, requests }) => {
        const waitLoaded = async (expectUrl, label) => {
          await until(`document.getElementById('${SECTION}').dataset.loaded === ${JSON.stringify(expectUrl)}`, label);
          return evaluate(`({
            grade: document.getElementById('v240SimGrade').textContent,
            gradeClass: document.getElementById('v240SimGrade').className,
            matrixPill: document.getElementById('v240SimMatrixPill').textContent,
            workloadPill: document.getElementById('v240SimWorkloadPill').textContent,
            rows: document.querySelectorAll('#v240SimMatrixRows tr[data-simulate-scenario]').length,
            errorHidden: document.getElementById('v240SimError').classList.contains('hidden'),
            noFormsOrStyle: document.querySelectorAll('#${SECTION} form, #${SECTION} [style]').length,
            noInjectedImg: document.querySelectorAll('#${SECTION} img').length,
          })`);
        };

        const initial = await waitLoaded(
          '/api/simulate?scenario=local-down&fallbackTier=overflow&slaMs=15000&profile=ledger&allScenarios=1',
          'initial chaos simulation load'
        );
        assert.ok(SIMULATE_GRADES.includes(initial.grade));
        assert.equal(initial.rows, 5, 'all 5 scenarios rendered in Resilience Matrix');
        assert.equal(initial.errorHidden, true);
        assert.equal(initial.noFormsOrStyle, 0);
        assert.equal(initial.noInjectedImg, 0);

        // Switch workload to bulk-heavy + fallback to cloud -> EXPOSED
        await evaluate(`(() => { const s = document.getElementById('v240SimProfile'); s.value = 'bulk-heavy'; s.dispatchEvent(new Event('change', { bubbles: true })); })()`);
        await waitLoaded(
          '/api/simulate?scenario=local-down&fallbackTier=overflow&slaMs=15000&profile=bulk-heavy&allScenarios=1',
          'bulk-heavy profile load'
        );

        await evaluate(`(() => { const s = document.getElementById('v240SimFallback'); s.value = 'cloud'; s.dispatchEvent(new Event('change', { bubbles: true })); })()`);
        const exposed = await waitLoaded(
          '/api/simulate?scenario=local-down&fallbackTier=cloud&slaMs=15000&profile=bulk-heavy&allScenarios=1',
          'local-down -> cloud fallback load'
        );
        assert.equal(exposed.grade, 'EXPOSED');
        assert.equal(exposed.gradeClass, 'v240-grade exposed');

        // Switch scenario to baseline + click Run Simulation -> RESILIENT
        await evaluate(`(() => { const s = document.getElementById('v240SimScenario'); s.value = 'baseline'; s.dispatchEvent(new Event('change', { bubbles: true })); })()`);
        const baseline = await waitLoaded(
          '/api/simulate?scenario=baseline&fallbackTier=cloud&slaMs=15000&profile=bulk-heavy&allScenarios=1',
          'baseline scenario load'
        );
        assert.equal(baseline.grade, 'RESILIENT');
        assert.equal(baseline.gradeClass, 'v240-grade resilient');

        await evaluate(`document.getElementById('v240SimRunBtn').click()`);
        await new Promise((r) => setTimeout(r, 350));

        const origin = new URL(srv.url).origin;
        assert.deepEqual(
          requests.filter((u) => !u.startsWith(origin) && !u.startsWith('data:') && !u.startsWith('about:')),
          [],
          'zero third-party requests'
        );
        assert.ok(responses.some((r) => r.url.includes('/api/simulate') && r.status === 200));
        assert.ok(!responses.some((r) => r.status === 404));
        assert.deepEqual(await evaluate('window.__cspViolations'), [], 'zero CSP violations');
        assert.equal(await evaluate('window.__xss'), 0, 'zero XSS executions');
        assert.deepEqual(errors, [], 'zero console/network errors');
        assert.equal(await evaluate(`[...document.scripts].every((s) => s.nonce && s.nonce.length > 0)`), true);
        assert.equal(
          await evaluate(`[...document.querySelectorAll('*')].filter((el) => [...el.attributes].some((a) => /^on/i.test(a.name))).length`),
          0
        );
      });
    }
  );
});

/* ========================================================================= */
/* 10. Release Verification (2.4.0 everywhere, zero deps, docs updated)      */
/* ========================================================================= */

test('v2.4.0 release: version >= 2.4.0 everywhere, zero runtime & dev dependencies, README + CHANGELOG updated', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  const [major, minor] = pkg.version.split('.').map(Number);
  assert.ok(major > 2 || (major === 2 && minor >= 4), `version ${pkg.version} is at least 2.4.0`);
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
  assert.match(readme, /## What's new in v2\.4\.0/);
  assert.match(readme, /agentrelay simulate /);
  assert.match(readme, /GET \/api\/simulate/);
  assert.match(readme, /#v240SimulateSection/);

  const changelog = fs.readFileSync(path.join(ROOT, 'CHANGELOG.md'), 'utf8');
  assert.match(changelog, /## \[2\.4\.0\]/);
  assert.ok(changelog.indexOf('[2.4.0]') < changelog.indexOf('[2.3.0]'));
});

/* ========================================================================= */
/* 11. Additional Edge Cases, Windowing, Cold-Start Queue & Race Safety      */
/* ========================================================================= */

test('v2.4.0 simulate: workspace filtering isolates rows and workspace=all aggregates every workspace', () => {
  const rows = [
    { workspace: 'alpha', tier: 'local', inputTokens: 1000, outputTokens: 200, actualCostUsd: 0, latencyMs: 1100, createdAt: NOW - DAY },
    { workspace: 'beta', tier: 'cloud', inputTokens: 3000, outputTokens: 1000, actualCostUsd: 0.05, latencyMs: 2500, createdAt: NOW - DAY },
  ];
  const alpha = computeChaosSimulation({ rows, workspace: 'alpha', scenario: 'baseline', nowMs: NOW });
  assert.equal(alpha.workspace, 'alpha');
  assert.equal(alpha.baseline.requests, 1);
  assert.equal(alpha.baseline.totalCostUsd, 0);
  assert.deepEqual(alpha.workspaces, ['alpha', 'beta']);

  const all = computeChaosSimulation({ rows, workspace: 'all', scenario: 'baseline', nowMs: NOW });
  assert.equal(all.workspace, 'all');
  assert.equal(all.baseline.requests, 2);

  const missing = computeChaosSimulation({ rows, workspace: 'nonexistent', scenario: 'baseline', nowMs: NOW });
  assert.equal(missing.baseline.requests, 0);
  assert.equal(missing.grade, 'RESILIENT');
});

test('v2.4.0 simulate: lookback window excludes rows older than days and future timestamps', () => {
  const rows = [
    { workspace: 'w', tier: 'cloud', actualCostUsd: 1, latencyMs: 1500, createdAt: NOW - 40 * DAY },
    { workspace: 'w', tier: 'cloud', actualCostUsd: 2, latencyMs: 1500, createdAt: NOW - 5 * DAY },
    { workspace: 'w', tier: 'cloud', actualCostUsd: 3, latencyMs: 1500, createdAt: NOW + 5 * HOUR },
  ];
  const r = computeChaosSimulation({ rows, days: 14, scenario: 'baseline', nowMs: NOW });
  assert.equal(r.baseline.requests, 1);
  assert.equal(r.baseline.totalCostUsd, 2);
});

test('v2.4.0 simulate: local-cold-start queue drain latency decays deterministically across burst (+14500 -> +6500 -> +2500 -> +0 ms)', () => {
  const rows = [0, 1, 2, 3].map((i) => ({
    workspace: 'burst',
    tier: 'local',
    inputTokens: 500,
    outputTokens: 100,
    actualCostUsd: 0,
    latencyMs: 1000,
    createdAt: NOW - HOUR + i * 10_000,
  }));
  // Simulated latencies: 15500, 7500, 3500, 1000 -> sorted: [1000, 3500, 7500, 15500]
  // p50 = ceil(0.5*4)-1 = idx 1 => 3500; p95 = ceil(0.95*4)-1 = idx 3 => 15500
  const r = computeChaosSimulation({ rows, scenario: 'local-cold-start', slaMs: 10_000, nowMs: NOW });
  assert.equal(r.simulated.p50LatencyMs, 3500);
  assert.equal(r.simulated.p95LatencyMs, 15_500);
  assert.equal(r.simulated.slaBreachCount, 1);
  assert.equal(r.simulated.totalCostUsd, 0);
});

test('v2.4.0 simulate: budget-cap-enforced with $0 cap downgrades 100% of paid calls to local with $0 simulated spend', () => {
  const r = computeChaosSimulation({
    profile: 'balanced',
    scenario: 'budget-cap-enforced',
    monthlyBudgetUsd: 0,
    nowMs: NOW,
  });
  assert.equal(r.config.effectiveBudgetCapUsd, 0);
  assert.equal(r.config.budgetCapSource, 'override');
  assert.equal(r.simulated.totalCostUsd, 0);
  assert.equal(r.simulated.tiers.local.requests, 60);
  assert.equal(r.simulated.tiers.overflow.requests, 0);
  assert.equal(r.simulated.tiers.cloud.requests, 0);
  assert.equal(r.simulated.downgradedRequests, 30);
});

test('v2.4.0 simulate: local-down breaking configured monthlyBudgetUsd grades EXPOSED even if % delta < 100%', () => {
  const rows = [
    { workspace: 'cap', tier: 'cloud', inputTokens: 10000, outputTokens: 2000, actualCostUsd: 9.5, estimatedCloudCostUsd: 9.5, latencyMs: 1500, createdAt: NOW - DAY },
    { workspace: 'cap', tier: 'local', inputTokens: 10000, outputTokens: 2000, actualCostUsd: 0, estimatedCloudCostUsd: 2.0, latencyMs: 1200, createdAt: NOW - DAY + 1000 },
  ];
  // Baseline = $9.50 (<= $10 cap). local-down -> cloud adds $2.00 (+21%) -> $11.50 > $10 cap => EXPOSED!
  const r = computeChaosSimulation({
    rows,
    scenario: 'local-down',
    fallbackTier: 'cloud',
    monthlyBudgetUsd: 10,
    nowMs: NOW,
  });
  assert.ok(r.delta.costPct < 100);
  assert.ok(r.simulated.totalCostUsd > 10);
  assert.equal(r.grade, 'EXPOSED');
  assert.ok(r.gradeReasons.some((msg) => /breached monthly budget cap/.test(msg)));
});

test('v2.4.0 simulate: unknown tier defaults to cloud and buildChaosSimulation throws on missing source for ledger profile', () => {
  const r = computeChaosSimulation({
    rows: [{ workspace: 'x', tier: 'mystery', actualCostUsd: 0.5, createdAt: NOW - DAY }],
    scenario: 'baseline',
    nowMs: NOW,
  });
  assert.equal(r.baseline.tiers.cloud.requests, 1);
  assert.throws(() => buildChaosSimulation(null, { profile: 'ledger' }), /requires an AgentRelay hub/);
});

test('v2.4.0 VM sandbox: stale out-of-order API response is dropped and never overwrites newer state', async () => {
  const dom = createMockDom();
  const resolvers = [];
  const ctx = vm.createContext({
    document: dom.document,
    URLSearchParams,
    fetch: () =>
      new Promise((resolve) => {
        resolvers.push(resolve);
      }),
  });
  new vm.Script(panelScript.body).runInContext(ctx);
  // Trigger a second request before the first finishes
  dom.els('v240SimScenario').value = 'baseline';
  dom.fire('change', dom.els('v240SimScenario'));
  assert.equal(resolvers.length, 2);

  // Second (newer) resolves first as RESILIENT
  resolvers[1]({
    ok: true,
    status: 200,
    text: async () =>
      JSON.stringify({
        format: SIMULATE_MATRIX_FORMAT,
        grade: 'RESILIENT',
        worstScenario: 'baseline',
        profile: 'ledger',
        workspace: 'all',
        config: { fallbackTier: 'overflow', slaMs: 15000 },
        selected: { scenario: 'baseline', grade: 'RESILIENT', advice: 'Newer', baseline: { requests: 1, totalCostUsd: 0 }, simulated: { totalCostUsd: 0, p95LatencyMs: 500, slaBreachCount: 0, slaBreachPct: 0, reroutedRequests: 0, reroutedPct: 0 }, delta: { costUsd: 0, costPct: 0 } },
        scenarios: [],
      }),
  });
  await new Promise((r) => setTimeout(r, 15));
  assert.equal(dom.els('v240SimGrade').textContent, 'RESILIENT');

  // First (stale) resolves later as EXPOSED -> MUST BE IGNORED
  resolvers[0]({
    ok: true,
    status: 200,
    text: async () =>
      JSON.stringify({
        format: SIMULATE_MATRIX_FORMAT,
        grade: 'EXPOSED',
        worstScenario: 'local-down',
        profile: 'ledger',
        workspace: 'all',
        config: { fallbackTier: 'overflow', slaMs: 15000 },
        selected: { scenario: 'local-down', grade: 'EXPOSED', advice: 'Stale', baseline: { requests: 1, totalCostUsd: 0 }, simulated: { totalCostUsd: 99, p95LatencyMs: 99999, slaBreachCount: 1, slaBreachPct: 100, reroutedRequests: 1, reroutedPct: 100 }, delta: { costUsd: 99, costPct: 100 } },
        scenarios: [],
      }),
  });
  await new Promise((r) => setTimeout(r, 15));
  assert.equal(dom.els('v240SimGrade').textContent, 'RESILIENT', 'stale response dropped');
});

test('v2.4.0 CLI: --out writes Markdown & Text reports with 0o600 permissions and scrubs secrets', () => {
  withTempDb((dir, dbPath) => {
    const hub = createHub({ dbPath });
    hub.logSavings({ workspace: `leak-${SECRET_KEY}`, tier: 'local', inputTokens: 1000, outputTokens: 200, actualCostUsd: 0 });
    hub.close();

    const mdOut = path.join(dir, 'chaos.md');
    const txtOut = path.join(dir, 'chaos.txt');
    const rMd = runCli('simulate', ['--db', dbPath, '--all-scenarios', '--markdown', '--out', mdOut]);
    const rTxt = runCli('simulate', ['--db', dbPath, '--scenario', 'local-down', '--text', '--out', txtOut]);
    assert.equal(rMd.status, 0, rMd.stderr);
    assert.equal(rTxt.status, 0, rTxt.stderr);
    assert.match(rMd.stdout, /Wrote .*chaos\.md/);
    assert.match(rTxt.stdout, /Wrote .*chaos\.txt/);
    for (const file of [mdOut, txtOut]) {
      const content = fs.readFileSync(file, 'utf8');
      assert.ok(!content.includes(SECRET_KEY), 'secret scrubbed from --out file');
      if (process.platform !== 'win32') {
        assert.equal(fs.statSync(file).mode & 0o777, 0o600, `${path.basename(file)} mode 0o600`);
      }
    }
  });
});

/* ========================================================================= */
/* 12. Security Audit Polish Regressions (F-01..F-05)                        */
/* ========================================================================= */

test('v2.4.0 F-01: computeScenarioComparison prepares entries in a single pass and matches individual scenario runs', () => {
  let workspaceReads = 0;
  const rows = [
    { tier: 'local', inputTokens: 1000, outputTokens: 200, actualCostUsd: 0, estimatedCloudCostUsd: 0.006, latencyMs: 1200, createdAt: NOW - 4 * HOUR },
    { tier: 'overflow', inputTokens: 6000, outputTokens: 900, actualCostUsd: 0.002, estimatedCloudCostUsd: 0.0315, latencyMs: 2100, createdAt: NOW - 3 * HOUR },
    { tier: 'cloud', inputTokens: 3000, outputTokens: 1000, actualCostUsd: 0.024, estimatedCloudCostUsd: 0.024, latencyMs: 2500, createdAt: NOW - 1 * HOUR },
  ].map((base) => {
    const row = { ...base };
    Object.defineProperty(row, 'workspace', {
      enumerable: true,
      get() {
        workspaceReads += 1;
        return 'ops';
      },
    });
    return row;
  });

  const input = { rows, days: 30, fallbackTier: 'cloud', slaMs: 12_000, monthlyBudgetUsd: 5, nowMs: NOW, appVersion: APP_VERSION };
  const matrix = computeScenarioComparison(input);
  assert.equal(workspaceReads, rows.length, 'entries normalized exactly once across all 5 scenarios (not 5x)');

  for (const sc of SIMULATE_SCENARIOS) {
    const single = computeChaosSimulation({ ...input, scenario: sc });
    const row = matrix.scenarios.find((s) => s.scenario === sc);
    assert.ok(row, `matrix contains ${sc}`);
    assert.equal(row.grade, single.grade);
    assert.deepEqual(row.gradeReasons, single.gradeReasons);
    assert.equal(row.totalCostUsd, single.simulated.totalCostUsd);
    assert.equal(row.deltaCostUsd, single.delta.costUsd);
    assert.equal(row.deltaCostPct, single.delta.costPct);
    assert.equal(row.p50LatencyMs, single.simulated.p50LatencyMs);
    assert.equal(row.p95LatencyMs, single.simulated.p95LatencyMs);
    assert.equal(row.slaBreachCount, single.simulated.slaBreachCount);
    assert.equal(row.reroutedRequests, single.simulated.reroutedRequests);
    assert.deepEqual(row.tiers, single.simulated.tiers);
  }
});

test('v2.4.0 F-02: CLI simulate works on chmod 444 read-only SQLite DB (preserving budget default) and never creates DB on invalid/synthetic runs', () => {
  // 1. Non-existent DB path: invalid flags, synthetic runs, and empty ledger runs must NEVER create a DB file
  withTempDb((_dir, missingDb) => {
    assert.equal(fs.existsSync(missingDb), false);

    const protoRes = runCli('simulate', ['--db', missingDb, '--__proto__=pollute']);
    assert.equal(protoRes.status, 1);
    assert.equal(fs.existsSync(missingDb), false, 'invalid --__proto__ does not create DB file');

    const badFlagRes = runCli('simulate', ['--db', missingDb, '--unknown-flag']);
    assert.equal(badFlagRes.status, 1);
    assert.equal(fs.existsSync(missingDb), false, 'unknown flag does not create DB file');

    const synRes = runCli('simulate', ['--db', missingDb, '--profile', 'balanced', '--all-scenarios', '--json']);
    assert.equal(synRes.status, 0, synRes.stderr);
    assert.equal(JSON.parse(synRes.stdout).format, SIMULATE_MATRIX_FORMAT);
    assert.equal(fs.existsSync(missingDb), false, 'synthetic profile run does not create DB file');

    const emptyLedgerRes = runCli('simulate', ['--db', missingDb, '--json']);
    assert.equal(emptyLedgerRes.status, 0, emptyLedgerRes.stderr);
    assert.equal(JSON.parse(emptyLedgerRes.stdout).baseline.requests, 0);
    assert.equal(fs.existsSync(missingDb), false, 'missing ledger DB returns empty simulation without creating DB file');
  });

  // 2. Existing chmod 444 read-only SQLite DB: CLI succeeds and retains configured monthlyCapUsd fallback
  withTempDb((_dir, dbPath) => {
    const hub = createHub({ dbPath });
    hub.setBudget({ monthlyCapUsd: 35 });
    hub.logSavings({ workspace: 'ro', tier: 'local', inputTokens: 1000, outputTokens: 200, actualCostUsd: 0, estimatedCloudCostUsd: 0.006, latencyMs: 1100 });
    hub.logSavings({ workspace: 'ro', tier: 'overflow', inputTokens: 5000, outputTokens: 800, actualCostUsd: 0.002, estimatedCloudCostUsd: 0.027, latencyMs: 2000 });
    hub.close();

    if (process.platform !== 'win32') {
      fs.chmodSync(dbPath, 0o444);
    }
    try {
      const ledgerRes = runCli('simulate', ['--db', dbPath, '--all-scenarios', '--json']);
      assert.equal(ledgerRes.status, 0, ledgerRes.stderr);
      const ledgerMatrix = JSON.parse(ledgerRes.stdout);
      assert.equal(ledgerMatrix.baseline.requests, 2);
      assert.equal(ledgerMatrix.config.monthlyBudgetUsd, 35, 'configured monthlyCapUsd read from read-only DB');

      const synthWithDb = runCli('simulate', ['--db', dbPath, '--profile', 'balanced', '--scenario', 'budget-cap-enforced', '--json']);
      assert.equal(synthWithDb.status, 0, synthWithDb.stderr);
      const synthReport = JSON.parse(synthWithDb.stdout);
      assert.equal(synthReport.config.monthlyBudgetUsd, 35, 'synthetic run inherits readable DB budget default');
      assert.equal(synthReport.config.budgetCapSource, 'configured');
    } finally {
      if (process.platform !== 'win32') {
        fs.chmodSync(dbPath, 0o644);
      }
    }
  });
});

test('v2.4.0 F-03: #v240SimulatePanelScript guards tier split percentages with fmtInt so Infinity/NaN never render', async () => {
  const dom = createMockDom();
  const payload = {
    format: SIMULATE_MATRIX_FORMAT,
    grade: 'RESILIENT',
    worstScenario: 'baseline',
    profile: 'balanced',
    workspace: 'all',
    config: { fallbackTier: 'overflow', slaMs: 15000 },
    selected: {
      scenario: 'baseline',
      grade: 'RESILIENT',
      advice: 'ok',
      baseline: { requests: 1, totalCostUsd: 0 },
      simulated: { totalCostUsd: 0, p95LatencyMs: 500, slaBreachCount: 0, slaBreachPct: 0, reroutedRequests: 0, reroutedPct: 0 },
      delta: { costUsd: 0, costPct: 0 },
    },
    scenarios: [
      {
        scenario: 'baseline',
        grade: 'RESILIENT',
        totalCostUsd: 0,
        deltaCostUsd: 0,
        p50LatencyMs: 500,
        p95LatencyMs: 500,
        slaBreachCount: 0,
        slaBreachPct: 0,
        reroutedRequests: 0,
        reroutedPct: 0,
        tiers: { local: { pct: 'Infinity' }, overflow: { pct: '-Infinity' }, cloud: { pct: 'NaN' } },
      },
    ],
  };
  const ctx = vm.createContext({
    document: dom.document,
    URLSearchParams,
    fetch: async () => ({ ok: true, status: 200, text: async () => JSON.stringify(payload) }),
  });
  new vm.Script(panelScript.body).runInContext(ctx);
  await new Promise((r) => setTimeout(r, 20));
  const rowCells = dom.els('v240SimMatrixRows').children[0].children;
  const tierSplitText = rowCells.at(-1).textContent;
  assert.equal(tierSplitText, '0% / 0% / 0%', 'non-finite tier pct strings clamped to 0% via fmtInt');
  assert.doesNotMatch(tierSplitText, /Infinity|NaN/);
});

test('v2.4.0 F-04: legacy v1.0.0 simulate --type validates value/bool flags without creating DB while keeping --local-healthy string-bool compat', () => {
  withTempDb((_dir, missingDb) => {
    for (const badArgs of [
      ['--db', missingDb, '--type'],
      ['--db', missingDb, '--type', 'bulk', '--chars'],
      ['--db', missingDb, '--type', 'bulk', '--output-tokens'],
      ['--db', missingDb, '--type', 'bulk', '--title'],
      ['--db', missingDb, '--type', 'bulk', '--workspace'],
      ['--type', 'bulk', '--db'],
      ['--db', missingDb, '--type', 'bulk', '--local-down=yes'],
      ['--db', missingDb, '--type', 'bulk', '--json=1'],
      ['--db', missingDb, '--type', 'bulk', '--local-healthy=maybe'],
    ]) {
      const r = runCli('simulate', badArgs);
      assert.equal(r.status, 1, `expected exit 1 for ${badArgs.join(' ')}`);
    }
    assert.equal(fs.existsSync(missingDb), false, 'invalid legacy simulate flags never create DB file');

    // --local-healthy string boolean compatibility preserved (and still creates no DB file when missing)
    const bare = runCli('simulate', ['--db', missingDb, '--type', 'bulk', '--local-healthy', '--json']);
    assert.equal(bare.status, 0, bare.stderr);
    assert.equal(JSON.parse(bare.stdout).scenario.localHealthy, true);

    const strFalse = runCli('simulate', ['--db', missingDb, '--type', 'bulk', '--local-healthy', 'false', '--json']);
    assert.equal(strFalse.status, 0, strFalse.stderr);
    assert.equal(JSON.parse(strFalse.stdout).scenario.localHealthy, false);
    assert.equal(JSON.parse(strFalse.stdout).tierNumber, 2);

    const strTrue = runCli('simulate', ['--db', missingDb, '--type', 'bulk', '--local-healthy=true', '--json']);
    assert.equal(strTrue.status, 0, strTrue.stderr);
    assert.equal(JSON.parse(strTrue.stdout).scenario.localHealthy, true);
    assert.equal(fs.existsSync(missingDb), false, 'legacy simulate on missing DB creates no DB file');
  });
});

test('v2.4.0 F-05: summarizeRun clamping consistency keeps totalCostUsd equal to exact sum of clamped tier costs', () => {
  // 1,200 rows at 1e303 (clamped to MAX_ENTRY_COST_USD = 1e9 each => 1.2e12, above the old 1000x tier cap)
  const rows = Array.from({ length: 1200 }, (_, i) => ({
    workspace: 'cap-consistency',
    tier: i % 2 === 0 ? 'cloud' : 'overflow',
    inputTokens: 1000,
    outputTokens: 200,
    actualCostUsd: 1e303,
    estimatedCloudCostUsd: 1e303,
    latencyMs: 1000,
    createdAt: NOW - DAY + i * 1000,
  }));
  const r = computeChaosSimulation({ rows, scenario: 'baseline', nowMs: NOW });
  const tierSum = r.baseline.tiers.local.costUsd + r.baseline.tiers.overflow.costUsd + r.baseline.tiers.cloud.costUsd;
  assert.equal(r.baseline.totalCostUsd, tierSum, 'totalCostUsd equals exact sum of clamped tier costs');
  assert.equal(r.baseline.totalCostUsd, 1.2e12);
});
