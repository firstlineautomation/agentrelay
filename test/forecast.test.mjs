import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { fileURLToPath, pathToFileURL } from 'node:url';
import vm from 'node:vm';
import { APP_VERSION, createHub } from '../src/hub.mjs';
import { handleMcpRequest } from '../src/mcp.mjs';
import { defangUrls, escHtml } from '../src/report-html.mjs';
import { startServer } from '../src/server.mjs';
import {
  FORECAST_AT_RISK_PCT,
  FORECAST_DEFAULT_DAYS,
  FORECAST_DEFAULT_OFFLOAD_PCT,
  FORECAST_DEFAULT_OFFLOAD_TARGET,
  FORECAST_DEFAULT_OVERFLOW_COST_RATIO,
  FORECAST_FORMAT,
  FORECAST_HTML_CSP,
  FORECAST_HTML_CSS,
  FORECAST_HTML_STYLE_HASH,
  FORECAST_LINEAR_WEIGHT,
  FORECAST_MAX_BUDGET_USD,
  FORECAST_MAX_DAYS,
  FORECAST_MAX_OFFLOAD_PCT,
  FORECAST_MIN_DAYS,
  FORECAST_MIN_OFFLOAD_PCT,
  FORECAST_OFFLOAD_TARGETS,
  FORECAST_QUERY_PARAMS,
  FORECAST_RECENT_DAYS,
  FORECAST_RECENT_WEIGHT,
  FORECAST_SCENARIO_PCTS,
  FORECAST_SCHEMA_VERSION,
  FORECAST_STATUSES,
  buildBudgetForecast,
  buildForecastHtmlReport,
  computeBudgetForecast,
  formatForecastHtml,
  formatForecastJson,
  formatForecastMarkdown,
  formatForecastText,
  normalizeForecastOptions,
  parseForecastQuery,
} from '../src/forecast.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const CLI = path.join(ROOT, 'bin', 'agentrelay.mjs');
const HTML_PATH = path.join(ROOT, 'src', 'ui', 'index.html');
const html = fs.readFileSync(HTML_PATH, 'utf8');

const DAY = 86_400_000;
const HOUR = 3_600_000;
// Fixed UTC midpoint: 2026-12-16T12:00:00.000Z (31-day month; 15.5d elapsed, 15.5d remaining)
const NOW = Date.UTC(2026, 11, 16, 12, 0, 0);
const SECRET_KEY = 'sk-or-v1-99887766554433221100aabbccddeeff001122334455';
const EVIL_STR = '"><img src=x onerror=alert(1)>';
const EVIL_SVG = '"><svg onload=alert(2)>';
const SECTION = 'v230ForecastSection';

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
const mainScript = scripts.find((s) => !s.id);
const panelScript = scripts.find((s) => s.id === 'v230ForecastPanelScript');

function runCli(cmd, args = [], extraEnv = {}) {
  return spawnSync(process.execPath, [CLI, cmd, ...args], {
    encoding: 'utf8',
    timeout: 20_000,
    env: { ...process.env, ...extraEnv },
  });
}

function withTempDb(fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v230-'));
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
/* 1. Vocabulary, Constants & Option/Query Validation                         */
/* ========================================================================= */

test('v2.3.0 forecast: exported vocabulary, defaults, weights, and frozen constants', () => {
  assert.equal(FORECAST_FORMAT, 'agentrelay-budget-forecast');
  assert.equal(FORECAST_SCHEMA_VERSION, 1);
  assert.equal(FORECAST_MIN_DAYS, 1);
  assert.equal(FORECAST_MAX_DAYS, 90);
  assert.equal(FORECAST_DEFAULT_DAYS, 30);
  assert.equal(FORECAST_RECENT_DAYS, 7);
  assert.equal(FORECAST_RECENT_WEIGHT + FORECAST_LINEAR_WEIGHT, 1);
  assert.equal(FORECAST_DEFAULT_OFFLOAD_PCT, 0);
  assert.equal(FORECAST_DEFAULT_OFFLOAD_TARGET, 'local');
  assert.equal(FORECAST_AT_RISK_PCT, 80);
  assert.deepEqual(FORECAST_OFFLOAD_TARGETS, ['local', 'overflow']);
  assert.deepEqual(FORECAST_STATUSES, ['ON_TRACK', 'AT_RISK', 'OVER_BUDGET']);
  assert.deepEqual(FORECAST_SCENARIO_PCTS, [0, 25, 50, 75, 100]);
  assert.deepEqual(FORECAST_QUERY_PARAMS, ['days', 'workspace', 'monthlyBudgetUsd', 'offloadPct', 'offloadTarget']);
  assert.ok(Object.isFrozen(FORECAST_STATUSES));
  assert.ok(Object.isFrozen(FORECAST_QUERY_PARAMS));
  assert.equal(FORECAST_DEFAULT_OVERFLOW_COST_RATIO, 0.15);
});

test('v2.3.0 forecast: option and query validation enforces bounds, types, and strict allowlist (400)', () => {
  assert.deepEqual(normalizeForecastOptions(), {
    days: 30,
    workspace: null,
    monthlyBudgetUsd: null,
    offloadPct: 0,
    offloadTarget: 'local',
  });
  assert.deepEqual(
    normalizeForecastOptions({
      days: '14',
      workspace: 'alpha',
      monthlyBudget: '75.5',
      offloadPct: '40',
      offloadTarget: 'OVERFLOW',
    }),
    {
      days: 14,
      workspace: 'alpha',
      monthlyBudgetUsd: 75.5,
      offloadPct: 40,
      offloadTarget: 'overflow',
    }
  );
  assert.equal(normalizeForecastOptions({ workspace: 'all' }).workspace, null);

  for (const bad of [
    { days: 0 },
    { days: FORECAST_MAX_DAYS + 1 },
    { days: 7.5 },
    { days: 'abc' },
    { monthlyBudgetUsd: -1 },
    { monthlyBudgetUsd: FORECAST_MAX_BUDGET_USD + 1 },
    { monthlyBudgetUsd: 'ten' },
    { offloadPct: FORECAST_MIN_OFFLOAD_PCT - 1 },
    { offloadPct: FORECAST_MAX_OFFLOAD_PCT + 1 },
    { offloadPct: 'fifty' },
    { offloadTarget: 'cloud' },
    { offloadTarget: 'mars' },
    { workspace: 'x'.repeat(129) },
    { workspace: 'bad\u0000ws' },
    { workspace: 123 },
  ]) {
    assert.throws(() => normalizeForecastOptions(bad), (err) => err.statusCode === 400, JSON.stringify(bad));
  }

  // Strict query parser
  assert.deepEqual(
    parseForecastQuery(new URLSearchParams('days=14&workspace=ops&monthlyBudgetUsd=50&offloadPct=30&offloadTarget=overflow')),
    {
      days: 14,
      workspace: 'ops',
      monthlyBudgetUsd: 50,
      offloadPct: 30,
      offloadTarget: 'overflow',
    }
  );
  assert.throws(
    () => parseForecastQuery(new URLSearchParams('days=14&evil=<script>')),
    (err) => err.statusCode === 400 && !err.message.includes('<script>')
  );
  assert.throws(
    () => parseForecastQuery(new URLSearchParams('days=7&days=14')),
    (err) => err.statusCode === 400
  );
});

/* ========================================================================= */
/* 2. Core Math: Linear + 7d Weighted Velocity, Horizons, Exhaustion, Status */
/* ========================================================================= */

test('v2.3.0 forecast: empty ledger produces ON_TRACK, zero burn, unbounded runway, and valid burnCurve', () => {
  const r = computeBudgetForecast({ rows: [], nowMs: NOW, monthlyBudgetUsd: 100 });
  assert.equal(r.format, FORECAST_FORMAT);
  assert.equal(r.status, 'ON_TRACK');
  assert.equal(r.totals.lookbackRequests, 0);
  assert.equal(r.velocity.linearUsdPerDay, 0);
  assert.equal(r.velocity.recent7dUsdPerDay, 0);
  assert.equal(r.velocity.weightedUsdPerDay, 0);
  assert.equal(r.projections['7d'].spendUsd, 0);
  assert.equal(r.projections['30d'].spendUsd, 0);
  assert.equal(r.projections.eom.spendUsd, 0);
  assert.equal(r.budget.daysUntilExhaustion, null);
  assert.equal(r.budget.exhaustionUnbounded, true);
  assert.equal(r.budget.remainingBudgetUsd, 100);
  assert.equal(r.burnCurve.length, 31);
  assert.equal(r.tiers.length, 3);
  assert.equal(r.scenarios.length, 5);
});

test('v2.3.0 forecast: exact linear + 7d-weighted burn rate, 7d/30d/EOM projections across all 3 tiers', () => {
  // 30-day lookback:
  // Days 20..10 ago: 10 cloud calls at $1.00 each ($10)
  // Last 7 days (days 6..0 ago, all within Dec 2026): 7 cloud calls at $3.00 each ($21) + 7 overflow at $0.30 ($2.10) + 14 local at $0
  const rows = [];
  for (let d = 10; d <= 19; d++) {
    rows.push({
      workspace: 'core',
      tier: 'cloud',
      inputTokens: 1000,
      outputTokens: 500,
      actualCostUsd: 1.0,
      estimatedCloudCostUsd: 1.0,
      createdAt: NOW - d * DAY,
    });
  }
  for (let d = 0; d < 7; d++) {
    rows.push({
      workspace: 'core',
      tier: 'cloud',
      inputTokens: 2000,
      outputTokens: 1000,
      actualCostUsd: 3.0,
      estimatedCloudCostUsd: 3.0,
      createdAt: NOW - d * DAY - HOUR,
    });
    rows.push({
      workspace: 'core',
      tier: 'overflow',
      inputTokens: 2000,
      outputTokens: 1000,
      actualCostUsd: 0.3,
      estimatedCloudCostUsd: 3.0,
      createdAt: NOW - d * DAY - 2 * HOUR,
    });
    rows.push({
      workspace: 'core',
      tier: 'local',
      inputTokens: 500,
      outputTokens: 200,
      actualCostUsd: 0,
      estimatedCloudCostUsd: 0.5,
      createdAt: NOW - d * DAY - 3 * HOUR,
    });
    rows.push({
      workspace: 'core',
      tier: 'local',
      inputTokens: 500,
      outputTokens: 200,
      actualCostUsd: 0,
      estimatedCloudCostUsd: 0.5,
      createdAt: NOW - d * DAY - 4 * HOUR,
    });
  }

  const r = computeBudgetForecast({ rows, days: 30, nowMs: NOW, monthlyBudgetUsd: 100 });
  // Total 30d actual spend = 10 + 21 + 2.10 = $33.10 -> linear = 33.10 / 30 = 1.103333/day
  // Recent 7d actual spend = 21 + 2.10 = $23.10 -> recent7d = 23.10 / 7 = 3.30/day
  // Weighted = 0.65 * 3.30 + 0.35 * (33.10 / 30) = 2.145 + 0.38616667 = 2.531167/day
  assert.equal(r.velocity.linearUsdPerDay, 1.103333);
  assert.equal(r.velocity.recent7dUsdPerDay, 3.3);
  assert.equal(r.velocity.weightedUsdPerDay, 2.531167);
  assert.ok(r.velocity.burnTrendPct > 190, `accelerating burn trend: ${r.velocity.burnTrendPct}`);

  // 7d and 30d projections match weighted daily * horizon
  assert.equal(r.projections['7d'].weightedSpendUsd, Math.round((0.65 * 3.3 + 0.35 * (33.1 / 30)) * 7 * 1e6) / 1e6);
  assert.equal(r.projections['30d'].weightedSpendUsd, Math.round((0.65 * 3.3 + 0.35 * (33.1 / 30)) * 30 * 1e6) / 1e6);

  // Per-tier 30d projections sum to total 30d projection (within rounding tolerance)
  const tier30Sum = r.tiers.reduce((acc, t) => acc + t.projected30dSpendUsd, 0);
  assert.ok(Math.abs(tier30Sum - r.projections['30d'].spendUsd) < 0.0001);
  assert.equal(r.projections['30d'].byTier.local.spendUsd, 0);
  assert.ok(r.projections['30d'].byTier.cloud.spendUsd > r.projections['30d'].byTier.overflow.spendUsd);

  // Lookback <= 7 uses pure linear (no double weighting)
  const r7 = computeBudgetForecast({ rows, days: 7, nowMs: NOW });
  assert.equal(r7.velocity.weightedUsdPerDay, r7.velocity.linearUsdPerDay);
  assert.equal(r7.velocity.weightedUsdPerDay, 3.3);
});

test('v2.3.0 forecast: exact days until cap exhaustion & ON_TRACK / AT_RISK / OVER_BUDGET classification', () => {
  // Steady $2/day cloud burn over last 15 days (all in Dec 2026; MTD = $30, remainingDays = 15.5, EOM projected = $30 + 31 = $61)
  const rows = [];
  for (let d = 0; d < 15; d++) {
    rows.push({
      workspace: 'prod',
      tier: 'cloud',
      actualCostUsd: 2.0,
      estimatedCloudCostUsd: 2.0,
      createdAt: NOW - d * DAY - HOUR,
    });
  }

  // Budget $100 -> EOM $61 -> 61% -> ON_TRACK; remaining $70 / $2/day = 35 days
  const ok = computeBudgetForecast({ rows, days: 15, nowMs: NOW, monthlyBudgetUsd: 100 });
  assert.equal(ok.status, 'ON_TRACK');
  assert.equal(ok.budget.mtdSpendUsd, 30);
  assert.equal(ok.budget.projectedMonthEndSpendUsd, 61);
  assert.equal(ok.budget.remainingBudgetUsd, 70);
  assert.equal(ok.budget.daysUntilExhaustion, 35);
  assert.equal(ok.budget.alreadyExhausted, false);

  // Budget $70 -> EOM $61 -> 87.14% (>= 80%) -> AT_RISK; remaining $40 / $2/day = 20 days
  const risk = computeBudgetForecast({ rows, days: 15, nowMs: NOW, monthlyBudgetUsd: 70 });
  assert.equal(risk.status, 'AT_RISK');
  assert.equal(risk.budget.projectedUtilizationPct, 87.14);
  assert.equal(risk.budget.daysUntilExhaustion, 20);

  // Budget $50 -> EOM $61 > $50 -> OVER_BUDGET; remaining $20 / $2/day = 10 days -> exhaustionDate 2026-12-26
  const over = computeBudgetForecast({ rows, days: 15, nowMs: NOW, monthlyBudgetUsd: 50 });
  assert.equal(over.status, 'OVER_BUDGET');
  assert.equal(over.budget.remainingBudgetUsd, 20);
  assert.equal(over.budget.daysUntilExhaustion, 10);
  assert.equal(over.budget.exhaustionDate, '2026-12-26');
  assert.equal(over.budget.projectedVarianceUsd, 11);

  // Budget $25 -> already exhausted (MTD $30 >= $25) -> 0 days
  const exhausted = computeBudgetForecast({ rows, days: 15, nowMs: NOW, monthlyBudgetUsd: 25 });
  assert.equal(exhausted.status, 'OVER_BUDGET');
  assert.equal(exhausted.budget.alreadyExhausted, true);
  assert.equal(exhausted.budget.daysUntilExhaustion, 0);
  assert.equal(exhausted.budget.remainingBudgetUsd, 0);
  assert.equal(exhausted.budget.exhaustionDate, '2026-12-16');
});

/* ========================================================================= */
/* 3. What-If Offload Simulator (Local & Overflow) & Scenario Ladder          */
/* ========================================================================= */

test('v2.3.0 forecast: what-if offload to Tier 1 local cuts spend, extends runway, and flips OVER_BUDGET -> ON_TRACK', () => {
  // Steady $2/day cloud burn for 15 days -> MTD $30, EOM $61, budget $50 -> OVER_BUDGET (10d runway)
  const rows = [];
  for (let d = 0; d < 15; d++) {
    rows.push({
      workspace: 'prod',
      tier: 'cloud',
      actualCostUsd: 2.0,
      estimatedCloudCostUsd: 2.0,
      createdAt: NOW - d * DAY - HOUR,
    });
  }

  const sim = computeBudgetForecast({
    rows,
    days: 15,
    nowMs: NOW,
    monthlyBudgetUsd: 50,
    offloadPct: 75,
    offloadTarget: 'local',
  });
  assert.equal(sim.status, 'OVER_BUDGET');
  assert.equal(sim.simulation.offloadPct, 75);
  assert.equal(sim.simulation.offloadTarget, 'local');
  assert.equal(sim.simulation.targetCostRatio, 0);
  assert.equal(sim.simulation.dailySavingsUsd, 1.5);
  assert.equal(sim.simulation.savings7dUsd, 10.5);
  assert.equal(sim.simulation.savings30dUsd, 45);
  assert.equal(sim.simulation.simulatedDailySpendUsd, 0.5);
  // Simulated EOM = 30 + 0.5 * 15.5 = $37.75 <= $50 (75.5% -> ON_TRACK!)
  assert.equal(sim.simulation.simulatedMonthEndSpendUsd, 37.75);
  assert.equal(sim.simulation.simulatedStatus, 'ON_TRACK');
  // Runway extends from 10d to 40d (+30d extra)
  assert.equal(sim.simulation.simulatedDaysUntilExhaustion, 40);
  assert.equal(sim.simulation.extraRunwayDays, 30);

  // 100% offload to local makes remaining runway unbounded
  const full = computeBudgetForecast({
    rows,
    days: 15,
    nowMs: NOW,
    monthlyBudgetUsd: 50,
    offloadPct: 100,
    offloadTarget: 'local',
  });
  assert.equal(full.simulation.simulatedDailySpendUsd, 0);
  assert.equal(full.simulation.simulatedExhaustionUnbounded, true);
  assert.equal(full.simulation.extraRunwayUnbounded, true);
  assert.equal(full.simulation.simulatedStatus, 'ON_TRACK');
});

test('v2.3.0 forecast: what-if offload to Tier 2 overflow uses observed ledger ratio or configured/default ratio', () => {
  // Observed: cloud $2/req, overflow $0.40/req -> ratio 0.20 (80% savings on offloaded cloud spend)
  const rows = [];
  for (let d = 0; d < 10; d++) {
    rows.push({ tier: 'cloud', actualCostUsd: 2.0, createdAt: NOW - d * DAY - HOUR });
    rows.push({ tier: 'overflow', actualCostUsd: 0.4, createdAt: NOW - d * DAY - 2 * HOUR });
  }
  const observed = computeBudgetForecast({
    rows,
    days: 10,
    nowMs: NOW,
    offloadPct: 50,
    offloadTarget: 'overflow',
  });
  assert.equal(observed.simulation.targetCostRatio, 0.2);
  // Shifted cloud = 50% of $2/day = $1/day; new overflow cost = $0.20/day; net daily savings = $0.80/day
  assert.equal(observed.simulation.dailySavingsUsd, 0.8);
  assert.equal(observed.simulation.savings30dUsd, 24);
  assert.equal(observed.scenarios.length, 5);
  assert.deepEqual(observed.scenarios.map((s) => s.offloadPct), [0, 25, 50, 75, 100]);

  // No overflow rows in ledger -> falls back to default 0.15 ratio
  const cloudOnly = rows.filter((r) => r.tier === 'cloud');
  const fallback = computeBudgetForecast({
    rows: cloudOnly,
    days: 10,
    nowMs: NOW,
    offloadPct: 50,
    offloadTarget: 'overflow',
  });
  assert.equal(fallback.simulation.targetCostRatio, FORECAST_DEFAULT_OVERFLOW_COST_RATIO);
  assert.equal(fallback.simulation.dailySavingsUsd, 0.85);
});

test('v2.3.0 forecast: workspace filter, old/future row exclusion, and UTC month burn curve', () => {
  const rows = [
    // Future row -> ignored
    { workspace: 'alpha', tier: 'cloud', actualCostUsd: 999, createdAt: NOW + 60_000 },
    // Old row outside 7d lookback and previous month -> ignored
    { workspace: 'alpha', tier: 'cloud', actualCostUsd: 999, createdAt: NOW - 40 * DAY },
    // Other workspace -> excluded when filtering for alpha
    { workspace: 'beta', tier: 'cloud', actualCostUsd: 50, createdAt: NOW - DAY },
    // Included rows for alpha
    { workspace: 'alpha', tier: 'cloud', actualCostUsd: 4, createdAt: NOW - 2 * DAY },
    { workspace: 'alpha', tier: 'local', actualCostUsd: 0, createdAt: NOW - DAY },
  ];
  const r = computeBudgetForecast({ rows, days: 7, workspace: 'alpha', nowMs: NOW, monthlyBudgetUsd: 50 });
  assert.equal(r.workspace, 'alpha');
  assert.deepEqual(r.workspaces, ['alpha', 'beta']);
  assert.equal(r.totals.lookbackRequests, 2);
  assert.equal(r.totals.lookbackSpendUsd, 4);
  assert.equal(r.burnCurve.length, 31);
  const todayPt = r.burnCurve.find((pt) => pt.kind === 'today');
  assert.equal(todayPt.day, 16);
  assert.equal(todayPt.actualCumulativeUsd, 4);
  const lastPt = r.burnCurve[r.burnCurve.length - 1];
  assert.equal(lastPt.day, 31);
  assert.equal(lastPt.kind, 'projected');
  assert.ok(lastPt.baselineCumulativeUsd > 4);
});

/* ========================================================================= */
/* 4. Hub & SQLite Integration + Secret Scrubbing                             */
/* ========================================================================= */

test('v2.3.0 forecast: hub & raw SQLite sources are read-only, use configured monthlyCapUsd, and scrub secrets', () => {
  const hub = createHub({ dbPath: ':memory:' });
  try {
    hub.setBudget({ monthlyCapUsd: 40 });
    hub.logSavings({ workspace: `ws-${SECRET_KEY}`, tier: 'cloud', provider: 'anthropic', actualCostUsd: 10, inputTokensEst: 1000, outputTokensEst: 500 });
    hub.logSavings({ workspace: 'clean', tier: 'local', provider: 'lm-studio', actualCostUsd: 0, inputTokensEst: 1000, outputTokensEst: 500 });

    const beforeVersion = hub.getStateVersion();
    const r = buildBudgetForecast(hub, { days: 7, offloadPct: 50, appVersion: APP_VERSION });
    assert.equal(hub.getStateVersion(), beforeVersion, 'buildBudgetForecast is strictly read-only');
    assert.equal(r.budget.monthlyBudgetUsd, 40);
    assert.equal(r.budget.budgetSource, 'configured');
    assert.equal(r.appVersion, APP_VERSION);

    // Explicit override takes precedence over configured cap
    const overridden = buildBudgetForecast(hub, { days: 7, monthlyBudgetUsd: 200 });
    assert.equal(overridden.budget.monthlyBudgetUsd, 200);
    assert.equal(overridden.budget.budgetSource, 'override');

    // Secrets scrubbed across all renderers
    for (const rendered of [
      formatForecastJson(r),
      formatForecastText(r),
      formatForecastMarkdown(r),
      formatForecastHtml(r),
    ]) {
      assert.ok(!rendered.includes(SECRET_KEY), 'secret key never leaks into any renderer');
    }
  } finally {
    hub.close();
  }

  // Raw SQLite handle works too
  withTempDb((_dir, dbPath) => {
    const hub2 = createHub({ dbPath });
    hub2.logSavings({ workspace: 'raw', tier: 'cloud', actualCostUsd: 5 });
    hub2.close();
    const db = new DatabaseSync(dbPath, { readOnly: true });
    try {
      const r = buildBudgetForecast(db, { days: 7, monthlyBudgetUsd: 20 });
      assert.equal(r.totals.lookbackRequests, 1);
      assert.equal(r.totals.lookbackSpendUsd, 5);
    } finally {
      db.close();
    }
  });

  // Invalid source rejected
  assert.throws(() => buildBudgetForecast({}), /requires an AgentRelay hub or a SQLite database/);
});

test('v2.3.0 forecast: Markdown renderer escapes hostile HTML, pipes, and backticks', () => {
  const r = computeBudgetForecast({
    rows: [{ workspace: 'a|b`c<script>alert(1)</script>', tier: 'cloud', actualCostUsd: 5, createdAt: NOW - DAY }],
    workspace: 'a|b`c<script>alert(1)</script>',
    nowMs: NOW,
    monthlyBudgetUsd: 20,
    offloadPct: 50,
  });
  const md = formatForecastMarkdown(r);
  assert.ok(md.includes('# AgentRelay Budget Burn & Quota Forecast'));
  assert.ok(!md.includes('<script>'), 'raw script tag escaped in Markdown');
  assert.ok(md.includes('\\<script\\>'));
  assert.ok(md.includes('a\\|b\\`c'));
});

/* ========================================================================= */
/* 5. Standalone Airgapped Dark-Mode Executive SVG HTML Report                */
/* ========================================================================= */

test('v2.3.0 HTML report: 100% airgapped dark-mode executive HTML with inline SVG charts, strict CSP, zero scripts/styles/URLs', () => {
  const rows = [];
  for (let d = 0; d < 12; d++) {
    rows.push({
      workspace: `${EVIL_STR} https://evil.example/leak?k=${SECRET_KEY}`,
      tier: 'cloud',
      actualCostUsd: 2.5,
      estimatedCloudCostUsd: 2.5,
      createdAt: NOW - d * DAY - HOUR,
    });
    rows.push({
      workspace: `${EVIL_STR} https://evil.example/leak?k=${SECRET_KEY}`,
      tier: 'overflow',
      actualCostUsd: 0.3,
      estimatedCloudCostUsd: 2.5,
      createdAt: NOW - d * DAY - 2 * HOUR,
    });
  }
  const f = computeBudgetForecast({
    rows,
    days: 30,
    nowMs: NOW,
    monthlyBudgetUsd: 50,
    offloadPct: 50,
    offloadTarget: 'local',
    appVersion: APP_VERSION,
  });
  const doc = formatForecastHtml(f);

  // Valid SHA-256 CSP hash matches embedded <style> block exactly
  const expectedHash = `sha256-${crypto.createHash('sha256').update(FORECAST_HTML_CSS, 'utf8').digest('base64')}`;
  assert.equal(FORECAST_HTML_STYLE_HASH, expectedHash);
  assert.ok(doc.includes(`content="${FORECAST_HTML_CSP}"`));
  assert.ok(doc.includes("script-src 'none'"));
  assert.ok(doc.includes("default-src 'none'"));

  // Both inline SVG charts present with finite geometry
  assert.match(doc, /<svg[^>]*id="burnCurveChart"/);
  assert.match(doc, /<svg[^>]*id="tierSavingsChart"/);
  assert.doesNotMatch(doc, /\bNaN\b|\bInfinity\b/);

  // Strictly airgapped: zero <script>, zero on*=, zero style=, zero <form>, zero external URLs
  assert.doesNotMatch(doc, /<script\b/i);
  assert.doesNotMatch(doc, /<form\b/i);
  assert.doesNotMatch(doc, /<(link|img|iframe|object|embed|video|audio)\b/i);
  assert.deepEqual(doc.match(/\son[a-z]+\s*=/gi) || [], [], 'zero inline event handlers');
  assert.deepEqual(doc.match(/<[a-z][^>]*\sstyle\s*=/gi) || [], [], 'zero inline style= attributes');
  assert.doesNotMatch(doc, /https?:\/\//i, 'zero http:// or https:// URLs anywhere in airgapped HTML');
  assert.doesNotMatch(doc, /javascript:/i);

  // Hostile XSS and secrets scrubbed / escaped
  assert.ok(!doc.includes(SECRET_KEY), 'secret scrubbed');
  assert.ok(!doc.includes('<img src=x'), 'XSS tag escaped');
  assert.ok(doc.includes('AgentRelay Budget Burn &amp; Quota Forecast'));

  // Empty ledger SVG HTML renders cleanly with zero NaN/Infinity
  const emptyDoc = formatForecastHtml(computeBudgetForecast({ rows: [], nowMs: NOW }));
  assert.match(emptyDoc, /id="burnCurveChart"/);
  assert.match(emptyDoc, /id="tierSavingsChart"/);
  assert.doesNotMatch(emptyDoc, /\bNaN\b|\bInfinity\b/);

  // buildForecastHtmlReport helper works directly on a hub
  const hub = createHub({ dbPath: ':memory:' });
  try {
    hub.logSavings({ workspace: 'demo', tier: 'cloud', actualCostUsd: 3 });
    const hubDoc = buildForecastHtmlReport(hub, { days: 14, monthlyBudgetUsd: 25, offloadPct: 40, appVersion: APP_VERSION });
    assert.match(hubDoc, /<!DOCTYPE html>/);
    assert.match(hubDoc, /id="burnCurveChart"/);
    assert.ok(hubDoc.includes(`AgentRelay v${APP_VERSION}`));
  } finally {
    hub.close();
  }
});

/* ========================================================================= */
/* 6. CLI `agentrelay forecast`                                               */
/* ========================================================================= */

test('v2.3.0 CLI: agentrelay forecast — text, --json, --markdown, --html, --out, --strict exit 2, bad flags exit 1', () => {
  withTempDb((dir, dbPath) => {
    const hub = createHub({ dbPath });
    // Log enough spend today to exceed a $5 monthly budget
    hub.logSavings({ workspace: 'ops', tier: 'cloud', provider: 'anthropic', actualCostUsd: 6.0, estimatedCloudCostUsd: 6.0 });
    hub.logSavings({ workspace: 'ops', tier: 'local', provider: 'lm-studio', actualCostUsd: 0, estimatedCloudCostUsd: 1.0 });
    hub.close();

    // Default text output
    const txt = runCli('forecast', ['--db', dbPath, '--monthly-budget', '5', '--offload-pct', '50']);
    assert.equal(txt.status, 0, txt.stderr);
    assert.match(txt.stdout, /AgentRelay Budget Burn & Quota Forecast \[OVER_BUDGET\]/);
    assert.match(txt.stdout, /50% cloud -> local/);

    // --json output
    const js = runCli('forecast', ['--db', dbPath, '--days', '14', '--monthly-budget', '5', '--offload-pct', '40', '--offload-target', 'overflow', '--json']);
    assert.equal(js.status, 0, js.stderr);
    const parsed = JSON.parse(js.stdout);
    assert.equal(parsed.format, FORECAST_FORMAT);
    assert.equal(parsed.status, 'OVER_BUDGET');
    assert.equal(parsed.simulation.offloadPct, 40);
    assert.equal(parsed.simulation.offloadTarget, 'overflow');

    // --markdown output + --out
    const mdOut = path.join(dir, 'forecast.md');
    const mdRes = runCli('forecast', ['--db', dbPath, '--monthly-budget', '5', '--markdown', '--out', mdOut]);
    assert.equal(mdRes.status, 0, mdRes.stderr);
    assert.ok(fs.readFileSync(mdOut, 'utf8').includes('# AgentRelay Budget Burn & Quota Forecast'));

    // --html <path> writes standalone dark-mode SVG HTML
    const htmlOut = path.join(dir, 'forecast.html');
    const htmlRes = runCli('forecast', ['--db', dbPath, '--monthly-budget', '5', '--offload-pct', '50', '--html', htmlOut]);
    assert.equal(htmlRes.status, 0, htmlRes.stderr);
    assert.match(htmlRes.stdout, /0 external URLs/);
    const writtenHtml = fs.readFileSync(htmlOut, 'utf8');
    assert.match(writtenHtml, /id="burnCurveChart"/);
    assert.match(writtenHtml, /id="tierSavingsChart"/);
    assert.doesNotMatch(writtenHtml, /<script\b/i);

    // --strict exits 2 on OVER_BUDGET (both text and --html)
    const strictFail = runCli('forecast', ['--db', dbPath, '--monthly-budget', '5', '--strict']);
    assert.equal(strictFail.status, 2);
    const strictHtmlFail = runCli('forecast', ['--db', dbPath, '--monthly-budget', '5', '--html', htmlOut, '--strict']);
    assert.equal(strictHtmlFail.status, 2);

    // --strict exits 0 on ON_TRACK (generous cap)
    const strictOk = runCli('forecast', ['--db', dbPath, '--monthly-budget', '5000', '--strict']);
    assert.equal(strictOk.status, 0);

    // Bad / unknown / conflicting flags exit 1
    for (const badArgs of [
      ['--db', dbPath, '--bogus'],
      ['--db', dbPath, 'unexpected-arg'],
      ['--db', dbPath, '--json', '--markdown'],
      ['--db', dbPath, '--html', htmlOut, '--out', mdOut],
      ['--db', dbPath, '--html'],
      ['--db', dbPath, '--strict=yes'],
      ['--db', dbPath, '--offload-pct', '150'],
      ['--db', dbPath, '--offload-target', 'invalid'],
      ['--db', dbPath, '--days', '999'],
      ['--db', dbPath, '--monthly-budget', '-10'],
    ]) {
      const r = runCli('forecast', badArgs);
      assert.equal(r.status, 1, `expected exit 1 for ${badArgs.join(' ')}`);
    }
  });
});

/* ========================================================================= */
/* 7. REST `GET /api/forecast`                                                */
/* ========================================================================= */

test('v2.3.0 REST: GET /api/forecast returns forecast with nosniff + no-store and rejects invalid params (400)', async () => {
  await withServer(
    {
      seed: (hub) => {
        hub.setBudget({ monthlyCapUsd: 50 });
        hub.logSavings({ workspace: 'alpha', tier: 'cloud', actualCostUsd: 12, estimatedCloudCostUsd: 12 });
        hub.logSavings({ workspace: 'beta', tier: 'local', actualCostUsd: 0, estimatedCloudCostUsd: 2 });
      },
    },
    async (srv) => {
      const res = await fetch(`${srv.url}/api/forecast?days=14&workspace=alpha&monthlyBudgetUsd=10&offloadPct=50&offloadTarget=local`);
      assert.equal(res.status, 200);
      assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
      assert.match(res.headers.get('cache-control') || '', /no-store/);
      const body = await res.json();
      assert.equal(body.format, FORECAST_FORMAT);
      assert.equal(body.workspace, 'alpha');
      assert.equal(body.status, 'OVER_BUDGET');
      assert.equal(body.simulation.offloadPct, 50);
      assert.equal(body.simulation.offloadTarget, 'local');

      for (const bad of [
        '/api/forecast?unknown=1',
        '/api/forecast?days=0',
        '/api/forecast?days=91',
        '/api/forecast?days=7&days=14',
        '/api/forecast?monthlyBudgetUsd=-5',
        '/api/forecast?offloadPct=101',
        '/api/forecast?offloadTarget=cloud',
        '/api/forecast?workspace=%3Cscript%3E&evil=1',
      ]) {
        const r = await fetch(`${srv.url}${bad}`);
        assert.equal(r.status, 400, bad);
        const text = await r.text();
        assert.ok(!text.includes('<script>'), '400 never echoes raw input');
      }
    }
  );
});

test('v2.3.0 REST: GET /api/forecast enforces dashboard password auth (401) and loopback Host check (403)', async () => {
  await withServer({ password: 'test-secret-password-230' }, async (srv) => {
    const unauth = await fetch(`${srv.url}/api/forecast`);
    assert.equal(unauth.status, 401);

    const dnsRebind = await rawRequest(srv, { path: '/api/forecast', host: 'evil.example' });
    assert.equal(dnsRebind.status, 403);
  });
});

/* ========================================================================= */
/* 8. Dashboard Card: Markup, CSP, Delegated Wiring & vm Sandbox              */
/* ========================================================================= */

test('v2.3.0 UI & CSP: Budget Forecast card has zero inline handlers/styles/forms/CDNs and valid wiring', () => {
  const s = sectionHtml(SECTION);
  assert.match(s, /<h2 id="v230ForecastHeading">Budget Forecast &amp; Offload Simulator<\/h2>/);
  for (const id of [
    'v230ForecastDays',
    'v230ForecastBudget',
    'v230ForecastOffloadPct',
    'v230ForecastTarget',
    'v230ForecastRefreshBtn',
    'v230ForecastStatus',
    'v230ForecastRunway',
    'v230ForecastSimStatus',
    'v230ForecastMeta',
    'v230KpiDaily',
    'v230Kpi7d',
    'v230Kpi30d',
    'v230KpiEom',
    'v230KpiRunway',
    'v230KpiSaved',
    'v230ForecastRows',
    'v230ForecastError',
  ]) {
    assert.match(s, new RegExp(`id="${id}"`), id);
  }

  for (const chunk of [s, panelScript.body, html]) {
    assert.deepEqual(chunk.match(/\son[a-z]+\s*=/gi) || [], []);
    assert.doesNotMatch(chunk, /javascript:/i);
    assert.doesNotMatch(chunk, /setAttribute\(\s*['"`](on[a-z]+|style)/i);
  }
  assert.doesNotMatch(s, /<form\b|data-submit-action|\sstyle\s*=/);
  assert.doesNotMatch(panelScript.body, /\sstyle\s*=|\.style\.|\beval\(|new Function|document\.write|insertAdjacentHTML|outerHTML|innerHTML/);
  assert.deepEqual(html.match(/<[a-z][^>]*\sstyle\s*=/gi) || [], [], 'zero style= attributes anywhere');
  assert.equal((html.match(/<form\s[^>]*>/gi) || []).length, 13, 'still exactly 13 <form> tags');
  assert.equal((html.match(/\sdata-submit-action\s*=\s*"/g) || []).length, 12, 'still exactly 12 delegated forms');
  assert.doesNotMatch(html, /\bnonce\s*=/i, 'nonce-free on disk');
  assert.deepEqual(html.match(/(?:src|href)\s*=\s*["']?(?:https?:)?\/\/[^"'\s>]+/gi) || [], [], 'zero external CDN URLs');

  for (const action of ['forecast-refresh', 'forecast-days', 'forecast-budget', 'forecast-offload-pct', 'forecast-target']) {
    assert.ok(panelScript.body.includes(`'${action}'`), action);
    assert.ok(!mainScript.body.includes(`'${action}'`), `${action} stays in v230 panel script`);
  }
  assert.doesNotThrow(() => new vm.Script(panelScript.body, { filename: 'index.html#v230ForecastPanelScript' }));
});

function fakeDom(fetchImpl) {
  const els = new Map();
  const listeners = {};
  const mkNode = (tagName, id = '') => {
    const classes = new Set();
    const attrs = {};
    const node = {
      tagName: String(tagName || 'div').toUpperCase(),
      id,
      textContent: '',
      value: '',
      className: '',
      dataset: {},
      section: SECTION,
      attrs,
      children: [],
      classList: { toggle: (c, on) => (on ? classes.add(c) : classes.delete(c)), contains: (c) => classes.has(c) },
      setAttribute: (k, v) => {
        attrs[k] = String(v);
      },
      getAttribute: (k) => attrs[k] ?? null,
      appendChild: (child) => {
        node.children.push(child);
        return child;
      },
      replaceChildren: (...nodes) => {
        node.children = [...nodes];
      },
      contains: (other) => other?.section === id,
      closest() {
        return this;
      },
    };
    return node;
  };
  const el = (id) => {
    if (!els.has(id)) els.set(id, mkNode('div', id));
    return els.get(id);
  };
  el('v230ForecastDays').value = '30';
  el('v230ForecastBudget').value = '';
  el('v230ForecastOffloadPct').value = '0';
  el('v230ForecastTarget').value = 'local';
  el('v230ForecastDays').dataset.changeAction = 'forecast-days';
  el('v230ForecastBudget').dataset.changeAction = 'forecast-budget';
  el('v230ForecastOffloadPct').dataset.changeAction = 'forecast-offload-pct';
  el('v230ForecastTarget').dataset.changeAction = 'forecast-target';
  const document = {
    getElementById: el,
    createElement: (tag) => mkNode(tag),
    addEventListener: (type, fn) => (listeners[type] ||= []).push(fn),
  };
  const fire = (type, target) => {
    const ev = { target, defaultPrevented: false, preventDefault() { this.defaultPrevented = true; } };
    for (const fn of listeners[type] || []) fn(ev);
    return ev;
  };
  return { els: el, fire, context: { document, fetch: fetchImpl, URLSearchParams, JSON, Object, Number, String, Array, Math, Error, Promise, console } };
}

const flush = () => new Promise((r) => setTimeout(r, 15));
const jsonResponse = (body, status = 200) => ({ ok: status >= 200 && status < 300, status, text: async () => JSON.stringify(body) });

test('v2.3.0 vm sandbox: renders forecast, updates offload controls, escapes hostile XSS, drops stale responses, handles 401/errors', async () => {
  const sample = computeBudgetForecast({
    rows: [
      { workspace: EVIL_STR, tier: 'cloud', actualCostUsd: 35, createdAt: NOW - DAY },
      { workspace: EVIL_SVG, tier: 'local', actualCostUsd: 0, createdAt: NOW - 2 * DAY },
    ],
    nowMs: NOW,
    monthlyBudgetUsd: 25,
    offloadPct: 50,
  });
  const calls = [];
  const dom = fakeDom(async (url) => {
    calls.push(url);
    return jsonResponse(sample);
  });
  vm.runInNewContext(panelScript.body, dom.context);
  await flush();

  assert.equal(calls[0], '/api/forecast?days=30&offloadPct=0&offloadTarget=local');
  assert.equal(dom.els('v230ForecastStatus').textContent, 'OVER_BUDGET');
  assert.equal(dom.els('v230ForecastStatus').className, 'v230-status over_budget');
  assert.equal(dom.els('v230ForecastRows').children.length, 3);
  assert.deepEqual(
    dom.els('v230ForecastRows').children.map((tr) => tr.getAttribute('data-forecast-tier')),
    ['local', 'overflow', 'cloud']
  );

  // Change monthly budget & offload pct & target
  dom.els('v230ForecastBudget').value = '50';
  dom.fire('change', dom.els('v230ForecastBudget'));
  await flush();
  assert.equal(calls.at(-1), '/api/forecast?days=30&offloadPct=0&offloadTarget=local&monthlyBudgetUsd=50');

  dom.els('v230ForecastOffloadPct').value = '75';
  dom.fire('change', dom.els('v230ForecastOffloadPct'));
  await flush();
  assert.equal(calls.at(-1), '/api/forecast?days=30&offloadPct=75&offloadTarget=local&monthlyBudgetUsd=50');

  dom.els('v230ForecastTarget').value = 'overflow';
  dom.fire('change', dom.els('v230ForecastTarget'));
  await flush();
  assert.equal(calls.at(-1), '/api/forecast?days=30&offloadPct=75&offloadTarget=overflow&monthlyBudgetUsd=50');

  // Tampered value falls back cleanly to allowlisted default
  dom.els('v230ForecastOffloadPct').value = '999&evil=1';
  dom.fire('change', dom.els('v230ForecastOffloadPct'));
  await flush();
  assert.equal(dom.els('v230ForecastOffloadPct').value, '0');

  // 401 unlock hint
  const locked = fakeDom(async () => jsonResponse({ error: 'Authentication required' }, 401));
  vm.runInNewContext(panelScript.body, locked.context);
  await flush();
  assert.match(locked.els('v230ForecastMeta').textContent, /Unlock the board/);

  // Wrong format -> error box
  const wrong = fakeDom(async () => jsonResponse({ format: 'unexpected' }));
  vm.runInNewContext(panelScript.body, wrong.context);
  await flush();
  assert.match(wrong.els('v230ForecastError').textContent, /unexpected response/);

  // Stale out-of-order response is dropped
  const resolvers = [];
  const raceDom = fakeDom((url) => new Promise((resolve) => resolvers.push({ url, resolve })));
  vm.runInNewContext(panelScript.body, raceDom.context);
  raceDom.els('v230ForecastDays').value = '7';
  raceDom.fire('change', raceDom.els('v230ForecastDays'));
  assert.equal(resolvers.length, 2);
  const okReport = computeBudgetForecast({ rows: [], nowMs: NOW, monthlyBudgetUsd: 100 });
  resolvers[1].resolve(jsonResponse(okReport));
  await flush();
  resolvers[0].resolve(jsonResponse(sample));
  await flush();
  assert.equal(raceDom.els('v230ForecastStatus').textContent, 'ON_TRACK', 'stale response dropped');
  assert.equal(raceDom.els(SECTION).dataset.loaded, '/api/forecast?days=7&offloadPct=0&offloadTarget=local');
});

/* ========================================================================= */
/* 9. Served Page & Headless Chrome Verification (Dashboard + file:// SVG)    */
/* ========================================================================= */

test('v2.3.0 server: served dashboard injects per-request CSP nonce on #v230ForecastPanelScript', async () => {
  await withServer({}, async (srv) => {
    const res = await fetch(`${srv.url}/`);
    const csp = res.headers.get('content-security-policy') || '';
    const nonce = csp.match(/'nonce-([^']+)'/)[1];
    const body = await res.text();
    assert.match(body, new RegExp(`<script nonce="${nonce.replace(/[+/=]/g, '\\$&')}" id="v230ForecastPanelScript">`));
    assert.match(body, /id="v230ForecastSection"/);
    assert.deepEqual(body.match(/\son[a-z]+\s*=/gi) || [], []);
  });
});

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
  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v230-chrome-'));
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

test('v2.3.0 headless Chrome: Budget Forecast dashboard card controls & offload simulator — zero CSP/console/404/third-party/XSS errors', { timeout: 90_000 }, async (t) => {
  const chromePath = findChrome();
  if (!chromePath) {
    t.diagnostic('Chrome not found (set CHROME_PATH); browser verification skipped');
    return;
  }
  t.diagnostic(`using ${chromePath}`);
  await withServer(
    {
      seed: (hub) => {
        hub.setBudget({ monthlyCapUsd: 10 });
        hub.logSavings({ workspace: EVIL_STR, tier: 'cloud', provider: 'anthropic', actualCostUsd: 12, estimatedCloudCostUsd: 12 });
      },
    },
    async (srv) => {
      await withChromePage(chromePath, `${srv.url}/`, async ({ evaluate, until, errors, responses, requests }) => {
        const waitLoaded = async (expectUrl, label) => {
          await until(`document.getElementById('${SECTION}').dataset.loaded === ${JSON.stringify(expectUrl)}`, label);
          return evaluate(`({
            status: document.getElementById('v230ForecastStatus').textContent,
            badge: document.getElementById('v230ForecastStatus').className,
            simPill: document.getElementById('v230ForecastSimStatus').textContent,
            saved: document.getElementById('v230KpiSaved').textContent,
            rows: document.querySelectorAll('#v230ForecastRows tr[data-forecast-tier]').length,
            injected: document.querySelectorAll('#${SECTION} img, #${SECTION} script, #${SECTION} iframe, #${SECTION} svg').length,
            styled: document.querySelectorAll('#${SECTION} [style]').length,
            errorHidden: document.getElementById('v230ForecastError').classList.contains('hidden'),
          })`);
        };

        const first = await waitLoaded('/api/forecast?days=30&offloadPct=0&offloadTarget=local', 'initial forecast load');
        assert.equal(first.status, 'OVER_BUDGET');
        assert.equal(first.badge, 'v230-status over_budget');
        assert.equal(first.rows, 3);
        assert.equal(first.injected, 0);
        assert.equal(first.styled, 0);
        assert.equal(first.errorHidden, true);

        // Switch offload to 50% and budget cap to $100
        await evaluate(`(() => { const s = document.getElementById('v230ForecastOffloadPct'); s.value = '50'; s.dispatchEvent(new Event('change', { bubbles: true })); })()`);
        const second = await waitLoaded('/api/forecast?days=30&offloadPct=50&offloadTarget=local', 'offloadPct=50');
        assert.notEqual(second.saved, '$0.0000');

        await evaluate(`(() => { const s = document.getElementById('v230ForecastBudget'); s.value = '100'; s.dispatchEvent(new Event('change', { bubbles: true })); })()`);
        const third = await waitLoaded('/api/forecast?days=30&offloadPct=50&offloadTarget=local&monthlyBudgetUsd=100', 'budget=100');
        assert.equal(third.status, 'ON_TRACK');

        const before = responses.filter((r) => r.url.includes('/api/forecast?')).length;
        await evaluate(`document.getElementById('v230ForecastRefreshBtn').click()`);
        await waitFor(() => responses.filter((r) => r.url.includes('/api/forecast?')).length > before, 10_000, 'refresh forecast');

        await new Promise((r) => setTimeout(r, 350));
        const origin = new URL(srv.url).origin;
        assert.deepEqual(
          requests.filter((u) => !u.startsWith(origin) && !u.startsWith('data:') && !u.startsWith('about:')),
          [],
          'zero third-party requests'
        );
        assert.ok(responses.some((r) => r.url.includes('/api/forecast') && r.status === 200));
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

test('v2.3.0 headless Chrome: standalone dark-mode SVG HTML report renders via file:// with zero CSP violations, zero scripts, zero external calls', { timeout: 90_000 }, async (t) => {
  const chromePath = findChrome();
  if (!chromePath) {
    t.diagnostic('Chrome not found (set CHROME_PATH); file:// SVG report browser check skipped');
    return;
  }
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v230-html-'));
  try {
    const file = path.join(dir, 'forecast.html');
    const report = computeBudgetForecast({
      rows: [
        { workspace: EVIL_STR, tier: 'cloud', actualCostUsd: 24, createdAt: NOW - 2 * DAY },
        { workspace: EVIL_STR, tier: 'overflow', actualCostUsd: 3, createdAt: NOW - DAY },
      ],
      days: 30,
      nowMs: NOW,
      monthlyBudgetUsd: 40,
      offloadPct: 50,
      offloadTarget: 'local',
      appVersion: APP_VERSION,
    });
    fs.writeFileSync(file, formatForecastHtml(report), 'utf8');
    const fileUrl = pathToFileURL(file).href;
    await withChromePage(chromePath, fileUrl, async ({ evaluate, errors, responses, requests }) => {
      await new Promise((r) => setTimeout(r, 350));
      const state = await evaluate(`({
        title: document.title,
        scripts: document.scripts.length,
        forms: document.forms.length,
        burnRect: document.getElementById('burnCurveChart').getBoundingClientRect().toJSON(),
        barRect: document.getElementById('tierSavingsChart').getBoundingClientRect().toJSON(),
        bg: getComputedStyle(document.body).backgroundColor,
        handlersOrStyle: [...document.querySelectorAll('*')].filter((el) => [...el.attributes].some((a) => /^on/i.test(a.name) || a.name === 'style')).length,
        injected: document.querySelectorAll('img, script, iframe, link, object, embed').length,
      })`);
      assert.match(state.title, /^AgentRelay Budget Burn & Quota Forecast/);
      assert.equal(state.scripts, 0);
      assert.equal(state.forms, 0);
      assert.ok(state.burnRect.width > 100 && state.burnRect.height > 50, 'burnCurveChart SVG rendered');
      assert.ok(state.barRect.width > 100 && state.barRect.height > 50, 'tierSavingsChart SVG rendered');
      assert.equal(state.bg, 'rgb(7, 11, 20)', 'dark-mode hashed <style> block applied');
      assert.equal(state.handlersOrStyle, 0);
      assert.equal(state.injected, 0);
      assert.deepEqual(requests.filter((u) => u !== fileUrl && !/^(data|about):/.test(u)), [], 'zero external requests');
      assert.ok(!responses.some((r) => r.status >= 400));
      assert.deepEqual(errors, [], 'zero console/CSP errors');
      assert.deepEqual(await evaluate('window.__cspViolations'), [], 'zero CSP violations');
      assert.equal(await evaluate('window.__xss'), 0);
    });
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

/* ========================================================================= */
/* 10. Release Verification & Additional Edge Cases                           */
/* ========================================================================= */

test('v2.3.0 forecast: zero-budget edge cases, leap-year February EOM, and zero-cloud offload safety', () => {
  // Leap year Feb 2028 (29 days)
  const febNow = Date.UTC(2028, 1, 15, 12, 0, 0);
  const feb = computeBudgetForecast({
    rows: [{ tier: 'local', actualCostUsd: 0, createdAt: febNow - DAY }],
    days: 7,
    nowMs: febNow,
    monthlyBudgetUsd: 0,
    offloadPct: 100,
    offloadTarget: 'local',
  });
  assert.equal(feb.budget.month, '2028-02');
  assert.equal(feb.budget.daysInMonth, 29);
  assert.equal(feb.burnCurve.length, 29);
  assert.equal(feb.status, 'ON_TRACK');
  assert.equal(feb.budget.exhaustionUnbounded, true);
  assert.equal(feb.simulation.dailySavingsUsd, 0);

  // $0 budget with positive spend -> OVER_BUDGET
  const zeroOver = computeBudgetForecast({
    rows: [{ tier: 'cloud', actualCostUsd: 0.05, createdAt: febNow - HOUR }],
    days: 7,
    nowMs: febNow,
    monthlyBudgetUsd: 0,
  });
  assert.equal(zeroOver.status, 'OVER_BUDGET');
  assert.equal(zeroOver.budget.alreadyExhausted, true);
  assert.equal(zeroOver.budget.daysUntilExhaustion, 0);
});

test('v2.3.0 forecast: deterministic identical output for identical inputs and unknown tier defaults to cloud', () => {
  const rows = [
    { workspace: 'z', tier: 'unknown-tier', actualCostUsd: 1.25, createdAt: NOW - DAY },
    { workspace: 'a', tier: 'local', actualCostUsd: 0, createdAt: NOW - 2 * DAY },
  ];
  const a = formatForecastJson(computeBudgetForecast({ rows, nowMs: NOW, monthlyBudgetUsd: 30, offloadPct: 25 }));
  const b = formatForecastJson(computeBudgetForecast({ rows, nowMs: NOW, monthlyBudgetUsd: 30, offloadPct: 25 }));
  assert.equal(a, b);
  const parsed = JSON.parse(a);
  assert.deepEqual(parsed.workspaces, ['a', 'z']);
  assert.equal(parsed.tiers.find((t) => t.tier === 'cloud').lookbackRequests, 1);
});

test('v2.3.0 forecast: JSON/Text/Markdown/HTML renderers handle no-budget-configured mode cleanly', () => {
  const r = computeBudgetForecast({
    rows: [{ tier: 'cloud', actualCostUsd: 4, createdAt: NOW - DAY }],
    nowMs: NOW,
    days: 7,
    offloadPct: 30,
    offloadTarget: 'overflow',
  });
  assert.equal(r.budget.monthlyBudgetUsd, null);
  assert.equal(r.budget.budgetSource, 'none');
  assert.equal(r.status, 'ON_TRACK');
  assert.match(formatForecastText(r), /none configured/);
  assert.match(formatForecastMarkdown(r), /no cap set/);
  const doc = formatForecastHtml(r);
  assert.match(doc, /No cap configured/);
  assert.doesNotMatch(doc, /\bNaN\b/);
});

test('v2.3.0 forecast: offload to overflow respects hub-configured pricing ratio when no overflow rows exist', () => {
  const hub = createHub({ dbPath: ':memory:' });
  try {
    hub.setBudget({ overflowInputPerM: 0.5, overflowOutputPerM: 1.5, cloudInputPerM: 5, cloudOutputPerM: 15 });
    hub.logSavings({ workspace: 'pricing', tier: 'cloud', actualCostUsd: 10 });
    const r = buildBudgetForecast(hub, { days: 7, offloadPct: 50, offloadTarget: 'overflow' });
    // (0.5 + 1.5) / (5 + 15) = 2 / 20 = 0.1
    assert.equal(r.simulation.targetCostRatio, 0.1);
    assert.ok(r.simulation.savings30dUsd > 0);
  } finally {
    hub.close();
  }
});

test('v2.3.0 forecast: CLI --html combined with --json writes HTML file AND prints JSON to stdout', () => {
  withTempDb((dir, dbPath) => {
    const hub = createHub({ dbPath });
    hub.logSavings({ workspace: 'combo', tier: 'cloud', actualCostUsd: 2 });
    hub.close();
    const htmlOut = path.join(dir, 'combo.html');
    const res = runCli('forecast', ['--db', dbPath, '--html', htmlOut, '--json', '--monthly-budget', '100']);
    assert.equal(res.status, 0, res.stderr);
    const parsed = JSON.parse(res.stdout);
    assert.equal(parsed.format, FORECAST_FORMAT);
    assert.match(fs.readFileSync(htmlOut, 'utf8'), /id="burnCurveChart"/);
  });
});

test('v2.3.0 forecast: REST /api/forecast uses hub configured monthlyCapUsd when monthlyBudgetUsd query param omitted', async () => {
  await withServer(
    {
      seed: (hub) => {
        hub.setBudget({ monthlyCapUsd: 15 });
        hub.logSavings({ workspace: 'cfg', tier: 'cloud', actualCostUsd: 20 });
      },
    },
    async (srv) => {
      const res = await fetch(`${srv.url}/api/forecast?days=7`);
      assert.equal(res.status, 200);
      const body = await res.json();
      assert.equal(body.budget.monthlyBudgetUsd, 15);
      assert.equal(body.budget.budgetSource, 'configured');
      assert.equal(body.status, 'OVER_BUDGET');
    }
  );
});

test('v2.3.0 release: version 2.3.0 everywhere, zero runtime & dev dependencies, README + CHANGELOG updated', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  const [major, minor] = pkg.version.split('.').map(Number);
  assert.ok(major > 2 || (major === 2 && minor >= 3), `version ${pkg.version} is at least 2.3.0`);
  assert.equal(pkg.version, '2.3.0');
  assert.equal(APP_VERSION, '2.3.0');
  assert.deepEqual(pkg.dependencies ?? {}, {});
  assert.deepEqual(pkg.devDependencies ?? {}, {});
  const hub = createHub({ dbPath: ':memory:' });
  try {
    const init = handleMcpRequest(hub, { jsonrpc: '2.0', id: 1, method: 'initialize', params: {} });
    assert.equal(init.result.serverInfo.version, '2.3.0');
  } finally {
    hub.close();
  }
  const readme = fs.readFileSync(path.join(ROOT, 'README.md'), 'utf8');
  assert.match(readme, /## What's new in v2\.3\.0/);
  assert.match(readme, /agentrelay forecast /);
  assert.match(readme, /GET \/api\/forecast/);
  assert.match(readme, /#v230ForecastSection/);
  const changelog = fs.readFileSync(path.join(ROOT, 'CHANGELOG.md'), 'utf8');
  assert.match(changelog, /## \[2\.3\.0\]/);
  assert.ok(changelog.indexOf('[2.3.0]') < changelog.indexOf('[2.2.0]'));
});

/* ========================================================================= */
/* 11. Security & Data-Integrity Hardening Regression Tests (All 7 Findings) */
/* ========================================================================= */

test('v2.3.0 security #1: non-finite & 1e303 overflow rows capped; hub.logSavings rejects non-finite / >1e9 costs; zero $Infinity/$NaN', () => {
  const rows = [
    { workspace: 'inf', tier: 'cloud', inputTokens: Infinity, outputTokens: -Infinity, actualCostUsd: Infinity, estimatedCloudCostUsd: -Infinity, createdAt: NOW - DAY },
    { workspace: 'huge', tier: 'cloud', inputTokens: 1e303, outputTokens: 5e15, actualCostUsd: 1e303, estimatedCloudCostUsd: 1e303, createdAt: NOW - 2 * DAY },
    { workspace: 'nan', tier: 'overflow', inputTokens: NaN, outputTokens: NaN, actualCostUsd: NaN, estimatedCloudCostUsd: NaN, createdAt: NOW - 3 * DAY },
  ];
  const r = computeBudgetForecast({ rows, days: 30, nowMs: NOW, monthlyBudgetUsd: 100, offloadPct: 50 });

  // Non-finite row contributed 0; oversized row capped at 1e9 cost and 1e12 tokens
  assert.equal(r.totals.lookbackSpendUsd, 1e9);
  assert.equal(r.totals.lookbackBaselineCloudUsd, 1e9);
  assert.equal(r.totals.lookbackTokens, 1e12);
  assert.ok(Number.isFinite(r.velocity.weightedUsdPerDay));
  assert.ok(Number.isFinite(r.projections.eom.spendUsd));

  for (const out of [formatForecastJson(r), formatForecastText(r), formatForecastMarkdown(r), formatForecastHtml(r)]) {
    assert.doesNotMatch(out, /\$Infinity|\$NaN|\bInfinity\b|\bNaN\b/);
  }

  // Even a hand-crafted corrupted forecast object passed directly to formatForecastHtml/Text/Markdown emits zero Infinity/NaN
  const crafted = structuredClone(r);
  crafted.velocity.weightedUsdPerDay = Infinity;
  crafted.velocity.burnTrendPct = NaN;
  crafted.budget.monthlyBudgetUsd = Infinity;
  crafted.projections['30d'].byTier.cloud.spendUsd = 1e308;
  crafted.simulation.savings30dUsd = NaN;
  crafted.burnCurve[0].actualCumulativeUsd = 1e308;
  crafted.burnCurve[1].baselineCumulativeUsd = Infinity;
  for (const out of [formatForecastText(crafted), formatForecastMarkdown(crafted), formatForecastHtml(crafted)]) {
    assert.doesNotMatch(out, /\$Infinity|\$NaN|\bInfinity\b|\bNaN\b/);
  }

  // hub.logSavings rejects non-finite and oversized (> 1e9) costs cleanly
  const hub = createHub({ dbPath: ':memory:' });
  try {
    for (const bad of [
      { actualCostUsd: Infinity },
      { actualCostUsd: -Infinity },
      { actualCostUsd: NaN },
      { actualCostUsd: 1e9 + 1 },
      { actualCostUsd: 1e303 },
      { estimatedCloudCostUsd: Infinity },
      { estimatedCloudCostUsd: NaN },
      { estimatedCloudCostUsd: 1e9 + 0.01 },
      { inputTokensEst: Infinity },
      { inputTokensEst: 1e12 + 1 },
      { outputTokensEst: 1e13 },
    ]) {
      assert.throws(() => hub.logSavings({ tier: 'cloud', ...bad }), /must be/, JSON.stringify(bad));
    }
    // Boundary value (1e9) still accepted cleanly
    const ok = hub.logSavings({ tier: 'cloud', actualCostUsd: 1e9, estimatedCloudCostUsd: 1e9 });
    assert.equal(ok.entry.actualCostUsd, 1e9);
  } finally {
    hub.close();
  }
});

test('v2.3.0 security #2: CLI --html and --out reject symlinks (O_NOFOLLOW) and enforce 0o600 permissions', () => {
  withTempDb((dir, dbPath) => {
    const hub = createHub({ dbPath });
    hub.logSavings({ workspace: 'sec', tier: 'cloud', actualCostUsd: 4 });
    hub.close();

    const htmlPath = path.join(dir, 'report.html');
    const outPath = path.join(dir, 'report.json');

    // Pre-create permissive 0o644 file to verify overwrite tightens permissions to 0o600
    fs.writeFileSync(htmlPath, 'old', { mode: 0o644 });
    if (process.platform !== 'win32') fs.chmodSync(htmlPath, 0o644);

    const htmlRes = runCli('forecast', ['--db', dbPath, '--html', htmlPath]);
    assert.equal(htmlRes.status, 0, htmlRes.stderr);
    const outRes = runCli('forecast', ['--db', dbPath, '--json', '--out', outPath]);
    assert.equal(outRes.status, 0, outRes.stderr);

    if (process.platform !== 'win32') {
      assert.equal(fs.statSync(htmlPath).mode & 0o777, 0o600, '--html writes mode 0o600');
      assert.equal(fs.statSync(outPath).mode & 0o777, 0o600, '--out writes mode 0o600');

      // Symlink rejection via O_NOFOLLOW
      const sentinel = path.join(dir, 'sentinel.txt');
      fs.writeFileSync(sentinel, 'DO-NOT-OVERWRITE', 'utf8');
      const htmlLink = path.join(dir, 'link.html');
      const outLink = path.join(dir, 'link.json');
      fs.symlinkSync(sentinel, htmlLink);
      fs.symlinkSync(sentinel, outLink);

      const symHtml = runCli('forecast', ['--db', dbPath, '--html', htmlLink]);
      assert.equal(symHtml.status, 1, '--html refuses to follow symlink');
      assert.equal(fs.readFileSync(sentinel, 'utf8'), 'DO-NOT-OVERWRITE');

      const symOut = runCli('forecast', ['--db', dbPath, '--json', '--out', outLink]);
      assert.equal(symOut.status, 1, '--out refuses to follow symlink');
      assert.equal(fs.readFileSync(sentinel, 'utf8'), 'DO-NOT-OVERWRITE');
    }
  });
});

test('v2.3.0 security #3: normalizeEntry scrubs secrets BEFORE slicing workspace to 128 chars', () => {
  const secretAt115 = `${'a'.repeat(115)}${SECRET_KEY}`;
  const secretAt124 = `${'b'.repeat(124)}${SECRET_KEY}`;
  const r = computeBudgetForecast({
    rows: [
      { workspace: secretAt115, tier: 'cloud', actualCostUsd: 2, createdAt: NOW - DAY },
      { workspace: secretAt124, tier: 'cloud', actualCostUsd: 3, createdAt: NOW - 2 * DAY },
    ],
    nowMs: NOW,
  });
  for (const ws of r.workspaces) {
    assert.ok(ws.length <= 128, `workspace truncated to <=128 chars: ${ws.length}`);
    assert.ok(!ws.includes('sk-or-v1'), `no secret prefix leaked: ${ws}`);
    assert.ok(!ws.includes('99887766'), `no secret body leaked: ${ws}`);
  }
  assert.ok(r.workspaces.some((w) => w === `${'a'.repeat(115)}[REDACTED]`));
  for (const rendered of [formatForecastJson(r), formatForecastText(r), formatForecastMarkdown(r), formatForecastHtml(r)]) {
    assert.ok(!rendered.includes('sk-or-v1'), 'no secret prefix in any renderer');
  }
});

test('v2.3.0 security #4: defangUrls defangs word-char and digit-prefixed URLs (ws_https://, 1https://)', () => {
  assert.equal(defangUrls('ws_https://evil.example/x'), 'ws_https[:]//evil.example/x');
  assert.equal(defangUrls('1https://evil.example/x'), '1https[:]//evil.example/x');
  assert.equal(defangUrls('foo_http://a.example/b and +https://c.example'), 'foo_http[:]//a.example/b and +https[:]//c.example');
  assert.equal(defangUrls('see https://a.example/x and ftp://b and HTTP://C'), 'see https[:]//a.example/x and ftp[:]//b and HTTP[:]//C');
  assert.equal(defangUrls('s3://bucket/key and my-app+1.2://host'), 's3[:]//bucket/key and my-app+1.2[:]//host');
  assert.equal(escHtml('ws_https://evil.example/x 1https://evil.example/y'), 'ws_https[:]//evil.example/x 1https[:]//evil.example/y');

  // Airgapped forecast HTML contains zero live http:// or https:// even with prefixed URLs
  const f = computeBudgetForecast({
    rows: [{ workspace: 'ws_https://evil.example/x 1https://evil.example/y', tier: 'cloud', actualCostUsd: 5, createdAt: NOW - DAY }],
    nowMs: NOW,
  });
  const doc = formatForecastHtml(f);
  assert.doesNotMatch(doc, /https?:\/\//i);
});

test('v2.3.0 security #5: #v230ForecastPanelScript uses safe DOM APIs (zero innerHTML) and rejects prototype keys', async () => {
  assert.doesNotMatch(panelScript.body, /\binnerHTML\b/, 'zero innerHTML sink in #v230ForecastPanelScript');

  const protoPayload = {
    format: FORECAST_FORMAT,
    status: 'constructor',
    advice: 'proto test',
    workspace: 'all',
    velocity: { weightedUsdPerDay: 1 },
    projections: { '7d': { spendUsd: 7 }, '30d': { spendUsd: 30 } },
    budget: { month: '2026-12', monthlyBudgetUsd: 100, budgetSource: 'override', mtdSpendUsd: 10, projectedMonthEndSpendUsd: 25, daysUntilExhaustion: 90 },
    simulation: { offloadPct: 0, offloadTarget: 'local', savings30dUsd: 0, simulatedStatus: 'toString' },
    tiers: [
      { tier: 'constructor', weightedUsdPerDay: 1, projected7dSpendUsd: 7, projected30dSpendUsd: 30, projectedEomSpendUsd: 25, simulated30dSpendUsd: 30, simulated30dRequests: 10 },
      { tier: '__proto__', weightedUsdPerDay: 0, projected7dSpendUsd: 0, projected30dSpendUsd: 0, projectedEomSpendUsd: 0, simulated30dSpendUsd: 0, simulated30dRequests: 0 },
      { tier: 'valueOf', weightedUsdPerDay: 0, projected7dSpendUsd: 0, projected30dSpendUsd: 0, projectedEomSpendUsd: 0, simulated30dSpendUsd: 0, simulated30dRequests: 0 },
    ],
  };

  const dom = fakeDom(async () => jsonResponse(protoPayload));
  vm.runInNewContext(panelScript.body, dom.context);
  await flush();

  assert.equal(dom.els('v230ForecastStatus').textContent, 'ON_TRACK', 'prototype key status falls back to ON_TRACK');
  assert.equal(dom.els('v230ForecastStatus').className, 'v230-status on_track');
  assert.match(dom.els('v230ForecastSimStatus').textContent, /ON_TRACK$/);
  assert.equal(dom.els('v230ForecastSimStatus').className, 'v080-pill ok');
  assert.equal(dom.els('v230ForecastRows').children.length, 3);
  for (const tr of dom.els('v230ForecastRows').children) {
    assert.equal(tr.getAttribute('data-forecast-tier'), 'cloud', 'prototype key tier falls back to cloud');
    assert.equal(tr.children[0].children[0].textContent, 'Tier 3 cloud');
  }
});

test('v2.3.0 security #6: UTC fractional-day EOM & burnCurve alignment (mid-day & last day of month)', () => {
  // 1) Fractional UTC day: 2026-12-16T08:00:00Z -> remainingDaysRaw = 15 + 16/24 = 15.666666...
  //    Steady $3/day over 10 days -> projected remaining = 3 * (15 + 16/24) = exact $47.00 (NOT 3 * 15.67 = $47.01)
  const fracNow = Date.UTC(2026, 11, 16, 8, 0, 0);
  const rows = [];
  for (let d = 0; d < 10; d++) {
    rows.push({ workspace: 'ops', tier: 'cloud', actualCostUsd: 3.0, createdAt: fracNow - d * DAY - HOUR });
  }
  const f1 = computeBudgetForecast({ rows, days: 10, nowMs: fracNow, monthlyBudgetUsd: 100, offloadPct: 50 });
  // All 10 rows are in Dec 2026 (Dec 6..16) -> MTD = $30, remaining = $47.00 -> EOM = $77.00
  assert.equal(f1.budget.mtdSpendUsd, 30);
  assert.equal(f1.projections.eom.remainingProjectedSpendUsd, 47);
  assert.equal(f1.projections.eom.spendUsd, 77);
  assert.equal(f1.burnCurve.length, 31);
  assert.equal(f1.burnCurve.at(-1).baselineCumulativeUsd, f1.projections.eom.spendUsd, 'burnCurve final point matches projections.eom exactly');
  assert.equal(f1.burnCurve.at(-1).simulatedCumulativeUsd, f1.simulation.simulatedMonthEndSpendUsd, 'burnCurve final sim point matches simulatedMonthEndSpendUsd');

  // 2) Last day of month: 2026-12-31T06:00:00Z (currentUtcDay === daysInMonth === 31, remainingDaysRaw = 0.75)
  const lastDayNow = Date.UTC(2026, 11, 31, 6, 0, 0);
  const lastDayRows = [];
  for (let d = 0; d < 7; d++) {
    lastDayRows.push({ workspace: 'ops', tier: 'cloud', actualCostUsd: 4.0, createdAt: lastDayNow - d * DAY - HOUR });
  }
  const f2 = computeBudgetForecast({ rows: lastDayRows, days: 7, nowMs: lastDayNow, monthlyBudgetUsd: 50, offloadPct: 50 });
  // MTD = $28, daily = $4/day, remainingDaysRaw = 0.75 -> EOM = $28 + $3 = $31; sim daily = $2 -> sim EOM = $29.50
  assert.equal(f2.budget.mtdSpendUsd, 28);
  assert.equal(f2.projections.eom.spendUsd, 31);
  assert.equal(f2.simulation.simulatedMonthEndSpendUsd, 29.5);
  const lastPt = f2.burnCurve.at(-1);
  assert.equal(lastPt.day, 31);
  assert.equal(lastPt.kind, 'projected');
  assert.equal(lastPt.baselineCumulativeUsd, 31);
  assert.equal(lastPt.simulatedCumulativeUsd, 29.5);

  const svgDoc = formatForecastHtml(f2);
  assert.match(svgDoc, /<path class="svg-baseline" d="M[^"]+ L[^"]+"\/>/, 'final-day baseline path is non-empty');
  assert.match(svgDoc, /<path class="svg-sim" d="M[^"]+ L[^"]+"\/>/, 'final-day simulated path is non-empty');
  assert.ok(!svgDoc.includes('Day 32'), 'X-axis max tick remains Day 31');
});

test('v2.3.0 security #7: CLI rejects blank --out="", --__proto__=x, and parseWorkspace rejects pre-trim length/control/C1/line-sep chars', () => {
  // parseWorkspace pre-trim validation
  for (const badWs of [
    `${' '.repeat(130)}ops`,
    `ops${' '.repeat(130)}`,
    'ops\n',
    '\tops',
    'ops\r',
    'ops\u0085name',
    'ops\u009fname',
    'ops\u2028line',
    'ops\u2029para',
  ]) {
    assert.throws(
      () => normalizeForecastOptions({ workspace: badWs }),
      (err) => err.statusCode === 400,
      `should reject workspace ${JSON.stringify(badWs)}`
    );
  }

  // CLI validation: blank --out="", mutual exclusion with blank --out="", and --__proto__=x unknown flag
  withTempDb((dir, dbPath) => {
    const hub = createHub({ dbPath });
    hub.logSavings({ workspace: 'cli', tier: 'cloud', actualCostUsd: 1 });
    hub.close();

    const htmlOut = path.join(dir, 'f.html');
    for (const [args, expectErr] of [
      [['--db', dbPath, '--out='], /--out must be given a file path/],
      [['--db', dbPath, '--out=   '], /--out must be given a file path/],
      [['--db', dbPath, '--html='], /--html must be given a file path/],
      [['--db', dbPath, '--html', htmlOut, '--out='], /--out must be given a file path|Specify either --html/],
      [['--db', dbPath, '--__proto__=x'], /Unknown flag\(s\) for forecast: --__proto__/],
    ]) {
      const r = runCli('forecast', args);
      assert.equal(r.status, 1, `expected exit 1 for ${args.join(' ')}`);
      assert.match(r.stderr, expectErr, `stderr for ${args.join(' ')}: ${r.stderr}`);
    }
  });
});
