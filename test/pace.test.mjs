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
import {
  PACE_FORMAT,
  PACE_STATUSES,
  buildPaceForecast,
  computePaceForecast,
  formatPaceCsv,
  formatPaceJson,
  formatPaceMarkdown,
  normalizePaceOptions,
} from '../src/pace.mjs';
import { startServer } from '../src/server.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const CLI_PATH = path.join(ROOT, 'bin', 'agentrelay.mjs');
const html = fs.readFileSync(path.join(ROOT, 'src', 'ui', 'index.html'), 'utf8');

const EVIL_WS = '<img src=x onerror=alert(1)>';
const HOUR = 3600000;
const NOW = Date.parse('2026-12-20T12:00:00.000Z');
const SECTION = 'v150PaceSection';

const scriptBlocks = [...html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)].map((m) => ({ attrs: m[1] || '', body: m[2] }));
const panelScript = scriptBlocks.find((s) => /id="v150PacePanelScript"/.test(s.attrs));
const mainScript = scriptBlocks.find((s) => s.body.includes('const CLICK_ACTIONS = {'));

function sectionHtml(id) {
  const start = html.indexOf(`<section class="sheet" id="${id}"`);
  assert.ok(start >= 0, `section #${id} exists`);
  const end = html.indexOf('</section>', start);
  return html.slice(start, end + '</section>'.length);
}

/** Ledger row `hoursAgo` before NOW. */
function row(hoursAgo, tier, actual, baseline, workspace = 'default', tokens = [100, 50]) {
  return {
    workspace, tier, actualCostUsd: actual, estimatedCloudCostUsd: baseline,
    inputTokens: tokens[0], outputTokens: tokens[1], createdAt: new Date(NOW - hoursAgo * HOUR).toISOString(),
  };
}
const forecast = (rows, opts = {}) => computePaceForecast({ rows, nowMs: NOW, ...opts });

/** 10 cloud rows, one per hour (0.5h .. 9.5h ago), $0.10 each, 150 tokens each. */
const steadyRows = () => Array.from({ length: 10 }, (_, i) => row(i + 0.5, 'cloud', 0.1, 0.1));
/** 10 rows at 0.5h .. 9.5h ago: even i = cloud ($0.20 / $0.20), odd i = local ($0 / $0.10 baseline). */
const mixedRows = () => Array.from({ length: 10 }, (_, i) => (i % 2 === 0 ? row(i + 0.5, 'cloud', 0.2, 0.2) : row(i + 0.5, 'local', 0, 0.1)));

/**
 * Server seed (relative to NOW):
 *   72h ago: alpha 4× local ($0 / $0.05 baseline, 1500 tokens)
 *   48h ago: beta 1× cloud ($0.40)
 *   1h ago:  EVIL 1× overflow ($0.02 / $0.20), beta 1× cloud ($0.40)
 *   0.5h ago: beta 1× cloud ($0.40)
 * Default 7d lookback: 8 requests, $1.22 spent, $1.60 baseline, last-5h rate $0.164/hr (3 requests) → ACCELERATING.
 */
function seedLedger(hub, clock) {
  const at = (h) => { clock.t = NOW - h * HOUR; };
  at(72);
  for (let i = 0; i < 4; i++) hub.logSavings({ workspace: 'alpha', tier: 'local', provider: 'lm-studio', inputTokensEst: 1000, outputTokensEst: 500, actualCostUsd: 0, estimatedCloudCostUsd: 0.05 });
  at(48);
  hub.logSavings({ workspace: 'beta', tier: 'cloud', provider: 'claude', inputTokensEst: 2000, outputTokensEst: 0, actualCostUsd: 0.4, estimatedCloudCostUsd: 0.4 });
  at(1);
  hub.logSavings({ workspace: EVIL_WS, tier: 'overflow', provider: 'openrouter', inputTokensEst: 100, outputTokensEst: 100, actualCostUsd: 0.02, estimatedCloudCostUsd: 0.2 });
  hub.logSavings({ workspace: 'beta', tier: 'cloud', provider: 'claude', inputTokensEst: 2000, outputTokensEst: 0, actualCostUsd: 0.4, estimatedCloudCostUsd: 0.4 });
  at(0.5);
  hub.logSavings({ workspace: 'beta', tier: 'cloud', provider: 'claude', inputTokensEst: 2000, outputTokensEst: 0, actualCostUsd: 0.4, estimatedCloudCostUsd: 0.4 });
  clock.t = NOW;
}

function makeHub(dbPath = ':memory:') {
  const clock = { t: NOW };
  const hub = createHub({ dbPath, now: () => clock.t });
  return { hub, clock };
}

async function withServer(opts, fn) {
  const { hub, clock } = makeHub();
  seedLedger(hub, clock);
  const srv = await startServer({ hub, host: '127.0.0.1', port: 0, alertDispatch: false, ...opts });
  try {
    return await fn(srv, hub);
  } finally {
    await srv.close();
    hub.close();
  }
}

function rawRequest(srv, { method = 'GET', path: reqPath, host }) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port: srv.port, method, path: reqPath, headers: { Host: host } }, (res) => {
      let body = '';
      res.on('data', (c) => (body += c));
      res.on('end', () => resolve({ status: res.statusCode, body }));
    });
    req.on('error', reject);
    req.end();
  });
}

function parseCsv(text) {
  const rows = [];
  let r = [];
  let cell = '';
  let quoted = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (quoted) {
      if (ch === '"' && text[i + 1] === '"') { cell += '"'; i++; } else if (ch === '"') quoted = false; else cell += ch;
    } else if (ch === '"') quoted = true;
    else if (ch === ',') { r.push(cell); cell = ''; }
    else if (ch === '\r' && text[i + 1] === '\n') { r.push(cell); rows.push(r); r = []; cell = ''; i++; }
    else cell += ch;
  }
  if (cell || r.length) { r.push(cell); rows.push(r); }
  return rows;
}

/* ========================================================================= */
/* 1. Pure forecaster math                                                    */
/* ========================================================================= */

test('v1.5.0 pace: empty ledger → zero velocity, UNDER_PACE, no runway without a budget', () => {
  const f = forecast([]);
  assert.equal(f.format, PACE_FORMAT);
  assert.equal(f.schemaVersion, 1);
  assert.equal(f.status, 'UNDER_PACE');
  assert.ok(PACE_STATUSES.includes(f.status));
  assert.equal(f.lookbackHours, 168);
  assert.equal(f.lookbackLabel, '7d');
  assert.equal(f.windowHours, 24);
  assert.equal(f.windowLabel, '1d');
  assert.equal(f.workspace, 'all');
  assert.deepEqual(f.workspaces, []);
  assert.deepEqual(f.totals, { requests: 0, tokens: 0, actualSpendUsd: 0, baselineCloudUsd: 0, firstAt: null, lastAt: null });
  assert.deepEqual(f.velocity, { usdPerHour: 0, recentUsdPerHour: 0, forecastUsdPerHour: 0, tokensPerHour: 0, requestsPerHour: 0, recentRequests: 0, accelerationRatio: 0 });
  for (const label of ['5h', '24h', '7d', '30d']) assert.deepEqual({ ...f.projections[label], hours: 0 }, { hours: 0, spendUsd: 0, tokens: 0, requests: 0 });
  assert.equal(f.budget.budgetUsd, null);
  assert.equal(f.budget.runwayHours, null);
  assert.equal(f.budget.runwayUnbounded, false);
  assert.equal(f.budget.projectedBreach, false);
  assert.equal(f.savings.multiplier, null);
  assert.equal(f.savings.multiplierUnbounded, false);
  for (const t of ['local', 'overflow', 'cloud']) assert.equal(f.tierMix[t].requestPct, 0);
  assert.equal(f.generatedAt, new Date(NOW).toISOString());
  assert.equal(f.since, new Date(NOW - 168 * HOUR).toISOString());
});

test('v1.5.0 pace: empty ledger with a budget → unlimited runway, full budget remaining', () => {
  const f = forecast([], { budgetUsd: 5 });
  assert.equal(f.status, 'UNDER_PACE');
  assert.equal(f.budget.budgetUsd, 5);
  assert.equal(f.budget.remainingUsd, 5);
  assert.equal(f.budget.runwayHours, null);
  assert.equal(f.budget.runwayUnbounded, true);
  assert.equal(f.budget.budgetPacePct, 0);
});

test('v1.5.0 pace: steady traffic → exact $/hr, tokens/hr, requests/hr and 5h / 24h / 7d / 30d projections', () => {
  const f = forecast(steadyRows(), { hours: 10 });
  assert.equal(f.lookbackHours, 10);
  assert.equal(f.lookbackLabel, '10h');
  assert.equal(f.recentHours, 5);
  assert.equal(f.totals.requests, 10);
  assert.equal(f.totals.tokens, 1500);
  assert.equal(f.totals.actualSpendUsd, 1);
  assert.equal(f.velocity.usdPerHour, 0.1);
  assert.equal(f.velocity.recentUsdPerHour, 0.1);
  assert.equal(f.velocity.forecastUsdPerHour, 0.1);
  assert.equal(f.velocity.accelerationRatio, 1);
  assert.equal(f.velocity.tokensPerHour, 150);
  assert.equal(f.velocity.requestsPerHour, 1);
  assert.equal(f.velocity.recentRequests, 5);
  assert.deepEqual(f.projections['5h'], { hours: 5, spendUsd: 0.5, tokens: 750, requests: 5 });
  assert.deepEqual(f.projections['24h'], { hours: 24, spendUsd: 2.4, tokens: 3600, requests: 24 });
  assert.deepEqual(f.projections['7d'], { hours: 168, spendUsd: 16.8, tokens: 25200, requests: 168 });
  assert.deepEqual(f.projections['30d'], { hours: 720, spendUsd: 72, tokens: 108000, requests: 720 });
  assert.equal(f.status, 'ON_PACE', 'steady traffic without a budget is ON_PACE');
  assert.equal(f.totals.firstAt, new Date(NOW - 9.5 * HOUR).toISOString());
  assert.equal(f.totals.lastAt, new Date(NOW - 0.5 * HOUR).toISOString());
});

test('v1.5.0 pace: budget thresholds — <75 % UNDER_PACE, ≥75 % ON_PACE, >100 % PROJECTED_BREACH; runway math', () => {
  const under = forecast(steadyRows(), { hours: 10, budgetUsd: 4 });
  assert.equal(under.budget.spentInWindowUsd, 1);
  assert.equal(under.budget.projectedWindowSpendUsd, 2.4);
  assert.equal(under.budget.budgetPacePct, 60);
  assert.equal(under.budget.remainingUsd, 3);
  assert.equal(under.budget.runwayHours, 30);
  assert.equal(under.status, 'UNDER_PACE');

  const on = forecast(steadyRows(), { hours: 10, budgetUsd: 3 });
  assert.equal(on.budget.budgetPacePct, 80);
  assert.equal(on.status, 'ON_PACE');
  assert.equal(on.budget.runwayHours, 20);

  const breach = forecast(steadyRows(), { hours: 10, budgetUsd: 2 });
  assert.equal(breach.status, 'PROJECTED_BREACH');
  assert.equal(breach.budget.projectedBreach, true);
  assert.equal(breach.budget.budgetPacePct, 120);
  assert.equal(breach.budget.runwayHours, 10);
  assert.match(breach.advice, /exceed its budget/);
});

test('v1.5.0 pace: bursty traffic → ACCELERATING, forecast follows the last-5h burst rate', () => {
  const rows = [
    ...Array.from({ length: 4 }, () => row(20, 'cloud', 0.1, 0.1)),
    ...Array.from({ length: 6 }, () => row(1, 'cloud', 0.1, 0.1)),
  ];
  const f = forecast(rows, { hours: 24 });
  assert.equal(f.velocity.usdPerHour, Math.round((1 / 24) * 1e6) / 1e6);
  assert.equal(f.velocity.recentUsdPerHour, 0.12);
  assert.equal(f.velocity.forecastUsdPerHour, 0.12);
  assert.equal(f.velocity.accelerationRatio, 2.88);
  assert.equal(f.velocity.recentRequests, 6);
  assert.equal(f.velocity.requestsPerHour, 1.2, 'requests/hr uses the burst rate too');
  assert.equal(f.status, 'ACCELERATING');
  assert.equal(f.projections['24h'].spendUsd, 2.88);
  // A breach outranks acceleration.
  assert.equal(forecast(rows, { hours: 24, budgetUsd: 2 }).status, 'PROJECTED_BREACH');
});

test('v1.5.0 pace: a burst of fewer than 3 recent requests is not flagged ACCELERATING (noise guard)', () => {
  const rows = [...Array.from({ length: 10 }, () => row(20, 'cloud', 0.01, 0.01)), row(1, 'cloud', 1, 1), row(1, 'cloud', 1, 1)];
  const f = forecast(rows, { hours: 24 });
  assert.ok(f.velocity.accelerationRatio > 1.5);
  assert.equal(f.velocity.recentRequests, 2);
  assert.equal(f.status, 'ON_PACE');
});

test('v1.5.0 pace: spend already over the window budget → PROJECTED_BREACH with zero runway', () => {
  const rows = Array.from({ length: 6 }, () => row(20, 'cloud', 0.1, 0.1));
  const f = forecast(rows, { hours: 24, windowHours: 24, budgetUsd: 0.5 });
  assert.equal(f.budget.spentInWindowUsd, 0.6);
  assert.equal(f.budget.remainingUsd, 0);
  assert.equal(f.budget.runwayHours, 0);
  assert.equal(f.budget.runwayUnbounded, false);
  assert.equal(f.budget.projectedBreach, true);
  assert.equal(f.status, 'PROJECTED_BREACH');
});

test('v1.5.0 pace: zero-cost local tier → unlimited runway, unbounded savings multiplier, 100 % local', () => {
  const rows = Array.from({ length: 5 }, (_, i) => row(i + 1, 'local', 0, 0.05, 'alpha'));
  const f = forecast(rows, { budgetUsd: 1 });
  assert.equal(f.status, 'UNDER_PACE');
  assert.equal(f.velocity.forecastUsdPerHour, 0);
  assert.equal(f.budget.runwayHours, null);
  assert.equal(f.budget.runwayUnbounded, true);
  assert.equal(f.budget.remainingUsd, 1);
  assert.equal(f.tierMix.local.requestPct, 100);
  assert.equal(f.savings.baselineCloudUsd, 0.25);
  assert.equal(f.savings.actualSpendUsd, 0);
  assert.equal(f.savings.savedUsd, 0.25);
  assert.equal(f.savings.savingsPct, 100);
  assert.equal(f.savings.multiplier, null);
  assert.equal(f.savings.multiplierUnbounded, true);
  assert.equal(f.savings.localOffloadSavedUsd, 0.25);
  for (const x of f.shiftScenarios) {
    assert.equal(x.shiftedRequests, 0, 'nothing paid left to shift');
    assert.equal(x.runwayUnbounded, true);
    assert.equal(x.extraRunwayHours, null);
    assert.equal(x.extraRunwayUnbounded, false);
  }
  // Even a $0 budget never runs out when everything runs free.
  const zero = forecast(rows, { budgetUsd: 0 });
  assert.equal(zero.status, 'UNDER_PACE');
  assert.equal(zero.budget.projectedBreach, false);
  assert.equal(zero.budget.runwayUnbounded, true);
  // …but any paid call against a $0 budget is a breach.
  const paid = forecast([...rows, row(1, 'overflow', 0.01, 0.1)], { budgetUsd: 0 });
  assert.equal(paid.status, 'PROJECTED_BREACH');
  assert.equal(paid.budget.budgetPacePct, null);
});

test('v1.5.0 pace: tier mix — request share, spend share, tokens and baseline per tier', () => {
  const rows = [row(1, 'local', 0, 0.1), row(1, 'local', 0, 0.1), row(2, 'overflow', 0.02, 0.2), row(3, 'cloud', 0.3, 0.3)];
  const f = forecast(rows);
  assert.deepEqual(f.tierMix.local, { requests: 2, requestPct: 50, tokens: 300, spendUsd: 0, spendPct: 0, baselineCloudUsd: 0.2 });
  assert.deepEqual(f.tierMix.overflow, { requests: 1, requestPct: 25, tokens: 150, spendUsd: 0.02, spendPct: 6.25, baselineCloudUsd: 0.2 });
  assert.deepEqual(f.tierMix.cloud, { requests: 1, requestPct: 25, tokens: 150, spendUsd: 0.3, spendPct: 93.75, baselineCloudUsd: 0.3 });
  // Unknown tiers are counted as Tier 3 cloud (never silently dropped).
  assert.equal(forecast([row(1, 'mystery', 0.1, 0.1)]).tierMix.cloud.requests, 1);
});

test('v1.5.0 pace: local-offload savings multiplier vs running 100 % on the primary cloud tier', () => {
  const f = forecast(mixedRows(), { hours: 10 });
  assert.equal(f.savings.baselineCloudUsd, 1.5);
  assert.equal(f.savings.actualSpendUsd, 1);
  assert.equal(f.savings.savedUsd, 0.5);
  assert.equal(f.savings.savingsPct, 33.33);
  assert.equal(f.savings.multiplier, 1.5);
  assert.equal(f.savings.multiplierUnbounded, false);
  assert.equal(f.savings.localOffloadSavedUsd, 0.5);
});

test('v1.5.0 pace: +10 % / +25 % shift-to-local scenarios → exact forecast, runway and extra runway', () => {
  const f = forecast(mixedRows(), { hours: 10, budgetUsd: 10 });
  assert.equal(f.velocity.forecastUsdPerHour, 0.12, 'last 5h hold 3 of the 5 cloud calls');
  assert.equal(f.budget.remainingUsd, 9);
  assert.equal(f.budget.runwayHours, 75);
  const [s10, s25] = f.shiftScenarios;
  assert.deepEqual(s10, {
    shiftPct: 10, shiftedRequests: 1, localPctAfter: 60, savedUsdOverLookback: 0.2, forecastUsdPerHour: 0.096,
    projectedWindowSpendUsd: 2.304, projected30dSavedUsd: 17.28, runwayHours: 93.75, runwayUnbounded: false,
    extraRunwayHours: 18.75, extraRunwayUnbounded: false,
  });
  assert.deepEqual(s25, {
    shiftPct: 25, shiftedRequests: 2.5, localPctAfter: 75, savedUsdOverLookback: 0.5, forecastUsdPerHour: 0.06,
    projectedWindowSpendUsd: 1.44, projected30dSavedUsd: 43.2, runwayHours: 150, runwayUnbounded: false,
    extraRunwayHours: 75, extraRunwayUnbounded: false,
  });
  // Without a budget the savings are still reported; runway fields stay null.
  const nb = forecast(mixedRows(), { hours: 10 });
  assert.equal(nb.shiftScenarios[0].projected30dSavedUsd, 17.28);
  assert.equal(nb.shiftScenarios[0].runwayHours, null);
  assert.equal(nb.shiftScenarios[0].extraRunwayHours, null);
});

test('v1.5.0 pace: shift is capped at the paid requests; shifting every paid call makes runway unlimited', () => {
  const rows = [...Array.from({ length: 9 }, (_, i) => row(i + 0.5, 'local', 0, 0.1)), row(0.5, 'cloud', 0.5, 0.5)];
  const f = forecast(rows, { hours: 10, budgetUsd: 5 });
  const [s10, s25] = f.shiftScenarios;
  assert.equal(s10.shiftedRequests, 1);
  assert.equal(s25.shiftedRequests, 1, 'capped: only 1 paid call exists');
  assert.equal(s25.localPctAfter, 100);
  assert.equal(s25.forecastUsdPerHour, 0);
  assert.equal(s25.runwayUnbounded, true);
  assert.equal(s25.extraRunwayUnbounded, true);
  assert.equal(s25.extraRunwayHours, null);
});

test('v1.5.0 pace: multi-workspace filtering keeps the full workspace list for the dashboard picker', () => {
  const rows = [row(1, 'cloud', 0.3, 0.3, 'beta'), row(2, 'local', 0, 0.1, 'alpha'), row(3, 'overflow', 0.02, 0.2, EVIL_WS), row(4, 'cloud', 0.3, 0.3, 'beta')];
  const all = forecast(rows);
  assert.equal(all.totals.requests, 4);
  assert.deepEqual(all.workspaces, [EVIL_WS, 'alpha', 'beta']);
  const beta = forecast(rows, { workspace: 'beta' });
  assert.equal(beta.workspace, 'beta');
  assert.equal(beta.totals.requests, 2);
  assert.equal(beta.totals.actualSpendUsd, 0.6);
  assert.equal(beta.tierMix.cloud.requestPct, 100);
  assert.deepEqual(beta.workspaces, all.workspaces);
  const evil = forecast(rows, { workspace: EVIL_WS });
  assert.equal(evil.totals.requests, 1);
  assert.equal(evil.workspace, EVIL_WS);
  assert.equal(forecast(rows, { workspace: 'nobody' }).totals.requests, 0);
  for (const w of ['all', ' ALL ', '', undefined]) assert.equal(forecast(rows, { workspace: w }).totals.requests, 4, `workspace=${w}`);
});

test('v1.5.0 pace: a budget window longer than the lookback still counts every call inside the window', () => {
  const rows = [row(10, 'cloud', 0.3, 0.3), row(1, 'cloud', 0.1, 0.1)];
  const f = forecast(rows, { hours: 5, windowHours: 24, budgetUsd: 1 });
  assert.equal(f.totals.requests, 1, 'lookback = last 5h only');
  assert.equal(f.budget.spentInWindowUsd, 0.4, 'window = last 24h');
  assert.equal(f.budget.remainingUsd, 0.6);
  assert.equal(f.velocity.forecastUsdPerHour, 0.02);
  assert.equal(f.budget.runwayHours, 30);
});

test('v1.5.0 pace: future, out-of-range and unparsable rows are ignored; row order never changes the result', () => {
  const rows = [
    row(-2, 'cloud', 9, 9), // future
    row(200, 'cloud', 9, 9), // before the 7-day lookback
    { ...row(1, 'cloud', 9, 9), createdAt: 'not-a-date' },
    row(1, 'cloud', -5, -5), // negative costs clamp to 0
    ...mixedRows(),
  ];
  const f = forecast(rows);
  assert.equal(f.totals.requests, 11);
  assert.equal(f.totals.actualSpendUsd, 1);
  const shuffled = [...rows].reverse();
  assert.deepEqual(forecast(shuffled), f, 'deterministic regardless of row order');
  assert.deepEqual(forecast(rows), f, 'pure: same input → same output');
});

test('v1.5.0 pace: option validation — bounded integers, budget range, workspace length / control chars → 400', () => {
  assert.deepEqual(normalizePaceOptions(), { lookbackHours: 168, windowHours: 24, budgetUsd: null, workspace: null });
  assert.deepEqual(normalizePaceOptions({ days: '30', windowHours: '5', budgetUsd: '12.5', workspace: ' beta ' }), { lookbackHours: 720, windowHours: 5, budgetUsd: 12.5, workspace: 'beta' });
  assert.equal(normalizePaceOptions({ days: 30, hours: 6 }).lookbackHours, 6, 'hours overrides days');
  assert.equal(normalizePaceOptions({ days: 90 }).lookbackHours, 2160);
  assert.equal(normalizePaceOptions({ budgetUsd: 0 }).budgetUsd, 0);
  const bad = [
    { days: 0 }, { days: 91 }, { days: '1.5' }, { days: 'abc' }, { days: -1 }, { days: '7; DROP TABLE' },
    { hours: 0 }, { hours: 2161 }, { windowHours: 0 }, { windowHours: 721 }, { windowHours: '24h' },
    { budgetUsd: -1 }, { budgetUsd: '1e3' }, { budgetUsd: 'NaN' }, { budgetUsd: 1000001 }, { budgetUsd: 'Infinity' }, { budgetUsd: Infinity },
    { workspace: 'a'.repeat(129) }, { workspace: 'bad\nname' }, { workspace: 'tab\there' }, { workspace: 123 },
  ];
  for (const opts of bad) {
    assert.throws(() => normalizePaceOptions(opts), (err) => err.statusCode === 400 && /must be/.test(err.message), JSON.stringify(opts));
    assert.throws(() => computePaceForecast({ rows: [], nowMs: NOW, ...opts }), /must be/);
  }
});

/* ========================================================================= */
/* 2. Ledger sources (hub + raw SQLite)                                       */
/* ========================================================================= */

test('v1.5.0 pace: buildPaceForecast(hub) reads the real ledger through read-only hub.getLedgerPaceRows()', () => {
  const { hub, clock } = makeHub();
  try {
    seedLedger(hub, clock);
    const before = hub.getLedgerPaceRows({ hours: 168 }).rows.length;
    const f = buildPaceForecast(hub);
    assert.equal(f.totals.requests, 8);
    assert.equal(f.totals.actualSpendUsd, 1.22);
    assert.equal(f.totals.baselineCloudUsd, 1.6);
    assert.equal(f.velocity.recentRequests, 3);
    assert.equal(f.velocity.recentUsdPerHour, 0.164);
    assert.equal(f.status, 'ACCELERATING');
    assert.deepEqual(f.workspaces, [EVIL_WS, 'alpha', 'beta']);
    assert.equal(buildPaceForecast(hub, { days: 1 }).totals.requests, 3);
    assert.equal(buildPaceForecast(hub, { budgetUsd: 1 }).status, 'PROJECTED_BREACH');
    assert.equal(buildPaceForecast(hub, { workspace: 'alpha' }).tierMix.local.requests, 4);
    assert.equal(hub.getLedgerPaceRows({ hours: 168 }).rows.length, before, 'forecasting never writes to the ledger');
    assert.throws(() => buildPaceForecast(hub, { days: 999 }), /days must be/);
    assert.throws(() => buildPaceForecast(null), /requires an AgentRelay hub/);
  } finally {
    hub.close();
  }
});

test('v1.5.0 pace: getLedgerPaceRows returns the newest rows oldest-first and reports truncation', () => {
  const { hub, clock } = makeHub();
  try {
    seedLedger(hub, clock);
    const all = hub.getLedgerPaceRows({ hours: 168 });
    assert.equal(all.truncated, false);
    assert.equal(all.nowMs, NOW);
    assert.equal(all.rows.length, 8);
    assert.ok(all.rows.every((r, i) => i === 0 || r.createdAt >= all.rows[i - 1].createdAt), 'oldest-first');
    assert.deepEqual(Object.keys(all.rows[0]).sort(), ['actualCostUsd', 'createdAt', 'estimatedCloudCostUsd', 'inputTokens', 'outputTokens', 'tier', 'workspace']);
    const two = hub.getLedgerPaceRows({ hours: 168, limit: 2 });
    assert.equal(two.truncated, true);
    assert.equal(two.rows.length, 2);
    assert.equal(two.rows[1].createdAt, new Date(NOW - 0.5 * HOUR).toISOString(), 'kept the newest rows');
    assert.equal(hub.getLedgerPaceRows({ hours: 99999 }).hours, 2160, 'hours clamped');
  } finally {
    hub.close();
  }
});

test('v1.5.0 pace: a raw node:sqlite database also works (ledger-only)', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v150-db-'));
  const dbPath = path.join(dir, 'relay.db');
  try {
    const { hub, clock } = makeHub(dbPath);
    seedLedger(hub, clock);
    hub.close();
    const db = new DatabaseSync(dbPath);
    try {
      const f = buildPaceForecast(db, { budgetUsd: 10 }, { now: () => NOW });
      assert.equal(f.totals.requests, 8);
      assert.equal(f.totals.actualSpendUsd, 1.22);
      assert.equal(f.status, 'ACCELERATING');
      assert.equal(f.truncated, false);
    } finally {
      db.close();
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

/* ========================================================================= */
/* 3. Renderers                                                               */
/* ========================================================================= */

test('v1.5.0 pace: Markdown report — status, velocity, budget, projections, tier mix, savings, scenarios; hostile names escaped', () => {
  const md = formatPaceMarkdown(forecast(mixedRows(), { hours: 10, budgetUsd: 10 }));
  assert.match(md, /^# AgentRelay Quota Pace & Runway\n/);
  assert.match(md, /\*\*Status:\*\* UNDER_PACE — /);
  assert.match(md, /forecast \$0\.1200\/hr \(×1\.20\)/);
  assert.match(md, /budget \$10\.0000 · spent \$1\.0000 · projected \$2\.8800 \(28\.80% of budget\)/);
  assert.match(md, /\*\*Runway:\*\* 75\.00 h · \$9\.0000 remaining/);
  assert.match(md, /\| 30d \| \$86\.4000 \| /);
  assert.match(md, /\| Tier 1 free local \| 5 \| 50\.00% \| \$0\.0000 \| 0\.00% \|/);
  assert.match(md, /1\.50× cheaper than all-cloud/);
  assert.match(md, /\| \+10% \| 60\.00% \| \$0\.0960 \| 93\.75 h \| \+18\.75 h \| \$17\.2800 \|/);
  assert.match(md, /\| \+25% \| 75\.00% \| \$0\.0600 \| 150\.00 h \| \+75\.00 h \| \$43\.2000 \|/);

  const evil = formatPaceMarkdown(forecast([row(1, 'cloud', 0.1, 0.1, EVIL_WS)], { workspace: EVIL_WS }));
  assert.ok(evil.includes('**Workspace:** \\<img src=x onerror=alert(1)\\>'), 'Markdown / HTML characters escaped');
  assert.doesNotMatch(evil, /(^|[^\\])<img/, 'no unescaped tag');

  const free = formatPaceMarkdown(forecast([row(1, 'local', 0, 0.1)], { budgetUsd: 1 }));
  assert.match(free, /\*\*Runway:\*\* unlimited \(\$0\/hr\)/);
  assert.match(free, /unbounded \(everything ran free\)/);
  assert.match(formatPaceMarkdown(forecast([])), /no budget set/);
});

test('v1.5.0 pace: JSON renderer round-trips; CSV renderer is RFC 4180 and formula-safe', () => {
  const f = forecast([row(1, 'cloud', 0.1, 0.1, '=HYPERLINK("http://evil","x")')], { workspace: '=HYPERLINK("http://evil","x")', budgetUsd: 1 });
  const json = formatPaceJson(f);
  assert.ok(json.endsWith('}\n'));
  assert.deepEqual(JSON.parse(json), f);

  const csv = formatPaceCsv(f);
  assert.ok(csv.includes('\r\n'));
  const rows = parseCsv(csv);
  assert.deepEqual(rows[0], ['metric', 'value']);
  const byMetric = Object.fromEntries(rows.slice(1).map(([k, v]) => [k, v]));
  assert.equal(byMetric.workspace, `'=HYPERLINK("http://evil","x")`, 'formula neutralized with a leading quote');
  assert.ok(csv.includes(`"'=HYPERLINK(""http://evil"",""x"")"`), 'quotes doubled');
  assert.equal(byMetric.status, 'UNDER_PACE', '$0.48 projected of a $1 budget');
  assert.equal(byMetric.requests, '1');
  assert.equal(byMetric.budget_usd, '1');
  for (const key of ['forecast_usd_per_hour', 'projected_30d_usd', 'runway_hours', 'savings_multiplier', 'shift_10pct_extra_runway_hours', 'local_request_pct']) assert.ok(key in byMetric, key);
  for (const [, v] of rows.slice(1)) assert.doesNotMatch(v, /^[=+\-@]/, `no cell starts with a formula trigger: ${v}`);
  const free = Object.fromEntries(parseCsv(formatPaceCsv(forecast([row(1, 'local', 0, 0.1)], { budgetUsd: 1 }))).slice(1));
  assert.equal(free.runway_hours, 'unbounded');
  assert.equal(free.savings_multiplier, 'unbounded');
});

/* ========================================================================= */
/* 4. CLI                                                                     */
/* ========================================================================= */

test('v1.5.0 CLI: agentrelay pace --days / --window-hours / --budget-usd / --workspace with --json, --markdown, --csv, --out', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v150-cli-'));
  const dbPath = path.join(dir, 'relay.db');
  const run = (args) => {
    const r = spawnSync(process.execPath, [CLI_PATH, 'pace', ...args, '--db', dbPath], { encoding: 'utf8' });
    assert.equal(r.status, 0, `${args.join(' ')}: ${r.stderr}`);
    return r.stdout;
  };
  try {
    const seed = createHub({ dbPath });
    try {
      seed.logSavings({ workspace: 'alpha', tier: 'local', actualCostUsd: 0, estimatedCloudCostUsd: 0.1 });
      seed.logSavings({ workspace: 'beta', tier: 'cloud', actualCostUsd: 0.4, estimatedCloudCostUsd: 0.4 });
      seed.logSavings({ workspace: EVIL_WS, tier: 'overflow', actualCostUsd: 0.02, estimatedCloudCostUsd: 0.2 });
    } finally {
      seed.close();
    }
    const json = JSON.parse(run(['--json', '--days', '1', '--window-hours', '5', '--budget-usd', '100']));
    assert.equal(json.format, PACE_FORMAT);
    assert.equal(json.lookbackHours, 24);
    assert.equal(json.windowHours, 5);
    assert.equal(json.budget.budgetUsd, 100);
    assert.equal(json.totals.requests, 3);
    assert.equal(json.totals.actualSpendUsd, 0.42);
    assert.equal(json.status, 'ACCELERATING', 'every call is in the last 5h of the 24h lookback');
    assert.equal(json.budget.projectedBreach, false);

    const beta = JSON.parse(run(['--json', '--workspace', 'beta']));
    assert.equal(beta.workspace, 'beta');
    assert.equal(beta.totals.requests, 1);
    assert.equal(JSON.parse(run(['--json', '--hours', '3'])).lookbackHours, 3);
    assert.equal(JSON.parse(run(['--json', '--window-hours=168'])).windowHours, 168);

    const md = run(['--markdown', '--workspace', EVIL_WS]);
    assert.match(md, /^# AgentRelay Quota Pace & Runway/);
    assert.doesNotMatch(md, /(^|[^\\])<img/);
    assert.equal(run([]), run(['--markdown']), 'Markdown is the default');

    const csv = run(['--csv', '--workspace', EVIL_WS]);
    assert.match(csv, /^"metric","value"\r\n/);
    const outFile = path.join(dir, 'pace.json');
    assert.match(run(['--json', '--out', outFile]), /Wrote/);
    assert.equal(JSON.parse(fs.readFileSync(outFile, 'utf8')).totals.requests, 3);

    for (const bad of [['--days', '0'], ['--days', '91'], ['--window-hours', '721'], ['--budget-usd', '-5'], ['--budget-usd', 'lots'], ['--hours', '9999']]) {
      const r = spawnSync(process.execPath, [CLI_PATH, 'pace', '--json', ...bad, '--db', dbPath], { encoding: 'utf8' });
      assert.equal(r.status, 1, bad.join(' '));
      assert.match(r.stderr, /must be (a whole number|a number) between/);
    }
    const help = spawnSync(process.execPath, [CLI_PATH, 'help'], { encoding: 'utf8' });
    assert.match(help.stdout, /agentrelay pace \[--days 7 \| --hours N\] \[--window-hours 24\] \[--budget-usd N\] \[--workspace <w>\]/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

/* ========================================================================= */
/* 5. REST API                                                                */
/* ========================================================================= */

test('v1.5.0 REST: GET /api/pace returns the JSON forecast with nosniff + no-store and honours every query param', async () => {
  await withServer({}, async (srv) => {
    const res = await fetch(`${srv.url}/api/pace`);
    assert.equal(res.status, 200);
    assert.match(res.headers.get('content-type'), /application\/json/);
    assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(res.headers.get('cache-control'), 'no-store');
    const f = await res.json();
    assert.equal(f.format, PACE_FORMAT);
    assert.equal(f.totals.requests, 8);
    assert.equal(f.status, 'ACCELERATING');

    const q = await (await fetch(`${srv.url}/api/pace?days=1&windowHours=5&budgetUsd=0.5&workspace=beta`)).json();
    assert.equal(q.lookbackHours, 24);
    assert.equal(q.windowHours, 5);
    assert.equal(q.budget.budgetUsd, 0.5);
    assert.equal(q.workspace, 'beta');
    assert.equal(q.totals.requests, 2);
    assert.equal(q.budget.spentInWindowUsd, 0.8);
    assert.equal(q.status, 'PROJECTED_BREACH');
    assert.equal((await (await fetch(`${srv.url}/api/pace?hours=2`)).json()).lookbackHours, 2);

    const evil = await (await fetch(`${srv.url}/api/pace?workspace=${encodeURIComponent(EVIL_WS)}`)).json();
    assert.equal(evil.workspace, EVIL_WS, 'hostile name round-trips as JSON data only');
    assert.equal(evil.totals.requests, 1);
    assert.equal(evil.tierMix.overflow.requests, 1);
  });
});

test('v1.5.0 REST: /api/pace rejects out-of-bounds, malformed and repeated query params with 400 (no stack, no echo of HTML)', async () => {
  await withServer({}, async (srv) => {
    const bad = [
      'days=0', 'days=91', 'days=abc', 'days=1.5', 'hours=0', 'hours=2161', 'windowHours=0', 'windowHours=721',
      'budgetUsd=-1', 'budgetUsd=1e9', 'budgetUsd=abc', 'budgetUsd=2000000', `workspace=${'w'.repeat(129)}`,
      'workspace=a%0Ab', 'workspace=a%00b', 'days=7&days=30', 'workspace=a&workspace=b',
    ];
    for (const qs of bad) {
      const res = await fetch(`${srv.url}/api/pace?${qs}`);
      assert.equal(res.status, 400, qs);
      const body = await res.json();
      assert.match(body.error, /must be|may only be given once/, qs);
      assert.doesNotMatch(JSON.stringify(body), /at .*\.mjs|<script/i, 'no stack traces');
    }
    // Read-only: no write verbs on the route.
    const post = await fetch(`${srv.url}/api/pace`, { method: 'POST', headers: { 'Content-Type': 'application/json', Origin: srv.url }, body: '{}' });
    assert.equal(post.status, 404);
  });
});

test('v1.5.0 REST: /api/pace requires auth when a password is set and enforces the loopback Host check (DNS rebinding)', async () => {
  await withServer({ password: 'pw-v150' }, async (srv) => {
    const locked = await fetch(`${srv.url}/api/pace`);
    assert.equal(locked.status, 401);
    assert.equal((await locked.json()).authRequired, true);
    assert.equal((await fetch(`${srv.url}/api/pace`, { headers: { Authorization: 'Bearer wrong' } })).status, 401);
    const ok = await fetch(`${srv.url}/api/pace?days=7`, { headers: { Authorization: 'Bearer pw-v150' } });
    assert.equal(ok.status, 200);
    assert.equal((await ok.json()).totals.requests, 8);
    const rebound = await rawRequest(srv, { path: '/api/pace', host: 'attacker.example' });
    assert.equal(rebound.status, 403);
  });
});

/* ========================================================================= */
/* 6. Dashboard card: markup, CSP, delegated wiring                           */
/* ========================================================================= */

test('v1.5.0 UI: Quota Pace & Runway card has lookback / window / budget / workspace controls, Refresh, KPIs and two tables', () => {
  const s = sectionHtml(SECTION);
  assert.match(s, /<h2 id="v150PaceHeading">Quota Pace &amp; Runway<\/h2>/);
  assert.match(s, /<select id="v150PaceDays" data-change-action="pace-lookback">/);
  assert.match(s, /<select id="v150PaceWindow" data-change-action="pace-window">/);
  assert.match(s, /<input type="number" id="v150PaceBudget" min="0" max="1000000" step="0\.01"[^>]*data-change-action="pace-budget" \/>/);
  assert.match(s, /<select id="v150PaceWorkspace" data-change-action="pace-workspace">\s*<option value="all" selected>All workspaces<\/option>/);
  assert.match(s, /<button type="button"[^>]*id="v150PaceRefreshBtn"[^>]*data-action="pace-refresh"[^>]*>Refresh<\/button>/);
  const daysSel = s.slice(s.indexOf('id="v150PaceDays"'), s.indexOf('</select>', s.indexOf('id="v150PaceDays"')));
  assert.deepEqual([...daysSel.matchAll(/<option value="(\d+)"( selected)?>/g)].map((m) => [m[1], Boolean(m[2])]), [['1', false], ['7', true], ['30', false]]);
  const winSel = s.slice(s.indexOf('id="v150PaceWindow"'), s.indexOf('</select>', s.indexOf('id="v150PaceWindow"')));
  assert.deepEqual([...winSel.matchAll(/<option value="(\d+)"( selected)?>/g)].map((m) => [m[1], Boolean(m[2])]), [['5', false], ['24', true], ['168', false], ['720', false]]);
  const kpis = { v150KpiStatus: 'Pace Status', v150KpiRate: 'Burn Rate', v150KpiProjected: 'Projected Window Spend', v150KpiRunway: 'Runway', v150KpiLocal: 'Free Local Share', v150KpiMultiplier: 'Savings Multiplier' };
  for (const [id, label] of Object.entries(kpis)) assert.match(s, new RegExp(`<span class="v140-kpi-label">${label}</span><span class="v140-kpi-value" id="${id}">`), id);
  const cols = [...s.matchAll(/<th scope="col"[^>]*>([^<]+)<\/th>/g)].map((m) => m[1]);
  assert.deepEqual(cols, ['Horizon', 'Spend', 'Tokens', 'Requests', 'Shift to Local', 'Local Share', 'Runway', 'Extra Runway', '30d Saved']);
  for (const id of ['v150PaceError', 'v150PaceMeta', 'v150PaceAdvice', 'v150PaceProjectionRows', 'v150PaceScenarioRows']) assert.match(s, new RegExp(`id="${id}"`));
  assert.match(s, /id="v150PaceError" role="alert"/);
});

test('v1.5.0 CSP: zero inline on*= handlers / javascript: URLs, no new <form> (still 12), on-disk HTML nonce-free, every interpolation escaped', () => {
  for (const chunk of [sectionHtml(SECTION), panelScript.body, html]) {
    assert.deepEqual(chunk.match(/\son[a-z]+\s*=/gi) || [], []);
    assert.deepEqual(chunk.match(/<[a-zA-Z][\w-]*\b[^<>]*?[\s"'/]on[a-z]+\s*=/g) || [], []);
    assert.doesNotMatch(chunk, /javascript:/i);
    assert.doesNotMatch(chunk, /setAttribute\(\s*['"`]on[a-z]+/i);
  }
  assert.doesNotMatch(sectionHtml(SECTION), /<form\b|data-submit-action/);
  assert.equal((html.match(/\sdata-submit-action\s*=\s*"/g) || []).length, 12, 'still exactly 12 delegated forms');
  assert.doesNotMatch(html, /\bnonce\s*=/i);
  assert.doesNotMatch(panelScript.body, /\beval\(|new Function|document\.write|insertAdjacentHTML/);
  const templates = panelScript.body.slice(panelScript.body.indexOf('function renderWorkspaces'), panelScript.body.indexOf('async function loadPace'));
  const interps = [...templates.matchAll(/\$\{([^}]+)\}/g)].map((m) => m[1].trim());
  assert.ok(interps.length > 10);
  for (const expr of interps) {
    // innerHTML templates: esc() everywhere (or the allow-listed pill class); textContent templates: formatters only.
    assert.ok(/^(esc|usd|pct|int|num2|hours|String)\(|^cls$/.test(expr), `interpolation is escaped / formatted: ${expr}`);
  }
});

test('v1.5.0 dispatcher: pace-* actions are handled only in the nonce-ready panel script via addEventListener', () => {
  assert.ok(panelScript, 'v150PacePanelScript exists');
  assert.match(html, /data-action="pace-refresh"/);
  assert.ok(panelScript.body.includes(`=== 'pace-refresh'`));
  for (const name of ['pace-lookback', 'pace-window', 'pace-budget', 'pace-workspace']) {
    assert.match(html, new RegExp(`data-change-action="${name}"`));
    assert.ok(panelScript.body.includes(`=== '${name}'`), `${name} handled`);
  }
  for (const name of ['pace-refresh', 'pace-lookback', 'pace-window', 'pace-budget', 'pace-workspace']) assert.ok(!mainScript.body.includes(`'${name}'`), `${name} not in main tables`);
  assert.match(panelScript.body, /document\.addEventListener\('click'/);
  assert.match(panelScript.body, /document\.addEventListener\('change'/);
  assert.match(panelScript.body, /fetch\(url, \{ credentials: 'same-origin'/);
  assert.match(panelScript.body, /`\/api\/pace\?\$\{params\.toString\(\)\}`/);
  assert.doesNotThrow(() => new vm.Script(panelScript.body, { filename: 'index.html#v150PacePanelScript' }));
});

/* ========================================================================= */
/* 7. vm sandbox: run the real panel script against a fake DOM                */
/* ========================================================================= */

function fakeDom(fetchImpl) {
  const els = new Map();
  const listeners = {};
  const el = (id) => {
    if (!els.has(id)) {
      const classes = new Set();
      const attrs = {};
      els.set(id, {
        id, innerHTML: '', textContent: '', value: '', disabled: false, dataset: {}, section: SECTION, attrs,
        classList: { toggle: (c, on) => (on ? classes.add(c) : classes.delete(c)), contains: (c) => classes.has(c) },
        setAttribute: (k, v) => { attrs[k] = String(v); },
        getAttribute: (k) => attrs[k] ?? null,
        contains: (node) => node?.section === id,
        closest() { return this; },
      });
    }
    return els.get(id);
  };
  el('v150PaceDays').value = '7';
  el('v150PaceWindow').value = '24';
  el('v150PaceWorkspace').value = 'all';
  el('v150PaceDays').dataset.changeAction = 'pace-lookback';
  el('v150PaceWindow').dataset.changeAction = 'pace-window';
  el('v150PaceBudget').dataset.changeAction = 'pace-budget';
  el('v150PaceWorkspace').dataset.changeAction = 'pace-workspace';
  const document = { getElementById: el, addEventListener: (type, fn) => (listeners[type] ||= []).push(fn) };
  const fire = (type, target) => {
    const ev = { target, defaultPrevented: false, preventDefault() { this.defaultPrevented = true; } };
    for (const fn of listeners[type] || []) fn(ev);
    return ev;
  };
  return { els: el, listeners, fire, context: { document, fetch: fetchImpl, URLSearchParams, JSON, Number, String, Array, Math, Error, Promise, console } };
}

const flush = () => new Promise((r) => setTimeout(r, 15));
const jsonResponse = (body, status = 200) => ({ ok: status >= 200 && status < 300, status, text: async () => JSON.stringify(body) });
const apiForecast = (url) => {
  const q = new URL(url, 'http://x').searchParams;
  const rows = mixedRows().map((r, i) => ({ ...r, workspace: i < 2 ? 'alpha' : 'beta' }));
  return computePaceForecast({ rows, nowMs: NOW, days: q.get('days') ?? undefined, windowHours: q.get('windowHours') ?? undefined, budgetUsd: q.get('budgetUsd') ?? undefined, workspace: q.get('workspace') ?? undefined, hours: 10 });
};

async function bootPanel(makeBody = apiForecast) {
  const calls = [];
  const dom = fakeDom(async (url, opts) => {
    calls.push({ url, opts });
    return jsonResponse(makeBody(url));
  });
  vm.runInNewContext(panelScript.body, dom.context);
  await flush();
  return { dom, calls };
}

test('v1.5.0 render: boots with 7d / 24h; KPIs, projections, scenarios, advice and workspace picker are filled from /api/pace', async () => {
  const { dom, calls } = await bootPanel((url) => apiForecast(`${url}&budgetUsd=10`));
  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, '/api/pace?days=7&windowHours=24');
  assert.equal(calls[0].opts.credentials, 'same-origin');
  assert.match(dom.els('v150KpiStatus').innerHTML, /^<span class="v080-pill ok" data-v150-status="UNDER_PACE">UNDER PACE<\/span>$/);
  assert.equal(dom.els('v150KpiRate').textContent, '$0.1200/hr');
  assert.equal(dom.els('v150KpiProjected').textContent, '$2.8800 / $10.0000');
  assert.equal(dom.els('v150KpiRunway').textContent, '75.00 h');
  assert.equal(dom.els('v150KpiLocal').textContent, '50.00%');
  assert.equal(dom.els('v150KpiMultiplier').textContent, '1.50×');
  assert.match(dom.els('v150PaceAdvice').textContent, /comfortably below pace/);
  const proj = dom.els('v150PaceProjectionRows').innerHTML;
  assert.equal((proj.match(/<tr /g) || []).length, 4);
  assert.ok(proj.includes('<tr data-horizon="30d"><td>30d</td><td class="num">$86.4000</td>'), proj);
  const scen = dom.els('v150PaceScenarioRows').innerHTML;
  assert.ok(scen.includes('<tr data-shift="10"><td>+10%</td><td class="num">60.00%</td><td class="num">93.75 h</td><td class="num">+18.75 h</td><td class="num">$17.2800</td></tr>'), scen);
  assert.ok(scen.includes('<td class="num">+75.00 h</td>'));
  assert.equal(dom.els('v150PaceWorkspace').innerHTML, '<option value="all">All workspaces</option><option value="alpha">alpha</option><option value="beta">beta</option>');
  assert.match(dom.els('v150PaceMeta').textContent, /^Last 10h · 10 request\(s\) · .* window 24h · workspace all\.$/);
  assert.equal(dom.els('v150PaceError').classList.contains('hidden'), true);
  assert.equal(dom.els(SECTION).dataset.loaded, '/api/pace?days=7&windowHours=24');
});

test('v1.5.0 controls: lookback / window / budget / workspace changes rebuild a bounded URL; tampered values fall back safely', async () => {
  const { dom, calls } = await bootPanel();
  const change = async (id, value) => {
    dom.els(id).value = value;
    dom.fire('change', dom.els(id));
    await flush();
    return calls.at(-1).url;
  };
  assert.equal(await change('v150PaceDays', '30'), '/api/pace?days=30&windowHours=24');
  assert.equal(await change('v150PaceWindow', '5'), '/api/pace?days=30&windowHours=5');
  assert.equal(await change('v150PaceBudget', ' 12.50 '), '/api/pace?days=30&windowHours=5&budgetUsd=12.5');
  assert.equal(dom.els('v150PaceBudget').value, '12.5');
  assert.equal(await change('v150PaceWorkspace', 'beta'), '/api/pace?days=30&windowHours=5&budgetUsd=12.5&workspace=beta');
  assert.equal(await change('v150PaceBudget', ''), '/api/pace?days=30&windowHours=5&workspace=beta', 'clearing the budget drops the param');
  assert.equal(await change('v150PaceWorkspace', 'all'), '/api/pace?days=30&windowHours=5');
  // Tampered option values never reach the URL.
  assert.equal(await change('v150PaceDays', '30&x=<script>'), '/api/pace?days=7&windowHours=5');
  assert.equal(dom.els('v150PaceDays').value, '7');
  assert.equal(await change('v150PaceWindow', '9999'), '/api/pace?days=7&windowHours=24');
  const hostile = await change('v150PaceWorkspace', 'a&b=<x>');
  assert.equal(hostile, '/api/pace?days=7&windowHours=24&workspace=a%26b%3D%3Cx%3E', 'workspace is URL-encoded, never spliced raw');
  assert.equal(await change('v150PaceWorkspace', 'x'.repeat(129)), '/api/pace?days=7&windowHours=24', 'over-long workspace falls back to all');
  // An invalid budget shows an error and does not fetch.
  const n = calls.length;
  for (const v of ['-1', 'abc', '1e9', '2000000']) {
    dom.els('v150PaceBudget').value = v;
    dom.fire('change', dom.els('v150PaceBudget'));
    await flush();
    assert.equal(calls.length, n, `budget ${v} not sent`);
    assert.match(dom.els('v150PaceError').textContent, /Budget must be a number between 0 and 1000000/);
  }
  // Refresh refetches the current state; clicks outside the card are ignored.
  dom.fire('click', { section: SECTION, dataset: { action: 'pace-refresh' }, closest() { return this; } });
  await flush();
  assert.equal(calls.length, n + 1);
  assert.equal(calls.at(-1).url, '/api/pace?days=7&windowHours=24');
  dom.fire('click', { section: 'elsewhere', dataset: { action: 'pace-refresh' }, closest() { return this; } });
  dom.fire('change', { section: 'elsewhere', value: '1', dataset: { changeAction: 'pace-lookback' }, closest() { return this; } });
  await flush();
  assert.equal(calls.length, n + 1);
});

test('v1.5.0 escaping: hostile workspace names, status and numbers from the API are HTML-escaped or coerced', async () => {
  const hostile = {
    ...apiForecast('/api/pace?days=7'),
    status: '"><script>x()</script>',
    advice: '<img src=x onerror=alert(2)>',
    workspace: EVIL_WS,
    workspaces: [EVIL_WS, `"><iframe src=javascript:alert(3)>`, `a'&"b`],
    shiftScenarios: [{ shiftPct: '<b>10</b>', localPctAfter: '<i>', runwayHours: '<svg>', extraRunwayHours: 1, projected30dSavedUsd: 'x' }],
  };
  const { dom } = await bootPanel(() => hostile);
  const badge = dom.els('v150KpiStatus').innerHTML;
  assert.match(badge, /^<span class="v080-pill " data-v150-status="&quot;&gt;&lt;script&gt;x\(\)&lt;\/script&gt;">/, 'unknown status → no pill class');
  const ws = dom.els('v150PaceWorkspace').innerHTML;
  assert.ok(ws.includes('<option value="&lt;img src=x onerror=alert(1)&gt;">&lt;img src=x onerror=alert(1)&gt;</option>'), ws);
  assert.ok(ws.includes('&quot;&gt;&lt;iframe src=javascript:alert(3)&gt;'));
  assert.ok(ws.includes('a&#39;&amp;&quot;b'));
  const scen = dom.els('v150PaceScenarioRows').innerHTML;
  assert.ok(scen.includes('<td>+0%</td><td class="num">0.00%</td>'), scen);
  for (const out of [badge, ws, scen]) assert.doesNotMatch(out, /<(img|script|svg|iframe|b|i)\b/i, out);
  assert.equal(dom.els('v150PaceAdvice').textContent, '<img src=x onerror=alert(2)>', 'advice only ever set via textContent');
  assert.match(dom.els('v150PaceMeta').textContent, /workspace <img src=x onerror=alert\(1\)>\.$/, 'meta via textContent');
});

test('v1.5.0 robustness: stale out-of-order responses dropped; 401 shows unlock hint; 400/500 shows a textContent error', async () => {
  const resolvers = [];
  const dom = fakeDom((url) => new Promise((resolve) => resolvers.push({ url, resolve })));
  vm.runInNewContext(panelScript.body, dom.context);
  dom.els('v150PaceWindow').value = '5';
  dom.fire('change', dom.els('v150PaceWindow'));
  assert.deepEqual(resolvers.map((r) => r.url), ['/api/pace?days=7&windowHours=24', '/api/pace?days=7&windowHours=5']);
  resolvers[1].resolve(jsonResponse(apiForecast(resolvers[1].url)));
  await flush();
  resolvers[0].resolve(jsonResponse({ ...apiForecast(resolvers[0].url), status: 'PROJECTED_BREACH' }));
  await flush();
  assert.equal(dom.els(SECTION).dataset.loaded, '/api/pace?days=7&windowHours=5');
  assert.doesNotMatch(dom.els('v150KpiStatus').innerHTML, /PROJECTED/, 'late response did not overwrite the newer view');

  const locked = fakeDom(async () => jsonResponse({ error: 'Authentication required' }, 401));
  vm.runInNewContext(panelScript.body, locked.context);
  await flush();
  assert.match(locked.els('v150PaceMeta').textContent, /Unlock the board/);
  assert.equal(locked.els('v150PaceError').classList.contains('hidden'), false, 'error box never shown on 401');

  const broken = fakeDom(async () => jsonResponse({ error: '<b>days must be</b>' }, 400));
  vm.runInNewContext(panelScript.body, broken.context);
  await flush();
  assert.equal(broken.els('v150PaceError').textContent, 'Could not load quota pace: <b>days must be</b>');
  assert.equal(broken.els('v150PaceError').classList.contains('hidden'), false);
  assert.equal(broken.els('v150PaceMeta').textContent, 'Quota pace unavailable.');
});

test('v1.5.0 render: unlimited runway / unbounded multiplier / breach pill for free-only and breach forecasts', async () => {
  const free = computePaceForecast({ rows: [row(1, 'local', 0, 0.1)], nowMs: NOW, budgetUsd: 1 });
  const { dom } = await bootPanel(() => free);
  assert.equal(dom.els('v150KpiRunway').textContent, 'Unlimited');
  assert.equal(dom.els('v150KpiMultiplier').textContent, 'Unbounded');
  assert.equal(dom.els('v150KpiLocal').textContent, '100.00%');
  const breach = computePaceForecast({ rows: steadyRows(), nowMs: NOW, hours: 10, budgetUsd: 2 });
  const b = await bootPanel(() => breach);
  assert.match(b.dom.els('v150KpiStatus').innerHTML, /class="v080-pill exceeded" data-v150-status="PROJECTED_BREACH">PROJECTED BREACH</);
  const none = computePaceForecast({ rows: steadyRows(), nowMs: NOW, hours: 10 });
  const n = await bootPanel(() => none);
  assert.equal(n.dom.els('v150KpiRunway').textContent, 'n/a');
  assert.equal(n.dom.els('v150KpiProjected').textContent, '$2.4000');
});

/* ========================================================================= */
/* 8. Served page                                                             */
/* ========================================================================= */

test('v1.5.0 server: served dashboard carries the card; the panel script gets the per-request nonce; strict CSP', async () => {
  await withServer({}, async (srv) => {
    const nonces = [];
    for (let i = 0; i < 2; i++) {
      const res = await fetch(`${srv.url}/`);
      const csp = res.headers.get('content-security-policy') || '';
      const nonce = csp.match(/'nonce-([^']+)'/)[1];
      nonces.push(nonce);
      const body = await res.text();
      assert.ok(!/script-src[^;]*'unsafe-inline'/.test(csp));
      assert.match(csp, /object-src 'none'/);
      assert.match(csp, /frame-ancestors 'none'/);
      assert.equal(res.headers.get('cache-control'), 'no-store');
      assert.match(body, new RegExp(`<script nonce="${nonce.replace(/[+/=]/g, '\\$&')}" id="v150PacePanelScript">`));
      assert.match(body, /id="v150PaceSection"/);
      assert.deepEqual(body.match(/\son[a-z]+\s*=/gi) || [], []);
      const scripts = body.match(/<script\b[^>]*>/g);
      assert.ok(scripts.every((t) => t.includes(`nonce="${nonce}"`)), 'every <script> carries the nonce');
    }
    assert.notEqual(nonces[0], nonces[1], 'fresh nonce per request');
  });
});

/* ========================================================================= */
/* 9. Headless Chrome: real interactions, zero console / CSP errors, zero 404s */
/* ========================================================================= */

function findChrome() {
  const candidates = [process.env.CHROME_PATH, 'google-chrome', 'google-chrome-stable', 'chromium', 'chromium-browser',
    '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome'].filter(Boolean);
  for (const c of candidates) {
    try {
      if (spawnSync(c, ['--version'], { encoding: 'utf8', timeout: 10_000 }).status === 0) return c;
    } catch { /* not found */ }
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

async function withChromePage(chromePath, url, downloadDir, fn) {
  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v150-chrome-'));
  const proc = spawn(chromePath, [
    '--headless=new', '--disable-gpu', '--no-first-run', '--no-default-browser-check', '--disable-extensions',
    '--remote-debugging-port=0', `--user-data-dir=${userDataDir}`, ...(process.getuid?.() === 0 ? ['--no-sandbox'] : []), 'about:blank',
  ], { stdio: 'ignore' });
  let ws;
  let browserWs;
  try {
    const portFile = path.join(userDataDir, 'DevToolsActivePort');
    const port = await waitFor(() => {
      try { return fs.readFileSync(portFile, 'utf8').split('\n')[0].trim() || null; } catch { return null; }
    }, 20_000, 'DevToolsActivePort');
    const version = await (await fetch(`http://127.0.0.1:${port}/json/version`)).json();
    const page = (await (await fetch(`http://127.0.0.1:${port}/json/list`)).json()).find((t) => t.type === 'page');

    // Browser-level session: allow downloads into a temp dir so the CSV click really downloads.
    browserWs = new WebSocket(version.webSocketDebuggerUrl);
    await new Promise((resolve, reject) => { browserWs.onopen = resolve; browserWs.onerror = reject; });
    await new Promise((resolve) => {
      browserWs.onmessage = (ev) => { if (JSON.parse(ev.data).id === 1) resolve(); };
      browserWs.send(JSON.stringify({ id: 1, method: 'Browser.setDownloadBehavior', params: { behavior: 'allow', downloadPath: downloadDir } }));
    });

    ws = new WebSocket(page.webSocketDebuggerUrl);
    await new Promise((resolve, reject) => { ws.onopen = resolve; ws.onerror = reject; });
    let nextId = 1;
    const pending = new Map();
    const errors = [];
    const responses = [];
    let loaded = false;
    ws.onmessage = (ev) => {
      const msg = JSON.parse(ev.data);
      if (msg.id && pending.has(msg.id)) {
        pending.get(msg.id)(msg);
        pending.delete(msg.id);
        return;
      }
      if (msg.method === 'Page.loadEventFired') loaded = true;
      if (msg.method === 'Network.responseReceived') {
        responses.push({ url: msg.params.response.url, status: msg.params.response.status });
        if (msg.params.response.status >= 400) errors.push(`network ${msg.params.response.status}: ${msg.params.response.url}`);
      }
      if (msg.method === 'Network.loadingFailed' && !msg.params.canceled && msg.params.errorText !== 'net::ERR_ABORTED') {
        errors.push(`network failed: ${msg.params.errorText} (${msg.params.type})`);
      }
      if (msg.method === 'Log.entryAdded' && (msg.params.entry.level === 'error' || /Content Security Policy/i.test(msg.params.entry.text))) {
        errors.push(`log: ${msg.params.entry.text} ${msg.params.entry.url || ''}`);
      }
      if (msg.method === 'Runtime.consoleAPICalled' && (msg.params.type === 'error' || msg.params.type === 'assert')) {
        errors.push(`console.${msg.params.type}: ${msg.params.args.map((a) => a.value ?? a.description).join(' ')}`);
      }
      if (msg.method === 'Runtime.exceptionThrown') errors.push(`exception: ${JSON.stringify(msg.params.exceptionDetails)}`);
    };
    const send = (method, params = {}) => new Promise((resolve) => {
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
      const r = await send('Runtime.evaluate', { expression: `(async () => JSON.stringify(await (${expr})))()`, awaitPromise: true, returnByValue: true });
      if (r.result.exceptionDetails) throw new Error(`evaluate failed: ${JSON.stringify(r.result.exceptionDetails)}`);
      return r.result.result.value === undefined ? undefined : JSON.parse(r.result.result.value);
    };
    const until = (expr, label) => waitFor(() => evaluate(expr), 15_000, label);
    return await fn({ evaluate, until, errors, responses });
  } finally {
    try { ws?.close(); } catch { /* ignore */ }
    try { browserWs?.close(); } catch { /* ignore */ }
    proc.kill('SIGKILL');
    await new Promise((r) => setTimeout(r, 200));
    fs.rmSync(userDataDir, { recursive: true, force: true });
  }
}


test('v1.5.0 headless Chrome: change window / budget / workspace, refresh — zero console errors, CSP violations and 404s', { timeout: 90_000 }, async (t) => {
  const chromePath = findChrome();
  if (!chromePath) {
    t.skip('Chrome not found (set CHROME_PATH); static, vm-sandbox and HTTP checks above still cover the card');
    return;
  }
  t.diagnostic(`using ${chromePath}`);
  const downloadDir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v150-dl-'));
  try {
    await withServer({}, async (srv) => {
      await withChromePage(chromePath, `${srv.url}/`, downloadDir, async ({ evaluate, until, errors, responses }) => {
        const snapshot = `({
          loaded: document.getElementById('v150PaceSection').dataset.loaded,
          status: document.getElementById('v150KpiStatus').textContent,
          rate: document.getElementById('v150KpiRate').textContent,
          projected: document.getElementById('v150KpiProjected').textContent,
          runway: document.getElementById('v150KpiRunway').textContent,
          local: document.getElementById('v150KpiLocal').textContent,
          multiplier: document.getElementById('v150KpiMultiplier').textContent,
          workspaces: [...document.getElementById('v150PaceWorkspace').options].map((o) => o.value),
          projections: document.querySelectorAll('#v150PaceProjectionRows tr').length,
          scenarios: document.querySelectorAll('#v150PaceScenarioRows tr').length,
          imgs: document.querySelectorAll('#v150PaceSection img').length,
          errorHidden: document.getElementById('v150PaceError').classList.contains('hidden'),
        })`;
        const setControl = async (id, value, expectLoaded) => {
          await evaluate(`(() => { const s = document.getElementById(${JSON.stringify(id)}); s.value = ${JSON.stringify(value)}; s.dispatchEvent(new Event('change', { bubbles: true })); })()`);
          await until(`document.getElementById('v150PaceSection').dataset.loaded === ${JSON.stringify(expectLoaded)}`, `${id}=${value}`);
          return evaluate(snapshot);
        };

        await until(`document.getElementById('v150PaceSection').dataset.loaded === '/api/pace?days=7&windowHours=24'`, 'initial pace load');
        const first = await evaluate(snapshot);
        assert.equal(first.status, 'ACCELERATING');
        assert.equal(first.rate, '$0.1640/hr');
        assert.equal(first.projected, '$3.9360');
        assert.equal(first.runway, 'n/a');
        assert.equal(first.local, '50.00%');
        assert.equal(first.multiplier, '1.31×');
        assert.deepEqual(first.workspaces, ['all', EVIL_WS, 'alpha', 'beta'], 'hostile name is an <option> value, not markup');
        assert.equal(first.projections, 4);
        assert.equal(first.scenarios, 2);
        assert.equal(first.imgs, 0);
        assert.equal(first.errorHidden, true);

        const win = await setControl('v150PaceWindow', '5', '/api/pace?days=7&windowHours=5');
        assert.equal(win.projected, '$0.8200');

        const budget = await setControl('v150PaceBudget', '0.5', '/api/pace?days=7&windowHours=5&budgetUsd=0.5');
        assert.equal(budget.status, 'PROJECTED BREACH');
        assert.equal(budget.runway, '0.00 h');
        assert.equal(budget.projected, '$0.8200 / $0.5000');

        const evil = await setControl('v150PaceWorkspace', EVIL_WS, `/api/pace?days=7&windowHours=5&budgetUsd=0.5&${new URLSearchParams({ workspace: EVIL_WS })}`);
        assert.equal(evil.local, '0.00%');
        assert.equal(evil.imgs, 0);

        const lookback = await setControl('v150PaceDays', '1', `/api/pace?days=1&windowHours=5&budgetUsd=0.5&${new URLSearchParams({ workspace: EVIL_WS })}`);
        assert.equal(lookback.workspaces[1], EVIL_WS);

        const before = responses.filter((r) => r.url.includes('/api/pace?days=1')).length;
        await evaluate(`document.getElementById('v150PaceRefreshBtn').click()`);
        await waitFor(() => responses.filter((r) => r.url.includes('/api/pace?days=1')).length > before, 10_000, 'refresh request');

        await new Promise((r) => setTimeout(r, 500));
        assert.ok(responses.some((r) => r.url.includes('/api/pace') && r.status === 200));
        assert.ok(!responses.some((r) => r.status === 404), `zero 404 responses: ${JSON.stringify(responses.filter((r) => r.status >= 400))}`);
        assert.deepEqual(await evaluate('window.__cspViolations'), [], 'zero securitypolicyviolation events');
        assert.equal(await evaluate('window.__xss'), 0, 'hostile workspace name never executed');
        assert.deepEqual(errors, [], 'zero console errors / exceptions / network errors');
        assert.equal(await evaluate(`[...document.scripts].every((s) => s.nonce && s.nonce.length > 0)`), true);
      });
    });
  } finally {
    fs.rmSync(downloadDir, { recursive: true, force: true });
  }
});

/* ========================================================================= */
/* 10. Release                                                                */
/* ========================================================================= */

test('v1.5.0 release: version 1.5.0 everywhere, zero runtime dependencies, README + CHANGELOG updated', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  const [major, minor] = pkg.version.split('.').map(Number);
  assert.ok(major > 1 || (major === 1 && minor >= 5), `version ${pkg.version} is at least 1.5.0`);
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
  assert.match(readme, /## What's new in v1\.5\.0/);
  assert.match(readme, /agentrelay pace/);
  assert.match(readme, /GET \/api\/pace/);
  const changelog = fs.readFileSync(path.join(ROOT, 'CHANGELOG.md'), 'utf8');
  assert.match(changelog, /## \[1\.5\.0\]/);
  assert.ok(changelog.indexOf('[1.5.0]') < changelog.indexOf('[1.4.0]'));
});
