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
import {
  DIGEST_ANOMALY_CODES,
  DIGEST_FORMAT,
  DIGEST_THRESHOLDS,
  EXEC_DIGEST_DEFAULT_PERIOD,
  EXEC_DIGEST_DEFAULT_PROFILE,
  EXEC_DIGEST_FORMAT,
  EXEC_DIGEST_HTML_CSP,
  EXEC_DIGEST_HTML_CSS,
  EXEC_DIGEST_HTML_STYLE_HASH,
  EXEC_DIGEST_MAX_ACTIONS,
  EXEC_DIGEST_MAX_BUDGET_USD,
  EXEC_DIGEST_MAX_ROWS,
  EXEC_DIGEST_MAX_WORKSPACES,
  EXEC_DIGEST_MAX_WORKSPACE_LENGTH,
  EXEC_DIGEST_MIN_BUDGET_USD,
  EXEC_DIGEST_PERIODS,
  EXEC_DIGEST_PERIOD_DAYS,
  EXEC_DIGEST_PROFILES,
  EXEC_DIGEST_QUERY_PARAMS,
  EXEC_DIGEST_SCHEMA_VERSION,
  EXEC_DIGEST_STATUSES,
  EXEC_DIGEST_TRENDS,
  buildDigestHtmlReport,
  buildDigestWebhookPayload,
  buildExecutiveDigest,
  buildSpendDigest,
  computeExecutiveDigest,
  computeSpendDigest,
  escDigestHtml,
  formatDigestCsv,
  formatDigestHtml,
  formatDigestJson,
  formatDigestMarkdown,
  formatDigestText,
  formatDigestWebhookPayload,
  formatExecDigestMarkdown,
  generateSyntheticExecDigestRows,
  normalizeDigestOptions,
  normalizeExecDigestOptions,
  parseDigestQuery,
  parseExecDigestQuery,
} from '../src/digest.mjs';
import { APP_VERSION, createHub } from '../src/hub.mjs';
import { handleMcpRequest } from '../src/mcp.mjs';
import { startServer } from '../src/server.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const CLI_PATH = path.join(ROOT, 'bin', 'agentrelay.mjs');
const html = fs.readFileSync(path.join(ROOT, 'src', 'ui', 'index.html'), 'utf8');

const EVIL_WS = '<img src=x onerror=alert(1)>';
const HOUR = 3600000;
const DAY = 24 * HOUR;
const NOW = Date.parse('2026-12-20T12:00:00.000Z');
const SECTION = 'v170DigestSection';

const scriptBlocks = [...html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)].map((m) => ({ attrs: m[1] || '', body: m[2] }));
const panelScript = scriptBlocks.find((s) => /id="v170DigestPanelScript"/.test(s.attrs));
const mainScript = scriptBlocks.find((s) => s.body.includes('const CLICK_ACTIONS = {'));

function sectionHtml(id) {
  const start = html.indexOf(`<section class="sheet" id="${id}"`);
  assert.ok(start >= 0, `section #${id} exists`);
  const end = html.indexOf('</section>', start);
  return html.slice(start, end + '</section>'.length);
}

/** One ledger row on the UTC day `daysAgo` before 2026-12-20, at `hour`:00Z (today rows must stay before 12:00). */
function row(daysAgo, { hour = 6, tier = 'cloud', cost = 0, baseline = 0, latency = null, status = 'ok', fallback = false, workspace = 'default' } = {}) {
  return {
    workspace, tier, provider: tier === 'local' ? 'lm-studio' : 'openrouter', model: 'm',
    actualCostUsd: cost, estimatedCloudCostUsd: baseline, inputTokens: 100, outputTokens: 50,
    latencyMs: latency, status, fallback,
    createdAt: new Date(Date.UTC(2026, 11, 20 - daysAgo, hour)).toISOString(),
  };
}
const many = (n, daysAgo, opts) => Array.from({ length: n }, (_, i) => row(daysAgo, typeof opts === 'function' ? opts(i) : opts));
const digest = (rows, opts = {}) => computeSpendDigest({ rows, nowMs: NOW, ...opts });
const codes = (d) => d.anomalies.map((a) => a.code);
const dayOf = (d, date) => d.daily.find((x) => x.date === date);

/**
 * Hand-computed fixture:
 *   12-18: alpha local ×3 (lat 100/200/300, base $0.01 each) + beta cloud ×1 ($0.03, base $0.03, lat 1000)
 *   12-19: alpha local ×2 (lat 100, base $0.01) + beta overflow ×1 ($0.01, base $0.03, fallback, no latency)
 *   12-20: beta cloud ×2 ($0.05 each, base $0.05, lat 400 / 600, one error) + alpha local ×1 (lat 200, base $0.01)
 * Trailing (12-18, 12-19): mean $0.02/day · local share 5/7 = 71.43 % · latency mean 1800/6 = 300 ms.
 * 12-20 → SPEND_SPIKE only ($0.10 ≥ 2 × $0.02, Δ $0.08); 1 error (< 2); 3 requests (< 5); 400 ms < 600 ms.
 */
function fixtureRows() {
  return [
    ...[100, 200, 300].map((latency) => row(2, { hour: 10, tier: 'local', baseline: 0.01, latency, workspace: 'alpha' })),
    row(2, { hour: 11, tier: 'cloud', cost: 0.03, baseline: 0.03, latency: 1000, workspace: 'beta' }),
    ...many(2, 1, { tier: 'local', baseline: 0.01, latency: 100, workspace: 'alpha' }),
    row(1, { tier: 'overflow', cost: 0.01, baseline: 0.03, fallback: true, workspace: 'beta' }),
    row(0, { hour: 9, tier: 'cloud', cost: 0.05, baseline: 0.05, latency: 400, status: 'error', workspace: 'beta' }),
    row(0, { hour: 9, tier: 'cloud', cost: 0.05, baseline: 0.05, latency: 600, workspace: 'beta' }),
    row(0, { hour: 8, tier: 'local', baseline: 0.01, latency: 200, workspace: 'alpha' }),
  ];
}

function makeHub(dbPath = ':memory:') {
  const clock = { t: NOW };
  const hub = createHub({ dbPath, now: () => clock.t });
  return { hub, clock };
}

/**
 * Server seed (relative to NOW = 2026-12-20T12:00Z):
 *   1..5 days ago: alpha 2× local (lat 100, base $0.05) + beta 1× cloud ($0.02, base $0.02)
 *   today −1h:     beta 3× cloud ($0.10 each, lat 2000, 2 errors) + EVIL 1× overflow ($0.02, lat 800, fallback)
 *   40 days ago:   beta 1× cloud ($5) — outside every window ≤ 30 days
 * Default (14 d): 19 requests · $0.42 · ALERT with SPEND_SPIKE, ERROR_RATE_SPIKE, LATENCY_SPIKE.
 */
function seedLedger(hub, clock) {
  const at = (ms) => { clock.t = ms; };
  const log = (o) => hub.logSavings({ inputTokensEst: 100, outputTokensEst: 50, ...o });
  at(NOW - 40 * DAY);
  log({ workspace: 'beta', tier: 'cloud', provider: 'claude', model: 'opus', actualCostUsd: 5, estimatedCloudCostUsd: 5 });
  for (let d = 5; d >= 1; d--) {
    at(NOW - d * DAY);
    log({ workspace: 'alpha', tier: 'local', provider: 'lm-studio', model: 'qwen3.5-9b', actualCostUsd: 0, estimatedCloudCostUsd: 0.05, latencyMs: 100 });
    log({ workspace: 'alpha', tier: 'local', provider: 'lm-studio', model: 'qwen3.5-9b', actualCostUsd: 0, estimatedCloudCostUsd: 0.05, latencyMs: 100 });
    log({ workspace: 'beta', tier: 'cloud', provider: 'claude', model: 'opus', actualCostUsd: 0.02, estimatedCloudCostUsd: 0.02 });
  }
  at(NOW - HOUR);
  log({ workspace: 'beta', tier: 'cloud', provider: 'claude', model: 'opus', actualCostUsd: 0.1, estimatedCloudCostUsd: 0.1, latencyMs: 2000, status: 'error' });
  log({ workspace: 'beta', tier: 'cloud', provider: 'claude', model: 'opus', actualCostUsd: 0.1, estimatedCloudCostUsd: 0.1, latencyMs: 2000, status: 'error' });
  log({ workspace: 'beta', tier: 'cloud', provider: 'claude', model: 'opus', actualCostUsd: 0.1, estimatedCloudCostUsd: 0.1, latencyMs: 2000 });
  log({ workspace: EVIL_WS, tier: 'overflow', provider: 'openrouter', model: 'qwen4', actualCostUsd: 0.02, estimatedCloudCostUsd: 0.2, latencyMs: 800, fallback: true });
  clock.t = NOW;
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
/* 1. Options & query validation                                              */
/* ========================================================================= */

test('v1.7.0 digest: option validation — days 2..90 (default 14), workspace ≤128 printable chars → 400', () => {
  assert.deepEqual(normalizeDigestOptions(), { days: 14, workspace: null });
  assert.deepEqual(normalizeDigestOptions({ days: '2', workspace: ' alpha ' }), { days: 2, workspace: 'alpha' });
  assert.deepEqual(normalizeDigestOptions({ days: 90, workspace: 'ALL' }), { days: 90, workspace: null });
  assert.equal(normalizeDigestOptions({ days: '' }).days, 14, 'blank → default');
  for (const days of [1, 0, 91, -3, '1.5', 'abc', '7d', 2.5, Infinity]) {
    assert.throws(() => normalizeDigestOptions({ days }), (e) => e.statusCode === 400 && /days must be a whole number between 2 and 90/.test(e.message), String(days));
  }
  for (const workspace of ['w'.repeat(129), 'a\nb', 'a\u0000b', 'a\u007fb', 'a\tb']) {
    assert.throws(() => normalizeDigestOptions({ workspace }), (e) => e.statusCode === 400 && /128 printable/.test(e.message), JSON.stringify(workspace));
  }
  assert.throws(() => normalizeDigestOptions({ workspace: 5 }), /workspace must be a string/);
  assert.equal(normalizeDigestOptions({ workspace: 'w'.repeat(128) }).workspace.length, 128);
});

test('v1.7.0 digest: parseDigestQuery accepts only days / workspace, once each (400 otherwise)', () => {
  assert.deepEqual(parseDigestQuery(new URLSearchParams('days=30&workspace=beta')), { days: 30, workspace: 'beta' });
  assert.deepEqual(parseDigestQuery(new URLSearchParams('')), { days: 14, workspace: null });
  for (const qs of ['sort=cost', 'format=csv', 'days=7&days=14', 'workspace=a&workspace=b', 'Days=7']) {
    assert.throws(() => parseDigestQuery(new URLSearchParams(qs)), (e) => e.statusCode === 400 && /unknown query parameter|may only be given once/.test(e.message), qs);
  }
});

/* ========================================================================= */
/* 2. Rollup math                                                             */
/* ========================================================================= */

test('v1.7.0 digest: empty ledger → HEALTHY, zero-filled UTC days, no anomalies, a single NO_DATA recommendation', () => {
  const d = digest([]);
  assert.equal(d.format, DIGEST_FORMAT);
  assert.equal(d.schemaVersion, 1);
  assert.equal(d.days, 14);
  assert.equal(d.workspace, 'all');
  assert.deepEqual(d.workspaces, []);
  assert.equal(d.health, 'HEALTHY');
  assert.equal(d.healthReason, 'No ledger entries in this window.');
  assert.equal(d.latestActiveDate, null);
  assert.equal(d.latest, null);
  assert.deepEqual(d.anomalies, []);
  assert.deepEqual(d.recommendations.map((r) => r.code), ['NO_DATA']);
  assert.equal(d.daily.length, 14);
  assert.equal(d.daily[0].date, '2026-12-07');
  assert.equal(d.daily[13].date, '2026-12-20');
  assert.ok(d.daily.every((x) => x.requests === 0 && x.actualCostUsd === 0 && x.avgLatencyMs === null && x.localSharePct === 0));
  assert.equal(d.totals.requests, 0);
  assert.equal(d.totals.activeDays, 0);
  assert.equal(d.totals.avgLatencyMs, null);
  assert.equal(d.trailing.activeDays, 0);
  assert.equal(d.period.delta.avgDailyCostPct, null);
  assert.equal(d.since, '2026-12-07T00:00:00.000Z');
  assert.equal(d.until, new Date(NOW).toISOString());
  assert.deepEqual(d.thresholds, { ...DIGEST_THRESHOLDS });
});

test('v1.7.0 digest: per-day rollup — requests, local / paid, errors, fallbacks, cost, baseline, savings, avg latency', () => {
  const d = digest(fixtureRows());
  assert.deepEqual(dayOf(d, '2026-12-18'), {
    date: '2026-12-18', requests: 4, localRequests: 3, paidRequests: 1, errorCount: 0, fallbackCount: 0,
    actualCostUsd: 0.03, cloudBaselineUsd: 0.06, savingsUsd: 0.03, avgLatencyMs: 400, latencySamples: 4, localSharePct: 75, errorRatePct: 0,
  });
  assert.deepEqual(dayOf(d, '2026-12-19'), {
    date: '2026-12-19', requests: 3, localRequests: 2, paidRequests: 1, errorCount: 0, fallbackCount: 1,
    actualCostUsd: 0.01, cloudBaselineUsd: 0.05, savingsUsd: 0.04, avgLatencyMs: 100, latencySamples: 2, localSharePct: 66.67, errorRatePct: 0,
  });
  assert.deepEqual(dayOf(d, '2026-12-20'), {
    date: '2026-12-20', requests: 3, localRequests: 1, paidRequests: 2, errorCount: 1, fallbackCount: 0,
    actualCostUsd: 0.1, cloudBaselineUsd: 0.11, savingsUsd: 0.01, avgLatencyMs: 400, latencySamples: 3, localSharePct: 33.33, errorRatePct: 33.33,
  });
  assert.equal(dayOf(d, '2026-12-17').requests, 0);
});

test('v1.7.0 digest: window totals and trailing baseline match the hand-computed fixture', () => {
  const d = digest(fixtureRows());
  assert.deepEqual(d.totals, {
    requests: 10, localRequests: 6, paidRequests: 4, errorCount: 1, fallbackCount: 1, actualCostUsd: 0.14, cloudBaselineUsd: 0.22,
    savingsUsd: 0.08, avgLatencyMs: 333.33, latencySamples: 9, localSharePct: 60, errorRatePct: 10, activeDays: 3, avgDailyCostUsd: 0.01,
  });
  assert.equal(d.latestActiveDate, '2026-12-20');
  assert.deepEqual(d.trailing, {
    activeDays: 2, from: '2026-12-18', to: '2026-12-19', meanDailyCostUsd: 0.02, meanDailyRequests: 3.5,
    localSharePct: 71.43, errorRatePct: 0, meanLatencyMs: 300, latencySamples: 6,
  });
  assert.deepEqual(codes(d), ['SPEND_SPIKE']);
  assert.equal(d.health, 'ALERT');
  const a = d.anomalies[0];
  assert.equal(a.severity, 'alert');
  assert.equal(a.value, 0.1);
  assert.equal(a.baseline, 0.02);
  assert.equal(a.ratio, 5);
  assert.equal(a.date, '2026-12-20');
});

test('v1.7.0 digest: UTC calendar-day bucketing — 23:59:59.999Z and 00:00:00.000Z land on different days', () => {
  const at = (iso) => ({ ...row(0), createdAt: iso });
  const d = digest([at('2026-12-18T23:59:59.999Z'), at('2026-12-19T00:00:00.000Z'), at('2026-12-19T23:59:59.999Z')], { days: 3 });
  assert.deepEqual(d.daily.map((x) => [x.date, x.requests]), [['2026-12-18', 1], ['2026-12-19', 2], ['2026-12-20', 0]]);
  assert.equal(d.latestActiveDate, '2026-12-19', 'latest ACTIVE day, not simply today');
});

test('v1.7.0 digest: window edges — oldest day starts 00:00Z, older / future / unparsable rows ignored, bad values clamped', () => {
  const d = digest([
    { ...row(0), createdAt: '2026-12-07T00:00:00.000Z', actualCostUsd: 0.01 },
    { ...row(0), createdAt: '2026-12-06T23:59:59.999Z', actualCostUsd: 99 },
    { ...row(0), createdAt: new Date(NOW + 1).toISOString(), actualCostUsd: 99 },
    { ...row(0), createdAt: 'not a date', actualCostUsd: 99 },
    { ...row(0), createdAt: NOW, actualCostUsd: -5, estimatedCloudCostUsd: 'x', latencyMs: -1, tier: 'weird' },
    null,
  ]);
  assert.equal(d.totals.requests, 2);
  assert.equal(d.totals.actualCostUsd, 0.01);
  assert.equal(d.daily[0].requests, 1);
  assert.equal(d.totals.latencySamples, 0, 'negative latency is not a sample');
  assert.equal(d.totals.paidRequests, 2, 'unknown tier counts as paid cloud');
  const two = digest([row(1, { cost: 0.01 }), row(2, { cost: 0.01 })], { days: 2 });
  assert.deepEqual(two.daily.map((x) => x.date), ['2026-12-19', '2026-12-20']);
  assert.equal(two.totals.requests, 1, '2-day window = yesterday + today');
});

test('v1.7.0 digest: row order never changes the result (shuffled input → identical digest)', () => {
  const rows = fixtureRows();
  const base = JSON.stringify(digest(rows));
  for (let seed = 1; seed <= 5; seed++) {
    const shuffled = [...rows].sort((a, b) => ((JSON.stringify(a).length * seed) % 7) - ((JSON.stringify(b).length * seed) % 7) || (seed % 2 ? 1 : -1));
    assert.equal(JSON.stringify(digest(shuffled)), base);
  }
  assert.equal(JSON.stringify(digest([...rows].reverse())), base);
});

test('v1.7.0 digest: single-day ledger → no trend anomalies (no history), BUILD_HISTORY tip, still HEALTHY', () => {
  const d = digest(many(4, 0, { tier: 'cloud', cost: 5, baseline: 5, latency: 9000 }));
  assert.equal(d.totals.activeDays, 1);
  assert.equal(d.trailing.activeDays, 0);
  assert.deepEqual(d.anomalies, [], 'a $20 day with no history is not a spike');
  assert.equal(d.health, 'HEALTHY');
  assert.match(d.healthReason, /trend checks need a second active day/);
  assert.ok(d.recommendations.some((r) => r.code === 'BUILD_HISTORY'));
  assert.ok(d.recommendations.length <= 3);
});

test('v1.7.0 digest: single-day ledger can still raise ERROR_RATE_SPIKE (no history needed)', () => {
  const d = digest(many(5, 0, (i) => ({ status: i < 2 ? 'error' : 'ok' })));
  assert.deepEqual(codes(d), ['ERROR_RATE_SPIKE']);
  assert.equal(d.anomalies[0].baseline, null);
  assert.equal(d.health, 'ALERT');
});

/* ========================================================================= */
/* 3. Anomaly triggers and boundaries                                         */
/* ========================================================================= */

test('v1.7.0 SPEND_SPIKE: fires at exactly 2.0× the trailing mean with exactly +$0.05', () => {
  const d = digest([row(3, { cost: 0.05 }), row(2, { cost: 0.05 }), row(0, { cost: 0.1 })]);
  assert.deepEqual(codes(d), ['SPEND_SPIKE']);
  assert.equal(d.anomalies[0].ratio, 2);
  assert.equal(d.anomalies[0].baseline, 0.05);
  assert.match(d.anomalies[0].message, /\$0\.1000 vs a trailing daily mean of \$0\.0500 \(2x\)/);
});

test('v1.7.0 SPEND_SPIKE: does not fire just under 2.0× ($0.0999 vs $0.05 mean)', () => {
  assert.deepEqual(codes(digest([row(3, { cost: 0.05 }), row(2, { cost: 0.05 }), row(0, { cost: 0.0999 })])), []);
});

test('v1.7.0 SPEND_SPIKE: the $0.05 absolute-delta guard suppresses tiny-cost noise (40× but +$0.039)', () => {
  assert.deepEqual(codes(digest([row(2, { cost: 0.001 }), row(0, { cost: 0.04 })])), []);
  assert.deepEqual(codes(digest([row(2, { cost: 0.001 }), row(0, { cost: 0.051 })])), ['SPEND_SPIKE'], 'Δ exactly $0.05 fires');
});

test('v1.7.0 SPEND_SPIKE: from a free trailing baseline ($0) fires at +$0.05 but not at +$0.0499', () => {
  const free = many(3, 1, { tier: 'local' });
  const fired = digest([...free, row(0, { cost: 0.05 })]);
  assert.ok(codes(fired).includes('SPEND_SPIKE'));
  const spike = fired.anomalies.find((a) => a.code === 'SPEND_SPIKE');
  assert.equal(spike.ratio, null);
  assert.match(spike.message, /up from \$0/);
  assert.ok(!codes(digest([...free, row(0, { cost: 0.0499 })])).includes('SPEND_SPIKE'));
});

test('v1.7.0 ERROR_RATE_SPIKE: fires at exactly 10 % with 2 errors; not at 9.52 % or with a single error', () => {
  const errs = (n, e) => many(n, 0, (i) => ({ status: i < e ? 'error' : 'ok' }));
  const hit = digest([row(1), ...errs(20, 2)]);
  assert.deepEqual(codes(hit), ['ERROR_RATE_SPIKE']);
  assert.equal(hit.anomalies[0].value, 10);
  assert.equal(hit.anomalies[0].baseline, 0);
  assert.match(hit.anomalies[0].message, /2 of 20 request\(s\) failed on 2026-12-20 \(10\.00% error rate\)/);
  assert.deepEqual(codes(digest([row(1), ...errs(21, 2)])), [], '9.52 %');
  assert.deepEqual(codes(digest([row(1), ...errs(2, 1)])), [], '50 % but only 1 error');
  assert.deepEqual(codes(digest([row(1), ...errs(1, 1)])), [], '100 % but only 1 error');
});

test('v1.7.0 LOCAL_OFFLOAD_DROP: fires at exactly −20 pp with exactly 5 requests', () => {
  const trailing = many(5, 1, { tier: 'local' });
  const d = digest([...trailing, ...many(5, 0, (i) => ({ tier: i < 4 ? 'local' : 'overflow' }))]);
  assert.deepEqual(codes(d), ['LOCAL_OFFLOAD_DROP']);
  const a = d.anomalies[0];
  assert.equal(a.severity, 'watch');
  assert.equal(a.value, 80);
  assert.equal(a.baseline, 100);
  assert.equal(d.health, 'WATCH');
  assert.match(a.message, /fell to 80\.00% on 2026-12-20 from a trailing 100\.00% \(-20\.00 pp\)/);
});

test('v1.7.0 LOCAL_OFFLOAD_DROP: no flag below 5 requests, for a −16.67 pp dip, or without history', () => {
  const trailing = many(10, 1, { tier: 'local' });
  assert.deepEqual(codes(digest([...trailing, ...many(4, 0, { tier: 'overflow' })])), [], '0 % local but only 4 requests');
  assert.deepEqual(codes(digest([...trailing, ...many(6, 0, (i) => ({ tier: i < 5 ? 'local' : 'overflow' }))])), [], '83.33 %: −16.67 pp');
  assert.deepEqual(codes(digest(many(10, 0, { tier: 'overflow' }))), [], 'no trailing days');
});

test('v1.7.0 LATENCY_SPIKE: fires at exactly 2.0× with 3 samples; not with 2 samples or at 1.99×', () => {
  const trailing = many(3, 1, { tier: 'local', latency: 100 });
  const d = digest([...trailing, ...many(3, 0, { tier: 'local', latency: 200 })]);
  assert.deepEqual(codes(d), ['LATENCY_SPIKE']);
  assert.equal(d.anomalies[0].ratio, 2);
  assert.equal(d.anomalies[0].severity, 'watch');
  assert.equal(d.health, 'WATCH');
  assert.deepEqual(codes(digest([...trailing, ...many(2, 0, { tier: 'local', latency: 500 })])), [], 'only 2 latency samples');
  assert.deepEqual(codes(digest([...trailing, ...many(3, 0, { tier: 'local', latency: 199 })])), [], '1.99×');
  assert.deepEqual(codes(digest([...many(3, 1, { tier: 'local' }), ...many(3, 0, { tier: 'local', latency: 900 })])), [], 'no trailing latency samples');
  assert.deepEqual(codes(digest([...trailing, ...many(3, 0, (i) => ({ tier: 'local', latency: i < 2 ? 1000 : null }))])), [], 'requests without latency are not samples');
});

test('v1.7.0 anomalies: trailing baseline uses only earlier ACTIVE days (zero days never dilute it)', () => {
  const d = digest([row(10, { cost: 0.05 }), row(1, { cost: 0.05 }), row(0, { cost: 0.1 })]);
  assert.equal(d.trailing.activeDays, 2);
  assert.equal(d.trailing.meanDailyCostUsd, 0.05);
  assert.deepEqual(codes(d), ['SPEND_SPIKE']);
  const quiet = digest([row(10, { cost: 0.05 }), row(1, { cost: 0.05 }), row(0, { cost: 0.06 })]);
  assert.deepEqual(codes(quiet), [], 'a 13-zero-day mean would have false-alarmed here');
  assert.equal(quiet.health, 'HEALTHY');
  assert.match(quiet.healthReason, /No anomalies on 2026-12-20 vs 2 trailing active day\(s\)/);
});

test('v1.7.0 anomalies: latest active day is checked even when today is empty; older days are never re-flagged', () => {
  const d = digest([row(5, { cost: 0.01 }), row(3, { cost: 0.5 }), row(2, { cost: 0.01 })]);
  assert.equal(d.latestActiveDate, '2026-12-18');
  assert.deepEqual(codes(d), [], 'the 12-17 spike is history now');
  const spikeYesterday = digest([row(5, { cost: 0.01 }), row(1, { cost: 0.5 })]);
  assert.equal(spikeYesterday.latestActiveDate, '2026-12-19');
  assert.deepEqual(codes(spikeYesterday), ['SPEND_SPIKE']);
  assert.equal(spikeYesterday.anomalies[0].date, '2026-12-19');
});

test('v1.7.0 health & recommendations: all four anomalies → ALERT, severity-ordered flags, top-3 recommendations', () => {
  const d = digest([
    ...many(5, 1, { tier: 'local', latency: 100 }),
    ...many(20, 0, (i) => ({ tier: 'overflow', cost: 0.01, latency: 300, status: i < 2 ? 'error' : 'ok' })),
  ]);
  assert.deepEqual(codes(d), DIGEST_ANOMALY_CODES);
  assert.deepEqual(d.anomalies.map((a) => a.severity), ['alert', 'alert', 'watch', 'watch']);
  assert.equal(d.health, 'ALERT');
  assert.match(d.healthReason, /^4 anomaly flag\(s\) on 2026-12-20: SPEND_SPIKE, ERROR_RATE_SPIKE, LOCAL_OFFLOAD_DROP, LATENCY_SPIKE\.$/);
  assert.deepEqual(d.recommendations.map((r) => r.code), ['SPEND_SPIKE', 'ERROR_RATE_SPIKE', 'LOCAL_OFFLOAD_DROP']);
  assert.ok(d.recommendations.every((r) => typeof r.text === 'string' && r.text.length > 20));
  // Healthy busy usage still yields ≤ 3 general, actionable tips.
  const healthy = digest([...many(4, 2, { tier: 'cloud', cost: 0.01, baseline: 0.01 }), ...many(4, 0, { tier: 'cloud', cost: 0.01, baseline: 0.02, fallback: true })]);
  assert.equal(healthy.health, 'HEALTHY');
  assert.deepEqual(healthy.recommendations.map((r) => r.code), ['RAISE_LOCAL_SHARE', 'REVIEW_FALLBACKS', 'KEEP_ROUTING']);
});

test('v1.7.0 digest: multi-workspace isolation — a spike in one workspace never leaks into another', () => {
  const rows = [
    row(2, { cost: 0.01, workspace: 'alpha' }), row(0, { cost: 0.5, workspace: 'alpha' }),
    row(2, { cost: 0.3, workspace: 'beta' }), row(0, { cost: 0.3, workspace: 'beta' }),
  ];
  const alpha = digest(rows, { workspace: 'alpha' });
  const beta = digest(rows, { workspace: 'beta' });
  assert.equal(alpha.workspace, 'alpha');
  assert.deepEqual(codes(alpha), ['SPEND_SPIKE']);
  assert.equal(alpha.totals.actualCostUsd, 0.51);
  assert.deepEqual(codes(beta), []);
  assert.equal(beta.health, 'HEALTHY');
  assert.equal(beta.totals.actualCostUsd, 0.6);
  assert.deepEqual(alpha.workspaces, ['alpha', 'beta'], 'full workspace list kept for the picker');
  assert.deepEqual(beta.workspaces, ['alpha', 'beta']);
  assert.equal(digest(rows, { workspace: 'gamma' }).totals.requests, 0);
  assert.equal(digest(rows).totals.requests, 4);
});

test('v1.7.0 digest: period-over-period compares the recent ⌊days/2⌋ with the earlier ⌈days/2⌉ on daily averages', () => {
  const d = digest(fixtureRows(), { days: 4 });
  assert.equal(d.period.recent.from, '2026-12-19');
  assert.equal(d.period.recent.to, '2026-12-20');
  assert.equal(d.period.recent.days, 2);
  assert.equal(d.period.recent.actualCostUsd, 0.11);
  assert.equal(d.period.recent.avgDailyCostUsd, 0.055);
  assert.equal(d.period.prior.from, '2026-12-17');
  assert.equal(d.period.prior.avgDailyCostUsd, 0.015);
  assert.equal(d.period.delta.avgDailyCostUsd, 0.04);
  assert.equal(d.period.delta.avgDailyCostPct, 266.67);
  assert.equal(d.period.delta.avgDailyRequests, 1);
  const odd = digest(fixtureRows(), { days: 5 });
  assert.equal(odd.period.recent.days, 2);
  assert.equal(odd.period.prior.days, 3);
  assert.equal(odd.period.prior.from, '2026-12-16');
  assert.equal(digest(fixtureRows()).period.delta.avgDailyCostPct, null, 'empty prior half → n/a, not Infinity');
});

/* ========================================================================= */
/* 4. Hub source                                                              */
/* ========================================================================= */

test('v1.7.0 hub: buildSpendDigest(hub) reads the real ledger read-only; non-hub sources are rejected', () => {
  const { hub, clock } = makeHub();
  try {
    seedLedger(hub, clock);
    const before = hub.getLedgerCompareRows({ days: 365 }).rows.length;
    const d = buildSpendDigest(hub);
    assert.equal(d.totals.requests, 19, 'the 40-day-old row is outside the 14-day window');
    assert.equal(d.totals.actualCostUsd, 0.42);
    assert.deepEqual(codes(d), ['SPEND_SPIKE', 'ERROR_RATE_SPIKE', 'LATENCY_SPIKE']);
    assert.equal(d.health, 'ALERT');
    assert.deepEqual(d.workspaces, [EVIL_WS, 'alpha', 'beta']);
    const beta = buildSpendDigest(hub, { workspace: 'beta', days: 7 });
    assert.equal(beta.totals.requests, 8);
    assert.equal(beta.latest.errorRatePct, 66.67);
    assert.equal(hub.getLedgerCompareRows({ days: 365 }).rows.length, before, 'read-only');
    assert.throws(() => buildSpendDigest(hub, { days: 1 }), (e) => e.statusCode === 400);
    assert.throws(() => buildSpendDigest({}), /requires an AgentRelay hub/);
  } finally {
    hub.close();
  }
});

/* ========================================================================= */
/* 5. Renderers                                                               */
/* ========================================================================= */

test('v1.7.0 digest: Markdown — health, anomalies, recommendations, newest-first trend; hostile workspace escaped', () => {
  const out = formatDigestMarkdown(digest(fixtureRows()));
  assert.match(out, /^# AgentRelay Daily Spend Digest\n/);
  assert.match(out, /- \*\*Health:\*\* ALERT — 1 anomaly flag\(s\) on 2026-12-20: SPEND\\_SPIKE\./);
  assert.match(out, /## Anomalies\n\n- \*\*SPEND_SPIKE\*\* \(alert\) — Spend on 2026-12-20 was \$0\.1000/);
  assert.match(out, /## Recommendations\n\n1\. /);
  assert.match(out, /\| 2026-12-20 \(latest\) \| 3 \| 1 \| 2 \| 1 \| 0 \| \$0\.1000 \| \$0\.1100 \| \$0\.0100 \| 400 ms \|/);
  assert.ok(out.indexOf('| 2026-12-20') < out.indexOf('| 2026-12-07'), 'newest first');
  const evil = formatDigestMarkdown(digest([row(0, { workspace: EVIL_WS })], { workspace: EVIL_WS }));
  assert.match(evil, /\*\*Workspace:\*\* \\<img src=x onerror=alert\(1\)\\>/);
  assert.doesNotMatch(evil, /(^|[^\\])<img/);
  assert.match(formatDigestMarkdown(digest([])), /_No activity to check\._/);
});

test('v1.7.0 digest: JSON renderer round-trips the full digest', () => {
  const d = digest(fixtureRows());
  const out = formatDigestJson(d);
  assert.ok(out.endsWith('}\n'));
  assert.deepEqual(JSON.parse(out), d);
});

test('v1.7.0 digest: CSV is RFC 4180, numeric columns stay bare, every row has every column', () => {
  const csv = formatDigestCsv(digest(fixtureRows()));
  assert.ok(csv.endsWith('\r\n'));
  const parsed = parseCsv(csv);
  const header = parsed[0];
  assert.deepEqual(header.slice(0, 6), ['section', 'date', 'label', 'severity', 'detail', 'requests']);
  assert.equal(header.length, 18);
  for (const r of parsed) assert.equal(r.length, header.length);
  const sections = parsed.slice(1).map((r) => r[0]);
  assert.equal(sections[0], 'summary');
  assert.equal(sections.filter((s) => s === 'day').length, 14);
  assert.equal(sections.filter((s) => s === 'anomaly').length, 1);
  assert.ok(sections.filter((s) => s === 'recommendation').length >= 1);
  assert.match(csv, /"summary","2026-12-20","workspace all","ALERT","[^"]+",10,6,4,1,1,0\.14,0\.22,0\.08,333\.33,60,10,"",""\r\n/);
  assert.match(csv, /"day","2026-12-20","latest","","",3,1,2,1,0,0\.1,0\.11,0\.01,400,33\.33,33\.33,"",""\r\n/);
  assert.match(csv, /"anomaly","2026-12-20","SPEND_SPIKE","alert","Spend on [^"]+",(?:"",){11}0\.1,0\.02\r\n/);
});

test('v1.7.0 digest: CSV neutralizes =, +, -, @, TAB and CR in every text cell (workspace, codes, messages, tips)', () => {
  const base = digest([row(0, { workspace: '=cmd|"/c calc"!A1' })], { workspace: '=cmd|"/c calc"!A1' });
  const triggers = ['=SUM(A1)', '+1+1', '-2-2', '@SUM(A1)', '\tTAB', '\rCR', ' =spaced'];
  const tampered = {
    ...base,
    healthReason: triggers[0],
    latestActiveDate: triggers[6],
    anomalies: [{ code: triggers[1], date: triggers[2], severity: triggers[3], message: triggers[4], value: 1, baseline: 2 }],
    recommendations: [{ code: triggers[5], text: '=HYPERLINK("http://evil.example","x")' }],
  };
  const csv = formatDigestCsv(tampered);
  const parsed = parseCsv(csv);
  const textCells = parsed.slice(1).flatMap((r) => r.slice(0, 5));
  for (const c of textCells) assert.doesNotMatch(c, /^\s*[=+\-@\t\r]/, `cell neutralized: ${JSON.stringify(c)}`);
  for (const t of triggers) assert.ok(textCells.includes(`'${t}`), `trigger ${JSON.stringify(t)} prefixed with '`);
  assert.ok(csv.includes(`"'=HYPERLINK(""http://evil.example"",""x"")"`));
  assert.ok(textCells.includes('workspace =cmd|"/c calc"!A1'), 'label starts with text, never a trigger');
  assert.match(csv, /,1,2\r\n/, 'anomaly value / baseline stay numeric');
});

/* ========================================================================= */
/* 6. CLI                                                                     */
/* ========================================================================= */

test('v1.7.0 CLI: agentrelay digest --days / --workspace with --json, --markdown (default), --csv, --out', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v170-cli-'));
  const dbPath = path.join(dir, 'relay.db');
  const run = (args) => {
    const r = spawnSync(process.execPath, [CLI_PATH, 'digest', ...args, '--db', dbPath], { encoding: 'utf8' });
    assert.equal(r.status, 0, `${args.join(' ')}: ${r.stderr}`);
    return r.stdout;
  };
  try {
    const seed = createHub({ dbPath });
    try {
      seed.logSavings({ workspace: 'alpha', tier: 'local', provider: 'lm-studio', latencyMs: 100, inputTokensEst: 100 });
      seed.logSavings({ workspace: 'alpha', tier: 'local', provider: 'lm-studio', latencyMs: 300, inputTokensEst: 100 });
      seed.logSavings({ workspace: 'beta', tier: 'cloud', provider: 'claude', actualCostUsd: 0.4, latencyMs: 5000, inputTokensEst: 100 });
      seed.logSavings({ workspace: '=evil', tier: 'overflow', provider: 'openrouter', actualCostUsd: 0.02, fallback: true, inputTokensEst: 100 });
    } finally {
      seed.close();
    }
    const json = JSON.parse(run(['--json']));
    assert.equal(json.format, DIGEST_FORMAT);
    assert.equal(json.days, 14);
    assert.equal(json.totals.requests, 4);
    assert.equal(json.daily.length, 14);
    assert.equal(json.health, 'HEALTHY', 'single day: no trend anomalies');
    const alpha = JSON.parse(run(['--json', '--workspace', 'alpha', '--days=90']));
    assert.equal(alpha.workspace, 'alpha');
    assert.equal(alpha.days, 90);
    assert.equal(alpha.totals.requests, 2);
    assert.equal(alpha.totals.avgLatencyMs, 200);

    const md = run(['--markdown']);
    assert.match(md, /^# AgentRelay Daily Spend Digest/);
    assert.equal(run([]), md, 'Markdown is the default');

    const csv = run(['--csv', '--workspace', '=evil']);
    assert.match(csv, /^"section","date","label","severity","detail"/);
    assert.match(csv, /"workspace =evil"/);
    const outFile = path.join(dir, 'digest.csv');
    assert.match(run(['--csv', '--out', outFile]), /Wrote/);
    assert.equal(fs.readFileSync(outFile, 'utf8'), run(['--csv']));

    const help = spawnSync(process.execPath, [CLI_PATH, 'help'], { encoding: 'utf8' });
    assert.match(help.stdout, /agentrelay digest \[--days 14\] \[--workspace <w>\] \[--json \| --markdown \| --csv\] \[--out file\]/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('v1.7.0 CLI: invalid, unknown and conflicting digest flags exit with code 1 and a clear message', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v170-cli-bad-'));
  const dbPath = path.join(dir, 'relay.db');
  try {
    const cases = [
      [['--days', '1'], /days must be a whole number between 2 and 90/],
      [['--days', '91'], /days must be/],
      [['--days', 'abc'], /days must be/],
      [['--days'], /--days must be given a value/],
      [['--workspace', 'x'.repeat(129)], /128 printable/],
      [['--workspace'], /--workspace must be given a value/],
      [['--json', '--csv'], /Choose only one/],
      [['--markdown', '--json'], /Choose only one/],
      [['--json=yes'], /does not take a value/],
      [['--sort', 'cost'], /Unknown flag\(s\) for digest: --sort/],
      [['extra'], /Unexpected argument/],
      [['--out'], /--out must be given a value/],
    ];
    for (const [args, re] of cases) {
      const r = spawnSync(process.execPath, [CLI_PATH, 'digest', ...args, '--db', dbPath], { encoding: 'utf8' });
      assert.equal(r.status, 1, args.join(' '));
      assert.match(r.stderr, re, args.join(' '));
      assert.equal(r.stdout, '', `${args.join(' ')}: nothing on stdout`);
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

/* ========================================================================= */
/* 7. REST API                                                                */
/* ========================================================================= */

test('v1.7.0 REST: GET /api/digest returns the JSON digest with nosniff + no-store and honours days / workspace', async () => {
  await withServer({}, async (srv) => {
    const res = await fetch(`${srv.url}/api/digest`);
    assert.equal(res.status, 200);
    assert.match(res.headers.get('content-type'), /application\/json/);
    assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(res.headers.get('cache-control'), 'no-store');
    const d = await res.json();
    assert.equal(d.format, DIGEST_FORMAT);
    assert.equal(d.days, 14);
    assert.equal(d.totals.requests, 19);
    assert.equal(d.health, 'ALERT');
    assert.deepEqual(codes(d), ['SPEND_SPIKE', 'ERROR_RATE_SPIKE', 'LATENCY_SPIKE']);

    const alpha = await (await fetch(`${srv.url}/api/digest?days=30&workspace=alpha`)).json();
    assert.equal(alpha.days, 30);
    assert.equal(alpha.workspace, 'alpha');
    assert.equal(alpha.totals.requests, 10);
    assert.equal(alpha.health, 'HEALTHY');
    assert.equal(alpha.latestActiveDate, '2026-12-19');

    const evil = await (await fetch(`${srv.url}/api/digest?workspace=${encodeURIComponent(EVIL_WS)}`)).json();
    assert.equal(evil.workspace, EVIL_WS);
    assert.equal(evil.totals.requests, 1);
    assert.equal(evil.totals.fallbackCount, 1);
  });
});

test('v1.7.0 REST: /api/digest rejects out-of-bounds, malformed, unknown and repeated params with 400 (no stack, no HTML echo)', async () => {
  await withServer({}, async (srv) => {
    const bad = [
      'days=1', 'days=0', 'days=91', 'days=abc', 'days=1.5', 'days=-14', 'days=%3Cscript%3E',
      `workspace=${'w'.repeat(129)}`, 'workspace=a%0Ab', 'workspace=a%00b', 'workspace=a%7Fb',
      'days=7&days=14', 'workspace=a&workspace=b', 'sort=cost', 'format=csv', 'callback=x',
    ];
    for (const qs of bad) {
      const res = await fetch(`${srv.url}/api/digest?${qs}`);
      assert.equal(res.status, 400, qs);
      assert.equal(res.headers.get('cache-control'), 'no-store');
      const body = await res.json();
      assert.match(body.error, /must be|may only be given once|unknown query parameter/, qs);
      assert.doesNotMatch(JSON.stringify(body), /at .*\.mjs|<script/i, 'no stack traces or echoed markup');
    }
    assert.equal((await fetch(`${srv.url}/api/digest?days=`)).status, 200, 'blank value → default');
    const post = await fetch(`${srv.url}/api/digest`, { method: 'POST', headers: { 'Content-Type': 'application/json', Origin: srv.url }, body: '{}' });
    assert.equal(post.status, 404, 'read-only: no write verbs');
  });
});

test('v1.7.0 REST: /api/digest requires auth when a password is set and enforces the loopback Host check (DNS rebinding)', async () => {
  await withServer({ password: 'pw-v170' }, async (srv) => {
    const locked = await fetch(`${srv.url}/api/digest`);
    assert.equal(locked.status, 401);
    assert.equal((await locked.json()).authRequired, true);
    assert.equal((await fetch(`${srv.url}/api/digest`, { headers: { Authorization: 'Bearer nope' } })).status, 401);
    const ok = await fetch(`${srv.url}/api/digest?days=7`, { headers: { Authorization: 'Bearer pw-v170' } });
    assert.equal(ok.status, 200);
    assert.equal((await ok.json()).days, 7);
    assert.equal((await rawRequest(srv, { path: '/api/digest', host: 'attacker.example' })).status, 403);
    assert.equal((await rawRequest(srv, { path: '/api/digest', host: 'localhost.attacker.example:80' })).status, 403);
  });
});

/* ========================================================================= */
/* 8. Dashboard card: markup, CSP, delegated wiring                           */
/* ========================================================================= */

test('v1.7.0 UI: Daily Spend Digest & Anomalies card has lookback / workspace controls, Refresh, health badge, pills, KPIs and trend table', () => {
  const s = sectionHtml(SECTION);
  assert.match(s, /<h2 id="v170DigestHeading">Daily Spend Digest &amp; Anomalies<\/h2>/);
  assert.match(s, /<select id="v170DigestDays" data-change-action="digest-days">/);
  assert.match(s, /<select id="v170DigestWorkspace" data-change-action="digest-workspace">\s*<option value="all" selected>All workspaces<\/option>/);
  assert.match(s, /<button type="button"[^>]*id="v170DigestRefreshBtn"[^>]*data-action="digest-refresh"[^>]*>Refresh<\/button>/);
  const from = s.indexOf('id="v170DigestDays"');
  const opts = [...s.slice(from, s.indexOf('</select>', from)).matchAll(/<option value="([^"]+)"( selected)?>/g)].map((m) => [m[1], Boolean(m[2])]);
  assert.deepEqual(opts, [['7', false], ['14', true], ['30', false], ['90', false]]);
  for (const id of ['v170DigestHealth', 'v170DigestPills', 'v170DigestRecs', 'v170DigestMeta', 'v170DigestRows', 'v170DigestError']) assert.match(s, new RegExp(`id="${id}"`));
  const kpis = { v170KpiRequests: 'Requests', v170KpiCost: 'Actual Spend', v170KpiSaved: 'Saved vs Cloud', v170KpiLocal: 'Local Share', v170KpiErrors: 'Error Rate', v170KpiTrend: 'Daily Spend Trend' };
  for (const [id, label] of Object.entries(kpis)) assert.match(s, new RegExp(`<span class="v140-kpi-label">${label}</span><span class="v140-kpi-value" id="${id}">`), id);
  const cols = [...s.matchAll(/<th scope="col"[^>]*>([^<]+)/g)].map((m) => m[1]);
  assert.deepEqual(cols, ['Date (UTC)', 'Requests', 'Local', 'Paid', 'Errors', 'Fallbacks', 'Cost', 'Cloud Baseline', 'Savings', 'Avg Latency']);
  assert.match(s, /id="v170DigestError" role="alert"/);
  assert.ok(html.indexOf('id="v160CompareSection"') < html.indexOf(`id="${SECTION}"`), 'card sits after the compare card');
});

test('v1.7.0 CSP: zero inline on*= handlers / javascript: URLs, still 12 forms, on-disk HTML nonce-free, every innerHTML interpolation escaped', () => {
  for (const chunk of [sectionHtml(SECTION), panelScript.body, html]) {
    assert.deepEqual(chunk.match(/\son[a-z]+\s*=/gi) || [], []);
    assert.deepEqual(chunk.match(/<[a-zA-Z][\w-]*\b[^<>]*?[\s"'/]on[a-z]+\s*=/g) || [], []);
    assert.doesNotMatch(chunk, /javascript:/i);
    assert.doesNotMatch(chunk, /setAttribute\(\s*['"`]on[a-z]+/i);
  }
  assert.doesNotMatch(sectionHtml(SECTION), /<form\b|data-submit-action|style="/);
  assert.equal((html.match(/\sdata-submit-action\s*=\s*"/g) || []).length, 12, 'still exactly 12 delegated forms');
  assert.doesNotMatch(html, /\bnonce\s*=/i);
  const body = panelScript.body;
  assert.doesNotMatch(body, /\beval\(|new Function|document\.write|insertAdjacentHTML|outerHTML/);
  const htmlTemplates = body.slice(body.indexOf('function renderWorkspaces'), body.indexOf('renderWorkspaces(d && d.workspaces)'));
  const interps = [...htmlTemplates.matchAll(/\$\{([^}]+)\}/g)].map((m) => m[1].trim());
  assert.ok(interps.length > 15, `found ${interps.length}`);
  for (const expr of interps) {
    assert.ok(/^(esc|usd|pct|int|ms|signed|String|HEALTH_CLASSES\[health\])\(?|^r\.date === latest/.test(expr), `interpolation is escaped / formatted: ${expr}`);
  }
  for (const line of body.split('\n').filter((l) => l.includes('.innerHTML ='))) {
    assert.match(line, /\$\('v170Digest(Pills|Recs|Rows)'\)\.innerHTML =|select\.innerHTML =/, line.trim());
  }
});

test('v1.7.0 dispatcher: digest-* actions are handled only in the nonce-ready panel script via addEventListener', () => {
  assert.ok(panelScript, 'v170DigestPanelScript exists');
  assert.match(html, /data-action="digest-refresh"/);
  assert.ok(panelScript.body.includes(`=== 'digest-refresh'`));
  for (const name of ['digest-days', 'digest-workspace']) {
    assert.match(html, new RegExp(`data-change-action="${name}"`));
    assert.ok(panelScript.body.includes(`=== '${name}'`), `${name} handled`);
  }
  for (const name of ['digest-refresh', 'digest-days', 'digest-workspace']) {
    assert.ok(!mainScript.body.includes(`'${name}'`), `${name} not in the main dispatcher tables`);
  }
  assert.match(panelScript.body, /document\.addEventListener\('click'/);
  assert.match(panelScript.body, /document\.addEventListener\('change'/);
  assert.match(panelScript.body, /fetch\(url, \{ credentials: 'same-origin'/);
  assert.match(panelScript.body, /`\/api\/digest\?\$\{params\.toString\(\)\}`/);
  assert.doesNotThrow(() => new vm.Script(panelScript.body, { filename: 'index.html#v170DigestPanelScript' }));
});

/* ========================================================================= */
/* 9. vm sandbox: run the real panel script against a fake DOM                */
/* ========================================================================= */

function fakeDom(fetchImpl) {
  const els = new Map();
  const listeners = {};
  const mkEl = (id) => {
    const classes = new Set();
    const attrs = {};
    return {
      id, innerHTML: '', textContent: '', value: '', className: '', dataset: {}, section: SECTION, attrs,
      classList: { toggle: (c, on) => (on ? classes.add(c) : classes.delete(c)), contains: (c) => classes.has(c) },
      setAttribute: (k, v) => { attrs[k] = String(v); },
      removeAttribute: (k) => { delete attrs[k]; },
      getAttribute: (k) => attrs[k] ?? null,
      contains: (node) => node?.section === id,
      closest() { return this; },
    };
  };
  const el = (id) => {
    if (!els.has(id)) els.set(id, mkEl(id));
    return els.get(id);
  };
  el('v170DigestDays').value = '14';
  el('v170DigestWorkspace').value = 'all';
  el('v170DigestDays').dataset.changeAction = 'digest-days';
  el('v170DigestWorkspace').dataset.changeAction = 'digest-workspace';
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
const apiDigest = (url) => {
  const q = new URL(url, 'http://x').searchParams;
  return computeSpendDigest({ rows: fixtureRows(), nowMs: NOW, days: q.get('days') ?? undefined, workspace: q.get('workspace') ?? undefined });
};

async function bootPanel(makeBody = apiDigest) {
  const calls = [];
  const dom = fakeDom(async (url, opts) => {
    calls.push({ url, opts });
    return jsonResponse(makeBody(url));
  });
  vm.runInNewContext(panelScript.body, dom.context);
  await flush();
  return { dom, calls };
}

test('v1.7.0 render: boots with 14 days; health badge, anomaly pills, KPIs, recommendations, trend rows and picker filled from /api/digest', async () => {
  const { dom, calls } = await bootPanel();
  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, '/api/digest?days=14');
  assert.equal(calls[0].opts.credentials, 'same-origin');
  assert.equal(dom.els('v170DigestHealth').textContent, 'ALERT');
  assert.equal(dom.els('v170DigestHealth').className, 'v170-badge alert');
  assert.match(dom.els('v170DigestHealth').attrs.title, /SPEND_SPIKE/);
  assert.match(dom.els('v170DigestPills').innerHTML, /^<span class="v080-pill exceeded" data-anomaly="SPEND_SPIKE" title="Spend on 2026-12-20 was \$0\.1000[^"]*">SPEND_SPIKE<\/span>$/);
  assert.equal(dom.els('v170KpiRequests').textContent, '10');
  assert.equal(dom.els('v170KpiCost').textContent, '$0.1400');
  assert.equal(dom.els('v170KpiSaved').textContent, '$0.0800');
  assert.equal(dom.els('v170KpiLocal').textContent, '60.00%');
  assert.equal(dom.els('v170KpiErrors').textContent, '10.00%');
  assert.equal(dom.els('v170KpiTrend').textContent, 'n/a');
  assert.equal((dom.els('v170DigestRecs').innerHTML.match(/<li>/g) || []).length, 3);
  const rows = dom.els('v170DigestRows').innerHTML;
  assert.equal((rows.match(/<tr /g) || []).length, 14);
  assert.ok(rows.startsWith('<tr data-date="2026-12-20" class="v170-latest"><td>2026-12-20</td><td class="num">3</td><td class="num">1</td><td class="num">2</td><td class="num">1</td><td class="num">0</td><td class="num">$0.1000</td><td class="num">$0.1100</td><td class="num">$0.0100</td><td class="num">400 ms</td></tr>'), rows);
  assert.equal(dom.els('v170DigestWorkspace').innerHTML, '<option value="all">All workspaces</option><option value="alpha">alpha</option><option value="beta">beta</option>');
  assert.match(dom.els('v170DigestMeta').textContent, /Last 14 UTC day\(s\) · 3 active · 1 fallback\(s\) · avg latency 333 ms · workspace all\.$/);
  assert.equal(dom.els('v170DigestError').classList.contains('hidden'), true);
  assert.equal(dom.els(SECTION).dataset.loaded, '/api/digest?days=14');
});

test('v1.7.0 render: HEALTHY digest shows a green badge and a "No anomalies" pill; WATCH maps to the amber badge', async () => {
  const healthy = await bootPanel(() => computeSpendDigest({ rows: [row(1, { cost: 0.01 }), row(0, { cost: 0.01 })], nowMs: NOW }));
  assert.equal(healthy.dom.els('v170DigestHealth').className, 'v170-badge healthy');
  assert.equal(healthy.dom.els('v170DigestPills').innerHTML, '<span class="v080-pill ok">No anomalies</span>');
  const watch = await bootPanel(() => computeSpendDigest({ rows: [...many(3, 1, { tier: 'local', latency: 100 }), ...many(3, 0, { tier: 'local', latency: 300 })], nowMs: NOW }));
  assert.equal(watch.dom.els('v170DigestHealth').textContent, 'WATCH');
  assert.equal(watch.dom.els('v170DigestHealth').className, 'v170-badge watch');
  assert.match(watch.dom.els('v170DigestPills').innerHTML, /class="v080-pill warning" data-anomaly="LATENCY_SPIKE"/);
});

test('v1.7.0 controls: days / workspace rebuild a bounded URL, refresh refetches, tampered values fall back', async () => {
  const { dom, calls } = await bootPanel();
  const change = async (id, value) => {
    dom.els(id).value = value;
    dom.fire('change', dom.els(id));
    await flush();
    return calls.at(-1).url;
  };
  assert.equal(await change('v170DigestDays', '30'), '/api/digest?days=30');
  assert.equal(await change('v170DigestWorkspace', 'beta'), '/api/digest?days=30&workspace=beta');
  assert.equal(await change('v170DigestDays', '90'), '/api/digest?days=90&workspace=beta');
  assert.equal(await change('v170DigestWorkspace', 'all'), '/api/digest?days=90');
  assert.equal(await change('v170DigestDays', '14&x=<script>'), '/api/digest?days=14');
  assert.equal(dom.els('v170DigestDays').value, '14');
  assert.equal(await change('v170DigestDays', '91'), '/api/digest?days=14');
  assert.equal(await change('v170DigestDays', '1'), '/api/digest?days=14');
  assert.equal(await change('v170DigestWorkspace', 'a&b=<x>'), '/api/digest?days=14&workspace=a%26b%3D%3Cx%3E', 'workspace is URL-encoded');
  assert.equal(await change('v170DigestWorkspace', 'x'.repeat(129)), '/api/digest?days=14', 'over-long workspace → all');
  assert.equal(await change('v170DigestWorkspace', 'a\u0001b'), '/api/digest?days=14', 'control chars → all');
  const n = calls.length;
  dom.fire('click', { section: SECTION, dataset: { action: 'digest-refresh' }, closest() { return this; } });
  await flush();
  assert.equal(calls.length, n + 1);
  assert.equal(calls.at(-1).url, '/api/digest?days=14');
  dom.fire('click', { section: 'elsewhere', dataset: { action: 'digest-refresh' }, closest() { return this; } });
  dom.fire('change', { section: 'elsewhere', value: '7', dataset: { changeAction: 'digest-days' }, closest() { return this; } });
  dom.fire('click', { section: SECTION, dataset: { action: 'compare-refresh' }, closest() { return this; } });
  dom.fire('click', { section: SECTION, closest() { return null; } });
  await flush();
  assert.equal(calls.length, n + 1, 'events outside the card or for other actions are ignored');
});

test('v1.7.0 escaping: hostile workspace / codes / messages / tips / dates / numbers from the API are HTML-escaped or coerced', async () => {
  const base = apiDigest('/api/digest?days=14');
  const hostile = {
    ...base,
    health: '<b>ALERT</b>',
    healthReason: '"><img src=x onerror=alert(5)>',
    workspace: EVIL_WS,
    workspaces: [EVIL_WS, `"><iframe src=javascript:alert(3)>`, `a'&"b`],
    anomalies: [{ code: '<svg onload=alert(1)>', severity: '"><x>', message: '"><img src=x onerror=alert(2)>' }],
    recommendations: [{ text: '<script>alert(4)</script>' }, null],
    totals: { ...base.totals, requests: '<b>9</b>', actualCostUsd: '<i>', localSharePct: 'x' },
    daily: [{ ...base.daily[0], date: '"><img src=x onerror=alert(6)>', requests: '<b>', avgLatencyMs: '<svg>', savingsUsd: 'x' }],
  };
  const { dom } = await bootPanel(() => hostile);
  assert.equal(dom.els('v170DigestHealth').textContent, 'HEALTHY', 'unknown health values fall back to an allow-listed badge');
  assert.equal(dom.els('v170DigestHealth').className, 'v170-badge healthy');
  const pills = dom.els('v170DigestPills').innerHTML;
  assert.equal(pills, '<span class="v080-pill warning" data-anomaly="UNKNOWN" title="&quot;&gt;&lt;img src=x onerror=alert(2)&gt;">UNKNOWN</span>');
  const recs = dom.els('v170DigestRecs').innerHTML;
  assert.equal(recs, '<li>&lt;script&gt;alert(4)&lt;/script&gt;</li><li></li>');
  const rows = dom.els('v170DigestRows').innerHTML;
  assert.ok(rows.startsWith('<tr data-date="invalid date"><td>invalid date</td><td class="num">0</td>'), rows);
  assert.ok(rows.includes('<td class="num">n/a</td>'), 'non-numeric latency → n/a');
  const ws = dom.els('v170DigestWorkspace').innerHTML;
  assert.ok(ws.includes('<option value="&lt;img src=x onerror=alert(1)&gt;">&lt;img src=x onerror=alert(1)&gt;</option>'), ws);
  assert.ok(ws.includes('a&#39;&amp;&quot;b'));
  for (const out of [pills, recs, rows, ws]) assert.doesNotMatch(out, /<(img|script|svg|iframe|b|i|x)\b/i, out);
  assert.equal(dom.els('v170KpiRequests').textContent, '0');
  assert.equal(dom.els('v170KpiCost').textContent, '$0.0000');
  assert.match(dom.els('v170DigestMeta').textContent, /^"><img src=x onerror=alert\(5\)> .*workspace <img src=x onerror=alert\(1\)>\.$/, 'meta is set via textContent');
});

test('v1.7.0 robustness: stale out-of-order responses dropped; 401 unlock hint; 400 shows a textContent error', async () => {
  const resolvers = [];
  const dom = fakeDom((url) => new Promise((resolve) => resolvers.push({ url, resolve })));
  vm.runInNewContext(panelScript.body, dom.context);
  dom.els('v170DigestDays').value = '30';
  dom.fire('change', dom.els('v170DigestDays'));
  assert.deepEqual(resolvers.map((r) => r.url), ['/api/digest?days=14', '/api/digest?days=30']);
  resolvers[1].resolve(jsonResponse(apiDigest(resolvers[1].url)));
  await flush();
  resolvers[0].resolve(jsonResponse({ ...apiDigest(resolvers[0].url), totals: { requests: 999 } }));
  await flush();
  assert.equal(dom.els(SECTION).dataset.loaded, '/api/digest?days=30');
  assert.equal(dom.els('v170KpiRequests').textContent, '10', 'late response did not overwrite the newer view');

  const locked = fakeDom(async () => jsonResponse({ error: 'Authentication required' }, 401));
  vm.runInNewContext(panelScript.body, locked.context);
  await flush();
  assert.match(locked.els('v170DigestMeta').textContent, /Unlock the board/);
  assert.equal(locked.els('v170DigestError').classList.contains('hidden'), false, 'error box never shown on 401');

  const broken = fakeDom(async () => jsonResponse({ error: '<b>days must be</b>' }, 400));
  vm.runInNewContext(panelScript.body, broken.context);
  await flush();
  assert.equal(broken.els('v170DigestError').textContent, 'Could not load the spend digest: <b>days must be</b>');
  assert.equal(broken.els('v170DigestError').classList.contains('hidden'), false, 'error box shown');
  assert.equal(broken.els('v170DigestMeta').textContent, 'Spend digest unavailable.');

  const garbage = fakeDom(async () => ({ ok: true, status: 200, text: async () => 'not json' }));
  vm.runInNewContext(panelScript.body, garbage.context);
  await flush();
  assert.equal(garbage.els('v170DigestRows').innerHTML, '<tr><td colspan="10">No days in this window.</td></tr>');
  assert.equal(garbage.els('v170DigestHealth').textContent, 'HEALTHY');
});

/* ========================================================================= */
/* 10. Served page                                                            */
/* ========================================================================= */

test('v1.7.0 server: served dashboard carries the card; the panel script gets the per-request nonce; strict CSP', async () => {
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
      assert.match(body, new RegExp(`<script nonce="${nonce.replace(/[+/=]/g, '\\$&')}" id="v170DigestPanelScript">`));
      assert.match(body, /id="v170DigestSection"/);
      assert.deepEqual(body.match(/\son[a-z]+\s*=/gi) || [], []);
      assert.ok(body.match(/<script\b[^>]*>/g).every((t) => t.includes(`nonce="${nonce}"`)), 'every <script> carries the nonce');
    }
    assert.notEqual(nonces[0], nonces[1], 'fresh nonce per request');
  });
});

/* ========================================================================= */
/* 11. Headless Chrome: real interactions, zero console / CSP errors, zero 404s */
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

async function withChromePage(chromePath, url, fn) {
  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v170-chrome-'));
  const proc = spawn(chromePath, [
    '--headless=new', '--disable-gpu', '--no-first-run', '--no-default-browser-check', '--disable-extensions',
    '--remote-debugging-port=0', `--user-data-dir=${userDataDir}`, ...(process.getuid?.() === 0 ? ['--no-sandbox'] : []), 'about:blank',
  ], { stdio: 'ignore' });
  let ws;
  try {
    const portFile = path.join(userDataDir, 'DevToolsActivePort');
    const port = await waitFor(() => {
      try { return fs.readFileSync(portFile, 'utf8').split('\n')[0].trim() || null; } catch { return null; }
    }, 20_000, 'DevToolsActivePort');
    const page = (await (await fetch(`http://127.0.0.1:${port}/json/list`)).json()).find((t) => t.type === 'page');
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
    proc.kill('SIGKILL');
    await new Promise((r) => setTimeout(r, 200));
    fs.rmSync(userDataDir, { recursive: true, force: true });
  }
}

test('v1.7.0 headless Chrome: days / workspace controls and refresh — zero console errors, CSP violations, 404s and XSS', { timeout: 90_000 }, async (t) => {
  const chromePath = findChrome();
  if (!chromePath) {
    // Never silently skip: the static, vm-sandbox and HTTP checks above still cover the card, and this records why.
    t.diagnostic('Chrome not found (set CHROME_PATH); browser verification not run on this machine');
    return;
  }
  t.diagnostic(`using ${chromePath}`);
  await withServer({}, async (srv) => {
    await withChromePage(chromePath, `${srv.url}/`, async ({ evaluate, until, errors, responses }) => {
      const snapshot = `({
        loaded: document.getElementById('v170DigestSection').dataset.loaded,
        health: document.getElementById('v170DigestHealth').textContent,
        badge: document.getElementById('v170DigestHealth').className,
        pills: [...document.querySelectorAll('#v170DigestPills .v080-pill')].map((p) => p.textContent),
        requests: document.getElementById('v170KpiRequests').textContent,
        cost: document.getElementById('v170KpiCost').textContent,
        recs: document.querySelectorAll('#v170DigestRecs li').length,
        days: [...document.querySelectorAll('#v170DigestRows tr')].map((r) => r.dataset.date),
        latest: document.querySelector('#v170DigestRows tr.v170-latest')?.dataset.date ?? null,
        workspaces: [...document.getElementById('v170DigestWorkspace').options].map((o) => o.value),
        injected: document.querySelectorAll('#v170DigestSection img, #v170DigestSection script, #v170DigestSection iframe, #v170DigestSection svg').length,
        errorHidden: document.getElementById('v170DigestError').classList.contains('hidden'),
      })`;
      const waitLoaded = async (expectLoaded, label) => {
        await until(`document.getElementById('v170DigestSection').dataset.loaded === ${JSON.stringify(expectLoaded)}`, label);
        return evaluate(snapshot);
      };
      const setControl = async (id, value, expectLoaded) => {
        await evaluate(`(() => { const s = document.getElementById(${JSON.stringify(id)}); s.value = ${JSON.stringify(value)}; s.dispatchEvent(new Event('change', { bubbles: true })); })()`);
        return waitLoaded(expectLoaded, `${id}=${value}`);
      };

      const first = await waitLoaded('/api/digest?days=14', 'initial digest load');
      assert.equal(first.health, 'ALERT');
      assert.equal(first.badge, 'v170-badge alert');
      assert.deepEqual(first.pills, ['SPEND_SPIKE', 'ERROR_RATE_SPIKE', 'LATENCY_SPIKE']);
      assert.equal(first.requests, '19');
      assert.equal(first.cost, '$0.4200');
      assert.equal(first.recs, 3);
      assert.equal(first.days.length, 14);
      assert.equal(first.days[0], '2026-12-20', 'newest first');
      assert.equal(first.latest, '2026-12-20');
      assert.deepEqual(first.workspaces, ['all', EVIL_WS, 'alpha', 'beta'], 'hostile name is an <option> value, not markup');
      assert.equal(first.injected, 0);
      assert.equal(first.errorHidden, true);

      const alpha = await setControl('v170DigestWorkspace', 'alpha', '/api/digest?days=14&workspace=alpha');
      assert.equal(alpha.health, 'HEALTHY');
      assert.equal(alpha.badge, 'v170-badge healthy');
      assert.deepEqual(alpha.pills, ['No anomalies']);
      assert.equal(alpha.latest, '2026-12-19');

      const month = await setControl('v170DigestDays', '30', '/api/digest?days=30&workspace=alpha');
      assert.equal(month.days.length, 30);

      const evil = await setControl('v170DigestWorkspace', EVIL_WS, `/api/digest?days=30&${new URLSearchParams({ workspace: EVIL_WS })}`);
      assert.equal(evil.requests, '1');
      assert.equal(evil.injected, 0);

      const beta = await setControl('v170DigestWorkspace', 'beta', '/api/digest?days=30&workspace=beta');
      assert.equal(beta.health, 'ALERT');
      assert.equal(beta.requests, '8', 'the 40-day-old call is outside the 30-day window');

      const quarter = await setControl('v170DigestDays', '90', '/api/digest?days=90&workspace=beta');
      assert.equal(quarter.requests, '9', 'the 40-day-old call is inside the 90-day window');
      assert.equal(quarter.days.length, 90);

      const before = responses.filter((r) => r.url.includes('/api/digest?days=90')).length;
      await evaluate(`document.getElementById('v170DigestRefreshBtn').click()`);
      await waitFor(() => responses.filter((r) => r.url.includes('/api/digest?days=90')).length > before, 10_000, 'refresh request');

      await new Promise((r) => setTimeout(r, 500));
      assert.ok(responses.some((r) => r.url.includes('/api/digest') && r.status === 200));
      assert.ok(!responses.some((r) => r.status === 404), `zero 404 responses: ${JSON.stringify(responses.filter((r) => r.status >= 400))}`);
      assert.deepEqual(await evaluate('window.__cspViolations'), [], 'zero securitypolicyviolation events');
      assert.equal(await evaluate('window.__xss'), 0, 'hostile names never executed');
      assert.deepEqual(errors, [], 'zero console errors / exceptions / network errors');
      assert.equal(await evaluate(`[...document.scripts].every((s) => s.nonce && s.nonce.length > 0)`), true);
      assert.equal(await evaluate(`[...document.querySelectorAll('*')].filter((el) => [...el.attributes].some((a) => /^on/i.test(a.name))).length`), 0, 'zero inline handlers in the live DOM');
    });
  });
});

/* ========================================================================= */
/* 12. Release                                                                */
/* ========================================================================= */

test('v1.7.0 release: version 1.7.0 everywhere, zero runtime dependencies, README + CHANGELOG updated', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  const [major, minor] = pkg.version.split('.').map(Number);
  assert.ok(major > 1 || (major === 1 && minor >= 7), `version ${pkg.version} is at least 1.7.0`);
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
  assert.match(readme, /## What's new in v1\.7\.0/);
  assert.match(readme, /agentrelay digest/);
  assert.match(readme, /GET \/api\/digest/);
  const changelog = fs.readFileSync(path.join(ROOT, 'CHANGELOG.md'), 'utf8');
  assert.match(changelog, /## \[1\.7\.0\]/);
  assert.ok(changelog.indexOf('[1.7.0]') < changelog.indexOf('[1.6.0]'));
});

/* ========================================================================= */
/* v2.8.0 — Multi-Workspace Executive Digest & Quota-Pacing Rollup Tests     */
/* ========================================================================= */

const V280_NOW = Date.parse('2026-12-29T18:00:00.000Z');
const V280_SECTION = 'v280DigestSection';
const V280_SCRIPT_ID = 'v280DigestPanelScript';
const V280_SECRET = 'sk-or-v1-a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0';
const V280_EVIL = '<img src=x onerror="window.__xss=(window.__xss||0)+1">';
const v280PanelScript = scriptBlocks.find((s) => new RegExp(`id="${V280_SCRIPT_ID}"`).test(s.attrs));

function withV280TempDb(fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v280-'));
  const dbPath = path.join(dir, 'relay.db');
  try {
    return fn(dir, dbPath);
  } finally {
    try {
      if (fs.existsSync(dbPath)) fs.chmodSync(dbPath, 0o600);
    } catch {
      /* ignore */
    }
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

function runV280Cli(args = [], extraEnv = {}) {
  return spawnSync(process.execPath, [CLI_PATH, 'digest', ...args], {
    encoding: 'utf8',
    timeout: 25_000,
    env: { ...process.env, AGENTRELAY_PASSWORD: '', ...extraEnv },
  });
}

test('v2.8.0 digest: exported vocabulary, bounds, and SHA-256 CSP hash match', () => {
  assert.equal(EXEC_DIGEST_FORMAT, 'agentrelay-executive-digest');
  assert.equal(EXEC_DIGEST_SCHEMA_VERSION, 1);
  assert.deepEqual(EXEC_DIGEST_PERIODS, ['daily', 'weekly', 'monthly']);
  assert.equal(EXEC_DIGEST_DEFAULT_PERIOD, 'weekly');
  assert.deepEqual(EXEC_DIGEST_PERIOD_DAYS, { daily: 1, weekly: 7, monthly: 30 });
  assert.deepEqual(EXEC_DIGEST_PROFILES, ['ledger', 'balanced', 'bulk-heavy', 'deep-review']);
  assert.equal(EXEC_DIGEST_DEFAULT_PROFILE, 'ledger');
  assert.deepEqual(EXEC_DIGEST_STATUSES, ['HEALTHY', 'ATTENTION', 'ACTION_REQUIRED']);
  assert.deepEqual(EXEC_DIGEST_TRENDS, ['IMPROVING', 'STEADY', 'DRIFTING']);
  assert.deepEqual(EXEC_DIGEST_QUERY_PARAMS, ['period', 'profile', 'workspace', 'monthlyBudgetUsd']);
  assert.equal(EXEC_DIGEST_MAX_WORKSPACES, 50);
  assert.equal(EXEC_DIGEST_MAX_ACTIONS, 5);
  assert.equal(EXEC_DIGEST_MAX_ROWS, 250_000);
  assert.equal(EXEC_DIGEST_MIN_BUDGET_USD, 0.01);
  assert.equal(EXEC_DIGEST_MAX_BUDGET_USD, 1_000_000);
  assert.equal(EXEC_DIGEST_MAX_WORKSPACE_LENGTH, 128);

  const hash = `sha256-${crypto.createHash('sha256').update(EXEC_DIGEST_HTML_CSS, 'utf8').digest('base64')}`;
  assert.equal(EXEC_DIGEST_HTML_STYLE_HASH, hash);
  assert.ok(EXEC_DIGEST_HTML_CSP.includes(`style-src '${hash}'`));
  assert.ok(EXEC_DIGEST_HTML_CSP.includes("script-src 'none'"));
  assert.ok(EXEC_DIGEST_HTML_CSP.includes("default-src 'none'"));
});

test('v2.8.0 digest: normalizeExecDigestOptions & parseExecDigestQuery strict 4-param allowlist (400 zero reflection)', () => {
  assert.deepEqual(normalizeExecDigestOptions(), {
    period: 'weekly',
    periodDays: 7,
    profile: 'ledger',
    workspace: null,
    monthlyBudgetUsd: null,
  });

  assert.deepEqual(
    parseExecDigestQuery(new URLSearchParams('period=monthly&profile=balanced&workspace=hq&monthlyBudgetUsd=42.5')),
    {
      period: 'monthly',
      periodDays: 30,
      profile: 'balanced',
      workspace: 'hq',
      monthlyBudgetUsd: 42.5,
    }
  );

  // Unknown, prototype, and v1.7.0 days params rejected without reflection
  for (const qs of ['evilXssKey=1', '__proto__=1', 'constructor=1', 'period=weekly&days=14']) {
    assert.throws(
      () => parseExecDigestQuery(new URLSearchParams(qs)),
      (err) => err.statusCode === 400 && !err.message.includes('evilXssKey') && !err.message.includes('__proto__'),
      qs
    );
  }
  // Duplicates rejected
  assert.throws(() => parseExecDigestQuery(new URLSearchParams('period=daily&period=weekly')), (e) => e.statusCode === 400);
  // Blank non-workspace rejected
  for (const p of ['period', 'profile', 'monthlyBudgetUsd']) {
    assert.throws(() => parseExecDigestQuery(new URLSearchParams(`${p}=`)), (e) => e.statusCode === 400, p);
  }
  // Out-of-bounds & sub-cent monthlyBudgetUsd rejected
  for (const tiny of [0, -5, 0.0000001, 0.00001, 0.0099, 1_000_001]) {
    assert.throws(() => normalizeExecDigestOptions({ monthlyBudgetUsd: tiny }), (e) => e.statusCode === 400, String(tiny));
  }
  assert.equal(normalizeExecDigestOptions({ monthlyBudgetUsd: 0.01 }).monthlyBudgetUsd, 0.01);
  assert.throws(() => normalizeExecDigestOptions({ period: 'quarterly_bad' }), (e) => e.statusCode === 400 && !e.message.includes('quarterly_bad'));
  assert.throws(() => normalizeExecDigestOptions({ profile: 'evil_prof' }), (e) => e.statusCode === 400 && !e.message.includes('evil_prof'));
  assert.throws(() => normalizeExecDigestOptions({ workspace: 'x'.repeat(129) }), (e) => e.statusCode === 400);
  assert.throws(() => normalizeExecDigestOptions({ workspace: 'bad\u0007ws' }), (e) => e.statusCode === 400);
});

test('v2.8.0 synthetic profiles: balanced -> HEALTHY, bulk-heavy -> ATTENTION, deep-review -> ACTION_REQUIRED across daily/weekly/monthly', () => {
  for (const period of ['daily', 'weekly', 'monthly']) {
    const balA = computeExecutiveDigest({ profile: 'balanced', period, nowMs: V280_NOW, appVersion: APP_VERSION });
    const balB = computeExecutiveDigest({ profile: 'balanced', period, nowMs: V280_NOW, appVersion: APP_VERSION });
    assert.deepEqual(balA, balB, `balanced ${period} is deterministic`);
    assert.equal(balA.executiveStatus, 'HEALTHY', `balanced ${period} -> HEALTHY`);
    assert.equal(balA.healthSynthesis.forecast.status, 'ON_TRACK');
    assert.equal(balA.healthSynthesis.advisor.grade, 'OPTIMAL');
    assert.equal(balA.healthSynthesis.anomalies.status, 'CLOSED');
    assert.ok(balA.scorecard.current.savingsUsd > 0);

    const bulk = computeExecutiveDigest({ profile: 'bulk-heavy', period, nowMs: V280_NOW, appVersion: APP_VERSION });
    assert.equal(bulk.executiveStatus, 'ATTENTION', `bulk-heavy ${period} -> ATTENTION`);
    assert.equal(bulk.healthSynthesis.advisor.grade, 'TUNABLE');

    const deep = computeExecutiveDigest({ profile: 'deep-review', period, nowMs: V280_NOW, appVersion: APP_VERSION });
    assert.equal(deep.executiveStatus, 'ACTION_REQUIRED', `deep-review ${period} -> ACTION_REQUIRED`);
    assert.equal(deep.healthSynthesis.forecast.status, 'OVER_BUDGET');
    assert.equal(deep.healthSynthesis.anomalies.status, 'OPEN');
    assert.ok(deep.actionItems.length >= 1 && deep.actionItems.length <= EXEC_DIGEST_MAX_ACTIONS);
  }
  assert.equal(generateSyntheticExecDigestRows('unknown', { period: 'weekly', nowMs: V280_NOW }).length, 0);
});

test('v2.8.0 scorecard: exact Period-over-Period deltas across all 6 metrics & null deltaPct when prior is 0', () => {
  const rows = [
    // Prior 7d (8 days ago): 2 cloud requests, $2.00 spend, $2.00 baseline, 1000 tokens each, 1000ms latency -> 0% offload
    { workspace: 'hq', tier: 'cloud', inputTokens: 800, outputTokens: 200, actualCostUsd: 1.0, estimatedCloudCostUsd: 1.0, latencyMs: 1000, createdAt: V280_NOW - 8 * DAY },
    { workspace: 'hq', tier: 'cloud', inputTokens: 800, outputTokens: 200, actualCostUsd: 1.0, estimatedCloudCostUsd: 1.0, latencyMs: 1000, createdAt: V280_NOW - 9 * DAY },
    // Current 7d (1 day ago): 3 local ($0, $0.50 baseline, 200ms) + 1 cloud ($0.50, $0.50 baseline, 800ms) -> 75% offload, $0.50 spend, $1.50 savings
    { workspace: 'hq', tier: 'local', inputTokens: 800, outputTokens: 200, actualCostUsd: 0, estimatedCloudCostUsd: 0.5, latencyMs: 200, createdAt: V280_NOW - 1 * DAY },
    { workspace: 'hq', tier: 'local', inputTokens: 800, outputTokens: 200, actualCostUsd: 0, estimatedCloudCostUsd: 0.5, latencyMs: 200, createdAt: V280_NOW - 2 * DAY },
    { workspace: 'hq', tier: 'local', inputTokens: 800, outputTokens: 200, actualCostUsd: 0, estimatedCloudCostUsd: 0.5, latencyMs: 200, createdAt: V280_NOW - 3 * DAY },
    { workspace: 'hq', tier: 'cloud', inputTokens: 800, outputTokens: 200, actualCostUsd: 0.5, estimatedCloudCostUsd: 0.5, latencyMs: 800, createdAt: V280_NOW - 4 * DAY },
  ];

  const r = computeExecutiveDigest({ rows, period: 'weekly', monthlyBudgetUsd: 50, nowMs: V280_NOW });
  assert.equal(r.scorecard.current.spendUsd, 0.5);
  assert.equal(r.scorecard.prior.spendUsd, 2.0);
  assert.equal(r.scorecard.deltas.spendUsd.delta, -1.5);
  assert.equal(r.scorecard.deltas.spendUsd.deltaPct, -75);

  assert.equal(r.scorecard.current.savingsUsd, 1.5);
  assert.equal(r.scorecard.prior.savingsUsd, 0);
  assert.equal(r.scorecard.deltas.savingsUsd.deltaPct, null, 'prior=0 yields null deltaPct, never Infinity');

  assert.equal(r.scorecard.current.offloadRatePct, 75);
  assert.equal(r.scorecard.prior.offloadRatePct, 0);
  assert.equal(r.scorecard.deltas.offloadRatePct.deltaPp, 75);

  assert.equal(r.scorecard.deltas.requests.current, 4);
  assert.equal(r.scorecard.deltas.requests.prior, 2);
  assert.equal(r.scorecard.deltas.requests.deltaPct, 100);

  assert.equal(r.scorecard.deltas.tokenVolume.current, 4000);
  assert.equal(r.scorecard.deltas.tokenVolume.prior, 2000);
  assert.equal(r.scorecard.deltas.tokenVolume.deltaPct, 100);

  assert.equal(r.scorecard.current.avgLatencyMs, 350);
  assert.equal(r.scorecard.prior.avgLatencyMs, 1000);
  assert.equal(r.scorecard.deltas.avgLatencyMs.delta, -650);
  assert.equal(r.scorecard.deltas.avgLatencyMs.deltaPct, -65);

  assert.equal(r.workspaces[0].trend, 'IMPROVING');
  assert.equal(r.workspaces[0].dominantTier, 'local');
});

test('v2.8.0 leaderboard: caps workspaces at 50 with workspacesTruncated: true and exact totalWorkspaces', () => {
  const rows = [];
  for (let i = 0; i < 65; i++) {
    rows.push({
      workspace: `ws-${String(i).padStart(3, '0')}`,
      tier: i % 3 === 0 ? 'cloud' : 'local',
      inputTokens: 800,
      outputTokens: 200,
      actualCostUsd: i % 3 === 0 ? (i + 1) * 0.01 : 0,
      estimatedCloudCostUsd: 0.05 + i * 0.01,
      latencyMs: 300,
      createdAt: V280_NOW - DAY,
    });
  }
  const r = computeExecutiveDigest({ rows, period: 'weekly', monthlyBudgetUsd: 500, nowMs: V280_NOW });
  assert.equal(r.workspaces.length, EXEC_DIGEST_MAX_WORKSPACES);
  assert.equal(r.totalWorkspaces, 65);
  assert.equal(r.workspacesTruncated, true);
  // Sorted descending by spendUsd
  for (let i = 1; i < r.workspaces.length; i++) {
    assert.ok(r.workspaces[i - 1].spendUsd >= r.workspaces[i].spendUsd);
  }
});

test('v2.8.0 workspace filter: isolates single workspace across synthetic & ledger rows', () => {
  const billingOnly = computeExecutiveDigest({ profile: 'deep-review', period: 'weekly', workspace: 'billing', nowMs: V280_NOW });
  assert.equal(billingOnly.workspace, 'billing');
  assert.equal(billingOnly.workspaces.length, 1);
  assert.equal(billingOnly.workspaces[0].workspace, 'billing');
  assert.equal(billingOnly.executiveStatus, 'ACTION_REQUIRED');

  const hqBal = computeExecutiveDigest({ profile: 'balanced', period: 'weekly', workspace: 'hq', nowMs: V280_NOW });
  assert.equal(hqBal.workspace, 'hq');
  assert.equal(hqBal.workspaces.length, 1);
  assert.equal(hqBal.executiveStatus, 'HEALTHY');
});

test('v2.8.0 security #1: ANSI-split secrets scrubbed BEFORE truncation across Text, JSON, Markdown, Webhook JSON, and HTML', () => {
  const splitSecret = `sk-or-v1-\u001b[31mabc123def456\u001b[0mghi789jkl012\u001b]52;c;Zm9v\u0007mno345pqr678`;
  const dirtyWs = `${splitSecret}_${'x'.repeat(140)}`;
  const rows = [
    { workspace: dirtyWs, tier: 'cloud', inputTokens: 1000, outputTokens: 200, actualCostUsd: 0.4, estimatedCloudCostUsd: 0.4, latencyMs: 500, createdAt: V280_NOW - HOUR },
  ];
  const r = computeExecutiveDigest({ rows, period: 'weekly', nowMs: V280_NOW, appVersion: APP_VERSION });

  const outputs = [
    formatDigestJson(r),
    formatDigestText(r),
    formatDigestMarkdown(r),
    formatExecDigestMarkdown(r),
    formatDigestWebhookPayload(r),
    formatDigestHtml(r),
  ];
  for (const out of outputs) {
    assert.ok(!out.includes('abc123def456'), 'ANSI-split secret body must not leak');
    assert.ok(!out.includes('ghi789jkl012'), 'ANSI-split secret tail must not leak');
    assert.ok(!out.includes('\u001b['), 'ANSI CSI stripped');
    assert.ok(!out.includes('\u001b]'), 'ANSI OSC stripped');
  }
});

test('v2.8.0 security #2: null/non-object rows, Infinity/NaN bounds, pipe-stripped Markdown, bounded nowMs & malformed direct renderer calls', () => {
  const r = computeExecutiveDigest({
    rows: [
      null,
      undefined,
      'bad',
      { createdAt: 'not-a-date', tier: 'cloud', actualCostUsd: 5 },
      { createdAt: V280_NOW - HOUR, tier: '__proto__', actualCostUsd: 5 },
      { createdAt: V280_NOW - HOUR, tier: 'cloud', workspace: 'ws|pipe|col', inputTokens: Infinity, outputTokens: NaN, actualCostUsd: 1e18, latencyMs: 9e9 },
    ],
    period: 'weekly',
    monthlyBudgetUsd: 50,
    nowMs: V280_NOW,
  });
  assert.equal(r.scorecard.current.requests, 1);
  assert.ok(Number.isFinite(r.scorecard.current.spendUsd) && r.scorecard.current.spendUsd <= 1e9);

  // Out-of-range nowMs never throws RangeError
  assert.doesNotThrow(() => computeExecutiveDigest({ profile: 'balanced', period: 'monthly', nowMs: 1e20 }));
  assert.doesNotThrow(() => computeExecutiveDigest({ profile: 'balanced', period: 'monthly', nowMs: -1e20 }));

  // Markdown pipe injection check
  const mdOut = formatExecDigestMarkdown({
    ...r,
    executiveStatus: 'HEALTHY|INJECT',
    workspaces: [null, { workspace: 'a|b|c', spendUsd: 1, savingsUsd: 2, offloadRatePct: 50, dominantTier: 'cloud|x', trend: 'DRIFTING|y' }],
  });
  const wsRow = mdOut.split('\n').find((l) => l.startsWith('| `abc`'));
  assert.ok(wsRow, 'pipe chars stripped inside safeCode');
  assert.equal((wsRow.match(/(?<!\\)\|/g) || []).length, 7, 'exact 6 columns (7 unescaped pipes)');

  // Malformed direct HTML call
  const htmlOut = formatDigestHtml({
    period: 'weekly',
    profile: 'ledger',
    workspace: `https://evil.example/?k=${V280_SECRET} ${V280_EVIL}`,
    executiveStatus: 'BOGUS_STATUS',
    monthlyBudgetUsd: Infinity,
    scorecard: { current: { spendUsd: Infinity, savingsUsd: NaN }, deltas: {} },
    healthSynthesis: { forecast: { status: 'ON_TRACK' }, advisor: { grade: 'OPTIMAL' }, anomalies: { status: 'CLOSED' } },
    workspaces: [null, { workspace: `https://phish.example/a ${V280_EVIL}`, spendUsd: Infinity, savingsUsd: NaN, offloadRatePct: Infinity, dominantTier: 'cloud', trend: 'BOGUS' }],
    actionItems: [null, { priority: 'BOGUS', source: 'digest', title: V280_EVIL, detail: `See https://leak.example/${V280_SECRET}`, impact: 'high' }],
  });
  assert.ok(htmlOut.includes('class="badge b-healthy">HEALTHY</span>'), 'unknown status falls back to HEALTHY');
  assert.ok(htmlOut.includes('class="badge b-steady">STEADY</span>'), 'unknown trend falls back to STEADY');
  assert.ok(htmlOut.includes('class="badge b-low">LOW</span>'), 'unknown priority falls back to LOW');
  assert.ok(!htmlOut.includes('https://'), 'all URLs defanged');
  assert.ok(htmlOut.includes('https[:]//'));
  assert.ok(!htmlOut.includes(V280_SECRET));
  assert.ok(!htmlOut.includes('<img src=x'));
  assert.ok(!htmlOut.includes('NaN'));
  assert.ok(!htmlOut.includes('Infinity'));

  // Non-object guards on all formatters
  for (const bad of [null, undefined, 'str', 42, true]) {
    assert.match(formatDigestText(bad), /AgentRelay Executive Multi-Workspace Digest/);
    assert.match(formatExecDigestMarkdown(bad), /# AgentRelay Executive Multi-Workspace Digest/);
    assert.match(formatDigestHtml(bad), /id="digestWorkspaceChart"/);
    const wh = JSON.parse(formatDigestWebhookPayload(bad));
    assert.equal(wh.readOnlyPreview, true);
    assert.equal(wh.networkSent, false);
  }
  assert.equal(escDigestHtml(`https://a.test/${V280_SECRET} <b>x</b>`), 'https[:]//a.test/[REDACTED] &lt;b&gt;x&lt;/b&gt;');
});

test('v2.8.0 webhook preview: pure offline read-only Slack/Discord/generic payload with zero outbound requests', () => {
  const report = computeExecutiveDigest({ profile: 'deep-review', period: 'weekly', nowMs: V280_NOW });
  const payload = buildDigestWebhookPayload(report);
  assert.equal(payload.format, 'agentrelay-digest-webhook-payload');
  assert.equal(payload.readOnlyPreview, true);
  assert.equal(payload.networkSent, false);
  assert.equal(payload.executiveStatus, 'ACTION_REQUIRED');
  assert.equal(payload.generic.event, 'agentrelay.executive_digest');
  assert.ok(Array.isArray(payload.slack.blocks) && payload.slack.blocks.length >= 3);
  assert.ok(Array.isArray(payload.discord.embeds) && payload.discord.embeds.length === 1);
  assert.equal(payload.discord.embeds[0].color, 0xdc2626);
  const str = formatDigestWebhookPayload(report);
  assert.deepEqual(JSON.parse(str), payload);
});

test('v2.8.0 SQLite loader: handles minimal legacy table, clamps extreme monthlyCapUsd, restores PRAGMA query_only & reads chmod 444 DB', () => {
  assert.throws(() => buildExecutiveDigest(null, { profile: 'ledger' }), /requires an AgentRelay hub/);

  withV280TempDb((dir, dbPath) => {
    const db = new DatabaseSync(dbPath);
    db.exec(`
      CREATE TABLE settings (key TEXT PRIMARY KEY, value_json TEXT);
      CREATE TABLE savings_ledger (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        workspace TEXT,
        tier TEXT,
        input_tokens_est INTEGER,
        output_tokens_est INTEGER,
        actual_cost_usd REAL,
        created_at TEXT
      );
    `);
    db.prepare('INSERT INTO settings (key, value_json) VALUES (?, ?)').run('budget', JSON.stringify({ monthlyCapUsd: 99_999_999 }));
    db.prepare(
      'INSERT INTO savings_ledger (workspace, tier, input_tokens_est, output_tokens_est, actual_cost_usd, created_at) VALUES (?, ?, ?, ?, ?, ?)'
    ).run('legacy-ws', 'local', 1000, 200, 0, new Date(V280_NOW - HOUR).toISOString());

    const rMem = buildExecutiveDigest(db, { profile: 'ledger', period: 'weekly' }, { now: () => V280_NOW });
    assert.equal(rMem.monthlyBudgetUsd, EXEC_DIGEST_MAX_BUDGET_USD);
    assert.equal(rMem.scorecard.current.requests, 1);
    const qRow = db.prepare('PRAGMA query_only;').get();
    assert.equal(Number(qRow.query_only ?? Object.values(qRow)[0]), 0, 'PRAGMA query_only restored');
    db.close();

    // chmod 444 read-only file
    fs.chmodSync(dbPath, 0o444);
    const rRo = buildExecutiveDigest(dbPath, { profile: 'ledger', period: 'weekly' }, { now: () => V280_NOW });
    assert.equal(rRo.scorecard.current.requests, 1);
    assert.equal(rRo.workspaces[0].workspace, 'legacy-ws');
    assert.equal(rRo.executiveStatus, 'HEALTHY');
  });
});

test('v2.8.0 CLI security: rejects blank =-syntax on EVERY valueFlag, conflicts, symlinks (O_NOFOLLOW) & never creates DB', () => {
  withV280TempDb((dir, missingDb) => {
    const valueFlags = ['period', 'profile', 'workspace', 'monthly-budget', 'html', 'out', 'db'];
    for (const f of valueFlags) {
      const args =
        f === 'db'
          ? ['--period', 'weekly', '--db=']
          : f === 'period'
            ? ['--period=', '--db', missingDb]
            : ['--period', 'weekly', `--${f}=`, '--db', missingDb];
      const r = runV280Cli(args);
      assert.equal(r.status, 1, `blank --${f}= must exit 1`);
      assert.match(r.stderr, /must be given a value/);
      assert.equal(fs.existsSync(missingDb), false, `blank --${f}= must never create DB`);
    }

    assert.equal(runV280Cli(['--period', 'weekly', '--days', '14', '--db', missingDb]).status, 1);
    assert.equal(runV280Cli(['--period', 'weekly', '--json', '--webhook-json', '--db', missingDb]).status, 1);
    assert.equal(runV280Cli(['--period', 'weekly', '--strict=yes', '--db', missingDb]).status, 1);
    assert.equal(
      runV280Cli(['--period', 'weekly', '--profile', 'balanced', '--html', path.join(dir, 'a.html'), '--out', path.join(dir, 'a.txt'), '--db', missingDb]).status,
      1
    );
    assert.equal(fs.existsSync(missingDb), false, 'invalid runs never create DB');

    // Synthetic profile never creates DB
    const rSyn = runV280Cli(['--period', 'weekly', '--profile', 'balanced', '--json', '--db', missingDb]);
    assert.equal(rSyn.status, 0, rSyn.stderr);
    assert.equal(fs.existsSync(missingDb), false);

    // Symlink target rejected via O_NOFOLLOW
    const targetFile = path.join(dir, 'sentinel.txt');
    const symLink = path.join(dir, 'link.html');
    fs.writeFileSync(targetFile, 'SENTINEL', 'utf8');
    fs.symlinkSync(targetFile, symLink);
    const rSym = runV280Cli(['--period', 'weekly', '--profile', 'balanced', '--html', symLink, '--db', missingDb]);
    assert.equal(rSym.status, 1, 'O_NOFOLLOW rejects symlink output');
    assert.equal(fs.readFileSync(targetFile, 'utf8'), 'SENTINEL');
  });
});

test('v2.8.0 CLI: --text/--json/--markdown/--webhook-json/--html/--out/--strict (exit 0 & 2) & chmod 444 read-only DB', () => {
  withV280TempDb((dir, dbPath) => {
    const seed = createHub({ dbPath });
    seed.logSavings({ workspace: 'prod', tier: 'local', inputTokens: 800, outputTokens: 150, actualCostUsd: 0 });
    seed.close();
    fs.chmodSync(dbPath, 0o444);

    // Read-only DB executive digest succeeds
    const rRo = runV280Cli(['--db', dbPath, '--period', 'weekly', '--profile', 'ledger', '--json']);
    assert.equal(rRo.status, 0, rRo.stderr);
    const parsedRo = JSON.parse(rRo.stdout);
    assert.equal(parsedRo.format, EXEC_DIGEST_FORMAT);
    assert.equal(parsedRo.scorecard.current.requests, 1);
    assert.equal(parsedRo.executiveStatus, 'HEALTHY');

    // --strict exit codes: HEALTHY -> 0, ATTENTION -> 0, ACTION_REQUIRED -> 2
    assert.equal(runV280Cli(['--db', dbPath, '--period', 'weekly', '--profile', 'balanced', '--strict']).status, 0);
    assert.equal(runV280Cli(['--db', dbPath, '--period', 'weekly', '--profile', 'bulk-heavy', '--strict']).status, 0);
    assert.equal(runV280Cli(['--db', dbPath, '--period', 'weekly', '--profile', 'deep-review', '--strict']).status, 2);

    // --webhook-json
    const rWh = runV280Cli(['--db', dbPath, '--period', 'monthly', '--profile', 'deep-review', '--webhook-json']);
    assert.equal(rWh.status, 0, rWh.stderr);
    const wh = JSON.parse(rWh.stdout);
    assert.equal(wh.readOnlyPreview, true);
    assert.equal(wh.networkSent, false);
    assert.equal(wh.executiveStatus, 'ACTION_REQUIRED');

    // --html (0o600) + paired with --json
    const htmlOut = path.join(dir, 'digest.html');
    const rHtml = runV280Cli(['--db', dbPath, '--period', 'weekly', '--profile', 'deep-review', '--html', htmlOut, '--json']);
    assert.equal(rHtml.status, 0, rHtml.stderr);
    if (process.platform !== 'win32') assert.equal(fs.statSync(htmlOut).mode & 0o777, 0o600);
    const htmlDoc = fs.readFileSync(htmlOut, 'utf8');
    assert.ok(htmlDoc.includes('id="digestWorkspaceChart"'));
    assert.ok(htmlDoc.includes(EXEC_DIGEST_HTML_CSP));
    assert.equal(JSON.parse(rHtml.stdout).executiveStatus, 'ACTION_REQUIRED');

    // --markdown --out (0o600) and --text --out (0o600)
    const mdOut = path.join(dir, 'digest.md');
    assert.equal(runV280Cli(['--db', dbPath, '--period', 'weekly', '--profile', 'balanced', '--markdown', '--out', mdOut]).status, 0);
    if (process.platform !== 'win32') assert.equal(fs.statSync(mdOut).mode & 0o777, 0o600);
    assert.match(fs.readFileSync(mdOut, 'utf8'), /# AgentRelay Executive Multi-Workspace Digest/);

    const txtOut = path.join(dir, 'digest.txt');
    assert.equal(runV280Cli(['--db', dbPath, '--period', 'daily', '--profile', 'balanced', '--text', '--out', txtOut]).status, 0);
    if (process.platform !== 'win32') assert.equal(fs.statSync(txtOut).mode & 0o777, 0o600);
    assert.match(fs.readFileSync(txtOut, 'utf8'), /AgentRelay Executive Multi-Workspace Digest \[HEALTHY\]/);
  });
});

test('v2.8.0 REST: GET /api/digest executive mode auth, Host guard, security headers, 4-param allowlist & static 500', async () => {
  await withServer({ password: 'pw-v280' }, async (srv, hub) => {
    // 1. Unauthenticated -> 401
    assert.equal((await fetch(`${srv.url}/api/digest?period=weekly&profile=balanced`)).status, 401);
    // 2. Evil Host header -> 403
    assert.equal((await rawRequest(srv, { path: '/api/digest?period=weekly&profile=balanced', host: 'evil.example' })).status, 403);

    // 3. Authenticated with all 4 allowlisted params -> 200 + security headers
    const authHeaders = { Authorization: 'Bearer pw-v280' };
    const ok = await fetch(
      `${srv.url}/api/digest?period=weekly&profile=deep-review&workspace=billing&monthlyBudgetUsd=25`,
      { headers: authHeaders }
    );
    assert.equal(ok.status, 200);
    assert.equal(ok.headers.get('x-content-type-options'), 'nosniff');
    assert.match(ok.headers.get('cache-control') || '', /no-store/);
    assert.equal(ok.headers.get('x-frame-options'), 'DENY');
    assert.equal(ok.headers.get('referrer-policy'), 'no-referrer');
    assert.equal(ok.headers.get('content-security-policy'), "default-src 'none'; frame-ancestors 'none'");
    const data = await ok.json();
    assert.equal(data.format, EXEC_DIGEST_FORMAT);
    assert.equal(data.appVersion, APP_VERSION);
    assert.equal(data.period, 'weekly');
    assert.equal(data.profile, 'deep-review');
    assert.equal(data.workspace, 'billing');
    assert.equal(data.monthlyBudgetUsd, 25);
    assert.equal(data.executiveStatus, 'ACTION_REQUIRED');

    // 4. Bad params -> 400 zero reflection
    for (const qs of [
      'period=bad_period_xyz',
      'period=&profile=balanced',
      'period=weekly&unknownParamInject=1',
      'period=weekly&__proto__=1',
      'period=weekly&days=14',
      'period=weekly&monthlyBudgetUsd=0.00001',
    ]) {
      const res = await fetch(`${srv.url}/api/digest?${qs}`, { headers: authHeaders });
      assert.equal(res.status, 400, `expected 400 for ?${qs}`);
      const txt = await res.text();
      assert.ok(!txt.includes('bad_period_xyz'));
      assert.ok(!txt.includes('unknownParamInject'));
      assert.ok(!txt.includes('__proto__'));
    }

    // 5. Internal failure -> static 500 without leaking internal path/message
    const orig = hub.getLedgerCompareRows;
    hub.getLedgerCompareRows = () => {
      throw new Error('SECRET_INTERNAL_DB_PATH_/var/private/relay.db');
    };
    try {
      const failRes = await fetch(`${srv.url}/api/digest?period=weekly&profile=ledger`, { headers: authHeaders });
      assert.equal(failRes.status, 500);
      assert.deepEqual(await failRes.json(), { error: 'internal digest error' });
    } finally {
      hub.getLedgerCompareRows = orig;
    }
  });
});

test('v2.8.0 HTML & CSP: #v280DigestSection has zero <form>, zero style=, zero on*=, zero innerHTML, still 13 forms, nonce-free on disk', async () => {
  assert.ok(v280PanelScript, `#${V280_SCRIPT_ID} script exists`);
  const snippet = sectionHtml(V280_SECTION);
  assert.doesNotMatch(snippet, /<form\b/i);
  assert.doesNotMatch(snippet, /\sstyle\s*=/i);
  assert.doesNotMatch(snippet, /\son[a-z]+\s*=/i);
  assert.doesNotMatch(v280PanelScript.body, /innerHTML|outerHTML|insertAdjacentHTML|document\.write/i);
  assert.doesNotMatch(v280PanelScript.attrs, /\bnonce\s*=/i);
  assert.equal((html.match(/<form\s[^>]*>/gi) || []).length, 13, 'still 13 <form> tags total (12 delegated + cold-start)');

  await withServer({}, async (srv) => {
    const res = await fetch(`${srv.url}/`);
    assert.equal(res.status, 200);
    const csp = res.headers.get('content-security-policy') || '';
    const nonce = (csp.match(/'nonce-([A-Za-z0-9+/]+={0,2})'/) || [])[1];
    assert.ok(nonce);
    const body = await res.text();
    assert.ok(body.includes(`<script nonce="${nonce}" id="${V280_SCRIPT_ID}">`));
  });
});

function createV280MockDom() {
  const byId = new Map();
  const listeners = { click: [], change: [] };
  class MockClassList {
    constructor(el) {
      this.el = el;
      this.set = new Set();
    }
    add(...cls) {
      for (const c of cls) this.set.add(c);
      this.el._className = [...this.set].join(' ');
    }
    toggle(c, force) {
      if (force === undefined) {
        if (this.set.has(c)) this.set.delete(c);
        else this.set.add(c);
      } else if (force) this.set.add(c);
      else this.set.delete(c);
      this.el._className = [...this.set].join(' ');
    }
    contains(c) {
      return this.set.has(c);
    }
  }
  class MockElement {
    constructor(tag, id = '') {
      this.tagName = tag.toUpperCase();
      this.id = id;
      this.textContent = '';
      this.children = [];
      this.attrs = new Map();
      this.dataset = {};
      this.value = '';
      this._className = '';
      this.classList = new MockClassList(this);
    }
    get className() {
      return this._className;
    }
    set className(v) {
      this._className = String(v || '');
      this.classList.set = new Set(this._className.split(/\s+/).filter(Boolean));
    }
    setAttribute(k, v) {
      this.attrs.set(k, String(v));
    }
    getAttribute(k) {
      return this.attrs.get(k) ?? null;
    }
    appendChild(child) {
      this.children.push(child);
      return child;
    }
    replaceChildren(...nodes) {
      this.children = [...nodes];
    }
    contains() {
      return true;
    }
    closest() {
      return this;
    }
  }
  const ids = [
    V280_SECTION,
    'v280DigestPeriod',
    'v280DigestProfile',
    'v280DigestRefreshBtn',
    'v280DigestError',
    'v280DigestStatus',
    'v280DigestForecastPill',
    'v280DigestAdvisorPill',
    'v280DigestBreakerPill',
    'v280DigestMeta',
    'v280KpiSpend',
    'v280KpiSpendDelta',
    'v280KpiSavings',
    'v280KpiSavingsDelta',
    'v280KpiOffload',
    'v280KpiOffloadDelta',
    'v280KpiRequests',
    'v280KpiRequestsDelta',
    'v280KpiTokens',
    'v280KpiTokensDelta',
    'v280KpiLatency',
    'v280KpiLatencyDelta',
    'v280DigestWsRows',
    'v280DigestActionRows',
  ];
  for (const id of ids) byId.set(id, new MockElement('div', id));
  byId.get('v280DigestError').classList.add('hidden');
  const document = {
    getElementById: (id) => byId.get(id) || null,
    createElement: (tag) => new MockElement(tag),
    addEventListener: (ev, fn) => {
      if (listeners[ev]) listeners[ev].push(fn);
    },
  };
  return { document, byId, listeners };
}

test('v2.8.0 VM sandbox: #v280DigestPanelScript neutralizes prototype keys, clamps NaN/Infinity/null, drops stale responses, clears error on 401 & coerces controls', async () => {
  const { document, byId, listeners } = createV280MockDom();
  const queue = [];
  const urls = [];
  vm.runInNewContext(v280PanelScript.body, {
    document,
    fetch: (url) => {
      urls.push(url);
      return new Promise((resolve) => queue.push(resolve));
    },
    URLSearchParams,
    Object,
    Array,
    Number,
    String,
    Boolean,
    Math,
    Error,
  });

  const btn = byId.get('v280DigestRefreshBtn');
  btn.dataset.action = 'v280-digest-refresh';
  listeners.click[0]({ target: btn });
  assert.equal(queue.length, 2);

  // Resolve #2 first with hostile payload
  queue[1]({
    ok: true,
    status: 200,
    text: async () =>
      JSON.stringify({
        format: EXEC_DIGEST_FORMAT,
        period: '__proto__',
        profile: 'constructor',
        executiveStatus: '__proto__',
        monthlyBudgetUsd: null,
        scorecard: {
          current: { spendUsd: NaN, savingsUsd: -5, offloadRatePct: Infinity, requests: null, tokenVolume: '', avgLatencyMs: null },
          deltas: { spendUsd: { deltaPct: null }, offloadRatePct: { deltaPp: Infinity } },
        },
        healthSynthesis: {
          forecast: { status: '__proto__' },
          advisor: { grade: 'constructor', healthScore: Infinity },
          anomalies: { status: 'prototype', riskScore: NaN },
        },
        workspaces: [null, { workspace: V280_EVIL, spendUsd: Infinity, savingsUsd: NaN, offloadRatePct: -5, dominantTier: '__proto__', trend: 'constructor' }],
        actionItems: [null, { priority: '__proto__', source: 'constructor', title: V280_EVIL, detail: 'd', impact: 'i' }],
      }),
  });
  await flush();
  assert.equal(byId.get('v280DigestStatus').className, 'v280-status healthy');
  assert.equal(byId.get('v280KpiSpend').textContent, '$0.0000');
  assert.equal(byId.get('v280KpiSpendDelta').textContent, 'PoP n/a');
  assert.equal(byId.get('v280KpiLatency').textContent, 'n/a');
  assert.equal(byId.get('v280DigestWsRows').children[0].getAttribute('data-digest-trend'), 'STEADY');
  assert.equal(byId.get('v280DigestActionRows').children[0].getAttribute('data-digest-action-source'), 'digest');
  assert.match(byId.get('v280DigestMeta').textContent, /budget \$10\.00\/mo/);

  // Resolve stale #1 -> ignored
  queue[0]({
    ok: true,
    status: 200,
    text: async () => JSON.stringify({ format: EXEC_DIGEST_FORMAT, executiveStatus: 'ACTION_REQUIRED' }),
  });
  await flush();
  assert.equal(byId.get('v280DigestStatus').className, 'v280-status healthy');

  // 500 shows error, then 401 clears stale error
  listeners.click[0]({ target: btn });
  queue[2]({ ok: false, status: 500, text: async () => JSON.stringify({ error: 'internal digest error' }) });
  await flush();
  assert.equal(byId.get('v280DigestError').classList.contains('hidden'), false);

  listeners.click[0]({ target: btn });
  queue[3]({ ok: false, status: 401, text: async () => JSON.stringify({ error: 'unauthorized' }) });
  await flush();
  assert.equal(byId.get('v280DigestError').classList.contains('hidden'), true, '401 clears stale error');
  assert.match(byId.get('v280DigestMeta').textContent, /Unlock the board/);

  // Tampered period/profile coerced back to defaults
  const perSel = byId.get('v280DigestPeriod');
  perSel.dataset.changeAction = 'v280-digest-period';
  perSel.value = 'yearly-bad';
  listeners.change[0]({ target: perSel });
  assert.equal(perSel.value, 'weekly');
  assert.equal(urls.at(-1), '/api/digest?period=weekly&profile=ledger');

  const profSel = byId.get('v280DigestProfile');
  profSel.dataset.changeAction = 'v280-digest-profile';
  profSel.value = 'evil-profile';
  listeners.change[0]({ target: profSel });
  assert.equal(profSel.value, 'ledger');
  assert.equal(urls.at(-1), '/api/digest?period=weekly&profile=ledger');
});

test('v2.8.0 headless Chrome: Executive Multi-Workspace Digest card — HEALTHY, ATTENTION, ACTION_REQUIRED, zero CSP/console/404/third-party/XSS', { timeout: 90_000 }, async (t) => {
  const chromePath = findChrome();
  if (!chromePath) {
    t.diagnostic('Chrome not found (set CHROME_PATH); browser verification skipped');
    return;
  }
  t.diagnostic(`using ${chromePath}`);
  await withServer({}, async (srv) => {
    await withChromePage(chromePath, `${srv.url}/`, async ({ evaluate, until, errors, responses }) => {
      const waitLoaded = async (expectedUrl, label) => {
        await until(`document.getElementById('${V280_SECTION}').dataset.loaded === ${JSON.stringify(expectedUrl)}`, label);
        return evaluate(`({
          status: document.getElementById('v280DigestStatus').textContent,
          statusClass: document.getElementById('v280DigestStatus').className,
          spend: document.getElementById('v280KpiSpend').textContent,
          wsRows: document.querySelectorAll('#v280DigestWsRows tr[data-digest-trend]').length,
          actionRows: document.querySelectorAll('#v280DigestActionRows tr[data-digest-action-source]').length,
          errorHidden: document.getElementById('v280DigestError').classList.contains('hidden'),
          noFormsOrStyle: document.querySelectorAll('#${V280_SECTION} form, #${V280_SECTION} [style]').length,
          noInjectedImg: document.querySelectorAll('#${V280_SECTION} img').length,
        })`);
      };

      const initial = await waitLoaded('/api/digest?period=weekly&profile=ledger', 'initial v2.8.0 digest load');
      assert.equal(initial.errorHidden, true);
      assert.equal(initial.noFormsOrStyle, 0);
      assert.equal(initial.noInjectedImg, 0);

      // Balanced -> HEALTHY
      await evaluate(`(() => { const s = document.getElementById('v280DigestProfile'); s.value = 'balanced'; s.dispatchEvent(new Event('change', { bubbles: true })); })()`);
      const bal = await waitLoaded('/api/digest?period=weekly&profile=balanced', 'balanced load');
      assert.equal(bal.status, 'HEALTHY');
      assert.equal(bal.statusClass, 'v280-status healthy');
      assert.ok(bal.wsRows >= 4);

      // Bulk-heavy -> ATTENTION
      await evaluate(`(() => { const s = document.getElementById('v280DigestProfile'); s.value = 'bulk-heavy'; s.dispatchEvent(new Event('change', { bubbles: true })); })()`);
      const bulk = await waitLoaded('/api/digest?period=weekly&profile=bulk-heavy', 'bulk-heavy load');
      assert.equal(bulk.status, 'ATTENTION');
      assert.equal(bulk.statusClass, 'v280-status attention');

      // Deep-review -> ACTION_REQUIRED
      await evaluate(`(() => { const s = document.getElementById('v280DigestProfile'); s.value = 'deep-review'; s.dispatchEvent(new Event('change', { bubbles: true })); })()`);
      const deep = await waitLoaded('/api/digest?period=weekly&profile=deep-review', 'deep-review load');
      assert.equal(deep.status, 'ACTION_REQUIRED');
      assert.equal(deep.statusClass, 'v280-status action_required');
      assert.ok(deep.actionRows >= 2);

      // Switch period to monthly + click Refresh Digest
      await evaluate(`(() => { const s = document.getElementById('v280DigestPeriod'); s.value = 'monthly'; s.dispatchEvent(new Event('change', { bubbles: true })); })()`);
      await waitLoaded('/api/digest?period=monthly&profile=deep-review', 'monthly deep-review load');
      await evaluate(`document.getElementById('v280DigestRefreshBtn').click()`);
      await new Promise((r) => setTimeout(r, 300));

      assert.ok(responses.some((r) => r.url.includes('/api/digest?period=monthly&profile=deep-review') && r.status === 200));
      assert.ok(!responses.some((r) => r.status === 404));
      assert.deepEqual(await evaluate('window.__cspViolations'), [], 'zero CSP violations');
      assert.equal(await evaluate('window.__xss'), 0, 'zero XSS');
      assert.deepEqual(errors, [], 'zero console/network errors');
      assert.equal(await evaluate(`[...document.scripts].every((s) => s.nonce && s.nonce.length > 0)`), true);
    });
  });
});

test('v2.8.0 headless Chrome: standalone file:// airgapped dark-mode SVG HTML report renders #digestWorkspaceChart with zero CSP violations & zero external requests', { timeout: 90_000 }, async (t) => {
  const chromePath = findChrome();
  if (!chromePath) {
    t.diagnostic('Chrome not found (set CHROME_PATH); file:// HTML verification skipped');
    return;
  }
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v280-html-'));
  try {
    const file = path.join(dir, 'executive-digest.html');
    const htmlDoc = buildDigestHtmlReport(
      null,
      { period: 'weekly', profile: 'deep-review', appVersion: APP_VERSION },
      { now: () => V280_NOW }
    );
    fs.writeFileSync(file, htmlDoc, 'utf8');
    const fileUrl = pathToFileURL(file).href;
    await withChromePage(chromePath, fileUrl, async ({ evaluate, errors, responses }) => {
      await new Promise((r) => setTimeout(r, 300));
      const state = await evaluate(`({
        title: document.title,
        scripts: document.scripts.length,
        forms: document.forms.length,
        chartRect: document.getElementById('digestWorkspaceChart').getBoundingClientRect().toJSON(),
        spendBars: document.querySelectorAll('#digestWorkspaceChart .bar-spend').length,
        savingsBars: document.querySelectorAll('#digestWorkspaceChart .bar-savings').length,
        bg: getComputedStyle(document.body).backgroundColor,
        handlersOrStyle: [...document.querySelectorAll('*')].filter((el) => [...el.attributes].some((a) => /^on/i.test(a.name) || a.name === 'style')).length,
        injected: document.querySelectorAll('img, script, iframe, link, object, embed').length,
      })`);
      assert.match(state.title, /^AgentRelay Executive Digest · ACTION_REQUIRED/);
      assert.equal(state.scripts, 0);
      assert.equal(state.forms, 0);
      assert.ok(state.chartRect.width > 200 && state.chartRect.height > 80, '#digestWorkspaceChart rendered');
      assert.ok(state.spendBars >= 4);
      assert.ok(state.savingsBars >= 4);
      assert.equal(state.bg, 'rgb(7, 11, 20)', 'dark-mode hashed <style> applied');
      assert.equal(state.handlersOrStyle, 0);
      assert.equal(state.injected, 0);
      assert.ok(!responses.some((r) => r.status >= 400));
      assert.deepEqual(errors, [], 'zero console/CSP errors');
      assert.deepEqual(await evaluate('window.__cspViolations'), [], 'zero CSP violations');
      assert.equal(await evaluate('window.__xss'), 0);
    });
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('v2.8.0 release: version >= 2.8.0 everywhere, zero runtime & dev dependencies, README + CHANGELOG updated', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  const [maj, min] = String(pkg.version).split('.').map(Number);
  assert.ok(maj > 2 || (maj === 2 && min >= 8), `expected version >= 2.8.0, got ${pkg.version}`);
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
  assert.match(readme, /## What's new in v2\.8\.0/);
  assert.match(readme, /#v280DigestSection/);
  assert.match(readme, /agentrelay digest --period/);

  const changelog = fs.readFileSync(path.join(ROOT, 'CHANGELOG.md'), 'utf8');
  assert.match(changelog, /## \[2\.8\.0\]/);
  assert.ok(changelog.indexOf('[2.8.0]') < changelog.indexOf('[2.7.0]'));
});

test('v2.8.0 edge #1: empty ledger across daily/weekly/monthly stays HEALTHY with DIGEST:NO_DATA and zero NaN/Infinity across all renderers', () => {
  for (const period of ['daily', 'weekly', 'monthly']) {
    const r = computeExecutiveDigest({ rows: [], period, nowMs: V280_NOW, appVersion: APP_VERSION });
    assert.equal(r.executiveStatus, 'HEALTHY');
    assert.equal(r.workspaces.length, 0);
    assert.equal(r.workspacesTruncated, false);
    assert.equal(r.actionItems[0].id, 'DIGEST:NO_DATA');
    for (const out of [
      formatDigestJson(r),
      formatDigestText(r),
      formatDigestMarkdown(r),
      formatDigestWebhookPayload(r),
      formatDigestHtml(r),
    ]) {
      assert.ok(!out.includes('NaN'), `no NaN in ${period}`);
      assert.ok(!out.includes('Infinity'), `no Infinity in ${period}`);
    }
  }
});

test('v2.8.0 edge #2: workspace trend badges classify IMPROVING, STEADY, and DRIFTING accurately', () => {
  const rows = [
    // ws-improve: prior cloud $1.00 (0% offload) -> current local $0 (100% offload) => IMPROVING
    { workspace: 'ws-improve', tier: 'cloud', inputTokens: 1000, outputTokens: 200, actualCostUsd: 1.0, estimatedCloudCostUsd: 1.0, createdAt: V280_NOW - 10 * DAY },
    { workspace: 'ws-improve', tier: 'local', inputTokens: 1000, outputTokens: 200, actualCostUsd: 0, estimatedCloudCostUsd: 1.0, createdAt: V280_NOW - 2 * DAY },
    // ws-steady: identical prior & current => STEADY
    { workspace: 'ws-steady', tier: 'overflow', inputTokens: 1000, outputTokens: 200, actualCostUsd: 0.2, estimatedCloudCostUsd: 0.8, createdAt: V280_NOW - 10 * DAY },
    { workspace: 'ws-steady', tier: 'overflow', inputTokens: 1000, outputTokens: 200, actualCostUsd: 0.2, estimatedCloudCostUsd: 0.8, createdAt: V280_NOW - 2 * DAY },
    // ws-drift: prior local $0 (100% offload) -> current cloud $0.80 (0% offload) => DRIFTING
    { workspace: 'ws-drift', tier: 'local', inputTokens: 1000, outputTokens: 200, actualCostUsd: 0, estimatedCloudCostUsd: 0.8, createdAt: V280_NOW - 10 * DAY },
    { workspace: 'ws-drift', tier: 'cloud', inputTokens: 1000, outputTokens: 200, actualCostUsd: 0.8, estimatedCloudCostUsd: 0.8, createdAt: V280_NOW - 2 * DAY },
  ];
  const r = computeExecutiveDigest({ rows, period: 'weekly', monthlyBudgetUsd: 500, nowMs: V280_NOW });
  const byName = Object.fromEntries(r.workspaces.map((w) => [w.workspace, w]));
  assert.equal(byName['ws-improve'].trend, 'IMPROVING');
  assert.equal(byName['ws-steady'].trend, 'STEADY');
  assert.equal(byName['ws-drift'].trend, 'DRIFTING');
});

test('v2.8.0 edge #3: unified health synthesis escalates cleanly on AT_RISK, OVER_BUDGET, HALF_OPEN, and OPEN signals', () => {
  // Steady moderate overflow burn ($0.40/day -> $2.80 in 7d > $2.00 budget) -> OVER_BUDGET -> ACTION_REQUIRED
  const overRows = [];
  for (let d = 13; d >= 0; d--) {
    overRows.push({
      workspace: 'steady-over',
      tier: 'overflow',
      inputTokens: 3000,
      outputTokens: 300,
      actualCostUsd: 0.4,
      estimatedCloudCostUsd: 0.8,
      latencyMs: 600,
      createdAt: V280_NOW - d * DAY - HOUR,
    });
  }
  const rOver = computeExecutiveDigest({ rows: overRows, period: 'weekly', monthlyBudgetUsd: 2.0, nowMs: V280_NOW });
  assert.equal(rOver.healthSynthesis.forecast.status, 'OVER_BUDGET');
  assert.equal(rOver.executiveStatus, 'ACTION_REQUIRED');
  assert.ok(rOver.actionItems.some((a) => a.source === 'forecast'));

  // Local 10-req burst in 2m -> HALF_OPEN circuit breaker -> ATTENTION (with large budget so forecast is ON_TRACK)
  const burstLocal = Array.from({ length: 10 }, (_, i) => ({
    workspace: 'local-burst',
    tier: 'local',
    inputTokens: 800,
    outputTokens: 160,
    actualCostUsd: 0,
    estimatedCloudCostUsd: 0.05,
    latencyMs: 300,
    createdAt: V280_NOW - 3 * 60_000 + i * 10_000,
  }));
  const rHalf = computeExecutiveDigest({ rows: burstLocal, period: 'weekly', monthlyBudgetUsd: 500, nowMs: V280_NOW });
  assert.equal(rHalf.healthSynthesis.anomalies.status, 'HALF_OPEN');
  assert.equal(rHalf.executiveStatus, 'ATTENTION');
});

test('v2.8.0 edge #4: CLI missing DB with --period weekly --profile ledger returns clean HEALTHY without creating DB', () => {
  withV280TempDb((dir, missingDb) => {
    const r = runV280Cli(['--db', missingDb, '--period', 'weekly', '--profile', 'ledger', '--json']);
    assert.equal(r.status, 0, r.stderr);
    assert.equal(fs.existsSync(missingDb), false);
    const parsed = JSON.parse(r.stdout);
    assert.equal(parsed.executiveStatus, 'HEALTHY');
    assert.equal(parsed.scorecard.current.requests, 0);
  });
});

test('v2.8.0 edge #5: CLI --workspace, --monthly-budget, and standalone --html summary message', () => {
  withV280TempDb((dir, missingDb) => {
    const r = runV280Cli([
      '--db',
      missingDb,
      '--period',
      'monthly',
      '--profile',
      'deep-review',
      '--workspace',
      'billing',
      '--monthly-budget',
      '150',
      '--json',
    ]);
    assert.equal(r.status, 0, r.stderr);
    const parsed = JSON.parse(r.stdout);
    assert.equal(parsed.period, 'monthly');
    assert.equal(parsed.workspace, 'billing');
    assert.equal(parsed.monthlyBudgetUsd, 150);

    const htmlPath = path.join(dir, 'standalone.html');
    const rHtml = runV280Cli(['--db', missingDb, '--period', 'weekly', '--profile', 'balanced', '--html', htmlPath]);
    assert.equal(rHtml.status, 0, rHtml.stderr);
    assert.match(rHtml.stdout, /0 external URLs/);
    assert.equal(fs.existsSync(missingDb), false);
  });
});

test('v2.8.0 edge #6: agentrelay help documents v2.8.0 executive digest flags alongside v1.7.0 daily digest', () => {
  const help = spawnSync(process.execPath, [CLI_PATH, 'help'], { encoding: 'utf8' });
  assert.equal(help.status, 0);
  assert.match(help.stdout, /agentrelay digest --period daily\|weekly\|monthly/);
  assert.match(help.stdout, /--webhook-json/);
  assert.match(help.stdout, /--strict exits 2 on ACTION_REQUIRED/);
});

test('v2.8.0 edge #7: buildExecutiveDigest(hub) reads live Hub ledger read-only and honours hub budget', () => {
  const { hub, clock } = makeHub();
  try {
    seedLedger(hub, clock);
    const before = hub.getLedgerCompareRows({ days: 365 }).rows.length;
    const r = buildExecutiveDigest(hub, { period: 'weekly', profile: 'ledger', appVersion: APP_VERSION });
    assert.equal(r.format, EXEC_DIGEST_FORMAT);
    assert.equal(r.appVersion, APP_VERSION);
    assert.ok(r.scorecard.current.requests >= 1);
    assert.equal(hub.getLedgerCompareRows({ days: 365 }).rows.length, before, '100% read-only');
  } finally {
    hub.close();
  }
});

test('v2.8.0 edge #8: webhook payload colors map HEALTHY->green, ATTENTION->amber, ACTION_REQUIRED->red and scrub secrets/URLs', () => {
  const h = buildDigestWebhookPayload(computeExecutiveDigest({ profile: 'balanced', period: 'weekly', nowMs: V280_NOW }));
  const a = buildDigestWebhookPayload(computeExecutiveDigest({ profile: 'bulk-heavy', period: 'weekly', nowMs: V280_NOW }));
  const c = buildDigestWebhookPayload(computeExecutiveDigest({ profile: 'deep-review', period: 'weekly', nowMs: V280_NOW }));
  assert.equal(h.discord.embeds[0].color, 0x16a34a);
  assert.equal(a.discord.embeds[0].color, 0xd97706);
  assert.equal(c.discord.embeds[0].color, 0xdc2626);

  const leaky = buildDigestWebhookPayload({
    executiveStatus: 'ATTENTION',
    period: 'weekly',
    workspace: `https://leak.test/?key=${V280_SECRET}`,
    workspaces: [{ workspace: `https://ws.test/${V280_SECRET}`, spendUsd: 1, savingsUsd: 2, offloadRatePct: 80, dominantTier: 'local', trend: 'STEADY' }],
    actionItems: [{ priority: 'HIGH', title: `Check https://phish.test/${V280_SECRET}`, detail: 'ok', impact: 'high' }],
  });
  const txt = JSON.stringify(leaky);
  assert.ok(!txt.includes(V280_SECRET));
  assert.ok(!txt.includes('https://'));
  assert.ok(txt.includes('https[:]//'));
});

test('v2.8.0 edge #9: HTML report empty-workspace fallback renders #digestWorkspaceChart cleanly with version tag', () => {
  const r = computeExecutiveDigest({ rows: [], period: 'monthly', nowMs: V280_NOW, appVersion: APP_VERSION });
  const doc = formatDigestHtml(r);
  assert.ok(doc.includes('id="digestWorkspaceChart"'));
  assert.ok(doc.includes('No active workspaces in this period'));
  assert.ok(doc.includes(`AgentRelay v${APP_VERSION}`));
  assert.ok(!doc.includes('NaN'));
  assert.ok(!doc.includes('Infinity'));
});

test('v2.8.0 edge #10: VM sandbox #v280DigestPanelScript handles JSON null response & empty workspaces cleanly', async () => {
  const { document, byId, listeners } = createV280MockDom();
  const queue = [];
  vm.runInNewContext(v280PanelScript.body, {
    document,
    fetch: () => new Promise((resolve) => queue.push(resolve)),
    URLSearchParams,
    Object,
    Array,
    Number,
    String,
    Boolean,
    Math,
    Error,
  });

  // Initial load: JSON null -> error shown
  queue[0]({ ok: true, status: 200, text: async () => 'null' });
  await flush();
  assert.equal(byId.get('v280DigestError').classList.contains('hidden'), false);

  // Refresh with empty workspaces -> error cleared & empty row shown
  const btn = byId.get('v280DigestRefreshBtn');
  btn.dataset.action = 'v280-digest-refresh';
  listeners.click[0]({ target: btn });
  queue[1]({
    ok: true,
    status: 200,
    text: async () => JSON.stringify(computeExecutiveDigest({ rows: [], period: 'weekly', nowMs: V280_NOW })),
  });
  await flush();
  assert.equal(byId.get('v280DigestError').classList.contains('hidden'), true);
  assert.match(byId.get('v280DigestWsRows').children[0].children[0].textContent, /No active workspaces/);
});

/* ========================================================================= */
/* v2.8.0 Security & Audit Polish Regression Tests (F-01..F-08)              */
/* ========================================================================= */

test('v2.8.0 audit F-01 [MEDIUM]: mixed-case workspace filter ("BILLING" on "billing" rows) propagates to forecast, advisor & anomalies', () => {
  const rows = [];
  const DAY = 86_400_000;
  // Seed heavy cloud spend + burst in lowercase 'billing' so forecast/advisor/anomalies all fire
  for (let d = 6; d >= 0; d--) {
    for (let i = 0; i < 6; i++) {
      rows.push({
        workspace: 'billing',
        tier: 'cloud',
        inputTokens: 6000,
        outputTokens: 160,
        actualCostUsd: 0.45,
        estimatedCloudCostUsd: 0.45,
        latencyMs: 2200,
        createdAt: V280_NOW - d * DAY - i * 3600_000,
      });
    }
  }
  // Rapid retry burst in last 5 minutes -> triggers anomaly breaker
  for (let i = 0; i < 12; i++) {
    rows.push({
      workspace: 'billing',
      tier: 'cloud',
      inputTokens: 5800,
      outputTokens: 900,
      actualCostUsd: 0.5,
      estimatedCloudCostUsd: 0.5,
      latencyMs: 2800,
      createdAt: V280_NOW - 300_000 + i * 12_000,
    });
  }
  // Unrelated workspace row that must be excluded
  rows.push({
    workspace: 'other',
    tier: 'local',
    inputTokens: 400,
    outputTokens: 100,
    actualCostUsd: 0,
    estimatedCloudCostUsd: 0.01,
    latencyMs: 200,
    createdAt: V280_NOW - 10_000,
  });

  const mixed = computeExecutiveDigest({
    rows,
    period: 'weekly',
    profile: 'ledger',
    workspace: 'BILLING',
    monthlyBudgetUsd: 10,
    nowMs: V280_NOW,
  });
  const exact = computeExecutiveDigest({
    rows,
    period: 'weekly',
    profile: 'ledger',
    workspace: 'billing',
    monthlyBudgetUsd: 10,
    nowMs: V280_NOW,
  });

  assert.equal(mixed.workspace, 'BILLING');
  assert.equal(mixed.scorecard.current.requests, exact.scorecard.current.requests);
  assert.equal(mixed.workspaces.length, 1);
  assert.equal(mixed.workspaces[0].workspace, 'billing');
  assert.equal(mixed.healthSynthesis.forecast.status, exact.healthSynthesis.forecast.status);
  assert.equal(mixed.healthSynthesis.forecast.status, 'OVER_BUDGET');
  assert.ok(mixed.healthSynthesis.forecast.projectedMonthEndUsd > 10);
  assert.equal(mixed.healthSynthesis.advisor.grade, exact.healthSynthesis.advisor.grade);
  assert.equal(mixed.healthSynthesis.anomalies.status, exact.healthSynthesis.anomalies.status);
  assert.equal(mixed.healthSynthesis.anomalies.status, 'OPEN');
  assert.equal(mixed.executiveStatus, 'ACTION_REQUIRED');
});

test('v2.8.0 audit F-02 [LOW]: legacy v1.7.0 digest --days 14 --db ro.db works on chmod 444 read-only SQLite without RW/WAL', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v280-ro-legacy-'));
  const dbFile = path.join(dir, 'ro-legacy.db');
  try {
    const db = new DatabaseSync(dbFile);
    db.exec(`
      CREATE TABLE savings_ledger (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        workspace TEXT NOT NULL,
        tier TEXT NOT NULL,
        actual_cost_usd REAL DEFAULT 0,
        estimated_cloud_cost_usd REAL DEFAULT 0,
        latency_ms REAL,
        status TEXT DEFAULT 'ok',
        fallback INTEGER DEFAULT 0,
        created_at TEXT NOT NULL
      );
    `);
    const nowIso = new Date().toISOString();
    db.prepare(
      `INSERT INTO savings_ledger (workspace, tier, actual_cost_usd, estimated_cloud_cost_usd, latency_ms, status, fallback, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
    ).run('ops', 'local', 0, 0.08, 320, 'ok', 0, nowIso);
    db.close();

    fs.chmodSync(dbFile, 0o444);
    const res = runV280Cli(['--days', '14', '--json', '--db', dbFile]);
    assert.equal(res.status, 0, `stderr: ${res.stderr}`);
    const parsed = JSON.parse(res.stdout);
    assert.equal(parsed.format, DIGEST_FORMAT);
    assert.equal(parsed.totals.requests, 1);
    assert.deepEqual(parsed.workspaces, ['ops']);
    assert.equal(fs.existsSync(`${dbFile}-wal`), false, 'no WAL sidecar created');
    assert.equal(fs.existsSync(`${dbFile}-shm`), false, 'no SHM sidecar created');

    // Also verify buildSpendDigest(path) directly
    const direct = buildSpendDigest(dbFile, { days: 14 });
    assert.equal(direct.totals.requests, 1);
  } finally {
    try {
      fs.chmodSync(dbFile, 0o644);
    } catch {
      // ignore
    }
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('v2.8.0 audit F-03 [LOW]: >250k direct rows sets truncated: true & priorRows/wsMap are canonically sorted regardless of input order', () => {
  // 1) Order-independence across current + prior rows (wsMap accumulated after canonical sort)
  const DAY = 86_400_000;
  const sampleRows = [
    { workspace: 'alpha', tier: 'cloud', inputTokens: 1000, outputTokens: 200, actualCostUsd: 0.111111, estimatedCloudCostUsd: 0.111111, latencyMs: 1200, createdAt: V280_NOW - 1 * DAY },
    { workspace: 'alpha', tier: 'local', inputTokens: 800, outputTokens: 150, actualCostUsd: 0, estimatedCloudCostUsd: 0.033333, latencyMs: 310, createdAt: V280_NOW - 2 * DAY },
    { workspace: 'alpha', tier: 'overflow', inputTokens: 3000, outputTokens: 250, actualCostUsd: 0.007777, estimatedCloudCostUsd: 0.099999, latencyMs: 750, createdAt: V280_NOW - 9 * DAY },
    { workspace: 'alpha', tier: 'cloud', inputTokens: 1200, outputTokens: 300, actualCostUsd: 0.222222, estimatedCloudCostUsd: 0.222222, latencyMs: 1400, createdAt: V280_NOW - 10 * DAY },
    { workspace: 'beta', tier: 'local', inputTokens: 500, outputTokens: 100, actualCostUsd: 0, estimatedCloudCostUsd: 0.022222, latencyMs: 280, createdAt: V280_NOW - 11 * DAY },
  ];
  const rFwd = computeExecutiveDigest({ rows: sampleRows, period: 'weekly', nowMs: V280_NOW });
  const rRev = computeExecutiveDigest({ rows: [...sampleRows].reverse(), period: 'weekly', nowMs: V280_NOW });
  assert.deepEqual(rFwd, rRev, 'canonical sort makes current, prior, and wsMap 100% order-independent');

  // 2) > EXEC_DIGEST_MAX_ROWS valid rows sets truncated: true
  const bigRow = {
    workspace: 'ws',
    tier: 'local',
    inputTokens: 10,
    outputTokens: 10,
    actualCostUsd: 0,
    estimatedCloudCostUsd: 0.0001,
    latencyMs: 100,
    createdAt: V280_NOW - 1000,
  };
  const overCapRows = new Array(EXEC_DIGEST_MAX_ROWS + 1).fill(bigRow);
  const truncReport = computeExecutiveDigest({ rows: overCapRows, period: 'daily', nowMs: V280_NOW });
  assert.equal(truncReport.truncated, true);
  assert.equal(truncReport.scorecard.current.requests, EXEC_DIGEST_MAX_ROWS);
});

test('v2.8.0 audit F-04..F-08 [INFO]: settings allowlist, monthlyBudget clamp & leaderboard header cap, webhook tier/mentions, isExecBlank(true), fmtScore100', async () => {
  // F-04: readExecSettingsFromSqlite ignores unknown/polluting keys & non-finite values in routing_rules
  const db = new DatabaseSync(':memory:');
  try {
    db.exec('CREATE TABLE settings (key TEXT PRIMARY KEY, value_json TEXT NOT NULL);');
    db.exec('CREATE TABLE savings_ledger (id INTEGER PRIMARY KEY, workspace TEXT, tier TEXT, input_tokens_est INTEGER, output_tokens_est INTEGER, actual_cost_usd REAL, estimated_cloud_cost_usd REAL, latency_ms REAL, created_at TEXT);');
    db.prepare("INSERT INTO settings (key, value_json) VALUES ('routing_rules', ?)").run(
      JSON.stringify({
        longContextChars: 12000,
        localMaxChars: 'NaN',
        localMaxOutputTokens: 300,
        cloudReservePct: -5,
        charsPerToken: 4,
        evilProp: 'injected',
        __proto__: { polluted: true },
      })
    );
    const rep = buildExecutiveDigest(db, { period: 'weekly', profile: 'balanced' }, { now: () => V280_NOW });
    assert.equal(({}).polluted, undefined);
    assert.equal(rep.format, EXEC_DIGEST_FORMAT);
  } finally {
    db.close();
  }

  // F-05: negative/huge monthlyBudgetUsd clamped in formatters & HTML/text leaderboard header capped at 50
  const manyWs = Array.from({ length: 65 }, (_, i) => ({
    workspace: `ws-${i}`,
    requests: 1,
    spendUsd: 0.1,
    savingsUsd: 0.2,
    offloadRatePct: 90,
    dominantTier: 'local',
    trend: 'STEADY',
  }));
  const crafted = {
    executiveStatus: 'HEALTHY',
    period: 'weekly',
    periodDays: 7,
    profile: 'ledger',
    workspace: 'all',
    monthlyBudgetUsd: -999,
    totalWorkspaces: 65,
    workspaces: manyWs,
    scorecard: { current: { spendUsd: 1, savingsUsd: 2, offloadRatePct: 80, requests: 65, tokenVolume: 1000, avgLatencyMs: 200 }, deltas: {} },
    healthSynthesis: { forecast: {}, advisor: {}, anomalies: {} },
    actionItems: [],
  };
  const txtOut = formatDigestText(crafted);
  const mdOut = formatDigestMarkdown({ format: EXEC_DIGEST_FORMAT, ...crafted });
  const htmlOut = formatDigestHtml(crafted);
  assert.ok(!txtOut.includes('$-999'), 'text clamps negative monthlyBudgetUsd');
  assert.ok(!mdOut.includes('$-999'), 'markdown clamps negative monthlyBudgetUsd');
  assert.ok(!htmlOut.includes('$-999'), 'HTML clamps negative monthlyBudgetUsd');
  assert.ok(htmlOut.includes('Workspace Leaderboard (50 of 65)'), 'HTML leaderboard header capped at 50');
  assert.ok(txtOut.includes('Workspace Leaderboard (50 of 65):'), 'Text leaderboard header capped at 50');

  // F-06: webhook returns normalized EXEC_TIER_ALIASES & neutralizes Slack/Discord broadcast mentions
  const wh = buildDigestWebhookPayload({
    executiveStatus: 'ATTENTION',
    period: 'weekly',
    workspace: '<!channel> <!here> <!everyone> @everyone @here ops',
    workspaces: [
      { workspace: 't1-ws', spendUsd: 0, savingsUsd: 1, offloadRatePct: 100, dominantTier: 'tier3', trend: 'STEADY' },
      { workspace: 't2-ws', spendUsd: 0.1, savingsUsd: 0.5, offloadRatePct: 90, dominantTier: 'T2', trend: 'IMPROVING' },
    ],
    actionItems: [
      { priority: 'HIGH', title: 'Alert <!channel> and @everyone', detail: 'Ping <!here> <!everyone> @here now', impact: 'high' },
    ],
  });
  assert.equal(wh.generic.topWorkspaces[0].dominantTier, 'cloud');
  assert.equal(wh.generic.topWorkspaces[1].dominantTier, 'overflow');
  const whStr = JSON.stringify(wh);
  assert.ok(!whStr.includes('<!channel>'));
  assert.ok(!whStr.includes('<!here>'));
  assert.ok(!whStr.includes('<!everyone>'));
  assert.ok(!whStr.includes('@everyone'));
  assert.ok(!whStr.includes('@here'));

  // F-07: programmatic `true` fails 400 consistently with `false`
  for (const field of ['period', 'profile', 'workspace', 'monthlyBudgetUsd']) {
    assert.throws(() => normalizeExecDigestOptions({ [field]: true }), (e) => e.statusCode === 400, `${field}: true -> 400`);
    assert.throws(() => normalizeExecDigestOptions({ [field]: false }), (e) => e.statusCode === 400, `${field}: false -> 400`);
  }

  // F-08: fmtScore100 clamps healthScore & riskScore to [0, 100] in #v280DigestPanelScript
  const { document, byId } = createV280MockDom();
  const queue = [];
  vm.runInNewContext(v280PanelScript.body, {
    document,
    fetch: () => new Promise((resolve) => queue.push(resolve)),
    URLSearchParams,
    Object,
    Array,
    Number,
    String,
    Boolean,
    Math,
    Error,
  });
  queue[0]({
    ok: true,
    status: 200,
    text: async () =>
      JSON.stringify({
        format: EXEC_DIGEST_FORMAT,
        executiveStatus: 'ATTENTION',
        period: 'weekly',
        profile: 'ledger',
        monthlyBudgetUsd: 10,
        totalWorkspaces: 0,
        scorecard: { current: {}, deltas: {} },
        healthSynthesis: {
          forecast: { status: 'ON_TRACK' },
          advisor: { grade: 'TUNABLE', healthScore: 999 },
          anomalies: { status: 'HALF_OPEN', riskScore: 250 },
        },
        workspaces: [],
        actionItems: [],
      }),
  });
  await flush();
  assert.equal(byId.get('v280DigestAdvisorPill').textContent, 'Advisor: TUNABLE (100/100)');
  assert.equal(byId.get('v280DigestBreakerPill').textContent, 'Breaker: HALF_OPEN (Risk 100/100)');
});
