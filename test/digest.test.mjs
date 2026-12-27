import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';
import {
  DIGEST_ANOMALY_CODES,
  DIGEST_FORMAT,
  DIGEST_THRESHOLDS,
  buildSpendDigest,
  computeSpendDigest,
  formatDigestCsv,
  formatDigestJson,
  formatDigestMarkdown,
  normalizeDigestOptions,
  parseDigestQuery,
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
