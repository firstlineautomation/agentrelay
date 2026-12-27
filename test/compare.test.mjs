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
import {
  COMPARE_FORMAT,
  COMPARE_SORTS,
  buildCompareMatrix,
  computeCompareMatrix,
  formatCompareCsv,
  formatCompareJson,
  formatCompareMarkdown,
  nearestRankPercentile,
  normalizeCompareOptions,
  parseCompareQuery,
} from '../src/compare.mjs';
import { APP_VERSION, createHub } from '../src/hub.mjs';
import { handleMcpRequest } from '../src/mcp.mjs';
import { runRoutineCompletion } from '../src/providers.mjs';
import { DEFAULT_BUDGET } from '../src/router.mjs';
import { startServer } from '../src/server.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const CLI_PATH = path.join(ROOT, 'bin', 'agentrelay.mjs');
const html = fs.readFileSync(path.join(ROOT, 'src', 'ui', 'index.html'), 'utf8');

const EVIL_WS = '<img src=x onerror=alert(1)>';
const EVIL_MODEL = '=HYPERLINK("http://evil.example","x")';
const HOUR = 3600000;
const DAY = 24 * HOUR;
const NOW = Date.parse('2026-12-20T12:00:00.000Z');
const SECTION = 'v160CompareSection';

const scriptBlocks = [...html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)].map((m) => ({ attrs: m[1] || '', body: m[2] }));
const panelScript = scriptBlocks.find((s) => /id="v160ComparePanelScript"/.test(s.attrs));
const mainScript = scriptBlocks.find((s) => s.body.includes('const CLICK_ACTIONS = {'));

function sectionHtml(id) {
  const start = html.indexOf(`<section class="sheet" id="${id}"`);
  assert.ok(start >= 0, `section #${id} exists`);
  const end = html.indexOf('</section>', start);
  return html.slice(start, end + '</section>'.length);
}

/** One ledger row `hoursAgo` before NOW. */
function row(hoursAgo, tier, provider, model, { cost = 0, baseline = 0, tokens = [100, 50], latency = null, status = 'ok', fallback = false, workspace = 'default' } = {}) {
  return {
    workspace, tier, provider, model, actualCostUsd: cost, estimatedCloudCostUsd: baseline,
    inputTokens: tokens[0], outputTokens: tokens[1], latencyMs: latency, status, fallback,
    createdAt: new Date(NOW - hoursAgo * HOUR).toISOString(),
  };
}

/**
 * Hand-computed fixture (all inside the default 30-day window):
 *   A local / lm-studio / qwen3.5-9b ×4: latency 400,100,300,200; 1000/500 tokens; $0; baseline $0.05
 *   B overflow / openrouter / qwen4-35b ×2: (latency 1000, 2000/1000 tok, $0.003, base $0.045, fallback)
 *                                          (latency null, 1000/0 tok, $0.001, base $0.003, fallback, error)
 *   C cloud / anthropic / opus ×1: latency 5000; 1000/1000 tokens; $0.018; baseline $0.018
 * Totals: 7 req · 1 error · 2 fallbacks · 8000 in / 4000 out · $0.022 · baseline $0.266
 *         latencies [100,200,300,400,1000,5000] → p50 300 · p95 5000 · avg 1166.67
 */
function fixtureRows() {
  const A = (h, latency) => row(h, 'local', 'lm-studio', 'qwen3.5-9b', { cost: 0, baseline: 0.05, tokens: [1000, 500], latency, workspace: 'alpha' });
  return [
    A(10, 400), A(20, 100), A(30, 300), A(40, 200),
    row(5, 'overflow', 'openrouter', 'qwen4-35b', { cost: 0.003, baseline: 0.045, tokens: [2000, 1000], latency: 1000, fallback: true, workspace: 'beta' }),
    row(6, 'overflow', 'openrouter', 'qwen4-35b', { cost: 0.001, baseline: 0.003, tokens: [1000, 0], latency: null, fallback: true, status: 'error', workspace: 'beta' }),
    row(2, 'cloud', 'anthropic', 'opus', { cost: 0.018, baseline: 0.018, tokens: [1000, 1000], latency: 5000, workspace: 'beta' }),
  ];
}
const matrix = (rows, opts = {}) => computeCompareMatrix({ rows, nowMs: NOW, ...opts });
const findRow = (m, model) => m.rows.find((r) => r.model === model);
const scenario = (m, id) => m.whatIf.scenarios.find((s) => s.id === id);

function makeHub(dbPath = ':memory:') {
  const clock = { t: NOW };
  const hub = createHub({ dbPath, now: () => clock.t });
  return { hub, clock };
}

/**
 * Server seed (relative to NOW):
 *   2d ago:   alpha 4× local lm-studio/qwen3.5-9b (latency 100..400, $0, baseline $0.05)
 *   1d ago:   beta 2× cloud claude/opus ($0.40 each, latency 2000 / 4000; the 4000 one is an error)
 *   12h ago:  EVIL 1× overflow openrouter/EVIL_MODEL ($0.02 / $0.20, latency 800, fallback)
 *   40d ago:  beta 1× cloud claude/opus ($0.40) — outside the default 30-day window
 * Default: 7 requests · $0.82 · p50 400 ms · p95 4000 ms · 85.71 % success.
 */
function seedLedger(hub, clock) {
  const at = (h) => { clock.t = NOW - h * HOUR; };
  at(40 * 24);
  hub.logSavings({ workspace: 'beta', tier: 'cloud', provider: 'claude', model: 'opus', inputTokensEst: 2000, outputTokensEst: 0, actualCostUsd: 0.4, estimatedCloudCostUsd: 0.4, latencyMs: 9000 });
  at(48);
  for (const latencyMs of [100, 200, 300, 400]) {
    hub.logSavings({ workspace: 'alpha', tier: 'local', provider: 'lm-studio', model: 'qwen3.5-9b', inputTokensEst: 1000, outputTokensEst: 500, actualCostUsd: 0, estimatedCloudCostUsd: 0.05, latencyMs });
  }
  at(24);
  hub.logSavings({ workspace: 'beta', tier: 'cloud', provider: 'claude', model: 'opus', inputTokensEst: 2000, outputTokensEst: 0, actualCostUsd: 0.4, estimatedCloudCostUsd: 0.4, latencyMs: 2000 });
  hub.logSavings({ workspace: 'beta', tier: 'cloud', provider: 'claude', model: 'opus', inputTokensEst: 2000, outputTokensEst: 0, actualCostUsd: 0.4, estimatedCloudCostUsd: 0.4, latencyMs: 4000, status: 'error' });
  at(12);
  hub.logSavings({ workspace: EVIL_WS, tier: 'overflow', provider: 'openrouter', model: EVIL_MODEL, inputTokensEst: 100, outputTokensEst: 100, actualCostUsd: 0.02, estimatedCloudCostUsd: 0.2, latencyMs: 800, fallback: true });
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
/* 1. Pure comparator math                                                    */
/* ========================================================================= */

test('v1.6.0 compare: nearest-rank percentile is deterministic (empty, single, even, 1..100)', () => {
  assert.equal(nearestRankPercentile([], 50), null);
  assert.equal(nearestRankPercentile([42], 50), 42);
  assert.equal(nearestRankPercentile([42], 95), 42);
  assert.equal(nearestRankPercentile([10, 20, 30, 40], 50), 20, 'rank ⌈0.5×4⌉ = 2');
  assert.equal(nearestRankPercentile([10, 20, 30, 40], 95), 40, 'rank ⌈0.95×4⌉ = 4');
  const hundred = Array.from({ length: 100 }, (_, i) => i + 1);
  assert.equal(nearestRankPercentile(hundred, 50), 50);
  assert.equal(nearestRankPercentile(hundred, 95), 95);
  assert.equal(nearestRankPercentile(hundred, 100), 100);
  assert.equal(nearestRankPercentile(hundred, 0), 1, 'rank is clamped to 1');
  const twenty = Array.from({ length: 20 }, (_, i) => (i + 1) * 10);
  assert.equal(nearestRankPercentile(twenty, 95), 190, 'rank 19 of 20');
});

test('v1.6.0 compare: empty ledger → zero totals, null latency, no rows, only the free local replay', () => {
  const m = matrix([]);
  assert.equal(m.format, COMPARE_FORMAT);
  assert.equal(m.schemaVersion, 1);
  assert.equal(m.days, 30);
  assert.equal(m.sort, 'cost');
  assert.equal(m.workspace, 'all');
  assert.deepEqual(m.workspaces, []);
  assert.deepEqual(m.rows, []);
  assert.equal(m.totals.requests, 0);
  assert.equal(m.totals.successRatePct, 0);
  assert.equal(m.totals.totalCostUsd, 0);
  assert.equal(m.totals.avgCostPerReqUsd, 0);
  assert.equal(m.totals.costPer1MTokensUsd, 0);
  assert.equal(m.totals.p50LatencyMs, null);
  assert.equal(m.totals.p95LatencyMs, null);
  assert.equal(m.totals.avgLatencyMs, null);
  assert.equal(m.totals.groups, 0);
  assert.deepEqual(m.whatIf.scenarios.map((s) => s.id), ['baseline:cloud', 'tier:local'], 'unobserved paid tiers without rates are skipped');
  assert.ok(m.whatIf.scenarios.every((s) => s.replayCostUsd === 0 && s.savingsUsd === 0 && s.savingsPct === 0));
  assert.equal(m.whatIf.cheapestScenarioId, null);
  assert.equal(m.since, new Date(NOW - 30 * DAY).toISOString());
  assert.equal(m.generatedAt, new Date(NOW).toISOString());
});

test('v1.6.0 compare: totals — requests, success rate, errors, fallbacks, tokens, cost, $/req, $/1M, p50 / p95 / avg', () => {
  const t = matrix(fixtureRows()).totals;
  assert.equal(t.requests, 7);
  assert.equal(t.successCount, 6);
  assert.equal(t.errorCount, 1);
  assert.equal(t.successRatePct, 85.71);
  assert.equal(t.fallbackCount, 2);
  assert.equal(t.totalInputTokens, 8000);
  assert.equal(t.totalOutputTokens, 4000);
  assert.equal(t.totalTokens, 12000);
  assert.equal(t.totalCostUsd, 0.022);
  assert.equal(t.avgCostPerReqUsd, 0.003143);
  assert.equal(t.costPer1MTokensUsd, 1.833333);
  assert.equal(t.latencySamples, 6, 'rows without a latency are not samples');
  assert.equal(t.p50LatencyMs, 300);
  assert.equal(t.p95LatencyMs, 5000);
  assert.equal(t.avgLatencyMs, 1166.67);
  assert.equal(t.baselineCloudUsd, 0.266);
  assert.equal(t.groups, 3);
});

test('v1.6.0 compare: one matrix row per (tier, provider, model) with exact per-row metrics', () => {
  const m = matrix(fixtureRows());
  const a = findRow(m, 'qwen3.5-9b');
  assert.deepEqual(
    { tier: a.tier, provider: a.provider, requests: a.requests, success: a.successRatePct, p50: a.p50LatencyMs, p95: a.p95LatencyMs, avg: a.avgLatencyMs, cost: a.totalCostUsd, per1M: a.costPer1MTokensUsd },
    { tier: 'local', provider: 'lm-studio', requests: 4, success: 100, p50: 200, p95: 400, avg: 250, cost: 0, per1M: 0 }
  );
  const b = findRow(m, 'qwen4-35b');
  assert.equal(b.requests, 2);
  assert.equal(b.errorCount, 1);
  assert.equal(b.successRatePct, 50);
  assert.equal(b.fallbackCount, 2);
  assert.equal(b.totalInputTokens, 3000);
  assert.equal(b.totalOutputTokens, 1000);
  assert.equal(b.totalCostUsd, 0.004);
  assert.equal(b.avgCostPerReqUsd, 0.002);
  assert.equal(b.costPer1MTokensUsd, 1);
  assert.equal(b.latencySamples, 1);
  assert.equal(b.p50LatencyMs, 1000);
  assert.equal(b.p95LatencyMs, 1000);
  const c = findRow(m, 'opus');
  assert.equal(c.costPer1MTokensUsd, 9);
  assert.equal(c.requestSharePct, 14.29);
  assert.equal(c.costSharePct, 81.82);
  assert.equal(c.tierLabel, 'Tier 3 primary cloud');
});

test('v1.6.0 compare: same model on two tiers stays two rows; blank provider / model group as "unknown"; bad tier → cloud', () => {
  const m = matrix([
    row(1, 'overflow', 'openrouter', 'qwen', { cost: 0.01 }),
    row(1, 'cloud', 'openrouter', 'qwen', { cost: 0.02 }),
    row(1, 'local', '', '', {}),
    row(1, 'local', '  ', null, {}),
    row(1, 'bogus-tier', 'x', 'y', { cost: 0.03 }),
  ]);
  assert.equal(m.rows.length, 4);
  assert.equal(m.rows.filter((r) => r.model === 'qwen').length, 2);
  const unknown = m.rows.find((r) => r.tier === 'local');
  assert.equal(unknown.provider, 'unknown');
  assert.equal(unknown.model, 'unknown');
  assert.equal(unknown.requests, 2);
  assert.equal(m.rows.find((r) => r.model === 'y').tier, 'cloud');
});

test('v1.6.0 compare: row order never changes the result (shuffled input → identical matrix)', () => {
  const base = matrix(fixtureRows());
  const rows = fixtureRows();
  for (let k = 0; k < 5; k++) {
    const shuffled = [...rows].sort((x, y) => ((x.latencyMs ?? 7) * (k + 3) + x.inputTokens * (k + 1)) % 11 - ((y.latencyMs ?? 7) * (k + 3) + y.inputTokens * (k + 1)) % 11);
    assert.deepEqual(matrix(shuffled), base);
  }
  assert.deepEqual(matrix([...rows].reverse()), base);
});

test('v1.6.0 compare: future, out-of-window, unparsable and negative inputs are ignored or clamped', () => {
  const m = matrix([
    row(-1, 'cloud', 'p', 'future', { cost: 5 }),
    row(31 * 24, 'cloud', 'p', 'old', { cost: 5 }),
    { ...row(1, 'cloud', 'p', 'bad-date', { cost: 5 }), createdAt: 'not-a-date' },
    row(1, 'cloud', 'p', 'neg', { cost: -3, tokens: [-10, 20], latency: -5 }),
    null,
  ]);
  assert.deepEqual(m.rows.map((r) => r.model), ['neg']);
  const r = m.rows[0];
  assert.equal(r.totalCostUsd, 0);
  assert.equal(r.totalInputTokens, 0);
  assert.equal(r.totalOutputTokens, 20);
  assert.equal(r.latencySamples, 0, 'negative latency is not a sample');
  assert.equal(matrix([row(31 * 24, 'cloud', 'p', 'old', { cost: 5 })], { days: 90 }).totals.requests, 1, 'a longer lookback includes it');
  assert.equal(matrix([row(23, 'cloud', 'p', 'm'), row(25, 'cloud', 'p', 'm')], { days: 1 }).totals.requests, 1, 'days=1 is exactly 24h');
});

test('v1.6.0 compare: workspace filter keeps the full workspace list for the dashboard picker', () => {
  const all = matrix(fixtureRows());
  assert.deepEqual(all.workspaces, ['alpha', 'beta']);
  const beta = matrix(fixtureRows(), { workspace: 'beta' });
  assert.equal(beta.workspace, 'beta');
  assert.deepEqual(beta.workspaces, ['alpha', 'beta']);
  assert.equal(beta.totals.requests, 3);
  assert.deepEqual(beta.rows.map((r) => r.model).sort(), ['opus', 'qwen4-35b']);
  const alpha = matrix(fixtureRows(), { workspace: ' alpha ' });
  assert.equal(alpha.totals.requests, 4);
  assert.equal(alpha.totals.totalCostUsd, 0);
  assert.equal(matrix(fixtureRows(), { workspace: 'ALL' }).totals.requests, 7, '"all" means every workspace');
  assert.equal(matrix(fixtureRows(), { workspace: 'nobody' }).totals.requests, 0);
});

test('v1.6.0 compare: sort cost | requests | p95 | savings — biggest first, deterministic tie-breaks, null p95 last', () => {
  const rows = [
    row(1, 'cloud', 'anthropic', 'pricey-fast', { cost: 0.5, tokens: [1000, 0], latency: 100 }),
    row(1, 'overflow', 'openrouter', 'cheap-slow', { cost: 0.01, tokens: [1000, 0], latency: 9000 }),
    row(1, 'overflow', 'openrouter', 'cheap-slow', { cost: 0.01, tokens: [1000, 0], latency: 8000 }),
    row(1, 'overflow', 'openrouter', 'cheap-slow', { cost: 0.01, tokens: [1000, 0], latency: 7000 }),
    row(1, 'local', 'lm-studio', 'no-latency', { cost: 0, tokens: [1000, 0], latency: null }),
  ];
  const order = (sort) => matrix(rows, { sort }).rows.map((r) => r.model);
  assert.deepEqual(order('cost'), ['pricey-fast', 'cheap-slow', 'no-latency']);
  assert.deepEqual(order('requests'), ['cheap-slow', 'no-latency', 'pricey-fast'], 'equal requests → tier order (local first)');
  assert.deepEqual(order('p95'), ['cheap-slow', 'pricey-fast', 'no-latency']);
  assert.deepEqual(order('savings'), ['pricey-fast', 'cheap-slow', 'no-latency']);
  // Ties: equal cost → more requests, then tier order (local < overflow < cloud), then provider, then model.
  const ties = matrix([row(1, 'cloud', 'b', 'm', {}), row(1, 'overflow', 'z', 'm', {}), row(1, 'overflow', 'a', 'm', {}), row(1, 'local', 'q', 'm', {})]);
  assert.deepEqual(ties.rows.map((r) => `${r.tier}/${r.provider}`), ['local/q', 'overflow/a', 'overflow/z', 'cloud/b']);
  assert.deepEqual(COMPARE_SORTS, ['cost', 'requests', 'p95', 'savings']);
});

test('v1.6.0 compare: what-if — primary cloud baseline replay = Σ logged cloud estimate; savings and %', () => {
  const m = matrix(fixtureRows());
  const base = scenario(m, 'baseline:cloud');
  assert.equal(m.whatIf.actualCostUsd, 0.022);
  assert.equal(base.kind, 'baseline');
  assert.equal(base.replayCostUsd, 0.266);
  assert.equal(base.savingsUsd, 0.244);
  assert.equal(base.savingsPct, 91.73);
});

test('v1.6.0 compare: what-if — tier replay uses the configured $/1M rates (local Tier 1 is free)', () => {
  const m = matrix(fixtureRows(), { pricing: DEFAULT_BUDGET });
  const local = scenario(m, 'tier:local');
  const overflow = scenario(m, 'tier:overflow');
  const cloud = scenario(m, 'tier:cloud');
  assert.deepEqual([local.replayCostUsd, local.savingsUsd, local.savingsPct, local.rateSource], [0, -0.022, -100, 'free']);
  // 8000 in × $0.024/1M + 4000 out × $0.144/1M = $0.000768
  assert.equal(overflow.replayCostUsd, 0.000768);
  assert.equal(overflow.savingsUsd, -0.021232);
  assert.equal(overflow.savingsPct, -96.51);
  assert.equal(overflow.rateSource, 'configured');
  assert.equal(overflow.inputPerM, 0.024);
  // 8000 × $3/1M + 4000 × $15/1M = $0.084
  assert.equal(cloud.replayCostUsd, 0.084);
  assert.equal(cloud.savingsUsd, 0.062);
  assert.equal(cloud.savingsPct, 73.81);
  assert.equal(m.whatIf.cheapestScenarioId, 'tier:local');
});

test('v1.6.0 compare: what-if — without configured rates tiers fall back to their observed blended rate', () => {
  const m = matrix(fixtureRows());
  assert.equal(scenario(m, 'tier:overflow').rateSource, 'observed');
  assert.equal(scenario(m, 'tier:overflow').replayCostUsd, 0.012, '12000 tokens × $1/1M');
  assert.equal(scenario(m, 'tier:cloud').replayCostUsd, 0.108, '12000 tokens × $9/1M');
  const onlyLocal = matrix([row(1, 'local', 'lm', 'q', { tokens: [10, 10] })]);
  assert.deepEqual(onlyLocal.whatIf.scenarios.map((s) => s.id), ['baseline:cloud', 'tier:local', 'model:local/lm/q']);
});

test('v1.6.0 compare: what-if — replay every request on each observed model; per-request fallback when no tokens', () => {
  const m = matrix(fixtureRows());
  const b = findRow(m, 'qwen4-35b');
  assert.deepEqual([b.replayCostUsd, b.savingsUsd, b.savingsPct], [0.012, -0.01, -45.45]);
  const c = findRow(m, 'opus');
  assert.deepEqual([c.replayCostUsd, c.savingsUsd, c.savingsPct], [0.108, 0.086, 79.63]);
  const a = findRow(m, 'qwen3.5-9b');
  assert.deepEqual([a.replayCostUsd, a.savingsUsd, a.savingsPct], [0, -0.022, -100]);
  assert.equal(scenario(m, 'model:cloud/anthropic/opus').replayCostUsd, 0.108);
  assert.equal(scenario(m, 'model:cloud/anthropic/opus').label, 'All on anthropic / opus');
  // A model that logged no tokens is replayed at its average $/request × all requests.
  const noTok = matrix([row(1, 'cloud', 'p', 'flat', { cost: 0.1, tokens: [0, 0] }), row(1, 'local', 'l', 'q', { tokens: [0, 0] })]);
  const flat = scenario(noTok, 'model:cloud/p/flat');
  assert.equal(flat.rateSource, 'observed-per-request');
  assert.equal(flat.replayCostUsd, 0.2);
  assert.equal(flat.savingsUsd, 0.1);
});

test('v1.6.0 compare: savingsPct is always within −100 … +100 even for tiny replay costs', () => {
  const m = matrix(fixtureRows(), { pricing: { ...DEFAULT_BUDGET, overflowInputPerM: 0.000001, overflowOutputPerM: 0 } });
  for (const s of [...m.whatIf.scenarios, ...m.rows]) {
    assert.ok(s.savingsPct >= -100 && s.savingsPct <= 100, `${s.id || s.model}: ${s.savingsPct}`);
  }
});

test('v1.6.0 compare: option validation — days 1..365, workspace ≤128 printable chars, sort allowlist → 400', () => {
  assert.deepEqual(normalizeCompareOptions({}), { days: 30, workspace: null, sort: 'cost' });
  assert.deepEqual(normalizeCompareOptions({ days: '365', workspace: 'w', sort: 'P95' }), { days: 365, workspace: 'w', sort: 'p95' });
  assert.equal(normalizeCompareOptions({ days: 1 }).days, 1);
  assert.equal(normalizeCompareOptions({ workspace: 'x'.repeat(128) }).workspace.length, 128);
  const bad = [
    { days: 0 }, { days: 366 }, { days: '1.5' }, { days: 'abc' }, { days: '1e2' }, { days: -7 },
    { workspace: 'x'.repeat(129) }, { workspace: 'a\nb' }, { workspace: 'a\u0000b' }, { workspace: 'a\u007fb' }, { workspace: 42 },
    { sort: 'latency' }, { sort: 'cost;drop' }, { sort: '<script>' },
  ];
  for (const opts of bad) {
    assert.throws(() => normalizeCompareOptions(opts), (err) => err.statusCode === 400 && /must be/.test(err.message), JSON.stringify(opts));
  }
});

test('v1.6.0 compare: parseCompareQuery rejects unknown and repeated params (400)', () => {
  assert.deepEqual(parseCompareQuery(new URLSearchParams('days=7&sort=savings&workspace=beta')), { days: 7, workspace: 'beta', sort: 'savings' });
  assert.deepEqual(parseCompareQuery(new URLSearchParams('')), { days: 30, workspace: null, sort: 'cost' });
  for (const qs of ['days=7&days=8', 'sort=cost&sort=p95', 'workspace=a&workspace=b', 'format=csv', 'limit=10', '__proto__=1']) {
    assert.throws(() => parseCompareQuery(new URLSearchParams(qs)), (err) => err.statusCode === 400, qs);
  }
});

/* ========================================================================= */
/* 2. Hub ledger fields, migration and sources                               */
/* ========================================================================= */

test('v1.6.0 hub: logSavings stores model / latency / status / fallback; defaults and validation', () => {
  const { hub } = makeHub();
  try {
    const { entry } = hub.logSavings({ tier: 'overflow', provider: 'openrouter', model: ' qwen4-35b ', latencyMs: 1234.5, status: 'error', fallback: true, actualCostUsd: 0.01 });
    assert.equal(entry.model, 'qwen4-35b');
    assert.equal(entry.latencyMs, 1234.5);
    assert.equal(entry.status, 'error');
    assert.equal(entry.fallback, true);
    const plain = hub.logSavings({ tier: 'local' }).entry;
    assert.deepEqual([plain.model, plain.latencyMs, plain.status, plain.fallback], ['', null, 'ok', false]);
    assert.equal(hub.logSavings({ tier: 'local', success: false }).entry.status, 'error');
    for (const bad of [{ latencyMs: -1 }, { latencyMs: 'slow' }, { latencyMs: 86400001 }, { status: 'maybe' }]) {
      assert.throws(() => hub.logSavings({ tier: 'local', ...bad }), /latencyMs must be|status must be/, JSON.stringify(bad));
    }
    assert.equal(hub.logSavings({ tier: 'local', model: 'm'.repeat(500) }).entry.model.length, 160);
  } finally {
    hub.close();
  }
});

test('v1.6.0 hub: model defaults to the checked-in agent model id; MCP relay_log_savings accepts the new fields', () => {
  const { hub } = makeHub();
  try {
    hub.checkIn({ agentId: 'rog', name: 'ROG', provider: 'lm-studio', tier: 'local', modelId: 'qwen3.5-9b' });
    const fromAgent = hub.logSavings({ agentId: 'rog' }).entry;
    assert.equal(fromAgent.tier, 'local');
    assert.equal(fromAgent.model, 'qwen3.5-9b');
    assert.equal(hub.logSavings({ agentId: 'rog', model: 'override' }).entry.model, 'override');
    const list = handleMcpRequest(hub, { jsonrpc: '2.0', id: 1, method: 'tools/list' });
    const tool = list.result.tools.find((t) => t.name === 'relay_log_savings');
    for (const k of ['model', 'latencyMs', 'status', 'fallback']) assert.ok(tool.inputSchema.properties[k], k);
    const res = handleMcpRequest(hub, { jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'relay_log_savings', arguments: { tier: 'cloud', provider: 'claude', model: 'opus', latencyMs: 900 } } });
    assert.ok(!res.error, JSON.stringify(res.error));
    const m = buildCompareMatrix(hub);
    assert.ok(m.rows.some((r) => r.model === 'opus' && r.p50LatencyMs === 900));
  } finally {
    hub.close();
  }
});

test('v1.6.0 hub: buildCompareMatrix(hub) reads the real ledger via read-only getLedgerCompareRows() with configured rates', () => {
  const { hub, clock } = makeHub();
  try {
    seedLedger(hub, clock);
    const before = hub.getSavingsSummary({ days: 365 }).totals.runs;
    const m = buildCompareMatrix(hub);
    assert.equal(m.totals.requests, 7);
    assert.equal(m.totals.totalCostUsd, 0.82);
    assert.equal(m.totals.p50LatencyMs, 400);
    assert.equal(m.totals.p95LatencyMs, 4000);
    assert.equal(m.totals.successRatePct, 85.71);
    assert.equal(m.totals.fallbackCount, 1);
    assert.deepEqual(m.rows.map((r) => r.model), ['opus', EVIL_MODEL, 'qwen3.5-9b']);
    assert.equal(scenario(m, 'tier:cloud').rateSource, 'configured');
    hub.setBudget({ cloudInputPerM: 6, cloudOutputPerM: 30 });
    const doubled = buildCompareMatrix(hub);
    assert.equal(scenario(doubled, 'tier:cloud').replayCostUsd, round6(2 * scenario(m, 'tier:cloud').replayCostUsd));
    assert.equal(buildCompareMatrix(hub, { days: 90 }).totals.requests, 8);
    assert.equal(hub.getSavingsSummary({ days: 365 }).totals.runs, before, 'read-only');
    const page = hub.getLedgerCompareRows({ days: 30, limit: 2 });
    assert.equal(page.truncated, true);
    assert.equal(page.rows.length, 2);
    assert.ok(page.rows[0].createdAt <= page.rows[1].createdAt, 'oldest-first');
  } finally {
    hub.close();
  }
});
const round6 = (n) => Math.round(n * 1e6) / 1e6;

test('v1.6.0 hub: pre-v1.6 database is migrated in place; old rows group as unknown model with no latency', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v160-mig-'));
  const dbPath = path.join(dir, 'old.db');
  try {
    const old = new DatabaseSync(dbPath);
    old.exec(`CREATE TABLE savings_ledger (id INTEGER PRIMARY KEY AUTOINCREMENT, workspace TEXT NOT NULL DEFAULT 'default', agent_id TEXT NOT NULL DEFAULT '',
      provider TEXT NOT NULL DEFAULT '', tier TEXT NOT NULL, task_type TEXT NOT NULL DEFAULT 'routine', input_tokens_est INTEGER NOT NULL DEFAULT 0,
      output_tokens_est INTEGER NOT NULL DEFAULT 0, actual_cost_usd REAL NOT NULL DEFAULT 0, estimated_cloud_cost_usd REAL NOT NULL DEFAULT 0,
      saved_usd REAL NOT NULL DEFAULT 0, notes TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL)`);
    old.prepare(`INSERT INTO savings_ledger (tier, provider, actual_cost_usd, created_at) VALUES ('cloud', 'claude', 0.5, ?)`).run(new Date(NOW - HOUR).toISOString());
    // A raw pre-migration database also works as a source.
    const raw = buildCompareMatrix(old, {}, { now: () => NOW });
    assert.equal(raw.totals.requests, 1);
    assert.equal(raw.rows[0].model, 'unknown');
    old.close();
    const { hub } = makeHub(dbPath);
    try {
      const m = buildCompareMatrix(hub);
      assert.equal(m.rows.length, 1);
      assert.deepEqual([m.rows[0].provider, m.rows[0].model, m.rows[0].p95LatencyMs, m.rows[0].successRatePct], ['claude', 'unknown', null, 100]);
    } finally {
      hub.close();
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('v1.6.0 hub: a raw node:sqlite database (migrated schema) works with observed rates only', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v160-raw-'));
  const dbPath = path.join(dir, 'relay.db');
  try {
    const { hub, clock } = makeHub(dbPath);
    try {
      seedLedger(hub, clock);
    } finally {
      hub.close();
    }
    const db = new DatabaseSync(dbPath, { readOnly: true });
    try {
      const m = buildCompareMatrix(db, { sort: 'p95' }, { now: () => NOW });
      assert.equal(m.totals.requests, 7);
      assert.equal(m.totals.p95LatencyMs, 4000);
      assert.equal(m.sort, 'p95');
      assert.equal(scenario(m, 'tier:cloud').rateSource, 'observed');
      assert.equal(findRow(m, EVIL_MODEL).fallbackCount, 1);
      assert.throws(() => buildCompareMatrix(null), /requires an AgentRelay hub or a SQLite database/);
    } finally {
      db.close();
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('v1.6.0 providers: routed local completions record the model, a real latency and fallback=false', async () => {
  const { hub } = makeHub();
  try {
    const fetchImpl = async () => new Response(JSON.stringify({ choices: [{ text: 'summary' }] }), { status: 200, headers: { 'Content-Type': 'application/json' } });
    const out = await runRoutineCompletion({ prompt: 'summarize', local: { baseUrl: 'http://127.0.0.1:1234', model: 'qwen3.5-9b' }, fetchImpl, hub });
    assert.equal(out.tier, 'local');
    assert.equal(out.ledgerEntry.model, 'qwen3.5-9b');
    assert.equal(typeof out.ledgerEntry.latencyMs, 'number');
    assert.ok(out.ledgerEntry.latencyMs >= 0);
    assert.equal(out.ledgerEntry.fallback, false);
    assert.equal(buildCompareMatrix(hub).rows[0].latencySamples, 1);
  } finally {
    hub.close();
  }
});

/* ========================================================================= */
/* 3. Renderers                                                               */
/* ========================================================================= */

test('v1.6.0 compare: Markdown — summary, matrix, what-if; hostile provider / model / workspace escaped', () => {
  const rows = [...fixtureRows(), row(1, 'overflow', '<img src=x onerror=alert(1)>', 'a|b`c*_[x]', { cost: 0.001, workspace: EVIL_WS })];
  const md = formatCompareMarkdown(matrix(rows, { pricing: DEFAULT_BUDGET }));
  assert.match(md, /^# AgentRelay Model Cost & Latency Matrix\n/);
  assert.match(md, /- \*\*Latency:\*\* p50 300 ms · p95 5000 ms · avg 1167 ms \(7 sample\(s\), nearest-rank\)|p50 \d+ ms/);
  assert.match(md, /## Matrix/);
  assert.match(md, /## What-if replay/);
  assert.match(md, /\| All on Tier 1 free local \(cheapest\) \| free \| \$0\.0000 \|/);
  assert.match(md, /\| Tier 3 primary cloud \| anthropic \| opus \| 1 \| 100\.00% \|/);
  assert.doesNotMatch(md, /(^|[^\\])<img/);
  assert.match(md, /\\<img src=x onerror=alert\(1\)\\>/);
  assert.match(md, /a\\\|b\\`c\\\*\\_\\\[x\\\]/);
  const empty = formatCompareMarkdown(matrix([]));
  assert.match(empty, /_No ledger entries in this window\._/);
  assert.match(empty, /p50 n\/a · p95 n\/a/);
});

test('v1.6.0 compare: JSON renderer round-trips the full matrix', () => {
  const m = matrix(fixtureRows(), { pricing: DEFAULT_BUDGET, sort: 'p95' });
  const json = formatCompareJson(m);
  assert.ok(json.endsWith('\n'));
  assert.deepEqual(JSON.parse(json), m);
  assert.equal(JSON.parse(json).percentileMethod, 'nearest-rank');
});

test('v1.6.0 compare: CSV is RFC 4180 and formula-safe for =, +, -, @, TAB and CR prefixes', () => {
  const triggers = ['=1+1', '+SUM(A1)', '-2+3', '@SUM(A1)', '\tcmd', '\rcmd', ' =x', '＝full'];
  const rows = triggers.map((t, i) => row(1, 'cloud', `prov${i}`, `m${i}`, { cost: 0.001 * (i + 1) }));
  rows.push(row(1, 'overflow', '=evil()', 'safe "quoted", model', { cost: 0.5, workspace: '=ws' }));
  rows.push(row(1, 'overflow', 'p', '\t=trimmed', { cost: 0.0001 }));
  const computed = matrix(rows, { pricing: DEFAULT_BUDGET });
  assert.ok(computed.rows.some((r) => r.model === '=trimmed'), 'ledger labels are trimmed, then still neutralized below');
  // The renderer must be safe even for un-normalized input: inject the raw triggers straight into the matrix.
  const crafted = { ...computed, rows: computed.rows.map((r) => (/^m\d$/.test(r.model) ? { ...r, model: triggers[Number(r.model.slice(1))] } : r)) };
  const csv = formatCompareCsv(crafted);
  assert.match(csv, /^"section","label","tier","provider","model","requests",/);
  assert.ok(csv.endsWith('\r\n'));
  const parsed = parseCsv(csv);
  const header = parsed[0];
  const modelCol = header.indexOf('model');
  const providerCol = header.indexOf('provider');
  assert.equal(header.length, 20);
  for (const r of parsed) assert.equal(r.length, header.length, 'every record has every column');
  const cells = parsed.slice(1).flatMap((r) => [r[modelCol], r[providerCol], r[1]]);
  for (const c of cells) assert.doesNotMatch(c, /^[=+\-@\t\r]/, `cell neutralized: ${JSON.stringify(c)}`);
  for (const t of triggers) assert.ok(cells.includes(`'${t}`), `trigger ${JSON.stringify(t)} prefixed with '`);
  assert.ok(cells.includes("'=trimmed"));
  assert.ok(cells.includes('safe "quoted", model'), 'quotes and commas survive RFC 4180 round-trip');
  assert.ok(cells.includes("'=evil()"));
  assert.ok(csv.includes('"safe ""quoted"", model"'));
  const sections = parsed.slice(1).map((r) => r[0]);
  assert.equal(sections[0], 'total');
  assert.ok(sections.includes('model') && sections.includes('whatif'));
  // Numbers stay bare (never quoted) so spreadsheets keep them numeric.
  assert.match(csv, /"total","workspace all","all","all","all",10,/);
  assert.match(formatCompareCsv(matrix(rows, { workspace: '=ws' })), /"total","workspace =ws",/, 'label cell starts with text, never a trigger');
});

/* ========================================================================= */
/* 4. CLI                                                                     */
/* ========================================================================= */

test('v1.6.0 CLI: agentrelay compare --days / --workspace / --sort with --json, --markdown (default), --csv, --out', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v160-cli-'));
  const dbPath = path.join(dir, 'relay.db');
  const run = (args) => {
    const r = spawnSync(process.execPath, [CLI_PATH, 'compare', ...args, '--db', dbPath], { encoding: 'utf8' });
    assert.equal(r.status, 0, `${args.join(' ')}: ${r.stderr}`);
    return r.stdout;
  };
  try {
    const seed = createHub({ dbPath });
    try {
      seed.logSavings({ workspace: 'alpha', tier: 'local', provider: 'lm-studio', model: 'qwen3.5-9b', latencyMs: 100, inputTokensEst: 100 });
      seed.logSavings({ workspace: 'alpha', tier: 'local', provider: 'lm-studio', model: 'qwen3.5-9b', latencyMs: 300, inputTokensEst: 100 });
      seed.logSavings({ workspace: 'beta', tier: 'cloud', provider: 'claude', model: 'opus', actualCostUsd: 0.4, latencyMs: 5000, inputTokensEst: 100 });
      seed.logSavings({ workspace: EVIL_WS, tier: 'overflow', provider: 'openrouter', model: EVIL_MODEL, actualCostUsd: 0.02, latencyMs: 900, fallback: true, inputTokensEst: 100 });
    } finally {
      seed.close();
    }
    const json = JSON.parse(run(['--json']));
    assert.equal(json.format, COMPARE_FORMAT);
    assert.equal(json.days, 30);
    assert.equal(json.totals.requests, 4);
    assert.deepEqual(json.rows.map((r) => r.model), ['opus', EVIL_MODEL, 'qwen3.5-9b']);
    assert.deepEqual(JSON.parse(run(['--json', '--sort', 'requests'])).rows.map((r) => r.model)[0], 'qwen3.5-9b');
    assert.deepEqual(JSON.parse(run(['--json', '--sort=p95'])).rows.map((r) => r.model), ['opus', EVIL_MODEL, 'qwen3.5-9b']);
    assert.equal(JSON.parse(run(['--json', '--sort', 'savings'])).sort, 'savings');
    const alpha = JSON.parse(run(['--json', '--workspace', 'alpha', '--days', '365']));
    assert.equal(alpha.workspace, 'alpha');
    assert.equal(alpha.days, 365);
    assert.equal(alpha.totals.requests, 2);
    assert.equal(alpha.totals.p50LatencyMs, 100);

    const md = run(['--markdown', '--workspace', EVIL_WS]);
    assert.match(md, /^# AgentRelay Model Cost & Latency Matrix/);
    assert.doesNotMatch(md, /(^|[^\\])<img/);
    assert.equal(run([]), run(['--markdown']), 'Markdown is the default');

    const csv = run(['--csv']);
    assert.match(csv, /^"section","label","tier","provider","model"/);
    assert.ok(csv.includes(`"'=HYPERLINK(""http://evil.example"",""x"")"`), 'formula neutralized in CLI CSV');
    const outFile = path.join(dir, 'compare.csv');
    assert.match(run(['--csv', '--out', outFile]), /Wrote/);
    assert.equal(fs.readFileSync(outFile, 'utf8'), csv);

    for (const bad of [['--days', '0'], ['--days', '366'], ['--days', 'abc'], ['--sort', 'latency'], ['--workspace', 'x'.repeat(129)], ['--json', '--csv']]) {
      const r = spawnSync(process.execPath, [CLI_PATH, 'compare', ...bad, '--db', dbPath], { encoding: 'utf8' });
      assert.equal(r.status, 1, bad.join(' '));
      assert.match(r.stderr, /must be|Choose only one/);
    }
    const help = spawnSync(process.execPath, [CLI_PATH, 'help'], { encoding: 'utf8' });
    assert.match(help.stdout, /agentrelay compare \[--days 30\] \[--workspace <w>\] \[--sort cost\|requests\|p95\|savings\] \[--json \| --markdown \| --csv\] \[--out file\]/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

/* ========================================================================= */
/* 5. REST API                                                                */
/* ========================================================================= */

test('v1.6.0 REST: GET /api/compare returns the JSON matrix with nosniff + no-store and honours days / workspace / sort', async () => {
  await withServer({}, async (srv) => {
    const res = await fetch(`${srv.url}/api/compare`);
    assert.equal(res.status, 200);
    assert.match(res.headers.get('content-type'), /application\/json/);
    assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(res.headers.get('cache-control'), 'no-store');
    const m = await res.json();
    assert.equal(m.format, COMPARE_FORMAT);
    assert.equal(m.totals.requests, 7);
    assert.equal(m.totals.p95LatencyMs, 4000);
    assert.deepEqual(m.workspaces, [EVIL_WS, 'alpha', 'beta']);

    const q = await (await fetch(`${srv.url}/api/compare?days=90&workspace=beta&sort=requests`)).json();
    assert.equal(q.days, 90);
    assert.equal(q.workspace, 'beta');
    assert.equal(q.sort, 'requests');
    assert.equal(q.totals.requests, 3);
    assert.equal(q.rows[0].p95LatencyMs, 9000);
    assert.equal(q.totals.errorCount, 1);

    const evil = await (await fetch(`${srv.url}/api/compare?workspace=${encodeURIComponent(EVIL_WS)}`)).json();
    assert.equal(evil.workspace, EVIL_WS);
    assert.equal(evil.rows[0].model, EVIL_MODEL, 'hostile names round-trip as JSON data only');
    assert.equal(evil.rows[0].fallbackCount, 1);
  });
});

test('v1.6.0 REST: /api/compare rejects out-of-bounds, malformed, unknown and repeated params with 400 (no stack, no HTML echo)', async () => {
  await withServer({}, async (srv) => {
    const bad = [
      'days=0', 'days=366', 'days=abc', 'days=1.5', 'days=', 'days=%20', 'sort=latency', 'sort=COST%3B', 'sort=%3Cscript%3E',
      `workspace=${'w'.repeat(129)}`, 'workspace=a%0Ab', 'workspace=a%00b', 'workspace=a%7Fb',
      'days=7&days=30', 'sort=cost&sort=p95', 'workspace=a&workspace=b', 'format=csv', 'callback=x',
    ];
    for (const qs of bad) {
      const res = await fetch(`${srv.url}/api/compare?${qs}`);
      if (qs === 'days=') {
        // A blank value means "use the default", exactly like the other read-only endpoints.
        assert.equal(res.status, 200, qs);
        continue;
      }
      assert.equal(res.status, 400, qs);
      assert.equal(res.headers.get('cache-control'), 'no-store');
      const body = await res.json();
      assert.match(body.error, /must be|may only be given once|unknown query parameter/, qs);
      assert.doesNotMatch(JSON.stringify(body), /at .*\.mjs|<script/i, 'no stack traces or echoed markup');
    }
    const post = await fetch(`${srv.url}/api/compare`, { method: 'POST', headers: { 'Content-Type': 'application/json', Origin: srv.url }, body: '{}' });
    assert.equal(post.status, 404, 'read-only: no write verbs');
  });
});

test('v1.6.0 REST: /api/compare requires auth when a password is set and enforces the loopback Host check (DNS rebinding)', async () => {
  await withServer({ password: 'pw-v160' }, async (srv) => {
    const locked = await fetch(`${srv.url}/api/compare`);
    assert.equal(locked.status, 401);
    assert.equal((await locked.json()).authRequired, true);
    assert.equal((await fetch(`${srv.url}/api/compare`, { headers: { Authorization: 'Bearer nope' } })).status, 401);
    const ok = await fetch(`${srv.url}/api/compare?sort=p95`, { headers: { Authorization: 'Bearer pw-v160' } });
    assert.equal(ok.status, 200);
    assert.equal((await ok.json()).totals.requests, 7);
    assert.equal((await rawRequest(srv, { path: '/api/compare', host: 'attacker.example' })).status, 403);
    assert.equal((await rawRequest(srv, { path: '/api/compare', host: 'localhost.attacker.example:80' })).status, 403);
  });
});

/* ========================================================================= */
/* 6. Dashboard card: markup, CSP, delegated wiring                           */
/* ========================================================================= */

test('v1.6.0 UI: Model Cost & Latency Matrix card has lookback / workspace / sort controls, Refresh, KPIs and two tables', () => {
  const s = sectionHtml(SECTION);
  assert.match(s, /<h2 id="v160CompareHeading">Model Cost &amp; Latency Matrix<\/h2>/);
  assert.match(s, /<select id="v160CompareDays" data-change-action="compare-days">/);
  assert.match(s, /<select id="v160CompareWorkspace" data-change-action="compare-workspace">\s*<option value="all" selected>All workspaces<\/option>/);
  assert.match(s, /<select id="v160CompareSort" data-change-action="compare-sort-select">/);
  assert.match(s, /<button type="button"[^>]*id="v160CompareRefreshBtn"[^>]*data-action="compare-refresh"[^>]*>Refresh<\/button>/);
  const opts = (id) => {
    const from = s.indexOf(`id="${id}"`);
    return [...s.slice(from, s.indexOf('</select>', from)).matchAll(/<option value="([^"]+)"( selected)?>/g)].map((m) => [m[1], Boolean(m[2])]);
  };
  assert.deepEqual(opts('v160CompareDays'), [['7', false], ['30', true], ['90', false], ['365', false]]);
  assert.deepEqual(opts('v160CompareSort'), [['cost', true], ['requests', false], ['p95', false], ['savings', false]]);
  const sortButtons = [...s.matchAll(/<button type="button" class="v160-sort" data-action="compare-sort" data-sort="(\w+)" aria-pressed="(true|false)">/g)].map((m) => [m[1], m[2]]);
  assert.deepEqual(sortButtons, [['requests', 'false'], ['cost', 'true'], ['p95', 'false'], ['savings', 'false']]);
  const kpis = { v160KpiRequests: 'Requests', v160KpiCost: 'Actual Cost', v160KpiSuccess: 'Success Rate', v160KpiP95: 'p95 Latency', v160KpiSaved: 'Saved vs Cloud', v160KpiCheapest: 'Cheapest Replay' };
  for (const [id, label] of Object.entries(kpis)) assert.match(s, new RegExp(`<span class="v140-kpi-label">${label}</span><span class="v140-kpi-value" id="${id}">`), id);
  const cols = [...s.matchAll(/<th scope="col"[^>]*>(?:<button[^>]*>)?([^<]+)/g)].map((m) => m[1]);
  assert.deepEqual(cols, ['Tier', 'Provider / Model', 'Requests', 'Success', 'Fallbacks', 'Cost', '$/1M Tokens', 'p50', 'p95', 'Savings', 'What-if Scenario', 'Rate Source', 'Replay Cost', 'Savings', 'Savings %']);
  for (const id of ['v160CompareError', 'v160CompareMeta', 'v160CompareRows', 'v160CompareWhatIfRows']) assert.match(s, new RegExp(`id="${id}"`));
  assert.match(s, /id="v160CompareError" role="alert"/);
  assert.ok(html.indexOf('id="v150PaceSection"') < html.indexOf(`id="${SECTION}"`), 'card sits after the pace card');
});

test('v1.6.0 CSP: zero inline on*= handlers / javascript: URLs, still 12 forms, on-disk HTML nonce-free, every innerHTML interpolation escaped', () => {
  for (const chunk of [sectionHtml(SECTION), panelScript.body, html]) {
    assert.deepEqual(chunk.match(/\son[a-z]+\s*=/gi) || [], []);
    assert.deepEqual(chunk.match(/<[a-zA-Z][\w-]*\b[^<>]*?[\s"'/]on[a-z]+\s*=/g) || [], []);
    assert.doesNotMatch(chunk, /javascript:/i);
    assert.doesNotMatch(chunk, /setAttribute\(\s*['"`]on[a-z]+/i);
  }
  assert.doesNotMatch(sectionHtml(SECTION), /<form\b|data-submit-action/);
  assert.equal((html.match(/\sdata-submit-action\s*=\s*"/g) || []).length, 12, 'still exactly 12 delegated forms');
  assert.doesNotMatch(html, /\bnonce\s*=/i);
  assert.doesNotMatch(panelScript.body, /\beval\(|new Function|document\.write|insertAdjacentHTML|outerHTML/);
  // Every innerHTML template interpolation goes through esc(); textContent templates only use formatters.
  const body = panelScript.body;
  const htmlTemplates = body.slice(body.indexOf('function renderWorkspaces'), body.indexOf('renderWorkspaces(m && m.workspaces)'));
  const interps = [...htmlTemplates.matchAll(/\$\{([^}]+)\}/g)].map((m) => m[1].trim());
  assert.ok(interps.length > 20, `found ${interps.length}`);
  for (const expr of interps) {
    assert.ok(/^(esc|usd|pct|int|ms|String)\(|^x\.id === w\.cheapestScenarioId/.test(expr), `interpolation is escaped / formatted: ${expr}`);
  }
  for (const line of body.split('\n').filter((l) => l.includes('.innerHTML ='))) {
    assert.match(line, /\$\('v160Compare(Workspace|Rows|WhatIfRows)'\)\.innerHTML =|select\.innerHTML =/, line.trim());
  }
});

test('v1.6.0 dispatcher: compare-* actions are handled only in the nonce-ready panel script via addEventListener', () => {
  assert.ok(panelScript, 'v160ComparePanelScript exists');
  for (const name of ['compare-refresh', 'compare-sort']) {
    assert.match(html, new RegExp(`data-action="${name}"`));
    assert.ok(panelScript.body.includes(`=== '${name}'`), `${name} handled`);
  }
  for (const name of ['compare-days', 'compare-workspace', 'compare-sort-select']) {
    assert.match(html, new RegExp(`data-change-action="${name}"`));
    assert.ok(panelScript.body.includes(`=== '${name}'`), `${name} handled`);
  }
  for (const name of ['compare-refresh', 'compare-sort', 'compare-days', 'compare-workspace', 'compare-sort-select']) {
    assert.ok(!mainScript.body.includes(`'${name}'`), `${name} not in the main dispatcher tables`);
  }
  assert.match(panelScript.body, /document\.addEventListener\('click'/);
  assert.match(panelScript.body, /document\.addEventListener\('change'/);
  assert.match(panelScript.body, /fetch\(url, \{ credentials: 'same-origin'/);
  assert.match(panelScript.body, /`\/api\/compare\?\$\{params\.toString\(\)\}`/);
  assert.doesNotThrow(() => new vm.Script(panelScript.body, { filename: 'index.html#v160ComparePanelScript' }));
});

/* ========================================================================= */
/* 7. vm sandbox: run the real panel script against a fake DOM                */
/* ========================================================================= */

function fakeDom(fetchImpl) {
  const els = new Map();
  const listeners = {};
  const mkEl = (id) => {
    const classes = new Set();
    const attrs = {};
    return {
      id, innerHTML: '', textContent: '', value: '', dataset: {}, section: SECTION, attrs,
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
  const sortButtons = ['requests', 'cost', 'p95', 'savings'].map((sort) => {
    const th = mkEl(`th-${sort}`);
    const btn = mkEl(`sort-${sort}`);
    btn.dataset = { action: 'compare-sort', sort };
    btn.th = th;
    btn.closest = (sel) => (sel === 'th' ? th : btn);
    return btn;
  });
  el(SECTION).querySelectorAll = () => sortButtons;
  el('v160CompareDays').value = '30';
  el('v160CompareWorkspace').value = 'all';
  el('v160CompareSort').value = 'cost';
  el('v160CompareDays').dataset.changeAction = 'compare-days';
  el('v160CompareWorkspace').dataset.changeAction = 'compare-workspace';
  el('v160CompareSort').dataset.changeAction = 'compare-sort-select';
  const document = { getElementById: el, addEventListener: (type, fn) => (listeners[type] ||= []).push(fn) };
  const fire = (type, target) => {
    const ev = { target, defaultPrevented: false, preventDefault() { this.defaultPrevented = true; } };
    for (const fn of listeners[type] || []) fn(ev);
    return ev;
  };
  return { els: el, sortButtons, listeners, fire, context: { document, fetch: fetchImpl, URLSearchParams, JSON, Number, String, Array, Math, Error, Promise, console } };
}

const flush = () => new Promise((r) => setTimeout(r, 15));
const jsonResponse = (body, status = 200) => ({ ok: status >= 200 && status < 300, status, text: async () => JSON.stringify(body) });
const apiMatrix = (url) => {
  const q = new URL(url, 'http://x').searchParams;
  return computeCompareMatrix({ rows: fixtureRows(), nowMs: NOW, pricing: DEFAULT_BUDGET, days: q.get('days') ?? undefined, workspace: q.get('workspace') ?? undefined, sort: q.get('sort') ?? undefined });
};

async function bootPanel(makeBody = apiMatrix) {
  const calls = [];
  const dom = fakeDom(async (url, opts) => {
    calls.push({ url, opts });
    return jsonResponse(makeBody(url));
  });
  vm.runInNewContext(panelScript.body, dom.context);
  await flush();
  return { dom, calls };
}

test('v1.6.0 render: boots with 30d / cost; KPIs, matrix rows, what-if rows and workspace picker are filled from /api/compare', async () => {
  const { dom, calls } = await bootPanel();
  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, '/api/compare?days=30&sort=cost');
  assert.equal(calls[0].opts.credentials, 'same-origin');
  assert.equal(dom.els('v160KpiRequests').textContent, '7');
  assert.equal(dom.els('v160KpiCost').textContent, '$0.0220');
  assert.equal(dom.els('v160KpiSuccess').textContent, '85.71%');
  assert.equal(dom.els('v160KpiP95').textContent, '5000 ms');
  assert.equal(dom.els('v160KpiSaved').textContent, '$0.2440 (91.73%)');
  assert.equal(dom.els('v160KpiCheapest').textContent, 'All on Tier 1 free local · $0.0000');
  const rows = dom.els('v160CompareRows').innerHTML;
  assert.equal((rows.match(/<tr /g) || []).length, 3);
  assert.ok(rows.startsWith('<tr data-tier="cloud"><td>Tier 3 cloud</td><td><span class="v160-model">anthropic</span> / <span class="v160-model">opus</span></td>'), rows);
  assert.ok(rows.includes('<td class="num">50.00%</td><td class="num">2</td><td class="num">$0.0040</td><td class="num">$1.0000</td><td class="num">1000 ms</td><td class="num">1000 ms</td><td class="num v160-neg">-$0.0100</td>'), rows);
  const whatIf = dom.els('v160CompareWhatIfRows').innerHTML;
  assert.equal((whatIf.match(/<tr /g) || []).length, 7);
  assert.ok(whatIf.includes('<tr data-scenario="tier:local"><td>All on Tier 1 free local <span class="v080-pill ok">cheapest</span></td><td>free</td>'), whatIf);
  assert.equal(dom.els('v160CompareWorkspace').innerHTML, '<option value="all">All workspaces</option><option value="alpha">alpha</option><option value="beta">beta</option>');
  assert.match(dom.els('v160CompareMeta').textContent, /^Last 30 day\(s\) · 7 request\(s\) in 3 group\(s\) · 1 error\(s\) · 2 fallback\(s\) · p50 300 ms · sorted by cost · workspace all\.$/);
  assert.equal(dom.els('v160CompareError').classList.contains('hidden'), true);
  assert.equal(dom.els(SECTION).dataset.loaded, '/api/compare?days=30&sort=cost');
  assert.deepEqual(dom.sortButtons.map((b) => b.attrs['aria-pressed']), ['false', 'true', 'false', 'false']);
  assert.equal(dom.sortButtons[1].th.attrs['aria-sort'], 'descending');
});

test('v1.6.0 controls: days / workspace / sort select and sortable headers rebuild a bounded URL; tampered values fall back', async () => {
  const { dom, calls } = await bootPanel();
  const change = async (id, value) => {
    dom.els(id).value = value;
    dom.fire('change', dom.els(id));
    await flush();
    return calls.at(-1).url;
  };
  const clickSort = async (i) => {
    dom.fire('click', dom.sortButtons[i]);
    await flush();
    return calls.at(-1).url;
  };
  assert.equal(await change('v160CompareDays', '90'), '/api/compare?days=90&sort=cost');
  assert.equal(await change('v160CompareSort', 'requests'), '/api/compare?days=90&sort=requests');
  assert.equal(await clickSort(2), '/api/compare?days=90&sort=p95', 'clicking the p95 header sorts by p95');
  assert.equal(dom.els('v160CompareSort').value, 'p95', 'header click syncs the select');
  assert.deepEqual(dom.sortButtons.map((b) => b.attrs['aria-pressed']), ['false', 'false', 'true', 'false']);
  assert.equal(dom.sortButtons[1].th.attrs['aria-sort'], undefined);
  assert.equal(await clickSort(3), '/api/compare?days=90&sort=savings');
  assert.equal(await change('v160CompareWorkspace', 'beta'), '/api/compare?days=90&sort=savings&workspace=beta');
  assert.equal(await change('v160CompareWorkspace', 'all'), '/api/compare?days=90&sort=savings');
  // Tampered values never reach the URL.
  assert.equal(await change('v160CompareDays', '30&x=<script>'), '/api/compare?days=30&sort=savings');
  assert.equal(dom.els('v160CompareDays').value, '30');
  assert.equal(await change('v160CompareDays', '366'), '/api/compare?days=30&sort=savings');
  assert.equal(await change('v160CompareSort', 'latency'), '/api/compare?days=30&sort=cost');
  dom.sortButtons[0].dataset.sort = 'evil"><x>';
  assert.equal(await clickSort(0), '/api/compare?days=30&sort=cost', 'tampered header sort falls back to cost');
  dom.sortButtons[0].dataset.sort = 'requests';
  assert.equal(await change('v160CompareWorkspace', 'a&b=<x>'), '/api/compare?days=30&sort=cost&workspace=a%26b%3D%3Cx%3E', 'workspace is URL-encoded');
  assert.equal(await change('v160CompareWorkspace', 'x'.repeat(129)), '/api/compare?days=30&sort=cost', 'over-long workspace → all');
  assert.equal(await change('v160CompareWorkspace', 'a\u0001b'), '/api/compare?days=30&sort=cost', 'control chars → all');
  // Refresh refetches the current state; events outside the card are ignored.
  const n = calls.length;
  dom.fire('click', { section: SECTION, dataset: { action: 'compare-refresh' }, closest() { return this; } });
  await flush();
  assert.equal(calls.length, n + 1);
  assert.equal(calls.at(-1).url, '/api/compare?days=30&sort=cost');
  dom.fire('click', { section: 'elsewhere', dataset: { action: 'compare-refresh' }, closest() { return this; } });
  dom.fire('change', { section: 'elsewhere', value: '7', dataset: { changeAction: 'compare-days' }, closest() { return this; } });
  dom.fire('click', { section: SECTION, dataset: { action: 'pace-refresh' }, closest() { return this; } });
  await flush();
  assert.equal(calls.length, n + 1);
});

test('v1.6.0 escaping: hostile provider / model / workspace / labels / numbers from the API are HTML-escaped or coerced', async () => {
  const base = apiMatrix('/api/compare?days=30');
  const hostile = {
    ...base,
    workspace: EVIL_WS,
    workspaces: [EVIL_WS, `"><iframe src=javascript:alert(3)>`, `a'&"b`],
    rows: [{ ...base.rows[0], tier: '"><svg onload=alert(1)>', provider: '<script>alert(1)</script>', model: '<img src=x onerror=alert(2)>', requests: '<b>9</b>', successRatePct: '<i>', p95LatencyMs: '<svg>', savingsUsd: 'x' }],
    whatIf: { ...base.whatIf, cheapestScenarioId: '<x>', scenarios: [{ id: '"><x onclick=1>', label: '<img src=x onerror=alert(4)>', rateSource: '<u>', replayCostUsd: '<b>', savingsUsd: -1, savingsPct: 'y' }] },
  };
  const { dom } = await bootPanel(() => hostile);
  const rows = dom.els('v160CompareRows').innerHTML;
  assert.ok(rows.includes('data-tier="&quot;&gt;&lt;svg onload=alert(1)&gt;"'), rows);
  assert.ok(rows.includes('<td>Unknown tier</td>'), 'unknown tier label is allow-listed');
  assert.ok(rows.includes('&lt;script&gt;alert(1)&lt;/script&gt;'));
  assert.ok(rows.includes('&lt;img src=x onerror=alert(2)&gt;'));
  assert.ok(rows.includes('<td class="num">0</td><td class="num">0.00%</td>'), 'numbers are coerced');
  assert.ok(rows.includes('<td class="num">n/a</td>'), 'non-numeric latency → n/a');
  const whatIf = dom.els('v160CompareWhatIfRows').innerHTML;
  assert.ok(whatIf.includes('data-scenario="&quot;&gt;&lt;x onclick=1&gt;"'));
  assert.ok(whatIf.includes('&lt;img src=x onerror=alert(4)&gt;'));
  const ws = dom.els('v160CompareWorkspace').innerHTML;
  assert.ok(ws.includes('<option value="&lt;img src=x onerror=alert(1)&gt;">&lt;img src=x onerror=alert(1)&gt;</option>'), ws);
  assert.ok(ws.includes('a&#39;&amp;&quot;b'));
  for (const out of [rows, whatIf, ws]) assert.doesNotMatch(out, /<(img|script|svg|iframe|b|i|u|x)\b/i, out);
  assert.match(dom.els('v160CompareMeta').textContent, /workspace <img src=x onerror=alert\(1\)>\.$/, 'meta is set via textContent');
});

test('v1.6.0 robustness: stale out-of-order responses dropped; 401 unlock hint; 400 shows a textContent error; empty ledger', async () => {
  const resolvers = [];
  const dom = fakeDom((url) => new Promise((resolve) => resolvers.push({ url, resolve })));
  vm.runInNewContext(panelScript.body, dom.context);
  dom.els('v160CompareSort').value = 'p95';
  dom.fire('change', dom.els('v160CompareSort'));
  assert.deepEqual(resolvers.map((r) => r.url), ['/api/compare?days=30&sort=cost', '/api/compare?days=30&sort=p95']);
  resolvers[1].resolve(jsonResponse(apiMatrix(resolvers[1].url)));
  await flush();
  resolvers[0].resolve(jsonResponse({ ...apiMatrix(resolvers[0].url), totals: { ...apiMatrix(resolvers[0].url).totals, requests: 999 } }));
  await flush();
  assert.equal(dom.els(SECTION).dataset.loaded, '/api/compare?days=30&sort=p95');
  assert.equal(dom.els('v160KpiRequests').textContent, '7', 'late response did not overwrite the newer view');

  const locked = fakeDom(async () => jsonResponse({ error: 'Authentication required' }, 401));
  vm.runInNewContext(panelScript.body, locked.context);
  await flush();
  assert.match(locked.els('v160CompareMeta').textContent, /Unlock the board/);
  assert.equal(locked.els('v160CompareError').classList.contains('hidden'), false, 'error box never shown on 401');

  const broken = fakeDom(async () => jsonResponse({ error: '<b>days must be</b>' }, 400));
  vm.runInNewContext(panelScript.body, broken.context);
  await flush();
  assert.equal(broken.els('v160CompareError').textContent, 'Could not load the cost & latency matrix: <b>days must be</b>');
  assert.equal(broken.els('v160CompareMeta').textContent, 'Cost & latency matrix unavailable.');

  const empty = await bootPanel(() => computeCompareMatrix({ rows: [], nowMs: NOW }));
  assert.equal(empty.dom.els('v160CompareRows').innerHTML, '<tr><td colspan="10">No ledger entries in this window.</td></tr>');
  assert.equal(empty.dom.els('v160CompareWhatIfRows').innerHTML, '<tr><td colspan="5">Nothing to replay yet.</td></tr>');
  assert.equal(empty.dom.els('v160KpiP95').textContent, 'n/a');
  assert.equal(empty.dom.els('v160KpiCheapest').textContent, 'n/a');
});

/* ========================================================================= */
/* 8. Served page                                                             */
/* ========================================================================= */

test('v1.6.0 server: served dashboard carries the card; the panel script gets the per-request nonce; strict CSP', async () => {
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
      assert.match(body, new RegExp(`<script nonce="${nonce.replace(/[+/=]/g, '\\$&')}" id="v160ComparePanelScript">`));
      assert.match(body, /id="v160CompareSection"/);
      assert.deepEqual(body.match(/\son[a-z]+\s*=/gi) || [], []);
      assert.ok(body.match(/<script\b[^>]*>/g).every((t) => t.includes(`nonce="${nonce}"`)), 'every <script> carries the nonce');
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

async function withChromePage(chromePath, url, fn) {
  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v160-chrome-'));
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

test('v1.6.0 headless Chrome: sort headers, sort / days / workspace controls, refresh — zero console errors, CSP violations and 404s', { timeout: 90_000 }, async (t) => {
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
        loaded: document.getElementById('v160CompareSection').dataset.loaded,
        requests: document.getElementById('v160KpiRequests').textContent,
        cost: document.getElementById('v160KpiCost').textContent,
        success: document.getElementById('v160KpiSuccess').textContent,
        p95: document.getElementById('v160KpiP95').textContent,
        models: [...document.querySelectorAll('#v160CompareRows tr')].map((r) => r.querySelectorAll('.v160-model')[1]?.textContent ?? null),
        scenarios: document.querySelectorAll('#v160CompareWhatIfRows tr').length,
        workspaces: [...document.getElementById('v160CompareWorkspace').options].map((o) => o.value),
        pressed: [...document.querySelectorAll('#v160CompareSection [data-action="compare-sort"]')].filter((b) => b.getAttribute('aria-pressed') === 'true').map((b) => b.dataset.sort),
        sortSelect: document.getElementById('v160CompareSort').value,
        injected: document.querySelectorAll('#v160CompareSection img, #v160CompareSection script, #v160CompareSection iframe').length,
        errorHidden: document.getElementById('v160CompareError').classList.contains('hidden'),
      })`;
      const waitLoaded = async (expectLoaded, label) => {
        await until(`document.getElementById('v160CompareSection').dataset.loaded === ${JSON.stringify(expectLoaded)}`, label);
        return evaluate(snapshot);
      };
      const setControl = async (id, value, expectLoaded) => {
        await evaluate(`(() => { const s = document.getElementById(${JSON.stringify(id)}); s.value = ${JSON.stringify(value)}; s.dispatchEvent(new Event('change', { bubbles: true })); })()`);
        return waitLoaded(expectLoaded, `${id}=${value}`);
      };
      const clickSort = async (sort, expectLoaded) => {
        await evaluate(`document.querySelector('#v160CompareSection [data-action="compare-sort"][data-sort="${sort}"]').click()`);
        return waitLoaded(expectLoaded, `sort header ${sort}`);
      };

      const first = await waitLoaded('/api/compare?days=30&sort=cost', 'initial compare load');
      assert.equal(first.requests, '7');
      assert.equal(first.cost, '$0.8200');
      assert.equal(first.success, '85.71%');
      assert.equal(first.p95, '4000 ms');
      assert.deepEqual(first.models, ['opus', EVIL_MODEL, 'qwen3.5-9b']);
      assert.ok(first.scenarios >= 5);
      assert.deepEqual(first.workspaces, ['all', EVIL_WS, 'alpha', 'beta'], 'hostile name is an <option> value, not markup');
      assert.deepEqual(first.pressed, ['cost']);
      assert.equal(first.injected, 0);
      assert.equal(first.errorHidden, true);

      const byRequests = await clickSort('requests', '/api/compare?days=30&sort=requests');
      assert.deepEqual(byRequests.models, ['qwen3.5-9b', 'opus', EVIL_MODEL]);
      assert.deepEqual(byRequests.pressed, ['requests']);
      assert.equal(byRequests.sortSelect, 'requests');

      const byP95 = await setControl('v160CompareSort', 'p95', '/api/compare?days=30&sort=p95');
      assert.deepEqual(byP95.models, ['opus', EVIL_MODEL, 'qwen3.5-9b']);
      assert.deepEqual(byP95.pressed, ['p95']);

      await clickSort('savings', '/api/compare?days=30&sort=savings');

      const evil = await setControl('v160CompareWorkspace', EVIL_WS, `/api/compare?days=30&sort=savings&${new URLSearchParams({ workspace: EVIL_WS })}`);
      assert.equal(evil.requests, '1');
      assert.deepEqual(evil.models, [EVIL_MODEL]);
      assert.equal(evil.injected, 0);

      const year = await setControl('v160CompareDays', '365', `/api/compare?days=365&sort=savings&${new URLSearchParams({ workspace: EVIL_WS })}`);
      assert.equal(year.workspaces[1], EVIL_WS);

      const beta = await setControl('v160CompareWorkspace', 'beta', '/api/compare?days=365&sort=savings&workspace=beta');
      assert.equal(beta.requests, '3', 'the 40-day-old call is inside the 365-day window');

      const before = responses.filter((r) => r.url.includes('/api/compare?days=365')).length;
      await evaluate(`document.getElementById('v160CompareRefreshBtn').click()`);
      await waitFor(() => responses.filter((r) => r.url.includes('/api/compare?days=365')).length > before, 10_000, 'refresh request');

      await new Promise((r) => setTimeout(r, 500));
      assert.ok(responses.some((r) => r.url.includes('/api/compare') && r.status === 200));
      assert.ok(!responses.some((r) => r.status === 404), `zero 404 responses: ${JSON.stringify(responses.filter((r) => r.status >= 400))}`);
      assert.deepEqual(await evaluate('window.__cspViolations'), [], 'zero securitypolicyviolation events');
      assert.equal(await evaluate('window.__xss'), 0, 'hostile names never executed');
      assert.deepEqual(errors, [], 'zero console errors / exceptions / network errors');
      assert.equal(await evaluate(`[...document.scripts].every((s) => s.nonce && s.nonce.length > 0)`), true);
    });
  });
});

/* ========================================================================= */
/* 10. Release                                                                */
/* ========================================================================= */

test('v1.6.0 release: version 1.6.0 everywhere, zero runtime dependencies, README + CHANGELOG updated', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  const [major, minor] = pkg.version.split('.').map(Number);
  assert.ok(major > 1 || (major === 1 && minor >= 6), `version ${pkg.version} is at least 1.6.0`);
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
  assert.match(readme, /## What's new in v1\.6\.0/);
  assert.match(readme, /agentrelay compare/);
  assert.match(readme, /GET \/api\/compare/);
  const changelog = fs.readFileSync(path.join(ROOT, 'CHANGELOG.md'), 'utf8');
  assert.match(changelog, /## \[1\.6\.0\]/);
  assert.ok(changelog.indexOf('[1.6.0]') < changelog.indexOf('[1.5.0]'));
});
