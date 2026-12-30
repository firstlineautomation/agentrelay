/**
 * v2.6.0 — Comprehensive test suite for the Routing Policy Benchmark & Misroute-Cost Evaluator:
 *   - Core engine (src/bench.mjs): 24-prompt Golden Benchmark Suite, Historical Ledger Replay Audit,
 *     per-tier Precision/Recall/F1, 3x3 Confusion Matrix, Misroute Cost Leakage (USD),
 *     Savings Capture (%), p50/p95 Routing Engine Latency (µs), Benchmark Grades (PASS/WARN/FAIL),
 *     A/B threshold overrides & automatic invariant enforcement (localMaxChars <= overflowMinChars).
 *   - Security hardening: finite bounds clamping (Infinity/NaN/1e308), secret scrubbing + ANSI/OSC-52
 *     control-char stripping BEFORE 128-char truncation, defangUrls(), strict query allowlist without
 *     reflecting untrusted input, O_NOFOLLOW + 0o600 CLI writes, blank =-syntax rejection on every
 *     valueFlag, chmod 444 read-only SQLite, zero DB creation on invalid/golden runs, SHA-256 CSP hash,
 *     zero innerHTML, null-prototype maps + Object.hasOwn fallbacks ('unknown'/'BENCH'), JSON null guard,
 *     static 500 error without internal detail leakage.
 *   - CLI (agentrelay bench), REST (GET /api/bench), VM sandbox, and real headless google-chrome
 *     verification for both the dashboard card (#v260BenchSection) and standalone file:// HTML report.
 *   - Release checks (2.6.0 everywhere, zero deps, README & CHANGELOG updated).
 */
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
  BENCH_DEFAULT_DAYS,
  BENCH_DEFAULT_LOCAL_MAX_CHARS,
  BENCH_DEFAULT_LOCAL_MAX_OUTPUT_TOKENS,
  BENCH_DEFAULT_OVERFLOW_MIN_CHARS,
  BENCH_DEFAULT_SOURCE,
  BENCH_FORMAT,
  BENCH_GOLDEN_SUITE,
  BENCH_GRADES,
  BENCH_HTML_CSP,
  BENCH_HTML_CSS,
  BENCH_HTML_STYLE_HASH,
  BENCH_MAX_CHARS,
  BENCH_MAX_DAYS,
  BENCH_MAX_OUTPUT_TOKENS,
  BENCH_MAX_ROWS,
  BENCH_MAX_WORKSPACE_LENGTH,
  BENCH_MIN_CHARS,
  BENCH_MIN_DAYS,
  BENCH_MIN_OUTPUT_TOKENS,
  BENCH_QUERY_PARAMS,
  BENCH_SCHEMA_VERSION,
  BENCH_SOURCES,
  BENCH_TIERS,
  buildBenchHtmlReport,
  buildRoutingBenchmark,
  classifyRequest,
  computeRoutingBenchmark,
  formatBenchHtml,
  formatBenchJson,
  formatBenchMarkdown,
  formatBenchText,
  normalizeBenchOptions,
  parseBenchQuery,
} from '../src/bench.mjs';
import {
  computePolicyAdvice,
  formatAdvisorHtml,
  formatAdvisorJson,
  formatAdvisorMarkdown,
  formatAdvisorText,
} from '../src/advisor.mjs';
import { APP_VERSION, createHub } from '../src/hub.mjs';
import { handleMcpRequest } from '../src/mcp.mjs';
import { startServer } from '../src/server.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const CLI = path.join(ROOT, 'bin', 'agentrelay.mjs');
const INDEX_HTML = path.join(ROOT, 'src', 'ui', 'index.html');
const SECTION = 'v260BenchSection';
const SCRIPT_ID = 'v260BenchPanelScript';

const DAY = 86_400_000;
const NOW = Date.parse('2026-12-29T18:00:00.000Z');
const SECRET_KEY = 'sk-or-v1-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
const EVIL_STR = '<img src=x onerror="window.__xss=(window.__xss||0)+1">';

const html = fs.readFileSync(INDEX_HTML, 'utf8');

function extractScript(id) {
  const m = html.match(new RegExp(`<script([^>]*\\bid="${id}"[^>]*)>([\\s\\S]*?)<\\/script>`));
  return m ? { attrs: m[1], body: m[2] } : null;
}
function sectionHtml(id) {
  const m = html.match(new RegExp(`<section[^>]*\\bid="${id}"[\\s\\S]*?<\\/section>`));
  return m ? m[0] : '';
}
const panelScript = extractScript(SCRIPT_ID);

function runCli(args, env = {}) {
  return spawnSync(process.execPath, [CLI, ...args], {
    encoding: 'utf8',
    env: { ...process.env, AGENTRELAY_NO_OPEN: '1', ...env },
  });
}

async function withServer({ password = '', seed } = {}, fn) {
  const hub = createHub({ dbPath: ':memory:' });
  if (seed) seed(hub);
  const srv = await startServer({ hub, host: '127.0.0.1', port: 0, password });
  try {
    return await fn(srv, hub);
  } finally {
    await srv.close();
    hub.close();
  }
}

function rawGet(port, reqPath, headers = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port, path: reqPath, method: 'GET', headers }, (res) => {
      let body = '';
      res.setEncoding('utf8');
      res.on('data', (c) => (body += c));
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body }));
    });
    req.on('error', reject);
    req.end();
  });
}

function findChrome() {
  const candidates = [
    process.env.CHROME_PATH,
    '/usr/bin/google-chrome',
    '/usr/bin/google-chrome-stable',
    '/usr/bin/chromium',
    '/usr/bin/chromium-browser',
  ].filter(Boolean);
  for (const p of candidates) {
    if (fs.existsSync(p)) return p;
  }
  return null;
}

/* ========================================================================= */
/* 1. Constants, Golden Suite Distribution & Strict Validation               */
/* ========================================================================= */

test('v2.6.0 bench: exported vocabulary, bounds, 24-prompt Golden Suite (8/8/8), and SHA-256 CSP hash match', () => {
  assert.equal(BENCH_FORMAT, 'agentrelay-routing-bench');
  assert.equal(BENCH_SCHEMA_VERSION, 1);
  assert.equal(BENCH_MIN_DAYS, 1);
  assert.equal(BENCH_MAX_DAYS, 90);
  assert.equal(BENCH_DEFAULT_DAYS, 30);
  assert.equal(BENCH_MAX_ROWS, 250_000);
  assert.equal(BENCH_MAX_WORKSPACE_LENGTH, 128);
  assert.equal(BENCH_DEFAULT_SOURCE, 'golden');
  assert.equal(BENCH_DEFAULT_LOCAL_MAX_CHARS, 12_000);
  assert.equal(BENCH_DEFAULT_OVERFLOW_MIN_CHARS, 15_000);
  assert.equal(BENCH_DEFAULT_LOCAL_MAX_OUTPUT_TOKENS, 250);
  assert.equal(BENCH_MIN_CHARS, 100);
  assert.equal(BENCH_MAX_CHARS, 1_000_000);
  assert.equal(BENCH_MIN_OUTPUT_TOKENS, 32);
  assert.equal(BENCH_MAX_OUTPUT_TOKENS, 100_000);
  assert.deepEqual(BENCH_SOURCES, ['golden', 'ledger']);
  assert.deepEqual(BENCH_GRADES, ['PASS', 'WARN', 'FAIL']);
  assert.deepEqual(BENCH_TIERS, ['local', 'overflow', 'cloud']);
  assert.deepEqual(BENCH_QUERY_PARAMS, [
    'source',
    'days',
    'workspace',
    'localMaxChars',
    'overflowMinChars',
    'localMaxOutputTokens',
  ]);
  assert.ok(Object.isFrozen(BENCH_SOURCES));
  assert.ok(Object.isFrozen(BENCH_GRADES));
  assert.ok(Object.isFrozen(BENCH_TIERS));
  assert.ok(Object.isFrozen(BENCH_QUERY_PARAMS));
  assert.ok(Object.isFrozen(BENCH_GOLDEN_SUITE));

  // Verify exact 24 prompts: 8 local, 8 overflow, 8 cloud
  assert.equal(BENCH_GOLDEN_SUITE.length, 24);
  const byTier = { local: 0, overflow: 0, cloud: 0 };
  const ids = new Set();
  for (const c of BENCH_GOLDEN_SUITE) {
    assert.ok(Object.isFrozen(c));
    assert.ok(Object.hasOwn(byTier, c.expectedTier));
    byTier[c.expectedTier] += 1;
    assert.ok(!ids.has(c.id), `duplicate golden id ${c.id}`);
    ids.add(c.id);
    assert.ok(c.title.length > 10);
    assert.ok(c.inputChars > 0);
    assert.ok(c.outputTokensEst > 0);
  }
  assert.deepEqual(byTier, { local: 8, overflow: 8, cloud: 8 });

  // Exact SHA-256 CSP hash match for embedded <style> block
  const computedHash = `sha256-${crypto.createHash('sha256').update(BENCH_HTML_CSS, 'utf8').digest('base64')}`;
  assert.equal(BENCH_HTML_STYLE_HASH, computedHash);
  assert.ok(BENCH_HTML_CSP.includes(`default-src 'none'`));
  assert.ok(BENCH_HTML_CSP.includes(`script-src 'none'`));
  assert.ok(BENCH_HTML_CSP.includes(`style-src '${computedHash}'`));
});

test('v2.6.0 bench: normalizeBenchOptions & parseBenchQuery strict allowlist & inverted threshold rejection (400 without reflection)', () => {
  const def = normalizeBenchOptions();
  assert.deepEqual(def, {
    source: 'golden',
    days: 30,
    workspace: null,
    localMaxChars: null,
    overflowMinChars: null,
    localMaxOutputTokens: null,
  });

  const valid = parseBenchQuery(
    new URLSearchParams({
      source: 'ledger',
      days: '14',
      workspace: 'alpha-ws',
      localMaxChars: '8000',
      overflowMinChars: '16000',
      localMaxOutputTokens: '200',
    })
  );
  assert.deepEqual(valid, {
    source: 'ledger',
    days: 14,
    workspace: 'alpha-ws',
    localMaxChars: 8000,
    overflowMinChars: 16000,
    localMaxOutputTokens: 200,
  });

  // Unknown param rejected without echoing untrusted name or value
  const badUnknown = new URLSearchParams({ evilParamXYZ: '<script>boom</script>' });
  assert.throws(
    () => parseBenchQuery(badUnknown),
    (err) => err.statusCode === 400 && !err.message.includes('evilParamXYZ') && !err.message.includes('boom')
  );

  // Duplicate param rejected
  assert.throws(
    () => parseBenchQuery(new URLSearchParams('days=7&days=30')),
    (err) => err.statusCode === 400 && /only be given once/.test(err.message)
  );

  // Inverted thresholds rejected cleanly with 400
  assert.throws(
    () => parseBenchQuery(new URLSearchParams({ localMaxChars: '20000', overflowMinChars: '15000' })),
    (err) => err.statusCode === 400 && /localMaxChars must not exceed overflowMinChars/.test(err.message)
  );

  // Single override conflicting with default policy rejected cleanly with 400 in engine
  assert.throws(
    () => computeRoutingBenchmark({ source: 'golden', localMaxChars: 20_000 }),
    (err) => err.statusCode === 400 && /localMaxChars must not exceed overflowMinChars/.test(err.message)
  );
  assert.throws(
    () => computeRoutingBenchmark({ source: 'golden', overflowMinChars: 8_000 }),
    (err) => err.statusCode === 400 && /localMaxChars must not exceed overflowMinChars/.test(err.message)
  );

  // Out-of-bounds / blank / control-char params rejected without echoing untrusted values
  const invalidCases = [
    { source: 'evil-src-999' },
    { source: '' },
    { days: '' },
    { days: '0' },
    { days: '91' },
    { days: '14.5' },
    { days: 'NaN' },
    { localMaxChars: '' },
    { localMaxChars: '99' },
    { localMaxChars: '1000001' },
    { localMaxChars: '12.5' },
    { overflowMinChars: '' },
    { overflowMinChars: '50' },
    { overflowMinChars: '1000001' },
    { localMaxOutputTokens: '' },
    { localMaxOutputTokens: '31' },
    { localMaxOutputTokens: '100001' },
    { workspace: 'x'.repeat(129) },
    { workspace: `bad\u0007bell` },
    { workspace: `bad\u0085c1` },
    { workspace: `bad\u2028sep` },
    { workspace: `${'a'.repeat(120)}          ` },
  ];
  for (const params of invalidCases) {
    assert.throws(
      () => parseBenchQuery(new URLSearchParams(params)),
      (err) => err.statusCode === 400 && !err.message.includes('evil-src-999')
    );
  }
});

/* ========================================================================= */
/* 2. Real Classifier & Golden Suite Evaluation                              */
/* ========================================================================= */

test('v2.6.0 bench: classifyRequest wraps real router rules and honors Tier 1 local ceilings', () => {
  const localRes = classifyRequest({ title: 'Summarize short note', inputChars: 1200, outputTokensEst: 180 });
  assert.equal(localRes.tier, 'local');
  assert.equal(localRes.taskType, 'routine');

  // Exceeding localMaxOutputTokens spills routine task to overflow
  const outSpill = classifyRequest(
    { title: 'Summarize short note', inputChars: 1200, outputTokensEst: 320 },
    { localMaxOutputTokens: 250 }
  );
  assert.equal(outSpill.tier, 'overflow');
  assert.match(outSpill.reason, /localMaxOutputTokens/);

  // Exceeding localMaxChars spills routine task to overflow
  const charSpill = classifyRequest(
    { title: 'Normalize vendor CSV', inputChars: 13_500, outputTokensEst: 180 },
    { localMaxChars: 12_000, overflowMinChars: 15_000 }
  );
  assert.equal(charSpill.tier, 'overflow');
  assert.match(charSpill.reason, /localMaxChars/);

  // Deep review routes to overflow
  const reviewRes = classifyRequest({ title: 'DFARS compliance audit for RFQ', inputChars: 4000, outputTokensEst: 800 });
  assert.equal(reviewRes.tier, 'overflow');
  assert.equal(reviewRes.taskType, 'deep_review');

  // Long context > 15k chars routes to overflow
  const longRes = classifyRequest({ title: 'Extract CLIN table from solicitation', inputChars: 24_000, outputTokensEst: 600 });
  assert.equal(longRes.tier, 'overflow');
  assert.equal(longRes.taskType, 'long_context');

  // Interactive coding routes to cloud
  const cloudRes = classifyRequest({ title: 'Refactor multi-file codebase', inputChars: 4000, outputTokensEst: 1200 });
  assert.equal(cloudRes.tier, 'cloud');
  assert.equal(cloudRes.taskType, 'interactive_coding');
});

test('v2.6.0 bench: Golden Benchmark Suite achieves 100% PASS under default policy with zero leakage', () => {
  const r = computeRoutingBenchmark({ source: 'golden', nowMs: NOW, appVersion: APP_VERSION });
  assert.equal(r.format, BENCH_FORMAT);
  assert.equal(r.schemaVersion, 1);
  assert.equal(r.source, 'golden');
  assert.equal(r.grade, 'PASS');
  assert.equal(r.summary.totalCases, 24);
  assert.equal(r.summary.correctCount, 24);
  assert.equal(r.summary.misroutedCount, 0);
  assert.equal(r.summary.overRoutedCount, 0);
  assert.equal(r.summary.underRoutedCount, 0);
  assert.equal(r.summary.accuracyPct, 100);
  assert.equal(r.summary.macroF1Pct, 100);
  assert.equal(r.summary.misrouteCostLeakageUsd, 0);
  assert.equal(r.summary.savingsCapturePct, 100);
  assert.ok(r.summary.potentialSavingsUsd > 0);
  assert.equal(r.summary.capturedSavingsUsd, r.summary.potentialSavingsUsd);
  assert.ok(Number.isFinite(r.summary.p50LatencyUs) && r.summary.p50LatencyUs >= 0);
  assert.ok(Number.isFinite(r.summary.p95LatencyUs) && r.summary.p95LatencyUs >= r.summary.p50LatencyUs);

  assert.deepEqual(r.confusionMatrix, {
    local: { local: 8, overflow: 0, cloud: 0 },
    overflow: { local: 0, overflow: 8, cloud: 0 },
    cloud: { local: 0, overflow: 0, cloud: 8 },
  });
  for (const t of BENCH_TIERS) {
    assert.equal(r.perTier[t].support, 8);
    assert.equal(r.perTier[t].predicted, 8);
    assert.equal(r.perTier[t].precisionPct, 100);
    assert.equal(r.perTier[t].recallPct, 100);
    assert.equal(r.perTier[t].f1Pct, 100);
  }
  assert.equal(r.cases.length, 24);
  assert.ok(r.cases.every((c) => c.matched === true && c.misrouteCostUsd === 0));
});

test('v2.6.0 bench: A/B threshold overrides produce WARN and FAIL grades with exact confusion matrix & cost leakage', () => {
  // Tight localMaxOutputTokens = 165 -> 6 of 8 local cases spill to overflow (18/24 = 75.0% -> WARN)
  const warn = computeRoutingBenchmark({ source: 'golden', localMaxOutputTokens: 165, nowMs: NOW });
  assert.equal(warn.policy.overridden, true);
  assert.equal(warn.policy.localMaxOutputTokens, 165);
  assert.equal(warn.summary.correctCount, 18);
  assert.equal(warn.summary.misroutedCount, 6);
  assert.equal(warn.summary.overRoutedCount, 6);
  assert.equal(warn.summary.accuracyPct, 75);
  assert.equal(warn.grade, 'WARN');
  assert.equal(warn.confusionMatrix.local.local, 2);
  assert.equal(warn.confusionMatrix.local.overflow, 6);
  assert.equal(warn.perTier.local.recallPct, 25);
  assert.equal(warn.perTier.local.precisionPct, 100);
  assert.ok(warn.summary.misrouteCostLeakageUsd > 0);
  assert.ok(warn.summary.savingsCapturePct < 100);

  // Ultra-tight localMaxOutputTokens = 100 -> all 8 local cases spill to overflow (16/24 = 66.67% -> FAIL)
  const fail = computeRoutingBenchmark({ source: 'golden', localMaxOutputTokens: 100, nowMs: NOW });
  assert.equal(fail.grade, 'FAIL');
  assert.equal(fail.summary.correctCount, 16);
  assert.equal(fail.summary.misroutedCount, 8);
  assert.equal(fail.summary.accuracyPct, 66.67);
  assert.equal(fail.confusionMatrix.local.local, 0);
  assert.equal(fail.confusionMatrix.local.overflow, 8);
  assert.equal(fail.perTier.local.f1Pct, 0);
  assert.ok(fail.summary.misrouteCostLeakageUsd > warn.summary.misrouteCostLeakageUsd);

  // Tight localMaxChars = 2000 -> 6 of 8 local cases spill to overflow (18/24 = 75% -> WARN)
  const tightChars = computeRoutingBenchmark({ source: 'golden', localMaxChars: 2000, nowMs: NOW });
  assert.equal(tightChars.grade, 'WARN');
  assert.equal(tightChars.confusionMatrix.local.overflow, 6);

  // High overflowMinChars = 40000 with matching localMaxChars = 40000 -> long_context cases < 40k shift
  const highOverflow = computeRoutingBenchmark({
    source: 'golden',
    localMaxChars: 40_000,
    overflowMinChars: 40_000,
    localMaxOutputTokens: 1000,
    nowMs: NOW,
  });
  assert.ok(highOverflow.confusionMatrix.overflow.local >= 3, '3 long_context cases < 40k chars under-routed to local');
  assert.ok(highOverflow.summary.underRoutedCount >= 3);
  assert.ok(highOverflow.summary.accuracyPct < 90);
});

test('v2.6.0 bench: pre-inverted DB routing rules are clamped cleanly when no overrides are passed', () => {
  const r = computeRoutingBenchmark({
    source: 'golden',
    routingRules: { localMaxChars: 50_000, longContextChars: 15_000, localMaxOutputTokens: 250 },
    nowMs: NOW,
  });
  assert.equal(r.policy.localMaxChars, 15_000);
  assert.equal(r.policy.overflowMinChars, 15_000);
  assert.ok(r.policy.localMaxChars <= r.policy.overflowMinChars);
  assert.equal(r.grade, 'PASS');
});

/* ========================================================================= */
/* 3. Historical Ledger Replay Audit & Read-Only SQLite                      */
/* ========================================================================= */

test('v2.6.0 bench: Ledger Replay Audit quantifies Misroute Cost Leakage (USD) & Savings Capture (%)', () => {
  // Optimal ledger -> 100% PASS, $0 leakage
  const optimalRows = [
    { workspace: 'ops', tier: 'local', taskType: 'routine', inputTokens: 600, outputTokens: 180, actualCostUsd: 0, createdAt: NOW - DAY },
    { workspace: 'ops', tier: 'overflow', taskType: 'long_context', inputTokens: 8000, outputTokens: 700, actualCostUsd: 0.0003, createdAt: NOW - 2 * DAY },
    { workspace: 'ops', tier: 'cloud', taskType: 'interactive_coding', inputTokens: 2000, outputTokens: 1200, actualCostUsd: 0.024, createdAt: NOW - 3 * DAY },
  ];
  const opt = computeRoutingBenchmark({ source: 'ledger', rows: optimalRows, days: 30, nowMs: NOW });
  assert.equal(opt.grade, 'PASS');
  assert.equal(opt.summary.accuracyPct, 100);
  assert.equal(opt.summary.misrouteCostLeakageUsd, 0);
  assert.equal(opt.summary.savingsCapturePct, 100);
  assert.equal(opt.confusionMatrix.local.local, 1);
  assert.equal(opt.confusionMatrix.overflow.overflow, 1);
  assert.equal(opt.confusionMatrix.cloud.cloud, 1);

  // Misrouted ledger: 3 routine short-output + 2 large-context sent to cloud, 1 genuine cloud coding
  const leakyRows = [
    { workspace: 'bulk', tier: 'cloud', taskType: 'routine', inputTokens: 800, outputTokens: 150, actualCostUsd: 0.05, estimatedCloudCostUsd: 0.05, createdAt: NOW - DAY },
    { workspace: 'bulk', tier: 'cloud', taskType: 'routine', inputTokens: 900, outputTokens: 180, actualCostUsd: 0.06, estimatedCloudCostUsd: 0.06, createdAt: NOW - 2 * DAY },
    { workspace: 'bulk', tier: 'cloud', taskType: 'routine', inputTokens: 700, outputTokens: 120, actualCostUsd: 0.04, estimatedCloudCostUsd: 0.04, createdAt: NOW - 3 * DAY },
    { workspace: 'bids', tier: 'cloud', taskType: 'long_context', inputTokens: 10_000, outputTokens: 800, actualCostUsd: 0.15, estimatedCloudCostUsd: 0.15, createdAt: NOW - 4 * DAY },
    { workspace: 'bids', tier: 'cloud', taskType: 'deep_review', inputTokens: 3000, outputTokens: 700, actualCostUsd: 0.08, estimatedCloudCostUsd: 0.08, createdAt: NOW - 5 * DAY },
    { workspace: 'core', tier: 'cloud', taskType: 'interactive_coding', inputTokens: 2500, outputTokens: 1100, actualCostUsd: 0.03, estimatedCloudCostUsd: 0.03, createdAt: NOW - 6 * DAY },
  ];
  const leaky = computeRoutingBenchmark({ source: 'ledger', rows: leakyRows, days: 30, nowMs: NOW });
  assert.equal(leaky.grade, 'FAIL');
  assert.equal(leaky.summary.totalCases, 6);
  assert.equal(leaky.summary.correctCount, 1);
  assert.equal(leaky.summary.misroutedCount, 5);
  assert.equal(leaky.summary.overRoutedCount, 5);
  assert.equal(leaky.summary.accuracyPct, 16.67);
  assert.equal(leaky.confusionMatrix.local.cloud, 3);
  assert.equal(leaky.confusionMatrix.overflow.cloud, 2);
  assert.equal(leaky.confusionMatrix.cloud.cloud, 1);
  assert.ok(leaky.summary.misrouteCostLeakageUsd > 0.35, `expected > $0.35 leakage, got ${leaky.summary.misrouteCostLeakageUsd}`);
  assert.ok(leaky.summary.savingsCapturePct < 10);
  // Misroutes sorted highest leakage first in case breakdown
  assert.equal(leaky.cases[0].matched, false);
  assert.ok(leaky.cases[0].misrouteCostUsd >= leaky.cases[1].misrouteCostUsd);
});

test('v2.6.0 bench: empty ledger, workspace filter, lookback bounds, unknown tier & invalid timestamps', () => {
  const empty = computeRoutingBenchmark({ source: 'ledger', rows: [], days: 30, nowMs: NOW });
  assert.equal(empty.grade, 'PASS');
  assert.equal(empty.summary.totalCases, 0);
  assert.equal(empty.summary.accuracyPct, 100);
  assert.equal(empty.summary.misrouteCostLeakageUsd, 0);
  assert.match(empty.advice, /No ledger entries/);

  const rows = [
    { workspace: 'alpha', tier: 'local', taskType: 'routine', inputTokens: 500, outputTokens: 120, actualCostUsd: 0, createdAt: NOW - 2 * DAY },
    { workspace: 'beta', tier: 'bogus-tier', inputTokens: 500, outputTokens: 120, actualCostUsd: 0.05, createdAt: NOW - 2 * DAY },
    { workspace: 'alpha', tier: 'cloud', taskType: 'routine', inputTokens: 500, outputTokens: 120, actualCostUsd: 0.05, createdAt: NOW - 20 * DAY }, // outside 7d
    { workspace: 'alpha', tier: 'local', inputTokens: 500, outputTokens: 120, actualCostUsd: 0, createdAt: 'not-a-date' },
  ];
  const filtered = computeRoutingBenchmark({ source: 'ledger', rows, days: 7, workspace: 'alpha', nowMs: NOW });
  assert.equal(filtered.workspace, 'alpha');
  assert.deepEqual(filtered.workspaces, ['alpha', 'beta']);
  assert.equal(filtered.summary.totalCases, 1);
  assert.equal(filtered.summary.correctCount, 1);

  const betaOnly = computeRoutingBenchmark({ source: 'ledger', rows, days: 7, workspace: 'beta', nowMs: NOW });
  assert.equal(betaOnly.summary.totalCases, 1);
  assert.equal(betaOnly.cases[0].predictedTier, 'cloud'); // unknown tier defaults safely to cloud

  assert.throws(() => buildRoutingBenchmark(null, { source: 'ledger' }), /requires an AgentRelay hub/);
});

test('v2.6.0 bench: read-only SQLite (PRAGMA query_only = ON) via Hub, DatabaseSync, and chmod 444 file', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v260-ro-'));
  const dbFile = path.join(dir, 'relay.db');
  try {
    const hub = createHub({ dbPath: dbFile });
    hub.logSavings({ workspace: 'prod', tier: 'local', taskType: 'routine', inputTokens: 500, outputTokens: 150, actualCostUsd: 0 });
    hub.logSavings({ workspace: 'prod', tier: 'cloud', taskType: 'routine', inputTokens: 900, outputTokens: 160, actualCostUsd: 0.08 });
    const viaHub = buildRoutingBenchmark(hub, { source: 'ledger', days: 30, appVersion: APP_VERSION });
    assert.equal(viaHub.summary.totalCases, 2);
    assert.equal(viaHub.summary.correctCount, 1);
    assert.equal(viaHub.summary.misroutedCount, 1);
    assert.equal(viaHub.grade, 'FAIL'); // 50% < 75%
    hub.close();

    // Raw DatabaseSync preserves caller PRAGMA query_only = 0
    const rawDb = new DatabaseSync(dbFile);
    try {
      assert.equal(Number(rawDb.prepare('PRAGMA query_only').get().query_only), 0);
      const viaRaw = buildRoutingBenchmark(rawDb, { source: 'ledger', days: 30 });
      assert.equal(viaRaw.summary.totalCases, 2);
      assert.equal(Number(rawDb.prepare('PRAGMA query_only').get().query_only), 0);
    } finally {
      rawDb.close();
    }

    // chmod 444 read-only file succeeds cleanly in both golden & ledger modes
    for (const f of [dbFile, `${dbFile}-wal`, `${dbFile}-shm`]) {
      if (fs.existsSync(f)) fs.rmSync(f === dbFile ? path.join(dir, 'noop') : f, { force: true });
    }
    fs.chmodSync(dbFile, 0o444);
    const statBefore = fs.statSync(dbFile);
    const viaPathLedger = buildRoutingBenchmark(dbFile, { source: 'ledger', days: 30 });
    const viaPathGolden = buildRoutingBenchmark(dbFile, { source: 'golden', days: 30 });
    const statAfter = fs.statSync(dbFile);
    assert.equal(viaPathLedger.summary.totalCases, 2);
    assert.equal(viaPathGolden.summary.totalCases, 24);
    assert.equal(statAfter.mtimeMs, statBefore.mtimeMs);
  } finally {
    try {
      fs.chmodSync(dbFile, 0o644);
    } catch {
      /* ignore */
    }
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

/* ========================================================================= */
/* 4. Renderers & Security Hardening                                         */
/* ========================================================================= */

test('v2.6.0 bench: Text, JSON, Markdown, and Airgapped SVG HTML renderers scrub secrets, defang URLs & match SHA-256 CSP', () => {
  const dirtyRows = [
    {
      workspace: `ws_${SECRET_KEY}_https://evil.example.com/p`,
      tier: 'cloud',
      taskType: 'routine',
      inputTokens: 1000,
      outputTokens: 140,
      actualCostUsd: 0.12,
      createdAt: NOW - DAY,
    },
  ];
  const r = computeRoutingBenchmark({ source: 'ledger', rows: dirtyRows, days: 30, nowMs: NOW, appVersion: APP_VERSION });
  const text = formatBenchText(r);
  const json = formatBenchJson(r);
  const md = formatBenchMarkdown(r);
  const doc = formatBenchHtml(r);

  assert.match(text, /AgentRelay Routing Policy Benchmark \[FAIL/);
  assert.match(text, /3x3 Confusion Matrix/);
  assert.doesNotMatch(text, new RegExp(SECRET_KEY));

  assert.doesNotMatch(json, new RegExp(SECRET_KEY));
  assert.equal(JSON.parse(json).format, BENCH_FORMAT);

  assert.match(md, /# AgentRelay Routing Policy Benchmark/);
  assert.match(md, /## 3x3 Confusion Matrix/);
  assert.doesNotMatch(md, new RegExp(SECRET_KEY));

  // Airgapped HTML invariants
  assert.ok(doc.includes(`content="${BENCH_HTML_CSP}"`));
  assert.ok(doc.includes(`<style>${BENCH_HTML_CSS}</style>`));
  assert.ok(doc.includes('id="benchF1Chart"'));
  assert.ok(doc.includes('id="benchConfusionSvg"'));
  assert.doesNotMatch(doc, /<script\b|<form\b|\son[a-z]+\s*=|\sstyle\s*=|https?:\/\/|javascript:/i);
  assert.doesNotMatch(doc, new RegExp(SECRET_KEY));
  assert.ok(doc.includes('https[:]//evil.example.com/p') || doc.includes('REDACTED'));

  // Convenience wrapper buildBenchHtmlReport
  const wrapHtml = buildBenchHtmlReport(null, { source: 'golden', appVersion: APP_VERSION }, { now: () => NOW });
  assert.ok(wrapHtml.includes('AgentRelay Routing Benchmark · PASS'));
  assert.ok(wrapHtml.includes('id="benchF1Chart"'));
});

test('v2.6.0 security #1: finite numeric bounds clamp Infinity/NaN/1e308 in engine AND direct malformed formatBenchHtml()', () => {
  const nastyRows = [
    {
      workspace: 'bad-nums',
      tier: 'cloud',
      taskType: 'routine',
      inputTokens: Number.POSITIVE_INFINITY,
      outputTokens: Number.NaN,
      actualCostUsd: 1e308,
      estimatedCloudCostUsd: Number.POSITIVE_INFINITY,
      createdAt: NOW - DAY,
    },
  ];
  const r = computeRoutingBenchmark({ source: 'ledger', rows: nastyRows, nowMs: NOW });
  const json = formatBenchJson(r);
  assert.doesNotMatch(json, /\bNaN\b|\bInfinity\b/);
  assert.ok(Number.isFinite(r.summary.misrouteCostLeakageUsd));
  assert.ok(r.summary.misrouteCostLeakageUsd <= 1e9);

  // Direct malformed report passed to formatBenchHtml()
  const malformedHtml = formatBenchHtml({
    grade: 'EVIL" onclick="alert(1)',
    source: 'golden',
    lookbackDays: Number.NaN,
    workspace: 'https://leak.test/x',
    advice: `${SECRET_KEY} http://leak.test/a 3d-app://proto/b`,
    policy: { localMaxChars: Number.POSITIVE_INFINITY, overflowMinChars: Number.NaN, localMaxOutputTokens: 1e308 },
    summary: {
      totalCases: Number.NaN,
      correctCount: Number.POSITIVE_INFINITY,
      misroutedCount: -5,
      accuracyPct: 1e308,
      misrouteCostLeakageUsd: Number.POSITIVE_INFINITY,
      optimalCostUsd: Number.NaN,
      actualCostUsd: 1e308,
      savingsCapturePct: Number.NaN,
      p50LatencyUs: Number.POSITIVE_INFINITY,
      p95LatencyUs: Number.NaN,
    },
    perTier: {
      local: { precisionPct: Number.POSITIVE_INFINITY, recallPct: Number.NaN, f1Pct: 1e308, support: Number.NaN, predicted: Number.NaN },
      overflow: { precisionPct: -50, recallPct: 200, f1Pct: Number.NaN },
      cloud: {},
    },
    confusionMatrix: {
      local: { local: Number.POSITIVE_INFINITY, overflow: Number.NaN, cloud: -1 },
    },
    cases: [{ id: EVIL_STR, category: EVIL_STR, title: EVIL_STR, expectedTier: 'local', predictedTier: 'cloud', matched: false, misrouteCostUsd: Number.NaN }],
  });
  assert.doesNotMatch(malformedHtml, /\bNaN\b|\bInfinity\b|https?:\/\/|3d-app:\/\//i);
  assert.doesNotMatch(malformedHtml, /<script\b|<[a-z][^>]*\son[a-z]+\s*=|<[a-z][^>]*\sstyle\s*=/i);
  assert.doesNotMatch(malformedHtml, new RegExp(SECRET_KEY));
  assert.ok(malformedHtml.includes('https[:]//leak.test/x'));
  assert.ok(malformedHtml.includes('3d-app[:]//proto/b'));
});

test('v2.6.0 security #2: secret scrubbing & ANSI/OSC-52 control-char stripping happen BEFORE 128-char truncation', () => {
  const paddedSecretWs = `${'a'.repeat(110)}_${SECRET_KEY}`;
  const ansiWs = `\u001b]52;c;Ym9vbQ==\u0007\u001b[31mred-ws\u001b[0m\u0007\u001b[2J`;
  const rows = [
    { workspace: paddedSecretWs, tier: 'local', taskType: 'routine', inputTokens: 400, outputTokens: 120, actualCostUsd: 0, createdAt: NOW - DAY },
    { workspace: ansiWs, tier: 'cloud', taskType: 'routine', inputTokens: 400, outputTokens: 120, actualCostUsd: 0.04, createdAt: NOW - DAY },
  ];
  const r = computeRoutingBenchmark({ source: 'ledger', rows, nowMs: NOW });
  for (const out of [formatBenchJson(r), formatBenchText(r), formatBenchMarkdown(r), formatBenchHtml(r)]) {
    assert.doesNotMatch(out, /sk-or-v1-/);
    assert.doesNotMatch(out, /\u001b|\u0007/);
    assert.doesNotMatch(out, /Ym9vbQ==/);
    assert.doesNotMatch(out, /\[31m|\[0m|\[2J/);
  }
  assert.ok(r.workspaces.includes('red-ws'));
  // Scrubbed workspace filter matches normalized row workspace consistently
  const wsFiltered = computeRoutingBenchmark({ source: 'ledger', rows, workspace: 'red-ws', nowMs: NOW });
  assert.equal(wsFiltered.summary.totalCases, 1);
  assert.equal(wsFiltered.workspace, 'red-ws');
});

/* ========================================================================= */
/* 5. CLI (agentrelay bench) — Security, Permissions & Functional Checks     */
/* ========================================================================= */

test('v2.6.0 security #3: CLI rejects blank =-syntax on EVERY valueFlag, inverted thresholds, symlinks (O_NOFOLLOW), & never creates DB on invalid/golden runs', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v260-cli-sec-'));
  const ghostDb = path.join(dir, 'should-never-exist.db');
  try {
    // 1. Blank =-syntax rejected for EVERY flag in valueFlags
    const valueFlags = [
      'source',
      'days',
      'workspace',
      'local-max-chars',
      'overflow-min-chars',
      'local-max-output-tokens',
      'html',
      'out',
      'db',
    ];
    for (const flag of valueFlags) {
      const args = flag === 'db' ? ['bench', '--db='] : ['bench', `--${flag}=`, '--db', ghostDb];
      const res = runCli(args);
      assert.equal(res.status, 1, `expected exit 1 for --${flag}=`);
      assert.match(res.stderr, /must be given a value/);
    }

    // 2. Unknown / prototype flags, positionals, conflicting formats, --html + --out mutual exclusion, inverted thresholds
    const badInvocations = [
      ['bench', '--__proto__', '--db', ghostDb],
      ['bench', '--evil-flag', '1', '--db', ghostDb],
      ['bench', 'extra-positional', '--db', ghostDb],
      ['bench', '--json', '--markdown', '--db', ghostDb],
      ['bench', '--html', path.join(dir, 'a.html'), '--out', path.join(dir, 'a.json'), '--db', ghostDb],
      ['bench', '--strict=yes', '--db', ghostDb],
      ['bench', '--local-max-chars', '20000', '--overflow-min-chars', '15000', '--db', ghostDb],
      ['bench', '--local-max-chars', '20000', '--db', ghostDb], // inverted vs default 15000
    ];
    for (const args of badInvocations) {
      const res = runCli(args);
      assert.equal(res.status, 1, `expected exit 1 for ${args.join(' ')}`);
    }

    // 3. Valid golden run with non-existent --db still NEVER creates a DB file
    const okGolden = runCli(['bench', '--source', 'golden', '--json', '--db', ghostDb]);
    assert.equal(okGolden.status, 0);
    assert.equal(fs.existsSync(ghostDb), false, 'golden run must never create DB');

    // 4. Valid ledger run with non-existent --db still NEVER creates a DB file
    const okLedger = runCli(['bench', '--source', 'ledger', '--json', '--db', ghostDb]);
    assert.equal(okLedger.status, 0);
    assert.equal(fs.existsSync(ghostDb), false, 'ledger run on missing DB must never create DB');

    // 5. Symlink rejection (O_NOFOLLOW) on --out and --html
    const targetFile = path.join(dir, 'victim.txt');
    const symOut = path.join(dir, 'sym-out.json');
    const symHtml = path.join(dir, 'sym-out.html');
    fs.writeFileSync(targetFile, 'KEEP_INTACT', 'utf8');
    fs.symlinkSync(targetFile, symOut);
    fs.symlinkSync(targetFile, symHtml);

    const resSymOut = runCli(['bench', '--json', '--out', symOut, '--db', ghostDb]);
    assert.equal(resSymOut.status, 1, 'symlink --out rejected');
    const resSymHtml = runCli(['bench', '--html', symHtml, '--db', ghostDb]);
    assert.equal(resSymHtml.status, 1, 'symlink --html rejected');
    assert.equal(fs.readFileSync(targetFile, 'utf8'), 'KEEP_INTACT');

    // 6. Regular --out and --html files get 0o600 permissions
    const outFile = path.join(dir, 'bench.json');
    const htmlFile = path.join(dir, 'bench.html');
    assert.equal(runCli(['bench', '--json', '--out', outFile, '--db', ghostDb]).status, 0);
    assert.equal(runCli(['bench', '--html', htmlFile, '--db', ghostDb]).status, 0);
    if (process.platform !== 'win32') assert.equal(fs.statSync(outFile).mode & 0o777, 0o600);
    if (process.platform !== 'win32') assert.equal(fs.statSync(htmlFile).mode & 0o777, 0o600);
    assert.equal(fs.existsSync(ghostDb), false, 'still zero DB created');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('v2.6.0 CLI: agentrelay bench supports --text/--json/--markdown/--html/--out/--strict (exit 0 and 2) & chmod 444 read-only DB', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v260-cli-fn-'));
  const dbFile = path.join(dir, 'relay.db');
  try {
    // Seed leaky ledger DB then make it read-only chmod 444
    const hub = createHub({ dbPath: dbFile });
    hub.logSavings({ workspace: 'alpha', tier: 'cloud', taskType: 'routine', inputTokens: 800, outputTokens: 140, actualCostUsd: 0.08 });
    hub.logSavings({ workspace: 'alpha', tier: 'cloud', taskType: 'routine', inputTokens: 900, outputTokens: 150, actualCostUsd: 0.09 });
    hub.close();
    for (const f of [`${dbFile}-wal`, `${dbFile}-shm`]) {
      if (fs.existsSync(f)) fs.rmSync(f, { force: true });
    }
    fs.chmodSync(dbFile, 0o444);

    // Golden --strict -> PASS -> exit 0
    const gPass = runCli(['bench', '--source', 'golden', '--strict', '--json', '--db', dbFile]);
    assert.equal(gPass.status, 0);
    const gJson = JSON.parse(gPass.stdout);
    assert.equal(gJson.grade, 'PASS');
    assert.equal(gJson.summary.accuracyPct, 100);
    assert.equal(gJson.summary.totalCases, 24);

    // Golden WARN (--local-max-output-tokens 165) with --strict -> exit 0 (strict exits 2 only on FAIL)
    const gWarn = runCli(['bench', '--source', 'golden', '--local-max-output-tokens', '165', '--strict', '--json', '--db', dbFile]);
    assert.equal(gWarn.status, 0);
    assert.equal(JSON.parse(gWarn.stdout).grade, 'WARN');

    // Golden FAIL (--local-max-output-tokens 100) with --strict -> exit 2
    const gFail = runCli(['bench', '--source', 'golden', '--local-max-output-tokens', '100', '--strict', '--text', '--db', dbFile]);
    assert.equal(gFail.status, 2);
    assert.match(gFail.stdout, /\[FAIL/);

    // Ledger replay on chmod 444 DB -> FAIL -> exit 2 with --strict
    const lFail = runCli(['bench', '--source', 'ledger', '--days', '30', '--workspace', 'alpha', '--strict', '--markdown', '--db', dbFile]);
    assert.equal(lFail.status, 2);
    assert.match(lFail.stdout, /# AgentRelay Routing Policy Benchmark/);
    assert.match(lFail.stdout, /`FAIL`/);

    // --html combined with --json writes HTML file AND prints JSON to stdout
    const htmlPath = path.join(dir, 'report.html');
    const combo = runCli(['bench', '--source', 'golden', '--html', htmlPath, '--json', '--db', dbFile]);
    assert.equal(combo.status, 0);
    assert.equal(JSON.parse(combo.stdout).grade, 'PASS');
    const writtenHtml = fs.readFileSync(htmlPath, 'utf8');
    assert.ok(writtenHtml.includes(BENCH_HTML_CSP));
    assert.ok(writtenHtml.includes('id="benchF1Chart"'));
    assert.ok(writtenHtml.includes('id="benchConfusionSvg"'));

    // --help mentions agentrelay bench
    const help = runCli(['--help']);
    assert.equal(help.status, 0);
    assert.match(help.stdout, /agentrelay bench /);
  } finally {
    try {
      fs.chmodSync(dbFile, 0o644);
    } catch {
      /* ignore */
    }
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

/* ========================================================================= */
/* 6. REST Endpoint (GET /api/bench)                                         */
/* ========================================================================= */

test('v2.6.0 REST: GET /api/bench security headers, strict query allowlist, auth, Host guard, read-only & static 500', async () => {
  await withServer(
    {
      seed: (hub) => {
        hub.logSavings({ workspace: 'ws-a', tier: 'cloud', taskType: 'routine', inputTokens: 800, outputTokens: 140, actualCostUsd: 0.07 });
        hub.logSavings({ workspace: 'ws-b', tier: 'local', taskType: 'routine', inputTokens: 600, outputTokens: 120, actualCostUsd: 0 });
      },
    },
    async (srv, hub) => {
      const port = Number(new URL(srv.url).port);
      const beforeCount = hub.getSavingsSummary({ days: 30 }).totals.requests;

      // Default golden benchmark
      const res = await rawGet(port, '/api/bench');
      assert.equal(res.status, 200);
      assert.equal(res.headers['x-content-type-options'], 'nosniff');
      assert.equal(res.headers['cache-control'], 'no-store');
      assert.equal(res.headers['x-frame-options'], 'DENY');
      assert.equal(res.headers['referrer-policy'], 'no-referrer');
      assert.equal(res.headers['content-security-policy'], "default-src 'none'; frame-ancestors 'none'");
      const data = JSON.parse(res.body);
      assert.equal(data.format, BENCH_FORMAT);
      assert.equal(data.appVersion, APP_VERSION);
      assert.equal(data.source, 'golden');
      assert.equal(data.grade, 'PASS');
      assert.equal(data.summary.totalCases, 24);

      // Threshold override via query params -> WARN
      const warnRes = await rawGet(port, '/api/bench?source=golden&localMaxOutputTokens=165');
      assert.equal(warnRes.status, 200);
      assert.equal(JSON.parse(warnRes.body).grade, 'WARN');

      // Ledger replay + workspace filter
      const ledgerRes = await rawGet(port, '/api/bench?source=ledger&days=30&workspace=ws-a');
      assert.equal(ledgerRes.status, 200);
      const ledgerData = JSON.parse(ledgerRes.body);
      assert.equal(ledgerData.source, 'ledger');
      assert.equal(ledgerData.workspace, 'ws-a');
      assert.equal(ledgerData.summary.totalCases, 1);
      assert.equal(ledgerData.grade, 'FAIL');

      // Unknown / duplicate / inverted / blank / out-of-bounds params -> 400 without reflecting input
      const bad1 = await rawGet(port, '/api/bench?evilKey=reflectMe999');
      assert.equal(bad1.status, 400);
      assert.ok(!bad1.body.includes('evilKey') && !bad1.body.includes('reflectMe999'));

      const bad2 = await rawGet(port, '/api/bench?localMaxChars=20000&overflowMinChars=15000');
      assert.equal(bad2.status, 400);
      assert.match(bad2.body, /localMaxChars must not exceed overflowMinChars/);

      const bad3 = await rawGet(port, '/api/bench?days=7&days=30');
      assert.equal(bad3.status, 400);

      const bad4 = await rawGet(port, '/api/bench?source=');
      assert.equal(bad4.status, 400);

      // Host header guard blocks non-loopback Host
      const badHost = await rawGet(port, '/api/bench', { Host: 'evil.example.com' });
      assert.equal(badHost.status, 403);

      // Read-only guarantee: ledger count unchanged
      assert.equal(hub.getSavingsSummary({ days: 30 }).totals.requests, beforeCount);

      // Unexpected internal hub error -> static 500 with zero detail leakage
      const orig = hub.getLedgerBenchRows;
      hub.getLedgerBenchRows = () => {
        throw new Error(`SENSITIVE_INTERNAL_SQLITE_PATH_${SECRET_KEY}`);
      };
      try {
        const errRes = await rawGet(port, '/api/bench?source=ledger');
        assert.equal(errRes.status, 500);
        assert.deepEqual(JSON.parse(errRes.body), { error: 'internal bench error' });
        assert.ok(!errRes.body.includes('SENSITIVE_INTERNAL'));
        assert.ok(!errRes.body.includes(SECRET_KEY));
      } finally {
        hub.getLedgerBenchRows = orig;
      }
    }
  );

  // Auth gate when password is enabled
  await withServer({ password: 'secret-bench-password' }, async (srv) => {
    const port = Number(new URL(srv.url).port);
    const unauth = await rawGet(port, '/api/bench');
    assert.equal(unauth.status, 401);
  });
});

/* ========================================================================= */
/* 7. Dashboard HTML, CSP Nonces & VM Sandbox Verification                   */
/* ========================================================================= */

test('v2.6.0 HTML & CSP: #v260BenchSection has zero <form>, zero style=, zero on*=, zero innerHTML, still 13 forms, nonce-free on disk', () => {
  const s = sectionHtml(SECTION);
  assert.ok(s.length > 0, '#v260BenchSection exists');
  assert.ok(panelScript, '#v260BenchPanelScript exists');
  assert.doesNotMatch(s, /<form\b|data-submit-action|\sstyle\s*=|\son[a-z]+\s*=|javascript:|https?:\/\//i);
  assert.doesNotMatch(panelScript.body, /\binnerHTML\b|\bouterHTML\b|insertAdjacentHTML|document\.write/i, 'zero innerHTML sinks');
  assert.doesNotMatch(panelScript.attrs, /\bnonce\s*=/i, 'nonce-free on disk');
  assert.equal((html.match(/<form\s[^>]*>/gi) || []).length, 13, 'still exactly 13 <form> tags total (12 delegated + cold-start)');
  const htmlNoScripts = html.replace(/<script\b[\s\S]*?<\/script>/gi, '');
  assert.equal((htmlNoScripts.match(/<[a-z][^>]*\son[a-z]+\s*=/gi) || []).length, 0, 'zero inline on*= across entire dashboard');
  assert.equal((htmlNoScripts.match(/<[a-z][^>]*\sstyle\s*=/gi) || []).length, 0, 'zero inline style= across entire dashboard');
});

test('v2.6.0 server: served dashboard injects per-request CSP nonce on #v260BenchPanelScript', async () => {
  await withServer({}, async (srv) => {
    const port = Number(new URL(srv.url).port);
    const r1 = await rawGet(port, '/');
    const r2 = await rawGet(port, '/');
    assert.equal(r1.status, 200);
    const n1 = r1.headers['content-security-policy'].match(/'nonce-([^']+)'/)?.[1];
    const n2 = r2.headers['content-security-policy'].match(/'nonce-([^']+)'/)?.[1];
    assert.ok(n1 && n2 && n1 !== n2, 'distinct per-request nonces');
    assert.ok(r1.body.includes(`<script nonce="${n1}" id="${SCRIPT_ID}">`));
    assert.ok(r2.body.includes(`<script nonce="${n2}" id="${SCRIPT_ID}">`));
  });
});

function createMockDom() {
  const byId = new Map();
  const listeners = new Map();
  const makeEl = (tag, id = '') => {
    const attrs = new Map();
    const classes = new Set();
    const el = {
      tagName: tag.toUpperCase(),
      id,
      value: '',
      textContent: '',
      dataset: {},
      children: [],
      get className() {
        return [...classes].join(' ');
      },
      set className(v) {
        classes.clear();
        for (const c of String(v || '').split(/\s+/).filter(Boolean)) classes.add(c);
      },
      classList: {
        add: (c) => classes.add(c),
        remove: (c) => classes.delete(c),
        contains: (c) => classes.has(c),
        toggle: (c, force) => (force === undefined ? (classes.has(c) ? classes.delete(c) : classes.add(c)) : force ? classes.add(c) : classes.delete(c)),
      },
      setAttribute: (k, v) => attrs.set(k, String(v)),
      getAttribute: (k) => attrs.get(k) ?? null,
      appendChild: (child) => {
        el.children.push(child);
        return child;
      },
      replaceChildren: (...nodes) => {
        el.children = [...nodes];
      },
      contains: (node) => node === el || el.children.includes(node),
      closest: (sel) => {
        if (sel === '[data-action]' && el.dataset.action) return el;
        if (sel === '[data-change-action]' && el.dataset.changeAction) return el;
        return null;
      },
    };
    if (id) byId.set(id, el);
    return el;
  };

  const section = makeEl('section', SECTION);
  const srcSel = makeEl('select', 'v260BenchSource');
  srcSel.value = 'golden';
  srcSel.dataset.changeAction = 'v260-bench-source';
  const daysSel = makeEl('select', 'v260BenchDays');
  daysSel.value = '30';
  daysSel.dataset.changeAction = 'v260-bench-days';
  const runBtn = makeEl('button', 'v260BenchRunBtn');
  runBtn.dataset.action = 'v260-bench-run';
  section.children.push(srcSel, daysSel, runBtn);

  for (const id of [
    'v260BenchError',
    'v260BenchGrade',
    'v260BenchSourcePill',
    'v260BenchLatencyPill',
    'v260BenchMeta',
    'v260KpiAccuracy',
    'v260KpiLocalF1',
    'v260KpiOverflowF1',
    'v260KpiCloudF1',
    'v260KpiLeakage',
    'v260KpiCapture',
    'v260BenchMatrixRows',
    'v260BenchCaseRows',
  ]) {
    makeEl('div', id);
  }
  byId.get('v260BenchError').classList.add('hidden');

  const document = {
    getElementById: (id) => byId.get(id) || null,
    createElement: (tag) => makeEl(tag),
    addEventListener: (type, fn) => {
      if (!listeners.has(type)) listeners.set(type, []);
      listeners.get(type).push(fn);
    },
    dispatch: (type, target) => {
      for (const fn of listeners.get(type) || []) fn({ target });
    },
  };
  return { document, byId };
}

test('v2.6.0 VM sandbox: #v260BenchPanelScript neutralizes prototype keys, clamps Infinity/NaN, handles JSON null, drops stale responses & handles 401', async () => {
  const { document, byId } = createMockDom();
  const queue = [];
  const requestedUrls = [];
  const fetchMock = (url) => {
    requestedUrls.push(url);
    return new Promise((resolve) => queue.push(resolve));
  };

  vm.runInNewContext(panelScript.body, { document, fetch: fetchMock, URLSearchParams, Object, Array, Number, String, Boolean, Math, Error });
  assert.equal(requestedUrls.length, 1);
  assert.equal(requestedUrls[0], '/api/bench?source=golden&days=30');

  // Trigger a second request before first resolves to verify stale-response dropping
  byId.get('v260BenchSource').value = 'ledger';
  document.dispatch('change', byId.get('v260BenchSource'));
  assert.equal(requestedUrls[1], '/api/bench?source=ledger&days=30');

  // Resolve second request with adversarial prototype keys & non-finite numbers
  queue[1]({
    ok: true,
    status: 200,
    text: async () =>
      JSON.stringify({
        format: BENCH_FORMAT,
        grade: 'constructor',
        source: '__proto__',
        advice: 'safe',
        policy: { localMaxChars: Number.NaN, overflowMinChars: Number.POSITIVE_INFINITY, localMaxOutputTokens: 250 },
        summary: {
          totalCases: 2,
          correctCount: 1,
          accuracyPct: Number.POSITIVE_INFINITY,
          misrouteCostLeakageUsd: Number.NaN,
          savingsCapturePct: -10,
          p50LatencyUs: Number.NaN,
          p95LatencyUs: Number.POSITIVE_INFINITY,
        },
        perTier: {
          local: { precisionPct: Number.NaN, recallPct: 100, f1Pct: 100 },
          overflow: { precisionPct: 50, recallPct: 50, f1Pct: 50 },
          cloud: { precisionPct: 0, recallPct: 0, f1Pct: 0 },
        },
        confusionMatrix: {
          local: { local: 1, overflow: 0, cloud: 0 },
          overflow: { local: 0, overflow: 1, cloud: 0 },
          cloud: { local: 0, overflow: 0, cloud: 0 },
        },
        cases: [
          {
            id: '__proto__<script>',
            category: 'constructor',
            title: EVIL_STR,
            expectedTier: 'toString',
            predictedTier: '__proto__',
            matched: false,
            misrouteCostUsd: Number.NaN,
          },
          {
            id: 'L01',
            category: 'bulk_summary',
            title: 'Valid case',
            expectedTier: 'local',
            predictedTier: 'local',
            matched: true,
            misrouteCostUsd: 0,
          },
        ],
      }),
  });
  await new Promise((r) => setTimeout(r, 20));

  // Now resolve stale first request — must be ignored!
  queue[0]({
    ok: true,
    status: 200,
    text: async () => JSON.stringify({ format: BENCH_FORMAT, grade: 'FAIL', summary: { accuracyPct: 1 } }),
  });
  await new Promise((r) => setTimeout(r, 20));

  assert.equal(byId.get('v260BenchGrade').className, 'v260-grade pass', 'prototype grade fell back to PASS');
  assert.equal(byId.get('v260KpiAccuracy').textContent, '0.0%');
  assert.equal(byId.get('v260KpiLeakage').textContent, '$0.0000');
  assert.equal(byId.get('v260KpiCapture').textContent, '0.0%');
  assert.equal(byId.get('v260BenchMatrixRows').children.length, 3);
  const caseRows = byId.get('v260BenchCaseRows').children;
  assert.equal(caseRows.length, 2);
  assert.equal(caseRows[0].getAttribute('data-bench-case'), 'BENCH', 'invalid/prototype id fell back to BENCH');
  assert.equal(caseRows[0].children[1].children[0].textContent, 'unknown', 'prototype category fell back to unknown');
  assert.equal(caseRows[0].children[2].textContent, 'unknown', 'prototype expectedTier fell back to unknown');
  assert.equal(caseRows[0].children[3].textContent, 'unknown', 'prototype predictedTier fell back to unknown');
  assert.equal(caseRows[1].getAttribute('data-bench-case'), 'L01');
  assert.equal(caseRows[1].children[1].children[0].textContent, 'bulk_summary');

  // Test JSON `null` response guard (must not throw TypeError)
  document.dispatch('click', byId.get('v260BenchRunBtn'));
  queue[2]({ ok: true, status: 200, text: async () => 'null' });
  await new Promise((r) => setTimeout(r, 20));
  assert.match(byId.get('v260BenchError').textContent, /unexpected response/);
  assert.equal(byId.get('v260BenchError').classList.contains('hidden'), false);

  // Test 401 unlock handling
  document.dispatch('click', byId.get('v260BenchRunBtn'));
  queue[3]({ ok: false, status: 401, text: async () => JSON.stringify({ error: 'Unauthorized' }) });
  await new Promise((r) => setTimeout(r, 20));
  assert.match(byId.get('v260BenchMeta').textContent, /Unlock the board/);

  // Test invalid control values clamped back to defaults
  byId.get('v260BenchSource').value = 'evil';
  document.dispatch('change', byId.get('v260BenchSource'));
  assert.equal(byId.get('v260BenchSource').value, 'golden');
  byId.get('v260BenchDays').value = '999';
  document.dispatch('change', byId.get('v260BenchDays'));
  assert.equal(byId.get('v260BenchDays').value, '30');
});

/* ========================================================================= */
/* 8. Real Headless Chrome Verification (Dashboard Card + file:// HTML)      */
/* ========================================================================= */

async function waitFor(fn, timeoutMs = 15_000, label = 'condition') {
  const deadline = Date.now() + timeoutMs;
  let last;
  while (Date.now() < deadline) {
    try {
      last = await fn();
      if (last) return last;
    } catch {
      /* keep waiting */
    }
    await new Promise((r) => setTimeout(r, 120));
  }
  throw new Error(`Timed out waiting for ${label} (last=${JSON.stringify(last)})`);
}

async function withChromePage(chromePath, url, fn) {
  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v260-chrome-'));
  const proc = spawn(
    chromePath,
    [
      '--headless=new',
      '--no-sandbox',
      '--disable-gpu',
      '--disable-dev-shm-usage',
      '--remote-debugging-port=0',
      `--user-data-dir=${userDataDir}`,
      'about:blank',
    ],
    { stdio: ['ignore', 'pipe', 'pipe'] }
  );
  let stderrBuf = '';
  proc.stderr.on('data', (c) => (stderrBuf += c.toString('utf8')));
  let ws;
  try {
    const portMatch = await waitFor(() => stderrBuf.match(/DevTools listening on ws:\/\/127\.0\.0\.1:(\d+)\//), 15_000, 'DevTools port');
    const debugPort = Number(portMatch[1]);
    const targets = await waitFor(async () => {
      const r = await rawGet(debugPort, '/json/list');
      const list = JSON.parse(r.body);
      return list.find((t) => t.type === 'page' && t.webSocketDebuggerUrl);
    }, 10_000, 'page target');

    ws = new WebSocket(targets.webSocketDebuggerUrl);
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
    ws.onmessage = (evt) => {
      const msg = JSON.parse(String(evt.data));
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

test('v2.6.0 headless Chrome: Routing Benchmark card controls, Confusion Matrix & Case Breakdown — zero CSP/console/404/third-party/XSS errors', { timeout: 90_000 }, async (t) => {
  const chromePath = findChrome();
  if (!chromePath) {
    t.diagnostic('Chrome not found (set CHROME_PATH); browser verification skipped');
    return;
  }
  t.diagnostic(`using ${chromePath}`);
  await withServer(
    {
      seed: (hub) => {
        hub.logSavings({ workspace: EVIL_STR, tier: 'cloud', taskType: 'routine', inputTokens: 900, outputTokens: 150, actualCostUsd: 0.12 });
        hub.logSavings({ workspace: 'prod', tier: 'local', taskType: 'routine', inputTokens: 700, outputTokens: 130, actualCostUsd: 0 });
      },
    },
    async (srv) => {
      await withChromePage(chromePath, srv.url, async ({ evaluate, until, errors, responses, requests }) => {
        const waitLoaded = async (expectedUrl, label) => {
          await until(`document.getElementById('${SECTION}').dataset.loaded === ${JSON.stringify(expectedUrl)}`, label);
          return evaluate(`({
            grade: document.getElementById('v260BenchGrade').textContent,
            gradeClass: document.getElementById('v260BenchGrade').className,
            accuracy: document.getElementById('v260KpiAccuracy').textContent,
            localF1: document.getElementById('v260KpiLocalF1').textContent,
            overflowF1: document.getElementById('v260KpiOverflowF1').textContent,
            cloudF1: document.getElementById('v260KpiCloudF1').textContent,
            leakage: document.getElementById('v260KpiLeakage').textContent,
            capture: document.getElementById('v260KpiCapture').textContent,
            matrixRows: document.querySelectorAll('#v260BenchMatrixRows tr[data-bench-tier]').length,
            caseRows: document.querySelectorAll('#v260BenchCaseRows tr[data-bench-case]').length,
            errorHidden: document.getElementById('v260BenchError').classList.contains('hidden'),
            noFormsOrStyle: document.querySelectorAll('#${SECTION} form, #${SECTION} [style]').length,
            noInjectedImg: document.querySelectorAll('#${SECTION} img').length,
          })`);
        };

        // 1. Initial load: Golden Suite (24 prompts -> 100.0% PASS)
        const initial = await waitLoaded('/api/bench?source=golden&days=30', 'initial golden bench load');
        assert.match(initial.grade, /^PASS · 100\.0%/);
        assert.equal(initial.gradeClass, 'v260-grade pass');
        assert.equal(initial.accuracy, '100.0%');
        assert.equal(initial.localF1, '100.0%');
        assert.equal(initial.overflowF1, '100.0%');
        assert.equal(initial.cloudF1, '100.0%');
        assert.equal(initial.leakage, '$0.0000');
        assert.equal(initial.capture, '100.0%');
        assert.equal(initial.matrixRows, 3);
        assert.equal(initial.caseRows, 24);
        assert.equal(initial.errorHidden, true);
        assert.equal(initial.noFormsOrStyle, 0);
        assert.equal(initial.noInjectedImg, 0);

        // 2. Switch to Ledger Replay Audit -> 1/2 exact (50.0% FAIL) + XSS workspace safely escaped
        await evaluate(`(() => { const s = document.getElementById('v260BenchSource'); s.value = 'ledger'; s.dispatchEvent(new Event('change', { bubbles: true })); })()`);
        const ledger = await waitLoaded('/api/bench?source=ledger&days=30', 'ledger replay load');
        assert.match(ledger.grade, /^FAIL · 50\.0%/);
        assert.equal(ledger.gradeClass, 'v260-grade fail');
        assert.equal(ledger.caseRows, 2);
        assert.equal(ledger.noInjectedImg, 0);

        // 3. Switch lookback to 7 days + click Run Benchmark
        await evaluate(`(() => { const s = document.getElementById('v260BenchDays'); s.value = '7'; s.dispatchEvent(new Event('change', { bubbles: true })); })()`);
        await waitLoaded('/api/bench?source=ledger&days=7', '7-day ledger replay load');
        await evaluate(`document.getElementById('v260BenchRunBtn').click()`);
        await new Promise((r) => setTimeout(r, 300));

        const origin = new URL(srv.url).origin;
        assert.deepEqual(
          requests.filter((u) => !u.startsWith(origin) && !u.startsWith('data:') && !u.startsWith('about:')),
          [],
          'zero third-party requests'
        );
        assert.ok(responses.some((r) => r.url.includes('/api/bench') && r.status === 200));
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

test('v2.6.0 headless Chrome: standalone file:// airgapped dark-mode SVG HTML report renders both SVG charts cleanly with zero CSP violations & zero external requests', { timeout: 90_000 }, async (t) => {
  const chromePath = findChrome();
  if (!chromePath) {
    t.diagnostic('Chrome not found (set CHROME_PATH); file:// HTML verification skipped');
    return;
  }
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v260-html-'));
  try {
    const file = path.join(dir, 'bench-report.html');
    const report = computeRoutingBenchmark({
      source: 'ledger',
      rows: [
        { workspace: EVIL_STR, tier: 'cloud', taskType: 'routine', inputTokens: 1100, outputTokens: 150, actualCostUsd: 0.14, createdAt: NOW - DAY },
        { workspace: `ws_${SECRET_KEY}_https://leak.invalid/path`, tier: 'local', taskType: 'routine', inputTokens: 700, outputTokens: 140, actualCostUsd: 0, createdAt: NOW - 2 * DAY },
      ],
      days: 30,
      nowMs: NOW,
      appVersion: APP_VERSION,
    });
    fs.writeFileSync(file, formatBenchHtml(report), 'utf8');
    const fileUrl = pathToFileURL(file).href;
    await withChromePage(chromePath, fileUrl, async ({ evaluate, errors, responses, requests }) => {
      await new Promise((r) => setTimeout(r, 300));
      const state = await evaluate(`({
        title: document.title,
        scripts: document.scripts.length,
        forms: document.forms.length,
        f1Rect: document.getElementById('benchF1Chart').getBoundingClientRect().toJSON(),
        cmRect: document.getElementById('benchConfusionSvg').getBoundingClientRect().toJSON(),
        bg: getComputedStyle(document.body).backgroundColor,
        handlersOrStyle: [...document.querySelectorAll('*')].filter((el) => [...el.attributes].some((a) => /^on/i.test(a.name) || a.name === 'style')).length,
        injected: document.querySelectorAll('img, script, iframe, link, object, embed').length,
      })`);
      assert.match(state.title, /^AgentRelay Routing Benchmark/);
      assert.equal(state.scripts, 0);
      assert.equal(state.forms, 0);
      assert.ok(state.f1Rect.width > 100 && state.f1Rect.height > 50, 'benchF1Chart SVG rendered');
      assert.ok(state.cmRect.width > 100 && state.cmRect.height > 50, 'benchConfusionSvg rendered');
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
/* 9. Release Verification (2.6.0 everywhere, zero deps, docs updated)       */
/* ========================================================================= */

test('v2.6.0 release: version >= 2.6.0 everywhere, zero runtime & dev dependencies, README + CHANGELOG updated', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  const [major, minor] = pkg.version.split('.').map(Number);
  assert.ok(major > 2 || (major === 2 && minor >= 6), `version ${pkg.version} is at least 2.6.0`);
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
  assert.match(readme, /## What's new in v2\.6\.0/);
  assert.match(readme, /agentrelay bench /);
  assert.match(readme, /GET \/api\/bench/);
  assert.match(readme, /#v260BenchSection/);

  const changelog = fs.readFileSync(path.join(ROOT, 'CHANGELOG.md'), 'utf8');
  assert.match(changelog, /## \[2\.6\.0\]/);
  assert.ok(changelog.indexOf('[2.6.0]') < changelog.indexOf('[2.5.0]'));
});

/* ========================================================================= */
/* 10. Additional Edge Cases & Custom Pricing / Minimal SQLite Parity        */
/* ========================================================================= */

test('v2.6.0 bench: custom pricing rates scale misroute leakage accurately and golden determinism holds', () => {
  const a = computeRoutingBenchmark({ source: 'golden', localMaxOutputTokens: 165, nowMs: NOW });
  const b = computeRoutingBenchmark({ source: 'golden', localMaxOutputTokens: 165, nowMs: NOW });
  assert.equal(a.grade, b.grade);
  assert.equal(a.summary.accuracyPct, b.summary.accuracyPct);
  assert.equal(a.summary.misrouteCostLeakageUsd, b.summary.misrouteCostLeakageUsd);
  assert.deepEqual(a.confusionMatrix, b.confusionMatrix);
  assert.deepEqual(a.perTier, b.perTier);

  // Higher overflow pricing increases misroute leakage proportionally
  const pricey = computeRoutingBenchmark({
    source: 'golden',
    localMaxOutputTokens: 165,
    pricing: { overflowInputPerM: 2.0, overflowOutputPerM: 8.0, cloudInputPerM: 10.0, cloudOutputPerM: 30.0 },
    nowMs: NOW,
  });
  assert.ok(pricey.summary.misrouteCostLeakageUsd > a.summary.misrouteCostLeakageUsd * 10);
});

test('v2.6.0 bench: minimal legacy SQLite table without task_type or settings loads cleanly read-only', () => {
  const db = new DatabaseSync(':memory:');
  try {
    db.exec(`
      CREATE TABLE savings_ledger (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        workspace TEXT NOT NULL DEFAULT 'default',
        tier TEXT NOT NULL,
        input_tokens_est INTEGER NOT NULL DEFAULT 0,
        output_tokens_est INTEGER NOT NULL DEFAULT 0,
        actual_cost_usd REAL NOT NULL DEFAULT 0,
        estimated_cloud_cost_usd REAL NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL
      );
    `);
    const iso = new Date(NOW - DAY).toISOString();
    db.prepare(
      `INSERT INTO savings_ledger (workspace, tier, input_tokens_est, output_tokens_est, actual_cost_usd, estimated_cloud_cost_usd, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?)`
    ).run('legacy-ws', 'cloud', 800, 120, 0.05, 0.05, iso);
    db.prepare(
      `INSERT INTO savings_ledger (workspace, tier, input_tokens_est, output_tokens_est, actual_cost_usd, estimated_cloud_cost_usd, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?)`
    ).run('legacy-ws', 'cloud', 1500, 1200, 0.08, 0.08, iso);

    const r = buildRoutingBenchmark(db, { source: 'ledger', days: 30 }, { now: () => NOW });
    assert.equal(r.summary.totalCases, 2);
    // First row (short output -> optimal local) misrouted; second row (1200 out tokens -> optimal cloud) exact
    assert.equal(r.summary.correctCount, 1);
    assert.equal(r.summary.misroutedCount, 1);
    assert.equal(r.confusionMatrix.local.cloud, 1);
    assert.equal(r.confusionMatrix.cloud.cloud, 1);
  } finally {
    db.close();
  }
});

test('v2.6.0 bench: CLI writes markdown and text formats cleanly with 0o600 permissions', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v260-cli-fmt-'));
  const ghostDb = path.join(dir, 'none.db');
  try {
    const mdPath = path.join(dir, 'bench.md');
    const txtPath = path.join(dir, 'bench.txt');
    const rMd = runCli(['bench', '--source', 'golden', '--markdown', '--out', mdPath, '--db', ghostDb]);
    const rTxt = runCli(['bench', '--source', 'golden', '--text', '--out', txtPath, '--db', ghostDb]);
    assert.equal(rMd.status, 0);
    assert.equal(rTxt.status, 0);
    if (process.platform !== 'win32') assert.equal(fs.statSync(mdPath).mode & 0o777, 0o600);
    if (process.platform !== 'win32') assert.equal(fs.statSync(txtPath).mode & 0o777, 0o600);
    assert.match(fs.readFileSync(mdPath, 'utf8'), /# AgentRelay Routing Policy Benchmark/);
    assert.match(fs.readFileSync(txtPath, 'utf8'), /AgentRelay Routing Policy Benchmark \[PASS/);
    assert.equal(fs.existsSync(ghostDb), false);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('v2.6.0 bench: custom cases array computes accurate macro F1 and handles under-routing without >100% savings capture', () => {
  const customCases = [
    { id: 'U1', category: 'coding', title: 'Summarize quick status', inputChars: 1000, outputTokensEst: 120, expectedTier: 'cloud' },
    { id: 'U2', category: 'routine', title: 'Summarize quick status', inputChars: 1000, outputTokensEst: 120, expectedTier: 'local' },
  ];
  const r = computeRoutingBenchmark({ source: 'golden', cases: customCases, nowMs: NOW });
  assert.equal(r.summary.totalCases, 2);
  assert.equal(r.summary.correctCount, 1);
  assert.equal(r.summary.underRoutedCount, 1);
  assert.equal(r.summary.overRoutedCount, 0);
  assert.equal(r.summary.accuracyPct, 50);
  assert.equal(r.grade, 'FAIL');
  assert.equal(r.summary.misrouteCostLeakageUsd, 0);
  assert.ok(r.summary.savingsCapturePct <= 100, 'under-routing never inflates savings capture above 100%');
  assert.equal(r.perTier.local.precisionPct, 50);
  assert.equal(r.perTier.local.recallPct, 100);
  assert.equal(r.perTier.local.f1Pct, 66.67);
  assert.equal(r.perTier.cloud.f1Pct, 0);
  assert.equal(r.summary.macroF1Pct, 33.33);
});

test('v2.6.0 bench: hub fallback path without getLedgerBenchRows still works via getLedgerCompareRows', () => {
  const hub = createHub({ dbPath: ':memory:' });
  try {
    hub.logSavings({ workspace: 'compat', tier: 'local', taskType: 'routine', inputTokens: 500, outputTokens: 120, actualCostUsd: 0 });
    const compatHub = {
      getBudget: hub.getBudget,
      getRoutingRules: hub.getRoutingRules,
      getLedgerCompareRows: hub.getLedgerCompareRows,
    };
    const r = buildRoutingBenchmark(compatHub, { source: 'ledger', days: 30 });
    assert.equal(r.summary.totalCases, 1);
    assert.equal(r.summary.correctCount, 1);
    assert.equal(r.grade, 'PASS');
  } finally {
    hub.close();
  }
});

test('v2.6.0 bench: WARN boundary (75.0%-89.9%) and PASS boundary (>=90.0%) classification', () => {
  // Build 20 cases: 18 exact (90%) -> PASS; 17 exact (85%) -> WARN; 15 exact (75%) -> WARN; 14 exact (70%) -> FAIL
  const makeSuite = (exactCount) =>
    Array.from({ length: 20 }, (_, i) => ({
      id: `B${i + 1}`,
      category: 'routine',
      title: 'Summarize short ticket',
      inputChars: 800,
      outputTokensEst: 120,
      expectedTier: i < exactCount ? 'local' : 'cloud',
    }));
  assert.equal(computeRoutingBenchmark({ source: 'golden', cases: makeSuite(18), nowMs: NOW }).grade, 'PASS');
  assert.equal(computeRoutingBenchmark({ source: 'golden', cases: makeSuite(17), nowMs: NOW }).grade, 'WARN');
  assert.equal(computeRoutingBenchmark({ source: 'golden', cases: makeSuite(15), nowMs: NOW }).grade, 'WARN');
  assert.equal(computeRoutingBenchmark({ source: 'golden', cases: makeSuite(14), nowMs: NOW }).grade, 'FAIL');
});

test('v2.6.0 bench: reads configured routing_rules and budget rates from SQLite settings read-only', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v260-cfg-'));
  const dbFile = path.join(dir, 'cfg.db');
  try {
    const hub = createHub({ dbPath: dbFile });
    hub.setRoutingRules({ longContextChars: 40_000 });
    hub.setBudget({ overflowInputPerM: 0.5, overflowOutputPerM: 1.5, cloudInputPerM: 5, cloudOutputPerM: 20 });
    const viaHub = buildRoutingBenchmark(hub, { source: 'golden', localMaxOutputTokens: 165 });
    assert.equal(viaHub.policy.overflowMinChars, 40_000);
    assert.equal(viaHub.policy.localMaxOutputTokens, 165);
    assert.ok(viaHub.summary.misrouteCostLeakageUsd > 0);
    hub.close();

    const viaPath = buildRoutingBenchmark(dbFile, { source: 'golden', localMaxOutputTokens: 165 });
    assert.equal(viaPath.policy.overflowMinChars, 40_000);
    assert.equal(viaPath.summary.misrouteCostLeakageUsd, viaHub.summary.misrouteCostLeakageUsd);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('v2.6.0 REST: GET /api/bench accepts all 6 allowlisted query parameters together cleanly', async () => {
  await withServer(
    {
      seed: (hub) => {
        hub.logSavings({ workspace: 'team-x', tier: 'local', taskType: 'routine', inputTokens: 600, outputTokens: 120, actualCostUsd: 0 });
        hub.logSavings({ workspace: 'team-x', tier: 'overflow', taskType: 'long_context', inputTokens: 6000, outputTokens: 500, actualCostUsd: 0.001 });
      },
    },
    async (srv) => {
      const port = Number(new URL(srv.url).port);
      const q = '/api/bench?source=ledger&days=14&workspace=team-x&localMaxChars=8000&overflowMinChars=16000&localMaxOutputTokens=200';
      const res = await rawGet(port, q);
      assert.equal(res.status, 200);
      const data = JSON.parse(res.body);
      assert.equal(data.source, 'ledger');
      assert.equal(data.lookbackDays, 14);
      assert.equal(data.workspace, 'team-x');
      assert.equal(data.policy.localMaxChars, 8000);
      assert.equal(data.policy.overflowMinChars, 16000);
      assert.equal(data.policy.localMaxOutputTokens, 200);
      assert.equal(data.policy.overridden, true);
      assert.equal(data.summary.totalCases, 2);
      assert.equal(data.grade, 'PASS');
    }
  );
});

test('v2.6.0 HTML report: Golden Suite report renders all 24 cases, 3 per-tier rows & exact CSP header', () => {
  const r = computeRoutingBenchmark({ source: 'golden', nowMs: NOW, appVersion: APP_VERSION });
  const doc = formatBenchHtml(r);
  assert.ok(doc.includes('id="benchF1Chart"'));
  assert.ok(doc.includes('id="benchConfusionSvg"'));
  for (const c of BENCH_GOLDEN_SUITE) {
    assert.ok(doc.includes(`<td><strong>${c.id}</strong></td>`), `case ${c.id} rendered in HTML report`);
  }
  assert.ok(doc.includes('Tier 1 Local'));
  assert.ok(doc.includes('Tier 2 Overflow'));
  assert.ok(doc.includes('Tier 3 Cloud'));
  assert.ok(doc.includes(`AgentRelay v${APP_VERSION}`));
});

test('v2.6.0 VM sandbox: #v260BenchPanelScript renders empty ledger cases cleanly and recovers from HTTP 500', async () => {
  const { document, byId } = createMockDom();
  const queue = [];
  const fetchMock = () => new Promise((resolve) => queue.push(resolve));

  vm.runInNewContext(panelScript.body, { document, fetch: fetchMock, URLSearchParams, Object, Array, Number, String, Boolean, Math, Error });

  // First response: HTTP 500
  queue[0]({ ok: false, status: 500, text: async () => JSON.stringify({ error: 'internal bench error' }) });
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(byId.get('v260BenchError').classList.contains('hidden'), false);
  assert.match(byId.get('v260BenchError').textContent, /internal bench error/);

  // Retry via Run Benchmark button -> empty ledger cases (0 rows) clears error & shows placeholder
  document.dispatch('click', byId.get('v260BenchRunBtn'));
  queue[1]({
    ok: true,
    status: 200,
    text: async () =>
      JSON.stringify({
        format: BENCH_FORMAT,
        source: 'ledger',
        grade: 'PASS',
        advice: 'No ledger entries in lookback window.',
        policy: { localMaxChars: 12000, overflowMinChars: 15000, localMaxOutputTokens: 250 },
        summary: { totalCases: 0, correctCount: 0, accuracyPct: 100, misrouteCostLeakageUsd: 0, savingsCapturePct: 100, p50LatencyUs: 0, p95LatencyUs: 0 },
        perTier: { local: {}, overflow: {}, cloud: {} },
        confusionMatrix: { local: {}, overflow: {}, cloud: {} },
        cases: [],
      }),
  });
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(byId.get('v260BenchError').classList.contains('hidden'), true);
  assert.equal(byId.get('v260BenchCaseRows').children.length, 1);
  assert.match(byId.get('v260BenchCaseRows').children[0].children[0].textContent, /No benchmark cases evaluated/);
});

/* ========================================================================= */
/* 11. Security Audit Regression Tests (v2.6.0 Findings #1..#6 + Advisor)    */
/* ========================================================================= */

test('v2.6.0 audit #1: ANSI/control-char split secrets are scrubbed before & after stripping across bench JSON/Text/MD/HTML and advisor', () => {
  const splitCsi = 'sk-or-v1-\u001b[31maaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
  const splitBel = 'sk-or-\u0007v1-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';
  const splitOsc = 'sk-or-v1-\u001b]52;c;Ym9vbQ==\u0007cccccccccccccccccccccccccccccccccccccccccccccccc';

  const benchReport = computeRoutingBenchmark({
    source: 'ledger',
    rows: [
      { workspace: `ws_${splitCsi}`, tier: 'cloud', taskType: 'routine', inputTokens: 800, outputTokens: 120, actualCostUsd: 0.05, createdAt: NOW - DAY },
      { workspace: `ws_${splitBel}`, tier: 'cloud', taskType: 'routine', inputTokens: 800, outputTokens: 120, actualCostUsd: 0.05, createdAt: NOW - 2 * DAY },
      { workspace: `ws_${splitOsc}`, tier: 'local', taskType: 'routine', inputTokens: 800, outputTokens: 120, actualCostUsd: 0, createdAt: NOW - 3 * DAY },
    ],
    days: 30,
    nowMs: NOW,
  });

  assert.deepEqual(benchReport.workspaces, ['ws_[REDACTED]']);

  const benchJson = formatBenchJson(benchReport);
  const benchText = formatBenchText(benchReport);
  const benchMd = formatBenchMarkdown(benchReport);
  const benchHtml = formatBenchHtml(benchReport);
  for (const out of [benchJson, benchText, benchMd, benchHtml]) {
    assert.doesNotMatch(out, /sk-or-v1-/);
    assert.doesNotMatch(out, /aaaaaaaaaaaa|bbbbbbbbbbbb|cccccccccccc/);
    assert.doesNotMatch(out, /\u001b|\u0007|Ym9vbQ==/);
  }
  for (const out of [benchJson, benchMd, benchHtml]) {
    assert.match(out, /ws\\?_\\?\[REDACTED\\?\]/);
  }

  // Direct renderer calls with raw ANSI/control-char split secrets
  const directReport = {
    grade: 'FAIL',
    source: 'ledger',
    workspace: `dir_${splitCsi}`,
    advice: `leak ${splitBel}`,
    generatedAt: `2026-12-29T18:00:00Z ${splitOsc}`,
    cases: [
      {
        id: 'L1',
        category: 'routine',
        title: `prompt ${splitCsi} ${splitBel}`,
        expectedTier: 'local',
        predictedTier: 'cloud',
        matched: false,
        misrouteCostUsd: 0.05,
      },
    ],
  };
  for (const out of [formatBenchText(directReport), formatBenchMarkdown(directReport), formatBenchHtml(directReport)]) {
    assert.doesNotMatch(out, /sk-or-v1-/);
    assert.doesNotMatch(out, /aaaaaaaaaaaa|bbbbbbbbbbbb|cccccccccccc/);
    assert.doesNotMatch(out, /\u001b|\u0007|Ym9vbQ==/);
    assert.match(out, /\\?\[REDACTED\\?\]/);
  }

  // Same ANSI/control-char split secret immunity verified in src/advisor.mjs
  const advReport = computePolicyAdvice({
    rows: [
      { workspace: `adv_${splitCsi}`, tier: 'cloud', inputTokens: 1200, outputTokens: 140, actualCostUsd: 0.1, createdAt: NOW - DAY },
      { workspace: `adv_${splitBel}`, tier: 'cloud', inputTokens: 1200, outputTokens: 140, actualCostUsd: 0.1, createdAt: NOW - 2 * DAY },
      { workspace: `adv_${splitOsc}`, tier: 'local', inputTokens: 800, outputTokens: 120, actualCostUsd: 0, createdAt: NOW - 3 * DAY },
    ],
    days: 30,
    nowMs: NOW,
  });
  assert.deepEqual(advReport.workspaces, ['adv_[REDACTED]']);
  const advJson = formatAdvisorJson(advReport);
  const advText = formatAdvisorText(advReport);
  const advMd = formatAdvisorMarkdown(advReport);
  const advHtml = formatAdvisorHtml(advReport);
  for (const out of [advJson, advText, advMd, advHtml]) {
    assert.doesNotMatch(out, /sk-or-v1-/);
    assert.doesNotMatch(out, /aaaaaaaaaaaa|bbbbbbbbbbbb|cccccccccccc/);
    assert.doesNotMatch(out, /\u001b|\u0007|Ym9vbQ==/);
  }
  assert.match(advJson, /adv_\[REDACTED\]/);
  const directAdv = {
    grade: 'TUNABLE',
    healthScore: 75,
    workspace: `adv_${splitCsi}`,
    advice: `leak ${splitBel}`,
    generatedAt: `2026-12-29T18:00:00Z ${splitOsc}`,
    policyDiff: [],
    recommendations: [],
  };
  for (const out of [formatAdvisorText(directAdv), formatAdvisorMarkdown(directAdv), formatAdvisorHtml(directAdv)]) {
    assert.doesNotMatch(out, /sk-or-v1-/);
    assert.doesNotMatch(out, /aaaaaaaaaaaa|bbbbbbbbbbbb|cccccccccccc/);
    assert.doesNotMatch(out, /\u001b|\u0007|Ym9vbQ==/);
    assert.match(out, /\\?\[REDACTED\\?\]/);
  }
});

test('v2.6.0 audit #2: normalizeLedgerRow guards null and non-object rows without throwing', () => {
  const onlyNulls = computeRoutingBenchmark({
    source: 'ledger',
    rows: [null, undefined, 42, 'bad-row', false],
    days: 30,
    nowMs: NOW,
  });
  assert.equal(onlyNulls.summary.totalCases, 0);
  assert.equal(onlyNulls.grade, 'PASS');

  const mixed = computeRoutingBenchmark({
    source: 'ledger',
    rows: [
      null,
      { workspace: 'ok-ws', tier: 'local', taskType: 'routine', inputTokens: 500, outputTokens: 120, actualCostUsd: 0, createdAt: NOW - DAY },
      'not-an-object',
    ],
    days: 30,
    nowMs: NOW,
  });
  assert.equal(mixed.summary.totalCases, 1);
  assert.equal(mixed.summary.correctCount, 1);
  assert.deepEqual(mixed.workspaces, ['ok-ws']);
});

test('v2.6.0 audit #3: direct formatBenchHtml() restricts safeGrade to PASS/WARN/FAIL (rejects match/misroute) and strips ANSI/control chars', () => {
  for (const invalidGrade of ['match', 'misroute', 'MATCH', 'pass', 'constructor', '__proto__']) {
    const doc = formatBenchHtml({
      grade: invalidGrade,
      source: 'golden\u001b[31m',
      workspace: 'ws\u0007\u001b]52;c;ZXZpbA==\u0007clean',
      advice: 'ok\u001b[2J',
      cases: [
        {
          id: 'C\u001b[31m1',
          category: 'routine\u0007',
          title: 'Safe\u001b[32m title\u001b[0m',
          expectedTier: 'local',
          predictedTier: 'local',
          matched: true,
          misrouteCostUsd: 0,
        },
      ],
    });
    assert.ok(doc.includes('<title>AgentRelay Routing Benchmark · PASS</title>'), `grade ${invalidGrade} fell back to PASS in title`);
    assert.ok(doc.includes('<div><span class="badge b-pass">PASS</span></div>'), `grade ${invalidGrade} fell back to PASS badge`);
    assert.doesNotMatch(doc, /\u001b|\u0007|ZXZpbA==|\[31m|\[32m|\[2J/);
    assert.ok(doc.includes('Workspace: wsclean'));
  }
});

test('v2.6.0 audit #4: safeCode strips pipe (|) characters so custom case IDs/categories cannot split Markdown table cells', () => {
  const r = computeRoutingBenchmark({
    source: 'golden',
    cases: [
      {
        id: 'ID|SPLIT|1',
        category: 'cat|pipe',
        title: 'Summarize short ticket | with pipe',
        inputChars: 1000,
        outputTokensEst: 120,
        expectedTier: 'local',
      },
    ],
    nowMs: NOW,
  });
  const mdOut = formatBenchMarkdown(r);
  const caseLine = mdOut.split('\n').find((line) => line.includes('IDSPLIT1'));
  assert.ok(caseLine, 'case row rendered with pipes stripped from code cells');
  assert.ok(caseLine.includes('| `IDSPLIT1` | `catpipe` |'), 'pipe chars stripped from id and category code spans');
  // Count unescaped pipe delimiters: 7 columns -> exactly 8 unescaped `|`
  const unescapedPipes = caseLine.replace(/\\\|/g, '').match(/\|/g) || [];
  assert.equal(unescapedPipes.length, 8, 'Markdown table row has exact 7-column structure');
});

test('v2.6.0 audit #5: #v260BenchPanelScript rejects bare prototype keys in caseIdOf and guards KPI/matrix lookups with Object.hasOwn', async () => {
  const { document, byId } = createMockDom();
  const queue = [];
  const fetchMock = () => new Promise((resolve) => queue.push(resolve));

  vm.runInNewContext(panelScript.body, { document, fetch: fetchMock, URLSearchParams, Object, Array, Number, String, Boolean, Math, Error });

  // Verify bare prototype keys ('constructor', '__proto__', 'prototype') fall back to 'BENCH'
  queue[0]({
    ok: true,
    status: 200,
    text: async () =>
      JSON.stringify({
        format: BENCH_FORMAT,
        source: 'golden',
        grade: 'PASS',
        advice: 'ok',
        policy: { localMaxChars: 12000, overflowMinChars: 15000, localMaxOutputTokens: 250 },
        summary: { totalCases: 4, correctCount: 4, accuracyPct: 100, misrouteCostLeakageUsd: 0, savingsCapturePct: 100, p50LatencyUs: 10, p95LatencyUs: 20 },
        perTier: {},
        confusionMatrix: {},
        cases: [
          { id: 'constructor', category: 'routine', title: 'bare constructor', expectedTier: 'local', predictedTier: 'local', matched: true, misrouteCostUsd: 0 },
          { id: '__proto__', category: 'routine', title: 'bare __proto__', expectedTier: 'local', predictedTier: 'local', matched: true, misrouteCostUsd: 0 },
          { id: 'prototype', category: 'routine', title: 'bare prototype', expectedTier: 'local', predictedTier: 'local', matched: true, misrouteCostUsd: 0 },
          { id: 'C01', category: 'routine', title: 'valid id', expectedTier: 'local', predictedTier: 'local', matched: true, misrouteCostUsd: 0 },
        ],
      }),
  });
  await new Promise((r) => setTimeout(r, 20));

  const caseRows = byId.get('v260BenchCaseRows').children;
  assert.equal(caseRows.length, 4);
  assert.equal(caseRows[0].getAttribute('data-bench-case'), 'BENCH', 'bare constructor rejected');
  assert.equal(caseRows[1].getAttribute('data-bench-case'), 'BENCH', 'bare __proto__ rejected');
  assert.equal(caseRows[2].getAttribute('data-bench-case'), 'BENCH', 'bare prototype rejected');
  assert.equal(caseRows[3].getAttribute('data-bench-case'), 'C01', 'valid case ID preserved');
  assert.equal(byId.get('v260KpiLocalF1').textContent, '0.0%');
  assert.equal(byId.get('v260KpiOverflowF1').textContent, '0.0%');
  assert.equal(byId.get('v260KpiCloudF1').textContent, '0.0%');
  assert.match(panelScript.body, /Object\.hasOwn\(pt,\s*'local'\)/);
  assert.match(panelScript.body, /Object\.hasOwn\(row,\s*pred\)/);
});

test('v2.6.0 audit #6: readSettingsFromSqlite ignores null, blank string, and boolean budget/routing_rules values instead of coercing to 0/1', () => {
  const db = new DatabaseSync(':memory:');
  try {
    db.exec(`
      CREATE TABLE settings (
        key TEXT PRIMARY KEY,
        value_json TEXT NOT NULL
      );
    `);
    db.prepare('INSERT INTO settings (key, value_json) VALUES (?, ?)').run(
      'budget',
      JSON.stringify({
        overflowInputPerM: null,
        overflowOutputPerM: '',
        cloudInputPerM: false,
        cloudOutputPerM: '   ',
        dailyCapUsd: true,
        monthlyCapUsd: null,
      })
    );
    db.prepare('INSERT INTO settings (key, value_json) VALUES (?, ?)').run(
      'routing_rules',
      JSON.stringify({
        longContextChars: null,
        charsPerToken: '',
        defaultOutputTokens: false,
        localMaxChars: '  ',
        localMaxOutputTokens: true,
      })
    );

    const fromDb = buildRoutingBenchmark(db, { source: 'golden', localMaxOutputTokens: 165 }, { now: () => NOW });
    const baseline = computeRoutingBenchmark({ source: 'golden', localMaxOutputTokens: 165, nowMs: NOW });

    assert.equal(fromDb.policy.overflowMinChars, BENCH_DEFAULT_OVERFLOW_MIN_CHARS);
    assert.equal(fromDb.policy.localMaxChars, BENCH_DEFAULT_LOCAL_MAX_CHARS);
    assert.equal(fromDb.policy.charsPerToken, baseline.policy.charsPerToken);
    assert.ok(fromDb.summary.cloudBaselineCostUsd > 0, 'cloud baseline cost preserved (not zeroed by null/blank/false)');
    assert.ok(fromDb.summary.misrouteCostLeakageUsd > 0, 'misroute leakage preserved (not zeroed by null/blank/false)');
    assert.equal(fromDb.summary.cloudBaselineCostUsd, baseline.summary.cloudBaselineCostUsd);
    assert.equal(fromDb.summary.misrouteCostLeakageUsd, baseline.summary.misrouteCostLeakageUsd);
  } finally {
    db.close();
  }
});
