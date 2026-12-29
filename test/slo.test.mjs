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
  SLO_CSV_COLUMNS,
  SLO_DEFAULT_DAYS,
  SLO_DEFAULT_PROFILE,
  SLO_DEFAULT_TARGET_COST_PER_1K_CENTS,
  SLO_DEFAULT_TARGET_P95_MS,
  SLO_DEFAULT_TARGET_SUCCESS_PCT,
  SLO_FORMAT,
  SLO_HTML_CSP,
  SLO_HTML_CSS,
  SLO_HTML_STYLE_HASH,
  SLO_MAX_BUCKETS,
  SLO_PROFILES,
  SLO_QUERY_PARAMS,
  SLO_SCHEMA_VERSION,
  buildSloHtmlReport,
  buildSloReport,
  computeNearestRankPercentile,
  computeSloScorecard,
  escSloHtml,
  formatSloCsv,
  formatSloHtml,
  formatSloJson,
  formatSloMarkdown,
  formatSloText,
  generateSyntheticSloRows,
  normalizeSloOptions,
  parseSloQuery,
  sanitizeSloCsvCell,
  sanitizeSloLabel,
} from '../src/slo.mjs';
import { cleanSecretSafe, cleanWhitespaceSafe } from '../src/anomalies.mjs';
import { sanitizeCacheAuditLabel } from '../src/cache-audit.mjs';
import { csvCell, isFormulaLike, neutralizeFormula } from '../src/csv.mjs';
import { APP_VERSION, createHub, sanitizeUrl } from '../src/hub.mjs';
import { handleMcpRequest } from '../src/mcp.mjs';
import { sanitizeShockLabel } from '../src/pricing-shock.mjs';
import { startServer } from '../src/server.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const CLI_PATH = path.join(ROOT, 'bin', 'agentrelay.mjs');
const HTML_PATH = path.join(ROOT, 'src', 'ui', 'index.html');
const DISK_HTML = fs.readFileSync(HTML_PATH, 'utf8');

const SECTION = 'v350SloSection';
const SCRIPT_ID = 'v350SloPanelScript';

const NOW = Date.UTC(2026, 11, 29, 18, 0, 0);
const DAY = 86_400_000;
const HOUR = 3_600_000;

function runCli(args, { env = {}, cwd = ROOT } = {}) {
  const cleanEnv = { ...process.env };
  delete cleanEnv.AGENTRELAY_DB;
  return spawnSync(process.execPath, [CLI_PATH, ...args], {
    cwd,
    env: { ...cleanEnv, ...env },
    encoding: 'utf8',
    timeout: 25_000,
  });
}

function rawHttpGet({ port, path: reqPath, headers = {} }) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port, method: 'GET', path: reqPath, headers }, (res) => {
      let body = '';
      res.setEncoding('utf8');
      res.on('data', (chunk) => {
        body += chunk;
      });
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body }));
    });
    req.on('error', reject);
    req.end();
  });
}

async function withServer({ password = '', seed = false } = {}, fn) {
  const hub = createHub({ dbPath: ':memory:' });
  if (seed) {
    hub.logSavings({
      workspace: 'alpha',
      tier: 'local',
      provider: 'lm-studio',
      model: 'qwen3.5-9b',
      inputTokensEst: 1500,
      outputTokensEst: 250,
      actualCostUsd: 0,
      estimatedCloudCostUsd: 0.008,
      latencyMs: 1100,
      status: 'ok',
    });
    hub.logSavings({
      workspace: 'beta',
      tier: 'cloud',
      provider: 'anthropic',
      model: 'claude-opus-4',
      inputTokensEst: 12000,
      outputTokensEst: 900,
      actualCostUsd: 0.045,
      estimatedCloudCostUsd: 0.045,
      latencyMs: 3200,
      status: 'ok',
    });
  }
  const srv = await startServer({ hub, host: '127.0.0.1', port: 0, password });
  try {
    return await fn(srv, hub);
  } finally {
    await srv.close();
    hub.close();
  }
}

/* ========================================================================= */
/* 1. Nearest-Rank Percentile & Pareto Frontier Math                         */
/* ========================================================================= */

test('v3.5.0 math: nearest-rank percentile determinism, monotonicity & clamping', () => {
  assert.equal(computeNearestRankPercentile([], 95), 0);
  assert.equal(computeNearestRankPercentile([420], 50), 420);
  assert.equal(computeNearestRankPercentile([420], 95), 420);
  assert.equal(computeNearestRankPercentile([420], 99), 420);

  const vals = Array.from({ length: 100 }, (_, i) => (i + 1) * 10); // 10..1000
  assert.equal(computeNearestRankPercentile(vals, 50), 500);
  assert.equal(computeNearestRankPercentile(vals, 95), 950);
  assert.equal(computeNearestRankPercentile(vals, 99), 990);
  assert.equal(computeNearestRankPercentile(vals, 100), 1000);
  assert.equal(computeNearestRankPercentile(vals, 0), 10);

  // Clamping above MAX_LATENCY_MS (600,000ms) and non-finite resilience
  assert.equal(computeNearestRankPercentile([1e9], 95), 600_000);
  assert.equal(computeNearestRankPercentile([-50, NaN, Infinity], 95), 0);
});

test('v3.5.0 math: Latency-vs-Cost Pareto Frontier marks DOMINATED vs PARETO_OPTIMAL & reconciles pennies', () => {
  const rows = [
    // Model A: local free, slower (1200ms, $0/1k) -> PARETO_OPTIMAL
    { workspace: 'w1', tier: 'local', provider: 'lm-studio', model: 'local-free', latencyMs: 1200, actualCostUsd: 0, status: 'ok', createdAt: NOW - HOUR },
    { workspace: 'w1', tier: 'local', provider: 'lm-studio', model: 'local-free', latencyMs: 1200, actualCostUsd: 0, status: 'ok', createdAt: NOW - 2 * HOUR },
    // Model B: overflow balanced (800ms, $1/1k) -> PARETO_OPTIMAL (faster than local)
    { workspace: 'w1', tier: 'overflow', provider: 'openrouter', model: 'mid-tier', latencyMs: 800, actualCostUsd: 0.001, status: 'ok', createdAt: NOW - HOUR },
    { workspace: 'w1', tier: 'overflow', provider: 'openrouter', model: 'mid-tier', latencyMs: 800, actualCostUsd: 0.001, status: 'ok', createdAt: NOW - 2 * HOUR },
    // Model C: fast flagship (400ms, $5/1k) -> PARETO_OPTIMAL (fastest)
    { workspace: 'w1', tier: 'cloud', provider: 'anthropic', model: 'fast-flagship', latencyMs: 400, actualCostUsd: 0.005, status: 'ok', createdAt: NOW - HOUR },
    { workspace: 'w1', tier: 'cloud', provider: 'anthropic', model: 'fast-flagship', latencyMs: 400, actualCostUsd: 0.005, status: 'ok', createdAt: NOW - 2 * HOUR },
    // Model D: slow & expensive (2200ms, $50/1k) -> DOMINATED by local-free ($0/1k & 1200ms!)
    { workspace: 'w2', tier: 'cloud', provider: 'openai', model: 'slow-bloated', latencyMs: 2200, actualCostUsd: 0.05, status: 'ok', createdAt: NOW - HOUR },
    { workspace: 'w2', tier: 'cloud', provider: 'openai', model: 'slow-bloated', latencyMs: 2200, actualCostUsd: 0.05, status: 'ok', createdAt: NOW - 2 * HOUR },
    // Model E: medium-slow & expensive (950ms, $20/1k) -> DOMINATED by mid-tier ($1/1k & 800ms)
    { workspace: 'w2', tier: 'cloud', provider: 'google', model: 'mid-bloated', latencyMs: 950, actualCostUsd: 0.02, status: 'ok', createdAt: NOW - HOUR },
    { workspace: 'w2', tier: 'cloud', provider: 'google', model: 'mid-bloated', latencyMs: 950, actualCostUsd: 0.02, status: 'ok', createdAt: NOW - 2 * HOUR },
  ];

  const rep = computeSloScorecard({ rows, days: 30, nowMs: NOW });
  assert.equal(rep.format, SLO_FORMAT);
  assert.equal(rep.schemaVersion, SLO_SCHEMA_VERSION);
  assert.equal(rep.summary.totalRequests, 10);
  assert.equal(rep.summary.reconciliationOk, true);
  assert.equal(rep.summary.paretoOptimalCount, 3);
  assert.equal(rep.summary.dominatedModelCount, 2);

  const byModel = new Map(rep.breakdowns.models.map((m) => [m.model, m]));
  assert.equal(byModel.get('local-free').paretoStatus, 'PARETO_OPTIMAL');
  assert.equal(byModel.get('mid-tier').paretoStatus, 'PARETO_OPTIMAL');
  assert.equal(byModel.get('fast-flagship').paretoStatus, 'PARETO_OPTIMAL');
  assert.equal(byModel.get('slow-bloated').paretoStatus, 'DOMINATED');
  assert.equal(byModel.get('slow-bloated').dominatedBy, 'local-free');
  assert.equal(byModel.get('mid-bloated').paretoStatus, 'DOMINATED');
  assert.equal(byModel.get('mid-bloated').dominatedBy, 'mid-tier');

  // Exact BigInt penny reconciliation invariants
  assert.equal(
    rep.summary.paretoOptimalSpendCents + rep.summary.dominatedSpendCents,
    rep.summary.totalSpendCents
  );
  assert.equal(
    rep.summary.optimizedFrontierSpendCents + rep.summary.frontierReclaimableCents,
    rep.summary.totalSpendCents
  );
  assert.ok(rep.summary.frontierReclaimableCents <= rep.summary.dominatedSpendCents);
  assert.ok(rep.summary.p50LatencyMs <= rep.summary.p95LatencyMs);
  assert.ok(rep.summary.p95LatencyMs <= rep.summary.p99LatencyMs);
});

test('v3.5.0 math: broken fast-fail (<50% success) stub cannot dominate healthy models', () => {
  const rows = [
    // Broken fast-fail stub: 10ms, $0, 0% success
    { workspace: 'w1', tier: 'local', provider: 'local', model: 'broken-stub', latencyMs: 10, actualCostUsd: 0, status: 'error', errorCode: 'HTTP_503', createdAt: NOW - HOUR },
    { workspace: 'w1', tier: 'local', provider: 'local', model: 'broken-stub', latencyMs: 12, actualCostUsd: 0, status: 'timeout', createdAt: NOW - 2 * HOUR },
    // Healthy model: 900ms, $0.005, 100% success -> MUST remain PARETO_OPTIMAL!
    { workspace: 'w1', tier: 'cloud', provider: 'anthropic', model: 'healthy-sonnet', latencyMs: 900, actualCostUsd: 0.005, status: 'ok', createdAt: NOW - HOUR },
    { workspace: 'w1', tier: 'cloud', provider: 'anthropic', model: 'healthy-sonnet', latencyMs: 950, actualCostUsd: 0.005, status: 'ok', createdAt: NOW - 2 * HOUR },
  ];
  const rep = computeSloScorecard({ rows, days: 30, nowMs: NOW });
  const healthy = rep.breakdowns.models.find((m) => m.model === 'healthy-sonnet');
  assert.equal(healthy.paretoStatus, 'PARETO_OPTIMAL');
  assert.equal(healthy.dominatedBy, null);
  assert.equal(rep.summary.reconciliationOk, true);
});

test('v3.5.0 math: extreme scale BigInt clamping preserves safe integers and reconciliationOk === true', () => {
  const rows = [];
  for (let i = 0; i < 30; i++) {
    rows.push({
      workspace: `ws-${i % 3}`,
      tier: i % 2 === 0 ? 'local' : 'cloud',
      provider: i % 2 === 0 ? 'lm-studio' : 'anthropic',
      model: i % 2 === 0 ? 'qwen3.5-9b' : 'giant-cloud',
      latencyMs: i % 2 === 0 ? 500 : 4000,
      actualCostUsd: i % 2 === 0 ? 0 : 1e9,
      status: 'ok',
      createdAt: NOW - (i + 1) * HOUR,
    });
  }
  const rep = computeSloScorecard({ rows, days: 30, nowMs: NOW });
  assert.equal(rep.summary.reconciliationOk, true);
  assert.ok(Number.isSafeInteger(rep.summary.totalSpendCents));
  assert.ok(Number.isSafeInteger(rep.summary.dominatedSpendCents));
  assert.ok(Number.isSafeInteger(rep.summary.frontierReclaimableCents));
  assert.equal(
    rep.summary.paretoOptimalSpendCents + rep.summary.dominatedSpendCents,
    rep.summary.totalSpendCents
  );
  assert.equal(
    rep.summary.optimizedFrontierSpendCents + rep.summary.frontierReclaimableCents,
    rep.summary.totalSpendCents
  );
});

test('v3.5.0 profiles: optimal (HEALTHY), multi-provider (AT_RISK), slo-breach (BREACHED) & empty ledger', () => {
  const opt = computeSloScorecard({ profile: 'optimal', days: 30, nowMs: NOW });
  assert.equal(opt.summary.status, 'HEALTHY');
  assert.ok(opt.summary.sloScore >= 90);
  assert.equal(opt.summary.dominatedModelCount, 0);
  assert.equal(opt.summary.errorCount, 0);
  assert.equal(opt.summary.reconciliationOk, true);

  const mp = computeSloScorecard({ profile: 'multi-provider', days: 30, nowMs: NOW });
  assert.equal(mp.summary.status, 'AT_RISK');
  assert.ok(mp.summary.dominatedModelCount >= 2);
  assert.ok(mp.summary.frontierReclaimableCents > 0);
  assert.equal(mp.summary.reconciliationOk, true);

  const breach = computeSloScorecard({ profile: 'slo-breach', days: 30, nowMs: NOW });
  assert.equal(breach.summary.status, 'BREACHED');
  assert.ok(breach.summary.errorBudgetExhausted);
  assert.ok(breach.summary.errorBudgetBurnRate > 1);
  assert.ok(breach.summary.p95LatencyMs > SLO_DEFAULT_TARGET_P95_MS);
  assert.ok(breach.summary.fallbackRatePct > 10);
  assert.equal(breach.summary.reconciliationOk, true);

  // Determinism check
  const mp2 = computeSloScorecard({ profile: 'multi-provider', days: 30, nowMs: NOW });
  assert.deepEqual(mp, mp2);

  // Empty ledger
  const empty = computeSloScorecard({ rows: [], days: 30, nowMs: NOW });
  assert.equal(empty.summary.totalRequests, 0);
  assert.equal(empty.summary.status, 'HEALTHY');
  assert.equal(empty.summary.sloScore, 100);
  assert.equal(empty.summary.telemetryMode, 'empty');
  assert.equal(empty.summary.reconciliationOk, true);
  assert.deepEqual(generateSyntheticSloRows('unknown'), []);
});

test('v3.5.0 caps: 2,000-key bucket cap rolls overflow into (other) & top-50 display sets truncated flags', () => {
  const rows = [];
  for (let i = 0; i < 2_040; i++) {
    rows.push({
      workspace: `ws-${String(i).padStart(4, '0')}`,
      tier: 'cloud',
      provider: 'anthropic',
      model: `model-${String(i).padStart(4, '0')}`,
      latencyMs: 500 + (i % 500),
      actualCostUsd: 0.01,
      status: 'ok',
      createdAt: NOW - HOUR,
    });
  }
  const rep = computeSloScorecard({ rows, days: 30, nowMs: NOW });
  assert.equal(rep.summary.totalRequests, 2_040);
  assert.equal(rep.breakdowns.models.length, SLO_MAX_BUCKETS);
  assert.equal(rep.breakdowns.modelsTruncated, true);
  assert.equal(rep.breakdowns.workspaces.length, SLO_MAX_BUCKETS);
  assert.equal(rep.breakdowns.workspacesTruncated, true);
  assert.equal(rep.summary.reconciliationOk, true);
});

/* ========================================================================= */
/* 2. Option Validation, Time Windows & Strict Query Allowlist               */
/* ========================================================================= */

test('v3.5.0 validation: days/window/since/until calendar rollover & SLO target bounds', () => {
  const def = normalizeSloOptions({});
  assert.equal(def.days, SLO_DEFAULT_DAYS);
  assert.equal(def.profile, SLO_DEFAULT_PROFILE);
  assert.equal(def.targetP95Ms, SLO_DEFAULT_TARGET_P95_MS);
  assert.equal(def.targetSuccessPct, SLO_DEFAULT_TARGET_SUCCESS_PCT);
  assert.equal(def.targetCostPer1kCents, SLO_DEFAULT_TARGET_COST_PER_1K_CENTS);

  assert.equal(normalizeSloOptions({ window: '14d' }).days, 14);
  assert.equal(normalizeSloOptions({ since: '2026-12-01', until: '2026-12-29' }).since, '2026-12-01T00:00:00.000Z');
  assert.equal(normalizeSloOptions({ since: '2026-12-01', until: '2026-12-29' }).until, '2026-12-29T23:59:59.999Z');

  // Invalid calendar rollovers
  assert.throws(() => normalizeSloOptions({ since: '2026-02-31' }), /valid calendar date/);
  assert.throws(() => normalizeSloOptions({ since: '2026-02-29T00:00:00Z' }), /valid calendar date/);
  assert.throws(() => normalizeSloOptions({ days: 7, window: '14d' }), /not both/);
  assert.throws(() => normalizeSloOptions({ since: '2026-12-20', until: '2026-12-01' }), /earlier/);
  assert.throws(() => normalizeSloOptions({ since: '2025-01-01', until: '2026-12-29' }), /366 days/);
  assert.throws(() => normalizeSloOptions({ targetP95Ms: 10 }), /targetP95Ms/);
  assert.throws(() => normalizeSloOptions({ targetP95Ms: true }), /targetP95Ms/);
  assert.throws(() => normalizeSloOptions({ targetSuccessPct: 100 }), /targetSuccessPct/);
  assert.throws(() => normalizeSloOptions({ targetSuccessPct: 49 }), /targetSuccessPct/);
  assert.throws(() => normalizeSloOptions({ targetCostPer1kCents: 0 }), /targetCostPer1kCents/);
  assert.throws(() => normalizeSloOptions({ profile: 'evil' }), /profile/);

  // Query allowlist
  const okQ = parseSloQuery(new URLSearchParams('profile=optimal&targetP95Ms=1800&targetSuccessPct=99.5&targetCostPer1kCents=300'));
  assert.equal(okQ.profile, 'optimal');
  assert.equal(okQ.targetP95Ms, 1800);
  assert.equal(okQ.targetSuccessPct, 99.5);
  assert.equal(okQ.targetCostPer1kCents, 300);

  // Zero reflection on unknown / duplicate / blank / prototype params
  assert.throws(
    () => parseSloQuery(new URLSearchParams('__proto__=1')),
    (err) => err.statusCode === 400 && !err.message.includes('__proto__')
  );
  assert.throws(
    () => parseSloQuery(new URLSearchParams('sk_secret_param=1')),
    (err) => err.statusCode === 400 && !err.message.includes('sk_secret_param')
  );
  assert.throws(
    () => parseSloQuery(new URLSearchParams('days=7&days=14')),
    (err) => err.statusCode === 400 && /once/i.test(err.message)
  );
  assert.throws(
    () => parseSloQuery(new URLSearchParams('profile=')),
    (err) => err.statusCode === 400 && /blank/i.test(err.message)
  );
});

/* ========================================================================= */
/* 3. All 5 Renderers & Hardened Security Patterns (v3.3.0 / v3.4.0 Parity)  */
/* ========================================================================= */

test('v3.5.0 security: whitespace/tab/newline/bidi-split secrets & URL creds scrubbed across all 5 renderers', () => {
  const splitKey = 'sk-ant-\napi03-SLOTABNEWLINE9988';
  const crlfKey = 'sk-ant-\r\n\tapi03-SLOCRLFSECRET7766';
  const bidiKey = 'sk-ant-\u202eapi03-SLOBIDISECRET5544';
  const splitUrl = 'https://admin:SloSecret\tPass11@api.example.com/v1?ok=1;api_key=SLOSEMI\tKEY99#access_token=SLOFRAG88';

  assert.ok(!sanitizeSloLabel(splitKey).includes('SLOTABNEWLINE9988'));
  assert.ok(!sanitizeSloLabel(crlfKey).includes('SLOCRLFSECRET7766'));
  assert.ok(!sanitizeSloLabel(bidiKey).includes('SLOBIDISECRET5544'));
  assert.ok(!sanitizeSloLabel(splitUrl).includes('Pass11'));
  assert.ok(!sanitizeSloLabel(splitUrl).includes('KEY99'));
  assert.ok(!sanitizeSloLabel(splitUrl).includes('SLOFRAG88'));
  assert.equal(sanitizeSloLabel('  hello\tworld  '), 'hello world');

  // Pass raw unsanitized report directly into all 5 renderers for defense-in-depth verification
  const rawReport = {
    format: SLO_FORMAT,
    schemaVersion: 1,
    generatedAt: new Date(NOW).toISOString(),
    appVersion: '3.5.0',
    days: 30,
    profile: 'ledger',
    workspace: splitKey,
    targets: { targetP95Ms: 2500, targetSuccessPct: 99, targetCostPer1kCents: 500, targetCostPer1kUsd: 5 },
    summary: {
      totalRequests: 2,
      p50LatencyMs: 500,
      p95LatencyMs: 1200,
      p99LatencyMs: 1200,
      successRatePct: 100,
      errorBudgetBurnRate: 0,
      errorBudgetRemainingPct: 100,
      sloScore: 95,
      status: 'HEALTHY',
      reconciliationOk: true,
    },
    breakdowns: {
      models: [
        {
          model: `${crlfKey} ${splitUrl}`,
          tier: 'cloud',
          provider: 'anthropic',
          requests: 2,
          p50LatencyMs: 500,
          p95LatencyMs: 1200,
          p99LatencyMs: 1200,
          successRatePct: 100,
          costPer1kUsd: 10,
          spendUsd: 0.02,
          paretoStatus: 'DOMINATED',
          dominatedBy: bidiKey,
          reclaimableUsd: 0.01,
        },
      ],
      workspaces: [
        {
          workspace: splitUrl,
          sloStatus: 'HEALTHY',
          requests: 2,
          errorCount: 0,
          p95LatencyMs: 1200,
          successRatePct: 100,
          errorBudgetBurnRate: 0,
          spendUsd: 0.02,
        },
      ],
      providers: [],
    },
    recommendations: [
      {
        id: 'R1',
        priority: 'HIGH',
        title: `Rotate ${splitKey}`,
        action: `Check ${splitUrl} and ${bidiKey}`,
        estimatedMonthlySavingsUsd: 5,
      },
    ],
  };

  for (const [name, out] of [
    ['text', formatSloText(rawReport)],
    ['json', formatSloJson(rawReport)],
    ['md', formatSloMarkdown(rawReport)],
    ['csv', formatSloCsv(rawReport)],
    ['html', formatSloHtml(rawReport)],
  ]) {
    assert.ok(!out.includes('SLOTABNEWLINE9988'), `${name} scrubbed newline-split sk-ant key`);
    assert.ok(!out.includes('SLOCRLFSECRET7766'), `${name} scrubbed CRLF+tab-split sk-ant key`);
    assert.ok(!out.includes('SLOBIDISECRET5544'), `${name} scrubbed bidi-split sk-ant key`);
    assert.ok(!out.includes('Pass11'), `${name} scrubbed tab-split URL password`);
    assert.ok(!out.includes('KEY99'), `${name} scrubbed ;api_key=`);
    assert.ok(!out.includes('SLOFRAG88'), `${name} scrubbed #access_token=`);
    assert.doesNotMatch(out, /[\u202a-\u202e\u2066-\u2069]/, `${name} contains zero bidi override/isolate chars`);
  }
});

test('v3.5.0 security: Markdown defangs URLs & safeMdCode escapes \\ before | to prevent GFM table breakout', () => {
  const md = formatSloMarkdown({
    format: SLO_FORMAT,
    profile: 'ledger',
    workspace: 'visit https://evil.example/phish',
    targets: { targetP95Ms: 2500, targetSuccessPct: 99, targetCostPer1kCents: 500 },
    summary: { status: 'AT_RISK', sloScore: 70, reconciliationOk: true },
    breakdowns: {
      models: [
        {
          model: 'claude\\|col2\\|col3`tick`',
          tier: 'cloud',
          requests: 2,
          p50LatencyMs: 800,
          p95LatencyMs: 1200,
          p99LatencyMs: 1200,
          successRatePct: 100,
          costPer1kUsd: 10,
          paretoStatus: 'DOMINATED',
          dominatedBy: 'qwen\\|dom',
          reclaimableUsd: 0.5,
        },
      ],
      workspaces: [
        {
          workspace: 'http://attacker.test/click|break',
          sloStatus: 'AT_RISK',
          requests: 2,
          errorCount: 0,
          p95LatencyMs: 1200,
          successRatePct: 100,
          errorBudgetBurnRate: 0,
          spendUsd: 0.5,
        },
      ],
    },
    recommendations: [
      { id: 'U1', priority: 'MEDIUM', title: 'Inspect https://bad.example/x', action: 'Never click http://bad.example/y', estimatedMonthlySavingsUsd: 1 },
    ],
  });

  assert.doesNotMatch(md, /https?:\/\//i, 'Markdown defangs all bare http(s):// URLs');
  assert.ok(md.includes('`claude\\\\\\|col2\\\\\\|col3tick`'), 'escapes \\ before | in safeMdCode');
  assert.ok(md.includes('`qwen\\\\\\|dom`'), 'escapes \\ before | in dominatedBy safeMdCode');

  for (const line of md.split('\n').filter((l) => l.startsWith('| `'))) {
    const gfmPipes = line.replace(/\\\\/g, '').replace(/\\\|/g, '').match(/\|/g) || [];
    assert.equal(gfmPipes.length, 10, `GFM model table row has exact 10 unescaped pipes: ${line}`);
  }
  for (const line of md.split('\n').filter((l) => l.startsWith('| **'))) {
    const gfmPipes = line.replace(/\\\\/g, '').replace(/\\\|/g, '').match(/\|/g) || [];
    assert.equal(gfmPipes.length, 8, `GFM workspace table row has exact 8 unescaped pipes: ${line}`);
  }
});

test('v3.5.0 security: CSV formula neutralization (=, +, -, @, \\t, \\r, \\u205f-\\u206f, bidi)', () => {
  for (const payload of [
    '=CMD("calc")',
    '+1+1',
    '-2+3',
    '@SUM(A1:A2)',
    '\t=HYPERLINK("http://evil")',
    '\r=1+1',
    '\u206a=CMD("calc")',
    '\u206f=CMD("calc")',
    '\u202e=CMD("calc")',
  ]) {
    const cell = sanitizeSloCsvCell(payload);
    assert.ok(cell.startsWith('"\''), `neutralized formula cell: ${JSON.stringify(payload)} -> ${cell}`);
  }

  const csv = formatSloCsv(computeSloScorecard({ profile: 'multi-provider', days: 30, nowMs: NOW }));
  assert.ok(csv.includes('\r\n'), 'RFC 4180 CRLF');
  const headerCols = csv.split('\r\n')[0].split(',');
  assert.equal(headerCols.length, SLO_CSV_COLUMNS.length);
  assert.equal(isFormulaLike('\u206a=1+1'), true);
  assert.ok(csvCell('\u206f=1+1').startsWith('"\''));
});

test('v3.5.0 security: airgapped HTML report SHA-256 CSP, bounded SVG coords, zero scripts/forms/style/URLs', () => {
  const expectedHash = `sha256-${crypto.createHash('sha256').update(SLO_HTML_CSS, 'utf8').digest('base64')}`;
  assert.equal(SLO_HTML_STYLE_HASH, expectedHash);
  assert.ok(SLO_HTML_CSP.includes(`style-src '${expectedHash}'`));
  assert.ok(SLO_HTML_CSP.includes("script-src 'none'"));
  assert.ok(SLO_HTML_CSP.includes("default-src 'none'"));

  // Adversarial NaN/Infinity/XSS values inside raw report
  const html = formatSloHtml({
    format: SLO_FORMAT,
    profile: 'multi-provider',
    workspace: '<img src=x onerror=alert(1)> https://evil.test/x',
    targets: { targetP95Ms: NaN, targetSuccessPct: 99, targetCostPer1kCents: Infinity },
    summary: { status: 'BREACHED', sloScore: 15, p95LatencyMs: Infinity, reconciliationOk: true },
    breakdowns: {
      models: [
        {
          model: '<script>alert(1)</script>',
          tier: 'cloud',
          provider: 'anthropic',
          requests: 5,
          p50LatencyMs: NaN,
          p95LatencyMs: 1e20,
          p99LatencyMs: Infinity,
          successRatePct: 90,
          costPer1kUsd: 1e20,
          spendUsd: 50,
          paretoStatus: 'DOMINATED',
          dominatedBy: 'qwen3.5-9b',
          reclaimableUsd: 40,
        },
        {
          model: 'qwen3.5-9b',
          tier: 'local',
          provider: 'local',
          requests: 5,
          p50LatencyMs: 800,
          p95LatencyMs: 1000,
          p99LatencyMs: 1100,
          successRatePct: 100,
          costPer1kUsd: 0,
          spendUsd: 0,
          paretoStatus: 'PARETO_OPTIMAL',
          dominatedBy: null,
          reclaimableUsd: 0,
        },
      ],
      workspaces: [],
    },
    recommendations: [],
  });

  assert.ok(html.includes(SLO_HTML_CSP));
  assert.ok(html.includes('id="sloParetoChart"'));
  assert.doesNotMatch(html, /<script\b/i, 'zero <script>');
  assert.doesNotMatch(html, /<form\b/i, 'zero <form>');
  assert.doesNotMatch(html, /<[a-zA-Z][\w-]*\b[^<>]*?\sstyle\s*=/i, 'zero inline style=');
  assert.doesNotMatch(html, /<[a-zA-Z][\w-]*\b[^<>]*?[\s"'/]on[a-z]+\s*=/i, 'zero inline on*=');
  assert.ok(html.includes('&lt;img src=x onerror=alert(1)&gt;'), 'XSS payload HTML-escaped');
  assert.doesNotMatch(html, /https?:\/\//i, 'zero bare external URLs');
  assert.doesNotMatch(html, /\bNaN\b|\bInfinity\b/, 'zero NaN/Infinity in SVG or HTML');
  assert.equal(escSloHtml('https://evil.example/a'), 'https[:]//evil.example/a');
});

/* ========================================================================= */
/* 4. CLI, File-System Hardening, Read-Only DB & Duplicate Flags             */
/* ========================================================================= */

test('v3.5.0 CLI: --profile, --format text|json|md|csv|html, --out, --html, --strict & 0o600 perms', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v350-cli-'));
  try {
    // --strict exits 2 on BREACHED, 0 on HEALTHY
    const breachRes = runCli(['slo', '--profile', 'slo-breach', '--strict', '--json']);
    assert.equal(breachRes.status, 2);
    const breachJson = JSON.parse(breachRes.stdout);
    assert.equal(breachJson.format, SLO_FORMAT);
    assert.equal(breachJson.summary.status, 'BREACHED');

    const optRes = runCli(['slo', '--profile', 'optimal', '--strict', '--json']);
    assert.equal(optRes.status, 0);
    assert.equal(JSON.parse(optRes.stdout).summary.status, 'HEALTHY');

    // All formats
    const mdRes = runCli(['slo', '--profile', 'multi-provider', '--format', 'md']);
    assert.equal(mdRes.status, 0);
    assert.match(mdRes.stdout, /# AgentRelay AI FinOps SLO/);

    const csvRes = runCli(['slo', '--profile', 'multi-provider', '--format', 'csv']);
    assert.equal(csvRes.status, 0);
    assert.match(csvRes.stdout, /^"scope_type","scope_name"/);

    const htmlOut = path.join(dir, 'slo-report.html');
    const htmlRes = runCli(['slo', '--profile', 'multi-provider', '--html', htmlOut]);
    assert.equal(htmlRes.status, 0);
    const writtenHtml = fs.readFileSync(htmlOut, 'utf8');
    assert.ok(writtenHtml.includes('id="sloParetoChart"'));
    if (process.platform !== 'win32') {
      assert.equal(fs.statSync(htmlOut).mode & 0o777, 0o600, 'HTML output written with 0o600 perms');
    }

    const jsonOut = path.join(dir, 'slo-report.json');
    const outRes = runCli(['slo', '--profile', 'multi-provider', '--format', 'json', '--out', jsonOut]);
    assert.equal(outRes.status, 0);
    assert.equal(JSON.parse(fs.readFileSync(jsonOut, 'utf8')).format, SLO_FORMAT);
    if (process.platform !== 'win32') {
      assert.equal(fs.statSync(jsonOut).mode & 0o777, 0o600, 'JSON output written with 0o600 perms');
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('v3.5.0 CLI security: duplicate flags, zero raw token reflection, AGENTRELAY_DB, symlink parents, /dev/null & chmod 444 DB', () => {
  // Duplicate flags rejected
  for (const args of [
    ['slo', '--profile', 'optimal', '--days', '7', '--days', '14'],
    ['slo', '--profile', 'optimal', '--days=7', '--days=14'],
    ['slo', '--profile', 'optimal', '--json', '--json'],
    ['slo', '--profile', 'optimal', '--strict', '--strict'],
  ]) {
    const res = runCli(args);
    assert.equal(res.status, 1, `duplicate flags rejected: ${args.join(' ')}`);
    assert.match(res.stderr, /Duplicate flag/i);
  }

  // Zero raw token reflection on unknown flag & positional arg
  const unkRes = runCli(['slo', '--sk-ant-api03-SLOCLIUNKNOWN99']);
  assert.equal(unkRes.status, 1);
  assert.ok(!unkRes.stderr.includes('SLOCLIUNKNOWN99'));

  const posRes = runCli(['slo', 'https://u:SloPosSecret88@evil.example/v1']);
  assert.equal(posRes.status, 1);
  assert.ok(!posRes.stderr.includes('SloPosSecret88'));

  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v350-sec-'));
  try {
    // AGENTRELAY_DB traversal & C1 control char rejected without reflection
    const envTrav = runCli(['slo'], { env: { AGENTRELAY_DB: '../escape-SLOENV77.db' } });
    assert.equal(envTrav.status, 1);
    assert.ok(!envTrav.stderr.includes('SLOENV77'));

    const envCtrl = runCli(['slo'], { env: { AGENTRELAY_DB: `${dir}/bad\u009b31m.db` } });
    assert.equal(envCtrl.status, 1);

    // Missing explicit --db must fail and NEVER create a DB file
    const missingDb = path.join(dir, 'never-created.db');
    const missRes = runCli(['slo', '--db', missingDb]);
    assert.equal(missRes.status, 1);
    assert.equal(fs.existsSync(missingDb), false, 'missing --db never creates file');

    // Symlink output file rejected without modifying target or echoing raw path
    const realTarget = path.join(dir, 'real-SLOTARGET.html');
    fs.writeFileSync(realTarget, 'UNTOUCHED', 'utf8');
    const symOut = path.join(dir, 'sym-SLOLINK.html');
    fs.symlinkSync(realTarget, symOut);
    const symRes = runCli(['slo', '--profile', 'optimal', '--html', symOut]);
    assert.equal(symRes.status, 1);
    assert.match(symRes.stderr, /Refusing to write to symlink/);
    assert.ok(!symRes.stderr.includes('SLOLINK'));
    assert.equal(fs.readFileSync(realTarget, 'utf8'), 'UNTOUCHED');

    if (process.platform !== 'win32' && fs.existsSync('/dev/null')) {
      const devNullRes = runCli(['slo', '--profile', 'optimal', '--out', '/dev/null']);
      assert.equal(devNullRes.status, 1);
      assert.match(devNullRes.stderr, /non-regular file/i);
    }

    // Real SQLite DB + chmod 444 read-only + symlink parent rejection
    const realSub = path.join(dir, 'real-sub');
    fs.mkdirSync(realSub);
    const dbFile = path.join(realSub, 'ledger.db');
    const hub = createHub({ dbPath: dbFile });
    hub.logSavings({
      workspace: 'ro-ws',
      tier: 'cloud',
      provider: 'anthropic',
      model: 'claude-sonnet-4',
      inputTokensEst: 4000,
      outputTokensEst: 600,
      actualCostUsd: 0.02,
      estimatedCloudCostUsd: 0.02,
      latencyMs: 920,
      status: 'ok',
    });
    // Live WAL open while hub is open
    const liveRep = buildSloReport(dbFile, { days: 30 });
    assert.equal(liveRep.summary.totalRequests, 1);
    hub.close();

    // chmod 444 read-only DB works cleanly
    if (process.platform !== 'win32') {
      fs.chmodSync(dbFile, 0o444);
    }
    const roCli = runCli(['slo', '--db', dbFile, '--json']);
    assert.equal(roCli.status, 0);
    assert.equal(JSON.parse(roCli.stdout).summary.totalRequests, 1);

    // Symlinked parent directory rejected on --db, AGENTRELAY_DB, --out, --html, and buildSloReport
    const symDir = path.join(dir, 'sym-parent-SLO55');
    fs.symlinkSync(realSub, symDir);
    const symDb = path.join(symDir, 'ledger.db');
    const s1 = runCli(['slo', '--db', symDb]);
    assert.equal(s1.status, 1);
    assert.match(s1.stderr, /symlinked parent directory/i);
    assert.ok(!s1.stderr.includes('SLO55'));

    assert.equal(runCli(['slo'], { env: { AGENTRELAY_DB: symDb } }).status, 1);
    assert.equal(runCli(['slo', '--profile', 'optimal', '--out', path.join(symDir, 'x.json')]).status, 1);
    assert.equal(runCli(['slo', '--profile', 'optimal', '--html', path.join(symDir, 'x.html')]).status, 1);
    assert.throws(() => buildSloReport(symDb), /symlinked parent directory/i);

    // Static check: /proc/self/fd/${fd} TOCTOU protection present in src/slo.mjs
    const sloSrc = fs.readFileSync(path.join(ROOT, 'src', 'slo.mjs'), 'utf8');
    assert.ok(sloSrc.includes('/proc/self/fd/${fd}'), 'uses /proc/self/fd/${fd} on Linux');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

/* ========================================================================= */
/* 5. REST API GET /api/slo & hub.getLedgerSloRows() SQLite Parity           */
/* ========================================================================= */

test('v3.5.0 REST API: GET /api/slo auth gate, loopback Host guard, strict allowlist 400 & security headers', async () => {
  await withServer({ password: 'slo-secret-pass', seed: true }, async (srv) => {
    const port = Number(new URL(srv.url).port);

    // 1. Auth gate -> 401
    const unauth = await rawHttpGet({ port, path: '/api/slo?profile=multi-provider' });
    assert.equal(unauth.status, 401);

    // 2. DNS rebinding / non-loopback Host -> 403
    const badHost = await rawHttpGet({
      port,
      path: '/api/slo?profile=multi-provider',
      headers: { Host: 'evil.example.com' },
    });
    assert.equal(badHost.status, 403);

    // Login to get session cookie
    const loginRes = await fetch(`${srv.url}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password: 'slo-secret-pass' }),
    });
    assert.equal(loginRes.status, 200);
    const cookie = (loginRes.headers.get('set-cookie') || '').split(';')[0];

    // 3. Valid request -> 200 + security headers
    const okRes = await rawHttpGet({
      port,
      path: '/api/slo?profile=multi-provider&targetP95Ms=2500&targetSuccessPct=99',
      headers: { Cookie: cookie },
    });
    assert.equal(okRes.status, 200);
    assert.equal(okRes.headers['x-content-type-options'], 'nosniff');
    assert.match(okRes.headers['cache-control'] || '', /no-store/);
    const body = JSON.parse(okRes.body);
    assert.equal(body.format, SLO_FORMAT);
    assert.equal(body.summary.status, 'AT_RISK');
    assert.equal(body.summary.reconciliationOk, true);

    // 4. Unknown parameter -> 400 zero reflection
    const badParam = await rawHttpGet({
      port,
      path: '/api/slo?secretReflectToken99=1',
      headers: { Cookie: cookie },
    });
    assert.equal(badParam.status, 400);
    assert.ok(!badParam.body.includes('secretReflectToken99'), '400 must not reflect untrusted param');
  });
});

test('v3.5.0 parity: hub.getLedgerSloRows() gives GET /api/slo 100% parity with CLI --db (including optional error_code & fallback_used columns)', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v350-parity-'));
  try {
    const dbFile = path.join(dir, 'parity.db');
    const setupHub = createHub({ dbPath: dbFile });
    setupHub.logSavings({
      workspace: 'alpha',
      tier: 'local',
      provider: 'lm-studio',
      model: 'qwen3.5-9b',
      inputTokensEst: 1500,
      outputTokensEst: 250,
      actualCostUsd: 0,
      estimatedCloudCostUsd: 0.008,
      latencyMs: 950,
      status: 'ok',
    });
    setupHub.logSavings({
      workspace: 'alpha',
      tier: 'cloud',
      provider: 'anthropic',
      model: 'claude-opus-4',
      inputTokensEst: 10000,
      outputTokensEst: 900,
      actualCostUsd: 0.04,
      estimatedCloudCostUsd: 0.04,
      latencyMs: 3600,
      status: 'error',
      fallback: true,
    });
    setupHub.close();

    // Add optional error_code & fallback_used columns
    const rw = new DatabaseSync(dbFile);
    rw.exec("ALTER TABLE savings_ledger ADD COLUMN error_code TEXT DEFAULT '';");
    rw.exec('ALTER TABLE savings_ledger ADD COLUMN fallback_used INTEGER DEFAULT 0;');
    rw.exec("UPDATE savings_ledger SET error_code = 'UPSTREAM_TIMEOUT', fallback_used = 1 WHERE model = 'claude-opus-4';");
    rw.close();

    const hub = createHub({ dbPath: dbFile });
    const srv = await startServer({ hub, host: '127.0.0.1', port: 0, password: '' });
    try {
      const snap = hub.getLedgerSloRows({
        sinceIso: new Date(Date.now() - 30 * DAY).toISOString(),
        untilIso: new Date(Date.now() + 60_000).toISOString(),
        limit: 100,
      });
      assert.equal(snap.rows.length, 2);
      assert.equal(snap.rows[1].errorCode, 'UPSTREAM_TIMEOUT');
      assert.equal(snap.rows[1].fallbackUsed, true);
      assert.equal(snap.rows[1].latencyMs, 3600);

      const port = Number(new URL(srv.url).port);
      const httpRes = await rawHttpGet({ port, path: '/api/slo?profile=ledger&days=30' });
      assert.equal(httpRes.status, 200);
      const httpBody = JSON.parse(httpRes.body);
      const dbRep = buildSloReport(dbFile, { days: 30, appVersion: APP_VERSION });

      assert.equal(httpBody.summary.totalRequests, dbRep.summary.totalRequests);
      assert.equal(httpBody.summary.errorCount, dbRep.summary.errorCount);
      assert.equal(httpBody.summary.fallbackCount, dbRep.summary.fallbackCount);
      assert.equal(httpBody.summary.p95LatencyMs, dbRep.summary.p95LatencyMs);
      assert.equal(httpBody.summary.dominatedSpendCents, dbRep.summary.dominatedSpendCents);
      assert.equal(httpBody.summary.frontierReclaimableCents, dbRep.summary.frontierReclaimableCents);
      assert.equal(httpBody.summary.sloScore, dbRep.summary.sloScore);
      assert.equal(httpBody.summary.status, dbRep.summary.status);
    } finally {
      await srv.close();
      hub.close();
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

/* ========================================================================= */
/* 6. Dashboard Card Static & VM Sandbox Verification                        */
/* ========================================================================= */

test('v3.5.0 UI static & VM sandbox: #v350SloSection & #v350SloPanelScript — zero innerHTML/on*/style/nonce, JSON null guard & HTTP 401 clear', async () => {
  const secStart = DISK_HTML.indexOf(`<section class="sheet" id="${SECTION}"`);
  assert.ok(secStart > 0, `#${SECTION} present in src/ui/index.html`);
  const secEnd = DISK_HTML.indexOf('</section>', secStart) + '</section>'.length;
  const secHtml = DISK_HTML.slice(secStart, secEnd);
  assert.doesNotMatch(secHtml, /\son[a-z]+\s*=/i, 'zero inline handlers in section');
  assert.doesNotMatch(secHtml, /\sstyle\s*=/i, 'zero inline style= in section');
  assert.doesNotMatch(secHtml, /<form\b/i, 'zero new <form> in section');

  const scriptRe = new RegExp(`<script\\s+id="${SCRIPT_ID}">([\\s\\S]*?)<\\/script>`);
  const scriptMatch = DISK_HTML.match(scriptRe);
  assert.ok(scriptMatch, `#${SCRIPT_ID} script present and nonce-free on disk`);
  const scriptBody = scriptMatch[1];
  assert.doesNotMatch(scriptBody, /\binnerHTML\b/, 'zero innerHTML in #v350SloPanelScript');
  assert.doesNotMatch(scriptBody, /\bouterHTML\b/, 'zero outerHTML in #v350SloPanelScript');
  assert.doesNotMatch(scriptBody, /insertAdjacentHTML/, 'zero insertAdjacentHTML');
  assert.doesNotThrow(() => new vm.Script(scriptBody, { filename: `index.html#${SCRIPT_ID}` }));

  // Minimal DOM mock for VM sandbox execution
  const elements = new Map();
  const makeEl = (tag, id = '') => {
    const classes = new Set();
    const attrs = new Map();
    const el = {
      tagName: tag.toUpperCase(),
      id,
      value: '',
      textContent: '',
      className: '',
      dataset: Object.create(null),
      children: [],
      classList: {
        add: (c) => classes.add(c),
        remove: (c) => classes.delete(c),
        toggle: (c, force) => (force ? classes.add(c) : classes.delete(c)),
        contains: (c) => classes.has(c),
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
      contains: () => true,
      closest: (sel) => {
        if (sel === '[data-action]' && el.dataset.action) return el;
        if (sel === '[data-change-action]' && el.dataset.changeAction) return el;
        return null;
      },
    };
    if (id) elements.set(id, el);
    return el;
  };

  for (const id of [
    SECTION,
    'v350SloProfile',
    'v350SloTargetP95',
    'v350SloTargetSuccess',
    'v350SloRunBtn',
    'v350SloError',
    'v350SloStatusBadge',
    'v350SloScorePill',
    'v350SloBurnPill',
    'v350SloParetoPill',
    'v350SloReconPill',
    'v350SloMeta',
    'v350KpiP95',
    'v350KpiP95Note',
    'v350KpiSuccess',
    'v350KpiSuccessNote',
    'v350KpiBurn',
    'v350KpiBurnNote',
    'v350KpiCost1k',
    'v350KpiCost1kNote',
    'v350KpiDominated',
    'v350KpiDominatedNote',
    'v350KpiReclaim',
    'v350KpiReclaimNote',
    'v350SloRows',
    'v350SloRecs',
  ]) {
    makeEl('div', id);
  }
  const profEl = elements.get('v350SloProfile');
  profEl.dataset.changeAction = 'v350-slo-profile';
  profEl.value = 'multi-provider';

  const listeners = new Map();
  const pendingFetches = [];
  const sandbox = {
    URLSearchParams,
    document: {
      getElementById: (id) => elements.get(id) || null,
      createElement: (tag) => makeEl(tag),
      createTextNode: (t) => ({ nodeType: 3, textContent: String(t) }),
      addEventListener: (ev, fn) => listeners.set(ev, fn),
    },
    fetch: (url) =>
      new Promise((resolve) => {
        pendingFetches.push({ url, resolve });
      }),
  };

  vm.runInNewContext(scriptBody, sandbox);
  const flush = () => new Promise((r) => setImmediate(r));
  await flush();
  assert.equal(pendingFetches.length, 1);

  // Trigger a second fetch via profile change
  const changeHandler = listeners.get('change');
  changeHandler({ target: profEl });
  await flush();
  assert.equal(pendingFetches.length, 2);

  // Resolve 2nd fetch with adversarial payload (prototype keys, NaN, null items)
  pendingFetches[1].resolve({
    ok: true,
    status: 200,
    text: async () =>
      JSON.stringify({
        format: SLO_FORMAT,
        profile: '__proto__',
        targets: { targetP95Ms: 2500, targetCostPer1kUsd: 5 },
        summary: {
          status: 'constructor',
          sloScore: NaN,
          reconciliationOk: true,
          totalRequests: 5,
          p95LatencyMs: 900,
          successRatePct: 99.5,
          errorBudgetBurnRate: 0.5,
          dominatedModelCount: 1,
          paretoOptimalCount: 2,
        },
        breakdowns: {
          models: [
            null,
            {
              model: '<img src=x onerror=alert(1)>',
              tier: 'cloud',
              provider: 'anthropic',
              requests: 5,
              p50LatencyMs: 500,
              p95LatencyMs: 900,
              successRatePct: 99.5,
              costPer1kUsd: 12,
              paretoStatus: 'DOMINATED',
              dominatedBy: 'qwen3.5-9b',
              reclaimableUsd: 0.05,
              spendUsd: 0.06,
            },
          ],
        },
        recommendations: [null, { priority: '__proto__', title: 'Check', action: 'Act', estimatedMonthlySavingsUsd: NaN }],
      }),
  });
  await flush();
  await flush();
  assert.equal(elements.get('v350SloStatusBadge').textContent, 'HEALTHY');
  assert.equal(elements.get('v350SloRows').children.length, 1);

  // Stale 1st fetch fails -> ignored
  pendingFetches[0].resolve({ ok: false, status: 500, text: async () => 'null' });
  await flush();
  assert.equal(elements.get('v350SloError').classList.contains('hidden'), true);

  // 401 clears error box and shows unlock hint
  changeHandler({ target: profEl });
  await flush();
  pendingFetches[2].resolve({ ok: false, status: 401, text: async () => '{"error":"Authentication required"}' });
  await flush();
  await flush();
  assert.equal(elements.get('v350SloError').classList.contains('hidden'), true);
  assert.match(elements.get('v350SloMeta').textContent, /Unlock the board/i);
});

/* ========================================================================= */
/* 7. Headless Chrome Verification (Dashboard Card + file:// SVG HTML)       */
/* ========================================================================= */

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
  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v350-chrome-'));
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
    const port = await waitFor(
      () => {
        try {
          return fs.readFileSync(portFile, 'utf8').split('\n')[0].trim() || null;
        } catch {
          return null;
        }
      },
      20_000,
      'DevToolsActivePort'
    );
    const targets = await (await fetch(`http://127.0.0.1:${port}/json/list`)).json();
    const page = targets.find((t) => t.type === 'page');
    assert.ok(page, 'Chrome exposes a page target');

    ws = new WebSocket(page.webSocketDebuggerUrl);
    await new Promise((resolve, reject) => {
      ws.onopen = resolve;
      ws.onerror = reject;
    });
    let nextId = 1;
    const pending = new Map();
    const errors = [];
    const requests = [];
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
      if (msg.method === 'Network.requestWillBeSent') requests.push(msg.params.request.url);
      if (msg.method === 'Network.responseReceived') {
        responses.push({ url: msg.params.response.url, status: msg.params.response.status });
      }
      if (msg.method === 'Log.entryAdded' && msg.params.entry.level === 'error') {
        errors.push(`log: ${msg.params.entry.text}`);
      }
      if (msg.method === 'Runtime.consoleAPICalled' && msg.params.type === 'error') {
        errors.push(`console: ${msg.params.args.map((a) => a.value ?? a.description).join(' ')}`);
      }
      if (msg.method === 'Runtime.exceptionThrown') {
        errors.push(`exception: ${JSON.stringify(msg.params.exceptionDetails)}`);
      }
    };

    const send = (method, params = {}) =>
      new Promise((resolve) => {
        const id = nextId++;
        pending.set(id, resolve);
        ws.send(JSON.stringify({ id, method, params }));
      });

    await send('Page.enable');
    await send('Runtime.enable');
    await send('Network.enable');
    await send('Log.enable');
    await send('Page.addScriptToEvaluateOnNewDocument', {
      source: `window.__cspViolations = []; window.__xss = 0; document.addEventListener('securitypolicyviolation', (e) => window.__cspViolations.push(e.violatedDirective + ':' + e.blockedURI));`,
    });

    await send('Page.navigate', { url });
    await waitFor(() => loaded, 20_000, `page load for ${url}`);

    const evaluate = async (expression) => {
      const res = await send('Runtime.evaluate', { expression, returnByValue: true, awaitPromise: true });
      if (res.result && res.result.exceptionDetails) {
        throw new Error(`evaluate error: ${JSON.stringify(res.result.exceptionDetails)}`);
      }
      return res.result?.result?.value;
    };
    const until = (expr, label) => waitFor(() => evaluate(expr), 15_000, label);
    await fn({ evaluate, until, errors, requests, responses });
  } finally {
    if (ws) {
      try {
        ws.close();
      } catch {
        /* ignore */
      }
    }
    proc.kill('SIGKILL');
    await new Promise((resolve) => {
      if (proc.exitCode !== null || proc.signalCode !== null) return resolve();
      proc.once('exit', resolve);
      setTimeout(resolve, 1000);
    });
    try {
      fs.rmSync(userDataDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
    } catch {
      /* ignore */
    }
  }
}

test('v3.5.0 headless Chrome: #v350SloSection dashboard card — profiles, SLO targets, KPIs & Pareto table, zero CSP/console/404/XSS', { timeout: 90_000 }, async (t) => {
  const chromePath = findChrome();
  if (!chromePath) {
    t.diagnostic('Chrome not found (set CHROME_PATH); browser verification skipped');
    return;
  }
  t.diagnostic(`using ${chromePath}`);
  await withServer({ seed: true }, async (srv) => {
    await withChromePage(chromePath, `${srv.url}/`, async ({ evaluate, until, errors, requests, responses }) => {
      const waitLoaded = async (expectedUrl, label) => {
        await until(`document.getElementById('${SECTION}').dataset.loaded === ${JSON.stringify(expectedUrl)}`, label);
        return evaluate(`({
          status: document.getElementById('v350SloStatusBadge').textContent,
          rows: document.querySelectorAll('#v350SloRows tr[data-slo-model]').length,
          recs: document.querySelectorAll('#v350SloRecs li').length,
          errorHidden: document.getElementById('v350SloError').classList.contains('hidden'),
          noFormsOrStyle: document.querySelectorAll('#${SECTION} form, #${SECTION} [style]').length,
          noInjectedImg: document.querySelectorAll('#${SECTION} img').length,
        })`);
      };

      const initial = await waitLoaded(
        '/api/slo?profile=ledger&targetP95Ms=2500&targetSuccessPct=99',
        'initial v3.5.0 slo load'
      );
      assert.equal(initial.rows, 2);
      assert.equal(initial.errorHidden, true);
      assert.equal(initial.noFormsOrStyle, 0);
      assert.equal(initial.noInjectedImg, 0);

      // Switch to slo-breach -> BREACHED
      await evaluate(`(() => {
        const p = document.getElementById('v350SloProfile');
        p.value = 'slo-breach';
        p.dispatchEvent(new Event('change', { bubbles: true }));
      })()`);
      const breach = await waitLoaded(
        '/api/slo?profile=slo-breach&targetP95Ms=2500&targetSuccessPct=99',
        'slo-breach load'
      );
      assert.equal(breach.status, 'BREACHED');
      assert.equal(breach.rows, 5);
      assert.ok(breach.recs >= 3);

      // Switch to optimal + custom targetP95Ms=2000
      await evaluate(`(() => {
        const p = document.getElementById('v350SloProfile');
        p.value = 'optimal';
        p.dispatchEvent(new Event('change', { bubbles: true }));
      })()`);
      await waitLoaded('/api/slo?profile=optimal&targetP95Ms=2500&targetSuccessPct=99', 'optimal load');
      await evaluate(`(() => {
        document.getElementById('v350SloTargetP95').value = '2000';
        document.getElementById('v350SloRunBtn').click();
      })()`);
      const opt = await waitLoaded(
        '/api/slo?profile=optimal&targetP95Ms=2000&targetSuccessPct=99',
        'optimal p95 2000 load'
      );
      assert.equal(opt.status, 'HEALTHY');
      assert.equal(opt.rows, 3);

      assert.ok(responses.some((r) => r.url.includes('/api/slo?profile=slo-breach') && r.status === 200));
      assert.ok(!responses.some((r) => r.status === 404));
      assert.ok(requests.every((u) => u.startsWith(srv.url) || u.startsWith('data:')), 'zero third-party requests');
      assert.deepEqual(await evaluate('window.__cspViolations'), [], 'zero CSP violations');
      assert.equal(await evaluate('window.__xss'), 0, 'zero XSS');
      assert.deepEqual(errors, [], 'zero console/network errors');
      assert.equal(await evaluate(`[...document.scripts].every((s) => s.nonce && s.nonce.length > 0)`), true);
    });
  });
});

test('v3.5.0 headless Chrome: standalone file:// airgapped dark-mode SVG HTML report renders #sloParetoChart with zero CSP violations & zero external requests', { timeout: 90_000 }, async (t) => {
  const chromePath = findChrome();
  if (!chromePath) {
    t.diagnostic('Chrome not found (set CHROME_PATH); file:// HTML verification skipped');
    return;
  }
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v350-html-'));
  try {
    const file = path.join(dir, 'slo-scorecard.html');
    const { html: htmlDoc } = buildSloHtmlReport(
      null,
      { profile: 'multi-provider', targetP95Ms: 2500, targetSuccessPct: 99, appVersion: APP_VERSION },
      { now: () => NOW }
    );
    fs.writeFileSync(file, htmlDoc, 'utf8');
    const fileUrl = pathToFileURL(file).href;
    await withChromePage(chromePath, fileUrl, async ({ evaluate, errors, requests, responses }) => {
      await new Promise((r) => setTimeout(r, 300));
      const state = await evaluate(`({
        title: document.title,
        scripts: document.scripts.length,
        forms: document.forms.length,
        chartRect: document.getElementById('sloParetoChart').getBoundingClientRect().toJSON(),
        optDots: document.querySelectorAll('#sloParetoChart .dot-optimal').length,
        domDots: document.querySelectorAll('#sloParetoChart .dot-dominated').length,
        frontierLine: document.querySelectorAll('#sloParetoChart .svg-frontier').length,
        bg: getComputedStyle(document.body).backgroundColor,
        handlersOrStyle: [...document.querySelectorAll('*')].filter((el) => [...el.attributes].some((a) => /^on/i.test(a.name) || a.name === 'style')).length,
        injected: document.querySelectorAll('img, script, iframe, link, object, embed').length,
      })`);
      assert.match(state.title, /^AgentRelay AI FinOps SLO/);
      assert.equal(state.scripts, 0);
      assert.equal(state.forms, 0);
      assert.ok(state.chartRect.width > 200 && state.chartRect.height > 100, '#sloParetoChart rendered');
      assert.equal(state.optDots, 3);
      assert.equal(state.domDots, 2);
      assert.equal(state.frontierLine, 1);
      assert.equal(state.bg, 'rgb(7, 11, 20)', 'dark-mode hashed <style> applied');
      assert.equal(state.handlersOrStyle, 0);
      assert.equal(state.injected, 0);
      assert.ok(requests.every((u) => u.startsWith('file://')), 'zero external network requests');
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
/* 8. Release Verification & Zero-Dependency Guardrails                      */
/* ========================================================================= */

test('v3.5.0 release: version >= 3.5.0 everywhere, zero runtime & dev dependencies, no package-lock.json, README + CHANGELOG updated', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  const [maj, min] = String(pkg.version).split('.').map(Number);
  assert.ok(maj > 3 || (maj === 3 && min >= 5), `expected version >= 3.5.0, got ${pkg.version}`);
  assert.equal(APP_VERSION, pkg.version);
  assert.deepEqual(pkg.dependencies ?? {}, {});
  assert.deepEqual(pkg.devDependencies ?? {}, {});
  assert.equal(fs.existsSync(path.join(ROOT, 'package-lock.json')), false, 'no package-lock.json');

  const hub = createHub({ dbPath: ':memory:' });
  try {
    const init = handleMcpRequest(hub, { jsonrpc: '2.0', id: 1, method: 'initialize', params: {} });
    assert.equal(init.result.serverInfo.version, pkg.version);
  } finally {
    hub.close();
  }

  const readme = fs.readFileSync(path.join(ROOT, 'README.md'), 'utf8');
  assert.match(readme, /## What's new in v3\.5\.0/);
  assert.match(readme, /#v350SloSection/);
  assert.match(readme, /agentrelay slo/);

  const changelog = fs.readFileSync(path.join(ROOT, 'CHANGELOG.md'), 'utf8');
  assert.match(changelog, /## \[3\.5\.0\]/);
  assert.ok(changelog.indexOf('[3.5.0]') < changelog.indexOf('[3.4.0]'));
  assert.deepEqual([...SLO_PROFILES], ['ledger', 'multi-provider', 'slo-breach', 'optimal']);
  assert.ok(SLO_QUERY_PARAMS.includes('targetP95Ms'));
  assert.ok(SLO_QUERY_PARAMS.includes('targetSuccessPct'));
  assert.ok(SLO_QUERY_PARAMS.includes('targetCostPer1kCents'));
});

/* ========================================================================= */
/* 9. v3.5.0 Security Audit Regression Tests (ALL 9 Findings)                */
/* ========================================================================= */

test('v3.5.0 security #1 (HIGH): mid-token \\r/\\n/\\t secret & URL-credential tail leakage eliminated across anomalies/slo/cache-audit/pricing-shock', () => {
  const antTail = 'sk-ant-api03-123456789012\nLEAKED_TAIL_9988';
  const antCrLfTail = 'sk-ant-api03-123456789012\r\nLEAKED_CRLF_7766';
  const bearerTail = 'Bearer abcdefgh1234\nLEAKED_TAIL_9988';
  const bearerTabTail = 'Bearer\tabcdefgh1234\nLEAKED_TAB_5544';
  const urlSemiTail = 'https://api.example.com/v1?ok=1;api_key=SLOSEMI\tKEY99';

  for (const fn of [
    cleanSecretSafe,
    cleanWhitespaceSafe,
    sanitizeSloLabel,
    sanitizeCacheAuditLabel,
    sanitizeShockLabel,
    sanitizeSloCsvCell,
  ]) {
    assert.ok(!fn(antTail).includes('LEAKED_TAIL_9988'), `${fn.name} scrubbed sk-ant \\n tail`);
    assert.ok(!fn(antTail).includes('123456789012'), `${fn.name} scrubbed sk-ant prefix`);
    assert.ok(!fn(antCrLfTail).includes('LEAKED_CRLF_7766'), `${fn.name} scrubbed sk-ant \\r\\n tail`);
    assert.ok(!fn(bearerTail).includes('LEAKED_TAIL_9988'), `${fn.name} scrubbed Bearer \\n tail`);
    assert.ok(!fn(bearerTail).includes('abcdefgh1234'), `${fn.name} scrubbed Bearer prefix`);
    assert.ok(!fn(bearerTabTail).includes('LEAKED_TAB_5544'), `${fn.name} scrubbed Bearer\\t + \\n tail`);
    assert.ok(!fn(urlSemiTail).includes('SLOSEMI'), `${fn.name} scrubbed URL ;api_key prefix`);
    assert.ok(!fn(urlSemiTail).includes('KEY99'), `${fn.name} scrubbed URL ;api_key \\t tail`);
  }

  // Benign whitespace still normalizes cleanly to spaces
  assert.equal(sanitizeSloLabel('  hello\tworld  '), 'hello world');
  assert.equal(sanitizeCacheAuditLabel('  hello\tworld  '), 'hello world');
  assert.equal(sanitizeShockLabel('  hello\tworld  '), 'hello world');
  assert.equal(cleanWhitespaceSafe('  hello\tworld  ').trim(), 'hello world');
  assert.equal(sanitizeSloCsvCell('hello\tworld'), '"hello world"');

  // Verify across all 5 SLO renderers with raw unsanitized report input
  const rawReport = {
    format: SLO_FORMAT,
    schemaVersion: 1,
    generatedAt: new Date(NOW).toISOString(),
    appVersion: APP_VERSION,
    days: 30,
    profile: 'ledger',
    workspace: antTail,
    targets: { targetP95Ms: 2500, targetSuccessPct: 99, targetCostPer1kCents: 500, targetCostPer1kUsd: 5 },
    summary: { status: 'HEALTHY', sloScore: 95, reconciliationOk: true },
    breakdowns: {
      models: [
        {
          model: `${bearerTail} ${urlSemiTail}`,
          tier: 'cloud',
          provider: 'anthropic',
          requests: 1,
          p95LatencyMs: 500,
          successRatePct: 100,
          costPer1kUsd: 1,
          spendUsd: 0.01,
          paretoStatus: 'PARETO_OPTIMAL',
        },
      ],
      workspaces: [{ workspace: urlSemiTail, sloStatus: 'HEALTHY', requests: 1, errorCount: 0, p95LatencyMs: 500, successRatePct: 100, errorBudgetBurnRate: 0, spendUsd: 0.01 }],
      providers: [],
    },
    recommendations: [{ id: 'R1', priority: 'HIGH', title: antTail, action: `${bearerTail} ${urlSemiTail}`, estimatedMonthlySavingsUsd: 0 }],
  };
  for (const [name, out] of [
    ['text', formatSloText(rawReport)],
    ['json', formatSloJson(rawReport)],
    ['md', formatSloMarkdown(rawReport)],
    ['csv', formatSloCsv(rawReport)],
    ['html', formatSloHtml(rawReport)],
  ]) {
    assert.ok(!out.includes('LEAKED_TAIL_9988'), `${name} has zero mid-token \\n secret tail`);
    assert.ok(!out.includes('SLOSEMI'), `${name} has zero URL ;api_key prefix`);
    assert.ok(!out.includes('KEY99'), `${name} has zero URL ;api_key \\t tail`);
  }
});

test('v3.5.0 security #2 (HIGH): invisible zero-width & directional formatters stripped before secret/URL scrubbing across all 5 renderers & HTTP JSON', async () => {
  const zwKey = 'sk-ant-\u200bapi03-ZWSPSECRET123456';
  const lrmKey = 'sk-ant-\u200eapi03-LRMSECRET654321';
  const shyKey = 'sk-ant-\u00adapi03-SHYSECRET112233';
  const bomKey = 'sk-ant-\ufeffapi03-BOMSECRET445566';
  const zwUrl = 'https://api.example.com/v1?api_\u200bkey=ZWURLSECRET9988';

  for (const [input, needle] of [
    [zwKey, 'ZWSPSECRET123456'],
    [lrmKey, 'LRMSECRET654321'],
    [shyKey, 'SHYSECRET112233'],
    [bomKey, 'BOMSECRET445566'],
    [zwUrl, 'ZWURLSECRET9988'],
  ]) {
    assert.ok(!cleanSecretSafe(input).includes(needle), `cleanSecretSafe scrubbed ${needle}`);
    assert.ok(!sanitizeSloLabel(input).includes(needle), `sanitizeSloLabel scrubbed ${needle}`);
    assert.ok(!sanitizeSloCsvCell(input).includes(needle), `sanitizeSloCsvCell scrubbed ${needle}`);
  }

  const report = computeSloScorecard({
    rows: [
      { workspace: zwKey, tier: 'cloud', provider: 'anthropic', model: lrmKey, actualCostUsd: 0.01, latencyMs: 400, createdAt: NOW - HOUR },
      { workspace: zwUrl, tier: 'overflow', provider: 'openrouter', model: `${shyKey} ${bomKey}`, actualCostUsd: 0.002, latencyMs: 800, createdAt: NOW - HOUR },
    ],
    nowMs: NOW,
  });

  for (const [name, out] of [
    ['text', formatSloText(report)],
    ['json', formatSloJson(report)],
    ['md', formatSloMarkdown(report)],
    ['csv', formatSloCsv(report)],
    ['html', formatSloHtml(report)],
  ]) {
    assert.ok(!out.includes('ZWSPSECRET123456'), `${name} scrubbed \\u200b secret`);
    assert.ok(!out.includes('LRMSECRET654321'), `${name} scrubbed \\u200e secret`);
    assert.ok(!out.includes('SHYSECRET112233'), `${name} scrubbed \\u00ad secret`);
    assert.ok(!out.includes('BOMSECRET445566'), `${name} scrubbed \\ufeff secret`);
    assert.ok(!out.includes('ZWURLSECRET9988'), `${name} scrubbed \\u200b URL param`);
    assert.doesNotMatch(out, /[\u00ad\u034f\u061c\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]/, `${name} contains zero invisible formatters`);
  }

  // Verify live HTTP GET /api/slo JSON redacts zero-width / directional-mark secrets
  await withServer({ seed: false }, async (srv, hub) => {
    hub.logSavings({ workspace: zwKey, tier: 'cloud', provider: 'anthropic', model: lrmKey, actualCostUsd: 0.01, latencyMs: 300 });
    hub.logSavings({ workspace: zwUrl, tier: 'overflow', provider: 'openrouter', model: bomKey, actualCostUsd: 0.002, latencyMs: 500 });
    const res = await fetch(`${srv.url}/api/slo?profile=ledger`);
    assert.equal(res.status, 200);
    const body = await res.text();
    assert.ok(!body.includes('ZWSPSECRET123456'), 'HTTP JSON scrubbed \\u200b key');
    assert.ok(!body.includes('LRMSECRET654321'), 'HTTP JSON scrubbed \\u200e key');
    assert.ok(!body.includes('BOMSECRET445566'), 'HTTP JSON scrubbed \\ufeff key');
    assert.ok(!body.includes('ZWURLSECRET9988'), 'HTTP JSON scrubbed \\u200b URL param');
  });
});

test('v3.5.0 security #3 (MEDIUM): RFC 3986 semicolon/matrix path parameters scrubbed in sanitizeUrl & scrubMalformedUrlToken', () => {
  const m1 = sanitizeUrl('https://api.example.com/v1;api_key=MATRIXSECRET99');
  assert.ok(!m1.includes('MATRIXSECRET99'), `scrubbed matrix api_key: ${m1}`);
  assert.equal(m1, 'https://api.example.com/v1');

  const m2 = sanitizeUrl('https://api.example.com/v1;version=2;token=MATTOK88;env=prod/items;password=MATPASS77');
  assert.ok(!m2.includes('MATTOK88'));
  assert.ok(!m2.includes('MATPASS77'));
  assert.equal(m2, 'https://api.example.com/v1;version=2;env=prod/items');

  // Benign matrix params round-trip byte-for-byte
  const benign = 'https://api.example.com/v1;version=2/items';
  assert.equal(sanitizeUrl(benign), benign);
  assert.equal(cleanSecretSafe(benign), benign);

  // Malformed URL (invalid port :99999) matrix path params scrubbed via scrubMalformedUrlToken
  const malMatrix = 'call https://api.example.com:99999/v1;ok=1;api_key=MALMATRIX99/users;password=MALPASS88?foo=bar';
  const cleanedMal = cleanSecretSafe(malMatrix);
  assert.ok(!cleanedMal.includes('MALMATRIX99'), `malformed matrix api_key scrubbed: ${cleanedMal}`);
  assert.ok(!cleanedMal.includes('MALPASS88'), `malformed matrix password scrubbed: ${cleanedMal}`);
  assert.ok(cleanedMal.includes(';ok=1'), 'benign matrix param preserved');
});

test('v3.5.0 security #4 (MEDIUM): unmeasured (latencySamples===0) models cannot dominate measured models & broken (<50% success) models excluded from SVG .svg-frontier polyline', () => {
  // Part A: unmeasured model (no latencyMs -> latencySamples === 0, p95=0) must NOT dominate measured model
  const unmeasuredVsMeasured = computeSloScorecard({
    rows: [
      { workspace: 'w', tier: 'cloud', provider: 'anthropic', model: 'measured-model', actualCostUsd: 0.01, latencyMs: 500, createdAt: NOW - HOUR },
      { workspace: 'w', tier: 'overflow', provider: 'openrouter', model: 'unmeasured-cheap', actualCostUsd: 0.005, createdAt: NOW - HOUR },
      { workspace: 'w', tier: 'cloud', provider: 'openai', model: 'unmeasured-expensive', actualCostUsd: 0.02, createdAt: NOW - HOUR },
    ],
    nowMs: NOW,
  });
  const byM = Object.fromEntries(unmeasuredVsMeasured.breakdowns.models.map((m) => [m.model, m]));
  assert.equal(byM['measured-model'].paretoStatus, 'PARETO_OPTIMAL', 'unmeasured model cannot dominate measured model');
  assert.equal(byM['unmeasured-cheap'].paretoStatus, 'PARETO_OPTIMAL');
  assert.equal(byM['unmeasured-expensive'].paretoStatus, 'DOMINATED', 'cheaper unmeasured still dominates costlier unmeasured');
  assert.equal(byM['unmeasured-expensive'].dominatedBy, 'unmeasured-cheap');
  assert.equal(unmeasuredVsMeasured.summary.reconciliationOk, true);

  // Part B: broken (<50% success) model excluded from green .svg-frontier polyline
  const withBrokenOneHealthy = computeSloScorecard({
    rows: [
      { workspace: 'w', tier: 'cloud', provider: 'anthropic', model: 'healthy-fast', actualCostUsd: 0.008, latencyMs: 600, status: 'ok', createdAt: NOW - HOUR },
      { workspace: 'w', tier: 'local', provider: 'lm-studio', model: 'broken-fast-fail', actualCostUsd: 0, latencyMs: 25, status: 'error', errorCode: 'HTTP_500', createdAt: NOW - HOUR },
    ],
    nowMs: NOW,
  });
  const htmlOneHealthy = formatSloHtml(withBrokenOneHealthy);
  assert.ok(!htmlOneHealthy.includes('class="svg-frontier"'), 'single healthy + broken model must not draw green frontier polyline to broken stub');

  const withBrokenTwoHealthy = computeSloScorecard({
    rows: [
      { workspace: 'w', tier: 'cloud', provider: 'anthropic', model: 'healthy-fast', actualCostUsd: 0.01, latencyMs: 500, status: 'ok', createdAt: NOW - HOUR },
      { workspace: 'w', tier: 'local', provider: 'lm-studio', model: 'healthy-free', actualCostUsd: 0, latencyMs: 1400, status: 'ok', createdAt: NOW - HOUR },
      { workspace: 'w', tier: 'local', provider: 'lm-studio', model: 'broken-stub', actualCostUsd: 0, latencyMs: 20, status: 'error', errorCode: 'HTTP_500', createdAt: NOW - HOUR },
    ],
    nowMs: NOW,
  });
  const htmlTwoHealthy = formatSloHtml(withBrokenTwoHealthy);
  const polyMatch = htmlTwoHealthy.match(/<polyline class="svg-frontier" points="([^"]+)"\/>/);
  assert.ok(polyMatch, 'two healthy PARETO_OPTIMAL models draw frontier polyline');
  assert.equal(polyMatch[1].trim().split(/\s+/).length, 2, 'frontier polyline connects ONLY the 2 healthy models, excluding broken-stub');
});

test('v3.5.0 security #5 (MEDIUM): fail closed on missing AGENTRELAY_DB & corrupt/non-SQLite DB under --strict (zero path reflection)', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v350-sec5-'));
  try {
    const missingEnvDb = path.join(dir, 'missing-ENVFAILCLOSED88.db');
    const rEnv = runCli(['slo', '--strict'], { env: { AGENTRELAY_DB: missingEnvDb } });
    assert.equal(rEnv.status, 1, 'missing AGENTRELAY_DB must fail closed (exit 1, never exit 0)');
    assert.match(rEnv.stderr, /Database file not found/i);
    assert.ok(!rEnv.stderr.includes('ENVFAILCLOSED88'), 'zero path reflection on missing AGENTRELAY_DB');
    assert.equal(fs.existsSync(missingEnvDb), false, 'never creates missing AGENTRELAY_DB');

    const corruptDb = path.join(dir, 'corrupt-CORRUPTSENTINEL99.db');
    fs.writeFileSync(corruptDb, 'THIS IS NOT A VALID SQLITE DATABASE FILE!!!', 'utf8');
    assert.throws(
      () => buildSloReport(corruptDb, { nowMs: NOW }),
      (err) => {
        assert.match(err.message, /Unable to read SQLite ledger database/);
        assert.ok(!err.message.includes('CORRUPTSENTINEL99'), 'zero path reflection on corrupt DB');
        return true;
      }
    );
    const rCorrupt = runCli(['slo', '--db', corruptDb, '--strict']);
    assert.equal(rCorrupt.status, 1, 'corrupt DB under --strict must fail closed (exit 1)');
    assert.match(rCorrupt.stderr, /Unable to read SQLite ledger database/);
    assert.ok(!rCorrupt.stderr.includes('CORRUPTSENTINEL99'));

    // Valid SQLite DB without savings_ledger table still returns clean empty report
    const emptyValidDb = path.join(dir, 'valid-no-ledger.db');
    const db = new DatabaseSync(emptyValidDb);
    db.exec('CREATE TABLE other_tbl (id INTEGER PRIMARY KEY);');
    db.close();
    const emptyRep = buildSloReport(emptyValidDb, {}, { now: () => NOW });
    assert.equal(emptyRep.summary.totalRequests, 0);
    assert.equal(emptyRep.summary.status, 'HEALTHY');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('v3.5.0 security #6 (LOW): single getLedgerSloRows in hub.mjs, fallback_used="true"/"yes"/1 parity & PRAGMA query_only restored', () => {
  // Single declaration in src/hub.mjs (no shadowed duplicate)
  const hubSrc = fs.readFileSync(path.join(ROOT, 'src', 'hub.mjs'), 'utf8');
  const declMatches = hubSrc.match(/function\s+getLedgerSloRows\s*\(/g) || [];
  assert.equal(declMatches.length, 1, 'src/hub.mjs must declare getLedgerSloRows exactly once');

  // Text fallback_used ('true', 'yes', '1') parity between hub.getLedgerSloRows() and buildSloReport(dbPath)
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v350-sec6-'));
  try {
    const dbFile = path.join(dir, 'fallback-parity.db');
    const hub = createHub({ dbPath: dbFile });
    hub.close();

    // Add text fallback_used rows directly into SQLite
    const rawDb = new DatabaseSync(dbFile);
    rawDb.exec('ALTER TABLE savings_ledger ADD COLUMN fallback_used TEXT;');
    const ins = rawDb.prepare(
      `INSERT INTO savings_ledger (workspace, tier, provider, model, task_type, input_tokens_est, output_tokens_est, actual_cost_usd, estimated_cloud_cost_usd, latency_ms, status, fallback_used, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    );
    const ts = new Date(NOW - HOUR).toISOString();
    ins.run('ws', 'cloud', 'anthropic', 'claude-sonnet-4', 'code', 1000, 200, 0.01, 0.01, 500, 'ok', 'true', ts);
    ins.run('ws', 'cloud', 'anthropic', 'claude-sonnet-4', 'code', 1000, 200, 0.01, 0.01, 520, 'ok', 'yes', ts);
    ins.run('ws', 'cloud', 'anthropic', 'claude-sonnet-4', 'code', 1000, 200, 0.01, 0.01, 510, 'ok', '1', ts);
    ins.run('ws', 'cloud', 'anthropic', 'claude-sonnet-4', 'code', 1000, 200, 0.01, 0.01, 490, 'ok', 'false', ts);
    ins.run('ws', 'cloud', 'anthropic', 'claude-sonnet-4', 'code', 1000, 200, 0.01, 0.01, 480, 'ok', '0', ts);
    rawDb.close();

    const hub2 = createHub({ dbPath: dbFile });
    try {
      const viaHub = buildSloReport(hub2, { days: 30 }, { now: () => NOW });
      const viaPath = buildSloReport(dbFile, { days: 30 }, { now: () => NOW });
      assert.equal(viaHub.summary.fallbackCount, 3, 'hub counts true/yes/1 fallback_used rows');
      assert.equal(viaPath.summary.fallbackCount, 3, 'path loader counts true/yes/1 fallback_used rows');
      assert.equal(viaHub.summary.fallbackRatePct, viaPath.summary.fallbackRatePct);

      // PRAGMA query_only must be restored so subsequent hub writes succeed
      hub2.logSavings({ workspace: 'after-read', tier: 'local', provider: 'lm-studio', model: 'qwen3.5-9b', actualCostUsd: 0 });
    } finally {
      hub2.close();
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('v3.5.0 security #7 (LOW): O(M log M) Pareto sweep matches exact brute-force dominance & WAL sidecar fails closed on non-ENOENT lstat errors', () => {
  // Deterministic 120-model stress matrix covering healthy/broken, measured/unmeasured, and ties
  const rows = [];
  for (let i = 0; i < 120; i++) {
    const measured = i % 5 !== 0;
    const broken = i % 7 === 0;
    const p95 = measured ? 100 + ((i * 73) % 15) * 100 : undefined; // intentional latency ties
    const cost = (((i * 37) % 12) * 0.002); // intentional cost ties
    rows.push({
      workspace: 'bench',
      tier: cost === 0 ? 'local' : 'cloud',
      provider: 'anthropic',
      model: `m-${String(i).padStart(3, '0')}`,
      actualCostUsd: cost,
      latencyMs: p95,
      status: broken ? 'error' : 'ok',
      errorCode: broken ? 'HTTP_500' : '',
      createdAt: NOW - HOUR,
    });
  }
  const rep = computeSloScorecard({ rows, nowMs: NOW });
  assert.equal(rep.summary.reconciliationOk, true);

  // Independently verify every returned model against the exact O(M^2) definition
  const metaByModel = Object.create(null);
  for (const r of rows) {
    metaByModel[r.model] = {
      model: r.model,
      p95: r.latencyMs ?? 0,
      costMicro: BigInt(Math.round(r.actualCostUsd * 1e6)) * 1000n,
      healthy: r.status !== 'error',
      measured: r.latencyMs !== undefined,
    };
  }
  const allMeta = Object.values(metaByModel);
  const bruteDominates = (c, t) => {
    if (c === t) return false;
    if (t.healthy && !c.healthy) return false;
    if (t.measured && !c.measured) return false;
    return c.p95 <= t.p95 && c.costMicro <= t.costMicro && (c.p95 < t.p95 || c.costMicro < t.costMicro);
  };
  for (const m of rep.breakdowns.models) {
    const tm = metaByModel[m.model];
    const shouldBeDom = allMeta.some((c) => bruteDominates(c, tm));
    assert.equal(m.paretoStatus, shouldBeDom ? 'DOMINATED' : 'PARETO_OPTIMAL', `exact sweep parity for ${m.model}`);
    if (shouldBeDom) {
      assert.ok(m.dominatedBy && bruteDominates(metaByModel[m.dominatedBy], tm), `valid dominator for ${m.model}`);
    }
  }

  // WAL sidecar fail-closed check (non-ENOENT error such as ENAMETOOLONG on 253-byte filename + '-wal')
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v350-sec7-'));
  try {
    const longDb = path.join(dir, `${'a'.repeat(250)}.db`);
    let created = false;
    try {
      const db = new DatabaseSync(longDb);
      db.exec('CREATE TABLE t (id INTEGER PRIMARY KEY);');
      db.close();
      created = true;
    } catch {
      created = false;
    }
    if (created) {
      assert.throws(
        () => buildSloReport(longDb, {}, { now: () => NOW }),
        /Unable to validate database WAL sidecar/
      );
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('v3.5.0 security #8 (LOW): bidi --out/workspace rejection, CSV leading | & bare www. defanging', () => {
  // 8a. Bidi override/isolate rejected in workspace option/query AND CLI --out/--html/--db
  for (const badWs of ['ws\u202eevil', 'ws\u2066evil', 'ws\u202aevil', 'ws\u2069evil']) {
    assert.throws(() => normalizeSloOptions({ workspace: badWs }), /printable characters only/i);
    assert.throws(() => parseSloQuery(new URLSearchParams({ workspace: badWs })), /printable characters only/i);
  }
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v350-sec8-'));
  try {
    const rOutBidi = runCli(['slo', '--profile', 'optimal', '--out', path.join(dir, 'rep\u202e.json')]);
    assert.equal(rOutBidi.status, 1, 'CLI --out rejects bidi override char');
    assert.match(rOutBidi.stderr, /valid printable file path/i);

    const rHtmlBidi = runCli(['slo', '--profile', 'optimal', '--html', path.join(dir, 'rep\u2066.html')]);
    assert.equal(rHtmlBidi.status, 1, 'CLI --html rejects bidi isolate char');

    const rDbBidi = runCli(['slo', '--db', path.join(dir, 'db\u202e.sqlite')]);
    assert.equal(rDbBidi.status, 1, 'CLI --db rejects bidi override char');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }

  // 8b. Leading | neutralized in src/csv.mjs and sanitizeSloCsvCell
  assert.equal(isFormulaLike('|calc'), true);
  assert.equal(isFormulaLike('  |calc'), true);
  assert.equal(isFormulaLike('\uff5ccalc'), true);
  assert.equal(neutralizeFormula('|calc'), "'|calc");
  assert.equal(csvCell('|calc'), `"'|calc"`);
  assert.equal(sanitizeSloCsvCell('|calc'), `"'|calc"`);
  assert.equal(sanitizeSloCsvCell('  |calc'), `"'  |calc"`);
  assert.equal(isFormulaLike('a|b'), false, 'non-leading | is not treated as a formula trigger');

  // 8c. Bare www. autolinks defanged in safeMd() & safeMdCode()
  const md = formatSloMarkdown({
    format: SLO_FORMAT,
    profile: 'ledger',
    workspace: 'www.phish-filter.example/login',
    targets: { targetP95Ms: 2500, targetSuccessPct: 99, targetCostPer1kCents: 500 },
    summary: { status: 'HEALTHY', sloScore: 95, reconciliationOk: true },
    breakdowns: {
      models: [
        {
          model: 'www.evil-model.example/run',
          tier: 'cloud',
          requests: 1,
          p95LatencyMs: 300,
          successRatePct: 100,
          costPer1kUsd: 1,
          spendUsd: 0.01,
          paretoStatus: 'PARETO_OPTIMAL',
        },
      ],
      workspaces: [{ workspace: 'visit www.evil-ws.example/steal', sloStatus: 'HEALTHY', requests: 1, errorCount: 0, p95LatencyMs: 300, successRatePct: 100, errorBudgetBurnRate: 0, spendUsd: 0.01 }],
      providers: [],
    },
    recommendations: [{ id: 'R1', priority: 'LOW', title: 'Avoid www.bad-rec.example', action: 'Never click WWW.BAD-ACTION.EXAMPLE/x', estimatedMonthlySavingsUsd: 0 }],
  });
  assert.ok(!/(?<![a-z0-9_.-])www\./i.test(md), `bare www. autolinks must be defanged in Markdown:\n${md}`);
  assert.ok(md.includes('www[.]phish-filter.example/login'));
  assert.ok(md.includes('www[.]evil-model.example/run'));
  assert.ok(md.includes('www[.]evil-ws.example/steal'));
  assert.ok(md.includes('www[.]bad-rec.example'));
  assert.ok(md.includes('WWW[.]BAD-ACTION.EXAMPLE/x'));
});

test('v3.5.0 security #9 (INFO): index.html comments above #v350SloSection and #v340CacheAuditSection match their cards', () => {
  const v350Idx = DISK_HTML.indexOf('#v350SloSection');
  const v340Idx = DISK_HTML.indexOf('#v340CacheAuditSection');
  assert.ok(v350Idx > 0 && v340Idx > v350Idx);
  const beforeV350 = DISK_HTML.slice(Math.max(0, v350Idx - 320), v350Idx);
  const beforeV340 = DISK_HTML.slice(Math.max(0, v340Idx - 320), v340Idx);
  assert.match(beforeV350, /<!--\s*v3\.5\.0:.*GET \/api\/slo/);
  assert.doesNotMatch(beforeV350, /<!--\s*v3\.4\.0:/);
  assert.match(beforeV340, /<!--\s*v3\.4\.0:.*GET \/api\/cache-audit/);
});
