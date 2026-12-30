/**
 * v2.7.0 — Comprehensive test suite for Spend Spike & Quota Anomaly Detector + Circuit-Breaker Evaluator:
 *   - Statistical baselines (Median, MAD, Robust Z-score resistant to single spikes)
 *   - All 5 anomaly classes (DAILY_SPEND_SPIKE, RUNAWAY_RETRY_LOOP, CLOUD_TIER_DRIFT, TOKEN_BLOAT_OUTLIER, BUDGET_VELOCITY_BREACH)
 *   - Circuit-breaker states (CLOSED / HALF_OPEN / OPEN) & Risk Score (0..100)
 *   - Synthetic profiles (clean, runaway-loop, tier-drift) & real SQLite ledger (read-only)
 *   - Security hardening (ANSI-split secret scrub, [null] row guards, finite bounds, pipe-stripped safeCode,
 *     blank =-syntax rejection on every valueFlag, O_NOFOLLOW + 0o600, chmod 444 read-only DB,
 *     zero DB creation on invalid/synthetic runs, SHA-256 CSP hash match, strict badge allowlists, defangUrls, zero innerHTML)
 *   - CLI (agentrelay anomalies ... --strict exit 0/1/2)
 *   - REST (GET /api/anomalies auth, Host guard, strict 5-param allowlist, static 500, security headers)
 *   - Dashboard card (#v270AnomaliesSection + #v270AnomaliesPanelScript) VM sandbox & real headless Chrome
 *   - Standalone file:// airgapped dark-mode SVG HTML report (#anomalyDailyChart) in real headless Chrome
 *   - Release checks (2.7.0 everywhere, zero deps, README & CHANGELOG updated).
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
  ANOMALIES_BLOAT_MULTIPLIER,
  ANOMALIES_BREAKER_STATES,
  ANOMALIES_CLASSES,
  ANOMALIES_DEFAULT_DAYS,
  ANOMALIES_DEFAULT_PROFILE,
  ANOMALIES_DEFAULT_Z_THRESHOLD,
  ANOMALIES_DRIFT_MIN_DELTA_PP,
  ANOMALIES_DRIFT_RECENT_DAYS,
  ANOMALIES_FORMAT,
  ANOMALIES_HTML_CSP,
  ANOMALIES_HTML_CSS,
  ANOMALIES_HTML_STYLE_HASH,
  ANOMALIES_LOOP_MIN_REQUESTS,
  ANOMALIES_LOOP_WINDOW_MS,
  ANOMALIES_MAX_BUDGET_USD,
  ANOMALIES_MAX_DAYS,
  ANOMALIES_MAX_ROWS,
  ANOMALIES_MAX_WORKSPACE_LENGTH,
  ANOMALIES_MAX_Z_THRESHOLD,
  ANOMALIES_MIN_BUDGET_USD,
  ANOMALIES_MIN_DAYS,
  ANOMALIES_MIN_Z_THRESHOLD,
  ANOMALIES_PROFILES,
  ANOMALIES_QUERY_PARAMS,
  ANOMALIES_SCHEMA_VERSION,
  ANOMALIES_SEVERITIES,
  ANOMALIES_SPIKE_FLOOR_USD,
  ANOMALIES_SPIKE_RATIO_THRESHOLD,
  ANOMALIES_VELOCITY_MULTIPLIER,
  MAX_ANOMALIES_PREVIEW,
  buildAnomaliesHtmlReport,
  buildSpendAnomalies,
  cleanSecretSafe,
  computeMad,
  computeMedian,
  computeRobustZ,
  computeSpendAnomalies,
  formatAnomaliesHtml,
  formatAnomaliesJson,
  formatAnomaliesMarkdown,
  formatAnomaliesText,
  generateSyntheticAnomalyRows,
  normalizeAnomaliesOptions,
  parseAnomaliesQuery,
} from '../src/anomalies.mjs';
import { APP_VERSION, createHub } from '../src/hub.mjs';
import { handleMcpRequest } from '../src/mcp.mjs';
import { startServer } from '../src/server.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const CLI = path.join(ROOT, 'bin', 'agentrelay.mjs');
const HTML_PATH = path.join(ROOT, 'src', 'ui', 'index.html');
const DISK_HTML = fs.readFileSync(HTML_PATH, 'utf8');

const SECTION = 'v270AnomaliesSection';
const SCRIPT_ID = 'v270AnomaliesPanelScript';
const NOW = Date.parse('2026-12-29T18:00:00.000Z');
const DAY = 86_400_000;
const MINUTE = 60_000;
const SECRET_KEY = 'sk-or-v1-a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0';
const EVIL_STR = '<img src=x onerror="window.__xss=(window.__xss||0)+1">';

const scriptBlocks = [...DISK_HTML.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)].map((m, idx) => ({
  idx,
  attrs: m[1] || '',
  body: m[2],
  id: (m[1].match(/\bid\s*=\s*"([^"]+)"/) || [])[1] || `script-${idx}`,
}));
const panelScript = scriptBlocks.find((s) => s.id === SCRIPT_ID);

function runCli(command, args = [], extraEnv = {}) {
  return spawnSync(process.execPath, [CLI, command, ...args], {
    encoding: 'utf8',
    timeout: 25_000,
    env: { ...process.env, AGENTRELAY_PASSWORD: '', ...extraEnv },
  });
}

function withTempDb(fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v270-'));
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

async function withServer({ password, seed } = {}, fn) {
  const hub = createHub({ dbPath: ':memory:' });
  if (typeof seed === 'function') seed(hub);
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

/* ========================================================================= */
/* 1. Vocabulary, Bounds, CSP Hash & Query Validation                        */
/* ========================================================================= */

test('v2.7.0 anomalies: exported vocabulary, bounds, and SHA-256 CSP hash match', () => {
  assert.equal(ANOMALIES_FORMAT, 'agentrelay-spend-anomalies');
  assert.equal(ANOMALIES_SCHEMA_VERSION, 1);
  assert.equal(ANOMALIES_MIN_DAYS, 1);
  assert.equal(ANOMALIES_MAX_DAYS, 90);
  assert.equal(ANOMALIES_DEFAULT_DAYS, 30);
  assert.equal(ANOMALIES_MAX_ROWS, 250_000);
  assert.equal(ANOMALIES_MAX_BUDGET_USD, 1_000_000);
  assert.equal(ANOMALIES_MAX_WORKSPACE_LENGTH, 128);
  assert.equal(ANOMALIES_MIN_Z_THRESHOLD, 1.0);
  assert.equal(ANOMALIES_MAX_Z_THRESHOLD, 20.0);
  assert.equal(ANOMALIES_DEFAULT_Z_THRESHOLD, 3.0);
  assert.equal(ANOMALIES_SPIKE_RATIO_THRESHOLD, 2.5);
  assert.equal(ANOMALIES_SPIKE_FLOOR_USD, 0.5);
  assert.equal(ANOMALIES_LOOP_WINDOW_MS, 5 * 60_000);
  assert.equal(ANOMALIES_LOOP_MIN_REQUESTS, 10);
  assert.equal(ANOMALIES_DRIFT_RECENT_DAYS, 3);
  assert.equal(ANOMALIES_DRIFT_MIN_DELTA_PP, 15);
  assert.equal(ANOMALIES_BLOAT_MULTIPLIER, 5);
  assert.equal(ANOMALIES_VELOCITY_MULTIPLIER, 2);

  assert.deepEqual(ANOMALIES_PROFILES, ['ledger', 'clean', 'runaway-loop', 'tier-drift']);
  assert.equal(ANOMALIES_DEFAULT_PROFILE, 'ledger');
  assert.deepEqual(ANOMALIES_BREAKER_STATES, ['CLOSED', 'HALF_OPEN', 'OPEN']);
  assert.deepEqual(ANOMALIES_SEVERITIES, ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']);
  assert.deepEqual(ANOMALIES_CLASSES, [
    'DAILY_SPEND_SPIKE',
    'RUNAWAY_RETRY_LOOP',
    'CLOUD_TIER_DRIFT',
    'TOKEN_BLOAT_OUTLIER',
    'BUDGET_VELOCITY_BREACH',
  ]);
  assert.deepEqual(ANOMALIES_QUERY_PARAMS, ['days', 'profile', 'workspace', 'monthlyBudgetUsd', 'zThreshold']);

  const computedHash = `sha256-${crypto.createHash('sha256').update(ANOMALIES_HTML_CSS, 'utf8').digest('base64')}`;
  assert.equal(ANOMALIES_HTML_STYLE_HASH, computedHash);
  assert.ok(ANOMALIES_HTML_CSP.includes(`style-src '${computedHash}'`));
  assert.ok(ANOMALIES_HTML_CSP.includes("script-src 'none'"));
  assert.ok(ANOMALIES_HTML_CSP.includes("default-src 'none'"));
});

test('v2.7.0 anomalies: normalizeAnomaliesOptions & parseAnomaliesQuery strict 5-param allowlist (400 without reflection)', () => {
  assert.deepEqual(normalizeAnomaliesOptions(), {
    days: 30,
    profile: 'ledger',
    workspace: null,
    monthlyBudgetUsd: null,
    zThreshold: 3.0,
  });

  assert.deepEqual(
    parseAnomaliesQuery(
      new URLSearchParams('days=14&profile=runaway-loop&workspace=billing&monthlyBudgetUsd=75.5&zThreshold=2.5')
    ),
    {
      days: 14,
      profile: 'runaway-loop',
      workspace: 'billing',
      monthlyBudgetUsd: 75.5,
      zThreshold: 2.5,
    }
  );

  // Unknown param rejected without echoing untrusted key
  assert.throws(
    () => parseAnomaliesQuery(new URLSearchParams('evilParamXSS=1')),
    (err) => err.statusCode === 400 && !err.message.includes('evilParamXSS')
  );
  // Duplicate param rejected
  assert.throws(
    () => parseAnomaliesQuery(new URLSearchParams('days=7&days=14')),
    (err) => err.statusCode === 400
  );
  // Blank value rejected on non-workspace params
  for (const p of ['days', 'profile', 'monthlyBudgetUsd', 'zThreshold']) {
    assert.throws(
      () => parseAnomaliesQuery(new URLSearchParams(`${p}=`)),
      (err) => err.statusCode === 400,
      `blank ${p} must reject`
    );
  }
  // Out-of-bounds values rejected without reflecting untrusted value
  assert.throws(() => normalizeAnomaliesOptions({ days: 0 }), (err) => err.statusCode === 400);
  assert.throws(() => normalizeAnomaliesOptions({ days: 91 }), (err) => err.statusCode === 400);
  assert.throws(
    () => normalizeAnomaliesOptions({ profile: 'evilProfile999' }),
    (err) => err.statusCode === 400 && !err.message.includes('evilProfile999')
  );
  assert.throws(() => normalizeAnomaliesOptions({ monthlyBudgetUsd: 0 }), (err) => err.statusCode === 400);
  assert.throws(() => normalizeAnomaliesOptions({ monthlyBudgetUsd: 1_000_001 }), (err) => err.statusCode === 400);
  assert.throws(() => normalizeAnomaliesOptions({ zThreshold: 0.5 }), (err) => err.statusCode === 400);
  assert.throws(() => normalizeAnomaliesOptions({ zThreshold: 25 }), (err) => err.statusCode === 400);
  assert.throws(() => normalizeAnomaliesOptions({ workspace: 'a'.repeat(129) }), (err) => err.statusCode === 400);
  assert.throws(() => normalizeAnomaliesOptions({ workspace: 'bad\u0007ws' }), (err) => err.statusCode === 400);
});

/* ========================================================================= */
/* 2. Statistical Primitives & Synthetic Profiles                            */
/* ========================================================================= */

test('v2.7.0 stats: Median + MAD robust Z-score resists corruption by a single extreme outlier', () => {
  const normalDays = [1.0, 1.1, 0.9, 1.05, 0.95, 1.02, 0.98, 1.0, 1.04];
  const withExtremeSpike = [...normalDays, 500.0];
  const med = computeMedian(withExtremeSpike);
  const mad = computeMad(withExtremeSpike, med);
  assert.ok(med >= 0.98 && med <= 1.05, `median ${med} unaffected by $500 spike`);
  assert.ok(mad < 0.1, `MAD ${mad} unaffected by $500 spike`);
  const zSpike = computeRobustZ(500.0, med, mad);
  const zNormal = computeRobustZ(1.05, med, mad);
  assert.ok(zSpike > 10, `spike robust Z (${zSpike}) strongly elevated`);
  assert.ok(Math.abs(zNormal) < 2, `normal day robust Z (${zNormal}) stays low`);
});

test('v2.7.0 synthetic profiles: clean -> CLOSED, tier-drift -> HALF_OPEN, runaway-loop -> OPEN (deterministic)', () => {
  const cleanA = computeSpendAnomalies({ profile: 'clean', days: 30, nowMs: NOW, appVersion: APP_VERSION });
  const cleanB = computeSpendAnomalies({ profile: 'clean', days: 30, nowMs: NOW, appVersion: APP_VERSION });
  assert.deepEqual(cleanA, cleanB, 'synthetic clean profile is 100% deterministic');
  assert.equal(cleanA.circuitBreaker.status, 'CLOSED');
  assert.equal(cleanA.circuitBreaker.riskScore, 0);
  assert.equal(cleanA.circuitBreaker.throttleRecommended, false);
  assert.equal(cleanA.anomalies.length, 0);
  assert.ok(cleanA.baseline.totalRequests > 200);

  const drift = computeSpendAnomalies({ profile: 'tier-drift', days: 30, nowMs: NOW, appVersion: APP_VERSION });
  assert.equal(drift.circuitBreaker.status, 'HALF_OPEN');
  assert.equal(drift.circuitBreaker.throttleRecommended, false);
  assert.ok(drift.circuitBreaker.riskScore >= 15 && drift.circuitBreaker.riskScore < 60);
  assert.ok(drift.anomalies.some((a) => a.code === 'CLOUD_TIER_DRIFT'));
  assert.ok(drift.baseline.cloudDriftDeltaPp >= 15);

  const loop = computeSpendAnomalies({ profile: 'runaway-loop', days: 30, nowMs: NOW, appVersion: APP_VERSION });
  assert.equal(loop.circuitBreaker.status, 'OPEN');
  assert.equal(loop.circuitBreaker.throttleRecommended, true);
  assert.ok(loop.circuitBreaker.riskScore >= 60);
  const codes = new Set(loop.anomalies.map((a) => a.code));
  assert.ok(codes.has('DAILY_SPEND_SPIKE'), 'runaway-loop triggers DAILY_SPEND_SPIKE');
  assert.ok(codes.has('RUNAWAY_RETRY_LOOP'), 'runaway-loop triggers RUNAWAY_RETRY_LOOP');
  assert.ok(codes.has('TOKEN_BLOAT_OUTLIER'), 'runaway-loop triggers TOKEN_BLOAT_OUTLIER');
  assert.ok(codes.has('BUDGET_VELOCITY_BREACH'), 'runaway-loop triggers BUDGET_VELOCITY_BREACH');

  assert.equal(generateSyntheticAnomalyRows('unknown-profile', { days: 7, nowMs: NOW }).length, 0);
});

/* ========================================================================= */
/* 3. Individual Boundary Tests for All 5 Anomaly Classes                    */
/* ========================================================================= */

test('v2.7.0 detector #1: DAILY_SPEND_SPIKE obeys robust-Z, 2.5x median, and $0.50 floor', () => {
  // Micro-spend ($0.05 -> $0.40) stays below $0.50 floor -> no false alarm
  const microRows = [];
  for (let d = 9; d >= 1; d--) {
    microRows.push({ workspace: 'w', tier: 'overflow', inputTokens: 800, outputTokens: 200, actualCostUsd: 0.05, createdAt: NOW - d * DAY });
  }
  microRows.push({ workspace: 'w', tier: 'cloud', inputTokens: 800, outputTokens: 200, actualCostUsd: 0.40, createdAt: NOW - 2 * 3600_000 });
  const rMicro = computeSpendAnomalies({ rows: microRows, days: 14, monthlyBudgetUsd: 500, nowMs: NOW });
  assert.equal(rMicro.anomalies.some((a) => a.code === 'DAILY_SPEND_SPIKE'), false);

  // Genuine spike ($1.00/day median -> $4.50 spike day) triggers DAILY_SPEND_SPIKE
  const spikeRows = [];
  for (let d = 9; d >= 1; d--) {
    spikeRows.push({ workspace: 'w', tier: 'overflow', inputTokens: 800, outputTokens: 200, actualCostUsd: 1.0 + (d % 2) * 0.05, createdAt: NOW - d * DAY });
  }
  spikeRows.push({ workspace: 'w', tier: 'cloud', inputTokens: 800, outputTokens: 200, actualCostUsd: 4.5, createdAt: NOW - 2 * 3600_000 });
  const rSpike = computeSpendAnomalies({ rows: spikeRows, days: 14, monthlyBudgetUsd: 500, nowMs: NOW });
  const spike = rSpike.anomalies.find((a) => a.code === 'DAILY_SPEND_SPIKE');
  assert.ok(spike, 'DAILY_SPEND_SPIKE fires on $4.50 vs $1.00 median');
  assert.equal(spike.unit, 'USD');
  assert.ok(rSpike.dailySeries.some((d) => d.isSpike));
});

test('v2.7.0 detector #2: RUNAWAY_RETRY_LOOP exact 10-request / 5-minute / same-(workspace, tier) sliding window', () => {
  const makeBurst = (count, spacingMs, splitWs = false) =>
    Array.from({ length: count }, (_, i) => ({
      workspace: splitWs ? (i % 2 === 0 ? 'alpha' : 'beta') : 'alpha',
      tier: 'cloud',
      inputTokens: 500,
      outputTokens: 150,
      actualCostUsd: 0.02,
      createdAt: NOW - 10 * MINUTE + i * spacingMs,
    }));

  // 9 requests in 4m -> NO trigger
  const r9 = computeSpendAnomalies({ rows: makeBurst(9, 20_000), days: 7, monthlyBudgetUsd: 500, nowMs: NOW });
  assert.equal(r9.anomalies.some((a) => a.code === 'RUNAWAY_RETRY_LOOP'), false);

  // 10 requests in 4.5m -> TRIGGERS
  const r10 = computeSpendAnomalies({ rows: makeBurst(10, 30_000), days: 7, monthlyBudgetUsd: 500, nowMs: NOW });
  const loop = r10.anomalies.find((a) => a.code === 'RUNAWAY_RETRY_LOOP');
  assert.ok(loop, '10 reqs in 4.5m triggers RUNAWAY_RETRY_LOOP');
  assert.equal(loop.metricValue, 10);
  assert.equal(loop.threshold, 10);
  assert.equal(loop.workspace, 'alpha');
  assert.equal(loop.tier, 'cloud');
  assert.equal(r10.circuitBreaker.status, 'OPEN');

  // 10 requests split across 2 workspaces (5 each) -> NO trigger
  const rSplit = computeSpendAnomalies({ rows: makeBurst(10, 20_000, true), days: 7, monthlyBudgetUsd: 500, nowMs: NOW });
  assert.equal(rSplit.anomalies.some((a) => a.code === 'RUNAWAY_RETRY_LOOP'), false);

  // 10 requests spaced 60s apart (9m span -> max 6 in any 5m window) -> NO trigger
  const rSlow = computeSpendAnomalies({ rows: makeBurst(10, 60_000), days: 7, monthlyBudgetUsd: 500, nowMs: NOW });
  assert.equal(rSlow.anomalies.some((a) => a.code === 'RUNAWAY_RETRY_LOOP'), false);
});

test('v2.7.0 detector #3: CLOUD_TIER_DRIFT detects >= +15pp recent-3d cloud spend share jump & silent local->cloud fallback', () => {
  // Prior 7 days: 100% free local ($0); recent 3 days: cloud spend ($0.20/day) -> +100pp jump!
  const silentFallback = [];
  for (let d = 9; d >= 3; d--) {
    silentFallback.push({ workspace: 'ops', tier: 'local', inputTokens: 800, outputTokens: 180, actualCostUsd: 0, createdAt: NOW - d * DAY - 3600_000 });
  }
  for (let d = 2; d >= 0; d--) {
    silentFallback.push({ workspace: 'ops', tier: 'cloud', inputTokens: 800, outputTokens: 180, actualCostUsd: 0.2, createdAt: NOW - d * DAY - 3600_000 });
  }
  const rFallback = computeSpendAnomalies({ rows: silentFallback, days: 14, monthlyBudgetUsd: 500, nowMs: NOW });
  const drift = rFallback.anomalies.find((a) => a.code === 'CLOUD_TIER_DRIFT');
  assert.ok(drift, 'silent fallback from local to cloud triggers CLOUD_TIER_DRIFT');
  assert.equal(drift.metricValue, 100);
  assert.equal(rFallback.circuitBreaker.status, 'HALF_OPEN');

  // Small drift (+10pp: 30% -> 40%) -> NO trigger
  const mildRows = [];
  for (let d = 9; d >= 3; d--) {
    mildRows.push({ workspace: 'ops', tier: 'overflow', inputTokens: 800, outputTokens: 180, actualCostUsd: 0.7, createdAt: NOW - d * DAY - 3600_000 });
    mildRows.push({ workspace: 'ops', tier: 'cloud', inputTokens: 800, outputTokens: 180, actualCostUsd: 0.3, createdAt: NOW - d * DAY - 7200_000 });
  }
  for (let d = 2; d >= 0; d--) {
    mildRows.push({ workspace: 'ops', tier: 'overflow', inputTokens: 800, outputTokens: 180, actualCostUsd: 0.6, createdAt: NOW - d * DAY - 3600_000 });
    mildRows.push({ workspace: 'ops', tier: 'cloud', inputTokens: 800, outputTokens: 180, actualCostUsd: 0.4, createdAt: NOW - d * DAY - 7200_000 });
  }
  const rMild = computeSpendAnomalies({ rows: mildRows, days: 14, monthlyBudgetUsd: 500, nowMs: NOW });
  assert.equal(rMild.anomalies.some((a) => a.code === 'CLOUD_TIER_DRIFT'), false);
});

test('v2.7.0 detector #4: TOKEN_BLOAT_OUTLIER catches >5x median output or input tokens (and ignores <=5x)', () => {
  const baseRows = Array.from({ length: 6 }, (_, i) => ({
    workspace: 'dev',
    tier: 'local',
    inputTokens: 1000,
    outputTokens: 200,
    actualCostUsd: 0,
    createdAt: NOW - (i + 1) * DAY,
  }));

  // Exactly 5x (1000 output, 5000 input) -> NO trigger
  const rExact = computeSpendAnomalies({
    rows: [...baseRows, { workspace: 'dev', tier: 'local', inputTokens: 5000, outputTokens: 1000, actualCostUsd: 0, createdAt: NOW - 3600_000 }],
    days: 14,
    nowMs: NOW,
  });
  assert.equal(rExact.anomalies.some((a) => a.code === 'TOKEN_BLOAT_OUTLIER'), false);

  // 8x output tokens -> TRIGGERS
  const rBloat = computeSpendAnomalies({
    rows: [...baseRows, { workspace: 'dev', tier: 'cloud', inputTokens: 1000, outputTokens: 1600, actualCostUsd: 0.1, createdAt: NOW - 3600_000 }],
    days: 14,
    monthlyBudgetUsd: 500,
    nowMs: NOW,
  });
  const bloat = rBloat.anomalies.find((a) => a.code === 'TOKEN_BLOAT_OUTLIER');
  assert.ok(bloat, '8x median output triggers TOKEN_BLOAT_OUTLIER');
  assert.equal(bloat.metricValue, 8);
  assert.equal(bloat.threshold, 5);
});

test('v2.7.0 detector #5: BUDGET_VELOCITY_BREACH triggers at >= 2x sustainable daily pace (monthlyBudgetUsd / 30)', () => {
  // monthlyBudgetUsd = $30 -> sustainable daily pace = $1.00/day -> 2x threshold = $2.00/24h
  const okRow = [{ workspace: 'prod', tier: 'cloud', inputTokens: 1000, outputTokens: 200, actualCostUsd: 1.99, createdAt: NOW - 3600_000 }];
  const rOk = computeSpendAnomalies({ rows: okRow, days: 7, monthlyBudgetUsd: 30, nowMs: NOW });
  assert.equal(rOk.anomalies.some((a) => a.code === 'BUDGET_VELOCITY_BREACH'), false);

  const breachRow = [{ workspace: 'prod', tier: 'cloud', inputTokens: 1000, outputTokens: 200, actualCostUsd: 2.0, createdAt: NOW - 3600_000 }];
  const rBreach = computeSpendAnomalies({ rows: breachRow, days: 7, monthlyBudgetUsd: 30, nowMs: NOW });
  const vel = rBreach.anomalies.find((a) => a.code === 'BUDGET_VELOCITY_BREACH');
  assert.ok(vel, '$2.00 in 24h on $30/mo budget triggers BUDGET_VELOCITY_BREACH');
  assert.equal(vel.metricValue, 2);
  assert.equal(vel.threshold, 2);
  assert.equal(rBreach.circuitBreaker.status, 'OPEN');
});

/* ========================================================================= */
/* 4. Security Hardening (Audit Lessons from v2.3–v2.6)                      */
/* ========================================================================= */

test('v2.7.0 security #1: ANSI-split secrets are scrubbed BEFORE truncation across JSON/Text/MD/HTML', () => {
  // Split a real OpenRouter key with ANSI CSI + OSC-52 escapes inside a >128 char workspace name
  const splitSecret = `sk-or-v1-\u001b[31mabc123def456\u001b[0mghi789jkl012\u001b]52;c;Zm9v\u0007mno345pqr678`;
  const dirtyWs = `${splitSecret}_${'x'.repeat(140)}`;
  assert.ok(!cleanSecretSafe(splitSecret).includes('abc123def456'));

  const burstRows = Array.from({ length: 12 }, (_, i) => ({
    workspace: dirtyWs,
    tier: 'cloud',
    inputTokens: 1000,
    outputTokens: 200,
    actualCostUsd: 0.4,
    createdAt: NOW - 4 * MINUTE + i * 15_000,
  }));
  const report = computeSpendAnomalies({ rows: burstRows, days: 7, monthlyBudgetUsd: 30, nowMs: NOW, appVersion: APP_VERSION });

  const outputs = [
    formatAnomaliesJson(report),
    formatAnomaliesText(report),
    formatAnomaliesMarkdown(report),
    formatAnomaliesHtml(report),
  ];
  for (const out of outputs) {
    assert.ok(!out.includes('abc123def456'), 'ANSI-split secret body must not leak');
    assert.ok(!out.includes('ghi789jkl012'), 'ANSI-split secret tail must not leak');
    assert.ok(!out.includes('\u001b['), 'ANSI CSI must be stripped');
    assert.ok(!out.includes('\u001b]'), 'ANSI OSC must be stripped');
  }
});

test('v2.7.0 security #2: null/non-object rows, Infinity/NaN bounds, pipe-stripped safeCode, and malformed direct HTML calls', () => {
  const report = computeSpendAnomalies({
    rows: [
      null,
      undefined,
      'corrupt-row',
      42,
      { createdAt: 'not-a-date', tier: 'cloud', actualCostUsd: 5 },
      { createdAt: NOW - DAY, tier: '__proto__', actualCostUsd: 5 },
      { createdAt: NOW - 3600_000, tier: 'cloud', workspace: 'ws|pipe|break', inputTokens: Infinity, outputTokens: NaN, actualCostUsd: 1e18 },
    ],
    days: 7,
    monthlyBudgetUsd: 50,
    nowMs: NOW,
  });
  assert.equal(report.baseline.totalRequests, 1);
  assert.ok(Number.isFinite(report.baseline.totalSpendUsd));
  assert.ok(report.baseline.totalSpendUsd <= 1e9);

  // Markdown pipe injection check
  const mdDoc = formatAnomaliesMarkdown({
    ...report,
    circuitBreaker: { ...report.circuitBreaker, status: 'OPEN|INJECT' },
    anomalies: [
      null,
      {
        id: 'A|B',
        code: 'RUNAWAY|PIPE',
        severity: 'HIGH|BAD',
        workspace: 'ws|pipe|col',
        tier: 'cloud|x',
        metricValue: 12,
        threshold: 10,
        unit: 'req/5m',
        title: 'Title|pipe',
        detail: 'Detail|pipe',
        remediation: 'Fix|pipe',
      },
    ],
  });
  const tableRows = mdDoc.split('\n').filter((l) => l.startsWith('| `HIGH'));
  assert.equal(tableRows.length, 1);
  assert.equal((tableRows[0].match(/(?<!\\)\|/g) || []).length, 7, 'Markdown row has exact 6 columns (7 unescaped pipes)');
  assert.ok(tableRows[0].includes('`HIGHBAD`'), 'safeCode strips pipe chars inside backticks');
  assert.ok(tableRows[0].includes('`RUNAWAYPIPE`'), 'safeCode strips pipe chars from anomaly class');
  assert.ok(tableRows[0].includes('`wspipecol/cloudx`'), 'safeCode strips pipe chars from scope');

  // Direct malformed formatAnomaliesHtml call: strict badge allowlist + defangUrls + escHtml + null safety
  const htmlDoc = formatAnomaliesHtml({
    profile: 'ledger',
    workspace: `https://evil.example/leak ${EVIL_STR}`,
    lookbackDays: NaN,
    circuitBreaker: { status: 'CRITICAL_INJECT', riskScore: Infinity, counts: { total: 1 } },
    baseline: { medianDailySpendUsd: Infinity, spendSpikeCutoffUsd: NaN },
    dailySeries: [null, { date: '2026-12-29', requests: 3, spendUsd: Infinity, robustZ: NaN, isSpike: true }],
    anomalies: [
      null,
      {
        code: 'RUNAWAY_RETRY_LOOP',
        severity: 'NOT_A_SEVERITY',
        workspace: `https://secret.example/?k=${SECRET_KEY}`,
        tier: 'cloud',
        metricValue: Infinity,
        threshold: NaN,
        unit: 'req/5m',
        title: EVIL_STR,
        detail: `See https://phish.example/x ${SECRET_KEY}`,
        remediation: 'Throttle now',
      },
    ],
  });
  assert.ok(htmlDoc.includes('class="badge b-closed">CLOSED</span>'), 'unknown breaker state falls back to CLOSED');
  assert.ok(htmlDoc.includes('class="badge b-low">LOW</span>'), 'unknown severity falls back to LOW');
  assert.ok(!htmlDoc.includes('https://'), 'all URLs defanged to https[:]//');
  assert.ok(htmlDoc.includes('https[:]//'));
  assert.ok(!htmlDoc.includes(SECRET_KEY), 'secrets scrubbed from HTML');
  assert.ok(!htmlDoc.includes('<img src=x'), 'XSS payload escaped in HTML');
  assert.ok(!htmlDoc.includes('NaN'), 'SVG/HTML has zero NaN');
  assert.ok(!htmlDoc.includes('Infinity'), 'SVG/HTML has zero Infinity');
  assert.doesNotThrow(() => formatAnomaliesHtml(null));
});

test('v2.7.0 security #3: readSettingsFromSqlite ignores null/blank/boolean settings & handles minimal legacy SQLite table read-only', () => {
  withTempDb((dir, dbPath) => {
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
    db.prepare('INSERT INTO settings (key, value_json) VALUES (?, ?)').run(
      'budget',
      JSON.stringify({ monthlyCapUsd: null, dailyCapUsd: '', overflowInputPerM: true })
    );
    db.prepare(
      'INSERT INTO savings_ledger (workspace, tier, input_tokens_est, output_tokens_est, actual_cost_usd, created_at) VALUES (?, ?, ?, ?, ?, ?)'
    ).run('legacy', 'cloud', 1000, 200, 0.2, new Date(NOW - 3600_000).toISOString());
    db.close();

    // monthlyCapUsd: null must NOT coerce to 0; falls back to DEFAULT_BUDGET.monthlyCapUsd (10)
    const r = buildSpendAnomalies(dbPath, { profile: 'ledger', days: 7 }, { now: () => NOW });
    assert.equal(r.thresholds.monthlyBudgetUsd, 10);
    assert.equal(r.baseline.totalRequests, 1);
    assert.equal(r.circuitBreaker.status, 'CLOSED');
  });
});

/* ========================================================================= */
/* 5. CLI Tests (Dispatch before createHub, =-syntax, O_NOFOLLOW, chmod 444) */
/* ========================================================================= */

test('v2.7.0 CLI security: rejects blank =-syntax on EVERY valueFlag, conflicts, symlinks (O_NOFOLLOW) & never creates DB', () => {
  withTempDb((dir, missingDb) => {
    const valueFlags = ['days', 'profile', 'workspace', 'monthly-budget', 'z-threshold', 'html', 'out', 'db'];
    for (const f of valueFlags) {
      const args = f === 'db' ? ['--db='] : [`--${f}=`, '--db', missingDb];
      const r = runCli('anomalies', args);
      assert.equal(r.status, 1, `blank --${f}= must exit 1`);
      assert.match(r.stderr, /must be given a value/);
      assert.equal(fs.existsSync(missingDb), false, `blank --${f}= must never create DB`);
    }

    // Unknown flag, positional arg, conflicting format flags, --html + --out
    assert.equal(runCli('anomalies', ['--bogus', '--db', missingDb]).status, 1);
    assert.equal(runCli('anomalies', ['extra-pos', '--db', missingDb]).status, 1);
    assert.equal(runCli('anomalies', ['--json', '--markdown', '--db', missingDb]).status, 1);
    assert.equal(runCli('anomalies', ['--strict=yes', '--db', missingDb]).status, 1);
    assert.equal(
      runCli('anomalies', ['--profile', 'clean', '--html', path.join(dir, 'a.html'), '--out', path.join(dir, 'a.txt'), '--db', missingDb]).status,
      1
    );
    assert.equal(fs.existsSync(missingDb), false, 'invalid runs never create DB');

    // Synthetic profile never creates DB
    const rClean = runCli('anomalies', ['--profile', 'clean', '--json', '--db', missingDb]);
    assert.equal(rClean.status, 0, rClean.stderr);
    assert.equal(fs.existsSync(missingDb), false, 'synthetic profile never creates DB');

    // Symlink target rejected via O_NOFOLLOW
    const targetFile = path.join(dir, 'target.txt');
    const symLink = path.join(dir, 'link.html');
    fs.writeFileSync(targetFile, 'SENTINEL', 'utf8');
    fs.symlinkSync(targetFile, symLink);
    const rSym = runCli('anomalies', ['--profile', 'clean', '--html', symLink, '--db', missingDb]);
    assert.equal(rSym.status, 1, 'O_NOFOLLOW rejects symlink output');
    assert.equal(fs.readFileSync(targetFile, 'utf8'), 'SENTINEL');
  });
});

test('v2.7.0 CLI: --text/--json/--markdown/--html/--out/--strict (exit 0 and 2) & chmod 444 read-only DB', () => {
  withTempDb((dir, dbPath) => {
    // Seed a real SQLite DB, close it, then chmod 444
    const hub = createHub({ dbPath });
    hub.logSavings({ workspace: 'prod', tier: 'local', inputTokens: 700, outputTokens: 140, actualCostUsd: 0 });
    hub.close();
    fs.chmodSync(dbPath, 0o444);

    // Read-only DB scan succeeds
    const rRo = runCli('anomalies', ['--db', dbPath, '--profile', 'ledger', '--json']);
    assert.equal(rRo.status, 0, rRo.stderr);
    const parsedRo = JSON.parse(rRo.stdout);
    assert.equal(parsedRo.format, ANOMALIES_FORMAT);
    assert.equal(parsedRo.baseline.totalRequests, 1);
    assert.equal(parsedRo.circuitBreaker.status, 'CLOSED');

    // --strict exit codes: CLOSED -> 0, HALF_OPEN -> 0, OPEN -> 2
    assert.equal(runCli('anomalies', ['--db', dbPath, '--profile', 'clean', '--strict']).status, 0);
    assert.equal(runCli('anomalies', ['--db', dbPath, '--profile', 'tier-drift', '--strict']).status, 0);
    assert.equal(runCli('anomalies', ['--db', dbPath, '--profile', 'runaway-loop', '--strict']).status, 2);

    // Write --html, --markdown --out, --text --out with 0o600 permissions
    const htmlOut = path.join(dir, 'anomalies.html');
    const rHtml = runCli('anomalies', ['--db', dbPath, '--profile', 'runaway-loop', '--html', htmlOut]);
    assert.equal(rHtml.status, 0, rHtml.stderr);
    if (process.platform !== 'win32') assert.equal(fs.statSync(htmlOut).mode & 0o777, 0o600);
    const htmlDoc = fs.readFileSync(htmlOut, 'utf8');
    assert.ok(htmlDoc.includes('id="anomalyDailyChart"'));
    assert.ok(htmlDoc.includes(ANOMALIES_HTML_CSP));

    const mdOut = path.join(dir, 'anomalies.md');
    const rMd = runCli('anomalies', ['--db', dbPath, '--profile', 'tier-drift', '--markdown', '--out', mdOut]);
    assert.equal(rMd.status, 0, rMd.stderr);
    if (process.platform !== 'win32') assert.equal(fs.statSync(mdOut).mode & 0o777, 0o600);
    assert.match(fs.readFileSync(mdOut, 'utf8'), /# AgentRelay Spend Spike & Quota Anomaly Report/);

    const txtOut = path.join(dir, 'anomalies.txt');
    const rTxt = runCli('anomalies', ['--db', dbPath, '--profile', 'clean', '--text', '--out', txtOut]);
    assert.equal(rTxt.status, 0, rTxt.stderr);
    if (process.platform !== 'win32') assert.equal(fs.statSync(txtOut).mode & 0o777, 0o600);
    assert.match(fs.readFileSync(txtOut, 'utf8'), /AgentRelay Spend Anomaly & Circuit-Breaker Report \[CLOSED/);
  });
});

/* ========================================================================= */
/* 6. REST Endpoint Tests (GET /api/anomalies)                               */
/* ========================================================================= */

test('v2.7.0 REST: GET /api/anomalies auth, loopback Host guard, security headers, 5-param allowlist & static 500', async () => {
  await withServer(
    {
      password: 'top-secret-password',
      seed: (hub) => {
        hub.logSavings({ workspace: 'prod', tier: 'cloud', inputTokens: 1000, outputTokens: 200, actualCostUsd: 0.25 });
      },
    },
    async (srv, hub) => {
      const port = Number(new URL(srv.url).port);

      // 1. Unauthenticated -> 401
      const unauth = await fetch(`${srv.url}/api/anomalies`);
      assert.equal(unauth.status, 401);

      // 2. Evil Host header -> 403
      const badHost = await rawGet(port, '/api/anomalies', { Host: 'evil.example:4310' });
      assert.equal(badHost.status, 403);

      // 3. Authenticated with all 5 allowlisted params -> 200 + all security headers
      const authHeaders = { Authorization: 'Bearer top-secret-password' };
      const ok = await fetch(
        `${srv.url}/api/anomalies?days=14&profile=runaway-loop&workspace=billing&monthlyBudgetUsd=40&zThreshold=2.5`,
        { headers: authHeaders }
      );
      assert.equal(ok.status, 200);
      assert.equal(ok.headers.get('x-content-type-options'), 'nosniff');
      assert.match(ok.headers.get('cache-control') || '', /no-store/);
      assert.equal(ok.headers.get('x-frame-options'), 'DENY');
      assert.equal(ok.headers.get('referrer-policy'), 'no-referrer');
      assert.equal(ok.headers.get('content-security-policy'), "default-src 'none'; frame-ancestors 'none'");
      const data = await ok.json();
      assert.equal(data.format, ANOMALIES_FORMAT);
      assert.equal(data.appVersion, APP_VERSION);
      assert.equal(data.profile, 'runaway-loop');
      assert.equal(data.lookbackDays, 14);
      assert.equal(data.circuitBreaker.status, 'OPEN');

      // 4. Unknown param -> 400 without reflecting untrusted input
      const badParam = await fetch(`${srv.url}/api/anomalies?unknownInject=abc`, { headers: authHeaders });
      assert.equal(badParam.status, 400);
      const badBody = await badParam.json();
      assert.ok(!JSON.stringify(badBody).includes('unknownInject'));

      // 5. Internal failure -> static 500 without leaking internal message
      const origFn = hub.getLedgerCompareRows;
      hub.getLedgerCompareRows = () => {
        throw new Error('SECRET_SQLITE_PATH_/var/db/internal.sqlite');
      };
      try {
        const failRes = await fetch(`${srv.url}/api/anomalies?profile=ledger`, { headers: authHeaders });
        assert.equal(failRes.status, 500);
        const failJson = await failRes.json();
        assert.deepEqual(failJson, { error: 'internal anomalies error' });
      } finally {
        hub.getLedgerCompareRows = origFn;
      }
    }
  );
});

/* ========================================================================= */
/* 7. Dashboard Card Static, Nonce & VM Sandbox Security Verification        */
/* ========================================================================= */

test('v2.7.0 HTML & CSP: #v270AnomaliesSection has zero <form>, zero style=, zero on*=, zero innerHTML, still 13 forms, nonce-free on disk', () => {
  assert.ok(panelScript, `#${SCRIPT_ID} script exists`);
  const start = DISK_HTML.indexOf(`<section class="sheet" id="${SECTION}"`);
  assert.ok(start >= 0, `#${SECTION} exists`);
  const end = DISK_HTML.indexOf('</section>', start) + '</section>'.length;
  const snippet = DISK_HTML.slice(start, end);

  assert.doesNotMatch(snippet, /<form\b/i, 'no <form> in anomalies card');
  assert.doesNotMatch(snippet, /\sstyle\s*=/i, 'no inline style= in anomalies card');
  assert.doesNotMatch(snippet, /\son[a-z]+\s*=/i, 'no inline on*= in anomalies card');
  assert.doesNotMatch(panelScript.body, /innerHTML|outerHTML|insertAdjacentHTML|document\.write/i, 'zero innerHTML sinks');
  assert.doesNotMatch(panelScript.attrs, /\bnonce\s*=/i, 'on-disk script stays nonce-free');
  assert.equal((DISK_HTML.match(/<form\s[^>]*>/gi) || []).length, 13, 'still exactly 13 <form> tags total (12 delegated + cold-start)');
  const htmlNoScripts = DISK_HTML.replace(/<script\b[\s\S]*?<\/script>/gi, '');
  assert.equal((htmlNoScripts.match(/<[a-z][^>]*\son[a-z]+\s*=/gi) || []).length, 0, 'zero inline on*= across entire dashboard');
  assert.equal((htmlNoScripts.match(/<[a-z][^>]*\sstyle\s*=/gi) || []).length, 0, 'zero inline style= across entire dashboard');
});

test('v2.7.0 server: served dashboard injects per-request CSP nonce on #v270AnomaliesPanelScript', async () => {
  await withServer({}, async (srv) => {
    const res = await fetch(`${srv.url}/`);
    assert.equal(res.status, 200);
    const csp = res.headers.get('content-security-policy') || '';
    const nonce = (csp.match(/'nonce-([A-Za-z0-9+/]+={0,2})'/) || [])[1];
    assert.ok(nonce, 'response CSP contains nonce');
    const body = await res.text();
    assert.ok(body.includes(`<script nonce="${nonce}" id="${SCRIPT_ID}">`), 'anomalies script carries matching nonce');
  });
});

function createMockDom() {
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
      } else if (force) {
        this.set.add(c);
      } else {
        this.set.delete(c);
      }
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
    SECTION,
    'v270AnomaliesProfile',
    'v270AnomaliesDays',
    'v270AnomaliesScanBtn',
    'v270AnomaliesError',
    'v270AnomaliesState',
    'v270AnomaliesProfilePill',
    'v270AnomaliesCountsPill',
    'v270AnomaliesMeta',
    'v270KpiRiskScore',
    'v270KpiBurn24h',
    'v270KpiMedianSpend',
    'v270KpiCloudDrift',
    'v270KpiAnomalyCount',
    'v270KpiThrottle',
    'v270AnomaliesRows',
  ];
  for (const id of ids) byId.set(id, new MockElement('div', id));
  byId.get('v270AnomaliesError').classList.add('hidden');

  const document = {
    getElementById: (id) => byId.get(id) || null,
    createElement: (tag) => new MockElement(tag),
    addEventListener: (ev, fn) => {
      if (listeners[ev]) listeners[ev].push(fn);
    },
  };
  return { document, byId, listeners };
}

test('v2.7.0 VM sandbox: #v270AnomaliesPanelScript neutralizes prototype keys, clamps Infinity/NaN, handles JSON null, drops stale responses & handles 401/500', async () => {
  const { document, byId, listeners } = createMockDom();
  const queue = [];
  const urls = [];
  const fetchMock = (url) => {
    urls.push(url);
    return new Promise((resolve) => queue.push(resolve));
  };

  vm.runInNewContext(panelScript.body, {
    document,
    fetch: fetchMock,
    URLSearchParams,
    Object,
    Array,
    Number,
    String,
    Boolean,
    Math,
    Error,
  });

  // Trigger a second request before first resolves (stale response race)
  const scanBtn = byId.get('v270AnomaliesScanBtn');
  scanBtn.dataset.action = 'v270-anomalies-scan';
  listeners.click[0]({ target: scanBtn });
  assert.equal(queue.length, 2);

  // Resolve #2 first with hostile payload (prototype keys, Infinity, NaN, null row)
  queue[1]({
    ok: true,
    status: 200,
    text: async () =>
      JSON.stringify({
        format: ANOMALIES_FORMAT,
        profile: 'constructor',
        circuitBreaker: { status: '__proto__', riskScore: Infinity, counts: { total: 1, critical: NaN } },
        baseline: { trailing24hSpendUsd: NaN, medianDailySpendUsd: -5, cloudDriftDeltaPp: Infinity, spendSpikeCutoffUsd: Infinity },
        thresholds: { zThreshold: NaN },
        anomalies: [
          null,
          {
            code: '__proto__',
            severity: 'constructor',
            workspace: EVIL_STR,
            tier: 'prototype',
            metricValue: Infinity,
            threshold: NaN,
            unit: 'constructor',
            title: EVIL_STR,
            detail: 'detail',
            remediation: 'fix',
          },
        ],
      }),
  });
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(byId.get('v270AnomaliesState').className, 'v270-breaker closed');
  assert.equal(byId.get('v270KpiRiskScore').textContent, '0/100');
  assert.equal(byId.get('v270KpiBurn24h').textContent, '$0.0000');
  assert.equal(byId.get('v270KpiMedianSpend').textContent, '$0.0000');
  assert.equal(byId.get('v270KpiCloudDrift').textContent, '+0.0pp');
  assert.equal(byId.get('v270KpiThrottle').textContent, 'ALLOW');
  assert.equal(byId.get('v270AnomaliesRows').children[0].getAttribute('data-anomaly-code'), 'UNKNOWN');

  // Now resolve stale #1 -> must be dropped
  queue[0]({
    ok: true,
    status: 200,
    text: async () => JSON.stringify({ format: ANOMALIES_FORMAT, circuitBreaker: { status: 'OPEN', riskScore: 99 } }),
  });
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(byId.get('v270AnomaliesState').className, 'v270-breaker closed', 'stale response ignored');

  // Trigger #3 -> JSON null response -> safely shows error
  listeners.click[0]({ target: scanBtn });
  queue[2]({ ok: true, status: 200, text: async () => 'null' });
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(byId.get('v270AnomaliesError').classList.contains('hidden'), false);

  // Trigger #4 -> HTTP 401 -> unlock message
  listeners.click[0]({ target: scanBtn });
  queue[3]({ ok: false, status: 401, text: async () => JSON.stringify({ error: 'unauthorized' }) });
  await new Promise((r) => setTimeout(r, 20));
  assert.match(byId.get('v270AnomaliesMeta').textContent, /Unlock the board/);

  // Trigger #5 -> HTTP 500 -> error box shown
  listeners.click[0]({ target: scanBtn });
  queue[4]({ ok: false, status: 500, text: async () => JSON.stringify({ error: 'internal anomalies error' }) });
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(byId.get('v270AnomaliesError').classList.contains('hidden'), false);
});

/* ========================================================================= */
/* 8. Real Headless Google Chrome Verification (Dashboard Card + file://)    */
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
      const r = spawnSync(c, ['--version'], { encoding: 'utf8', timeout: 10_000 });
      if (r.status === 0) return c;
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
  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v270-chrome-'));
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
    await send('Network.enable');
    await send('Log.enable');
    await send('Runtime.enable');
    await send('Page.addScriptToEvaluateOnNewDocument', {
      source: `window.__cspViolations = []; window.__xss = 0;
        document.addEventListener('securitypolicyviolation', (e) => {
          window.__cspViolations.push(e.violatedDirective + ' ' + (e.blockedURI || 'inline'));
        });`,
    });
    await send('Page.navigate', { url });
    await waitFor(() => loaded, 20_000, 'page load');

    const evaluate = async (expression) => {
      const res = await send('Runtime.evaluate', { expression, returnByValue: true, awaitPromise: true });
      if (res.result && res.result.exceptionDetails) {
        throw new Error(`eval error: ${JSON.stringify(res.result.exceptionDetails)}`);
      }
      return res.result?.result?.value;
    };

    const until = (expr, label) => waitFor(() => evaluate(expr), 15_000, label);
    await fn({ evaluate, until, errors, responses, requests });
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

test('v2.7.0 headless Chrome: Spend Anomaly & Circuit-Breaker Monitor card — CLOSED, OPEN, HALF_OPEN, zero CSP/console/404/third-party/XSS', { timeout: 90_000 }, async (t) => {
  const chromePath = findChrome();
  if (!chromePath) {
    t.diagnostic('Chrome not found (set CHROME_PATH); browser verification skipped');
    return;
  }
  t.diagnostic(`using ${chromePath}`);
  await withServer(
    {
      seed: (hub) => {
        hub.logSavings({ workspace: EVIL_STR, tier: 'local', inputTokens: 700, outputTokens: 140, actualCostUsd: 0 });
      },
    },
    async (srv) => {
      await withChromePage(chromePath, srv.url, async ({ evaluate, until, errors, responses, requests }) => {
        const waitLoaded = async (expectedUrl, label) => {
          await until(`document.getElementById('${SECTION}').dataset.loaded === ${JSON.stringify(expectedUrl)}`, label);
          return evaluate(`({
            badge: document.getElementById('v270AnomaliesState').textContent,
            badgeClass: document.getElementById('v270AnomaliesState').className,
            risk: document.getElementById('v270KpiRiskScore').textContent,
            throttle: document.getElementById('v270KpiThrottle').textContent,
            count: document.getElementById('v270KpiAnomalyCount').textContent,
            rows: document.querySelectorAll('#v270AnomaliesRows tr[data-anomaly-code]').length,
            errorHidden: document.getElementById('v270AnomaliesError').classList.contains('hidden'),
            noFormsOrStyle: document.querySelectorAll('#${SECTION} form, #${SECTION} [style]').length,
            noInjectedImg: document.querySelectorAll('#${SECTION} img').length,
          })`);
        };

        // 1. Initial load: live ledger -> CLOSED
        const initial = await waitLoaded('/api/anomalies?profile=ledger&days=30', 'initial ledger anomalies load');
        assert.match(initial.badge, /^CLOSED · Risk 0\/100/);
        assert.equal(initial.badgeClass, 'v270-breaker closed');
        assert.equal(initial.throttle, 'ALLOW');
        assert.equal(initial.errorHidden, true);
        assert.equal(initial.noFormsOrStyle, 0);
        assert.equal(initial.noInjectedImg, 0);

        // 2. Switch to runaway-loop -> OPEN + ranked anomalies
        await evaluate(`(() => { const s = document.getElementById('v270AnomaliesProfile'); s.value = 'runaway-loop'; s.dispatchEvent(new Event('change', { bubbles: true })); })()`);
        const openState = await waitLoaded('/api/anomalies?profile=runaway-loop&days=30', 'runaway-loop load');
        assert.match(openState.badge, /^OPEN · Risk /);
        assert.equal(openState.badgeClass, 'v270-breaker open');
        assert.equal(openState.throttle, 'THROTTLE');
        assert.ok(openState.rows >= 4, `expected >= 4 anomalies, got ${openState.rows}`);

        // 3. Switch to tier-drift -> HALF_OPEN
        await evaluate(`(() => { const s = document.getElementById('v270AnomaliesProfile'); s.value = 'tier-drift'; s.dispatchEvent(new Event('change', { bubbles: true })); })()`);
        const halfState = await waitLoaded('/api/anomalies?profile=tier-drift&days=30', 'tier-drift load');
        assert.match(halfState.badge, /^HALF_OPEN · Risk /);
        assert.equal(halfState.badgeClass, 'v270-breaker half_open');
        assert.equal(halfState.throttle, 'MONITOR');
        assert.ok(halfState.rows >= 1);

        // 4. Switch lookback to 14d & click Scan Anomalies
        await evaluate(`(() => { const s = document.getElementById('v270AnomaliesDays'); s.value = '14'; s.dispatchEvent(new Event('change', { bubbles: true })); })()`);
        await waitLoaded('/api/anomalies?profile=tier-drift&days=14', '14d tier-drift load');
        await evaluate(`document.getElementById('v270AnomaliesScanBtn').click()`);
        await new Promise((r) => setTimeout(r, 300));

        const origin = new URL(srv.url).origin;
        assert.deepEqual(
          requests.filter((u) => !u.startsWith(origin) && !u.startsWith('data:') && !u.startsWith('about:')),
          [],
          'zero third-party requests'
        );
        assert.ok(responses.some((r) => r.url.includes('/api/anomalies') && r.status === 200));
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

test('v2.7.0 headless Chrome: standalone file:// airgapped dark-mode SVG HTML report renders #anomalyDailyChart cleanly with zero CSP violations & zero external requests', { timeout: 90_000 }, async (t) => {
  const chromePath = findChrome();
  if (!chromePath) {
    t.diagnostic('Chrome not found (set CHROME_PATH); file:// HTML verification skipped');
    return;
  }
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v270-html-'));
  try {
    const file = path.join(dir, 'anomalies-report.html');
    const html = buildAnomaliesHtmlReport(
      null,
      { profile: 'runaway-loop', days: 30, appVersion: APP_VERSION },
      { now: () => NOW }
    );
    fs.writeFileSync(file, html, 'utf8');
    const fileUrl = pathToFileURL(file).href;
    await withChromePage(chromePath, fileUrl, async ({ evaluate, errors, responses, requests }) => {
      await new Promise((r) => setTimeout(r, 300));
      const state = await evaluate(`({
        title: document.title,
        scripts: document.scripts.length,
        forms: document.forms.length,
        chartRect: document.getElementById('anomalyDailyChart').getBoundingClientRect().toJSON(),
        spikeBars: document.querySelectorAll('#anomalyDailyChart .bar-spike').length,
        bg: getComputedStyle(document.body).backgroundColor,
        handlersOrStyle: [...document.querySelectorAll('*')].filter((el) => [...el.attributes].some((a) => /^on/i.test(a.name) || a.name === 'style')).length,
        injected: document.querySelectorAll('img, script, iframe, link, object, embed').length,
      })`);
      assert.match(state.title, /^AgentRelay Spend Anomalies · OPEN/);
      assert.equal(state.scripts, 0);
      assert.equal(state.forms, 0);
      assert.ok(state.chartRect.width > 200 && state.chartRect.height > 80, '#anomalyDailyChart SVG rendered');
      assert.ok(state.spikeBars >= 1, 'spike day bar rendered in red');
      assert.equal(state.bg, 'rgb(7, 11, 20)', 'dark-mode hashed <style> applied');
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
/* 9. Release Verification (2.7.0 everywhere, zero deps, docs updated)       */
/* ========================================================================= */

test('v2.7.0 release: version >= 2.7.0 everywhere, zero runtime & dev dependencies, README + CHANGELOG updated', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  const [maj, min] = pkg.version.split('.').map(Number);
  assert.ok(maj > 2 || (maj === 2 && min >= 7), `expected version >= 2.7.0, got ${pkg.version}`);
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
  assert.match(readme, /## What's new in v2\.7\.0/);
  assert.match(readme, /agentrelay anomalies /);
  assert.match(readme, /GET \/api\/anomalies/);
  assert.match(readme, /#v270AnomaliesSection/);

  const changelog = fs.readFileSync(path.join(ROOT, 'CHANGELOG.md'), 'utf8');
  assert.match(changelog, /## \[2\.7\.0\]/);
  assert.ok(changelog.indexOf('[2.7.0]') < changelog.indexOf('[2.6.0]'));
});

/* ========================================================================= */
/* 10. Additional Edge Cases, Loaders & Security Regression Tests            */
/* ========================================================================= */

test('v2.7.0 edge #1: empty ledger & single-day ledger stay CLOSED with zero NaN/Infinity across all renderers', () => {
  const empty = computeSpendAnomalies({ rows: [], days: 30, nowMs: NOW, appVersion: APP_VERSION });
  assert.equal(empty.circuitBreaker.status, 'CLOSED');
  assert.equal(empty.circuitBreaker.riskScore, 0);
  assert.equal(empty.anomalies.length, 0);
  assert.equal(empty.dailySeries.length, 30);

  for (const out of [
    formatAnomaliesJson(empty),
    formatAnomaliesText(empty),
    formatAnomaliesMarkdown(empty),
    formatAnomaliesHtml(empty),
  ]) {
    assert.ok(!out.includes('NaN'), 'no NaN in empty output');
    assert.ok(!out.includes('Infinity'), 'no Infinity in empty output');
  }

  const single = computeSpendAnomalies({
    rows: [{ workspace: 'solo', tier: 'overflow', inputTokens: 1000, outputTokens: 200, actualCostUsd: 0.15, createdAt: NOW - 3600_000 }],
    days: 7,
    monthlyBudgetUsd: 50,
    nowMs: NOW,
  });
  assert.equal(single.circuitBreaker.status, 'CLOSED');
  assert.equal(single.baseline.activeDays, 1);
});

test('v2.7.0 edge #2: flat zero-MAD baseline and $0-median local baseline still detect genuine DAILY_SPEND_SPIKE cleanly', () => {
  // 8 identical $1.00 days (MAD = 0) + 1 day at $4.00
  const flatRows = [];
  for (let d = 8; d >= 1; d--) {
    flatRows.push({ workspace: 'flat', tier: 'overflow', inputTokens: 800, outputTokens: 180, actualCostUsd: 1.0, createdAt: NOW - d * DAY });
  }
  flatRows.push({ workspace: 'flat', tier: 'cloud', inputTokens: 800, outputTokens: 180, actualCostUsd: 4.0, createdAt: NOW - 3600_000 });
  const rFlat = computeSpendAnomalies({ rows: flatRows, days: 14, monthlyBudgetUsd: 500, nowMs: NOW });
  assert.equal(rFlat.baseline.madDailySpendUsd, 0);
  assert.ok(rFlat.anomalies.some((a) => a.code === 'DAILY_SPEND_SPIKE'), 'flat baseline spike detected');
  assert.ok(Number.isFinite(rFlat.dailySeries.at(-1).robustZ));

  // 8 free-local $0 days + 1 paid $3.00 day
  const zeroMedRows = [];
  for (let d = 8; d >= 1; d--) {
    zeroMedRows.push({ workspace: 'localws', tier: 'local', inputTokens: 800, outputTokens: 180, actualCostUsd: 0, createdAt: NOW - d * DAY });
  }
  zeroMedRows.push({ workspace: 'localws', tier: 'cloud', inputTokens: 800, outputTokens: 180, actualCostUsd: 3.0, createdAt: NOW - 3600_000 });
  const rZero = computeSpendAnomalies({ rows: zeroMedRows, days: 14, monthlyBudgetUsd: 500, nowMs: NOW });
  assert.equal(rZero.baseline.medianDailySpendUsd, 0);
  assert.ok(rZero.anomalies.some((a) => a.code === 'DAILY_SPEND_SPIKE'), '$0 median baseline spike detected');
});

test('v2.7.0 edge #3: custom zThreshold tunes DAILY_SPEND_SPIKE sensitivity accurately', () => {
  // Steady baseline around $1.00 +/- $0.15, latest day $2.20 (< 2.5x ratio, moderate robust-Z ~ 5-6)
  const spends = [0.85, 0.95, 1.0, 1.05, 1.15, 0.9, 1.1, 1.0];
  const rows = spends.map((s, idx) => ({
    workspace: 'z',
    tier: 'overflow',
    inputTokens: 900,
    outputTokens: 200,
    actualCostUsd: s,
    createdAt: NOW - (spends.length - idx) * DAY,
  }));
  rows.push({ workspace: 'z', tier: 'cloud', inputTokens: 900, outputTokens: 200, actualCostUsd: 2.2, createdAt: NOW - 3600_000 });

  const sensitive = computeSpendAnomalies({ rows, days: 14, monthlyBudgetUsd: 500, zThreshold: 2.0, nowMs: NOW });
  const relaxed = computeSpendAnomalies({ rows, days: 14, monthlyBudgetUsd: 500, zThreshold: 18.0, nowMs: NOW });
  assert.equal(sensitive.anomalies.some((a) => a.code === 'DAILY_SPEND_SPIKE'), true);
  assert.equal(relaxed.anomalies.some((a) => a.code === 'DAILY_SPEND_SPIKE'), false);
});

test('v2.7.0 edge #4: workspace filter isolates single workspace across synthetic & ledger rows', () => {
  const billingOnly = computeSpendAnomalies({ profile: 'runaway-loop', workspace: 'billing', days: 14, nowMs: NOW });
  assert.equal(billingOnly.workspace, 'billing');
  assert.equal(billingOnly.baseline.totalRequests, 14);
  assert.ok(billingOnly.anomalies.some((a) => a.code === 'RUNAWAY_RETRY_LOOP'));

  const hqOnly = computeSpendAnomalies({ profile: 'runaway-loop', workspace: 'hq', days: 14, nowMs: NOW });
  assert.equal(hqOnly.workspace, 'hq');
  assert.equal(hqOnly.anomalies.some((a) => a.code === 'RUNAWAY_RETRY_LOOP'), false);
  assert.equal(hqOnly.circuitBreaker.status, 'CLOSED');
});

test('v2.7.0 edge #5: TOKEN_BLOAT_OUTLIER catches >5x median input tokens (runaway context window)', () => {
  const rows = Array.from({ length: 6 }, (_, i) => ({
    workspace: 'ctx',
    tier: 'local',
    inputTokens: 1000,
    outputTokens: 180,
    actualCostUsd: 0,
    createdAt: NOW - (i + 1) * DAY,
  }));
  rows.push({ workspace: 'ctx', tier: 'overflow', inputTokens: 12_000, outputTokens: 200, actualCostUsd: 0.05, createdAt: NOW - 3600_000 });
  const r = computeSpendAnomalies({ rows, days: 14, monthlyBudgetUsd: 500, nowMs: NOW });
  const bloat = r.anomalies.find((a) => a.code === 'TOKEN_BLOAT_OUTLIER');
  assert.ok(bloat, '12x median input triggers TOKEN_BLOAT_OUTLIER');
  assert.equal(bloat.metricValue, 12);
  assert.match(bloat.detail, /input tokens/);
});

test('v2.7.0 edge #6: RUNAWAY_RETRY_LOOP severity scaling (local MEDIUM -> HALF_OPEN, overflow HIGH -> OPEN, cloud 12 CRITICAL -> OPEN)', () => {
  const mk = (tier, count) =>
    Array.from({ length: count }, (_, i) => ({
      workspace: 'svc',
      tier,
      inputTokens: 600,
      outputTokens: 150,
      actualCostUsd: tier === 'local' ? 0 : 0.01,
      createdAt: NOW - 3 * MINUTE + i * 10_000,
    }));

  const local10 = computeSpendAnomalies({ rows: mk('local', 10), days: 7, monthlyBudgetUsd: 500, nowMs: NOW });
  assert.equal(local10.anomalies.find((a) => a.code === 'RUNAWAY_RETRY_LOOP').severity, 'MEDIUM');
  assert.equal(local10.circuitBreaker.status, 'HALF_OPEN');

  const overflow10 = computeSpendAnomalies({ rows: mk('overflow', 10), days: 7, monthlyBudgetUsd: 500, nowMs: NOW });
  assert.equal(overflow10.anomalies.find((a) => a.code === 'RUNAWAY_RETRY_LOOP').severity, 'HIGH');
  assert.equal(overflow10.circuitBreaker.status, 'OPEN');

  const cloud12 = computeSpendAnomalies({ rows: mk('cloud', 12), days: 7, monthlyBudgetUsd: 500, nowMs: NOW });
  assert.equal(cloud12.anomalies.find((a) => a.code === 'RUNAWAY_RETRY_LOOP').severity, 'CRITICAL');
  assert.equal(cloud12.circuitBreaker.status, 'OPEN');
});

test('v2.7.0 edge #7: anomaly IDs use 8-hex workspace hash tags so secrets in workspace names never enter IDs', () => {
  const rows = Array.from({ length: 10 }, (_, i) => ({
    workspace: `ws_${SECRET_KEY}`,
    tier: 'cloud',
    inputTokens: 600,
    outputTokens: 150,
    actualCostUsd: 0.01,
    createdAt: NOW - 3 * MINUTE + i * 10_000,
  }));
  const r = computeSpendAnomalies({ rows, days: 7, monthlyBudgetUsd: 500, nowMs: NOW });
  const loop = r.anomalies.find((a) => a.code === 'RUNAWAY_RETRY_LOOP');
  assert.ok(loop);
  assert.match(loop.id, /^RUNAWAY_RETRY_LOOP:[0-9a-f]{8}:cloud$/);
  assert.ok(!loop.id.includes('sk-or-v1'));
});

test('v2.7.0 loader: buildSpendAnomalies supports raw DatabaseSync (restoring PRAGMA query_only), Hub, and rejects null for ledger', () => {
  assert.throws(() => buildSpendAnomalies(null, { profile: 'ledger' }), /requires an AgentRelay hub/);

  const db = new DatabaseSync(':memory:');
  try {
    db.exec(`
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
    db.prepare(
      'INSERT INTO savings_ledger (workspace, tier, input_tokens_est, output_tokens_est, actual_cost_usd, created_at) VALUES (?, ?, ?, ?, ?, ?)'
    ).run('mem', 'local', 800, 160, 0, new Date(NOW - 3600_000).toISOString());

    const r = buildSpendAnomalies(db, { profile: 'ledger', days: 7 }, { now: () => NOW });
    assert.equal(r.baseline.totalRequests, 1);
    // PRAGMA query_only must be restored to 0 on RW DatabaseSync
    const qRow = db.prepare('PRAGMA query_only;').get();
    assert.equal(Number(qRow.query_only ?? Object.values(qRow)[0]), 0);
  } finally {
    db.close();
  }

  const hub = createHub({ dbPath: ':memory:' });
  try {
    hub.logSavings({ workspace: 'hubws', tier: 'overflow', inputTokens: 900, outputTokens: 200, actualCostUsd: 0.05 });
    const rHub = buildSpendAnomalies(hub, { profile: 'ledger', days: 7, appVersion: APP_VERSION });
    assert.equal(rHub.baseline.totalRequests, 1);
    assert.equal(rHub.appVersion, APP_VERSION);
  } finally {
    hub.close();
  }
});

test('v2.7.0 CLI: --html paired with --json/--markdown writes HTML file AND prints structured report to stdout', () => {
  withTempDb((dir, missingDb) => {
    const htmlPath = path.join(dir, 'combo.html');
    const r = runCli('anomalies', ['--db', missingDb, '--profile', 'runaway-loop', '--html', htmlPath, '--json']);
    assert.equal(r.status, 0, r.stderr);
    assert.equal(fs.existsSync(missingDb), false, 'synthetic run never creates DB');
    if (process.platform !== 'win32') assert.equal(fs.statSync(htmlPath).mode & 0o777, 0o600);
    assert.ok(fs.readFileSync(htmlPath, 'utf8').includes('id="anomalyDailyChart"'));
    const parsed = JSON.parse(r.stdout);
    assert.equal(parsed.circuitBreaker.status, 'OPEN');
  });
});

test('v2.7.0 CLI: non-existent DB with --profile ledger returns clean CLOSED report without creating DB', () => {
  withTempDb((dir, missingDb) => {
    const r = runCli('anomalies', ['--db', missingDb, '--profile', 'ledger', '--json']);
    assert.equal(r.status, 0, r.stderr);
    assert.equal(fs.existsSync(missingDb), false);
    const parsed = JSON.parse(r.stdout);
    assert.equal(parsed.baseline.totalRequests, 0);
    assert.equal(parsed.circuitBreaker.status, 'CLOSED');
  });
});

test('v2.7.0 CLI: --workspace, --monthly-budget, and --z-threshold flags propagate accurately', () => {
  withTempDb((dir, missingDb) => {
    const r = runCli('anomalies', [
      '--db',
      missingDb,
      '--profile',
      'runaway-loop',
      '--workspace',
      'billing',
      '--monthly-budget',
      '120',
      '--z-threshold',
      '4.5',
      '--json',
    ]);
    assert.equal(r.status, 0, r.stderr);
    const parsed = JSON.parse(r.stdout);
    assert.equal(parsed.workspace, 'billing');
    assert.equal(parsed.thresholds.monthlyBudgetUsd, 120);
    assert.equal(parsed.thresholds.zThreshold, 4.5);
    assert.equal(fs.existsSync(missingDb), false);
  });
});

test('v2.7.0 REST: GET /api/anomalies rejects blank, duplicate, and out-of-bounds query params with 400 without reflection', async () => {
  await withServer({}, async (srv) => {
    const badQueries = [
      'days=0',
      'days=91',
      'days=abc',
      'days=7&days=14',
      'profile=nonexistent_xyz',
      'profile=',
      'monthlyBudgetUsd=0',
      'monthlyBudgetUsd=999999999',
      'zThreshold=0.5',
      'zThreshold=99',
      'injected_key_123=1',
    ];
    for (const q of badQueries) {
      const res = await fetch(`${srv.url}/api/anomalies?${q}`);
      assert.equal(res.status, 400, `expected 400 for ?${q}`);
      const txt = await res.text();
      assert.ok(!txt.includes('nonexistent_xyz'), 'does not reflect bad profile');
      assert.ok(!txt.includes('injected_key_123'), 'does not reflect unknown param');
    }
  });
});

test('v2.7.0 renderers: null-argument resilience on Text, Markdown, and HTML formatters', () => {
  assert.match(formatAnomaliesText(null), /AgentRelay Spend Anomaly & Circuit-Breaker Report/);
  assert.match(formatAnomaliesMarkdown(null), /# AgentRelay Spend Spike & Quota Anomaly Report/);
  assert.match(formatAnomaliesHtml(null), /id="anomalyDailyChart"/);
});

test('v2.7.0 VM sandbox: #v270AnomaliesPanelScript coerces invalid control values & renders empty anomalies cleanly', async () => {
  const { document, byId, listeners } = createMockDom();
  const queue = [];
  const urls = [];
  const fetchMock = (url) => {
    urls.push(url);
    return new Promise((resolve) => queue.push(resolve));
  };

  vm.runInNewContext(panelScript.body, {
    document,
    fetch: fetchMock,
    URLSearchParams,
    Object,
    Array,
    Number,
    String,
    Boolean,
    Math,
    Error,
  });

  // Resolve initial load with empty anomalies
  queue[0]({
    ok: true,
    status: 200,
    text: async () => JSON.stringify(computeSpendAnomalies({ profile: 'clean', days: 30, nowMs: NOW })),
  });
  await new Promise((r) => setTimeout(r, 20));
  assert.match(byId.get('v270AnomaliesRows').children[0].children[0].textContent, /No spend spikes/);

  // Inject invalid profile & invalid days through change events -> coerced back to defaults
  const profSel = byId.get('v270AnomaliesProfile');
  profSel.dataset.changeAction = 'v270-anomalies-profile';
  profSel.value = 'evil-profile';
  listeners.change[0]({ target: profSel });
  assert.equal(profSel.value, 'ledger');
  assert.equal(urls.at(-1), '/api/anomalies?profile=ledger&days=30');

  const daysSel = byId.get('v270AnomaliesDays');
  daysSel.dataset.changeAction = 'v270-anomalies-days';
  daysSel.value = '9999';
  listeners.change[0]({ target: daysSel });
  assert.equal(daysSel.value, '30');
  assert.equal(urls.at(-1), '/api/anomalies?profile=ledger&days=30');
});

test('v2.7.0 HTML report: runaway-loop report embeds #anomalyDailyChart with red spike bar, sparkline, and version tag', () => {
  const r = computeSpendAnomalies({ profile: 'runaway-loop', days: 30, nowMs: NOW, appVersion: APP_VERSION });
  const doc = formatAnomaliesHtml(r);
  assert.ok(doc.includes('id="anomalyDailyChart"'));
  assert.ok(doc.includes('class="bar-spike"'));
  assert.ok(doc.includes('class="line-spark"'));
  assert.ok(doc.includes('class="line-median"'));
  assert.ok(doc.includes('class="line-cutoff"'));
  assert.ok(doc.includes(`AgentRelay v${APP_VERSION}`));
  assert.ok(doc.includes('class="badge b-open">OPEN</span>'));
});

/* ========================================================================= */
/* 11. Security Audit Regression Tests (F-01..F-05)                          */
/* ========================================================================= */

test('v2.7.0 audit F-01: ANOMALIES_MIN_BUDGET_USD floor, unrounded velocityRatio clamped to 1e6 & budget cap clamping', () => {
  assert.equal(ANOMALIES_MIN_BUDGET_USD, 0.01);
  // Tiny sub-cent monthly budgets rejected with 400
  for (const tiny of [0.0000001, 0.00001, 0.0099, '0.0000001', '0.00001']) {
    assert.throws(
      () => normalizeAnomaliesOptions({ monthlyBudgetUsd: tiny }),
      (err) => err.statusCode === 400,
      `monthlyBudgetUsd=${tiny} must reject with 400`
    );
  }
  // Exactly 0.01 is accepted
  assert.equal(normalizeAnomaliesOptions({ monthlyBudgetUsd: 0.01 }).monthlyBudgetUsd, 0.01);

  // velocityRatio computed from unrounded rawDailyPace and clamped to 1e6
  const extremeBurn = computeSpendAnomalies({
    rows: [{ workspace: 'whale', tier: 'cloud', inputTokens: 1000, outputTokens: 200, actualCostUsd: 50_000, createdAt: NOW - 3600_000 }],
    days: 7,
    monthlyBudgetUsd: 0.01,
    nowMs: NOW,
  });
  assert.equal(extremeBurn.baseline.velocityRatio, 1e6);
  assert.ok(Number.isFinite(extremeBurn.baseline.velocityRatio));

  // configuredMonthly clamped to <= ANOMALIES_MAX_BUDGET_USD
  const clampedHub = computeSpendAnomalies({
    rows: [],
    days: 7,
    budget: { monthlyCapUsd: 9_999_999_999 },
    nowMs: NOW,
  });
  assert.equal(clampedHub.thresholds.monthlyBudgetUsd, ANOMALIES_MAX_BUDGET_USD);

  // SQLite monthlyCapUsd clamped to <= ANOMALIES_MAX_BUDGET_USD
  withTempDb((dir, dbPath) => {
    const db = new DatabaseSync(dbPath);
    db.exec('CREATE TABLE settings (key TEXT PRIMARY KEY, value_json TEXT); CREATE TABLE savings_ledger (id INTEGER PRIMARY KEY AUTOINCREMENT, workspace TEXT, tier TEXT, input_tokens_est INTEGER, output_tokens_est INTEGER, actual_cost_usd REAL, created_at TEXT);');
    db.prepare('INSERT INTO settings (key, value_json) VALUES (?, ?)').run('budget', JSON.stringify({ monthlyCapUsd: 50_000_000 }));
    db.close();
    const r = buildSpendAnomalies(dbPath, { profile: 'ledger', days: 7 }, { now: () => NOW });
    assert.equal(r.thresholds.monthlyBudgetUsd, ANOMALIES_MAX_BUDGET_USD);
  });
});

test('v2.7.0 audit F-02: high-cardinality retry bursts cap anomalies at MAX_ANOMALIES_PREVIEW (50), preserve exact counts & set anomaliesTruncated', () => {
  // 65 distinct workspaces each firing a 12-request cloud burst within 2 minutes
  const rows = [];
  for (let w = 0; w < 65; w++) {
    const count = 12 + (w % 5); // 12..16 requests
    for (let i = 0; i < count; i++) {
      rows.push({
        workspace: `burst-ws-${String(w).padStart(3, '0')}`,
        tier: 'cloud',
        inputTokens: 500,
        outputTokens: 120,
        actualCostUsd: 0.001 + w * 0.0001,
        createdAt: NOW - 4 * MINUTE + i * 5_000,
      });
    }
  }
  const report = computeSpendAnomalies({ rows, days: 7, monthlyBudgetUsd: 50_000, nowMs: NOW });
  assert.equal(report.anomalies.length, MAX_ANOMALIES_PREVIEW);
  assert.equal(report.anomaliesTruncated, true);
  assert.ok(report.circuitBreaker.counts.total >= 65, `exact total preserved (${report.circuitBreaker.counts.total})`);
  assert.ok(report.circuitBreaker.counts.critical >= 65);
  assert.equal(report.circuitBreaker.status, 'OPEN');

  const clean = computeSpendAnomalies({ profile: 'clean', days: 7, nowMs: NOW });
  assert.equal(clean.anomaliesTruncated, false);
});

test('v2.7.0 audit F-03: spendSpikeCutoffUsd never exceeds a flagged spike metricValue (including low-median $0.18 baseline)', () => {
  const loop = computeSpendAnomalies({ profile: 'runaway-loop', days: 30, nowMs: NOW });
  const spike = loop.anomalies.find((a) => a.code === 'DAILY_SPEND_SPIKE');
  assert.ok(spike);
  assert.ok(
    spike.threshold <= spike.metricValue,
    `cutoff ${spike.threshold} must be <= spike metricValue ${spike.metricValue}`
  );

  // Explicit ratio-triggered spike with low median ($0.17 -> 2.5x = $0.425, floor = $0.50) and high zThreshold=20
  const lowMedRows = [];
  for (let d = 8; d >= 1; d--) {
    lowMedRows.push({ workspace: 'low', tier: 'overflow', inputTokens: 800, outputTokens: 150, actualCostUsd: 0.15 + (d % 3) * 0.02, createdAt: NOW - d * DAY });
  }
  lowMedRows.push({ workspace: 'low', tier: 'cloud', inputTokens: 800, outputTokens: 150, actualCostUsd: 0.65, createdAt: NOW - 3600_000 });
  const rLow = computeSpendAnomalies({ rows: lowMedRows, days: 14, monthlyBudgetUsd: 500, zThreshold: 20, nowMs: NOW });
  const lowSpike = rLow.anomalies.find((a) => a.code === 'DAILY_SPEND_SPIKE');
  assert.ok(lowSpike, 'ratio-triggered spike detected at $0.65');
  assert.ok(
    lowSpike.threshold <= lowSpike.metricValue,
    `cutoff ${lowSpike.threshold} must not exceed flagged spike ${lowSpike.metricValue}`
  );
  assert.equal(lowSpike.threshold, ANOMALIES_SPIKE_FLOOR_USD);
});

test('v2.7.0 audit F-04: computeMedian overflow guard, computeRobustZ finite madVal, bounded nowMs & UI zThreshold null/blank guard', async () => {
  // Overflow-safe median
  assert.equal(computeMedian([1e308, 1e308]), 1e308);
  assert.ok(Number.isFinite(computeMedian([1e308, 1e308])));

  // computeRobustZ with non-finite madVal / fallbackScale
  const zInfMad = computeRobustZ(10, 1, Infinity, NaN);
  assert.ok(Number.isFinite(zInfMad) && zInfMad > 0, `expected positive finite Z, got ${zInfMad}`);

  // Out-of-range nowMs falls back safely without throwing RangeError
  assert.doesNotThrow(() => computeSpendAnomalies({ profile: 'clean', days: 30, nowMs: 1e20 }));
  assert.doesNotThrow(() => computeSpendAnomalies({ profile: 'clean', days: 30, nowMs: -1e20 }));

  // UI #v270AnomaliesPanelScript guards zThreshold: null and zThreshold: '' (must render z>3.0, not z>0.0)
  const { document, byId, listeners } = createMockDom();
  const queue = [];
  vm.runInNewContext(panelScript.body, {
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
        format: ANOMALIES_FORMAT,
        circuitBreaker: { status: 'CLOSED', riskScore: 0, counts: { total: 0 } },
        baseline: { spendSpikeCutoffUsd: 0.5, madDailySpendUsd: 0.01 },
        thresholds: { zThreshold: null },
        anomalies: [],
      }),
  });
  await new Promise((r) => setTimeout(r, 20));
  assert.match(byId.get('v270AnomaliesMeta').textContent, /\(z>3\.0\)/);

  const scanBtn = byId.get('v270AnomaliesScanBtn');
  scanBtn.dataset.action = 'v270-anomalies-scan';
  listeners.click[0]({ target: scanBtn });
  queue[1]({
    ok: true,
    status: 200,
    text: async () =>
      JSON.stringify({
        format: ANOMALIES_FORMAT,
        circuitBreaker: { status: 'CLOSED', riskScore: 0, counts: { total: 0 } },
        baseline: { spendSpikeCutoffUsd: 0.5, madDailySpendUsd: 0.01 },
        thresholds: { zThreshold: '' },
        anomalies: [],
      }),
  });
  await new Promise((r) => setTimeout(r, 20));
  assert.match(byId.get('v270AnomaliesMeta').textContent, /\(z>3\.0\)/);
});

test('v2.7.0 audit F-05: 401 clears stale #v270AnomaliesError, non-object report guards & ?__proto__=1 rejected', async () => {
  // Non-object report arguments to Text and Markdown formatters
  for (const bad of ['bad-string', 42, true, false]) {
    assert.match(formatAnomaliesText(bad), /AgentRelay Spend Anomaly & Circuit-Breaker Report/);
    assert.match(formatAnomaliesMarkdown(bad), /# AgentRelay Spend Spike & Quota Anomaly Report/);
  }

  // ?__proto__=1 rejected cleanly without reflection
  assert.throws(
    () => parseAnomaliesQuery(new URLSearchParams('__proto__=1')),
    (err) => err.statusCode === 400 && !err.message.includes('__proto__')
  );
  await withServer({}, async (srv) => {
    const res = await fetch(`${srv.url}/api/anomalies?__proto__=1`);
    assert.equal(res.status, 400);
    const body = await res.text();
    assert.ok(!body.includes('__proto__'));
  });

  // UI: 500 displays error, then subsequent 401 clears #v270AnomaliesError
  const { document, byId, listeners } = createMockDom();
  const queue = [];
  vm.runInNewContext(panelScript.body, {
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

  queue[0]({ ok: false, status: 500, text: async () => JSON.stringify({ error: 'internal anomalies error' }) });
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(byId.get('v270AnomaliesError').classList.contains('hidden'), false);
  assert.ok(byId.get('v270AnomaliesError').textContent.length > 0);

  const scanBtn = byId.get('v270AnomaliesScanBtn');
  scanBtn.dataset.action = 'v270-anomalies-scan';
  listeners.click[0]({ target: scanBtn });
  queue[1]({ ok: false, status: 401, text: async () => JSON.stringify({ error: 'unauthorized' }) });
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(byId.get('v270AnomaliesError').classList.contains('hidden'), true, '401 must hide stale error box');
  assert.equal(byId.get('v270AnomaliesError').textContent, '', '401 must clear stale error text');
});

