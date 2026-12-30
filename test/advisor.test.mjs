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
import { startServer } from '../src/server.mjs';
import {
  ADVISOR_DEFAULT_DAYS,
  ADVISOR_DEFAULT_PROFILE,
  ADVISOR_FORMAT,
  ADVISOR_GRADES,
  ADVISOR_HTML_CSP,
  ADVISOR_HTML_CSS,
  ADVISOR_HTML_STYLE_HASH,
  ADVISOR_LARGE_CONTEXT_CHARS,
  ADVISOR_MAX_BUDGET_USD,
  ADVISOR_MAX_DAYS,
  ADVISOR_MAX_ROWS,
  ADVISOR_MAX_WORKSPACE_LENGTH,
  ADVISOR_MIN_DAYS,
  ADVISOR_PROFILES,
  ADVISOR_QUERY_PARAMS,
  ADVISOR_SCHEMA_VERSION,
  ADVISOR_SHORT_OUTPUT_CAP,
  ADVISOR_SLA_LATENCY_MS,
  buildAdvisorHtmlReport,
  buildPolicyAdvice,
  computePolicyAdvice,
  formatAdvisorHtml,
  formatAdvisorJson,
  formatAdvisorMarkdown,
  formatAdvisorText,
  generateAdvisorSyntheticWorkload,
  normalizeAdvisorOptions,
  parseAdvisorQuery,
} from '../src/advisor.mjs';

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
const SECTION = 'v250AdvisorSection';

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
const panelScript = scripts.find((s) => s.id === 'v250AdvisorPanelScript');

function runCli(cmd, args = [], extraEnv = {}) {
  return spawnSync(process.execPath, [CLI, cmd, ...args], {
    encoding: 'utf8',
    timeout: 20_000,
    env: { ...process.env, ...extraEnv },
  });
}

function withTempDb(fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v250-'));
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

test('v2.5.0 advisor: exported vocabulary, bounds, frozen constants, and SHA-256 CSP hash match', () => {
  assert.equal(ADVISOR_FORMAT, 'agentrelay-policy-advisor');
  assert.equal(ADVISOR_SCHEMA_VERSION, 1);
  assert.equal(ADVISOR_MIN_DAYS, 1);
  assert.equal(ADVISOR_MAX_DAYS, 90);
  assert.equal(ADVISOR_DEFAULT_DAYS, 30);
  assert.equal(ADVISOR_MAX_ROWS, 250_000);
  assert.equal(ADVISOR_MAX_BUDGET_USD, 1_000_000);
  assert.equal(ADVISOR_MAX_WORKSPACE_LENGTH, 128);
  assert.equal(ADVISOR_SHORT_OUTPUT_CAP, 250);
  assert.equal(ADVISOR_LARGE_CONTEXT_CHARS, 15_000);
  assert.equal(ADVISOR_SLA_LATENCY_MS, 10_000);
  assert.deepEqual(ADVISOR_PROFILES, ['ledger', 'balanced', 'bulk-heavy', 'deep-review']);
  assert.equal(ADVISOR_DEFAULT_PROFILE, 'ledger');
  assert.deepEqual(ADVISOR_GRADES, ['OPTIMAL', 'TUNABLE', 'UNDER_OPTIMIZED']);
  assert.deepEqual(ADVISOR_QUERY_PARAMS, ['days', 'profile', 'workspace', 'monthlyBudgetUsd']);
  assert.ok(Object.isFrozen(ADVISOR_PROFILES));
  assert.ok(Object.isFrozen(ADVISOR_GRADES));
  assert.ok(Object.isFrozen(ADVISOR_QUERY_PARAMS));

  // Exact SHA-256 hash match for embedded <style> block
  const computedHash = `sha256-${crypto.createHash('sha256').update(ADVISOR_HTML_CSS, 'utf8').digest('base64')}`;
  assert.equal(ADVISOR_HTML_STYLE_HASH, computedHash);
  assert.ok(ADVISOR_HTML_CSP.includes(`default-src 'none'`));
  assert.ok(ADVISOR_HTML_CSP.includes(`script-src 'none'`));
  assert.ok(ADVISOR_HTML_CSP.includes(`style-src '${computedHash}'`));
});

test('v2.5.0 advisor: normalizeAdvisorOptions & parseAdvisorQuery strict allowlist (400 without reflecting input)', () => {
  const def = normalizeAdvisorOptions();
  assert.deepEqual(def, {
    days: 30,
    profile: 'ledger',
    workspace: null,
    monthlyBudgetUsd: null,
  });

  const valid = parseAdvisorQuery(
    new URLSearchParams({
      days: '14',
      profile: 'bulk-heavy',
      workspace: 'alpha-ws',
      monthlyBudgetUsd: '45.5',
    })
  );
  assert.deepEqual(valid, {
    days: 14,
    profile: 'bulk-heavy',
    workspace: 'alpha-ws',
    monthlyBudgetUsd: 45.5,
  });

  // Unknown param rejected without echoing untrusted name or value
  const badUnknown = new URLSearchParams({ evilParamXYZ: '<script>boom</script>' });
  assert.throws(
    () => parseAdvisorQuery(badUnknown),
    (err) => err.statusCode === 400 && !err.message.includes('evilParamXYZ') && !err.message.includes('boom')
  );

  // Duplicate param rejected
  const dup = new URLSearchParams('days=7&days=30');
  assert.throws(() => parseAdvisorQuery(dup), (err) => err.statusCode === 400 && /only be given once/.test(err.message));

  // Out-of-bounds / invalid params rejected without echoing untrusted values
  const invalidCases = [
    { days: '0' },
    { days: '91' },
    { days: '14.5' },
    { days: 'NaN' },
    { profile: 'evil-profile-777' },
    { monthlyBudgetUsd: '-1' },
    { monthlyBudgetUsd: '1000001' },
    { monthlyBudgetUsd: '1e5' },
    { monthlyBudgetUsd: 'Infinity' },
    { workspace: 'x'.repeat(129) },
    { workspace: `bad\u0007bell` },
    { workspace: `bad\u0085c1` },
    { workspace: `bad\u2028sep` },
    { workspace: `${'a'.repeat(120)}          ` }, // pre-trim > 128 rejected
  ];
  for (const params of invalidCases) {
    assert.throws(
      () => parseAdvisorQuery(new URLSearchParams(params)),
      (err) => err.statusCode === 400 && !err.message.includes('evil-profile-777')
    );
  }
});

/* ========================================================================= */
/* 2. Synthetic Profiles & Core Recommendation Detectors                     */
/* ========================================================================= */

test('v2.5.0 advisor: deterministic synthetic profiles (balanced, bulk-heavy, deep-review) produce distinct grades & byte-identical output', () => {
  const balA = computePolicyAdvice({ profile: 'balanced', days: 30, nowMs: NOW });
  const balB = computePolicyAdvice({ profile: 'balanced', days: 30, nowMs: NOW });
  assert.equal(formatAdvisorJson(balA), formatAdvisorJson(balB), 'byte-identical determinism');
  assert.equal(balA.workloadSource, 'synthetic');
  assert.equal(balA.baseline.requests, 60);
  assert.equal(balA.grade, 'TUNABLE');
  assert.ok(balA.healthScore >= 60 && balA.healthScore < 85);

  const bulk = computePolicyAdvice({ profile: 'bulk-heavy', days: 30, nowMs: NOW });
  assert.equal(bulk.baseline.requests, 80);
  assert.equal(bulk.grade, 'UNDER_OPTIMIZED');
  assert.ok(bulk.healthScore < 60);
  assert.ok(bulk.projected.monthlySavingsUsd > 0);
  assert.ok(bulk.projected.cloudQuotaSavedPct > 0);
  assert.ok(bulk.projected.p95LatencyDeltaMs < 0, 'capping slow local outputs improves p95 latency');
  assert.ok(bulk.recommendations.some((r) => r.id === 'LOCAL_OFFLOAD_SHORT_CLOUD'));
  assert.ok(bulk.recommendations.some((r) => r.id === 'SLA_LATENCY_BOTTLENECK'));

  const deep = computePolicyAdvice({ profile: 'deep-review', days: 30, nowMs: NOW });
  assert.equal(deep.baseline.requests, 72);
  assert.equal(deep.grade, 'UNDER_OPTIMIZED');
  assert.ok(deep.recommendations.some((r) => r.id === 'OVERFLOW_LARGE_CONTEXT'));
  assert.ok(deep.recommendations.some((r) => r.id === 'PEAK_HOUR_QUOTA_PRESSURE'));
  assert.ok(deep.projected.monthlySavingsUsd > 0);
  assert.ok(deep.projected.cloudQuotaSavedPct > 50);

  // generateAdvisorSyntheticWorkload returns [] for ledger
  assert.deepEqual(generateAdvisorSyntheticWorkload('ledger'), []);
});

test('v2.5.0 advisor: well-tuned ledger scores OPTIMAL (healthScore >= 85) with 0 recommendations & all policyDiff KEEP', () => {
  const rows = [
    // Routine short calls already on Tier 1 local
    ...Array.from({ length: 14 }, (_, i) => ({
      workspace: i % 2 === 0 ? 'alpha' : 'beta',
      tier: 'local',
      inputTokens: 600,
      outputTokens: 140,
      actualCostUsd: 0,
      estimatedCloudCostUsd: 0.004,
      latencyMs: 1300,
      createdAt: NOW - (i + 1) * DAY,
    })),
    // Large context calls already on Tier 2 overflow
    ...Array.from({ length: 6 }, (_, i) => ({
      workspace: i % 2 === 0 ? 'alpha' : 'beta',
      tier: 'overflow',
      inputTokens: 6000,
      outputTokens: 700,
      actualCostUsd: 0.0003,
      estimatedCloudCostUsd: 0.03,
      latencyMs: 2100,
      createdAt: NOW - (i + 2) * DAY,
    })),
    // Modest interactive coding calls on Tier 3 cloud (> 250 output tokens, <= 15k chars, spread across UTC hours)
    { workspace: 'alpha', tier: 'cloud', inputTokens: 1500, outputTokens: 650, actualCostUsd: 0.015, latencyMs: 2400, createdAt: NOW - 2 * DAY - 1 * HOUR },
    { workspace: 'beta', tier: 'cloud', inputTokens: 1800, outputTokens: 800, actualCostUsd: 0.018, latencyMs: 2600, createdAt: NOW - 4 * DAY - 7 * HOUR },
  ];
  const r = computePolicyAdvice({ rows, days: 30, monthlyBudgetUsd: 50, nowMs: NOW });
  assert.equal(r.grade, 'OPTIMAL');
  assert.equal(r.healthScore, 100);
  assert.equal(r.recommendations.length, 0);
  assert.equal(r.policyDiff.length, 4);
  assert.ok(r.policyDiff.every((d) => d.changed === false));
  assert.equal(r.projected.monthlySavingsUsd, 0);
});

test('v2.5.0 advisor: detector 1 — LOCAL_OFFLOAD_SHORT_CLOUD identifies <= 250 output-token cloud calls & tunes localMaxOutputTokens', () => {
  const rows = Array.from({ length: 10 }, (_, i) => ({
    workspace: 'ops',
    tier: 'cloud',
    inputTokens: 1000,
    outputTokens: 180, // <= 250
    actualCostUsd: 0.5,
    estimatedCloudCostUsd: 0.5,
    latencyMs: 2200,
    createdAt: NOW - (i + 1) * DAY + i * 3 * HOUR,
  }));
  const r = computePolicyAdvice({ rows, days: 30, nowMs: NOW });
  const rec = r.recommendations.find((x) => x.id === 'LOCAL_OFFLOAD_SHORT_CLOUD');
  assert.ok(rec, 'LOCAL_OFFLOAD_SHORT_CLOUD detected');
  assert.equal(rec.affectedRequests, 10);
  assert.equal(rec.monthlySavingsUsd, 5);
  assert.equal(rec.cloudQuotaSavedPct, 100);
  assert.equal(r.recommendedPolicy.localMaxOutputTokens, 250);
  const diffRow = r.policyDiff.find((d) => d.param === 'localMaxOutputTokens');
  assert.equal(diffRow.current, 150);
  assert.equal(diffRow.recommended, 250);
  assert.equal(diffRow.changed, true);
  assert.equal(r.projected.monthlyCostUsd, 0);
  assert.equal(r.projected.monthlySavingsUsd, 5);
  assert.equal(r.projected.cloudQuotaSavedPct, 100);
});

test('v2.5.0 advisor: detector 2 — OVERFLOW_LARGE_CONTEXT identifies > 15k char cloud calls & tunes overflowMinChars', () => {
  const rows = Array.from({ length: 8 }, (_, i) => ({
    workspace: 'docs',
    tier: 'cloud',
    inputTokens: 8000, // 32,000 chars > 15,000
    outputTokens: 900,
    actualCostUsd: 1.0,
    estimatedCloudCostUsd: 1.0,
    latencyMs: 3200,
    createdAt: NOW - (i + 1) * DAY + i * 2 * HOUR,
  }));
  const r = computePolicyAdvice({ rows, days: 30, routingRules: { longContextChars: 25_000 }, nowMs: NOW });
  const rec = r.recommendations.find((x) => x.id === 'OVERFLOW_LARGE_CONTEXT');
  assert.ok(rec, 'OVERFLOW_LARGE_CONTEXT detected');
  assert.equal(rec.affectedRequests, 8);
  assert.ok(rec.monthlySavingsUsd > 7.9, 'saves > 98% shifting to Tier 2 overflow');
  assert.equal(rec.cloudQuotaSavedPct, 100);
  const diffRow = r.policyDiff.find((d) => d.param === 'overflowMinChars');
  assert.equal(diffRow.current, 25_000);
  assert.equal(diffRow.recommended, 15_000);
  assert.equal(diffRow.changed, true);
});

test('v2.5.0 advisor: detector 3 — WORKSPACE_BURN_HOTSPOT detects dominant workspace spend concentration', () => {
  const rows = [
    ...Array.from({ length: 6 }, (_, i) => ({
      workspace: 'heavy-ws',
      tier: 'cloud',
      inputTokens: 2000,
      outputTokens: 700,
      actualCostUsd: 2.0,
      latencyMs: 2400,
      createdAt: NOW - (i + 1) * DAY,
    })),
    ...Array.from({ length: 6 }, (_, i) => ({
      workspace: 'lean-ws',
      tier: 'local',
      inputTokens: 900,
      outputTokens: 150,
      actualCostUsd: 0,
      latencyMs: 1200,
      createdAt: NOW - (i + 1) * DAY,
    })),
  ];
  const r = computePolicyAdvice({ rows, days: 30, nowMs: NOW });
  const rec = r.recommendations.find((x) => x.id === 'WORKSPACE_BURN_HOTSPOT');
  assert.ok(rec, 'WORKSPACE_BURN_HOTSPOT detected');
  assert.equal(rec.workspace, 'heavy-ws');
  assert.ok(rec.monthlySavingsUsd > 0);
  assert.equal(r.workspaceBreakdown[0].workspace, 'heavy-ws');
  assert.equal(r.workspaceBreakdown[0].spendSharePct, 100);
});

test('v2.5.0 advisor: detector 4 — PEAK_HOUR_QUOTA_PRESSURE raises cloudReservePct & enables autoDowngradeToLocal on budget pressure', () => {
  const baseDay = Date.UTC(2026, 11, 18, 15, 0, 0);
  const rows = Array.from({ length: 8 }, (_, i) => ({
    workspace: 'api-team',
    tier: 'cloud',
    inputTokens: 2000,
    outputTokens: 800,
    actualCostUsd: 2.5,
    latencyMs: 2500,
    createdAt: baseDay + i * 60_000, // all clustered at 15:00 UTC
  }));
  const r = computePolicyAdvice({ rows, days: 30, monthlyBudgetUsd: 15, nowMs: NOW });
  const rec = r.recommendations.find((x) => x.id === 'PEAK_HOUR_QUOTA_PRESSURE');
  assert.ok(rec, 'PEAK_HOUR_QUOTA_PRESSURE detected');
  assert.match(rec.title, /15:00 UTC/);
  assert.equal(r.recommendedPolicy.cloudReservePct, 25);
  assert.equal(r.recommendedPolicy.autoDowngradeToLocal, true);
  const diffRow = r.policyDiff.find((d) => d.param === 'cloudReservePct');
  assert.equal(diffRow.current, 10);
  assert.equal(diffRow.recommended, 25);
  assert.equal(diffRow.changed, true);
});

test('v2.5.0 advisor: detector 5 — SLA_LATENCY_BOTTLENECK detects slow oversized local calls & computes negative p95LatencyDeltaMs', () => {
  const rows = [
    ...Array.from({ length: 8 }, (_, i) => ({
      workspace: 'batch',
      tier: 'local',
      inputTokens: 2000,
      outputTokens: 900, // oversized local output -> slow
      actualCostUsd: 0,
      latencyMs: 14_500, // > 10s SLA
      createdAt: NOW - (i + 1) * DAY,
    })),
    ...Array.from({ length: 4 }, (_, i) => ({
      workspace: 'batch',
      tier: 'local',
      inputTokens: 600,
      outputTokens: 120,
      actualCostUsd: 0,
      latencyMs: 1200,
      createdAt: NOW - (i + 1) * DAY,
    })),
  ];
  const r = computePolicyAdvice({ rows, days: 30, routingRules: { localMaxOutputTokens: 800 }, nowMs: NOW });
  const rec = r.recommendations.find((x) => x.id === 'SLA_LATENCY_BOTTLENECK');
  assert.ok(rec, 'SLA_LATENCY_BOTTLENECK detected');
  assert.equal(rec.severity, 'HIGH');
  assert.ok(rec.p95LatencyDeltaMs < -8000, `expected major p95 improvement, got ${rec.p95LatencyDeltaMs}`);
  assert.equal(r.projected.p95LatencyDeltaMs, rec.p95LatencyDeltaMs);
  assert.equal(r.recommendedPolicy.localMaxOutputTokens, 250);
});

test('v2.5.0 advisor: recommendations are ranked by monthlySavingsUsd desc and counterfactual avoids double-counting', () => {
  const r = computePolicyAdvice({ profile: 'deep-review', days: 30, nowMs: NOW });
  assert.ok(r.recommendations.length >= 3);
  for (let i = 1; i < r.recommendations.length; i++) {
    const prev = r.recommendations[i - 1];
    const curr = r.recommendations[i];
    assert.ok(
      prev.monthlySavingsUsd >= curr.monthlySavingsUsd,
      `rec ${i - 1} (${prev.monthlySavingsUsd}) >= rec ${i} (${curr.monthlySavingsUsd})`
    );
  }
  assert.ok(r.projected.monthlySavingsUsd <= r.baseline.monthlyCostUsd, 'net savings never exceeds baseline spend');
  assert.ok(r.projected.cloudQuotaSavedPct >= 0 && r.projected.cloudQuotaSavedPct <= 100);
});

/* ========================================================================= */
/* 3. Read-Only SQLite, Empty Ledger, Windowing & Workspace Filtering        */
/* ========================================================================= */

test('v2.5.0 advisor: read-only SQLite (PRAGMA query_only = ON) via Hub, raw DatabaseSync, and chmod 444 read-only file', () => {
  withTempDb((_dir, dbPath) => {
    const hub = createHub({ dbPath });
    hub.setBudget({ monthlyCapUsd: 25 });
    hub.setRoutingRules({ longContextChars: 20_000 });
    hub.logSavings({ workspace: 'prod', tier: 'cloud', inputTokens: 1200, outputTokens: 180, actualCostUsd: 0.4, estimatedCloudCostUsd: 0.4, latencyMs: 2100 });
    hub.logSavings({ workspace: 'prod', tier: 'cloud', inputTokens: 7000, outputTokens: 900, actualCostUsd: 0.9, estimatedCloudCostUsd: 0.9, latencyMs: 3100 });
    const vBefore = hub.getStateVersion();
    const fromHub = buildPolicyAdvice(hub, { days: 30, appVersion: APP_VERSION });
    assert.equal(hub.getStateVersion(), vBefore, 'hub state version unchanged');
    assert.equal(fromHub.baseline.requests, 2);
    assert.equal(fromHub.config.monthlyBudgetUsd, 25);
    assert.equal(fromHub.currentPolicy.overflowMinChars, 20_000);
    hub.close();

    // Remove WAL/SHM sidecars if present and lock DB file strictly read-only (chmod 444)
    for (const suffix of ['-wal', '-shm']) {
      if (fs.existsSync(`${dbPath}${suffix}`)) fs.rmSync(`${dbPath}${suffix}`, { force: true });
    }
    fs.chmodSync(dbPath, 0o444);
    const statBefore = fs.statSync(dbPath);

    // 1. Direct path loader (uses { readOnly: true } + PRAGMA query_only = ON)
    const fromPath = buildPolicyAdvice(dbPath, { days: 30, appVersion: APP_VERSION });
    assert.equal(fromPath.baseline.requests, 2);
    assert.equal(fromPath.config.monthlyBudgetUsd, 25);
    assert.equal(fromPath.currentPolicy.overflowMinChars, 20_000);

    // 2. Raw read-only DatabaseSync handle
    const rawDb = new DatabaseSync(dbPath, { readOnly: true });
    try {
      const fromDb = buildPolicyAdvice(rawDb, { days: 30, appVersion: APP_VERSION });
      assert.equal(fromDb.baseline.requests, 2);
    } finally {
      rawDb.close();
    }

    const statAfter = fs.statSync(dbPath);
    assert.equal(statAfter.mtimeMs, statBefore.mtimeMs, 'read-only DB mtime unchanged');
  });
});

test('v2.5.0 advisor: empty ledger, workspace filtering, lookback window bounds, and missing-source error', () => {
  const empty = computePolicyAdvice({ rows: [], days: 30, nowMs: NOW });
  assert.equal(empty.grade, 'OPTIMAL');
  assert.equal(empty.healthScore, 100);
  assert.equal(empty.baseline.requests, 0);
  assert.equal(empty.projected.monthlySavingsUsd, 0);
  assert.doesNotMatch(formatAdvisorJson(empty), /NaN|Infinity/);

  const rows = [
    { workspace: 'old', tier: 'cloud', inputTokens: 1000, outputTokens: 100, actualCostUsd: 5, createdAt: NOW - 45 * DAY },
    { workspace: 'alpha', tier: 'cloud', inputTokens: 1000, outputTokens: 100, actualCostUsd: 1, createdAt: NOW - 3 * DAY },
    { workspace: 'beta', tier: 'local', inputTokens: 500, outputTokens: 100, actualCostUsd: 0, createdAt: NOW - 2 * DAY },
    { workspace: 'future', tier: 'cloud', inputTokens: 1000, outputTokens: 100, actualCostUsd: 9, createdAt: NOW + 4 * HOUR },
  ];
  const alpha = computePolicyAdvice({ rows, days: 14, workspace: 'alpha', nowMs: NOW });
  assert.equal(alpha.workspace, 'alpha');
  assert.equal(alpha.baseline.requests, 1);
  assert.deepEqual(alpha.workspaces, ['alpha', 'beta']);

  assert.throws(() => buildPolicyAdvice(null, { profile: 'ledger' }), /requires an AgentRelay hub/);
});

/* ========================================================================= */
/* 4. Renderers & Airgapped Dark-Mode Executive SVG HTML Report              */
/* ========================================================================= */

test('v2.5.0 advisor: Text, JSON, Markdown, and Airgapped SVG HTML renderers scrub secrets, defang URLs & match SHA-256 CSP', () => {
  const rows = [
    {
      workspace: `ws_${SECRET_KEY}_https://evil.example/leak?x=1_${EVIL_STR}`,
      tier: 'cloud',
      inputTokens: 8000,
      outputTokens: 900,
      actualCostUsd: 5.5,
      latencyMs: 3100,
      createdAt: NOW - DAY,
    },
    {
      workspace: 'normal-ws',
      tier: 'cloud',
      inputTokens: 1200,
      outputTokens: 150,
      actualCostUsd: 1.5,
      latencyMs: 2200,
      createdAt: NOW - 2 * DAY,
    },
  ];
  const report = computePolicyAdvice({ rows, days: 30, nowMs: NOW, appVersion: APP_VERSION });

  const json = formatAdvisorJson(report);
  const text = formatAdvisorText(report);
  const md = formatAdvisorMarkdown(report);
  const doc = formatAdvisorHtml(report);

  for (const out of [json, text, md, doc]) {
    assert.ok(!out.includes(SECRET_KEY), 'full secret scrubbed');
    assert.ok(!out.includes('998877665544'), 'secret substring scrubbed');
  }
  assert.match(text, /AgentRelay Routing Policy Advisor \[/);
  assert.match(text, /Routing Policy Diff/);
  assert.match(md, /# AgentRelay Routing Policy Optimization Advisor/);
  assert.match(md, /## Side-by-Side Routing Policy Diff/);

  // Standalone HTML report invariants
  assert.ok(doc.includes(`content="${ADVISOR_HTML_CSP}"`), 'exact SHA-256 <meta> CSP embedded');
  assert.match(doc, /id="advisorImpactChart"/, 'inline SVG Optimization Impact Bar Chart present');
  assert.ok(doc.includes(`AgentRelay v${APP_VERSION}`));
  assert.doesNotMatch(doc, /<script\b/i, 'zero <script>');
  assert.doesNotMatch(doc, /<form\b/i, 'zero <form>');
  assert.doesNotMatch(doc, /<[a-z][^>]*\son[a-z]+\s*=/i, 'zero inline on*= handlers on HTML tags');
  assert.doesNotMatch(doc, /<[a-z][^>]*\sstyle\s*=/i, 'zero inline style= attributes on HTML tags');
  assert.doesNotMatch(doc, /https?:\/\//i, 'zero external URLs (all URLs defanged)');
  assert.doesNotMatch(doc, /<img\b/i, 'XSS payload escaped, zero raw <img>');
  assert.ok(doc.includes('https[:]//evil.example'), 'embedded URL defanged cleanly');

  // Wrapper buildAdvisorHtmlReport
  const fromSynthetic = buildAdvisorHtmlReport(null, { profile: 'bulk-heavy', days: 30, appVersion: APP_VERSION });
  assert.match(fromSynthetic, /id="advisorImpactChart"/);
  assert.doesNotMatch(fromSynthetic, /https?:\/\//i);
});

/* ========================================================================= */
/* 5. Security Hardening Suite                                               */
/* ========================================================================= */

test('v2.5.0 security #1: finite numeric bounds clamp Infinity/NaN/1e303 costs, tokens & latencies -> zero NaN/Infinity', () => {
  const rows = [
    { workspace: 'inf', tier: 'cloud', inputTokens: Infinity, outputTokens: -Infinity, actualCostUsd: Infinity, estimatedCloudCostUsd: -Infinity, latencyMs: Infinity, createdAt: NOW - DAY },
    { workspace: 'huge', tier: 'cloud', inputTokens: 1e303, outputTokens: 5e15, actualCostUsd: 1e303, estimatedCloudCostUsd: 1e303, latencyMs: 1e20, createdAt: NOW - 2 * DAY },
    { workspace: 'nan', tier: 'local', inputTokens: NaN, outputTokens: NaN, actualCostUsd: NaN, latencyMs: NaN, createdAt: NOW - 3 * DAY },
  ];
  const r = computePolicyAdvice({ rows, days: 30, nowMs: NOW });
  assert.ok(Number.isFinite(r.baseline.totalCostUsd));
  assert.ok(Number.isFinite(r.baseline.monthlyCostUsd));
  assert.ok(r.baseline.totalCostUsd <= 1e9);
  assert.ok(r.baseline.totalTokens <= 1e12);
  assert.ok(Number.isFinite(r.projected.monthlySavingsUsd));
  assert.ok(Number.isFinite(r.projected.p95LatencyDeltaMs));
  for (const out of [formatAdvisorJson(r), formatAdvisorText(r), formatAdvisorMarkdown(r), formatAdvisorHtml(r)]) {
    assert.doesNotMatch(out, /\bNaN\b|\bInfinity\b/);
  }
});

test('v2.5.0 security #2: secret scrubbing happens BEFORE 128-char workspace truncation', () => {
  // Secret starts at char 115 so truncating first would leave a partial secret prefix
  const padded = `${'w'.repeat(115)}_${SECRET_KEY}`;
  const r = computePolicyAdvice({
    rows: [{ workspace: padded, tier: 'cloud', inputTokens: 1000, outputTokens: 150, actualCostUsd: 1, createdAt: NOW - DAY }],
    days: 30,
    nowMs: NOW,
  });
  const blob = formatAdvisorJson(r) + formatAdvisorHtml(r);
  assert.ok(!blob.includes('sk-or-v1-9988'), 'no unredacted secret prefix survived truncation');
  assert.ok(r.workspaces[0].length <= ADVISOR_MAX_WORKSPACE_LENGTH);
});

test('v2.5.0 security #3: defangUrls defangs word-char and digit-prefixed URLs in HTML report', () => {
  const wsUrl = 'ws_https://a.test 1https://b.test ftp://c.test';
  const rows = [
    { workspace: wsUrl, tier: 'cloud', inputTokens: 1000, outputTokens: 150, actualCostUsd: 6, createdAt: NOW - DAY },
    { workspace: 'clean-ws', tier: 'local', inputTokens: 600, outputTokens: 100, actualCostUsd: 0, createdAt: NOW - DAY },
  ];
  const doc = formatAdvisorHtml(computePolicyAdvice({ rows, days: 30, workspace: wsUrl, nowMs: NOW }));
  assert.doesNotMatch(doc, /[a-z][a-z0-9+.-]*:\/\//i, 'zero raw scheme:// URLs in HTML');
  assert.ok(doc.includes('https[:]//a.test'));
  assert.ok(doc.includes('https[:]//b.test'));
  assert.ok(doc.includes('ftp[:]//c.test'));
});

test('v2.5.0 security #4: CLI --out & --html reject symlinks (O_NOFOLLOW), enforce 0o600, reject blank/mutual-exclusion/--__proto__, and never create DB on invalid/synthetic runs', () => {
  withTempDb((dir, missingDb) => {
    // 1. Symlink rejection on both --out and --html
    const realTarget = path.join(dir, 'victim.txt');
    fs.writeFileSync(realTarget, 'ORIGINAL', 'utf8');
    const symOut = path.join(dir, 'link-out.json');
    const symHtml = path.join(dir, 'link-report.html');
    fs.symlinkSync(realTarget, symOut);
    fs.symlinkSync(realTarget, symHtml);

    const rSymOut = runCli('advise', ['--db', missingDb, '--profile', 'balanced', '--json', '--out', symOut]);
    assert.notEqual(rSymOut.status, 0, 'symlink --out rejected');
    assert.equal(fs.readFileSync(realTarget, 'utf8'), 'ORIGINAL');

    const rSymHtml = runCli('advise', ['--db', missingDb, '--profile', 'balanced', '--html', symHtml]);
    assert.notEqual(rSymHtml.status, 0, 'symlink --html rejected');
    assert.equal(fs.readFileSync(realTarget, 'utf8'), 'ORIGINAL');

    // 2. Normal --out and --html enforce 0o600
    const goodOut = path.join(dir, 'advise.json');
    const rOut = runCli('advise', ['--db', missingDb, '--profile', 'balanced', '--json', '--out', goodOut]);
    assert.equal(rOut.status, 0, rOut.stderr);
    if (process.platform !== 'win32') assert.equal(fs.statSync(goodOut).mode & 0o777, 0o600, '--out file mode is 0o600');

    const goodHtml = path.join(dir, 'advise.html');
    const rHtml = runCli('advise', ['--db', missingDb, '--profile', 'bulk-heavy', '--html', goodHtml]);
    assert.equal(rHtml.status, 0, rHtml.stderr);
    if (process.platform !== 'win32') assert.equal(fs.statSync(goodHtml).mode & 0o777, 0o600, '--html file mode is 0o600');
    assert.match(fs.readFileSync(goodHtml, 'utf8'), /id="advisorImpactChart"/);

    // 3. Invalid flags, blank --out/--html, mutual exclusion, prototype key all exit 1
    for (const badArgs of [
      ['--db', missingDb, '--out='],
      ['--db', missingDb, '--html='],
      ['--db', missingDb, '--out', goodOut, '--html', goodHtml],
      ['--db', missingDb, '--__proto__=polluted'],
      ['--db', missingDb, '--unknown-flag'],
      ['--db', missingDb, '--json', '--markdown'],
      ['--db', missingDb, '--strict=yes'],
      ['--db', missingDb, '--days'],
      ['--db', missingDb, 'stray-arg'],
      ['--db', missingDb, '--workspace', '   '],
    ]) {
      const res = runCli('advise', badArgs);
      assert.equal(res.status, 1, `expected exit 1 for ${badArgs.join(' ')}`);
    }

    // 4. Zero DB file created across all synthetic and invalid runs
    assert.equal(fs.existsSync(missingDb), false, 'missing DB was never created on disk');
  });
});

/* ========================================================================= */
/* 6. CLI Contract (Formats, --strict Exit 0/2, Read-Only chmod 444 DB)      */
/* ========================================================================= */

test('v2.5.0 CLI: agentrelay advise supports --text/--json/--markdown/--html/--out/--strict (exit 0 and 2) & chmod 444 read-only DB', () => {
  withTempDb((dir, dbPath) => {
    // Missing DB + empty ledger -> OPTIMAL -> --strict exits 0
    const rEmpty = runCli('advise', ['--db', dbPath, '--json', '--strict']);
    assert.equal(rEmpty.status, 0, rEmpty.stderr);
    const parsedEmpty = JSON.parse(rEmpty.stdout);
    assert.equal(parsedEmpty.format, ADVISOR_FORMAT);
    assert.equal(parsedEmpty.grade, 'OPTIMAL');
    assert.equal(fs.existsSync(dbPath), false, 'empty ledger advise never creates DB');

    // Synthetic bulk-heavy + --strict -> UNDER_OPTIMIZED -> exits 2
    const rStrict = runCli('advise', ['--db', dbPath, '--profile', 'bulk-heavy', '--markdown', '--strict']);
    assert.equal(rStrict.status, 2, 'strict exits 2 on UNDER_OPTIMIZED');
    assert.match(rStrict.stdout, /UNDER_OPTIMIZED/);
    assert.equal(fs.existsSync(dbPath), false, 'synthetic strict run never creates DB');

    // --html combined with --json writes HTML AND prints JSON
    const comboHtml = path.join(dir, 'combo.html');
    const rCombo = runCli('advise', ['--db', dbPath, '--profile', 'deep-review', '--html', comboHtml, '--json']);
    assert.equal(rCombo.status, 0, rCombo.stderr);
    assert.equal(JSON.parse(rCombo.stdout).profile, 'deep-review');
    assert.match(fs.readFileSync(comboHtml, 'utf8'), /id="advisorImpactChart"/);

    // Seed real DB, lock chmod 444, verify CLI reads cleanly without writing
    const hub = createHub({ dbPath });
    hub.logSavings({ workspace: 'ro-ws', tier: 'cloud', inputTokens: 1200, outputTokens: 160, actualCostUsd: 0.8, latencyMs: 2000 });
    hub.close();
    for (const suffix of ['-wal', '-shm']) {
      if (fs.existsSync(`${dbPath}${suffix}`)) fs.rmSync(`${dbPath}${suffix}`, { force: true });
    }
    fs.chmodSync(dbPath, 0o444);
    const mtimeBefore = fs.statSync(dbPath).mtimeMs;

    const rRo = runCli('advise', ['--db', dbPath, '--text']);
    assert.equal(rRo.status, 0, rRo.stderr);
    assert.match(rRo.stdout, /AgentRelay Routing Policy Advisor/);
    assert.equal(fs.statSync(dbPath).mtimeMs, mtimeBefore, 'chmod 444 DB untouched');
  });
});

/* ========================================================================= */
/* 7. REST GET /api/advise Contract (Auth, Host Guard, Headers, Allowlist)   */
/* ========================================================================= */

test('v2.5.0 REST: GET /api/advise security headers, query allowlist, auth, Host guard, and read-only enforcement', async () => {
  await withServer(
    {
      password: 'top-secret-pass-250',
      seed: (hub) => {
        hub.logSavings({ workspace: 'api-ws', tier: 'cloud', inputTokens: 1100, outputTokens: 140, actualCostUsd: 0.6, latencyMs: 1900 });
      },
    },
    async (srv, hub) => {
      const vBefore = hub.getStateVersion();

      // 1. Unauthenticated -> 401
      const unauth = await fetch(`${srv.url}/api/advise`);
      assert.equal(unauth.status, 401);

      // 2. DNS rebinding Host header -> 403
      const evilHost = await rawRequest(srv, { path: '/api/advise', host: 'evil.attacker.test:4321' });
      assert.equal(evilHost.status, 403);

      // 3. Authenticated 200 + full security headers
      const authHeaders = { Authorization: 'Bearer top-secret-pass-250' };
      const ok = await fetch(`${srv.url}/api/advise?days=30&profile=ledger`, { headers: authHeaders });
      assert.equal(ok.status, 200);
      assert.equal(ok.headers.get('x-content-type-options'), 'nosniff');
      assert.equal(ok.headers.get('cache-control'), 'no-store');
      assert.equal(ok.headers.get('x-frame-options'), 'DENY');
      assert.equal(ok.headers.get('referrer-policy'), 'no-referrer');
      assert.equal(ok.headers.get('content-security-policy'), "default-src 'none'; frame-ancestors 'none'");
      const data = await ok.json();
      assert.equal(data.format, ADVISOR_FORMAT);
      assert.equal(data.appVersion, APP_VERSION);
      assert.equal(data.baseline.requests, 1);

      // 4. Synthetic profile over REST
      const syn = await fetch(`${srv.url}/api/advise?profile=bulk-heavy&days=14`, { headers: authHeaders });
      assert.equal(syn.status, 200);
      const synJson = await syn.json();
      assert.equal(synJson.grade, 'UNDER_OPTIMIZED');

      // 5. Unknown, duplicate, and out-of-bounds params -> 400 without reflecting untrusted input
      for (const qs of ['badKey999=<script>', 'days=7&days=30', 'days=999', 'profile=evil999', 'monthlyBudgetUsd=-5']) {
        const bad = await fetch(`${srv.url}/api/advise?${qs}`, { headers: authHeaders });
        assert.equal(bad.status, 400, `expected 400 for ${qs}`);
        const errBody = await bad.text();
        assert.ok(!errBody.includes('badKey999') && !errBody.includes('evil999') && !errBody.includes('<script>'));
      }

      assert.equal(hub.getStateVersion(), vBefore, 'GET /api/advise is strictly read-only');
    }
  );
});

/* ========================================================================= */
/* 8. Dashboard Markup, CSP Nonce, Zero innerHTML & VM Sandbox               */
/* ========================================================================= */

test('v2.5.0 HTML & CSP: #v250AdvisorSection has zero <form>, zero style=, zero on*=, zero innerHTML, still 13 forms, nonce-free on disk', () => {
  const s = sectionHtml(SECTION);
  assert.ok(panelScript, '#v250AdvisorPanelScript exists');
  assert.doesNotMatch(s, /<form\b|data-submit-action|\sstyle\s*=|\son[a-z]+\s*=|javascript:|https?:\/\//i);
  assert.doesNotMatch(panelScript.body, /\binnerHTML\b|\bouterHTML\b|insertAdjacentHTML|document\.write/i, 'zero innerHTML sinks');
  assert.doesNotMatch(panelScript.attrs, /\bnonce\s*=/i, 'nonce-free on disk');
  assert.equal((html.match(/<form\s[^>]*>/gi) || []).length, 13, 'still exactly 13 <form> tags total (12 delegated + cold-start)');
  const htmlNoScripts = html.replace(/<script\b[\s\S]*?<\/script>/gi, '');
  assert.equal((htmlNoScripts.match(/<[a-z][^>]*\son[a-z]+\s*=/gi) || []).length, 0, 'zero inline on*= across entire dashboard');
  assert.equal((htmlNoScripts.match(/<[a-z][^>]*\sstyle\s*=/gi) || []).length, 0, 'zero inline style= across entire dashboard');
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
      contains: (node) => node === el || byId.get(node?.id) === node,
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
    'v250AdvDays',
    'v250AdvProfile',
    'v250AdvRefreshBtn',
    'v250AdvError',
    'v250AdvGrade',
    'v250AdvWorkloadPill',
    'v250AdvRecCountPill',
    'v250AdvMeta',
    'v250KpiScore',
    'v250KpiMonthlySavings',
    'v250KpiQuotaSaved',
    'v250KpiCurrentSpend',
    'v250KpiOptSpend',
    'v250KpiP95Delta',
    'v250AdvPolicyRows',
    'v250AdvRecRows',
  ]) {
    makeEl('div', id);
  }
  byId.get('v250AdvDays').value = '30';
  byId.get('v250AdvDays').dataset.changeAction = 'v250-adv-days';
  byId.get('v250AdvProfile').value = 'ledger';
  byId.get('v250AdvProfile').dataset.changeAction = 'v250-adv-profile';
  byId.get('v250AdvRefreshBtn').dataset.action = 'v250-adv-refresh';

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

test('v2.5.0 VM sandbox: #v250AdvisorPanelScript neutralizes prototype keys, clamps Infinity/NaN, drops stale responses & handles 401', async () => {
  const dom = createMockDom();
  const calls = [];
  const maliciousPayload = {
    format: ADVISOR_FORMAT,
    grade: 'constructor',
    healthScore: 'Infinity',
    profile: '__proto__',
    lookbackDays: 'NaN',
    workspace: EVIL_STR,
    advice: EVIL_STR,
    baseline: { requests: 'Infinity', monthlyCostUsd: 'NaN' },
    projected: { monthlyCostUsd: 'Infinity', monthlySavingsUsd: 'NaN', cloudQuotaSavedPct: '-Infinity', p95LatencyDeltaMs: 'NaN' },
    policyDiff: [
      { param: 'constructor', label: EVIL_STR, unit: 'chars', current: 'Infinity', recommended: 'NaN', changed: true, impactSummary: EVIL_STR },
    ],
    recommendations: [
      { id: 'R1', severity: '__proto__', title: EVIL_STR, summary: EVIL_STR, monthlySavingsUsd: 'Infinity', cloudQuotaSavedPct: 'NaN', action: EVIL_STR },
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
  assert.equal(dom.els('v250AdvGrade').textContent, 'OPTIMAL · 0/100', 'prototype grade & Infinity score clamped safely');
  assert.equal(dom.els('v250AdvGrade').className, 'v250-grade optimal');
  assert.equal(dom.els('v250KpiMonthlySavings').textContent, '$0.0000/mo');
  assert.equal(dom.els('v250KpiQuotaSaved').textContent, '0.0%');
  assert.equal(dom.els('v250KpiP95Delta').textContent, '0 ms');
  assert.equal(dom.els('v250AdvPolicyRows').children.length, 1);
  assert.equal(dom.els('v250AdvPolicyRows').children[0].getAttribute('data-advisor-param'), 'unknown', 'F-02: prototype param falls back to unknown');
  assert.equal(dom.els('v250AdvPolicyRows').children[0].children[0].children[0].textContent, 'unknown', 'F-02: constructor param renders as unknown');
  assert.equal(dom.els('v250AdvRecRows').children.length, 1);
  assert.equal(dom.els('v250AdvRecRows').children[0].getAttribute('data-advisor-rec'), 'REC', 'F-02: non-allowlisted rec id falls back to REC');
  assert.equal(dom.els('v250AdvRecRows').children[0].children[0].children[0].textContent, 'LOW', 'prototype severity falls back to LOW');

  // Control change issues expected URL
  dom.els('v250AdvProfile').value = 'bulk-heavy';
  dom.fire('change', dom.els('v250AdvProfile'));
  await new Promise((r) => setTimeout(r, 20));
  assert.match(calls.at(-1), /profile=bulk-heavy/);

  // 401 unlock hint
  const lockedDom = createMockDom();
  const lockedCtx = vm.createContext({
    document: lockedDom.document,
    URLSearchParams,
    fetch: async () => ({ ok: false, status: 401, text: async () => JSON.stringify({ error: 'Unauthorized' }) }),
  });
  new vm.Script(panelScript.body).runInContext(lockedCtx);
  await new Promise((r) => setTimeout(r, 20));
  assert.match(lockedDom.els('v250AdvMeta').textContent, /Unlock the board/);

  // Stale out-of-order fetch dropped
  const raceDom = createMockDom();
  const resolvers = [];
  const raceCtx = vm.createContext({
    document: raceDom.document,
    URLSearchParams,
    fetch: () => new Promise((resolve) => resolvers.push(resolve)),
  });
  new vm.Script(panelScript.body).runInContext(raceCtx);
  raceDom.els('v250AdvDays').value = '7';
  raceDom.fire('change', raceDom.els('v250AdvDays'));
  assert.equal(resolvers.length, 2);

  resolvers[1]({
    ok: true,
    status: 200,
    text: async () => JSON.stringify({ format: ADVISOR_FORMAT, grade: 'OPTIMAL', healthScore: 98, profile: 'ledger', lookbackDays: 7, workspace: 'all', advice: 'Newer', baseline: { requests: 1, monthlyCostUsd: 0 }, projected: { monthlyCostUsd: 0, monthlySavingsUsd: 0, cloudQuotaSavedPct: 0, p95LatencyDeltaMs: 0 }, policyDiff: [], recommendations: [] }),
  });
  await new Promise((r) => setTimeout(r, 15));
  assert.equal(raceDom.els('v250AdvGrade').textContent, 'OPTIMAL · 98/100');

  resolvers[0]({
    ok: true,
    status: 200,
    text: async () => JSON.stringify({ format: ADVISOR_FORMAT, grade: 'UNDER_OPTIMIZED', healthScore: 20, profile: 'ledger', lookbackDays: 30, workspace: 'all', advice: 'Stale', baseline: { requests: 1, monthlyCostUsd: 10 }, projected: { monthlyCostUsd: 1, monthlySavingsUsd: 9, cloudQuotaSavedPct: 90, p95LatencyDeltaMs: 0 }, policyDiff: [], recommendations: [] }),
  });
  await new Promise((r) => setTimeout(r, 15));
  assert.equal(raceDom.els('v250AdvGrade').textContent, 'OPTIMAL · 98/100', 'stale response ignored');
});

test('v2.5.0 server: served dashboard injects per-request CSP nonce on #v250AdvisorPanelScript', async () => {
  await withServer({}, async (srv) => {
    const res = await fetch(`${srv.url}/`);
    assert.equal(res.status, 200);
    const csp = res.headers.get('content-security-policy') || '';
    const m = csp.match(/'nonce-([^']+)'/);
    assert.ok(m, 'CSP has script nonce');
    const body = await res.text();
    assert.match(body, new RegExp(`<script nonce="${m[1].replace(/[+/=]/g, '\\$&')}" id="v250AdvisorPanelScript">`));
    assert.match(body, /id="v250AdvisorSection"/);
  });
});

/* ========================================================================= */
/* 9. Real Headless google-chrome Dashboard & file:// HTML Verification      */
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
  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v250-chrome-'));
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

test('v2.5.0 headless Chrome: Policy Optimization Advisor card controls, Policy Diff & Recommendations — zero CSP/console/404/third-party/XSS errors', { timeout: 90_000 }, async (t) => {
  const chromePath = findChrome();
  if (!chromePath) {
    t.diagnostic('Chrome not found (set CHROME_PATH); browser verification skipped');
    return;
  }
  t.diagnostic(`using ${chromePath}`);
  await withServer(
    {
      seed: (hub) => {
        hub.logSavings({ workspace: EVIL_STR, tier: 'cloud', inputTokens: 1200, outputTokens: 160, actualCostUsd: 0.75, latencyMs: 2100 });
        hub.logSavings({ workspace: EVIL_STR, tier: 'cloud', inputTokens: 7500, outputTokens: 900, actualCostUsd: 1.4, latencyMs: 3200 });
      },
    },
    async (srv) => {
      await withChromePage(chromePath, srv.url, async ({ evaluate, until, errors, responses, requests }) => {
        const waitLoaded = async (expectedUrl, label) => {
          await until(`document.getElementById('${SECTION}').dataset.loaded === ${JSON.stringify(expectedUrl)}`, label);
          return evaluate(`({
            grade: document.getElementById('v250AdvGrade').textContent,
            gradeClass: document.getElementById('v250AdvGrade').className,
            score: document.getElementById('v250KpiScore').textContent,
            savings: document.getElementById('v250KpiMonthlySavings').textContent,
            diffRows: document.querySelectorAll('#v250AdvPolicyRows tr[data-advisor-param]').length,
            recRows: document.querySelectorAll('#v250AdvRecRows tr[data-advisor-rec]').length,
            errorHidden: document.getElementById('v250AdvError').classList.contains('hidden'),
            noFormsOrStyle: document.querySelectorAll('#${SECTION} form, #${SECTION} [style]').length,
            noInjectedImg: document.querySelectorAll('#${SECTION} img').length,
          })`);
        };

        const initial = await waitLoaded('/api/advise?days=30&profile=ledger', 'initial advisor load');
        assert.equal(initial.diffRows, 4, 'all 4 policy diff thresholds rendered');
        assert.ok(initial.recRows >= 2, 'recommendations rendered');
        assert.equal(initial.errorHidden, true);
        assert.equal(initial.noFormsOrStyle, 0);
        assert.equal(initial.noInjectedImg, 0);

        // Switch profile to bulk-heavy -> UNDER_OPTIMIZED
        await evaluate(`(() => { const s = document.getElementById('v250AdvProfile'); s.value = 'bulk-heavy'; s.dispatchEvent(new Event('change', { bubbles: true })); })()`);
        const bulk = await waitLoaded('/api/advise?days=30&profile=bulk-heavy', 'bulk-heavy profile load');
        assert.match(bulk.grade, /^UNDER_OPTIMIZED/);
        assert.equal(bulk.gradeClass, 'v250-grade under_optimized');
        assert.ok(bulk.recRows >= 3);

        // Switch lookback to 7 days + click Refresh
        await evaluate(`(() => { const s = document.getElementById('v250AdvDays'); s.value = '7'; s.dispatchEvent(new Event('change', { bubbles: true })); })()`);
        await waitLoaded('/api/advise?days=7&profile=bulk-heavy', '7-day lookback load');
        await evaluate(`document.getElementById('v250AdvRefreshBtn').click()`);
        await new Promise((r) => setTimeout(r, 300));

        const origin = new URL(srv.url).origin;
        assert.deepEqual(
          requests.filter((u) => !u.startsWith(origin) && !u.startsWith('data:') && !u.startsWith('about:')),
          [],
          'zero third-party requests'
        );
        assert.ok(responses.some((r) => r.url.includes('/api/advise') && r.status === 200));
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

test('v2.5.0 headless Chrome: standalone file:// airgapped dark-mode SVG HTML report renders cleanly with zero CSP violations & zero external requests', { timeout: 90_000 }, async (t) => {
  const chromePath = findChrome();
  if (!chromePath) {
    t.diagnostic('Chrome not found (set CHROME_PATH); file:// HTML verification skipped');
    return;
  }
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v250-html-'));
  try {
    const file = path.join(dir, 'advisor-report.html');
    const report = computePolicyAdvice({
      rows: [
        { workspace: EVIL_STR, tier: 'cloud', inputTokens: 1200, outputTokens: 150, actualCostUsd: 1.8, latencyMs: 2100, createdAt: NOW - DAY },
        { workspace: `ws_${SECRET_KEY}_https://leak.invalid/path`, tier: 'cloud', inputTokens: 9000, outputTokens: 800, actualCostUsd: 3.4, latencyMs: 3500, createdAt: NOW - 2 * DAY },
      ],
      days: 30,
      nowMs: NOW,
      appVersion: APP_VERSION,
    });
    fs.writeFileSync(file, formatAdvisorHtml(report), 'utf8');
    const fileUrl = pathToFileURL(file).href;
    await withChromePage(chromePath, fileUrl, async ({ evaluate, errors, responses, requests }) => {
      await new Promise((r) => setTimeout(r, 300));
      const state = await evaluate(`({
        title: document.title,
        scripts: document.scripts.length,
        forms: document.forms.length,
        chartRect: document.getElementById('advisorImpactChart').getBoundingClientRect().toJSON(),
        bg: getComputedStyle(document.body).backgroundColor,
        handlersOrStyle: [...document.querySelectorAll('*')].filter((el) => [...el.attributes].some((a) => /^on/i.test(a.name) || a.name === 'style')).length,
        injected: document.querySelectorAll('img, script, iframe, link, object, embed').length,
      })`);
      assert.match(state.title, /^AgentRelay Routing Policy Advisor/);
      assert.equal(state.scripts, 0);
      assert.equal(state.forms, 0);
      assert.ok(state.chartRect.width > 100 && state.chartRect.height > 50, 'advisorImpactChart SVG rendered');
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
/* 10. Release Verification (2.5.0 everywhere, zero deps, docs updated)      */
/* ========================================================================= */

test('v2.5.0 release: version >= 2.5.0 everywhere, zero runtime & dev dependencies, README + CHANGELOG updated', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  const [major, minor] = pkg.version.split('.').map(Number);
  assert.ok(major > 2 || (major === 2 && minor >= 5), `version ${pkg.version} is at least 2.5.0`);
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
  assert.match(readme, /## What's new in v2\.5\.0/);
  assert.match(readme, /agentrelay advise /);
  assert.match(readme, /GET \/api\/advise/);
  assert.match(readme, /#v250AdvisorSection/);

  const changelog = fs.readFileSync(path.join(ROOT, 'CHANGELOG.md'), 'utf8');
  assert.match(changelog, /## \[2\.5\.0\]/);
  assert.ok(changelog.indexOf('[2.5.0]') < changelog.indexOf('[2.4.0]'));
});

/* ========================================================================= */
/* 11. Additional Edge Cases & Configuration Parity                          */
/* ========================================================================= */

test('v2.5.0 advisor: monthlyBudgetUsd override takes precedence over configured hub cap', () => {
  const hub = createHub({ dbPath: ':memory:' });
  try {
    hub.setBudget({ monthlyCapUsd: 100 });
    hub.logSavings({ workspace: 'cap-test', tier: 'cloud', inputTokens: 2000, outputTokens: 800, actualCostUsd: 12, latencyMs: 2200 });
    const configured = buildPolicyAdvice(hub, { days: 30 });
    assert.equal(configured.config.monthlyBudgetUsd, 100);
    assert.equal(configured.config.budgetCapSource, 'configured');

    const overridden = buildPolicyAdvice(hub, { days: 30, monthlyBudgetUsd: 10 });
    assert.equal(overridden.config.monthlyBudgetUsd, 10);
    assert.equal(overridden.config.budgetCapSource, 'override');
    assert.ok(overridden.recommendations.some((r) => r.id === 'PEAK_HOUR_QUOTA_PRESSURE'));
  } finally {
    hub.close();
  }
});

test('v2.5.0 advisor: unknown tier defaults to cloud and invalid timestamps are skipped cleanly', () => {
  const rows = [
    { workspace: 'm', tier: 'mystery-tier', inputTokens: 1000, outputTokens: 150, actualCostUsd: 1.2, createdAt: NOW - DAY },
    { workspace: 'm', tier: 'cloud', inputTokens: 1000, outputTokens: 150, actualCostUsd: 9.9, createdAt: 'not-a-date' },
  ];
  const r = computePolicyAdvice({ rows, days: 30, nowMs: NOW });
  assert.equal(r.baseline.requests, 1);
  assert.equal(r.baseline.tiers.cloud.requests, 1);
  assert.equal(r.baseline.totalCostUsd, 1.2);
});

test('v2.5.0 advisor: SLA latency bottleneck on slow cloud/overflow tightens localMaxChars', () => {
  const rows = [
    { workspace: 'slow', tier: 'overflow', inputTokens: 4000, outputTokens: 800, actualCostUsd: 0.01, latencyMs: 14_000, createdAt: NOW - DAY },
    { workspace: 'slow', tier: 'local', inputTokens: 800, outputTokens: 140, actualCostUsd: 0, latencyMs: 1200, createdAt: NOW - DAY },
  ];
  const r = computePolicyAdvice({ rows, days: 30, nowMs: NOW });
  assert.ok(r.recommendations.some((rec) => rec.id === 'SLA_LATENCY_BOTTLENECK'));
  assert.equal(r.recommendedPolicy.localMaxChars, 8_000);
});

test('v2.5.0 CLI: --out writes markdown and text formats cleanly with 0o600 permissions', () => {
  withTempDb((dir, missingDb) => {
    const mdOut = path.join(dir, 'advise.md');
    const rMd = runCli('advise', ['--db', missingDb, '--profile', 'deep-review', '--markdown', '--out', mdOut]);
    assert.equal(rMd.status, 0, rMd.stderr);
    if (process.platform !== 'win32') assert.equal(fs.statSync(mdOut).mode & 0o777, 0o600);
    assert.match(fs.readFileSync(mdOut, 'utf8'), /# AgentRelay Routing Policy Optimization Advisor/);

    const txtOut = path.join(dir, 'advise.txt');
    const rTxt = runCli('advise', ['--db', missingDb, '--profile', 'balanced', '--text', '--out', txtOut]);
    assert.equal(rTxt.status, 0, rTxt.stderr);
    if (process.platform !== 'win32') assert.equal(fs.statSync(txtOut).mode & 0o777, 0o600);
    assert.match(fs.readFileSync(txtOut, 'utf8'), /Routing Policy Diff/);
    assert.equal(fs.existsSync(missingDb), false);
  });
});

test('v2.5.0 REST: GET /api/advise supports workspace filter & monthlyBudgetUsd query param', async () => {
  await withServer(
    {
      seed: (hub) => {
        hub.logSavings({ workspace: 'ws-one', tier: 'cloud', inputTokens: 1000, outputTokens: 120, actualCostUsd: 1.0, latencyMs: 1800 });
        hub.logSavings({ workspace: 'ws-two', tier: 'local', inputTokens: 700, outputTokens: 120, actualCostUsd: 0, latencyMs: 1100 });
      },
    },
    async (srv) => {
      const res = await fetch(`${srv.url}/api/advise?days=30&workspace=ws-one&monthlyBudgetUsd=5`);
      assert.equal(res.status, 200);
      const data = await res.json();
      assert.equal(data.workspace, 'ws-one');
      assert.equal(data.baseline.requests, 1);
      assert.equal(data.config.monthlyBudgetUsd, 5);
      assert.equal(data.config.budgetCapSource, 'override');
      assert.deepEqual(data.workspaces, ['ws-one', 'ws-two']);
    }
  );
});

/* ========================================================================= */
/* 12. Security Audit Regressions (F-01..F-07)                               */
/* ========================================================================= */

test('v2.5.0 security F-01: recommendedPolicy.localMaxChars <= overflowMinChars across all synthetic profiles, combined detectors & pre-inverted rules', () => {
  for (const profile of ['balanced', 'bulk-heavy', 'deep-review']) {
    const r = computePolicyAdvice({ profile, days: 30, nowMs: NOW });
    assert.ok(
      r.recommendedPolicy.localMaxChars <= r.recommendedPolicy.overflowMinChars,
      `${profile}: expected localMaxChars (${r.recommendedPolicy.localMaxChars}) <= overflowMinChars (${r.recommendedPolicy.overflowMinChars})`
    );
    const localDiff = r.policyDiff.find((d) => d.param === 'localMaxChars');
    const ovDiff = r.policyDiff.find((d) => d.param === 'overflowMinChars');
    assert.equal(localDiff.recommended, r.recommendedPolicy.localMaxChars);
    assert.equal(ovDiff.recommended, r.recommendedPolicy.overflowMinChars);
    const localRec = r.recommendations.find((x) => x.id === 'LOCAL_OFFLOAD_SHORT_CLOUD');
    if (localRec) {
      assert.ok(
        localRec.action.includes(String(r.recommendedPolicy.localMaxChars)),
        `${profile}: LOCAL_OFFLOAD_SHORT_CLOUD action reflects final localMaxChars`
      );
    }
  }

  // Real ledger triggering BOTH Detector 1 & Detector 2 with default routingRules (12k / 15k)
  const bothRows = [
    ...Array.from({ length: 4 }, (_, i) => ({
      workspace: 'combo',
      tier: 'cloud',
      inputTokens: 1500, // 6k chars
      outputTokens: 150, // <= 250
      actualCostUsd: 0.4,
      latencyMs: 2000,
      createdAt: NOW - (i + 1) * DAY,
    })),
    ...Array.from({ length: 4 }, (_, i) => ({
      workspace: 'combo',
      tier: 'cloud',
      inputTokens: 7000, // 28k chars > 15k
      outputTokens: 900,
      actualCostUsd: 1.2,
      latencyMs: 3200,
      createdAt: NOW - (i + 1) * DAY,
    })),
  ];
  const combo = computePolicyAdvice({ rows: bothRows, days: 30, nowMs: NOW });
  assert.ok(combo.recommendations.some((x) => x.id === 'LOCAL_OFFLOAD_SHORT_CLOUD'));
  assert.ok(combo.recommendations.some((x) => x.id === 'OVERFLOW_LARGE_CONTEXT'));
  assert.ok(
    combo.recommendedPolicy.localMaxChars <= combo.recommendedPolicy.overflowMinChars,
    `combo: ${combo.recommendedPolicy.localMaxChars} <= ${combo.recommendedPolicy.overflowMinChars}`
  );
  assert.ok(combo.projected.monthlySavingsUsd <= combo.baseline.monthlyCostUsd);

  // Pre-inverted custom routingRules are also clamped so recommendedPolicy is never inverted
  const preInverted = computePolicyAdvice({
    rows: [],
    days: 30,
    routingRules: { localMaxChars: 20_000, longContextChars: 15_000 },
    nowMs: NOW,
  });
  assert.equal(preInverted.recommendedPolicy.localMaxChars, 15_000);
  assert.equal(preInverted.recommendedPolicy.overflowMinChars, 15_000);
});

test('v2.5.0 security F-02: dashboard allows known recommendation IDs and falls back unknown/__proto__ IDs to REC & params to unknown', async () => {
  const dom = createMockDom();
  const payload = {
    format: ADVISOR_FORMAT,
    grade: 'TUNABLE',
    healthScore: 72,
    profile: 'ledger',
    lookbackDays: 30,
    workspace: 'all',
    advice: 'Tune thresholds.',
    baseline: { requests: 10, monthlyCostUsd: 5 },
    projected: { monthlyCostUsd: 2, monthlySavingsUsd: 3, cloudQuotaSavedPct: 50, p95LatencyDeltaMs: -100 },
    policyDiff: [
      { param: 'localMaxChars', label: 'Local Max', unit: 'chars', current: 12000, recommended: 12000, changed: false, impactSummary: 'Keep' },
      { param: 'constructor', label: 'Evil', unit: 'chars', current: 1, recommended: 2, changed: true, impactSummary: 'Injected' },
      { param: 'arbitraryParam', label: 'Unknown', unit: 'chars', current: 1, recommended: 2, changed: true, impactSummary: 'Unknown' },
    ],
    recommendations: [
      { id: 'LOCAL_OFFLOAD_SHORT_CLOUD', severity: 'HIGH', title: 'Offload', summary: 's', monthlySavingsUsd: 2, cloudQuotaSavedPct: 30, action: 'a' },
      { id: '__proto__', severity: 'MEDIUM', title: 'Proto', summary: 's', monthlySavingsUsd: 1, cloudQuotaSavedPct: 10, action: 'a' },
      { id: 'EVIL_UNLISTED_ID', severity: 'LOW', title: 'Evil', summary: 's', monthlySavingsUsd: 0.5, cloudQuotaSavedPct: 5, action: 'a' },
    ],
  };
  const ctx = vm.createContext({
    document: dom.document,
    URLSearchParams,
    fetch: async () => ({ ok: true, status: 200, text: async () => JSON.stringify(payload) }),
  });
  new vm.Script(panelScript.body).runInContext(ctx);
  await new Promise((r) => setTimeout(r, 20));

  const diffRows = dom.els('v250AdvPolicyRows').children;
  assert.equal(diffRows[0].getAttribute('data-advisor-param'), 'localMaxChars');
  assert.equal(diffRows[1].getAttribute('data-advisor-param'), 'unknown');
  assert.equal(diffRows[1].children[0].children[0].textContent, 'unknown');
  assert.equal(diffRows[2].getAttribute('data-advisor-param'), 'unknown');

  const recRows = dom.els('v250AdvRecRows').children;
  assert.equal(recRows[0].getAttribute('data-advisor-rec'), 'LOCAL_OFFLOAD_SHORT_CLOUD');
  assert.equal(recRows[1].getAttribute('data-advisor-rec'), 'REC');
  assert.equal(recRows[2].getAttribute('data-advisor-rec'), 'REC');
});

test('v2.5.0 security F-03: ANSI/OSC-52 and control chars in SQLite row.workspace are stripped from engine, CLI --text, and Markdown', () => {
  const ansiWs = 'ops\x1b]52;c;ZXZpbA==\x07\x1b[31m_ws\u0085\u2028\r\n';
  withTempDb((_dir, dbPath) => {
    const hub = createHub({ dbPath });
    hub.logSavings({ workspace: ansiWs, tier: 'cloud', inputTokens: 1200, outputTokens: 150, actualCostUsd: 6.5, latencyMs: 2100 });
    hub.logSavings({ workspace: 'clean-ws', tier: 'local', inputTokens: 800, outputTokens: 120, actualCostUsd: 0, latencyMs: 1200 });
    hub.close();

    const r = buildPolicyAdvice(dbPath, { days: 30 });
    const ctrlRe = /[\u0000-\u0009\u000b-\u001f\u007f-\u009f\u2028\u2029]/;
    assert.ok(r.workspaces.every((w) => !ctrlRe.test(w)), 'normalized workspaces contain zero control/ANSI chars');

    const cliRes = runCli('advise', ['--db', dbPath, '--text']);
    assert.equal(cliRes.status, 0, cliRes.stderr);
    assert.ok(!cliRes.stdout.includes('\x1b'), 'ESC byte stripped from CLI --text output');
    assert.ok(!cliRes.stdout.includes('\x07'), 'BEL byte stripped from CLI --text output');
    assert.ok(!ctrlRe.test(cliRes.stdout), 'zero non-newline control chars in CLI --text output');

    // Defense-in-depth on direct renderer calls with raw untrusted ANSI payloads
    const rawFake = {
      grade: 'TUNABLE',
      healthScore: 70,
      workspace: ansiWs,
      profile: 'ledger',
      workloadSource: 'ledger',
      lookbackDays: 30,
      advice: `Tune\x1b]52;c;ZmFrZQ==\x07 now`,
      baseline: { requests: 1, monthlyCostUsd: 1 },
      projected: { monthlyCostUsd: 0, monthlySavingsUsd: 1, monthlySavingsPct: 100, cloudQuotaSavedPct: 100, cloudTokensSavedMonthly: 100, p95LatencyDeltaMs: 0 },
      policyDiff: [{ param: 'localMaxChars', unit: 'chars', current: 12000, recommended: 12000, changed: false, impactSummary: `ok\x1b[2J` }],
      recommendations: [{ severity: 'HIGH', title: `Hotspot ${ansiWs}`, action: `Cap ${ansiWs}`, monthlySavingsUsd: 1, cloudQuotaSavedPct: 50, affectedRequests: 1 }],
    };
    const directText = formatAdvisorText(rawFake);
    const directMd = formatAdvisorMarkdown(rawFake);
    assert.ok(!ctrlRe.test(directText), 'formatAdvisorText strips ANSI/control chars directly');
    assert.ok(!ctrlRe.test(directMd), 'formatAdvisorMarkdown strips ANSI/control chars directly');
  });
});

test('v2.5.0 security F-04: CLI rejects blank =-syntax values (--days=, --profile=, --monthly-budget=, --workspace=, --db=) with exit 1', () => {
  withTempDb((_dir, missingDb) => {
    for (const badArgs of [
      ['--db', missingDb, '--days='],
      ['--db', missingDb, '--days=   '],
      ['--db', missingDb, '--profile='],
      ['--db', missingDb, '--profile=   '],
      ['--db', missingDb, '--monthly-budget='],
      ['--db', missingDb, '--monthly-budget=   '],
      ['--db', missingDb, '--workspace='],
      ['--db='],
    ]) {
      const res = runCli('advise', badArgs);
      assert.equal(res.status, 1, `expected exit 1 for ${badArgs.join(' ')}`);
      assert.match(res.stderr, /must be given a value/);
    }
    assert.equal(fs.existsSync(missingDb), false, 'missing DB never created on blank flag rejections');
  });
});

test('v2.5.0 security F-05: scrubbed workspace filter matches normalized row workspace and report.workspace consistently', () => {
  const secretWs = `team_${SECRET_KEY}_ops`;
  const rows = [
    { workspace: secretWs, tier: 'cloud', inputTokens: 1200, outputTokens: 150, actualCostUsd: 1.5, latencyMs: 2000, createdAt: NOW - DAY },
    { workspace: 'other-ws', tier: 'local', inputTokens: 800, outputTokens: 120, actualCostUsd: 0, latencyMs: 1100, createdAt: NOW - DAY },
  ];
  const r = computePolicyAdvice({ rows, days: 30, workspace: secretWs, nowMs: NOW });
  assert.equal(r.baseline.requests, 1, 'normalized scrubbed workspace filter matches scrubbed ledger row');
  assert.ok(!r.workspace.includes(SECRET_KEY) && !r.workspace.includes('998877665544'), 'report.workspace scrubbed');
  assert.ok(r.workspace.length <= ADVISOR_MAX_WORKSPACE_LENGTH);
  assert.ok(r.workspaces.includes(r.workspace), 'report.workspace aligns identically with normalized workspaces entry');
});

test('v2.5.0 security F-06: direct formatAdvisorHtml() resilience against NaN/Infinity/1e308 inputs and SVG bar height bounds', () => {
  const nanDoc = formatAdvisorHtml({ healthScore: 'NaN' });
  assert.doesNotMatch(nanDoc, /\bNaN\b|\bInfinity\b|\bundefined\b/);
  assert.ok(nanDoc.includes('0/100'), 'NaN healthScore clamped to 0/100');
  assert.match(nanDoc, /id="advisorImpactChart"/);

  const extremeDoc = formatAdvisorHtml({
    grade: 'UNDER_OPTIMIZED',
    healthScore: 999,
    lookbackDays: 'Infinity',
    baseline: { requests: 'Infinity', monthlyCostUsd: 1e308, totalCostUsd: Infinity, p95LatencyMs: 'NaN' },
    projected: { monthlyCostUsd: Infinity, monthlySavingsUsd: 1e308, monthlySavingsPct: Infinity, cloudQuotaSavedPct: 'NaN', cloudTokensSavedMonthly: Infinity, p95LatencyMs: 'NaN', p95LatencyDeltaMs: 'NaN' },
    recommendations: [
      { id: 'LOCAL_OFFLOAD_SHORT_CLOUD', severity: 'HIGH', title: 'Big', summary: 's', monthlySavingsUsd: 1e308, cloudQuotaSavedPct: Infinity, action: 'a' },
    ],
  });
  assert.doesNotMatch(extremeDoc, /\bNaN\b|\bInfinity\b|\bundefined\b/);
  assert.ok(extremeDoc.includes('100/100'), 'out-of-range healthScore clamped to 100/100');
  const rectHeights = [...extremeDoc.matchAll(/<rect\b[^>]*\bheight="([^"]+)"/g)].map((m) => Number(m[1]));
  assert.ok(rectHeights.length >= 4, 'SVG impact bars rendered');
  for (const h of rectHeights) {
    assert.ok(Number.isFinite(h) && h >= 2 && h <= 168, `SVG rect height ${h} clamped to [2, 168]`);
  }
});

test('v2.5.0 security F-07: client JSON null guard in loadAdvisor() & HTTP 500 with zero detail leakage on internal /api/advise errors', async () => {
  // 1. Client loadAdvisor() handles JSON `null` on both 200 and 500 responses without TypeError
  for (const mockRes of [
    { ok: true, status: 200, text: async () => 'null', expectedErr: /unexpected response/ },
    { ok: false, status: 500, text: async () => 'null', expectedErr: /HTTP 500/ },
  ]) {
    const dom = createMockDom();
    const ctx = vm.createContext({
      document: dom.document,
      URLSearchParams,
      fetch: async () => mockRes,
    });
    new vm.Script(panelScript.body).runInContext(ctx);
    await new Promise((r) => setTimeout(r, 20));
    assert.match(dom.els('v250AdvError').textContent, mockRes.expectedErr);
    assert.doesNotMatch(dom.els('v250AdvError').textContent, /TypeError|Cannot read/i);
  }

  // 2. Server returns HTTP 500 with clean static message on unexpected internal error (no secret/path leak)
  await withServer({}, async (srv, hub) => {
    const orig = hub.getLedgerCompareRows;
    hub.getLedgerCompareRows = () => {
      throw new Error(`SQLITE_CORRUPT: /private/home/relay.db ${SECRET_KEY}`);
    };
    try {
      const res = await fetch(`${srv.url}/api/advise?days=30&profile=ledger`);
      assert.equal(res.status, 500);
      const bodyText = await res.text();
      assert.deepEqual(JSON.parse(bodyText), { error: 'internal advise error' });
      assert.ok(!bodyText.includes('SQLITE_CORRUPT') && !bodyText.includes('/private/home') && !bodyText.includes(SECRET_KEY));
    } finally {
      hub.getLedgerCompareRows = orig;
    }
  });
});
