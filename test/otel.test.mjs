/**
 * v3.0.0 — Comprehensive test suite for Zero-Dependency OpenTelemetry OTLP/JSON GenAI FinOps Exporter:
 *   - Exported vocabulary, frozen constants, bounds, and SHA-256 CSP hash match
 *   - Strict 5-param query allowlist (days, profile, workspace, serviceName, maxSpans; 400 zero reflection)
 *   - Deterministic synthetic profiles (balanced, bulk-heavy, deep-review) & byte-identical SHA-256 traceId/spanId
 *   - OTLP/JSON Traces (resourceSpans + 9 GenAI/AgentRelay attributes) & Metrics (resourceMetrics + 6 FinOps metrics)
 *   - Bounded <= 500 preview spans (spansTruncated), >250k rows (rowsTruncated), compliance self-audit
 *   - Security hardening: ANSI-split secret scrubbing across all OTLP attributes & serviceName,
 *     [null]/malformed rows, Infinity/NaN clamping, pipe-stripped Markdown, O_NOFOLLOW + 0o600,
 *     blank =-syntax rejection on every valueFlag, chmod 444 read-only DB, zero DB creation on invalid/synthetic runs
 *   - Renderers: formatOtelText, formatOtelJson, formatOtelNdjson (log shippers), formatOtelMarkdown, formatOtelHtml (#otelTierChart)
 *   - CLI: agentrelay otel --text/--json/--ndjson/--markdown/--html/--out/--strict (exit 0/1/2)
 *   - REST: GET /api/otel auth, Host guard, security headers, 5-param allowlist, static 500
 *   - Dashboard card (#v300OtelSection + #v300OtelPanelScript) HTML/CSP, VM sandbox & real headless Chrome
 *   - Standalone file:// airgapped dark-mode SVG HTML report in real headless Chrome
 *   - Release checks: version 3.0.0 everywhere, zero runtime & dev deps, README + CHANGELOG updated.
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
  OTEL_DEFAULT_DAYS,
  OTEL_DEFAULT_MAX_SPANS,
  OTEL_DEFAULT_PROFILE,
  OTEL_DEFAULT_SERVICE_NAME,
  OTEL_FORMAT,
  OTEL_HTML_CSP,
  OTEL_HTML_CSS,
  OTEL_HTML_STYLE_HASH,
  OTEL_MAX_DAYS,
  OTEL_MAX_ROWS,
  OTEL_MAX_SERVICE_NAME_LENGTH,
  OTEL_MAX_SPANS,
  OTEL_MAX_WORKSPACE_LENGTH,
  OTEL_METRIC_NAMES,
  OTEL_MIN_DAYS,
  OTEL_MIN_MAX_SPANS,
  OTEL_PROFILES,
  OTEL_QUERY_PARAMS,
  OTEL_SCHEMA_VERSION,
  OTEL_TIERS,
  buildOtelExport,
  buildOtelHtmlReport,
  computeOtelExport,
  escOtelHtml,
  formatOtelHtml,
  formatOtelJson,
  formatOtelMarkdown,
  formatOtelNdjson,
  formatOtelText,
  generateSyntheticOtelRows,
  normalizeOtelOptions,
  parseOtelQuery,
  sanitizeOtelAttr,
  sanitizeOtelServiceName,
} from '../src/otel.mjs';
import { cleanSecretSafe } from '../src/anomalies.mjs';
import { APP_VERSION, createHub } from '../src/hub.mjs';
import { handleMcpRequest } from '../src/mcp.mjs';
import { startServer } from '../src/server.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const CLI = path.join(ROOT, 'bin', 'agentrelay.mjs');
const HTML_PATH = path.join(ROOT, 'src', 'ui', 'index.html');
const DISK_HTML = fs.readFileSync(HTML_PATH, 'utf8');

const SECTION = 'v300OtelSection';
const SCRIPT_ID = 'v300OtelPanelScript';
const NOW = Date.parse('2026-12-29T18:00:00.000Z');
const DAY = 86_400_000;
const SECRET_KEY = 'sk-or-v1-a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0';
const ANSI_SPLIT_SECRET = 'sk-or-v1-a1b2c3d4e5f6\u001b[31mg7h8i9j0k1l2m3n4o5p6q7r8s9t0\u001b[0m';
const EVIL_STR = '<img src=x onerror="window.__xss=(window.__xss||0)+1">';

const scriptBlocks = [...DISK_HTML.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)].map((m, idx) => ({
  idx,
  attrs: m[1] || '',
  body: m[2],
  id: (m[1].match(/\bid\s*=\s*"([^"]+)"/) || [])[1] || `script-${idx}`,
}));
const panelScript = scriptBlocks.find((s) => s.id === SCRIPT_ID);

function sectionHtml(id) {
  const start = DISK_HTML.indexOf(`id="${id}"`);
  assert.ok(start >= 0, `section #${id} exists in src/ui/index.html`);
  const end = DISK_HTML.indexOf('</section>', start);
  assert.ok(end > start);
  return DISK_HTML.slice(start, end + '</section>'.length);
}

function runOtelCli(args = [], extraEnv = {}) {
  return spawnSync(process.execPath, [CLI, 'otel', ...args], {
    encoding: 'utf8',
    timeout: 25_000,
    env: { ...process.env, AGENTRELAY_PASSWORD: '', ...extraEnv },
  });
}

function withTempDir(fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v300-'));
  try {
    return fn(dir);
  } finally {
    try {
      for (const f of fs.readdirSync(dir)) {
        try {
          fs.chmodSync(path.join(dir, f), 0o600);
        } catch {
          /* ignore */
        }
      }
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

function spanAttrMap(span) {
  const m = Object.create(null);
  for (const a of span.attributes || []) {
    if (a.value.stringValue !== undefined) m[a.key] = a.value.stringValue;
    else if (a.value.intValue !== undefined) m[a.key] = a.value.intValue;
    else if (a.value.doubleValue !== undefined) m[a.key] = a.value.doubleValue;
  }
  return m;
}

/* ========================================================================= */
/* 1. Vocabulary, Bounds, CSP Hash & Strict Query Validation                 */
/* ========================================================================= */

test('v3.0.0 otel: exported vocabulary, bounds, and SHA-256 CSP hash match', () => {
  assert.equal(OTEL_FORMAT, 'agentrelay-otel-export');
  assert.equal(OTEL_SCHEMA_VERSION, '1.3.0');
  assert.equal(OTEL_MIN_DAYS, 1);
  assert.equal(OTEL_MAX_DAYS, 90);
  assert.equal(OTEL_DEFAULT_DAYS, 30);
  assert.equal(OTEL_MIN_MAX_SPANS, 1);
  assert.equal(OTEL_MAX_SPANS, 500);
  assert.equal(OTEL_DEFAULT_MAX_SPANS, 200);
  assert.equal(OTEL_MAX_ROWS, 250_000);
  assert.equal(OTEL_DEFAULT_SERVICE_NAME, 'agentrelay');
  assert.equal(OTEL_MAX_SERVICE_NAME_LENGTH, 64);
  assert.equal(OTEL_MAX_WORKSPACE_LENGTH, 128);
  assert.deepEqual(OTEL_PROFILES, ['ledger', 'balanced', 'bulk-heavy', 'deep-review']);
  assert.equal(OTEL_DEFAULT_PROFILE, 'ledger');
  assert.deepEqual(OTEL_TIERS, ['local', 'overflow', 'cloud']);
  assert.deepEqual(OTEL_QUERY_PARAMS, ['days', 'profile', 'workspace', 'serviceName', 'maxSpans']);
  assert.deepEqual(OTEL_METRIC_NAMES, [
    'agentrelay.requests.total',
    'agentrelay.spend.usd',
    'agentrelay.savings.usd',
    'agentrelay.tokens.total',
    'agentrelay.offload.ratio',
    'agentrelay.latency.p95_ms',
  ]);

  const hash = `sha256-${crypto.createHash('sha256').update(OTEL_HTML_CSS, 'utf8').digest('base64')}`;
  assert.equal(OTEL_HTML_STYLE_HASH, hash);
  assert.ok(OTEL_HTML_CSP.includes(`style-src '${hash}'`));
  assert.ok(OTEL_HTML_CSP.includes("script-src 'none'"));
  assert.ok(OTEL_HTML_CSP.includes("default-src 'none'"));
});

test('v3.0.0 otel: normalizeOtelOptions & parseOtelQuery strict 5-param allowlist (400 zero reflection)', () => {
  assert.deepEqual(normalizeOtelOptions(), {
    days: 30,
    profile: 'ledger',
    workspace: null,
    serviceName: 'agentrelay',
    maxSpans: 200,
  });

  assert.deepEqual(
    parseOtelQuery(new URLSearchParams('days=14&profile=balanced&workspace=billing&serviceName=finops-prod&maxSpans=100')),
    {
      days: 14,
      profile: 'balanced',
      workspace: 'billing',
      serviceName: 'finops-prod',
      maxSpans: 100,
    }
  );

  // Unknown & prototype keys rejected without reflecting key
  for (const key of ['evilXssKey', '__proto__', 'constructor', 'prototype']) {
    assert.throws(
      () => parseOtelQuery(new URLSearchParams(`${key}=1`)),
      (err) => err.statusCode === 400 && !err.message.includes(key)
    );
  }
  // Duplicate param rejected
  assert.throws(() => parseOtelQuery(new URLSearchParams('days=7&days=14')), (err) => err.statusCode === 400);
  // Blank values rejected on non-workspace params
  for (const p of ['days', 'profile', 'serviceName', 'maxSpans']) {
    assert.throws(() => parseOtelQuery(new URLSearchParams(`${p}=`)), (err) => err.statusCode === 400);
  }
  // Programmatic boolean true/false rejected consistently across all fields
  for (const field of ['days', 'profile', 'workspace', 'serviceName', 'maxSpans']) {
    assert.throws(() => normalizeOtelOptions({ [field]: true }), (e) => e.statusCode === 400);
    assert.throws(() => normalizeOtelOptions({ [field]: false }), (e) => e.statusCode === 400);
  }
  // Bounds checks without reflecting untrusted values
  assert.throws(() => normalizeOtelOptions({ days: 0 }), (e) => e.statusCode === 400);
  assert.throws(() => normalizeOtelOptions({ days: 91 }), (e) => e.statusCode === 400);
  assert.throws(() => normalizeOtelOptions({ maxSpans: 0 }), (e) => e.statusCode === 400);
  assert.throws(() => normalizeOtelOptions({ maxSpans: 501 }), (e) => e.statusCode === 400);
  assert.throws(
    () => normalizeOtelOptions({ profile: 'bogus_profile_secret' }),
    (e) => e.statusCode === 400 && !e.message.includes('bogus_profile_secret')
  );
  assert.throws(() => normalizeOtelOptions({ workspace: 'x'.repeat(129) }), (e) => e.statusCode === 400);
  assert.throws(() => normalizeOtelOptions({ workspace: 'bad\u0007ws' }), (e) => e.statusCode === 400);
  assert.throws(() => normalizeOtelOptions({ serviceName: 's'.repeat(65) }), (e) => e.statusCode === 400);
  assert.throws(() => normalizeOtelOptions({ serviceName: 'svc\u001b[31m' }), (e) => e.statusCode === 400);
});

/* ========================================================================= */
/* 2. OTLP/JSON Traces, Metrics, Determinism, Profiles & Bounded Caps        */
/* ========================================================================= */

test('v3.0.0 otel: deterministic synthetic profiles produce valid OTLP/JSON traces, metrics & byte-identical SHA-256 IDs', () => {
  for (const profile of ['balanced', 'bulk-heavy', 'deep-review']) {
    const a = computeOtelExport({ profile, days: 14, nowMs: NOW, appVersion: APP_VERSION });
    const b = computeOtelExport({ profile, days: 14, nowMs: NOW, appVersion: APP_VERSION });
    assert.equal(formatOtelJson(a), formatOtelJson(b), `${profile} is byte-identical`);

    // Top-level OTLP envelope keys
    assert.deepEqual(Object.keys(a), ['resourceSpans', 'resourceMetrics', 'meta']);
    assert.equal(a.meta.format, OTEL_FORMAT);
    assert.equal(a.meta.otlpSchemaVersion, '1.3.0');
    assert.equal(a.meta.compliance.zeroSecretLeaks, true);
    assert.equal(a.meta.compliance.zeroOutboundNetwork, true);
    assert.equal(a.meta.compliance.otlpSchemaVersion, '1.3.0');
    assert.ok(a.meta.compliance.estimatedPayloadBytes > 500);
    assert.equal(a.meta.metricsExported, 6);

    const spans = a.resourceSpans[0].scopeSpans[0].spans;
    assert.ok(spans.length > 0 && spans.length <= 200);
    const sp = spans[0];
    assert.match(sp.traceId, /^[0-9a-f]{32}$/);
    assert.match(sp.spanId, /^[0-9a-f]{16}$/);
    assert.match(sp.startTimeUnixNano, /^\d+$/);
    assert.match(sp.endTimeUnixNano, /^\d+$/);
    assert.ok(BigInt(sp.endTimeUnixNano) >= BigInt(sp.startTimeUnixNano));

    const attrs = spanAttrMap(sp);
    for (const reqKey of [
      'gen_ai.system',
      'gen_ai.request.model',
      'gen_ai.usage.input_tokens',
      'gen_ai.usage.output_tokens',
      'agentrelay.tier',
      'agentrelay.workspace',
      'agentrelay.cost_usd',
      'agentrelay.cloud_savings_usd',
      'agentrelay.latency_ms',
    ]) {
      assert.ok(Object.hasOwn(attrs, reqKey), `span has attribute ${reqKey}`);
    }

    const metrics = a.resourceMetrics[0].scopeMetrics[0].metrics;
    assert.deepEqual(
      metrics.map((m) => m.name),
      OTEL_METRIC_NAMES
    );
  }

  // Profiles exhibit distinct offload characteristics
  const bulk = computeOtelExport({ profile: 'bulk-heavy', days: 14, nowMs: NOW });
  const deep = computeOtelExport({ profile: 'deep-review', days: 14, nowMs: NOW });
  assert.ok(bulk.meta.summary.offloadRatePct > deep.meta.summary.offloadRatePct);
  assert.ok(deep.meta.summary.totalSpendUsd > bulk.meta.summary.totalSpendUsd);
});

test('v3.0.0 otel: maxSpans caps preview spans (spansTruncated: true) while metrics aggregate ALL rows', () => {
  const rows = [];
  for (let i = 0; i < 650; i++) {
    rows.push({
      workspace: i % 2 === 0 ? 'hq' : 'api',
      tier: i % 3 === 0 ? 'local' : i % 3 === 1 ? 'overflow' : 'cloud',
      provider: i % 3 === 0 ? 'lm-studio' : i % 3 === 1 ? 'openrouter' : 'anthropic',
      model: i % 3 === 0 ? 'qwen3.5-9b' : i % 3 === 1 ? 'qwen/qwen4-35b-a3b' : 'claude-sonnet-4',
      inputTokens: 1000,
      outputTokens: 200,
      actualCostUsd: i % 3 === 0 ? 0 : i % 3 === 1 ? 0.01 : 0.05,
      estimatedCloudCostUsd: 0.05,
      latencyMs: 300 + (i % 10) * 50,
      createdAt: NOW - (650 - i) * 60_000,
    });
  }
  const rep = computeOtelExport({ rows, days: 30, maxSpans: 500, nowMs: NOW });
  assert.equal(rep.meta.totalRows, 650);
  assert.equal(rep.meta.spansExported, 500);
  assert.equal(rep.meta.spansTruncated, true);
  assert.equal(rep.resourceSpans[0].scopeSpans[0].spans.length, 500);
  assert.equal(rep.meta.summary.totalRequests, 650, 'metrics aggregate full window beyond span preview cap');

  const reqMetric = rep.resourceMetrics[0].scopeMetrics[0].metrics.find((m) => m.name === 'agentrelay.requests.total');
  const sumInt = reqMetric.sum.dataPoints.reduce((acc, dp) => acc + Number(dp.asInt), 0);
  assert.equal(sumInt, 650);
});

test('v3.0.0 otel: order-independent canonical sorting, case-insensitive workspace filter & >250k row truncation', () => {
  const rows = [
    { workspace: 'billing', tier: 'cloud', provider: 'anthropic', model: 'claude-opus-4', inputTokens: 2000, outputTokens: 500, actualCostUsd: 0.08, estimatedCloudCostUsd: 0.08, latencyMs: 1800, createdAt: NOW - 1 * DAY },
    { workspace: 'billing', tier: 'local', provider: 'lm-studio', model: 'qwen3.5-9b', inputTokens: 1000, outputTokens: 200, actualCostUsd: 0, estimatedCloudCostUsd: 0.02, latencyMs: 300, createdAt: NOW - 2 * DAY },
    { workspace: 'other', tier: 'overflow', provider: 'openrouter', model: 'qwen/qwen4-35b-a3b', inputTokens: 5000, outputTokens: 300, actualCostUsd: 0.01, estimatedCloudCostUsd: 0.04, latencyMs: 900, createdAt: NOW - 1 * DAY },
  ];
  const fwd = computeOtelExport({ rows, workspace: 'BILLING', nowMs: NOW });
  const rev = computeOtelExport({ rows: [...rows].reverse(), workspace: 'BILLING', nowMs: NOW });
  assert.equal(formatOtelJson(fwd), formatOtelJson(rev));
  assert.equal(fwd.meta.totalRows, 2);
  assert.equal(fwd.meta.workspace, 'BILLING');

  // > 250k rows sets rowsTruncated: true
  const tiny = { workspace: 'ws', tier: 'local', inputTokens: 10, outputTokens: 10, actualCostUsd: 0, estimatedCloudCostUsd: 0.0001, latencyMs: 100, createdAt: NOW - 1000 };
  const over = computeOtelExport({ rows: new Array(OTEL_MAX_ROWS + 1).fill(tiny), days: 1, maxSpans: 5, nowMs: NOW });
  assert.equal(over.meta.rowsTruncated, true);
  assert.equal(over.meta.totalRows, OTEL_MAX_ROWS);
  assert.equal(over.meta.spansExported, 5);
  assert.equal(over.meta.spansTruncated, true);
});

/* ========================================================================= */
/* 3. Security Hardening & Renderers (Text, JSON, NDJSON, Markdown, HTML)    */
/* ========================================================================= */

test('v3.0.0 security #1: ANSI-split secrets scrubbed from ALL OTLP attributes & serviceName across all 5 renderers', () => {
  const rows = [
    {
      workspace: `${ANSI_SPLIT_SECRET}-ws-${'x'.repeat(120)}`,
      tier: 'cloud',
      provider: `prov-${ANSI_SPLIT_SECRET}`,
      model: `mod-${ANSI_SPLIT_SECRET}`,
      inputTokens: 1000,
      outputTokens: 200,
      actualCostUsd: 0.04,
      estimatedCloudCostUsd: 0.04,
      latencyMs: 1200,
      createdAt: NOW - 60_000,
    },
  ];
  const rep = computeOtelExport({
    rows,
    serviceName: `svc-${SECRET_KEY.slice(0, 50)}`,
    nowMs: NOW,
    appVersion: APP_VERSION,
  });
  assert.equal(rep.meta.compliance.zeroSecretLeaks, true);
  assert.equal(sanitizeOtelServiceName(`bad <tag> ${SECRET_KEY}`).includes(SECRET_KEY), false);
  assert.equal(sanitizeOtelAttr(ANSI_SPLIT_SECRET).includes('a1b2c3d4e5f6'), false);

  const outputs = {
    text: formatOtelText(rep),
    json: formatOtelJson(rep),
    ndjson: formatOtelNdjson(rep),
    md: formatOtelMarkdown(rep),
    html: formatOtelHtml(rep),
  };

  for (const [name, out] of Object.entries(outputs)) {
    assert.ok(!out.includes('a1b2c3d4e5f6'), `${name} scrubs secret prefix`);
    assert.ok(!out.includes('g7h8i9j0k1l2'), `${name} scrubs secret suffix`);
    assert.ok(!out.includes('\u001b['), `${name} strips ANSI escape codes`);
  }
  assert.ok(!outputs.html.includes('https://') && !outputs.html.includes('http://'), 'HTML has zero external URLs');
});

test('v3.0.0 security #2: [null]/non-object rows, Infinity/NaN bounds, pipe-stripped Markdown & malformed direct renderer calls', () => {
  const rows = [
    null,
    undefined,
    'not-an-object',
    { workspace: 'pipe|ws|`code`', tier: 't3', provider: 'p|1', model: 'm|2`x', inputTokens: Infinity, outputTokens: NaN, actualCostUsd: 1e305, estimatedCloudCostUsd: -50, latencyMs: Infinity, createdAt: NOW - 10_000 },
    { workspace: EVIL_STR, tier: 'local', provider: 'https://evil.example/p', model: EVIL_STR, inputTokens: -10, outputTokens: 50, actualCostUsd: NaN, estimatedCloudCostUsd: Infinity, latencyMs: -99, createdAt: NOW - 5_000 },
  ];
  const rep = computeOtelExport({ rows, days: 7, nowMs: NOW, appVersion: APP_VERSION });
  assert.equal(rep.meta.totalRows, 2);

  const json = formatOtelJson(rep);
  assert.ok(!json.includes('NaN') && !json.includes('Infinity'));

  const md = formatOtelMarkdown(rep);
  assert.ok(!md.includes('| `m|2`x` |'), 'pipe/backtick stripped in code cells');

  const html = formatOtelHtml(rep);
  assert.ok(!html.includes('<img src=x'), 'XSS escaped in HTML');
  assert.ok(!html.includes('https://evil.example'), 'URLs defanged in HTML');
  assert.ok(html.includes('https[:]//evil.example'), 'defanged URL visible safely');
  assert.doesNotMatch(html, /<script\b/i);
  assert.doesNotMatch(html, /<[a-z][^>]*\sstyle\s*=/i);
  assert.doesNotMatch(html, /<[a-z][^>]*\son[a-z]+\s*=/i);
  assert.doesNotMatch(html, /<form\b/i);

  // Direct malformed renderer calls must never crash or emit NaN
  for (const bad of [null, undefined, {}, { resourceSpans: [null], meta: null }]) {
    assert.ok(!formatOtelText(bad).includes('NaN'));
    assert.ok(!formatOtelMarkdown(bad).includes('NaN'));
    assert.ok(!formatOtelHtml(bad).includes('NaN'));
    assert.equal(typeof formatOtelNdjson(bad), 'string');
    assert.doesNotThrow(() => JSON.parse(formatOtelJson(bad)));
  }
  assert.ok(escOtelHtml(`https://a.test ${SECRET_KEY}`).includes('https[:]//'));
});

test('v3.0.0 renderer: formatOtelNdjson emits 1 valid OTLP span per line (0 lines when empty)', () => {
  const empty = computeOtelExport({ rows: [], days: 7, nowMs: NOW });
  assert.equal(formatOtelNdjson(empty), '');

  const rep = computeOtelExport({ profile: 'balanced', days: 7, maxSpans: 15, nowMs: NOW });
  const ndjson = formatOtelNdjson(rep);
  assert.ok(ndjson.endsWith('\n'));
  const lines = ndjson.trimEnd().split('\n');
  assert.equal(lines.length, 15);
  for (const line of lines) {
    const rec = JSON.parse(line);
    assert.ok(rec.resource && Array.isArray(rec.resource.attributes));
    assert.ok(rec.scope && rec.scope.name === 'agentrelay.finops');
    assert.match(rec.span.traceId, /^[0-9a-f]{32}$/);
    assert.match(rec.span.spanId, /^[0-9a-f]{16}$/);
  }
});

/* ========================================================================= */
/* 4. Read-Only SQLite Loader (Hub, Raw DatabaseSync, chmod 444 File)        */
/* ========================================================================= */

test('v3.0.0 SQLite loader: Hub, raw DatabaseSync (restores PRAGMA query_only + minimal schema) & chmod 444 read-only DB', () => {
  // 1) Live Hub (read-only)
  const hub = createHub({ dbPath: ':memory:' });
  try {
    hub.logSavings({
      workspace: 'finops',
      tier: 'local',
      provider: 'lm-studio',
      model: 'qwen3.5-9b',
      inputTokensEst: 1200,
      outputTokensEst: 180,
      actualCostUsd: 0,
      estimatedCloudCostUsd: 0.04,
      latencyMs: 340,
    });
    const before = hub.getLedgerCompareRows({ days: 365 }).rows.length;
    const fromHub = buildOtelExport(hub, { days: 30, appVersion: APP_VERSION });
    assert.equal(fromHub.meta.totalRows, 1);
    assert.equal(fromHub.meta.spansExported, 1);
    assert.equal(hub.getLedgerCompareRows({ days: 365 }).rows.length, before);
  } finally {
    hub.close();
  }

  // 2) Raw DatabaseSync with minimal legacy schema & PRAGMA query_only restore
  const mem = new DatabaseSync(':memory:');
  try {
    mem.exec('CREATE TABLE savings_ledger (id INTEGER PRIMARY KEY, workspace TEXT, tier TEXT, created_at TEXT);');
    mem.prepare("INSERT INTO savings_ledger (workspace, tier, created_at) VALUES ('legacy', 'local', ?)").run(
      new Date(NOW - 1000).toISOString()
    );
    const r = buildOtelExport(mem, { days: 7 }, { now: () => NOW });
    assert.equal(r.meta.totalRows, 1);
    const qo = mem.prepare('PRAGMA query_only;').get();
    assert.equal(Number(qo.query_only ?? Object.values(qo)[0]), 0, 'PRAGMA query_only restored');
  } finally {
    mem.close();
  }

  // 3) chmod 444 read-only SQLite file (no WAL/SHM created)
  withTempDir((dir) => {
    const dbFile = path.join(dir, 'ro-otel.db');
    const db = new DatabaseSync(dbFile);
    db.exec(`
      CREATE TABLE savings_ledger (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        workspace TEXT NOT NULL,
        tier TEXT NOT NULL,
        provider TEXT,
        model TEXT,
        input_tokens_est INTEGER DEFAULT 0,
        output_tokens_est INTEGER DEFAULT 0,
        actual_cost_usd REAL DEFAULT 0,
        estimated_cloud_cost_usd REAL DEFAULT 0,
        latency_ms REAL,
        status TEXT DEFAULT 'ok',
        created_at TEXT NOT NULL
      );
    `);
    db.prepare(
      `INSERT INTO savings_ledger (workspace, tier, provider, model, input_tokens_est, output_tokens_est, actual_cost_usd, estimated_cloud_cost_usd, latency_ms, status, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).run('prod', 'overflow', 'openrouter', 'qwen/qwen4-35b-a3b', 4500, 350, 0.009, 0.055, 780, 'ok', new Date(NOW - 5000).toISOString());
    db.close();

    fs.chmodSync(dbFile, 0o444);
    const { report, html } = buildOtelHtmlReport(dbFile, { days: 30, appVersion: APP_VERSION }, { now: () => NOW });
    assert.equal(report.meta.spansExported, 1);
    assert.ok(html.includes('id="otelTierChart"'));
    assert.equal(fs.existsSync(`${dbFile}-wal`), false, 'zero WAL sidecar');
    assert.equal(fs.existsSync(`${dbFile}-shm`), false, 'zero SHM sidecar');
  });

  // 4) Missing source for ledger profile throws
  assert.throws(() => buildOtelExport(null, { profile: 'ledger' }), /requires an AgentRelay hub/);
});

/* ========================================================================= */
/* 5. CLI (agentrelay otel ...) Security & All Modes                         */
/* ========================================================================= */

test('v3.0.0 CLI security: rejects blank =-syntax on EVERY valueFlag, conflicts, symlinks (O_NOFOLLOW) & never creates DB', () => {
  withTempDir((dir) => {
    const ghostDb = path.join(dir, 'never-created.db');
    const blankFlags = ['--days=', '--profile=', '--workspace=', '--service-name=', '--max-spans=', '--html=', '--out=', '--db='];
    for (const f of blankFlags) {
      const args = f.startsWith('--db=') ? [f] : [f, '--db', ghostDb];
      const r = runOtelCli(args);
      assert.equal(r.status, 1, `${f} rejected with exit 1`);
    }
    assert.equal(fs.existsSync(ghostDb), false, 'invalid runs never create DB');

    // Conflicts & unknown/positional args
    assert.equal(runOtelCli(['--json', '--ndjson', '--db', ghostDb]).status, 1);
    assert.equal(runOtelCli(['--html', path.join(dir, 'a.html'), '--out', path.join(dir, 'b.txt'), '--db', ghostDb]).status, 1);
    assert.equal(runOtelCli(['--unknown-flag', '--db', ghostDb]).status, 1);
    assert.equal(runOtelCli(['unexpected-pos', '--db', ghostDb]).status, 1);
    assert.equal(runOtelCli(['--strict=yes', '--db', ghostDb]).status, 1);
    assert.equal(fs.existsSync(ghostDb), false, 'conflicting runs never create DB');

    // Synthetic profile never creates DB
    const syn = runOtelCli(['--profile', 'balanced', '--json', '--db', ghostDb]);
    assert.equal(syn.status, 0);
    assert.equal(fs.existsSync(ghostDb), false, 'synthetic profile never creates DB');

    // O_NOFOLLOW symlink rejection on --out and --html
    const victim = path.join(dir, 'victim.txt');
    const link = path.join(dir, 'symlink-out');
    fs.writeFileSync(victim, 'DO_NOT_OVERWRITE', 'utf8');
    fs.symlinkSync(victim, link);
    assert.equal(runOtelCli(['--profile', 'balanced', '--json', '--out', link]).status, 1);
    assert.equal(runOtelCli(['--profile', 'balanced', '--html', link]).status, 1);
    assert.equal(fs.readFileSync(victim, 'utf8'), 'DO_NOT_OVERWRITE');
  });
});

test('v3.0.0 CLI: --text/--json/--ndjson/--markdown/--html/--out/--strict (exit 0 & 2) & chmod 444 read-only DB', () => {
  withTempDir((dir) => {
    const missingDb = path.join(dir, 'missing.db');
    // --strict exits 2 when spansExported === 0 (empty/missing ledger)
    const strictEmpty = runOtelCli(['--profile', 'ledger', '--strict', '--json', '--db', missingDb]);
    assert.equal(strictEmpty.status, 2);
    assert.equal(JSON.parse(strictEmpty.stdout).meta.spansExported, 0);
    assert.equal(fs.existsSync(missingDb), false, 'missing ledger never creates DB');

    // --strict exits 0 when spansExported > 0
    const strictOk = runOtelCli(['--profile', 'balanced', '--max-spans', '12', '--service-name', 'ci-finops', '--strict', '--json']);
    assert.equal(strictOk.status, 0);
    const parsedJson = JSON.parse(strictOk.stdout);
    assert.equal(parsedJson.meta.spansExported, 12);
    assert.equal(parsedJson.meta.serviceName, 'ci-finops');

    // --ndjson output
    const nd = runOtelCli(['--profile', 'bulk-heavy', '--max-spans', '10', '--ndjson']);
    assert.equal(nd.status, 0);
    const ndLines = nd.stdout.trimEnd().split('\n');
    assert.equal(ndLines.length, 10);
    assert.doesNotThrow(() => ndLines.forEach((l) => JSON.parse(l)));

    // --markdown & --text
    assert.match(runOtelCli(['--profile', 'deep-review', '--markdown']).stdout, /# AgentRelay OpenTelemetry OTLP\/JSON FinOps Export/);
    assert.match(runOtelCli(['--profile', 'balanced', '--text']).stdout, /AgentRelay OpenTelemetry OTLP\/JSON FinOps Export/);

    // --html writes 0o600 airgapped file & prints summary
    const htmlOut = path.join(dir, 'otel-report.html');
    const htmlRes = runOtelCli(['--profile', 'balanced', '--html', htmlOut]);
    assert.equal(htmlRes.status, 0);
    assert.match(htmlRes.stdout, /0 external URLs/);
    if (process.platform !== 'win32') assert.equal(fs.statSync(htmlOut).mode & 0o777, 0o600);
    const htmlDoc = fs.readFileSync(htmlOut, 'utf8');
    assert.ok(htmlDoc.includes('id="otelTierChart"'));
    assert.ok(htmlDoc.includes(OTEL_HTML_STYLE_HASH));

    // --out writes 0o600 file
    const ndOut = path.join(dir, 'spans.ndjson');
    const outRes = runOtelCli(['--profile', 'balanced', '--max-spans', '8', '--ndjson', '--out', ndOut]);
    assert.equal(outRes.status, 0);
    if (process.platform !== 'win32') assert.equal(fs.statSync(ndOut).mode & 0o777, 0o600);
    assert.equal(fs.readFileSync(ndOut, 'utf8').trimEnd().split('\n').length, 8);

    // chmod 444 read-only DB works cleanly via CLI
    const roDb = path.join(dir, 'ro.db');
    const hub = createHub({ dbPath: roDb });
    hub.logSavings({ workspace: 'cli-ws', tier: 'local', provider: 'lm-studio', model: 'qwen3.5-9b', inputTokensEst: 500, outputTokensEst: 100, actualCostUsd: 0, estimatedCloudCostUsd: 0.02, latencyMs: 250 });
    hub.close();
    fs.chmodSync(roDb, 0o444);
    const roRes = runOtelCli(['--days', '30', '--strict', '--json', '--db', roDb]);
    assert.equal(roRes.status, 0, roRes.stderr);
    assert.equal(JSON.parse(roRes.stdout).meta.spansExported, 1);

    // help documents otel
    const help = spawnSync(process.execPath, [CLI, 'help'], { encoding: 'utf8' });
    assert.equal(help.status, 0);
    assert.match(help.stdout, /agentrelay otel \[--days 30\]/);
    assert.match(help.stdout, /--ndjson/);
  });
});

/* ========================================================================= */
/* 6. REST Endpoint (GET /api/otel)                                          */
/* ========================================================================= */

test('v3.0.0 REST: GET /api/otel auth, Host guard, security headers, 5-param allowlist & static 500', async () => {
  await withServer(
    {
      password: 'otel-secret-pass',
      seed: (hub) => {
        hub.logSavings({
          workspace: 'api',
          tier: 'local',
          provider: 'lm-studio',
          model: 'qwen3.5-9b',
          inputTokensEst: 800,
          outputTokensEst: 150,
          actualCostUsd: 0,
          estimatedCloudCostUsd: 0.03,
          latencyMs: 310,
        });
      },
    },
    async (srv, hub) => {
      // Unauthenticated -> 401
      const unauth = await fetch(`${srv.url}/api/otel`);
      assert.equal(unauth.status, 401);

      // DNS rebinding Host guard -> 403
      const rebind = await rawGet(srv.port, '/api/otel', { Host: 'evil.example.com' });
      assert.equal(rebind.status, 403);

      // Auth header (Bearer) -> 200 with full security headers
      const authHeader = 'Bearer otel-secret-pass';
      const ok = await fetch(`${srv.url}/api/otel?days=14&profile=balanced&serviceName=gw-finops&maxSpans=25`, {
        headers: { Authorization: authHeader },
      });
      assert.equal(ok.status, 200);
      assert.equal(ok.headers.get('x-content-type-options'), 'nosniff');
      assert.equal(ok.headers.get('cache-control'), 'no-store');
      assert.equal(ok.headers.get('x-frame-options'), 'DENY');
      assert.equal(ok.headers.get('referrer-policy'), 'no-referrer');
      assert.match(ok.headers.get('content-security-policy') || '', /default-src 'none'/);

      const data = await ok.json();
      assert.deepEqual(Object.keys(data), ['resourceSpans', 'resourceMetrics', 'meta']);
      assert.equal(data.meta.format, OTEL_FORMAT);
      assert.equal(data.meta.appVersion, APP_VERSION);
      assert.equal(data.meta.serviceName, 'gw-finops');
      assert.equal(data.meta.spansExported, 25);

      // Strict 5-param allowlist -> 400 zero reflection
      const badParam = await fetch(`${srv.url}/api/otel?evilInjectedParam=1`, { headers: { Authorization: authHeader } });
      assert.equal(badParam.status, 400);
      const badText = await badParam.text();
      assert.ok(!badText.includes('evilInjectedParam'));

      const badMax = await fetch(`${srv.url}/api/otel?maxSpans=999`, { headers: { Authorization: authHeader } });
      assert.equal(badMax.status, 400);

      // Static 500 error (no stack leak)
      const orig = hub.getLedgerCompareRows;
      hub.getLedgerCompareRows = () => {
        throw new Error('SENSITIVE_DB_PATH_LEAK /var/secret.db');
      };
      try {
        const fail = await fetch(`${srv.url}/api/otel?profile=ledger`, { headers: { Authorization: authHeader } });
        assert.equal(fail.status, 500);
        const failBody = await fail.json();
        assert.deepEqual(failBody, { error: 'internal otel error' });
      } finally {
        hub.getLedgerCompareRows = orig;
      }
    }
  );
});

/* ========================================================================= */
/* 7. Dashboard Card (#v300OtelSection) HTML/CSP & VM Sandbox                */
/* ========================================================================= */

test('v3.0.0 HTML & CSP: #v300OtelSection has zero <form>, zero style=, zero on*=, zero innerHTML, still 13 forms, nonce-free on disk', async () => {
  assert.ok(panelScript, `#${SCRIPT_ID} script exists`);
  const snippet = sectionHtml(SECTION);
  assert.doesNotMatch(snippet, /<form\b/i);
  assert.doesNotMatch(snippet, /\sstyle\s*=/i);
  assert.doesNotMatch(snippet, /\son[a-z]+\s*=/i);
  assert.doesNotMatch(panelScript.body, /innerHTML|outerHTML|insertAdjacentHTML|document\.write/i);
  assert.doesNotMatch(panelScript.attrs, /\bnonce\s*=/i);
  assert.equal((DISK_HTML.match(/<form\s[^>]*>/gi) || []).length, 13, 'still 13 <form> tags total (12 delegated + cold-start)');

  await withServer({}, async (srv) => {
    const res = await fetch(`${srv.url}/`);
    assert.equal(res.status, 200);
    const csp = res.headers.get('content-security-policy') || '';
    const nonce = (csp.match(/'nonce-([A-Za-z0-9+/]+={0,2})'/) || [])[1];
    assert.ok(nonce);
    const body = await res.text();
    assert.ok(body.includes(`<script nonce="${nonce}" id="${SCRIPT_ID}">`));
  });
});

function createV300MockDom() {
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
    SECTION,
    'v300OtelProfile',
    'v300OtelDays',
    'v300OtelMaxSpans',
    'v300OtelRefreshBtn',
    'v300OtelError',
    'v300OtelSchemaBadge',
    'v300OtelRedactionPill',
    'v300OtelNetworkPill',
    'v300OtelSpanCapPill',
    'v300OtelMeta',
    'v300KpiSpans',
    'v300KpiSpansNote',
    'v300KpiMetrics',
    'v300KpiMetricsNote',
    'v300KpiOffload',
    'v300KpiOffloadNote',
    'v300KpiSavings',
    'v300KpiSavingsNote',
    'v300KpiPayloadKb',
    'v300KpiPayloadNote',
    'v300KpiRedaction',
    'v300KpiRedactionNote',
    'v300OtelTierRows',
    'v300OtelSpanRows',
  ];
  for (const id of ids) byId.set(id, new MockElement('div', id));
  byId.get('v300OtelError').classList.add('hidden');
  const document = {
    getElementById: (id) => byId.get(id) || null,
    createElement: (tag) => new MockElement(tag),
    addEventListener: (ev, fn) => {
      if (listeners[ev]) listeners[ev].push(fn);
    },
  };
  return { document, byId, listeners };
}

const flush = () => new Promise((r) => setTimeout(r, 15));

test('v3.0.0 VM sandbox: #v300OtelPanelScript neutralizes prototype keys, clamps NaN/Infinity/null, drops stale responses, clears error on 401 & coerces controls', async () => {
  const { document, byId, listeners } = createV300MockDom();
  const queue = [];
  const urls = [];
  vm.runInNewContext(panelScript.body, {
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

  const btn = byId.get('v300OtelRefreshBtn');
  btn.dataset.action = 'v300-otel-refresh';
  listeners.click[0]({ target: btn });
  assert.equal(queue.length, 2);

  // Resolve #2 first with hostile / non-finite / prototype-key payload
  queue[1]({
    ok: true,
    status: 200,
    text: async () =>
      JSON.stringify({
        resourceSpans: [
          {
            scopeSpans: [
              {
                spans: [
                  null,
                  {
                    traceId: '0123456789abcdef0123456789abcdef',
                    spanId: '0123456789abcdef',
                    attributes: [
                      { key: 'agentrelay.tier', value: { stringValue: '__proto__' } },
                      { key: 'gen_ai.system', value: { stringValue: EVIL_STR } },
                      { key: 'gen_ai.request.model', value: { stringValue: EVIL_STR } },
                      { key: 'agentrelay.workspace', value: { stringValue: EVIL_STR } },
                      { key: 'gen_ai.usage.input_tokens', value: { intValue: 'NaN' } },
                      { key: 'gen_ai.usage.output_tokens', value: { intValue: '-5' } },
                      { key: 'agentrelay.cost_usd', value: { doubleValue: Infinity } },
                      { key: 'agentrelay.cloud_savings_usd', value: { doubleValue: -1 } },
                      { key: 'agentrelay.latency_ms', value: { doubleValue: NaN } },
                    ],
                  },
                ],
              },
            ],
          },
        ],
        resourceMetrics: [],
        meta: {
          format: OTEL_FORMAT,
          profile: '__proto__',
          days: NaN,
          spansExported: Infinity,
          totalRows: -10,
          metricsExported: 6,
          metricDataPoints: 19,
          summary: { offloadRatePct: 999, totalSavingsUsd: -5, totalSpendUsd: Infinity },
          tiers: { local: { requests: Infinity, spendUsd: NaN, p95LatencyMs: null } },
          compliance: { otlpSchemaVersion: '<script>', zeroSecretLeaks: true, zeroOutboundNetwork: true, estimatedPayloadBytes: NaN },
        },
      }),
  });
  await flush();
  assert.equal(byId.get('v300OtelSchemaBadge').textContent, 'OTLP v1.3.0 · Airgapped');
  assert.equal(byId.get('v300KpiOffload').textContent, '100.0%');
  assert.equal(byId.get('v300KpiSavings').textContent, '$0.0000');
  assert.equal(byId.get('v300KpiPayloadKb').textContent, '0.0 KB');
  assert.equal(byId.get('v300KpiRedaction').textContent, 'VERIFIED');
  assert.equal(byId.get('v300OtelSpanRows').children[0].getAttribute('data-otel-span-tier'), 'local');

  // Resolve stale #1 -> dropped
  queue[0]({
    ok: true,
    status: 200,
    text: async () => JSON.stringify({ meta: { format: OTEL_FORMAT, compliance: { zeroSecretLeaks: false } } }),
  });
  await flush();
  assert.equal(byId.get('v300KpiRedaction').textContent, 'VERIFIED', 'stale response dropped');

  // JSON null -> shows error
  listeners.click[0]({ target: btn });
  queue[2]({ ok: true, status: 200, text: async () => 'null' });
  await flush();
  assert.equal(byId.get('v300OtelError').classList.contains('hidden'), false);

  // HTTP 401 -> clears stale error & shows unlock hint
  listeners.click[0]({ target: btn });
  queue[3]({ ok: false, status: 401, text: async () => JSON.stringify({ error: 'unauthorized' }) });
  await flush();
  assert.equal(byId.get('v300OtelError').classList.contains('hidden'), true, '401 clears stale error');
  assert.match(byId.get('v300OtelMeta').textContent, /Unlock the board/);

  // Tampered controls coerced back to defaults
  const profSel = byId.get('v300OtelProfile');
  profSel.dataset.changeAction = 'v300-otel-profile';
  profSel.value = 'bad-prof';
  listeners.change[0]({ target: profSel });
  assert.equal(profSel.value, 'ledger');

  const daysSel = byId.get('v300OtelDays');
  daysSel.dataset.changeAction = 'v300-otel-days';
  daysSel.value = '999';
  listeners.change[0]({ target: daysSel });
  assert.equal(daysSel.value, '30');

  const spanSel = byId.get('v300OtelMaxSpans');
  spanSel.dataset.changeAction = 'v300-otel-max-spans';
  spanSel.value = '99999';
  listeners.change[0]({ target: spanSel });
  assert.equal(spanSel.value, '200');
  assert.equal(urls.at(-1), '/api/otel?days=30&profile=ledger&maxSpans=200');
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
  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v300-chrome-'));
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
      /* ignore transient chrome teardown lock */
    }
  }
}

test('v3.0.0 headless Chrome: OpenTelemetry (OTLP/JSON) FinOps Telemetry card — controls, KPIs, tier rollup & sample spans, zero CSP/console/404/third-party/XSS', { timeout: 90_000 }, async (t) => {
  const chromePath = findChrome();
  if (!chromePath) {
    t.diagnostic('Chrome not found (set CHROME_PATH); browser verification skipped');
    return;
  }
  t.diagnostic(`using ${chromePath}`);
  await withServer({}, async (srv) => {
    await withChromePage(chromePath, `${srv.url}/`, async ({ evaluate, until, errors, requests, responses }) => {
      const waitLoaded = async (expectedUrl, label) => {
        await until(`document.getElementById('${SECTION}').dataset.loaded === ${JSON.stringify(expectedUrl)}`, label);
        return evaluate(`({
          badge: document.getElementById('v300OtelSchemaBadge').textContent,
          spans: document.getElementById('v300KpiSpans').textContent,
          metrics: document.getElementById('v300KpiMetrics').textContent,
          offload: document.getElementById('v300KpiOffload').textContent,
          redaction: document.getElementById('v300KpiRedaction').textContent,
          tierRows: document.querySelectorAll('#v300OtelTierRows tr[data-otel-tier]').length,
          spanRows: document.querySelectorAll('#v300OtelSpanRows tr[data-otel-span-tier]').length,
          errorHidden: document.getElementById('v300OtelError').classList.contains('hidden'),
          noFormsOrStyle: document.querySelectorAll('#${SECTION} form, #${SECTION} [style]').length,
          noInjectedImg: document.querySelectorAll('#${SECTION} img').length,
        })`);
      };

      const initial = await waitLoaded('/api/otel?days=30&profile=ledger&maxSpans=200', 'initial v3.0.0 otel load');
      assert.equal(initial.badge, 'OTLP v1.3.0 · Airgapped');
      assert.equal(initial.metrics, '6');
      assert.equal(initial.redaction, 'VERIFIED');
      assert.equal(initial.tierRows, 3);
      assert.equal(initial.errorHidden, true);
      assert.equal(initial.noFormsOrStyle, 0);
      assert.equal(initial.noInjectedImg, 0);

      // Switch profile -> balanced
      await evaluate(`(() => { const s = document.getElementById('v300OtelProfile'); s.value = 'balanced'; s.dispatchEvent(new Event('change', { bubbles: true })); })()`);
      const bal = await waitLoaded('/api/otel?days=30&profile=balanced&maxSpans=200', 'balanced load');
      assert.ok(Number(bal.spans) > 0);
      assert.equal(bal.spanRows, 15, 'sample spans table capped cleanly at 15 rows');

      // Switch lookback -> 7d & maxSpans -> 25 + click Generate Preview
      await evaluate(`(() => { const s = document.getElementById('v300OtelDays'); s.value = '7'; s.dispatchEvent(new Event('change', { bubbles: true })); })()`);
      await waitLoaded('/api/otel?days=7&profile=balanced&maxSpans=200', '7d balanced load');
      await evaluate(`(() => { const s = document.getElementById('v300OtelMaxSpans'); s.value = '25'; s.dispatchEvent(new Event('change', { bubbles: true })); })()`);
      const cap = await waitLoaded('/api/otel?days=7&profile=balanced&maxSpans=25', 'maxSpans=25 load');
      assert.equal(cap.spans, '25');
      await evaluate(`document.getElementById('v300OtelRefreshBtn').click()`);
      await new Promise((r) => setTimeout(r, 250));

      assert.ok(responses.some((r) => r.url.includes('/api/otel?days=7&profile=balanced&maxSpans=25') && r.status === 200));
      assert.ok(!responses.some((r) => r.status === 404));
      assert.ok(requests.every((u) => u.startsWith(srv.url) || u.startsWith('data:')), 'zero third-party requests');
      assert.deepEqual(await evaluate('window.__cspViolations'), [], 'zero CSP violations');
      assert.equal(await evaluate('window.__xss'), 0, 'zero XSS');
      assert.deepEqual(errors, [], 'zero console/network errors');
      assert.equal(await evaluate(`[...document.scripts].every((s) => s.nonce && s.nonce.length > 0)`), true);
    });
  });
});

test('v3.0.0 headless Chrome: standalone file:// airgapped dark-mode SVG HTML report renders #otelTierChart with zero CSP violations & zero external requests', { timeout: 90_000 }, async (t) => {
  const chromePath = findChrome();
  if (!chromePath) {
    t.diagnostic('Chrome not found (set CHROME_PATH); file:// HTML verification skipped');
    return;
  }
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v300-html-'));
  try {
    const file = path.join(dir, 'otel-finops.html');
    const { html: htmlDoc } = buildOtelHtmlReport(
      null,
      { days: 14, profile: 'bulk-heavy', serviceName: 'finops-suite', maxSpans: 50, appVersion: APP_VERSION },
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
        chartRect: document.getElementById('otelTierChart').getBoundingClientRect().toJSON(),
        spanBars: document.querySelectorAll('#otelTierChart .bar-spans').length,
        tokenBars: document.querySelectorAll('#otelTierChart .bar-tokens').length,
        bg: getComputedStyle(document.body).backgroundColor,
        handlersOrStyle: [...document.querySelectorAll('*')].filter((el) => [...el.attributes].some((a) => /^on/i.test(a.name) || a.name === 'style')).length,
        injected: document.querySelectorAll('img, script, iframe, link, object, embed').length,
      })`);
      assert.match(state.title, /^AgentRelay OpenTelemetry OTLP\/JSON FinOps Report · v1\.3\.0/);
      assert.equal(state.scripts, 0);
      assert.equal(state.forms, 0);
      assert.ok(state.chartRect.width > 200 && state.chartRect.height > 80, '#otelTierChart rendered');
      assert.equal(state.spanBars, 3);
      assert.equal(state.tokenBars, 3);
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
/* 9. Release Verification & Additional Edge Cases (750+ suite total)        */
/* ========================================================================= */

test('v3.0.0 release: version >= 3.0.0 everywhere, zero runtime & dev dependencies, README + CHANGELOG updated', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  const [maj, min] = String(pkg.version).split('.').map(Number);
  assert.ok(maj > 3 || (maj === 3 && min >= 0), `expected version >= 3.0.0, got ${pkg.version}`);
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
  assert.match(readme, /## What's new in v3\.0\.0/);
  assert.match(readme, /#v300OtelSection/);
  assert.match(readme, /agentrelay otel/);

  const changelog = fs.readFileSync(path.join(ROOT, 'CHANGELOG.md'), 'utf8');
  assert.match(changelog, /## \[3\.0\.0\]/);
  assert.ok(changelog.indexOf('[3.0.0]') < changelog.indexOf('[2.8.0]'));
});

test('v3.0.0 edge #1: empty ledger renders clean #otelTierChart fallback & zero NaN/Infinity across all renderers', () => {
  const rep = computeOtelExport({ rows: [], days: 30, nowMs: NOW, appVersion: APP_VERSION });
  assert.equal(rep.meta.spansExported, 0);
  assert.equal(rep.meta.metricsExported, 6);
  assert.equal(rep.meta.compliance.zeroSecretLeaks, true);
  assert.equal(rep.meta.compliance.zeroOutboundNetwork, true);
  const html = formatOtelHtml(rep);
  assert.ok(html.includes('id="otelTierChart"'));
  assert.ok(html.includes('No OTLP spans or token volume in this window'));
  assert.ok(html.includes(`AgentRelay v${APP_VERSION}`));
  assert.ok(!html.includes('NaN') && !html.includes('Infinity'));
  assert.match(formatOtelText(rep), /Sample Spans: none exported/);
  assert.match(formatOtelMarkdown(rep), /_No OTLP spans exported in this window\._/);
});

test('v3.0.0 edge #2: error status rows map to OTLP status.code === 2 (ERROR) while ok rows map to 1 (OK)', () => {
  const rep = computeOtelExport({
    rows: [
      { workspace: 'api', tier: 'cloud', status: 'ok', inputTokens: 100, outputTokens: 50, actualCostUsd: 0.01, latencyMs: 500, createdAt: NOW - 2000 },
      { workspace: 'api', tier: 'cloud', status: 'error', inputTokens: 100, outputTokens: 0, actualCostUsd: 0.005, latencyMs: 1200, createdAt: NOW - 1000 },
    ],
    nowMs: NOW,
  });
  const spans = rep.resourceSpans[0].scopeSpans[0].spans;
  assert.equal(spans.length, 2);
  assert.equal(spans[0].status.code, 1);
  assert.equal(spans[1].status.code, 2);
});

test('v3.0.0 edge #3: duplicate identical rows get distinct deterministic traceIds and spanIds', () => {
  const dup = { workspace: 'hq', tier: 'local', provider: 'lm-studio', model: 'qwen3.5-9b', inputTokens: 500, outputTokens: 100, actualCostUsd: 0, estimatedCloudCostUsd: 0.02, latencyMs: 300, createdAt: NOW - 1000 };
  const rep = computeOtelExport({ rows: [dup, dup, dup], nowMs: NOW });
  const spans = rep.resourceSpans[0].scopeSpans[0].spans;
  assert.equal(new Set(spans.map((s) => s.traceId)).size, 3);
  assert.equal(new Set(spans.map((s) => s.spanId)).size, 3);
});

test('v3.0.0 edge #4: p95 latency metric per tier is exact and handles zero-sample tiers cleanly', () => {
  const rows = [];
  for (let i = 1; i <= 20; i++) {
    rows.push({ workspace: 'hq', tier: 'local', inputTokens: 100, outputTokens: 50, actualCostUsd: 0, latencyMs: i * 100, createdAt: NOW - i * 1000 });
  }
  const rep = computeOtelExport({ rows, nowMs: NOW });
  assert.equal(rep.meta.tiers.local.p95LatencyMs, 1900);
  assert.equal(rep.meta.tiers.overflow.p95LatencyMs, null);
  const latMetric = rep.resourceMetrics[0].scopeMetrics[0].metrics.find((m) => m.name === 'agentrelay.latency.p95_ms');
  const localDp = latMetric.gauge.dataPoints.find((dp) => dp.attributes[0].value.stringValue === 'local');
  const overflowDp = latMetric.gauge.dataPoints.find((dp) => dp.attributes[0].value.stringValue === 'overflow');
  assert.equal(localDp.asDouble, 1900);
  assert.equal(overflowDp.asDouble, 0);
});

test('v3.0.0 edge #5: derived cloud baseline kicks in when estimatedCloudCostUsd is omitted/0', () => {
  const rep = computeOtelExport({
    rows: [{ workspace: 'hq', tier: 'local', inputTokens: 1_000_000, outputTokens: 0, actualCostUsd: 0, estimatedCloudCostUsd: 0, latencyMs: 300, createdAt: NOW - 1000 }],
    nowMs: NOW,
  });
  assert.equal(rep.meta.summary.cloudBaselineUsd, 3);
  assert.equal(rep.meta.summary.totalSavingsUsd, 3);
});

test('v3.0.0 edge #6: offload ratio metric reports exact [0, 1] fleet ratio and per-tier shares', () => {
  const rep = computeOtelExport({
    rows: [
      { workspace: 'a', tier: 'local', createdAt: NOW - 4000 },
      { workspace: 'a', tier: 'local', createdAt: NOW - 3000 },
      { workspace: 'a', tier: 'overflow', createdAt: NOW - 2000 },
      { workspace: 'a', tier: 'cloud', createdAt: NOW - 1000 },
    ],
    nowMs: NOW,
  });
  assert.equal(rep.meta.summary.offloadRatePct, 75);
  assert.equal(rep.meta.summary.offloadRatio, 0.75);
  const m = rep.resourceMetrics[0].scopeMetrics[0].metrics.find((x) => x.name === 'agentrelay.offload.ratio');
  const allDp = m.gauge.dataPoints.find((dp) => dp.attributes[0].value.stringValue === 'all');
  const localDp = m.gauge.dataPoints.find((dp) => dp.attributes[0].value.stringValue === 'local');
  const cloudDp = m.gauge.dataPoints.find((dp) => dp.attributes[0].value.stringValue === 'cloud');
  assert.equal(allDp.asDouble, 0.75);
  assert.equal(localDp.asDouble, 0.5);
  assert.equal(cloudDp.asDouble, 0.25);
});

test('v3.0.0 edge #7: generateSyntheticOtelRows returns [] for ledger/unknown profiles & clamps days', () => {
  assert.deepEqual(generateSyntheticOtelRows('ledger', { nowMs: NOW }), []);
  assert.deepEqual(generateSyntheticOtelRows('unknown', { nowMs: NOW }), []);
  assert.ok(generateSyntheticOtelRows('balanced', { days: 1, nowMs: NOW }).length > 0);
  assert.ok(generateSyntheticOtelRows('deep-review', { days: 999, nowMs: NOW }).length > 0);
});

test('v3.0.0 edge #8: CLI --html combined with --json writes HTML AND prints pure OTLP/JSON to stdout', () => {
  withTempDir((dir) => {
    const htmlOut = path.join(dir, 'combo.html');
    const res = runOtelCli(['--profile', 'balanced', '--max-spans', '6', '--json', '--html', htmlOut]);
    assert.equal(res.status, 0);
    const parsed = JSON.parse(res.stdout);
    assert.equal(parsed.meta.spansExported, 6);
    assert.ok(fs.readFileSync(htmlOut, 'utf8').includes('id="otelTierChart"'));
  });
});

test('v3.0.0 edge #9: REST GET /api/otel supports workspace filter & empty ledger cleanly', async () => {
  await withServer(
    {
      seed: (hub) => {
        hub.logSavings({ workspace: 'alpha', tier: 'local', inputTokensEst: 400, outputTokensEst: 100, actualCostUsd: 0, estimatedCloudCostUsd: 0.01, latencyMs: 200 });
        hub.logSavings({ workspace: 'beta', tier: 'cloud', inputTokensEst: 900, outputTokensEst: 200, actualCostUsd: 0.04, estimatedCloudCostUsd: 0.04, latencyMs: 1400 });
      },
    },
    async (srv) => {
      const res = await fetch(`${srv.url}/api/otel?profile=ledger&workspace=ALPHA`);
      assert.equal(res.status, 200);
      const data = await res.json();
      assert.equal(data.meta.totalRows, 1);
      assert.equal(data.meta.summary.localRequests, 1);
      assert.equal(data.meta.summary.cloudRequests, 0);
    }
  );
});

test('v3.0.0 edge #10: VM sandbox #v300OtelPanelScript renders empty-spans friendly message cleanly', async () => {
  const { document, byId } = createV300MockDom();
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
    text: async () => formatOtelJson(computeOtelExport({ rows: [], days: 30, nowMs: NOW })),
  });
  await flush();
  assert.equal(byId.get('v300OtelError').classList.contains('hidden'), true);
  assert.equal(byId.get('v300KpiSpans').textContent, '0');
  assert.match(byId.get('v300OtelSpanRows').children[0].children[0].textContent, /No OTLP spans exported/);
});

test('v3.0.0 edge #11: tier aliases (tier1/t1/tier2/t2/tier3/t3/primary) normalize cleanly while unknown tiers are skipped', () => {
  const rep = computeOtelExport({
    rows: [
      { workspace: 'w', tier: 't1', createdAt: NOW - 5000 },
      { workspace: 'w', tier: 'tier2', createdAt: NOW - 4000 },
      { workspace: 'w', tier: 'primary', createdAt: NOW - 3000 },
      { workspace: 'w', tier: 'bogus_tier', createdAt: NOW - 2000 },
    ],
    nowMs: NOW,
  });
  assert.equal(rep.meta.totalRows, 3);
  assert.equal(rep.meta.summary.localRequests, 1);
  assert.equal(rep.meta.summary.overflowRequests, 1);
  assert.equal(rep.meta.summary.cloudRequests, 1);
});

test('v3.0.0 edge #12: out-of-window and future timestamps are excluded cleanly', () => {
  const rep = computeOtelExport({
    rows: [
      { workspace: 'w', tier: 'local', createdAt: NOW - 10 * DAY },
      { workspace: 'w', tier: 'local', createdAt: NOW - 2 * DAY },
      { workspace: 'w', tier: 'local', createdAt: NOW + 60_000 },
    ],
    days: 7,
    nowMs: NOW,
  });
  assert.equal(rep.meta.totalRows, 1);
});

test('v3.0.0 edge #13: resource attributes include service.name, service.version, telemetry.sdk.name & otlp_schema_version', () => {
  const rep = computeOtelExport({ profile: 'balanced', serviceName: 'custom-relay', appVersion: '3.0.0', nowMs: NOW });
  const rAttrs = Object.fromEntries(rep.resourceSpans[0].resource.attributes.map((a) => [a.key, a.value.stringValue]));
  assert.equal(rAttrs['service.name'], 'custom-relay');
  assert.equal(rAttrs['service.version'], '3.0.0');
  assert.equal(rAttrs['telemetry.sdk.name'], 'agentrelay-otel-zero-dep');
  assert.equal(rAttrs['agentrelay.otlp_schema_version'], '1.3.0');
});

test('v3.0.0 edge #14: CLI rejects invalid --days, --profile, --max-spans with exit 1', () => {
  assert.equal(runOtelCli(['--days', '0']).status, 1);
  assert.equal(runOtelCli(['--days', '91']).status, 1);
  assert.equal(runOtelCli(['--profile', 'nope']).status, 1);
  assert.equal(runOtelCli(['--max-spans', '501']).status, 1);
  assert.equal(runOtelCli(['--max-spans', '0']).status, 1);
});

test('v3.0.0 edge #15: payload estimatedPayloadBytes matches actual JSON byte length closely', () => {
  const rep = computeOtelExport({ profile: 'balanced', days: 7, maxSpans: 20, nowMs: NOW });
  const actualCompactBytes = Buffer.byteLength(JSON.stringify(rep), 'utf8');
  assert.equal(rep.meta.compliance.estimatedPayloadBytes, actualCompactBytes);
});

/* ========================================================================= */
/* 10. Security Audit Regression Tests (v3.0.0 — All 6 Findings Fixed)       */
/* ========================================================================= */

test('v3.0.0 audit fix #1 [HIGH]: colon-SGR, private CSI & 8-bit C1 CSI secret splitting scrubbed across all renderers', () => {
  const colonSgr = 'sk-or-v1-a1b2c3d4e5f6\u001b[38:5:196mg7h8i9j0k1l2m3n4o5p6q7r8s9t0\u001b[0m';
  const privateCsi = 'sk-or-v1-a1b2c3d4e5f6\u001b[=0mg7h8i9j0k1l2m3n4o5p6q7r8s9t0';
  const c1Csi = 'sk-or-v1-a1b2c3d4e5f6\u009b31mg7h8i9j0k1l2m3n4o5p6q7r8s9t0\u009b0m';

  for (const sample of [colonSgr, privateCsi, c1Csi]) {
    const cleaned = cleanSecretSafe(sample);
    assert.ok(!cleaned.includes('a1b2c3d4e5f6'), 'cleanSecretSafe scrubs prefix');
    assert.ok(!cleaned.includes('g7h8i9j0k1l2'), 'cleanSecretSafe scrubs suffix');
    assert.ok(!cleaned.includes('\u001b') && !cleaned.includes('\u009b'), 'no escape residue');
    assert.ok(!cleaned.includes('[38:5:196m') && !cleaned.includes('[=0m') && !cleaned.includes('31m'));

    const attr = sanitizeOtelAttr(sample);
    assert.ok(!attr.includes('a1b2c3d4e5f6') && !attr.includes('g7h8i9j0k1l2'));
    const svc = sanitizeOtelServiceName(sample);
    assert.ok(!svc.includes('a1b2c3d4e5f6') && !svc.includes('g7h8i9j0k1l2'));
  }

  const rep = computeOtelExport({
    rows: [
      { workspace: colonSgr, tier: 'local', provider: privateCsi, model: c1Csi, inputTokens: 100, outputTokens: 50, actualCostUsd: 0, latencyMs: 120, createdAt: NOW - 1000 },
    ],
    nowMs: NOW,
    appVersion: APP_VERSION,
  });
  assert.equal(rep.meta.compliance.zeroSecretLeaks, true);
  for (const out of [formatOtelText(rep), formatOtelJson(rep), formatOtelNdjson(rep), formatOtelMarkdown(rep), formatOtelHtml(rep)]) {
    assert.ok(!out.includes('a1b2c3d4e5f6') && !out.includes('g7h8i9j0k1l2'));
    assert.ok(!out.includes('\u001b') && !out.includes('\u009b'));
  }
});

test('v3.0.0 audit fix #2 [MEDIUM]: MAX_SAFE_DATE_MS guards numeric row timestamps & buildOtelExport nowMs', () => {
  const rep = computeOtelExport({
    rows: [
      { workspace: 'bad-max-safe', tier: 'local', createdAt: Number.MAX_SAFE_INTEGER },
      { workspace: 'bad-huge', tier: 'local', createdAt: 1e20 },
      { workspace: 'bad-neg-huge', tier: 'local', createdAt: -1e20 },
      { workspace: 'bad-bool', tier: 'local', createdAt: true },
      { workspace: 'bad-obj', tier: 'local', createdAt: { toString: () => '2026-12-29T17:00:00Z' } },
      { workspace: 'good-date-obj', tier: 'local', createdAt: new Date(NOW - 5000) },
      { workspace: 'good-num', tier: 'overflow', createdAt: NOW - 2000 },
    ],
    days: 7,
    nowMs: NOW,
  });
  assert.equal(rep.meta.totalRows, 2);

  // buildOtelExport with out-of-range nowMs on raw DatabaseSync & file path must never throw RangeError
  const mem = new DatabaseSync(':memory:');
  try {
    mem.exec('CREATE TABLE savings_ledger (id INTEGER PRIMARY KEY, workspace TEXT, tier TEXT, created_at TEXT);');
    for (const badNow of [1e20, -8.64e15, Infinity, -Infinity, NaN, null]) {
      const out = buildOtelExport(mem, { days: 7 }, { now: () => badNow });
      assert.match(out.meta.generatedAt, /^\d{4}-\d{2}-\d{2}T/);
    }
  } finally {
    mem.close();
  }

  withTempDir((dir) => {
    const dbFile = path.join(dir, 'now-guard.db');
    const db = new DatabaseSync(dbFile);
    db.exec('CREATE TABLE savings_ledger (id INTEGER PRIMARY KEY, workspace TEXT, tier TEXT, created_at TEXT);');
    db.close();
    const out = buildOtelExport(dbFile, { days: 30 }, { now: () => 1e20 });
    assert.match(out.meta.generatedAt, /^\d{4}-\d{2}-\d{2}T/);
  });
});

test('v3.0.0 audit fix #3 [MEDIUM]: msToUnixNanoStr clamps far-future timestamps to OTLP signed int64 max', () => {
  const MAX_OTLP_NANO = 9_223_372_036_854_000_000n;
  const INT64_MAX = 9_223_372_036_854_775_807n;
  const farFutureMs = 1e15; // valid JS Date (year 33658) exceeding OTLP int64 ns max
  const rep = computeOtelExport({
    rows: [
      { workspace: 'future', tier: 'local', inputTokens: 100, outputTokens: 50, latencyMs: 500, createdAt: farFutureMs - 1000 },
    ],
    days: 7,
    nowMs: farFutureMs,
  });
  assert.equal(rep.meta.spansExported, 1);
  const sp = rep.resourceSpans[0].scopeSpans[0].spans[0];
  assert.equal(BigInt(sp.startTimeUnixNano), MAX_OTLP_NANO);
  assert.equal(BigInt(sp.endTimeUnixNano), MAX_OTLP_NANO);
  assert.ok(BigInt(sp.endTimeUnixNano) <= INT64_MAX);

  const reqMetric = rep.resourceMetrics[0].scopeMetrics[0].metrics[0];
  for (const dp of reqMetric.sum.dataPoints) {
    assert.ok(BigInt(dp.startTimeUnixNano) <= MAX_OTLP_NANO);
    assert.ok(BigInt(dp.timeUnixNano) <= MAX_OTLP_NANO);
  }
});

test('v3.0.0 audit fix #4 [LOW]: delimiter-split secrets re-scrubbed in sanitizeOtelServiceName & otelSafeCode', () => {
  const angleSplit = 'sk-or-v1-<a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0';
  const quoteSplit = 'sk-or-v1-"a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0';
  const pipeSplit = 'sk-or-v1-|a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0';
  const tickSplit = 'sk-or-v1-`a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0';

  for (const sample of [angleSplit, quoteSplit]) {
    const svc = sanitizeOtelServiceName(sample);
    assert.ok(!svc.includes('a1b2c3d4e5f6'), `sanitizeOtelServiceName scrubbed ${sample}`);
    assert.ok(!svc.includes('sk-or-v1-'));
  }

  // Direct formatOtelMarkdown exercises otelSafeCode on serviceName and span model/traceId
  const crafted = {
    resourceSpans: [
      {
        resource: { attributes: [] },
        scopeSpans: [
          {
            scope: { name: 'agentrelay.finops' },
            spans: [
              {
                traceId: '0123456789ab',
                spanId: '01234567',
                attributes: [
                  { key: 'agentrelay.tier', value: { stringValue: 'local' } },
                  { key: 'agentrelay.workspace', value: { stringValue: 'ws' } },
                  { key: 'gen_ai.request.model', value: { stringValue: pipeSplit } },
                ],
              },
            ],
          },
        ],
      },
    ],
    resourceMetrics: [],
    meta: {
      serviceName: tickSplit,
      profile: 'ledger',
      days: 7,
      spansExported: 1,
      metricsExported: 6,
      compliance: { zeroSecretLeaks: true, zeroOutboundNetwork: true },
    },
  };
  const md = formatOtelMarkdown(crafted);
  assert.ok(!md.includes('a1b2c3d4e5f6'), 'otelSafeCode re-scrubs pipe/backtick-split secrets');
  assert.ok(!md.includes('sk-or-v1-'));
});

test('v3.0.0 audit fix #5 [LOW]: formatOtelNdjson escapes literal U+2028 and U+2029 line separators', () => {
  const rawReport = {
    resourceSpans: [
      {
        resource: { attributes: [{ key: 'service.name', value: { stringValue: 'svc\u2028line\u2029para' } }] },
        scopeSpans: [
          {
            scope: { name: 'agentrelay.finops' },
            spans: [
              {
                traceId: '0123456789abcdef0123456789abcdef',
                spanId: '0123456789abcdef',
                name: 'gen_ai.chat mod\u2028x\u2029y',
                attributes: [],
              },
            ],
          },
        ],
      },
    ],
  };
  const ndjson = formatOtelNdjson(rawReport);
  assert.ok(!ndjson.includes('\u2028'), 'no raw U+2028 in NDJSON');
  assert.ok(!ndjson.includes('\u2029'), 'no raw U+2029 in NDJSON');
  assert.ok(ndjson.includes('\\u2028') && ndjson.includes('\\u2029'), 'escaped U+2028/U+2029 present');
  const lines = ndjson.trimEnd().split('\n');
  assert.equal(lines.length, 1);
  const parsed = JSON.parse(lines[0]);
  assert.equal(parsed.span.name, 'gen_ai.chat mod\u2028x\u2029y');
});

test('v3.0.0 audit fix #6 [INFO]: defense-in-depth (hasOwn tiers, otelKbStr cap, UI m.days fallback, malformed % cookie -> 401)', async () => {
  // 1) Prototype-inherited tiers & huge estimatedPayloadBytes capped at 1e12
  const inheritedTiers = Object.create({
    local: { requests: 9999, spendUsd: 123.45, savingsUsd: 67.89, tokensTotal: 55555, p95LatencyMs: 250 },
  });
  const protoReport = {
    resourceSpans: [],
    resourceMetrics: [],
    meta: {
      serviceName: 'test-svc',
      profile: 'ledger',
      days: 7,
      spansExported: 0,
      metricsExported: 6,
      metricDataPoints: 19,
      summary: { totalRequests: 0 },
      tiers: inheritedTiers,
      compliance: { zeroSecretLeaks: true, zeroOutboundNetwork: true, estimatedPayloadBytes: 1e25 },
    },
  };
  const maxKbLabel = `${(1e12 / 1024).toFixed(1)} KB`;
  for (const out of [formatOtelText(protoReport), formatOtelMarkdown(protoReport), formatOtelHtml(protoReport)]) {
    assert.ok(!out.includes('9999'), 'prototype-inherited tier data ignored');
    assert.ok(!out.includes('55555'), 'prototype-inherited tokens ignored');
    assert.ok(out.includes(maxKbLabel), 'otelKbStr capped at 1e12 bytes');
  }

  // 2) #v300OtelPanelScript validates parseNum(m.days) so Infinity/non-numeric/<=0 renders 30d window
  const { document, byId, listeners } = createV300MockDom();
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
  const btn = byId.get('v300OtelRefreshBtn');
  btn.dataset.action = 'v300-otel-refresh';
  for (const badDays of ['Infinity', 'not-a-num', -5, 0, '']) {
    queue[queue.length - 1]({
      ok: true,
      status: 200,
      text: async () =>
        JSON.stringify({
          resourceSpans: [],
          resourceMetrics: [],
          meta: { format: OTEL_FORMAT, profile: 'ledger', days: badDays, spansExported: 0, metricsExported: 6 },
        }),
    });
    await flush();
    assert.match(byId.get('v300OtelMeta').textContent, /30d window/, `m.days=${JSON.stringify(badDays)} renders 30d window`);
    listeners.click[0]({ target: btn });
  }

  // 3) Malformed % cookie on GET /api/otel returns clean 401 (never 400 URI malformed)
  await withServer({ password: 'cookie-guard-pass' }, async (srv) => {
    const badCookie1 = await rawGet(srv.port, '/api/otel', { Cookie: 'agentrelay_session=%E0%A4%A' });
    assert.equal(badCookie1.status, 401);
    const badCookie2 = await rawGet(srv.port, '/api/otel', { Cookie: 'junk=%ZZ; other=%E0%A4%A' });
    assert.equal(badCookie2.status, 401);
  });
});
