import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { fileURLToPath, pathToFileURL } from 'node:url';
import vm from 'node:vm';
import {
  CACHE_AUDIT_CSV_COLUMNS,
  CACHE_AUDIT_FORMAT,
  CACHE_AUDIT_GRADES,
  CACHE_AUDIT_HTML_CSP,
  CACHE_AUDIT_HTML_CSS,
  CACHE_AUDIT_HTML_STYLE_HASH,
  CACHE_AUDIT_PROFILES,
  CACHE_AUDIT_QUERY_PARAMS,
  CACHE_AUDIT_SCHEMA_VERSION,
  buildCacheAuditHtmlReport,
  buildCacheAuditReport,
  computeCacheAudit,
  escCacheAuditHtml,
  formatCacheAuditCsv,
  formatCacheAuditHtml,
  formatCacheAuditJson,
  formatCacheAuditMarkdown,
  formatCacheAuditText,
  generateSyntheticCacheAuditRows,
  normalizeCacheAuditOptions,
  parseCacheAuditQuery,
  sanitizeCacheAuditCsvCell,
  sanitizeCacheAuditLabel,
} from '../src/cache-audit.mjs';
import { cleanSecretSafe } from '../src/anomalies.mjs';
import { csvCell, isFormulaLike } from '../src/csv.mjs';
import { APP_VERSION, createHub, redactSecretValues, sanitizeUrl } from '../src/hub.mjs';
import { handleMcpRequest } from '../src/mcp.mjs';
import { sanitizeShockCsvCell, sanitizeShockLabel } from '../src/pricing-shock.mjs';
import { startServer } from '../src/server.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const CLI_PATH = path.join(ROOT, 'bin', 'agentrelay.mjs');
const HTML_PATH = path.join(ROOT, 'src', 'ui', 'index.html');
const DISK_HTML = fs.readFileSync(HTML_PATH, 'utf8');

const NOW = Date.UTC(2026, 11, 29, 18, 0, 0);
const DAY = 86_400_000;
const HOUR = 3_600_000;
const SECTION = 'v340CacheAuditSection';
const EVIL_STR = '<img src=x onerror=window.__xss++>sk-ant-api03-TESTSECRET1234567890';

function runCli(args, { env = {} } = {}) {
  return spawnSync(process.execPath, [CLI_PATH, ...args], {
    encoding: 'utf8',
    timeout: 25_000,
    env: { ...process.env, ...env },
  });
}

async function withServer(opts, fn) {
  const hub = createHub({ dbPath: ':memory:' });
  if (opts && opts.seed) {
    hub.logSavings({
      workspace: 'alpha',
      tier: 'cloud',
      provider: 'anthropic',
      model: 'claude-sonnet-4',
      inputTokensEst: 16000,
      outputTokensEst: 600,
      actualCostUsd: 0.08,
      estimatedCloudCostUsd: 0.08,
    });
    hub.logSavings({
      workspace: 'beta',
      tier: 'local',
      provider: 'lm-studio',
      model: 'qwen3.5-9b',
      inputTokensEst: 2000,
      outputTokensEst: 250,
      actualCostUsd: 0,
      estimatedCloudCostUsd: 0.01,
    });
  }
  const srv = await startServer({
    hub,
    host: '127.0.0.1',
    port: 0,
    password: (opts && opts.password) || '',
  });
  try {
    return await fn(srv, hub);
  } finally {
    await srv.close();
    hub.close();
  }
}

function rawHttpGet({ host = '127.0.0.1', port, path: reqPath, headers = {} }) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host, port, path: reqPath, method: 'GET', headers }, (res) => {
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
/* 1. Core Math, BigInt Penny Reconciliation & Extreme-Scale Clamping        */
/* ========================================================================= */

test('v3.4.0 math: exact BigInt realized cache savings, waste split & penny reconciliation', () => {
  // Single Anthropic row: 10,000 input, 8,000 cacheRead (80% hit rate), 1,000 output, $0.0234 actual
  // With default $3/M in, $15/M out, 90% Anthropic discount:
  // realized cache savings = $0.0216 -> 2 cents; hit rate 80% >= 65% target -> 0 waste!
  const cachedReport = computeCacheAudit({
    rows: [
      {
        workspace: 'core-api',
        tier: 'cloud',
        provider: 'anthropic',
        model: 'claude-sonnet-4',
        taskType: 'code',
        inputTokens: 10_000,
        outputTokens: 1_000,
        cacheReadTokens: 8_000,
        cacheWriteTokens: 500,
        actualCostUsd: 0.0234,
        createdAt: NOW - HOUR,
      },
    ],
    days: 30,
    targetHitRate: 65,
    nowMs: NOW,
  });

  assert.equal(cachedReport.format, CACHE_AUDIT_FORMAT);
  assert.equal(cachedReport.schemaVersion, CACHE_AUDIT_SCHEMA_VERSION);
  assert.equal(cachedReport.summary.reconciliationOk, true);
  assert.equal(cachedReport.summary.effectiveCacheHitRatePct, 80);
  assert.equal(cachedReport.summary.avgInputToOutputRatio, 10);
  assert.equal(cachedReport.summary.bloatRequestCount, 0);
  assert.equal(cachedReport.summary.recoverableWasteCents, 0);
  assert.equal(cachedReport.summary.actualSpendCents, 2);
  assert.equal(cachedReport.summary.optimizedSpendCents, 2);
  assert.equal(cachedReport.summary.estimatedCacheSavingsCents, 2);
  assert.equal(cachedReport.summary.grade, 'OPTIMAL');
  assert.equal(cachedReport.summary.efficiencyScore, 100);
  assert.equal(cachedReport.summary.telemetryMode, 'explicit');

  // Uncached bloated routine Cloud row -> high recoverable waste (both cache opportunity + bloat offload)
  const bleedReport = computeCacheAudit({
    rows: [
      {
        workspace: 'agent-swarm',
        tier: 'cloud',
        provider: 'anthropic',
        model: 'claude-opus-4',
        taskType: 'routine',
        inputTokens: 30_000,
        outputTokens: 400,
        cacheReadTokens: 0,
        cacheWriteTokens: 0,
        actualCostUsd: 1.0,
        createdAt: NOW - HOUR,
      },
    ],
    days: 30,
    targetHitRate: 65,
    nowMs: NOW,
  });

  const s = bleedReport.summary;
  assert.equal(s.reconciliationOk, true);
  assert.equal(s.actualSpendCents, 100);
  assert.equal(s.optimizedSpendCents + s.recoverableWasteCents, s.actualSpendCents);
  assert.equal(s.cacheOpportunityCents + s.bloatRoutingWasteCents, s.recoverableWasteCents);
  assert.equal(s.projectedMonthlyOptimizedCents + s.projectedMonthlyWasteCents, s.projectedMonthlyActualCents);
  assert.equal(s.bloatRequestCount, 1);
  assert.equal(s.effectiveCacheHitRatePct, 0);
  assert.equal(s.avgInputToOutputRatio, 75);
  assert.ok(s.cacheOpportunityCents > 0);
  assert.ok(s.bloatRoutingWasteCents > 0);
  assert.equal(s.grade, 'WASTEFUL');
  assert.ok(s.efficiencyScore < 40);
});

test('v3.4.0 math: extreme-scale BigInt clamping keeps safe integers & penny reconciliation exact', () => {
  // 10,000 rows * $1e9 = $10T = 1e15 cents; 30d projected across 1d window exceeds Number.MAX_SAFE_INTEGER -> safely clamped
  const extremeRows = Array.from({ length: 10_000 }, (_, i) => ({
    workspace: 'mega',
    tier: 'cloud',
    provider: 'anthropic',
    model: 'claude-opus-4',
    taskType: 'routine',
    inputTokens: 20_000,
    outputTokens: 500,
    cacheReadTokens: 0,
    actualCostUsd: 1e9,
    createdAt: NOW - (i % 1440) * 60_000,
  }));
  const rep = computeCacheAudit({
    rows: extremeRows,
    days: 1,
    targetHitRate: 70,
    nowMs: NOW,
  });
  const s = rep.summary;
  assert.equal(s.reconciliationOk, true);
  for (const field of [
    'actualSpendCents',
    'recoverableWasteCents',
    'optimizedSpendCents',
    'cacheOpportunityCents',
    'bloatRoutingWasteCents',
    'estimatedCacheSavingsCents',
    'projectedMonthlyActualCents',
    'projectedMonthlyWasteCents',
    'projectedMonthlyOptimizedCents',
  ]) {
    assert.ok(Number.isSafeInteger(s[field]), `${field} is safe integer`);
  }
  assert.equal(s.optimizedSpendCents + s.recoverableWasteCents, s.actualSpendCents);
  assert.equal(s.cacheOpportunityCents + s.bloatRoutingWasteCents, s.recoverableWasteCents);
  assert.equal(s.projectedMonthlyOptimizedCents + s.projectedMonthlyWasteCents, s.projectedMonthlyActualCents);
});

/* ========================================================================= */
/* 2. Synthetic Profiles, Empty/Local Ledger, Filters & Cardinality Caps     */
/* ========================================================================= */

test('v3.4.0 profiles: optimized (OPTIMAL), multi-provider (DRIFTING), cache-bleed (WASTEFUL), empty & local-only', () => {
  const opt = computeCacheAudit({ profile: 'optimized', days: 30, nowMs: NOW });
  assert.equal(opt.summary.grade, 'OPTIMAL');
  assert.ok(opt.summary.efficiencyScore >= 85);
  assert.equal(opt.summary.bloatRequestCount, 0);
  assert.equal(opt.summary.reconciliationOk, true);
  assert.ok(opt.summary.estimatedCacheSavingsCents > 0);

  const mp = computeCacheAudit({ profile: 'multi-provider', days: 30, nowMs: NOW });
  assert.equal(mp.summary.grade, 'DRIFTING');
  assert.ok(mp.summary.efficiencyScore >= 40 && mp.summary.efficiencyScore < 65);
  assert.ok(mp.summary.recoverableWasteCents > 0);
  assert.ok(mp.summary.bloatRequestCount > 0);
  assert.equal(mp.summary.reconciliationOk, true);
  assert.ok(mp.recommendations.length >= 2);

  const bleed = computeCacheAudit({ profile: 'cache-bleed', days: 30, nowMs: NOW });
  assert.equal(bleed.summary.grade, 'WASTEFUL');
  assert.ok(bleed.summary.efficiencyScore < 40);
  assert.ok(bleed.summary.recoverableWasteCents > mp.summary.recoverableWasteCents);
  assert.equal(bleed.summary.reconciliationOk, true);

  // Empty ledger -> OPTIMAL, 0 waste
  const empty = computeCacheAudit({ rows: [], days: 30, nowMs: NOW });
  assert.equal(empty.summary.grade, 'OPTIMAL');
  assert.equal(empty.summary.totalRequests, 0);
  assert.equal(empty.summary.telemetryMode, 'empty');
  assert.equal(empty.summary.reconciliationOk, true);

  // Local-only ledger -> OPTIMAL, 0 waste
  const localOnly = computeCacheAudit({
    rows: [
      {
        workspace: 'solo',
        tier: 'local',
        provider: 'lm-studio',
        model: 'qwen3.5-9b',
        inputTokens: 12000,
        outputTokens: 200,
        actualCostUsd: 0,
        createdAt: NOW - HOUR,
      },
    ],
    days: 30,
    nowMs: NOW,
  });
  assert.equal(localOnly.summary.grade, 'OPTIMAL');
  assert.equal(localOnly.summary.recoverableWasteCents, 0);
  assert.equal(localOnly.summary.bloatRequestCount, 0);

  // Workspace filter
  const wsFiltered = computeCacheAudit({ profile: 'multi-provider', workspace: 'docs-etl', days: 30, nowMs: NOW });
  assert.equal(wsFiltered.workspace, 'docs-etl');
  assert.equal(wsFiltered.breakdowns.workspaces.length, 1);
  assert.equal(wsFiltered.breakdowns.workspaces[0].workspace, 'docs-etl');

  assert.equal(generateSyntheticCacheAuditRows('unknown').length, 0);
});

test('v3.4.0 validation: days/window/since/until, calendar rollovers, targetHitRate & strict query allowlist', () => {
  // Valid options
  const ok = normalizeCacheAuditOptions({ window: '14d', profile: 'cache-bleed', targetHitRate: 80 });
  assert.equal(ok.days, 14);
  assert.equal(ok.profile, 'cache-bleed');
  assert.equal(ok.targetHitRatePct, 80);

  // Valid ISO-8601 datetime with timezone offset
  const tzOk = normalizeCacheAuditOptions({ since: '2026-12-29T23:30:00-05:00' });
  assert.equal(tzOk.since, '2026-12-30T04:30:00.000Z');

  // Invalid inputs -> statusCode 400 with zero reflection
  const sentinel = 'UNTRUSTED_SECRET_SENTINEL_999';
  const badCalls = [
    () => normalizeCacheAuditOptions({ days: 0 }),
    () => normalizeCacheAuditOptions({ days: 91 }),
    () => normalizeCacheAuditOptions({ days: 14, window: '14d' }),
    () => normalizeCacheAuditOptions({ window: '0d' }),
    () => normalizeCacheAuditOptions({ profile: sentinel }),
    () => normalizeCacheAuditOptions({ targetHitRate: -1 }),
    () => normalizeCacheAuditOptions({ targetHitRate: 96 }),
    () => normalizeCacheAuditOptions({ targetHitRate: true }),
    () => normalizeCacheAuditOptions({ since: '2026-02-31' }),
    () => normalizeCacheAuditOptions({ since: '2026-02-31T00:00:00Z' }),
    () => normalizeCacheAuditOptions({ until: '2026-02-29T12:00:00Z' }),
    () => normalizeCacheAuditOptions({ until: '2026-04-31T00:00:00.000Z' }),
    () => normalizeCacheAuditOptions({ since: '2026-12-20', until: '2026-12-10' }),
    () => normalizeCacheAuditOptions({ since: '2025-01-01', until: '2026-12-29' }),
    () => normalizeCacheAuditOptions({ workspace: 'a'.repeat(129) }),
    () => normalizeCacheAuditOptions({ workspace: `bad\x00${sentinel}` }),
    () => parseCacheAuditQuery(new URLSearchParams(`unknown=${sentinel}`)),
    () => parseCacheAuditQuery(new URLSearchParams('days=7&days=14')),
    () => parseCacheAuditQuery(new URLSearchParams('profile=')),
    () => parseCacheAuditQuery(new URLSearchParams(`profile=${'x'.repeat(300)}`)),
    () => parseCacheAuditQuery(new URLSearchParams('__proto__=polluted')),
  ];
  for (const fn of badCalls) {
    assert.throws(fn, (err) => {
      assert.equal(err.statusCode, 400);
      assert.ok(!err.message.includes(sentinel), '400 error must not reflect untrusted input');
      return true;
    });
  }
  assert.deepEqual([...CACHE_AUDIT_QUERY_PARAMS], ['days', 'window', 'since', 'until', 'profile', 'workspace', 'targetHitRate']);
  assert.deepEqual([...CACHE_AUDIT_PROFILES], ['ledger', 'multi-provider', 'cache-bleed', 'optimized']);
  assert.deepEqual([...CACHE_AUDIT_GRADES], ['OPTIMAL', 'HEALTHY', 'DRIFTING', 'WASTEFUL']);
});

test('v3.4.0 cardinality & prototype safety: >2,000 keys fold into (other) with truncated=true and __proto__ safe', () => {
  const rows = Array.from({ length: 2_100 }, (_, i) => ({
    workspace: i === 0 ? '__proto__' : i === 1 ? 'constructor' : `ws-${String(i).padStart(4, '0')}`,
    tier: 'cloud',
    provider: i === 0 ? 'prototype' : 'anthropic',
    model: `m-${String(i).padStart(4, '0')}`,
    taskType: 'routine',
    inputTokens: 12_000,
    outputTokens: 400,
    cacheReadTokens: 0,
    actualCostUsd: i >= 2000 ? 5.0 : 0.01,
    createdAt: NOW - DAY,
  }));
  const rep = computeCacheAudit({ rows, days: 30, nowMs: NOW });
  assert.equal(rep.summary.reconciliationOk, true);
  assert.equal(rep.breakdowns.workspacesTruncated, true);
  assert.equal(rep.breakdowns.modelsTruncated, true);
  assert.equal(rep.breakdowns.workspaces.length, 50);
  assert.equal(rep.breakdowns.models.length, 50);
  assert.ok(
    rep.breakdowns.models.some((m) => m.model === '(other)' && m.requests === 100),
    'excess keys beyond 2,000 folded into (other)'
  );
  assert.equal(({}).polluted, undefined);
});

/* ========================================================================= */
/* 3. All 5 Hardened Renderers & Secret/CSV/Markdown/HTML Security           */
/* ========================================================================= */

test('v3.4.0 renderers: text, json, md, csv & airgapped SVG HTML scrub secrets, bidi, formulas, backticks & XSS', () => {
  const dirtyRows = [
    {
      workspace: '=CMD("calc") 1https://admin:SecretPass11@api.example.com/v1 sk-ant-api03-DIRECTSECRET123456',
      tier: 'cloud',
      provider: 'anthropic',
      model: 'claude-sonnet|col2',
      taskType: 'routine',
      inputTokens: 20_000,
      outputTokens: 400,
      cacheReadTokens: 1_000,
      actualCostUsd: 0.25,
      createdAt: NOW - HOUR,
    },
    {
      workspace: 'sk-ant-\u009d0;title\u009capi03-C1OSCSECRET123456 \u001b[\u001b[31m31mws',
      tier: 'cloud',
      provider: 'openai',
      model: 'https://admin:p@ssword99@api.example.com:99999/v1?api_key=MYKEY999',
      taskType: 'extract',
      inputTokens: 18_000,
      outputTokens: 350,
      cacheReadTokens: 0,
      actualCostUsd: 0.18,
      createdAt: NOW - 2 * HOUR,
    },
  ];
  const rep = computeCacheAudit({ rows: dirtyRows, days: 30, nowMs: NOW });

  const text = formatCacheAuditText(rep);
  const json = formatCacheAuditJson(rep);
  const md = formatCacheAuditMarkdown(rep);
  const csv = formatCacheAuditCsv(rep);
  const html = formatCacheAuditHtml(rep);

  for (const [name, out] of [
    ['text', text],
    ['json', json],
    ['md', md],
    ['csv', csv],
    ['html', html],
  ]) {
    assert.ok(!out.includes('SecretPass11'), `${name} scrubbed non-alpha URL password`);
    assert.ok(!out.includes('DIRECTSECRET123456'), `${name} scrubbed direct API secret`);
    assert.ok(!out.includes('C1OSCSECRET123456'), `${name} scrubbed C1 OSC-split secret`);
    assert.ok(!out.includes('p@ssword99'), `${name} scrubbed @-in-password URL`);
    assert.ok(!out.includes('MYKEY999'), `${name} scrubbed query api_key`);
  }

  // Markdown inline code spans strip backticks & scrub backtick-split secrets
  const mdBacktick = formatCacheAuditMarkdown({
    format: CACHE_AUDIT_FORMAT,
    profile: 'prof`[link](https://evil.example)`',
    workspace: 'ws`sk-ant-`api03-BACKTICKSECRET123456',
    targetHitRatePct: 65,
    summary: { grade: 'OPTIMAL', efficiencyScore: 95, reconciliationOk: true },
    breakdowns: {
      workspaces: [],
      models: [
        {
          model: 'm`sk-ant-`api03-MODELBACKTICK999999|col2|col3',
          requests: 1,
          bloatRequests: 0,
          cacheHitRatePct: 50,
          avgInputToOutputRatio: 5,
          actualSpendUsd: 1,
          estimatedCacheSavingsUsd: 0.5,
          recoverableWasteUsd: 0.1,
        },
      ],
    },
    recommendations: [],
  });
  assert.ok(!mdBacktick.includes('BACKTICKSECRET123456'), 'md scrubbed backtick-split workspace secret');
  assert.ok(!mdBacktick.includes('MODELBACKTICK999999'), 'md scrubbed backtick-split model secret');
  assert.ok(!mdBacktick.includes('`prof`['), 'no backtick breakout in profile code span');

  // Defense-in-depth JSON replacer scrubs raw un-sanitized objects too
  const rawJson = formatCacheAuditJson({
    format: CACHE_AUDIT_FORMAT,
    workspace: 'sk-ant-api03-RAWJSONSECRET1234567890',
    nested: { url: 'https://u:RawPass88@host.example:99999/v1' },
  });
  assert.ok(!rawJson.includes('RAWJSONSECRET1234567890'));
  assert.ok(!rawJson.includes('RawPass88'));

  // CSV header & formula/bidi neutralization
  const csvLines = csv.trim().split('\r\n');
  assert.equal(csvLines[0], CACHE_AUDIT_CSV_COLUMNS.map((c) => `"${c}"`).join(','));
  assert.ok(csvLines.some((l) => l.includes('"\'=CMD(')), 'CSV neutralized leading =CMD formula');

  const csvPayloads = [
    '\u00ad=CMD("calc")',
    '\u200b=1+1',
    '\u202e=CMD("calc")',
    '\u2066+1+1\u2069',
    '\ufeff=1+1',
    '\uff1d1+1',
    '\uff0b1+1',
    '\uff0d1+1',
    '\uff20SUM(A1)',
    '\u202e\tfoo',
  ];
  for (const p of csvPayloads) {
    assert.equal(isFormulaLike(p) || /^\u202e\t/.test(p), true);
    const cell = sanitizeCacheAuditCsvCell(p);
    assert.ok(cell.startsWith('"\''), `sanitizeCacheAuditCsvCell neutralized ${JSON.stringify(p)} -> ${cell}`);
    assert.ok(!/[\u202a-\u202e\u2066-\u2069]/.test(cell), 'bidi stripped');
    assert.ok(csvCell(p).startsWith('"'));
  }

  // Markdown table column integrity (no unescaped pipe breakout)
  for (const line of md.split('\n').filter((l) => l.startsWith('| `'))) {
    const pipes = line.replace(/\\\|/g, '').match(/\|/g) || [];
    assert.equal(pipes.length, 8, `model table row has exact 8 pipes: ${line}`);
  }

  // HTML airgapped CSP & SVG guarantees
  assert.ok(html.includes(CACHE_AUDIT_HTML_CSP));
  assert.ok(CACHE_AUDIT_HTML_CSP.includes(CACHE_AUDIT_HTML_STYLE_HASH));
  assert.ok(CACHE_AUDIT_HTML_CSS.includes('color-scheme: dark'));
  assert.ok(html.includes('id="cacheAuditChart"'));
  assert.doesNotMatch(html, /<script\b/i);
  assert.doesNotMatch(html, /<form\b/i);
  assert.doesNotMatch(html, /\son[a-z]+\s*=/i);
  assert.doesNotMatch(html, /\sstyle\s*=/i);
  assert.doesNotMatch(html, /https?:\/\//i, 'external URLs defanged in airgapped HTML');
  assert.doesNotMatch(html, /NaN|Infinity/);
  assert.equal(escCacheAuditHtml('<b>ok</b>'), '&lt;b&gt;ok&lt;/b&gt;');
  assert.equal(sanitizeCacheAuditLabel('  hello\tworld  '), 'hello world');
});

/* ========================================================================= */
/* 4. Read-Only SQLite & Optional Cache Columns Support                      */
/* ========================================================================= */

test('v3.4.0 SQLite: reads real AgentRelay hub, chmod 444 read-only DB & optional cache_read_tokens columns', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v340-db-'));
  try {
    // 1. Real AgentRelay hub DB with optional cache_read_tokens column added
    const dbFile = path.join(dir, 'ledger.db');
    const hub = createHub({ dbPath: dbFile });
    hub.logSavings({
      workspace: 'alpha',
      tier: 'cloud',
      provider: 'anthropic',
      model: 'claude-sonnet-4',
      taskType: 'code',
      inputTokensEst: 10000,
      outputTokensEst: 1000,
      actualCostUsd: 0.04,
      estimatedCloudCostUsd: 0.04,
    });
    hub.close();

    // Add optional cache telemetry columns and populate
    const rw = new DatabaseSync(dbFile);
    rw.exec('ALTER TABLE savings_ledger ADD COLUMN cache_read_tokens INTEGER DEFAULT 0;');
    rw.exec('ALTER TABLE savings_ledger ADD COLUMN cache_write_tokens INTEGER DEFAULT 0;');
    rw.exec('UPDATE savings_ledger SET cache_read_tokens = 7500, cache_write_tokens = 500;');
    rw.close();

    // Make DB strictly read-only (0o444)
    fs.chmodSync(dbFile, 0o444);
    const beforeStat = fs.statSync(dbFile);

    const rep = buildCacheAuditReport(dbFile, { days: 30 });
    assert.equal(rep.summary.totalRequests, 1);
    assert.equal(rep.summary.cacheReadTokens, 7500);
    assert.equal(rep.summary.cacheWriteTokens, 500);
    assert.equal(rep.summary.effectiveCacheHitRatePct, 75);
    assert.equal(rep.summary.telemetryMode, 'explicit');
    assert.equal(rep.summary.grade, 'OPTIMAL');

    const afterStat = fs.statSync(dbFile);
    assert.equal(afterStat.mtimeMs, beforeStat.mtimeMs, 'read-only DB untouched');

    // Also test via in-memory hub directly
    const memHub = createHub({ dbPath: ':memory:' });
    try {
      memHub.logSavings({
        workspace: 'beta',
        tier: 'cloud',
        provider: 'openai',
        model: 'gpt-4.1',
        inputTokensEst: 15000,
        outputTokensEst: 500,
        actualCostUsd: 0.12,
        estimatedCloudCostUsd: 0.12,
      });
      const hubRep = buildCacheAuditReport(memHub, { days: 30 });
      assert.equal(hubRep.summary.totalRequests, 1);
      assert.equal(hubRep.summary.bloatRequestCount, 1);
      assert.equal(hubRep.summary.telemetryMode, 'inferred-zero');
    } finally {
      memHub.close();
    }
  } finally {
    try {
      fs.chmodSync(path.join(dir, 'ledger.db'), 0o600);
    } catch {
      /* ignore */
    }
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

/* ========================================================================= */
/* 5. CLI Security & Functional Suite (`agentrelay cache-audit`)             */
/* ========================================================================= */

test('v3.4.0 CLI: profiles, formats, --strict exit codes, --out/--html 0o600 & symlink/FIFO/traversal rejection', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v340-cli-'));
  try {
    // 1. JSON format + multi-provider
    const mpJson = runCli(['cache-audit', '--profile', 'multi-provider', '--json']);
    assert.equal(mpJson.status, 0, mpJson.stderr);
    const parsed = JSON.parse(mpJson.stdout);
    assert.equal(parsed.format, CACHE_AUDIT_FORMAT);
    assert.equal(parsed.summary.grade, 'DRIFTING');
    assert.equal(parsed.summary.reconciliationOk, true);

    // 2. --strict exits 2 on WASTEFUL (cache-bleed), 0 on OPTIMAL (optimized) and DRIFTING (multi-provider)
    const strictBleed = runCli(['cache-audit', '--profile', 'cache-bleed', '--strict', '--format', 'text']);
    assert.equal(strictBleed.status, 2, 'strict exits 2 on WASTEFUL');
    assert.match(strictBleed.stdout, /Grade: WASTEFUL/);

    const strictOpt = runCli(['cache-audit', '--profile', 'optimized', '--strict', '--target-hit-rate', '65']);
    assert.equal(strictOpt.status, 0, 'strict exits 0 on OPTIMAL');

    const strictMp = runCli(['cache-audit', '--profile', 'multi-provider', '--strict']);
    assert.equal(strictMp.status, 0, 'strict exits 0 on DRIFTING');

    // 3. --out CSV and --html SVG report with 0o600 permissions
    const csvFile = path.join(dir, 'audit.csv');
    const csvRes = runCli(['cache-audit', '--profile', 'multi-provider', '--format', 'csv', '--out', csvFile]);
    assert.equal(csvRes.status, 0, csvRes.stderr);
    if (process.platform !== 'win32') assert.equal(fs.statSync(csvFile).mode & 0o777, 0o600, '--out written with 0o600');
    assert.match(fs.readFileSync(csvFile, 'utf8'), /^"scope_type","scope_name"/);

    const htmlFile = path.join(dir, 'audit.html');
    const htmlRes = runCli(['cache-audit', '--profile', 'cache-bleed', '--html', htmlFile]);
    assert.equal(htmlRes.status, 0, htmlRes.stderr);
    if (process.platform !== 'win32') assert.equal(fs.statSync(htmlFile).mode & 0o777, 0o600, '--html written with 0o600');
    assert.ok(fs.readFileSync(htmlFile, 'utf8').includes('id="cacheAuditChart"'));

    // 4. Reject symlink on --out and --html
    const symOut = path.join(dir, 'sym.html');
    fs.symlinkSync(htmlFile, symOut);
    const symOutRes = runCli(['cache-audit', '--profile', 'optimized', '--html', symOut]);
    assert.equal(symOutRes.status, 1, 'rejects symlink --html');

    // 5. Reject symlink, FIFO, traversal, C1 control chars & missing --db without echoing raw path or creating DB
    const realDb = path.join(dir, 'real.db');
    const h = createHub({ dbPath: realDb });
    h.close();
    const symDb = path.join(dir, 'sym.db');
    fs.symlinkSync(realDb, symDb);

    const symDbRes = runCli(['cache-audit', '--db', symDb]);
    assert.equal(symDbRes.status, 1, 'CLI rejects symlink --db');
    assert.ok(!symDbRes.stderr.includes(symDb), 'no raw symlink path echo');
    // Windows has no O_NOFOLLOW; the symlink is still rejected, by the post-open identity check.
    assert.throws(
      () => buildCacheAuditReport(symDb),
      process.platform === 'win32' ? /symlink|changed during validation/i : /symlink/i
    );

    if (process.platform !== 'win32') {
      const fifoDb = path.join(dir, 'pipe.db');
      const mk = spawnSync('mkfifo', [fifoDb]);
      if (mk.status === 0) {
        const fifoRes = runCli(['cache-audit', '--db', fifoDb]);
        assert.equal(fifoRes.status, 1, 'CLI rejects FIFO --db without hanging');
        assert.ok(!fifoRes.stderr.includes(fifoDb), 'no raw FIFO path echo');
        assert.throws(() => buildCacheAuditReport(fifoDb), /non-regular/i);
      }
    }

    const missingDb = path.join(dir, 'missing-SENTINEL88.db');
    const missingRes = runCli(['cache-audit', '--db', missingDb]);
    assert.equal(missingRes.status, 1);
    assert.ok(!missingRes.stderr.includes('SENTINEL88'), 'no raw missing path echo');
    assert.equal(fs.existsSync(missingDb), false, 'missing --db never created');

    const travRes = runCli(['cache-audit', '--db', '../escape-SENTINEL99.db']);
    assert.equal(travRes.status, 1);
    assert.ok(!travRes.stderr.includes('SENTINEL99'));

    const ctrlRes = runCli(['cache-audit', '--profile', 'optimized', '--out', `${dir}/bad\u009b31m.json`]);
    assert.equal(ctrlRes.status, 1);

    // 6. Conflicting flags
    assert.equal(runCli(['cache-audit', '--json', '--csv']).status, 1);
    assert.equal(runCli(['cache-audit', '--format', 'json', '--csv']).status, 1);
    assert.equal(runCli(['cache-audit', '--html', htmlFile, '--out', csvFile]).status, 1);
    assert.equal(runCli(['cache-audit', '--bogus']).status, 1);
    assert.equal(runCli(['cache-audit', 'unexpected-pos']).status, 1);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

/* ========================================================================= */
/* 6. HTTP REST API `GET /api/cache-audit` (Auth, Host, Allowlist, Headers)  */
/* ========================================================================= */

test('v3.4.0 HTTP API: GET /api/cache-audit auth gate, loopback Host guard, strict allowlist, headers & static 500', async () => {
  await withServer({ password: 'test-secret-password', seed: true }, async (srv, hub) => {
    const port = Number(new URL(srv.url).port);

    // 1. Unauthenticated -> 401
    const unauth = await rawHttpGet({ port, path: '/api/cache-audit?profile=multi-provider' });
    assert.equal(unauth.status, 401);

    // 2. Evil Host header -> 403
    const badHost = await rawHttpGet({
      port,
      path: '/api/cache-audit?profile=multi-provider',
      headers: { Host: 'evil.example.com', Authorization: 'Bearer test-secret-password' },
    });
    assert.equal(badHost.status, 403);

    // 3. Authenticated valid request -> 200 + security headers
    const authHeaders = { Authorization: 'Bearer test-secret-password' };
    const okRes = await rawHttpGet({
      port,
      path: '/api/cache-audit?profile=cache-bleed&targetHitRate=70',
      headers: authHeaders,
    });
    assert.equal(okRes.status, 200);
    assert.equal(okRes.headers['x-content-type-options'], 'nosniff');
    assert.match(okRes.headers['cache-control'] || '', /no-store/);
    const body = JSON.parse(okRes.body);
    assert.equal(body.format, CACHE_AUDIT_FORMAT);
    assert.equal(body.profile, 'cache-bleed');
    assert.equal(body.targetHitRatePct, 70);
    assert.equal(body.summary.grade, 'WASTEFUL');

    // 4. Live ledger via hub
    const ledgerRes = await rawHttpGet({ port, path: '/api/cache-audit?profile=ledger', headers: authHeaders });
    assert.equal(ledgerRes.status, 200);
    const ledgerBody = JSON.parse(ledgerRes.body);
    assert.equal(ledgerBody.summary.totalRequests, 2);

    // 5. Strict 400 validation with zero input reflection
    const badRes = await rawHttpGet({
      port,
      path: '/api/cache-audit?profile=BAD_SECRET_REFLECT_777',
      headers: authHeaders,
    });
    assert.equal(badRes.status, 400);
    assert.ok(!badRes.body.includes('BAD_SECRET_REFLECT_777'), '400 body must not reflect untrusted value');

    const badParam = await rawHttpGet({
      port,
      path: '/api/cache-audit?evilParam=1',
      headers: authHeaders,
    });
    assert.equal(badParam.status, 400);

    // 6. Simulated internal failure -> static 500 with zero leak
    const orig = hub.getLedgerCacheAuditRows;
    hub.getLedgerCacheAuditRows = () => {
      throw new Error('SECRET_INTERNAL_STACK_LEAK_555');
    };
    try {
      const errRes = await rawHttpGet({ port, path: '/api/cache-audit?profile=ledger', headers: authHeaders });
      assert.equal(errRes.status, 500);
      assert.deepEqual(JSON.parse(errRes.body), { error: 'internal cache-audit error' });
      assert.ok(!errRes.body.includes('SECRET_INTERNAL_STACK_LEAK_555'));
    } finally {
      hub.getLedgerCacheAuditRows = orig;
    }
  });
});

/* ========================================================================= */
/* 7. Dashboard UI Static Guardrails & VM Sandbox                            */
/* ========================================================================= */

test('v3.4.0 UI: nonce-free disk HTML, zero innerHTML/forms/style/handlers & VM sandbox resilience', async () => {
  assert.ok(DISK_HTML.includes(`id="${SECTION}"`));
  assert.ok(DISK_HTML.includes('id="v340CacheAuditPanelScript"'));
  assert.doesNotMatch(DISK_HTML, /\bnonce\s*=/i, 'disk index.html stays nonce-free');

  const scriptMatch = DISK_HTML.match(/<script\s+id="v340CacheAuditPanelScript">([\s\S]*?)<\/script>/);
  assert.ok(scriptMatch, '#v340CacheAuditPanelScript present');
  const scriptBody = scriptMatch[1];
  assert.doesNotMatch(scriptBody, /\.innerHTML\b/, 'zero innerHTML in panel script');
  assert.doesNotMatch(scriptBody, /insertAdjacentHTML\b/);

  // Minimal DOM mock for VM execution
  const elements = new Map();
  const makeEl = (id, tag = 'div') => {
    const classes = new Set();
    const attrs = new Map();
    const el = {
      id,
      tagName: tag.toUpperCase(),
      textContent: '',
      value: id === 'v340CacheTarget' ? '65' : 'ledger',
      className: '',
      dataset: {},
      children: [],
      classList: {
        toggle(c, force) {
          if (force === undefined) {
            if (classes.has(c)) classes.delete(c);
            else classes.add(c);
          } else if (force) classes.add(c);
          else classes.delete(c);
        },
        contains(c) {
          return classes.has(c);
        },
      },
      setAttribute(k, v) {
        attrs.set(k, String(v));
      },
      appendChild(child) {
        this.children.push(child);
        return child;
      },
      replaceChildren(...nodes) {
        this.children = [...nodes];
      },
      contains() {
        return false;
      },
      closest() {
        return null;
      },
    };
    if (id) elements.set(id, el);
    return el;
  };

  for (const id of [
    SECTION,
    'v340CacheProfile',
    'v340CacheTarget',
    'v340CacheRunBtn',
    'v340CacheError',
    'v340CacheGradeBadge',
    'v340CacheScorePill',
    'v340CacheHitPill',
    'v340CacheWastePill',
    'v340CacheReconPill',
    'v340CacheMeta',
    'v340KpiActual',
    'v340KpiActualNote',
    'v340KpiWaste',
    'v340KpiWasteNote',
    'v340KpiSavings',
    'v340KpiSavingsNote',
    'v340KpiHitRate',
    'v340KpiHitRateNote',
    'v340KpiBloat',
    'v340KpiBloatNote',
    'v340KpiIoRatio',
    'v340KpiIoRatioNote',
    'v340CacheRows',
    'v340CacheRecs',
  ]) {
    makeEl(id);
  }
  elements.get('v340CacheError').classList.toggle('hidden', true);

  const listeners = new Map();
  const doc = {
    getElementById: (id) => elements.get(id) || null,
    createElement: (tag) => makeEl('', tag),
    createTextNode: (t) => ({ nodeType: 3, textContent: String(t) }),
    addEventListener: (ev, fn) => listeners.set(ev, fn),
  };

  const pendingFetches = [];
  const flush = () => new Promise((r) => setImmediate(r));
  const ctx = vm.createContext({
    document: doc,
    URLSearchParams,
    fetch: (url) =>
      new Promise((resolve) => {
        pendingFetches.push({ url, resolve });
      }),
  });
  vm.runInContext(scriptBody, ctx);
  await flush();
  assert.equal(pendingFetches.length, 1);

  // Trigger prototype-pollution profile value -> normalized to ledger
  const changeHandler = listeners.get('change');
  const profEl = elements.get('v340CacheProfile');
  profEl.value = '__proto__';
  profEl.dataset.changeAction = 'v340-cache-audit-profile';
  profEl.closest = () => profEl;
  elements.get(SECTION).contains = (el) => el === profEl;
  changeHandler({ target: profEl });
  await flush();
  assert.equal(profEl.value, 'ledger');
  assert.equal(pendingFetches.length, 2);

  // Resolve 2nd fetch with hostile/null/NaN payload
  pendingFetches[1].resolve({
    ok: true,
    status: 200,
    text: async () =>
      JSON.stringify({
        format: CACHE_AUDIT_FORMAT,
        profile: '__proto__',
        targetHitRatePct: NaN,
        summary: {
          grade: 'constructor',
          efficiencyScore: Infinity,
          reconciliationOk: true,
          actualSpendUsd: NaN,
          recoverableWasteUsd: Infinity,
          estimatedCacheSavingsUsd: -5,
          effectiveCacheHitRatePct: 999,
          bloatRequestCount: NaN,
          avgInputToOutputRatio: Infinity,
        },
        breakdowns: {
          workspaces: [
            null,
            {
              workspace: EVIL_STR,
              requests: 3,
              bloatRequests: 1,
              cacheHitRatePct: 20,
              avgInputToOutputRatio: 12,
              actualSpendUsd: 1.5,
              estimatedCacheSavingsUsd: 0.2,
              recoverableWasteUsd: 0.8,
              wasteSharePct: 53.3,
            },
          ],
        },
        recommendations: [null, { priority: '__proto__', title: EVIL_STR, action: EVIL_STR, estimatedMonthlySavingsUsd: NaN }],
      }),
  });
  await flush();
  await flush();
  assert.equal(elements.get('v340CacheGradeBadge').textContent, 'OPTIMAL');
  assert.equal(elements.get('v340CacheRows').children.length, 1);

  // Stale 1st fetch fails -> ignored
  pendingFetches[0].resolve({ ok: false, status: 500, text: async () => '{"error":"stale"}' });
  await flush();
  assert.equal(elements.get('v340CacheError').classList.contains('hidden'), true);

  // 401 clears error box and shows unlock hint
  changeHandler({ target: profEl });
  await flush();
  pendingFetches[2].resolve({ ok: false, status: 401, text: async () => '{"error":"Authentication required"}' });
  await flush();
  await flush();
  assert.equal(elements.get('v340CacheError').classList.contains('hidden'), true);
  assert.match(elements.get('v340CacheMeta').textContent, /Unlock the board/i);
});

/* ========================================================================= */
/* 8. Headless Chrome Verification (Dashboard Card + file:// HTML Report)    */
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
  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v340-chrome-'));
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

test('v3.4.0 headless Chrome: #v340CacheAuditSection dashboard card — profiles, target hit rate, KPIs & table, zero CSP/console/404/XSS', { timeout: 90_000 }, async (t) => {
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
          grade: document.getElementById('v340CacheGradeBadge').textContent,
          rows: document.querySelectorAll('#v340CacheRows tr[data-cache-workspace]').length,
          recs: document.querySelectorAll('#v340CacheRecs li').length,
          errorHidden: document.getElementById('v340CacheError').classList.contains('hidden'),
          noFormsOrStyle: document.querySelectorAll('#${SECTION} form, #${SECTION} [style]').length,
          noInjectedImg: document.querySelectorAll('#${SECTION} img').length,
        })`);
      };

      const initial = await waitLoaded('/api/cache-audit?profile=ledger&targetHitRate=65', 'initial v3.4.0 cache-audit load');
      assert.equal(initial.rows, 2);
      assert.equal(initial.errorHidden, true);
      assert.equal(initial.noFormsOrStyle, 0);
      assert.equal(initial.noInjectedImg, 0);

      // Switch to cache-bleed -> WASTEFUL
      await evaluate(`(() => {
        const p = document.getElementById('v340CacheProfile');
        p.value = 'cache-bleed';
        p.dispatchEvent(new Event('change', { bubbles: true }));
      })()`);
      const bleed = await waitLoaded('/api/cache-audit?profile=cache-bleed&targetHitRate=65', 'cache-bleed load');
      assert.equal(bleed.grade, 'WASTEFUL');
      assert.equal(bleed.rows, 3);
      assert.ok(bleed.recs >= 3);

      // Switch to optimized + targetHitRate 80
      await evaluate(`(() => {
        const p = document.getElementById('v340CacheProfile');
        p.value = 'optimized';
        p.dispatchEvent(new Event('change', { bubbles: true }));
      })()`);
      await waitLoaded('/api/cache-audit?profile=optimized&targetHitRate=65', 'optimized load');
      await evaluate(`(() => {
        document.getElementById('v340CacheTarget').value = '80';
        document.getElementById('v340CacheRunBtn').click();
      })()`);
      const opt = await waitLoaded('/api/cache-audit?profile=optimized&targetHitRate=80', 'optimized target 80 load');
      assert.equal(opt.grade, 'OPTIMAL');

      assert.ok(responses.some((r) => r.url.includes('/api/cache-audit?profile=cache-bleed') && r.status === 200));
      assert.ok(!responses.some((r) => r.status === 404));
      assert.ok(requests.every((u) => u.startsWith(srv.url) || u.startsWith('data:')), 'zero third-party requests');
      assert.deepEqual(await evaluate('window.__cspViolations'), [], 'zero CSP violations');
      assert.equal(await evaluate('window.__xss'), 0, 'zero XSS');
      assert.deepEqual(errors, [], 'zero console/network errors');
      assert.equal(await evaluate(`[...document.scripts].every((s) => s.nonce && s.nonce.length > 0)`), true);
    });
  });
});

test('v3.4.0 headless Chrome: standalone file:// airgapped dark-mode SVG HTML report renders #cacheAuditChart with zero CSP violations & zero external requests', { timeout: 90_000 }, async (t) => {
  const chromePath = findChrome();
  if (!chromePath) {
    t.diagnostic('Chrome not found (set CHROME_PATH); file:// HTML verification skipped');
    return;
  }
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v340-html-'));
  try {
    const file = path.join(dir, 'cache-audit.html');
    const { html: htmlDoc } = buildCacheAuditHtmlReport(
      null,
      { profile: 'multi-provider', targetHitRate: 65, appVersion: APP_VERSION },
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
        chartRect: document.getElementById('cacheAuditChart').getBoundingClientRect().toJSON(),
        actualBars: document.querySelectorAll('#cacheAuditChart .bar-actual').length,
        wasteBars: document.querySelectorAll('#cacheAuditChart .bar-waste').length,
        savedBars: document.querySelectorAll('#cacheAuditChart .bar-saved').length,
        bg: getComputedStyle(document.body).backgroundColor,
        handlersOrStyle: [...document.querySelectorAll('*')].filter((el) => [...el.attributes].some((a) => /^on/i.test(a.name) || a.name === 'style')).length,
        injected: document.querySelectorAll('img, script, iframe, link, object, embed').length,
      })`);
      assert.match(state.title, /^AgentRelay Prompt-Cache Efficiency/);
      assert.equal(state.scripts, 0);
      assert.equal(state.forms, 0);
      assert.ok(state.chartRect.width > 200 && state.chartRect.height > 100, '#cacheAuditChart rendered');
      assert.equal(state.actualBars, 4);
      assert.equal(state.wasteBars, 4);
      assert.equal(state.savedBars, 4);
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
/* 9. Release Verification & Zero-Dependency Guardrails                      */
/* ========================================================================= */

test('v3.4.0 release: version >= 3.4.0 everywhere, zero runtime & dev dependencies, no package-lock.json, README + CHANGELOG updated', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  const [maj, min] = String(pkg.version).split('.').map(Number);
  assert.ok(maj > 3 || (maj === 3 && min >= 4), `expected version >= 3.4.0, got ${pkg.version}`);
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
  assert.match(readme, /## What's new in v3\.4\.0/);
  assert.match(readme, /#v340CacheAuditSection/);
  assert.match(readme, /agentrelay cache-audit/);

  const changelog = fs.readFileSync(path.join(ROOT, 'CHANGELOG.md'), 'utf8');
  assert.match(changelog, /## \[3\.4\.0\]/);
  assert.ok(changelog.indexOf('[3.4.0]') < changelog.indexOf('[3.3.0]'));
});

/* ========================================================================= */
/* 10. v3.4.0 Security Audit Regression Tests (All 9 Findings)               */
/* ========================================================================= */

test('v3.4.0 security #1 (HIGH): tab/newline-split API keys & URL creds scrubbed across all 5 renderers & pricing-shock', () => {
  const splitKey = 'sk-ant-\napi03-TABNEWLINESECRET9988';
  const crlfKey = 'sk-ant-\r\n\tapi03-CRLFSECRET7766';
  const splitUrl = 'https://admin:Secret\tPass11@api.example.com/v1';
  const splitUrlNl = 'https://admin:Secret\nPass22@api.example.com/v1?ok=1;api_key=SPLIT\tKEY99';
  const splitBearer = 'Bearer\tBEARERSECRET998877';

  // Direct label & CSV helpers
  assert.ok(!sanitizeCacheAuditLabel(splitKey).includes('TABNEWLINESECRET9988'));
  assert.ok(!sanitizeCacheAuditLabel(crlfKey).includes('CRLFSECRET7766'));
  assert.ok(!sanitizeCacheAuditLabel(splitUrl).includes('Secret'));
  assert.ok(!sanitizeCacheAuditLabel(splitUrl).includes('Pass11'));
  assert.ok(!sanitizeCacheAuditLabel(splitBearer).includes('BEARERSECRET998877'));
  assert.equal(sanitizeCacheAuditLabel('  hello\tworld  '), 'hello world');
  assert.equal(sanitizeCacheAuditLabel('line1\nline2'), 'line1 line2');

  assert.ok(!sanitizeCacheAuditCsvCell(splitKey).includes('TABNEWLINESECRET9988'));
  assert.ok(!sanitizeCacheAuditCsvCell(splitUrl).includes('Pass11'));
  assert.equal(sanitizeCacheAuditCsvCell('hello\tworld'), '"hello world"');

  // Pricing-shock parity check
  assert.ok(!sanitizeShockLabel(splitKey).includes('TABNEWLINESECRET9988'));
  assert.ok(!sanitizeShockLabel(splitUrl).includes('Pass11'));
  assert.ok(!sanitizeShockCsvCell(splitKey).includes('TABNEWLINESECRET9988'));
  assert.ok(!sanitizeShockCsvCell(splitUrl).includes('Pass11'));
  assert.equal(sanitizeShockLabel('  hello\tworld  '), 'hello world');

  // Pass raw unsanitized report straight into all 5 renderers to test renderer-layer defense-in-depth
  const rawReport = {
    format: CACHE_AUDIT_FORMAT,
    schemaVersion: 1,
    generatedAt: new Date(NOW).toISOString(),
    appVersion: '3.4.0',
    days: 30,
    profile: 'ledger',
    workspace: splitKey,
    targetHitRatePct: 65,
    summary: { grade: 'WASTEFUL', efficiencyScore: 20, reconciliationOk: true },
    breakdowns: {
      workspaces: [
        {
          workspace: splitUrl,
          requests: 2,
          paidRequests: 2,
          bloatRequests: 1,
          inputTokens: 20_000,
          outputTokens: 500,
          cacheReadTokens: 0,
          cacheWriteTokens: 0,
          cacheHitRatePct: 0,
          avgInputToOutputRatio: 40,
          actualSpendUsd: 0.5,
          estimatedCacheSavingsUsd: 0,
          recoverableWasteUsd: 0.3,
          wasteSharePct: 60,
        },
      ],
      models: [
        {
          model: `${crlfKey} ${splitUrlNl}`,
          requests: 2,
          paidRequests: 2,
          bloatRequests: 1,
          inputTokens: 20_000,
          outputTokens: 500,
          cacheReadTokens: 0,
          cacheWriteTokens: 0,
          cacheHitRatePct: 0,
          avgInputToOutputRatio: 40,
          actualSpendUsd: 0.5,
          estimatedCacheSavingsUsd: 0,
          recoverableWasteUsd: 0.3,
          wasteSharePct: 60,
        },
      ],
      providers: [],
    },
    recommendations: [
      {
        id: 'REC1',
        priority: 'HIGH',
        title: `Check ${splitKey}`,
        action: `Rotate ${splitUrl} and ${splitBearer}`,
        estimatedMonthlySavingsUsd: 10,
      },
    ],
  };

  const outputs = [
    ['text', formatCacheAuditText(rawReport)],
    ['json', formatCacheAuditJson(rawReport)],
    ['md', formatCacheAuditMarkdown(rawReport)],
    ['csv', formatCacheAuditCsv(rawReport)],
    ['html', formatCacheAuditHtml(rawReport)],
  ];
  for (const [name, out] of outputs) {
    assert.ok(!out.includes('TABNEWLINESECRET9988'), `${name} scrubbed newline-split sk-ant key`);
    assert.ok(!out.includes('CRLFSECRET7766'), `${name} scrubbed CRLF+tab-split sk-ant key`);
    assert.ok(!out.includes('Pass11'), `${name} scrubbed tab-split URL password`);
    assert.ok(!out.includes('Pass22'), `${name} scrubbed newline-split URL password`);
    assert.ok(!out.includes('KEY99'), `${name} scrubbed tab-split query api_key`);
    assert.ok(!out.includes('BEARERSECRET998877'), `${name} scrubbed tab-split Bearer token`);
  }
});

test('v3.4.0 security #2 (HIGH): sanitizeUrl & scrubMalformedUrlToken strip ;api_key= and #access_token= fragments', () => {
  const semiUrl = 'https://api.example.com/v1?model=qwen;api_key=MYKEY999';
  const cleanedSemi = sanitizeUrl(semiUrl);
  assert.ok(!cleanedSemi.includes('MYKEY999'), `semi query scrubbed: ${cleanedSemi}`);
  assert.equal(cleanedSemi, 'https://api.example.com/v1?model=qwen');

  const fragUrl = 'https://api.example.com/v1#access_token=FRAGTOK123&api_key=FRAGKEY456';
  const cleanedFrag = sanitizeUrl(fragUrl);
  assert.ok(!cleanedFrag.includes('FRAGTOK123'), `fragment access_token scrubbed: ${cleanedFrag}`);
  assert.ok(!cleanedFrag.includes('FRAGKEY456'), `fragment api_key scrubbed: ${cleanedFrag}`);
  assert.equal(cleanedFrag, 'https://api.example.com/v1');

  const fragMixed = 'https://api.example.com/v1#state=ok;access_token=FRAGSEMI789&foo=bar';
  const cleanedFragMixed = sanitizeUrl(fragMixed);
  assert.ok(!cleanedFragMixed.includes('FRAGSEMI789'));
  assert.equal(cleanedFragMixed, 'https://api.example.com/v1#state=ok&foo=bar');

  const spaFrag = 'https://api.example.com/#/cb?access_token=SPATOK321&ok=1';
  const cleanedSpa = sanitizeUrl(spaFrag);
  assert.ok(!cleanedSpa.includes('SPATOK321'));
  assert.equal(cleanedSpa, 'https://api.example.com/#/cb?ok=1');

  // Benign fragment round-trips byte-for-byte
  const cleanAnchor = 'https://docs.example.com/guide?tab=cli#section-overview';
  assert.equal(sanitizeUrl(cleanAnchor), cleanAnchor);
  assert.equal(cleanSecretSafe(cleanAnchor), cleanAnchor);

  // Malformed URLs (invalid port :99999) with ;api_key= and #access_token=
  const malSemi = 'see https://api.example.com:99999/v1?ok=1;api_key=MALFORMEDSEMI888';
  const malFrag = 'see https://api.example.com:99999/v1#access_token=MALFRAG111;api_key=MALFRAG222';
  assert.ok(!cleanSecretSafe(malSemi).includes('MALFORMEDSEMI888'));
  assert.ok(!cleanSecretSafe(malFrag).includes('MALFRAG111'));
  assert.ok(!cleanSecretSafe(malFrag).includes('MALFRAG222'));
});

test('v3.4.0 security #3 (MEDIUM): safeMdCode escapes \\ before | to prevent \\| GFM table column breakout', () => {
  const md = formatCacheAuditMarkdown({
    format: CACHE_AUDIT_FORMAT,
    profile: 'ledger',
    workspace: 'ws\\|breakout',
    targetHitRatePct: 65,
    summary: { grade: 'OPTIMAL', efficiencyScore: 95, reconciliationOk: true },
    breakdowns: {
      workspaces: [
        {
          workspace: 'ws\\|breakout|extra',
          requests: 1,
          bloatRequests: 0,
          cacheHitRatePct: 80,
          avgInputToOutputRatio: 5,
          actualSpendUsd: 0.1,
          estimatedCacheSavingsUsd: 0.05,
          recoverableWasteUsd: 0,
          wasteSharePct: 0,
        },
      ],
      models: [
        {
          model: 'claude\\|col2\\|col3`tick`',
          requests: 1,
          bloatRequests: 0,
          cacheHitRatePct: 80,
          avgInputToOutputRatio: 5,
          actualSpendUsd: 0.1,
          estimatedCacheSavingsUsd: 0.05,
          recoverableWasteUsd: 0,
        },
      ],
    },
    recommendations: [],
  });

  // Backslash escaped BEFORE pipe -> produces \\\| so GFM keeps it in a single table cell
  assert.ok(md.includes('`claude\\\\\\|col2\\\\\\|col3tick`'), `expected \\\\\\| escape in: ${md}`);
  for (const line of md.split('\n').filter((l) => l.startsWith('| `'))) {
    // Strip escaped backslashes (\\) first, then escaped pipes (\|): remaining pipes must be exact 8 table delimiters
    const gfmPipes = line.replace(/\\\\/g, '').replace(/\\\|/g, '').match(/\|/g) || [];
    assert.equal(gfmPipes.length, 8, `GFM model table row has exact 8 unescaped pipes: ${line}`);
  }
  for (const line of md.split('\n').filter((l) => l.startsWith('| **'))) {
    const gfmPipes = line.replace(/\\\\/g, '').replace(/\\\|/g, '').match(/\|/g) || [];
    assert.equal(gfmPipes.length, 9, `GFM workspace table row has exact 9 unescaped pipes: ${line}`);
  }
});

test('v3.4.0 security #4 (MEDIUM): CLI cache-audit hides raw unknown/positional tokens & writeFileSecureNoFollow truncates after fstat without echoing path', () => {
  // 1. Unknown flag & positional arg never echo raw secrets/sentinels
  const unkRes = runCli(['cache-audit', '--sk-ant-api03-CLIUNKNOWNSECRET99']);
  assert.equal(unkRes.status, 1);
  assert.ok(!unkRes.stderr.includes('CLIUNKNOWNSECRET99'), 'unknown flag error must not echo raw token');

  const posRes = runCli(['cache-audit', 'https://u:PosSecret88@evil.example/v1']);
  assert.equal(posRes.status, 1);
  assert.ok(!posRes.stderr.includes('PosSecret88'), 'unexpected positional error must not echo raw token');

  // 2. Static & functional audit of writeFileSecureNoFollow
  const cliSrc = fs.readFileSync(CLI_PATH, 'utf8');
  const fnStart = cliSrc.indexOf('function writeFileSecureNoFollow(');
  const fnEnd = cliSrc.indexOf('\nfunction ', fnStart + 1);
  const fnBody = cliSrc.slice(fnStart, fnEnd);
  assert.ok(!fnBody.includes('O_TRUNC'), 'O_TRUNC removed from openFlags');
  assert.ok(
    fnBody.indexOf('fstatSync(fd).isFile()') < fnBody.indexOf('ftruncateSync(fd, 0)'),
    'ftruncateSync runs AFTER fstatSync(fd).isFile()'
  );
  assert.ok(!fnBody.includes('Short write while writing ${targetPath}'), 'short-write error omits raw path');

  // Functional: symlink output error does not echo raw path; /dev/null rejected cleanly
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v340-sec4-'));
  try {
    const target = path.join(dir, 'real-SECRET_TARGET_44.html');
    fs.writeFileSync(target, 'UNTOUCHED', 'utf8');
    const sym = path.join(dir, 'sym-SECRET_LINK_44.html');
    fs.symlinkSync(target, sym);

    const symRes = runCli(['cache-audit', '--profile', 'optimized', '--html', sym]);
    assert.equal(symRes.status, 1);
    assert.match(symRes.stderr, /Refusing to write to symlink/);
    assert.ok(!symRes.stderr.includes('SECRET_LINK_44'), 'symlink error does not echo raw path');
    assert.equal(fs.readFileSync(target, 'utf8'), 'UNTOUCHED');

    if (process.platform !== 'win32' && fs.existsSync('/dev/null')) {
      const devNullRes = runCli(['cache-audit', '--profile', 'optimized', '--out', '/dev/null']);
      assert.equal(devNullRes.status, 1);
      assert.match(devNullRes.stderr, /non-regular file/i);
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('v3.4.0 security #5 (MEDIUM): AGENTRELAY_DB traversal, ancestor symlink parent rejection & TOCTOU-hardened SQLite open', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v340-sec5-'));
  try {
    // 1. AGENTRELAY_DB traversal & control chars rejected
    const envTrav = runCli(['cache-audit'], { env: { AGENTRELAY_DB: '../escape-ENVSENTINEL77.db' } });
    assert.equal(envTrav.status, 1, 'AGENTRELAY_DB traversal rejected');
    assert.ok(!envTrav.stderr.includes('ENVSENTINEL77'), 'AGENTRELAY_DB error does not echo raw path');

    const envCtrl = runCli(['cache-audit'], { env: { AGENTRELAY_DB: `${dir}/bad\u009b31m.db` } });
    assert.equal(envCtrl.status, 1, 'AGENTRELAY_DB C1 control chars rejected');

    // 2. Ancestor directory symlink rejected on --db, --out, --html, AGENTRELAY_DB, and buildCacheAuditReport
    const realSub = path.join(dir, 'real-sub');
    fs.mkdirSync(realSub);
    const dbFile = path.join(realSub, 'ledger.db');
    const hub = createHub({ dbPath: dbFile });
    hub.logSavings({
      workspace: 'wal-ws',
      tier: 'cloud',
      provider: 'anthropic',
      model: 'claude-sonnet-4',
      inputTokensEst: 10000,
      outputTokensEst: 1000,
      actualCostUsd: 0.05,
      estimatedCloudCostUsd: 0.05,
    });
    // Also test live WAL database open while hub is still open!
    const liveWalRep = buildCacheAuditReport(dbFile, { days: 30 });
    assert.equal(liveWalRep.summary.totalRequests, 1, 'live WAL SQLite DB opens cleanly');
    hub.close();

    const symDir = path.join(dir, 'sym-parent-SENTINEL55');
    fs.symlinkSync(realSub, symDir);

    const symParentDb = path.join(symDir, 'ledger.db');
    const cliSymParentDb = runCli(['cache-audit', '--db', symParentDb]);
    assert.equal(cliSymParentDb.status, 1, 'rejects symlinked parent directory on --db');
    assert.match(cliSymParentDb.stderr, /symlinked parent directory/i);
    assert.ok(!cliSymParentDb.stderr.includes('SENTINEL55'));

    const cliSymParentEnv = runCli(['cache-audit'], { env: { AGENTRELAY_DB: symParentDb } });
    assert.equal(cliSymParentEnv.status, 1, 'rejects symlinked parent directory on AGENTRELAY_DB');

    const cliSymParentOut = runCli(['cache-audit', '--profile', 'optimized', '--out', path.join(symDir, 'out.json')]);
    assert.equal(cliSymParentOut.status, 1, 'rejects symlinked parent directory on --out');

    const cliSymParentHtml = runCli(['cache-audit', '--profile', 'optimized', '--html', path.join(symDir, 'out.html')]);
    assert.equal(cliSymParentHtml.status, 1, 'rejects symlinked parent directory on --html');

    assert.throws(() => buildCacheAuditReport(symParentDb), /symlinked parent directory/i);

    // 3. Dangling symlink parent also rejected
    const danglingDir = path.join(dir, 'dangling-symdir');
    fs.symlinkSync(path.join(dir, 'nonexistent-target'), danglingDir);
    const cliDangling = runCli(['cache-audit', '--profile', 'optimized', '--out', path.join(danglingDir, 'out.json')]);
    assert.equal(cliDangling.status, 1, 'rejects dangling symlink parent directory');

    // 4. Static verification of Linux /proc/self/fd/ TOCTOU protection in src/cache-audit.mjs
    const auditSrc = fs.readFileSync(path.join(ROOT, 'src', 'cache-audit.mjs'), 'utf8');
    assert.ok(auditSrc.includes('/proc/self/fd/${fd}'), 'uses /proc/self/fd/${fd} on Linux to eliminate TOCTOU');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('v3.4.0 security #6 (LOW): Trojan Source bidi stripped in cleanSecretSafe & \\u206a-\\u206f neutralized in CSV', () => {
  // Bidi override/isolate chars stripped inside cleanSecretSafe (including bidi-split secrets)
  const bidiText = 'safe\u202eevil\u2066iso\u2069';
  const cleaned = cleanSecretSafe(bidiText);
  assert.equal(cleaned, 'safeeviliso');
  assert.doesNotMatch(cleaned, /[\u202a-\u202e\u2066-\u2069]/);

  const bidiSplitSecret = 'sk-ant-\u202eapi03-BIDISECRET123456';
  assert.ok(!cleanSecretSafe(bidiSplitSecret).includes('BIDISECRET123456'));

  const rep = computeCacheAudit({
    rows: [
      {
        workspace: 'ws\u202erev\u2066iso\u2069',
        tier: 'cloud',
        provider: 'anthropic',
        model: 'm\u202dmodel',
        inputTokens: 10_000,
        outputTokens: 500,
        cacheReadTokens: 0,
        actualCostUsd: 0.08,
        createdAt: NOW - HOUR,
      },
    ],
    days: 30,
    nowMs: NOW,
  });
  for (const [name, out] of [
    ['text', formatCacheAuditText(rep)],
    ['json', formatCacheAuditJson(rep)],
    ['md', formatCacheAuditMarkdown(rep)],
    ['csv', formatCacheAuditCsv(rep)],
    ['html', formatCacheAuditHtml(rep)],
  ]) {
    assert.doesNotMatch(out, /[\u202a-\u202e\u2066-\u2069]/, `${name} contains zero bidi override/isolate chars`);
  }

  // \u206a-\u206f format chars cannot bypass CSV formula neutralization
  for (const cp of [0x206a, 0x206b, 0x206c, 0x206d, 0x206e, 0x206f]) {
    const ch = String.fromCharCode(cp);
    const payload = `${ch}=CMD("calc")`;
    assert.equal(isFormulaLike(payload), true, `isFormulaLike catches U+${cp.toString(16)}`);
    assert.ok(csvCell(payload).startsWith('"\''), `csvCell neutralizes U+${cp.toString(16)}=CMD`);
    assert.ok(sanitizeCacheAuditCsvCell(payload).startsWith('"\''), `sanitizeCacheAuditCsvCell neutralizes U+${cp.toString(16)}=CMD`);
  }
});

test('v3.4.0 security #7 (LOW): duplicate CLI flags rejected in cache-audit (HTTP parity)', () => {
  const dupCases = [
    ['cache-audit', '--profile', 'optimized', '--days', '7', '--days', '14'],
    ['cache-audit', '--profile', 'optimized', '--days=7', '--days=14'],
    ['cache-audit', '--profile', 'optimized', '--profile', 'cache-bleed'],
    ['cache-audit', '--profile', 'optimized', '--json', '--json'],
    ['cache-audit', '--profile', 'optimized', '--strict', '--strict'],
  ];
  for (const args of dupCases) {
    const res = runCli(args);
    assert.equal(res.status, 1, `duplicate flags rejected: ${args.join(' ')}`);
    assert.match(res.stderr, /Duplicate flag/i);
  }
});

test('v3.4.0 security #8 (LOW): hub.getLedgerCacheAuditRows() gives HTTP GET /api/cache-audit 100% parity with CLI --db', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v340-parity-'));
  try {
    const dbFile = path.join(dir, 'parity.db');
    const setupHub = createHub({ dbPath: dbFile });
    setupHub.logSavings({
      workspace: 'alpha',
      tier: 'cloud',
      provider: 'anthropic',
      model: 'claude-sonnet-4',
      taskType: 'routine',
      inputTokensEst: 10_000,
      outputTokensEst: 1_000,
      actualCostUsd: 0.04,
      estimatedCloudCostUsd: 0.04,
    });
    setupHub.logSavings({
      workspace: 'alpha',
      tier: 'cloud',
      provider: 'anthropic',
      model: 'claude-opus-4',
      taskType: 'summarize',
      inputTokensEst: 20_000,
      outputTokensEst: 500,
      actualCostUsd: 0.25,
      estimatedCloudCostUsd: 0.25,
    });
    setupHub.close();

    // Add optional cache telemetry columns and populate them
    const rw = new DatabaseSync(dbFile);
    rw.exec('ALTER TABLE savings_ledger ADD COLUMN cache_read_tokens INTEGER DEFAULT 0;');
    rw.exec('ALTER TABLE savings_ledger ADD COLUMN cache_write_tokens INTEGER DEFAULT 0;');
    rw.exec("UPDATE savings_ledger SET cache_read_tokens = 8000, cache_write_tokens = 400 WHERE model = 'claude-sonnet-4';");
    rw.exec("UPDATE savings_ledger SET cache_read_tokens = 1000, cache_write_tokens = 900 WHERE model = 'claude-opus-4';");
    rw.close();

    const hub = createHub({ dbPath: dbFile });
    const srv = await startServer({ hub, host: '127.0.0.1', port: 0, password: '' });
    try {
      const snap = hub.getLedgerCacheAuditRows({
        sinceIso: new Date(Date.now() - 30 * DAY).toISOString(),
        untilIso: new Date(Date.now() + 60_000).toISOString(),
        limit: 100,
      });
      assert.equal(snap.rows.length, 2);
      assert.equal(snap.rows[0].taskType, 'routine');
      assert.equal(snap.rows[0].cacheReadTokens, 8000);
      assert.equal(snap.rows[0].cacheWriteTokens, 400);
      assert.equal(snap.rows[1].taskType, 'summarize');
      assert.equal(snap.rows[1].cacheReadTokens, 1000);
      assert.equal(snap.rows[1].cacheWriteTokens, 900);

      const port = Number(new URL(srv.url).port);
      const httpRes = await rawHttpGet({ port, path: '/api/cache-audit?profile=ledger&days=30' });
      assert.equal(httpRes.status, 200);
      const httpBody = JSON.parse(httpRes.body);
      const dbRep = buildCacheAuditReport(dbFile, { days: 30, appVersion: APP_VERSION });

      assert.equal(httpBody.summary.telemetryMode, 'explicit');
      assert.equal(httpBody.summary.cacheReadTokens, dbRep.summary.cacheReadTokens);
      assert.equal(httpBody.summary.cacheWriteTokens, dbRep.summary.cacheWriteTokens);
      assert.equal(httpBody.summary.effectiveCacheHitRatePct, dbRep.summary.effectiveCacheHitRatePct);
      assert.equal(httpBody.summary.bloatRoutingWasteCents, dbRep.summary.bloatRoutingWasteCents);
      assert.equal(httpBody.summary.recoverableWasteCents, dbRep.summary.recoverableWasteCents);
      assert.equal(httpBody.summary.efficiencyScore, dbRep.summary.efficiencyScore);
      assert.equal(httpBody.summary.grade, dbRep.summary.grade);
    } finally {
      await srv.close();
      hub.close();
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('v3.4.0 security #9 (INFO): safeMd defangs bare URLs & SECRET_VALUE_RE covers expanded credential prefixes', () => {
  // 1. Bare URLs defanged in Markdown output
  const md = formatCacheAuditMarkdown({
    format: CACHE_AUDIT_FORMAT,
    profile: 'ledger',
    workspace: 'visit https://evil.example/phish',
    targetHitRatePct: 65,
    summary: { grade: 'DRIFTING', efficiencyScore: 55, reconciliationOk: true },
    breakdowns: {
      workspaces: [
        {
          workspace: 'http://attacker.test/click',
          requests: 1,
          bloatRequests: 0,
          cacheHitRatePct: 20,
          avgInputToOutputRatio: 5,
          actualSpendUsd: 0.2,
          estimatedCacheSavingsUsd: 0,
          recoverableWasteUsd: 0.1,
          wasteSharePct: 50,
        },
      ],
      models: [],
    },
    recommendations: [
      {
        id: 'URLREC',
        priority: 'MEDIUM',
        title: 'Inspect https://phish.example/login',
        action: 'Do not auto-link http://bad.example/hook',
        estimatedMonthlySavingsUsd: 5,
      },
    ],
  });
  assert.doesNotMatch(md, /https?:\/\//i, 'Markdown defangs bare http(s):// URLs');
  assert.ok(md.includes('http[:]//attacker.test/click'));
  assert.ok(md.includes('https[:]//phish.example/login'));

  // 2. Expanded credential prefixes scrubbed cleanly
  const tokens = [
    'gho_ABCDEFGHIJKLMNOPQRSTUVWXYZ1234',
    'ghu_ABCDEFGHIJKLMNOPQRSTUVWXYZ1234',
    'ghs_ABCDEFGHIJKLMNOPQRSTUVWXYZ1234',
    'ghr_ABCDEFGHIJKLMNOPQRSTUVWXYZ1234',
    'xapp-1-A0123456789-9999999999-abcdef123456',
    'sk_live_TESTSTRIPEKEY1234567890',
    'rk_live_TESTRESTRICTED123456789',
    'glpat-ABCDEFGHIJKLMNOPQRST',
    'hf_ABCDEFGHIJKLMNOPQRSTUVWXYZ1234',
  ];
  for (const tok of tokens) {
    const out1 = redactSecretValues(`prefix ${tok} suffix`);
    const out2 = cleanSecretSafe(`prefix ${tok} suffix`);
    assert.equal(out1, 'prefix [REDACTED] suffix', `redactSecretValues scrubbed ${tok.slice(0, 8)}...`);
    assert.equal(out2, 'prefix [REDACTED] suffix', `cleanSecretSafe scrubbed ${tok.slice(0, 8)}...`);
  }
  // Benign strings must not false-positive
  assert.equal(cleanSecretSafe('my_hf_model_v2'), 'my_hf_model_v2');
  assert.equal(cleanSecretSafe('claude-sonnet-4'), 'claude-sonnet-4');
});
