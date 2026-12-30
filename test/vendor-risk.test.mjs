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
  VENDOR_RISK_CSV_COLUMNS,
  VENDOR_RISK_DEFAULT_DAYS,
  VENDOR_RISK_DEFAULT_MAX_HHI,
  VENDOR_RISK_DEFAULT_MAX_PROVIDER_SHARE,
  VENDOR_RISK_DEFAULT_PROFILE,
  VENDOR_RISK_FORMAT,
  VENDOR_RISK_GRADES,
  VENDOR_RISK_HHI_BANDS,
  VENDOR_RISK_HTML_CSP,
  VENDOR_RISK_HTML_CSS,
  VENDOR_RISK_HTML_STYLE_HASH,
  VENDOR_RISK_MAX_BUCKETS,
  VENDOR_RISK_PROFILES,
  VENDOR_RISK_QUERY_PARAMS,
  VENDOR_RISK_SCHEMA_VERSION,
  buildVendorRiskHtmlReport,
  buildVendorRiskReport,
  classifyHhiBand,
  computeHhi,
  computeVendorRiskAudit,
  escVendorRiskHtml,
  formatVendorRiskCsv,
  formatVendorRiskHtml,
  formatVendorRiskJson,
  formatVendorRiskMarkdown,
  formatVendorRiskText,
  generateSyntheticVendorRiskRows,
  normalizeVendorRiskOptions,
  parseVendorRiskQuery,
  sanitizeVendorRiskCsvCell,
  sanitizeVendorRiskLabel,
} from '../src/vendor-risk.mjs';
import { cleanSecretSafe, cleanWhitespaceSafe } from '../src/anomalies.mjs';
import { csvCell, isFormulaLike, neutralizeFormula } from '../src/csv.mjs';
import { APP_VERSION, createHub } from '../src/hub.mjs';
import { handleMcpRequest } from '../src/mcp.mjs';
import { startServer } from '../src/server.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const CLI_PATH = path.join(ROOT, 'bin', 'agentrelay.mjs');
const HTML_PATH = path.join(ROOT, 'src', 'ui', 'index.html');
const DISK_HTML = fs.readFileSync(HTML_PATH, 'utf8');

const SECTION = 'v360VendorRiskSection';
const SCRIPT_ID = 'v360VendorRiskPanelScript';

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
    });
    hub.logSavings({
      workspace: 'beta',
      tier: 'overflow',
      provider: 'openrouter',
      model: 'qwen/qwen4-35b-a3b',
      inputTokensEst: 8000,
      outputTokensEst: 800,
      actualCostUsd: 0.005,
      estimatedCloudCostUsd: 0.025,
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
/* 1. HHI Math, BigInt Penny Reconciliation & Independence/Privacy Metrics   */
/* ========================================================================= */

test('v3.6.0 math: exact HHI computation & concentration band boundaries', () => {
  assert.equal(computeHhi([]), 0);
  assert.equal(computeHhi([0, 0, -5, NaN]), 0);
  assert.equal(computeHhi([100]), 10_000);
  assert.equal(computeHhi([50, 50]), 5_000);
  assert.equal(computeHhi([25, 25, 25, 25]), 2_500);
  assert.equal(computeHhi([20, 20, 20, 20, 20]), 2_000);
  assert.equal(computeHhi([10, 10, 10, 10, 10, 10, 10, 10]), 1_250);
  // 80/20 split -> 6400 + 400 = 6800
  assert.equal(computeHhi([80n, 20n]), 6_800);
  // Exact BigInt precision on huge micro-USD spend weights
  assert.equal(computeHhi([500_000_000_000_000n, 500_000_000_000_000n]), 5_000);

  assert.equal(classifyHhiBand(0), 'DIVERSIFIED');
  assert.equal(classifyHhiBand(1_499), 'DIVERSIFIED');
  assert.equal(classifyHhiBand(1_500), 'MODERATE');
  assert.equal(classifyHhiBand(2_500), 'MODERATE');
  assert.equal(classifyHhiBand(2_501), 'CONCENTRATED');
  assert.equal(classifyHhiBand(5_000), 'CONCENTRATED');
  assert.equal(classifyHhiBand(5_001), 'SEVERE_LOCKIN');
  assert.equal(classifyHhiBand(10_000), 'SEVERE_LOCKIN');
});

test('v3.6.0 math: provider/model HHI, local independence, ZDR, portability & BigInt penny reconciliation', () => {
  const rows = [
    // 2 local (free, ZDR, portable)
    { workspace: 'ws-a', tier: 'local', provider: 'lm-studio', model: 'qwen3.5-9b', actualCostUsd: 0, createdAt: NOW - HOUR },
    { workspace: 'ws-a', tier: 'local', provider: 'ollama', model: 'qwen3.5-9b', actualCostUsd: 0, createdAt: NOW - HOUR },
    // 2 openrouter overflow ($0.20 each = $0.40, ZDR, portable)
    { workspace: 'ws-a', tier: 'overflow', provider: 'openrouter', model: 'qwen/qwen4-35b-a3b', actualCostUsd: 0.2, createdAt: NOW - HOUR },
    { workspace: 'ws-b', tier: 'overflow', provider: 'openrouter', model: 'qwen/qwen4-35b-a3b', actualCostUsd: 0.2, createdAt: NOW - HOUR },
    // 6 anthropic cloud ($0.60 each = $3.60, non-ZDR, non-portable)
    ...Array.from({ length: 6 }, () => ({
      workspace: 'ws-b',
      tier: 'cloud',
      provider: 'anthropic',
      model: 'claude-opus-4',
      actualCostUsd: 0.6,
      createdAt: NOW - HOUR,
    })),
  ];

  const rep = computeVendorRiskAudit({ rows, nowMs: NOW });
  assert.equal(rep.format, VENDOR_RISK_FORMAT);
  assert.equal(rep.schemaVersion, VENDOR_RISK_SCHEMA_VERSION);
  assert.equal(rep.summary.totalRequests, 10);
  assert.equal(rep.summary.distinctProviders, 3);
  assert.equal(rep.summary.distinctActiveTiers, 3);
  // Request shares: anthropic 60%, local 20%, openrouter 20% -> 3600 + 400 + 400 = 4400
  assert.equal(rep.summary.providerRequestHhi, 4_400);
  assert.equal(rep.summary.providerRequestHhiBand, 'CONCENTRATED');
  // Spend shares: anthropic $3.60 (90%), openrouter $0.40 (10%) -> 8100 + 100 = 8200
  assert.equal(rep.summary.providerSpendHhi, 8_200);
  assert.equal(rep.summary.providerSpendHhiBand, 'SEVERE_LOCKIN');
  assert.equal(rep.summary.topProvider, 'anthropic');
  assert.equal(rep.summary.topProviderSpendSharePct, 90);
  assert.equal(rep.summary.topProviderRequestSharePct, 60);
  assert.equal(rep.summary.localIndependencePct, 20);
  assert.equal(rep.summary.zdrCoveragePct, 40);
  assert.equal(rep.summary.nonZdrCloudRequests, 6);
  assert.equal(rep.summary.portableFallbackCoveragePct, 40);

  // Exact BigInt penny reconciliation
  assert.equal(rep.summary.totalSpendCents, 400);
  assert.equal(rep.summary.topProviderSpendCents, 360);
  assert.equal(rep.summary.otherProvidersSpendCents, 40);
  assert.equal(rep.summary.nonPortableSpendCents, 360);
  assert.equal(rep.summary.portableSpendCents, 40);
  assert.equal(rep.summary.topProviderSpendCents + rep.summary.otherProvidersSpendCents, rep.summary.totalSpendCents);
  assert.equal(rep.summary.portableSpendCents + rep.summary.nonPortableSpendCents, rep.summary.totalSpendCents);
  assert.equal(rep.summary.reconciliationOk, true);
  assert.equal(rep.summary.grade, 'CRITICAL_LOCKIN');
});

test('v3.6.0 math: privacyPolicy override & explicit zdr/portable/fallback flags honored', () => {
  const rows = [
    { workspace: 'priv', tier: 'overflow', provider: 'openrouter', model: 'qwen/qwen4-35b-a3b', actualCostUsd: 0.1, createdAt: NOW - HOUR },
    { workspace: 'priv', tier: 'cloud', provider: 'anthropic', model: 'claude-sonnet-4', actualCostUsd: 0.2, zdr: true, fallbackUsed: true, createdAt: NOW - HOUR },
  ];
  // With denyDataCollection: false, overflow is NOT ZDR, while explicit row.zdr: true IS ZDR
  const rep = computeVendorRiskAudit({
    rows,
    privacyPolicy: { denyDataCollection: false, zdrTiers: [] },
    nowMs: NOW,
  });
  assert.equal(rep.summary.zdrCoveredRequests, 1);
  assert.equal(rep.summary.zdrCoveragePct, 50);
  // Both rows are portable (overflow + fallbackUsed: true)
  assert.equal(rep.summary.portableRequests, 2);
  assert.equal(rep.summary.portableFallbackCoveragePct, 100);
  assert.equal(rep.summary.nonPortableSpendCents, 0);
  assert.equal(rep.summary.reconciliationOk, true);
});

test('v3.6.0 math: extreme scale BigInt clamping preserves safe integers and reconciliationOk === true', () => {
  const hugeRows = Array.from({ length: 120 }, (_, i) => ({
    workspace: 'whale',
    tier: i % 2 === 0 ? 'cloud' : 'overflow',
    provider: i % 2 === 0 ? 'openai' : 'openrouter',
    model: i % 2 === 0 ? 'o3-pro' : 'qwen/qwen4-35b-a3b',
    actualCostUsd: 1e9,
    createdAt: NOW - HOUR,
  }));
  const rep = computeVendorRiskAudit({ rows: hugeRows, nowMs: NOW });
  assert.equal(rep.summary.reconciliationOk, true);
  assert.ok(Number.isSafeInteger(rep.summary.totalSpendCents));
  assert.ok(Number.isSafeInteger(rep.summary.topProviderSpendCents));
  assert.ok(Number.isSafeInteger(rep.summary.nonPortableSpendCents));
  assert.equal(rep.summary.topProviderSpendCents + rep.summary.otherProvidersSpendCents, rep.summary.totalSpendCents);
  assert.equal(rep.summary.portableSpendCents + rep.summary.nonPortableSpendCents, rep.summary.totalSpendCents);
});

/* ========================================================================= */
/* 2. Synthetic Profiles & 2,000-Key / Top-50 Bucket Caps                    */
/* ========================================================================= */

test('v3.6.0 profiles: balanced (DIVERSIFIED), multi-provider (CONCENTRATED), single-vendor-lockin (CRITICAL_LOCKIN) & empty ledger', () => {
  const balA = computeVendorRiskAudit({ profile: 'balanced', days: 30, nowMs: NOW });
  const balB = computeVendorRiskAudit({ profile: 'balanced', days: 30, nowMs: NOW });
  assert.deepEqual(balA, balB, 'synthetic profiles are 100% deterministic');
  assert.equal(balA.summary.grade, 'DIVERSIFIED');
  assert.ok(balA.summary.providerRequestHhi < 1_500);
  assert.ok(balA.summary.providerSpendHhi < 1_500);
  assert.equal(balA.summary.reconciliationOk, true);

  const mp = computeVendorRiskAudit({ profile: 'multi-provider', days: 30, nowMs: NOW });
  assert.equal(mp.summary.grade, 'CONCENTRATED');
  assert.equal(mp.summary.distinctProviders, 5);
  assert.equal(mp.summary.reconciliationOk, true);

  const sv = computeVendorRiskAudit({ profile: 'single-vendor-lockin', days: 30, nowMs: NOW });
  assert.equal(sv.summary.grade, 'CRITICAL_LOCKIN');
  assert.ok(sv.summary.providerSpendHhi > 8_000);
  assert.ok(sv.summary.providerRequestHhi > 8_000);
  assert.ok(sv.summary.lockInRiskScore >= 85);
  assert.equal(sv.summary.topProvider, 'openai');
  assert.equal(sv.summary.reconciliationOk, true);
  assert.ok(sv.recommendations.some((r) => r.priority === 'CRITICAL'));

  const empty = computeVendorRiskAudit({ rows: [], nowMs: NOW });
  assert.equal(empty.summary.totalRequests, 0);
  assert.equal(empty.summary.grade, 'DIVERSIFIED');
  assert.equal(empty.summary.lockInRiskScore, 0);
  assert.equal(empty.summary.reconciliationOk, true);
});

test('v3.6.0 caps: 2,000-key bucket cap rolls overflow into (other) & top-50 display sets truncated flags', () => {
  const rows = [];
  for (let i = 0; i < 2_050; i++) {
    rows.push({
      workspace: `ws-${String(i).padStart(4, '0')}`,
      tier: 'cloud',
      provider: `prov-${String(i).padStart(4, '0')}`,
      model: `mdl-${String(i).padStart(4, '0')}`,
      actualCostUsd: 0.01,
      createdAt: NOW - HOUR,
    });
  }
  const rep = computeVendorRiskAudit({ rows, nowMs: NOW });
  assert.equal(rep.breakdowns.providers.length, VENDOR_RISK_MAX_BUCKETS);
  assert.equal(rep.breakdowns.models.length, VENDOR_RISK_MAX_BUCKETS);
  assert.equal(rep.breakdowns.workspaces.length, VENDOR_RISK_MAX_BUCKETS);
  assert.equal(rep.breakdowns.providersTruncated, true);
  assert.equal(rep.breakdowns.modelsTruncated, true);
  assert.equal(rep.breakdowns.workspacesTruncated, true);
  // Overflow bucket `(other)` accumulates the remaining 50 rows ($0.50) so it sorts #1
  assert.equal(rep.breakdowns.providers[0].provider, '(other)');
  assert.equal(rep.breakdowns.providers[0].requests, 50);
  assert.equal(rep.summary.reconciliationOk, true);
});

/* ========================================================================= */
/* 3. Strict Validation & Query Allowlist                                    */
/* ========================================================================= */

test('v3.6.0 validation: days/window/since/until calendar rollover, bidi & threshold bounds', () => {
  assert.equal(normalizeVendorRiskOptions().days, VENDOR_RISK_DEFAULT_DAYS);
  assert.equal(normalizeVendorRiskOptions({ window: '14d' }).days, 14);
  assert.equal(normalizeVendorRiskOptions({ maxProviderShare: 50, maxHhi: 2500 }).maxHhi, 2500);

  assert.throws(() => normalizeVendorRiskOptions({ days: 7, window: '7d' }), /either days or window/);
  assert.throws(() => normalizeVendorRiskOptions({ days: 0 }), /between 1 and 90/);
  assert.throws(() => normalizeVendorRiskOptions({ days: 91 }), /between 1 and 90/);
  assert.throws(() => normalizeVendorRiskOptions({ since: '2026-02-30' }), /valid calendar date/);
  assert.throws(() => normalizeVendorRiskOptions({ until: '2026-04-31' }), /valid calendar date/);
  assert.throws(() => normalizeVendorRiskOptions({ since: '2026-12-20', until: '2026-12-10' }), /earlier than or equal/);
  assert.throws(() => normalizeVendorRiskOptions({ since: '2024-01-01', until: '2026-12-01' }), /366 days/);
  assert.throws(() => normalizeVendorRiskOptions({ profile: 'evil' }), /profile must be one of/);
  assert.throws(() => normalizeVendorRiskOptions({ maxProviderShare: 9 }), /between 10 and 100/);
  assert.throws(() => normalizeVendorRiskOptions({ maxProviderShare: 101 }), /between 10 and 100/);
  assert.throws(() => normalizeVendorRiskOptions({ maxHhi: 999 }), /between 1000 and 10000/);
  assert.throws(() => normalizeVendorRiskOptions({ maxHhi: 10001 }), /between 1000 and 10000/);

  for (const badWs of ['ws\u202eevil', 'ws\u2066evil', 'ws\x07bell', 'ws\ninj']) {
    assert.throws(() => normalizeVendorRiskOptions({ workspace: badWs }), /printable characters only/i);
    assert.throws(() => parseVendorRiskQuery(new URLSearchParams({ workspace: badWs })), /printable characters only/i);
  }

  // Strict query allowlist: unknown, duplicate, blank, prototype keys -> 400 zero reflection
  assert.throws(
    () => parseVendorRiskQuery(new URLSearchParams({ EVIL_TOK_999: '1' })),
    (e) => e.statusCode === 400 && !e.message.includes('EVIL_TOK_999')
  );
  assert.throws(
    () => parseVendorRiskQuery(new URLSearchParams([['profile', 'balanced'], ['profile', 'ledger']])),
    (e) => e.statusCode === 400 && /only be given once/.test(e.message)
  );
  assert.throws(
    () => parseVendorRiskQuery(new URLSearchParams({ maxHhi: '   ' })),
    (e) => e.statusCode === 400 && /must not be blank/.test(e.message)
  );
  assert.throws(
    () => parseVendorRiskQuery(new URLSearchParams([['__proto__', 'pollute']])),
    (e) => e.statusCode === 400
  );
});

/* ========================================================================= */
/* 4. Hardened Security Regression Suite Across All 5 Renderers              */
/* ========================================================================= */

test('v3.6.0 security: mid-token \\r/\\n/\\t, zero-width/bidi, C1 OSC/DCS, matrix ;api_key=, #fragment & 1https:// scrubbed across all 5 renderers', () => {
  const splitKey = 'sk-proj-AAAA\nBBBB_MIDTOKEN_LEAK99';
  const zwKey = 'sk-\u200bproj-\u200eZW_SECRET_LEAK88';
  const matrixUrl = 'https://api.example.test/v1;api_key=MATRIXTKN77/run#token=FRAGSECRET66';
  const weirdSchemeUrl = '1https://admin:PASS55@evil.example/path';
  const oscSeq = '\u009d0;EVIL_OSC\u009c\u001bPbad_dcs\u001b\\clean-ws';

  const dirtyRows = [
    {
      workspace: `${oscSeq} ${splitKey}`,
      tier: 'cloud',
      provider: 'anthropic',
      model: `${zwKey} ${matrixUrl} ${weirdSchemeUrl}`,
      actualCostUsd: 0.25,
      createdAt: NOW - HOUR,
    },
  ];
  const rep = computeVendorRiskAudit({ rows: dirtyRows, nowMs: NOW, appVersion: APP_VERSION });

  const outputs = [
    ['text', formatVendorRiskText(rep)],
    ['json', formatVendorRiskJson(rep)],
    ['md', formatVendorRiskMarkdown(rep)],
    ['csv', formatVendorRiskCsv(rep)],
    ['html', formatVendorRiskHtml(rep)],
  ];
  for (const [name, out] of outputs) {
    assert.ok(!out.includes('MIDTOKEN_LEAK99'), `${name} scrubs mid-token newline secret tail`);
    assert.ok(!out.includes('ZW_SECRET_LEAK88'), `${name} scrubs zero-width split secret`);
    assert.ok(!out.includes('MATRIXTKN77'), `${name} scrubs RFC 3986 matrix ;api_key=`);
    assert.ok(!out.includes('FRAGSECRET66'), `${name} scrubs #fragment token`);
    assert.ok(!out.includes('PASS55'), `${name} scrubs 1https:// userinfo`);
    assert.ok(!out.includes('EVIL_OSC'), `${name} strips C1 OSC`);
    assert.ok(!out.includes('bad_dcs'), `${name} strips DCS`);
    assert.doesNotMatch(
      out,
      /[\u00ad\u034f\u061c\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]/,
      `${name} has zero invisible/bidi formatters`
    );
  }
});

test('v3.6.0 security: Markdown URL + bare www. defanging & safeMdCode escapes \\ before |', () => {
  const md = formatVendorRiskMarkdown({
    format: VENDOR_RISK_FORMAT,
    profile: 'ledger',
    workspace: 'ws\\|break https://phish.example/a www.bare-phish.example/b',
    thresholds: { maxProviderShare: 60, maxHhi: 3500 },
    summary: { grade: 'DIVERSIFIED', lockInRiskScore: 10, reconciliationOk: true, topProvider: 'prov\\|x', topModel: 'www.mdl.example/v1' },
    breakdowns: {
      providers: [
        {
          provider: 'prov\\|pipe',
          concentrationLevel: 'LOW',
          requests: 1,
          requestSharePct: 100,
          spendUsd: 0.01,
          spendSharePct: 100,
          hhiRequestContribution: 10000,
          hhiSpendContribution: 10000,
          zdrCoveragePct: 100,
          portableCoveragePct: 100,
        },
      ],
      models: [
        {
          model: 'mdl\\|pipe https://evil.example/m',
          provider: 'prov',
          tier: 'cloud',
          requests: 1,
          requestSharePct: 100,
          spendUsd: 0.01,
          spendSharePct: 100,
          portable: true,
          zdrCovered: true,
        },
      ],
      workspaces: [
        {
          workspace: 'visit www.ws-evil.example/x',
          grade: 'DIVERSIFIED',
          requests: 1,
          distinctProviders: 1,
          topProvider: 'prov',
          topProviderSharePct: 100,
          providerRequestHhi: 10000,
          providerSpendHhi: 10000,
          localIndependencePct: 0,
          zdrCoveragePct: 100,
          spendUsd: 0.01,
        },
      ],
    },
    recommendations: [
      { id: 'R1', priority: 'LOW', title: 'Check www.rec-evil.example', action: 'Never open https://bad.example/z' },
    ],
  });
  assert.ok(!/https?:\/\//i.test(md), 'all http(s):// URLs defanged in Markdown');
  assert.ok(!/(?<![a-z0-9_.-])www\./i.test(md), 'all bare www. autolinks defanged in Markdown');
  assert.ok(md.includes('`prov\\\\\\|pipe`'), 'safeMdCode escapes \\ before | to prevent GFM table breakout');
  assert.ok(md.includes('www[.]bare-phish.example/b'));
  assert.ok(md.includes('www[.]ws-evil.example/x'));
  assert.ok(md.includes('www[.]rec-evil.example'));
});

test('v3.6.0 security: CSV formula neutralization (=, +, -, @, |, \\t, \\r, \\u205f-\\u206f, bidi)', () => {
  const payloads = [
    '=CMD|"/C calc"!A0',
    '+SUM(1,2)',
    '-1+1',
    '@SUM(A1:A2)',
    '|calc',
    '  |calc',
    '\uff5ccalc',
    '\t=1+1',
    '\r+1',
    '\u2060=EVIL()',
    '\u202e=BIDI()',
  ];
  for (const p of payloads) {
    const cell = sanitizeVendorRiskCsvCell(p);
    assert.ok(cell.startsWith('"\''), `neutralized formula cell: ${JSON.stringify(p)} -> ${cell}`);
  }
  assert.equal(isFormulaLike('|calc'), true);
  assert.equal(neutralizeFormula('|calc'), "'|calc");
  assert.equal(csvCell('|calc'), `"'|calc"`);

  const csv = formatVendorRiskCsv(computeVendorRiskAudit({ profile: 'multi-provider', days: 30, nowMs: NOW }));
  assert.ok(csv.endsWith('\r\n'));
  const header = csv.split('\r\n')[0].split(',').map((s) => s.replace(/^"|"$/g, ''));
  assert.deepEqual(header, [...VENDOR_RISK_CSV_COLUMNS]);
});

test('v3.6.0 security: airgapped HTML report SHA-256 CSP, bounded SVG coords, zero scripts/forms/style/URLs', () => {
  const computedHash = `sha256-${crypto.createHash('sha256').update(VENDOR_RISK_HTML_CSS, 'utf8').digest('base64')}`;
  assert.equal(VENDOR_RISK_HTML_STYLE_HASH, computedHash);
  assert.ok(VENDOR_RISK_HTML_CSP.includes(`style-src '${computedHash}'`));
  assert.ok(VENDOR_RISK_HTML_CSP.includes("script-src 'none'"));

  const hostileReport = {
    format: VENDOR_RISK_FORMAT,
    profile: 'multi-provider',
    workspace: '<script>alert(1)</script> https://evil.example/x',
    generatedAt: new Date(NOW).toISOString(),
    appVersion: APP_VERSION,
    days: 30,
    thresholds: { maxProviderShare: NaN, maxHhi: Infinity },
    summary: {
      grade: 'CRITICAL_LOCKIN" onclick="alert(1)',
      lockInRiskScore: Infinity,
      providerSpendHhi: 99999,
      providerRequestHhi: -50,
      reconciliationOk: true,
    },
    breakdowns: {
      providers: [
        {
          provider: '<img src=x onerror=alert(1)>',
          concentrationLevel: 'CRITICAL',
          requests: 10,
          requestSharePct: NaN,
          spendUsd: Infinity,
          spendSharePct: 99999,
          hhiRequestContribution: 10000,
          hhiSpendContribution: 10000,
          zdrCoveragePct: 0,
          portableCoveragePct: 0,
          distinctModels: 1,
          dominantTier: 'cloud',
        },
      ],
      models: [],
      workspaces: [],
    },
    recommendations: [{ id: 'R1', priority: 'CRITICAL', title: '<b>Fix</b>', action: 'https://bad.example/y' }],
  };
  const html = formatVendorRiskHtml(hostileReport);
  assert.ok(html.includes(`content="${VENDOR_RISK_HTML_CSP}"`));
  assert.ok(html.includes('id="vendorRiskChart"'));
  assert.doesNotMatch(html, /<script\b/i, 'zero <script>');
  assert.doesNotMatch(html, /<form\b/i, 'zero <form>');
  assert.doesNotMatch(html, /<[^>]*\son[a-z]+\s*=/i, 'zero inline event handlers on tags');
  assert.doesNotMatch(html, /<[^>]*\sstyle\s*=/i, 'zero inline style= on tags');
  assert.doesNotMatch(html, /https?:\/\//i, 'zero external URLs');
  assert.doesNotMatch(html, /\b(?:NaN|Infinity)\b/, 'zero NaN/Infinity in SVG coordinates');
  assert.equal(escVendorRiskHtml('<b>https://x.test</b>').includes('https[:]//'), true);
});

/* ========================================================================= */
/* 5. CLI & File-System Security Tests                                       */
/* ========================================================================= */

test('v3.6.0 CLI: --profile, --format text|json|md|csv|html, --out, --html, --strict & 0o600 perms', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v360-cli-'));
  try {
    // --strict exits 2 on CRITICAL_LOCKIN, 0 on balanced & multi-provider
    const critRes = runCli(['vendor-risk', '--profile', 'single-vendor-lockin', '--json', '--strict']);
    assert.equal(critRes.status, 2, `CRITICAL_LOCKIN under --strict must exit 2: ${critRes.stderr}`);
    const critJson = JSON.parse(critRes.stdout);
    assert.equal(critJson.format, VENDOR_RISK_FORMAT);
    assert.equal(critJson.summary.grade, 'CRITICAL_LOCKIN');
    assert.equal(critJson.summary.reconciliationOk, true);

    const balRes = runCli(['vendor-risk', '--profile', 'balanced', '--strict']);
    assert.equal(balRes.status, 0);
    assert.match(balRes.stdout, /Grade: DIVERSIFIED/);

    const mpRes = runCli(['vendor-risk', '--profile', 'multi-provider', '--strict']);
    assert.equal(mpRes.status, 0);
    assert.match(mpRes.stdout, /Grade: CONCENTRATED/);

    // All 5 formats
    const mdRes = runCli(['vendor-risk', '--profile', 'multi-provider', '--format', 'md']);
    assert.equal(mdRes.status, 0);
    assert.match(mdRes.stdout, /^# AgentRelay AI FinOps Provider-Concentration/);

    const csvRes = runCli(['vendor-risk', '--profile', 'multi-provider', '--format', 'csv']);
    assert.equal(csvRes.status, 0);
    assert.match(csvRes.stdout, /"scope_type","scope_name"/);

    // --html writes airgapped SVG HTML with 0o600 perms
    const htmlOut = path.join(dir, 'vendor-risk.html');
    const htmlRes = runCli(['vendor-risk', '--profile', 'multi-provider', '--html', htmlOut]);
    assert.equal(htmlRes.status, 0);
    assert.ok(fs.existsSync(htmlOut));
    assert.ok(fs.readFileSync(htmlOut, 'utf8').includes('id="vendorRiskChart"'));
    if (process.platform !== 'win32') {
      assert.equal(fs.statSync(htmlOut).mode & 0o777, 0o600, '--html written with 0o600 perms');
    }

    // --out writes JSON with 0o600 perms
    const jsonOut = path.join(dir, 'vendor-risk.json');
    const outRes = runCli(['vendor-risk', '--profile', 'balanced', '--format', 'json', '--out', jsonOut]);
    assert.equal(outRes.status, 0);
    assert.equal(JSON.parse(fs.readFileSync(jsonOut, 'utf8')).format, VENDOR_RISK_FORMAT);
    if (process.platform !== 'win32') {
      assert.equal(fs.statSync(jsonOut).mode & 0o777, 0o600, '--out written with 0o600 perms');
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('v3.6.0 CLI security: duplicate flags, zero reflection, bidi, symlink parents, /dev/null, chmod 444 DB, fail-closed AGENTRELAY_DB, corrupt DB & WAL sidecar', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v360-sec-'));
  try {
    // Unknown flag -> zero raw token reflection
    const unk = runCli(['vendor-risk', '--EVIL_SECRET_FLAG_777=1']);
    assert.equal(unk.status, 1);
    assert.ok(!unk.stderr.includes('EVIL_SECRET_FLAG_777'));

    // Duplicate flag rejected
    const dup = runCli(['vendor-risk', '--profile', 'balanced', '--profile', 'multi-provider']);
    assert.equal(dup.status, 1);
    assert.match(dup.stderr, /Duplicate flag/i);

    // Bidi rejection in --out, --html, --db
    assert.equal(runCli(['vendor-risk', '--profile', 'balanced', '--out', path.join(dir, 'r\u202e.json')]).status, 1);
    assert.equal(runCli(['vendor-risk', '--profile', 'balanced', '--html', path.join(dir, 'r\u2066.html')]).status, 1);
    assert.equal(runCli(['vendor-risk', '--db', path.join(dir, 'd\u202e.db')]).status, 1);

    // Missing explicit --db fails closed and never creates file
    const missingDb = path.join(dir, 'MISSING_DB_SENTINEL42.db');
    const rMiss = runCli(['vendor-risk', '--db', missingDb, '--strict']);
    assert.equal(rMiss.status, 1);
    assert.match(rMiss.stderr, /Database file not found/i);
    assert.ok(!rMiss.stderr.includes('MISSING_DB_SENTINEL42'));
    assert.equal(fs.existsSync(missingDb), false);

    // Missing AGENTRELAY_DB fails closed under --strict and never creates file
    const missingEnvDb = path.join(dir, 'ENVFAILCLOSED88.db');
    const rEnv = runCli(['vendor-risk', '--strict'], { env: { AGENTRELAY_DB: missingEnvDb } });
    assert.equal(rEnv.status, 1);
    assert.match(rEnv.stderr, /Database file not found/i);
    assert.ok(!rEnv.stderr.includes('ENVFAILCLOSED88'));
    assert.equal(fs.existsSync(missingEnvDb), false);

    // Corrupt non-SQLite DB fails closed under --strict (exit 1, zero path reflection)
    const corruptDb = path.join(dir, 'corrupt-CORRUPT99.db');
    fs.writeFileSync(corruptDb, 'NOT A VALID SQLITE FILE!!!', 'utf8');
    const rCorrupt = runCli(['vendor-risk', '--db', corruptDb, '--strict']);
    assert.equal(rCorrupt.status, 1);
    assert.match(rCorrupt.stderr, /Unable to read SQLite ledger database/);
    assert.ok(!rCorrupt.stderr.includes('CORRUPT99'));

    // Non-regular file /dev/null rejected
    if (process.platform !== 'win32' && fs.existsSync('/dev/null')) {
      const rDevNull = runCli(['vendor-risk', '--db', '/dev/null']);
      assert.equal(rDevNull.status, 1);
      assert.match(rDevNull.stderr, /non-regular file/i);
    }

    // Symlink parent rejected for --out and --db
    if (process.platform !== 'win32') {
      const realSub = path.join(dir, 'real-sub');
      const linkSub = path.join(dir, 'link-sub');
      fs.mkdirSync(realSub);
      fs.symlinkSync(realSub, linkSub);
      const rSymOut = runCli(['vendor-risk', '--profile', 'balanced', '--out', path.join(linkSub, 'out.json')]);
      assert.equal(rSymOut.status, 1);
      assert.match(rSymOut.stderr, /symlinked parent/i);

      // chmod 444 read-only DB works cleanly
      const roDb = path.join(dir, 'readonly.db');
      const hub = createHub({ dbPath: roDb });
      hub.logSavings({ workspace: 'ro', tier: 'local', provider: 'lm-studio', model: 'qwen3.5-9b', actualCostUsd: 0 });
      hub.close();
      for (const suf of ['-wal', '-shm']) {
        if (fs.existsSync(`${roDb}${suf}`)) fs.unlinkSync(`${roDb}${suf}`);
      }
      fs.chmodSync(roDb, 0o444);
      try {
        const rRo = runCli(['vendor-risk', '--db', roDb, '--json']);
        assert.equal(rRo.status, 0, rRo.stderr);
        const roJson = JSON.parse(rRo.stdout);
        assert.equal(roJson.summary.totalRequests, 1);
        assert.equal(roJson.summary.localIndependencePct, 100);
      } finally {
        fs.chmodSync(roDb, 0o644);
      }

      // Unsafe symlinked -wal sidecar fails closed
      const walDb = path.join(dir, 'wal-target.db');
      const h2 = createHub({ dbPath: walDb });
      h2.close();
      if (fs.existsSync(`${walDb}-wal`)) fs.unlinkSync(`${walDb}-wal`);
      fs.symlinkSync('/etc/hosts', `${walDb}-wal`);
      assert.throws(() => buildVendorRiskReport(walDb, {}, { now: () => NOW }), /unsafe WAL sidecar/);
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

/* ========================================================================= */
/* 6. REST API & hub.getLedgerVendorRiskRows() Parity                        */
/* ========================================================================= */

test('v3.6.0 REST API: GET /api/vendor-risk auth gate, loopback Host guard, strict allowlist 400 & security headers', async () => {
  await withServer({ password: 'secret-password-360', seed: true }, async (srv) => {
    const port = new URL(srv.url).port;

    // 401 when unauthenticated
    const unauth = await rawHttpGet({ port, path: '/api/vendor-risk?profile=balanced' });
    assert.equal(unauth.status, 401);

    // 403 on non-loopback Host header
    const badHost = await rawHttpGet({
      port,
      path: '/api/vendor-risk?profile=balanced',
      headers: { Host: 'evil.example.com', Authorization: 'Bearer secret-password-360' },
    });
    assert.equal(badHost.status, 403);

    // 400 on unknown param (zero reflection)
    const badParam = await rawHttpGet({
      port,
      path: '/api/vendor-risk?UNKNOWN_SECRET_XYZ=1',
      headers: { Authorization: 'Bearer secret-password-360' },
    });
    assert.equal(badParam.status, 400);
    assert.ok(!badParam.body.includes('UNKNOWN_SECRET_XYZ'));

    // 200 on valid authenticated request with security headers
    const okRes = await rawHttpGet({
      port,
      path: '/api/vendor-risk?profile=single-vendor-lockin&maxProviderShare=50&maxHhi=3000',
      headers: { Authorization: 'Bearer secret-password-360' },
    });
    assert.equal(okRes.status, 200);
    assert.equal(okRes.headers['x-content-type-options'], 'nosniff');
    assert.match(String(okRes.headers['cache-control'] || ''), /no-store/);
    const body = JSON.parse(okRes.body);
    assert.equal(body.format, VENDOR_RISK_FORMAT);
    assert.equal(body.appVersion, APP_VERSION);
    assert.equal(body.summary.grade, 'CRITICAL_LOCKIN');
    assert.equal(body.thresholds.maxProviderShare, 50);
    assert.equal(body.thresholds.maxHhi, 3000);
  });
});

test('v3.6.0 parity: single getLedgerVendorRiskRows in hub.mjs, PRAGMA query_only restored & 100% HTTP/CLI DB parity', async () => {
  const hubSrc = fs.readFileSync(path.join(ROOT, 'src', 'hub.mjs'), 'utf8');
  const declMatches = hubSrc.match(/function\s+getLedgerVendorRiskRows\s*\(/g) || [];
  assert.equal(declMatches.length, 1, 'src/hub.mjs must declare getLedgerVendorRiskRows exactly once');

  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v360-parity-'));
  try {
    const dbFile = path.join(dir, 'parity.db');
    const hub = createHub({ dbPath: dbFile });
    hub.setPrivacyPolicy({ denyDataCollection: true, zdrTiers: ['overflow'] });
    hub.close();

    const rawDb = new DatabaseSync(dbFile);
    rawDb.exec('ALTER TABLE savings_ledger ADD COLUMN zdr INTEGER;');
    rawDb.exec('ALTER TABLE savings_ledger ADD COLUMN portable INTEGER;');
    const ins = rawDb.prepare(
      `INSERT INTO savings_ledger (workspace, tier, provider, model, task_type, input_tokens_est, output_tokens_est, actual_cost_usd, estimated_cloud_cost_usd, fallback, zdr, portable, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    );
    const ts = new Date(NOW - HOUR).toISOString();
    ins.run('ws-1', 'local', 'lm-studio', 'qwen3.5-9b', 'routine', 1000, 200, 0, 0.01, 0, 1, 1, ts);
    ins.run('ws-1', 'overflow', 'openrouter', 'qwen/qwen4-35b-a3b', 'extract', 4000, 600, 0.02, 0.05, 0, null, null, ts);
    ins.run('ws-2', 'cloud', 'anthropic', 'claude-opus-4', 'code', 8000, 900, 0.08, 0.08, 0, 1, 0, ts);
    rawDb.close();

    const hub2 = createHub({ dbPath: dbFile });
    try {
      const viaHub = buildVendorRiskReport(hub2, { days: 30, appVersion: APP_VERSION }, { now: () => NOW });
      const viaPath = buildVendorRiskReport(dbFile, { days: 30, appVersion: APP_VERSION }, { now: () => NOW });
      assert.deepEqual(viaHub.summary, viaPath.summary, 'hub and file-path loaders match 100%');
      assert.equal(viaHub.summary.totalRequests, 3);
      assert.equal(viaHub.summary.zdrCoveredRequests, 3);
      assert.equal(viaHub.summary.portableRequests, 2);

      // PRAGMA query_only must be restored so subsequent hub writes succeed
      hub2.logSavings({ workspace: 'after-read', tier: 'local', provider: 'lm-studio', model: 'qwen3.5-9b', actualCostUsd: 0 });
    } finally {
      hub2.close();
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

/* ========================================================================= */
/* 7. UI Static Check & VM Sandbox                                           */
/* ========================================================================= */

test('v3.6.0 UI static & VM sandbox: #v360VendorRiskSection & #v360VendorRiskPanelScript — zero innerHTML/on*/style/nonce, JSON null guard & HTTP 401 clear', async () => {
  const secRe = new RegExp(`<section[^>]*id="${SECTION}"[\\s\\S]*?<\\/section>`);
  const secMatch = DISK_HTML.match(secRe);
  assert.ok(secMatch, `#${SECTION} present in src/ui/index.html`);
  const secHtml = secMatch[0];
  assert.doesNotMatch(secHtml, /<form\b/i, 'zero new <form> in section');
  assert.doesNotMatch(secHtml, /\son[a-z]+\s*=/i, 'zero inline event handlers');
  assert.doesNotMatch(secHtml, /\sstyle\s*=/i, 'zero inline style=');

  // Verify comment above #v360VendorRiskSection and preserved comment above #v350SloSection
  const v360Idx = DISK_HTML.indexOf('#v360VendorRiskSection');
  const v350Idx = DISK_HTML.indexOf('#v350SloSection');
  assert.ok(v360Idx > 0 && v350Idx > v360Idx);
  const beforeV360 = DISK_HTML.slice(Math.max(0, v360Idx - 320), v360Idx);
  assert.match(beforeV360, /<!--\s*v3\.6\.0:.*GET \/api\/vendor-risk/);

  const scriptRe = new RegExp(`<script id="${SCRIPT_ID}">([\\s\\S]*?)<\\/script>`);
  const scriptMatch = DISK_HTML.match(scriptRe);
  assert.ok(scriptMatch, `#${SCRIPT_ID} script present and nonce-free on disk`);
  const scriptBody = scriptMatch[1];
  assert.doesNotMatch(scriptBody, /\binnerHTML\b/, 'zero innerHTML');
  assert.doesNotMatch(scriptBody, /\bouterHTML\b/, 'zero outerHTML');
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
    'v360VrProfile',
    'v360VrMaxShare',
    'v360VrMaxHhi',
    'v360VrRunBtn',
    'v360VrError',
    'v360VrGradeBadge',
    'v360VrScorePill',
    'v360VrSpendHhiPill',
    'v360VrReqHhiPill',
    'v360VrReconPill',
    'v360VrMeta',
    'v360KpiSpendHhi',
    'v360KpiSpendHhiNote',
    'v360KpiTopProv',
    'v360KpiTopProvNote',
    'v360KpiLocal',
    'v360KpiLocalNote',
    'v360KpiZdr',
    'v360KpiZdrNote',
    'v360KpiPortable',
    'v360KpiPortableNote',
    'v360KpiNonPort',
    'v360KpiNonPortNote',
    'v360VrRows',
    'v360VrRecs',
  ]) {
    makeEl('div', id);
  }
  const profEl = elements.get('v360VrProfile');
  profEl.dataset.changeAction = 'v360-vr-profile';
  profEl.value = 'single-vendor-lockin';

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

  const changeHandler = listeners.get('change');
  changeHandler({ target: profEl });
  await flush();
  assert.equal(pendingFetches.length, 2);

  // Resolve 2nd fetch with adversarial payload (prototype keys, NaN, null entries)
  pendingFetches[1].resolve({
    ok: true,
    status: 200,
    text: async () =>
      JSON.stringify({
        format: VENDOR_RISK_FORMAT,
        profile: '__proto__',
        summary: {
          grade: 'constructor',
          lockInRiskScore: NaN,
          providerSpendHhi: 9500,
          providerRequestHhi: 8200,
          reconciliationOk: true,
          totalRequests: 20,
          topProvider: 'openai',
          topProviderSharePct: 95,
          localIndependencePct: 5,
          zdrCoveragePct: 10,
          portableFallbackCoveragePct: 10,
          nonPortableSpendUsd: 1.5,
          nonPortableSpendSharePct: 95,
          totalSpendUsd: 1.58,
        },
        breakdowns: {
          providers: [
            null,
            {
              provider: '<img src=x onerror=alert(1)>',
              dominantTier: 'cloud',
              distinctModels: 2,
              concentrationLevel: 'CRITICAL',
              requests: 18,
              requestSharePct: 90,
              spendUsd: 1.5,
              spendSharePct: 95,
              hhiRequestContribution: 8100,
              hhiSpendContribution: 9025,
              zdrCoveragePct: 0,
              portableCoveragePct: 0,
            },
          ],
        },
        recommendations: [null, { priority: '__proto__', title: 'Diversify', action: 'Add backup' }],
      }),
  });
  await flush();
  await flush();
  assert.equal(elements.get('v360VrGradeBadge').textContent, 'DIVERSIFIED');
  assert.equal(elements.get('v360VrRows').children.length, 1);

  // Stale 1st fetch fails with JSON null -> ignored
  pendingFetches[0].resolve({ ok: false, status: 500, text: async () => 'null' });
  await flush();
  assert.equal(elements.get('v360VrError').classList.contains('hidden'), true);

  // 401 clears error box, rows, recs, KPIs & shows unlock prompt
  changeHandler({ target: profEl });
  await flush();
  pendingFetches[2].resolve({ ok: false, status: 401, text: async () => '{"error":"Authentication required"}' });
  await flush();
  await flush();
  assert.equal(elements.get('v360VrError').classList.contains('hidden'), true);
  assert.match(elements.get('v360VrMeta').textContent, /Unlock the board/i);
  assert.equal(elements.get('v360VrRows').children.length, 0, '401 clears #v360VrRows');
  assert.equal(elements.get('v360VrRecs').children.length, 0, '401 clears #v360VrRecs');
  assert.equal(elements.get('v360VrGradeBadge').textContent, 'LOCKED', '401 resets grade badge');
  assert.equal(elements.get('v360KpiSpendHhi').textContent, '—', '401 clears KPI text');
  assert.equal(elements.get('v360KpiTopProv').textContent, '—', '401 clears top provider KPI');
  assert.equal(elements.get('v360KpiNonPort').textContent, '—', '401 clears non-portable KPI');
  assert.equal(elements.get(SECTION).dataset.loaded, undefined, '401 clears loaded state');

  // Non-Element event.target (null or text node without .closest) never throws
  const clickHandler = listeners.get('click');
  assert.doesNotThrow(() => clickHandler({ target: null }));
  assert.doesNotThrow(() => clickHandler({ target: { nodeType: 3 } }));
  assert.doesNotThrow(() => changeHandler({ target: null }));
  assert.doesNotThrow(() => changeHandler({ target: { nodeType: 3 } }));
});

/* ========================================================================= */
/* 8. Headless Chrome Verification (Dashboard Card + file:// SVG HTML)       */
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
  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v360-chrome-'));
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

test('v3.6.0 headless Chrome: #v360VendorRiskSection dashboard card — profiles, HHI caps, KPIs & provider table, zero CSP/console/404/XSS', { timeout: 90_000 }, async (t) => {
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
          grade: document.getElementById('v360VrGradeBadge').textContent,
          rows: document.querySelectorAll('#v360VrRows tr[data-vr-provider]').length,
          recs: document.querySelectorAll('#v360VrRecs li').length,
          errorHidden: document.getElementById('v360VrError').classList.contains('hidden'),
          noFormsOrStyle: document.querySelectorAll('#${SECTION} form, #${SECTION} [style]').length,
          noInjectedImg: document.querySelectorAll('#${SECTION} img').length,
        })`);
      };

      const initial = await waitLoaded(
        '/api/vendor-risk?profile=ledger&maxProviderShare=60&maxHhi=3500',
        'initial v3.6.0 vendor-risk load'
      );
      assert.equal(initial.rows, 3);
      assert.equal(initial.errorHidden, true);
      assert.equal(initial.noFormsOrStyle, 0);
      assert.equal(initial.noInjectedImg, 0);

      // Switch to single-vendor-lockin -> CRITICAL_LOCKIN
      await evaluate(`(() => {
        const p = document.getElementById('v360VrProfile');
        p.value = 'single-vendor-lockin';
        p.dispatchEvent(new Event('change', { bubbles: true }));
      })()`);
      const lockin = await waitLoaded(
        '/api/vendor-risk?profile=single-vendor-lockin&maxProviderShare=60&maxHhi=3500',
        'single-vendor-lockin load'
      );
      assert.equal(lockin.grade, 'CRITICAL_LOCKIN');
      assert.equal(lockin.rows, 3);
      assert.ok(lockin.recs >= 3);

      // Switch to balanced + custom maxProviderShare=40 & maxHhi=2000
      await evaluate(`(() => {
        const p = document.getElementById('v360VrProfile');
        p.value = 'balanced';
        p.dispatchEvent(new Event('change', { bubbles: true }));
      })()`);
      await waitLoaded('/api/vendor-risk?profile=balanced&maxProviderShare=60&maxHhi=3500', 'balanced load');
      await evaluate(`(() => {
        document.getElementById('v360VrMaxShare').value = '40';
        document.getElementById('v360VrMaxHhi').value = '2000';
        document.getElementById('v360VrRunBtn').click();
      })()`);
      const bal = await waitLoaded(
        '/api/vendor-risk?profile=balanced&maxProviderShare=40&maxHhi=2000',
        'balanced custom caps load'
      );
      assert.equal(bal.grade, 'DIVERSIFIED');
      assert.equal(bal.rows, 9);

      assert.ok(responses.some((r) => r.url.includes('/api/vendor-risk?profile=single-vendor-lockin') && r.status === 200));
      assert.ok(!responses.some((r) => r.status === 404));
      assert.ok(requests.every((u) => u.startsWith(srv.url) || u.startsWith('data:')), 'zero third-party requests');
      assert.deepEqual(await evaluate('window.__cspViolations'), [], 'zero CSP violations');
      assert.equal(await evaluate('window.__xss'), 0, 'zero XSS');
      assert.deepEqual(errors, [], 'zero console/network errors');
      assert.equal(await evaluate(`[...document.scripts].every((s) => s.nonce && s.nonce.length > 0)`), true);
    });
  });
});

test('v3.6.0 headless Chrome: standalone file:// airgapped dark-mode SVG HTML report renders #vendorRiskChart with zero CSP violations & zero external requests', { timeout: 90_000 }, async (t) => {
  const chromePath = findChrome();
  if (!chromePath) {
    t.diagnostic('Chrome not found (set CHROME_PATH); file:// HTML verification skipped');
    return;
  }
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v360-html-'));
  try {
    const file = path.join(dir, 'vendor-risk-audit.html');
    const { html: htmlDoc } = buildVendorRiskHtmlReport(
      null,
      { profile: 'multi-provider', maxProviderShare: 60, maxHhi: 3500, appVersion: APP_VERSION },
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
        chartRect: document.getElementById('vendorRiskChart').getBoundingClientRect().toJSON(),
        reqBars: document.querySelectorAll('#vendorRiskChart .bar-req').length,
        spendBars: document.querySelectorAll('#vendorRiskChart .bar-spend, #vendorRiskChart .bar-spend-safe').length,
        bg: getComputedStyle(document.body).backgroundColor,
        handlersOrStyle: [...document.querySelectorAll('*')].filter((el) => [...el.attributes].some((a) => /^on/i.test(a.name) || a.name === 'style')).length,
        injected: document.querySelectorAll('img, script, iframe, link, object, embed').length,
      })`);
      assert.match(state.title, /^AgentRelay AI FinOps Vendor Lock-In/);
      assert.equal(state.scripts, 0);
      assert.equal(state.forms, 0);
      assert.ok(state.chartRect.width > 200 && state.chartRect.height > 100, '#vendorRiskChart rendered');
      assert.equal(state.reqBars, 5);
      assert.equal(state.spendBars, 5);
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

test('v3.6.0 release: version >= 3.6.0 everywhere, zero runtime & dev dependencies, no package-lock.json, README + CHANGELOG updated', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  const [major, minor] = pkg.version.split('.').map(Number);
  assert.ok(major > 3 || (major === 3 && minor >= 6), `version ${pkg.version} is at least 3.6.0`);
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
  assert.match(readme, /## What's new in v3\.6\.0/);
  assert.match(readme, /#v360VendorRiskSection/);
  assert.match(readme, /agentrelay vendor-risk/);

  const changelog = fs.readFileSync(path.join(ROOT, 'CHANGELOG.md'), 'utf8');
  assert.match(changelog, /## \[3\.6\.0\]/);
  assert.ok(changelog.indexOf('[3.6.0]') < changelog.indexOf('[3.5.0]'));
  assert.deepEqual([...VENDOR_RISK_PROFILES], ['ledger', 'multi-provider', 'single-vendor-lockin', 'balanced']);
  assert.deepEqual([...VENDOR_RISK_GRADES], ['DIVERSIFIED', 'MODERATE', 'CONCENTRATED', 'CRITICAL_LOCKIN']);
  assert.deepEqual([...VENDOR_RISK_HHI_BANDS], ['DIVERSIFIED', 'MODERATE', 'CONCENTRATED', 'SEVERE_LOCKIN']);
  assert.ok(VENDOR_RISK_QUERY_PARAMS.includes('maxProviderShare'));
  assert.ok(VENDOR_RISK_QUERY_PARAMS.includes('maxHhi'));
  assert.equal(VENDOR_RISK_DEFAULT_MAX_PROVIDER_SHARE, 60);
  assert.equal(VENDOR_RISK_DEFAULT_MAX_HHI, 3500);
  assert.equal(VENDOR_RISK_DEFAULT_PROFILE, 'ledger');
  assert.equal(sanitizeVendorRiskLabel('  clean-ws  '), 'clean-ws');
  assert.ok(generateSyntheticVendorRiskRows('balanced', { days: 7, nowMs: NOW }).length > 0);
});

/* ========================================================================= */
/* 10. v3.6.0 Security Audit Regression Tests (ALL 10 Findings)              */
/* ========================================================================= */

test('v3.6.0 audit #1 (HIGH): multi-secret cleanSecretSafe bypass fixed for AKIA/ASIA/hf_ alongside URL creds & mid-token splits while preserving benign whitespace', () => {
  const payloadA = 'ws\nAKIA' + 'IOSFODNN7EXAMPLE https://u:p@x.test';
  const payloadA2 = 'ws\nASIA' + 'IOSFODNN7EXAMPLE https://admin:TOPSECRET99@x.test';
  const payloadB = 'ws\nhf_abcdefghijklmnop1234 sk-proj-AAAA\nBBBB123456789012';
  const payloadNoSpace = 'ws\nAKIA' + 'IOSFODNN7EXAMPLE\nsk-proj-AAAA\nBBBB123456789012';
  const payloadMidLong = 'sk-proj-AAAAAAAAAAAA\nBBBB_MIDTOKEN_LEAK99';

  for (const fn of [cleanSecretSafe, cleanWhitespaceSafe, sanitizeVendorRiskLabel]) {
    const outA = fn(payloadA);
    assert.ok(!outA.includes('AKIA' + 'IOSFODNN7EXAMPLE'), `${fn.name} scrubs AKIA alongside URL cred`);
    assert.ok(!outA.includes('u:p@'), `${fn.name} scrubs URL cred alongside AKIA`);

    const outA2 = fn(payloadA2);
    assert.ok(!outA2.includes('ASIA' + 'IOSFODNN7EXAMPLE'), `${fn.name} scrubs ASIA alongside URL cred`);
    assert.ok(!outA2.includes('TOPSECRET99'), `${fn.name} scrubs URL password alongside ASIA`);

    const outB = fn(payloadB);
    assert.ok(!outB.includes('hf_abcdefghijklmnop1234'), `${fn.name} scrubs hf_ alongside mid-token split`);
    assert.ok(!outB.includes('BBBB123456789012'), `${fn.name} scrubs mid-token split tail alongside hf_`);

    const outNoSp = fn(payloadNoSpace);
    assert.ok(!outNoSp.includes('AKIA' + 'IOSFODNN7EXAMPLE'), `${fn.name} scrubs AKIA in no-space multi-secret`);
    assert.ok(!outNoSp.includes('BBBB123456789012'), `${fn.name} scrubs split sk-proj in no-space multi-secret`);

    const outMid = fn(payloadMidLong);
    assert.ok(!outMid.includes('BBBB_MIDTOKEN_LEAK99'), `${fn.name} scrubs mid-token long-prefix tail`);
  }

  // Benign whitespace still normalizes cleanly to spaces
  assert.equal(cleanWhitespaceSafe('  hello\tworld  ').trim(), 'hello world');
  assert.equal(sanitizeVendorRiskLabel('  hello\tworld  '), 'hello world');

  // Verify across all 5 renderers
  const rep = computeVendorRiskAudit({
    rows: [
      {
        workspace: payloadA,
        tier: 'cloud',
        provider: 'anthropic',
        model: payloadB,
        actualCostUsd: 0.1,
        createdAt: NOW - HOUR,
      },
    ],
    nowMs: NOW,
  });
  for (const [name, out] of [
    ['text', formatVendorRiskText(rep)],
    ['json', formatVendorRiskJson(rep)],
    ['md', formatVendorRiskMarkdown(rep)],
    ['csv', formatVendorRiskCsv(rep)],
    ['html', formatVendorRiskHtml(rep)],
  ]) {
    assert.ok(!out.includes('AKIA' + 'IOSFODNN7EXAMPLE'), `${name} scrubs AKIA in multi-secret row`);
    assert.ok(!out.includes('u:p@'), `${name} scrubs URL cred in multi-secret row`);
    assert.ok(!out.includes('hf_abcdefghijklmnop1234'), `${name} scrubs hf_ in multi-secret row`);
    assert.ok(!out.includes('BBBB123456789012'), `${name} scrubs split sk-proj tail in multi-secret row`);
  }
});

test('v3.6.0 audit #2 (HIGH): >2,000 diversified providers never falsely report CRITICAL_LOCKIN or topProvider "(other)"', () => {
  const rows = [];
  for (let i = 0; i < 2_500; i++) {
    rows.push({
      workspace: i < 80 ? 'mega-ws' : `ws-${String(i).padStart(4, '0')}`,
      tier: 'overflow',
      provider: `prov-${String(i).padStart(4, '0')}`,
      model: `mdl-${String(i).padStart(4, '0')}`,
      actualCostUsd: 0.01,
      zdr: true,
      portable: true,
      createdAt: NOW - HOUR,
    });
  }
  const rep = computeVendorRiskAudit({ rows, nowMs: NOW });
  assert.equal(rep.breakdowns.providersCapped, true);
  assert.equal(rep.breakdowns.modelsCapped, true);
  assert.equal(rep.summary.providersCapped, true);
  assert.equal(rep.summary.modelsCapped, true);
  assert.notEqual(rep.summary.topProvider, '(other)');
  assert.notEqual(rep.summary.topModel, '(other)');
  assert.notEqual(rep.summary.grade, 'CRITICAL_LOCKIN');
  assert.equal(rep.summary.grade, 'DIVERSIFIED');
  assert.ok(rep.summary.providerRequestHhi < 100, `expected tiny req HHI, got ${rep.summary.providerRequestHhi}`);
  assert.ok(rep.summary.providerSpendHhi < 100, `expected tiny spend HHI, got ${rep.summary.providerSpendHhi}`);
  assert.ok(rep.summary.modelRequestHhi < 100);
  assert.ok(rep.summary.modelSpendHhi < 100);
  assert.equal(rep.summary.reconciliationOk, true);

  // Workspace with >64 distinct providers also excludes '(other)' from topProvider and HHI squaring
  const megaWs = rep.breakdowns.workspaces.find((w) => w.workspace === 'mega-ws');
  if (megaWs) {
    assert.notEqual(megaWs.topProvider, '(other)');
    assert.ok(megaWs.providerRequestHhi < 300, `mega-ws req HHI should stay low, got ${megaWs.providerRequestHhi}`);
    assert.notEqual(megaWs.grade, 'CRITICAL_LOCKIN');
  }
});

test('v3.6.0 audit #3 (MEDIUM): two $100T providers preserve exact 50%/50% share, HHI 5000 & penny reconciliation under BigInt clamp', () => {
  // 100,000 rows x $1B = $100T for prov-a and $100T for prov-b ($200T total > MAX_SAFE_CENTS_MICRO_BIG ~$90.07T)
  const rows = [];
  for (let i = 0; i < 100_000; i++) {
    rows.push({
      workspace: 'whale-a',
      tier: 'cloud',
      provider: 'openai',
      model: 'o3-pro',
      actualCostUsd: 1e9,
      portable: false,
      createdAt: NOW - HOUR,
    });
    rows.push({
      workspace: 'whale-b',
      tier: 'overflow',
      provider: 'openrouter',
      model: 'qwen/qwen4-35b-a3b',
      actualCostUsd: 1e9,
      portable: true,
      createdAt: NOW - HOUR,
    });
  }
  const rep = computeVendorRiskAudit({ rows, nowMs: NOW });
  assert.equal(rep.summary.providerSpendHhi, 5_000);
  assert.equal(rep.summary.providerRequestHhi, 5_000);
  assert.equal(rep.summary.topProviderSpendSharePct, 50);
  assert.equal(rep.summary.nonPortableSpendSharePct, 50);
  assert.equal(rep.breakdowns.providers.length, 2);
  assert.equal(rep.breakdowns.providers[0].spendSharePct, 50);
  assert.equal(rep.breakdowns.providers[1].spendSharePct, 50);
  assert.equal(rep.breakdowns.providers[0].spendSharePct + rep.breakdowns.providers[1].spendSharePct, 100);
  assert.equal(rep.breakdowns.providers[0].hhiSpendContribution, 2_500);
  assert.equal(rep.breakdowns.providers[1].hhiSpendContribution, 2_500);
  assert.equal(rep.summary.reconciliationOk, true);
  assert.equal(rep.summary.topProviderSpendCents + rep.summary.otherProvidersSpendCents, rep.summary.totalSpendCents);
  assert.equal(rep.summary.portableSpendCents + rep.summary.nonPortableSpendCents, rep.summary.totalSpendCents);
  assert.ok(Math.abs(rep.summary.topProviderSpendCents - rep.summary.otherProvidersSpendCents) <= 1);
  assert.ok(Math.abs(rep.summary.nonPortableSpendCents - rep.summary.portableSpendCents) <= 1);
});

test('v3.6.0 audit #4 (MEDIUM): Markdown defangs scheme://, mailto:/xmpp:, bare email autolinks & underscore www. domains BEFORE escaping', () => {
  const md = formatVendorRiskMarkdown({
    format: VENDOR_RISK_FORMAT,
    profile: 'ledger',
    workspace: 'www.phish_site.example mailto:ops@evil.example xmpp:bot@evil.example user@evil.example',
    thresholds: { maxProviderShare: 60, maxHhi: 3500 },
    summary: {
      grade: 'DIVERSIFIED',
      lockInRiskScore: 5,
      reconciliationOk: true,
      topProvider: 'www.phish_site.example',
      topModel: 'mailto:mdl@evil.example',
    },
    breakdowns: {
      providers: [
        {
          provider: 'www.phish_site.example',
          concentrationLevel: 'LOW',
          requests: 1,
          requestSharePct: 100,
          spendUsd: 0.01,
          spendSharePct: 100,
          hhiRequestContribution: 10000,
          hhiSpendContribution: 10000,
          zdrCoveragePct: 100,
          portableCoveragePct: 100,
        },
      ],
      models: [],
      workspaces: [
        {
          workspace: 'contact user@evil.example or www.phish_site.example or mailto:a@b.example or xmpp:c@d.example',
          grade: 'DIVERSIFIED',
          requests: 1,
          distinctProviders: 1,
          topProvider: 'prov',
          topProviderSharePct: 100,
          providerRequestHhi: 10000,
          providerSpendHhi: 10000,
          localIndependencePct: 0,
          zdrCoveragePct: 100,
          spendUsd: 0.01,
        },
      ],
    },
    recommendations: [
      {
        id: 'R1',
        priority: 'LOW',
        title: 'Inspect www.phish_site.example and user@evil.example',
        action: 'Never click mailto:ops@evil.example or xmpp:bot@evil.example or https://evil_host.example/x',
      },
    ],
  });
  assert.ok(!/\bmailto:/i.test(md), 'mailto: defanged');
  assert.ok(!/\bxmpp:/i.test(md), 'xmpp: defanged');
  assert.ok(!/user@evil\.example/i.test(md), 'bare email autolink defanged');
  assert.ok(!/www\.phish/i.test(md), 'www. domain with underscore defanged before escaping');
  assert.ok(!/https?:\/\//i.test(md), 'scheme:// defanged');
  assert.ok(md.includes('www[.]phish_site.example'), 'code-cell www.phish_site.example defanged cleanly');
  assert.ok(md.includes('www[.]phish\\_site.example'), 'prose www.phish_site.example defanged + underscore escaped');
  assert.ok(md.includes('user[@]evil.example'), 'bare email rewritten to user[@]evil.example');
  assert.ok(md.includes('mailto[:]ops[@]evil.example'), 'mailto: rewritten cleanly');
  assert.ok(md.includes('xmpp[:]bot[@]evil.example'), 'xmpp: rewritten cleanly');
});

test('v3.6.0 audit #5 (MEDIUM): authority matrix params scrubbed across all 5 renderers (https:// & 1https://)', () => {
  const authMatrix1 = 'https://api.example.test;api_key=MATRIXTKN77';
  const authMatrix2 = '1https://api.example.test;api_key=MATRIXTKN77/run';
  const authMatrix3 = 'custom://api.example.test;api_key=MATRIXTKN77';

  for (const raw of [authMatrix1, authMatrix2, authMatrix3]) {
    assert.ok(!cleanSecretSafe(raw).includes('MATRIXTKN77'), `cleanSecretSafe scrubs ${raw}`);
    assert.ok(!cleanWhitespaceSafe(raw).includes('MATRIXTKN77'), `cleanWhitespaceSafe scrubs ${raw}`);
  }

  const rep = computeVendorRiskAudit({
    rows: [
      {
        workspace: authMatrix1,
        tier: 'cloud',
        provider: 'anthropic',
        model: `${authMatrix2} ${authMatrix3}`,
        actualCostUsd: 0.05,
        createdAt: NOW - HOUR,
      },
    ],
    nowMs: NOW,
  });
  for (const [name, out] of [
    ['text', formatVendorRiskText(rep)],
    ['json', formatVendorRiskJson(rep)],
    ['md', formatVendorRiskMarkdown(rep)],
    ['csv', formatVendorRiskCsv(rep)],
    ['html', formatVendorRiskHtml(rep)],
  ]) {
    assert.ok(!out.includes('MATRIXTKN77'), `${name} scrubs authority matrix ;api_key=MATRIXTKN77`);
  }
});

test('v3.6.0 audit #6 (MEDIUM): invisible formatters rejected in paths/options & atomic 0o600 temp-rename rejects symlinks/hardlinks with zero leftover tmp files', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v360-audit6-'));
  try {
    // Reject invisible formatters in workspace option, DB path, and CLI output flags
    for (const ch of ['\u200f', '\u200b', '\u00ad', '\u034f', '\u061c', '\u2060', '\ufeff']) {
      assert.throws(() => normalizeVendorRiskOptions({ workspace: `ws${ch}x` }), /printable characters only/i);
      assert.throws(
        () => buildVendorRiskReport(path.join(dir, `db${ch}x.db`), {}, { now: () => NOW }),
        /valid printable file path/i
      );
      const rOut = runCli(['vendor-risk', '--profile', 'balanced', '--out', path.join(dir, `out${ch}.json`)]);
      assert.equal(rOut.status, 1, `CLI --out rejects U+${ch.charCodeAt(0).toString(16).toUpperCase()}`);
      const rHtml = runCli(['vendor-risk', '--profile', 'balanced', '--html', path.join(dir, `rep${ch}.html`)]);
      assert.equal(rHtml.status, 1, `CLI --html rejects U+${ch.charCodeAt(0).toString(16).toUpperCase()}`);
    }

    if (process.platform !== 'win32') {
      // Existing 0o644 regular file replaced atomically with 0o600 & zero leftover temp files
      const target = path.join(dir, 'atomic-out.json');
      fs.writeFileSync(target, 'old-content', { mode: 0o644 });
      fs.chmodSync(target, 0o644);
      const rAtomic = runCli(['vendor-risk', '--profile', 'balanced', '--json', '--out', target]);
      assert.equal(rAtomic.status, 0, rAtomic.stderr);
      assert.equal(fs.statSync(target).mode & 0o777, 0o600);
      assert.equal(JSON.parse(fs.readFileSync(target, 'utf8')).format, VENDOR_RISK_FORMAT);
      assert.deepEqual(
        fs.readdirSync(dir).filter((f) => f.startsWith('.agentrelay-tmp-')),
        [],
        'zero leftover temp files after atomic write'
      );

      // Symlink target rejected cleanly with zero leftover temp files
      const victim = path.join(dir, 'victim.txt');
      fs.writeFileSync(victim, 'DO_NOT_OVERWRITE', 'utf8');
      const symTarget = path.join(dir, 'sym-out.json');
      fs.symlinkSync(victim, symTarget);
      const rSym = runCli(['vendor-risk', '--profile', 'balanced', '--json', '--out', symTarget]);
      assert.equal(rSym.status, 1);
      assert.match(rSym.stderr, /Refusing to write to symlink/);
      assert.equal(fs.readFileSync(victim, 'utf8'), 'DO_NOT_OVERWRITE');
      assert.deepEqual(
        fs.readdirSync(dir).filter((f) => f.startsWith('.agentrelay-tmp-')),
        []
      );

      // Hard-linked target (nlink > 1) rejected cleanly with zero leftover temp files
      const hlSrc = path.join(dir, 'hl-src.txt');
      const hlDst = path.join(dir, 'hl-dst.json');
      fs.writeFileSync(hlSrc, 'HARDLINK_INTACT', 'utf8');
      fs.linkSync(hlSrc, hlDst);
      const rHl = runCli(['vendor-risk', '--profile', 'balanced', '--json', '--out', hlDst]);
      assert.equal(rHl.status, 1);
      assert.match(rHl.stderr, /hard-linked file/i);
      assert.equal(fs.readFileSync(hlSrc, 'utf8'), 'HARDLINK_INTACT');
      assert.deepEqual(
        fs.readdirSync(dir).filter((f) => f.startsWith('.agentrelay-tmp-')),
        []
      );
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('v3.6.0 audit #7 (LOW): computeHhi skips booleans & scales fractional positive finite float arrays cleanly', () => {
  assert.equal(computeHhi([true]), 0);
  assert.equal(computeHhi([true, false]), 0);
  assert.equal(computeHhi([true, 50, 50]), 5_000);
  assert.equal(computeHhi([0.4, 0.4, 0.2]), 3_600);
  assert.equal(computeHhi([0.4, 0.6]), 5_200);
  assert.equal(computeHhi([0.25, 0.25, 0.25, 0.25]), 2_500);
  assert.equal(computeHhi([1e-12, 1e-12]), 5_000);
});

test('v3.6.0 audit #8 (LOW): -journal symlink sidecar rejected & injected { now } clock preserved over snap.nowMs', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v360-audit8-'));
  try {
    if (process.platform !== 'win32') {
      const jDb = path.join(dir, 'journal-target.db');
      const h = createHub({ dbPath: jDb });
      h.close();
      fs.symlinkSync('/etc/hosts', `${jDb}-journal`);
      assert.throws(() => buildVendorRiskReport(jDb, {}, { now: () => NOW }), /unsafe WAL sidecar/);
    }

    // Injected { now } must win over snap.nowMs from hub
    const fixedNow = Date.UTC(2025, 5, 15, 12, 0, 0);
    const differentSnapNow = Date.UTC(2026, 11, 29, 18, 0, 0);
    const fakeHubV36 = {
      getLedgerVendorRiskRows: () => ({
        rows: [
          {
            workspace: 'w',
            tier: 'local',
            provider: 'lm-studio',
            model: 'qwen3.5-9b',
            actualCostUsd: 0,
            createdAt: new Date(fixedNow - HOUR).toISOString(),
          },
        ],
        nowMs: differentSnapNow,
        truncated: false,
        privacyPolicy: null,
      }),
    };
    const repV36 = buildVendorRiskReport(fakeHubV36, { days: 7 }, { now: () => fixedNow });
    assert.equal(repV36.generatedAt, new Date(fixedNow).toISOString());
    assert.equal(repV36.window.until, new Date(fixedNow).toISOString());
    assert.equal(repV36.summary.totalRequests, 1);

    const fakeHubCompare = {
      getLedgerCompareRows: () => ({
        rows: [
          {
            workspace: 'w',
            tier: 'local',
            provider: 'lm-studio',
            model: 'qwen3.5-9b',
            actualCostUsd: 0,
            createdAt: new Date(fixedNow - HOUR).toISOString(),
          },
        ],
        nowMs: differentSnapNow,
        truncated: false,
      }),
    };
    const repCmp = buildVendorRiskReport(fakeHubCompare, { days: 7 }, { now: () => fixedNow });
    assert.equal(repCmp.generatedAt, new Date(fixedNow).toISOString());
    assert.equal(repCmp.window.until, new Date(fixedNow).toISOString());
    assert.equal(repCmp.summary.totalRequests, 1);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('v3.6.0 audit #9 (LOW): sub-half-cent $0.004 non-portable spend reports nonPortableSpendSharePct === 100', () => {
  const rep = computeVendorRiskAudit({
    rows: [
      {
        workspace: 'micro',
        tier: 'cloud',
        provider: 'anthropic',
        model: 'claude-opus-4',
        actualCostUsd: 0.004,
        portable: false,
        createdAt: NOW - HOUR,
      },
    ],
    nowMs: NOW,
  });
  assert.equal(rep.summary.totalSpendCents, 0);
  assert.equal(rep.summary.totalSpendMicroUsd, '4000');
  assert.equal(rep.summary.nonPortableSpendSharePct, 100);
  assert.equal(rep.summary.reconciliationOk, true);
});

test('v3.6.0 audit #10 (INFO): 100% free local self-hosted fleet graded DIVERSIFIED (zero cloud lock-in, never CRITICAL_LOCKIN)', () => {
  const rows = Array.from({ length: 20 }, (_, i) => ({
    workspace: i % 2 === 0 ? 'local-a' : 'local-b',
    tier: 'local',
    provider: 'lm-studio',
    model: 'qwen3.5-9b',
    actualCostUsd: 0,
    createdAt: NOW - HOUR,
  }));
  const rep = computeVendorRiskAudit({ rows, nowMs: NOW });
  assert.equal(rep.summary.localIndependencePct, 100);
  assert.equal(rep.summary.totalSpendMicroUsd, '0');
  assert.equal(rep.summary.grade, 'DIVERSIFIED');
  assert.equal(rep.summary.lockInRiskScore, 0);
  assert.equal(rep.summary.providerShareThresholdMet, true);
  assert.equal(rep.summary.hhiThresholdMet, true);
  assert.ok(rep.recommendations.every((r) => r.priority !== 'CRITICAL'));
  assert.ok(rep.breakdowns.workspaces.every((w) => w.grade === 'DIVERSIFIED'));
  assert.ok(rep.breakdowns.providers.every((p) => p.concentrationLevel === 'LOW'));

  // CLI --strict exits 0 for 100% free local fleet
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v360-local-'));
  try {
    const dbFile = path.join(dir, 'local-only.db');
    const hub = createHub({ dbPath: dbFile });
    hub.logSavings({ workspace: 'local-only', tier: 'local', provider: 'lm-studio', model: 'qwen3.5-9b', actualCostUsd: 0 });
    hub.close();
    const res = runCli(['vendor-risk', '--db', dbFile, '--json', '--strict']);
    assert.equal(res.status, 0, res.stderr);
    const parsed = JSON.parse(res.stdout);
    assert.equal(parsed.summary.grade, 'DIVERSIFIED');
    assert.equal(parsed.summary.lockInRiskScore, 0);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
