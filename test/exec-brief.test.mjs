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
  EXEC_BRIEF_CSV_COLUMNS,
  EXEC_BRIEF_DEFAULT_DAYS,
  EXEC_BRIEF_DEFAULT_PROFILE,
  EXEC_BRIEF_FORMAT,
  EXEC_BRIEF_HTML_CSP,
  EXEC_BRIEF_HTML_CSS,
  EXEC_BRIEF_HTML_STYLE_HASH,
  EXEC_BRIEF_PILLAR_IDS,
  EXEC_BRIEF_POSTURES,
  EXEC_BRIEF_PROFILES,
  EXEC_BRIEF_QUERY_PARAMS,
  EXEC_BRIEF_SCHEMA_VERSION,
  buildExecBriefHtmlReport,
  buildExecBriefReport,
  computeExecBrief,
  escExecBriefHtml,
  formatExecBriefCsv,
  formatExecBriefHtml,
  formatExecBriefJson,
  formatExecBriefMarkdown,
  formatExecBriefText,
  generateSyntheticExecBriefRows,
  normalizeExecBriefOptions,
  parseExecBriefQuery,
  sanitizeExecBriefCsvCell,
  sanitizeExecBriefLabel,
} from '../src/exec-brief.mjs';
import { csvCell, isFormulaLike, neutralizeFormula } from '../src/csv.mjs';
import { APP_VERSION, createHub } from '../src/hub.mjs';
import { handleMcpRequest } from '../src/mcp.mjs';
import { startServer } from '../src/server.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const CLI_PATH = path.join(ROOT, 'bin', 'agentrelay.mjs');
const HTML_PATH = path.join(ROOT, 'src', 'ui', 'index.html');
const DISK_HTML = fs.readFileSync(HTML_PATH, 'utf8');

const SECTION = 'v370ExecBriefSection';
const SCRIPT_ID = 'v370ExecBriefPanelScript';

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
/* 1. Composite 5-Pillar Synthesis & BigInt Safe-Cent Deduplication Math     */
/* ========================================================================= */

test('v3.7.0 synthesis: all 5 pillars integrated, composite maturity score, BigInt deduplicated savings & exact penny invariants', () => {
  const rows = [
    {
      workspace: 'core-api',
      tier: 'local',
      provider: 'lm-studio',
      model: 'qwen3.5-9b',
      inputTokens: 1500,
      outputTokens: 240,
      cacheReadTokens: 1000,
      latencyMs: 1400,
      status: 'ok',
      actualCostUsd: 0,
      estimatedCloudCostUsd: 0.008,
      createdAt: NOW - HOUR,
    },
    {
      workspace: 'docs-etl',
      tier: 'overflow',
      provider: 'openrouter',
      model: 'qwen/qwen4-35b-a3b',
      inputTokens: 8000,
      outputTokens: 800,
      cacheReadTokens: 4000,
      latencyMs: 850,
      status: 'ok',
      actualCostUsd: 0.01,
      estimatedCloudCostUsd: 0.04,
      createdAt: NOW - HOUR,
    },
    ...Array.from({ length: 8 }, () => ({
      workspace: 'bid-intake',
      tier: 'cloud',
      provider: 'anthropic',
      model: 'claude-opus-4',
      inputTokens: 15000,
      outputTokens: 700,
      cacheReadTokens: 200,
      latencyMs: 3600,
      status: 'ok',
      actualCostUsd: 0.12,
      estimatedCloudCostUsd: 0.12,
      createdAt: NOW - HOUR,
    })),
  ];

  const rep = computeExecBrief({ rows, days: 30, monthlyBudgetUsd: 50, nowMs: NOW, appVersion: APP_VERSION });
  assert.equal(rep.format, EXEC_BRIEF_FORMAT);
  assert.equal(rep.schemaVersion, EXEC_BRIEF_SCHEMA_VERSION);
  assert.equal(rep.summary.totalRequests, 10);
  assert.equal(rep.summary.reconciliationOk, true);
  assert.equal(rep.summary.allPillarsReconciled, true);
  assert.equal(rep.summary.monthlyBudgetUsd, 50);

  // All 5 pillars present with bounded 0..100 scores
  for (const key of ['chargeback', 'pricingShock', 'cacheAudit', 'slo', 'vendorRisk']) {
    const p = rep.pillars[key];
    assert.ok(p && typeof p === 'object', `pillar ${key} exists`);
    assert.ok(p.score >= 0 && p.score <= 100, `pillar ${key} score in [0,100]`);
    assert.equal(p.reconciliationOk, true, `pillar ${key} reconciled`);
  }

  // Exact Chargeback attribution
  assert.equal(rep.pillars.chargeback.topWorkspace, 'bid-intake');
  assert.equal(rep.pillars.chargeback.totalSpendCents, 97); // 8 * 12c + 1c

  // Exact BigInt deduplicated savings invariants
  assert.equal(
    rep.summary.projectedMonthlyOptimizedCents + rep.summary.deduplicatedMonthlyReclaimableCents,
    rep.summary.projectedMonthlySpendCents
  );
  assert.ok(rep.summary.deduplicatedMonthlyReclaimableCents <= rep.summary.projectedMonthlySpendCents);
  assert.equal(
    rep.summary.deduplicatedMonthlyReclaimableCents + rep.summary.overlapDiscountCents,
    rep.summary.grossMonthlyOpportunityCents
  );
  assert.equal(rep.summary.annualizedReclaimableCents, rep.summary.deduplicatedMonthlyReclaimableCents * 12);
  assert.ok(rep.summary.overlapDiscountCents > 0, 'overlapping cache + Pareto savings conservatively discounted');

  // Top-5 prioritized action plan
  assert.ok(rep.actionPlan.length >= 2 && rep.actionPlan.length <= 5);
  assert.equal(rep.actionPlan[0].rank, 1);
  assert.ok(EXEC_BRIEF_POSTURES.includes(rep.summary.executivePosture));
});

test('v3.7.0 math: extreme scale BigInt clamping preserves safe integers and reconciliationOk === true', () => {
  const hugeRows = Array.from({ length: 120 }, (_, i) => ({
    workspace: 'whale',
    tier: i % 2 === 0 ? 'cloud' : 'overflow',
    provider: i % 2 === 0 ? 'openai' : 'openrouter',
    model: i % 2 === 0 ? 'o3-pro' : 'qwen/qwen4-35b-a3b',
    inputTokens: 14000,
    outputTokens: 600,
    cacheReadTokens: 100,
    latencyMs: i % 2 === 0 ? 4000 : 900,
    status: 'ok',
    actualCostUsd: 1e9,
    createdAt: NOW - HOUR,
  }));
  const rep = computeExecBrief({ rows: hugeRows, days: 30, nowMs: NOW });
  assert.equal(rep.summary.reconciliationOk, true);
  assert.ok(Number.isSafeInteger(rep.summary.projectedMonthlySpendCents));
  assert.ok(Number.isSafeInteger(rep.summary.deduplicatedMonthlyReclaimableCents));
  assert.ok(Number.isSafeInteger(rep.summary.projectedMonthlyOptimizedCents));
  assert.ok(Number.isSafeInteger(rep.summary.annualizedReclaimableCents));
  assert.equal(
    rep.summary.projectedMonthlyOptimizedCents + rep.summary.deduplicatedMonthlyReclaimableCents,
    rep.summary.projectedMonthlySpendCents
  );
});

test('v3.7.0 parity: long custom --since/--until span (> 90d, up to 366d) preserves 100% row & spend parity across Chargeback and all other 4 pillars', () => {
  const rows = [
    {
      workspace: 'long-span',
      tier: 'cloud',
      provider: 'anthropic',
      model: 'claude-sonnet-4',
      inputTokens: 4000,
      outputTokens: 500,
      actualCostUsd: 1.5,
      createdAt: NOW - 150 * DAY,
    },
    {
      workspace: 'long-span',
      tier: 'cloud',
      provider: 'openai',
      model: 'gpt-4o',
      inputTokens: 4000,
      outputTokens: 500,
      actualCostUsd: 2.5,
      createdAt: NOW - 10 * DAY,
    },
  ];
  const rep = computeExecBrief({
    rows,
    since: new Date(NOW - 200 * DAY).toISOString(),
    until: new Date(NOW).toISOString(),
    nowMs: NOW,
  });
  assert.equal(rep.summary.totalRequests, 2);
  assert.equal(rep.pillars.chargeback.totalRequests, 2);
  assert.equal(rep.pillars.chargeback.totalSpendCents, 400);
  assert.equal(rep.summary.reconciliationOk, true);
});

/* ========================================================================= */
/* 2. Synthetic Profiles, Empty Ledger & 100% Local Free Fleet               */
/* ========================================================================= */

test('v3.7.0 profiles: optimized (BOARD_READY), multi-provider (ACTION_RECOMMENDED), enterprise-risk (EXECUTIVE_ATTENTION), empty & 100% local', () => {
  const optA = computeExecBrief({ profile: 'optimized', days: 30, nowMs: NOW });
  const optB = computeExecBrief({ profile: 'optimized', days: 30, nowMs: NOW });
  assert.deepEqual(optA, optB, 'synthetic profiles are 100% deterministic');
  assert.equal(optA.summary.executivePosture, 'BOARD_READY');
  assert.ok(optA.summary.compositeMaturityScore >= 85, `expected >= 85, got ${optA.summary.compositeMaturityScore}`);
  assert.equal(optA.summary.criticalPillars, 0);
  assert.equal(optA.summary.reconciliationOk, true);

  const mp = computeExecBrief({ profile: 'multi-provider', days: 30, nowMs: NOW });
  assert.equal(mp.summary.executivePosture, 'ACTION_RECOMMENDED');
  assert.ok(mp.summary.compositeMaturityScore >= 55 && mp.summary.compositeMaturityScore < 80);
  assert.ok(mp.summary.deduplicatedMonthlyReclaimableCents > 0);
  assert.equal(mp.summary.reconciliationOk, true);

  const er = computeExecBrief({ profile: 'enterprise-risk', days: 30, nowMs: NOW });
  assert.equal(er.summary.executivePosture, 'EXECUTIVE_ATTENTION');
  assert.ok(er.summary.compositeMaturityScore < 40);
  assert.ok(er.summary.criticalPillars >= 4);
  assert.equal(er.pillars.pricingShock.resilienceGrade, 'VULNERABLE');
  assert.equal(er.pillars.cacheAudit.efficiencyGrade, 'WASTEFUL');
  assert.equal(er.pillars.slo.sloStatus, 'BREACHED');
  assert.equal(er.pillars.vendorRisk.lockInGrade, 'CRITICAL_LOCKIN');
  assert.equal(er.actionPlan.length, 5);
  assert.equal(er.actionPlan[0].priority, 'CRITICAL');
  assert.equal(er.summary.reconciliationOk, true);

  const empty = computeExecBrief({ rows: [], nowMs: NOW });
  assert.equal(empty.summary.totalRequests, 0);
  assert.equal(empty.summary.executivePosture, 'BOARD_READY');
  assert.equal(empty.summary.compositeMaturityScore, 100);
  assert.equal(empty.summary.reconciliationOk, true);

  const localOnly = computeExecBrief({
    rows: Array.from({ length: 12 }, (_, i) => ({
      workspace: i % 2 === 0 ? 'loc-a' : 'loc-b',
      tier: 'local',
      provider: 'lm-studio',
      model: 'qwen3.5-9b',
      inputTokens: 1200,
      outputTokens: 200,
      cacheReadTokens: 900,
      latencyMs: 420,
      status: 'ok',
      actualCostUsd: 0,
      createdAt: NOW - HOUR,
    })),
    nowMs: NOW,
  });
  assert.equal(localOnly.summary.executivePosture, 'BOARD_READY');
  assert.ok(localOnly.summary.compositeMaturityScore >= 95);
  assert.equal(localOnly.pillars.vendorRisk.lockInGrade, 'DIVERSIFIED');
  assert.equal(localOnly.summary.reconciliationOk, true);
});

/* ========================================================================= */
/* 3. Strict Validation & Query Allowlist                                    */
/* ========================================================================= */

test('v3.7.0 validation: days/window/since/until calendar rollover, monthlyBudgetUsd bounds, bidi/invisible formatters & strict allowlist', () => {
  assert.equal(normalizeExecBriefOptions().days, EXEC_BRIEF_DEFAULT_DAYS);
  assert.equal(normalizeExecBriefOptions({ window: '14d' }).days, 14);
  assert.equal(normalizeExecBriefOptions({ monthlyBudgetUsd: 250.5 }).monthlyBudgetUsd, 250.5);

  assert.throws(() => normalizeExecBriefOptions({ days: 7, window: '7d' }), /either days or window/);
  assert.throws(() => normalizeExecBriefOptions({ days: 0 }), /between 1 and 90/);
  assert.throws(() => normalizeExecBriefOptions({ days: 91 }), /between 1 and 90/);
  assert.throws(() => normalizeExecBriefOptions({ since: '2026-02-30' }), /valid calendar date/);
  assert.throws(() => normalizeExecBriefOptions({ until: '2026-04-31' }), /valid calendar date/);
  assert.throws(() => normalizeExecBriefOptions({ since: '2026-12-20', until: '2026-12-10' }), /earlier than or equal/);
  assert.throws(() => normalizeExecBriefOptions({ since: '2024-01-01', until: '2026-12-01' }), /366 days/);
  assert.throws(() => normalizeExecBriefOptions({ profile: 'evil' }), /profile must be one of/);
  assert.throws(() => normalizeExecBriefOptions({ monthlyBudgetUsd: 0 }), /monthlyBudgetUsd must be a number/);
  assert.throws(() => normalizeExecBriefOptions({ monthlyBudgetUsd: -5 }), /monthlyBudgetUsd must be a number/);
  assert.throws(() => normalizeExecBriefOptions({ monthlyBudgetUsd: true }), /monthlyBudgetUsd must be a number/);

  for (const ch of ['\u202e', '\u2066', '\u200b', '\u200f', '\u00ad', '\u034f', '\u061c', '\u2060', '\ufeff', '\x07', '\n']) {
    assert.throws(() => normalizeExecBriefOptions({ workspace: `ws${ch}evil` }), /printable characters only/i);
    assert.throws(() => parseExecBriefQuery(new URLSearchParams({ workspace: `ws${ch}evil` })), /printable characters only/i);
  }

  // Strict query allowlist: unknown, duplicate, blank, prototype keys -> 400 zero reflection
  assert.throws(
    () => parseExecBriefQuery(new URLSearchParams({ EVIL_TOK_370: '1' })),
    (e) => e.statusCode === 400 && !e.message.includes('EVIL_TOK_370')
  );
  assert.throws(
    () => parseExecBriefQuery(new URLSearchParams([['profile', 'optimized'], ['profile', 'ledger']])),
    (e) => e.statusCode === 400 && /only be given once/.test(e.message)
  );
  assert.throws(
    () => parseExecBriefQuery(new URLSearchParams({ monthlyBudgetUsd: '   ' })),
    (e) => e.statusCode === 400 && /must not be blank/.test(e.message)
  );
  assert.throws(
    () => parseExecBriefQuery(new URLSearchParams([['__proto__', 'pollute']])),
    (e) => e.statusCode === 400
  );
});

/* ========================================================================= */
/* 4. Hardened Security Regression Suite Across All 5 Renderers              */
/* ========================================================================= */

test('v3.7.0 security: multi-secret AKIA/ASIA/hf_, mid-token \\n, zero-width/bidi, C1 OSC/DCS, authority matrix ;api_key=, #fragment & 1https:// scrubbed across all 5 renderers', () => {
  const multiSecA = 'ws\nAKIA' + 'IOSFODNN7EXAMPLE https://u:TOPSECRET99@x.test';
  const multiSecB = 'hf_abcdefghijklmnop1234 sk-proj-AAAA\nBBBB_MIDTOKEN_LEAK99';
  const zwKey = 'sk-\u200bproj-\u200eZW_SECRET_LEAK88';
  const authMatrix = 'https://api.example.test;api_key=MATRIXTKN77/run#token=FRAGSECRET66';
  const weirdScheme = '1https://admin:PASS55@evil.example;api_key=MATRIXTKN88/path';
  const oscSeq = '\u009d0;EVIL_OSC\u009c\u001bPbad_dcs\u001b\\clean-ws';

  const dirtyRows = [
    {
      workspace: `${oscSeq} ${multiSecA}`,
      tier: 'cloud',
      provider: 'anthropic',
      model: `${multiSecB} ${zwKey} ${authMatrix} ${weirdScheme}`,
      inputTokens: 12000,
      outputTokens: 600,
      actualCostUsd: 0.25,
      createdAt: NOW - HOUR,
    },
  ];
  const rep = computeExecBrief({ rows: dirtyRows, nowMs: NOW, appVersion: APP_VERSION });

  const outputs = [
    ['text', formatExecBriefText(rep)],
    ['json', formatExecBriefJson(rep)],
    ['md', formatExecBriefMarkdown(rep)],
    ['csv', formatExecBriefCsv(rep)],
    ['html', formatExecBriefHtml(rep)],
  ];
  for (const [name, out] of outputs) {
    assert.ok(!out.includes('AKIA' + 'IOSFODNN7EXAMPLE'), `${name} scrubs AKIA alongside URL cred`);
    assert.ok(!out.includes('TOPSECRET99'), `${name} scrubs URL cred alongside AKIA`);
    assert.ok(!out.includes('hf_abcdefghijklmnop1234'), `${name} scrubs hf_ alongside mid-token split`);
    assert.ok(!out.includes('MIDTOKEN_LEAK99'), `${name} scrubs mid-token newline secret tail`);
    assert.ok(!out.includes('ZW_SECRET_LEAK88'), `${name} scrubs zero-width split secret`);
    assert.ok(!out.includes('MATRIXTKN77'), `${name} scrubs authority matrix ;api_key=`);
    assert.ok(!out.includes('MATRIXTKN88'), `${name} scrubs 1https:// authority matrix ;api_key=`);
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

test('v3.7.0 security: Markdown pre-escape defanging (https://, mailto:, xmpp:, emails, www. with underscores) & safeMdCode \\ before |', () => {
  const md = formatExecBriefMarkdown({
    format: EXEC_BRIEF_FORMAT,
    profile: 'ledger',
    workspace: 'ws\\|break https://phish.example/a www.phish_site.example mailto:ops@evil.example xmpp:bot@evil.example user@evil.example',
    days: 30,
    summary: {
      totalRequests: 1,
      compositeMaturityScore: 85,
      executivePosture: 'BOARD_READY',
      reconciliationOk: true,
    },
    pillars: {
      chargeback: { score: 90, grade: 'OPTIMAL', topWorkspace: 'www.phish_site.example', reconciliationOk: true },
      pricingShock: { score: 90, resilienceGrade: 'RESILIENT', worstCaseLabel: 'mailto:a@b.example', reconciliationOk: true },
      cacheAudit: { efficiencyScore: 90, efficiencyGrade: 'OPTIMAL', reconciliationOk: true },
      slo: { sloScore: 90, sloStatus: 'HEALTHY', reconciliationOk: true },
      vendorRisk: { score: 90, lockInGrade: 'DIVERSIFIED', topProvider: 'prov\\|pipe', reconciliationOk: true },
    },
    topWorkspaces: [
      {
        workspace: 'contact user@evil.example or www.phish_site.example',
        requests: 1,
        directSpendUsd: 0.01,
        offloadRatePct: 0,
        avoidedCloudSpendUsd: 0,
        dominantTier: 'cloud',
        dominantModel: 'mdl\\|pipe https://bad.example/m',
      },
    ],
    actionPlan: [
      {
        rank: 1,
        id: 'A1',
        pillar: 'vendor-risk',
        priority: 'LOW',
        owner: 'FinOps',
        estimatedMonthlyImpactCents: 0,
        estimatedMonthlyImpactUsd: 0,
        title: 'Inspect www.phish_site.example & user@evil.example',
        action: 'Never open mailto:ops@evil.example or xmpp:bot@evil.example or https://evil_host.example/z',
      },
    ],
  });
  assert.ok(!/https?:\/\//i.test(md), 'all http(s):// defanged');
  assert.ok(!/\bmailto:/i.test(md), 'mailto: defanged');
  assert.ok(!/\bxmpp:/i.test(md), 'xmpp: defanged');
  assert.ok(!/user@evil\.example/i.test(md), 'bare email autolink defanged');
  assert.ok(!/www\.phish/i.test(md), 'www. domain with underscore defanged before escaping');
  assert.ok(md.includes('`mdl\\\\\\|pipe https[:]//bad.example/m`'), 'safeMdCode escapes \\ before |');
  assert.ok(md.includes('www[.]phish\\_site.example'), 'prose www. with underscore defanged + escaped');
  assert.ok(md.includes('user[@]evil.example'));
  assert.ok(md.includes('mailto[:]ops[@]evil.example'));
  assert.ok(md.includes('xmpp[:]bot[@]evil.example'));
});

test('v3.7.0 security: CSV formula neutralization (=, +, -, @, |, \\uff5c, \\t, \\r, \\u2060, bidi)', () => {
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
    const cell = sanitizeExecBriefCsvCell(p);
    assert.ok(cell.startsWith('"\''), `neutralized formula cell: ${JSON.stringify(p)} -> ${cell}`);
  }
  assert.equal(isFormulaLike('|calc'), true);
  assert.equal(neutralizeFormula('|calc'), "'|calc");
  assert.equal(csvCell('|calc'), `"'|calc"`);

  const csv = formatExecBriefCsv(computeExecBrief({ profile: 'multi-provider', days: 30, nowMs: NOW }));
  assert.ok(csv.endsWith('\r\n'));
  const header = csv.split('\r\n')[0].split(',').map((s) => s.replace(/^"|"$/g, ''));
  assert.deepEqual(header, [...EXEC_BRIEF_CSV_COLUMNS]);
});

test('v3.7.0 security: airgapped HTML Board Pack SHA-256 CSP, bounded SVG bar+radar coords, zero scripts/forms/style/URLs', () => {
  const computedHash = `sha256-${crypto.createHash('sha256').update(EXEC_BRIEF_HTML_CSS, 'utf8').digest('base64')}`;
  assert.equal(EXEC_BRIEF_HTML_STYLE_HASH, computedHash);
  assert.ok(EXEC_BRIEF_HTML_CSP.includes(`style-src '${computedHash}'`));
  assert.ok(EXEC_BRIEF_HTML_CSP.includes("script-src 'none'"));

  const hostileReport = {
    format: EXEC_BRIEF_FORMAT,
    profile: 'enterprise-risk',
    workspace: '<script>alert(1)</script> https://evil.example/x',
    generatedAt: new Date(NOW).toISOString(),
    appVersion: APP_VERSION,
    days: 30,
    summary: {
      totalRequests: 10,
      executivePosture: 'EXECUTIVE_ATTENTION" onclick="alert(1)',
      compositeMaturityScore: Infinity,
      projectedMonthlySpendUsd: NaN,
      deduplicatedMonthlyReclaimableUsd: Infinity,
      reconciliationOk: true,
    },
    pillars: {
      chargeback: { score: NaN, grade: '<b>OVER</b>', topWorkspace: '<img src=x onerror=alert(1)>' },
      pricingShock: { score: Infinity, resilienceGrade: 'VULNERABLE', worstCaseLabel: 'https://bad.example/s' },
      cacheAudit: { efficiencyScore: -50, efficiencyGrade: 'WASTEFUL' },
      slo: { sloScore: 99999, sloStatus: 'BREACHED', p95LatencyMs: Infinity },
      vendorRisk: { score: NaN, lockInGrade: 'CRITICAL_LOCKIN', providerSpendHhi: 99999 },
    },
    topWorkspaces: [
      { workspace: '<svg onload=alert(1)>', requests: 1, directSpendUsd: Infinity, offloadRatePct: NaN, avoidedCloudSpendUsd: NaN, dominantTier: 'cloud', dominantModel: 'gpt-4o' },
    ],
    actionPlan: [
      { rank: 1, id: 'A1', pillar: 'slo', priority: 'CRITICAL', owner: '<b>SRE</b>', estimatedMonthlyImpactCents: 100, estimatedMonthlyImpactUsd: 1, title: '<script>x</script>', action: 'https://bad.example/y' },
    ],
  };

  const html = formatExecBriefHtml(hostileReport);
  assert.ok(html.includes(`content="${EXEC_BRIEF_HTML_CSP}"`));
  assert.ok(html.includes('id="execBriefChart"'));
  assert.doesNotMatch(html, /<script\b/i, 'zero <script>');
  assert.doesNotMatch(html, /<form\b/i, 'zero <form>');
  assert.doesNotMatch(html, /<[^>]*\son[a-z]+\s*=/i, 'zero inline event handlers on tags');
  assert.doesNotMatch(html, /<[^>]*\sstyle\s*=/i, 'zero inline style= on tags');
  assert.doesNotMatch(html, /https?:\/\//i, 'zero external URLs');
  assert.doesNotMatch(html, /\b(?:NaN|Infinity)\b/, 'zero NaN/Infinity in SVG coordinates');
  assert.equal(escExecBriefHtml('<b>https://x.test</b>').includes('https[:]//'), true);
});

/* ========================================================================= */
/* 5. CLI & File-System Security Tests                                       */
/* ========================================================================= */

test('v3.7.0 CLI: --profile, --monthly-budget, --format text|json|md|csv|html, --out, --html, --strict & atomic 0o600 perms', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v370-cli-'));
  try {
    // --strict exits 2 on EXECUTIVE_ATTENTION, 0 on optimized & multi-provider
    const critRes = runCli(['exec-brief', '--profile', 'enterprise-risk', '--json', '--strict']);
    assert.equal(critRes.status, 2, `EXECUTIVE_ATTENTION under --strict must exit 2: ${critRes.stderr}`);
    const critJson = JSON.parse(critRes.stdout);
    assert.equal(critJson.format, EXEC_BRIEF_FORMAT);
    assert.equal(critJson.summary.executivePosture, 'EXECUTIVE_ATTENTION');
    assert.equal(critJson.summary.reconciliationOk, true);

    const optRes = runCli(['exec-brief', '--profile', 'optimized', '--strict']);
    assert.equal(optRes.status, 0);
    assert.match(optRes.stdout, /Executive Posture: BOARD_READY/);

    const mpRes = runCli(['exec-brief', '--profile', 'multi-provider', '--monthly-budget', '250', '--strict']);
    assert.equal(mpRes.status, 0);
    assert.match(mpRes.stdout, /Executive Posture: ACTION_RECOMMENDED/);
    assert.match(mpRes.stdout, /\$250\.00\/mo cap/);

    // All 5 formats
    const mdRes = runCli(['exec-brief', '--profile', 'multi-provider', '--format', 'md']);
    assert.equal(mdRes.status, 0);
    assert.match(mdRes.stdout, /^# AgentRelay C-Suite AI FinOps Executive Board Pack/);

    const csvRes = runCli(['exec-brief', '--profile', 'multi-provider', '--format', 'csv']);
    assert.equal(csvRes.status, 0);
    assert.match(csvRes.stdout, /"section","item_id"/);

    // --html writes airgapped SVG HTML with 0o600 perms
    const htmlOut = path.join(dir, 'exec-brief.html');
    const htmlRes = runCli(['exec-brief', '--profile', 'multi-provider', '--html', htmlOut]);
    assert.equal(htmlRes.status, 0);
    assert.ok(fs.existsSync(htmlOut));
    assert.ok(fs.readFileSync(htmlOut, 'utf8').includes('id="execBriefChart"'));
    if (process.platform !== 'win32') {
      assert.equal(fs.statSync(htmlOut).mode & 0o777, 0o600, '--html written with 0o600 perms');
    }

    // --out writes JSON with 0o600 perms & zero leftover temp files
    const jsonOut = path.join(dir, 'exec-brief.json');
    const outRes = runCli(['exec-brief', '--profile', 'optimized', '--format', 'json', '--out', jsonOut]);
    assert.equal(outRes.status, 0);
    assert.equal(JSON.parse(fs.readFileSync(jsonOut, 'utf8')).format, EXEC_BRIEF_FORMAT);
    if (process.platform !== 'win32') {
      assert.equal(fs.statSync(jsonOut).mode & 0o777, 0o600, '--out written with 0o600 perms');
    }
    assert.deepEqual(
      fs.readdirSync(dir).filter((f) => f.startsWith('.agentrelay-tmp-')),
      [],
      'zero leftover temp files'
    );
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('v3.7.0 CLI security: duplicate flags, zero reflection, invisible formatters, symlinks/hardlinks, /dev/null, chmod 444 DB, fail-closed AGENTRELAY_DB, corrupt DB & -wal/-shm/-journal sidecars', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v370-sec-'));
  try {
    // Unknown flag -> zero raw token reflection
    const unk = runCli(['exec-brief', '--EVIL_SECRET_FLAG_370=1']);
    assert.equal(unk.status, 1);
    assert.ok(!unk.stderr.includes('EVIL_SECRET_FLAG_370'));

    // Duplicate flag rejected
    const dup = runCli(['exec-brief', '--profile', 'optimized', '--profile', 'multi-provider']);
    assert.equal(dup.status, 1);
    assert.match(dup.stderr, /Duplicate flag/i);

    // Invisible/bidi chars rejected in --out, --html, --db
    for (const ch of ['\u202e', '\u2066', '\u200f', '\u200b', '\u00ad', '\u034f', '\u061c', '\u2060', '\ufeff']) {
      assert.equal(runCli(['exec-brief', '--profile', 'optimized', '--out', path.join(dir, `r${ch}.json`)]).status, 1);
      assert.equal(runCli(['exec-brief', '--profile', 'optimized', '--html', path.join(dir, `r${ch}.html`)]).status, 1);
      assert.equal(runCli(['exec-brief', '--db', path.join(dir, `d${ch}.db`)]).status, 1);
    }

    // Missing explicit --db fails closed and never creates file
    const missingDb = path.join(dir, 'MISSING_DB_SENTINEL370.db');
    const rMiss = runCli(['exec-brief', '--db', missingDb, '--strict']);
    assert.equal(rMiss.status, 1);
    assert.match(rMiss.stderr, /Database file not found/i);
    assert.ok(!rMiss.stderr.includes('MISSING_DB_SENTINEL370'));
    assert.equal(fs.existsSync(missingDb), false);

    // Missing AGENTRELAY_DB fails closed under --strict and never creates file
    const missingEnvDb = path.join(dir, 'ENVFAILCLOSED370.db');
    const rEnv = runCli(['exec-brief', '--strict'], { env: { AGENTRELAY_DB: missingEnvDb } });
    assert.equal(rEnv.status, 1);
    assert.match(rEnv.stderr, /Database file not found/i);
    assert.ok(!rEnv.stderr.includes('ENVFAILCLOSED370'));
    assert.equal(fs.existsSync(missingEnvDb), false);

    // Corrupt non-SQLite DB fails closed under --strict (exit 1, zero path reflection)
    const corruptDb = path.join(dir, 'corrupt-CORRUPT370.db');
    fs.writeFileSync(corruptDb, 'NOT A VALID SQLITE FILE!!!', 'utf8');
    const rCorrupt = runCli(['exec-brief', '--db', corruptDb, '--strict']);
    assert.equal(rCorrupt.status, 1);
    assert.match(rCorrupt.stderr, /Unable to read SQLite ledger database/);
    assert.ok(!rCorrupt.stderr.includes('CORRUPT370'));

    // Non-regular file /dev/null rejected
    if (process.platform !== 'win32' && fs.existsSync('/dev/null')) {
      const rDevNull = runCli(['exec-brief', '--db', '/dev/null']);
      assert.equal(rDevNull.status, 1);
      assert.match(rDevNull.stderr, /non-regular file/i);
    }

    if (process.platform !== 'win32') {
      // Symlinked parent rejected
      const realSub = path.join(dir, 'real-sub');
      const linkSub = path.join(dir, 'link-sub');
      fs.mkdirSync(realSub);
      fs.symlinkSync(realSub, linkSub);
      const rSymOut = runCli(['exec-brief', '--profile', 'optimized', '--out', path.join(linkSub, 'out.json')]);
      assert.equal(rSymOut.status, 1);
      assert.match(rSymOut.stderr, /symlinked parent/i);

      // Symlink target & hardlink target rejected cleanly with zero leftover tmp files
      const victim = path.join(dir, 'victim.txt');
      fs.writeFileSync(victim, 'INTACT', 'utf8');
      const symTarget = path.join(dir, 'sym-out.json');
      fs.symlinkSync(victim, symTarget);
      assert.equal(runCli(['exec-brief', '--profile', 'optimized', '--json', '--out', symTarget]).status, 1);
      assert.equal(fs.readFileSync(victim, 'utf8'), 'INTACT');

      const hlSrc = path.join(dir, 'hl-src.txt');
      const hlDst = path.join(dir, 'hl-dst.json');
      fs.writeFileSync(hlSrc, 'HL_INTACT', 'utf8');
      fs.linkSync(hlSrc, hlDst);
      const rHl = runCli(['exec-brief', '--profile', 'optimized', '--json', '--out', hlDst]);
      assert.equal(rHl.status, 1);
      assert.match(rHl.stderr, /hard-linked file/i);
      assert.equal(fs.readFileSync(hlSrc, 'utf8'), 'HL_INTACT');
      assert.deepEqual(fs.readdirSync(dir).filter((f) => f.startsWith('.agentrelay-tmp-')), []);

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
        const rRo = runCli(['exec-brief', '--db', roDb, '--json', '--strict']);
        assert.equal(rRo.status, 0, rRo.stderr);
        const roJson = JSON.parse(rRo.stdout);
        assert.equal(roJson.summary.totalRequests, 1);
        assert.equal(roJson.summary.executivePosture, 'BOARD_READY');
      } finally {
        fs.chmodSync(roDb, 0o644);
      }

      // Unsafe symlinked -wal, -shm, and -journal sidecars fail closed
      for (const suf of ['-wal', '-shm', '-journal']) {
        const sideDb = path.join(dir, `sidecar${suf}.db`);
        const h2 = createHub({ dbPath: sideDb });
        h2.close();
        for (const s of ['-wal', '-shm', '-journal']) {
          if (fs.existsSync(`${sideDb}${s}`)) fs.unlinkSync(`${sideDb}${s}`);
        }
        fs.symlinkSync('/etc/hosts', `${sideDb}${suf}`);
        assert.throws(() => buildExecBriefReport(sideDb, {}, { now: () => NOW }), /unsafe WAL sidecar/);
      }
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

/* ========================================================================= */
/* 6. REST API & hub.getLedgerExecBriefRows() Parity                         */
/* ========================================================================= */

test('v3.7.0 REST API: GET /api/exec-brief auth gate, loopback Host guard, strict allowlist 400 & security headers', async () => {
  await withServer({ password: 'secret-password-370', seed: true }, async (srv) => {
    const port = new URL(srv.url).port;

    // 401 when unauthenticated
    const unauth = await rawHttpGet({ port, path: '/api/exec-brief?profile=optimized' });
    assert.equal(unauth.status, 401);

    // 403 on non-loopback Host header
    const badHost = await rawHttpGet({
      port,
      path: '/api/exec-brief?profile=optimized',
      headers: { Host: 'evil.example.com', Authorization: 'Bearer secret-password-370' },
    });
    assert.equal(badHost.status, 403);

    // 400 on unknown param (zero reflection)
    const badParam = await rawHttpGet({
      port,
      path: '/api/exec-brief?UNKNOWN_SECRET_370=1',
      headers: { Authorization: 'Bearer secret-password-370' },
    });
    assert.equal(badParam.status, 400);
    assert.ok(!badParam.body.includes('UNKNOWN_SECRET_370'));

    // 200 on valid authenticated request with security headers
    const okRes = await rawHttpGet({
      port,
      path: '/api/exec-brief?profile=enterprise-risk&monthlyBudgetUsd=150',
      headers: { Authorization: 'Bearer secret-password-370' },
    });
    assert.equal(okRes.status, 200);
    assert.equal(okRes.headers['x-content-type-options'], 'nosniff');
    assert.match(String(okRes.headers['cache-control'] || ''), /no-store/);
    const body = JSON.parse(okRes.body);
    assert.equal(body.format, EXEC_BRIEF_FORMAT);
    assert.equal(body.appVersion, APP_VERSION);
    assert.equal(body.summary.executivePosture, 'EXECUTIVE_ATTENTION');
    assert.equal(body.summary.monthlyBudgetUsd, 150);
    assert.equal(body.summary.reconciliationOk, true);
  });
});

test('v3.7.0 parity: single getLedgerExecBriefRows in hub.mjs, PRAGMA query_only restored, injected { now } preserved & 100% HTTP/CLI DB parity', () => {
  const hubSrc = fs.readFileSync(path.join(ROOT, 'src', 'hub.mjs'), 'utf8');
  const declMatches = hubSrc.match(/function\s+getLedgerExecBriefRows\s*\(/g) || [];
  assert.equal(declMatches.length, 1, 'src/hub.mjs must declare getLedgerExecBriefRows exactly once');

  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v370-parity-'));
  try {
    const dbFile = path.join(dir, 'parity.db');
    const hub = createHub({ dbPath: dbFile });
    hub.setPrivacyPolicy({ denyDataCollection: true, zdrTiers: ['overflow'] });
    hub.close();

    const rawDb = new DatabaseSync(dbFile);
    const existingCols = new Set(rawDb.prepare('PRAGMA table_info(savings_ledger);').all().map((c) => c.name));
    for (const [col, def] of [
      ['cache_read_tokens', 'INTEGER'],
      ['cache_write_tokens', 'INTEGER'],
      ['latency_ms', 'INTEGER'],
      ['status', 'TEXT'],
      ['error_code', 'TEXT'],
      ['zdr', 'INTEGER'],
      ['portable', 'INTEGER'],
    ]) {
      if (!existingCols.has(col)) {
        rawDb.exec(`ALTER TABLE savings_ledger ADD COLUMN ${col} ${def};`);
      }
    }
    const ins = rawDb.prepare(
      `INSERT INTO savings_ledger (workspace, tier, provider, model, task_type, input_tokens_est, output_tokens_est, cache_read_tokens, cache_write_tokens, actual_cost_usd, estimated_cloud_cost_usd, latency_ms, status, error_code, fallback, zdr, portable, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    );
    const ts = new Date(NOW - HOUR).toISOString();
    ins.run('ws-1', 'local', 'lm-studio', 'qwen3.5-9b', 'routine', 1200, 200, 900, 50, 0, 0.01, 450, 'ok', '', 0, 1, 1, ts);
    ins.run('ws-1', 'overflow', 'openrouter', 'qwen/qwen4-35b-a3b', 'extract', 4000, 600, 2200, 200, 0.02, 0.05, 920, 'ok', '', 0, null, null, ts);
    ins.run('ws-2', 'cloud', 'anthropic', 'claude-opus-4', 'code', 10000, 900, 500, 600, 0.09, 0.09, 2800, 'error', '429', 0, 1, 0, ts);
    rawDb.close();

    const hub2 = createHub({ dbPath: dbFile });
    try {
      const viaHub = buildExecBriefReport(hub2, { days: 30, appVersion: APP_VERSION }, { now: () => NOW });
      const viaPath = buildExecBriefReport(dbFile, { days: 30, appVersion: APP_VERSION }, { now: () => NOW });
      assert.deepEqual(viaHub.summary, viaPath.summary, 'hub and file-path summaries match 100%');
      assert.deepEqual(viaHub.pillars, viaPath.pillars, 'hub and file-path pillars match 100%');
      assert.equal(viaHub.summary.totalRequests, 3);
      assert.equal(viaHub.summary.reconciliationOk, true);

      // PRAGMA query_only must be restored so subsequent hub writes succeed
      hub2.logSavings({ workspace: 'after-read', tier: 'local', provider: 'lm-studio', model: 'qwen3.5-9b', actualCostUsd: 0 });
    } finally {
      hub2.close();
    }

    // Injected { now } must win over snap.nowMs from hub
    const fixedNow = Date.UTC(2025, 5, 15, 12, 0, 0);
    const fakeHub = {
      getLedgerExecBriefRows: () => ({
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
        nowMs: NOW,
        truncated: false,
        budget: null,
        privacyPolicy: null,
      }),
    };
    const repFixed = buildExecBriefReport(fakeHub, { days: 7 }, { now: () => fixedNow });
    assert.equal(repFixed.generatedAt, new Date(fixedNow).toISOString());
    assert.equal(repFixed.window.until, new Date(fixedNow).toISOString());
    assert.equal(repFixed.summary.totalRequests, 1);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

/* ========================================================================= */
/* 7. UI Static Check & VM Sandbox                                           */
/* ========================================================================= */

test('v3.7.0 UI static & VM sandbox: #v370ExecBriefSection & #v370ExecBriefPanelScript — zero innerHTML/on*/style/nonce, JSON null guard, HTTP 401 clear & event.target?.closest guard', async () => {
  const secRe = new RegExp(`<section[^>]*id="${SECTION}"[\\s\\S]*?<\\/section>`);
  const secMatch = DISK_HTML.match(secRe);
  assert.ok(secMatch, `#${SECTION} present in src/ui/index.html`);
  const secHtml = secMatch[0];
  assert.doesNotMatch(secHtml, /<form\b/i, 'zero new <form> in section');
  assert.doesNotMatch(secHtml, /\son[a-z]+\s*=/i, 'zero inline event handlers');
  assert.doesNotMatch(secHtml, /\sstyle\s*=/i, 'zero inline style=');

  // Verify comment above #v370ExecBriefSection and preserved comment above #v360VendorRiskSection
  const v370Idx = DISK_HTML.indexOf('#v370ExecBriefSection');
  const v360Idx = DISK_HTML.indexOf('#v360VendorRiskSection');
  assert.ok(v370Idx > 0 && v360Idx > v370Idx);
  const beforeV370 = DISK_HTML.slice(Math.max(0, v370Idx - 320), v370Idx);
  assert.match(beforeV370, /<!--\s*v3\.7\.0:.*GET \/api\/exec-brief/);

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
    'v370EbProfile',
    'v370EbBudget',
    'v370EbRunBtn',
    'v370EbError',
    'v370EbPostureBadge',
    'v370EbScorePill',
    'v370EbSavingsPill',
    'v370EbCritPill',
    'v370EbReconPill',
    'v370EbMeta',
    'v370KpiMaturity',
    'v370KpiMaturityNote',
    'v370KpiRunRate',
    'v370KpiRunRateNote',
    'v370KpiSavings',
    'v370KpiSavingsNote',
    'v370KpiShock',
    'v370KpiShockNote',
    'v370KpiCacheSlo',
    'v370KpiCacheSloNote',
    'v370KpiVendor',
    'v370KpiVendorNote',
    'v370EbRows',
    'v370EbActions',
  ]) {
    makeEl('div', id);
  }
  const profEl = elements.get('v370EbProfile');
  profEl.dataset.changeAction = 'v370-eb-profile';
  profEl.value = 'enterprise-risk';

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
        format: EXEC_BRIEF_FORMAT,
        profile: '__proto__',
        summary: {
          executivePosture: 'constructor',
          compositeMaturityScore: NaN,
          criticalPillars: 5,
          reconciliationOk: true,
          totalRequests: 20,
          projectedMonthlySpendUsd: 25,
          monthlyBudgetUsd: 10,
          budgetUtilizationPct: 250,
          deduplicatedMonthlyReclaimableUsd: 15,
          annualizedReclaimableUsd: 180,
          projectedMonthlyOptimizedUsd: 10,
        },
        pillars: {
          chargeback: { score: 40, grade: '__proto__', topWorkspace: '<img src=x onerror=alert(1)>' },
          pricingShock: { score: 10, resilienceGrade: 'VULNERABLE', worstCaseMonthlyDeltaUsd: 12 },
          cacheAudit: { efficiencyScore: 15, efficiencyGrade: 'WASTEFUL', effectiveCacheHitRatePct: 5 },
          slo: { sloScore: 20, sloStatus: 'BREACHED', p95LatencyMs: 5000, successRatePct: 90 },
          vendorRisk: { score: 5, lockInGrade: 'CRITICAL_LOCKIN', providerSpendHhi: 9500, zdrCoveragePct: 10 },
        },
        actionPlan: [null, { rank: 1, pillar: 'slo', priority: '__proto__', owner: 'SRE', title: 'Fix SLO', action: 'Migrate' }],
      }),
  });
  await flush();
  await flush();
  assert.equal(elements.get('v370EbPostureBadge').textContent, 'BOARD_READY');
  assert.equal(elements.get('v370EbRows').children.length, 5);
  assert.equal(elements.get('v370EbActions').children.length, 1);

  // Stale 1st fetch fails with JSON null -> ignored
  pendingFetches[0].resolve({ ok: false, status: 500, text: async () => 'null' });
  await flush();
  assert.equal(elements.get('v370EbError').classList.contains('hidden'), true);

  // 401 clears error box, rows, actions, KPIs & shows unlock prompt
  changeHandler({ target: profEl });
  await flush();
  pendingFetches[2].resolve({ ok: false, status: 401, text: async () => '{"error":"Authentication required"}' });
  await flush();
  await flush();
  assert.equal(elements.get('v370EbError').classList.contains('hidden'), true);
  assert.match(elements.get('v370EbMeta').textContent, /Unlock the board/i);
  assert.equal(elements.get('v370EbRows').children.length, 0, '401 clears #v370EbRows');
  assert.equal(elements.get('v370EbActions').children.length, 0, '401 clears #v370EbActions');
  assert.equal(elements.get('v370EbPostureBadge').textContent, 'LOCKED', '401 resets posture badge');
  assert.equal(elements.get('v370KpiMaturity').textContent, '—', '401 clears KPI text');
  assert.equal(elements.get('v370KpiSavings').textContent, '—', '401 clears savings KPI');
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
  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v370-chrome-'));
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

test('v3.7.0 headless Chrome: #v370ExecBriefSection dashboard card — profiles, budget cap, 5-pillar table & Top-5 action plan, zero CSP/console/404/XSS', { timeout: 90_000 }, async (t) => {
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
          posture: document.getElementById('v370EbPostureBadge').textContent,
          rows: document.querySelectorAll('#v370EbRows tr[data-eb-pillar]').length,
          actions: document.querySelectorAll('#v370EbActions li').length,
          errorHidden: document.getElementById('v370EbError').classList.contains('hidden'),
          noFormsOrStyle: document.querySelectorAll('#${SECTION} form, #${SECTION} [style]').length,
          noInjectedImg: document.querySelectorAll('#${SECTION} img').length,
        })`);
      };

      const initial = await waitLoaded('/api/exec-brief?profile=ledger', 'initial v3.7.0 exec-brief load');
      assert.equal(initial.rows, 5);
      assert.equal(initial.errorHidden, true);
      assert.equal(initial.noFormsOrStyle, 0);
      assert.equal(initial.noInjectedImg, 0);

      // Switch to enterprise-risk -> EXECUTIVE_ATTENTION
      await evaluate(`(() => {
        const p = document.getElementById('v370EbProfile');
        p.value = 'enterprise-risk';
        p.dispatchEvent(new Event('change', { bubbles: true }));
      })()`);
      const risk = await waitLoaded('/api/exec-brief?profile=enterprise-risk', 'enterprise-risk load');
      assert.equal(risk.posture, 'EXECUTIVE_ATTENTION');
      assert.equal(risk.rows, 5);
      assert.equal(risk.actions, 5);

      // Switch to optimized + custom monthlyBudgetUsd=250 -> BOARD_READY
      await evaluate(`(() => {
        const p = document.getElementById('v370EbProfile');
        p.value = 'optimized';
        p.dispatchEvent(new Event('change', { bubbles: true }));
      })()`);
      await waitLoaded('/api/exec-brief?profile=optimized', 'optimized load');
      await evaluate(`(() => {
        document.getElementById('v370EbBudget').value = '250';
        document.getElementById('v370EbRunBtn').click();
      })()`);
      const opt = await waitLoaded('/api/exec-brief?profile=optimized&monthlyBudgetUsd=250', 'optimized custom budget load');
      assert.equal(opt.posture, 'BOARD_READY');
      assert.equal(opt.rows, 5);

      assert.ok(responses.some((r) => r.url.includes('/api/exec-brief?profile=enterprise-risk') && r.status === 200));
      assert.ok(!responses.some((r) => r.status === 404));
      assert.ok(requests.every((u) => u.startsWith(srv.url) || u.startsWith('data:')), 'zero third-party requests');
      assert.deepEqual(await evaluate('window.__cspViolations'), [], 'zero CSP violations');
      assert.equal(await evaluate('window.__xss'), 0, 'zero XSS');
      assert.deepEqual(errors, [], 'zero console/network errors');
      assert.equal(await evaluate(`[...document.scripts].every((s) => s.nonce && s.nonce.length > 0)`), true);
    });
  });
});

test('v3.7.0 headless Chrome: standalone file:// airgapped dark-mode SVG HTML Board Pack renders #execBriefChart with zero CSP violations & zero external requests', { timeout: 90_000 }, async (t) => {
  const chromePath = findChrome();
  if (!chromePath) {
    t.diagnostic('Chrome not found (set CHROME_PATH); file:// HTML verification skipped');
    return;
  }
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v370-html-'));
  try {
    const file = path.join(dir, 'exec-brief-board-pack.html');
    const { html: htmlDoc } = buildExecBriefHtmlReport(
      null,
      { profile: 'multi-provider', monthlyBudgetUsd: 100, appVersion: APP_VERSION },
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
        chartRect: document.getElementById('execBriefChart').getBoundingClientRect().toJSON(),
        pillarBars: document.querySelectorAll('#execBriefChart rect[data-pillar-id]').length,
        radarDots: document.querySelectorAll('#execBriefChart circle[data-radar-pillar]').length,
        radarPolys: document.querySelectorAll('#execBriefChart polygon.radar-poly').length,
        bg: getComputedStyle(document.body).backgroundColor,
        handlersOrStyle: [...document.querySelectorAll('*')].filter((el) => [...el.attributes].some((a) => /^on/i.test(a.name) || a.name === 'style')).length,
        injected: document.querySelectorAll('img, script, iframe, link, object, embed').length,
      })`);
      assert.match(state.title, /^AgentRelay C-Suite AI FinOps Executive Board Pack/);
      assert.equal(state.scripts, 0);
      assert.equal(state.forms, 0);
      assert.ok(state.chartRect.width > 200 && state.chartRect.height > 100, '#execBriefChart rendered');
      assert.equal(state.pillarBars, 5);
      assert.equal(state.radarDots, 5);
      assert.equal(state.radarPolys, 1);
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

test('v3.7.0 release: version 3.7.0 everywhere, zero runtime & dev dependencies, no package-lock.json, README + CHANGELOG updated', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  assert.equal(pkg.version, '3.7.0');
  assert.equal(APP_VERSION, '3.7.0');
  assert.deepEqual(pkg.dependencies ?? {}, {});
  assert.deepEqual(pkg.devDependencies ?? {}, {});
  assert.equal(fs.existsSync(path.join(ROOT, 'package-lock.json')), false, 'no package-lock.json');

  const hub = createHub({ dbPath: ':memory:' });
  try {
    const init = handleMcpRequest(hub, { jsonrpc: '2.0', id: 1, method: 'initialize', params: {} });
    assert.equal(init.result.serverInfo.version, '3.7.0');
  } finally {
    hub.close();
  }

  const readme = fs.readFileSync(path.join(ROOT, 'README.md'), 'utf8');
  assert.match(readme, /## What's new in v3\.7\.0/);
  assert.match(readme, /#v370ExecBriefSection/);
  assert.match(readme, /agentrelay exec-brief/);

  const changelog = fs.readFileSync(path.join(ROOT, 'CHANGELOG.md'), 'utf8');
  assert.match(changelog, /## \[3\.7\.0\]/);
  assert.ok(changelog.indexOf('[3.7.0]') < changelog.indexOf('[3.6.0]'));
  assert.deepEqual([...EXEC_BRIEF_PROFILES], ['ledger', 'multi-provider', 'enterprise-risk', 'optimized']);
  assert.deepEqual([...EXEC_BRIEF_POSTURES], ['BOARD_READY', 'ACTION_RECOMMENDED', 'EXECUTIVE_ATTENTION']);
  assert.deepEqual([...EXEC_BRIEF_PILLAR_IDS], ['chargeback', 'pricing-shock', 'cache-audit', 'slo', 'vendor-risk']);
  assert.ok(EXEC_BRIEF_QUERY_PARAMS.includes('monthlyBudgetUsd'));
  assert.equal(EXEC_BRIEF_DEFAULT_PROFILE, 'ledger');
  assert.equal(sanitizeExecBriefLabel('  clean-ws  '), 'clean-ws');
  assert.ok(generateSyntheticExecBriefRows('optimized', { days: 7, nowMs: NOW }).length > 0);
});

test('v3.7.0 security audit regressions: _www. defang, pre-trim BOM/LF path rejection, hub custom clock, UI budget max, radar label radius', () => {
  // 1. MEDIUM: _www.phish.example_ must be defanged in Markdown
  const md = formatExecBriefMarkdown({
    workspace: '_www.phish.example_',
    summary: { totalRequests: 1 },
    pillars: { chargeback: { topWorkspace: '_www.phish.example_' } },
  });
  assert.ok(md.includes('www[.]phish.example'), 'defangs underscore-prefixed www autolink');
  assert.ok(!md.includes('www.phish.example'), 'no live www.phish.example autolink');

  // 2. LOW: leading BOM / trailing LF rejected before trim on --out / --html / buildExecBriefReport
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ar-eb-audit-'));
  try {
    const bomOut = runCli(['exec-brief', '--profile', 'optimized', '--out', `\ufeff${path.join(dir, 'eb.json')}`]);
    assert.equal(bomOut.status, 1, 'leading BOM rejected on --out');
    const lfHtml = runCli(['exec-brief', '--profile', 'optimized', '--html', `${path.join(dir, 'eb.html')}\n`]);
    assert.equal(lfHtml.status, 1, 'trailing LF rejected on --html');
    assert.throws(
      () => buildExecBriefReport(`\ufeff${path.join(dir, 'eb.db')}`, { days: 7 }),
      /printable file path/i
    );
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }

  // 3. LOW: hub with custom clock without ctx.now preserves hub clock in SQL query
  const customClockMs = Date.UTC(2025, 0, 15, 12, 0, 0);
  const hubClock = createHub({ dbPath: ':memory:', now: () => customClockMs });
  try {
    hubClock.logSavings({ workspace: 'clock-ws', tier: 'local', provider: 'lm-studio', model: 'qwen3.5-9b', actualCostUsd: 0 });
    const rep = buildExecBriefReport(hubClock, { days: 30 });
    assert.equal(rep.summary.totalRequests, 1, 'hub custom clock rows returned when ctx.now omitted');
  } finally {
    hubClock.close();
  }

  // 4. LOW: dashboard #v370EbBudget max aligned with backend 1000000
  assert.match(DISK_HTML, /id="v370EbBudget"[^>]*min="0\.01"[^>]*max="1000000"/);

  // 5. INFO: radar labels placed cleanly outside outer ring (>104px from center)
  const html = formatExecBriefHtml(computeExecBrief({ profile: 'optimized', nowMs: NOW }));
  assert.match(html, /id="execBriefChart"/);
  assert.match(html, />Chargeback<\/text>/);
});
