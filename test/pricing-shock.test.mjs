/**
 * v3.3.0 — Comprehensive test suite for LLM Pricing-Shock & Provider-Outage Sensitivity Simulator:
 *   - Core engine & BigInt micro-dollar / penny-safe math invariants across all 8 built-in
 *     stress scenarios + custom overrides (`--shock-provider`, `--shock-multiplier`, `--outage-provider`),
 *     exact `baselineCostCents + deltaCostCents === simulatedCostCents`, overflow clamping,
 *     runway / breach days, failover tier/provider/model redistribution, and mitigations.
 *   - Time & scope filtering: `--days`, `--window`, `--since`, `--until`, `--workspace`, and
 *     deterministic synthetic profiles (`multi-provider`, `cloud-heavy`, `local-first`).
 *   - Security hardening: CSV formula injection (`=`, `+`, `-`, `@`, `\t`, `\r`, full-width, ANSI-split),
 *     ANSI/C1-CSI/secret/credential-URL scrubbing across all 5 renderers, prototype pollution prevention,
 *     SVG bounded finite coordinates, path traversal & `O_NOFOLLOW`/`O_NONBLOCK`/`fchmodSync(0o600)`
 *     file safety, `chmod 444` read-only DB, zero DB creation on invalid/synthetic runs, SHA-256 CSP.
 *   - CLI (`agentrelay shock`), REST (`GET /api/shock`), UI (`#v330ShockSection` + `#v330ShockPanelScript`),
 *     VM sandbox, and real headless `google-chrome` verification (dashboard + `file://` SVG HTML report).
 *   - Release checks: version `3.3.0`, zero runtime & dev deps, no `package-lock.json`, README + CHANGELOG.
 */
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { spawn, spawnSync } from 'node:child_process';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { fileURLToPath, pathToFileURL } from 'node:url';
import vm from 'node:vm';

import { cleanSecretSafe, scrubUrlCredentials } from '../src/anomalies.mjs';
import { csvCell, isFormulaLike } from '../src/csv.mjs';
import { APP_VERSION, createHub } from '../src/hub.mjs';
import { handleMcpRequest } from '../src/mcp.mjs';
import { startServer } from '../src/server.mjs';
import {
  SHOCK_BUILTIN_SCENARIOS,
  SHOCK_CSV_COLUMNS,
  SHOCK_DEFAULT_DAYS,
  SHOCK_DEFAULT_MULTIPLIER,
  SHOCK_DEFAULT_PROFILE,
  SHOCK_DEFAULT_SCENARIO,
  SHOCK_FORMAT,
  SHOCK_GRADES,
  SHOCK_HTML_CSP,
  SHOCK_HTML_CSS,
  SHOCK_HTML_STYLE_HASH,
  SHOCK_MAX_DAYS,
  SHOCK_MAX_MULTIPLIER,
  SHOCK_MAX_ROWS,
  SHOCK_MIN_DAYS,
  SHOCK_MIN_MULTIPLIER,
  SHOCK_PROFILES,
  SHOCK_QUERY_PARAMS,
  SHOCK_SCENARIOS,
  SHOCK_SCHEMA_VERSION,
  SHOCK_SEVERITIES,
  buildPricingShockHtmlReport,
  buildPricingShockReport,
  computePricingShock,
  escShockHtml,
  formatShockCsv,
  formatShockHtml,
  formatShockJson,
  formatShockMarkdown,
  formatShockText,
  generateSyntheticShockRows,
  normalizeShockOptions,
  parseShockQuery,
  sanitizeShockCsvCell,
  sanitizeShockLabel,
} from '../src/pricing-shock.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const CLI = path.join(ROOT, 'bin', 'agentrelay.mjs');
const DISK_HTML = fs.readFileSync(path.join(ROOT, 'src', 'ui', 'index.html'), 'utf8');
const NOW = Date.parse('2026-12-29T16:30:00.000Z');
const DAY = 86_400_000;
const SECTION = 'v330ShockSection';
const SCRIPT_ID = 'v330ShockPanelScript';
const EVIL_STR = '<img src=x onerror="window.__xss=1">';

function extractScript(id) {
  const re = new RegExp(`<script([^>]*id="${id}"[^>]*)>([\\s\\S]*?)<\\/script>`, 'i');
  const m = DISK_HTML.match(re);
  return m ? { attrs: m[1], body: m[2] } : null;
}

function sectionHtml(id) {
  const idx = DISK_HTML.indexOf(`id="${id}"`);
  assert.ok(idx !== -1, `section ${id} exists in index.html`);
  const start = DISK_HTML.lastIndexOf('<section', idx);
  const end = DISK_HTML.indexOf('</section>', idx) + '</section>'.length;
  return DISK_HTML.slice(start, end);
}

const panelScript = extractScript(SCRIPT_ID);

function runCli(args, env = {}) {
  return spawnSync(process.execPath, [CLI, ...args], {
    encoding: 'utf8',
    timeout: 20_000,
    env: { ...process.env, AGENTRELAY_NO_OPEN: '1', ...env },
  });
}

async function withServer(opts = {}, fn) {
  const hub = createHub({ dbPath: ':memory:' });
  if (opts.seed) opts.seed(hub);
  const srv = await startServer({
    hub,
    host: opts.host || '127.0.0.1',
    port: 0,
    password: opts.password || '',
  });
  try {
    return await fn(srv, hub);
  } finally {
    await srv.close();
    hub.close();
  }
}

function rawHttpGet(port, reqPath, headers = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request({ hostname: '127.0.0.1', port, path: reqPath, method: 'GET', headers }, (res) => {
      let body = '';
      res.setEncoding('utf8');
      res.on('data', (c) => {
        body += c;
      });
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body }));
    });
    req.on('error', reject);
    req.end();
  });
}

function flush() {
  return new Promise((r) => setImmediate(r));
}

/* ========================================================================= */
/* 1. Exported Vocabulary, Bounds, Query Validation & SHA-256 CSP Hash       */
/* ========================================================================= */

test('v3.3.0 shock: exported vocabulary, bounds, allowlist & exact SHA-256 CSP hash', () => {
  assert.equal(SHOCK_FORMAT, 'agentrelay-pricing-shock');
  assert.equal(SHOCK_SCHEMA_VERSION, 1);
  assert.equal(SHOCK_MIN_DAYS, 1);
  assert.equal(SHOCK_MAX_DAYS, 90);
  assert.equal(SHOCK_DEFAULT_DAYS, 30);
  assert.equal(SHOCK_MAX_ROWS, 250_000);
  assert.equal(SHOCK_MIN_MULTIPLIER, 0.1);
  assert.equal(SHOCK_MAX_MULTIPLIER, 10.0);
  assert.equal(SHOCK_DEFAULT_MULTIPLIER, 1.25);
  assert.equal(SHOCK_DEFAULT_PROFILE, 'ledger');
  assert.equal(SHOCK_DEFAULT_SCENARIO, 'all');
  assert.equal(SHOCK_BUILTIN_SCENARIOS.length, 8);
  assert.ok(Object.isFrozen(SHOCK_PROFILES));
  assert.ok(Object.isFrozen(SHOCK_SCENARIOS));
  assert.ok(Object.isFrozen(SHOCK_BUILTIN_SCENARIOS));
  assert.ok(Object.isFrozen(SHOCK_GRADES));
  assert.ok(Object.isFrozen(SHOCK_SEVERITIES));
  assert.ok(Object.isFrozen(SHOCK_QUERY_PARAMS));
  assert.ok(Object.isFrozen(SHOCK_CSV_COLUMNS));

  const expectedHash = `sha256-${crypto.createHash('sha256').update(SHOCK_HTML_CSS, 'utf8').digest('base64')}`;
  assert.equal(SHOCK_HTML_STYLE_HASH, expectedHash);
  assert.ok(SHOCK_HTML_CSP.includes(`style-src '${expectedHash}'`));
  assert.ok(SHOCK_HTML_CSP.includes("script-src 'none'"));
  assert.ok(SHOCK_HTML_CSP.includes("default-src 'none'"));
});

test('v3.3.0 shock: normalizeShockOptions & parseShockQuery strict validation (400 zero reflection)', () => {
  const def = normalizeShockOptions();
  assert.equal(def.days, 30);
  assert.equal(def.profile, 'ledger');
  assert.equal(def.scenario, 'all');
  assert.equal(def.workspace, null);
  assert.equal(def.shockProvider, null);
  assert.equal(def.shockMultiplier, null);
  assert.equal(def.outageProvider, null);

  // window alias & ISO since/until + idempotency
  const w1 = normalizeShockOptions({ window: '14d', since: '2026-12-01', until: '2026-12-29' });
  assert.equal(w1.days, 14);
  assert.equal(w1.since, '2026-12-01T00:00:00.000Z');
  assert.equal(w1.until, '2026-12-29T23:59:59.999Z');
  const w1Again = normalizeShockOptions(w1);
  assert.deepEqual(w1Again, w1);

  // Custom overrides automatically pick scenario='custom'
  const custom = normalizeShockOptions({ shockProvider: 'OpenAI', shockMultiplier: '1.75', outageProvider: 'LM-Studio' });
  assert.equal(custom.scenario, 'custom');
  assert.equal(custom.shockProvider, 'openai');
  assert.equal(custom.shockMultiplier, 1.75);
  assert.equal(custom.outageProvider, 'local');
  assert.deepEqual(normalizeShockOptions(custom), custom);

  // Invalid inputs reject with statusCode=400 and never reflect untrusted input
  const sentinel = 'SENTINEL_UNTRUSTED_999';
  const badCalls = [
    () => normalizeShockOptions({ days: 0 }),
    () => normalizeShockOptions({ days: 91 }),
    () => normalizeShockOptions({ days: true }),
    () => normalizeShockOptions({ days: 7, window: '14d' }),
    () => normalizeShockOptions({ window: '999d' }),
    () => normalizeShockOptions({ since: '2026-02-31' }),
    () => normalizeShockOptions({ since: '2026-12-29', until: '2026-12-01' }),
    () => normalizeShockOptions({ since: '2024-01-01', until: '2026-12-29' }),
    () => computePricingShock({ since: '2020-01-01', nowMs: NOW }),
    () => normalizeShockOptions({ profile: sentinel }),
    () => normalizeShockOptions({ scenario: sentinel }),
    () => normalizeShockOptions({ scenario: 'custom' }),
    () => normalizeShockOptions({ scenario: 'flagship-hike-25', shockMultiplier: 2 }),
    () => normalizeShockOptions({ shockMultiplier: 0.05 }),
    () => normalizeShockOptions({ shockMultiplier: 10.5 }),
    () => normalizeShockOptions({ shockMultiplier: true }),
    () => normalizeShockOptions({ shockProvider: '__proto__' }),
    () => normalizeShockOptions({ shockProvider: 'bad provider!' }),
    () => normalizeShockOptions({ outageProvider: 'all' }),
    () => normalizeShockOptions({ monthlyBudgetUsd: 0 }),
    () => normalizeShockOptions({ monthlyBudgetUsd: 1_000_001 }),
    () => normalizeShockOptions({ workspace: 'a'.repeat(129) }),
    () => normalizeShockOptions({ workspace: 'bad\u001b[31mws' }),
    () => parseShockQuery(new URLSearchParams(`evilParam=${sentinel}`)),
    () => parseShockQuery(new URLSearchParams('__proto__=1')),
    () => parseShockQuery(new URLSearchParams('days=7&days=14')),
    () => parseShockQuery(new URLSearchParams('profile=')),
    () => parseShockQuery(new URLSearchParams(`workspace=${'a'.repeat(260)}`)),
    () => {
      const sp = new URLSearchParams();
      for (let i = 0; i < 17; i++) sp.append(`k${i}`, '1');
      return parseShockQuery(sp);
    },
  ];
  for (const fn of badCalls) {
    assert.throws(fn, (err) => {
      assert.equal(err.statusCode, 400);
      assert.ok(!err.message.includes(sentinel), `error leaked untrusted input: ${err.message}`);
      return true;
    });
  }
});

/* ========================================================================= */
/* 2. Core BigInt Math, All 8 Scenarios, Custom Overrides & Profiles         */
/* ========================================================================= */

test('v3.3.0 math #1: exact BigInt penny reconciliation & expected deltas across all 8 built-in scenarios', () => {
  const rows = [
    { workspace: 'app', tier: 'local', provider: 'lm-studio', model: 'qwen3.5-9b', inputTokens: 2000, outputTokens: 200, actualCostUsd: 0, estimatedCloudCostUsd: 0.5, createdAt: NOW - DAY },
    { workspace: 'app', tier: 'overflow', provider: 'openrouter', model: 'qwen/qwen4-35b-a3b', inputTokens: 20000, outputTokens: 500, actualCostUsd: 0.1, estimatedCloudCostUsd: 1.0, createdAt: NOW - DAY },
    { workspace: 'app', tier: 'cloud', provider: 'anthropic', model: 'claude-sonnet-4', inputTokens: 5000, outputTokens: 1000, actualCostUsd: 1.0, estimatedCloudCostUsd: 1.0, createdAt: NOW - DAY },
    { workspace: 'app', tier: 'cloud', provider: 'openai', model: 'gpt-4.1', inputTokens: 5000, outputTokens: 1000, actualCostUsd: 2.0, estimatedCloudCostUsd: 2.0, createdAt: NOW - DAY },
    { workspace: 'app', tier: 'cloud', provider: 'google', model: 'gemini-2.5-pro', inputTokens: 5000, outputTokens: 1000, actualCostUsd: 1.0, estimatedCloudCostUsd: 1.0, createdAt: NOW - DAY },
  ];

  const report = computePricingShock({ rows, days: 30, monthlyBudgetUsd: 10, nowMs: NOW });
  assert.equal(report.format, SHOCK_FORMAT);
  assert.equal(report.scenarios.length, 8);
  assert.equal(report.baseline.costCents, 410); // $4.10
  assert.equal(report.baseline.costUsd, 4.1);
  assert.equal(report.summary.reconciliationOk, true);

  const byId = Object.fromEntries(report.scenarios.map((s) => [s.id, s]));

  // Every scenario satisfies exact integer-cent invariant: baseline + delta === simulated
  for (const s of report.scenarios) {
    assert.equal(s.baselineCostCents + s.deltaCostCents, s.simulatedCostCents, `penny reconciliation on ${s.id}`);
    assert.equal(s.reconciliationOk, true);
  }

  // Flagship +25%: cloud spend $4.00 -> $5.00 (+$1.00 = +100 cents), total $5.10
  assert.equal(byId['flagship-hike-25'].affectedRequests, 3);
  assert.equal(byId['flagship-hike-25'].deltaCostCents, 100);
  assert.equal(byId['flagship-hike-25'].simulatedCostCents, 510);

  // Flagship +50%: cloud spend $4.00 -> $6.00 (+$2.00 = +200 cents), total $6.10
  assert.equal(byId['flagship-hike-50'].deltaCostCents, 200);
  assert.equal(byId['flagship-hike-50'].simulatedCostCents, 610);

  // OpenAI outage: $2.00 * 1.15 = $2.30 (+$0.30 = +30 cents), moves openai -> anthropic
  assert.equal(byId['outage-openai'].affectedRequests, 1);
  assert.equal(byId['outage-openai'].deltaCostCents, 30);
  assert.ok(byId['outage-openai'].redistribution.failoverRoutes.some((r) => r.route === 'openai (cloud) -> anthropic (cloud)'));

  // Anthropic outage: $1.00 * 1.10 = $1.10 (+10 cents)
  assert.equal(byId['outage-anthropic'].affectedRequests, 1);
  assert.equal(byId['outage-anthropic'].deltaCostCents, 10);

  // Google outage: $1.00 * 1.20 = $1.20 (+20 cents)
  assert.equal(byId['outage-google'].affectedRequests, 1);
  assert.equal(byId['outage-google'].deltaCostCents, 20);

  // OpenRouter outage: $0.10 overflow -> $1.00 cloud (+90 cents)
  assert.equal(byId['outage-openrouter'].affectedRequests, 1);
  assert.equal(byId['outage-openrouter'].deltaCostCents, 90);

  // Cache degradation: +35% on paid ($4.10 * 0.35 = $1.435 -> 144 cents), local untouched
  assert.equal(byId['cache-degradation'].affectedRequests, 4);
  assert.equal(byId['cache-degradation'].deltaCostCents, 144);
  assert.equal(byId['cache-degradation'].simulatedCostCents, 554);

  // Local offline -> cloud: $0.00 -> $0.50 (+50 cents), moves local -> cloud
  assert.equal(byId['local-offline-cloud'].affectedRequests, 1);
  assert.equal(byId['local-offline-cloud'].deltaCostCents, 50);
  assert.ok(byId['local-offline-cloud'].redistribution.failoverRoutes.some((r) => r.route === 'local (local) -> anthropic (cloud)'));
  assert.ok(report.mitigations.length >= 1);
});

test('v3.3.0 math #2: custom shock overrides, sub-cent precision & extreme 1e9 overflow safety', () => {
  // Custom discount multiplier (0.5x on openai) yields negative delta cleanly reconciled
  const rows = [
    { workspace: 'fin', tier: 'cloud', provider: 'openai', model: 'gpt-4.1', actualCostUsd: 0.004, estimatedCloudCostUsd: 0.004, createdAt: NOW - DAY },
    { workspace: 'fin', tier: 'cloud', provider: 'openai', model: 'gpt-4.1', actualCostUsd: 0.004, estimatedCloudCostUsd: 0.004, createdAt: NOW - DAY },
    { workspace: 'fin', tier: 'cloud', provider: 'openai', model: 'gpt-4.1', actualCostUsd: 0.004, estimatedCloudCostUsd: 0.004, createdAt: NOW - DAY },
  ];
  const discount = computePricingShock({
    rows,
    days: 30,
    shockProvider: 'openai',
    shockMultiplier: 0.5,
    monthlyBudgetUsd: 5,
    nowMs: NOW,
  });
  assert.equal(discount.scenario, 'custom');
  assert.equal(discount.scenarios.length, 1);
  const sc = discount.scenarios[0];
  assert.equal(sc.baselineCostMicroUsd, '12000');
  assert.equal(sc.simulatedCostMicroUsd, '6000');
  assert.equal(sc.deltaCostMicroUsd, '-6000');
  assert.equal(sc.baselineCostCents + sc.deltaCostCents, sc.simulatedCostCents);
  assert.equal(sc.deltaPct, -50);

  // Extreme 1e9 USD rows * 10x multiplier: strictly finite, exact BigInt reconciliation, zero NaN/Infinity
  const hugeRows = Array.from({ length: 120 }, (_, i) => ({
    workspace: 'mega',
    tier: 'cloud',
    provider: 'anthropic',
    model: 'claude-opus-4',
    actualCostUsd: 1e15, // clamped to 1e9 per row
    estimatedCloudCostUsd: 1e15,
    createdAt: NOW - (i + 1) * 60_000,
  }));
  const huge = computePricingShock({
    rows: hugeRows,
    days: 30,
    shockProvider: 'anthropic',
    shockMultiplier: 10,
    monthlyBudgetUsd: 1_000_000,
    nowMs: NOW,
  });
  const hs = huge.scenarios[0];
  assert.equal(hs.reconciliationOk, true);
  assert.equal(hs.baselineCostCents + hs.deltaCostCents, hs.simulatedCostCents);
  assert.ok(Number.isFinite(hs.deltaCostUsd) && Number.isFinite(hs.deltaPct) && Number.isFinite(hs.budgetImpactPct));
  assert.equal(hs.severity, 'CRITICAL');
  assert.equal(huge.summary.resilienceGrade, 'VULNERABLE');
});

test('v3.3.0 profiles & time/workspace filters: deterministic profiles and --since/--until window slicing', () => {
  for (const profile of ['multi-provider', 'cloud-heavy', 'local-first']) {
    const a = computePricingShock({ profile, days: 30, monthlyBudgetUsd: 10, nowMs: NOW });
    const b = computePricingShock({ profile, days: 30, monthlyBudgetUsd: 10, nowMs: NOW });
    assert.deepEqual(a, b, `profile ${profile} is byte-deterministic`);
    assert.equal(a.scenarios.length, 8);
    assert.equal(a.summary.reconciliationOk, true);
    assert.ok(a.baseline.totalRequests > 0);
  }

  // cloud-heavy with low $5 budget -> VULNERABLE; local-first with high $500 budget -> RESILIENT
  const vuln = computePricingShock({ profile: 'cloud-heavy', days: 30, monthlyBudgetUsd: 5, nowMs: NOW });
  assert.equal(vuln.summary.resilienceGrade, 'VULNERABLE');
  assert.ok(vuln.summary.breachingScenarioCount >= 1);

  const resil = computePricingShock({ profile: 'local-first', days: 30, monthlyBudgetUsd: 500, nowMs: NOW });
  assert.equal(resil.summary.resilienceGrade, 'RESILIENT');
  assert.equal(resil.summary.breachingScenarioCount, 0);

  // since/until & case-insensitive workspace filtering
  const rows = [
    { workspace: 'AlphaTeam', tier: 'cloud', provider: 'openai', actualCostUsd: 2, createdAt: '2026-12-05T12:00:00.000Z' },
    { workspace: 'AlphaTeam', tier: 'cloud', provider: 'openai', actualCostUsd: 3, createdAt: '2026-12-20T12:00:00.000Z' },
    { workspace: 'BetaTeam', tier: 'cloud', provider: 'openai', actualCostUsd: 9, createdAt: '2026-12-20T12:00:00.000Z' },
  ];
  const filtered = computePricingShock({
    rows,
    since: '2026-12-15',
    until: '2026-12-25',
    workspace: 'alphateam',
    scenario: 'flagship-hike-50',
    nowMs: NOW,
  });
  assert.equal(filtered.baseline.totalRequests, 1);
  assert.equal(filtered.baseline.costUsd, 3);
  assert.equal(filtered.scenarios[0].simulatedCostUsd, 4.5);
});

/* ========================================================================= */
/* 3. Security Hardening: CSV Injection, Secret Scrubbing, Prototype, SVG    */
/* ========================================================================= */

test('v3.3.0 security #1: CSV formula injection neutralized for =, +, -, @, \\t, \\r, full-width & ANSI-split', () => {
  const payloads = [
    '=CMD("calc")',
    '+1+1',
    '-2+3',
    '@SUM(A1:A2)',
    '\t=1+1',
    '\r+1+1',
    '\u001b[31m=HYPERLINK("https://evil.example")',
    '\uff1d1+1',
    '  =2+2',
  ];
  for (const p of payloads) {
    const cell = sanitizeShockCsvCell(p);
    assert.ok(cell.startsWith('"\''), `expected formula neutralization for ${JSON.stringify(p)}, got ${cell}`);
    assert.ok(!cell.includes('\u001b'), 'ANSI stripped');
  }
  assert.equal(sanitizeShockCsvCell(42.5), '42.5');
  assert.equal(sanitizeShockCsvCell(-12.5), '-12.5');
  assert.equal(sanitizeShockCsvCell(true), 'true');

  const rep = computePricingShock({
    rows: [
      { workspace: '=CMD("pwn")', tier: 'cloud', provider: 'openai', actualCostUsd: 1, createdAt: NOW - DAY },
    ],
    workspace: '=CMD("pwn")',
    scenario: 'flagship-hike-25',
    nowMs: NOW,
  });
  const csv = formatShockCsv(rep);
  assert.ok(csv.includes('"\'=CMD(""pwn"")"'), 'CSV workspace column neutralized');
  assert.ok(!csv.includes('"=CMD'));
});

test('v3.3.0 security #2: ANSI, C1-CSI, secrets & credential URLs scrubbed across ALL 5 renderers + prototype safety', () => {
  const secretKey = 'sk-ant-api03-SUPERSECRETKEYVALUE1234567890';
  const credUrl = 'https://admin:TopSecretPass99@api.example.com/v1?api_key=MYSECRETTOKEN42';
  const rows = [
    {
      workspace: `\u001b[31mws_${secretKey}\u009b2K ${credUrl}`,
      tier: 'cloud',
      provider: '__proto__',
      model: `constructor ${secretKey}`,
      actualCostUsd: 1.5,
      createdAt: NOW - DAY,
    },
    {
      workspace: 'prototype',
      tier: 'overflow',
      provider: 'constructor',
      model: 'prototype',
      actualCostUsd: 0.5,
      createdAt: NOW - DAY,
    },
  ];
  const rep = computePricingShock({ rows, days: 30, nowMs: NOW });
  assert.equal(({}).polluted, undefined);
  assert.equal(Object.prototype.baselineRequests, undefined);

  const outputs = [
    formatShockText(rep),
    formatShockJson(rep),
    formatShockCsv(rep),
    formatShockMarkdown(rep),
    formatShockHtml(rep),
  ];
  for (const out of outputs) {
    assert.ok(!out.includes(secretKey), 'secret key scrubbed');
    assert.ok(!out.includes('TopSecretPass99'), 'URL password scrubbed');
    assert.ok(!out.includes('MYSECRETTOKEN42'), 'URL secret query param scrubbed');
    assert.ok(!out.includes('\u001b['), 'ANSI CSI stripped');
    assert.ok(!out.includes('\u009b'), 'C1 CSI stripped');
  }
  const html = outputs[4];
  assert.ok(!html.includes('<script'), 'zero scripts in airgapped HTML');
  assert.ok(!/\son[a-z]+\s*=/i.test(html), 'zero inline handlers');
  assert.ok(!/\sstyle\s*=/i.test(html), 'zero inline style=');
  assert.ok(!html.includes('<form'), 'zero forms');
  assert.ok(html.includes(SHOCK_HTML_CSP), 'exact SHA-256 CSP present');
});

test('v3.3.0 security #3: malformed renderer inputs & SVG coordinates strictly bounded inside viewBox', () => {
  const malformed = {
    format: SHOCK_FORMAT,
    profile: EVIL_STR,
    workspace: EVIL_STR,
    monthlyBudgetUsd: Infinity,
    baseline: { totalRequests: NaN, costUsd: -50, projectedMonthlyCostUsd: Infinity },
    summary: { resilienceGrade: '__proto__', riskScore: 9999, worstCaseDeltaPct: Infinity, reconciliationOk: true },
    scenarios: [
      null,
      {
        id: EVIL_STR,
        label: EVIL_STR,
        severity: '__proto__',
        affectedRequests: -10,
        affectedPct: 500,
        baselineCostUsd: Infinity,
        simulatedCostUsd: NaN,
        deltaCostUsd: Infinity,
        deltaPct: Infinity,
        projectedMonthlyBaselineUsd: 1e30,
        projectedMonthlySimulatedUsd: 1e30,
        projectedMonthlyDeltaUsd: 1e30,
        budgetImpactPct: Infinity,
        simulatedBreachDays: -5,
      },
    ],
    mitigations: [null, { priority: 'constructor', title: EVIL_STR, action: EVIL_STR, estimatedMitigationUsd: NaN }],
  };

  assert.doesNotThrow(() => formatShockText(malformed));
  assert.doesNotThrow(() => formatShockJson(malformed));
  assert.doesNotThrow(() => formatShockCsv(malformed));
  assert.doesNotThrow(() => formatShockMarkdown(malformed));
  const html = formatShockHtml(malformed);
  assert.ok(!html.includes(EVIL_STR), 'HTML escaped');
  assert.ok(!html.includes('NaN') && !html.includes('Infinity'), 'no NaN/Infinity in SVG HTML');

  // Verify every numeric SVG coordinate in rect/line/text is finite and inside [0, 960] x [0, 290]
  const svg = html.slice(html.indexOf('<svg'), html.indexOf('</svg>') + 6);
  for (const m of svg.matchAll(/\b(x|y|x1|y1|x2|y2|width|height)="([^"]+)"/g)) {
    const val = Number(m[2]);
    assert.ok(Number.isFinite(val), `SVG attr ${m[1]}=${m[2]} is finite`);
    assert.ok(val >= 0 && val <= 960, `SVG attr ${m[1]}=${val} bounded`);
  }
});

/* ========================================================================= */
/* 4. Read-Only SQLite Loader & chmod 444 DB                                 */
/* ========================================================================= */

test('v3.3.0 SQLite loader: Hub, raw DatabaseSync (restores PRAGMA query_only) & chmod 444 read-only DB', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v330-db-'));
  const dbFile = path.join(dir, 'readonly.db');
  try {
    const hub = createHub({ dbPath: dbFile });
    hub.logSavings({
      workspace: 'prod',
      tier: 'cloud',
      provider: 'openai',
      model: 'gpt-4.1',
      inputTokensEst: 4000,
      outputTokensEst: 1000,
      actualCostUsd: 1.5,
      estimatedCloudCostUsd: 1.5,
    });
    hub.logSavings({
      workspace: 'prod',
      tier: 'local',
      provider: 'lm-studio',
      model: 'qwen3.5-9b',
      inputTokensEst: 3000,
      outputTokensEst: 300,
      actualCostUsd: 0,
      estimatedCloudCostUsd: 0.4,
    });
    const viaHub = buildPricingShockReport(hub, { days: 30, monthlyBudgetUsd: 50 });
    assert.equal(viaHub.baseline.totalRequests, 2);
    assert.equal(viaHub.baseline.costCents, 150);
    hub.close();

    // Raw DatabaseSync restores PRAGMA query_only
    const rawDb = new DatabaseSync(dbFile);
    const viaRaw = buildPricingShockReport(rawDb, { days: 30, monthlyBudgetUsd: 50 });
    assert.equal(viaRaw.baseline.totalRequests, 2);
    const qOnly = rawDb.prepare('PRAGMA query_only;').get();
    assert.equal(Number(qOnly.query_only ?? Object.values(qOnly)[0]), 0, 'PRAGMA query_only restored');
    rawDb.close();

    // chmod 444 read-only SQLite file works without modifying DB
    fs.chmodSync(dbFile, 0o444);
    const viaPath = buildPricingShockReport(dbFile, { days: 30, monthlyBudgetUsd: 50 });
    assert.equal(viaPath.baseline.totalRequests, 2);
    assert.equal(viaPath.summary.reconciliationOk, true);
  } finally {
    try {
      fs.chmodSync(dbFile, 0o600);
    } catch {
      /* ignore */
    }
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

/* ========================================================================= */
/* 5. CLI (`agentrelay shock`) & File I/O Security Hardening                 */
/* ========================================================================= */

test('v3.3.0 CLI security: rejects blank =-syntax, conflicts, path traversal, symlinks, FIFOs, missing DB & never creates DB', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v330-cli-sec-'));
  const nonExistentDb = path.join(dir, 'must-not-exist.db');
  try {
    // Reject blank =-syntax on value flags without creating DB
    for (const flag of [
      '--days=',
      '--window=',
      '--since=',
      '--until=',
      '--workspace=',
      '--profile=',
      '--scenario=',
      '--shock-provider=',
      '--shock-multiplier=',
      '--outage-provider=',
      '--monthly-budget=',
      '--format=',
      '--html=',
      '--out=',
      '--db=',
    ]) {
      const r = runCli(['shock', flag], { AGENTRELAY_DB: nonExistentDb });
      assert.equal(r.status, 1, `blank ${flag} rejected`);
    }

    // Missing explicit --db on ledger profile exits 1 and never creates DB
    const missing = runCli(['shock', '--db', nonExistentDb]);
    assert.equal(missing.status, 1);
    assert.equal(fs.existsSync(nonExistentDb), false);

    // Path traversal rejected on --out and --html
    const trav1 = runCli(['shock', '--profile', 'multi-provider', '--out', '../escape.json'], { AGENTRELAY_DB: nonExistentDb });
    assert.equal(trav1.status, 1);
    const trav2 = runCli(['shock', '--profile', 'multi-provider', '--html', `${dir}/../escape.html`], { AGENTRELAY_DB: nonExistentDb });
    assert.equal(trav2.status, 1);

    // Format conflict rejected
    const conflict = runCli(['shock', '--profile', 'multi-provider', '--format', 'json', '--csv']);
    assert.equal(conflict.status, 1);

    // Symlink target rejected via O_NOFOLLOW
    const realTarget = path.join(dir, 'real.html');
    const symLink = path.join(dir, 'sym.html');
    fs.writeFileSync(realTarget, 'DO_NOT_TOUCH', 'utf8');
    fs.symlinkSync(realTarget, symLink);
    const symRes = runCli(['shock', '--profile', 'multi-provider', '--html', symLink]);
    assert.equal(symRes.status, 1);
    assert.equal(fs.readFileSync(realTarget, 'utf8'), 'DO_NOT_TOUCH');

    // FIFO rejected via O_NONBLOCK + isFile()
    if (process.platform !== 'win32') {
      const fifo = path.join(dir, 'pipe.csv');
      const mk = spawnSync('mkfifo', [fifo]);
      if (mk.status === 0) {
        const fifoRes = runCli(['shock', '--profile', 'multi-provider', '--format', 'csv', '--out', fifo]);
        assert.equal(fifoRes.status, 1);
      }
    }

    // Synthetic profile never creates DB
    const synRes = runCli(['shock', '--profile', 'multi-provider', '--format', 'json'], { AGENTRELAY_DB: nonExistentDb });
    assert.equal(synRes.status, 0);
    assert.equal(fs.existsSync(nonExistentDb), false);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('v3.3.0 CLI: --format json|md|csv|html, --html/--out (0o600 pre-write), custom overrides & --strict (0 & 2)', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v330-cli-'));
  try {
    // JSON format
    const jsonRes = runCli(['shock', '--profile', 'multi-provider', '--format', 'json']);
    assert.equal(jsonRes.status, 0, jsonRes.stderr);
    const parsed = JSON.parse(jsonRes.stdout);
    assert.equal(parsed.format, SHOCK_FORMAT);
    assert.equal(parsed.scenarios.length, 8);

    // Markdown format (--format md)
    const mdRes = runCli(['shock', '--profile', 'multi-provider', '--format', 'md']);
    assert.equal(mdRes.status, 0, mdRes.stderr);
    assert.ok(mdRes.stdout.includes('# AgentRelay LLM Pricing-Shock & Provider-Outage Sensitivity Report'));

    // CSV format (--format csv)
    const csvRes = runCli(['shock', '--profile', 'multi-provider', '--format', 'csv']);
    assert.equal(csvRes.status, 0, csvRes.stderr);
    assert.ok(csvRes.stdout.includes('"scenario_id"'));
    assert.ok(csvRes.stdout.includes('"flagship-hike-50"'));

    // HTML format written to pre-existing 0o644 file tightens permissions to 0o600
    const htmlOut = path.join(dir, 'shock-report.html');
    fs.writeFileSync(htmlOut, 'old', { mode: 0o644 });
    fs.chmodSync(htmlOut, 0o644);
    const htmlRes = runCli(['shock', '--profile', 'multi-provider', '--html', htmlOut]);
    assert.equal(htmlRes.status, 0, htmlRes.stderr);
    const stat = fs.statSync(htmlOut);
    if (process.platform !== 'win32') {
      assert.equal(stat.mode & 0o777, 0o600, 'file tightened to 0o600');
    }
    const htmlText = fs.readFileSync(htmlOut, 'utf8');
    assert.ok(htmlText.includes('id="shockSensitivityChart"'));
    assert.ok(htmlText.includes(SHOCK_HTML_CSP));

    // Custom overrides via CLI
    const custRes = runCli([
      'shock',
      '--profile',
      'multi-provider',
      '--shock-provider',
      'openai',
      '--shock-multiplier',
      '2.5',
      '--outage-provider',
      'local',
      '--format',
      'json',
    ]);
    assert.equal(custRes.status, 0, custRes.stderr);
    const custJson = JSON.parse(custRes.stdout);
    assert.equal(custJson.scenario, 'custom');
    assert.equal(custJson.scenarios.length, 1);

    // --strict exits 2 on VULNERABLE, 0 on RESILIENT
    const strictFail = runCli(['shock', '--profile', 'cloud-heavy', '--monthly-budget', '5', '--strict']);
    assert.equal(strictFail.status, 2);
    const strictOk = runCli(['shock', '--profile', 'local-first', '--monthly-budget', '500', '--strict']);
    assert.equal(strictOk.status, 0);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

/* ========================================================================= */
/* 6. REST API (`GET /api/shock`)                                            */
/* ========================================================================= */

test('v3.3.0 REST: GET /api/shock auth, Host guard, security headers, strict allowlist & static 500', async () => {
  await withServer({ password: 'secret-pass-v330' }, async (srv, hub) => {
    // 401 unauthenticated
    const unauth = await rawHttpGet(srv.port, '/api/shock?profile=multi-provider', {
      Host: `127.0.0.1:${srv.port}`,
    });
    assert.equal(unauth.status, 401);

    // 403 DNS rebinding Host guard
    const evilHost = await rawHttpGet(srv.port, '/api/shock', {
      Host: 'evil.example.com',
      Authorization: 'Bearer secret-pass-v330',
    });
    assert.equal(evilHost.status, 403);

    // 200 authenticated with full security headers
    const ok = await rawHttpGet(
      srv.port,
      '/api/shock?profile=multi-provider&scenario=all&monthlyBudgetUsd=25',
      {
        Host: `127.0.0.1:${srv.port}`,
        Authorization: 'Bearer secret-pass-v330',
      }
    );
    assert.equal(ok.status, 200);
    assert.equal(ok.headers['x-frame-options'], 'DENY');
    assert.equal(ok.headers['x-content-type-options'], 'nosniff');
    assert.equal(ok.headers['referrer-policy'], 'no-referrer');
    assert.equal(ok.headers['cache-control'], 'no-store');
    assert.ok(String(ok.headers['content-security-policy'] || '').includes("default-src 'none'"));
    const body = JSON.parse(ok.body);
    assert.equal(body.format, SHOCK_FORMAT);
    assert.equal(body.scenarios.length, 8);
    assert.equal(body.monthlyBudgetUsd, 25);

    // 400 on unknown param without echoing untrusted value
    const bad = await rawHttpGet(srv.port, '/api/shock?unknown=LEAK_ME_NOT', {
      Host: `127.0.0.1:${srv.port}`,
      Authorization: 'Bearer secret-pass-v330',
    });
    assert.equal(bad.status, 400);
    assert.ok(!bad.body.includes('LEAK_ME_NOT'));

    // Static 500 on internal hub failure
    const orig = hub.getLedgerCompareRows;
    hub.getLedgerCompareRows = () => {
      throw new Error('SENSITIVE_DB_INTERNAL_DETAIL');
    };
    try {
      const fail = await rawHttpGet(srv.port, '/api/shock?profile=ledger', {
        Host: `127.0.0.1:${srv.port}`,
        Authorization: 'Bearer secret-pass-v330',
      });
      assert.equal(fail.status, 500);
      assert.deepEqual(JSON.parse(fail.body), { error: 'internal shock error' });
      assert.ok(!fail.body.includes('SENSITIVE_DB_INTERNAL_DETAIL'));
    } finally {
      hub.getLedgerCompareRows = orig;
    }
  });
});

/* ========================================================================= */
/* 7. Dashboard HTML, CSP Nonce & VM Sandbox Verification                    */
/* ========================================================================= */

test('v3.3.0 HTML & CSP: #v330ShockSection has zero <form>, zero style=, zero on*=, zero innerHTML, still 13 forms, nonce-free on disk', async () => {
  const sec = sectionHtml(SECTION);
  assert.ok(!/<form\b/i.test(sec), 'zero <form> inside #v330ShockSection');
  assert.ok(!/\sstyle\s*=/i.test(sec), 'zero inline style=');
  assert.ok(!/\son[a-z]+\s*=/i.test(sec), 'zero inline event handlers');
  assert.ok(!/https?:\/\//i.test(sec), 'zero external URLs');
  assert.equal(
    (DISK_HTML.match(/<form\s[^>]*>/gi) || []).length,
    13,
    'total dashboard <form> count unchanged at 13'
  );

  assert.ok(panelScript, `#${SCRIPT_ID} exists`);
  assert.ok(!/\bnonce\s*=/i.test(panelScript.attrs), 'nonce-free on disk');
  assert.ok(!/innerHTML|outerHTML|insertAdjacentHTML|document\.write/i.test(panelScript.body), 'zero HTML sinks');

  // Served dashboard injects per-request CSP nonce onto #v330ShockPanelScript
  await withServer({}, async (srv) => {
    const res = await rawHttpGet(srv.port, '/', { Host: `127.0.0.1:${srv.port}` });
    assert.equal(res.status, 200);
    const csp = String(res.headers['content-security-policy'] || '');
    const m = csp.match(/script-src\s+'nonce-([^']+)'/);
    assert.ok(m, 'CSP carries script nonce');
    assert.ok(res.body.includes(`<script nonce="${m[1]}" id="${SCRIPT_ID}">`), 'script tag carries matching nonce');
  });
});

test('v3.3.0 VM sandbox: #v330ShockPanelScript guards prototype keys, clamps NaN/Infinity/null, drops stale responses & clears error on 401', async () => {
  const elements = new Map();
  const makeEl = (tag, id = '') => {
    const attrs = new Map();
    const classes = new Set();
    const children = [];
    const el = {
      tagName: tag.toUpperCase(),
      id,
      value: '',
      textContent: '',
      className: '',
      dataset: Object.create(null),
      children,
      classList: {
        add: (c) => classes.add(c),
        remove: (c) => classes.delete(c),
        toggle: (c, force) => (force === undefined ? (classes.has(c) ? classes.delete(c) : classes.add(c)) : force ? classes.add(c) : classes.delete(c)),
        contains: (c) => classes.has(c),
      },
      setAttribute: (k, v) => attrs.set(k, String(v)),
      getAttribute: (k) => attrs.get(k) ?? null,
      appendChild: (c) => {
        children.push(c);
        return c;
      },
      replaceChildren: (...nodes) => {
        children.length = 0;
        children.push(...nodes);
      },
      contains: (other) => other === el || children.includes(other),
      closest: () => null,
    };
    if (id) elements.set(id, el);
    return el;
  };

  for (const id of [
    SECTION,
    'v330ShockProfile',
    'v330ShockScenario',
    'v330ShockBudget',
    'v330ShockRunBtn',
    'v330ShockError',
    'v330ShockGradeBadge',
    'v330ShockRiskPill',
    'v330ShockBudgetPill',
    'v330ShockBreachesPill',
    'v330ShockReconPill',
    'v330ShockMeta',
    'v330KpiBaseline',
    'v330KpiBaselineNote',
    'v330KpiWorstDelta',
    'v330KpiWorstDeltaNote',
    'v330KpiBudgetImpact',
    'v330KpiBudgetImpactNote',
    'v330KpiRunway',
    'v330KpiRunwayNote',
    'v330KpiAffected',
    'v330KpiAffectedNote',
    'v330KpiRiskScore',
    'v330KpiRiskScoreNote',
    'v330ShockRows',
    'v330ShockMitigations',
  ]) {
    makeEl('div', id);
  }
  elements.get('v330ShockError').classList.add('hidden');

  const listeners = new Map();
  const pendingFetches = [];
  const doc = {
    getElementById: (id) => elements.get(id) || null,
    createElement: (tag) => makeEl(tag),
    createTextNode: (t) => ({ textContent: String(t) }),
    addEventListener: (type, fn) => listeners.set(type, fn),
  };

  const ctx = vm.createContext({
    document: doc,
    URLSearchParams,
    fetch: (url) =>
      new Promise((resolve) => {
        pendingFetches.push({ url, resolve });
      }),
  });
  vm.runInContext(panelScript.body, ctx);
  await flush();
  assert.equal(pendingFetches.length, 1);

  // Trigger a second fetch before first resolves (stale response test)
  const changeHandler = listeners.get('change');
  const profEl = elements.get('v330ShockProfile');
  profEl.value = '__proto__';
  profEl.dataset.changeAction = 'v330-shock-profile';
  profEl.closest = () => profEl;
  elements.get(SECTION).contains = (el) => el === profEl;
  changeHandler({ target: profEl });
  await flush();
  assert.equal(profEl.value, 'ledger', 'prototype key normalized to ledger');
  assert.equal(pendingFetches.length, 2);

  // Resolve 2nd (latest) with hostile payload + NaN/Infinity/null
  pendingFetches[1].resolve({
    ok: true,
    status: 200,
    text: async () =>
      JSON.stringify({
        format: SHOCK_FORMAT,
        profile: '__proto__',
        monthlyBudgetUsd: null,
        baseline: { totalRequests: NaN, costUsd: Infinity, projectedMonthlyCostUsd: Infinity },
        summary: {
          resilienceGrade: 'constructor',
          riskScore: Infinity,
          breachingScenarioCount: -5,
          reconciliationOk: true,
          worstCaseMonthlyDeltaUsd: NaN,
          worstCaseDeltaPct: Infinity,
          worstCaseLabel: EVIL_STR,
        },
        scenarios: [
          null,
          {
            id: EVIL_STR,
            label: EVIL_STR,
            severity: '__proto__',
            affectedRequests: NaN,
            affectedPct: 999,
            baselineCostUsd: 1,
            simulatedCostUsd: 2,
            deltaCostUsd: 1,
            deltaPct: 100,
            projectedMonthlySimulatedUsd: 2,
            budgetImpactPct: 20,
            simulatedBreachDays: null,
            breachesMonthlyBudget: false,
          },
        ],
        mitigations: [null, { priority: 'constructor', title: EVIL_STR, action: EVIL_STR, estimatedMitigationUsd: NaN }],
      }),
  });
  await flush();
  await flush();

  assert.equal(elements.get('v330ShockGradeBadge').textContent, 'RESILIENT');
  assert.equal(elements.get('v330ShockRows').children.length, 1);

  // Now resolve stale 1st fetch with 500 — must be ignored!
  pendingFetches[0].resolve({ ok: false, status: 500, text: async () => '{"error":"stale"}' });
  await flush();
  assert.equal(elements.get('v330ShockError').classList.contains('hidden'), true, 'stale error ignored');

  // Trigger a 3rd fetch that returns 401 — clears error and shows unlock hint
  changeHandler({ target: profEl });
  await flush();
  pendingFetches[2].resolve({ ok: false, status: 401, text: async () => '{"error":"Authentication required"}' });
  await flush();
  await flush();
  assert.equal(elements.get('v330ShockError').classList.contains('hidden'), true, '401 clears error box');
  assert.match(elements.get('v330ShockMeta').textContent, /Unlock the board/i);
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
  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v330-chrome-'));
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

test('v3.3.0 headless Chrome: Pricing-Shock Sensitivity dashboard card — profiles, scenarios, budget, KPIs & table, zero CSP/console/404/third-party/XSS', { timeout: 90_000 }, async (t) => {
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
          grade: document.getElementById('v330ShockGradeBadge').textContent,
          rows: document.querySelectorAll('#v330ShockRows tr[data-shock-scenario]').length,
          mits: document.querySelectorAll('#v330ShockMitigations li').length,
          errorHidden: document.getElementById('v330ShockError').classList.contains('hidden'),
          noFormsOrStyle: document.querySelectorAll('#${SECTION} form, #${SECTION} [style]').length,
          noInjectedImg: document.querySelectorAll('#${SECTION} img').length,
        })`);
      };

      const initial = await waitLoaded('/api/shock?profile=ledger&scenario=all', 'initial v3.3.0 shock load');
      assert.equal(initial.rows, 8);
      assert.equal(initial.errorHidden, true);
      assert.equal(initial.noFormsOrStyle, 0);
      assert.equal(initial.noInjectedImg, 0);

      // Switch to cloud-heavy + budget $5 -> VULNERABLE
      await evaluate(`(() => {
        const p = document.getElementById('v330ShockProfile');
        p.value = 'cloud-heavy';
        p.dispatchEvent(new Event('change', { bubbles: true }));
      })()`);
      await waitLoaded('/api/shock?profile=cloud-heavy&scenario=all', 'cloud-heavy load');

      await evaluate(`(() => {
        document.getElementById('v330ShockBudget').value = '5';
        document.getElementById('v330ShockRunBtn').click();
      })()`);
      const stressed = await waitLoaded('/api/shock?profile=cloud-heavy&scenario=all&monthlyBudgetUsd=5', 'budget 5 load');
      assert.equal(stressed.grade, 'VULNERABLE');
      assert.equal(stressed.rows, 8);
      assert.ok(stressed.mits >= 1);

      assert.ok(responses.some((r) => r.url.includes('/api/shock?profile=cloud-heavy') && r.status === 200));
      assert.ok(!responses.some((r) => r.status === 404));
      assert.ok(requests.every((u) => u.startsWith(srv.url) || u.startsWith('data:')), 'zero third-party requests');
      assert.deepEqual(await evaluate('window.__cspViolations'), [], 'zero CSP violations');
      assert.equal(await evaluate('window.__xss'), 0, 'zero XSS');
      assert.deepEqual(errors, [], 'zero console/network errors');
      assert.equal(await evaluate(`[...document.scripts].every((s) => s.nonce && s.nonce.length > 0)`), true);
    });
  });
});

test('v3.3.0 headless Chrome: standalone file:// airgapped dark-mode SVG HTML report renders #shockSensitivityChart with zero CSP violations & zero external requests', { timeout: 90_000 }, async (t) => {
  const chromePath = findChrome();
  if (!chromePath) {
    t.diagnostic('Chrome not found (set CHROME_PATH); file:// HTML verification skipped');
    return;
  }
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v330-html-'));
  try {
    const file = path.join(dir, 'shock.html');
    const { html: htmlDoc } = buildPricingShockHtmlReport(
      null,
      { profile: 'multi-provider', scenario: 'all', monthlyBudgetUsd: 15, appVersion: APP_VERSION },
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
        chartRect: document.getElementById('shockSensitivityChart').getBoundingClientRect().toJSON(),
        baseBars: document.querySelectorAll('#shockSensitivityChart .bar-base').length,
        budgetLines: document.querySelectorAll('#shockSensitivityChart .svg-budget').length,
        bg: getComputedStyle(document.body).backgroundColor,
        handlersOrStyle: [...document.querySelectorAll('*')].filter((el) => [...el.attributes].some((a) => /^on/i.test(a.name) || a.name === 'style')).length,
        injected: document.querySelectorAll('img, script, iframe, link, object, embed').length,
      })`);
      assert.match(state.title, /^AgentRelay Pricing-Shock/);
      assert.equal(state.scripts, 0);
      assert.equal(state.forms, 0);
      assert.ok(state.chartRect.width > 200 && state.chartRect.height > 100, '#shockSensitivityChart rendered');
      assert.equal(state.baseBars, 8);
      assert.equal(state.budgetLines, 1);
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

test('v3.3.0 release: version >= 3.3.0 everywhere, zero runtime & dev dependencies, no package-lock.json, README + CHANGELOG updated', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  const [maj, min] = String(pkg.version).split('.').map(Number);
  assert.ok(maj > 3 || (maj === 3 && min >= 3), `expected version >= 3.3.0, got ${pkg.version}`);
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
  assert.match(readme, /## What's new in v3\.3\.0/);
  assert.match(readme, /#v330ShockSection/);
  assert.match(readme, /agentrelay shock/);

  const changelog = fs.readFileSync(path.join(ROOT, 'CHANGELOG.md'), 'utf8');
  assert.match(changelog, /## \[3\.3\.0\]/);
  assert.ok(changelog.indexOf('[3.3.0]') < changelog.indexOf('[3.2.0]'));

  assert.equal(escShockHtml('<b>ok</b>'), '&lt;b&gt;ok&lt;/b&gt;');
  assert.equal(sanitizeShockLabel('  hello\tworld  '), 'hello world');
  assert.ok(generateSyntheticShockRows('unknown').length === 0);
});

/* ========================================================================= */
/* 10. Security Audit Regression Tests (All 11 Findings)                     */
/* ========================================================================= */

test('v3.3.0 audit #1 & #10: non-alpha URL schemes, @-in-password malformed URLs & linear 50k-comma URL scrubbing', () => {
  const cases = [
    ['1https://admin:SecretPass11@api.example.com/v1', 'SecretPass11', 'api.example.com/v1'],
    ['-postgres://admin:SecretPass22@db.internal:5432/prod', 'SecretPass22', 'db.internal:5432/prod'],
    ['ws_1postgres://admin:SecretPass33@db.internal/prod', 'SecretPass33', 'db.internal/prod'],
    ['https://admin:p@ssword99@api.example.com:99999/v1', 'p@ssword99', 'api.example.com:99999/v1'],
    [
      'https://admin:p@ssword99@api.example.com:99999/v1?api_key=MYKEY999&ok=1',
      'MYKEY999',
      'api.example.com:99999/v1?ok=1',
    ],
  ];
  for (const [input, secret, expectedHost] of cases) {
    const out = cleanSecretSafe(input);
    assert.ok(!out.includes(secret), `expected ${secret} scrubbed from ${input}, got ${out}`);
    assert.ok(out.includes(expectedHost), `expected host ${expectedHost} preserved in ${out}`);
  }
  // Clean URLs & @ in path remain unchanged
  assert.equal(scrubUrlCredentials('https://example.com/v1'), 'https://example.com/v1');
  assert.equal(scrubUrlCredentials('https://example.com:99999/@handle'), 'https://example.com:99999/@handle');

  // Linear-time (O(N)) scrubbing on 50,000-comma trailing and mid-string URLs (zero O(N^2) backtracking)
  const trailingCommas = `https://u:SecretTrail99@example.com:99999/${','.repeat(50_000)}`;
  const midCommas = `https://u:SecretMid99@example.com:99999/${','.repeat(50_000)}x`;
  const t0 = performance.now();
  const outTrail = scrubUrlCredentials(trailingCommas);
  const outMid = scrubUrlCredentials(midCommas);
  const elapsedMs = performance.now() - t0;
  assert.ok(!outTrail.includes('SecretTrail99'), '50k trailing-comma URL password scrubbed');
  assert.ok(!outMid.includes('SecretMid99'), '50k mid-comma URL password scrubbed');
  assert.ok(elapsedMs < 500, `expected linear-time URL scrubbing (<500ms), took ${elapsedMs.toFixed(1)}ms`);
});

test('v3.3.0 audit #2: shockProvider/outageProvider rejects secret-shaped tokens pre/post-lowercase & formatShockJson scrubs strings', () => {
  const secretProviders = [
    'sk-ant-api03-SUPERSECRET1234567890',
    'SK-ANT-API03-SUPERSECRET1234567890',
    'AIzaSyD1234567890123456789012345',
    'AKIA' + 'IOSFODNN7EXAMPLE',
    'ghp_123456789012345678901234567890123456',
  ];
  for (const secret of secretProviders) {
    assert.throws(
      () => normalizeShockOptions({ shockProvider: secret }),
      (err) => {
        assert.equal(err.statusCode, 400);
        assert.ok(!err.message.includes(secret), 'no secret reflection');
        return true;
      }
    );
    assert.throws(
      () => normalizeShockOptions({ outageProvider: secret }),
      (err) => {
        assert.equal(err.statusCode, 400);
        assert.ok(!err.message.includes(secret), 'no secret reflection');
        return true;
      }
    );
    assert.throws(
      () => parseShockQuery(new URLSearchParams(`shockProvider=${secret}`)),
      (err) => err.statusCode === 400 && !err.message.includes(secret)
    );
  }

  // Defense-in-depth scrubbing replacer in formatShockJson
  const rawReport = {
    format: SHOCK_FORMAT,
    workspace: 'sk-ant-api03-RAWJSONSECRET1234567890',
    nested: {
      note: 'https://admin:JsonUrlPass99@api.example.com:99999/v1',
      key: 'AIzaSyD1234567890123456789012345',
    },
  };
  const jsonOut = formatShockJson(rawReport);
  assert.ok(!jsonOut.includes('RAWJSONSECRET1234567890'), 'JSON replacer scrubbed sk-ant secret');
  assert.ok(!jsonOut.includes('JsonUrlPass99'), 'JSON replacer scrubbed URL password');
  assert.ok(!jsonOut.includes('AIzaSyD1234567890123456789012345'), 'JSON replacer scrubbed AIza secret');
});

test('v3.3.0 audit #3: Unicode zero-width, bidi override/isolate & formula operator variants neutralized in CSV', () => {
  const payloads = [
    '\u00ad=CMD("calc")',
    '\u034f=1+1',
    '\u061c=1+1',
    '\u180e=1+1',
    '\u200b=1+1',
    '\u200c+1+1',
    '\u200d-1+1',
    '\u200e@SUM(A1)',
    '\u200f=1+1',
    '\u202e=CMD("calc")',
    '\u2066+1+1\u2069',
    '\u2060=1+1',
    '\ufeff=1+1',
    '\u22121+1',
    '\ufe621+1',
    '\ufe631+1',
    '\ufe661+1',
    '\ufe6bSUM(A1)',
    '\uff1d1+1',
    '\uff0b1+1',
    '\uff0d1+1',
    '\uff20SUM(A1)',
  ];
  for (const p of payloads) {
    assert.equal(isFormulaLike(p), true, `isFormulaLike detects ${JSON.stringify(p)}`);
    assert.ok(csvCell(p).startsWith('"\''), `csvCell neutralizes ${JSON.stringify(p)}`);
    const shockCell = sanitizeShockCsvCell(p);
    assert.ok(shockCell.startsWith('"\''), `sanitizeShockCsvCell neutralizes ${JSON.stringify(p)}, got ${shockCell}`);
    assert.ok(!/[\u202a-\u202e\u2066-\u2069]/.test(shockCell), `bidi override/isolate stripped from ${shockCell}`);
  }
  // Bidi + leading tab also neutralized
  const bidiTab = sanitizeShockCsvCell('\u202e\tfoo');
  assert.ok(bidiTab.startsWith('"\''), `bidi+tab neutralized, got ${bidiTab}`);
  assert.ok(!/[\u202a-\u202e\u2066-\u2069]/.test(bidiTab));
});

test('v3.3.0 audit #4: --db and buildPricingShockReport reject FIFO, symlink, traversal & C1 control chars without echoing raw path', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v330-audit4-'));
  try {
    const realDb = path.join(dir, 'real.db');
    const hub = createHub({ dbPath: realDb });
    hub.close();

    // Symlink DB rejected by CLI and direct buildPricingShockReport
    // O_NOFOLLOW is POSIX-only; Windows has no equivalent open flag.
    if (process.platform !== 'win32') {
      const symDb = path.join(dir, 'sym.db');
      fs.symlinkSync(realDb, symDb);
      const cliSym = runCli(['shock', '--db', symDb]);
      assert.equal(cliSym.status, 1, 'CLI rejects symlink --db');
      assert.ok(!cliSym.stderr.includes(symDb), 'CLI error does not echo raw symlink --db path');
      assert.throws(() => buildPricingShockReport(symDb), /symlink/i);
    }

    // FIFO DB rejected immediately (no hang) by CLI and direct buildPricingShockReport
    if (process.platform !== 'win32') {
      const fifoDb = path.join(dir, 'pipe.db');
      const mk = spawnSync('mkfifo', [fifoDb]);
      if (mk.status === 0) {
        const cliFifo = runCli(['shock', '--db', fifoDb]);
        assert.equal(cliFifo.status, 1, 'CLI rejects FIFO --db without hanging');
        assert.ok(!cliFifo.stderr.includes(fifoDb), 'CLI error does not echo raw FIFO --db path');
        assert.throws(() => buildPricingShockReport(fifoDb), /non-regular/i);
      }
    }

    // Traversal and C1/line-separator control chars rejected on --db, --out, --html
    const travDb = runCli(['shock', '--db', '../escape-SENTINEL44.db']);
    assert.equal(travDb.status, 1);
    assert.ok(!travDb.stderr.includes('SENTINEL44'));

    const ctrlDb = runCli(['shock', '--db', `${dir}/bad\u009b31m-SENTINEL55.db`]);
    assert.equal(ctrlDb.status, 1);
    assert.ok(!ctrlDb.stderr.includes('SENTINEL55'));

    const ctrlOut = runCli(['shock', '--profile', 'multi-provider', '--out', `${dir}/bad\u009b31m.json`]);
    assert.equal(ctrlOut.status, 1);

    const lsHtml = runCli(['shock', '--profile', 'multi-provider', '--html', `${dir}/bad\u2028.html`]);
    assert.equal(lsHtml.status, 1);

    // Missing explicit --db does not echo raw untrusted path
    const missingSentinel = path.join(dir, 'missing-UNTRUSTED_DB_SENTINEL77.db');
    const missingRes = runCli(['shock', '--db', missingSentinel]);
    assert.equal(missingRes.status, 1);
    assert.ok(!missingRes.stderr.includes('UNTRUSTED_DB_SENTINEL77'), 'missing --db error does not echo raw path');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('v3.3.0 audit #5: C1 OSC, DCS/SOS/PM/APC & nested CSI secret splitting scrubbed cleanly', () => {
  const payloads = [
    ['sk-ant-\u009d0;title\u009capi03-C1OSCSECRET123456', 'C1OSCSECRET123456'],
    ['sk-ant-\u001bP1$q\u001b\\api03-DCS7SECRET123456', 'DCS7SECRET123456'],
    ['sk-ant-\u0090payload\u009capi03-DCS8SECRET123456', 'DCS8SECRET123456'],
    ['sk-ant-\u0098sosdata\u009capi03-SOSSECRET123456', 'SOSSECRET123456'],
    ['sk-ant-\u009epmdata\u009capi03-PMSECRET123456', 'PMSECRET123456'],
    ['sk-ant-\u009fapcdata\u009capi03-APCSECRET123456', 'APCSECRET123456'],
    ['sk-ant-\u001b[\u001b[31m31mapi03-NESTEDCSISECRET123456', 'NESTEDCSISECRET123456'],
  ];
  for (const [input, secret] of payloads) {
    const out = cleanSecretSafe(input);
    assert.ok(!out.includes(secret), `secret ${secret} scrubbed after ANSI/C1 strip, got ${out}`);
    assert.ok(!/[\u001b\u0090\u0098\u009b\u009c\u009d\u009e\u009f]/.test(out), `no residual escape/C1 control chars in ${out}`);
  }
  assert.equal(cleanSecretSafe('\u001b[\u001b[31m31mhello'), 'hello');
});

test('v3.3.0 audit #6: BigInt safe-cent clamping & exact BigInt reconciliation at extreme scale', () => {
  // 10,000 rows * $1e9 * 10x = $100T = 1e16 cents > Number.MAX_SAFE_INTEGER (9.007e15)
  const extremeRows = Array.from({ length: 10_000 }, (_, i) => ({
    workspace: 'mega',
    tier: 'cloud',
    provider: 'anthropic',
    model: 'claude-opus-4',
    actualCostUsd: 1e9,
    estimatedCloudCostUsd: 1e9,
    createdAt: NOW - (i % 1440) * 60_000,
  }));
  const rep = computePricingShock({
    rows: extremeRows,
    days: 1,
    shockProvider: 'anthropic',
    shockMultiplier: 10,
    monthlyBudgetUsd: 1_000_000,
    nowMs: NOW,
  });
  const sc = rep.scenarios[0];
  assert.equal(sc.reconciliationOk, true);
  assert.equal(rep.summary.reconciliationOk, true);
  assert.ok(Number.isSafeInteger(sc.baselineCostCents), 'baselineCostCents is safe integer');
  assert.ok(Number.isSafeInteger(sc.simulatedCostCents), 'simulatedCostCents is safe integer');
  assert.ok(Number.isSafeInteger(sc.deltaCostCents), 'deltaCostCents is safe integer');
  assert.ok(Number.isSafeInteger(sc.projectedMonthlyBaselineCents), 'projectedMonthlyBaselineCents is safe integer');
  assert.ok(Number.isSafeInteger(sc.projectedMonthlySimulatedCents), 'projectedMonthlySimulatedCents is safe integer');
  assert.ok(Number.isSafeInteger(sc.projectedMonthlyDeltaCents), 'projectedMonthlyDeltaCents is safe integer');
  assert.equal(sc.baselineCostCents + sc.deltaCostCents, sc.simulatedCostCents);
});

test('v3.3.0 audit #7 & #8: scenario=all rejects custom overrides & full ISO datetime rejects invalid calendar dates', () => {
  const badCombos = [
    () => normalizeShockOptions({ scenario: 'all', shockMultiplier: 2 }),
    () => normalizeShockOptions({ scenario: 'all', shockProvider: 'openai' }),
    () => normalizeShockOptions({ scenario: 'all', outageProvider: 'openai' }),
    () => parseShockQuery(new URLSearchParams('scenario=all&shockMultiplier=2')),
    () => normalizeShockOptions({ since: '2026-02-31T00:00:00Z' }),
    () => normalizeShockOptions({ until: '2026-02-31T23:59:59Z' }),
    () => normalizeShockOptions({ since: '2026-02-29T12:00:00+02:00' }),
    () => normalizeShockOptions({ until: '2026-04-31T00:00:00.000Z' }),
  ];
  for (const fn of badCombos) {
    assert.throws(fn, (err) => err.statusCode === 400);
  }

  // Valid ISO-8601 datetime with timezone offset still accepted
  const tzOk = normalizeShockOptions({ since: '2026-12-29T23:30:00-05:00' });
  assert.equal(tzOk.since, '2026-12-30T04:30:00.000Z');
});

test('v3.3.0 audit #9 & #11: failoverRoutes:[null], failoverRoutesTruncated, 2000-key map cap & Markdown code-span backtick safety', () => {
  // #9: failoverRoutes containing null/non-objects never throws in formatShockHtml
  const nullRoutesReport = {
    format: SHOCK_FORMAT,
    profile: 'ledger',
    workspace: 'app',
    monthlyBudgetUsd: 50,
    baseline: { totalRequests: 1, costUsd: 1, projectedMonthlyCostUsd: 1 },
    summary: { resilienceGrade: 'RESILIENT', riskScore: 10, reconciliationOk: true },
    scenarios: [
      {
        id: 'outage-openai',
        label: 'OpenAI Outage',
        severity: 'LOW',
        affectedRequests: 1,
        affectedPct: 100,
        baselineCostUsd: 1,
        simulatedCostUsd: 1.15,
        deltaCostUsd: 0.15,
        deltaPct: 15,
        projectedMonthlySimulatedUsd: 1.15,
        budgetImpactPct: 0.3,
        redistribution: {
          failoverRoutes: [null, undefined, 'bad', { route: 'openai (cloud) -> anthropic (cloud)' }],
        },
      },
      {
        id: 'null-only',
        label: 'Null Only',
        severity: 'LOW',
        redistribution: { failoverRoutes: [null] },
      },
    ],
    mitigations: [],
  };
  const html = formatShockHtml(nullRoutesReport);
  assert.ok(html.includes('openai (cloud) -&gt; anthropic (cloud)'));

  // #11a: failoverRoutesTruncated exposed when > 20 routes
  const manyRouteRows = Array.from({ length: 25 }, (_, i) => ({
    workspace: 'app',
    tier: 'overflow',
    provider: `customprov${String(i).padStart(2, '0')}`,
    model: 'generic-m',
    actualCostUsd: 0.1,
    estimatedCloudCostUsd: 0.5,
    createdAt: NOW - DAY,
  }));
  const routeRep = computePricingShock({
    rows: manyRouteRows,
    days: 30,
    scenario: 'outage-openrouter',
    nowMs: NOW,
  });
  const routeSc = routeRep.scenarios[0];
  assert.equal(routeSc.redistribution.failoverRoutes.length, 20);
  assert.equal(routeSc.redistribution.failoverRoutesTruncated, true);

  // #11b: >2,000 distinct model keys fold excess into '(other)'
  const highCardRows = Array.from({ length: 2_100 }, (_, i) => ({
    workspace: 'app',
    tier: 'cloud',
    provider: 'openai',
    model: `m-${String(i).padStart(4, '0')}`,
    actualCostUsd: i >= 2000 ? 10 : 0.01,
    estimatedCloudCostUsd: i >= 2000 ? 10 : 0.01,
    createdAt: NOW - DAY,
  }));
  const cardRep = computePricingShock({
    rows: highCardRows,
    days: 30,
    scenario: 'flagship-hike-25',
    nowMs: NOW,
  });
  const cardSc = cardRep.scenarios[0];
  assert.equal(cardSc.redistribution.modelsTruncated, true);
  assert.ok(
    cardSc.redistribution.models.some((m) => m.model === '(other)' && m.baselineRequests === 100),
    'excess keys beyond 2,000 folded into (other)'
  );

  // #11c: Markdown inline code spans strip/delimit backticks & neutralize backtick-split secrets
  const mdReport = {
    format: SHOCK_FORMAT,
    profile: 'prof`[link](https://evil.example)`',
    workspace: 'ws`sk-ant-`api03-BACKTICKSECRET123456',
    monthlyBudgetUsd: 50,
    baseline: { totalRequests: 1, costUsd: 1, projectedMonthlyCostUsd: 1 },
    summary: { resilienceGrade: 'RESILIENT', riskScore: 5, worstCaseSeverity: 'LOW`break`', reconciliationOk: true },
    scenarios: [
      {
        id: 'sc`id|col2|col3`',
        label: 'Test',
        severity: 'HIGH`x`',
        affectedRequests: 1,
        affectedPct: 100,
        baselineCostUsd: 1,
        simulatedCostUsd: 1.25,
        deltaCostUsd: 0.25,
        deltaPct: 25,
        projectedMonthlySimulatedUsd: 1.25,
        budgetImpactPct: 0.5,
      },
    ],
    mitigations: [],
  };
  const md = formatShockMarkdown(mdReport);
  assert.ok(!md.includes('BACKTICKSECRET123456'), 'backtick-split secret scrubbed in Markdown code span');
  assert.ok(!md.includes('`prof`['), 'no backtick breakout in profile code span');
  assert.ok(!md.includes('(`sc`id'), 'no backtick breakout in scenario id code span');
  // Every table row has exactly 8 data columns (9 unescaped pipes)
  const scLine = md.split('\n').find((l) => l.startsWith('| **Test**'));
  assert.ok(scLine, 'scenario table line present');
  const unescapedPipes = scLine.replace(/\\\|/g, '').match(/\|/g) || [];
  assert.equal(unescapedPipes.length, 9, 'no unescaped pipe breakout in Markdown table row');
});
