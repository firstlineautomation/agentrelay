/**
 * v3.2.0 — Comprehensive test suite for Multi-Workspace / Department AI Cost Attribution &
 * FinOps Chargeback Engine:
 *   - Core engine & math invariants: Exact Integer-Cent / Largest-Remainder (Hamilton Method)
 *     penny reconciliation (`$10.00 / 3` -> `$3.34 + $3.33 + $3.33 = $10.00`, prime splits,
 *     overhead allocation across `spend`, `requests`, `tokens`, zero-spend fallback, optional
 *     agency `markupPct` 0..100%, >50 cost-center truncation with exact `totals` reconciliation).
 *   - Deterministic synthetic profiles: `agency-multi-client`, `enterprise-depts`, `solo-founder`.
 *   - Security hardening: CSV formula injection (`=`, `+`, `-`, `@`, `\t`, `\r`, ANSI-prefixed
 *     formulas, full-width triggers), ANSI/colon-SGR/8-bit C1 CSI/credential-URL secret scrubbing
 *     across all 5 renderers with ZERO leakage, `[null]` rows & finite bounds (`<= 1e9` USD /
 *     `<= 1e12` tokens, `MAX_SAFE_DATE_MS`), `O_NOFOLLOW` + `O_NONBLOCK` (symlink & FIFO rejected)
 *     + `0o600` on `--html`/`--out`, `chmod 444` read-only SQLite DB, zero DB creation on invalid /
 *     blank / missing-db / synthetic runs, exact SHA-256 CSP, zero `innerHTML` / `style=` / `on*=` / `<form>`.
 *   - CLI: `agentrelay chargeback` (`--days`, `--profile`, `--workspace`, `--overhead-usd`,
 *     `--allocation-basis`, `--markup-pct`, `--text|--json|--csv|--markdown`, `--html|--out`,
 *     `--strict` exit 0/1/2, blank `=`-syntax rejected on EVERY `valueFlag`, explicit missing `--db` exit 1).
 *   - REST: `GET /api/chargeback` auth (401), Host guard (403), security headers, strict 6-param
 *     allowlist (400 zero reflection), static 500.
 *   - UI: `#v320ChargebackSection` + `#v320ChargebackPanelScript` static CSP (still 13 `<form>` tags),
 *     VM sandbox, and real headless `google-chrome` verification (dashboard card + `file://` SVG HTML statement).
 *   - Release checks: version `3.2.0` everywhere, zero runtime & dev deps, README + CHANGELOG updated.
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

import { APP_VERSION, createHub, redactSecretValues } from '../src/hub.mjs';
import { cleanSecretSafe, scrubUrlCredentials } from '../src/anomalies.mjs';
import { detectSecretKind, scrubSecrets } from '../src/audit.mjs';
import { handleMcpRequest } from '../src/mcp.mjs';
import { startServer } from '../src/server.mjs';
import {
  CHARGEBACK_ALLOCATION_BASES,
  CHARGEBACK_CSV_COLUMNS,
  CHARGEBACK_DEFAULT_ALLOCATION_BASIS,
  CHARGEBACK_DEFAULT_DAYS,
  CHARGEBACK_DEFAULT_MARKUP_PCT,
  CHARGEBACK_DEFAULT_OVERHEAD_USD,
  CHARGEBACK_DEFAULT_PROFILE,
  CHARGEBACK_FORMAT,
  CHARGEBACK_HTML_CSP,
  CHARGEBACK_HTML_CSS,
  CHARGEBACK_HTML_STYLE_HASH,
  CHARGEBACK_MAX_COST_CENTERS,
  CHARGEBACK_MAX_DAYS,
  CHARGEBACK_MAX_MARKUP_PCT,
  CHARGEBACK_MAX_OVERHEAD_USD,
  CHARGEBACK_MAX_ROWS,
  CHARGEBACK_MIN_DAYS,
  CHARGEBACK_PROFILES,
  CHARGEBACK_QUERY_PARAMS,
  CHARGEBACK_SCHEMA_VERSION,
  CHARGEBACK_TIERS,
  allocateCentsLargestRemainder,
  buildChargebackHtmlReport,
  buildChargebackReport,
  computeChargeback,
  escChargebackHtml,
  formatChargebackCsv,
  formatChargebackHtml,
  formatChargebackJson,
  formatChargebackMarkdown,
  formatChargebackText,
  generateSyntheticChargebackRows,
  normalizeChargebackOptions,
  parseChargebackQuery,
  sanitizeChargebackCsvCell,
  sanitizeChargebackLabel,
} from '../src/chargeback.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const CLI = path.join(ROOT, 'bin', 'agentrelay.mjs');
const DISK_HTML = fs.readFileSync(path.join(ROOT, 'src', 'ui', 'index.html'), 'utf8');
const NOW = Date.parse('2026-12-29T16:30:00.000Z');
const DAY = 86_400_000;
const SECTION = 'v320ChargebackSection';
const SCRIPT_ID = 'v320ChargebackPanelScript';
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
  return new Promise((resolve) => setTimeout(resolve, 25));
}

/* ========================================================================= */
/* 1. Vocabulary, Constants & SHA-256 CSP Hash Verification                  */
/* ========================================================================= */

test('v3.2.0 chargeback: exported vocabulary, bounds, 6-param allowlist & exact SHA-256 CSP hash', () => {
  assert.equal(CHARGEBACK_FORMAT, 'agentrelay-chargeback');
  assert.equal(CHARGEBACK_SCHEMA_VERSION, 1);
  assert.equal(CHARGEBACK_MIN_DAYS, 1);
  assert.equal(CHARGEBACK_MAX_DAYS, 90);
  assert.equal(CHARGEBACK_DEFAULT_DAYS, 30);
  assert.equal(CHARGEBACK_MAX_ROWS, 250_000);
  assert.equal(CHARGEBACK_MAX_COST_CENTERS, 50);
  assert.equal(CHARGEBACK_DEFAULT_PROFILE, 'ledger');
  assert.equal(CHARGEBACK_DEFAULT_ALLOCATION_BASIS, 'spend');
  assert.equal(CHARGEBACK_DEFAULT_OVERHEAD_USD, 0);
  assert.equal(CHARGEBACK_MAX_OVERHEAD_USD, 1_000_000);
  assert.equal(CHARGEBACK_DEFAULT_MARKUP_PCT, 0);
  assert.equal(CHARGEBACK_MAX_MARKUP_PCT, 100);
  assert.deepEqual([...CHARGEBACK_PROFILES], ['ledger', 'agency-multi-client', 'enterprise-depts', 'solo-founder']);
  assert.deepEqual([...CHARGEBACK_ALLOCATION_BASES], ['spend', 'requests', 'tokens']);
  assert.deepEqual([...CHARGEBACK_TIERS], ['local', 'overflow', 'cloud']);
  assert.deepEqual([...CHARGEBACK_QUERY_PARAMS], [
    'days',
    'profile',
    'workspace',
    'overheadUsd',
    'allocationBasis',
    'markupPct',
  ]);
  assert.equal(CHARGEBACK_CSV_COLUMNS.length, 16);

  const expectedHash = `sha256-${crypto.createHash('sha256').update(CHARGEBACK_HTML_CSS, 'utf8').digest('base64')}`;
  assert.equal(CHARGEBACK_HTML_STYLE_HASH, expectedHash);
  assert.ok(CHARGEBACK_HTML_CSP.includes(`style-src '${expectedHash}'`));
  assert.ok(CHARGEBACK_HTML_CSP.includes("script-src 'none'"));
  assert.ok(CHARGEBACK_HTML_CSP.includes("default-src 'none'"));
  assert.ok(CHARGEBACK_HTML_CSP.includes("connect-src 'none'"));
});

/* ========================================================================= */
/* 2. Option Validation & Strict 6-Param Query Allowlist                     */
/* ========================================================================= */

test('v3.2.0 chargeback: normalizeChargebackOptions & parseChargebackQuery strict 6-param allowlist (400 zero reflection)', () => {
  const defaults = normalizeChargebackOptions();
  assert.deepEqual(defaults, {
    days: 30,
    profile: 'ledger',
    workspace: null,
    overheadUsd: 0,
    allocationBasis: 'spend',
    markupPct: 0,
  });

  const valid = parseChargebackQuery(
    new URLSearchParams({
      days: '14',
      profile: 'AGENCY-MULTI-CLIENT',
      workspace: 'client-acme-saas',
      overheadUsd: '125.50',
      allocationBasis: 'TOKENS',
      markupPct: '15.25',
    })
  );
  assert.deepEqual(valid, {
    days: 14,
    profile: 'agency-multi-client',
    workspace: 'client-acme-saas',
    overheadUsd: 125.5,
    allocationBasis: 'tokens',
    markupPct: 15.25,
  });

  // Blank or 'all' workspace normalizes to null
  assert.equal(parseChargebackQuery(new URLSearchParams('workspace=')).workspace, null);
  assert.equal(parseChargebackQuery(new URLSearchParams('workspace=all')).workspace, null);

  // Unknown, duplicate, prototype, blank non-workspace, and out-of-bounds params -> 400 zero reflection
  const badQueries = [
    'evilParam=REFLECT_ME_999',
    '__proto__=pollute',
    'constructor=pollute',
    'days=7&days=14',
    'days=',
    'days=0',
    'days=91',
    'days=14.5',
    'profile=REFLECT_BAD_PROFILE',
    'profile=',
    'allocationBasis=cpu',
    'allocationBasis=',
    'overheadUsd=-1',
    'overheadUsd=1000001',
    'overheadUsd=1e5',
    'overheadUsd=0xff',
    'overheadUsd=',
    'markupPct=-0.1',
    'markupPct=100.01',
    'markupPct=1e2',
    'markupPct=',
    `workspace=${'a'.repeat(129)}`,
    'workspace=bad\u0007ws',
  ];
  for (const qs of badQueries) {
    assert.throws(
      () => parseChargebackQuery(new URLSearchParams(qs)),
      (err) => {
        assert.equal(err.statusCode, 400, `expected 400 for "${qs}"`);
        assert.ok(!err.message.includes('REFLECT_ME_999'), 'must not reflect untrusted param name');
        assert.ok(!err.message.includes('REFLECT_BAD_PROFILE'), 'must not reflect untrusted value');
        return true;
      }
    );
  }

  // Direct programmatic invalid types (booleans, NaN, Infinity)
  assert.throws(() => normalizeChargebackOptions({ days: true }), (e) => e.statusCode === 400);
  assert.throws(() => normalizeChargebackOptions({ overheadUsd: true }), (e) => e.statusCode === 400);
  assert.throws(() => normalizeChargebackOptions({ overheadUsd: Infinity }), (e) => e.statusCode === 400);
  assert.throws(() => normalizeChargebackOptions({ markupPct: NaN }), (e) => e.statusCode === 400);
  assert.throws(() => normalizeChargebackOptions({ markupPct: false }), (e) => e.statusCode === 400);
});

/* ========================================================================= */
/* 3. Exact Integer-Cent / Largest-Remainder Penny Reconciliation Math       */
/* ========================================================================= */

test('v3.2.0 math #1: allocateCentsLargestRemainder exact penny reconciliation on $10.00 / 3 and prime splits', () => {
  // Classic tricky split: $10.00 (1000 cents) evenly across 3 cost centers -> 334 + 333 + 333 = 1000
  const eq3 = allocateCentsLargestRemainder(1000, [
    { key: 'ws-a', weight: 1 },
    { key: 'ws-b', weight: 1 },
    { key: 'ws-c', weight: 1 },
  ]);
  assert.deepEqual(eq3, [334, 333, 333]);
  assert.equal(eq3.reduce((a, b) => a + b, 0), 1000);

  // $100.00 (10000 cents) across 7 equal workspaces -> 4 get 1429, 3 get 1428, sum === 10000
  const eq7 = allocateCentsLargestRemainder(
    10000,
    Array.from({ length: 7 }, (_, i) => ({ key: `dept-${i}`, weight: 1 }))
  );
  assert.equal(eq7.reduce((a, b) => a + b, 0), 10000);
  assert.equal(eq7.filter((c) => c === 1429).length, 4);
  assert.equal(eq7.filter((c) => c === 1428).length, 3);

  // $0.01 (1 cent) across 3 unequal weights -> largest weight wins the single penny
  const oneCent = allocateCentsLargestRemainder(1, [
    { key: 'alpha', weight: 10 },
    { key: 'beta', weight: 25 },
    { key: 'gamma', weight: 15 },
  ]);
  assert.deepEqual(oneCent, [0, 1, 0]);
  assert.equal(oneCent.reduce((a, b) => a + b, 0), 1);

  // Large BigInt-scale token weights (> Number.MAX_SAFE_INTEGER) remain exact without IEEE-754 drift
  const big = allocateCentsLargestRemainder(99_999_999, [
    { key: 'big-1', weight: 300_000_000_000_000n },
    { key: 'big-2', weight: 700_000_000_000_000n },
    { key: 'big-3', weight: 111_111_111_111_111n },
  ]);
  assert.equal(big.reduce((a, b) => a + b, 0), 99_999_999);

  // Zero / empty / non-finite defensive handling
  assert.deepEqual(allocateCentsLargestRemainder(1000, []), []);
  assert.deepEqual(allocateCentsLargestRemainder(0, [{ key: 'a', weight: 10 }]), [0]);
  assert.deepEqual(allocateCentsLargestRemainder(NaN, [{ key: 'a', weight: 10 }]), [0]);
  assert.deepEqual(allocateCentsLargestRemainder(Infinity, [{ key: 'a', weight: 10 }]), [0]);
});

test('v3.2.0 math #2: computeChargeback exact penny reconciliation for $10.00 / 3 overhead + agency margin across spend/requests/tokens', () => {
  const rows = [
    { workspace: 'alpha', tier: 'cloud', model: 'claude-sonnet-4', inputTokens: 1000, outputTokens: 500, actualCostUsd: 1.0, estimatedCloudCostUsd: 3.0, createdAt: NOW - 1000 },
    { workspace: 'beta', tier: 'cloud', model: 'claude-sonnet-4', inputTokens: 3000, outputTokens: 1500, actualCostUsd: 1.0, estimatedCloudCostUsd: 4.0, createdAt: NOW - 2000 },
    { workspace: 'gamma', tier: 'cloud', model: 'claude-sonnet-4', inputTokens: 6000, outputTokens: 3000, actualCostUsd: 1.0, estimatedCloudCostUsd: 5.0, createdAt: NOW - 3000 },
    { workspace: 'gamma', tier: 'local', model: 'qwen3.5-9b', inputTokens: 1000, outputTokens: 200, actualCostUsd: 0, estimatedCloudCostUsd: 1.0, createdAt: NOW - 4000 },
  ];

  // Basis = spend: all 3 workspaces have $1.00 direct spend -> $10.00 overhead splits $3.34 + $3.33 + $3.33
  const bySpend = computeChargeback({
    rows,
    overheadUsd: 10,
    allocationBasis: 'spend',
    markupPct: 15,
    nowMs: NOW,
  });
  assert.equal(bySpend.reconciliation.ok, true);
  assert.equal(bySpend.reconciliation.overheadDeltaCents, 0);
  assert.equal(bySpend.reconciliation.billableDeltaCents, 0);
  assert.equal(bySpend.totals.directSpendCents, 300);
  assert.equal(bySpend.totals.allocatedOverheadCents, 1000);
  assert.equal(bySpend.totals.marginCents, 195); // 15% of 1300 cents = 195 cents exact
  assert.equal(bySpend.totals.billableCents, 1495);

  const ovSumSpend = bySpend.costCenters.reduce((s, c) => s + c.allocatedOverheadCents, 0);
  const billSumSpend = bySpend.costCenters.reduce((s, c) => s + c.billableCents, 0);
  assert.equal(ovSumSpend, 1000);
  assert.equal(billSumSpend, 1495);
  assert.deepEqual(
    bySpend.costCenters.map((c) => c.allocatedOverheadCents).sort((a, b) => b - a),
    [334, 333, 333]
  );
  // Every row obeys direct + overhead + margin === billable to the exact penny
  for (const c of bySpend.costCenters) {
    assert.equal(c.directSpendCents + c.allocatedOverheadCents + c.marginCents, c.billableCents);
  }

  // Basis = requests: gamma has 2 reqs (50%), alpha 1 (25%), beta 1 (25%) -> $5.00, $2.50, $2.50
  const byReqs = computeChargeback({
    rows,
    overheadUsd: 10,
    allocationBasis: 'requests',
    markupPct: 0,
    nowMs: NOW,
  });
  const mapReqs = Object.fromEntries(byReqs.costCenters.map((c) => [c.workspace, c.allocatedOverheadCents]));
  assert.equal(mapReqs.gamma, 500);
  assert.equal(mapReqs.alpha, 250);
  assert.equal(mapReqs.beta, 250);
  assert.equal(byReqs.reconciliation.ok, true);

  // Basis = tokens: alpha=1500, beta=4500, gamma=10200 (total=16200) -> exact penny sum === 1000
  const byTokens = computeChargeback({
    rows,
    overheadUsd: 10,
    allocationBasis: 'tokens',
    markupPct: 22.5,
    nowMs: NOW,
  });
  assert.equal(byTokens.reconciliation.ok, true);
  assert.equal(byTokens.costCenters.reduce((s, c) => s + c.allocatedOverheadCents, 0), 1000);
  assert.equal(byTokens.costCenters.reduce((s, c) => s + c.billableCents, 0), byTokens.totals.billableCents);
  const mapTok = Object.fromEntries(byTokens.costCenters.map((c) => [c.workspace, c.allocatedOverheadCents]));
  assert.ok(mapTok.gamma > mapTok.beta && mapTok.beta > mapTok.alpha);
});

test('v3.2.0 math #3: 100% free local traffic with shared overhead falls back cleanly from spend -> requests and reconciles', () => {
  const rows = [
    { workspace: 'team-a', tier: 'local', inputTokens: 1000, outputTokens: 200, actualCostUsd: 0, estimatedCloudCostUsd: 0.5, createdAt: NOW - 1000 },
    { workspace: 'team-b', tier: 'local', inputTokens: 1000, outputTokens: 200, actualCostUsd: 0, estimatedCloudCostUsd: 0.5, createdAt: NOW - 2000 },
    { workspace: 'team-b', tier: 'local', inputTokens: 1000, outputTokens: 200, actualCostUsd: 0, estimatedCloudCostUsd: 0.5, createdAt: NOW - 3000 },
  ];
  const rep = computeChargeback({
    rows,
    overheadUsd: 90,
    allocationBasis: 'spend',
    nowMs: NOW,
  });
  assert.equal(rep.reconciliation.ok, true);
  assert.equal(rep.reconciliation.requestedAllocationBasis, 'spend');
  assert.equal(rep.reconciliation.effectiveAllocationBasis, 'requests');
  const map = Object.fromEntries(rep.costCenters.map((c) => [c.workspace, c.allocatedOverheadCents]));
  assert.equal(map['team-a'], 3000); // 1/3 of $90 = $30.00
  assert.equal(map['team-b'], 6000); // 2/3 of $90 = $60.00
});

test('v3.2.0 math #4: empty ledger with positive overhead reports unreconciled (reconciliation.ok = false)', () => {
  const rep = computeChargeback({ rows: [], overheadUsd: 50, nowMs: NOW });
  assert.equal(rep.reconciliation.ok, false);
  assert.equal(rep.reconciliation.overheadDeltaCents, 5000);
  assert.equal(rep.totals.billableCents, 0);
});

test('v3.2.0 math #5: >50 cost centers truncated cleanly to top 50 while totals remain exact across ALL cost centers', () => {
  const rows = Array.from({ length: 65 }, (_, i) => ({
    workspace: `ws-${String(i + 1).padStart(3, '0')}`,
    tier: 'overflow',
    model: 'qwen/qwen4-35b-a3b',
    inputTokens: 1000 + i * 100,
    outputTokens: 200,
    actualCostUsd: 0.1 + i * 0.01,
    estimatedCloudCostUsd: 0.5 + i * 0.05,
    createdAt: NOW - (i + 1) * 1000,
  }));
  const rep = computeChargeback({ rows, overheadUsd: 100, markupPct: 10, nowMs: NOW });
  assert.equal(rep.costCentersTruncated, true);
  assert.equal(rep.costCenters.length, 50);
  assert.equal(rep.totals.totalCostCenters, 65);
  assert.equal(rep.totals.displayedCostCenters, 50);
  assert.equal(rep.reconciliation.ok, true);
  assert.equal(rep.reconciliation.overheadDeltaCents, 0);
  assert.equal(rep.reconciliation.billableDeltaCents, 0);
  assert.ok(rep.costCenters[0].billableCents >= rep.costCenters[49].billableCents);
});

/* ========================================================================= */
/* 4. Synthetic Profiles, Workspace Filter & Window Boundaries               */
/* ========================================================================= */

test('v3.2.0 profiles: agency-multi-client, enterprise-depts & solo-founder are deterministic and penny-reconciled', () => {
  for (const profile of ['agency-multi-client', 'enterprise-depts', 'solo-founder']) {
    const r1 = computeChargeback({ profile, days: 30, overheadUsd: 77.77, markupPct: 12.5, nowMs: NOW });
    const r2 = computeChargeback({ profile, days: 30, overheadUsd: 77.77, markupPct: 12.5, nowMs: NOW });
    assert.deepEqual(r1, r2, `profile ${profile} must be deterministic`);
    assert.equal(r1.reconciliation.ok, true);
    assert.ok(r1.costCenters.length >= 3);
    assert.ok(r1.totals.billableUsd > 77.77);
    assert.ok(r1.totals.avoidedCloudSpendUsd > 0);
    assert.equal(
      r1.costCenters.reduce((s, c) => s + c.allocatedOverheadCents, 0),
      7777
    );
    assert.equal(
      r1.costCenters.reduce((s, c) => s + c.billableCents, 0),
      r1.totals.billableCents
    );
  }

  // Unknown profile returns empty rows from generator
  assert.deepEqual(generateSyntheticChargebackRows('ledger', { nowMs: NOW }), []);
  assert.deepEqual(generateSyntheticChargebackRows('bogus', { nowMs: NOW }), []);

  // Workspace filter isolates single client cost center
  const filtered = computeChargeback({
    profile: 'agency-multi-client',
    workspace: 'client-acme-saas',
    overheadUsd: 25,
    nowMs: NOW,
  });
  assert.equal(filtered.costCenters.length, 1);
  assert.equal(filtered.costCenters[0].workspace, 'client-acme-saas');
  assert.equal(filtered.costCenters[0].allocatedOverheadCents, 2500);
  assert.equal(filtered.reconciliation.ok, true);
});

test('v3.2.0 boundaries: out-of-window timestamps, future rows, tier aliases & extreme numeric bounds', () => {
  const rep = computeChargeback({
    rows: [
      null,
      undefined,
      'bad',
      [],
      { workspace: 'old', tier: 'cloud', actualCostUsd: 5, createdAt: NOW - 10 * DAY },
      { workspace: 'future', tier: 'cloud', actualCostUsd: 5, createdAt: NOW + 60_000 },
      { workspace: 'bad-tier', tier: 'unknown', actualCostUsd: 5, createdAt: NOW - 1000 },
      { workspace: 'bad-date', tier: 'cloud', actualCostUsd: 5, createdAt: 'not-a-date' },
      { workspace: 'huge', tier: 't3', inputTokens: 1e20, outputTokens: 1e20, actualCostUsd: 1e20, estimatedCloudCostUsd: 1e20, createdAt: NOW - 2000 },
      { workspace: 'aliases', tier: 'tier1', inputTokens: 500, outputTokens: 100, actualCostUsd: 0, createdAt: NOW - 3000 },
      { workspace: 'aliases', tier: 't2', inputTokens: 1000, outputTokens: 200, actualCostUsd: 0.05, createdAt: NOW - 4000 },
      { workspace: 'aliases', tier: 'primary', inputTokens: 1000, outputTokens: 200, actualCostUsd: 0.25, createdAt: NOW - 5000 },
    ],
    days: 7,
    nowMs: NOW,
  });
  assert.equal(rep.totals.totalRows, 4);
  assert.equal(rep.costCenters.length, 2);
  const huge = rep.costCenters.find((c) => c.workspace === 'huge');
  assert.equal(huge.directSpendExactUsd, 1e9, 'cost clamped at 1e9 USD');
  assert.equal(huge.inputTokens, 1e12, 'tokens clamped at 1e12');
  assert.equal(huge.outputTokens, 1e12, 'tokens clamped at 1e12');
  assert.ok(!formatChargebackJson(rep).includes('NaN'));
  assert.ok(!formatChargebackJson(rep).includes('Infinity'));
});

/* ========================================================================= */
/* 5. Security Hardening: CSV Formula Injection, Secret Scrubbing, HTML CSP  */
/* ========================================================================= */

test('v3.2.0 security #1: CSV formula injection neutralized for =, +, -, @, \\t, \\r, ANSI-split & full-width triggers', () => {
  const triggers = [
    "=CMD|' /C calc'!A0",
    '+SUM(1,2)',
    '-2+3+cmd',
    '@SUM(A1:A10)',
    '\t=1+1',
    '\r+1+1',
    '\tplain_tab',
    '\rplain_cr',
    '   =HYPERLINK("http://evil.test")',
    '\u00a0+1',
    '\uff1d1+1',
    '\u001b[31m=CMD("pwn")\u001b[0m',
    '\u009b31m+EXEC("pwn")\u009b0m',
  ];
  for (const payload of triggers) {
    const cell = sanitizeChargebackCsvCell(payload);
    assert.ok(cell.startsWith('"\''), `expected leading single-quote neutralization for ${JSON.stringify(payload)}, got ${cell}`);
    assert.ok(!/[\r\n\t]/.test(cell), `CSV cell must not contain raw control chars for ${JSON.stringify(payload)}`);
  }

  // End-to-end CSV report with malicious workspace & model names
  const rep = computeChargeback({
    rows: [
      {
        workspace: "=CMD|' /C calc'!A0",
        tier: 'cloud',
        model: '+HYPERLINK("https://evil.test")',
        inputTokens: 1000,
        outputTokens: 200,
        actualCostUsd: 1.5,
        estimatedCloudCostUsd: 1.5,
        createdAt: NOW - 1000,
      },
      {
        workspace: '@SUM(A1:B2)',
        tier: 'overflow',
        model: '-2+3',
        inputTokens: 500,
        outputTokens: 100,
        actualCostUsd: 0.25,
        estimatedCloudCostUsd: 0.5,
        createdAt: NOW - 2000,
      },
    ],
    nowMs: NOW,
  });
  const csv = formatChargebackCsv(rep);
  const lines = csv.trim().split('\r\n');
  assert.equal(lines.length, 3);
  assert.ok(lines[1].startsWith('"\'=CMD'));
  assert.ok(lines[1].includes('"\'+HYPERLINK'));
  assert.ok(lines[2].startsWith('"\'@SUM'));
  assert.ok(lines[2].includes('"\'-2+3"'));

  // Direct call with raw tab/CR prefixed cell inside report object
  const rawCsv = formatChargebackCsv({
    costCenters: [{ workspace: '\t=1+1', dominantTier: '\r+bad', dominantModel: 'ok' }],
  });
  assert.ok(rawCsv.includes('"\'=1+1"'));
  assert.ok(rawCsv.includes('"\'+bad"'));
});

test('v3.2.0 security #2: ANSI, colon-SGR, 8-bit C1 CSI & credential-URL secrets scrubbed across ALL 5 renderers (zero leakage)', () => {
  const s1 = 'sk-ant-api03-CHARGEBACK_SECRET_ALPHA_998877';
  const s2 = 'ghp_CHARGEBACKSECRETBETA123456789012';
  const s3 = 'CB_DB_PASS_665544';
  const s4 = 'CB_BEARER_TOKEN_443322';
  const rep = computeChargeback({
    rows: [
      {
        workspace: `ws-\u001b[38:2:255:0:0msk-ant-api03-CHARGEBACK_SECRET_ALPHA_998877\u001b[0m`,
        tier: 'cloud',
        model: `m-\u009b31mghp_CHARGEBACKSECRETBETA123456789012\u009b0m`,
        inputTokens: 1200,
        outputTokens: 400,
        actualCostUsd: 2.0,
        estimatedCloudCostUsd: 2.0,
        createdAt: NOW - 1000,
      },
      {
        workspace: `postgres://admin:${s3}@db.internal:5432/prod?api_key=${s4}`,
        tier: 'overflow',
        model: `bearer ${s4}`,
        inputTokens: 2000,
        outputTokens: 500,
        actualCostUsd: 0.4,
        estimatedCloudCostUsd: 1.8,
        createdAt: NOW - 2000,
      },
      {
        workspace: EVIL_STR,
        tier: 'local',
        model: EVIL_STR,
        inputTokens: 800,
        outputTokens: 150,
        actualCostUsd: 0,
        estimatedCloudCostUsd: 0.6,
        createdAt: NOW - 3000,
      },
    ],
    overheadUsd: 15,
    markupPct: 10,
    nowMs: NOW,
  });

  const outputs = [
    formatChargebackText(rep),
    formatChargebackJson(rep),
    formatChargebackCsv(rep),
    formatChargebackMarkdown(rep),
    formatChargebackHtml(rep),
  ];

  for (const out of outputs) {
    assert.ok(!out.includes('CHARGEBACK_SECRET_ALPHA_998877'), 'no ANSI/colon-SGR split Anthropic key leak');
    assert.ok(!out.includes('CHARGEBACKSECRETBETA123456789012'), 'no 8-bit C1 CSI split GitHub token leak');
    assert.ok(!out.includes(s3), 'no credential-URL password leak');
    assert.ok(!out.includes(s4), 'no bearer/query secret leak');
    assert.ok(!out.includes(s1));
    assert.ok(!out.includes(s2));
  }

  // HTML safety checks
  const html = outputs[4];
  assert.ok(html.includes(CHARGEBACK_HTML_CSP));
  assert.ok(!html.includes(EVIL_STR), 'raw XSS escaped in HTML');
  assert.doesNotMatch(html, /<script\b/i);
  assert.doesNotMatch(html, /<form\b/i);
  assert.doesNotMatch(html, /<[^>]*\sstyle\s*=/i);
  assert.doesNotMatch(html, /<[^>]*\son[a-z]+\s*=/i);
  assert.doesNotMatch(html, /https?:\/\//i, 'zero live external URLs in airgapped HTML');
  assert.ok(html.includes('id="chargebackStackChart"'));
  const defanged = escChargebackHtml('https://u:pw@example.com');
  assert.ok(defanged.includes('https[:]//example.com') && !defanged.includes('pw'));
  assert.equal(sanitizeChargebackLabel('   ', 128, 'fallback-ws'), 'fallback-ws');
});

test('v3.2.0 security #3: [null] costCenters & malformed renderer inputs never throw across all 5 renderers', () => {
  const malformed = {
    costCenters: [null, undefined, 'bad', 123, { workspace: 'ok-ws', billableUsd: NaN, netRoiPct: Infinity }],
    totals: null,
    reconciliation: null,
  };
  assert.doesNotThrow(() => formatChargebackText(malformed));
  assert.doesNotThrow(() => formatChargebackJson(malformed));
  assert.doesNotThrow(() => formatChargebackCsv(malformed));
  assert.doesNotThrow(() => formatChargebackMarkdown(malformed));
  const html = formatChargebackHtml(malformed);
  assert.ok(!html.includes('NaN'));
  assert.ok(!html.includes('Infinity'));
  assert.doesNotThrow(() => formatChargebackText(null));
  assert.doesNotThrow(() => formatChargebackHtml(null));
});

/* ========================================================================= */
/* 6. Read-Only SQLite Loader (Hub, Raw DatabaseSync, chmod 444 Read-Only)   */
/* ========================================================================= */

test('v3.2.0 SQLite loader: Hub, raw DatabaseSync (restores PRAGMA query_only + minimal schema) & chmod 444 read-only DB', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v320-db-'));
  try {
    const dbFile = path.join(dir, 'ledger.db');
    const hub = createHub({ dbPath: dbFile });
    hub.logSavings({
      workspace: 'dept-eng',
      tier: 'cloud',
      provider: 'anthropic',
      model: 'claude-sonnet-4',
      inputTokensEst: 4000,
      outputTokensEst: 1000,
      actualCostUsd: 0.4,
      estimatedCloudCostUsd: 0.4,
    });
    hub.logSavings({
      workspace: 'dept-ops',
      tier: 'local',
      provider: 'lm-studio',
      model: 'qwen3.5-9b',
      inputTokensEst: 2000,
      outputTokensEst: 300,
      actualCostUsd: 0,
      estimatedCloudCostUsd: 0.25,
    });

    const fromHub = buildChargebackReport(hub, { overheadUsd: 30, allocationBasis: 'requests', markupPct: 10 });
    assert.equal(fromHub.totals.totalCostCenters, 2);
    assert.equal(fromHub.totals.allocatedOverheadCents, 3000);
    assert.equal(fromHub.reconciliation.ok, true);
    hub.close();

    // Raw DatabaseSync restores PRAGMA query_only
    const rawDb = new DatabaseSync(dbFile);
    try {
      const before = Number(rawDb.prepare('PRAGMA query_only;').get().query_only) || 0;
      const fromRaw = buildChargebackReport(rawDb, { overheadUsd: 30, allocationBasis: 'requests' });
      const after = Number(rawDb.prepare('PRAGMA query_only;').get().query_only) || 0;
      assert.equal(before, after, 'PRAGMA query_only restored');
      assert.equal(fromRaw.totals.totalCostCenters, 2);
    } finally {
      rawDb.close();
    }

    // Minimal schema without settings or model columns
    const minDb = new DatabaseSync(':memory:');
    try {
      minDb.exec(
        'CREATE TABLE savings_ledger (id INTEGER PRIMARY KEY, workspace TEXT, tier TEXT, actual_cost_usd REAL, created_at TEXT)'
      );
      minDb
        .prepare('INSERT INTO savings_ledger (workspace, tier, actual_cost_usd, created_at) VALUES (?, ?, ?, ?)')
        .run('minimal-ws', 'overflow', 1.25, new Date(NOW - 5000).toISOString());
      const minRep = buildChargebackReport(minDb, { overheadUsd: 5 }, { now: () => NOW });
      assert.equal(minRep.totals.totalCostCenters, 1);
      assert.equal(minRep.totals.billableCents, 625);
    } finally {
      minDb.close();
    }

    // chmod 444 read-only SQLite file works without modifying mtime or creating sidecars
    fs.chmodSync(dbFile, 0o444);
    try {
      const fromRo = buildChargebackReport(dbFile, { overheadUsd: 10, allocationBasis: 'requests' });
      assert.equal(fromRo.totals.totalCostCenters, 2);
      assert.equal(fromRo.reconciliation.ok, true);
    } finally {
      fs.chmodSync(dbFile, 0o644);
    }

    // buildChargebackReport(null) with ledger profile throws cleanly
    assert.throws(() => buildChargebackReport(null, { profile: 'ledger' }), /requires an AgentRelay hub/i);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

/* ========================================================================= */
/* 7. CLI Security & Functional Tests                                        */
/* ========================================================================= */

test('v3.2.0 CLI security: rejects blank =-syntax on EVERY valueFlag, conflicts, missing explicit --db, symlinks (O_NOFOLLOW), FIFO (O_NONBLOCK) & never creates DB', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v320-cli-sec-'));
  try {
    const missingDb = path.join(dir, 'never-created.db');
    const env = { AGENTRELAY_DB: missingDb };

    const valueFlags = [
      'days',
      'profile',
      'workspace',
      'overhead-usd',
      'allocation-basis',
      'markup-pct',
      'html',
      'out',
      'db',
    ];
    for (const flag of valueFlags) {
      const rBlank = runCli(['chargeback', `--${flag}=`], env);
      assert.equal(rBlank.status, 1, `--${flag}= must exit 1`);
      const rSpaces = runCli(['chargeback', `--${flag}=   `], env);
      assert.equal(rSpaces.status, 1, `--${flag}=   must exit 1`);
      const rBare = runCli(['chargeback', `--${flag}`], env);
      assert.equal(rBare.status, 1, `bare --${flag} must exit 1`);
    }

    // Unknown flags, positional args, conflicting formats, html+out conflict, bool flag with value
    assert.equal(runCli(['chargeback', '--unknown-flag'], env).status, 1);
    assert.equal(runCli(['chargeback', 'extra-pos'], env).status, 1);
    assert.equal(runCli(['chargeback', '--json', '--csv'], env).status, 1);
    assert.equal(runCli(['chargeback', '--text', '--markdown'], env).status, 1);
    assert.equal(runCli(['chargeback', '--html', path.join(dir, 'a.html'), '--out', path.join(dir, 'a.txt')], env).status, 1);
    assert.equal(runCli(['chargeback', '--strict=yes'], env).status, 1);

    // Explicit missing --db exits 1 and NEVER creates DB
    const rMissing = runCli(['chargeback', '--db', missingDb]);
    assert.equal(rMissing.status, 1);
    assert.match(rMissing.stderr, /Database file not found/i);
    assert.equal(fs.existsSync(missingDb), false, 'missing --db must never be created');

    // Synthetic profile never creates DB even when AGENTRELAY_DB points to nonexistent path
    const rSynth = runCli(['chargeback', '--profile', 'solo-founder', '--json'], env);
    assert.equal(rSynth.status, 0);
    assert.equal(fs.existsSync(missingDb), false, 'synthetic profile must never create DB');

    // Symlink target rejected via O_NOFOLLOW on both --html and --out
    const realTarget = path.join(dir, 'real.txt');
    fs.writeFileSync(realTarget, 'SAFE_CONTENT', 'utf8');
    const symLink = path.join(dir, 'evil-link.html');
    fs.symlinkSync(realTarget, symLink);
    const rSymHtml = runCli(['chargeback', '--profile', 'solo-founder', '--html', symLink], env);
    assert.equal(rSymHtml.status, 1);
    assert.equal(fs.readFileSync(realTarget, 'utf8'), 'SAFE_CONTENT');
    const rSymOut = runCli(['chargeback', '--profile', 'solo-founder', '--csv', '--out', symLink], env);
    assert.equal(rSymOut.status, 1);
    assert.equal(fs.readFileSync(realTarget, 'utf8'), 'SAFE_CONTENT');

    // FIFO named pipe rejected immediately via O_NONBLOCK without hanging
    const fifoPath = path.join(dir, 'out.fifo');
    const mk = process.platform !== 'win32' ? spawnSync('mkfifo', [fifoPath], { encoding: 'utf8' }) : null;
    if (mk && mk.status === 0) {
      const rFifo = runCli(['chargeback', '--profile', 'solo-founder', '--out', fifoPath], env);
      assert.equal(rFifo.status, 1, 'FIFO output target must fail immediately without hanging');
    }

    assert.equal(fs.existsSync(missingDb), false, 'none of the security runs may create a DB file');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('v3.2.0 CLI: --profile, --overhead-usd, --allocation-basis, --markup-pct, --text/--json/--csv/--markdown, --html/--out (0o600), --strict (0 & 2) & chmod 444 DB', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v320-cli-'));
  try {
    const htmlFile = path.join(dir, 'statement.html');
    const csvFile = path.join(dir, 'chargeback.csv');
    const missingEnvDb = path.join(dir, 'unused.db');
    const env = { AGENTRELAY_DB: missingEnvDb };

    // JSON output + --strict exit 0 on non-zero penny-reconciled profile
    const rJson = runCli(
      [
        'chargeback',
        '--profile',
        'agency-multi-client',
        '--overhead-usd',
        '100',
        '--allocation-basis',
        'tokens',
        '--markup-pct',
        '15',
        '--json',
        '--strict',
      ],
      env
    );
    assert.equal(rJson.status, 0, rJson.stderr);
    const parsed = JSON.parse(rJson.stdout);
    assert.equal(parsed.format, CHARGEBACK_FORMAT);
    assert.equal(parsed.reconciliation.ok, true);
    assert.equal(parsed.totals.allocatedOverheadCents, 10000);
    assert.ok(parsed.totals.marginCents > 0);

    // CSV written to --out with 0o600 perms
    const rCsv = runCli(
      ['chargeback', '--profile', 'enterprise-depts', '--overhead-usd', '50', '--csv', '--out', csvFile],
      env
    );
    assert.equal(rCsv.status, 0, rCsv.stderr);
    if (process.platform !== 'win32') assert.equal(fs.statSync(csvFile).mode & 0o777, 0o600, '--out written with 0o600');
    const csvBody = fs.readFileSync(csvFile, 'utf8');
    assert.ok(csvBody.startsWith('"workspace","requests"'));
    assert.ok(csvBody.includes('dept-platform-eng'));

    // HTML written via --html with 0o600 perms
    const rHtml = runCli(
      ['chargeback', '--profile', 'agency-multi-client', '--overhead-usd', '40', '--markup-pct', '10', '--html', htmlFile],
      env
    );
    assert.equal(rHtml.status, 0, rHtml.stderr);
    if (process.platform !== 'win32') assert.equal(fs.statSync(htmlFile).mode & 0o777, 0o600, '--html written with 0o600');
    const htmlBody = fs.readFileSync(htmlFile, 'utf8');
    assert.ok(htmlBody.includes('id="chargebackStackChart"'));
    assert.ok(htmlBody.includes(CHARGEBACK_HTML_CSP));

    // Markdown & Text formats
    const rMd = runCli(['chargeback', '--profile', 'solo-founder', '--markdown'], env);
    assert.equal(rMd.status, 0);
    assert.match(rMd.stdout, /# AgentRelay AI FinOps Chargeback Statement/);
    const rTxt = runCli(['chargeback', '--profile', 'solo-founder', '--text'], env);
    assert.equal(rTxt.status, 0);
    assert.match(rTxt.stdout, /PENNY RECONCILED/);

    // --strict exits 2 when total billable is $0 (empty ledger, no DB)
    const rStrictEmpty = runCli(['chargeback', '--strict'], env);
    assert.equal(rStrictEmpty.status, 2);
    assert.equal(fs.existsSync(missingEnvDb), false);

    // --strict exits 2 when empty ledger + positive overhead (unreconciled)
    const rStrictUnrecon = runCli(['chargeback', '--overhead-usd', '25', '--strict'], env);
    assert.equal(rStrictUnrecon.status, 2);

    // Real chmod 444 SQLite DB works read-only via CLI
    const dbFile = path.join(dir, 'ro.db');
    const hub = createHub({ dbPath: dbFile });
    hub.logSavings({
      workspace: 'client-ro',
      tier: 'cloud',
      provider: 'anthropic',
      model: 'claude-sonnet-4',
      inputTokensEst: 3000,
      outputTokensEst: 800,
      actualCostUsd: 2.5,
      estimatedCloudCostUsd: 2.5,
    });
    hub.close();
    fs.chmodSync(dbFile, 0o444);
    try {
      const rRo = runCli(['chargeback', '--db', dbFile, '--overhead-usd', '10', '--json', '--strict']);
      assert.equal(rRo.status, 0, rRo.stderr);
      const roJson = JSON.parse(rRo.stdout);
      assert.equal(roJson.totals.billableCents, 1250);
      assert.equal(roJson.reconciliation.ok, true);
    } finally {
      fs.chmodSync(dbFile, 0o644);
    }

    // CLI help documents agentrelay chargeback
    const rHelp = runCli(['--help']);
    assert.equal(rHelp.status, 0);
    assert.match(rHelp.stdout, /agentrelay chargeback/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

/* ========================================================================= */
/* 8. REST Endpoint: GET /api/chargeback                                     */
/* ========================================================================= */

test('v3.2.0 REST: GET /api/chargeback auth, Host guard, security headers, 6-param allowlist & static 500', async () => {
  await withServer({ password: 'chargeback-secret-pw' }, async (srv, hub) => {
    // 401 without auth
    const unauth = await fetch(`${srv.url}/api/chargeback`);
    assert.equal(unauth.status, 401);

    // 403 on DNS-rebinding Host header
    const badHost = await rawHttpGet(srv.port, '/api/chargeback', { Host: 'evil.example.com' });
    assert.equal(badHost.status, 403);

    // Log in
    const login = await fetch(`${srv.url}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password: 'chargeback-secret-pw' }),
    });
    assert.equal(login.status, 200);
    const cookie = login.headers.get('set-cookie').split(';')[0];

    // 200 valid synthetic query + security headers
    const okRes = await fetch(
      `${srv.url}/api/chargeback?days=30&profile=agency-multi-client&overheadUsd=100&allocationBasis=spend&markupPct=15`,
      { headers: { Cookie: cookie } }
    );
    assert.equal(okRes.status, 200);
    assert.equal(okRes.headers.get('x-content-type-options'), 'nosniff');
    assert.match(okRes.headers.get('cache-control') || '', /no-store/i);
    const body = await okRes.json();
    assert.equal(body.format, CHARGEBACK_FORMAT);
    assert.equal(body.reconciliation.ok, true);
    assert.equal(body.totals.allocatedOverheadCents, 10000);
    assert.equal(body.markupPct, 15);

    // 400 strict 6-param allowlist (zero reflection)
    const badRes = await fetch(`${srv.url}/api/chargeback?bogus=REFLECT_REST_400`, {
      headers: { Cookie: cookie },
    });
    assert.equal(badRes.status, 400);
    const badBody = await badRes.json();
    assert.ok(!badBody.error.includes('REFLECT_REST_400'));

    const badMarkup = await fetch(`${srv.url}/api/chargeback?markupPct=150`, {
      headers: { Cookie: cookie },
    });
    assert.equal(badMarkup.status, 400);

    // Static 500 without leaking internal error message
    const orig = hub.getLedgerCompareRows;
    hub.getLedgerCompareRows = () => {
      throw new Error('SECRET_SQLITE_STACK_DETAILS');
    };
    try {
      const errRes = await fetch(`${srv.url}/api/chargeback?profile=ledger`, {
        headers: { Cookie: cookie },
      });
      assert.equal(errRes.status, 500);
      const errBody = await errRes.json();
      assert.deepEqual(errBody, { error: 'internal chargeback error' });
    } finally {
      hub.getLedgerCompareRows = orig;
    }
  });
});

/* ========================================================================= */
/* 9. Dashboard HTML, CSP & VM Sandbox Verification                          */
/* ========================================================================= */

test('v3.2.0 HTML & CSP: #v320ChargebackSection has zero <form>, zero style=, zero on*=, zero innerHTML, still 13 forms, nonce-free on disk', async () => {
  assert.ok(panelScript, `#${SCRIPT_ID} script exists`);
  const snippet = sectionHtml(SECTION);
  assert.doesNotMatch(snippet, /<form\b/i);
  assert.doesNotMatch(snippet, /\sstyle\s*=/i);
  assert.doesNotMatch(snippet, /\son[a-z]+\s*=/i);
  assert.doesNotMatch(panelScript.body, /innerHTML|outerHTML|insertAdjacentHTML|document\.write/i);
  assert.doesNotMatch(panelScript.attrs, /\bnonce\s*=/i);
  assert.equal(
    (DISK_HTML.match(/<form\s[^>]*>/gi) || []).length,
    13,
    'still 13 <form> tags total (12 delegated + cold-start)'
  );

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

function createV320MockDom() {
  const byId = new Map();
  const listeners = { click: [], change: [] };
  class MockClassList {
    constructor(el) {
      this.el = el;
      this.set = new Set();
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
    'v320ChargebackProfile',
    'v320ChargebackBasis',
    'v320ChargebackOverhead',
    'v320ChargebackMarkup',
    'v320ChargebackRunBtn',
    'v320ChargebackError',
    'v320ChargebackReconBadge',
    'v320ChargebackBasisPill',
    'v320ChargebackOverheadPill',
    'v320ChargebackMarkupPill',
    'v320ChargebackDeltaPill',
    'v320ChargebackMeta',
    'v320KpiDirectSpend',
    'v320KpiDirectSpendNote',
    'v320KpiSharedOverhead',
    'v320KpiSharedOverheadNote',
    'v320KpiBillableTotal',
    'v320KpiBillableTotalNote',
    'v320KpiCloudAvoided',
    'v320KpiCloudAvoidedNote',
    'v320KpiCostCenters',
    'v320KpiCostCentersNote',
    'v320KpiReconCheck',
    'v320KpiReconCheckNote',
    'v320ChargebackRows',
  ];
  for (const id of ids) byId.set(id, new MockElement('div', id));
  byId.get('v320ChargebackError').className = 'v080-error hidden';
  byId.get('v320ChargebackOverhead').value = '0';
  byId.get('v320ChargebackMarkup').value = '0';

  const document = {
    getElementById: (id) => byId.get(id) || null,
    createElement: (tag) => new MockElement(tag),
    addEventListener: (ev, fn) => {
      if (listeners[ev]) listeners[ev].push(fn);
    },
  };
  return { document, byId, listeners };
}

test('v3.2.0 VM sandbox: #v320ChargebackPanelScript guards prototype keys, clamps NaN/Infinity/null, caps 50 rows, drops stale responses & clears error on 401', async () => {
  const { document, byId, listeners } = createV320MockDom();
  const urls = [];
  let idx = 0;

  const manyCenters = Array.from({ length: 70 }, (_, i) =>
    i === 0
      ? null
      : {
          workspace: `ws-${i}`,
          requests: 10,
          totalTokens: 5000,
          dominantTier: i === 1 ? 'constructor' : 'cloud',
          dominantModel: 'claude-sonnet-4',
          directSpendUsd: NaN,
          allocatedOverheadUsd: Infinity,
          overheadSharePct: 10,
          marginUsd: -5,
          billableUsd: 12.34,
          billableSharePct: 20,
          avoidedCloudSpendUsd: 40,
          netRoiPct: Infinity,
          tierSpend: { overflowUsd: 1, cloudUsd: 2 },
        }
  );

  const responses = [
    // 1. Initial load: 70 items with null + prototype tier + NaN/Infinity -> capped at 50 rows, safe text
    {
      ok: true,
      status: 200,
      text: async () =>
        JSON.stringify({
          format: CHARGEBACK_FORMAT,
          profile: 'toString',
          allocationBasis: '__proto__',
          overheadUsd: 100,
          markupPct: 15,
          reconciliation: { ok: true, effectiveAllocationBasis: 'constructor', overheadDeltaCents: 0, billableDeltaCents: 0 },
          totals: {
            directSpendUsd: NaN,
            allocatedOverheadUsd: 100,
            marginUsd: 15,
            billableUsd: 115,
            avoidedCloudSpendUsd: 200,
            netRoiPct: 173.9,
            totalCostCenters: 70,
            requests: 700,
            offloadRatePct: 80,
          },
          costCenters: manyCenters,
        }),
    },
    // 2. JSON literal "null" triggers error box
    { ok: true, status: 200, text: async () => 'null' },
    // 3. HTTP 401 clears stale error box cleanly
    { ok: false, status: 401, text: async () => JSON.stringify({ error: 'Authentication required' }) },
  ];

  vm.runInNewContext(panelScript.body, {
    document,
    fetch: async (url) => {
      urls.push(url);
      return responses[idx++];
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

  await flush();
  assert.equal(byId.get('v320ChargebackRows').children.length, 50, 'UI table capped at 50 rows');
  assert.equal(byId.get('v320ChargebackReconBadge').textContent, 'PENNY RECONCILED');
  assert.equal(byId.get('v320KpiDirectSpend').textContent, '$0.00', 'NaN clamped to $0.00');
  assert.equal(byId.get('v320ChargebackBasisPill').textContent, 'Basis: spend', 'prototype basis neutralized');
  assert.equal(byId.get('v320ChargebackRows').children[0].getAttribute('data-chargeback-tier'), 'local', 'prototype tier neutralized');

  // Trigger JSON null response -> error shown
  const runBtn = byId.get('v320ChargebackRunBtn');
  runBtn.dataset.action = 'v320-chargeback-run';
  listeners.click[0]({ target: runBtn });
  await flush();
  assert.equal(byId.get('v320ChargebackError').classList.contains('hidden'), false);

  // Trigger 401 response -> stale error cleared
  listeners.click[0]({ target: runBtn });
  await flush();
  assert.equal(byId.get('v320ChargebackError').classList.contains('hidden'), true, '401 clears stale error');
  assert.match(byId.get('v320ChargebackMeta').textContent, /Unlock the board/);

  // Control coercion: out-of-range overhead & markup clamped cleanly
  const ovInput = byId.get('v320ChargebackOverhead');
  ovInput.dataset.changeAction = 'v320-chargeback-overhead';
  ovInput.value = '999999999';
  responses.push({ ok: false, status: 401, text: async () => '{}' });
  listeners.change[0]({ target: ovInput });
  assert.equal(ovInput.value, '1000000');

  const mkInput = byId.get('v320ChargebackMarkup');
  mkInput.dataset.changeAction = 'v320-chargeback-markup';
  mkInput.value = '250';
  responses.push({ ok: false, status: 401, text: async () => '{}' });
  listeners.change[0]({ target: mkInput });
  assert.equal(mkInput.value, '100');
});

/* ========================================================================= */
/* 10. Real Headless Google Chrome Verification (Dashboard + file:// HTML)   */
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
  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v320-chrome-'));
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

test('v3.2.0 headless Chrome: FinOps Chargeback dashboard card — profiles, basis, overhead, markup, KPIs & table, zero CSP/console/404/third-party/XSS', { timeout: 90_000 }, async (t) => {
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
          badge: document.getElementById('v320ChargebackReconBadge').textContent,
          direct: document.getElementById('v320KpiDirectSpend').textContent,
          overhead: document.getElementById('v320KpiSharedOverhead').textContent,
          billable: document.getElementById('v320KpiBillableTotal').textContent,
          avoided: document.getElementById('v320KpiCloudAvoided').textContent,
          centers: document.getElementById('v320KpiCostCenters').textContent,
          recon: document.getElementById('v320KpiReconCheck').textContent,
          rows: document.querySelectorAll('#v320ChargebackRows tr[data-chargeback-workspace]').length,
          errorHidden: document.getElementById('v320ChargebackError').classList.contains('hidden'),
          noFormsOrStyle: document.querySelectorAll('#${SECTION} form, #${SECTION} [style]').length,
          noInjectedImg: document.querySelectorAll('#${SECTION} img').length,
        })`);
      };

      const initial = await waitLoaded(
        '/api/chargeback?profile=ledger&allocationBasis=spend&overheadUsd=0&markupPct=0',
        'initial v3.2.0 chargeback load'
      );
      assert.equal(initial.badge, 'PENNY RECONCILED');
      assert.equal(initial.recon, 'EXACT $0.00');
      assert.equal(initial.errorHidden, true);
      assert.equal(initial.noFormsOrStyle, 0);
      assert.equal(initial.noInjectedImg, 0);

      // Switch to agency-multi-client + $100 overhead + 15% markup + tokens basis
      await evaluate(`(() => {
        const p = document.getElementById('v320ChargebackProfile');
        p.value = 'agency-multi-client';
        p.dispatchEvent(new Event('change', { bubbles: true }));
      })()`);
      const agency = await waitLoaded(
        '/api/chargeback?profile=agency-multi-client&allocationBasis=spend&overheadUsd=0&markupPct=0',
        'agency-multi-client load'
      );
      assert.equal(agency.rows, 5);
      assert.equal(agency.centers, '5');
      assert.equal(agency.badge, 'PENNY RECONCILED');

      await evaluate(`(() => {
        document.getElementById('v320ChargebackOverhead').value = '100';
        document.getElementById('v320ChargebackMarkup').value = '15';
        const b = document.getElementById('v320ChargebackBasis');
        b.value = 'tokens';
        document.getElementById('v320ChargebackRunBtn').click();
      })()`);
      // Also trigger basis change and calculate
      await evaluate(`(() => {
        const b = document.getElementById('v320ChargebackBasis');
        b.value = 'tokens';
        b.dispatchEvent(new Event('change', { bubbles: true }));
      })()`);
      const full = await waitLoaded(
        '/api/chargeback?profile=agency-multi-client&allocationBasis=tokens&overheadUsd=100&markupPct=15',
        'full overhead+markup load'
      );
      assert.equal(full.overhead, '$100.00');
      assert.equal(full.badge, 'PENNY RECONCILED');
      assert.equal(full.recon, 'EXACT $0.00');
      assert.equal(full.rows, 5);

      assert.ok(responses.some((r) => r.url.includes('/api/chargeback?profile=agency-multi-client') && r.status === 200));
      assert.ok(!responses.some((r) => r.status === 404));
      assert.ok(requests.every((u) => u.startsWith(srv.url) || u.startsWith('data:')), 'zero third-party requests');
      assert.deepEqual(await evaluate('window.__cspViolations'), [], 'zero CSP violations');
      assert.equal(await evaluate('window.__xss'), 0, 'zero XSS');
      assert.deepEqual(errors, [], 'zero console/network errors');
      assert.equal(await evaluate(`[...document.scripts].every((s) => s.nonce && s.nonce.length > 0)`), true);
    });
  });
});

test('v3.2.0 headless Chrome: standalone file:// airgapped dark-mode SVG HTML statement renders #chargebackStackChart with zero CSP violations & zero external requests', { timeout: 90_000 }, async (t) => {
  const chromePath = findChrome();
  if (!chromePath) {
    t.diagnostic('Chrome not found (set CHROME_PATH); file:// HTML verification skipped');
    return;
  }
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v320-html-'));
  try {
    const file = path.join(dir, 'chargeback.html');
    const { html: htmlDoc } = buildChargebackHtmlReport(
      null,
      {
        profile: 'agency-multi-client',
        overheadUsd: 100,
        allocationBasis: 'spend',
        markupPct: 15,
        appVersion: APP_VERSION,
      },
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
        chartRect: document.getElementById('chargebackStackChart').getBoundingClientRect().toJSON(),
        directBars: document.querySelectorAll('#chargebackStackChart .bar-direct').length,
        overheadBars: document.querySelectorAll('#chargebackStackChart .bar-overhead').length,
        marginBars: document.querySelectorAll('#chargebackStackChart .bar-margin').length,
        bg: getComputedStyle(document.body).backgroundColor,
        handlersOrStyle: [...document.querySelectorAll('*')].filter((el) => [...el.attributes].some((a) => /^on/i.test(a.name) || a.name === 'style')).length,
        injected: document.querySelectorAll('img, script, iframe, link, object, embed').length,
      })`);
      assert.match(state.title, /^AgentRelay AI FinOps Chargeback Statement/);
      assert.equal(state.scripts, 0);
      assert.equal(state.forms, 0);
      assert.ok(state.chartRect.width > 200 && state.chartRect.height > 100, '#chargebackStackChart rendered');
      assert.ok(state.directBars >= 3, 'direct spend bars rendered');
      assert.ok(state.overheadBars >= 3, 'allocated overhead bars rendered');
      assert.ok(state.marginBars >= 3, 'agency margin bars rendered');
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
/* 11. Release Verification & Additional Edge Cases (840+ suite total)       */
/* ========================================================================= */

test('v3.2.0 release: version >= 3.2.0 everywhere, zero runtime & dev dependencies, README + CHANGELOG updated', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  const [maj, min] = String(pkg.version).split('.').map(Number);
  assert.ok(maj > 3 || (maj === 3 && min >= 2), `expected version >= 3.2.0, got ${pkg.version}`);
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
  assert.match(readme, /## What's new in v3\.2\.0/);
  assert.match(readme, /#v320ChargebackSection/);
  assert.match(readme, /agentrelay chargeback/);

  const changelog = fs.readFileSync(path.join(ROOT, 'CHANGELOG.md'), 'utf8');
  assert.match(changelog, /## \[3\.2\.0\]/);
  assert.ok(changelog.indexOf('[3.2.0]') < changelog.indexOf('[3.1.0]'));
});

test('v3.2.0 edge #1: sub-cent API micro-dollar direct spend reconciles cleanly across 3 equal workspaces', () => {
  // 3 workspaces each spending $0.004 ($0.012 total -> 1 cent total direct spend)
  const rep = computeChargeback({
    rows: [
      { workspace: 'a', tier: 'overflow', actualCostUsd: 0.004, estimatedCloudCostUsd: 0.05, createdAt: NOW - 1000 },
      { workspace: 'b', tier: 'overflow', actualCostUsd: 0.004, estimatedCloudCostUsd: 0.05, createdAt: NOW - 2000 },
      { workspace: 'c', tier: 'overflow', actualCostUsd: 0.004, estimatedCloudCostUsd: 0.05, createdAt: NOW - 3000 },
    ],
    nowMs: NOW,
  });
  assert.equal(rep.totals.directSpendCents, 1);
  assert.equal(rep.costCenters.reduce((s, c) => s + c.directSpendCents, 0), 1);
  assert.equal(rep.reconciliation.ok, true);
});

test('v3.2.0 edge #2: 100% agency markup doubles billable total with exact penny reconciliation', () => {
  const rep = computeChargeback({
    rows: [
      { workspace: 'w1', tier: 'cloud', actualCostUsd: 3.33, estimatedCloudCostUsd: 3.33, createdAt: NOW - 1000 },
      { workspace: 'w2', tier: 'cloud', actualCostUsd: 3.33, estimatedCloudCostUsd: 3.33, createdAt: NOW - 2000 },
      { workspace: 'w3', tier: 'cloud', actualCostUsd: 3.34, estimatedCloudCostUsd: 3.34, createdAt: NOW - 3000 },
    ],
    overheadUsd: 10,
    markupPct: 100,
    nowMs: NOW,
  });
  assert.equal(rep.totals.directSpendCents, 1000);
  assert.equal(rep.totals.allocatedOverheadCents, 1000);
  assert.equal(rep.totals.marginCents, 2000);
  assert.equal(rep.totals.billableCents, 4000);
  assert.equal(rep.reconciliation.ok, true);
  assert.equal(rep.costCenters.reduce((s, c) => s + c.billableCents, 0), 4000);
});

test('v3.2.0 edge #3: negative net ROI % when overhead + markup exceeds cloud baseline (always finite)', () => {
  const rep = computeChargeback({
    rows: [
      { workspace: 'heavy-ovh', tier: 'cloud', actualCostUsd: 10, estimatedCloudCostUsd: 10, createdAt: NOW - 1000 },
    ],
    overheadUsd: 90,
    markupPct: 0,
    nowMs: NOW,
  });
  assert.equal(rep.totals.billableUsd, 100);
  assert.equal(rep.totals.netRoiPct, -90);
  assert.equal(rep.costCenters[0].netRoiPct, -90);
  assert.match(formatChargebackText(rep), /ROI -90\.0%/);
});

test('v3.2.0 edge #4: 0% billable (all local, $0 overhead) with positive avoided cloud spend gives finite +100.0% ROI', () => {
  const rep = computeChargeback({
    rows: [
      { workspace: 'local-only', tier: 'local', inputTokens: 10000, outputTokens: 2000, actualCostUsd: 0, estimatedCloudCostUsd: 2.5, createdAt: NOW - 1000 },
    ],
    overheadUsd: 0,
    markupPct: 0,
    nowMs: NOW,
  });
  assert.equal(rep.totals.billableCents, 0);
  assert.equal(rep.totals.avoidedCloudSpendUsd, 2.5);
  assert.equal(rep.totals.netRoiPct, 100);
});

test('v3.2.0 edge #5: dominantTier and dominantModel break ties deterministically', () => {
  const rep = computeChargeback({
    rows: [
      { workspace: 'tie', tier: 'local', model: 'z-model', createdAt: NOW - 1000 },
      { workspace: 'tie', tier: 'local', model: 'a-model', createdAt: NOW - 2000 },
    ],
    nowMs: NOW,
  });
  assert.equal(rep.costCenters[0].dominantTier, 'local');
  assert.equal(rep.costCenters[0].dominantModel, 'a-model');
});

test('v3.2.0 edge #6: derived cloud baseline kicks in when estimatedCloudCostUsd is omitted', () => {
  const rep = computeChargeback({
    rows: [
      { workspace: 'derived', tier: 'local', inputTokens: 100_000, outputTokens: 20_000, actualCostUsd: 0, createdAt: NOW - 1000 },
    ],
    nowMs: NOW,
  });
  assert.ok(rep.totals.cloudBaselineUsd > 0);
  assert.equal(rep.totals.avoidedCloudSpendUsd, rep.totals.cloudBaselineUsd);
});

test('v3.2.0 edge #7: REST GET /api/chargeback works without password when server has no password configured', async () => {
  await withServer({}, async (srv) => {
    const res = await fetch(`${srv.url}/api/chargeback?profile=solo-founder&overheadUsd=12.50&allocationBasis=requests`);
    assert.equal(res.status, 200);
    const body = await res.json();
    assert.equal(body.profile, 'solo-founder');
    assert.equal(body.totals.allocatedOverheadCents, 1250);
    assert.equal(body.reconciliation.ok, true);
  });
});

test('v3.2.0 edge #8: Markdown renderer escapes pipe/backtick/angle-bracket characters without breaking table columns', () => {
  const rep = computeChargeback({
    rows: [
      { workspace: 'ws|pipe`tick<tag>', tier: 'overflow', model: 'm|a*b_c', actualCostUsd: 1, estimatedCloudCostUsd: 2, createdAt: NOW - 1000 },
    ],
    nowMs: NOW,
  });
  const md = formatChargebackMarkdown(rep);
  assert.ok(md.includes('ws\\|pipe\\`tick\\<tag\\>'));
  assert.ok(md.includes('m\\|a\\*b\\_c'));
});

test('v3.2.0 edge #9: HTML statement renders empty-window fallback cleanly inside #chargebackStackChart', () => {
  const rep = computeChargeback({ rows: [], nowMs: NOW });
  const html = formatChargebackHtml(rep);
  assert.ok(html.includes('id="chargebackStackChart"'));
  assert.ok(html.includes('No billable cost-center chargeback in this window'));
  assert.ok(html.includes('No cost-center ledger activity in this window.'));
});

test('v3.2.0 edge #10: CLI --html combined with --json writes HTML file AND emits JSON on stdout', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v320-dual-'));
  try {
    const htmlPath = path.join(dir, 'dual.html');
    const r = runCli(
      ['chargeback', '--profile', 'solo-founder', '--overhead-usd', '15', '--html', htmlPath, '--json'],
      { AGENTRELAY_DB: path.join(dir, 'unused.db') }
    );
    assert.equal(r.status, 0, r.stderr);
    const parsed = JSON.parse(r.stdout);
    assert.equal(parsed.totals.allocatedOverheadCents, 1500);
    assert.ok(fs.existsSync(htmlPath));
    assert.ok(fs.readFileSync(htmlPath, 'utf8').includes('id="chargebackStackChart"'));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('v3.2.0 edge #11: tokens allocation basis falls back to equal split when all rows have 0 tokens', () => {
  const rep = computeChargeback({
    rows: [
      { workspace: 'z1', tier: 'local', inputTokens: 0, outputTokens: 0, actualCostUsd: 0, createdAt: NOW - 1000 },
      { workspace: 'z2', tier: 'local', inputTokens: 0, outputTokens: 0, actualCostUsd: 0, createdAt: NOW - 2000 },
    ],
    overheadUsd: 10,
    allocationBasis: 'tokens',
    nowMs: NOW,
  });
  assert.equal(rep.reconciliation.ok, true);
  assert.equal(rep.reconciliation.effectiveAllocationBasis, 'requests');
  assert.equal(rep.costCenters[0].allocatedOverheadCents, 500);
  assert.equal(rep.costCenters[1].allocatedOverheadCents, 500);
});

test('v3.2.0 edge #12: VM sandbox renders empty costCenters fallback row cleanly', async () => {
  const { document, byId } = createV320MockDom();
  vm.runInNewContext(panelScript.body, {
    document,
    fetch: async () => ({
      ok: true,
      status: 200,
      text: async () =>
        JSON.stringify({
          format: CHARGEBACK_FORMAT,
          profile: 'ledger',
          allocationBasis: 'spend',
          overheadUsd: 0,
          markupPct: 0,
          reconciliation: { ok: true, effectiveAllocationBasis: 'spend', overheadDeltaCents: 0, billableDeltaCents: 0 },
          totals: { directSpendUsd: 0, allocatedOverheadUsd: 0, marginUsd: 0, billableUsd: 0, avoidedCloudSpendUsd: 0, netRoiPct: 0, totalCostCenters: 0, requests: 0, offloadRatePct: 0 },
          costCenters: [],
        }),
    }),
    URLSearchParams,
    Object,
    Array,
    Number,
    String,
    Boolean,
    Math,
    Error,
  });
  await flush();
  assert.equal(byId.get('v320ChargebackRows').children.length, 1);
  assert.match(byId.get('v320ChargebackRows').children[0].children[0].textContent, /No cost-center ledger activity/);
});

test('v3.2.0 edge #13: case-insensitive workspace filter matches sanitized workspace names cleanly', () => {
  const rep = computeChargeback({
    profile: 'enterprise-depts',
    workspace: 'DEPT-SECURITY-SECOPS',
    overheadUsd: 19.99,
    nowMs: NOW,
  });
  assert.equal(rep.costCenters.length, 1);
  assert.equal(rep.costCenters[0].workspace, 'dept-security-secops');
  assert.equal(rep.costCenters[0].allocatedOverheadCents, 1999);
  assert.equal(rep.reconciliation.ok, true);
});

test('v3.2.0 edge #14: large multi-workspace fuzzing preserves exact penny reconciliation across 25 odd overhead/markup combos', () => {
  const overheads = [0, 0.01, 0.07, 1, 3.33, 10, 33.33, 99.99, 100, 1234.56];
  const markups = [0, 7.5, 13.33, 25, 33.33];
  const bases = ['spend', 'requests', 'tokens'];
  for (let i = 0; i < 25; i++) {
    const ov = overheads[i % overheads.length];
    const mk = markups[Math.floor(i / 5) % markups.length];
    const basis = bases[i % bases.length];
    const rep = computeChargeback({
      profile: 'enterprise-depts',
      overheadUsd: ov,
      markupPct: mk,
      allocationBasis: basis,
      nowMs: NOW,
    });
    assert.equal(rep.reconciliation.ok, true, `combo #${i} (ov=${ov}, mk=${mk}, basis=${basis}) must reconcile`);
    assert.equal(rep.reconciliation.overheadDeltaCents, 0);
    assert.equal(rep.reconciliation.billableDeltaCents, 0);
    assert.equal(
      rep.costCenters.reduce((s, c) => s + c.allocatedOverheadCents, 0),
      Math.round(ov * 100)
    );
    assert.equal(
      rep.costCenters.reduce((s, c) => s + c.billableCents, 0),
      rep.totals.billableCents
    );
  }
});

test('v3.2.0 edge #15: CSV output keeps finite negative net_roi_pct bare while quoting & neutralizing string triggers', () => {
  const rep = computeChargeback({
    rows: [
      { workspace: '-leading-dash', tier: 'cloud', actualCostUsd: 1, estimatedCloudCostUsd: 1, createdAt: NOW - 1000 },
    ],
    overheadUsd: 9,
    nowMs: NOW,
  });
  const csv = formatChargebackCsv(rep);
  const rowLine = csv.trim().split('\r\n')[1];
  assert.ok(rowLine.startsWith('"\'-leading-dash"'), 'leading-dash workspace string neutralized');
  assert.ok(rowLine.includes(',-90,'), 'computed numeric negative net_roi_pct stays numeric');
});

test('v3.2.0 edge #16: buildChargebackHtmlReport matches formatChargebackHtml(buildChargebackReport(...)) byte-for-byte', () => {
  const a = buildChargebackHtmlReport(
    null,
    { profile: 'solo-founder', overheadUsd: 42, markupPct: 5, appVersion: '3.2.0' },
    { now: () => NOW }
  );
  const b = formatChargebackHtml(
    buildChargebackReport(
      null,
      { profile: 'solo-founder', overheadUsd: 42, markupPct: 5, appVersion: '3.2.0' },
      { now: () => NOW }
    )
  );
  assert.equal(a.html, b);
});

/* ========================================================================= */
/* 12. Security-Auditor Hardening Regression Tests (All 6 Findings)          */
/* ========================================================================= */

test('v3.2.0 audit fix #1 (HIGH): scrubUrlCredentials strips underscore-prefixed URLs and malformed-port secret query params', () => {
  // Underscore-prefixed embedded URL (previously bypassed \b boundary)
  const underscored = 'ws_postgres://admin:DB_PASS_123@db.internal:5432/prod?api_key=TOK_456&env=prod';
  const c1 = { count: 0 };
  const cleaned1 = scrubUrlCredentials(underscored, c1);
  assert.ok(c1.count >= 2, 'should strip both userinfo and api_key');
  assert.ok(!cleaned1.includes('DB_PASS_123'), 'password stripped from ws_postgres://');
  assert.ok(!cleaned1.includes('TOK_456'), 'api_key stripped from ws_postgres://');
  assert.ok(cleaned1.startsWith('ws_postgres://db.internal:5432/prod'), `got ${cleaned1}`);
  assert.ok(cleaned1.includes('env=prod'), 'benign query param preserved');

  // Malformed port (:99999 fails new URL()) with userinfo + secret query params + benign param
  const malformed =
    'ws_postgres://admin:DB_PASS_123@db.internal:99999/prod?api_key=TOK_456&sig=SIG_789&private_key=PK_321&passwd=PW_111&credential=CR_222&env=prod#frag';
  const c2 = { count: 0 };
  const cleaned2 = scrubUrlCredentials(malformed, c2);
  assert.ok(c2.count >= 6, 'should strip userinfo + all 5 secret query params on malformed URL');
  for (const leaked of ['DB_PASS_123', 'TOK_456', 'SIG_789', 'PK_321', 'PW_111', 'CR_222']) {
    assert.ok(!cleaned2.includes(leaked), `malformed URL must not leak ${leaked}, got ${cleaned2}`);
  }
  assert.ok(cleaned2.includes('env=prod#frag'), `benign param + fragment preserved, got ${cleaned2}`);

  // Clean malformed URL without credentials stays byte-for-byte unchanged
  const cleanMalformed = 'https://host.internal:99999/path?env=prod';
  const c3 = { count: 0 };
  assert.equal(scrubUrlCredentials(cleanMalformed, c3), cleanMalformed);
  assert.equal(c3.count, 0);

  // End-to-end across all 5 chargeback renderers
  const rep = computeChargeback({
    rows: [
      {
        workspace: underscored,
        tier: 'cloud',
        model: 'https://user:MAL_PASS_999@api.internal:99999/v1?api_key=TOK_456&signature=SIG_888',
        actualCostUsd: 1.5,
        estimatedCloudCostUsd: 2.0,
        createdAt: NOW - 1000,
      },
    ],
    nowMs: NOW,
  });
  for (const out of [
    formatChargebackText(rep),
    formatChargebackJson(rep),
    formatChargebackCsv(rep),
    formatChargebackMarkdown(rep),
    formatChargebackHtml(rep),
  ]) {
    for (const secret of ['DB_PASS_123', 'TOK_456', 'MAL_PASS_999', 'SIG_888']) {
      assert.ok(!out.includes(secret), `renderer leaked ${secret}`);
    }
  }
});

test('v3.2.0 audit fix #2 (MEDIUM #1): extreme 1e9 x 12,000 rows BigInt reconciliation stays penny-exact & UI fmtUsd aligned', async () => {
  const rows = [];
  for (let i = 0; i < 12_000; i++) {
    rows.push({
      workspace: `mega-${i % 3}`,
      tier: 'cloud',
      model: 'claude-opus-4',
      inputTokens: 1e12,
      outputTokens: 1e12,
      actualCostUsd: 1e9,
      estimatedCloudCostUsd: 1e9,
      createdAt: NOW - (i + 1) * 1000,
    });
  }
  const rep = computeChargeback({
    rows,
    overheadUsd: 1_000_000,
    allocationBasis: 'tokens',
    markupPct: 15.25,
    nowMs: NOW,
  });

  // 12,000 * 1e9 USD = $1.2e13 = 1,200,000,000,000,000 cents (> old 1e15 clamp!)
  assert.equal(rep.totals.directSpendCents, 1_200_000_000_000_000);
  assert.equal(rep.totals.sharedOverheadCents, 100_000_000);
  assert.equal(rep.reconciliation.ok, true);
  assert.equal(rep.reconciliation.directDeltaCents, 0);
  assert.equal(rep.reconciliation.overheadDeltaCents, 0);
  assert.equal(rep.reconciliation.marginDeltaCents, 0);
  assert.equal(rep.reconciliation.billableDeltaCents, 0);

  const sumDirect = rep.costCenters.reduce((s, c) => s + c.directSpendCents, 0);
  const sumOverhead = rep.costCenters.reduce((s, c) => s + c.allocatedOverheadCents, 0);
  const sumMargin = rep.costCenters.reduce((s, c) => s + c.marginCents, 0);
  const sumBillable = rep.costCenters.reduce((s, c) => s + c.billableCents, 0);
  assert.equal(sumDirect, rep.totals.directSpendCents);
  assert.equal(sumOverhead, rep.totals.sharedOverheadCents);
  assert.equal(sumMargin, rep.totals.marginCents);
  assert.equal(sumBillable, rep.totals.billableCents);
  assert.equal(sumDirect + sumOverhead + sumMargin, sumBillable);

  // Direct allocator handles >1e15 cents cleanly
  const alloc = allocateCentsLargestRemainder(1_200_000_000_000_000, [
    { key: 'a', weight: 1n },
    { key: 'b', weight: 1n },
    { key: 'c', weight: 1n },
  ]);
  assert.equal(alloc.reduce((a, b) => a + b, 0), 1_200_000_000_000_000);

  // UI fmtUsd aligns with engine MAX_BILLABLE_COST_USD (does not prematurely clamp at 1e14)
  const { document, byId } = createV320MockDom();
  vm.runInNewContext(panelScript.body, {
    document,
    fetch: async () => ({
      ok: true,
      status: 200,
      text: async () =>
        JSON.stringify({
          format: CHARGEBACK_FORMAT,
          profile: 'ledger',
          allocationBasis: 'spend',
          overheadUsd: 0,
          markupPct: 0,
          reconciliation: { ok: true, effectiveAllocationBasis: 'spend', overheadDeltaCents: 0, billableDeltaCents: 0 },
          totals: {
            directSpendUsd: 2.5e14,
            allocatedOverheadUsd: 0,
            marginUsd: 0,
            billableUsd: 2.5e14,
            avoidedCloudSpendUsd: 0,
            netRoiPct: 0,
            totalCostCenters: 1,
            requests: 250000,
            offloadRatePct: 0,
          },
          costCenters: [],
        }),
    }),
    URLSearchParams,
    Object,
    Array,
    Number,
    String,
    Boolean,
    Math,
    Error,
  });
  await flush();
  assert.equal(byId.get('v320KpiBillableTotal').textContent, '$250000000000000.00');
});

test('v3.2.0 audit fix #3 (MEDIUM #2): >50 cost-center truncation reconciles CSV penny sums via rollup row + Markdown/HTML/UI notices', async () => {
  const rows = Array.from({ length: 65 }, (_, i) => ({
    workspace: `ws-${String(i + 1).padStart(3, '0')}`,
    tier: i % 3 === 0 ? 'local' : i % 3 === 1 ? 'overflow' : 'cloud',
    model: i % 3 === 0 ? 'qwen3.5-9b' : i % 3 === 1 ? 'qwen/qwen4-35b-a3b' : 'claude-sonnet-4',
    inputTokens: 1000 + i * 137,
    outputTokens: 200 + i * 19,
    actualCostUsd: i % 3 === 0 ? 0 : Number((0.11 + i * 0.037).toFixed(6)),
    estimatedCloudCostUsd: Number((0.55 + i * 0.09).toFixed(6)),
    createdAt: NOW - (i + 1) * 1000,
  }));
  const rep = computeChargeback({ rows, overheadUsd: 100.01, markupPct: 12.5, nowMs: NOW });

  assert.equal(rep.costCentersTruncated, true);
  assert.equal(rep.costCenters.length, 50);
  assert.ok(rep.omittedRollup, 'omittedRollup must be populated when truncated');
  assert.equal(rep.omittedRollup.count, 15);

  // CSV has 1 header + 50 top rows + 1 "(other 15 cost centers)" rollup row = 52 lines
  const csv = formatChargebackCsv(rep);
  const csvLines = csv.trim().split('\r\n');
  assert.equal(csvLines.length, 52);
  assert.ok(csvLines[51].startsWith('"(other 15 cost centers)",'));

  // Summing EVERY numeric CSV column across all 51 data rows matches totals to the exact penny/unit!
  const parseCsvRow = (line) => {
    const out = [];
    let cur = '';
    let inQ = false;
    for (let i = 0; i < line.length; i++) {
      const ch = line[i];
      if (inQ) {
        if (ch === '"' && line[i + 1] === '"') {
          cur += '"';
          i++;
        } else if (ch === '"') {
          inQ = false;
        } else {
          cur += ch;
        }
      } else if (ch === '"') {
        inQ = true;
      } else if (ch === ',') {
        out.push(cur);
        cur = '';
      } else {
        cur += ch;
      }
    }
    out.push(cur);
    return out;
  };

  let csvReqs = 0;
  let csvInTok = 0;
  let csvOutTok = 0;
  let csvTotTok = 0;
  let csvLocalMicro = 0;
  let csvOverflowMicro = 0;
  let csvCloudMicro = 0;
  let csvDirectCents = 0;
  let csvOverheadCents = 0;
  let csvMarginCents = 0;
  let csvBillableCents = 0;
  let csvAvoidedMicro = 0;

  for (const line of csvLines.slice(1)) {
    const cols = parseCsvRow(line);
    csvReqs += Number(cols[1]);
    csvInTok += Number(cols[2]);
    csvOutTok += Number(cols[3]);
    csvTotTok += Number(cols[4]);
    csvLocalMicro += Math.round(Number(cols[5]) * 1e6);
    csvOverflowMicro += Math.round(Number(cols[6]) * 1e6);
    csvCloudMicro += Math.round(Number(cols[7]) * 1e6);
    csvDirectCents += Math.round(Number(cols[8]) * 100);
    csvOverheadCents += Math.round(Number(cols[9]) * 100);
    csvMarginCents += Math.round(Number(cols[10]) * 100);
    csvBillableCents += Math.round(Number(cols[11]) * 100);
    csvAvoidedMicro += Math.round(Number(cols[12]) * 1e6);
  }

  assert.equal(csvReqs, rep.totals.requests);
  assert.equal(csvInTok, rep.totals.inputTokens);
  assert.equal(csvOutTok, rep.totals.outputTokens);
  assert.equal(csvTotTok, rep.totals.totalTokens);
  assert.equal(csvLocalMicro, Math.round(rep.totals.tierSpend.localUsd * 1e6));
  assert.equal(csvOverflowMicro, Math.round(rep.totals.tierSpend.overflowUsd * 1e6));
  assert.equal(csvCloudMicro, Math.round(rep.totals.tierSpend.cloudUsd * 1e6));
  assert.equal(csvDirectCents, rep.totals.directSpendCents);
  assert.equal(csvOverheadCents, rep.totals.allocatedOverheadCents);
  assert.equal(csvMarginCents, rep.totals.marginCents);
  assert.equal(csvBillableCents, rep.totals.billableCents);
  assert.equal(csvAvoidedMicro, Math.round(rep.totals.avoidedCloudSpendUsd * 1e6));

  // Markdown includes explicit truncation note + rollup row
  const md = formatChargebackMarkdown(rep);
  assert.match(md, /15 other cost centers/);
  assert.match(md, /Truncated to top 50 cost centers/i);
  assert.match(md, /totals reflect all 65 cost centers/i);

  // HTML includes rollup row
  const html = formatChargebackHtml(rep);
  assert.ok(html.includes('(other 15 cost centers)'));

  // VM sandbox UI displays truncation indicator in #v320ChargebackMeta AND rollup footer row
  const { document, byId } = createV320MockDom();
  vm.runInNewContext(panelScript.body, {
    document,
    fetch: async () => ({
      ok: true,
      status: 200,
      text: async () => JSON.stringify(rep),
    }),
    URLSearchParams,
    Object,
    Array,
    Number,
    String,
    Boolean,
    Math,
    Error,
  });
  await flush();
  const renderedRows = byId.get('v320ChargebackRows').children;
  assert.equal(renderedRows.length, 51, '50 cost-center rows + 1 truncated rollup footer row');
  assert.equal(renderedRows[50].getAttribute('data-chargeback-truncated'), 'true');
  assert.match(byId.get('v320ChargebackMeta').textContent, /Showing top 50 of 65 cost centers \(truncated/i);
});

test('v3.2.0 audit fix #4 (LOW #1): SVG stacked bar heights stay strictly clamped inside viewBox even on malformed direct+overhead+margin > billable', () => {
  const malformedReport = {
    days: 30,
    profile: 'ledger',
    workspace: 'all',
    overheadUsd: 50,
    allocationBasis: 'spend',
    markupPct: 50,
    reconciliation: { ok: false, effectiveAllocationBasis: 'spend', overheadDeltaCents: 0, billableDeltaCents: 0 },
    totals: { totalCostCenters: 2, requests: 2, billableUsd: 10 },
    costCenters: [
      {
        workspace: 'malformed-huge',
        requests: 1,
        totalTokens: 1000,
        directSpendUsd: 50,
        allocatedOverheadUsd: 50,
        marginUsd: 50,
        billableUsd: 10, // intentionally < direct + overhead + margin
        avoidedCloudSpendUsd: 0,
        netRoiPct: 0,
        dominantTier: 'cloud',
        dominantModel: 'claude-sonnet-4',
      },
      {
        workspace: 'tiny-segs',
        requests: 1,
        totalTokens: 1000,
        directSpendUsd: 149.98,
        allocatedOverheadUsd: 0.01,
        marginUsd: 0.01,
        billableUsd: 150,
        avoidedCloudSpendUsd: 0,
        netRoiPct: 0,
        dominantTier: 'cloud',
        dominantModel: 'claude-sonnet-4',
      },
    ],
  };

  const html = formatChargebackHtml(malformedReport);
  const svgMatch = html.match(/<svg[^>]*id="chargebackStackChart"[\s\S]*?<\/svg>/);
  assert.ok(svgMatch, 'SVG chart present');
  const svg = svgMatch[0];
  const rectRe = /<rect\s+class="(bar-(?:direct|overhead|margin))"\s+x="([^"]+)"\s+y="([^"]+)"\s+width="([^"]+)"\s+height="([^"]+)"\/>/g;
  const rects = [...svg.matchAll(rectRe)];
  assert.ok(rects.length >= 4, 'bar segments rendered');
  for (const [, cls, xStr, yStr, wStr, hStr] of rects) {
    const x = Number(xStr);
    const y = Number(yStr);
    const w = Number(wStr);
    const h = Number(hStr);
    assert.ok(Number.isFinite(x) && Number.isFinite(y) && Number.isFinite(w) && Number.isFinite(h));
    assert.ok(y >= 26, `${cls} y=${y} must not overshoot padT=26`);
    assert.ok(h >= 0, `${cls} height=${h} must be non-negative`);
    assert.ok(y + h <= 216.1, `${cls} bottom=${y + h} must stay inside plot baseY=216`);
  }
  const valRe = /<text\s+class="svg-val"\s+x="([^"]+)"\s+y="([^"]+)"/g;
  for (const [, , yStr] of svg.matchAll(valRe)) {
    const y = Number(yStr);
    assert.ok(y >= 14 && y <= 216, `value label y=${y} must stay inside SVG viewBox`);
  }
});

test('v3.2.0 audit fix #5 (LOW #2): writeFileSecureNoFollow tightens pre-existing 0o644 file to 0o600 BEFORE writeSync', () => {
  // Static check: fchmodSync appears before writeSync inside writeFileSecureNoFollow
  const cliSrc = fs.readFileSync(CLI, 'utf8');
  const fnStart = cliSrc.indexOf('function writeFileSecureNoFollow(');
  assert.ok(fnStart !== -1);
  const fnEnd = cliSrc.indexOf('\nfunction ', fnStart + 1);
  const fnBody = cliSrc.slice(fnStart, fnEnd);
  const fstatIdx = fnBody.indexOf('fstatSync(fd).isFile()');
  const fchmodIdx = fnBody.indexOf('fchmodSync(fd, 0o600)');
  const writeIdx = fnBody.indexOf('writeSync(fd,');
  assert.ok(fstatIdx !== -1 && fchmodIdx !== -1 && writeIdx !== -1);
  assert.ok(fstatIdx < fchmodIdx && fchmodIdx < writeIdx, 'fchmodSync(fd, 0o600) must run after fstatSync and before writeSync');

  // Functional check: pre-existing 0o644 file is tightened to 0o600 on both --out and --html
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v320-chmod-'));
  try {
    const env = { AGENTRELAY_DB: path.join(dir, 'unused.db') };
    const preOut = path.join(dir, 'pre-existing.csv');
    const preHtml = path.join(dir, 'pre-existing.html');
    fs.writeFileSync(preOut, 'old', 'utf8');
    fs.writeFileSync(preHtml, 'old', 'utf8');
    fs.chmodSync(preOut, 0o644);
    fs.chmodSync(preHtml, 0o644);
    if (process.platform !== 'win32') assert.equal(fs.statSync(preOut).mode & 0o777, 0o644);
    if (process.platform !== 'win32') assert.equal(fs.statSync(preHtml).mode & 0o777, 0o644);

    const r1 = runCli(['chargeback', '--profile', 'solo-founder', '--csv', '--out', preOut], env);
    assert.equal(r1.status, 0, r1.stderr);
    if (process.platform !== 'win32') assert.equal(fs.statSync(preOut).mode & 0o777, 0o600, 'pre-existing 0o644 --out tightened to 0o600');

    const r2 = runCli(['chargeback', '--profile', 'solo-founder', '--html', preHtml], env);
    assert.equal(r2.status, 0, r2.stderr);
    if (process.platform !== 'win32') assert.equal(fs.statSync(preHtml).mode & 0o777, 0o600, 'pre-existing 0o644 --html tightened to 0o600');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('v3.2.0 audit fix #6 (INFO): underscore-prefixed AKIA/Bearer & multiline whitespace boundaries redacted across all layers', () => {
  const awsToken = 'aws_AKIA' + 'IOSFODNN7EXAMPLE';
  assert.equal(detectSecretKind(awsToken), 'aws-access-key');
  assert.equal(scrubSecrets(awsToken), 'aws_[REDACTED]');
  assert.equal(cleanSecretSafe(awsToken), 'aws_[REDACTED]');
  assert.equal(sanitizeChargebackLabel(awsToken), 'aws_[REDACTED]');

  const bearerToken = 'auth_Bearer SECRET_TOKEN_998877';
  assert.equal(detectSecretKind(bearerToken), 'bearer-token');
  assert.ok(!redactSecretValues(bearerToken).includes('SECRET_TOKEN_998877'));
  assert.ok(!cleanSecretSafe(bearerToken).includes('SECRET_TOKEN_998877'));

  // Multiline whitespace normalized to spaces BEFORE cleanSecretSafe preserves word boundaries
  const multiBearer = 'line1\nBearer MULTILINE_SECRET_776655';
  const multiUrl = 'line1\npostgres://u:LINE_PASS_4433@db.internal/app';
  const cleanLabel1 = sanitizeChargebackLabel(multiBearer);
  const cleanLabel2 = sanitizeChargebackLabel(multiUrl);
  assert.ok(!cleanLabel1.includes('MULTILINE_SECRET_776655'), `got ${cleanLabel1}`);
  assert.equal(cleanLabel1, 'line1 [REDACTED]');
  assert.ok(!cleanLabel2.includes('LINE_PASS_4433'), `got ${cleanLabel2}`);
  assert.equal(cleanLabel2, 'line1 postgres://db.internal/app');

  const csvCell = sanitizeChargebackCsvCell(multiBearer);
  assert.ok(!csvCell.includes('MULTILINE_SECRET_776655'), `CSV leaked multiline bearer: ${csvCell}`);
  assert.equal(csvCell, '"line1 [REDACTED]"');
});

test('v3.2.0 audit fix #1b (HIGH): malformed URL fallback handles trailing punctuation & percent-encoded secret param names', () => {
  const wrapped = '(postgres://u:PASS_77@db.internal:99999/prod?token=TOK_88&api%5Fkey=ENC_SECRET_999&safe=1),';
  const c = { count: 0 };
  const cleaned = scrubUrlCredentials(wrapped, c);
  assert.ok(c.count >= 3, 'userinfo + token + percent-encoded api_key stripped');
  assert.ok(!cleaned.includes('PASS_77'));
  assert.ok(!cleaned.includes('TOK_88'));
  assert.ok(!cleaned.includes('ENC_SECRET_999'));
  assert.equal(cleaned, '(postgres://db.internal:99999/prod?safe=1),');
});

test('v3.2.0 audit fix #2b (MEDIUM #1/#2): omittedRollup is null when <=50 cost centers and exact BigInt reconciled when >50', () => {
  const small = computeChargeback({ profile: 'solo-founder', overheadUsd: 10, markupPct: 10, nowMs: NOW });
  assert.equal(small.costCentersTruncated, false);
  assert.equal(small.omittedRollup, null);

  // 55 workspaces with extreme 1e9 per-row spend & 50% markup -> exact penny reconciliation across displayed + omittedRollup
  const rows = [];
  for (let i = 0; i < 55; i++) {
    rows.push({
      workspace: `ext-${String(i).padStart(2, '0')}`,
      tier: 'cloud',
      model: 'claude-opus-4',
      inputTokens: 1e12,
      outputTokens: 5e11,
      actualCostUsd: 1e9,
      estimatedCloudCostUsd: 1e9,
      createdAt: NOW - (i + 1) * 1000,
    });
  }
  const bigRep = computeChargeback({ rows, overheadUsd: 1234.56, markupPct: 50, allocationBasis: 'spend', nowMs: NOW });
  assert.equal(bigRep.costCentersTruncated, true);
  assert.equal(bigRep.reconciliation.ok, true);
  assert.ok(bigRep.omittedRollup && bigRep.omittedRollup.count === 5);

  const dispDirect = bigRep.costCenters.reduce((s, c) => s + c.directSpendCents, 0);
  const dispOv = bigRep.costCenters.reduce((s, c) => s + c.allocatedOverheadCents, 0);
  const dispMg = bigRep.costCenters.reduce((s, c) => s + c.marginCents, 0);
  const dispBill = bigRep.costCenters.reduce((s, c) => s + c.billableCents, 0);
  assert.equal(dispDirect + bigRep.omittedRollup.directSpendCents, bigRep.totals.directSpendCents);
  assert.equal(dispOv + bigRep.omittedRollup.allocatedOverheadCents, bigRep.totals.allocatedOverheadCents);
  assert.equal(dispMg + bigRep.omittedRollup.marginCents, bigRep.totals.marginCents);
  assert.equal(dispBill + bigRep.omittedRollup.billableCents, bigRep.totals.billableCents);
});
