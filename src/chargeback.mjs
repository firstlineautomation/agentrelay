/**
 * v3.2.0 — Multi-Workspace / Department AI Cost Attribution & FinOps Chargeback Engine
 * (zero external dependencies, zero network calls, 100% read-only).
 *
 * Allocates real SQLite ledger spend (opened with `{ readOnly: true }` + `PRAGMA query_only = ON`,
 * bounded <= 250,000 rows, lookback 1..90 days) OR deterministic synthetic profiles
 * (`agency-multi-client`, `enterprise-depts`, `solo-founder`) across cost centers / workspaces:
 *
 *   1. Exact Integer-Cent / Largest-Remainder (Hamilton Method) Penny-Reconciled Allocation:
 *      - Uses exact BigInt quotient/remainder math so `sum(allocatedOverheadCents) === sharedOverheadCents`
 *        and `sum(billableCents) === totals.billableCents` hold to the exact penny (zero drift).
 *      - Configurable `--overhead-usd` (`0..1_000_000` USD) allocated proportionally by
 *        `--allocation-basis spend|requests|tokens` (with deterministic fallback when spend is $0).
 *      - Optional `--markup-pct` (`0..100`%) agency / managed-service pass-through margin.
 *   2. Per-Workspace Chargeback Line Items (capped at top 50 with `costCentersTruncated: boolean`
 *      while preserving exact `totals` across all cost centers):
 *      - Direct Tier 1/2/3 spend, allocated shared overhead, optional agency margin,
 *        Total Billable Chargeback (USD & cents), avoided cloud spend (savings), net ROI %,
 *        and dominant model & tier.
 *   3. Renderers:
 *      - `formatChargebackText()`, `formatChargebackJson()`,
 *      - `formatChargebackCsv()` (formula-injection safe: prefixes any cell starting with
 *        `=`, `+`, `-`, `@`, `\t`, `\r` after `cleanSecretSafe()`),
 *      - `formatChargebackMarkdown()`,
 *      - `formatChargebackHtml()` — Standalone 100% airgapped dark-mode executive SVG HTML statement
 *        with exact SHA-256 `<meta>` CSP, inline SVG Cost-Center Chargeback Stacked Bar Chart
 *        (`#chargebackStackChart`: Direct Spend vs Allocated Overhead vs Agency Margin),
 *        zero external URLs, and `escChargebackHtml()`.
 */
import crypto from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { cleanSecretSafe } from './anomalies.mjs';
import { isFormulaLike } from './csv.mjs';
import { defangUrls, escHtml } from './report-html.mjs';
import { DEFAULT_BUDGET } from './router.mjs';

export const CHARGEBACK_FORMAT = 'agentrelay-chargeback';
export const CHARGEBACK_SCHEMA_VERSION = 1;
export const CHARGEBACK_MIN_DAYS = 1;
export const CHARGEBACK_MAX_DAYS = 90;
export const CHARGEBACK_DEFAULT_DAYS = 30;
export const CHARGEBACK_MAX_ROWS = 250_000;
export const CHARGEBACK_MAX_COST_CENTERS = 50;
export const CHARGEBACK_MAX_WORKSPACE_LENGTH = 128;

export const CHARGEBACK_MIN_OVERHEAD_USD = 0;
export const CHARGEBACK_MAX_OVERHEAD_USD = 1_000_000;
export const CHARGEBACK_DEFAULT_OVERHEAD_USD = 0;

export const CHARGEBACK_MIN_MARKUP_PCT = 0;
export const CHARGEBACK_MAX_MARKUP_PCT = 100;
export const CHARGEBACK_DEFAULT_MARKUP_PCT = 0;

export const CHARGEBACK_PROFILES = Object.freeze([
  'ledger',
  'agency-multi-client',
  'enterprise-depts',
  'solo-founder',
]);
export const CHARGEBACK_DEFAULT_PROFILE = 'ledger';

export const CHARGEBACK_ALLOCATION_BASES = Object.freeze(['spend', 'requests', 'tokens']);
export const CHARGEBACK_DEFAULT_ALLOCATION_BASIS = 'spend';

export const CHARGEBACK_TIERS = Object.freeze(['local', 'overflow', 'cloud']);

export const CHARGEBACK_QUERY_PARAMS = Object.freeze([
  'days',
  'profile',
  'workspace',
  'overheadUsd',
  'allocationBasis',
  'markupPct',
]);

const DAY_MS = 86_400_000;
const MINUTE_MS = 60_000;
const MAX_ENTRY_COST_USD = 1e9;
const MAX_TOTAL_COST_USD = MAX_ENTRY_COST_USD * CHARGEBACK_MAX_ROWS;
const MAX_BILLABLE_COST_USD = (MAX_TOTAL_COST_USD + CHARGEBACK_MAX_OVERHEAD_USD) * 2;
const MAX_TOTAL_CENTS_BIG = BigInt(Math.round(MAX_BILLABLE_COST_USD * 100));
const MAX_ENTRY_TOKENS = 1e12;
const MAX_SAFE_DATE_MS = 8.64e15;
const MAX_MODEL_LEN = 128;
const MAX_ROI_PCT = 9999.99;
const MIN_ROI_PCT = -100;

// eslint-disable-next-line no-control-regex
const CHARGEBACK_CONTROL_CHARS_RE = /[\u0000-\u001f\u007f-\u009f\u2028\u2029]/;
const STRICT_DEC_RE = /^\s*\d+(?:\.\d+)?\s*$/;
const STRICT_INT_RE = /^\s*-?\d+\s*$/;

const CHARGEBACK_TIER_ALIASES = Object.assign(Object.create(null), {
  local: 'local',
  tier1: 'local',
  t1: 'local',
  overflow: 'overflow',
  tier2: 'overflow',
  t2: 'overflow',
  cloud: 'cloud',
  primary: 'cloud',
  tier3: 'cloud',
  t3: 'cloud',
});

const DEFAULT_MODEL_BY_TIER = Object.assign(Object.create(null), {
  local: 'qwen3.5-9b',
  overflow: 'qwen/qwen4-35b-a3b',
  cloud: 'primary-cloud',
});

const badRequest = (message) => Object.assign(new Error(message), { statusCode: 400 });
const isChargebackBlank = (v) => v === undefined || v === null || v === '';
const cmpStr = (a, b) => (a < b ? -1 : a > b ? 1 : 0);

const cbFiniteNum = (n) => {
  const v = Number(n);
  return Number.isFinite(v) ? v : 0;
};

const cbSafeNonNeg = (v, max = Infinity) => {
  const n = Number(v);
  if (!Number.isFinite(n) || n <= 0) return 0;
  return Number.isFinite(max) ? Math.min(n, max) : n;
};

const cbRound6 = (n) => {
  const v = cbFiniteNum(n);
  const scaled = v * 1e6;
  return Number.isFinite(scaled) ? Math.round(scaled) / 1e6 : 0;
};

const cbRound2 = (n) => {
  const v = cbFiniteNum(n);
  const scaled = v * 100;
  return Number.isFinite(scaled) ? Math.round(scaled) / 100 : 0;
};

const cbPct = (part, whole) =>
  Number.isFinite(part) && Number.isFinite(whole) && whole > 0 ? cbRound2((part / whole) * 100) : 0;

const centsToUsd = (cents) => {
  const c = Math.round(cbFiniteNum(cents));
  return cbRound2(c / 100);
};

const centsBigToUsd = (centsBig) => Number(centsBig) / 100;
const microBigToUsd = (microBig) => Number(microBig) / 1e6;

function resolveSafeNowMs(rawNow, days) {
  if (rawNow === null || rawNow === undefined || rawNow === '' || typeof rawNow === 'boolean') {
    return Date.now();
  }
  const n = Number(rawNow);
  const minNow = -MAX_SAFE_DATE_MS + days * DAY_MS;
  return Number.isFinite(n) && n >= minNow && n <= MAX_SAFE_DATE_MS ? n : Date.now();
}

/**
 * Normalize whitespace delimiters -> strip ANSI/C1-CSI/control & scrub secrets/URL credentials BEFORE truncation.
 */
export function sanitizeChargebackLabel(value, maxLen = CHARGEBACK_MAX_WORKSPACE_LENGTH, fallback = 'default') {
  const cleaned = cleanSecretSafe(String(value ?? '').replace(/[\r\n\t]+/g, ' ').trim())
    .slice(0, maxLen)
    .trim();
  return cleaned || fallback;
}

/* ------------------------------------------------------------------------- */
/* Option Validation & Strict 6-Param Query Allowlist                        */
/* ------------------------------------------------------------------------- */

function parseChargebackDays(val) {
  if (isChargebackBlank(val)) return CHARGEBACK_DEFAULT_DAYS;
  if (typeof val === 'boolean') {
    throw badRequest(`days must be a whole number between ${CHARGEBACK_MIN_DAYS} and ${CHARGEBACK_MAX_DAYS}`);
  }
  const n =
    typeof val === 'number'
      ? val
      : typeof val === 'string' && STRICT_INT_RE.test(val)
        ? Number(val)
        : NaN;
  if (!Number.isInteger(n) || n < CHARGEBACK_MIN_DAYS || n > CHARGEBACK_MAX_DAYS) {
    throw badRequest(`days must be a whole number between ${CHARGEBACK_MIN_DAYS} and ${CHARGEBACK_MAX_DAYS}`);
  }
  return n;
}

function parseChargebackProfile(val) {
  if (isChargebackBlank(val)) return CHARGEBACK_DEFAULT_PROFILE;
  if (typeof val !== 'string') {
    throw badRequest(`profile must be one of: ${CHARGEBACK_PROFILES.join(', ')}`);
  }
  const norm = val.trim().toLowerCase();
  if (!CHARGEBACK_PROFILES.includes(norm)) {
    throw badRequest(`profile must be one of: ${CHARGEBACK_PROFILES.join(', ')}`);
  }
  return norm;
}

function parseChargebackWorkspace(val) {
  if (isChargebackBlank(val)) return null;
  if (typeof val !== 'string') throw badRequest('workspace must be a string');
  if (val.length > CHARGEBACK_MAX_WORKSPACE_LENGTH) {
    throw badRequest(`workspace must be ${CHARGEBACK_MAX_WORKSPACE_LENGTH} characters or fewer`);
  }
  if (CHARGEBACK_CONTROL_CHARS_RE.test(val)) {
    throw badRequest('workspace must contain printable characters only');
  }
  const trimmed = val.trim();
  if (!trimmed || trimmed.toLowerCase() === 'all') return null;
  return trimmed;
}

function parseChargebackOverheadUsd(val) {
  if (isChargebackBlank(val)) return CHARGEBACK_DEFAULT_OVERHEAD_USD;
  if (typeof val === 'boolean') {
    throw badRequest(
      `overheadUsd must be a number between ${CHARGEBACK_MIN_OVERHEAD_USD} and ${CHARGEBACK_MAX_OVERHEAD_USD}`
    );
  }
  const n =
    typeof val === 'number'
      ? val
      : typeof val === 'string' && STRICT_DEC_RE.test(val)
        ? Number(val)
        : NaN;
  if (!Number.isFinite(n) || n < CHARGEBACK_MIN_OVERHEAD_USD || n > CHARGEBACK_MAX_OVERHEAD_USD) {
    throw badRequest(
      `overheadUsd must be a number between ${CHARGEBACK_MIN_OVERHEAD_USD} and ${CHARGEBACK_MAX_OVERHEAD_USD}`
    );
  }
  return cbRound2(n);
}

function parseChargebackAllocationBasis(val) {
  if (isChargebackBlank(val)) return CHARGEBACK_DEFAULT_ALLOCATION_BASIS;
  if (typeof val !== 'string') {
    throw badRequest(`allocationBasis must be one of: ${CHARGEBACK_ALLOCATION_BASES.join(', ')}`);
  }
  const norm = val.trim().toLowerCase();
  if (!CHARGEBACK_ALLOCATION_BASES.includes(norm)) {
    throw badRequest(`allocationBasis must be one of: ${CHARGEBACK_ALLOCATION_BASES.join(', ')}`);
  }
  return norm;
}

function parseChargebackMarkupPct(val) {
  if (isChargebackBlank(val)) return CHARGEBACK_DEFAULT_MARKUP_PCT;
  if (typeof val === 'boolean') {
    throw badRequest(
      `markupPct must be a number between ${CHARGEBACK_MIN_MARKUP_PCT} and ${CHARGEBACK_MAX_MARKUP_PCT}`
    );
  }
  const n =
    typeof val === 'number'
      ? val
      : typeof val === 'string' && STRICT_DEC_RE.test(val)
        ? Number(val)
        : NaN;
  if (!Number.isFinite(n) || n < CHARGEBACK_MIN_MARKUP_PCT || n > CHARGEBACK_MAX_MARKUP_PCT) {
    throw badRequest(
      `markupPct must be a number between ${CHARGEBACK_MIN_MARKUP_PCT} and ${CHARGEBACK_MAX_MARKUP_PCT}`
    );
  }
  return cbRound2(n);
}

/**
 * Validate & normalize v3.2.0 chargeback options.
 * Throws Error with `statusCode: 400` on invalid input (never reflects untrusted input).
 */
export function normalizeChargebackOptions({
  days,
  profile,
  workspace,
  overheadUsd,
  allocationBasis,
  markupPct,
} = {}) {
  return {
    days: parseChargebackDays(days),
    profile: parseChargebackProfile(profile),
    workspace: parseChargebackWorkspace(workspace),
    overheadUsd: parseChargebackOverheadUsd(overheadUsd),
    allocationBasis: parseChargebackAllocationBasis(allocationBasis),
    markupPct: parseChargebackMarkupPct(markupPct),
  };
}

/**
 * Strict 6-param query allowlist for GET /api/chargeback:
 * `days`, `profile`, `workspace`, `overheadUsd`, `allocationBasis`, `markupPct`.
 * Rejects unknown, duplicate, prototype, blank (non-workspace), and out-of-bounds params with 400.
 */
export function parseChargebackQuery(searchParams) {
  const raw = Object.create(null);
  for (const name of new Set(searchParams.keys())) {
    if (!CHARGEBACK_QUERY_PARAMS.includes(name)) {
      throw badRequest(`unknown query parameter (allowed: ${CHARGEBACK_QUERY_PARAMS.join(', ')})`);
    }
    if (searchParams.getAll(name).length > 1) {
      throw badRequest(`${name} may only be given once`);
    }
    const val = searchParams.get(name);
    if (name !== 'workspace' && (val === null || !String(val).trim())) {
      throw badRequest(`${name} must not be blank`);
    }
    raw[name] = val;
  }
  return normalizeChargebackOptions(raw);
}

/* ------------------------------------------------------------------------- */
/* Exact Integer-Cent / Largest-Remainder (Hamilton Method) Allocator        */
/* ------------------------------------------------------------------------- */

function allocateCentsLargestRemainderBigInt(totalCentsBig, items = []) {
  const n = Array.isArray(items) ? items.length : 0;
  if (n === 0) return [];
  const T = typeof totalCentsBig === 'bigint' && totalCentsBig > 0n ? totalCentsBig : 0n;
  if (T === 0n) return new Array(n).fill(0n);

  const weights = items.map((item) => {
    const raw = item && typeof item === 'object' ? item.weight : 0;
    if (typeof raw === 'bigint') return raw > 0n ? raw : 0n;
    const num = Number(raw);
    if (!Number.isFinite(num) || num <= 0) return 0n;
    const rounded = Math.round(num);
    return Number.isFinite(rounded) && rounded > 0 ? BigInt(rounded) : 0n;
  });

  let sumW = 0n;
  for (const w of weights) sumW += w;
  if (sumW <= 0n) return new Array(n).fill(0n);

  const floors = new Array(n);
  const remainders = new Array(n);
  let floorSum = 0n;

  for (let i = 0; i < n; i++) {
    const prod = T * weights[i];
    const q = prod / sumW;
    const r = prod % sumW;
    floors[i] = q;
    remainders[i] = r;
    floorSum += q;
  }

  let leftover = Number(T - floorSum);
  if (leftover > 0) {
    const order = Array.from({ length: n }, (_, i) => i);
    order.sort((a, b) => {
      if (remainders[b] !== remainders[a]) return remainders[b] > remainders[a] ? 1 : -1;
      if (weights[b] !== weights[a]) return weights[b] > weights[a] ? 1 : -1;
      const ka = String(items[a] && items[a].key !== undefined ? items[a].key : a);
      const kb = String(items[b] && items[b].key !== undefined ? items[b].key : b);
      return cmpStr(ka, kb);
    });
    for (let j = 0; j < leftover && j < order.length; j++) {
      floors[order[j]] += 1n;
    }
  }

  return floors;
}

/**
 * Exact penny-reconciled Largest-Remainder (Hamilton Method) allocator using BigInt arithmetic.
 *
 * Given an integer `totalCents >= 0` (Number or BigInt) and an array of `{ key, weight }` items
 * (non-negative finite integer or BigInt weights), returns an array of non-negative integers `allocated[i]`
 * such that:
 *   - `sum(allocated) === totalCents` whenever `items.length > 0` and `sum(weights) > 0`
 *   - Deterministic tie-breaking: largest remainder DESC, largest weight DESC, lexicographical key ASC.
 */
export function allocateCentsLargestRemainder(totalCents, items = []) {
  const n = Array.isArray(items) ? items.length : 0;
  if (n === 0) return [];
  let totalBig = 0n;
  if (typeof totalCents === 'bigint') {
    if (totalCents <= 0n) return new Array(n).fill(0);
    totalBig = totalCents > MAX_TOTAL_CENTS_BIG ? MAX_TOTAL_CENTS_BIG : totalCents;
  } else {
    const rawTotal = Number(totalCents);
    if (!Number.isFinite(rawTotal) || rawTotal <= 0) return new Array(n).fill(0);
    const capped = Math.min(Number(MAX_TOTAL_CENTS_BIG), Math.round(rawTotal));
    if (!Number.isFinite(capped) || capped <= 0) return new Array(n).fill(0);
    totalBig = BigInt(capped);
  }
  return allocateCentsLargestRemainderBigInt(totalBig, items).map((v) => Number(v));
}

/* ------------------------------------------------------------------------- */
/* Deterministic Synthetic FinOps Chargeback Profiles                        */
/* ------------------------------------------------------------------------- */

/**
 * Generate deterministic synthetic ledger rows across `days` for
 * `agency-multi-client`, `enterprise-depts`, or `solo-founder`.
 */
export function generateSyntheticChargebackRows(
  profile,
  { days = CHARGEBACK_DEFAULT_DAYS, nowMs = Date.now() } = {}
) {
  const spanDays = Math.max(
    CHARGEBACK_MIN_DAYS,
    Math.min(CHARGEBACK_MAX_DAYS, Math.round(cbFiniteNum(days) || CHARGEBACK_DEFAULT_DAYS))
  );
  const safeNow = resolveSafeNowMs(nowMs, spanDays);

  if (
    profile !== 'agency-multi-client' &&
    profile !== 'enterprise-depts' &&
    profile !== 'solo-founder'
  ) {
    return [];
  }

  const rows = [];
  const cloudInRate = DEFAULT_BUDGET.cloudInputPerM / 1e6;
  const cloudOutRate = DEFAULT_BUDGET.cloudOutputPerM / 1e6;
  const estCloud = (inTok, outTok) => cbRound6(inTok * cloudInRate + outTok * cloudOutRate);

  const pushRow = (ws, tier, provider, model, inTok, outTok, costUsd, ts) => {
    if (ts < safeNow - spanDays * DAY_MS || ts > safeNow) return;
    const baseUsd = Math.max(costUsd, estCloud(inTok, outTok));
    rows.push({
      workspace: ws,
      tier,
      provider,
      model,
      inputTokens: inTok,
      outputTokens: outTok,
      actualCostUsd: cbRound6(costUsd),
      estimatedCloudCostUsd: cbRound6(baseUsd),
      createdAt: ts,
    });
  };

  const sampleDays = Math.min(spanDays, 14);

  if (profile === 'agency-multi-client') {
    const clients = [
      { ws: 'client-acme-saas', weight: 4, tierBias: 'mixed' },
      { ws: 'client-northstar-health', weight: 3, tierBias: 'cloud-heavy' },
      { ws: 'client-vanguard-fin', weight: 3, tierBias: 'overflow-heavy' },
      { ws: 'client-meridian-retail', weight: 2, tierBias: 'local-heavy' },
      { ws: 'agency-internal-ops', weight: 2, tierBias: 'local-heavy' },
    ];
    for (let d = sampleDays - 1; d >= 0; d--) {
      const anchor = safeNow - d * DAY_MS - 20 * MINUTE_MS;
      let slot = 0;
      for (const c of clients) {
        for (let k = 0; k < c.weight; k++) {
          const ts = anchor - slot * 50 * MINUTE_MS;
          slot++;
          let tier = 'local';
          if (c.tierBias === 'cloud-heavy') {
            tier = k === 0 ? 'local' : k === 1 ? 'overflow' : 'cloud';
          } else if (c.tierBias === 'overflow-heavy') {
            tier = k === 0 ? 'local' : 'overflow';
          } else if (c.tierBias === 'mixed') {
            tier = k < 2 ? 'local' : k === 2 ? 'overflow' : 'cloud';
          } else {
            tier = k === 0 ? 'local' : d % 3 === 0 ? 'overflow' : 'local';
          }
          const provider = tier === 'local' ? 'lm-studio' : tier === 'overflow' ? 'openrouter' : 'anthropic';
          const model =
            tier === 'local'
              ? 'qwen3.5-9b'
              : tier === 'overflow'
                ? 'qwen/qwen4-35b-a3b'
                : 'claude-sonnet-4';
          const inTok =
            tier === 'overflow'
              ? 18500 + (k % 3) * 1400
              : tier === 'cloud'
                ? 5200 + (k % 2) * 800
                : 1400 + (k % 3) * 250;
          const outTok =
            tier === 'cloud'
              ? 1100 + (k % 2) * 200
              : tier === 'overflow'
                ? 640 + (k % 3) * 80
                : 210 + (k % 3) * 20;
          const cost = tier === 'local' ? 0 : tier === 'overflow' ? 0.0145 : 0.088;
          pushRow(c.ws, tier, provider, model, inTok, outTok, cost, ts);
        }
      }
    }
    return rows;
  }

  if (profile === 'enterprise-depts') {
    const depts = [
      { ws: 'dept-platform-eng', count: 4, mode: 'mixed' },
      { ws: 'dept-security-secops', count: 3, mode: 'deep' },
      { ws: 'dept-data-science', count: 3, mode: 'overflow' },
      { ws: 'dept-customer-support', count: 4, mode: 'local' },
      { ws: 'dept-legal-compliance', count: 2, mode: 'deep' },
      { ws: 'dept-finance-ops', count: 2, mode: 'local' },
    ];
    for (let d = sampleDays - 1; d >= 0; d--) {
      const anchor = safeNow - d * DAY_MS - 15 * MINUTE_MS;
      let slot = 0;
      for (const dep of depts) {
        for (let k = 0; k < dep.count; k++) {
          const ts = anchor - slot * 40 * MINUTE_MS;
          slot++;
          let tier = 'local';
          if (dep.mode === 'deep') {
            tier = k === 0 ? 'overflow' : 'cloud';
          } else if (dep.mode === 'overflow') {
            tier = k === 0 ? 'local' : 'overflow';
          } else if (dep.mode === 'mixed') {
            tier = k < 2 ? 'local' : k === 2 ? 'overflow' : 'cloud';
          } else {
            tier = k < 3 ? 'local' : 'overflow';
          }
          const provider = tier === 'local' ? 'lm-studio' : tier === 'overflow' ? 'openrouter' : 'anthropic';
          const model =
            tier === 'local'
              ? 'qwen3.5-9b'
              : tier === 'overflow'
                ? dep.mode === 'deep'
                  ? 'deepseek/deepseek-v3.2'
                  : 'qwen/qwen4-35b-a3b'
                : 'claude-opus-4';
          const inTok =
            tier === 'overflow'
              ? 24000 + (k % 3) * 2000
              : tier === 'cloud'
                ? 7600 + (k % 2) * 900
                : 1650 + (k % 3) * 220;
          const outTok =
            tier === 'cloud'
              ? 1450 + (k % 2) * 250
              : tier === 'overflow'
                ? 780 + (k % 3) * 90
                : 195 + (k % 3) * 20;
          const cost = tier === 'local' ? 0 : tier === 'overflow' ? 0.022 : 0.142;
          pushRow(dep.ws, tier, provider, model, inTok, outTok, cost, ts);
        }
      }
    }
    return rows;
  }

  // profile === 'solo-founder'
  const projects = [
    { ws: 'product-core', count: 5 },
    { ws: 'marketing-docs', count: 4 },
    { ws: 'ops-automation', count: 3 },
  ];
  for (let d = sampleDays - 1; d >= 0; d--) {
    const anchor = safeNow - d * DAY_MS - 18 * MINUTE_MS;
    let slot = 0;
    for (const p of projects) {
      for (let k = 0; k < p.count; k++) {
        const ts = anchor - slot * 55 * MINUTE_MS;
        slot++;
        let tier = 'local';
        if (p.ws === 'product-core') {
          tier = k < 3 ? 'local' : k === 3 ? 'overflow' : 'cloud';
        } else if (p.ws === 'marketing-docs') {
          tier = k < 3 ? 'local' : 'overflow';
        } else {
          tier = k < 2 ? 'local' : d % 2 === 0 ? 'local' : 'overflow';
        }
        const provider = tier === 'local' ? 'lm-studio' : tier === 'overflow' ? 'openrouter' : 'anthropic';
        const model =
          tier === 'local'
            ? 'qwen3.5-9b'
            : tier === 'overflow'
              ? 'qwen/qwen4-35b-a3b'
              : 'claude-sonnet-4';
        const inTok = tier === 'overflow' ? 14000 : tier === 'cloud' ? 3800 : 1200 + (k % 3) * 180;
        const outTok = tier === 'cloud' ? 820 : tier === 'overflow' ? 450 : 190;
        const cost = tier === 'local' ? 0 : tier === 'overflow' ? 0.0085 : 0.048;
        pushRow(p.ws, tier, provider, model, inTok, outTok, cost, ts);
      }
    }
  }
  return rows;
}

/* ------------------------------------------------------------------------- */
/* Core Pure Chargeback & Cost-Allocation Engine                             */
/* ------------------------------------------------------------------------- */

function normalizeChargebackRow(row, pricing) {
  if (!row || typeof row !== 'object' || Array.isArray(row)) return null;
  const rawTs = row.createdAt ?? row.created_at;
  const ts =
    typeof rawTs === 'number'
      ? rawTs
      : rawTs instanceof Date
        ? rawTs.getTime()
        : typeof rawTs === 'string'
          ? Date.parse(rawTs)
          : NaN;
  if (!Number.isFinite(ts) || Math.abs(ts) > MAX_SAFE_DATE_MS) return null;

  const rawTier = String(row.tier ?? '').trim().toLowerCase();
  if (!Object.hasOwn(CHARGEBACK_TIER_ALIASES, rawTier)) return null;
  const tier = CHARGEBACK_TIER_ALIASES[rawTier];

  const workspace = sanitizeChargebackLabel(row.workspace || 'default', CHARGEBACK_MAX_WORKSPACE_LENGTH, 'default');
  const model = sanitizeChargebackLabel(
    row.model || DEFAULT_MODEL_BY_TIER[tier],
    MAX_MODEL_LEN,
    DEFAULT_MODEL_BY_TIER[tier]
  );

  const inputTokens = Math.round(cbSafeNonNeg(row.inputTokens ?? row.input_tokens_est, MAX_ENTRY_TOKENS));
  const outputTokens = Math.round(cbSafeNonNeg(row.outputTokens ?? row.output_tokens_est, MAX_ENTRY_TOKENS));
  const actualCostUsd = cbRound6(cbSafeNonNeg(row.actualCostUsd ?? row.actual_cost_usd, MAX_ENTRY_COST_USD));

  const rawEst = row.estimatedCloudCostUsd ?? row.estimated_cloud_cost_usd;
  let estimatedCloudCostUsd = cbRound6(cbSafeNonNeg(rawEst, MAX_ENTRY_COST_USD));
  if (estimatedCloudCostUsd <= 0 && (inputTokens > 0 || outputTokens > 0 || actualCostUsd > 0)) {
    const derived =
      (inputTokens * cbSafeNonNeg(pricing.cloudInputPerM, 1e6)) / 1e6 +
      (outputTokens * cbSafeNonNeg(pricing.cloudOutputPerM, 1e6)) / 1e6;
    estimatedCloudCostUsd = cbRound6(Math.min(MAX_ENTRY_COST_USD, Math.max(actualCostUsd, derived)));
  }

  const inputTokensBig = BigInt(inputTokens);
  const outputTokensBig = BigInt(outputTokens);
  const actualCostMicroUsd = BigInt(Math.round(actualCostUsd * 1e6));
  const estimatedCloudCostMicroUsd = BigInt(Math.round(estimatedCloudCostUsd * 1e6));

  return {
    workspace,
    tier,
    model,
    inputTokensBig,
    outputTokensBig,
    totalTokensBig: inputTokensBig + outputTokensBig,
    actualCostMicroUsd,
    estimatedCloudCostMicroUsd,
    ts,
  };
}

function createWorkspaceAcc(workspace) {
  return {
    workspace,
    requests: 0,
    localRequests: 0,
    overflowRequests: 0,
    cloudRequests: 0,
    inputTokensBig: 0n,
    outputTokensBig: 0n,
    totalTokensBig: 0n,
    localSpendMicroUsd: 0n,
    overflowSpendMicroUsd: 0n,
    cloudSpendMicroUsd: 0n,
    directSpendMicroUsd: 0n,
    cloudBaselineMicroUsd: 0n,
    modelCounts: Object.create(null),
  };
}

function dominantTierOf(acc) {
  let best = 'local';
  let bestCount = acc.localRequests;
  if (acc.overflowRequests > bestCount) {
    best = 'overflow';
    bestCount = acc.overflowRequests;
  }
  if (acc.cloudRequests > bestCount) {
    best = 'cloud';
  }
  return best;
}

function dominantModelOf(acc, fallbackTier) {
  let bestModel = DEFAULT_MODEL_BY_TIER[fallbackTier] || 'unknown';
  let bestCount = -1;
  for (const model of Object.keys(acc.modelCounts)) {
    const cnt = acc.modelCounts[model];
    if (cnt > bestCount || (cnt === bestCount && cmpStr(model, bestModel) < 0)) {
      bestCount = cnt;
      bestModel = model;
    }
  }
  return bestModel;
}

function computeNetRoiPct(cloudBaselineUsd, billableUsd) {
  const base = cbSafeNonNeg(cloudBaselineUsd, MAX_BILLABLE_COST_USD);
  const bill = cbSafeNonNeg(billableUsd, MAX_BILLABLE_COST_USD);
  if (bill <= 0) {
    return base > 0 ? 100 : 0;
  }
  const raw = ((base - bill) / bill) * 100;
  if (!Number.isFinite(raw)) return 0;
  return cbRound2(Math.max(MIN_ROI_PCT, Math.min(MAX_ROI_PCT, raw)));
}

/**
 * Pure, deterministic, zero-dependency AI FinOps Chargeback & Cost-Allocation Engine.
 */
export function computeChargeback({
  rows = [],
  days = CHARGEBACK_DEFAULT_DAYS,
  profile = CHARGEBACK_DEFAULT_PROFILE,
  workspace = null,
  overheadUsd = CHARGEBACK_DEFAULT_OVERHEAD_USD,
  allocationBasis = CHARGEBACK_DEFAULT_ALLOCATION_BASIS,
  markupPct = CHARGEBACK_DEFAULT_MARKUP_PCT,
  budget = null,
  nowMs = Date.now(),
  truncated = false,
  appVersion = '',
} = {}) {
  const opts = normalizeChargebackOptions({
    days,
    profile,
    workspace,
    overheadUsd,
    allocationBasis,
    markupPct,
  });

  const safeAppVersion = sanitizeChargebackLabel(appVersion || '3.2.0', 32, '3.2.0');
  const safeWsFilter = opts.workspace
    ? sanitizeChargebackLabel(opts.workspace, CHARGEBACK_MAX_WORKSPACE_LENGTH, 'all')
    : 'all';
  const wsFilterLower = opts.workspace ? opts.workspace.toLowerCase() : null;
  const wsFilterSanitizedLower = opts.workspace ? safeWsFilter.toLowerCase() : null;

  const nowTs = resolveSafeNowMs(nowMs, opts.days);
  const sinceTs = nowTs - opts.days * DAY_MS;

  const pricing = {
    ...DEFAULT_BUDGET,
    ...(budget && typeof budget === 'object' ? budget : {}),
  };

  const sourceRows =
    opts.profile === 'ledger'
      ? Array.isArray(rows)
        ? rows
        : []
      : generateSyntheticChargebackRows(opts.profile, { days: opts.days, nowMs: nowTs });

  const boundedInput = sourceRows.length > CHARGEBACK_MAX_ROWS ? sourceRows.slice(0, CHARGEBACK_MAX_ROWS) : sourceRows;
  const rowsTruncated = Boolean(truncated || sourceRows.length > CHARGEBACK_MAX_ROWS);

  const wsMap = Object.create(null);
  let totalRows = 0;

  for (const rawRow of boundedInput) {
    const r = normalizeChargebackRow(rawRow, pricing);
    if (!r) continue;
    if (r.ts < sinceTs || r.ts > nowTs) continue;
    if (wsFilterLower) {
      const rawWsLower = String(rawRow && rawRow.workspace ? rawRow.workspace : 'default')
        .trim()
        .toLowerCase();
      const cleanWsLower = r.workspace.toLowerCase();
      if (rawWsLower !== wsFilterLower && cleanWsLower !== wsFilterLower && cleanWsLower !== wsFilterSanitizedLower) {
        continue;
      }
    }

    totalRows++;
    let acc = Object.hasOwn(wsMap, r.workspace) ? wsMap[r.workspace] : null;
    if (!acc) {
      acc = createWorkspaceAcc(r.workspace);
      wsMap[r.workspace] = acc;
    }

    acc.requests += 1;
    if (r.tier === 'local') {
      acc.localRequests += 1;
      acc.localSpendMicroUsd += r.actualCostMicroUsd;
    } else if (r.tier === 'overflow') {
      acc.overflowRequests += 1;
      acc.overflowSpendMicroUsd += r.actualCostMicroUsd;
    } else {
      acc.cloudRequests += 1;
      acc.cloudSpendMicroUsd += r.actualCostMicroUsd;
    }

    acc.inputTokensBig += r.inputTokensBig;
    acc.outputTokensBig += r.outputTokensBig;
    acc.totalTokensBig += r.totalTokensBig;
    acc.directSpendMicroUsd += r.actualCostMicroUsd;
    acc.cloudBaselineMicroUsd += r.estimatedCloudCostMicroUsd;
    acc.modelCounts[r.model] = (acc.modelCounts[r.model] || 0) + 1;
  }

  // Deterministic workspace ordering prior to allocation
  const accList = Object.keys(wsMap)
    .sort(cmpStr)
    .map((k) => wsMap[k]);

  const sharedOverheadCentsBig = BigInt(Math.round(opts.overheadUsd * 100));

  // Compute exact direct spend cents in BigInt via largest-remainder reconciliation
  let totalDirectMicroUsdBig = 0n;
  for (const a of accList) totalDirectMicroUsdBig += a.directSpendMicroUsd;
  const totalDirectSpendCentsBig = (totalDirectMicroUsdBig + 5000n) / 10000n;

  const directMicroWeights = accList.map((a) => ({
    key: a.workspace,
    weight: a.directSpendMicroUsd,
  }));
  const directCentsAllocBig = allocateCentsLargestRemainderBigInt(totalDirectSpendCentsBig, directMicroWeights);

  // Determine effective overhead allocation basis (graceful fallback if chosen basis sums to 0)
  let effectiveAllocationBasis = opts.allocationBasis;
  const weightsForBasis = (basis) =>
    accList.map((a) => ({
      key: a.workspace,
      weight:
        basis === 'spend'
          ? a.directSpendMicroUsd
          : basis === 'tokens'
            ? a.totalTokensBig
            : BigInt(a.requests),
    }));

  let overheadWeights = weightsForBasis(effectiveAllocationBasis);
  let overheadWeightSum = overheadWeights.reduce((s, item) => s + item.weight, 0n);
  if (accList.length > 0 && overheadWeightSum <= 0n) {
    if (effectiveAllocationBasis !== 'requests') {
      const reqWeights = weightsForBasis('requests');
      const reqSum = reqWeights.reduce((s, item) => s + item.weight, 0n);
      if (reqSum > 0n) {
        effectiveAllocationBasis = 'requests';
        overheadWeights = reqWeights;
        overheadWeightSum = reqSum;
      }
    }
    if (overheadWeightSum <= 0n) {
      effectiveAllocationBasis = 'equal';
      overheadWeights = accList.map((a) => ({ key: a.workspace, weight: 1n }));
    }
  }

  const overheadCentsAllocBig =
    accList.length > 0 ? allocateCentsLargestRemainderBigInt(sharedOverheadCentsBig, overheadWeights) : [];

  // Subtotal & optional agency margin (exact BigInt integer-cent reconciliation)
  const subtotalCentsBigList = accList.map((_, i) => directCentsAllocBig[i] + overheadCentsAllocBig[i]);
  let totalSubtotalCentsBig = 0n;
  for (const c of subtotalCentsBigList) totalSubtotalCentsBig += c;

  const markupBps = BigInt(Math.round(opts.markupPct * 100));
  const totalMarginCentsBig =
    markupBps > 0n && totalSubtotalCentsBig > 0n
      ? (totalSubtotalCentsBig * markupBps + 5000n) / 10000n
      : 0n;
  const marginWeights = accList.map((a, i) => ({
    key: a.workspace,
    weight: subtotalCentsBigList[i],
  }));
  const marginCentsAllocBig =
    accList.length > 0 && totalMarginCentsBig > 0n
      ? allocateCentsLargestRemainderBigInt(totalMarginCentsBig, marginWeights)
      : new Array(accList.length).fill(0n);

  const totalBillableCentsBig = totalSubtotalCentsBig + totalMarginCentsBig;

  // Build full cost center items (before top-50 preview cap)
  let totalRequests = 0;
  let totalLocalRequests = 0;
  let totalOverflowRequests = 0;
  let totalCloudRequests = 0;
  let totalInputTokensBig = 0n;
  let totalOutputTokensBig = 0n;
  let totalTokensBig = 0n;
  let totalLocalSpendMicroUsdBig = 0n;
  let totalOverflowSpendMicroUsdBig = 0n;
  let totalCloudSpendMicroUsdBig = 0n;
  let totalCloudBaselineMicroUsdBig = 0n;
  let totalAvoidedCloudSpendMicroUsdBig = 0n;
  let sumAllocatedOverheadCentsBig = 0n;
  let sumDirectSpendCentsBig = 0n;
  let sumMarginCentsBig = 0n;
  let sumWorkspaceBillableCentsBig = 0n;

  const sharedOverheadCentsNum = Number(sharedOverheadCentsBig);
  const totalBillableCentsNum = Number(totalBillableCentsBig);

  const allEntries = accList.map((acc, i) => {
    const directCentsBig = directCentsAllocBig[i];
    const ovCentsBig = overheadCentsAllocBig[i];
    const mgCentsBig = marginCentsAllocBig[i];
    const billCentsBig = directCentsBig + ovCentsBig + mgCentsBig;

    const avoidedMicroBig =
      acc.cloudBaselineMicroUsd > acc.directSpendMicroUsd
        ? acc.cloudBaselineMicroUsd - acc.directSpendMicroUsd
        : 0n;
    const domTier = dominantTierOf(acc);
    const domModel = dominantModelOf(acc, domTier);

    totalRequests += acc.requests;
    totalLocalRequests += acc.localRequests;
    totalOverflowRequests += acc.overflowRequests;
    totalCloudRequests += acc.cloudRequests;
    totalInputTokensBig += acc.inputTokensBig;
    totalOutputTokensBig += acc.outputTokensBig;
    totalTokensBig += acc.totalTokensBig;
    totalLocalSpendMicroUsdBig += acc.localSpendMicroUsd;
    totalOverflowSpendMicroUsdBig += acc.overflowSpendMicroUsd;
    totalCloudSpendMicroUsdBig += acc.cloudSpendMicroUsd;
    totalCloudBaselineMicroUsdBig += acc.cloudBaselineMicroUsd;
    totalAvoidedCloudSpendMicroUsdBig += avoidedMicroBig;

    sumDirectSpendCentsBig += directCentsBig;
    sumAllocatedOverheadCentsBig += ovCentsBig;
    sumMarginCentsBig += mgCentsBig;
    sumWorkspaceBillableCentsBig += billCentsBig;

    const cloudBaselineUsd = microBigToUsd(acc.cloudBaselineMicroUsd);
    const billableUsd = centsBigToUsd(billCentsBig);

    const item = {
      workspace: acc.workspace,
      requests: acc.requests,
      localRequests: acc.localRequests,
      overflowRequests: acc.overflowRequests,
      cloudRequests: acc.cloudRequests,
      offloadRatePct: cbPct(acc.localRequests + acc.overflowRequests, acc.requests),
      inputTokens: Number(acc.inputTokensBig),
      outputTokens: Number(acc.outputTokensBig),
      totalTokens: Number(acc.totalTokensBig),
      tierSpend: {
        localUsd: microBigToUsd(acc.localSpendMicroUsd),
        overflowUsd: microBigToUsd(acc.overflowSpendMicroUsd),
        cloudUsd: microBigToUsd(acc.cloudSpendMicroUsd),
      },
      directSpendCents: Number(directCentsBig),
      directSpendUsd: centsBigToUsd(directCentsBig),
      directSpendExactUsd: microBigToUsd(acc.directSpendMicroUsd),
      allocatedOverheadCents: Number(ovCentsBig),
      allocatedOverheadUsd: centsBigToUsd(ovCentsBig),
      overheadSharePct: cbPct(Number(ovCentsBig), sharedOverheadCentsNum),
      marginCents: Number(mgCentsBig),
      marginUsd: centsBigToUsd(mgCentsBig),
      billableCents: Number(billCentsBig),
      billableUsd,
      billableSharePct: cbPct(Number(billCentsBig), totalBillableCentsNum),
      cloudBaselineUsd,
      avoidedCloudSpendUsd: microBigToUsd(avoidedMicroBig),
      netRoiPct: computeNetRoiPct(cloudBaselineUsd, billableUsd),
      dominantTier: domTier,
      dominantModel: domModel,
    };

    return {
      item,
      big: {
        inputTokensBig: acc.inputTokensBig,
        outputTokensBig: acc.outputTokensBig,
        totalTokensBig: acc.totalTokensBig,
        localSpendMicroUsd: acc.localSpendMicroUsd,
        overflowSpendMicroUsd: acc.overflowSpendMicroUsd,
        cloudSpendMicroUsd: acc.cloudSpendMicroUsd,
        directSpendMicroUsd: acc.directSpendMicroUsd,
        cloudBaselineMicroUsd: acc.cloudBaselineMicroUsd,
        avoidedMicroBig,
        directCentsBig,
        ovCentsBig,
        mgCentsBig,
        billCentsBig,
      },
    };
  });

  // Sort cost centers descending by billableCents, then exact directSpend, requests, workspace ASC
  allEntries.sort((a, b) => {
    if (b.big.billCentsBig !== a.big.billCentsBig) return b.big.billCentsBig > a.big.billCentsBig ? 1 : -1;
    if (b.big.directSpendMicroUsd !== a.big.directSpendMicroUsd) {
      return b.big.directSpendMicroUsd > a.big.directSpendMicroUsd ? 1 : -1;
    }
    if (b.item.requests !== a.item.requests) return b.item.requests - a.item.requests;
    return cmpStr(a.item.workspace, b.item.workspace);
  });

  const costCentersTruncated = allEntries.length > CHARGEBACK_MAX_COST_CENTERS;
  const displayedEntries = costCentersTruncated ? allEntries.slice(0, CHARGEBACK_MAX_COST_CENTERS) : allEntries;
  const costCenters = displayedEntries.map((e) => e.item);

  let omittedRollup = null;
  if (costCentersTruncated) {
    const omitted = allEntries.slice(CHARGEBACK_MAX_COST_CENTERS);
    let omRequests = 0;
    let omLocalRequests = 0;
    let omOverflowRequests = 0;
    let omCloudRequests = 0;
    let omInputTokensBig = 0n;
    let omOutputTokensBig = 0n;
    let omTotalTokensBig = 0n;
    let omLocalSpendMicroBig = 0n;
    let omOverflowSpendMicroBig = 0n;
    let omCloudSpendMicroBig = 0n;
    let omDirectSpendMicroBig = 0n;
    let omCloudBaselineMicroBig = 0n;
    let omAvoidedMicroBig = 0n;
    let omDirectCentsBig = 0n;
    let omOverheadCentsBig = 0n;
    let omMarginCentsBig = 0n;
    let omBillableCentsBig = 0n;

    for (const e of omitted) {
      omRequests += e.item.requests;
      omLocalRequests += e.item.localRequests;
      omOverflowRequests += e.item.overflowRequests;
      omCloudRequests += e.item.cloudRequests;
      omInputTokensBig += e.big.inputTokensBig;
      omOutputTokensBig += e.big.outputTokensBig;
      omTotalTokensBig += e.big.totalTokensBig;
      omLocalSpendMicroBig += e.big.localSpendMicroUsd;
      omOverflowSpendMicroBig += e.big.overflowSpendMicroUsd;
      omCloudSpendMicroBig += e.big.cloudSpendMicroUsd;
      omDirectSpendMicroBig += e.big.directSpendMicroUsd;
      omCloudBaselineMicroBig += e.big.cloudBaselineMicroUsd;
      omAvoidedMicroBig += e.big.avoidedMicroBig;
      omDirectCentsBig += e.big.directCentsBig;
      omOverheadCentsBig += e.big.ovCentsBig;
      omMarginCentsBig += e.big.mgCentsBig;
      omBillableCentsBig += e.big.billCentsBig;
    }

    const omCloudBaselineUsd = microBigToUsd(omCloudBaselineMicroBig);
    const omBillableUsd = centsBigToUsd(omBillableCentsBig);
    const omCloudSavingsCentsBig = (omAvoidedMicroBig + 5000n) / 10000n;

    omittedRollup = {
      count: omitted.length,
      workspace: `(other ${omitted.length} cost centers)`,
      requests: omRequests,
      localRequests: omLocalRequests,
      overflowRequests: omOverflowRequests,
      cloudRequests: omCloudRequests,
      inputTokens: Number(omInputTokensBig),
      outputTokens: Number(omOutputTokensBig),
      totalTokens: Number(omTotalTokensBig),
      tokens: Number(omTotalTokensBig),
      tierSpend: {
        localUsd: microBigToUsd(omLocalSpendMicroBig),
        overflowUsd: microBigToUsd(omOverflowSpendMicroBig),
        cloudUsd: microBigToUsd(omCloudSpendMicroBig),
      },
      directSpendCents: Number(omDirectCentsBig),
      directSpendUsd: centsBigToUsd(omDirectCentsBig),
      directSpendExactUsd: microBigToUsd(omDirectSpendMicroBig),
      allocatedOverheadCents: Number(omOverheadCentsBig),
      allocatedOverheadUsd: centsBigToUsd(omOverheadCentsBig),
      overheadSharePct: cbPct(Number(omOverheadCentsBig), sharedOverheadCentsNum),
      marginCents: Number(omMarginCentsBig),
      marginUsd: centsBigToUsd(omMarginCentsBig),
      billableCents: Number(omBillableCentsBig),
      billableUsd: omBillableUsd,
      billableSharePct: cbPct(Number(omBillableCentsBig), totalBillableCentsNum),
      cloudBaselineUsd: omCloudBaselineUsd,
      avoidedCloudSpendUsd: microBigToUsd(omAvoidedMicroBig),
      cloudSavingsCents: Number(omCloudSavingsCentsBig),
      netRoiPct: computeNetRoiPct(omCloudBaselineUsd, omBillableUsd),
      dominantTier: 'mixed',
      dominantModel: 'multiple',
    };
  }

  const overheadDeltaCentsBig = sharedOverheadCentsBig - sumAllocatedOverheadCentsBig;
  const directDeltaCentsBig = totalDirectSpendCentsBig - sumDirectSpendCentsBig;
  const marginDeltaCentsBig = totalMarginCentsBig - sumMarginCentsBig;
  const billableDeltaCentsBig = totalBillableCentsBig - sumWorkspaceBillableCentsBig;

  const reconciliationOk =
    overheadDeltaCentsBig === 0n &&
    directDeltaCentsBig === 0n &&
    marginDeltaCentsBig === 0n &&
    billableDeltaCentsBig === 0n &&
    sumDirectSpendCentsBig + sumAllocatedOverheadCentsBig + sumMarginCentsBig === totalBillableCentsBig;

  const totalCloudBaselineUsd = microBigToUsd(totalCloudBaselineMicroUsdBig);
  const totalBillableUsd = centsBigToUsd(totalBillableCentsBig);

  const totals = {
    totalRows,
    totalCostCenters: allEntries.length,
    displayedCostCenters: costCenters.length,
    requests: totalRequests,
    localRequests: totalLocalRequests,
    overflowRequests: totalOverflowRequests,
    cloudRequests: totalCloudRequests,
    offloadRatePct: cbPct(totalLocalRequests + totalOverflowRequests, totalRequests),
    inputTokens: Number(totalInputTokensBig),
    outputTokens: Number(totalOutputTokensBig),
    totalTokens: Number(totalTokensBig),
    tierSpend: {
      localUsd: microBigToUsd(totalLocalSpendMicroUsdBig),
      overflowUsd: microBigToUsd(totalOverflowSpendMicroUsdBig),
      cloudUsd: microBigToUsd(totalCloudSpendMicroUsdBig),
    },
    directSpendCents: Number(totalDirectSpendCentsBig),
    directSpendUsd: centsBigToUsd(totalDirectSpendCentsBig),
    directSpendExactUsd: microBigToUsd(totalDirectMicroUsdBig),
    sharedOverheadCents: sharedOverheadCentsNum,
    sharedOverheadUsd: centsBigToUsd(sharedOverheadCentsBig),
    allocatedOverheadCents: Number(sumAllocatedOverheadCentsBig),
    allocatedOverheadUsd: centsBigToUsd(sumAllocatedOverheadCentsBig),
    marginCents: Number(totalMarginCentsBig),
    marginUsd: centsBigToUsd(totalMarginCentsBig),
    billableCents: totalBillableCentsNum,
    billableUsd: totalBillableUsd,
    cloudBaselineUsd: totalCloudBaselineUsd,
    avoidedCloudSpendUsd: microBigToUsd(totalAvoidedCloudSpendMicroUsdBig),
    netRoiPct: computeNetRoiPct(totalCloudBaselineUsd, totalBillableUsd),
  };

  const reconciliation = {
    ok: reconciliationOk,
    method: 'largest-remainder-integer-cents',
    requestedAllocationBasis: opts.allocationBasis,
    effectiveAllocationBasis,
    sharedOverheadCents: sharedOverheadCentsNum,
    allocatedOverheadCents: Number(sumAllocatedOverheadCentsBig),
    overheadDeltaCents: Number(overheadDeltaCentsBig),
    directSpendCents: Number(totalDirectSpendCentsBig),
    directDeltaCents: Number(directDeltaCentsBig),
    marginCents: Number(totalMarginCentsBig),
    marginDeltaCents: Number(marginDeltaCentsBig),
    billableCents: totalBillableCentsNum,
    sumWorkspaceBillableCents: Number(sumWorkspaceBillableCentsBig),
    billableDeltaCents: Number(billableDeltaCentsBig),
  };

  return {
    format: CHARGEBACK_FORMAT,
    schemaVersion: CHARGEBACK_SCHEMA_VERSION,
    generatedAt: new Date(nowTs).toISOString(),
    appVersion: safeAppVersion,
    days: opts.days,
    profile: opts.profile,
    workspace: safeWsFilter,
    overheadUsd: opts.overheadUsd,
    allocationBasis: opts.allocationBasis,
    markupPct: opts.markupPct,
    window: {
      since: new Date(sinceTs).toISOString(),
      until: new Date(nowTs).toISOString(),
    },
    rowsTruncated,
    costCentersTruncated,
    omittedRollup,
    totals,
    reconciliation,
    costCenters,
  };
}

/* ------------------------------------------------------------------------- */
/* Read-Only SQLite & Hub Loader                                             */
/* ------------------------------------------------------------------------- */

function readChargebackBudgetFromSqlite(db) {
  const budget = { ...DEFAULT_BUDGET };
  const isNum = (v) => typeof v === 'number' || (typeof v === 'string' && v.trim() !== '');
  try {
    const row = db.prepare("SELECT value_json FROM settings WHERE key = 'budget'").get();
    if (row && typeof row.value_json === 'string') {
      const parsed = JSON.parse(row.value_json);
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        for (const k of ['overflowInputPerM', 'overflowOutputPerM', 'cloudInputPerM', 'cloudOutputPerM']) {
          if (Object.hasOwn(parsed, k) && isNum(parsed[k])) {
            const num = Number(parsed[k]);
            if (Number.isFinite(num) && num >= 0 && num <= 1e6) budget[k] = num;
          }
        }
      }
    }
  } catch {
    // Minimal SQLite schema without settings table — use defaults
  }
  return budget;
}

function readChargebackRowsFromSqlite(db, sinceIso, untilIso) {
  let prevQueryOnly = 0;
  try {
    const row = db.prepare('PRAGMA query_only;').get();
    prevQueryOnly = Number(row && (row.query_only ?? Object.values(row)[0])) || 0;
  } catch {
    prevQueryOnly = 0;
  }
  db.exec('PRAGMA query_only = ON;');
  try {
    const budget = readChargebackBudgetFromSqlite(db);
    let raw = [];
    try {
      const cols = new Set(db.prepare('PRAGMA table_info(savings_ledger);').all().map((c) => c.name));
      const selCols = [
        'workspace',
        'tier',
        cols.has('model') ? 'model' : "'' AS model",
        cols.has('input_tokens_est') ? 'input_tokens_est' : '0 AS input_tokens_est',
        cols.has('output_tokens_est') ? 'output_tokens_est' : '0 AS output_tokens_est',
        cols.has('actual_cost_usd') ? 'actual_cost_usd' : '0 AS actual_cost_usd',
        cols.has('estimated_cloud_cost_usd') ? 'estimated_cloud_cost_usd' : '0 AS estimated_cloud_cost_usd',
        'created_at',
      ].join(', ');
      raw = db
        .prepare(
          `SELECT ${selCols} FROM savings_ledger WHERE created_at >= ? AND created_at <= ?
           ORDER BY created_at DESC, id DESC LIMIT ?`
        )
        .all(sinceIso, untilIso, CHARGEBACK_MAX_ROWS + 1);
    } catch {
      raw = [];
    }
    const truncated = raw.length > CHARGEBACK_MAX_ROWS;
    const rows = raw
      .slice(0, CHARGEBACK_MAX_ROWS)
      .reverse()
      .map((r) => ({
        workspace: r.workspace,
        tier: r.tier,
        model: r.model,
        inputTokens: Number(r.input_tokens_est || 0),
        outputTokens: Number(r.output_tokens_est || 0),
        actualCostUsd: Number(r.actual_cost_usd || 0),
        estimatedCloudCostUsd: Number(r.estimated_cloud_cost_usd || 0),
        createdAt: r.created_at,
      }));
    return { rows, truncated, budget };
  } finally {
    if (!prevQueryOnly) {
      try {
        db.exec('PRAGMA query_only = OFF;');
      } catch {
        // Ignore when opened with { readOnly: true }
      }
    }
  }
}

/**
 * Build the v3.2.0 Chargeback report from an AgentRelay hub, raw SQLite DatabaseSync,
 * SQLite file path (opened read-only), or `null` (for synthetic profiles).
 */
export function buildChargebackReport(source, options = {}, { now = () => Date.now() } = {}) {
  const opts = normalizeChargebackOptions(options);
  const { appVersion = '' } = options || {};

  if (opts.profile !== 'ledger') {
    const budget = source && typeof source.getBudget === 'function' ? source.getBudget() : null;
    return computeChargeback({
      ...opts,
      rows: [],
      budget,
      nowMs: now(),
      truncated: false,
      appVersion,
    });
  }

  if (source && typeof source.getLedgerCompareRows === 'function') {
    const snap = source.getLedgerCompareRows({ days: opts.days, limit: CHARGEBACK_MAX_ROWS });
    const budget = typeof source.getBudget === 'function' ? source.getBudget() : snap.pricing || null;
    return computeChargeback({
      ...opts,
      rows: snap.rows,
      budget,
      nowMs: snap.nowMs,
      truncated: snap.truncated,
      appVersion,
    });
  }

  if (source && typeof source.prepare === 'function') {
    const nowMs = resolveSafeNowMs(now(), opts.days);
    const sinceIso = new Date(nowMs - opts.days * DAY_MS).toISOString();
    const untilIso = new Date(nowMs).toISOString();
    const data = readChargebackRowsFromSqlite(source, sinceIso, untilIso);
    return computeChargeback({ ...opts, ...data, nowMs, appVersion });
  }

  if (typeof source === 'string' && source.trim()) {
    const nowMs = resolveSafeNowMs(now(), opts.days);
    const sinceIso = new Date(nowMs - opts.days * DAY_MS).toISOString();
    const untilIso = new Date(nowMs).toISOString();
    const db = new DatabaseSync(source.trim(), { readOnly: true });
    try {
      const data = readChargebackRowsFromSqlite(db, sinceIso, untilIso);
      return computeChargeback({ ...opts, ...data, nowMs, appVersion });
    } finally {
      db.close();
    }
  }

  throw new Error('Chargeback ledger report requires an AgentRelay hub, a SQLite database, or a SQLite path');
}

/* ------------------------------------------------------------------------- */
/* Renderers: Text, JSON, Formula-Safe CSV, Markdown, Airgapped SVG HTML     */
/* ------------------------------------------------------------------------- */

const cbUsd = (n, dp = 2) => {
  const v = cbSafeNonNeg(n, MAX_BILLABLE_COST_USD);
  return `$${v.toFixed(dp)}`;
};

const cbRoiStr = (n) => {
  const v = cbFiniteNum(n);
  const clamped = Math.max(MIN_ROI_PCT, Math.min(MAX_ROI_PCT, v));
  return `${clamped >= 0 ? '+' : ''}${clamped.toFixed(1)}%`;
};

const cbPctStr = (n) => `${Math.max(0, Math.min(100, cbRound2(n))).toFixed(1)}%`;
const cbSafeText = (s) => cleanSecretSafe(String(s ?? '').replace(/[\r\n\t]+/g, ' '));
const cbMd = (s) =>
  cleanSecretSafe(
    cleanSecretSafe(String(s ?? '').replace(/[\r\n\t]+/g, ' ')).replace(/([\\|`*_[\]<>])/g, '\\$1')
  );

function safeCostCenters(report) {
  if (!report || !Array.isArray(report.costCenters)) return [];
  return report.costCenters
    .filter((c) => c && typeof c === 'object' && !Array.isArray(c))
    .slice(0, CHARGEBACK_MAX_COST_CENTERS);
}

/**
 * Formula-injection safe CSV cell sanitizer.
 * Normalizes whitespace delimiters, runs `cleanSecretSafe()`, neutralizes any cell starting with
 * `=`, `+`, `-`, `@`, `\t`, `\r` (including leading whitespace/full-width triggers) with a leading `'`,
 * and RFC 4180 quotes strings.
 */
export function sanitizeChargebackCsvCell(value) {
  if (typeof value === 'number' && Number.isFinite(value)) return String(value);
  if (typeof value === 'boolean') return value ? 'true' : 'false';
  if (value === null || value === undefined) return '';
  const raw = String(value);
  const hadLeadingTabOrCr = /^[\t\r]/.test(raw);
  const normalized = raw.replace(/^[\t\r\n]+/, '').replace(/[\r\n\t]+/g, ' ');
  const cleaned = cleanSecretSafe(normalized);
  const neutralized = hadLeadingTabOrCr || isFormulaLike(cleaned) ? `'${cleaned}` : cleaned;
  return `"${neutralized.replace(/"/g, '""')}"`;
}

export function formatChargebackText(report) {
  const r = report && typeof report === 'object' ? report : computeChargeback();
  const t = r.totals && typeof r.totals === 'object' ? r.totals : {};
  const rec = r.reconciliation && typeof r.reconciliation === 'object' ? r.reconciliation : {};
  const centers = safeCostCenters(r);
  const safeDays = Math.max(1, Math.round(cbFiniteNum(r.days || CHARGEBACK_DEFAULT_DAYS)));
  const reconBadge = rec.ok ? 'PENNY RECONCILED (delta $0.00)' : 'UNRECONCILED';

  const lines = [
    `AgentRelay AI FinOps Chargeback & Cost-Allocation Statement`,
    `Profile: ${cbSafeText(r.profile || CHARGEBACK_DEFAULT_PROFILE)} | Window: ${safeDays}d | Workspace: ${cbSafeText(r.workspace || 'all')} | Basis: ${cbSafeText(rec.effectiveAllocationBasis || r.allocationBasis || 'spend')}`,
    `Shared Overhead: ${cbUsd(r.overheadUsd)} | Agency Margin: ${cbPctStr(r.markupPct)} | Reconciliation: ${reconBadge}`,
    `Totals: Direct ${cbUsd(t.directSpendUsd)} + Overhead ${cbUsd(t.allocatedOverheadUsd)} + Margin ${cbUsd(t.marginUsd)} = Billable ${cbUsd(t.billableUsd)} | Cloud Avoided ${cbUsd(t.avoidedCloudSpendUsd)} | Net ROI ${cbRoiStr(t.netRoiPct)}`,
    `Cost Centers: ${Math.max(0, Math.round(cbFiniteNum(t.totalCostCenters ?? centers.length)))} (${Math.max(0, Math.round(cbFiniteNum(t.requests)))} requests, ${Math.max(0, Math.round(cbFiniteNum(t.totalTokens)))} tokens)`,
    '',
  ];

  if (!centers.length) {
    lines.push('No cost centers with ledger activity in this window.');
  } else {
    lines.push('Cost Center Breakdown:');
    for (const c of centers) {
      lines.push(
        `  - ${cbSafeText(c.workspace || 'default')}: billable ${cbUsd(c.billableUsd)} (direct ${cbUsd(c.directSpendUsd)}, overhead ${cbUsd(c.allocatedOverheadUsd)}, margin ${cbUsd(c.marginUsd)}) | avoided ${cbUsd(c.avoidedCloudSpendUsd)} | ROI ${cbRoiStr(c.netRoiPct)} | ${Math.max(0, Math.round(cbFiniteNum(c.requests)))} reqs | ${cbSafeText(c.dominantTier || 'local')}/${cbSafeText(c.dominantModel || 'unknown')}`
      );
    }
    if (r.costCentersTruncated) {
      lines.push(`  ... truncated to top ${CHARGEBACK_MAX_COST_CENTERS} cost centers (totals reflect all ${Math.max(0, Math.round(cbFiniteNum(t.totalCostCenters)))} cost centers)`);
    }
  }

  return `${lines.join('\n')}\n`;
}

export function formatChargebackJson(report) {
  const r = report && typeof report === 'object' ? report : computeChargeback();
  return `${JSON.stringify(r, null, 2)}\n`;
}

export const CHARGEBACK_CSV_COLUMNS = Object.freeze([
  'workspace',
  'requests',
  'input_tokens',
  'output_tokens',
  'total_tokens',
  'local_spend_usd',
  'overflow_spend_usd',
  'cloud_spend_usd',
  'direct_spend_usd',
  'allocated_overhead_usd',
  'margin_usd',
  'billable_usd',
  'avoided_cloud_spend_usd',
  'net_roi_pct',
  'dominant_tier',
  'dominant_model',
]);

export function formatChargebackCsv(report) {
  const r = report && typeof report === 'object' ? report : computeChargeback();
  const centers = safeCostCenters(r);
  const lines = [CHARGEBACK_CSV_COLUMNS.map((h) => sanitizeChargebackCsvCell(h)).join(',')];
  const pushCsvRow = (c, fallbackWorkspace) => {
    const ts = c.tierSpend && typeof c.tierSpend === 'object' ? c.tierSpend : {};
    const row = [
      String(c.workspace ?? fallbackWorkspace),
      Math.max(0, Math.round(cbFiniteNum(c.requests))),
      Math.max(0, Math.round(cbFiniteNum(c.inputTokens))),
      Math.max(0, Math.round(cbFiniteNum(c.outputTokens))),
      Math.max(0, Math.round(cbFiniteNum(c.totalTokens ?? c.tokens))),
      cbRound6(cbSafeNonNeg(ts.localUsd, MAX_BILLABLE_COST_USD)),
      cbRound6(cbSafeNonNeg(ts.overflowUsd, MAX_BILLABLE_COST_USD)),
      cbRound6(cbSafeNonNeg(ts.cloudUsd, MAX_BILLABLE_COST_USD)),
      cbRound2(cbSafeNonNeg(c.directSpendUsd ?? centsToUsd(c.directSpendCents), MAX_BILLABLE_COST_USD)),
      cbRound2(cbSafeNonNeg(c.allocatedOverheadUsd ?? centsToUsd(c.allocatedOverheadCents), MAX_BILLABLE_COST_USD)),
      cbRound2(cbSafeNonNeg(c.marginUsd ?? centsToUsd(c.marginCents), MAX_BILLABLE_COST_USD)),
      cbRound2(cbSafeNonNeg(c.billableUsd ?? centsToUsd(c.billableCents), MAX_BILLABLE_COST_USD)),
      cbRound6(cbSafeNonNeg(c.avoidedCloudSpendUsd, MAX_BILLABLE_COST_USD)),
      cbRound2(Math.max(MIN_ROI_PCT, Math.min(MAX_ROI_PCT, cbFiniteNum(c.netRoiPct)))),
      String(c.dominantTier ?? 'local'),
      String(c.dominantModel ?? 'unknown'),
    ];
    lines.push(row.map(sanitizeChargebackCsvCell).join(','));
  };
  for (const c of centers) {
    pushCsvRow(c, 'default');
  }
  if (r.costCentersTruncated && r.omittedRollup && typeof r.omittedRollup === 'object') {
    const om = r.omittedRollup;
    const omCount = Math.max(1, Math.round(cbFiniteNum(om.count)));
    pushCsvRow(
      {
        ...om,
        workspace: `(other ${omCount} cost centers)`,
        dominantTier: om.dominantTier ?? 'mixed',
        dominantModel: om.dominantModel ?? 'multiple',
      },
      `(other ${omCount} cost centers)`
    );
  }
  return `${lines.join('\r\n')}\r\n`;
}

export function formatChargebackMarkdown(report) {
  const r = report && typeof report === 'object' ? report : computeChargeback();
  const t = r.totals && typeof r.totals === 'object' ? r.totals : {};
  const rec = r.reconciliation && typeof r.reconciliation === 'object' ? r.reconciliation : {};
  const centers = safeCostCenters(r);
  const safeDays = Math.max(1, Math.round(cbFiniteNum(r.days || CHARGEBACK_DEFAULT_DAYS)));

  const lines = [
    '# AgentRelay AI FinOps Chargeback Statement',
    '',
    `- **Profile:** \`${cbMd(r.profile || CHARGEBACK_DEFAULT_PROFILE)}\` | **Window:** ${safeDays}d | **Workspace Filter:** \`${cbMd(r.workspace || 'all')}\``,
    `- **Allocation Basis:** \`${cbMd(rec.effectiveAllocationBasis || r.allocationBasis || 'spend')}\` | **Shared Overhead:** ${cbUsd(r.overheadUsd)} | **Agency Margin:** ${cbPctStr(r.markupPct)}`,
    `- **Reconciliation:** ${rec.ok ? 'PENNY RECONCILED (`$0.00` delta)' : 'UNRECONCILED'}`,
    `- **Totals:** Direct **${cbUsd(t.directSpendUsd)}** + Overhead **${cbUsd(t.allocatedOverheadUsd)}** + Margin **${cbUsd(t.marginUsd)}** = Billable **${cbUsd(t.billableUsd)}** | Cloud Avoided **${cbUsd(t.avoidedCloudSpendUsd)}** | Net ROI **${cbRoiStr(t.netRoiPct)}**`,
    '',
    '| Cost Center | Requests | Direct Spend | Shared Overhead | Margin | Billable Total | Cloud Avoided | Net ROI | Dominant Tier / Model |',
    '|---|---:|---:|---:|---:|---:|---:|---:|---|',
  ];

  if (!centers.length) {
    lines.push('| _No cost centers in window_ | 0 | $0.00 | $0.00 | $0.00 | $0.00 | $0.00 | +0.0% | - |');
  } else {
    for (const c of centers) {
      lines.push(
        `| ${cbMd(c.workspace || 'default')} | ${Math.max(0, Math.round(cbFiniteNum(c.requests)))} | ${cbUsd(c.directSpendUsd)} | ${cbUsd(c.allocatedOverheadUsd)} | ${cbUsd(c.marginUsd)} | **${cbUsd(c.billableUsd)}** | ${cbUsd(c.avoidedCloudSpendUsd)} | ${cbRoiStr(c.netRoiPct)} | ${cbMd(c.dominantTier || 'local')} / ${cbMd(c.dominantModel || 'unknown')} |`
      );
    }
    if (r.costCentersTruncated) {
      const totalCc = Math.max(centers.length, Math.round(cbFiniteNum(t.totalCostCenters ?? centers.length)));
      const om = r.omittedRollup && typeof r.omittedRollup === 'object' ? r.omittedRollup : null;
      if (om) {
        const omCount = Math.max(1, Math.round(cbFiniteNum(om.count ?? totalCc - centers.length)));
        lines.push(
          `| _(${omCount} other cost centers)_ | ${Math.max(0, Math.round(cbFiniteNum(om.requests)))} | ${cbUsd(om.directSpendUsd ?? centsToUsd(om.directSpendCents))} | ${cbUsd(om.allocatedOverheadUsd ?? centsToUsd(om.allocatedOverheadCents))} | ${cbUsd(om.marginUsd ?? centsToUsd(om.marginCents))} | **${cbUsd(om.billableUsd ?? centsToUsd(om.billableCents))}** | ${cbUsd(om.avoidedCloudSpendUsd)} | ${cbRoiStr(om.netRoiPct)} | mixed / multiple |`
        );
      }
      lines.push('');
      lines.push(
        `> _Truncated to top ${CHARGEBACK_MAX_COST_CENTERS} cost centers (showing ${centers.length} of ${totalCc}; totals reflect all ${totalCc} cost centers)._`
      );
    }
  }

  return `${lines.join('\n')}\n`;
}

/* ------------------------------------------------------------------------- */
/* Standalone Airgapped Dark-Mode Executive SVG HTML Statement               */
/* ------------------------------------------------------------------------- */

export const CHARGEBACK_HTML_CSS = `
:root {
  color-scheme: dark;
  --bg: #070b14;
  --surface: #0f172a;
  --surface-2: #162033;
  --ink: #f1f5f9;
  --muted: #94a3b8;
  --line: #23304a;
  --accent: #38bdf8;
  --green: #34d399;
  --green-soft: rgba(52, 211, 153, 0.16);
  --indigo: #818cf8;
  --indigo-soft: rgba(129, 140, 248, 0.16);
  --amber: #fbbf24;
  --amber-soft: rgba(251, 191, 36, 0.16);
  --red: #f87171;
  --red-soft: rgba(248, 113, 113, 0.16);
  --cyan: #38bdf8;
  --cyan-soft: rgba(56, 189, 248, 0.14);
  --font: system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
  --mono: ui-monospace, "SFMono-Regular", Menlo, Consolas, monospace;
}
* { box-sizing: border-box; }
body { margin: 0; background: var(--bg); color: var(--ink); font: 14px/1.55 var(--font); }
main { max-width: 1120px; margin: 0 auto; padding: 28px 24px 40px; }
header { display: flex; justify-content: space-between; align-items: flex-start; gap: 16px; flex-wrap: wrap; border-bottom: 2px solid var(--accent); padding-bottom: 14px; margin-bottom: 20px; }
h1 { margin: 0 0 4px; font-size: 24px; letter-spacing: -0.02em; }
h2 { margin: 0 0 10px; font-size: 16px; letter-spacing: 0.01em; color: var(--ink); }
.meta { margin: 0; color: var(--muted); font-size: 13px; }
.badges { display: flex; gap: 8px; flex-wrap: wrap; }
.badge { display: inline-block; padding: 3px 10px; border-radius: 999px; font: 800 11.5px/1.5 var(--mono); letter-spacing: 0.05em; border: 1px solid currentColor; }
.b-ok { color: var(--green); background: var(--green-soft); }
.b-info { color: var(--cyan); background: var(--cyan-soft); }
.b-warn { color: var(--amber); background: var(--amber-soft); }
.b-fail { color: var(--red); background: var(--red-soft); }
.b-tier-local { color: var(--green); background: var(--green-soft); }
.b-tier-overflow { color: var(--indigo); background: var(--indigo-soft); }
.b-tier-cloud { color: var(--amber); background: var(--amber-soft); }
section { background: var(--surface); border: 1px solid var(--line); border-radius: 10px; padding: 18px 20px; margin: 0 0 18px; break-inside: avoid; }
.kpis { display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 10px; margin-top: 10px; }
.kpi { background: var(--surface-2); border: 1px solid var(--line); border-radius: 8px; padding: 10px 12px; }
.kpi-label { color: var(--muted); font-size: 11px; text-transform: uppercase; letter-spacing: 0.06em; }
.kpi-value { font: 700 19px/1.3 var(--mono); margin-top: 2px; }
.kpi-note { color: var(--muted); font-size: 12px; margin-top: 2px; }
.chart-wrap { background: var(--surface-2); border: 1px solid var(--line); border-radius: 8px; padding: 14px; }
.chart-title { font-weight: 700; font-size: 13px; margin: 0 0 4px; }
.chart-sub { color: var(--muted); font-size: 12px; margin: 0 0 10px; }
svg.chart { width: 100%; max-width: 1040px; height: auto; display: block; }
.svg-grid { stroke: #23304a; stroke-width: 1; }
.svg-axis { stroke: #475569; stroke-width: 1.2; }
.svg-label { fill: #94a3b8; font-family: ui-monospace, "SFMono-Regular", Menlo, Consolas, monospace; font-size: 11px; }
.svg-val { fill: #e2e8f0; font-family: ui-monospace, "SFMono-Regular", Menlo, Consolas, monospace; font-size: 10.5px; font-weight: 700; }
.bar-direct { fill: #38bdf8; fill-opacity: 0.92; }
.bar-overhead { fill: #818cf8; fill-opacity: 0.9; }
.bar-margin { fill: #fbbf24; fill-opacity: 0.9; }
.legend { display: flex; gap: 14px; flex-wrap: wrap; margin-top: 8px; font-size: 12px; color: var(--muted); }
.leg-item { display: inline-flex; align-items: center; gap: 6px; }
.leg-swatch { display: inline-block; width: 10px; height: 10px; border-radius: 2px; }
.sw-direct { background: #38bdf8; }
.sw-overhead { background: #818cf8; }
.sw-margin { background: #fbbf24; }
table { width: 100%; border-collapse: collapse; margin-top: 10px; font-size: 13px; }
th, td { border-bottom: 1px solid var(--line); padding: 7px 8px; text-align: left; vertical-align: top; }
th { color: var(--muted); font-weight: 600; font-size: 12px; text-transform: uppercase; letter-spacing: 0.04em; }
td.num, th.num { text-align: right; font-family: var(--mono); white-space: nowrap; }
.mono { font-family: var(--mono); font-size: 12px; }
.sub { display: block; color: var(--muted); font-size: 12px; margin-top: 2px; }
footer { color: var(--muted); font-size: 12px; text-align: center; margin-top: 20px; }
@media print {
  :root { color-scheme: light; --bg: #ffffff; --surface: #ffffff; --surface-2: #f8fafc; --ink: #0f172a; --muted: #475569; --line: #cbd5e1; }
  body { font-size: 10.5pt; }
  main { max-width: none; padding: 0; }
}
`;

export const CHARGEBACK_HTML_STYLE_HASH = `sha256-${crypto
  .createHash('sha256')
  .update(CHARGEBACK_HTML_CSS, 'utf8')
  .digest('base64')}`;

export const CHARGEBACK_HTML_CSP = `default-src 'none'; style-src '${CHARGEBACK_HTML_STYLE_HASH}'; img-src 'none'; font-src 'none'; script-src 'none'; connect-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'`;

const ALLOWED_HTML_TIERS = Object.assign(Object.create(null), {
  local: 'local',
  overflow: 'overflow',
  cloud: 'cloud',
});

export const escChargebackHtml = (v) => escHtml(defangUrls(cleanSecretSafe(v)));

const tierBadgeHtml = (tier) => {
  const k = String(tier ?? '').toLowerCase();
  const safe = Object.hasOwn(ALLOWED_HTML_TIERS, k) ? ALLOWED_HTML_TIERS[k] : 'local';
  return `<span class="badge b-tier-${safe}">${escChargebackHtml(safe)}</span>`;
};

const fmtSvgCoord = (n) => (Number.isFinite(n) ? n.toFixed(1) : '0.0');

function renderChargebackStackChartSvg(report) {
  const W = 960;
  const H = 280;
  const padL = 72;
  const padR = 24;
  const padT = 26;
  const padB = 64;
  const plotW = W - padL - padR;
  const plotH = H - padT - padB;

  const centers = safeCostCenters(report).slice(0, 10);
  const maxBillable = centers.reduce((mx, c) => {
    const direct = cbSafeNonNeg(c.directSpendUsd, MAX_BILLABLE_COST_USD);
    const overhead = cbSafeNonNeg(c.allocatedOverheadUsd, MAX_BILLABLE_COST_USD);
    const margin = cbSafeNonNeg(c.marginUsd, MAX_BILLABLE_COST_USD);
    const total = cbSafeNonNeg(c.billableUsd, MAX_BILLABLE_COST_USD);
    return Math.max(mx, total, direct + overhead + margin);
  }, 0);

  const gridLines = [];
  for (let i = 0; i <= 4; i++) {
    const frac = (4 - i) / 4;
    const val = maxBillable > 0 ? maxBillable * frac : 0;
    const y = padT + (plotH * i) / 4;
    gridLines.push(
      `<line class="svg-grid" x1="${fmtSvgCoord(padL)}" y1="${fmtSvgCoord(y)}" x2="${fmtSvgCoord(W - padR)}" y2="${fmtSvgCoord(y)}"/>` +
        `<text class="svg-label" x="${fmtSvgCoord(padL - 8)}" y="${fmtSvgCoord(y + 4)}" text-anchor="end">${escChargebackHtml(cbUsd(val))}</text>`
    );
  }

  const bars = [];
  if (!centers.length || maxBillable <= 0) {
    bars.push(
      `<text class="svg-label" x="${fmtSvgCoord(padL + plotW / 2)}" y="${fmtSvgCoord(padT + plotH / 2)}" text-anchor="middle">No billable cost-center chargeback in this window</text>`
    );
  } else {
    const slotW = plotW / centers.length;
    const barW = Math.max(20, Math.min(64, slotW * 0.58));
    centers.forEach((c, idx) => {
      const direct = cbSafeNonNeg(c.directSpendUsd, MAX_BILLABLE_COST_USD);
      const overhead = cbSafeNonNeg(c.allocatedOverheadUsd, MAX_BILLABLE_COST_USD);
      const margin = cbSafeNonNeg(c.marginUsd, MAX_BILLABLE_COST_USD);
      const total = cbSafeNonNeg(c.billableUsd, MAX_BILLABLE_COST_USD);

      const cx = padL + idx * slotW + slotW / 2;
      const x = cx - barW / 2;
      const baseY = padT + plotH;

      const hDirect = (direct / maxBillable) * plotH;
      const hOverhead = (overhead / maxBillable) * plotH;
      const hMargin = (margin / maxBillable) * plotH;

      let cursorY = baseY;
      const segs = [];
      const pushSeg = (cls, rawH) => {
        if (rawH <= 0) return;
        const avail = Math.max(0, cursorY - padT);
        if (avail <= 0) return;
        const segH = Math.min(avail, Math.max(1.5, rawH));
        cursorY = Math.max(padT, cursorY - segH);
        segs.push(
          `<rect class="${cls}" x="${fmtSvgCoord(x)}" y="${fmtSvgCoord(cursorY)}" width="${fmtSvgCoord(barW)}" height="${fmtSvgCoord(segH)}"/>`
        );
      };
      pushSeg('bar-direct', hDirect);
      pushSeg('bar-overhead', hOverhead);
      pushSeg('bar-margin', hMargin);

      const rawLabel = cbSafeText(c.workspace || 'default');
      const shortLabel = rawLabel.length > 14 ? `${rawLabel.slice(0, 13)}…` : rawLabel;

      bars.push(
        segs.join('') +
          `<text class="svg-val" x="${fmtSvgCoord(cx)}" y="${fmtSvgCoord(Math.max(14, cursorY - 5))}" text-anchor="middle">${escChargebackHtml(cbUsd(total))}</text>` +
          `<text class="svg-label" x="${fmtSvgCoord(cx)}" y="${fmtSvgCoord(H - 22)}" text-anchor="middle">${escChargebackHtml(shortLabel)}</text>`
      );
    });
  }

  return `<svg class="chart" id="chargebackStackChart" viewBox="0 0 ${W} ${H}" role="img" aria-label="Cost-Center Chargeback Stacked Bar Chart showing Direct Spend, Allocated Overhead, and Margin">
${gridLines.join('\n')}
<line class="svg-axis" x1="${fmtSvgCoord(padL)}" y1="${fmtSvgCoord(padT)}" x2="${fmtSvgCoord(padL)}" y2="${fmtSvgCoord(padT + plotH)}"/>
<line class="svg-axis" x1="${fmtSvgCoord(padL)}" y1="${fmtSvgCoord(padT + plotH)}" x2="${fmtSvgCoord(W - padR)}" y2="${fmtSvgCoord(padT + plotH)}"/>
${bars.join('\n')}
</svg>`;
}

/**
 * Standalone, 100% airgapped dark-mode executive SVG HTML Chargeback Statement.
 * Zero <script>, zero on*=, zero inline style=, zero <form>, zero external URLs.
 */
export function formatChargebackHtml(report) {
  const r = report && typeof report === 'object' ? report : computeChargeback();
  const t = r.totals && typeof r.totals === 'object' ? r.totals : {};
  const rec = r.reconciliation && typeof r.reconciliation === 'object' ? r.reconciliation : {};
  const centers = safeCostCenters(r);

  const safeDays = Math.max(1, Math.round(cbFiniteNum(r.days || CHARGEBACK_DEFAULT_DAYS)));
  const safeGenAt = cleanSecretSafe(String(r.generatedAt || '').replace('T', ' ').replace(/\.\d+Z$/, ' UTC'));
  const reconOk = Boolean(rec.ok);
  const effBasis = cbSafeText(rec.effectiveAllocationBasis || r.allocationBasis || 'spend');

  const kpi = (label, value, note = '') =>
    `<div class="kpi"><div class="kpi-label">${escChargebackHtml(label)}</div><div class="kpi-value">${escChargebackHtml(value)}</div>${note ? `<div class="kpi-note">${escChargebackHtml(note)}</div>` : ''}</div>`;

  const centerRowItems = centers.map((c) => {
    const ts = c.tierSpend && typeof c.tierSpend === 'object' ? c.tierSpend : {};
    return (
      `<tr>` +
      `<td class="mono">${escChargebackHtml(c.workspace || 'default')}<span class="sub">${escChargebackHtml(String(Math.max(0, Math.round(cbFiniteNum(c.requests)))))} reqs · ${escChargebackHtml(String(Math.max(0, Math.round(cbFiniteNum(c.totalTokens)))))} tok</span></td>` +
      `<td>${tierBadgeHtml(c.dominantTier)}<span class="sub mono">${escChargebackHtml(c.dominantModel || 'unknown')}</span></td>` +
      `<td class="num">${escChargebackHtml(cbUsd(c.directSpendUsd))}<span class="sub">T2 ${escChargebackHtml(cbUsd(ts.overflowUsd))} · T3 ${escChargebackHtml(cbUsd(ts.cloudUsd))}</span></td>` +
      `<td class="num">${escChargebackHtml(cbUsd(c.allocatedOverheadUsd))}<span class="sub">${escChargebackHtml(cbPctStr(c.overheadSharePct))}</span></td>` +
      `<td class="num">${escChargebackHtml(cbUsd(c.marginUsd))}</td>` +
      `<td class="num"><strong>${escChargebackHtml(cbUsd(c.billableUsd))}</strong><span class="sub">${escChargebackHtml(cbPctStr(c.billableSharePct))}</span></td>` +
      `<td class="num">${escChargebackHtml(cbUsd(c.avoidedCloudSpendUsd))}<span class="sub">ROI ${escChargebackHtml(cbRoiStr(c.netRoiPct))}</span></td>` +
      `</tr>`
    );
  });
  if (r.costCentersTruncated && r.omittedRollup && typeof r.omittedRollup === 'object') {
    const om = r.omittedRollup;
    const omTs = om.tierSpend && typeof om.tierSpend === 'object' ? om.tierSpend : {};
    const omCount = Math.max(1, Math.round(cbFiniteNum(om.count)));
    centerRowItems.push(
      `<tr>` +
        `<td class="mono">${escChargebackHtml(`(other ${omCount} cost centers)`)}<span class="sub">${escChargebackHtml(String(Math.max(0, Math.round(cbFiniteNum(om.requests)))))} reqs · ${escChargebackHtml(String(Math.max(0, Math.round(cbFiniteNum(om.totalTokens ?? om.tokens)))))} tok</span></td>` +
        `<td><span class="badge b-info">rollup</span><span class="sub mono">multiple</span></td>` +
        `<td class="num">${escChargebackHtml(cbUsd(om.directSpendUsd ?? centsToUsd(om.directSpendCents)))}<span class="sub">T2 ${escChargebackHtml(cbUsd(omTs.overflowUsd))} · T3 ${escChargebackHtml(cbUsd(omTs.cloudUsd))}</span></td>` +
        `<td class="num">${escChargebackHtml(cbUsd(om.allocatedOverheadUsd ?? centsToUsd(om.allocatedOverheadCents)))}<span class="sub">${escChargebackHtml(cbPctStr(om.overheadSharePct))}</span></td>` +
        `<td class="num">${escChargebackHtml(cbUsd(om.marginUsd ?? centsToUsd(om.marginCents)))}</td>` +
        `<td class="num"><strong>${escChargebackHtml(cbUsd(om.billableUsd ?? centsToUsd(om.billableCents)))}</strong><span class="sub">${escChargebackHtml(cbPctStr(om.billableSharePct))}</span></td>` +
        `<td class="num">${escChargebackHtml(cbUsd(om.avoidedCloudSpendUsd))}<span class="sub">ROI ${escChargebackHtml(cbRoiStr(om.netRoiPct))}</span></td>` +
        `</tr>`
    );
  }
  const centerRows = centerRowItems.length
    ? centerRowItems.join('\n')
    : '<tr><td colspan="7">No cost-center ledger activity in this window.</td></tr>';

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="${CHARGEBACK_HTML_CSP}">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<meta name="color-scheme" content="dark">
<title>AgentRelay AI FinOps Chargeback Statement · ${escChargebackHtml(r.profile || CHARGEBACK_DEFAULT_PROFILE)}</title>
<style>${CHARGEBACK_HTML_CSS}</style>
</head>
<body>
<main>
<header>
  <div>
    <h1>AgentRelay AI FinOps Chargeback Statement</h1>
    <p class="meta">Profile: ${escChargebackHtml(r.profile || CHARGEBACK_DEFAULT_PROFILE)} · Window: ${escChargebackHtml(String(safeDays))}d · Workspace: ${escChargebackHtml(r.workspace || 'all')} · Basis: ${escChargebackHtml(effBasis)} · Generated ${escChargebackHtml(safeGenAt)}${r.appVersion ? ` · AgentRelay v${escChargebackHtml(r.appVersion)}` : ''}</p>
  </div>
  <div class="badges">
    <span class="badge ${reconOk ? 'b-ok' : 'b-fail'}">${reconOk ? 'PENNY RECONCILED' : 'UNRECONCILED'}</span>
    <span class="badge b-info">BASIS: ${escChargebackHtml(effBasis.toUpperCase())}</span>
    <span class="badge b-ok">AIRGAPPED · 0 EXTERNAL URLS</span>
  </div>
</header>

<section id="summary">
  <h2>Executive Chargeback Summary</h2>
  <p class="meta">Integer-cent Largest-Remainder (Hamilton Method) allocation ensuring exact penny reconciliation across all cost centers.</p>
  <div class="kpis">
    ${kpi('Direct Spend', cbUsd(t.directSpendUsd), `T2 ${cbUsd(t.tierSpend && t.tierSpend.overflowUsd)} · T3 ${cbUsd(t.tierSpend && t.tierSpend.cloudUsd)}`)}
    ${kpi('Shared Overhead', cbUsd(t.allocatedOverheadUsd), `Target ${cbUsd(r.overheadUsd)} · ${effBasis}`)}
    ${kpi('Billable Total', cbUsd(t.billableUsd), `Margin ${cbUsd(t.marginUsd)} (${cbPctStr(r.markupPct)})`)}
    ${kpi('Cloud Avoided', cbUsd(t.avoidedCloudSpendUsd), `Net ROI ${cbRoiStr(t.netRoiPct)}`)}
    ${kpi('Cost Centers', String(Math.max(0, Math.round(cbFiniteNum(t.totalCostCenters ?? centers.length)))), `${Math.max(0, Math.round(cbFiniteNum(t.requests)))} reqs · ${cbPctStr(t.offloadRatePct)} offload`)}
    ${kpi('Reconciliation', reconOk ? 'EXACT $0.00' : 'MISMATCH', `Delta ${Math.round(cbFiniteNum(rec.overheadDeltaCents))}c ovh / ${Math.round(cbFiniteNum(rec.billableDeltaCents))}c bill`)}
  </div>
</section>

<section id="chartSection">
  <h2>Cost-Center Chargeback Composition</h2>
  <div class="chart-wrap">
    <p class="chart-title">Stacked Chargeback Breakdown by Cost Center (Direct Spend + Allocated Overhead + Agency Margin)</p>
    <p class="chart-sub">Top cost centers ranked by Total Billable Chargeback (USD), penny-reconciled using Largest-Remainder integer cents.</p>
    ${renderChargebackStackChartSvg(r)}
    <div class="legend">
      <span class="leg-item"><span class="leg-swatch sw-direct"></span>Direct AI Spend</span>
      <span class="leg-item"><span class="leg-swatch sw-overhead"></span>Allocated Shared Overhead</span>
      <span class="leg-item"><span class="leg-swatch sw-margin"></span>Agency / Managed Margin</span>
    </div>
  </div>
</section>

<section id="costCentersTable">
  <h2>Cost-Center Chargeback Statement (${escChargebackHtml(String(centers.length))} of ${escChargebackHtml(String(Math.max(centers.length, Math.round(cbFiniteNum(t.totalCostCenters ?? centers.length)))))})</h2>
  <table>
    <thead>
      <tr>
        <th scope="col">Cost Center / Workspace</th>
        <th scope="col">Dominant Tier &amp; Model</th>
        <th scope="col" class="num">Direct Spend</th>
        <th scope="col" class="num">Shared Overhead</th>
        <th scope="col" class="num">Margin</th>
        <th scope="col" class="num">Billable Total</th>
        <th scope="col" class="num">Cloud Avoided / ROI</th>
      </tr>
    </thead>
    <tbody>
${centerRows}
    </tbody>
  </table>
</section>

<footer>AgentRelay AI FinOps Chargeback Statement · 100% airgapped standalone HTML · zero JavaScript · zero external requests</footer>
</main>
</body>
</html>
`;
}

/** Convenience wrapper returning `{ report, html }`. */
export function buildChargebackHtmlReport(source, options = {}, runtimeOpts = {}) {
  const report = buildChargebackReport(source, options, runtimeOpts);
  return { report, html: formatChargebackHtml(report) };
}
