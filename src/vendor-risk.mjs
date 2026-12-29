/**
 * v3.6.0 — Deterministic AI FinOps Provider-Concentration (HHI) & Vendor Lock-In Risk Auditor
 * (zero external dependencies, zero network calls, 100% read-only).
 *
 * Analyzes real SQLite ledger rows (opened with `{ readOnly: true }` + `PRAGMA query_only = ON`,
 * bounded <= 250,000 rows, supporting `--days`, `--window`, `--since`, `--until`, `--workspace`,
 * with full `hub.getLedgerVendorRiskRows()` HTTP parity) OR deterministic synthetic profiles
 * (`multi-provider`, `single-vendor-lockin`, `balanced`) for:
 *
 *   1. Provider & Model Herfindahl-Hirschman Index (HHI, `0–10,000`):
 *      - Computed by BOTH request share AND exact BigInt micro-USD spend share:
 *        `< 1,500` Diversified | `1,500–2,500` Moderate | `> 2,500` Concentrated | `> 5,000` Severe Lock-In.
 *      - Reports effective provider count (`10,000 / HHI`), Top-1 provider share %, Top-1 model
 *        share %, and distinct active providers / models / tiers.
 *   2. Independence, Privacy (ZDR) & Portability Posture:
 *      - Tier-1 Local Independence % (share of requests fulfilled with zero cloud dependency).
 *      - Zero-Data-Retention (ZDR) / Privacy Coverage % (local + ZDR-configured overflow vs non-ZDR cloud).
 *      - Portable Fallback Coverage % (self-hosted local + multi-provider open-weights/gateway + fallback-verified).
 *   3. Exact BigInt Penny-Reconciled Spend Breakdown:
 *      - Clamped to `MAX_SAFE_CENTS_MICRO_BIG` so:
 *          `topProviderSpendCents + otherProvidersSpendCents === totalSpendCents`
 *          `portableSpendCents + nonPortableSpendCents === totalSpendCents`
 *        hold to the exact penny (`reconciliationOk: true`).
 *   4. Overall `lockInRiskScore` (`0–100`) & Grade (`DIVERSIFIED` / `MODERATE` / `CONCENTRATED` /
 *      `CRITICAL_LOCKIN`), capped per-provider, per-model, and per-workspace concentration tables
 *      (2,000-key map cap folding overflow into `(other)` + top-50 display with `truncated` flags),
 *      and prioritized vendor-diversification recommendations.
 *   5. All 5 Hardened Renderers:
 *      - `formatVendorRiskText()`, `formatVendorRiskJson()` (`cleanWhitespaceSafe` replacer),
 *        `formatVendorRiskMarkdown()` (`\` -> `\\` before `|` -> `\|` in `safeMdCode`, URL & `www.` defang),
 *        `formatVendorRiskCsv()` (OWASP formula-injection & bidi safe via `src/csv.mjs`),
 *        `formatVendorRiskHtml()` (100% airgapped dark-mode executive SVG HTML report with exact
 *        SHA-256 `<meta>` CSP, inline SVG `#vendorRiskChart` Provider Spend & Request HHI
 *        Concentration Chart with strictly bounded finite coordinates, zero scripts/forms/inline
 *        styles/external URLs).
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { cleanSecretSafe, cleanWhitespaceSafe, INVISIBLE_FORMAT_RE } from './anomalies.mjs';
import { isFormulaLike } from './csv.mjs';
import { defangUrls, escHtml } from './report-html.mjs';
import { DEFAULT_BUDGET } from './router.mjs';

export const VENDOR_RISK_FORMAT = 'agentrelay-vendor-risk';
export const VENDOR_RISK_SCHEMA_VERSION = 1;
export const VENDOR_RISK_MIN_DAYS = 1;
export const VENDOR_RISK_MAX_DAYS = 90;
export const VENDOR_RISK_DEFAULT_DAYS = 30;
export const VENDOR_RISK_MAX_SPAN_DAYS = 366;
export const VENDOR_RISK_MAX_ROWS = 250_000;
export const VENDOR_RISK_MAX_BUCKETS = 50;
export const VENDOR_RISK_MAX_WORKSPACE_LENGTH = 128;
export const VENDOR_RISK_MAX_PROVIDER_LENGTH = 64;
export const VENDOR_RISK_MAX_QUERY_PARAMS = 16;
export const VENDOR_RISK_MAX_PARAM_VALUE_LEN = 256;

export const VENDOR_RISK_MIN_MAX_PROVIDER_SHARE = 10;
export const VENDOR_RISK_MAX_MAX_PROVIDER_SHARE = 100;
export const VENDOR_RISK_DEFAULT_MAX_PROVIDER_SHARE = 60;

export const VENDOR_RISK_MIN_MAX_HHI = 1_000;
export const VENDOR_RISK_MAX_MAX_HHI = 10_000;
export const VENDOR_RISK_DEFAULT_MAX_HHI = 3_500;

export const VENDOR_RISK_PROFILES = Object.freeze([
  'ledger',
  'multi-provider',
  'single-vendor-lockin',
  'balanced',
]);
export const VENDOR_RISK_DEFAULT_PROFILE = 'ledger';

export const VENDOR_RISK_GRADES = Object.freeze([
  'DIVERSIFIED',
  'MODERATE',
  'CONCENTRATED',
  'CRITICAL_LOCKIN',
]);
export const VENDOR_RISK_HHI_BANDS = Object.freeze([
  'DIVERSIFIED',
  'MODERATE',
  'CONCENTRATED',
  'SEVERE_LOCKIN',
]);
export const VENDOR_RISK_PRIORITIES = Object.freeze(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']);
export const VENDOR_RISK_TIERS = Object.freeze(['local', 'overflow', 'cloud']);

export const VENDOR_RISK_QUERY_PARAMS = Object.freeze([
  'days',
  'window',
  'since',
  'until',
  'profile',
  'workspace',
  'maxProviderShare',
  'maxHhi',
]);

const DAY_MS = 86_400_000;
const MINUTE_MS = 60_000;
const MAX_ENTRY_COST_USD = 1e9;
const MAX_ENTRY_MICRO_BIG = BigInt(MAX_ENTRY_COST_USD) * 1_000_000n;
const MAX_SAFE_CENTS_MICRO_BIG = BigInt(Number.MAX_SAFE_INTEGER) * 10_000n;
const MAX_BUCKET_MAP_KEYS = 2_000;
const OTHER_BUCKET_KEY = '(other)';
const BUCKET_META = Symbol('vendorRiskBucketMeta');
const MAX_TOTAL_COST_USD = MAX_ENTRY_COST_USD * VENDOR_RISK_MAX_ROWS;
const MAX_ENTRY_TOKENS = 1e12;
const MAX_SAFE_DATE_MS = 8.64e15;
const MAX_MODEL_LEN = 128;

// eslint-disable-next-line no-control-regex
const VR_CONTROL_CHARS_RE = /[\u0000-\u001f\u007f-\u009f\u00ad\u034f\u061c\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff]/;
const STRICT_INT_RE = /^\s*-?\d+\s*$/;
const STRICT_DEC_RE = /^\s*\d+(?:\.\d+)?\s*$/;
const WINDOW_STR_RE = /^\s*(\d+)(?:d|days?)?\s*$/i;
const PROVIDER_SLUG_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/;
const ISO_DATE_ONLY_RE = /^\d{4}-\d{2}-\d{2}$/;
const ISO_DATETIME_RE =
  /^\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d{1,6})?)?(?:Z|[+-]\d{2}:\d{2})?)?$/;

const TIER_ALIASES = Object.assign(Object.create(null), {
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

const PROVIDER_ALIASES = Object.assign(Object.create(null), {
  openai: 'openai',
  chatgpt: 'openai',
  anthropic: 'anthropic',
  claude: 'anthropic',
  google: 'google',
  gemini: 'google',
  vertex: 'google',
  'google-ai': 'google',
  openrouter: 'openrouter',
  'open-router': 'openrouter',
  'lm-studio': 'local',
  'lm-studio-local': 'local',
  lmstudio: 'local',
  ollama: 'local',
  local: 'local',
  mistral: 'mistral',
  together: 'together',
  'together-ai': 'together',
  groq: 'groq',
  fireworks: 'fireworks',
  bedrock: 'bedrock',
  azure: 'azure',
  cohere: 'cohere',
  deepseek: 'deepseek',
});

const DEFAULT_MODEL_BY_TIER = Object.assign(Object.create(null), {
  local: 'qwen3.5-9b',
  overflow: 'qwen/qwen4-35b-a3b',
  cloud: 'claude-sonnet-4',
});

const PORTABLE_GATEWAY_PROVIDERS = Object.assign(Object.create(null), {
  local: true,
  openrouter: true,
  together: true,
  groq: true,
  fireworks: true,
});

const OPEN_WEIGHTS_MODEL_RE =
  /(?:^|\/)(?:qwen|deepseek|llama|mistral|mixtral|gemma|phi[-_0-9]|yi[-_]|command-r|granite|starcoder|codellama)/i;

const badRequest = (message) => Object.assign(new Error(message), { statusCode: 400 });
const isBlank = (v) => v === undefined || v === null || v === '';
const cmpStr = (a, b) => (a < b ? -1 : a > b ? 1 : 0);

const finiteNum = (n) => {
  const v = Number(n);
  return Number.isFinite(v) ? v : 0;
};

const safeNonNeg = (v, max = Infinity) => {
  const n = Number(v);
  if (!Number.isFinite(n) || n <= 0) return 0;
  return Number.isFinite(max) ? Math.min(n, max) : n;
};

const round6 = (n) => {
  const v = finiteNum(n);
  const scaled = v * 1e6;
  return Number.isFinite(scaled) ? Math.round(scaled) / 1e6 : 0;
};

const round2 = (n) => {
  const v = finiteNum(n);
  const scaled = v * 100;
  return Number.isFinite(scaled) ? Math.round(scaled) / 100 : 0;
};

const pct = (part, whole) =>
  Number.isFinite(part) && Number.isFinite(whole) && whole > 0
    ? round2(Math.min(100, Math.max(0, (part / whole) * 100)))
    : 0;

const pctBig = (partBig, wholeBig) => {
  if (wholeBig <= 0n || partBig <= 0n) return 0;
  const scaled = (partBig * 10_000n + wholeBig / 2n) / wholeBig;
  const n = Number(scaled) / 100;
  return Number.isFinite(n) ? round2(Math.max(0, Math.min(100, n))) : 0;
};

const microBigToCentsBig = (microBig) => {
  if (microBig >= 0n) return (microBig + 5_000n) / 10_000n;
  return -((-microBig + 5_000n) / 10_000n);
};

const centsBigToUsd = (centsBig) => Number(centsBig) / 100;

function clampBig(val, minBig, maxBig) {
  if (val < minBig) return minBig;
  if (val > maxBig) return maxBig;
  return val;
}

function resolveSafeNowMs(rawNow, days) {
  if (rawNow === null || rawNow === undefined || rawNow === '' || typeof rawNow === 'boolean') {
    return Date.now();
  }
  const n = Number(rawNow);
  const minNow = -MAX_SAFE_DATE_MS + days * DAY_MS;
  return Number.isFinite(n) && n >= minNow && n <= MAX_SAFE_DATE_MS ? n : Date.now();
}

/**
 * Normalize whitespace delimiters -> strip ANSI/C1/control/invisible-format & scrub secrets/URL credentials BEFORE truncation.
 */
export function sanitizeVendorRiskLabel(value, maxLen = VENDOR_RISK_MAX_WORKSPACE_LENGTH, fallback = 'default') {
  const cleaned = cleanWhitespaceSafe(value)
    .trim()
    .slice(0, maxLen)
    .trim();
  return cleaned || fallback;
}

/* ------------------------------------------------------------------------- */
/* HHI (Herfindahl-Hirschman Index) Exact Deterministic Primitives           */
/* ------------------------------------------------------------------------- */

/**
 * Classify a Herfindahl-Hirschman Index (`0–10,000`) into standard FinOps / antitrust concentration bands:
 *   - `< 1,500`       : `DIVERSIFIED`
 *   - `1,500 – 2,500` : `MODERATE`
 *   - `2,501 – 5,000` : `CONCENTRATED`
 *   - `> 5,000`       : `SEVERE_LOCKIN`
 */
export function classifyHhiBand(hhi) {
  const v = Math.max(0, Math.min(10_000, Math.round(finiteNum(hhi))));
  if (v < 1_500) return 'DIVERSIFIED';
  if (v <= 2_500) return 'MODERATE';
  if (v <= 5_000) return 'CONCENTRATED';
  return 'SEVERE_LOCKIN';
}

/**
 * Compute exact integer HHI (`0–10,000`) from an array of non-negative numeric or BigInt weights.
 * Formula: `round(10000 * sum(w_i^2) / (sum(w_i))^2)` using exact BigInt arithmetic (zero float drift).
 * Skips booleans/non-finite/non-positive entries and scales fractional positive finite float arrays cleanly.
 */
export function computeHhi(weights) {
  if (!Array.isArray(weights) || weights.length === 0) return 0;
  const bigWeights = [];
  const numWeights = [];
  let hasFractional = false;
  let maxNum = 0;

  for (const raw of weights) {
    if (raw === null || raw === undefined || typeof raw === 'boolean' || typeof raw === 'symbol') {
      continue;
    }
    if (typeof raw === 'bigint') {
      if (raw > 0n) bigWeights.push(raw);
      continue;
    }
    const n = Number(raw);
    if (!Number.isFinite(n) || n <= 0) continue;
    numWeights.push(n);
    if (!Number.isInteger(n)) hasFractional = true;
    if (n > maxNum) maxNum = n;
  }

  let total = 0n;
  let sumSq = 0n;
  if (!hasFractional) {
    for (const w of bigWeights) {
      total += w;
      sumSq += w * w;
    }
    for (const n of numWeights) {
      const w = BigInt(Math.round(n));
      if (w <= 0n) continue;
      total += w;
      sumSq += w * w;
    }
  } else if (bigWeights.length === 0 && maxNum > 0) {
    // Normalize fractional float weights relative to maxNum so sub-unit/tiny floats never round to 0
    for (const n of numWeights) {
      const w = BigInt(Math.round((n / maxNum) * 1e12));
      if (w <= 0n) continue;
      total += w;
      sumSq += w * w;
    }
  } else {
    const MIXED_SCALE_BIG = 1_000_000_000n;
    for (const bw of bigWeights) {
      const w = bw * MIXED_SCALE_BIG;
      total += w;
      sumSq += w * w;
    }
    for (const n of numWeights) {
      const w = BigInt(Math.round(n * 1e9));
      if (w <= 0n) continue;
      total += w;
      sumSq += w * w;
    }
  }

  if (total <= 0n) return 0;
  const denom = total * total;
  const hhiBig = (sumSq * 10_000n + denom / 2n) / denom;
  return Math.max(0, Math.min(10_000, Number(hhiBig)));
}

function computeHhiFromKnownAndTail(knownWeightsBig, totalWeightBig, tailSumSqBig = 0n) {
  if (totalWeightBig <= 0n) return 0;
  let sumSq = tailSumSqBig > 0n ? tailSumSqBig : 0n;
  for (const w of knownWeightsBig) {
    if (w > 0n) sumSq += w * w;
  }
  const denom = totalWeightBig * totalWeightBig;
  const hhiBig = (sumSq * 10_000n + denom / 2n) / denom;
  return Math.max(0, Math.min(10_000, Number(hhiBig)));
}

function hhiShareContribution(partBig, totalBig) {
  if (totalBig <= 0n || partBig <= 0n) return 0;
  const denom = totalBig * totalBig;
  const contrib = (partBig * partBig * 10_000n + denom / 2n) / denom;
  return Math.max(0, Math.min(10_000, Number(contrib)));
}

function hhiTailContribution(tailSumSqBig, totalBig) {
  if (totalBig <= 0n || tailSumSqBig <= 0n) return 0;
  const denom = totalBig * totalBig;
  const contrib = (tailSumSqBig * 10_000n + denom / 2n) / denom;
  return Math.max(0, Math.min(10_000, Number(contrib)));
}

/* ------------------------------------------------------------------------- */
/* Strict Option Validation & Query Allowlist                                */
/* ------------------------------------------------------------------------- */

function parseVrDays(val, fieldName = 'days') {
  if (isBlank(val)) return null;
  if (typeof val === 'boolean') {
    throw badRequest(`${fieldName} must be a whole number between ${VENDOR_RISK_MIN_DAYS} and ${VENDOR_RISK_MAX_DAYS}`);
  }
  const n =
    typeof val === 'number'
      ? val
      : typeof val === 'string' && STRICT_INT_RE.test(val)
        ? Number(val)
        : NaN;
  if (!Number.isInteger(n) || n < VENDOR_RISK_MIN_DAYS || n > VENDOR_RISK_MAX_DAYS) {
    throw badRequest(`${fieldName} must be a whole number between ${VENDOR_RISK_MIN_DAYS} and ${VENDOR_RISK_MAX_DAYS}`);
  }
  return n;
}

function parseVrWindow(val) {
  if (isBlank(val)) return null;
  if (typeof val === 'boolean') {
    throw badRequest(
      `window must be between ${VENDOR_RISK_MIN_DAYS} and ${VENDOR_RISK_MAX_DAYS} days (e.g. 30 or 30d)`
    );
  }
  if (typeof val === 'number') {
    return parseVrDays(val, 'window');
  }
  if (typeof val !== 'string') {
    throw badRequest(
      `window must be between ${VENDOR_RISK_MIN_DAYS} and ${VENDOR_RISK_MAX_DAYS} days (e.g. 30 or 30d)`
    );
  }
  const m = val.match(WINDOW_STR_RE);
  if (!m) {
    throw badRequest(
      `window must be between ${VENDOR_RISK_MIN_DAYS} and ${VENDOR_RISK_MAX_DAYS} days (e.g. 30 or 30d)`
    );
  }
  const n = Number(m[1]);
  if (!Number.isInteger(n) || n < VENDOR_RISK_MIN_DAYS || n > VENDOR_RISK_MAX_DAYS) {
    throw badRequest(
      `window must be between ${VENDOR_RISK_MIN_DAYS} and ${VENDOR_RISK_MAX_DAYS} days (e.g. 30 or 30d)`
    );
  }
  return n;
}

function parseVrIsoTimestamp(val, fieldName, isEndBoundary = false) {
  if (isBlank(val)) return null;
  if (typeof val !== 'string') {
    throw badRequest(`${fieldName} must be an ISO-8601 date or timestamp`);
  }
  const trimmed = val.trim();
  if (!trimmed || trimmed.length > 64 || VR_CONTROL_CHARS_RE.test(trimmed)) {
    throw badRequest(`${fieldName} must be a valid ISO-8601 date or timestamp`);
  }
  if (!ISO_DATETIME_RE.test(trimmed)) {
    throw badRequest(`${fieldName} must be a valid ISO-8601 date or timestamp (YYYY-MM-DD or ISO-8601)`);
  }
  let isoStr = trimmed.replace(' ', 'T');
  if (ISO_DATE_ONLY_RE.test(trimmed)) {
    isoStr = isEndBoundary ? `${trimmed}T23:59:59.999Z` : `${trimmed}T00:00:00.000Z`;
  } else if (!/(?:Z|[+-]\d{2}:\d{2})$/i.test(trimmed)) {
    isoStr = `${isoStr}Z`;
  }
  const year = Number(trimmed.slice(0, 4));
  const month = Number(trimmed.slice(5, 7));
  const day = Number(trimmed.slice(8, 10));
  const checkDate = new Date(Date.UTC(year, month - 1, day));
  if (
    month < 1 ||
    month > 12 ||
    day < 1 ||
    day > 31 ||
    checkDate.getUTCFullYear() !== year ||
    checkDate.getUTCMonth() !== month - 1 ||
    checkDate.getUTCDate() !== day
  ) {
    throw badRequest(`${fieldName} must be a valid calendar date`);
  }
  const ms = Date.parse(isoStr);
  if (!Number.isFinite(ms) || Math.abs(ms) > MAX_SAFE_DATE_MS) {
    throw badRequest(`${fieldName} must be a valid calendar date`);
  }
  return { ms, iso: new Date(ms).toISOString() };
}

function parseVrProfile(val) {
  if (isBlank(val)) return VENDOR_RISK_DEFAULT_PROFILE;
  if (typeof val !== 'string') {
    throw badRequest(`profile must be one of: ${VENDOR_RISK_PROFILES.join(', ')}`);
  }
  const norm = val.trim().toLowerCase();
  if (!VENDOR_RISK_PROFILES.includes(norm)) {
    throw badRequest(`profile must be one of: ${VENDOR_RISK_PROFILES.join(', ')}`);
  }
  return norm;
}

function parseVrWorkspace(val) {
  if (isBlank(val)) return null;
  if (typeof val !== 'string') throw badRequest('workspace must be a string');
  if (val.length > VENDOR_RISK_MAX_WORKSPACE_LENGTH) {
    throw badRequest(`workspace must be ${VENDOR_RISK_MAX_WORKSPACE_LENGTH} characters or fewer`);
  }
  if (VR_CONTROL_CHARS_RE.test(val)) {
    throw badRequest('workspace must contain printable characters only');
  }
  const trimmed = val.trim();
  if (!trimmed || trimmed.toLowerCase() === 'all') return null;
  return trimmed;
}

function parseMaxProviderShare(val) {
  if (isBlank(val)) return VENDOR_RISK_DEFAULT_MAX_PROVIDER_SHARE;
  if (typeof val === 'boolean') {
    throw badRequest(
      `maxProviderShare must be a number between ${VENDOR_RISK_MIN_MAX_PROVIDER_SHARE} and ${VENDOR_RISK_MAX_MAX_PROVIDER_SHARE}`
    );
  }
  const n =
    typeof val === 'number'
      ? val
      : typeof val === 'string' && STRICT_DEC_RE.test(val)
        ? Number(val)
        : NaN;
  if (
    !Number.isFinite(n) ||
    n < VENDOR_RISK_MIN_MAX_PROVIDER_SHARE ||
    n > VENDOR_RISK_MAX_MAX_PROVIDER_SHARE
  ) {
    throw badRequest(
      `maxProviderShare must be a number between ${VENDOR_RISK_MIN_MAX_PROVIDER_SHARE} and ${VENDOR_RISK_MAX_MAX_PROVIDER_SHARE}`
    );
  }
  return round2(n);
}

function parseMaxHhi(val) {
  if (isBlank(val)) return VENDOR_RISK_DEFAULT_MAX_HHI;
  if (typeof val === 'boolean') {
    throw badRequest(`maxHhi must be a whole number between ${VENDOR_RISK_MIN_MAX_HHI} and ${VENDOR_RISK_MAX_MAX_HHI}`);
  }
  const n =
    typeof val === 'number'
      ? val
      : typeof val === 'string' && STRICT_INT_RE.test(val)
        ? Number(val)
        : NaN;
  if (!Number.isInteger(n) || n < VENDOR_RISK_MIN_MAX_HHI || n > VENDOR_RISK_MAX_MAX_HHI) {
    throw badRequest(`maxHhi must be a whole number between ${VENDOR_RISK_MIN_MAX_HHI} and ${VENDOR_RISK_MAX_MAX_HHI}`);
  }
  return n;
}

/**
 * Validate & normalize v3.6.0 vendor-risk options.
 * Throws Error with `statusCode: 400` on invalid input (never reflects untrusted input).
 */
export function normalizeVendorRiskOptions({
  days,
  window: windowVal,
  since,
  until,
  profile,
  workspace,
  maxProviderShare,
  maxHhi,
} = {}) {
  const parsedDays = parseVrDays(days, 'days');
  const parsedWindow = parseVrWindow(windowVal);
  if (parsedDays !== null && parsedWindow !== null) {
    throw badRequest('specify either days or window, not both');
  }
  const resolvedDays = parsedDays ?? parsedWindow ?? VENDOR_RISK_DEFAULT_DAYS;

  const parsedSince = parseVrIsoTimestamp(since, 'since', false);
  const parsedUntil = parseVrIsoTimestamp(until, 'until', true);
  if (parsedSince && parsedUntil) {
    if (parsedSince.ms > parsedUntil.ms) {
      throw badRequest('since must be earlier than or equal to until');
    }
    if (parsedUntil.ms - parsedSince.ms > VENDOR_RISK_MAX_SPAN_DAYS * DAY_MS) {
      throw badRequest(`time range between since and until must not exceed ${VENDOR_RISK_MAX_SPAN_DAYS} days`);
    }
  }

  return {
    days: resolvedDays,
    since: parsedSince ? parsedSince.iso : null,
    until: parsedUntil ? parsedUntil.iso : null,
    sinceMs: parsedSince ? parsedSince.ms : null,
    untilMs: parsedUntil ? parsedUntil.ms : null,
    profile: parseVrProfile(profile),
    workspace: parseVrWorkspace(workspace),
    maxProviderShare: parseMaxProviderShare(maxProviderShare),
    maxHhi: parseMaxHhi(maxHhi),
  };
}

/**
 * Strict query allowlist for GET /api/vendor-risk.
 * Caps param count & lengths; rejects unknown, duplicate, prototype, blank (non-workspace),
 * and out-of-bounds params with HTTP 400 (never reflects untrusted input).
 */
export function parseVendorRiskQuery(searchParams) {
  const keys = Array.from(searchParams.keys());
  if (keys.length > VENDOR_RISK_MAX_QUERY_PARAMS) {
    throw badRequest(`too many query parameters (max ${VENDOR_RISK_MAX_QUERY_PARAMS})`);
  }
  const raw = Object.create(null);
  for (const name of new Set(keys)) {
    if (!VENDOR_RISK_QUERY_PARAMS.includes(name)) {
      throw badRequest(`unknown query parameter (allowed: ${VENDOR_RISK_QUERY_PARAMS.join(', ')})`);
    }
    if (searchParams.getAll(name).length > 1) {
      throw badRequest(`${name} may only be given once`);
    }
    const val = searchParams.get(name);
    if (val !== null && String(val).length > VENDOR_RISK_MAX_PARAM_VALUE_LEN) {
      throw badRequest(`${name} exceeds maximum length`);
    }
    if (name !== 'workspace' && (val === null || !String(val).trim())) {
      throw badRequest(`${name} must not be blank`);
    }
    raw[name] = val;
  }
  return normalizeVendorRiskOptions(raw);
}

/* ------------------------------------------------------------------------- */
/* Provider Normalization & Deterministic Synthetic Profiles                 */
/* ------------------------------------------------------------------------- */

function normalizeProviderForRow(rawProvider, model, tier) {
  const cleanedProv = sanitizeVendorRiskLabel(rawProvider || '', VENDOR_RISK_MAX_PROVIDER_LENGTH, '').toLowerCase();
  if (cleanedProv && Object.hasOwn(PROVIDER_ALIASES, cleanedProv)) {
    return PROVIDER_ALIASES[cleanedProv];
  }
  const m = String(model || '').toLowerCase();
  if (/claude|anthropic/.test(m)) return 'anthropic';
  if (/^(gpt-|o1\b|o3\b|o4\b|chatgpt)|openai/.test(m)) return 'openai';
  if (/gemini|google/.test(m)) return 'google';
  if (/openrouter|^qwen\/|^deepseek\//.test(m)) return 'openrouter';
  if (cleanedProv && PROVIDER_SLUG_RE.test(cleanedProv) && cleanedProv !== 'custom' && cleanedProv !== 'unknown') {
    if (cleanedProv !== '__proto__' && cleanedProv !== 'constructor' && cleanedProv !== 'prototype') {
      return cleanedProv;
    }
  }
  if (tier === 'local') return 'local';
  if (tier === 'overflow') return 'openrouter';
  return 'anthropic';
}

function parseOptionalBool(raw) {
  if (raw === true || raw === 1 || raw === '1') return true;
  if (raw === false || raw === 0 || raw === '0') return false;
  if (typeof raw === 'string') {
    const s = raw.trim().toLowerCase();
    if (s === 'true' || s === 'yes') return true;
    if (s === 'false' || s === 'no') return false;
  }
  return null;
}

/**
 * Generate deterministic synthetic ledger rows across `days` for
 * `balanced`, `multi-provider`, or `single-vendor-lockin`.
 */
export function generateSyntheticVendorRiskRows(
  profile,
  { days = VENDOR_RISK_DEFAULT_DAYS, nowMs = Date.now() } = {}
) {
  const spanDays = Math.max(
    VENDOR_RISK_MIN_DAYS,
    Math.min(VENDOR_RISK_MAX_DAYS, Math.round(finiteNum(days) || VENDOR_RISK_DEFAULT_DAYS))
  );
  const safeNow = resolveSafeNowMs(nowMs, spanDays);

  if (profile !== 'multi-provider' && profile !== 'single-vendor-lockin' && profile !== 'balanced') {
    return [];
  }

  const rows = [];
  const cloudInRate = DEFAULT_BUDGET.cloudInputPerM / 1e6;
  const cloudOutRate = DEFAULT_BUDGET.cloudOutputPerM / 1e6;
  const estCloud = (inTok, outTok) => round6(inTok * cloudInRate + outTok * cloudOutRate);

  const pushRow = (w, ts) => {
    if (ts < safeNow - spanDays * DAY_MS || ts > safeNow) return;
    const baseUsd = Math.max(w.cost, estCloud(w.inTok, w.outTok));
    rows.push({
      workspace: w.ws,
      tier: w.tier,
      provider: w.provider,
      model: w.model,
      taskType: w.taskType || 'general',
      inputTokens: w.inTok,
      outputTokens: w.outTok,
      actualCostUsd: round6(w.cost),
      estimatedCloudCostUsd: round6(baseUsd),
      fallbackUsed: Boolean(w.fallbackUsed),
      zdr: w.zdr,
      portable: w.portable,
      createdAt: ts,
    });
  };

  const sampleDays = Math.min(spanDays, 14);

  if (profile === 'balanced') {
    // 8 diversified providers (1 local + 7 balanced paid providers):
    // Provider Request HHI ~1390 (<1500 DIVERSIFIED), Provider Spend HHI ~1435 (<1500 DIVERSIFIED),
    // Top-1 Provider Share ~20% (<= 60%), Local Independence 20%, ZDR 70%, Portable 70% -> DIVERSIFIED!
    const workload = [
      { ws: 'core-api', tier: 'local', provider: 'lm-studio', model: 'qwen3.5-9b', taskType: 'routine', inTok: 1500, outTok: 240, cost: 0, zdr: true, portable: true },
      { ws: 'docs-etl', tier: 'local', provider: 'ollama', model: 'qwen3.5-9b', taskType: 'draft', inTok: 1400, outTok: 220, cost: 0, zdr: true, portable: true },
      { ws: 'docs-etl', tier: 'overflow', provider: 'openrouter', model: 'qwen/qwen4-35b-a3b', taskType: 'extract', inTok: 6200, outTok: 850, cost: 0.0040, zdr: true, portable: true },
      { ws: 'analytics', tier: 'overflow', provider: 'together', model: 'deepseek-v3.2', taskType: 'analysis', inTok: 5800, outTok: 800, cost: 0.0040, zdr: true, portable: true },
      { ws: 'core-api', tier: 'overflow', provider: 'groq', model: 'llama-3.3-70b', taskType: 'classify', inTok: 4200, outTok: 500, cost: 0.0038, zdr: true, portable: true },
      { ws: 'web-app', tier: 'overflow', provider: 'fireworks', model: 'qwen-2.5-72b', taskType: 'summarize', inTok: 5100, outTok: 650, cost: 0.0039, zdr: true, portable: true },
      { ws: 'bid-intake', tier: 'overflow', provider: 'mistral', model: 'mistral-large', taskType: 'review', inTok: 4900, outTok: 700, cost: 0.0041, zdr: true, portable: true },
      { ws: 'core-api', tier: 'cloud', provider: 'anthropic', model: 'claude-sonnet-4', taskType: 'code', inTok: 4100, outTok: 720, cost: 0.0045, zdr: false, portable: false },
      { ws: 'web-app', tier: 'cloud', provider: 'openai', model: 'gpt-4o', taskType: 'code', inTok: 4000, outTok: 700, cost: 0.0044, zdr: false, portable: false },
      { ws: 'analytics', tier: 'cloud', provider: 'google', model: 'gemini-2.5-pro', taskType: 'analysis', inTok: 4300, outTok: 680, cost: 0.0043, zdr: false, portable: false },
    ];
    for (let d = sampleDays - 1; d >= 0; d--) {
      const anchor = safeNow - d * DAY_MS - 15 * MINUTE_MS;
      workload.forEach((w, idx) => {
        pushRow(w, anchor - idx * 35 * MINUTE_MS);
      });
    }
    return rows;
  }

  if (profile === 'multi-provider') {
    // Realistic 3-tier fleet across 5 providers, with Anthropic carrying ~55% of spend -> CONCENTRATED
    // Request HHI ~2400 (MODERATE), Spend HHI ~3775 (CONCENTRATED), Local 30%, ZDR 50%, Portable 50%
    const workload = [
      { ws: 'core-api', tier: 'local', provider: 'lm-studio', model: 'qwen3.5-9b', taskType: 'routine', inTok: 1600, outTok: 250, cost: 0 },
      { ws: 'web-app', tier: 'local', provider: 'lm-studio', model: 'qwen3.5-9b', taskType: 'draft', inTok: 1450, outTok: 210, cost: 0 },
      { ws: 'docs-etl', tier: 'local', provider: 'ollama', model: 'qwen3.5-9b', taskType: 'cleanup', inTok: 1350, outTok: 190, cost: 0 },
      { ws: 'docs-etl', tier: 'overflow', provider: 'openrouter', model: 'qwen/qwen4-35b-a3b', taskType: 'extract', inTok: 8400, outTok: 1000, cost: 0.0025 },
      { ws: 'analytics', tier: 'overflow', provider: 'openrouter', model: 'deepseek/deepseek-v3.2', taskType: 'analysis', inTok: 6200, outTok: 900, cost: 0.0035 },
      { ws: 'core-api', tier: 'cloud', provider: 'anthropic', model: 'claude-sonnet-4', taskType: 'code', inTok: 5400, outTok: 950, cost: 0.0110 },
      { ws: 'bid-intake', tier: 'cloud', provider: 'anthropic', model: 'claude-opus-4', taskType: 'review', inTok: 9200, outTok: 1200, cost: 0.0180 },
      { ws: 'web-app', tier: 'cloud', provider: 'openai', model: 'gpt-4o', taskType: 'code', inTok: 5200, outTok: 850, cost: 0.0085 },
      { ws: 'analytics', tier: 'cloud', provider: 'openai', model: 'gpt-4o-mini', taskType: 'classify', inTok: 3900, outTok: 500, cost: 0.0035 },
      { ws: 'ops-rag', tier: 'cloud', provider: 'google', model: 'gemini-2.5-pro', taskType: 'summarize', inTok: 7100, outTok: 800, cost: 0.0060 },
    ];
    for (let d = sampleDays - 1; d >= 0; d--) {
      const anchor = safeNow - d * DAY_MS - 18 * MINUTE_MS;
      workload.forEach((w, idx) => {
        pushRow(w, anchor - idx * 35 * MINUTE_MS);
      });
    }
    return rows;
  }

  // profile === 'single-vendor-lockin'
  // Severe single-vendor proprietary cloud lock-in: 90% requests & >97% spend on OpenAI proprietary models,
  // tiny 5% local + 5% overflow -> HHI > 8000 (SEVERE_LOCKIN), lockInRiskScore >= 90 -> CRITICAL_LOCKIN!
  const workload = [
    { ws: 'agent-swarm', tier: 'cloud', provider: 'openai', model: 'gpt-4o', taskType: 'routine', inTok: 12000, outTok: 1200, cost: 0.045 },
    { ws: 'agent-swarm', tier: 'cloud', provider: 'openai', model: 'o3-pro', taskType: 'reasoning', inTok: 16000, outTok: 1800, cost: 0.095 },
    { ws: 'bid-intake', tier: 'cloud', provider: 'openai', model: 'gpt-4o', taskType: 'extract', inTok: 11000, outTok: 900, cost: 0.042 },
    { ws: 'bid-intake', tier: 'cloud', provider: 'openai', model: 'gpt-4o', taskType: 'review', inTok: 13500, outTok: 1100, cost: 0.052 },
    { ws: 'core-api', tier: 'cloud', provider: 'openai', model: 'gpt-4o', taskType: 'code', inTok: 9800, outTok: 1000, cost: 0.038 },
    { ws: 'core-api', tier: 'cloud', provider: 'openai', model: 'o3-pro', taskType: 'code', inTok: 14000, outTok: 1500, cost: 0.082 },
    { ws: 'web-app', tier: 'cloud', provider: 'openai', model: 'gpt-4o', taskType: 'draft', inTok: 8200, outTok: 800, cost: 0.032 },
    { ws: 'ops-rag', tier: 'cloud', provider: 'openai', model: 'gpt-4o', taskType: 'summarize', inTok: 10500, outTok: 950, cost: 0.040 },
    { ws: 'ops-rag', tier: 'cloud', provider: 'openai', model: 'gpt-4o', taskType: 'classify', inTok: 7600, outTok: 650, cost: 0.029 },
    { ws: 'analytics', tier: 'cloud', provider: 'openai', model: 'o3-pro', taskType: 'analysis', inTok: 15000, outTok: 1400, cost: 0.088 },
    { ws: 'analytics', tier: 'cloud', provider: 'openai', model: 'gpt-4o', taskType: 'analysis', inTok: 9000, outTok: 850, cost: 0.035 },
    { ws: 'docs-etl', tier: 'cloud', provider: 'openai', model: 'gpt-4o', taskType: 'extract', inTok: 11500, outTok: 1000, cost: 0.044 },
    { ws: 'docs-etl', tier: 'cloud', provider: 'openai', model: 'gpt-4o', taskType: 'draft', inTok: 8800, outTok: 750, cost: 0.034 },
    { ws: 'web-app', tier: 'cloud', provider: 'openai', model: 'gpt-4o', taskType: 'routine', inTok: 7200, outTok: 600, cost: 0.028 },
    { ws: 'core-api', tier: 'cloud', provider: 'openai', model: 'gpt-4o', taskType: 'routine', inTok: 7900, outTok: 700, cost: 0.031 },
    { ws: 'agent-swarm', tier: 'cloud', provider: 'openai', model: 'gpt-4o', taskType: 'code', inTok: 9500, outTok: 900, cost: 0.037 },
    { ws: 'bid-intake', tier: 'cloud', provider: 'openai', model: 'gpt-4o', taskType: 'summarize', inTok: 8400, outTok: 800, cost: 0.033 },
    { ws: 'ops-rag', tier: 'cloud', provider: 'openai', model: 'gpt-4o', taskType: 'extract', inTok: 9200, outTok: 850, cost: 0.036 },
    { ws: 'docs-etl', tier: 'overflow', provider: 'openrouter', model: 'qwen/qwen4-35b-a3b', taskType: 'extract', inTok: 6000, outTok: 700, cost: 0.002 },
    { ws: 'core-api', tier: 'local', provider: 'lm-studio', model: 'qwen3.5-9b', taskType: 'draft', inTok: 1500, outTok: 200, cost: 0 },
  ];
  for (let d = sampleDays - 1; d >= 0; d--) {
    const anchor = safeNow - d * DAY_MS - 12 * MINUTE_MS;
    workload.forEach((w, idx) => {
      pushRow(w, anchor - idx * 25 * MINUTE_MS);
    });
  }
  return rows;
}

/* ------------------------------------------------------------------------- */
/* Core Pure Provider-Concentration (HHI) & Vendor Lock-In Risk Engine       */
/* ------------------------------------------------------------------------- */

function normalizePrivacyContext(privacyPolicy) {
  if (!privacyPolicy || typeof privacyPolicy !== 'object') {
    return { denyDataCollection: true, zdrTiers: new Set(['local', 'overflow']) };
  }
  const deny = privacyPolicy.denyDataCollection !== false;
  const tiers = new Set(['local']);
  if (deny) {
    const list = Array.isArray(privacyPolicy.zdrTiers) ? privacyPolicy.zdrTiers : ['overflow'];
    for (const t of list) {
      const norm = String(t ?? '').trim().toLowerCase();
      if (Object.hasOwn(TIER_ALIASES, norm)) tiers.add(TIER_ALIASES[norm]);
    }
  }
  return { denyDataCollection: deny, zdrTiers: tiers };
}

function normalizeVendorRiskRow(row, privacyCtx) {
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
  if (!Object.hasOwn(TIER_ALIASES, rawTier)) return null;
  const tier = TIER_ALIASES[rawTier];

  const workspace = sanitizeVendorRiskLabel(row.workspace || 'default', VENDOR_RISK_MAX_WORKSPACE_LENGTH, 'default');
  const model = sanitizeVendorRiskLabel(
    row.model || DEFAULT_MODEL_BY_TIER[tier],
    MAX_MODEL_LEN,
    DEFAULT_MODEL_BY_TIER[tier]
  );
  const provider = normalizeProviderForRow(row.provider, model, tier);

  const inputTokens = Math.round(safeNonNeg(row.inputTokens ?? row.input_tokens_est, MAX_ENTRY_TOKENS));
  const outputTokens = Math.round(safeNonNeg(row.outputTokens ?? row.output_tokens_est, MAX_ENTRY_TOKENS));

  const actualCostUsd = round6(safeNonNeg(row.actualCostUsd ?? row.actual_cost_usd, MAX_ENTRY_COST_USD));
  const actualCostMicroUsd = clampBig(BigInt(Math.round(actualCostUsd * 1e6)), 0n, MAX_ENTRY_MICRO_BIG);

  const fallbackUsed = parseOptionalBool(row.fallbackUsed ?? row.fallback_used ?? row.fallback) === true;

  // ZDR coverage: local is always 100% ZDR; otherwise explicit flag or configured privacy policy
  const explicitZdr = parseOptionalBool(
    row.zdr ?? row.zdrEnabled ?? row.zdr_enabled ?? row.denyDataCollection ?? row.deny_data_collection
  );
  let zdrCovered;
  if (tier === 'local' || provider === 'local') {
    zdrCovered = true;
  } else if (explicitZdr !== null) {
    zdrCovered = explicitZdr;
  } else {
    zdrCovered = Boolean(privacyCtx.denyDataCollection && privacyCtx.zdrTiers.has(tier));
  }

  // Portability: local, multi-vendor gateways, open-weights models, or verified fallback paths
  const explicitPortable = parseOptionalBool(row.portable ?? row.isPortable ?? row.is_portable);
  let portable;
  if (tier === 'local' || provider === 'local') {
    portable = true;
  } else if (explicitPortable !== null) {
    portable = explicitPortable;
  } else {
    portable = Boolean(
      tier === 'overflow' ||
        Object.hasOwn(PORTABLE_GATEWAY_PROVIDERS, provider) ||
        OPEN_WEIGHTS_MODEL_RE.test(model) ||
        fallbackUsed
    );
  }

  return {
    workspace,
    tier,
    provider,
    model,
    inputTokensBig: BigInt(inputTokens),
    outputTokensBig: BigInt(outputTokens),
    actualCostMicroUsd,
    fallbackUsed,
    zdrCovered,
    portable,
    ts,
  };
}

function createVrBucketMap() {
  const m = Object.create(null);
  m[BUCKET_META] = { size: 0, overflowed: false };
  return m;
}

function getOrCreateVrBucket(map, key, initFn) {
  const meta = map[BUCKET_META];
  let targetKey = key;
  let b = Object.hasOwn(map, targetKey) ? map[targetKey] : null;
  if (!b) {
    if (meta && meta.size >= MAX_BUCKET_MAP_KEYS && targetKey !== OTHER_BUCKET_KEY) {
      meta.overflowed = true;
      targetKey = OTHER_BUCKET_KEY;
      b = Object.hasOwn(map, targetKey) ? map[targetKey] : null;
    }
    if (!b) {
      b = initFn(targetKey);
      map[targetKey] = b;
      if (meta && targetKey !== OTHER_BUCKET_KEY) {
        meta.size += 1;
      }
    }
  }
  return b;
}

function dominantFromCounts(counts, fallback = 'cloud') {
  let bestKey = fallback;
  let bestCount = -1;
  for (const k of Object.keys(counts)) {
    const c = counts[k];
    if (c > bestCount || (c === bestCount && cmpStr(k, bestKey) < 0)) {
      bestCount = c;
      bestKey = k;
    }
  }
  return bestKey;
}

function computeLockInScoreAndGrade({
  totalRequests,
  totalSpendMicroBig,
  dominantHhi,
  dominantTopShare,
  localIndependencePct,
  zdrCoveragePct,
  portableFallbackCoveragePct,
  nonPortableSpendSharePct,
  maxProviderShare,
  maxHhi,
}) {
  if (totalRequests <= 0 || (localIndependencePct === 100 && totalSpendMicroBig === 0n)) {
    return { lockInRiskScore: 0, grade: 'DIVERSIFIED' };
  }

  const hhiPoints = Math.min(40, Math.round((Math.max(0, Math.min(10_000, dominantHhi)) / 10_000) * 40));
  const topSharePoints = Math.min(25, Math.round((Math.max(0, dominantTopShare - 20) / 80) * 25));
  const nonPortableSignal =
    totalSpendMicroBig > 0n
      ? Math.max(100 - portableFallbackCoveragePct, nonPortableSpendSharePct)
      : 100 - portableFallbackCoveragePct;
  const nonPortablePoints = Math.min(20, Math.round((Math.max(0, Math.min(100, nonPortableSignal)) / 100) * 20));
  const localPoints = Math.min(8, Math.round(((100 - Math.max(0, Math.min(100, localIndependencePct))) / 100) * 8));
  const zdrPoints = Math.min(7, Math.round(((100 - Math.max(0, Math.min(100, zdrCoveragePct))) / 100) * 7));

  let score = hhiPoints + topSharePoints + nonPortablePoints + localPoints + zdrPoints;
  if (dominantHhi > maxHhi) score += 8;
  if (dominantTopShare > maxProviderShare) score += 7;
  score = Math.max(0, Math.min(100, Math.round(score)));

  let grade = 'DIVERSIFIED';
  if (
    score >= 75 ||
    dominantHhi > 5_000 ||
    (dominantTopShare > maxProviderShare && dominantHhi > maxHhi && dominantTopShare >= 75)
  ) {
    grade = 'CRITICAL_LOCKIN';
  } else if (
    score >= 50 ||
    dominantHhi > 2_500 ||
    dominantTopShare > maxProviderShare ||
    dominantHhi > maxHhi
  ) {
    grade = 'CONCENTRATED';
  } else if (score >= 25 || dominantHhi >= 1_500) {
    grade = 'MODERATE';
  }

  return { lockInRiskScore: score, grade };
}

function buildVendorRiskRecommendations({ summary, breakdowns, thresholds }) {
  const recs = [];
  const topProv = sanitizeVendorRiskLabel(summary.topProvider || 'primary', 48, 'primary');

  if (summary.totalRequests === 0) {
    recs.push({
      id: 'VENDOR_MAINTAIN_DIVERSIFICATION',
      priority: 'LOW',
      category: 'healthy',
      title: 'No AI spend recorded in window — ready for multi-provider routing',
      action:
        'Configure Tier 1 local (LM Studio/Ollama), Tier 2 ZDR OpenRouter overflow, and at least two Tier 3 cloud providers before scaling traffic.',
    });
    return recs;
  }

  if (summary.localIndependencePct === 100 && String(summary.totalSpendMicroUsd || '0') === '0') {
    recs.push({
      id: 'VENDOR_MAINTAIN_DIVERSIFICATION',
      priority: 'LOW',
      category: 'healthy',
      title: '100% free local self-hosted fleet — zero cloud vendor lock-in',
      action:
        'All requests run locally at $0.00 spend with 100% ZDR privacy and portable open-weights independence. Add a ZDR Tier 2 overflow route only if you need burst cloud capacity.',
    });
    return recs;
  }

  if (summary.grade === 'CRITICAL_LOCKIN' || summary.dominantHhi > 5_000) {
    recs.push({
      id: 'VENDOR_BREAK_SEVERE_LOCKIN',
      priority: 'CRITICAL',
      category: 'provider-hhi',
      title: `Break severe vendor lock-in on "${topProv}" (HHI ${summary.dominantHhi} [${summary.dominantHhiBand}], top share ${summary.topProviderSharePct.toFixed(1)}%)`,
      action: `Immediate diversification required: ${topProv} accounts for ${summary.topProviderSharePct.toFixed(1)}% of dominant volume/spend ($${summary.topProviderSpendUsd.toFixed(2)}). Add a secondary cloud provider and offload bulk/draft workloads to Tier 1 local and Tier 2 OpenRouter to push HHI below ${thresholds.maxHhi}.`,
    });
  } else if (!summary.hhiThresholdMet || summary.dominantHhi > 2_500) {
    recs.push({
      id: 'VENDOR_REDUCE_HHI_CONCENTRATION',
      priority: 'HIGH',
      category: 'provider-hhi',
      title: `Reduce provider HHI from ${summary.dominantHhi} below ${thresholds.maxHhi} target`,
      action: `Rebalance traffic across >= 3 active providers (currently ${summary.distinctProviders} distinct; effective count ${summary.effectiveProviderCount.toFixed(2)}) so no single vendor outage halts production.`,
    });
  }

  if (!summary.providerShareThresholdMet) {
    recs.push({
      id: 'VENDOR_CAP_TOP_PROVIDER_SHARE',
      priority: summary.topProviderSharePct >= 80 ? 'CRITICAL' : 'HIGH',
      category: 'provider-cap',
      title: `Cap "${topProv}" share below ${thresholds.maxProviderShare.toFixed(0)}% (currently ${summary.topProviderSharePct.toFixed(1)}%)`,
      action: `Shift at least ${(summary.topProviderSharePct - thresholds.maxProviderShare).toFixed(1)}pp of traffic away from ${topProv} using workspace routing policies and OpenAI-compatible failover adapters.`,
    });
  }

  if (summary.nonPortableSpendSharePct >= 60 && summary.totalSpendCents > 0) {
    recs.push({
      id: 'VENDOR_MIGRATE_NON_PORTABLE_SPEND',
      priority: summary.nonPortableSpendSharePct >= 85 ? 'CRITICAL' : 'HIGH',
      category: 'portability',
      title: `Reduce non-portable proprietary spend ($${summary.nonPortableSpendUsd.toFixed(2)}, ${summary.nonPortableSpendSharePct.toFixed(1)}% of spend)`,
      action: `Only ${summary.portableFallbackCoveragePct.toFixed(1)}% of requests have portable open-weights or gateway fallback paths. Shadow-test open-weights models (Qwen/DeepSeek/Llama) behind an OpenAI-compatible router to cut switching cost.`,
    });
  }

  if (summary.localIndependencePct < 20) {
    recs.push({
      id: 'VENDOR_BOOST_LOCAL_INDEPENDENCE',
      priority: summary.localIndependencePct < 10 ? 'HIGH' : 'MEDIUM',
      category: 'local-independence',
      title: `Increase Tier-1 Local Independence from ${summary.localIndependencePct.toFixed(1)}% to >= 25%`,
      action:
        'Route routine summaries, drafts, templates, and CSV parsing to local LM Studio/Ollama models ($0.00/req, 100% airgapped) so core workflows keep running during cloud API outages.',
    });
  }

  if (summary.zdrCoveragePct < 50) {
    recs.push({
      id: 'VENDOR_EXPAND_ZDR_COVERAGE',
      priority: summary.zdrCoveragePct < 25 ? 'HIGH' : 'MEDIUM',
      category: 'privacy-zdr',
      title: `Expand Zero-Data-Retention (ZDR) coverage from ${summary.zdrCoveragePct.toFixed(1)}% (${summary.nonZdrCloudRequests} non-ZDR cloud reqs)`,
      action:
        'Enable denyDataCollection=true on Tier 2 overflow routes and shift sensitive business, compliance, and customer data workloads onto Tier 1 local or ZDR-contracted endpoints.',
    });
  }

  const hotWs = breakdowns.workspaces.find(
    (w) => w.grade === 'CRITICAL_LOCKIN' || w.grade === 'CONCENTRATED'
  );
  if (hotWs) {
    const wsName = sanitizeVendorRiskLabel(hotWs.workspace, 48, 'default');
    recs.push({
      id: 'VENDOR_DIVERSIFY_WORKSPACE_HOTSPOT',
      priority: hotWs.grade === 'CRITICAL_LOCKIN' ? 'HIGH' : 'MEDIUM',
      category: 'workspace-hotspot',
      title: `Diversify concentrated workspace "${wsName}" (${hotWs.grade}, HHI ${Math.max(hotWs.providerRequestHhi, hotWs.providerSpendHhi)})`,
      action: `Workspace "${wsName}" relies ${hotWs.topProviderSharePct.toFixed(1)}% on "${sanitizeVendorRiskLabel(hotWs.topProvider, 32, 'primary')}" across ${hotWs.requests} request(s). Set a per-workspace multi-provider fallback policy.`,
    });
  }

  if (recs.length === 0) {
    recs.push({
      id: 'VENDOR_MAINTAIN_DIVERSIFICATION',
      priority: 'LOW',
      category: 'healthy',
      title: 'Maintain diversified multi-provider, local-first & ZDR FinOps posture',
      action:
        'Provider HHI, top-vendor share, local independence, ZDR privacy coverage, and portable fallback ratios are all within healthy bounds. Re-audit after major model or pricing changes.',
    });
  }

  const prioOrder = Object.assign(Object.create(null), { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 });
  recs.sort((a, b) => {
    const pa = Object.hasOwn(prioOrder, a.priority) ? prioOrder[a.priority] : 9;
    const pb = Object.hasOwn(prioOrder, b.priority) ? prioOrder[b.priority] : 9;
    if (pa !== pb) return pa - pb;
    return cmpStr(a.id, b.id);
  });

  return recs.slice(0, 8);
}

/**
 * Pure, deterministic, zero-dependency AI FinOps Provider-Concentration (HHI) & Vendor Lock-In Risk engine.
 */
export function computeVendorRiskAudit({
  rows = [],
  days,
  window: windowVal,
  since,
  until,
  profile = VENDOR_RISK_DEFAULT_PROFILE,
  workspace = null,
  maxProviderShare,
  maxHhi,
  privacyPolicy = null,
  nowMs = Date.now(),
  truncated = false,
  appVersion = '',
} = {}) {
  const opts = normalizeVendorRiskOptions({
    days,
    window: windowVal,
    since,
    until,
    profile,
    workspace,
    maxProviderShare,
    maxHhi,
  });

  const safeAppVersion = sanitizeVendorRiskLabel(appVersion || '3.6.0', 32, '3.6.0');
  const safeWsFilter = opts.workspace
    ? sanitizeVendorRiskLabel(opts.workspace, VENDOR_RISK_MAX_WORKSPACE_LENGTH, 'all')
    : 'all';
  const wsFilterLower = opts.workspace ? opts.workspace.toLowerCase() : null;
  const wsFilterSanitizedLower = opts.workspace ? safeWsFilter.toLowerCase() : null;

  const nowTs = resolveSafeNowMs(nowMs, opts.days);
  const untilTs = opts.untilMs !== null ? opts.untilMs : nowTs;
  const sinceTs = opts.sinceMs !== null ? opts.sinceMs : untilTs - opts.days * DAY_MS;
  if (sinceTs > untilTs) {
    throw badRequest('since must be earlier than or equal to until');
  }
  if (untilTs - sinceTs > VENDOR_RISK_MAX_SPAN_DAYS * DAY_MS) {
    throw badRequest(`time range between since and until must not exceed ${VENDOR_RISK_MAX_SPAN_DAYS} days`);
  }
  const effectiveDays = Math.max(1 / 24, (untilTs - sinceTs) / DAY_MS);

  const sourceRows =
    opts.profile === 'ledger'
      ? Array.isArray(rows)
        ? rows
        : []
      : generateSyntheticVendorRiskRows(opts.profile, {
          days: Math.max(1, Math.min(VENDOR_RISK_MAX_DAYS, Math.ceil(effectiveDays))),
          nowMs: untilTs,
        });

  const boundedInput =
    sourceRows.length > VENDOR_RISK_MAX_ROWS ? sourceRows.slice(0, VENDOR_RISK_MAX_ROWS) : sourceRows;
  const rowsTruncated = Boolean(truncated || sourceRows.length > VENDOR_RISK_MAX_ROWS);
  const privacyCtx = normalizePrivacyContext(privacyPolicy);

  const providerMap = createVrBucketMap();
  const modelMap = createVrBucketMap();
  const workspaceMap = createVrBucketMap();
  const tierMap = Object.create(null);
  for (const t of VENDOR_RISK_TIERS) {
    tierMap[t] = { tier: t, requests: 0, spendMicroUsd: 0n };
  }

  let totalRequests = 0;
  let localRequests = 0;
  let overflowRequests = 0;
  let cloudRequests = 0;
  let zdrCoveredRequests = 0;
  let portableRequests = 0;
  let rawTotalSpendMicroBig = 0n;
  let rawNonPortableSpendMicroBig = 0n;
  let provOtherReqSumSqBig = 0n;
  let provOtherSpendSumSqBig = 0n;
  let modelOtherReqSumSqBig = 0n;
  let modelOtherSpendSumSqBig = 0n;

  for (const rawRow of boundedInput) {
    const r = normalizeVendorRiskRow(rawRow, privacyCtx);
    if (!r) continue;
    if (r.ts < sinceTs || r.ts > untilTs) continue;
    if (wsFilterLower) {
      const rawWsLower = String(rawRow && rawRow.workspace ? rawRow.workspace : 'default')
        .trim()
        .toLowerCase();
      const cleanWsLower = r.workspace.toLowerCase();
      if (rawWsLower !== wsFilterLower && cleanWsLower !== wsFilterLower && cleanWsLower !== wsFilterSanitizedLower) {
        continue;
      }
    }

    totalRequests += 1;
    if (r.tier === 'local') localRequests += 1;
    else if (r.tier === 'overflow') overflowRequests += 1;
    else cloudRequests += 1;

    if (r.zdrCovered) zdrCoveredRequests += 1;
    if (r.portable) portableRequests += 1;
    else rawNonPortableSpendMicroBig += r.actualCostMicroUsd;

    rawTotalSpendMicroBig += r.actualCostMicroUsd;

    tierMap[r.tier].requests += 1;
    tierMap[r.tier].spendMicroUsd += r.actualCostMicroUsd;

    // Provider bucket
    const pb = getOrCreateVrBucket(providerMap, r.provider, (k) => ({
      provider: k,
      requests: 0,
      spendMicroUsd: 0n,
      localRequests: 0,
      zdrCoveredRequests: 0,
      portableRequests: 0,
      modelsSet: new Set(),
      tierCounts: Object.assign(Object.create(null), { local: 0, overflow: 0, cloud: 0 }),
    }));
    pb.requests += 1;
    pb.spendMicroUsd += r.actualCostMicroUsd;
    if (pb.provider === OTHER_BUCKET_KEY) {
      provOtherReqSumSqBig += 1n;
      provOtherSpendSumSqBig += r.actualCostMicroUsd * r.actualCostMicroUsd;
    }
    if (r.tier === 'local') pb.localRequests += 1;
    if (r.zdrCovered) pb.zdrCoveredRequests += 1;
    if (r.portable) pb.portableRequests += 1;
    if (pb.modelsSet.size < 256) pb.modelsSet.add(r.model);
    if (Object.hasOwn(pb.tierCounts, r.tier)) pb.tierCounts[r.tier] += 1;

    // Model bucket
    const mb = getOrCreateVrBucket(modelMap, r.model, (k) => ({
      model: k,
      requests: 0,
      spendMicroUsd: 0n,
      zdrCoveredRequests: 0,
      portableRequests: 0,
      tierCounts: Object.assign(Object.create(null), { local: 0, overflow: 0, cloud: 0 }),
      providerCounts: Object.create(null),
    }));
    mb.requests += 1;
    mb.spendMicroUsd += r.actualCostMicroUsd;
    if (mb.model === OTHER_BUCKET_KEY) {
      modelOtherReqSumSqBig += 1n;
      modelOtherSpendSumSqBig += r.actualCostMicroUsd * r.actualCostMicroUsd;
    }
    if (r.zdrCovered) mb.zdrCoveredRequests += 1;
    if (r.portable) mb.portableRequests += 1;
    if (Object.hasOwn(mb.tierCounts, r.tier)) mb.tierCounts[r.tier] += 1;
    if (Object.keys(mb.providerCounts).length < 16 || Object.hasOwn(mb.providerCounts, r.provider)) {
      mb.providerCounts[r.provider] =
        (Object.hasOwn(mb.providerCounts, r.provider) ? mb.providerCounts[r.provider] : 0) + 1;
    }

    // Workspace bucket
    const wb = getOrCreateVrBucket(workspaceMap, r.workspace, (k) => ({
      workspace: k,
      requests: 0,
      spendMicroUsd: 0n,
      localRequests: 0,
      zdrCoveredRequests: 0,
      portableRequests: 0,
      nonPortableSpendMicroUsd: 0n,
      providerReqs: Object.create(null),
      providerSpend: Object.create(null),
      providerCount: 0,
      otherReqSumSqBig: 0n,
      otherSpendSumSqBig: 0n,
    }));
    wb.requests += 1;
    wb.spendMicroUsd += r.actualCostMicroUsd;
    if (r.tier === 'local') wb.localRequests += 1;
    if (r.zdrCovered) wb.zdrCoveredRequests += 1;
    if (r.portable) wb.portableRequests += 1;
    else wb.nonPortableSpendMicroUsd += r.actualCostMicroUsd;

    let wsProvKey = r.provider;
    if (!Object.hasOwn(wb.providerReqs, wsProvKey)) {
      if (wb.providerCount >= 64) {
        wsProvKey = OTHER_BUCKET_KEY;
      } else {
        wb.providerCount += 1;
      }
    }
    wb.providerReqs[wsProvKey] = (Object.hasOwn(wb.providerReqs, wsProvKey) ? wb.providerReqs[wsProvKey] : 0) + 1;
    wb.providerSpend[wsProvKey] =
      (Object.hasOwn(wb.providerSpend, wsProvKey) ? wb.providerSpend[wsProvKey] : 0n) + r.actualCostMicroUsd;
    if (wsProvKey === OTHER_BUCKET_KEY) {
      wb.otherReqSumSqBig += 1n;
      wb.otherSpendSumSqBig += r.actualCostMicroUsd * r.actualCostMicroUsd;
    }
  }

  // Keep unclamped rawTotalSpendMicroBig & rawNonPortableSpendMicroBig for ALL BigInt HHI, pctBig & hhiSpendContribution.
  // Scale cents/micro display totals proportionally when rawTotalSpendMicroBig > MAX_SAFE_CENTS_MICRO_BIG.
  const isSpendClamped = rawTotalSpendMicroBig > MAX_SAFE_CENTS_MICRO_BIG;
  const totalSpendMicroBig = clampBig(rawTotalSpendMicroBig, 0n, MAX_SAFE_CENTS_MICRO_BIG);
  const totalSpendCentsBig = microBigToCentsBig(totalSpendMicroBig);
  const scaleMicroToClampedCents = (rawMicroBig) => {
    if (rawMicroBig <= 0n || totalSpendCentsBig <= 0n) return 0n;
    if (!isSpendClamped) {
      return clampBig(microBigToCentsBig(rawMicroBig), 0n, totalSpendCentsBig);
    }
    const scaled = (rawMicroBig * totalSpendCentsBig + rawTotalSpendMicroBig / 2n) / rawTotalSpendMicroBig;
    return clampBig(scaled, 0n, totalSpendCentsBig);
  };
  const scaleMicroToClampedMicro = (rawMicroBig) => {
    if (rawMicroBig <= 0n || totalSpendMicroBig <= 0n) return 0n;
    if (!isSpendClamped) {
      return clampBig(rawMicroBig, 0n, totalSpendMicroBig);
    }
    const scaled = (rawMicroBig * totalSpendMicroBig + rawTotalSpendMicroBig / 2n) / rawTotalSpendMicroBig;
    return clampBig(scaled, 0n, totalSpendMicroBig);
  };
  const nonPortableSpendMicroBig = scaleMicroToClampedMicro(rawNonPortableSpendMicroBig);

  // Provider concentration & HHI (never square synthetic '(other)' bucket as a monolithic vendor)
  const provKeys = Object.keys(providerMap);
  const provMeta = providerMap[BUCKET_META];
  const provKnownReqWeights = [];
  const provKnownSpendWeights = [];
  const totalReqBig = BigInt(totalRequests);
  const provRawEntries = provKeys.map((k) => {
    const b = providerMap[k];
    const isOther = b.provider === OTHER_BUCKET_KEY;
    const rawSpendMicro = b.spendMicroUsd;
    if (!isOther) {
      provKnownReqWeights.push(BigInt(b.requests));
      provKnownSpendWeights.push(rawSpendMicro);
    }
    const spendCentsBig = scaleMicroToClampedCents(rawSpendMicro);
    return {
      provider: b.provider,
      requests: b.requests,
      requestSharePct: pct(b.requests, totalRequests),
      spendMicro: rawSpendMicro,
      spendCentsBig,
      spendCents: Number(spendCentsBig),
      spendUsd: centsBigToUsd(spendCentsBig),
      spendSharePct: pctBig(rawSpendMicro, rawTotalSpendMicroBig),
      hhiRequestContribution: isOther
        ? hhiTailContribution(provOtherReqSumSqBig, totalReqBig)
        : hhiShareContribution(BigInt(b.requests), totalReqBig),
      hhiSpendContribution: isOther
        ? hhiTailContribution(provOtherSpendSumSqBig, rawTotalSpendMicroBig)
        : hhiShareContribution(rawSpendMicro, rawTotalSpendMicroBig),
      distinctModels: b.modelsSet.size,
      localRequests: b.localRequests,
      zdrCoveredRequests: b.zdrCoveredRequests,
      zdrCoveragePct: pct(b.zdrCoveredRequests, b.requests),
      portableRequests: b.portableRequests,
      portableCoveragePct: pct(b.portableRequests, b.requests),
      dominantTier: dominantFromCounts(b.tierCounts, 'cloud'),
    };
  });

  const providerRequestHhi = computeHhiFromKnownAndTail(provKnownReqWeights, totalReqBig, provOtherReqSumSqBig);
  const providerSpendHhi = computeHhiFromKnownAndTail(
    provKnownSpendWeights,
    rawTotalSpendMicroBig,
    provOtherSpendSumSqBig
  );
  const providerRequestHhiBand = classifyHhiBand(providerRequestHhi);
  const providerSpendHhiBand = classifyHhiBand(providerSpendHhi);

  // Sort providers: spend desc, then requests desc, then name asc
  provRawEntries.sort((a, b) => {
    if (b.spendMicro !== a.spendMicro) return b.spendMicro > a.spendMicro ? 1 : -1;
    if (b.requests !== a.requests) return b.requests - a.requests;
    return cmpStr(a.provider, b.provider);
  });

  // Top provider by spend vs requests (exclude synthetic '(other)' overflow bucket)
  const realProvEntries = provRawEntries.filter((e) => e.provider !== OTHER_BUCKET_KEY);
  const topProvBySpendEntry = realProvEntries[0] || null;
  let topProvByReqEntry = null;
  for (const e of realProvEntries) {
    if (
      !topProvByReqEntry ||
      e.requests > topProvByReqEntry.requests ||
      (e.requests === topProvByReqEntry.requests && cmpStr(e.provider, topProvByReqEntry.provider) < 0)
    ) {
      topProvByReqEntry = e;
    }
  }

  const rawTopProviderSpendMicroBig =
    topProvBySpendEntry && rawTotalSpendMicroBig > 0n ? topProvBySpendEntry.spendMicro : 0n;
  const topProviderSpendMicroBig = scaleMicroToClampedMicro(rawTopProviderSpendMicroBig);

  // Exact BigInt penny reconciliation (proportionally scaled when clamped)
  const topProviderSpendCentsBig = scaleMicroToClampedCents(rawTopProviderSpendMicroBig);
  const otherProvidersSpendCentsBig = totalSpendCentsBig - topProviderSpendCentsBig;
  const nonPortableSpendCentsBig = scaleMicroToClampedCents(rawNonPortableSpendMicroBig);
  const portableSpendCentsBig = totalSpendCentsBig - nonPortableSpendCentsBig;

  const reconciliationOk =
    topProviderSpendCentsBig + otherProvidersSpendCentsBig === totalSpendCentsBig &&
    portableSpendCentsBig + nonPortableSpendCentsBig === totalSpendCentsBig &&
    topProviderSpendCentsBig <= totalSpendCentsBig &&
    nonPortableSpendCentsBig <= totalSpendCentsBig;

  const topProviderBySpend = topProvBySpendEntry && rawTotalSpendMicroBig > 0n ? topProvBySpendEntry.provider : 'none';
  const topProviderSpendSharePct =
    topProvBySpendEntry && rawTotalSpendMicroBig > 0n
      ? pctBig(rawTopProviderSpendMicroBig, rawTotalSpendMicroBig)
      : 0;
  const topProviderByRequests = topProvByReqEntry ? topProvByReqEntry.provider : 'none';
  const topProviderRequestSharePct = topProvByReqEntry ? topProvByReqEntry.requestSharePct : 0;

  const topProvider =
    rawTotalSpendMicroBig > 0n && topProviderSpendSharePct >= topProviderRequestSharePct
      ? topProviderBySpend
      : topProviderByRequests;
  const topProviderSharePct =
    rawTotalSpendMicroBig > 0n && topProviderSpendSharePct >= topProviderRequestSharePct
      ? topProviderSpendSharePct
      : topProviderRequestSharePct;

  const isFullyLocalFree = totalRequests > 0 && localRequests === totalRequests && rawTotalSpendMicroBig === 0n;

  const providerItems = provRawEntries
    .slice(0, VENDOR_RISK_MAX_BUCKETS)
    .map(({ spendMicro: _sm, spendCentsBig: _sc, ...rest }) => {
      if (rest.provider === OTHER_BUCKET_KEY || isFullyLocalFree) {
        return { ...rest, concentrationLevel: 'LOW' };
      }
      const domShare =
        rawTotalSpendMicroBig > 0n ? Math.max(rest.spendSharePct, rest.requestSharePct) : rest.requestSharePct;
      const concentrationLevel =
        domShare > 70 ? 'CRITICAL' : domShare > opts.maxProviderShare ? 'HIGH' : domShare > 35 ? 'MODERATE' : 'LOW';
      return { ...rest, concentrationLevel };
    });

  // Model concentration & HHI (never square synthetic '(other)' bucket as a monolithic model)
  const modelKeys = Object.keys(modelMap);
  const modelMeta = modelMap[BUCKET_META];
  const modelKnownReqWeights = [];
  const modelKnownSpendWeights = [];
  const modelRawEntries = modelKeys.map((k) => {
    const b = modelMap[k];
    const isOther = b.model === OTHER_BUCKET_KEY;
    const rawSpendMicro = b.spendMicroUsd;
    if (!isOther) {
      modelKnownReqWeights.push(BigInt(b.requests));
      modelKnownSpendWeights.push(rawSpendMicro);
    }
    const spendCentsBig = scaleMicroToClampedCents(rawSpendMicro);
    const tier = dominantFromCounts(b.tierCounts, 'cloud');
    const provider = dominantFromCounts(b.providerCounts, tier === 'local' ? 'local' : 'anthropic');
    return {
      model: b.model,
      provider,
      tier,
      requests: b.requests,
      requestSharePct: pct(b.requests, totalRequests),
      spendMicro: rawSpendMicro,
      spendCents: Number(spendCentsBig),
      spendUsd: centsBigToUsd(spendCentsBig),
      spendSharePct: pctBig(rawSpendMicro, rawTotalSpendMicroBig),
      portable: b.portableRequests >= b.requests / 2,
      zdrCovered: b.zdrCoveredRequests >= b.requests / 2,
    };
  });

  const modelRequestHhi = computeHhiFromKnownAndTail(modelKnownReqWeights, totalReqBig, modelOtherReqSumSqBig);
  const modelSpendHhi = computeHhiFromKnownAndTail(
    modelKnownSpendWeights,
    rawTotalSpendMicroBig,
    modelOtherSpendSumSqBig
  );
  const modelRequestHhiBand = classifyHhiBand(modelRequestHhi);
  const modelSpendHhiBand = classifyHhiBand(modelSpendHhi);

  modelRawEntries.sort((a, b) => {
    if (b.spendMicro !== a.spendMicro) return b.spendMicro > a.spendMicro ? 1 : -1;
    if (b.requests !== a.requests) return b.requests - a.requests;
    return cmpStr(a.model, b.model);
  });

  const realModelEntries = modelRawEntries.filter((e) => e.model !== OTHER_BUCKET_KEY);
  const topModelBySpend = realModelEntries[0] || null;
  let topModelByReq = null;
  for (const e of realModelEntries) {
    if (
      !topModelByReq ||
      e.requests > topModelByReq.requests ||
      (e.requests === topModelByReq.requests && cmpStr(e.model, topModelByReq.model) < 0)
    ) {
      topModelByReq = e;
    }
  }
  const topModelRequestSharePct = topModelByReq ? topModelByReq.requestSharePct : 0;
  const topModelSpendSharePct = topModelBySpend && rawTotalSpendMicroBig > 0n ? topModelBySpend.spendSharePct : 0;
  const topModel =
    rawTotalSpendMicroBig > 0n && topModelSpendSharePct >= topModelRequestSharePct
      ? (topModelBySpend ? topModelBySpend.model : 'none')
      : (topModelByReq ? topModelByReq.model : 'none');
  const topModelSharePct =
    rawTotalSpendMicroBig > 0n && topModelSpendSharePct >= topModelRequestSharePct
      ? topModelSpendSharePct
      : topModelRequestSharePct;

  const modelItems = modelRawEntries.slice(0, VENDOR_RISK_MAX_BUCKETS).map(({ spendMicro: _sm, ...rest }) => rest);

  // Workspace concentration breakdown
  const wsKeys = Object.keys(workspaceMap);
  const wsMeta = workspaceMap[BUCKET_META];
  const wsEntries = wsKeys.map((k) => {
    const b = workspaceMap[k];
    const wsRawSpendMicro = b.spendMicroUsd;
    const wsSpendCents = scaleMicroToClampedCents(wsRawSpendMicro);
    const wsRawNonPortMicro = b.nonPortableSpendMicroUsd;
    const wsProvKeys = Object.keys(b.providerReqs);
    const wsRealProvKeys = wsProvKeys.filter((pk) => pk !== OTHER_BUCKET_KEY);
    const wsReqHhi = computeHhiFromKnownAndTail(
      wsRealProvKeys.map((pk) => BigInt(b.providerReqs[pk])),
      BigInt(b.requests),
      b.otherReqSumSqBig
    );
    const wsSpendHhi = computeHhiFromKnownAndTail(
      wsRealProvKeys.map((pk) => b.providerSpend[pk] || 0n),
      wsRawSpendMicro,
      b.otherSpendSumSqBig
    );

    let wsTopProv = 'none';
    let wsTopSpend = -1n;
    let wsTopReqs = -1;
    for (const pk of wsRealProvKeys) {
      const sp = b.providerSpend[pk] || 0n;
      const rq = b.providerReqs[pk] || 0;
      if (wsRawSpendMicro > 0n) {
        if (sp > wsTopSpend || (sp === wsTopSpend && rq > wsTopReqs) || (sp === wsTopSpend && rq === wsTopReqs && cmpStr(pk, wsTopProv) < 0)) {
          wsTopSpend = sp;
          wsTopReqs = rq;
          wsTopProv = pk;
        }
      } else if (rq > wsTopReqs || (rq === wsTopReqs && cmpStr(pk, wsTopProv) < 0)) {
        wsTopReqs = rq;
        wsTopProv = pk;
      }
    }
    const wsTopSharePct =
      wsRawSpendMicro > 0n
        ? round2(Math.max(pctBig(wsTopSpend > 0n ? wsTopSpend : 0n, wsRawSpendMicro), pct(wsTopReqs > 0 ? wsTopReqs : 0, b.requests)))
        : pct(wsTopReqs > 0 ? wsTopReqs : 0, b.requests);
    const wsLocalPct = pct(b.localRequests, b.requests);
    const wsZdrPct = pct(b.zdrCoveredRequests, b.requests);
    const wsPortPct = pct(b.portableRequests, b.requests);
    const wsNonPortSpendShare = pctBig(wsRawNonPortMicro, wsRawSpendMicro);
    const wsDomHhi = wsRawSpendMicro > 0n ? Math.max(wsReqHhi, wsSpendHhi) : wsReqHhi;
    const { grade: wsGrade } = computeLockInScoreAndGrade({
      totalRequests: b.requests,
      totalSpendMicroBig: wsRawSpendMicro,
      dominantHhi: wsDomHhi,
      dominantTopShare: wsTopSharePct,
      localIndependencePct: wsLocalPct,
      zdrCoveragePct: wsZdrPct,
      portableFallbackCoveragePct: wsPortPct,
      nonPortableSpendSharePct: wsNonPortSpendShare,
      maxProviderShare: opts.maxProviderShare,
      maxHhi: opts.maxHhi,
    });

    return {
      workspace: b.workspace,
      requests: b.requests,
      spendCents: Number(wsSpendCents),
      spendUsd: centsBigToUsd(wsSpendCents),
      distinctProviders: wsRealProvKeys.length,
      topProvider: wsTopProv,
      topProviderSharePct: wsTopSharePct,
      providerRequestHhi: wsReqHhi,
      providerSpendHhi: wsSpendHhi,
      localIndependencePct: wsLocalPct,
      zdrCoveragePct: wsZdrPct,
      portableCoveragePct: wsPortPct,
      grade: wsGrade,
      _domHhi: wsDomHhi,
      _spendMicro: wsRawSpendMicro,
    };
  });

  wsEntries.sort((a, b) => {
    if (b._domHhi !== a._domHhi) return b._domHhi - a._domHhi;
    if (b._spendMicro !== a._spendMicro) return b._spendMicro > a._spendMicro ? 1 : -1;
    if (b.requests !== a.requests) return b.requests - a.requests;
    return cmpStr(a.workspace, b.workspace);
  });

  const workspaceItems = wsEntries
    .slice(0, VENDOR_RISK_MAX_BUCKETS)
    .map(({ _domHhi, _spendMicro, ...rest }) => rest);

  // Tier breakdown
  const tierItems = VENDOR_RISK_TIERS.map((t) => {
    const b = tierMap[t];
    const spCents = scaleMicroToClampedCents(b.spendMicroUsd);
    return {
      tier: t,
      requests: b.requests,
      requestSharePct: pct(b.requests, totalRequests),
      spendCents: Number(spCents),
      spendUsd: centsBigToUsd(spCents),
      spendSharePct: pctBig(b.spendMicroUsd, rawTotalSpendMicroBig),
    };
  });

  const distinctActiveTiers = tierItems.filter((t) => t.requests > 0).length;
  const distinctProviders = provKeys.filter((k) => k !== OTHER_BUCKET_KEY).length;
  const distinctModels = modelKeys.filter((k) => k !== OTHER_BUCKET_KEY).length;
  const providersCapped = Boolean(provMeta && provMeta.overflowed);
  const modelsCapped = Boolean(modelMeta && modelMeta.overflowed);
  const workspacesCapped = Boolean(wsMeta && wsMeta.overflowed);

  const localIndependencePct = pct(localRequests, totalRequests);
  const zdrCoveragePct = pct(zdrCoveredRequests, totalRequests);
  const nonZdrCloudRequests = Math.max(0, totalRequests - zdrCoveredRequests);
  const portableFallbackCoveragePct = pct(portableRequests, totalRequests);
  const nonPortableRequests = Math.max(0, totalRequests - portableRequests);
  const nonPortableSpendSharePct = pctBig(rawNonPortableSpendMicroBig, rawTotalSpendMicroBig);

  const dominantHhi = rawTotalSpendMicroBig > 0n ? Math.max(providerRequestHhi, providerSpendHhi) : providerRequestHhi;
  const dominantHhiBand = classifyHhiBand(dominantHhi);
  const effectiveProviderCount = providerRequestHhi > 0 ? round2(10_000 / providerRequestHhi) : 0;
  const effectiveSpendProviderCount = providerSpendHhi > 0 ? round2(10_000 / providerSpendHhi) : 0;

  const providerShareThresholdMet =
    totalRequests === 0 || isFullyLocalFree ? true : topProviderSharePct <= opts.maxProviderShare;
  const hhiThresholdMet = totalRequests === 0 || isFullyLocalFree ? true : dominantHhi <= opts.maxHhi;

  const { lockInRiskScore, grade } = computeLockInScoreAndGrade({
    totalRequests,
    totalSpendMicroBig: rawTotalSpendMicroBig,
    dominantHhi,
    dominantTopShare: topProviderSharePct,
    localIndependencePct,
    zdrCoveragePct,
    portableFallbackCoveragePct,
    nonPortableSpendSharePct,
    maxProviderShare: opts.maxProviderShare,
    maxHhi: opts.maxHhi,
  });

  const thresholds = {
    maxProviderShare: opts.maxProviderShare,
    maxHhi: opts.maxHhi,
  };

  const breakdowns = {
    tiers: tierItems,
    providers: providerItems,
    providersTruncated: Boolean(provRawEntries.length > VENDOR_RISK_MAX_BUCKETS || providersCapped),
    providersCapped,
    models: modelItems,
    modelsTruncated: Boolean(modelRawEntries.length > VENDOR_RISK_MAX_BUCKETS || modelsCapped),
    modelsCapped,
    workspaces: workspaceItems,
    workspacesTruncated: Boolean(wsEntries.length > VENDOR_RISK_MAX_BUCKETS || workspacesCapped),
    workspacesCapped,
  };

  const summary = {
    totalRequests,
    localRequests,
    overflowRequests,
    cloudRequests,
    distinctProviders,
    distinctModels,
    providersCapped,
    modelsCapped,
    distinctActiveTiers,
    effectiveProviderCount,
    effectiveSpendProviderCount,
    providerRequestHhi,
    providerRequestHhiBand,
    providerSpendHhi,
    providerSpendHhiBand,
    modelRequestHhi,
    modelRequestHhiBand,
    modelSpendHhi,
    modelSpendHhiBand,
    dominantHhi,
    dominantHhiBand,
    topProvider,
    topProviderSharePct,
    topProviderByRequests,
    topProviderRequestSharePct,
    topProviderBySpend,
    topProviderSpendSharePct,
    topModel,
    topModelSharePct,
    topModelRequestSharePct,
    topModelSpendSharePct,
    localIndependencePct,
    zdrCoveredRequests,
    nonZdrCloudRequests,
    zdrCoveragePct,
    portableRequests,
    nonPortableRequests,
    portableFallbackCoveragePct,
    totalSpendMicroUsd: totalSpendMicroBig.toString(),
    topProviderSpendMicroUsd: topProviderSpendMicroBig.toString(),
    nonPortableSpendMicroUsd: nonPortableSpendMicroBig.toString(),
    totalSpendCents: Number(totalSpendCentsBig),
    totalSpendUsd: centsBigToUsd(totalSpendCentsBig),
    topProviderSpendCents: Number(topProviderSpendCentsBig),
    topProviderSpendUsd: centsBigToUsd(topProviderSpendCentsBig),
    otherProvidersSpendCents: Number(otherProvidersSpendCentsBig),
    otherProvidersSpendUsd: centsBigToUsd(otherProvidersSpendCentsBig),
    nonPortableSpendCents: Number(nonPortableSpendCentsBig),
    nonPortableSpendUsd: centsBigToUsd(nonPortableSpendCentsBig),
    nonPortableSpendSharePct,
    portableSpendCents: Number(portableSpendCentsBig),
    portableSpendUsd: centsBigToUsd(portableSpendCentsBig),
    providerShareThresholdMet,
    hhiThresholdMet,
    lockInRiskScore,
    grade,
    reconciliationOk,
  };

  const recommendations = buildVendorRiskRecommendations({ summary, breakdowns, thresholds });

  return {
    format: VENDOR_RISK_FORMAT,
    schemaVersion: VENDOR_RISK_SCHEMA_VERSION,
    generatedAt: new Date(nowTs).toISOString(),
    appVersion: safeAppVersion,
    days: round2(effectiveDays),
    profile: opts.profile,
    workspace: safeWsFilter,
    thresholds,
    window: {
      since: new Date(sinceTs).toISOString(),
      until: new Date(untilTs).toISOString(),
    },
    rowsTruncated,
    summary,
    breakdowns,
    recommendations,
  };
}

/* ------------------------------------------------------------------------- */
/* Read-Only SQLite & Hub Loader                                             */
/* ------------------------------------------------------------------------- */

function readPrivacyPolicyFromSqlite(db) {
  try {
    const tbl = db
      .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'settings'")
      .get();
    if (!tbl) return null;
    const row = db.prepare('SELECT value_json FROM settings WHERE key = ?').get('privacy');
    if (!row || typeof row.value_json !== 'string' || !row.value_json.trim()) return null;
    if (Buffer.byteLength(row.value_json, 'utf8') > 256 * 1024) return null;
    const parsed = JSON.parse(row.value_json, (k, v) => {
      if (k === '__proto__' || k === 'constructor' || k === 'prototype') {
        throw new Error('forbidden prototype key');
      }
      return v;
    });
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

function readVendorRiskRowsFromSqlite(db, sinceIso, untilIso) {
  let prevQueryOnly = 0;
  try {
    const row = db.prepare('PRAGMA query_only;').get();
    prevQueryOnly = Number(row && (row.query_only ?? Object.values(row)[0])) || 0;
  } catch {
    prevQueryOnly = 0;
  }
  try {
    db.exec('PRAGMA query_only = ON;');
  } catch {
    throw new Error('Unable to read SQLite ledger database');
  }
  try {
    const privacyPolicy = readPrivacyPolicyFromSqlite(db);
    let raw = [];
    try {
      const cols = new Set(db.prepare('PRAGMA table_info(savings_ledger);').all().map((c) => c.name));
      if (cols.size === 0) {
        return { rows: [], truncated: false, privacyPolicy };
      }
      const hasFallbackUsed = cols.has('fallback_used');
      const hasFallback = cols.has('fallback');
      const fallbackExpr =
        hasFallbackUsed && hasFallback
          ? 'COALESCE(fallback_used, fallback, 0) AS fallback_used'
          : hasFallbackUsed
            ? 'fallback_used'
            : hasFallback
              ? 'fallback AS fallback_used'
              : '0 AS fallback_used';
      const hasZdr = cols.has('zdr');
      const hasDenyDc = cols.has('deny_data_collection');
      const zdrExpr =
        hasZdr && hasDenyDc
          ? 'COALESCE(zdr, deny_data_collection) AS zdr_flag'
          : hasZdr
            ? 'zdr AS zdr_flag'
            : hasDenyDc
              ? 'deny_data_collection AS zdr_flag'
              : 'NULL AS zdr_flag';
      const hasPortable = cols.has('portable');
      const hasIsPortable = cols.has('is_portable');
      const portableExpr =
        hasPortable && hasIsPortable
          ? 'COALESCE(portable, is_portable) AS portable_flag'
          : hasPortable
            ? 'portable AS portable_flag'
            : hasIsPortable
              ? 'is_portable AS portable_flag'
              : 'NULL AS portable_flag';

      const selCols = [
        'workspace',
        'tier',
        cols.has('provider') ? 'provider' : "'' AS provider",
        cols.has('model') ? 'model' : "'' AS model",
        cols.has('task_type') ? 'task_type' : "'general' AS task_type",
        cols.has('input_tokens_est') ? 'input_tokens_est' : '0 AS input_tokens_est',
        cols.has('output_tokens_est') ? 'output_tokens_est' : '0 AS output_tokens_est',
        cols.has('actual_cost_usd') ? 'actual_cost_usd' : '0 AS actual_cost_usd',
        cols.has('estimated_cloud_cost_usd') ? 'estimated_cloud_cost_usd' : '0 AS estimated_cloud_cost_usd',
        fallbackExpr,
        zdrExpr,
        portableExpr,
        'created_at',
      ].join(', ');
      raw = db
        .prepare(
          `SELECT ${selCols} FROM savings_ledger WHERE created_at >= ? AND created_at <= ?
           ORDER BY created_at DESC, id DESC LIMIT ?`
        )
        .all(sinceIso, untilIso, VENDOR_RISK_MAX_ROWS + 1);
    } catch (err) {
      if (err && /no such table/i.test(String(err.message || ''))) {
        return { rows: [], truncated: false, privacyPolicy };
      }
      throw new Error('Unable to read SQLite ledger database');
    }
    const truncated = raw.length > VENDOR_RISK_MAX_ROWS;
    const rows = raw
      .slice(0, VENDOR_RISK_MAX_ROWS)
      .reverse()
      .map((r) => ({
        workspace: r.workspace,
        tier: r.tier,
        provider: r.provider,
        model: r.model,
        taskType: r.task_type,
        inputTokens: Number(r.input_tokens_est || 0),
        outputTokens: Number(r.output_tokens_est || 0),
        actualCostUsd: Number(r.actual_cost_usd || 0),
        estimatedCloudCostUsd: Number(r.estimated_cloud_cost_usd || 0),
        fallbackUsed: parseOptionalBool(r.fallback_used) === true,
        zdr: r.zdr_flag === null || r.zdr_flag === undefined ? undefined : parseOptionalBool(r.zdr_flag),
        portable:
          r.portable_flag === null || r.portable_flag === undefined ? undefined : parseOptionalBool(r.portable_flag),
        createdAt: r.created_at,
      }));
    return { rows, truncated, privacyPolicy };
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

function assertNoSymlinkParent(resolvedPath, label) {
  let dir = path.dirname(resolvedPath);
  const existsLstat = (p) => {
    try {
      fs.lstatSync(p);
      return true;
    } catch {
      return false;
    }
  };
  while (dir && !existsLstat(dir)) {
    const next = path.dirname(dir);
    if (next === dir) break;
    dir = next;
  }
  if (!dir) return;

  const isAllowedOsPrefix = (candidateDir, resolvedRealDir) => {
    const allowedBases = [os.tmpdir(), '/tmp', '/var', process.cwd(), os.homedir()];
    for (const base of allowedBases) {
      if (!base) continue;
      const normBase = path.resolve(base);
      if (candidateDir === normBase || candidateDir.startsWith(normBase + path.sep)) {
        try {
          const realBase = fs.realpathSync(normBase);
          if (realBase !== normBase && resolvedRealDir === realBase + candidateDir.slice(normBase.length)) {
            return true;
          }
        } catch {
          // Ignore unresolvable base
        }
      }
    }
    return false;
  };

  let st;
  try {
    st = fs.lstatSync(dir);
  } catch {
    return;
  }
  let realDir;
  try {
    realDir = fs.realpathSync(dir);
  } catch {
    if (st.isSymbolicLink()) {
      throw new Error(`Refusing to follow symlinked parent directory for ${label}`);
    }
    return;
  }
  if (realDir === dir) return;
  if (isAllowedOsPrefix(dir, realDir)) return;
  throw new Error(`Refusing to follow symlinked parent directory for ${label}`);
}

/**
 * Build the v3.6.0 Provider-Concentration (HHI) & Vendor Lock-In Risk Audit from an AgentRelay hub,
 * raw SQLite DatabaseSync, SQLite file path (opened read-only with O_NOFOLLOW | O_NONBLOCK),
 * or `null` (for synthetic profiles).
 */
export function buildVendorRiskReport(source, options = {}, ctx = {}) {
  const hasInjectedNow = Boolean(ctx && typeof ctx.now === 'function');
  const nowFn = hasInjectedNow ? ctx.now : () => Date.now();
  const opts = normalizeVendorRiskOptions(options);
  const { appVersion = '' } = options || {};
  const nowMs = resolveSafeNowMs(nowFn(), opts.days);
  const untilMs = opts.untilMs !== null ? opts.untilMs : nowMs;
  const sinceMs = opts.sinceMs !== null ? opts.sinceMs : untilMs - opts.days * DAY_MS;
  if (sinceMs > untilMs) {
    throw badRequest('since must be earlier than or equal to until');
  }
  if (untilMs - sinceMs > VENDOR_RISK_MAX_SPAN_DAYS * DAY_MS) {
    throw badRequest(`time range between since and until must not exceed ${VENDOR_RISK_MAX_SPAN_DAYS} days`);
  }

  if (opts.profile !== 'ledger') {
    return computeVendorRiskAudit({
      ...options,
      rows: [],
      nowMs,
      truncated: false,
      appVersion,
    });
  }

  if (source && typeof source.getLedgerVendorRiskRows === 'function') {
    const sinceIso = new Date(sinceMs).toISOString();
    const untilIso = new Date(untilMs).toISOString();
    const snap = source.getLedgerVendorRiskRows({ sinceIso, untilIso, limit: VENDOR_RISK_MAX_ROWS });
    return computeVendorRiskAudit({
      ...options,
      rows: snap.rows,
      privacyPolicy: snap.privacyPolicy ?? options.privacyPolicy ?? null,
      nowMs: hasInjectedNow || opts.untilMs !== null ? nowMs : snap.nowMs ?? nowMs,
      truncated: snap.truncated,
      appVersion,
    });
  }

  if (source && typeof source.getLedgerCompareRows === 'function') {
    const spanDaysFromNow = Math.max(
      opts.days,
      Math.min(3650, Math.ceil(Math.max(0, nowMs - sinceMs) / DAY_MS) + 1)
    );
    const snap = source.getLedgerCompareRows({ days: spanDaysFromNow, limit: VENDOR_RISK_MAX_ROWS });
    const privacyPolicy = typeof source.getPrivacyPolicy === 'function' ? source.getPrivacyPolicy() : null;
    return computeVendorRiskAudit({
      ...options,
      rows: snap.rows,
      privacyPolicy,
      nowMs: hasInjectedNow || opts.untilMs !== null ? nowMs : snap.nowMs ?? nowMs,
      truncated: snap.truncated,
      appVersion,
    });
  }

  if (source && typeof source.prepare === 'function') {
    const sinceIso = new Date(sinceMs).toISOString();
    const untilIso = new Date(untilMs).toISOString();
    const data = readVendorRiskRowsFromSqlite(source, sinceIso, untilIso);
    return computeVendorRiskAudit({ ...options, ...data, nowMs, appVersion });
  }

  if (typeof source === 'string' && source.trim()) {
    const trimmedPath = source.trim();
    const sinceIso = new Date(sinceMs).toISOString();
    const untilIso = new Date(untilMs).toISOString();
    if (trimmedPath === ':memory:') {
      const db = new DatabaseSync(':memory:', { readOnly: true });
      try {
        const data = readVendorRiskRowsFromSqlite(db, sinceIso, untilIso);
        return computeVendorRiskAudit({ ...options, ...data, nowMs, appVersion });
      } finally {
        db.close();
      }
    }

    if (VR_CONTROL_CHARS_RE.test(trimmedPath)) {
      throw new Error('Database path must be a valid printable file path');
    }
    if (/(?:^|[\\/])\.\.(?:[\\/]|$)/.test(trimmedPath)) {
      throw new Error('Database path must not contain path traversal segments (..)');
    }
    const resolvedDbPath = path.resolve(trimmedPath);
    assertNoSymlinkParent(resolvedDbPath, 'database');

    const openFlags =
      fs.constants.O_RDONLY |
      (fs.constants.O_NOFOLLOW || 0) |
      (fs.constants.O_NONBLOCK || 0);
    let fd;
    try {
      fd = fs.openSync(resolvedDbPath, openFlags);
    } catch (err) {
      if (err && err.code === 'ENOENT') {
        throw new Error('Database file not found');
      }
      if (err && err.code === 'ELOOP') {
        throw new Error('Refusing to open symlink as database file');
      }
      throw new Error(`Unable to open database file (${err?.code || 'ERR'})`);
    }

    let db = null;
    try {
      const fdStat = fs.fstatSync(fd);
      if (!fdStat.isFile()) {
        throw new Error('Refusing to open non-regular file as database');
      }

      let hasWalSidecar = false;
      for (const suffix of ['-wal', '-shm', '-journal']) {
        try {
          const st = fs.lstatSync(`${resolvedDbPath}${suffix}`);
          if (st.isSymbolicLink() || !st.isFile()) {
            throw new Error('Refusing to open database with unsafe WAL sidecar');
          }
          hasWalSidecar = true;
        } catch (err) {
          if (err && err.code === 'ENOENT') continue;
          if (err && /unsafe WAL sidecar/.test(err.message)) throw err;
          throw new Error('Unable to validate database WAL sidecar');
        }
      }

      if (process.platform === 'linux' && !hasWalSidecar) {
        try {
          db = new DatabaseSync(`/proc/self/fd/${fd}`, { readOnly: true });
        } catch {
          throw new Error('Unable to read SQLite ledger database');
        }
      } else {
        const pre = fs.lstatSync(resolvedDbPath);
        if (pre.isSymbolicLink() || !pre.isFile() || pre.dev !== fdStat.dev || pre.ino !== fdStat.ino) {
          throw new Error('Refusing to open database file that changed during validation');
        }
        try {
          db = new DatabaseSync(resolvedDbPath, { readOnly: true });
        } catch {
          throw new Error('Unable to read SQLite ledger database');
        }
        const post = fs.lstatSync(resolvedDbPath);
        if (post.isSymbolicLink() || !post.isFile() || post.dev !== fdStat.dev || post.ino !== fdStat.ino) {
          throw new Error('Refusing to open database file that changed during open');
        }
      }

      const data = readVendorRiskRowsFromSqlite(db, sinceIso, untilIso);
      return computeVendorRiskAudit({ ...options, ...data, nowMs, appVersion });
    } finally {
      if (db) {
        try {
          db.close();
        } catch {
          // Ignore close error
        }
      }
      fs.closeSync(fd);
    }
  }

  throw new Error('Vendor-risk ledger audit requires an AgentRelay hub, a SQLite database, or a SQLite path');
}

export function buildVendorRiskHtmlReport(source, options = {}, ctx = {}) {
  const report = buildVendorRiskReport(source, options, ctx);
  return { report, html: formatVendorRiskHtml(report) };
}

/* ------------------------------------------------------------------------- */
/* Renderers: Text, JSON, Formula-Safe CSV, Markdown, Airgapped SVG HTML     */
/* ------------------------------------------------------------------------- */

const fmtUsd = (n, dp = 2) => {
  const v = finiteNum(n);
  const clamped = Math.max(-MAX_TOTAL_COST_USD, Math.min(MAX_TOTAL_COST_USD, v));
  const sign = clamped < 0 ? '-' : '';
  return `${sign}$${Math.abs(clamped).toFixed(dp)}`;
};

const fmtPct = (n, dp = 1) => `${Math.max(0, Math.min(100, finiteNum(n))).toFixed(dp)}%`;
const fmtHhi = (n) => String(Math.max(0, Math.min(10_000, Math.round(finiteNum(n)))));
const fmtInt = (n) => String(Math.max(0, Math.round(finiteNum(n))));

const safeText = (s) => cleanWhitespaceSafe(s);
const MD_DEFANG_COLON = '\u0000MDCOLON\u0000';
const MD_DEFANG_DOT = '\u0000MDDOT\u0000';
const MD_DEFANG_AT = '\u0000MDAT\u0000';

const defangMdLinksCore = (s, { colon = '[:]', dot = '[.]', at = '[@]' } = {}) =>
  String(s ?? '')
    .replace(/(?<![a-z0-9+.-])([0-9+.-]*[a-z][a-z0-9+.-]*):\/\//gi, `$1${colon}//`)
    .replace(/(?<![A-Za-z0-9+.-])(mailto|xmpp):(?=[^\s(])/gi, `$1${colon}`)
    .replace(/(?<![A-Za-z0-9._%+-])([A-Za-z0-9._%+-]+)@([A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)+)/g, `$1${at}$2`)
    .replace(/(?<![A-Za-z0-9_.-])(www)\.(?=[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)/gi, `$1${dot}`);

const defangMdLinks = (s) => defangMdLinksCore(s);
const safeMd = (s) =>
  cleanSecretSafe(
    defangMdLinksCore(cleanWhitespaceSafe(s), {
      colon: MD_DEFANG_COLON,
      dot: MD_DEFANG_DOT,
      at: MD_DEFANG_AT,
    })
      .replace(/([\\|`*_[\]<>])/g, '\\$1')
      .split(MD_DEFANG_COLON)
      .join('[:]')
      .split(MD_DEFANG_DOT)
      .join('[.]')
      .split(MD_DEFANG_AT)
      .join('[@]')
  );
const safeMdCode = (s) => {
  const scrubbed = defangMdLinks(cleanSecretSafe(cleanWhitespaceSafe(s).replace(/`/g, '')));
  const escaped = scrubbed.replace(/\\/g, '\\\\').replace(/\|/g, '\\|');
  return `\`${escaped || 'none'}\``;
};

function safeBucketList(arr, max = VENDOR_RISK_MAX_BUCKETS) {
  if (!Array.isArray(arr)) return [];
  return arr.filter((x) => x && typeof x === 'object' && !Array.isArray(x)).slice(0, max);
}

function safeRecs(report) {
  if (!report || !Array.isArray(report.recommendations)) return [];
  return report.recommendations
    .filter((m) => m && typeof m === 'object' && !Array.isArray(m))
    .slice(0, 16);
}

/**
 * Formula-injection safe CSV cell sanitizer (OWASP CSV Injection + bidi strip + secret scrubbing).
 */
export function sanitizeVendorRiskCsvCell(value) {
  if (typeof value === 'number' && Number.isFinite(value)) return String(value);
  if (typeof value === 'boolean') return value ? 'true' : 'false';
  if (value === null || value === undefined) return '';
  const raw = String(value).replace(INVISIBLE_FORMAT_RE, '');
  const hadLeadingTabOrCr = /^[\t\r]/.test(raw);
  const trimmedLead = raw.replace(/^[\t\r\n]+/, '');
  const cleaned = cleanWhitespaceSafe(trimmedLead);
  const neutralized = hadLeadingTabOrCr || isFormulaLike(cleaned) ? `'${cleaned}` : cleaned;
  return `"${neutralized.replace(/"/g, '""')}"`;
}

export function formatVendorRiskText(report) {
  const r = report && typeof report === 'object' ? report : computeVendorRiskAudit();
  const s = r.summary && typeof r.summary === 'object' ? r.summary : {};
  const t = r.thresholds && typeof r.thresholds === 'object' ? r.thresholds : {};
  const bd = r.breakdowns && typeof r.breakdowns === 'object' ? r.breakdowns : {};
  const providers = safeBucketList(bd.providers, 15);
  const models = safeBucketList(bd.models, 15);
  const workspaces = safeBucketList(bd.workspaces, 15);
  const recs = safeRecs(r);

  const lines = [
    'AgentRelay AI FinOps Provider-Concentration (HHI) & Vendor Lock-In Risk Audit',
    `Profile: ${safeText(r.profile || VENDOR_RISK_DEFAULT_PROFILE)} | Window: ${round2(r.days || VENDOR_RISK_DEFAULT_DAYS)}d | Workspace: ${safeText(r.workspace || 'all')}`,
    `Thresholds: Max Provider Share <= ${fmtPct(t.maxProviderShare ?? VENDOR_RISK_DEFAULT_MAX_PROVIDER_SHARE, 0)} | Max HHI <= ${fmtHhi(t.maxHhi ?? VENDOR_RISK_DEFAULT_MAX_HHI)}`,
    `Grade: ${safeText(s.grade || 'DIVERSIFIED')} (Lock-In Risk Score ${Math.max(0, Math.min(100, Math.round(finiteNum(s.lockInRiskScore))))}/100) | Reconciliation: ${s.reconciliationOk ? 'PENNY EXACT' : 'MISMATCH'}`,
    `HHI Concentration: Provider Spend HHI ${fmtHhi(s.providerSpendHhi)} [${safeText(s.providerSpendHhiBand || 'DIVERSIFIED')}] | Provider Req HHI ${fmtHhi(s.providerRequestHhi)} [${safeText(s.providerRequestHhiBand || 'DIVERSIFIED')}] | Model Spend HHI ${fmtHhi(s.modelSpendHhi)} | Model Req HHI ${fmtHhi(s.modelRequestHhi)}`,
    `Top Exposure: Provider "${safeText(s.topProvider || 'none')}" (${fmtPct(s.topProviderSharePct)}) | Model "${safeText(s.topModel || 'none')}" (${fmtPct(s.topModelSharePct)}) | Active Providers ${fmtInt(s.distinctProviders)} / Tiers ${fmtInt(s.distinctActiveTiers)}`,
    `Independence & Privacy: Local Independence ${fmtPct(s.localIndependencePct)} | ZDR Coverage ${fmtPct(s.zdrCoveragePct)} | Portable Fallback ${fmtPct(s.portableFallbackCoveragePct)}`,
    `Spend Reconciliation: Total ${fmtUsd(s.totalSpendUsd)} | Top Provider ${fmtUsd(s.topProviderSpendUsd)} | Non-Portable ${fmtUsd(s.nonPortableSpendUsd)} (${fmtPct(s.nonPortableSpendSharePct)}) | Portable ${fmtUsd(s.portableSpendUsd)}`,
    '',
    'Provider Concentration Breakdown:',
  ];

  if (!providers.length) {
    lines.push('  (no provider usage in window)');
  } else {
    for (const p of providers) {
      lines.push(
        `  - ${safeText(p.provider || 'unknown')} [${safeText(p.concentrationLevel || 'LOW')}]: ` +
          `${fmtInt(p.requests)} reqs (${fmtPct(p.requestSharePct)}) | spend ${fmtUsd(p.spendUsd)} (${fmtPct(p.spendSharePct)}) | ` +
          `HHI contrib req ${fmtHhi(p.hhiRequestContribution)} / spend ${fmtHhi(p.hhiSpendContribution)} | ` +
          `ZDR ${fmtPct(p.zdrCoveragePct)} | Portable ${fmtPct(p.portableCoveragePct)}`
      );
    }
  }

  if (models.length) {
    lines.push('');
    lines.push('Model Concentration Breakdown:');
    for (const m of models) {
      lines.push(
        `  - ${safeText(m.model || 'unknown')} [${safeText(m.provider || 'unknown')}/${safeText(m.tier || 'cloud')}]: ` +
          `${fmtInt(m.requests)} reqs (${fmtPct(m.requestSharePct)}) | spend ${fmtUsd(m.spendUsd)} (${fmtPct(m.spendSharePct)}) | ` +
          `${m.portable ? 'portable' : 'locked'} | ${m.zdrCovered ? 'ZDR' : 'non-ZDR'}`
      );
    }
  }

  if (workspaces.length) {
    lines.push('');
    lines.push('Workspace Concentration Breakdown:');
    for (const w of workspaces) {
      lines.push(
        `  - ${safeText(w.workspace || 'default')} [${safeText(w.grade || 'DIVERSIFIED')}]: ${fmtInt(w.requests)} reqs | ` +
          `${fmtInt(w.distinctProviders)} providers | top "${safeText(w.topProvider || 'none')}" (${fmtPct(w.topProviderSharePct)}) | ` +
          `HHI req ${fmtHhi(w.providerRequestHhi)} / spend ${fmtHhi(w.providerSpendHhi)} | spend ${fmtUsd(w.spendUsd)}`
      );
    }
  }

  if (recs.length) {
    lines.push('');
    lines.push('Prioritized Vendor-Diversification Recommendations:');
    for (const rec of recs) {
      lines.push(`  - [${safeText(rec.priority || 'LOW')}] ${safeText(rec.title || '')}: ${safeText(rec.action || '')}`);
    }
  }

  return `${lines.join('\n')}\n`;
}

export function formatVendorRiskJson(report) {
  const r = report && typeof report === 'object' ? report : computeVendorRiskAudit();
  return `${JSON.stringify(r, (_k, v) => (typeof v === 'string' ? cleanWhitespaceSafe(v) : v), 2)}\n`;
}

export const VENDOR_RISK_CSV_COLUMNS = Object.freeze([
  'scope_type',
  'scope_name',
  'provider',
  'tier',
  'requests',
  'request_share_pct',
  'spend_usd',
  'spend_share_pct',
  'provider_req_hhi',
  'provider_spend_hhi',
  'local_independence_pct',
  'zdr_coverage_pct',
  'portable_coverage_pct',
  'lock_in_risk_score',
  'grade',
  'profile',
  'workspace_filter',
]);

export function formatVendorRiskCsv(report) {
  const r = report && typeof report === 'object' ? report : computeVendorRiskAudit();
  const s = r.summary && typeof r.summary === 'object' ? r.summary : {};
  const bd = r.breakdowns && typeof r.breakdowns === 'object' ? r.breakdowns : {};
  const score = Math.max(0, Math.min(100, Math.round(finiteNum(s.lockInRiskScore))));
  const grade = String(s.grade ?? 'DIVERSIFIED');
  const prof = String(r.profile ?? VENDOR_RISK_DEFAULT_PROFILE);
  const wsFilter = String(r.workspace ?? 'all');

  const lines = [VENDOR_RISK_CSV_COLUMNS.map((h) => sanitizeVendorRiskCsvCell(h)).join(',')];

  const emitRow = (scopeType, scopeName, rowObj) => {
    const row = [
      scopeType,
      String(scopeName ?? ''),
      String(rowObj.provider ?? ''),
      String(rowObj.tier ?? ''),
      Math.max(0, Math.round(finiteNum(rowObj.requests))),
      round2(safeNonNeg(rowObj.requestSharePct, 100)),
      round2(safeNonNeg(rowObj.spendUsd, MAX_TOTAL_COST_USD)),
      round2(safeNonNeg(rowObj.spendSharePct, 100)),
      Math.max(0, Math.min(10_000, Math.round(finiteNum(rowObj.providerReqHhi)))),
      Math.max(0, Math.min(10_000, Math.round(finiteNum(rowObj.providerSpendHhi)))),
      round2(safeNonNeg(rowObj.localIndependencePct, 100)),
      round2(safeNonNeg(rowObj.zdrCoveragePct, 100)),
      round2(safeNonNeg(rowObj.portableCoveragePct, 100)),
      score,
      String(rowObj.grade ?? grade),
      prof,
      wsFilter,
    ];
    lines.push(row.map(sanitizeVendorRiskCsvCell).join(','));
  };

  for (const p of safeBucketList(bd.providers)) {
    emitRow('provider', p.provider, {
      provider: p.provider,
      tier: p.dominantTier || '',
      requests: p.requests,
      requestSharePct: p.requestSharePct,
      spendUsd: p.spendUsd,
      spendSharePct: p.spendSharePct,
      providerReqHhi: p.hhiRequestContribution,
      providerSpendHhi: p.hhiSpendContribution,
      localIndependencePct: pct(p.localRequests, p.requests),
      zdrCoveragePct: p.zdrCoveragePct,
      portableCoveragePct: p.portableCoveragePct,
      grade,
    });
  }

  for (const m of safeBucketList(bd.models)) {
    emitRow('model', m.model, {
      provider: m.provider || '',
      tier: m.tier || '',
      requests: m.requests,
      requestSharePct: m.requestSharePct,
      spendUsd: m.spendUsd,
      spendSharePct: m.spendSharePct,
      providerReqHhi: s.modelRequestHhi,
      providerSpendHhi: s.modelSpendHhi,
      localIndependencePct: m.tier === 'local' ? 100 : 0,
      zdrCoveragePct: m.zdrCovered ? 100 : 0,
      portableCoveragePct: m.portable ? 100 : 0,
      grade,
    });
  }

  for (const w of safeBucketList(bd.workspaces)) {
    emitRow('workspace', w.workspace, {
      provider: w.topProvider || '',
      tier: '',
      requests: w.requests,
      requestSharePct: w.topProviderSharePct,
      spendUsd: w.spendUsd,
      spendSharePct: pct(w.spendUsd, s.totalSpendUsd),
      providerReqHhi: w.providerRequestHhi,
      providerSpendHhi: w.providerSpendHhi,
      localIndependencePct: w.localIndependencePct,
      zdrCoveragePct: w.zdrCoveragePct,
      portableCoveragePct: w.portableCoveragePct,
      grade: w.grade || grade,
    });
  }

  return `${lines.join('\r\n')}\r\n`;
}

export function formatVendorRiskMarkdown(report) {
  const r = report && typeof report === 'object' ? report : computeVendorRiskAudit();
  const s = r.summary && typeof r.summary === 'object' ? r.summary : {};
  const t = r.thresholds && typeof r.thresholds === 'object' ? r.thresholds : {};
  const bd = r.breakdowns && typeof r.breakdowns === 'object' ? r.breakdowns : {};
  const providers = safeBucketList(bd.providers, 20);
  const models = safeBucketList(bd.models, 20);
  const workspaces = safeBucketList(bd.workspaces, 20);
  const recs = safeRecs(r);

  const lines = [
    '# AgentRelay AI FinOps Provider-Concentration (HHI) & Vendor Lock-In Risk Audit',
    '',
    `- **Profile:** ${safeMdCode(r.profile || VENDOR_RISK_DEFAULT_PROFILE)} | **Window:** ${round2(r.days || VENDOR_RISK_DEFAULT_DAYS)}d | **Workspace:** ${safeMdCode(r.workspace || 'all')}`,
    `- **Grade:** **${safeMd(s.grade || 'DIVERSIFIED')}** (Lock-In Risk Score \`${Math.max(0, Math.min(100, Math.round(finiteNum(s.lockInRiskScore))))}/100\`) | **Reconciliation:** ${s.reconciliationOk ? 'PENNY EXACT (`$0.00` drift)' : 'MISMATCH'}`,
    `- **HHI Concentration:** Provider Spend HHI **${fmtHhi(s.providerSpendHhi)}** (${safeMd(s.providerSpendHhiBand || 'DIVERSIFIED')}) | Provider Req HHI **${fmtHhi(s.providerRequestHhi)}** (${safeMd(s.providerRequestHhiBand || 'DIVERSIFIED')}) | Target \`<= ${fmtHhi(t.maxHhi ?? VENDOR_RISK_DEFAULT_MAX_HHI)}\``,
    `- **Top Exposure:** Top Provider ${safeMdCode(s.topProvider || 'none')} (**${fmtPct(s.topProviderSharePct)}**, target \`<= ${fmtPct(t.maxProviderShare ?? VENDOR_RISK_DEFAULT_MAX_PROVIDER_SHARE, 0)}\`) | Top Model ${safeMdCode(s.topModel || 'none')} (**${fmtPct(s.topModelSharePct)}**)`,
    `- **Resilience & Privacy:** Tier-1 Local Independence **${fmtPct(s.localIndependencePct)}** | ZDR Privacy Coverage **${fmtPct(s.zdrCoveragePct)}** | Portable Fallback **${fmtPct(s.portableFallbackCoveragePct)}**`,
    `- **Penny-Reconciled Spend:** Total **${fmtUsd(s.totalSpendUsd)}** | Top Provider **${fmtUsd(s.topProviderSpendUsd)}** | Non-Portable **${fmtUsd(s.nonPortableSpendUsd)}** (${fmtPct(s.nonPortableSpendSharePct)})`,
    '',
    '## Provider Concentration Breakdown',
    '',
    '| Provider | Level | Reqs | Req Share | Spend | Spend Share | HHI Contrib (Req/Spend) | ZDR % | Portable % |',
    '|---|---|---:|---:|---:|---:|---:|---:|---:|',
  ];

  if (!providers.length) {
    lines.push('| _No provider usage_ | LOW | 0 | 0.0% | $0.00 | 0.0% | 0 / 0 | 0.0% | 0.0% |');
  } else {
    for (const p of providers) {
      lines.push(
        `| ${safeMdCode(p.provider || 'unknown')} | **${safeMd(p.concentrationLevel || 'LOW')}** | ${fmtInt(p.requests)} | ${fmtPct(p.requestSharePct)} | ${fmtUsd(p.spendUsd)} | **${fmtPct(p.spendSharePct)}** | ${fmtHhi(p.hhiRequestContribution)} / ${fmtHhi(p.hhiSpendContribution)} | ${fmtPct(p.zdrCoveragePct)} | ${fmtPct(p.portableCoveragePct)} |`
      );
    }
  }

  lines.push('');
  lines.push('## Model Concentration Breakdown');
  lines.push('');
  lines.push('| Model | Provider | Tier | Reqs | Req Share | Spend | Spend Share | Portable | ZDR |');
  lines.push('|---|---|---|---:|---:|---:|---:|---|---|');

  if (!models.length) {
    lines.push('| _No model usage_ | - | - | 0 | 0.0% | $0.00 | 0.0% | - | - |');
  } else {
    for (const m of models) {
      lines.push(
        `| ${safeMdCode(m.model || 'unknown')} | ${safeMdCode(m.provider || 'unknown')} | ${safeMd(m.tier || 'cloud')} | ${fmtInt(m.requests)} | ${fmtPct(m.requestSharePct)} | ${fmtUsd(m.spendUsd)} | ${fmtPct(m.spendSharePct)} | ${m.portable ? 'Yes' : 'No'} | ${m.zdrCovered ? 'Yes' : 'No'} |`
      );
    }
  }

  lines.push('');
  lines.push('## Workspace Concentration Breakdown');
  lines.push('');
  lines.push('| Workspace | Grade | Reqs | Providers | Top Provider (Share) | HHI (Req / Spend) | Local % | ZDR % | Spend |');
  lines.push('|---|---|---:|---:|---|---:|---:|---:|---:|');

  if (!workspaces.length) {
    lines.push('| _No workspace usage_ | DIVERSIFIED | 0 | 0 | - | 0 / 0 | 0.0% | 0.0% | $0.00 |');
  } else {
    for (const w of workspaces) {
      lines.push(
        `| **${safeMd(w.workspace || 'default')}** | ${safeMd(w.grade || 'DIVERSIFIED')} | ${fmtInt(w.requests)} | ${fmtInt(w.distinctProviders)} | ${safeMdCode(w.topProvider || 'none')} (${fmtPct(w.topProviderSharePct)}) | ${fmtHhi(w.providerRequestHhi)} / ${fmtHhi(w.providerSpendHhi)} | ${fmtPct(w.localIndependencePct)} | ${fmtPct(w.zdrCoveragePct)} | ${fmtUsd(w.spendUsd)} |`
      );
    }
  }

  if (recs.length) {
    lines.push('');
    lines.push('## Prioritized Vendor-Diversification Recommendations');
    lines.push('');
    for (const rec of recs) {
      lines.push(`- **[${safeMd(rec.priority || 'LOW')}] ${safeMd(rec.title || '')}:** ${safeMd(rec.action || '')}`);
    }
  }

  return `${lines.join('\n')}\n`;
}

/* ------------------------------------------------------------------------- */
/* Standalone Airgapped Dark-Mode Executive SVG HTML Report                  */
/* ------------------------------------------------------------------------- */

export const VENDOR_RISK_HTML_CSS = `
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
main { max-width: 1140px; margin: 0 auto; padding: 28px 24px 40px; }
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
section { background: var(--surface); border: 1px solid var(--line); border-radius: 10px; padding: 18px 20px; margin: 0 0 18px; break-inside: avoid; }
.kpis { display: grid; grid-template-columns: repeat(auto-fit, minmax(165px, 1fr)); gap: 10px; margin-top: 10px; }
.kpi { background: var(--surface-2); border: 1px solid var(--line); border-radius: 8px; padding: 10px 12px; }
.kpi-label { color: var(--muted); font-size: 11px; text-transform: uppercase; letter-spacing: 0.06em; }
.kpi-value { font: 700 19px/1.3 var(--mono); margin-top: 2px; }
.kpi-note { color: var(--muted); font-size: 12px; margin-top: 2px; }
.chart-wrap { background: var(--surface-2); border: 1px solid var(--line); border-radius: 8px; padding: 14px; }
.chart-title { font-weight: 700; font-size: 13px; margin: 0 0 4px; }
.chart-sub { color: var(--muted); font-size: 12px; margin: 0 0 10px; }
svg.chart { width: 100%; max-width: 1060px; height: auto; display: block; }
.svg-grid { stroke: #23304a; stroke-width: 1; }
.svg-axis { stroke: #475569; stroke-width: 1.2; }
.svg-cap { stroke: #fbbf24; stroke-width: 1.5; stroke-dasharray: 6 4; opacity: 0.9; }
.bar-spend { fill: #f87171; opacity: 0.92; }
.bar-spend-safe { fill: #34d399; opacity: 0.92; }
.bar-req { fill: #38bdf8; opacity: 0.85; }
.svg-label { fill: #94a3b8; font-family: ui-monospace, "SFMono-Regular", Menlo, Consolas, monospace; font-size: 11px; }
.svg-val { fill: #e2e8f0; font-family: ui-monospace, "SFMono-Regular", Menlo, Consolas, monospace; font-size: 10.5px; font-weight: 700; }
.legend { display: flex; gap: 14px; flex-wrap: wrap; margin-top: 8px; font-size: 12px; color: var(--muted); }
.leg-item { display: inline-flex; align-items: center; gap: 6px; }
.leg-swatch { display: inline-block; width: 10px; height: 10px; border-radius: 2px; }
.sw-req { background: #38bdf8; }
.sw-spend-safe { background: #34d399; }
.sw-spend-hi { background: #f87171; }
.sw-cap { background: #fbbf24; }
table { width: 100%; border-collapse: collapse; margin-top: 10px; font-size: 13px; }
th, td { border-bottom: 1px solid var(--line); padding: 7px 8px; text-align: left; vertical-align: top; }
th { color: var(--muted); font-weight: 600; font-size: 12px; text-transform: uppercase; letter-spacing: 0.04em; }
td.num, th.num { text-align: right; font-family: var(--mono); white-space: nowrap; }
.mono { font-family: var(--mono); font-size: 12px; }
.sub { display: block; color: var(--muted); font-size: 12px; margin-top: 2px; }
ul.rec-list { list-style: none; padding: 0; margin: 8px 0 0; display: grid; gap: 8px; }
ul.rec-list li { background: var(--surface-2); border: 1px solid var(--line); border-radius: 8px; padding: 10px 12px; }
footer { color: var(--muted); font-size: 12px; text-align: center; margin-top: 20px; }
@media print {
  :root { color-scheme: light; --bg: #ffffff; --surface: #ffffff; --surface-2: #f8fafc; --ink: #0f172a; --muted: #475569; --line: #cbd5e1; }
  body { font-size: 10.5pt; }
  main { max-width: none; padding: 0; }
}
`;

export const VENDOR_RISK_HTML_STYLE_HASH = `sha256-${crypto
  .createHash('sha256')
  .update(VENDOR_RISK_HTML_CSS, 'utf8')
  .digest('base64')}`;

export const VENDOR_RISK_HTML_CSP = `default-src 'none'; style-src '${VENDOR_RISK_HTML_STYLE_HASH}'; img-src 'none'; font-src 'none'; script-src 'none'; connect-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'`;

export const escVendorRiskHtml = (v) => escHtml(defangUrls(cleanWhitespaceSafe(v)));

const ALLOWED_HTML_GRADE = Object.assign(Object.create(null), {
  DIVERSIFIED: 'b-ok',
  MODERATE: 'b-info',
  CONCENTRATED: 'b-warn',
  CRITICAL_LOCKIN: 'b-fail',
});

const ALLOWED_HTML_PRIO = Object.assign(Object.create(null), {
  LOW: 'b-ok',
  MEDIUM: 'b-info',
  HIGH: 'b-warn',
  CRITICAL: 'b-fail',
});

const gradeCls = (g) => {
  const k = String(g ?? '').toUpperCase();
  return Object.hasOwn(ALLOWED_HTML_GRADE, k) ? ALLOWED_HTML_GRADE[k] : 'b-info';
};

const prioCls = (prio) => {
  const k = String(prio ?? '').toUpperCase();
  return Object.hasOwn(ALLOWED_HTML_PRIO, k) ? ALLOWED_HTML_PRIO[k] : 'b-info';
};

const fmtSvgCoord = (n, min = 0, max = 2000) => {
  const v = Number(n);
  if (!Number.isFinite(v)) return min.toFixed(1);
  return Math.max(min, Math.min(max, v)).toFixed(1);
};

function renderVendorRiskChartSvg(report) {
  const W = 960;
  const H = 310;
  const padL = 62;
  const padR = 28;
  const padT = 28;
  const padB = 64;
  const plotW = W - padL - padR;
  const plotH = H - padT - padB;

  const bd = report && typeof report.breakdowns === 'object' && report.breakdowns ? report.breakdowns : {};
  const t = report && typeof report.thresholds === 'object' && report.thresholds ? report.thresholds : {};
  const maxShareCap = Math.max(
    VENDOR_RISK_MIN_MAX_PROVIDER_SHARE,
    Math.min(100, finiteNum(t.maxProviderShare ?? VENDOR_RISK_DEFAULT_MAX_PROVIDER_SHARE))
  );
  const providers = safeBucketList(bd.providers, 10);

  const yOf = (sharePct) => {
    const clamped = Math.max(0, Math.min(100, finiteNum(sharePct)));
    return padT + plotH - (clamped / 100) * plotH;
  };

  const gridLines = [];
  for (let i = 0; i <= 4; i++) {
    const val = (4 - i) * 25;
    const y = padT + (plotH * i) / 4;
    gridLines.push(
      `<line class="svg-grid" x1="${fmtSvgCoord(padL, 0, W)}" y1="${fmtSvgCoord(y, 0, H)}" x2="${fmtSvgCoord(W - padR, 0, W)}" y2="${fmtSvgCoord(y, 0, H)}"/>` +
        `<text class="svg-label" x="${fmtSvgCoord(padL - 8, 0, W)}" y="${fmtSvgCoord(y + 4, 0, H)}" text-anchor="end">${escVendorRiskHtml(`${val}%`)}</text>`
    );
  }

  const capY = yOf(maxShareCap);
  const capLine =
    `<line class="svg-cap" x1="${fmtSvgCoord(padL, 0, W)}" y1="${fmtSvgCoord(capY, padT, padT + plotH)}" x2="${fmtSvgCoord(W - padR, 0, W)}" y2="${fmtSvgCoord(capY, padT, padT + plotH)}"/>` +
    `<text class="svg-label" x="${fmtSvgCoord(W - padR - 4, padL, W - padR)}" y="${fmtSvgCoord(Math.max(padT + 12, capY - 5), padT + 10, padT + plotH)}" text-anchor="end">Max Share Cap ${escVendorRiskHtml(`${Math.round(maxShareCap)}%`)}</text>`;

  const bars = [];
  if (!providers.length) {
    bars.push(
      `<text class="svg-label" x="${fmtSvgCoord(padL + plotW / 2, 0, W)}" y="${fmtSvgCoord(padT + plotH / 2, 0, H)}" text-anchor="middle">No provider usage in selected window</text>`
    );
  } else {
    const slotW = plotW / providers.length;
    const barW = Math.max(10, Math.min(34, (slotW - 18) / 2));
    providers.forEach((p, idx) => {
      const centerX = padL + slotW * idx + slotW / 2;
      const reqPct = Math.max(0, Math.min(100, finiteNum(p.requestSharePct)));
      const spendPct = Math.max(0, Math.min(100, finiteNum(p.spendSharePct)));
      const reqY = yOf(reqPct);
      const reqH = Math.max(0, padT + plotH - reqY);
      const spendY = yOf(spendPct);
      const spendH = Math.max(0, padT + plotH - spendY);
      const reqX = centerX - barW - 2;
      const spendX = centerX + 2;
      const overCap = spendPct > maxShareCap || reqPct > maxShareCap;
      const rawName = safeText(p.provider || 'unknown');
      const shortName = rawName.length > 13 ? `${rawName.slice(0, 12)}…` : rawName;

      bars.push(
        `<rect class="bar-req" x="${fmtSvgCoord(reqX, padL, W - padR)}" y="${fmtSvgCoord(reqY, padT, padT + plotH)}" width="${fmtSvgCoord(barW, 2, 48)}" height="${fmtSvgCoord(reqH, 0, plotH)}" rx="2" data-provider-idx="${idx}"/>` +
          `<rect class="${overCap ? 'bar-spend' : 'bar-spend-safe'}" x="${fmtSvgCoord(spendX, padL, W - padR)}" y="${fmtSvgCoord(spendY, padT, padT + plotH)}" width="${fmtSvgCoord(barW, 2, 48)}" height="${fmtSvgCoord(spendH, 0, plotH)}" rx="2" data-provider-idx="${idx}"/>` +
          `<text class="svg-val" x="${fmtSvgCoord(reqX + barW / 2, padL, W - padR)}" y="${fmtSvgCoord(Math.max(padT + 10, reqY - 4), padT + 10, padT + plotH)}" text-anchor="middle">${escVendorRiskHtml(`${Math.round(reqPct)}%`)}</text>` +
          `<text class="svg-val" x="${fmtSvgCoord(spendX + barW / 2, padL, W - padR)}" y="${fmtSvgCoord(Math.max(padT + 10, spendY - 4), padT + 10, padT + plotH)}" text-anchor="middle">${escVendorRiskHtml(`${Math.round(spendPct)}%`)}</text>` +
          `<text class="svg-label" x="${fmtSvgCoord(centerX, padL, W - padR)}" y="${fmtSvgCoord(padT + plotH + 18, 0, H)}" text-anchor="middle">${escVendorRiskHtml(shortName)}</text>`
      );
    });
  }

  return `<svg class="chart" id="vendorRiskChart" viewBox="0 0 ${W} ${H}" role="img" aria-label="Provider Spend and Request Share Concentration Chart against Max Provider Share threshold">
${gridLines.join('\n')}
${capLine}
<line class="svg-axis" x1="${fmtSvgCoord(padL, 0, W)}" y1="${fmtSvgCoord(padT, 0, H)}" x2="${fmtSvgCoord(padL, 0, W)}" y2="${fmtSvgCoord(padT + plotH, 0, H)}"/>
<line class="svg-axis" x1="${fmtSvgCoord(padL, 0, W)}" y1="${fmtSvgCoord(padT + plotH, 0, H)}" x2="${fmtSvgCoord(W - padR, 0, W)}" y2="${fmtSvgCoord(padT + plotH, 0, H)}"/>
<text class="svg-label" x="${fmtSvgCoord(padL + plotW / 2, 0, W)}" y="${fmtSvgCoord(H - 12, 0, H)}" text-anchor="middle">Active AI Providers — Request Share % vs Spend Share %</text>
${bars.join('\n')}
</svg>`;
}

/**
 * Standalone, 100% airgapped dark-mode executive SVG HTML Provider-Concentration (HHI) & Vendor Lock-In Report.
 * Zero <script>, zero on*=, zero inline style=, zero <form>, zero external URLs.
 */
export function formatVendorRiskHtml(report) {
  const r = report && typeof report === 'object' ? report : computeVendorRiskAudit();
  const s = r.summary && typeof r.summary === 'object' ? r.summary : {};
  const t = r.thresholds && typeof r.thresholds === 'object' ? r.thresholds : {};
  const bd = r.breakdowns && typeof r.breakdowns === 'object' ? r.breakdowns : {};
  const providers = safeBucketList(bd.providers, 25);
  const models = safeBucketList(bd.models, 25);
  const workspaces = safeBucketList(bd.workspaces, 25);
  const recs = safeRecs(r);

  const safeGenAt = cleanWhitespaceSafe(String(r.generatedAt || '').replace('T', ' ').replace(/\.\d+Z$/, ' UTC'));
  const gr = safeText(s.grade || 'DIVERSIFIED').toUpperCase();
  const score = Math.max(0, Math.min(100, Math.round(finiteNum(s.lockInRiskScore))));

  const kpi = (label, value, note = '') =>
    `<div class="kpi"><div class="kpi-label">${escVendorRiskHtml(label)}</div><div class="kpi-value">${escVendorRiskHtml(value)}</div>${note ? `<div class="kpi-note">${escVendorRiskHtml(note)}</div>` : ''}</div>`;

  const providerRows = providers.length
    ? providers
        .map(
          (p) =>
            `<tr>` +
            `<td class="mono"><strong>${escVendorRiskHtml(p.provider || 'unknown')}</strong><span class="sub">${escVendorRiskHtml(`${p.dominantTier || 'cloud'} · ${fmtInt(p.distinctModels)} model(s)`)}</span></td>` +
            `<td><span class="badge ${prioCls(p.concentrationLevel)}">${escVendorRiskHtml(p.concentrationLevel || 'LOW')}</span></td>` +
            `<td class="num">${escVendorRiskHtml(fmtInt(p.requests))}<span class="sub">${escVendorRiskHtml(fmtPct(p.requestSharePct))}</span></td>` +
            `<td class="num"><strong>${escVendorRiskHtml(fmtUsd(p.spendUsd))}</strong><span class="sub">${escVendorRiskHtml(fmtPct(p.spendSharePct))}</span></td>` +
            `<td class="num">${escVendorRiskHtml(`${fmtHhi(p.hhiRequestContribution)} / ${fmtHhi(p.hhiSpendContribution)}`)}</td>` +
            `<td class="num">${escVendorRiskHtml(fmtPct(p.zdrCoveragePct))}</td>` +
            `<td class="num">${escVendorRiskHtml(fmtPct(p.portableCoveragePct))}</td>` +
            `</tr>`
        )
        .join('\n')
    : '<tr><td colspan="7">No provider usage recorded in this window.</td></tr>';

  const modelRows = models.length
    ? models
        .map(
          (m) =>
            `<tr>` +
            `<td class="mono"><strong>${escVendorRiskHtml(m.model || 'unknown')}</strong><span class="sub">${escVendorRiskHtml(`${m.provider || 'unknown'} · ${m.tier || 'cloud'}`)}</span></td>` +
            `<td class="num">${escVendorRiskHtml(fmtInt(m.requests))}</td>` +
            `<td class="num">${escVendorRiskHtml(fmtPct(m.requestSharePct))}</td>` +
            `<td class="num">${escVendorRiskHtml(fmtUsd(m.spendUsd))}</td>` +
            `<td class="num">${escVendorRiskHtml(fmtPct(m.spendSharePct))}</td>` +
            `<td><span class="badge ${m.portable ? 'b-ok' : 'b-warn'}">${m.portable ? 'PORTABLE' : 'LOCKED'}</span></td>` +
            `<td><span class="badge ${m.zdrCovered ? 'b-ok' : 'b-fail'}">${m.zdrCovered ? 'ZDR' : 'NON-ZDR'}</span></td>` +
            `</tr>`
        )
        .join('\n')
    : '<tr><td colspan="7">No model usage recorded in this window.</td></tr>';

  const wsRows = workspaces.length
    ? workspaces
        .map(
          (w) =>
            `<tr>` +
            `<td><strong>${escVendorRiskHtml(w.workspace || 'default')}</strong></td>` +
            `<td><span class="badge ${gradeCls(w.grade)}">${escVendorRiskHtml(w.grade || 'DIVERSIFIED')}</span></td>` +
            `<td class="num">${escVendorRiskHtml(fmtInt(w.requests))}</td>` +
            `<td class="mono">${escVendorRiskHtml(w.topProvider || 'none')}<span class="sub">${escVendorRiskHtml(`${fmtPct(w.topProviderSharePct)} · ${fmtInt(w.distinctProviders)} prov`)}</span></td>` +
            `<td class="num">${escVendorRiskHtml(`${fmtHhi(w.providerRequestHhi)} / ${fmtHhi(w.providerSpendHhi)}`)}</td>` +
            `<td class="num">${escVendorRiskHtml(`${fmtPct(w.localIndependencePct)} / ${fmtPct(w.zdrCoveragePct)}`)}</td>` +
            `<td class="num">${escVendorRiskHtml(fmtUsd(w.spendUsd))}</td>` +
            `</tr>`
        )
        .join('\n')
    : '<tr><td colspan="7">No workspace usage recorded in this window.</td></tr>';

  const recItems = recs.length
    ? recs
        .map(
          (rec) =>
            `<li>` +
            `<span class="badge ${prioCls(rec.priority)}">${escVendorRiskHtml(rec.priority || 'LOW')}</span> ` +
            `<strong>${escVendorRiskHtml(rec.title || '')}</strong>` +
            `<span class="sub">${escVendorRiskHtml(rec.action || '')}</span>` +
            `</li>`
        )
        .join('\n')
    : '<li>No vendor-diversification actions required.</li>';

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="${VENDOR_RISK_HTML_CSP}">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<meta name="color-scheme" content="dark">
<title>AgentRelay AI FinOps Vendor Lock-In &amp; HHI Risk Audit · ${escVendorRiskHtml(r.profile || VENDOR_RISK_DEFAULT_PROFILE)}</title>
<style>${VENDOR_RISK_HTML_CSS}</style>
</head>
<body>
<main>
<header>
  <div>
    <h1>AgentRelay Provider-Concentration (HHI) &amp; Vendor Lock-In Risk Audit</h1>
    <p class="meta">Profile: ${escVendorRiskHtml(r.profile || VENDOR_RISK_DEFAULT_PROFILE)} · Window: ${escVendorRiskHtml(String(round2(r.days || VENDOR_RISK_DEFAULT_DAYS)))}d · Workspace: ${escVendorRiskHtml(r.workspace || 'all')} · Caps: Top Share &le; ${escVendorRiskHtml(fmtPct(t.maxProviderShare ?? VENDOR_RISK_DEFAULT_MAX_PROVIDER_SHARE, 0))}, HHI &le; ${escVendorRiskHtml(fmtHhi(t.maxHhi ?? VENDOR_RISK_DEFAULT_MAX_HHI))} · Generated ${escVendorRiskHtml(safeGenAt)}${r.appVersion ? ` · AgentRelay v${escVendorRiskHtml(r.appVersion)}` : ''}</p>
  </div>
  <div class="badges">
    <span class="badge ${gradeCls(gr)}">${escVendorRiskHtml(gr)}</span>
    <span class="badge b-info">LOCK-IN RISK ${escVendorRiskHtml(String(score))}/100</span>
    <span class="badge ${s.reconciliationOk ? 'b-ok' : 'b-fail'}">${s.reconciliationOk ? 'PENNY EXACT' : 'MISMATCH'}</span>
    <span class="badge b-ok">AIRGAPPED · 0 EXTERNAL URLS</span>
  </div>
</header>

<section>
  <h2>Executive Concentration &amp; Lock-In Summary</h2>
  <div class="kpis">
    ${kpi('Provider Spend HHI', fmtHhi(s.providerSpendHhi), `${safeText(s.providerSpendHhiBand || 'DIVERSIFIED')} · Req HHI ${fmtHhi(s.providerRequestHhi)}`)}
    ${kpi('Top Provider Share', fmtPct(s.topProviderSharePct), `${safeText(s.topProvider || 'none')} · ${fmtInt(s.distinctProviders)} active`)}
    ${kpi('Local Independence', fmtPct(s.localIndependencePct), `${fmtInt(s.localRequests)} / ${fmtInt(s.totalRequests)} local reqs`)}
    ${kpi('ZDR Privacy Coverage', fmtPct(s.zdrCoveragePct), `${fmtInt(s.nonZdrCloudRequests)} non-ZDR cloud reqs`)}
    ${kpi('Portable Fallback', fmtPct(s.portableFallbackCoveragePct), `${fmtInt(s.portableRequests)} portable reqs`)}
    ${kpi('Non-Portable Spend', fmtUsd(s.nonPortableSpendUsd), `${fmtPct(s.nonPortableSpendSharePct)} of ${fmtUsd(s.totalSpendUsd)}`)}
  </div>
</section>

<section>
  <h2>Provider Spend &amp; Request HHI Concentration Chart</h2>
  <div class="chart-wrap">
    <p class="chart-title">Per-Provider Request Share % vs Spend Share % (0–100%)</p>
    <p class="chart-sub">Bars exceeding the dashed Max Provider Share cap highlight concentration risk. Exact BigInt math guarantees Top Provider + Other = Total Spend and Portable + Non-Portable = Total Spend.</p>
    ${renderVendorRiskChartSvg(r)}
    <div class="legend">
      <span class="leg-item"><span class="leg-swatch sw-req"></span>Request Share %</span>
      <span class="leg-item"><span class="leg-swatch sw-spend-safe"></span>Spend Share % (Within Cap)</span>
      <span class="leg-item"><span class="leg-swatch sw-spend-hi"></span>Spend Share % (Exceeds Cap)</span>
      <span class="leg-item"><span class="leg-swatch sw-cap"></span>Max Provider Share Cap</span>
    </div>
  </div>
</section>

<section>
  <h2>Provider Concentration Table</h2>
  <table>
    <thead>
      <tr>
        <th scope="col">Provider</th>
        <th scope="col">Risk Level</th>
        <th scope="col" class="num">Requests</th>
        <th scope="col" class="num">Spend</th>
        <th scope="col" class="num">HHI Contrib (Req / Spend)</th>
        <th scope="col" class="num">ZDR %</th>
        <th scope="col" class="num">Portable %</th>
      </tr>
    </thead>
    <tbody>
${providerRows}
    </tbody>
  </table>
</section>

<section>
  <h2>Model Concentration Table</h2>
  <table>
    <thead>
      <tr>
        <th scope="col">Model</th>
        <th scope="col" class="num">Requests</th>
        <th scope="col" class="num">Req Share</th>
        <th scope="col" class="num">Spend</th>
        <th scope="col" class="num">Spend Share</th>
        <th scope="col">Portability</th>
        <th scope="col">Privacy</th>
      </tr>
    </thead>
    <tbody>
${modelRows}
    </tbody>
  </table>
</section>

<section>
  <h2>Workspace Concentration Breakdown</h2>
  <table>
    <thead>
      <tr>
        <th scope="col">Workspace</th>
        <th scope="col">Grade</th>
        <th scope="col" class="num">Requests</th>
        <th scope="col">Top Provider</th>
        <th scope="col" class="num">HHI (Req / Spend)</th>
        <th scope="col" class="num">Local / ZDR</th>
        <th scope="col" class="num">Total Spend</th>
      </tr>
    </thead>
    <tbody>
${wsRows}
    </tbody>
  </table>
</section>

<section>
  <h2>Prioritized Vendor-Diversification Recommendations</h2>
  <ul class="rec-list">
${recItems}
  </ul>
</section>

<footer>
  Generated locally by AgentRelay · Zero external requests · Zero JavaScript · SHA-256 CSP hardened
</footer>
</main>
</body>
</html>
`;
}
