/**
 * v3.5.0 — Deterministic AI FinOps SLO, Error-Budget & Latency-vs-Cost Pareto Frontier Scorecard
 * (zero external dependencies, zero network calls, 100% read-only).
 *
 * Evaluates real historical SQLite ledger rows (opened with `{ readOnly: true }` +
 * `PRAGMA query_only = ON`, bounded <= 250,000 rows, auto-detecting optional columns
 * `latency_ms`, `status`, `error_code`, `fallback_used`/`fallback`) OR deterministic
 * synthetic profiles (`multi-provider`, `slo-breach`, `optimal`) for:
 *
 *   1. Exact Deterministic Latency Percentiles (p50, p95, p99 & avg):
 *      - Sorted-rank nearest-rank percentile computation clamped to finite non-negative
 *        bounds `[0, 600_000]` ms, guaranteeing `0 <= p50 <= p95 <= p99`.
 *   2. Availability, Fallback Rate & SLO Error-Budget Burn Rate:
 *      - Measures success rate %, error rate %, fallback rate %, allowed error budget,
 *        error-budget burn rate (`burnRate = actualErrorRate / allowedErrorRate`),
 *        consumed/remaining budget %, and cost per 1,000 requests against configurable
 *        SLO targets (`--target-p95-ms`, default `2500`; `--target-success-pct`, default
 *        `99.0`; `--target-cost-per-1k-cents`, default `500`).
 *   3. Latency-vs-Cost Pareto Frontier Across Models / Tiers:
 *      - Marks each model `PARETO_OPTIMAL` vs `DOMINATED` (strictly costlier AND slower
 *        than an existing reliable frontier tier), linking each dominated model to its
 *        lowest-cost frontier dominator (`dominatedBy`).
 *      - Computes exact BigInt micro-dollar & penny-reconciled `totalSpendCents`,
 *        `paretoOptimalSpendCents`, `dominatedSpendCents`, `frontierReclaimableCents`,
 *        and `optimizedFrontierSpendCents` clamped to `MAX_SAFE_CENTS_MICRO_BIG` so:
 *          `paretoOptimalSpendCents + dominatedSpendCents === totalSpendCents`
 *          `optimizedFrontierSpendCents + frontierReclaimableCents === totalSpendCents`
 *          `frontierReclaimableCents <= dominatedSpendCents`
 *        hold to the exact penny (`reconciliationOk: true`).
 *   4. Overall `sloScore` (`0–100`) & Status (`HEALTHY` / `AT_RISK` / `BREACHED`),
 *      capped per-workspace, per-model, per-provider & per-tier breakdowns (2,000-key
 *      map cap folding overflow into `(other)` + top-50 display with `truncated` flags),
 *      and prioritized actionable SLO & Pareto recommendations.
 *   5. All 5 Hardened Renderers:
 *      - `formatSloText()`, `formatSloJson()` (scrubbing replacer),
 *        `formatSloMarkdown()` (backtick, pipe & defanged-URL safe),
 *        `formatSloCsv()` (OWASP formula-injection & bidi safe),
 *        `formatSloHtml()` (100% airgapped dark-mode executive SVG HTML scorecard with
 *        exact SHA-256 `<meta>` CSP, inline SVG `#sloParetoChart` Latency-vs-Cost Pareto
 *        Scatter & Frontier Chart with strictly bounded finite coordinates, zero scripts/
 *        forms/inline styles/external URLs).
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

export const SLO_FORMAT = 'agentrelay-slo';
export const SLO_SCHEMA_VERSION = 1;
export const SLO_MIN_DAYS = 1;
export const SLO_MAX_DAYS = 90;
export const SLO_DEFAULT_DAYS = 30;
export const SLO_MAX_SPAN_DAYS = 366;
export const SLO_MAX_ROWS = 250_000;
export const SLO_MAX_BUCKETS = 50;
export const SLO_MAX_WORKSPACE_LENGTH = 128;
export const SLO_MAX_PROVIDER_LENGTH = 64;
export const SLO_MAX_QUERY_PARAMS = 16;
export const SLO_MAX_PARAM_VALUE_LEN = 256;

export const SLO_MIN_TARGET_P95_MS = 50;
export const SLO_MAX_TARGET_P95_MS = 120_000;
export const SLO_DEFAULT_TARGET_P95_MS = 2_500;

export const SLO_MIN_TARGET_SUCCESS_PCT = 50;
export const SLO_MAX_TARGET_SUCCESS_PCT = 99.99;
export const SLO_DEFAULT_TARGET_SUCCESS_PCT = 99.0;

export const SLO_MIN_TARGET_COST_PER_1K_CENTS = 1;
export const SLO_MAX_TARGET_COST_PER_1K_CENTS = 1_000_000;
export const SLO_DEFAULT_TARGET_COST_PER_1K_CENTS = 500;

export const SLO_PROFILES = Object.freeze(['ledger', 'multi-provider', 'slo-breach', 'optimal']);
export const SLO_DEFAULT_PROFILE = 'ledger';

export const SLO_STATUSES = Object.freeze(['HEALTHY', 'AT_RISK', 'BREACHED']);
export const SLO_PARETO_STATES = Object.freeze(['PARETO_OPTIMAL', 'DOMINATED']);
export const SLO_PRIORITIES = Object.freeze(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']);
export const SLO_TIERS = Object.freeze(['local', 'overflow', 'cloud']);

export const SLO_QUERY_PARAMS = Object.freeze([
  'days',
  'window',
  'since',
  'until',
  'profile',
  'workspace',
  'targetP95Ms',
  'targetSuccessPct',
  'targetCostPer1kCents',
]);

const DAY_MS = 86_400_000;
const MINUTE_MS = 60_000;
const MAX_ENTRY_COST_USD = 1e9;
const MAX_ENTRY_MICRO_BIG = BigInt(MAX_ENTRY_COST_USD) * 1_000_000n;
const MAX_SAFE_CENTS_MICRO_BIG = BigInt(Number.MAX_SAFE_INTEGER) * 10_000n;
const MAX_SAFE_INT_BIG = BigInt(Number.MAX_SAFE_INTEGER);
const MAX_BUCKET_MAP_KEYS = 2_000;
const OTHER_BUCKET_KEY = '(other)';
const BUCKET_META = Symbol('sloBucketMeta');
const MAX_TOTAL_COST_USD = MAX_ENTRY_COST_USD * SLO_MAX_ROWS;
const MAX_ENTRY_TOKENS = 1e12;
const MAX_LATENCY_MS = 600_000;
const MAX_SAFE_DATE_MS = 8.64e15;
const MAX_MODEL_LEN = 128;
const MAX_BURN_RATE = 1000;

// eslint-disable-next-line no-control-regex
const SLO_CONTROL_CHARS_RE = /[\u0000-\u001f\u007f-\u009f\u2028\u2029\u202a-\u202e\u2066-\u2069]/;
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
});

const DEFAULT_MODEL_BY_TIER = Object.assign(Object.create(null), {
  local: 'qwen3.5-9b',
  overflow: 'qwen/qwen4-35b-a3b',
  cloud: 'claude-sonnet-4',
});

const ERROR_STATUS_SET = Object.assign(Object.create(null), {
  error: true,
  err: true,
  fail: true,
  failed: true,
  failure: true,
  timeout: true,
  timed_out: true,
  'timed-out': true,
  rate_limited: true,
  rate_limit: true,
  'rate-limited': true,
  throttled: true,
  unavailable: true,
  cancelled: true,
  canceled: true,
  aborted: true,
  rejected: true,
  '400': true,
  '401': true,
  '403': true,
  '408': true,
  '429': true,
  '500': true,
  '502': true,
  '503': true,
  '504': true,
  '4xx': true,
  '5xx': true,
});

const BENIGN_ERROR_CODES = Object.assign(Object.create(null), {
  '': true,
  '0': true,
  ok: true,
  none: true,
  null: true,
  success: true,
  '200': true,
});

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

const bigToSafeNum = (v) => Number(clampBig(v, 0n, MAX_SAFE_INT_BIG));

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
export function sanitizeSloLabel(value, maxLen = SLO_MAX_WORKSPACE_LENGTH, fallback = 'default') {
  const cleaned = cleanWhitespaceSafe(value)
    .trim()
    .slice(0, maxLen)
    .trim();
  return cleaned || fallback;
}

/**
 * Exact deterministic sorted-rank nearest-rank percentile (clamped to `[0, MAX_LATENCY_MS]`).
 */
export function computeNearestRankPercentile(sortedAsc, p) {
  if (!Array.isArray(sortedAsc) || sortedAsc.length === 0) return 0;
  const clampedP = Math.max(0, Math.min(100, finiteNum(p)));
  const n = sortedAsc.length;
  const idx = clampedP <= 0 ? 0 : Math.min(n - 1, Math.max(0, Math.ceil((clampedP / 100) * n) - 1));
  return round2(safeNonNeg(sortedAsc[idx], MAX_LATENCY_MS));
}

function summarizeLatencies(samples) {
  if (!Array.isArray(samples) || samples.length === 0) {
    return { count: 0, avgLatencyMs: 0, p50LatencyMs: 0, p95LatencyMs: 0, p99LatencyMs: 0 };
  }
  const sorted = samples.slice().sort((a, b) => a - b);
  let sumMicro = 0n;
  for (let i = 0; i < sorted.length; i++) {
    sumMicro += BigInt(Math.round(safeNonNeg(sorted[i], MAX_LATENCY_MS) * 100));
  }
  const avgCentis = (sumMicro + BigInt(sorted.length) / 2n) / BigInt(sorted.length);
  const avgLatencyMs = round2(Math.min(MAX_LATENCY_MS, Number(avgCentis) / 100));
  const p50LatencyMs = computeNearestRankPercentile(sorted, 50);
  const p95LatencyMs = computeNearestRankPercentile(sorted, 95);
  const p99LatencyMs = computeNearestRankPercentile(sorted, 99);
  return {
    count: sorted.length,
    avgLatencyMs,
    p50LatencyMs,
    p95LatencyMs,
    p99LatencyMs,
  };
}

/* ------------------------------------------------------------------------- */
/* Strict Option Validation & Query Allowlist                                */
/* ------------------------------------------------------------------------- */

function parseSloDays(val, fieldName = 'days') {
  if (isBlank(val)) return null;
  if (typeof val === 'boolean') {
    throw badRequest(`${fieldName} must be a whole number between ${SLO_MIN_DAYS} and ${SLO_MAX_DAYS}`);
  }
  const n =
    typeof val === 'number'
      ? val
      : typeof val === 'string' && STRICT_INT_RE.test(val)
        ? Number(val)
        : NaN;
  if (!Number.isInteger(n) || n < SLO_MIN_DAYS || n > SLO_MAX_DAYS) {
    throw badRequest(`${fieldName} must be a whole number between ${SLO_MIN_DAYS} and ${SLO_MAX_DAYS}`);
  }
  return n;
}

function parseSloWindow(val) {
  if (isBlank(val)) return null;
  if (typeof val === 'boolean') {
    throw badRequest(`window must be between ${SLO_MIN_DAYS} and ${SLO_MAX_DAYS} days (e.g. 30 or 30d)`);
  }
  if (typeof val === 'number') {
    return parseSloDays(val, 'window');
  }
  if (typeof val !== 'string') {
    throw badRequest(`window must be between ${SLO_MIN_DAYS} and ${SLO_MAX_DAYS} days (e.g. 30 or 30d)`);
  }
  const m = val.match(WINDOW_STR_RE);
  if (!m) {
    throw badRequest(`window must be between ${SLO_MIN_DAYS} and ${SLO_MAX_DAYS} days (e.g. 30 or 30d)`);
  }
  const n = Number(m[1]);
  if (!Number.isInteger(n) || n < SLO_MIN_DAYS || n > SLO_MAX_DAYS) {
    throw badRequest(`window must be between ${SLO_MIN_DAYS} and ${SLO_MAX_DAYS} days (e.g. 30 or 30d)`);
  }
  return n;
}

function parseSloIsoTimestamp(val, fieldName, isEndBoundary = false) {
  if (isBlank(val)) return null;
  if (typeof val !== 'string') {
    throw badRequest(`${fieldName} must be an ISO-8601 date or timestamp`);
  }
  const trimmed = val.trim();
  if (!trimmed || trimmed.length > 64 || SLO_CONTROL_CHARS_RE.test(trimmed)) {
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

function parseSloProfile(val) {
  if (isBlank(val)) return SLO_DEFAULT_PROFILE;
  if (typeof val !== 'string') {
    throw badRequest(`profile must be one of: ${SLO_PROFILES.join(', ')}`);
  }
  const norm = val.trim().toLowerCase();
  if (!SLO_PROFILES.includes(norm)) {
    throw badRequest(`profile must be one of: ${SLO_PROFILES.join(', ')}`);
  }
  return norm;
}

function parseSloWorkspace(val) {
  if (isBlank(val)) return null;
  if (typeof val !== 'string') throw badRequest('workspace must be a string');
  if (val.length > SLO_MAX_WORKSPACE_LENGTH) {
    throw badRequest(`workspace must be ${SLO_MAX_WORKSPACE_LENGTH} characters or fewer`);
  }
  if (SLO_CONTROL_CHARS_RE.test(val)) {
    throw badRequest('workspace must contain printable characters only');
  }
  const trimmed = val.trim();
  if (!trimmed || trimmed.toLowerCase() === 'all') return null;
  return trimmed;
}

function parseBoundedIntTarget(val, fieldName, min, max, fallback) {
  if (isBlank(val)) return fallback;
  if (typeof val === 'boolean') {
    throw badRequest(`${fieldName} must be a whole number between ${min} and ${max}`);
  }
  const n =
    typeof val === 'number'
      ? val
      : typeof val === 'string' && STRICT_INT_RE.test(val)
        ? Number(val)
        : NaN;
  if (!Number.isInteger(n) || n < min || n > max) {
    throw badRequest(`${fieldName} must be a whole number between ${min} and ${max}`);
  }
  return n;
}

function parseTargetSuccessPct(val) {
  if (isBlank(val)) return SLO_DEFAULT_TARGET_SUCCESS_PCT;
  if (typeof val === 'boolean') {
    throw badRequest(
      `targetSuccessPct must be a number between ${SLO_MIN_TARGET_SUCCESS_PCT} and ${SLO_MAX_TARGET_SUCCESS_PCT}`
    );
  }
  const n =
    typeof val === 'number'
      ? val
      : typeof val === 'string' && STRICT_DEC_RE.test(val)
        ? Number(val)
        : NaN;
  if (!Number.isFinite(n) || n < SLO_MIN_TARGET_SUCCESS_PCT || n > SLO_MAX_TARGET_SUCCESS_PCT) {
    throw badRequest(
      `targetSuccessPct must be a number between ${SLO_MIN_TARGET_SUCCESS_PCT} and ${SLO_MAX_TARGET_SUCCESS_PCT}`
    );
  }
  return round2(n);
}

/**
 * Validate & normalize v3.5.0 SLO options.
 * Throws Error with `statusCode: 400` on invalid input (never reflects untrusted input).
 */
export function normalizeSloOptions({
  days,
  window: windowVal,
  since,
  until,
  profile,
  workspace,
  targetP95Ms,
  targetSuccessPct,
  targetCostPer1kCents,
} = {}) {
  const parsedDays = parseSloDays(days, 'days');
  const parsedWindow = parseSloWindow(windowVal);
  if (parsedDays !== null && parsedWindow !== null) {
    throw badRequest('specify either days or window, not both');
  }
  const resolvedDays = parsedDays ?? parsedWindow ?? SLO_DEFAULT_DAYS;

  const parsedSince = parseSloIsoTimestamp(since, 'since', false);
  const parsedUntil = parseSloIsoTimestamp(until, 'until', true);
  if (parsedSince && parsedUntil) {
    if (parsedSince.ms > parsedUntil.ms) {
      throw badRequest('since must be earlier than or equal to until');
    }
    if (parsedUntil.ms - parsedSince.ms > SLO_MAX_SPAN_DAYS * DAY_MS) {
      throw badRequest(`time range between since and until must not exceed ${SLO_MAX_SPAN_DAYS} days`);
    }
  }

  return {
    days: resolvedDays,
    since: parsedSince ? parsedSince.iso : null,
    until: parsedUntil ? parsedUntil.iso : null,
    sinceMs: parsedSince ? parsedSince.ms : null,
    untilMs: parsedUntil ? parsedUntil.ms : null,
    profile: parseSloProfile(profile),
    workspace: parseSloWorkspace(workspace),
    targetP95Ms: parseBoundedIntTarget(
      targetP95Ms,
      'targetP95Ms',
      SLO_MIN_TARGET_P95_MS,
      SLO_MAX_TARGET_P95_MS,
      SLO_DEFAULT_TARGET_P95_MS
    ),
    targetSuccessPct: parseTargetSuccessPct(targetSuccessPct),
    targetCostPer1kCents: parseBoundedIntTarget(
      targetCostPer1kCents,
      'targetCostPer1kCents',
      SLO_MIN_TARGET_COST_PER_1K_CENTS,
      SLO_MAX_TARGET_COST_PER_1K_CENTS,
      SLO_DEFAULT_TARGET_COST_PER_1K_CENTS
    ),
  };
}

/**
 * Strict query allowlist for GET /api/slo.
 * Caps param count & lengths; rejects unknown, duplicate, prototype, blank (non-workspace),
 * and out-of-bounds params with HTTP 400 (never reflects untrusted input).
 */
export function parseSloQuery(searchParams) {
  const keys = Array.from(searchParams.keys());
  if (keys.length > SLO_MAX_QUERY_PARAMS) {
    throw badRequest(`too many query parameters (max ${SLO_MAX_QUERY_PARAMS})`);
  }
  const raw = Object.create(null);
  for (const name of new Set(keys)) {
    if (!SLO_QUERY_PARAMS.includes(name)) {
      throw badRequest(`unknown query parameter (allowed: ${SLO_QUERY_PARAMS.join(', ')})`);
    }
    if (searchParams.getAll(name).length > 1) {
      throw badRequest(`${name} may only be given once`);
    }
    const val = searchParams.get(name);
    if (val !== null && String(val).length > SLO_MAX_PARAM_VALUE_LEN) {
      throw badRequest(`${name} exceeds maximum length`);
    }
    if (name !== 'workspace' && (val === null || !String(val).trim())) {
      throw badRequest(`${name} must not be blank`);
    }
    raw[name] = val;
  }
  return normalizeSloOptions(raw);
}

/* ------------------------------------------------------------------------- */
/* Provider Normalization & Deterministic Synthetic SLO Profiles             */
/* ------------------------------------------------------------------------- */

function normalizeProviderForRow(rawProvider, model, tier) {
  const cleanedProv = sanitizeSloLabel(rawProvider || '', SLO_MAX_PROVIDER_LENGTH, '').toLowerCase();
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

/**
 * Generate deterministic synthetic ledger rows across `days` for
 * `multi-provider`, `slo-breach`, or `optimal`.
 */
export function generateSyntheticSloRows(
  profile,
  { days = SLO_DEFAULT_DAYS, nowMs = Date.now() } = {}
) {
  const spanDays = Math.max(
    SLO_MIN_DAYS,
    Math.min(SLO_MAX_DAYS, Math.round(finiteNum(days) || SLO_DEFAULT_DAYS))
  );
  const safeNow = resolveSafeNowMs(nowMs, spanDays);

  if (profile !== 'multi-provider' && profile !== 'slo-breach' && profile !== 'optimal') {
    return [];
  }

  const rows = [];
  const cloudInRate = DEFAULT_BUDGET.cloudInputPerM / 1e6;
  const cloudOutRate = DEFAULT_BUDGET.cloudOutputPerM / 1e6;
  const estCloud = (inTok, outTok) => round6(inTok * cloudInRate + outTok * cloudOutRate);

  const pushRow = (w, ts, latencyMs, status = 'ok', errorCode = '', fallbackUsed = false) => {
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
      latencyMs: round2(latencyMs),
      status,
      errorCode,
      fallbackUsed,
      createdAt: ts,
    });
  };

  const sampleDays = Math.min(spanDays, 14);

  if (profile === 'optimal') {
    // 3 strictly Pareto-optimal tiers (fast flagship, balanced overflow, free local),
    // 100% success, p95 ~1340ms (< 2500ms target), avg cost/1k ~$1.57 (< $5.00 target) -> HEALTHY
    const workload = [
      { ws: 'core-api', tier: 'local', provider: 'lm-studio', model: 'qwen3.5-9b', taskType: 'routine', inTok: 1500, outTok: 240, cost: 0, baseLat: 1180, spread: 160 },
      { ws: 'core-api', tier: 'local', provider: 'lm-studio', model: 'qwen3.5-9b', taskType: 'draft', inTok: 1300, outTok: 210, cost: 0, baseLat: 1120, spread: 150 },
      { ws: 'docs-etl', tier: 'overflow', provider: 'openrouter', model: 'qwen/qwen4-35b-a3b', taskType: 'extract', inTok: 6000, outTok: 900, cost: 0.0008, baseLat: 820, spread: 120 },
      { ws: 'analytics', tier: 'overflow', provider: 'openrouter', model: 'qwen/qwen4-35b-a3b', taskType: 'analysis', inTok: 5400, outTok: 850, cost: 0.0008, baseLat: 790, spread: 110 },
      { ws: 'core-api', tier: 'cloud', provider: 'anthropic', model: 'claude-sonnet-4', taskType: 'code', inTok: 4200, outTok: 700, cost: 0.0042, baseLat: 540, spread: 90 },
      { ws: 'web-app', tier: 'cloud', provider: 'anthropic', model: 'claude-sonnet-4', taskType: 'code', inTok: 3900, outTok: 680, cost: 0.0042, baseLat: 510, spread: 85 },
    ];
    for (let d = sampleDays - 1; d >= 0; d--) {
      const anchor = safeNow - d * DAY_MS - 18 * MINUTE_MS;
      workload.forEach((w, idx) => {
        const jitter = ((d * 7 + idx * 13) % 10) / 9;
        const lat = w.baseLat + Math.round(jitter * w.spread);
        pushRow(w, anchor - idx * 45 * MINUTE_MS, lat, 'ok', '', false);
      });
    }
    return rows;
  }

  if (profile === 'multi-provider') {
    // Realistic mixed fleet: 3 Pareto-optimal tiers + 2 dominated slow/expensive models
    // (claude-opus-4 & gpt-4-turbo-legacy), mild error rate (~0.95% burn), p95 ~2650ms -> AT_RISK
    const workload = [
      { ws: 'core-api', tier: 'local', provider: 'lm-studio', model: 'qwen3.5-9b', taskType: 'routine', inTok: 1600, outTok: 250, cost: 0, baseLat: 1180, spread: 180 },
      { ws: 'docs-etl', tier: 'overflow', provider: 'openrouter', model: 'qwen/qwen4-35b-a3b', taskType: 'extract', inTok: 9000, outTok: 1100, cost: 0.0012, baseLat: 860, spread: 140 },
      { ws: 'web-app', tier: 'cloud', provider: 'anthropic', model: 'claude-sonnet-4', taskType: 'code', inTok: 5500, outTok: 900, cost: 0.0045, baseLat: 580, spread: 120 },
      { ws: 'analytics', tier: 'cloud', provider: 'openai', model: 'gpt-4-turbo-legacy', taskType: 'analysis', inTok: 7500, outTok: 1000, cost: 0.016, baseLat: 1950, spread: 340 },
      { ws: 'bid-intake', tier: 'cloud', provider: 'anthropic', model: 'claude-opus-4', taskType: 'review', inTok: 11000, outTok: 1200, cost: 0.028, baseLat: 2420, spread: 420 },
      { ws: 'core-api', tier: 'overflow', provider: 'openrouter', model: 'qwen/qwen4-35b-a3b', taskType: 'summarize', inTok: 7200, outTok: 800, cost: 0.0012, baseLat: 890, spread: 150 },
      { ws: 'web-app', tier: 'local', provider: 'lm-studio', model: 'qwen3.5-9b', taskType: 'draft', inTok: 1400, outTok: 200, cost: 0, baseLat: 1140, spread: 170 },
      { ws: 'analytics', tier: 'cloud', provider: 'anthropic', model: 'claude-sonnet-4', taskType: 'code', inTok: 5200, outTok: 850, cost: 0.0045, baseLat: 610, spread: 110 },
    ];
    let seq = 0;
    for (let d = sampleDays - 1; d >= 0; d--) {
      const anchor = safeNow - d * DAY_MS - 20 * MINUTE_MS;
      workload.forEach((w, idx) => {
        seq += 1;
        const jitter = ((d * 11 + idx * 17) % 10) / 9;
        const lat = w.baseLat + Math.round(jitter * w.spread);
        // 1 error out of 112 rows (~0.89% error rate -> ~0.89x error budget burn, AT_RISK not BREACHED)
        const isErr = seq === 45;
        const isFb = seq % 20 === 0;
        pushRow(
          w,
          anchor - idx * 40 * MINUTE_MS,
          isErr ? lat + 600 : lat,
          isErr ? 'timeout' : 'ok',
          isErr ? 'UPSTREAM_TIMEOUT' : '',
          isFb
        );
      });
    }
    return rows;
  }

  // profile === 'slo-breach'
  // Severe SLO violation: p95 > 4800ms (> 2500ms target), ~7.1% error rate (7.1x burn -> exhausted!),
  // ~21% fallback rate, high unit cost > $30/1k, heavy dominated spend -> BREACHED
  const workload = [
    { ws: 'agent-swarm', tier: 'cloud', provider: 'anthropic', model: 'claude-opus-4', taskType: 'routine', inTok: 18000, outTok: 1200, cost: 0.058, baseLat: 3900, spread: 1200 },
    { ws: 'agent-swarm', tier: 'cloud', provider: 'openai', model: 'legacy-reasoning-xl', taskType: 'analysis', inTok: 16000, outTok: 1400, cost: 0.072, baseLat: 4400, spread: 1400 },
    { ws: 'bid-intake', tier: 'cloud', provider: 'anthropic', model: 'claude-opus-4', taskType: 'extract', inTok: 15000, outTok: 900, cost: 0.052, baseLat: 3650, spread: 1150 },
    { ws: 'ops-rag', tier: 'cloud', provider: 'google', model: 'gemini-2.5-pro', taskType: 'classify', inTok: 9500, outTok: 800, cost: 0.018, baseLat: 2100, spread: 600 },
    { ws: 'ops-rag', tier: 'overflow', provider: 'openrouter', model: 'qwen/qwen4-35b-a3b', taskType: 'summarize', inTok: 8000, outTok: 700, cost: 0.0014, baseLat: 920, spread: 220 },
    { ws: 'core-api', tier: 'local', provider: 'lm-studio', model: 'qwen3.5-9b', taskType: 'draft', inTok: 1800, outTok: 260, cost: 0, baseLat: 1260, spread: 240 },
  ];
  let seq = 0;
  for (let d = sampleDays - 1; d >= 0; d--) {
    const anchor = safeNow - d * DAY_MS - 15 * MINUTE_MS;
    workload.forEach((w, idx) => {
      seq += 1;
      const jitter = ((d * 13 + idx * 19) % 10) / 9;
      const lat = w.baseLat + Math.round(jitter * w.spread);
      const isErr = seq % 14 === 0;
      const isFb = seq % 5 === 0;
      pushRow(
        w,
        anchor - idx * 35 * MINUTE_MS,
        isErr ? lat + 1200 : lat,
        isErr ? (seq % 28 === 0 ? 'rate_limited' : 'timeout') : 'ok',
        isErr ? (seq % 28 === 0 ? 'HTTP_429' : 'UPSTREAM_TIMEOUT') : '',
        isFb
      );
    });
  }
  return rows;
}

/* ------------------------------------------------------------------------- */
/* Core Pure SLO, Error-Budget & Pareto Frontier Engine                      */
/* ------------------------------------------------------------------------- */

function parseFallbackFlag(raw) {
  if (raw === true || raw === 1 || raw === '1') return true;
  if (typeof raw === 'string') {
    const s = raw.trim().toLowerCase();
    return s === 'true' || s === 'yes' || s === '1';
  }
  return false;
}

function normalizeSloRow(row) {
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

  const workspace = sanitizeSloLabel(row.workspace || 'default', SLO_MAX_WORKSPACE_LENGTH, 'default');
  const model = sanitizeSloLabel(
    row.model || DEFAULT_MODEL_BY_TIER[tier],
    MAX_MODEL_LEN,
    DEFAULT_MODEL_BY_TIER[tier]
  );
  const provider = normalizeProviderForRow(row.provider, model, tier);

  const inputTokens = Math.round(safeNonNeg(row.inputTokens ?? row.input_tokens_est, MAX_ENTRY_TOKENS));
  const outputTokens = Math.round(safeNonNeg(row.outputTokens ?? row.output_tokens_est, MAX_ENTRY_TOKENS));

  const actualCostUsd = round6(safeNonNeg(row.actualCostUsd ?? row.actual_cost_usd, MAX_ENTRY_COST_USD));
  const actualCostMicroUsd = clampBig(BigInt(Math.round(actualCostUsd * 1e6)), 0n, MAX_ENTRY_MICRO_BIG);

  const rawLat = row.latencyMs ?? row.latency_ms;
  const hasExplicitLatency =
    rawLat !== undefined &&
    rawLat !== null &&
    rawLat !== '' &&
    typeof rawLat !== 'boolean' &&
    Number.isFinite(Number(rawLat)) &&
    Number(rawLat) >= 0;
  const latencyMs = hasExplicitLatency ? round2(safeNonNeg(rawLat, MAX_LATENCY_MS)) : 0;

  const rawStatus = sanitizeSloLabel(row.status ?? 'ok', 32, 'ok').toLowerCase();
  const rawErrorCode = sanitizeSloLabel(row.errorCode ?? row.error_code ?? '', 48, '').toLowerCase();
  const isError =
    Object.hasOwn(ERROR_STATUS_SET, rawStatus) ||
    (rawErrorCode !== '' && !Object.hasOwn(BENIGN_ERROR_CODES, rawErrorCode));

  const fallbackUsed = parseFallbackFlag(row.fallbackUsed ?? row.fallback_used ?? row.fallback);

  return {
    workspace,
    tier,
    provider,
    model,
    inputTokensBig: BigInt(inputTokens),
    outputTokensBig: BigInt(outputTokens),
    actualCostMicroUsd,
    hasExplicitLatency,
    latencyMs,
    isError,
    fallbackUsed,
    ts,
  };
}

function createSloBucketMap() {
  const m = Object.create(null);
  m[BUCKET_META] = { size: 0, overflowed: false };
  return m;
}

function addSloBucket(map, key, r) {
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
      b = {
        key: targetKey,
        requests: 0,
        errorCount: 0,
        fallbackCount: 0,
        latencies: [],
        spendMicroUsd: 0n,
        inputTokensBig: 0n,
        outputTokensBig: 0n,
        tierCounts: Object.assign(Object.create(null), { local: 0, overflow: 0, cloud: 0 }),
        providerCounts: Object.create(null),
      };
      map[targetKey] = b;
      if (meta && targetKey !== OTHER_BUCKET_KEY) {
        meta.size += 1;
      }
    }
  }
  b.requests += 1;
  if (r.isError) b.errorCount += 1;
  if (r.fallbackUsed) b.fallbackCount += 1;
  if (r.hasExplicitLatency) b.latencies.push(r.latencyMs);
  b.spendMicroUsd += r.actualCostMicroUsd;
  b.inputTokensBig += r.inputTokensBig;
  b.outputTokensBig += r.outputTokensBig;
  if (Object.hasOwn(b.tierCounts, r.tier)) b.tierCounts[r.tier] += 1;
  if (Object.keys(b.providerCounts).length < 16 || Object.hasOwn(b.providerCounts, r.provider)) {
    b.providerCounts[r.provider] = (Object.hasOwn(b.providerCounts, r.provider) ? b.providerCounts[r.provider] : 0) + 1;
  }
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

function computeModelParetoAnalysis(modelMap, targetP95Ms, targetSuccessPct) {
  const meta = modelMap[BUCKET_META];
  const entries = Object.keys(modelMap).map((k) => {
    const b = modelMap[k];
    const lat = summarizeLatencies(b.latencies);
    const errorRatePct = b.requests > 0 ? round2((b.errorCount / b.requests) * 100) : 0;
    const successRatePct = b.requests > 0 ? round2(Math.max(0, 100 - errorRatePct)) : 100;
    const fallbackRatePct = pct(b.fallbackCount, b.requests);
    const spendMicroBig = clampBig(b.spendMicroUsd, 0n, MAX_SAFE_CENTS_MICRO_BIG);
    const costPer1kMicroBig =
      b.requests > 0
        ? clampBig((spendMicroBig * 1000n + BigInt(b.requests) / 2n) / BigInt(b.requests), 0n, MAX_SAFE_CENTS_MICRO_BIG)
        : 0n;
    const spendCentsBig = microBigToCentsBig(spendMicroBig);
    const costPer1kCentsBig = microBigToCentsBig(costPer1kMicroBig);
    const tier = dominantFromCounts(b.tierCounts, 'cloud');
    const provider = dominantFromCounts(b.providerCounts, tier === 'local' ? 'local' : 'anthropic');

    return {
      model: b.key,
      tier,
      provider,
      requests: b.requests,
      errorCount: b.errorCount,
      fallbackCount: b.fallbackCount,
      successRatePct,
      errorRatePct,
      fallbackRatePct,
      latencySamples: lat.count,
      avgLatencyMs: lat.avgLatencyMs,
      p50LatencyMs: lat.p50LatencyMs,
      p95LatencyMs: lat.p95LatencyMs,
      p99LatencyMs: lat.p99LatencyMs,
      sloLatencyMet: lat.count === 0 ? true : lat.p95LatencyMs <= targetP95Ms,
      sloSuccessMet: successRatePct >= targetSuccessPct,
      spendMicroBig,
      costPer1kMicroBig,
      spendCentsBig,
      costPer1kCentsBig,
      paretoStatus: 'PARETO_OPTIMAL',
      dominatedBy: null,
      reclaimableMicroBig: 0n,
    };
  });

  // Strict transitive 2D Pareto dominance on (p95LatencyMs, costPer1kMicroBig).
  // Models with < 50% success rate cannot dominate healthy (>= 50%) models so fast-fail
  // stubs never displace working tiers on the frontier. Models with 0 latency samples
  // cannot dominate measured models on latency. Overflow bucket `(other)` never dominates.
  const canDominate = (cand, target) => {
    if (cand === target) return false;
    if (cand.model === OTHER_BUCKET_KEY) return false;
    if (cand.requests <= 0 || target.requests <= 0) return false;
    if (target.successRatePct >= 50 && cand.successRatePct < 50) return false;
    if (target.latencySamples > 0 && cand.latencySamples === 0) return false;
    const latBetterOrEq = cand.p95LatencyMs <= target.p95LatencyMs;
    const costBetterOrEq = cand.costPer1kMicroBig <= target.costPer1kMicroBig;
    const strictlyBetter = cand.p95LatencyMs < target.p95LatencyMs || cand.costPer1kMicroBig < target.costPer1kMicroBig;
    return latBetterOrEq && costBetterOrEq && strictlyBetter;
  };

  // Pass 1: O(M log M) sweep across the 2x2 (healthy >= 50%, measured latencySamples > 0) eligibility lattice
  const cmpByLatCost = (a, b) => {
    if (a.p95LatencyMs !== b.p95LatencyMs) return a.p95LatencyMs - b.p95LatencyMs;
    if (a.costPer1kMicroBig !== b.costPer1kMicroBig) {
      return a.costPer1kMicroBig < b.costPer1kMicroBig ? -1 : 1;
    }
    return 0;
  };

  const markDominatedBySweep = (candidates, targets) => {
    if (!candidates.length || !targets.length) return;
    const sortedC = candidates.slice().sort(cmpByLatCost);
    const sortedT = targets.slice().sort(cmpByLatCost);
    let ci = 0;
    let minCostStrictlyLessLat = null;
    let minCostAtCurrentLat = null;
    let lastLat = -1;

    for (let ti = 0; ti < sortedT.length; ti++) {
      const t = sortedT[ti];
      if (t.p95LatencyMs !== lastLat) {
        if (minCostAtCurrentLat !== null) {
          minCostStrictlyLessLat =
            minCostStrictlyLessLat === null || minCostAtCurrentLat < minCostStrictlyLessLat
              ? minCostAtCurrentLat
              : minCostStrictlyLessLat;
          minCostAtCurrentLat = null;
        }
        while (ci < sortedC.length && sortedC[ci].p95LatencyMs < t.p95LatencyMs) {
          const cCost = sortedC[ci].costPer1kMicroBig;
          if (minCostStrictlyLessLat === null || cCost < minCostStrictlyLessLat) {
            minCostStrictlyLessLat = cCost;
          }
          ci += 1;
        }
        while (ci < sortedC.length && sortedC[ci].p95LatencyMs === t.p95LatencyMs) {
          const cCost = sortedC[ci].costPer1kMicroBig;
          if (minCostAtCurrentLat === null || cCost < minCostAtCurrentLat) {
            minCostAtCurrentLat = cCost;
          }
          ci += 1;
        }
        lastLat = t.p95LatencyMs;
      }
      if (
        (minCostStrictlyLessLat !== null && minCostStrictlyLessLat <= t.costPer1kMicroBig) ||
        (minCostAtCurrentLat !== null && minCostAtCurrentLat < t.costPer1kMicroBig)
      ) {
        t.paretoStatus = 'DOMINATED';
      }
    }
  };

  const candHM = [];
  const candHU = [];
  const candBM = [];
  const candBU = [];
  const targHM = [];
  const targHU = [];
  const targBM = [];
  const targBU = [];
  for (const e of entries) {
    if (e.requests <= 0) continue;
    const isHealthy = e.successRatePct >= 50;
    const isMeasured = e.latencySamples > 0;
    const isCand = e.model !== OTHER_BUCKET_KEY;
    if (isHealthy && isMeasured) {
      targHM.push(e);
      if (isCand) candHM.push(e);
    } else if (isHealthy && !isMeasured) {
      targHU.push(e);
      if (isCand) candHU.push(e);
    } else if (!isHealthy && isMeasured) {
      targBM.push(e);
      if (isCand) candBM.push(e);
    } else {
      targBU.push(e);
      if (isCand) candBU.push(e);
    }
  }
  markDominatedBySweep(candHM, targHM);
  markDominatedBySweep([...candHM, ...candHU], targHU);
  markDominatedBySweep([...candHM, ...candBM], targBM);
  markDominatedBySweep([...candHM, ...candHU, ...candBM, ...candBU], targBU);

  // Pass 2: link each DOMINATED model to its best PARETO_OPTIMAL dominator (lowest unit cost, then lowest p95)
  const frontier = entries.filter((e) => e.paretoStatus === 'PARETO_OPTIMAL' && e.model !== OTHER_BUCKET_KEY);
  let dominatedSpendMicroBig = 0n;
  let frontierReclaimableMicroBig = 0n;
  let paretoOptimalCount = 0;
  let dominatedModelCount = 0;

  for (const m of entries) {
    if (m.paretoStatus === 'DOMINATED') {
      dominatedModelCount += 1;
      let bestDom = null;
      for (const f of frontier) {
        if (!canDominate(f, m)) continue;
        if (
          !bestDom ||
          f.costPer1kMicroBig < bestDom.costPer1kMicroBig ||
          (f.costPer1kMicroBig === bestDom.costPer1kMicroBig && f.p95LatencyMs < bestDom.p95LatencyMs) ||
          (f.costPer1kMicroBig === bestDom.costPer1kMicroBig &&
            f.p95LatencyMs === bestDom.p95LatencyMs &&
            cmpStr(f.model, bestDom.model) < 0)
        ) {
          bestDom = f;
        }
      }
      if (bestDom) {
        m.dominatedBy = bestDom.model;
        const replacementMicro = clampBig(
          (bestDom.costPer1kMicroBig * BigInt(m.requests) + 500n) / 1000n,
          0n,
          m.spendMicroBig
        );
        m.reclaimableMicroBig = m.spendMicroBig - replacementMicro;
      } else {
        // Fallback safety (unreachable for finite strict partial order)
        m.paretoStatus = 'PARETO_OPTIMAL';
        dominatedModelCount -= 1;
        paretoOptimalCount += 1;
      }
      if (m.paretoStatus === 'DOMINATED') {
        dominatedSpendMicroBig += m.spendMicroBig;
        frontierReclaimableMicroBig += m.reclaimableMicroBig;
      }
    } else {
      paretoOptimalCount += 1;
    }
  }

  // Sort models: DOMINATED with highest reclaimable spend first, then highest spend, then requests, then name
  entries.sort((a, b) => {
    if (a.paretoStatus !== b.paretoStatus) return a.paretoStatus === 'DOMINATED' ? -1 : 1;
    if (b.reclaimableMicroBig !== a.reclaimableMicroBig) return b.reclaimableMicroBig > a.reclaimableMicroBig ? 1 : -1;
    if (b.spendMicroBig !== a.spendMicroBig) return b.spendMicroBig > a.spendMicroBig ? 1 : -1;
    if (b.requests !== a.requests) return b.requests - a.requests;
    return cmpStr(a.model, b.model);
  });

  const formatted = entries.map((e) => {
    const reclaimCentsBig = clampBig(microBigToCentsBig(e.reclaimableMicroBig), 0n, e.spendCentsBig);
    return {
      model: e.model,
      tier: e.tier,
      provider: e.provider,
      requests: e.requests,
      errorCount: e.errorCount,
      fallbackCount: e.fallbackCount,
      successRatePct: e.successRatePct,
      errorRatePct: e.errorRatePct,
      fallbackRatePct: e.fallbackRatePct,
      avgLatencyMs: e.avgLatencyMs,
      p50LatencyMs: e.p50LatencyMs,
      p95LatencyMs: e.p95LatencyMs,
      p99LatencyMs: e.p99LatencyMs,
      spendCents: Number(e.spendCentsBig),
      spendUsd: centsBigToUsd(e.spendCentsBig),
      costPer1kCents: Number(e.costPer1kCentsBig),
      costPer1kUsd: centsBigToUsd(e.costPer1kCentsBig),
      paretoStatus: e.paretoStatus,
      dominatedBy: e.dominatedBy,
      reclaimableCents: Number(reclaimCentsBig),
      reclaimableUsd: centsBigToUsd(reclaimCentsBig),
      sloLatencyMet: e.sloLatencyMet,
      sloSuccessMet: e.sloSuccessMet,
    };
  });

  return {
    items: formatted.slice(0, SLO_MAX_BUCKETS),
    truncated: Boolean(formatted.length > SLO_MAX_BUCKETS || (meta && meta.overflowed)),
    totalCount: formatted.length,
    paretoOptimalCount,
    dominatedModelCount,
    dominatedSpendMicroBig: clampBig(dominatedSpendMicroBig, 0n, MAX_SAFE_CENTS_MICRO_BIG),
    frontierReclaimableMicroBig: clampBig(frontierReclaimableMicroBig, 0n, MAX_SAFE_CENTS_MICRO_BIG),
  };
}

function finalizeSloBuckets(map, labelKey, targetP95Ms, targetSuccessPct, maxItems = SLO_MAX_BUCKETS) {
  const meta = map[BUCKET_META];
  const all = Object.keys(map).map((k) => {
    const b = map[k];
    const lat = summarizeLatencies(b.latencies);
    const errorRatePct = b.requests > 0 ? round2((b.errorCount / b.requests) * 100) : 0;
    const successRatePct = b.requests > 0 ? round2(Math.max(0, 100 - errorRatePct)) : 100;
    const fallbackRatePct = pct(b.fallbackCount, b.requests);
    const spendMicroBig = clampBig(b.spendMicroUsd, 0n, MAX_SAFE_CENTS_MICRO_BIG);
    const spendCentsBig = microBigToCentsBig(spendMicroBig);
    const costPer1kMicroBig =
      b.requests > 0
        ? clampBig((spendMicroBig * 1000n + BigInt(b.requests) / 2n) / BigInt(b.requests), 0n, MAX_SAFE_CENTS_MICRO_BIG)
        : 0n;
    const costPer1kCentsBig = microBigToCentsBig(costPer1kMicroBig);
    const allowedErrPct = Math.max(0.01, 100 - targetSuccessPct);
    const burnRate =
      b.requests > 0 ? round2(Math.min(MAX_BURN_RATE, ((b.errorCount / b.requests) * 100) / allowedErrPct)) : 0;
    const sloStatus =
      b.requests === 0
        ? 'HEALTHY'
        : burnRate > 1 || (lat.count > 0 && lat.p95LatencyMs > targetP95Ms * 1.25)
          ? 'BREACHED'
          : burnRate >= 0.7 || (lat.count > 0 && lat.p95LatencyMs > targetP95Ms)
            ? 'AT_RISK'
            : 'HEALTHY';

    return {
      [labelKey]: b.key,
      requests: b.requests,
      errorCount: b.errorCount,
      fallbackCount: b.fallbackCount,
      successRatePct,
      errorRatePct,
      fallbackRatePct,
      avgLatencyMs: lat.avgLatencyMs,
      p50LatencyMs: lat.p50LatencyMs,
      p95LatencyMs: lat.p95LatencyMs,
      p99LatencyMs: lat.p99LatencyMs,
      errorBudgetBurnRate: burnRate,
      spendCents: Number(spendCentsBig),
      spendUsd: centsBigToUsd(spendCentsBig),
      costPer1kCents: Number(costPer1kCentsBig),
      costPer1kUsd: centsBigToUsd(costPer1kCentsBig),
      sloStatus,
      _spendMicro: spendMicroBig,
    };
  });

  all.sort((a, b) => {
    if (b.errorCount !== a.errorCount) return b.errorCount - a.errorCount;
    if (b._spendMicro !== a._spendMicro) return b._spendMicro > a._spendMicro ? 1 : -1;
    if (b.p95LatencyMs !== a.p95LatencyMs) return b.p95LatencyMs - a.p95LatencyMs;
    return cmpStr(a[labelKey], b[labelKey]);
  });

  return {
    items: all.slice(0, maxItems).map(({ _spendMicro, ...rest }) => rest),
    truncated: Boolean(all.length > maxItems || (meta && meta.overflowed)),
    totalCount: all.length,
  };
}

function buildSloRecommendations({ summary, breakdowns, targets, effectiveDays }) {
  const recs = [];
  const scale30 = effectiveDays > 0 ? 30 / effectiveDays : 1;

  // 1. Error budget exhausted or burning hot
  if (summary.totalRequests > 0 && summary.errorBudgetBurnRate > 1) {
    recs.push({
      id: 'SLO_FREEZE_ERROR_BUDGET',
      priority: 'CRITICAL',
      category: 'error-budget',
      title: `Error budget exhausted (${summary.errorBudgetBurnRate.toFixed(2)}x burn; ${summary.successRatePct.toFixed(2)}% vs ${targets.targetSuccessPct.toFixed(2)}% SLO)`,
      action:
        'Enable automatic cross-provider failover, add jittered retries on HTTP 429/503, and route non-critical bulk workloads off degraded upstream endpoints until error burn drops below 1.0x.',
      estimatedMonthlySavingsUsd: round2(summary.frontierReclaimableUsd * scale30 * 0.25),
    });
  } else if (summary.totalRequests > 0 && summary.errorBudgetBurnRate >= 0.7) {
    recs.push({
      id: 'SLO_GUARD_ERROR_BUDGET',
      priority: 'HIGH',
      category: 'error-budget',
      title: `Error budget burn elevated at ${summary.errorBudgetBurnRate.toFixed(2)}x (${summary.errorBudgetRemainingPct.toFixed(1)}% remaining)`,
      action:
        'Audit upstream timeouts and 429 throttling before the remaining error budget is exhausted. Configure circuit-breaker failover thresholds per provider.',
      estimatedMonthlySavingsUsd: 0,
    });
  }

  // 2. p95 Latency SLO breach
  if (summary.latencySamplesCount > 0 && summary.p95LatencyMs > targets.targetP95Ms) {
    const overMs = round2(summary.p95LatencyMs - targets.targetP95Ms);
    recs.push({
      id: 'SLO_CUT_P95_LATENCY',
      priority: summary.p95LatencyMs > targets.targetP95Ms * 1.25 ? 'CRITICAL' : 'HIGH',
      category: 'latency-slo',
      title: `Reduce p95 latency by ${Math.round(overMs)}ms (${Math.round(summary.p95LatencyMs)}ms vs ${targets.targetP95Ms}ms target)`,
      action:
        'Move latency-sensitive interactive traffic off slow dominated models onto lower-p95 Pareto-optimal tiers and enforce strict per-request output token caps.',
      estimatedMonthlySavingsUsd: round2(summary.frontierReclaimableUsd * scale30 * 0.5),
    });
  }

  // 3. Pareto-dominated models (cost MORE AND run SLOWER!)
  const dominatedModels = breakdowns.models.filter((m) => m.paretoStatus === 'DOMINATED');
  if (dominatedModels.length > 0 && summary.frontierReclaimableCents > 0) {
    const topDom = dominatedModels[0];
    const estMonthly = round2(summary.frontierReclaimableUsd * scale30);
    recs.push({
      id: 'SLO_MIGRATE_PARETO_DOMINATED',
      priority: summary.dominatedSpendSharePct >= 40 || estMonthly >= 25 ? 'CRITICAL' : 'HIGH',
      category: 'pareto-frontier',
      title: `Migrate ${summary.dominatedModelCount} Pareto-dominated model(s) starting with ${sanitizeSloLabel(topDom.model, 48, 'model')} -> ${sanitizeSloLabel(topDom.dominatedBy || 'frontier', 48, 'frontier')}`,
      action: `Model ${sanitizeSloLabel(topDom.model, 48, 'model')} runs slower (${Math.round(topDom.p95LatencyMs)}ms p95) AND costs more ($${topDom.costPer1kUsd.toFixed(2)}/1k) than Pareto-optimal ${sanitizeSloLabel(topDom.dominatedBy || 'frontier', 48, 'frontier')}. Shifting dominated traffic reclaims $${summary.frontierReclaimableUsd.toFixed(2)} in-window ($${estMonthly.toFixed(2)}/mo).`,
      estimatedMonthlySavingsUsd: estMonthly,
    });
  }

  // 4. Cost per 1k requests SLO breach
  if (summary.totalRequests > 0 && summary.costPer1kRequestsCents > targets.targetCostPer1kCents) {
    const estMonthly = round2(summary.frontierReclaimableUsd * scale30);
    recs.push({
      id: 'SLO_REDUCE_UNIT_COST',
      priority: summary.costPer1kRequestsCents > targets.targetCostPer1kCents * 2 ? 'HIGH' : 'MEDIUM',
      category: 'cost-slo',
      title: `Unit cost $${summary.costPer1kRequestsUsd.toFixed(2)}/1k exceeds $${(targets.targetCostPer1kCents / 100).toFixed(2)}/1k SLO target`,
      action:
        'Shift routine summarization, extraction, and boilerplate requests to Tier 1 local ($0.00/1k) or Tier 2 OpenRouter overflow models to restore unit-cost compliance.',
      estimatedMonthlySavingsUsd: estMonthly,
    });
  }

  // 5. Elevated fallback rate
  if (summary.totalRequests > 0 && summary.fallbackRatePct >= 10) {
    recs.push({
      id: 'SLO_REDUCE_FALLBACK_CHURN',
      priority: summary.fallbackRatePct >= 20 ? 'HIGH' : 'MEDIUM',
      category: 'reliability',
      title: `High fallback rate (${summary.fallbackRatePct.toFixed(1)}% across ${summary.fallbackCount} request(s))`,
      action:
        'Warm local VRAM models proactively or rebalance primary tier quotas so traffic does not repeatedly incur fallback latency and cost spikes.',
      estimatedMonthlySavingsUsd: 0,
    });
  }

  // 6. Worst breached workspace hotspot
  const badWs = breakdowns.workspaces.find((w) => w.sloStatus === 'BREACHED' || w.sloStatus === 'AT_RISK');
  if (badWs && summary.totalRequests > 0) {
    recs.push({
      id: 'SLO_AUDIT_WORKSPACE_HOTSPOT',
      priority: badWs.sloStatus === 'BREACHED' ? 'HIGH' : 'MEDIUM',
      category: 'workspace-hotspot',
      title: `Harden workspace "${sanitizeSloLabel(badWs.workspace, 48, 'default')}" (${badWs.sloStatus}, p95 ${Math.round(badWs.p95LatencyMs)}ms, ${badWs.successRatePct.toFixed(2)}% ok)`,
      action: `Workspace "${sanitizeSloLabel(badWs.workspace, 48, 'default')}" logged ${badWs.errorCount} error(s) across ${badWs.requests} request(s) at $${badWs.costPer1kUsd.toFixed(2)}/1k. Pin its default route to a Pareto-optimal model.`,
      estimatedMonthlySavingsUsd: 0,
    });
  }

  if (recs.length === 0) {
    recs.push({
      id: 'SLO_MAINTAIN_FRONTIER',
      priority: 'LOW',
      category: 'healthy',
      title: 'Maintain current SLO error budget & Latency-vs-Cost Pareto Frontier posture',
      action:
        'All observed p95 latency, availability, and unit-cost SLOs are within target bounds with zero Pareto-dominated models. Re-evaluate after model or routing policy changes.',
      estimatedMonthlySavingsUsd: 0,
    });
  }

  const prioOrder = Object.assign(Object.create(null), { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 });
  recs.sort((a, b) => {
    const pa = Object.hasOwn(prioOrder, a.priority) ? prioOrder[a.priority] : 9;
    const pb = Object.hasOwn(prioOrder, b.priority) ? prioOrder[b.priority] : 9;
    if (pa !== pb) return pa - pb;
    if (b.estimatedMonthlySavingsUsd !== a.estimatedMonthlySavingsUsd) {
      return b.estimatedMonthlySavingsUsd - a.estimatedMonthlySavingsUsd;
    }
    return cmpStr(a.id, b.id);
  });

  return recs.slice(0, 8);
}

/**
 * Pure, deterministic, zero-dependency AI FinOps SLO, Error-Budget & Pareto Frontier Scorecard engine.
 */
export function computeSloScorecard({
  rows = [],
  days,
  window: windowVal,
  since,
  until,
  profile = SLO_DEFAULT_PROFILE,
  workspace = null,
  targetP95Ms,
  targetSuccessPct,
  targetCostPer1kCents,
  nowMs = Date.now(),
  truncated = false,
  appVersion = '',
} = {}) {
  const opts = normalizeSloOptions({
    days,
    window: windowVal,
    since,
    until,
    profile,
    workspace,
    targetP95Ms,
    targetSuccessPct,
    targetCostPer1kCents,
  });

  const safeAppVersion = sanitizeSloLabel(appVersion || '3.5.0', 32, '3.5.0');
  const safeWsFilter = opts.workspace
    ? sanitizeSloLabel(opts.workspace, SLO_MAX_WORKSPACE_LENGTH, 'all')
    : 'all';
  const wsFilterLower = opts.workspace ? opts.workspace.toLowerCase() : null;
  const wsFilterSanitizedLower = opts.workspace ? safeWsFilter.toLowerCase() : null;

  const nowTs = resolveSafeNowMs(nowMs, opts.days);
  const untilTs = opts.untilMs !== null ? opts.untilMs : nowTs;
  const sinceTs = opts.sinceMs !== null ? opts.sinceMs : untilTs - opts.days * DAY_MS;
  if (sinceTs > untilTs) {
    throw badRequest('since must be earlier than or equal to until');
  }
  if (untilTs - sinceTs > SLO_MAX_SPAN_DAYS * DAY_MS) {
    throw badRequest(`time range between since and until must not exceed ${SLO_MAX_SPAN_DAYS} days`);
  }
  const effectiveDays = Math.max(1 / 24, (untilTs - sinceTs) / DAY_MS);
  const effectiveDaysMilli = BigInt(Math.max(1, Math.round(effectiveDays * 1000)));

  const sourceRows =
    opts.profile === 'ledger'
      ? Array.isArray(rows)
        ? rows
        : []
      : generateSyntheticSloRows(opts.profile, {
          days: Math.max(1, Math.min(SLO_MAX_DAYS, Math.ceil(effectiveDays))),
          nowMs: untilTs,
        });

  const boundedInput = sourceRows.length > SLO_MAX_ROWS ? sourceRows.slice(0, SLO_MAX_ROWS) : sourceRows;
  const rowsTruncated = Boolean(truncated || sourceRows.length > SLO_MAX_ROWS);

  const modelMap = createSloBucketMap();
  const workspaceMap = createSloBucketMap();
  const providerMap = createSloBucketMap();
  const tierMap = createSloBucketMap();
  for (const t of SLO_TIERS) {
    tierMap[t] = {
      key: t,
      requests: 0,
      errorCount: 0,
      fallbackCount: 0,
      latencies: [],
      spendMicroUsd: 0n,
      inputTokensBig: 0n,
      outputTokensBig: 0n,
      tierCounts: Object.assign(Object.create(null), { [t]: 0 }),
      providerCounts: Object.create(null),
    };
  }

  let totalRequests = 0;
  let errorCount = 0;
  let fallbackCount = 0;
  let explicitLatencyCount = 0;
  let totalSpendMicroBig = 0n;
  const allLatencies = [];

  for (const rawRow of boundedInput) {
    const r = normalizeSloRow(rawRow);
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
    if (r.isError) errorCount += 1;
    if (r.fallbackUsed) fallbackCount += 1;
    if (r.hasExplicitLatency) {
      explicitLatencyCount += 1;
      allLatencies.push(r.latencyMs);
    }
    totalSpendMicroBig += r.actualCostMicroUsd;

    addSloBucket(tierMap, r.tier, r);
    addSloBucket(providerMap, r.provider, r);
    addSloBucket(modelMap, r.model, r);
    addSloBucket(workspaceMap, r.workspace, r);
  }

  const latSummary = summarizeLatencies(allLatencies);
  const successCount = totalRequests - errorCount;
  const errorRatePct = totalRequests > 0 ? round2((errorCount / totalRequests) * 100) : 0;
  const successRatePct = totalRequests > 0 ? round2(Math.max(0, 100 - errorRatePct)) : 100;
  const fallbackRatePct = pct(fallbackCount, totalRequests);

  const allowedErrorRatePct = round2(Math.max(0.01, 100 - opts.targetSuccessPct));
  const allowedErrors = totalRequests > 0 ? round2((totalRequests * allowedErrorRatePct) / 100) : 0;
  const rawBurnRate =
    totalRequests > 0 ? ((errorCount / totalRequests) * 100) / allowedErrorRatePct : 0;
  const errorBudgetBurnRate = round2(Math.min(MAX_BURN_RATE, Math.max(0, rawBurnRate)));
  const errorBudgetConsumedPct = round2(Math.min(100, Math.max(0, errorBudgetBurnRate * 100)));
  const errorBudgetRemainingPct = round2(Math.max(0, 100 - errorBudgetConsumedPct));
  const errorBudgetExhausted = totalRequests > 0 && rawBurnRate > 1;

  // Pareto frontier analysis across models
  const modelPareto = computeModelParetoAnalysis(modelMap, opts.targetP95Ms, opts.targetSuccessPct);

  // Exact BigInt micro-dollar -> penny reconciliation
  totalSpendMicroBig = clampBig(totalSpendMicroBig, 0n, MAX_SAFE_CENTS_MICRO_BIG);
  const dominatedSpendMicroBig = clampBig(modelPareto.dominatedSpendMicroBig, 0n, totalSpendMicroBig);
  const frontierReclaimableMicroBig = clampBig(
    modelPareto.frontierReclaimableMicroBig,
    0n,
    dominatedSpendMicroBig
  );

  const totalSpendCentsBig = microBigToCentsBig(totalSpendMicroBig);
  const dominatedSpendCentsBig = clampBig(microBigToCentsBig(dominatedSpendMicroBig), 0n, totalSpendCentsBig);
  const paretoOptimalSpendCentsBig = totalSpendCentsBig - dominatedSpendCentsBig;
  const frontierReclaimableCentsBig = clampBig(
    microBigToCentsBig(frontierReclaimableMicroBig),
    0n,
    dominatedSpendCentsBig
  );
  const optimizedFrontierSpendCentsBig = totalSpendCentsBig - frontierReclaimableCentsBig;

  const costPer1kRequestsMicroBig =
    totalRequests > 0
      ? clampBig(
          (totalSpendMicroBig * 1000n + BigInt(totalRequests) / 2n) / BigInt(totalRequests),
          0n,
          MAX_SAFE_CENTS_MICRO_BIG
        )
      : 0n;
  const costPer1kRequestsCentsBig = microBigToCentsBig(costPer1kRequestsMicroBig);

  // 30-day projected BigInt values (exact penny reconciliation preserved)
  const projMonthlySpendMicro = clampBig(
    (totalSpendMicroBig * 30_000n + effectiveDaysMilli / 2n) / effectiveDaysMilli,
    0n,
    MAX_SAFE_CENTS_MICRO_BIG
  );
  const projMonthlyReclaimMicro = clampBig(
    (frontierReclaimableMicroBig * 30_000n + effectiveDaysMilli / 2n) / effectiveDaysMilli,
    0n,
    projMonthlySpendMicro
  );
  const projMonthlySpendCents = microBigToCentsBig(projMonthlySpendMicro);
  const projMonthlyReclaimCents = clampBig(
    microBigToCentsBig(projMonthlyReclaimMicro),
    0n,
    projMonthlySpendCents
  );
  const projMonthlyOptimizedCents = projMonthlySpendCents - projMonthlyReclaimCents;

  const reconciliationOk =
    paretoOptimalSpendCentsBig + dominatedSpendCentsBig === totalSpendCentsBig &&
    optimizedFrontierSpendCentsBig + frontierReclaimableCentsBig === totalSpendCentsBig &&
    frontierReclaimableCentsBig <= dominatedSpendCentsBig &&
    projMonthlyOptimizedCents + projMonthlyReclaimCents === projMonthlySpendCents;

  const dominatedSpendSharePct = pctBig(dominatedSpendCentsBig, totalSpendCentsBig);
  const reclaimableSharePct = pctBig(frontierReclaimableCentsBig, totalSpendCentsBig);

  const latencySloMet = latSummary.count === 0 ? true : latSummary.p95LatencyMs <= opts.targetP95Ms;
  const availabilitySloMet = totalRequests === 0 ? true : !errorBudgetExhausted;
  const costSloMet = totalRequests === 0 ? true : Number(costPer1kRequestsCentsBig) <= opts.targetCostPer1kCents;

  // Deterministic SLO Score (0-100) & Status (HEALTHY / AT_RISK / BREACHED)
  let sloScore = 100;
  if (totalRequests > 0) {
    let availPenalty = 0;
    if (errorBudgetBurnRate > 1) {
      availPenalty = Math.min(45, 15 + (errorBudgetBurnRate - 1) * 15);
    } else if (errorBudgetBurnRate > 0.5) {
      availPenalty = Math.min(15, (errorBudgetBurnRate - 0.5) * 30);
    }

    let latencyPenalty = 0;
    if (latSummary.count > 0 && latSummary.p95LatencyMs > opts.targetP95Ms) {
      const overRatio = (latSummary.p95LatencyMs - opts.targetP95Ms) / opts.targetP95Ms;
      latencyPenalty = Math.min(30, overRatio * 30);
    } else if (latSummary.count > 0 && latSummary.p95LatencyMs > opts.targetP95Ms * 0.85) {
      latencyPenalty = Math.min(6, ((latSummary.p95LatencyMs / opts.targetP95Ms - 0.85) / 0.15) * 6);
    }

    let costPenalty = 0;
    const costPer1kCentsNum = Number(costPer1kRequestsCentsBig);
    if (costPer1kCentsNum > opts.targetCostPer1kCents) {
      const costOver = (costPer1kCentsNum - opts.targetCostPer1kCents) / opts.targetCostPer1kCents;
      costPenalty = Math.min(15, costOver * 15);
    }

    const paretoPenalty = Math.min(10, (dominatedSpendSharePct / 100) * 10);
    sloScore = Math.max(
      0,
      Math.min(100, Math.round(100 - availPenalty - latencyPenalty - costPenalty - paretoPenalty))
    );
  }

  let status = 'HEALTHY';
  if (
    errorBudgetExhausted ||
    (latSummary.count > 0 && latSummary.p95LatencyMs > opts.targetP95Ms * 1.25) ||
    sloScore < 55
  ) {
    status = 'BREACHED';
  } else if (
    errorBudgetBurnRate >= 0.7 ||
    !latencySloMet ||
    !costSloMet ||
    (modelPareto.dominatedModelCount > 0 && dominatedSpendSharePct >= 25) ||
    sloScore < 80
  ) {
    status = 'AT_RISK';
  }

  const telemetryMode =
    totalRequests === 0
      ? 'empty'
      : explicitLatencyCount === totalRequests
        ? 'explicit'
        : explicitLatencyCount > 0
          ? 'mixed'
          : 'inferred-no-latency';

  const tierItems = SLO_TIERS.map((t) => {
    const b = tierMap[t];
    const lat = summarizeLatencies(b.latencies);
    const errPct = b.requests > 0 ? round2((b.errorCount / b.requests) * 100) : 0;
    const okPct = b.requests > 0 ? round2(Math.max(0, 100 - errPct)) : 100;
    const spendMicro = clampBig(b.spendMicroUsd, 0n, MAX_SAFE_CENTS_MICRO_BIG);
    const spendCents = microBigToCentsBig(spendMicro);
    const c1kMicro =
      b.requests > 0
        ? clampBig((spendMicro * 1000n + BigInt(b.requests) / 2n) / BigInt(b.requests), 0n, MAX_SAFE_CENTS_MICRO_BIG)
        : 0n;
    const c1kCents = microBigToCentsBig(c1kMicro);
    return {
      tier: t,
      requests: b.requests,
      errorCount: b.errorCount,
      fallbackCount: b.fallbackCount,
      successRatePct: okPct,
      errorRatePct: errPct,
      fallbackRatePct: pct(b.fallbackCount, b.requests),
      avgLatencyMs: lat.avgLatencyMs,
      p50LatencyMs: lat.p50LatencyMs,
      p95LatencyMs: lat.p95LatencyMs,
      p99LatencyMs: lat.p99LatencyMs,
      spendCents: Number(spendCents),
      spendUsd: centsBigToUsd(spendCents),
      costPer1kCents: Number(c1kCents),
      costPer1kUsd: centsBigToUsd(c1kCents),
    };
  });

  const wsRes = finalizeSloBuckets(workspaceMap, 'workspace', opts.targetP95Ms, opts.targetSuccessPct, SLO_MAX_BUCKETS);
  const provRes = finalizeSloBuckets(providerMap, 'provider', opts.targetP95Ms, opts.targetSuccessPct, SLO_MAX_BUCKETS);

  const targets = {
    targetP95Ms: opts.targetP95Ms,
    targetSuccessPct: opts.targetSuccessPct,
    targetCostPer1kCents: opts.targetCostPer1kCents,
    targetCostPer1kUsd: centsBigToUsd(BigInt(opts.targetCostPer1kCents)),
  };

  const breakdowns = {
    tiers: tierItems,
    models: modelPareto.items,
    modelsTruncated: modelPareto.truncated,
    workspaces: wsRes.items,
    workspacesTruncated: wsRes.truncated,
    providers: provRes.items,
    providersTruncated: provRes.truncated,
  };

  const summary = {
    totalRequests,
    successCount,
    errorCount,
    fallbackCount,
    latencySamplesCount: latSummary.count,
    telemetryMode,
    avgLatencyMs: latSummary.avgLatencyMs,
    p50LatencyMs: latSummary.p50LatencyMs,
    p95LatencyMs: latSummary.p95LatencyMs,
    p99LatencyMs: latSummary.p99LatencyMs,
    successRatePct,
    errorRatePct,
    fallbackRatePct,
    allowedErrorRatePct,
    allowedErrors,
    errorBudgetBurnRate,
    errorBudgetConsumedPct,
    errorBudgetRemainingPct,
    errorBudgetExhausted,
    latencySloMet,
    availabilitySloMet,
    costSloMet,
    totalSpendMicroUsd: totalSpendMicroBig.toString(),
    dominatedSpendMicroUsd: dominatedSpendMicroBig.toString(),
    frontierReclaimableMicroUsd: frontierReclaimableMicroBig.toString(),
    totalSpendCents: Number(totalSpendCentsBig),
    totalSpendUsd: centsBigToUsd(totalSpendCentsBig),
    paretoOptimalSpendCents: Number(paretoOptimalSpendCentsBig),
    paretoOptimalSpendUsd: centsBigToUsd(paretoOptimalSpendCentsBig),
    dominatedSpendCents: Number(dominatedSpendCentsBig),
    dominatedSpendUsd: centsBigToUsd(dominatedSpendCentsBig),
    dominatedSpendSharePct,
    frontierReclaimableCents: Number(frontierReclaimableCentsBig),
    frontierReclaimableUsd: centsBigToUsd(frontierReclaimableCentsBig),
    reclaimableSharePct,
    optimizedFrontierSpendCents: Number(optimizedFrontierSpendCentsBig),
    optimizedFrontierSpendUsd: centsBigToUsd(optimizedFrontierSpendCentsBig),
    costPer1kRequestsCents: Number(costPer1kRequestsCentsBig),
    costPer1kRequestsUsd: centsBigToUsd(costPer1kRequestsCentsBig),
    projectedMonthlySpendCents: Number(projMonthlySpendCents),
    projectedMonthlySpendUsd: centsBigToUsd(projMonthlySpendCents),
    projectedMonthlyReclaimableCents: Number(projMonthlyReclaimCents),
    projectedMonthlyReclaimableUsd: centsBigToUsd(projMonthlyReclaimCents),
    projectedMonthlyOptimizedCents: Number(projMonthlyOptimizedCents),
    projectedMonthlyOptimizedUsd: centsBigToUsd(projMonthlyOptimizedCents),
    paretoOptimalCount: modelPareto.paretoOptimalCount,
    dominatedModelCount: modelPareto.dominatedModelCount,
    sloScore,
    status,
    reconciliationOk,
  };

  const recommendations = buildSloRecommendations({
    summary,
    breakdowns,
    targets,
    effectiveDays,
  });

  return {
    format: SLO_FORMAT,
    schemaVersion: SLO_SCHEMA_VERSION,
    generatedAt: new Date(nowTs).toISOString(),
    appVersion: safeAppVersion,
    days: round2(effectiveDays),
    profile: opts.profile,
    workspace: safeWsFilter,
    targets,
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

function readSloRowsFromSqlite(db, sinceIso, untilIso) {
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
    let raw = [];
    try {
      const cols = new Set(db.prepare('PRAGMA table_info(savings_ledger);').all().map((c) => c.name));
      if (cols.size === 0) {
        return { rows: [], truncated: false };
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
        cols.has('latency_ms') ? 'latency_ms' : 'NULL AS latency_ms',
        cols.has('status') ? 'status' : "'ok' AS status",
        cols.has('error_code') ? 'error_code' : "'' AS error_code",
        fallbackExpr,
        'created_at',
      ].join(', ');
      raw = db
        .prepare(
          `SELECT ${selCols} FROM savings_ledger WHERE created_at >= ? AND created_at <= ?
           ORDER BY created_at DESC, id DESC LIMIT ?`
        )
        .all(sinceIso, untilIso, SLO_MAX_ROWS + 1);
    } catch (err) {
      if (err && /no such table/i.test(String(err.message || ''))) {
        return { rows: [], truncated: false };
      }
      throw new Error('Unable to read SQLite ledger database');
    }
    const truncated = raw.length > SLO_MAX_ROWS;
    const rows = raw
      .slice(0, SLO_MAX_ROWS)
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
        latencyMs: r.latency_ms === null || r.latency_ms === undefined ? undefined : Number(r.latency_ms),
        status: r.status ?? 'ok',
        errorCode: r.error_code ?? '',
        fallbackUsed: parseFallbackFlag(r.fallback_used),
        createdAt: r.created_at,
      }));
    return { rows, truncated };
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
 * Build the v3.5.0 SLO, Error-Budget & Pareto Frontier Scorecard from an AgentRelay hub,
 * raw SQLite DatabaseSync, SQLite file path (opened read-only with O_NOFOLLOW | O_NONBLOCK),
 * or `null` (for synthetic profiles).
 */
export function buildSloReport(source, options = {}, { now = () => Date.now() } = {}) {
  const opts = normalizeSloOptions(options);
  const { appVersion = '' } = options || {};
  const nowMs = resolveSafeNowMs(now(), opts.days);
  const untilMs = opts.untilMs !== null ? opts.untilMs : nowMs;
  const sinceMs = opts.sinceMs !== null ? opts.sinceMs : untilMs - opts.days * DAY_MS;
  if (sinceMs > untilMs) {
    throw badRequest('since must be earlier than or equal to until');
  }
  if (untilMs - sinceMs > SLO_MAX_SPAN_DAYS * DAY_MS) {
    throw badRequest(`time range between since and until must not exceed ${SLO_MAX_SPAN_DAYS} days`);
  }

  if (opts.profile !== 'ledger') {
    return computeSloScorecard({
      ...options,
      rows: [],
      nowMs,
      truncated: false,
      appVersion,
    });
  }

  if (source && typeof source.getLedgerSloRows === 'function') {
    const sinceIso = new Date(sinceMs).toISOString();
    const untilIso = new Date(untilMs).toISOString();
    const snap = source.getLedgerSloRows({ sinceIso, untilIso, limit: SLO_MAX_ROWS });
    return computeSloScorecard({
      ...options,
      rows: snap.rows,
      nowMs: opts.untilMs !== null ? nowMs : snap.nowMs ?? nowMs,
      truncated: snap.truncated,
      appVersion,
    });
  }

  if (source && typeof source.getLedgerCompareRows === 'function') {
    const spanDaysFromNow = Math.max(
      opts.days,
      Math.min(3650, Math.ceil(Math.max(0, nowMs - sinceMs) / DAY_MS) + 1)
    );
    const snap = source.getLedgerCompareRows({ days: spanDaysFromNow, limit: SLO_MAX_ROWS });
    return computeSloScorecard({
      ...options,
      rows: snap.rows,
      nowMs: snap.nowMs,
      truncated: snap.truncated,
      appVersion,
    });
  }

  if (source && typeof source.prepare === 'function') {
    const sinceIso = new Date(sinceMs).toISOString();
    const untilIso = new Date(untilMs).toISOString();
    const data = readSloRowsFromSqlite(source, sinceIso, untilIso);
    return computeSloScorecard({ ...options, ...data, nowMs, appVersion });
  }

  if (typeof source === 'string' && source.trim()) {
    const trimmedPath = source.trim();
    const sinceIso = new Date(sinceMs).toISOString();
    const untilIso = new Date(untilMs).toISOString();
    if (trimmedPath === ':memory:') {
      const db = new DatabaseSync(':memory:', { readOnly: true });
      try {
        const data = readSloRowsFromSqlite(db, sinceIso, untilIso);
        return computeSloScorecard({ ...options, ...data, nowMs, appVersion });
      } finally {
        db.close();
      }
    }

    if (SLO_CONTROL_CHARS_RE.test(trimmedPath)) {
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
      for (const suffix of ['-wal', '-shm']) {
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

      const data = readSloRowsFromSqlite(db, sinceIso, untilIso);
      return computeSloScorecard({ ...options, ...data, nowMs, appVersion });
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

  throw new Error('SLO ledger report requires an AgentRelay hub, a SQLite database, or a SQLite path');
}

export function buildSloHtmlReport(source, options = {}, ctx = {}) {
  const report = buildSloReport(source, options, ctx);
  return { report, html: formatSloHtml(report) };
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

const fmtPct = (n, dp = 2) => `${Math.max(0, Math.min(100, finiteNum(n))).toFixed(dp)}%`;
const fmtMs = (n) => `${Math.round(safeNonNeg(n, MAX_LATENCY_MS))}ms`;
const fmtBurn = (n) => `${Math.max(0, Math.min(MAX_BURN_RATE, finiteNum(n))).toFixed(2)}x`;
const fmtInt = (n) => String(Math.max(0, Math.round(finiteNum(n))));

const safeText = (s) => cleanWhitespaceSafe(s);
const defangMdLinks = (s) =>
  defangUrls(s).replace(/(?<![A-Za-z0-9_.-])(www)\.(?=[A-Za-z0-9-]+\.[A-Za-z0-9-])/gi, '$1[.]');
const safeMd = (s) =>
  cleanSecretSafe(defangMdLinks(cleanWhitespaceSafe(s).replace(/([\\|`*_[\]<>])/g, '\\$1')));
const safeMdCode = (s) => {
  const scrubbed = defangMdLinks(cleanSecretSafe(cleanWhitespaceSafe(s).replace(/`/g, '')));
  const escaped = scrubbed.replace(/\\/g, '\\\\').replace(/\|/g, '\\|');
  return `\`${escaped || 'none'}\``;
};

function safeBucketList(arr, max = SLO_MAX_BUCKETS) {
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
export function sanitizeSloCsvCell(value) {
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

export function formatSloText(report) {
  const r = report && typeof report === 'object' ? report : computeSloScorecard();
  const s = r.summary && typeof r.summary === 'object' ? r.summary : {};
  const t = r.targets && typeof r.targets === 'object' ? r.targets : {};
  const bd = r.breakdowns && typeof r.breakdowns === 'object' ? r.breakdowns : {};
  const models = safeBucketList(bd.models, 15);
  const workspaces = safeBucketList(bd.workspaces, 15);
  const recs = safeRecs(r);

  const lines = [
    'AgentRelay AI FinOps SLO, Error-Budget & Pareto Frontier Scorecard',
    `Profile: ${safeText(r.profile || SLO_DEFAULT_PROFILE)} | Window: ${round2(r.days || SLO_DEFAULT_DAYS)}d | Workspace: ${safeText(r.workspace || 'all')}`,
    `Targets: p95 <= ${fmtMs(t.targetP95Ms ?? SLO_DEFAULT_TARGET_P95_MS)} | Success >= ${fmtPct(t.targetSuccessPct ?? SLO_DEFAULT_TARGET_SUCCESS_PCT)} | Cost/1k <= ${fmtUsd((t.targetCostPer1kCents ?? SLO_DEFAULT_TARGET_COST_PER_1K_CENTS) / 100)}`,
    `Status: ${safeText(s.status || 'HEALTHY')} (SLO Score ${Math.max(0, Math.min(100, Math.round(finiteNum(s.sloScore))))}/100) | Reconciliation: ${s.reconciliationOk ? 'PENNY EXACT' : 'MISMATCH'}`,
    `Latency: p50 ${fmtMs(s.p50LatencyMs)} | p95 ${fmtMs(s.p95LatencyMs)} | p99 ${fmtMs(s.p99LatencyMs)} | avg ${fmtMs(s.avgLatencyMs)} (${fmtInt(s.latencySamplesCount)} samples)`,
    `Reliability: ${fmtInt(s.totalRequests)} reqs | Success ${fmtPct(s.successRatePct)} | Errors ${fmtInt(s.errorCount)} (${fmtPct(s.errorRatePct)}) | Fallbacks ${fmtInt(s.fallbackCount)} (${fmtPct(s.fallbackRatePct, 1)}) | Error Budget Burn ${fmtBurn(s.errorBudgetBurnRate)} (${fmtPct(s.errorBudgetRemainingPct, 1)} left)`,
    `Pareto Spend: Total ${fmtUsd(s.totalSpendUsd)} | Dominated ${fmtUsd(s.dominatedSpendUsd)} (${fmtPct(s.dominatedSpendSharePct, 1)}) | Reclaimable ${fmtUsd(s.frontierReclaimableUsd)} (${fmtUsd(s.projectedMonthlyReclaimableUsd)}/mo) | Cost/1k ${fmtUsd(s.costPer1kRequestsUsd)} | Optimal/Dominated ${fmtInt(s.paretoOptimalCount)}/${fmtInt(s.dominatedModelCount)}`,
    '',
    'Model Pareto Frontier:',
  ];

  if (!models.length) {
    lines.push('  (no model usage in window)');
  } else {
    for (const m of models) {
      const domNote = m.paretoStatus === 'DOMINATED' && m.dominatedBy ? ` (dominated by ${safeText(m.dominatedBy)}; reclaim ${fmtUsd(m.reclaimableUsd)})` : '';
      lines.push(
        `  - ${safeText(m.model || 'unknown')} [${safeText(m.tier || 'cloud')}] [${safeText(m.paretoStatus || 'PARETO_OPTIMAL')}]: ` +
          `${fmtInt(m.requests)} reqs | p50 ${fmtMs(m.p50LatencyMs)} p95 ${fmtMs(m.p95LatencyMs)} p99 ${fmtMs(m.p99LatencyMs)} | ` +
          `ok ${fmtPct(m.successRatePct)} | cost/1k ${fmtUsd(m.costPer1kUsd)} | spend ${fmtUsd(m.spendUsd)}${domNote}`
      );
    }
  }

  if (workspaces.length) {
    lines.push('');
    lines.push('Workspace SLO Breakdown:');
    for (const w of workspaces) {
      lines.push(
        `  - ${safeText(w.workspace || 'default')} [${safeText(w.sloStatus || 'HEALTHY')}]: ${fmtInt(w.requests)} reqs (${fmtInt(w.errorCount)} err) | ` +
          `p95 ${fmtMs(w.p95LatencyMs)} | ok ${fmtPct(w.successRatePct)} | burn ${fmtBurn(w.errorBudgetBurnRate)} | spend ${fmtUsd(w.spendUsd)}`
      );
    }
  }

  if (recs.length) {
    lines.push('');
    lines.push('Actionable SLO & Pareto Recommendations:');
    for (const rec of recs) {
      lines.push(
        `  - [${safeText(rec.priority || 'LOW')}] ${safeText(rec.title || '')} (est. savings ${fmtUsd(rec.estimatedMonthlySavingsUsd)}/mo): ${safeText(rec.action || '')}`
      );
    }
  }

  return `${lines.join('\n')}\n`;
}

export function formatSloJson(report) {
  const r = report && typeof report === 'object' ? report : computeSloScorecard();
  return `${JSON.stringify(r, (_k, v) => (typeof v === 'string' ? cleanWhitespaceSafe(v) : v), 2)}\n`;
}

export const SLO_CSV_COLUMNS = Object.freeze([
  'scope_type',
  'scope_name',
  'tier',
  'provider',
  'requests',
  'error_count',
  'fallback_count',
  'success_rate_pct',
  'error_rate_pct',
  'fallback_rate_pct',
  'p50_latency_ms',
  'p95_latency_ms',
  'p99_latency_ms',
  'spend_usd',
  'cost_per_1k_usd',
  'pareto_status',
  'dominated_by',
  'reclaimable_usd',
  'slo_score',
  'slo_status',
  'profile',
  'workspace_filter',
]);

export function formatSloCsv(report) {
  const r = report && typeof report === 'object' ? report : computeSloScorecard();
  const s = r.summary && typeof r.summary === 'object' ? r.summary : {};
  const bd = r.breakdowns && typeof r.breakdowns === 'object' ? r.breakdowns : {};
  const score = Math.max(0, Math.min(100, Math.round(finiteNum(s.sloScore))));
  const status = String(s.status ?? 'HEALTHY');
  const prof = String(r.profile ?? SLO_DEFAULT_PROFILE);
  const wsFilter = String(r.workspace ?? 'all');

  const lines = [SLO_CSV_COLUMNS.map((h) => sanitizeSloCsvCell(h)).join(',')];

  const emitRow = (scopeType, scopeName, b, extra = {}) => {
    const row = [
      scopeType,
      String(scopeName ?? ''),
      String(extra.tier ?? b.tier ?? ''),
      String(extra.provider ?? b.provider ?? ''),
      Math.max(0, Math.round(finiteNum(b.requests))),
      Math.max(0, Math.round(finiteNum(b.errorCount))),
      Math.max(0, Math.round(finiteNum(b.fallbackCount))),
      round2(safeNonNeg(b.successRatePct, 100)),
      round2(safeNonNeg(b.errorRatePct, 100)),
      round2(safeNonNeg(b.fallbackRatePct, 100)),
      round2(safeNonNeg(b.p50LatencyMs, MAX_LATENCY_MS)),
      round2(safeNonNeg(b.p95LatencyMs, MAX_LATENCY_MS)),
      round2(safeNonNeg(b.p99LatencyMs, MAX_LATENCY_MS)),
      round2(safeNonNeg(b.spendUsd, MAX_TOTAL_COST_USD)),
      round2(safeNonNeg(b.costPer1kUsd, MAX_TOTAL_COST_USD)),
      String(extra.paretoStatus ?? b.paretoStatus ?? ''),
      String(extra.dominatedBy ?? b.dominatedBy ?? ''),
      round2(safeNonNeg(extra.reclaimableUsd ?? b.reclaimableUsd ?? 0, MAX_TOTAL_COST_USD)),
      score,
      String(extra.sloStatus ?? status),
      prof,
      wsFilter,
    ];
    lines.push(row.map(sanitizeSloCsvCell).join(','));
  };

  for (const m of safeBucketList(bd.models)) emitRow('model', m.model, m);
  for (const w of safeBucketList(bd.workspaces)) emitRow('workspace', w.workspace, w, { sloStatus: w.sloStatus || status });
  for (const p of safeBucketList(bd.providers)) emitRow('provider', p.provider, p, { sloStatus: p.sloStatus || status });

  return `${lines.join('\r\n')}\r\n`;
}

export function formatSloMarkdown(report) {
  const r = report && typeof report === 'object' ? report : computeSloScorecard();
  const s = r.summary && typeof r.summary === 'object' ? r.summary : {};
  const t = r.targets && typeof r.targets === 'object' ? r.targets : {};
  const bd = r.breakdowns && typeof r.breakdowns === 'object' ? r.breakdowns : {};
  const models = safeBucketList(bd.models, 20);
  const workspaces = safeBucketList(bd.workspaces, 20);
  const recs = safeRecs(r);

  const lines = [
    '# AgentRelay AI FinOps SLO, Error-Budget & Pareto Frontier Scorecard',
    '',
    `- **Profile:** ${safeMdCode(r.profile || SLO_DEFAULT_PROFILE)} | **Window:** ${round2(r.days || SLO_DEFAULT_DAYS)}d | **Workspace:** ${safeMdCode(r.workspace || 'all')}`,
    `- **Status:** **${safeMd(s.status || 'HEALTHY')}** (SLO Score \`${Math.max(0, Math.min(100, Math.round(finiteNum(s.sloScore))))}/100\`) | **Reconciliation:** ${s.reconciliationOk ? 'PENNY EXACT (`$0.00` drift)' : 'MISMATCH'}`,
    `- **Latency SLO:** p50 **${fmtMs(s.p50LatencyMs)}** | p95 **${fmtMs(s.p95LatencyMs)}** (target \`<= ${fmtMs(t.targetP95Ms ?? SLO_DEFAULT_TARGET_P95_MS)}\`) | p99 **${fmtMs(s.p99LatencyMs)}**`,
    `- **Error Budget:** Success **${fmtPct(s.successRatePct)}** (target \`>= ${fmtPct(t.targetSuccessPct ?? SLO_DEFAULT_TARGET_SUCCESS_PCT)}\`) | Burn **${fmtBurn(s.errorBudgetBurnRate)}** (${fmtPct(s.errorBudgetRemainingPct, 1)} remaining) | Fallbacks **${fmtPct(s.fallbackRatePct, 1)}**`,
    `- **Pareto Frontier:** Total **${fmtUsd(s.totalSpendUsd)}** | Dominated **${fmtUsd(s.dominatedSpendUsd)}** (${fmtPct(s.dominatedSpendSharePct, 1)}) | Reclaimable **${fmtUsd(s.frontierReclaimableUsd)}** (${fmtUsd(s.projectedMonthlyReclaimableUsd)}/mo) | Cost/1k **${fmtUsd(s.costPer1kRequestsUsd)}**`,
    '',
    '## Model Latency-vs-Cost Pareto Frontier',
    '',
    '| Model | Tier | Reqs | p50 / p95 / p99 | Success % | Cost / 1k | Pareto Status | Dominated By | Reclaimable |',
    '|---|---|---:|---:|---:|---:|---|---|---:|',
  ];

  if (!models.length) {
    lines.push('| _No model usage_ | - | 0 | 0ms / 0ms / 0ms | 100.00% | $0.00 | PARETO_OPTIMAL | - | $0.00 |');
  } else {
    for (const m of models) {
      lines.push(
        `| ${safeMdCode(m.model || 'unknown')} | ${safeMd(m.tier || 'cloud')} | ${fmtInt(m.requests)} | ${fmtMs(m.p50LatencyMs)} / **${fmtMs(m.p95LatencyMs)}** / ${fmtMs(m.p99LatencyMs)} | ${fmtPct(m.successRatePct)} | ${fmtUsd(m.costPer1kUsd)} | **${safeMd(m.paretoStatus || 'PARETO_OPTIMAL')}** | ${m.dominatedBy ? safeMdCode(m.dominatedBy) : '-'} | **${fmtUsd(m.reclaimableUsd)}** |`
      );
    }
  }

  lines.push('');
  lines.push('## Workspace SLO Breakdown');
  lines.push('');
  lines.push('| Workspace | Status | Reqs (Err) | p95 Latency | Success % | Burn Rate | Spend |');
  lines.push('|---|---|---:|---:|---:|---:|---:|');

  if (!workspaces.length) {
    lines.push('| _No workspace usage_ | HEALTHY | 0 (0) | 0ms | 100.00% | 0.00x | $0.00 |');
  } else {
    for (const w of workspaces) {
      lines.push(
        `| **${safeMd(w.workspace || 'default')}** | ${safeMd(w.sloStatus || 'HEALTHY')} | ${fmtInt(w.requests)} (${fmtInt(w.errorCount)}) | ${fmtMs(w.p95LatencyMs)} | ${fmtPct(w.successRatePct)} | ${fmtBurn(w.errorBudgetBurnRate)} | ${fmtUsd(w.spendUsd)} |`
      );
    }
  }

  if (recs.length) {
    lines.push('');
    lines.push('## Actionable SLO & Pareto Recommendations');
    lines.push('');
    for (const rec of recs) {
      lines.push(
        `- **[${safeMd(rec.priority || 'LOW')}] ${safeMd(rec.title || '')}** _(est. savings: ${fmtUsd(rec.estimatedMonthlySavingsUsd)}/mo)_: ${safeMd(rec.action || '')}`
      );
    }
  }

  return `${lines.join('\n')}\n`;
}

/* ------------------------------------------------------------------------- */
/* Standalone Airgapped Dark-Mode Executive SVG HTML Scorecard               */
/* ------------------------------------------------------------------------- */

export const SLO_HTML_CSS = `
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
.svg-target { stroke: #fbbf24; stroke-width: 1.4; stroke-dasharray: 6 4; opacity: 0.85; }
.svg-frontier { fill: none; stroke: #34d399; stroke-width: 2.2; stroke-linejoin: round; }
.svg-dom-link { stroke: #f87171; stroke-width: 1; stroke-dasharray: 3 3; opacity: 0.55; }
.dot-optimal { fill: #34d399; stroke: #070b14; stroke-width: 2; }
.dot-dominated { fill: #f87171; stroke: #070b14; stroke-width: 2; }
.svg-label { fill: #94a3b8; font-family: ui-monospace, "SFMono-Regular", Menlo, Consolas, monospace; font-size: 11px; }
.svg-val { fill: #e2e8f0; font-family: ui-monospace, "SFMono-Regular", Menlo, Consolas, monospace; font-size: 10.5px; font-weight: 700; }
.legend { display: flex; gap: 14px; flex-wrap: wrap; margin-top: 8px; font-size: 12px; color: var(--muted); }
.leg-item { display: inline-flex; align-items: center; gap: 6px; }
.leg-swatch { display: inline-block; width: 10px; height: 10px; border-radius: 999px; }
.sw-opt { background: #34d399; }
.sw-dom { background: #f87171; }
.sw-target { background: #fbbf24; border-radius: 2px; }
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

export const SLO_HTML_STYLE_HASH = `sha256-${crypto
  .createHash('sha256')
  .update(SLO_HTML_CSS, 'utf8')
  .digest('base64')}`;

export const SLO_HTML_CSP = `default-src 'none'; style-src '${SLO_HTML_STYLE_HASH}'; img-src 'none'; font-src 'none'; script-src 'none'; connect-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'`;

export const escSloHtml = (v) => escHtml(defangUrls(cleanWhitespaceSafe(v)));

const ALLOWED_HTML_STATUS = Object.assign(Object.create(null), {
  HEALTHY: 'b-ok',
  AT_RISK: 'b-warn',
  BREACHED: 'b-fail',
});

const ALLOWED_HTML_PARETO = Object.assign(Object.create(null), {
  PARETO_OPTIMAL: 'b-ok',
  DOMINATED: 'b-fail',
});

const ALLOWED_HTML_PRIO = Object.assign(Object.create(null), {
  LOW: 'b-ok',
  MEDIUM: 'b-info',
  HIGH: 'b-warn',
  CRITICAL: 'b-fail',
});

const statusCls = (st) => {
  const k = String(st ?? '').toUpperCase();
  return Object.hasOwn(ALLOWED_HTML_STATUS, k) ? ALLOWED_HTML_STATUS[k] : 'b-info';
};

const paretoCls = (st) => {
  const k = String(st ?? '').toUpperCase();
  return Object.hasOwn(ALLOWED_HTML_PARETO, k) ? ALLOWED_HTML_PARETO[k] : 'b-info';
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

function renderSloParetoChartSvg(report) {
  const W = 960;
  const H = 310;
  const padL = 82;
  const padR = 32;
  const padT = 26;
  const padB = 56;
  const plotW = W - padL - padR;
  const plotH = H - padT - padB;

  const bd = report && typeof report.breakdowns === 'object' && report.breakdowns ? report.breakdowns : {};
  const t = report && typeof report.targets === 'object' && report.targets ? report.targets : {};
  const targetP95 = safeNonNeg(t.targetP95Ms ?? SLO_DEFAULT_TARGET_P95_MS, SLO_MAX_TARGET_P95_MS) || SLO_DEFAULT_TARGET_P95_MS;
  const targetCostUsd = safeNonNeg((t.targetCostPer1kCents ?? SLO_DEFAULT_TARGET_COST_PER_1K_CENTS) / 100, MAX_TOTAL_COST_USD);
  const models = safeBucketList(bd.models, 20);

  let maxLat = targetP95 * 1.15;
  let maxCost = Math.max(targetCostUsd * 1.2, 1);
  for (const m of models) {
    maxLat = Math.max(maxLat, safeNonNeg(m.p95LatencyMs, MAX_LATENCY_MS) * 1.12);
    maxCost = Math.max(maxCost, safeNonNeg(m.costPer1kUsd, MAX_TOTAL_COST_USD) * 1.15);
  }
  if (!Number.isFinite(maxLat) || maxLat <= 0) maxLat = 3000;
  if (!Number.isFinite(maxCost) || maxCost <= 0) maxCost = 5;
  maxLat = Math.min(MAX_LATENCY_MS, maxLat);
  maxCost = Math.min(MAX_TOTAL_COST_USD, maxCost);

  const xOf = (latMs) => padL + (Math.min(maxLat, safeNonNeg(latMs, MAX_LATENCY_MS)) / maxLat) * plotW;
  const yOf = (costUsd) => padT + plotH - (Math.min(maxCost, safeNonNeg(costUsd, MAX_TOTAL_COST_USD)) / maxCost) * plotH;

  const gridLines = [];
  for (let i = 0; i <= 4; i++) {
    const frac = (4 - i) / 4;
    const val = maxCost * frac;
    const y = padT + (plotH * i) / 4;
    gridLines.push(
      `<line class="svg-grid" x1="${fmtSvgCoord(padL, 0, W)}" y1="${fmtSvgCoord(y, 0, H)}" x2="${fmtSvgCoord(W - padR, 0, W)}" y2="${fmtSvgCoord(y, 0, H)}"/>` +
        `<text class="svg-label" x="${fmtSvgCoord(padL - 8, 0, W)}" y="${fmtSvgCoord(y + 4, 0, H)}" text-anchor="end">${escSloHtml(fmtUsd(val))}</text>`
    );
  }
  for (let i = 0; i <= 4; i++) {
    const latVal = (maxLat * i) / 4;
    const x = padL + (plotW * i) / 4;
    gridLines.push(
      `<line class="svg-grid" x1="${fmtSvgCoord(x, 0, W)}" y1="${fmtSvgCoord(padT, 0, H)}" x2="${fmtSvgCoord(x, 0, W)}" y2="${fmtSvgCoord(padT + plotH, 0, H)}"/>` +
        `<text class="svg-label" x="${fmtSvgCoord(x, 0, W)}" y="${fmtSvgCoord(padT + plotH + 18, 0, H)}" text-anchor="middle">${escSloHtml(fmtMs(latVal))}</text>`
    );
  }

  // Target p95 vertical guide + Target cost/1k horizontal guide
  const targetLines = [];
  const tx = xOf(targetP95);
  const ty = yOf(targetCostUsd);
  targetLines.push(
    `<line class="svg-target" x1="${fmtSvgCoord(tx, padL, W - padR)}" y1="${fmtSvgCoord(padT, 0, H)}" x2="${fmtSvgCoord(tx, padL, W - padR)}" y2="${fmtSvgCoord(padT + plotH, 0, H)}"/>` +
      `<text class="svg-label" x="${fmtSvgCoord(Math.min(W - padR - 4, tx + 4), padL, W - padR)}" y="${fmtSvgCoord(padT + 12, 0, H)}" text-anchor="start">SLO p95 ${escSloHtml(fmtMs(targetP95))}</text>`
  );
  targetLines.push(
    `<line class="svg-target" x1="${fmtSvgCoord(padL, 0, W)}" y1="${fmtSvgCoord(ty, padT, padT + plotH)}" x2="${fmtSvgCoord(W - padR, 0, W)}" y2="${fmtSvgCoord(ty, padT, padT + plotH)}"/>`
  );

  const shapes = [];
  if (!models.length) {
    shapes.push(
      `<text class="svg-label" x="${fmtSvgCoord(padL + plotW / 2, 0, W)}" y="${fmtSvgCoord(padT + plotH / 2, 0, H)}" text-anchor="middle">No model telemetry in selected window</text>`
    );
  } else {
    const byName = Object.create(null);
    for (const m of models) {
      const k = String(m.model || 'unknown');
      byName[k] = { m, x: xOf(m.p95LatencyMs), y: yOf(m.costPer1kUsd) };
    }

    // Pareto frontier polyline connecting reliable (successRatePct >= 50) PARETO_OPTIMAL models ordered by ascending p95 latency
    const optPts = models
      .filter(
        (m) =>
          String(m.paretoStatus || '').toUpperCase() === 'PARETO_OPTIMAL' &&
          (m.successRatePct === undefined || m.successRatePct === null || finiteNum(m.successRatePct) >= 50)
      )
      .map((m) => ({ x: xOf(m.p95LatencyMs), y: yOf(m.costPer1kUsd), lat: safeNonNeg(m.p95LatencyMs, MAX_LATENCY_MS) }))
      .sort((a, b) => a.lat - b.lat);
    if (optPts.length >= 2) {
      const ptsStr = optPts
        .map((p) => `${fmtSvgCoord(p.x, padL, W - padR)},${fmtSvgCoord(p.y, padT, padT + plotH)}`)
        .join(' ');
      shapes.push(`<polyline class="svg-frontier" points="${ptsStr}"/>`);
    }

    // Dashed dominance links from DOMINATED -> dominatedBy
    for (const m of models) {
      if (String(m.paretoStatus || '').toUpperCase() === 'DOMINATED' && m.dominatedBy && Object.hasOwn(byName, m.dominatedBy)) {
        const from = byName[String(m.model || 'unknown')];
        const to = byName[m.dominatedBy];
        if (from && to) {
          shapes.push(
            `<line class="svg-dom-link" x1="${fmtSvgCoord(from.x, padL, W - padR)}" y1="${fmtSvgCoord(from.y, padT, padT + plotH)}" x2="${fmtSvgCoord(to.x, padL, W - padR)}" y2="${fmtSvgCoord(to.y, padT, padT + plotH)}"/>`
          );
        }
      }
    }

    // Scatter points & labels
    models.forEach((m, idx) => {
      const cx = xOf(m.p95LatencyMs);
      const cy = yOf(m.costPer1kUsd);
      const isOpt = String(m.paretoStatus || '').toUpperCase() === 'PARETO_OPTIMAL';
      const rawLabel = safeText(m.model || 'unknown');
      const shortLabel = rawLabel.length > 18 ? `${rawLabel.slice(0, 17)}…` : rawLabel;
      const labelY = cy - 11 >= padT + 10 ? cy - 11 : cy + 16;
      const anchor = cx > W - padR - 110 ? 'end' : cx < padL + 70 ? 'start' : 'middle';
      shapes.push(
        `<circle class="${isOpt ? 'dot-optimal' : 'dot-dominated'}" cx="${fmtSvgCoord(cx, padL, W - padR)}" cy="${fmtSvgCoord(cy, padT, padT + plotH)}" r="${fmtSvgCoord(isOpt ? 6.5 : 7, 4, 12)}" data-idx="${idx}"/>` +
          `<text class="svg-val" x="${fmtSvgCoord(cx, padL, W - padR)}" y="${fmtSvgCoord(labelY, padT + 8, padT + plotH + 14)}" text-anchor="${anchor}">${escSloHtml(shortLabel)}</text>`
      );
    });
  }

  return `<svg class="chart" id="sloParetoChart" viewBox="0 0 ${W} ${H}" role="img" aria-label="Latency-vs-Cost Pareto Frontier Scatter Chart showing p95 Latency (ms) on the X axis and Cost per 1,000 Requests (USD) on the Y axis">
${gridLines.join('\n')}
${targetLines.join('\n')}
<line class="svg-axis" x1="${fmtSvgCoord(padL, 0, W)}" y1="${fmtSvgCoord(padT, 0, H)}" x2="${fmtSvgCoord(padL, 0, W)}" y2="${fmtSvgCoord(padT + plotH, 0, H)}"/>
<line class="svg-axis" x1="${fmtSvgCoord(padL, 0, W)}" y1="${fmtSvgCoord(padT + plotH, 0, H)}" x2="${fmtSvgCoord(W - padR, 0, W)}" y2="${fmtSvgCoord(padT + plotH, 0, H)}"/>
<text class="svg-label" x="${fmtSvgCoord(padL + plotW / 2, 0, W)}" y="${fmtSvgCoord(H - 12, 0, H)}" text-anchor="middle">p95 Latency (ms) — lower is faster</text>
${shapes.join('\n')}
</svg>`;
}

/**
 * Standalone, 100% airgapped dark-mode executive SVG HTML SLO & Pareto Frontier Scorecard.
 * Zero <script>, zero on*=, zero inline style=, zero <form>, zero external URLs.
 */
export function formatSloHtml(report) {
  const r = report && typeof report === 'object' ? report : computeSloScorecard();
  const s = r.summary && typeof r.summary === 'object' ? r.summary : {};
  const t = r.targets && typeof r.targets === 'object' ? r.targets : {};
  const bd = r.breakdowns && typeof r.breakdowns === 'object' ? r.breakdowns : {};
  const models = safeBucketList(bd.models, 25);
  const workspaces = safeBucketList(bd.workspaces, 25);
  const recs = safeRecs(r);

  const safeGenAt = cleanWhitespaceSafe(String(r.generatedAt || '').replace('T', ' ').replace(/\.\d+Z$/, ' UTC'));
  const st = safeText(s.status || 'HEALTHY').toUpperCase();
  const score = Math.max(0, Math.min(100, Math.round(finiteNum(s.sloScore))));

  const kpi = (label, value, note = '') =>
    `<div class="kpi"><div class="kpi-label">${escSloHtml(label)}</div><div class="kpi-value">${escSloHtml(value)}</div>${note ? `<div class="kpi-note">${escSloHtml(note)}</div>` : ''}</div>`;

  const modelRows = models.length
    ? models
        .map(
          (m) =>
            `<tr>` +
            `<td class="mono"><strong>${escSloHtml(m.model || 'unknown')}</strong><span class="sub">${escSloHtml(`${m.tier || 'cloud'} · ${m.provider || 'unknown'}`)}</span></td>` +
            `<td class="num">${escSloHtml(fmtInt(m.requests))}</td>` +
            `<td class="num">${escSloHtml(fmtMs(m.p95LatencyMs))}<span class="sub">${escSloHtml(`p50 ${fmtMs(m.p50LatencyMs)} · p99 ${fmtMs(m.p99LatencyMs)}`)}</span></td>` +
            `<td class="num">${escSloHtml(fmtPct(m.successRatePct))}</td>` +
            `<td class="num">${escSloHtml(fmtUsd(m.costPer1kUsd))}</td>` +
            `<td><span class="badge ${paretoCls(m.paretoStatus)}">${escSloHtml(m.paretoStatus || 'PARETO_OPTIMAL')}</span>${m.dominatedBy ? `<span class="sub">by ${escSloHtml(m.dominatedBy)}</span>` : ''}</td>` +
            `<td class="num"><strong>${escSloHtml(fmtUsd(m.reclaimableUsd))}</strong><span class="sub">${escSloHtml(`${fmtUsd(m.spendUsd)} spend`)}</span></td>` +
            `</tr>`
        )
        .join('\n')
    : '<tr><td colspan="7">No model telemetry recorded in this window.</td></tr>';

  const wsRows = workspaces.length
    ? workspaces
        .map(
          (w) =>
            `<tr>` +
            `<td><strong>${escSloHtml(w.workspace || 'default')}</strong></td>` +
            `<td><span class="badge ${statusCls(w.sloStatus)}">${escSloHtml(w.sloStatus || 'HEALTHY')}</span></td>` +
            `<td class="num">${escSloHtml(fmtInt(w.requests))}<span class="sub">${escSloHtml(`${fmtInt(w.errorCount)} err`)}</span></td>` +
            `<td class="num">${escSloHtml(fmtMs(w.p95LatencyMs))}</td>` +
            `<td class="num">${escSloHtml(fmtPct(w.successRatePct))}</td>` +
            `<td class="num">${escSloHtml(fmtBurn(w.errorBudgetBurnRate))}</td>` +
            `<td class="num">${escSloHtml(fmtUsd(w.spendUsd))}</td>` +
            `</tr>`
        )
        .join('\n')
    : '<tr><td colspan="7">No workspace usage recorded in this window.</td></tr>';

  const recItems = recs.length
    ? recs
        .map(
          (rec) =>
            `<li>` +
            `<span class="badge ${prioCls(rec.priority)}">${escSloHtml(rec.priority || 'LOW')}</span> ` +
            `<strong>${escSloHtml(rec.title || '')}</strong> ` +
            `<span class="mono">(est. ${escSloHtml(fmtUsd(rec.estimatedMonthlySavingsUsd))}/mo)</span>` +
            `<span class="sub">${escSloHtml(rec.action || '')}</span>` +
            `</li>`
        )
        .join('\n')
    : '<li>No SLO or Pareto optimizations required.</li>';

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="${SLO_HTML_CSP}">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<meta name="color-scheme" content="dark">
<title>AgentRelay AI FinOps SLO &amp; Pareto Frontier Scorecard · ${escSloHtml(r.profile || SLO_DEFAULT_PROFILE)}</title>
<style>${SLO_HTML_CSS}</style>
</head>
<body>
<main>
<header>
  <div>
    <h1>AgentRelay AI FinOps SLO, Error-Budget &amp; Pareto Frontier Scorecard</h1>
    <p class="meta">Profile: ${escSloHtml(r.profile || SLO_DEFAULT_PROFILE)} · Window: ${escSloHtml(String(round2(r.days || SLO_DEFAULT_DAYS)))}d · Workspace: ${escSloHtml(r.workspace || 'all')} · Targets: p95 &le; ${escSloHtml(fmtMs(t.targetP95Ms ?? SLO_DEFAULT_TARGET_P95_MS))}, Success &ge; ${escSloHtml(fmtPct(t.targetSuccessPct ?? SLO_DEFAULT_TARGET_SUCCESS_PCT))} · Generated ${escSloHtml(safeGenAt)}${r.appVersion ? ` · AgentRelay v${escSloHtml(r.appVersion)}` : ''}</p>
  </div>
  <div class="badges">
    <span class="badge ${statusCls(st)}">${escSloHtml(st)}</span>
    <span class="badge b-info">SLO SCORE ${escSloHtml(String(score))}/100</span>
    <span class="badge ${s.reconciliationOk ? 'b-ok' : 'b-fail'}">${s.reconciliationOk ? 'PENNY EXACT' : 'MISMATCH'}</span>
    <span class="badge b-ok">AIRGAPPED · 0 EXTERNAL URLS</span>
  </div>
</header>

<section>
  <h2>Executive SLO &amp; Error-Budget Summary</h2>
  <div class="kpis">
    ${kpi('p95 Latency', fmtMs(s.p95LatencyMs), `p50 ${fmtMs(s.p50LatencyMs)} · p99 ${fmtMs(s.p99LatencyMs)}`)}
    ${kpi('Success Rate', fmtPct(s.successRatePct), `${fmtInt(s.errorCount)} err · ${fmtPct(s.fallbackRatePct, 1)} fallback`)}
    ${kpi('Error Budget Burn', fmtBurn(s.errorBudgetBurnRate), `${fmtPct(s.errorBudgetRemainingPct, 1)} remaining`)}
    ${kpi('Cost / 1k Reqs', fmtUsd(s.costPer1kRequestsUsd), `Target ${fmtUsd((t.targetCostPer1kCents ?? SLO_DEFAULT_TARGET_COST_PER_1K_CENTS) / 100)}/1k`)}
    ${kpi('Dominated Spend', fmtUsd(s.dominatedSpendUsd), `${fmtInt(s.dominatedModelCount)} dominated · ${fmtPct(s.dominatedSpendSharePct, 1)}`)}
    ${kpi('Frontier Reclaimable', fmtUsd(s.frontierReclaimableUsd), `${fmtUsd(s.projectedMonthlyReclaimableUsd)}/mo projected`)}
  </div>
</section>

<section>
  <h2>Latency-vs-Cost Pareto Frontier</h2>
  <div class="chart-wrap">
    <p class="chart-title">Model p95 Latency (ms) vs Cost per 1,000 Requests (USD)</p>
    <p class="chart-sub">Green dots lie on the optimal Pareto frontier; red dots are strictly dominated (both slower and costlier than a frontier tier). Exact BigInt math guarantees Optimal + Dominated = Total Spend.</p>
    ${renderSloParetoChartSvg(r)}
    <div class="legend">
      <span class="leg-item"><span class="leg-swatch sw-opt"></span>PARETO_OPTIMAL Model</span>
      <span class="leg-item"><span class="leg-swatch sw-dom"></span>DOMINATED Model</span>
      <span class="leg-item"><span class="leg-swatch sw-target"></span>SLO Target Threshold</span>
    </div>
  </div>
</section>

<section>
  <h2>Model Latency-vs-Cost Pareto Frontier Table</h2>
  <table>
    <thead>
      <tr>
        <th scope="col">Model</th>
        <th scope="col" class="num">Requests</th>
        <th scope="col" class="num">p95 Latency</th>
        <th scope="col" class="num">Success %</th>
        <th scope="col" class="num">Cost / 1k</th>
        <th scope="col">Pareto Status</th>
        <th scope="col" class="num">Reclaimable</th>
      </tr>
    </thead>
    <tbody>
${modelRows}
    </tbody>
  </table>
</section>

<section>
  <h2>Workspace SLO Breakdown</h2>
  <table>
    <thead>
      <tr>
        <th scope="col">Workspace</th>
        <th scope="col">Status</th>
        <th scope="col" class="num">Requests</th>
        <th scope="col" class="num">p95 Latency</th>
        <th scope="col" class="num">Success %</th>
        <th scope="col" class="num">Burn Rate</th>
        <th scope="col" class="num">Total Spend</th>
      </tr>
    </thead>
    <tbody>
${wsRows}
    </tbody>
  </table>
</section>

<section>
  <h2>Actionable SLO &amp; Pareto Recommendations</h2>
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
