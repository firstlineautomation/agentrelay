/**
 * v3.4.0 — Deterministic Prompt-Cache Efficiency & Token-Waste Auditor
 * (zero external dependencies, zero network calls, 100% read-only).
 *
 * Audits real historical SQLite ledger rows (opened with `{ readOnly: true }` +
 * `PRAGMA query_only = ON`, bounded <= 250,000 rows) OR deterministic synthetic
 * multi-provider profiles (`multi-provider`, `cache-bleed`, `optimized`) for:
 *
 *   1. Prompt-Cache Hit Rate & Realized Cache Savings:
 *      - Tracks explicit or observed `cacheReadTokens` / `cacheWriteTokens`,
 *        uncached input tokens, and provider-specific prompt-cache discount factors
 *        (Anthropic 90%, Google/OpenRouter 75%, OpenAI 50%, local Tier 1 $0 free).
 *   2. Context-Window Bloat, Input/Output Ratio & Repeated-Prefix Opportunity:
 *      - Detects high-input / low-cache / high-input-to-output bloat requests and
 *        oversized Tier 3 routine prompts that should be stabilized or offloaded.
 *      - Computes exact BigInt micro-dollar & penny-reconciled `actualSpendCents`,
 *        `estimatedCacheSavingsCents`, `recoverableWasteCents` (= `cacheOpportunityCents`
 *        + `bloatRoutingWasteCents`), and `optimizedSpendCents` such that:
 *          `optimizedSpendCents + recoverableWasteCents === actualSpendCents`
 *          `cacheOpportunityCents + bloatRoutingWasteCents === recoverableWasteCents`
 *        hold to the exact penny even at extreme scale (`MAX_SAFE_CENTS_MICRO_BIG`).
 *   3. Efficiency Score (0-100), Grade (`OPTIMAL`/`HEALTHY`/`DRIFTING`/`WASTEFUL`),
 *      Capped Per-Provider / Per-Model / Per-Workspace Breakdowns (2,000-key map cap
 *      folding overflow into `(other)` + top-50 display with `truncated` flags), and
 *      prioritized actionable caching recommendations.
 *   4. All 5 Hardened Renderers:
 *      - `formatCacheAuditText()`, `formatCacheAuditJson()` (scrubbing replacer),
 *        `formatCacheAuditMarkdown()` (backtick & pipe safe),
 *        `formatCacheAuditCsv()` (formula-injection & bidi safe),
 *        `formatCacheAuditHtml()` (100% airgapped dark-mode executive SVG HTML report
 *        with exact SHA-256 `<meta>` CSP, inline SVG `#cacheAuditChart` with strictly
 *        bounded finite coordinates, zero scripts/forms/inline styles/external URLs).
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { cleanSecretSafe } from './anomalies.mjs';
import { isFormulaLike } from './csv.mjs';
import { defangUrls, escHtml } from './report-html.mjs';
import { DEFAULT_BUDGET } from './router.mjs';

export const CACHE_AUDIT_FORMAT = 'agentrelay-cache-audit';
export const CACHE_AUDIT_SCHEMA_VERSION = 1;
export const CACHE_AUDIT_MIN_DAYS = 1;
export const CACHE_AUDIT_MAX_DAYS = 90;
export const CACHE_AUDIT_DEFAULT_DAYS = 30;
export const CACHE_AUDIT_MAX_SPAN_DAYS = 366;
export const CACHE_AUDIT_MAX_ROWS = 250_000;
export const CACHE_AUDIT_MAX_BUCKETS = 50;
export const CACHE_AUDIT_MAX_WORKSPACE_LENGTH = 128;
export const CACHE_AUDIT_MAX_PROVIDER_LENGTH = 64;
export const CACHE_AUDIT_MAX_QUERY_PARAMS = 16;
export const CACHE_AUDIT_MAX_PARAM_VALUE_LEN = 256;

export const CACHE_AUDIT_MIN_TARGET_HIT_RATE = 0;
export const CACHE_AUDIT_MAX_TARGET_HIT_RATE = 95;
export const CACHE_AUDIT_DEFAULT_TARGET_HIT_RATE = 65;

export const CACHE_AUDIT_PROFILES = Object.freeze([
  'ledger',
  'multi-provider',
  'cache-bleed',
  'optimized',
]);
export const CACHE_AUDIT_DEFAULT_PROFILE = 'ledger';

export const CACHE_AUDIT_GRADES = Object.freeze(['OPTIMAL', 'HEALTHY', 'DRIFTING', 'WASTEFUL']);
export const CACHE_AUDIT_PRIORITIES = Object.freeze(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']);
export const CACHE_AUDIT_TIERS = Object.freeze(['local', 'overflow', 'cloud']);

export const CACHE_AUDIT_QUERY_PARAMS = Object.freeze([
  'days',
  'window',
  'since',
  'until',
  'profile',
  'workspace',
  'targetHitRate',
]);

const DAY_MS = 86_400_000;
const MINUTE_MS = 60_000;
const MAX_ENTRY_COST_USD = 1e9;
const MAX_ENTRY_MICRO_BIG = BigInt(MAX_ENTRY_COST_USD) * 1_000_000n;
const MAX_SAVINGS_ENTRY_MICRO_BIG = MAX_ENTRY_MICRO_BIG * 10n;
const MAX_SAFE_CENTS_MICRO_BIG = BigInt(Number.MAX_SAFE_INTEGER) * 10_000n;
const MAX_SAFE_INT_BIG = BigInt(Number.MAX_SAFE_INTEGER);
const MAX_BUCKET_MAP_KEYS = 2_000;
const OTHER_BUCKET_KEY = '(other)';
const BUCKET_META = Symbol('cacheAuditBucketMeta');
const MAX_TOTAL_COST_USD = MAX_ENTRY_COST_USD * CACHE_AUDIT_MAX_ROWS;
const MAX_ENTRY_TOKENS = 1e12;
const MAX_SAFE_DATE_MS = 8.64e15;
const MAX_MODEL_LEN = 128;
const MAX_IO_RATIO = 9999.99;

const MIN_CACHEABLE_INPUT_TOKENS = 1024;
const BLOAT_INPUT_THRESHOLD = 8_000;
const BLOAT_CLOUD_EXTREME_INPUT = 12_000;
const BLOAT_IO_RATIO_THRESHOLD = 6;
const BLOAT_MAX_HIT_RATE_PCT = 25;

// eslint-disable-next-line no-control-regex
const CACHE_AUDIT_CONTROL_CHARS_RE = /[\u0000-\u001f\u007f-\u009f\u2028\u2029]/;
const BIDI_OVERRIDE_ISOLATE_RE = /[\u202a-\u202e\u2066-\u2069]/g;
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

// Provider prompt-cache read discount in basis points (10_000n = 100%)
const PROVIDER_CACHE_DISCOUNT_BPS = Object.assign(Object.create(null), {
  anthropic: 9_000n, // 90% input discount on cache read
  google: 7_500n, // 75% input discount on Gemini context caching
  openrouter: 7_500n, // 75% average cached input discount across OpenRouter providers
  openai: 5_000n, // 50% automatic prompt cache discount
  local: 0n, // Tier 1 local inference is already $0.00
});
const DEFAULT_PAID_CACHE_DISCOUNT_BPS = 6_500n;

const ROUTINE_TASK_TYPES = Object.assign(Object.create(null), {
  routine: true,
  summary: true,
  summarize: true,
  draft: true,
  extract: true,
  parse: true,
  classify: true,
  csv: true,
  bulk: true,
  boilerplate: true,
  format: true,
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
  Number.isFinite(part) && Number.isFinite(whole) && whole > 0 ? round2(Math.min(100, Math.max(0, (part / whole) * 100))) : 0;

const pctBig = (partBig, wholeBig) => {
  if (wholeBig <= 0n || partBig <= 0n) return 0;
  const scaled = (partBig * 10_000n + wholeBig / 2n) / wholeBig;
  const n = Number(scaled) / 100;
  return Number.isFinite(n) ? round2(Math.max(0, Math.min(100, n))) : 0;
};

const ratioBig = (numBig, denBig) => {
  if (numBig <= 0n) return 0;
  if (denBig <= 0n) return numBig > 0n ? round2(Math.min(MAX_IO_RATIO, Number(clampBig(numBig, 0n, 1_000_000n)))) : 0;
  const scaled = (numBig * 100n + denBig / 2n) / denBig;
  const n = Number(scaled) / 100;
  return Number.isFinite(n) ? round2(Math.max(0, Math.min(MAX_IO_RATIO, n))) : MAX_IO_RATIO;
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
 * Normalize whitespace delimiters to spaces for benign text while checking the control-collapsed
 * form through `cleanSecretSafe()` so tab/newline-split API keys and URL credentials are scrubbed.
 */
function cleanWhitespaceSafe(value) {
  const raw = String(value ?? '');
  if (!/[\r\n\t]/.test(raw)) return cleanSecretSafe(raw);
  const spaced = cleanSecretSafe(raw.replace(/[\r\n\t]+/g, ' '));
  const collapsed = cleanSecretSafe(raw);
  return spaced.replace(/ +/g, '') === collapsed.replace(/ +/g, '') ? spaced : collapsed;
}

/**
 * Normalize whitespace delimiters -> strip ANSI/C1/control/bidi & scrub secrets/URL credentials BEFORE truncation.
 */
export function sanitizeCacheAuditLabel(value, maxLen = CACHE_AUDIT_MAX_WORKSPACE_LENGTH, fallback = 'default') {
  const cleaned = cleanWhitespaceSafe(value)
    .trim()
    .slice(0, maxLen)
    .trim();
  return cleaned || fallback;
}

/* ------------------------------------------------------------------------- */
/* Strict Option Validation & Query Allowlist                                */
/* ------------------------------------------------------------------------- */

function parseCacheAuditDays(val, fieldName = 'days') {
  if (isBlank(val)) return null;
  if (typeof val === 'boolean') {
    throw badRequest(`${fieldName} must be a whole number between ${CACHE_AUDIT_MIN_DAYS} and ${CACHE_AUDIT_MAX_DAYS}`);
  }
  const n =
    typeof val === 'number'
      ? val
      : typeof val === 'string' && STRICT_INT_RE.test(val)
        ? Number(val)
        : NaN;
  if (!Number.isInteger(n) || n < CACHE_AUDIT_MIN_DAYS || n > CACHE_AUDIT_MAX_DAYS) {
    throw badRequest(`${fieldName} must be a whole number between ${CACHE_AUDIT_MIN_DAYS} and ${CACHE_AUDIT_MAX_DAYS}`);
  }
  return n;
}

function parseCacheAuditWindow(val) {
  if (isBlank(val)) return null;
  if (typeof val === 'boolean') {
    throw badRequest(`window must be between ${CACHE_AUDIT_MIN_DAYS} and ${CACHE_AUDIT_MAX_DAYS} days (e.g. 30 or 30d)`);
  }
  if (typeof val === 'number') {
    return parseCacheAuditDays(val, 'window');
  }
  if (typeof val !== 'string') {
    throw badRequest(`window must be between ${CACHE_AUDIT_MIN_DAYS} and ${CACHE_AUDIT_MAX_DAYS} days (e.g. 30 or 30d)`);
  }
  const m = val.match(WINDOW_STR_RE);
  if (!m) {
    throw badRequest(`window must be between ${CACHE_AUDIT_MIN_DAYS} and ${CACHE_AUDIT_MAX_DAYS} days (e.g. 30 or 30d)`);
  }
  const n = Number(m[1]);
  if (!Number.isInteger(n) || n < CACHE_AUDIT_MIN_DAYS || n > CACHE_AUDIT_MAX_DAYS) {
    throw badRequest(`window must be between ${CACHE_AUDIT_MIN_DAYS} and ${CACHE_AUDIT_MAX_DAYS} days (e.g. 30 or 30d)`);
  }
  return n;
}

function parseCacheAuditIsoTimestamp(val, fieldName, isEndBoundary = false) {
  if (isBlank(val)) return null;
  if (typeof val !== 'string') {
    throw badRequest(`${fieldName} must be an ISO-8601 date or timestamp`);
  }
  const trimmed = val.trim();
  if (!trimmed || trimmed.length > 64 || CACHE_AUDIT_CONTROL_CHARS_RE.test(trimmed)) {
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
  // Reject calendar rollovers like 2026-02-31 or 2026-02-29T00:00:00Z unconditionally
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

function parseCacheAuditProfile(val) {
  if (isBlank(val)) return CACHE_AUDIT_DEFAULT_PROFILE;
  if (typeof val !== 'string') {
    throw badRequest(`profile must be one of: ${CACHE_AUDIT_PROFILES.join(', ')}`);
  }
  const norm = val.trim().toLowerCase();
  if (!CACHE_AUDIT_PROFILES.includes(norm)) {
    throw badRequest(`profile must be one of: ${CACHE_AUDIT_PROFILES.join(', ')}`);
  }
  return norm;
}

function parseCacheAuditWorkspace(val) {
  if (isBlank(val)) return null;
  if (typeof val !== 'string') throw badRequest('workspace must be a string');
  if (val.length > CACHE_AUDIT_MAX_WORKSPACE_LENGTH) {
    throw badRequest(`workspace must be ${CACHE_AUDIT_MAX_WORKSPACE_LENGTH} characters or fewer`);
  }
  if (CACHE_AUDIT_CONTROL_CHARS_RE.test(val)) {
    throw badRequest('workspace must contain printable characters only');
  }
  const trimmed = val.trim();
  if (!trimmed || trimmed.toLowerCase() === 'all') return null;
  return trimmed;
}

function parseTargetHitRate(val) {
  if (isBlank(val)) return CACHE_AUDIT_DEFAULT_TARGET_HIT_RATE;
  if (typeof val === 'boolean') {
    throw badRequest(
      `targetHitRate must be a number between ${CACHE_AUDIT_MIN_TARGET_HIT_RATE} and ${CACHE_AUDIT_MAX_TARGET_HIT_RATE}`
    );
  }
  const n =
    typeof val === 'number'
      ? val
      : typeof val === 'string' && STRICT_DEC_RE.test(val)
        ? Number(val)
        : NaN;
  if (!Number.isFinite(n) || n < CACHE_AUDIT_MIN_TARGET_HIT_RATE || n > CACHE_AUDIT_MAX_TARGET_HIT_RATE) {
    throw badRequest(
      `targetHitRate must be a number between ${CACHE_AUDIT_MIN_TARGET_HIT_RATE} and ${CACHE_AUDIT_MAX_TARGET_HIT_RATE}`
    );
  }
  return round2(n);
}

/**
 * Validate & normalize v3.4.0 prompt-cache audit options.
 * Throws Error with `statusCode: 400` on invalid input (never reflects untrusted input).
 */
export function normalizeCacheAuditOptions({
  days,
  window: windowVal,
  since,
  until,
  profile,
  workspace,
  targetHitRate,
  targetHitRatePct,
} = {}) {
  const parsedDays = parseCacheAuditDays(days, 'days');
  const parsedWindow = parseCacheAuditWindow(windowVal);
  if (parsedDays !== null && parsedWindow !== null) {
    throw badRequest('specify either days or window, not both');
  }
  const resolvedDays = parsedDays ?? parsedWindow ?? CACHE_AUDIT_DEFAULT_DAYS;

  const parsedSince = parseCacheAuditIsoTimestamp(since, 'since', false);
  const parsedUntil = parseCacheAuditIsoTimestamp(until, 'until', true);
  if (parsedSince && parsedUntil) {
    if (parsedSince.ms > parsedUntil.ms) {
      throw badRequest('since must be earlier than or equal to until');
    }
    if (parsedUntil.ms - parsedSince.ms > CACHE_AUDIT_MAX_SPAN_DAYS * DAY_MS) {
      throw badRequest(`time range between since and until must not exceed ${CACHE_AUDIT_MAX_SPAN_DAYS} days`);
    }
  }

  const resolvedTargetHitRate = parseTargetHitRate(
    targetHitRate !== undefined ? targetHitRate : targetHitRatePct
  );

  return {
    days: resolvedDays,
    since: parsedSince ? parsedSince.iso : null,
    until: parsedUntil ? parsedUntil.iso : null,
    sinceMs: parsedSince ? parsedSince.ms : null,
    untilMs: parsedUntil ? parsedUntil.ms : null,
    profile: parseCacheAuditProfile(profile),
    workspace: parseCacheAuditWorkspace(workspace),
    targetHitRate: resolvedTargetHitRate,
    targetHitRatePct: resolvedTargetHitRate,
  };
}

/**
 * Strict query allowlist for GET /api/cache-audit.
 * Caps param count & lengths; rejects unknown, duplicate, prototype, blank (non-workspace),
 * and out-of-bounds params with HTTP 400 (never reflects untrusted input).
 */
export function parseCacheAuditQuery(searchParams) {
  const keys = Array.from(searchParams.keys());
  if (keys.length > CACHE_AUDIT_MAX_QUERY_PARAMS) {
    throw badRequest(`too many query parameters (max ${CACHE_AUDIT_MAX_QUERY_PARAMS})`);
  }
  const raw = Object.create(null);
  for (const name of new Set(keys)) {
    if (!CACHE_AUDIT_QUERY_PARAMS.includes(name)) {
      throw badRequest(`unknown query parameter (allowed: ${CACHE_AUDIT_QUERY_PARAMS.join(', ')})`);
    }
    if (searchParams.getAll(name).length > 1) {
      throw badRequest(`${name} may only be given once`);
    }
    const val = searchParams.get(name);
    if (val !== null && String(val).length > CACHE_AUDIT_MAX_PARAM_VALUE_LEN) {
      throw badRequest(`${name} exceeds maximum length`);
    }
    if (name !== 'workspace' && (val === null || !String(val).trim())) {
      throw badRequest(`${name} must not be blank`);
    }
    raw[name] = val;
  }
  return normalizeCacheAuditOptions(raw);
}

/* ------------------------------------------------------------------------- */
/* Provider Normalization & Deterministic Synthetic Cache-Audit Profiles     */
/* ------------------------------------------------------------------------- */

function normalizeProviderForRow(rawProvider, model, tier) {
  const cleanedProv = sanitizeCacheAuditLabel(rawProvider || '', CACHE_AUDIT_MAX_PROVIDER_LENGTH, '').toLowerCase();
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

function cacheDiscountBpsForProvider(provider, tier) {
  if (tier === 'local' || provider === 'local') return 0n;
  if (Object.hasOwn(PROVIDER_CACHE_DISCOUNT_BPS, provider)) {
    return PROVIDER_CACHE_DISCOUNT_BPS[provider];
  }
  return DEFAULT_PAID_CACHE_DISCOUNT_BPS;
}

/**
 * Generate deterministic synthetic ledger rows across `days` for
 * `multi-provider`, `cache-bleed`, or `optimized`.
 */
export function generateSyntheticCacheAuditRows(
  profile,
  { days = CACHE_AUDIT_DEFAULT_DAYS, nowMs = Date.now() } = {}
) {
  const spanDays = Math.max(
    CACHE_AUDIT_MIN_DAYS,
    Math.min(CACHE_AUDIT_MAX_DAYS, Math.round(finiteNum(days) || CACHE_AUDIT_DEFAULT_DAYS))
  );
  const safeNow = resolveSafeNowMs(nowMs, spanDays);

  if (profile !== 'multi-provider' && profile !== 'cache-bleed' && profile !== 'optimized') {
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
      cacheReadTokens: w.cacheRead,
      cacheWriteTokens: w.cacheWrite,
      actualCostUsd: round6(w.cost),
      estimatedCloudCostUsd: round6(baseUsd),
      createdAt: ts,
    });
  };

  const sampleDays = Math.min(spanDays, 14);

  if (profile === 'multi-provider') {
    // Mixed real-world posture: decent caching on core-api/web-app, moderate bleed on docs-etl -> DRIFTING
    const workload = [
      { ws: 'core-api', tier: 'local', provider: 'lm-studio', model: 'qwen3.5-9b', taskType: 'routine', inTok: 1800, outTok: 260, cacheRead: 0, cacheWrite: 0, cost: 0 },
      { ws: 'core-api', tier: 'cloud', provider: 'anthropic', model: 'claude-sonnet-4', taskType: 'code', inTok: 10000, outTok: 1500, cacheRead: 6200, cacheWrite: 900, cost: 0.038 },
      { ws: 'web-app', tier: 'cloud', provider: 'openai', model: 'gpt-4.1', taskType: 'code', inTok: 9000, outTok: 1300, cacheRead: 4800, cacheWrite: 700, cost: 0.042 },
      { ws: 'docs-etl', tier: 'cloud', provider: 'anthropic', model: 'claude-sonnet-4', taskType: 'summarize', inTok: 16000, outTok: 700, cacheRead: 2600, cacheWrite: 1500, cost: 0.064 },
      { ws: 'docs-etl', tier: 'overflow', provider: 'openrouter', model: 'qwen/qwen4-35b-a3b', taskType: 'extract', inTok: 18000, outTok: 1400, cacheRead: 9200, cacheWrite: 1600, cost: 0.012 },
      { ws: 'analytics', tier: 'cloud', provider: 'google', model: 'gemini-2.5-pro', taskType: 'analysis', inTok: 9500, outTok: 1200, cacheRead: 4200, cacheWrite: 800, cost: 0.040 },
    ];
    for (let d = sampleDays - 1; d >= 0; d--) {
      const anchor = safeNow - d * DAY_MS - 20 * MINUTE_MS;
      workload.forEach((w, idx) => pushRow(w, anchor - idx * 45 * MINUTE_MS));
    }
    return rows;
  }

  if (profile === 'cache-bleed') {
    // Severe prompt-cache bleed & context bloat: dynamic system prompt churn, huge uncached contexts, zero local offload -> WASTEFUL
    const workload = [
      { ws: 'agent-swarm', tier: 'cloud', provider: 'anthropic', model: 'claude-opus-4', taskType: 'routine', inTok: 34000, outTok: 480, cacheRead: 800, cacheWrite: 2400, cost: 0.340 },
      { ws: 'agent-swarm', tier: 'cloud', provider: 'anthropic', model: 'claude-sonnet-4', taskType: 'summarize', inTok: 26000, outTok: 420, cacheRead: 0, cacheWrite: 1800, cost: 0.168 },
      { ws: 'bid-intake', tier: 'cloud', provider: 'openai', model: 'gpt-4.1', taskType: 'extract', inTok: 22000, outTok: 380, cacheRead: 900, cacheWrite: 1200, cost: 0.145 },
      { ws: 'bid-intake', tier: 'cloud', provider: 'anthropic', model: 'claude-opus-4', taskType: 'bulk', inTok: 28000, outTok: 510, cacheRead: 0, cacheWrite: 2000, cost: 0.285 },
      { ws: 'ops-rag', tier: 'cloud', provider: 'google', model: 'gemini-2.5-pro', taskType: 'classify', inTok: 19000, outTok: 300, cacheRead: 600, cacheWrite: 1000, cost: 0.112 },
    ];
    for (let d = sampleDays - 1; d >= 0; d--) {
      const anchor = safeNow - d * DAY_MS - 15 * MINUTE_MS;
      workload.forEach((w, idx) => pushRow(w, anchor - idx * 40 * MINUTE_MS));
    }
    return rows;
  }

  // profile === 'optimized'
  // High cache hit rates (78%-86%), healthy I/O ratios, zero bloat, strong Tier 1 local offload -> OPTIMAL
  const workload = [
    { ws: 'core-api', tier: 'local', provider: 'lm-studio', model: 'qwen3.5-9b', taskType: 'routine', inTok: 1600, outTok: 240, cacheRead: 0, cacheWrite: 0, cost: 0 },
    { ws: 'core-api', tier: 'local', provider: 'lm-studio', model: 'qwen3.5-9b', taskType: 'draft', inTok: 1400, outTok: 210, cacheRead: 0, cacheWrite: 0, cost: 0 },
    { ws: 'core-api', tier: 'cloud', provider: 'anthropic', model: 'claude-sonnet-4', taskType: 'architecture', inTok: 10000, outTok: 1800, cacheRead: 8400, cacheWrite: 600, cost: 0.034 },
    { ws: 'web-app', tier: 'cloud', provider: 'openai', model: 'gpt-4.1', taskType: 'code', inTok: 8200, outTok: 1500, cacheRead: 6500, cacheWrite: 500, cost: 0.028 },
    { ws: 'docs-etl', tier: 'overflow', provider: 'openrouter', model: 'qwen/qwen4-35b-a3b', taskType: 'extract', inTok: 16000, outTok: 2200, cacheRead: 13200, cacheWrite: 800, cost: 0.006 },
    { ws: 'analytics', tier: 'cloud', provider: 'google', model: 'gemini-2.5-pro', taskType: 'analysis', inTok: 9000, outTok: 1600, cacheRead: 7200, cacheWrite: 500, cost: 0.024 },
  ];
  for (let d = sampleDays - 1; d >= 0; d--) {
    const anchor = safeNow - d * DAY_MS - 18 * MINUTE_MS;
    workload.forEach((w, idx) => pushRow(w, anchor - idx * 50 * MINUTE_MS));
  }
  return rows;
}

/* ------------------------------------------------------------------------- */
/* Core Pure Prompt-Cache Efficiency & Token-Waste Audit Engine              */
/* ------------------------------------------------------------------------- */

function normalizeCacheAuditRow(row, pricing) {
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

  const workspace = sanitizeCacheAuditLabel(row.workspace || 'default', CACHE_AUDIT_MAX_WORKSPACE_LENGTH, 'default');
  const model = sanitizeCacheAuditLabel(
    row.model || DEFAULT_MODEL_BY_TIER[tier],
    MAX_MODEL_LEN,
    DEFAULT_MODEL_BY_TIER[tier]
  );
  const provider = normalizeProviderForRow(row.provider, model, tier);
  const taskType = sanitizeCacheAuditLabel(row.taskType ?? row.task_type ?? 'general', 48, 'general').toLowerCase();

  const inputTokens = Math.round(safeNonNeg(row.inputTokens ?? row.input_tokens_est, MAX_ENTRY_TOKENS));
  const outputTokens = Math.round(safeNonNeg(row.outputTokens ?? row.output_tokens_est, MAX_ENTRY_TOKENS));

  const rawCacheRead = row.cacheReadTokens ?? row.cache_read_tokens;
  const rawCacheWrite = row.cacheWriteTokens ?? row.cache_write_tokens;
  const hasExplicitCache =
    (rawCacheRead !== undefined && rawCacheRead !== null && rawCacheRead !== '' && Number.isFinite(Number(rawCacheRead))) ||
    (rawCacheWrite !== undefined && rawCacheWrite !== null && rawCacheWrite !== '' && Number.isFinite(Number(rawCacheWrite)));

  const cacheReadTokens = Math.min(inputTokens, Math.round(safeNonNeg(rawCacheRead, MAX_ENTRY_TOKENS)));
  const cacheWriteTokens = Math.min(
    Math.max(0, inputTokens - cacheReadTokens),
    Math.round(safeNonNeg(rawCacheWrite, MAX_ENTRY_TOKENS))
  );

  const actualCostUsd = round6(safeNonNeg(row.actualCostUsd ?? row.actual_cost_usd, MAX_ENTRY_COST_USD));
  const actualCostMicroUsd = clampBig(BigInt(Math.round(actualCostUsd * 1e6)), 0n, MAX_ENTRY_MICRO_BIG);

  const derivedOverflowUsd = round6(
    Math.min(
      MAX_ENTRY_COST_USD,
      (inputTokens * safeNonNeg(pricing.overflowInputPerM, 1e6)) / 1e6 +
        (outputTokens * safeNonNeg(pricing.overflowOutputPerM, 1e6)) / 1e6
    )
  );
  const overflowCostMicroUsd = clampBig(BigInt(Math.round(derivedOverflowUsd * 1e6)), 0n, MAX_ENTRY_MICRO_BIG);

  return {
    workspace,
    tier,
    provider,
    model,
    taskType,
    inputTokens,
    outputTokens,
    cacheReadTokens,
    cacheWriteTokens,
    hasExplicitCache,
    inputTokensBig: BigInt(inputTokens),
    outputTokensBig: BigInt(outputTokens),
    cacheReadTokensBig: BigInt(cacheReadTokens),
    cacheWriteTokensBig: BigInt(cacheWriteTokens),
    actualCostMicroUsd,
    overflowCostMicroUsd,
    ts,
  };
}

function createAuditBucketMap() {
  const m = Object.create(null);
  m[BUCKET_META] = { size: 0, overflowed: false };
  return m;
}

function addAuditBucket(map, key, stats) {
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
        paidRequests: 0,
        bloatRequests: 0,
        inputTokensBig: 0n,
        outputTokensBig: 0n,
        eligibleInputTokensBig: 0n,
        cacheReadTokensBig: 0n,
        cacheWriteTokensBig: 0n,
        actualMicroUsd: 0n,
        savingsMicroUsd: 0n,
        wasteMicroUsd: 0n,
      };
      map[targetKey] = b;
      if (meta && targetKey !== OTHER_BUCKET_KEY) {
        meta.size += 1;
      }
    }
  }
  b.requests += 1;
  b.paidRequests += stats.isPaid ? 1 : 0;
  b.bloatRequests += stats.isBloat ? 1 : 0;
  b.inputTokensBig += stats.inputTokensBig;
  b.outputTokensBig += stats.outputTokensBig;
  b.eligibleInputTokensBig += stats.eligibleInputTokensBig;
  b.cacheReadTokensBig += stats.cacheReadTokensBig;
  b.cacheWriteTokensBig += stats.cacheWriteTokensBig;
  b.actualMicroUsd += stats.actualMicroUsd;
  b.savingsMicroUsd += stats.savingsMicroUsd;
  b.wasteMicroUsd += stats.wasteMicroUsd;
}

function finalizeAuditBuckets(map, labelKey, maxItems = CACHE_AUDIT_MAX_BUCKETS) {
  const meta = map[BUCKET_META];
  const all = Object.keys(map).map((k) => {
    const b = map[k];
    const actMicro = clampBig(b.actualMicroUsd, 0n, MAX_SAFE_CENTS_MICRO_BIG);
    const savMicro = clampBig(b.savingsMicroUsd, 0n, MAX_SAFE_CENTS_MICRO_BIG);
    const wstMicro = clampBig(b.wasteMicroUsd, 0n, actMicro);
    const actCents = microBigToCentsBig(actMicro);
    const savCents = microBigToCentsBig(savMicro);
    let wstCents = microBigToCentsBig(wstMicro);
    if (wstCents > actCents) wstCents = actCents;
    const hitDenom = b.eligibleInputTokensBig > 0n ? b.eligibleInputTokensBig : b.inputTokensBig;
    return {
      [labelKey]: b.key,
      requests: b.requests,
      paidRequests: b.paidRequests,
      bloatRequests: b.bloatRequests,
      inputTokens: bigToSafeNum(b.inputTokensBig),
      outputTokens: bigToSafeNum(b.outputTokensBig),
      cacheReadTokens: bigToSafeNum(b.cacheReadTokensBig),
      cacheWriteTokens: bigToSafeNum(b.cacheWriteTokensBig),
      cacheHitRatePct: pctBig(b.cacheReadTokensBig, hitDenom),
      avgInputToOutputRatio: ratioBig(b.inputTokensBig, b.outputTokensBig),
      actualSpendCents: Number(actCents),
      actualSpendUsd: centsBigToUsd(actCents),
      estimatedCacheSavingsCents: Number(savCents),
      estimatedCacheSavingsUsd: centsBigToUsd(savCents),
      recoverableWasteCents: Number(wstCents),
      recoverableWasteUsd: centsBigToUsd(wstCents),
      wasteSharePct: pctBig(wstCents, actCents),
      _wstMicro: wstMicro,
      _actMicro: actMicro,
    };
  });
  all.sort((a, b) => {
    if (b._wstMicro !== a._wstMicro) return b._wstMicro > a._wstMicro ? 1 : -1;
    if (b._actMicro !== a._actMicro) return b._actMicro > a._actMicro ? 1 : -1;
    if (b.requests !== a.requests) return b.requests - a.requests;
    return cmpStr(a[labelKey], b[labelKey]);
  });
  return {
    items: all.slice(0, maxItems).map(({ _wstMicro, _actMicro, ...rest }) => rest),
    truncated: Boolean(all.length > maxItems || (meta && meta.overflowed)),
    totalCount: all.length,
  };
}

function buildCacheRecommendations({
  summary,
  breakdowns,
  targetHitRatePct,
  effectiveDays,
}) {
  const recs = [];
  const scale30 = effectiveDays > 0 ? 30 / effectiveDays : 1;

  // 1. Repeated-prefix caching opportunity
  if (summary.cacheOpportunityCents > 0 && summary.effectiveCacheHitRatePct < targetHitRatePct) {
    const gap = round2(Math.max(0, targetHitRatePct - summary.effectiveCacheHitRatePct));
    const estMonthly = round2(centsBigToUsd(BigInt(summary.cacheOpportunityCents)) * scale30);
    recs.push({
      id: 'CACHE_STABILIZE_PREFIX',
      priority: summary.effectiveCacheHitRatePct < 20 && summary.wasteSharePct >= 25 ? 'CRITICAL' : 'HIGH',
      category: 'prompt-caching',
      title: `Stabilize static prompt prefixes to close ${gap.toFixed(1)}% cache-hit gap (target ${targetHitRatePct.toFixed(0)}%)`,
      action:
        'Move unchanging system instructions, tool schemas, and reference docs ahead of dynamic timestamps/user IDs and enable explicit cache breakpoints (e.g. Anthropic cache_control ephemeral, Gemini context caching).',
      estimatedMonthlySavingsUsd: estMonthly,
    });
  }

  // 2. Context-window bloat pruning
  if (summary.bloatRequestCount > 0) {
    const bloatPct = pct(summary.bloatRequestCount, Math.max(1, summary.paidRequests));
    const estMonthly = round2(
      (centsBigToUsd(BigInt(summary.bloatRoutingWasteCents)) * 0.5 +
        centsBigToUsd(BigInt(summary.cacheOpportunityCents)) * 0.35) *
        scale30
    );
    recs.push({
      id: 'CACHE_TRIM_CONTEXT_BLOAT',
      priority: bloatPct >= 40 ? 'CRITICAL' : bloatPct >= 20 ? 'HIGH' : 'MEDIUM',
      category: 'context-bloat',
      title: `Compact ${summary.bloatRequestCount} context-bloated request(s) (${bloatPct.toFixed(1)}% of paid calls)`,
      action:
        'Summarize stale conversation turns, prune oversized uncached tool dumps (>=8k input tokens with <25% cache reads), and cap per-turn context injection.',
      estimatedMonthlySavingsUsd: estMonthly,
    });
  }

  // 3. Tier 3 -> Tier 1/2 offload for oversized routine prompts
  if (summary.bloatRoutingWasteCents > 0) {
    const estMonthly = round2(centsBigToUsd(BigInt(summary.bloatRoutingWasteCents)) * scale30);
    recs.push({
      id: 'CACHE_OFFLOAD_ROUTINE_TIERS',
      priority: estMonthly >= 10 || summary.grade === 'WASTEFUL' ? 'HIGH' : 'MEDIUM',
      category: 'tier-routing',
      title: 'Offload high-input / low-output routine prompts off Tier 3 flagship models',
      action:
        'Route summarization, extraction, classification, and bulk document parsing to Tier 1 local (LM Studio/Ollama) or Tier 2 OpenRouter ZDR models instead of uncached Tier 3 cloud calls.',
      estimatedMonthlySavingsUsd: estMonthly,
    });
  }

  // 4. Top waste workspace focus
  const topWs = breakdowns.workspaces[0];
  if (topWs && topWs.recoverableWasteCents > 0 && summary.recoverableWasteCents > 0) {
    const share = pct(topWs.recoverableWasteCents, summary.recoverableWasteCents);
    if (share >= 35) {
      recs.push({
        id: 'CACHE_FIX_TOP_WORKSPACE',
        priority: share >= 60 ? 'HIGH' : 'MEDIUM',
        category: 'workspace-hotspot',
        title: `Audit workspace "${sanitizeCacheAuditLabel(topWs.workspace, 48, 'default')}" (${share.toFixed(1)}% of recoverable waste)`,
        action: `Workspace "${sanitizeCacheAuditLabel(topWs.workspace, 48, 'default')}" is running at ${topWs.cacheHitRatePct.toFixed(1)}% cache hit rate with ${topWs.bloatRequests} bloated request(s). Standardize its prompt template prefix first.`,
        estimatedMonthlySavingsUsd: round2(topWs.recoverableWasteUsd * scale30),
      });
    }
  }

  // 5. Top low-hit paid model focus
  const lowHitModel = breakdowns.models.find(
    (m) => m.paidRequests > 0 && m.cacheHitRatePct < 25 && m.recoverableWasteCents > 0
  );
  if (lowHitModel) {
    recs.push({
      id: 'CACHE_FIX_LOW_HIT_MODEL',
      priority: lowHitModel.wasteSharePct >= 30 ? 'HIGH' : 'MEDIUM',
      category: 'model-hotspot',
      title: `Enable prompt caching on ${sanitizeCacheAuditLabel(lowHitModel.model, 48, 'model')} (${lowHitModel.cacheHitRatePct.toFixed(1)}% hit rate)`,
      action: `Model ${sanitizeCacheAuditLabel(lowHitModel.model, 48, 'model')} has ${lowHitModel.paidRequests} paid request(s) with ${lowHitModel.avgInputToOutputRatio.toFixed(1)}:1 input/output ratio. Pin static context blocks to unlock provider cache discounts.`,
      estimatedMonthlySavingsUsd: round2(lowHitModel.recoverableWasteUsd * scale30),
    });
  }

  // 6. High Input/Output ratio warning
  if (summary.paidRequests > 0 && summary.avgInputToOutputRatio >= 12 && summary.effectiveCacheHitRatePct < targetHitRatePct) {
    recs.push({
      id: 'CACHE_HIGH_IO_RATIO',
      priority: 'MEDIUM',
      category: 'token-ratio',
      title: `Reduce ${summary.avgInputToOutputRatio.toFixed(1)}:1 input-to-output token ratio on uncached traffic`,
      action:
        'High input-to-output ratios multiply uncached token spend. Use retrieval chunk filtering or cached document prefixes before sending long contexts.',
      estimatedMonthlySavingsUsd: round2(centsBigToUsd(BigInt(summary.cacheOpportunityCents)) * 0.5 * scale30),
    });
  }

  if (recs.length === 0) {
    recs.push({
      id: 'CACHE_MAINTAIN_POSTURE',
      priority: 'LOW',
      category: 'healthy',
      title: 'Maintain current prompt-cache prefix stability & 3-tier routing posture',
      action:
        'Observed prompt-cache efficiency and context sizing are well within target thresholds. Re-run audits whenever system prompts or tool schemas change.',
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
 * Pure, deterministic, zero-dependency Prompt-Cache Efficiency & Token-Waste Auditor.
 */
export function computeCacheAudit({
  rows = [],
  days,
  window: windowVal,
  since,
  until,
  profile = CACHE_AUDIT_DEFAULT_PROFILE,
  workspace = null,
  targetHitRate,
  targetHitRatePct,
  budget = null,
  nowMs = Date.now(),
  truncated = false,
  appVersion = '',
} = {}) {
  const opts = normalizeCacheAuditOptions({
    days,
    window: windowVal,
    since,
    until,
    profile,
    workspace,
    targetHitRate: targetHitRate !== undefined ? targetHitRate : targetHitRatePct,
  });

  const safeAppVersion = sanitizeCacheAuditLabel(appVersion || '3.4.0', 32, '3.4.0');
  const safeWsFilter = opts.workspace
    ? sanitizeCacheAuditLabel(opts.workspace, CACHE_AUDIT_MAX_WORKSPACE_LENGTH, 'all')
    : 'all';
  const wsFilterLower = opts.workspace ? opts.workspace.toLowerCase() : null;
  const wsFilterSanitizedLower = opts.workspace ? safeWsFilter.toLowerCase() : null;

  const nowTs = resolveSafeNowMs(nowMs, opts.days);
  const untilTs = opts.untilMs !== null ? opts.untilMs : nowTs;
  const sinceTs = opts.sinceMs !== null ? opts.sinceMs : untilTs - opts.days * DAY_MS;
  if (sinceTs > untilTs) {
    throw badRequest('since must be earlier than or equal to until');
  }
  if (untilTs - sinceTs > CACHE_AUDIT_MAX_SPAN_DAYS * DAY_MS) {
    throw badRequest(`time range between since and until must not exceed ${CACHE_AUDIT_MAX_SPAN_DAYS} days`);
  }
  const effectiveDays = Math.max(1 / 24, (untilTs - sinceTs) / DAY_MS);
  const effectiveDaysMilli = BigInt(Math.max(1, Math.round(effectiveDays * 1000)));
  const targetHitBps = BigInt(Math.round(opts.targetHitRatePct * 100));

  const pricing = {
    ...DEFAULT_BUDGET,
    ...(budget && typeof budget === 'object' ? budget : {}),
  };
  const cloudInWeight = BigInt(Math.max(1, Math.round(safeNonNeg(pricing.cloudInputPerM, 1e6) * 1000) || 3000));
  const cloudOutWeight = BigInt(Math.max(1, Math.round(safeNonNeg(pricing.cloudOutputPerM, 1e6) * 1000) || 15000));
  const overflowInWeight = BigInt(Math.max(1, Math.round(safeNonNeg(pricing.overflowInputPerM, 1e6) * 1000) || 24));
  const overflowOutWeight = BigInt(Math.max(1, Math.round(safeNonNeg(pricing.overflowOutputPerM, 1e6) * 1000) || 144));

  const sourceRows =
    opts.profile === 'ledger'
      ? Array.isArray(rows)
        ? rows
        : []
      : generateSyntheticCacheAuditRows(opts.profile, {
          days: Math.max(1, Math.min(CACHE_AUDIT_MAX_DAYS, Math.ceil(effectiveDays))),
          nowMs: untilTs,
        });

  const boundedInput = sourceRows.length > CACHE_AUDIT_MAX_ROWS ? sourceRows.slice(0, CACHE_AUDIT_MAX_ROWS) : sourceRows;
  const rowsTruncated = Boolean(truncated || sourceRows.length > CACHE_AUDIT_MAX_ROWS);

  const providerMap = createAuditBucketMap();
  const modelMap = createAuditBucketMap();
  const workspaceMap = createAuditBucketMap();
  const tierMap = createAuditBucketMap();
  for (const t of CACHE_AUDIT_TIERS) {
    tierMap[t] = {
      key: t,
      requests: 0,
      paidRequests: 0,
      bloatRequests: 0,
      inputTokensBig: 0n,
      outputTokensBig: 0n,
      eligibleInputTokensBig: 0n,
      cacheReadTokensBig: 0n,
      cacheWriteTokensBig: 0n,
      actualMicroUsd: 0n,
      savingsMicroUsd: 0n,
      wasteMicroUsd: 0n,
    };
  }

  let totalRequests = 0;
  let paidRequests = 0;
  let localRequests = 0;
  let cacheEligibleRequests = 0;
  let bloatRequestCount = 0;
  let explicitCacheRowCount = 0;

  let totalInputTokensBig = 0n;
  let totalOutputTokensBig = 0n;
  let paidInputTokensBig = 0n;
  let paidOutputTokensBig = 0n;
  let eligibleInputTokensBig = 0n;
  let totalCacheReadTokensBig = 0n;
  let totalCacheWriteTokensBig = 0n;

  let actualSpendMicroBig = 0n;
  let estimatedCacheSavingsMicroBig = 0n;
  let cacheOpportunityMicroBig = 0n;
  let bloatRoutingWasteMicroBig = 0n;

  for (const rawRow of boundedInput) {
    const r = normalizeCacheAuditRow(rawRow, pricing);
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
    if (r.hasExplicitCache) explicitCacheRowCount += 1;

    const isPaid = r.tier !== 'local';
    if (isPaid) paidRequests += 1;
    else localRequests += 1;

    const isEligible = isPaid && r.inputTokens >= MIN_CACHEABLE_INPUT_TOKENS;
    if (isEligible) cacheEligibleRequests += 1;

    const discountBps = cacheDiscountBpsForProvider(r.provider, r.tier);
    const inWeight = r.tier === 'overflow' ? overflowInWeight : cloudInWeight;
    const outWeight = r.tier === 'overflow' ? overflowOutWeight : cloudOutWeight;

    const uncachedInputBig = r.inputTokensBig > r.cacheReadTokensBig ? r.inputTokensBig - r.cacheReadTokensBig : 0n;
    const effectiveCachedInWeight =
      (r.cacheReadTokensBig * inWeight * (10_000n - discountBps) + 5_000n) / 10_000n;
    const weightedIn = uncachedInputBig * inWeight + effectiveCachedInWeight;
    const weightedOut = r.outputTokensBig * outWeight;
    const weightedTotal = weightedIn + weightedOut;

    // 1. Realized prompt-cache savings on this row
    let rowSavingsMicro = 0n;
    if (isPaid && r.cacheReadTokensBig > 0n && r.actualCostMicroUsd > 0n && weightedTotal > 0n && discountBps > 0n) {
      const fullTotalWeighted = r.inputTokensBig * inWeight + weightedOut;
      const uncachedEquivMicro = clampBig(
        (r.actualCostMicroUsd * fullTotalWeighted + weightedTotal / 2n) / weightedTotal,
        r.actualCostMicroUsd,
        MAX_SAVINGS_ENTRY_MICRO_BIG
      );
      rowSavingsMicro = uncachedEquivMicro - r.actualCostMicroUsd;
    }

    // 2. Repeated-prefix cache opportunity (closing gap up to targetHitRatePct)
    let rowCacheOppMicro = 0n;
    if (isEligible && r.actualCostMicroUsd > 0n && weightedTotal > 0n && discountBps > 0n && targetHitBps > 0n) {
      const targetCacheTokensBig = (r.inputTokensBig * targetHitBps + 5_000n) / 10_000n;
      if (targetCacheTokensBig > r.cacheReadTokensBig) {
        const additionalCacheBig = targetCacheTokensBig - r.cacheReadTokensBig;
        const savedWeightedIn = (additionalCacheBig * inWeight * discountBps + 5_000n) / 10_000n;
        rowCacheOppMicro = clampBig(
          (r.actualCostMicroUsd * savedWeightedIn + weightedTotal / 2n) / weightedTotal,
          0n,
          r.actualCostMicroUsd
        );
      }
    }

    // 3. Context-window bloat detection & Tier 3 routine offload waste
    const rowHitRatePct = pctBig(r.cacheReadTokensBig, r.inputTokensBig);
    const rowIoRatio = ratioBig(r.inputTokensBig, r.outputTokensBig);
    const isBloat =
      isPaid &&
      ((r.inputTokens >= BLOAT_INPUT_THRESHOLD &&
        rowHitRatePct < BLOAT_MAX_HIT_RATE_PCT &&
        (r.outputTokens === 0 || rowIoRatio >= BLOAT_IO_RATIO_THRESHOLD)) ||
        (r.tier === 'cloud' && r.inputTokens >= BLOAT_CLOUD_EXTREME_INPUT && rowHitRatePct < 20));

    if (isBloat) bloatRequestCount += 1;

    let rowBloatRoutingMicro = 0n;
    const isRoutineCloud =
      r.tier === 'cloud' &&
      (isBloat ||
        Object.hasOwn(ROUTINE_TASK_TYPES, r.taskType) ||
        (r.inputTokens >= BLOAT_CLOUD_EXTREME_INPUT && r.outputTokens <= 1000));
    if (isRoutineCloud && r.actualCostMicroUsd > rowCacheOppMicro) {
      const remainingAfterCache = r.actualCostMicroUsd - rowCacheOppMicro;
      if (remainingAfterCache > r.overflowCostMicroUsd) {
        // Conservative 60% realizable savings from offloading oversized/routine Tier 3 prompts to Tier 1/2
        rowBloatRoutingMicro = clampBig(
          ((remainingAfterCache - r.overflowCostMicroUsd) * 6_000n + 5_000n) / 10_000n,
          0n,
          remainingAfterCache
        );
      }
    }

    const rowWasteMicro = clampBig(rowCacheOppMicro + rowBloatRoutingMicro, 0n, r.actualCostMicroUsd);

    totalInputTokensBig += r.inputTokensBig;
    totalOutputTokensBig += r.outputTokensBig;
    if (isPaid) {
      paidInputTokensBig += r.inputTokensBig;
      paidOutputTokensBig += r.outputTokensBig;
    }
    if (isEligible) {
      eligibleInputTokensBig += r.inputTokensBig;
    }
    totalCacheReadTokensBig += r.cacheReadTokensBig;
    totalCacheWriteTokensBig += r.cacheWriteTokensBig;

    actualSpendMicroBig += r.actualCostMicroUsd;
    estimatedCacheSavingsMicroBig += rowSavingsMicro;
    cacheOpportunityMicroBig += rowCacheOppMicro;
    bloatRoutingWasteMicroBig += rowBloatRoutingMicro;

    const bucketStats = {
      isPaid,
      isBloat,
      inputTokensBig: r.inputTokensBig,
      outputTokensBig: r.outputTokensBig,
      eligibleInputTokensBig: isEligible ? r.inputTokensBig : 0n,
      cacheReadTokensBig: r.cacheReadTokensBig,
      cacheWriteTokensBig: r.cacheWriteTokensBig,
      actualMicroUsd: r.actualCostMicroUsd,
      savingsMicroUsd: rowSavingsMicro,
      wasteMicroUsd: rowWasteMicro,
    };
    addAuditBucket(tierMap, r.tier, bucketStats);
    addAuditBucket(providerMap, r.provider, bucketStats);
    addAuditBucket(modelMap, r.model, bucketStats);
    addAuditBucket(workspaceMap, r.workspace, bucketStats);
  }

  // Exact BigInt micro-dollar -> penny reconciliation
  actualSpendMicroBig = clampBig(actualSpendMicroBig, 0n, MAX_SAFE_CENTS_MICRO_BIG);
  estimatedCacheSavingsMicroBig = clampBig(estimatedCacheSavingsMicroBig, 0n, MAX_SAFE_CENTS_MICRO_BIG);
  cacheOpportunityMicroBig = clampBig(cacheOpportunityMicroBig, 0n, actualSpendMicroBig);
  bloatRoutingWasteMicroBig = clampBig(bloatRoutingWasteMicroBig, 0n, actualSpendMicroBig - cacheOpportunityMicroBig);
  const recoverableWasteMicroBig = clampBig(
    cacheOpportunityMicroBig + bloatRoutingWasteMicroBig,
    0n,
    actualSpendMicroBig
  );

  const actualSpendCentsBig = microBigToCentsBig(actualSpendMicroBig);
  let recoverableWasteCentsBig = microBigToCentsBig(recoverableWasteMicroBig);
  if (recoverableWasteCentsBig > actualSpendCentsBig) recoverableWasteCentsBig = actualSpendCentsBig;
  const optimizedSpendCentsBig = actualSpendCentsBig - recoverableWasteCentsBig;

  let cacheOpportunityCentsBig = microBigToCentsBig(cacheOpportunityMicroBig);
  if (cacheOpportunityCentsBig > recoverableWasteCentsBig) cacheOpportunityCentsBig = recoverableWasteCentsBig;
  const bloatRoutingWasteCentsBig = recoverableWasteCentsBig - cacheOpportunityCentsBig;
  const estimatedCacheSavingsCentsBig = microBigToCentsBig(estimatedCacheSavingsMicroBig);

  // 30-day projected BigInt values (exact penny reconciliation preserved)
  const projMonthlyActualMicro = clampBig(
    (actualSpendMicroBig * 30_000n + effectiveDaysMilli / 2n) / effectiveDaysMilli,
    0n,
    MAX_SAFE_CENTS_MICRO_BIG
  );
  const projMonthlyWasteMicro = clampBig(
    (recoverableWasteMicroBig * 30_000n + effectiveDaysMilli / 2n) / effectiveDaysMilli,
    0n,
    projMonthlyActualMicro
  );
  const projMonthlySavingsMicro = clampBig(
    (estimatedCacheSavingsMicroBig * 30_000n + effectiveDaysMilli / 2n) / effectiveDaysMilli,
    0n,
    MAX_SAFE_CENTS_MICRO_BIG
  );

  const projMonthlyActualCents = microBigToCentsBig(projMonthlyActualMicro);
  let projMonthlyWasteCents = microBigToCentsBig(projMonthlyWasteMicro);
  if (projMonthlyWasteCents > projMonthlyActualCents) projMonthlyWasteCents = projMonthlyActualCents;
  const projMonthlyOptimizedCents = projMonthlyActualCents - projMonthlyWasteCents;
  const projMonthlySavingsCents = microBigToCentsBig(projMonthlySavingsMicro);

  const reconciliationOk =
    optimizedSpendCentsBig + recoverableWasteCentsBig === actualSpendCentsBig &&
    cacheOpportunityCentsBig + bloatRoutingWasteCentsBig === recoverableWasteCentsBig &&
    projMonthlyOptimizedCents + projMonthlyWasteCents === projMonthlyActualCents;

  const hitDenomBig =
    eligibleInputTokensBig > 0n
      ? eligibleInputTokensBig
      : paidInputTokensBig > 0n
        ? paidInputTokensBig
        : totalInputTokensBig;
  const effectiveCacheHitRatePct = pctBig(totalCacheReadTokensBig, hitDenomBig);
  const avgInputToOutputRatio =
    paidRequests > 0
      ? ratioBig(paidInputTokensBig, paidOutputTokensBig)
      : ratioBig(totalInputTokensBig, totalOutputTokensBig);
  const uncachedInputTokensBig =
    totalInputTokensBig > totalCacheReadTokensBig ? totalInputTokensBig - totalCacheReadTokensBig : 0n;
  const wasteSharePct = pctBig(recoverableWasteCentsBig, actualSpendCentsBig);
  const bloatRatePct = pct(bloatRequestCount, paidRequests);

  // Efficiency Score (0-100) & Grade
  let efficiencyScore = 100;
  if (paidRequests > 0) {
    const hitRateRatio =
      opts.targetHitRatePct > 0 ? Math.min(1, effectiveCacheHitRatePct / opts.targetHitRatePct) : 1;
    const hitPenalty = (1 - hitRateRatio) * 45;
    const wastePenalty = Math.min(30, wasteSharePct * 0.55);
    const bloatPenalty = Math.min(15, bloatRatePct * 0.3);
    const ioPenalty =
      effectiveCacheHitRatePct >= opts.targetHitRatePct
        ? 0
        : Math.min(10, Math.max(0, (avgInputToOutputRatio - 8) * 0.6));
    efficiencyScore = Math.max(
      0,
      Math.min(100, Math.round(100 - hitPenalty - wastePenalty - bloatPenalty - ioPenalty))
    );
  }

  let grade = 'OPTIMAL';
  if (efficiencyScore < 40) grade = 'WASTEFUL';
  else if (efficiencyScore < 65) grade = 'DRIFTING';
  else if (efficiencyScore < 85) grade = 'HEALTHY';

  const telemetryMode =
    totalRequests === 0
      ? 'empty'
      : explicitCacheRowCount === totalRequests
        ? 'explicit'
        : explicitCacheRowCount > 0
          ? 'mixed'
          : 'inferred-zero';

  const tierRes = CACHE_AUDIT_TIERS.map((t) => {
    const b = tierMap[t];
    const actMicro = clampBig(b.actualMicroUsd, 0n, MAX_SAFE_CENTS_MICRO_BIG);
    const savMicro = clampBig(b.savingsMicroUsd, 0n, MAX_SAFE_CENTS_MICRO_BIG);
    const wstMicro = clampBig(b.wasteMicroUsd, 0n, actMicro);
    const actCents = microBigToCentsBig(actMicro);
    const savCents = microBigToCentsBig(savMicro);
    let wstCents = microBigToCentsBig(wstMicro);
    if (wstCents > actCents) wstCents = actCents;
    const denom = b.eligibleInputTokensBig > 0n ? b.eligibleInputTokensBig : b.inputTokensBig;
    return {
      tier: t,
      requests: b.requests,
      paidRequests: b.paidRequests,
      bloatRequests: b.bloatRequests,
      inputTokens: bigToSafeNum(b.inputTokensBig),
      outputTokens: bigToSafeNum(b.outputTokensBig),
      cacheReadTokens: bigToSafeNum(b.cacheReadTokensBig),
      cacheWriteTokens: bigToSafeNum(b.cacheWriteTokensBig),
      cacheHitRatePct: pctBig(b.cacheReadTokensBig, denom),
      avgInputToOutputRatio: ratioBig(b.inputTokensBig, b.outputTokensBig),
      actualSpendCents: Number(actCents),
      actualSpendUsd: centsBigToUsd(actCents),
      estimatedCacheSavingsCents: Number(savCents),
      estimatedCacheSavingsUsd: centsBigToUsd(savCents),
      recoverableWasteCents: Number(wstCents),
      recoverableWasteUsd: centsBigToUsd(wstCents),
      wasteSharePct: pctBig(wstCents, actCents),
    };
  });

  const provRes = finalizeAuditBuckets(providerMap, 'provider', CACHE_AUDIT_MAX_BUCKETS);
  const modelRes = finalizeAuditBuckets(modelMap, 'model', CACHE_AUDIT_MAX_BUCKETS);
  const wsRes = finalizeAuditBuckets(workspaceMap, 'workspace', CACHE_AUDIT_MAX_BUCKETS);

  const breakdowns = {
    tiers: tierRes,
    providers: provRes.items,
    providersTruncated: provRes.truncated,
    models: modelRes.items,
    modelsTruncated: modelRes.truncated,
    workspaces: wsRes.items,
    workspacesTruncated: wsRes.truncated,
  };

  const summary = {
    totalRequests,
    paidRequests,
    localRequests,
    cacheEligibleRequests,
    bloatRequestCount,
    bloatRatePct,
    telemetryMode,
    inputTokens: bigToSafeNum(totalInputTokensBig),
    outputTokens: bigToSafeNum(totalOutputTokensBig),
    totalTokens: bigToSafeNum(totalInputTokensBig + totalOutputTokensBig),
    cacheReadTokens: bigToSafeNum(totalCacheReadTokensBig),
    cacheWriteTokens: bigToSafeNum(totalCacheWriteTokensBig),
    uncachedInputTokens: bigToSafeNum(uncachedInputTokensBig),
    effectiveCacheHitRatePct,
    targetHitRatePct: opts.targetHitRatePct,
    avgInputToOutputRatio,
    actualSpendMicroUsd: actualSpendMicroBig.toString(),
    estimatedCacheSavingsMicroUsd: estimatedCacheSavingsMicroBig.toString(),
    recoverableWasteMicroUsd: recoverableWasteMicroBig.toString(),
    actualSpendCents: Number(actualSpendCentsBig),
    actualSpendUsd: centsBigToUsd(actualSpendCentsBig),
    estimatedCacheSavingsCents: Number(estimatedCacheSavingsCentsBig),
    estimatedCacheSavingsUsd: centsBigToUsd(estimatedCacheSavingsCentsBig),
    recoverableWasteCents: Number(recoverableWasteCentsBig),
    recoverableWasteUsd: centsBigToUsd(recoverableWasteCentsBig),
    cacheOpportunityCents: Number(cacheOpportunityCentsBig),
    cacheOpportunityUsd: centsBigToUsd(cacheOpportunityCentsBig),
    bloatRoutingWasteCents: Number(bloatRoutingWasteCentsBig),
    bloatRoutingWasteUsd: centsBigToUsd(bloatRoutingWasteCentsBig),
    optimizedSpendCents: Number(optimizedSpendCentsBig),
    optimizedSpendUsd: centsBigToUsd(optimizedSpendCentsBig),
    wasteSharePct,
    projectedMonthlyActualCents: Number(projMonthlyActualCents),
    projectedMonthlyActualUsd: centsBigToUsd(projMonthlyActualCents),
    projectedMonthlyWasteCents: Number(projMonthlyWasteCents),
    projectedMonthlyWasteUsd: centsBigToUsd(projMonthlyWasteCents),
    projectedMonthlyOptimizedCents: Number(projMonthlyOptimizedCents),
    projectedMonthlyOptimizedUsd: centsBigToUsd(projMonthlyOptimizedCents),
    projectedMonthlyCacheSavingsCents: Number(projMonthlySavingsCents),
    projectedMonthlyCacheSavingsUsd: centsBigToUsd(projMonthlySavingsCents),
    efficiencyScore,
    grade,
    reconciliationOk,
  };

  const recommendations = buildCacheRecommendations({
    summary,
    breakdowns,
    targetHitRatePct: opts.targetHitRatePct,
    effectiveDays,
  });

  return {
    format: CACHE_AUDIT_FORMAT,
    schemaVersion: CACHE_AUDIT_SCHEMA_VERSION,
    generatedAt: new Date(nowTs).toISOString(),
    appVersion: safeAppVersion,
    days: round2(effectiveDays),
    profile: opts.profile,
    workspace: safeWsFilter,
    targetHitRatePct: opts.targetHitRatePct,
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

function readCacheAuditBudgetFromSqlite(db) {
  const budget = { ...DEFAULT_BUDGET };
  const isNum = (v) => typeof v === 'number' || (typeof v === 'string' && v.trim() !== '');
  try {
    const row = db.prepare("SELECT value_json FROM settings WHERE key = 'budget'").get();
    if (row && typeof row.value_json === 'string') {
      const parsed = JSON.parse(row.value_json);
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        for (const k of [
          'monthlyCapUsd',
          'dailyCapUsd',
          'overflowInputPerM',
          'overflowOutputPerM',
          'cloudInputPerM',
          'cloudOutputPerM',
        ]) {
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

function readCacheAuditRowsFromSqlite(db, sinceIso, untilIso) {
  let prevQueryOnly = 0;
  try {
    const row = db.prepare('PRAGMA query_only;').get();
    prevQueryOnly = Number(row && (row.query_only ?? Object.values(row)[0])) || 0;
  } catch {
    prevQueryOnly = 0;
  }
  db.exec('PRAGMA query_only = ON;');
  try {
    const budget = readCacheAuditBudgetFromSqlite(db);
    let raw = [];
    try {
      const cols = new Set(db.prepare('PRAGMA table_info(savings_ledger);').all().map((c) => c.name));
      const hasCacheRead = cols.has('cache_read_tokens');
      const hasCacheWrite = cols.has('cache_write_tokens');
      const selCols = [
        'workspace',
        'tier',
        cols.has('provider') ? 'provider' : "'' AS provider",
        cols.has('model') ? 'model' : "'' AS model",
        cols.has('task_type') ? 'task_type' : "'general' AS task_type",
        cols.has('input_tokens_est') ? 'input_tokens_est' : '0 AS input_tokens_est',
        cols.has('output_tokens_est') ? 'output_tokens_est' : '0 AS output_tokens_est',
        hasCacheRead ? 'cache_read_tokens' : 'NULL AS cache_read_tokens',
        hasCacheWrite ? 'cache_write_tokens' : 'NULL AS cache_write_tokens',
        cols.has('actual_cost_usd') ? 'actual_cost_usd' : '0 AS actual_cost_usd',
        cols.has('estimated_cloud_cost_usd') ? 'estimated_cloud_cost_usd' : '0 AS estimated_cloud_cost_usd',
        'created_at',
      ].join(', ');
      raw = db
        .prepare(
          `SELECT ${selCols} FROM savings_ledger WHERE created_at >= ? AND created_at <= ?
           ORDER BY created_at DESC, id DESC LIMIT ?`
        )
        .all(sinceIso, untilIso, CACHE_AUDIT_MAX_ROWS + 1);
    } catch {
      raw = [];
    }
    const truncated = raw.length > CACHE_AUDIT_MAX_ROWS;
    const rows = raw
      .slice(0, CACHE_AUDIT_MAX_ROWS)
      .reverse()
      .map((r) => ({
        workspace: r.workspace,
        tier: r.tier,
        provider: r.provider,
        model: r.model,
        taskType: r.task_type,
        inputTokens: Number(r.input_tokens_est || 0),
        outputTokens: Number(r.output_tokens_est || 0),
        cacheReadTokens:
          r.cache_read_tokens === null || r.cache_read_tokens === undefined ? undefined : Number(r.cache_read_tokens),
        cacheWriteTokens:
          r.cache_write_tokens === null || r.cache_write_tokens === undefined ? undefined : Number(r.cache_write_tokens),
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
 * Build the v3.4.0 Prompt-Cache Efficiency & Token-Waste Audit report from an AgentRelay hub,
 * raw SQLite DatabaseSync, SQLite file path (opened read-only with O_NOFOLLOW | O_NONBLOCK),
 * or `null` (for synthetic profiles).
 */
export function buildCacheAuditReport(source, options = {}, { now = () => Date.now() } = {}) {
  const opts = normalizeCacheAuditOptions(options);
  const { appVersion = '' } = options || {};
  const nowMs = resolveSafeNowMs(now(), opts.days);
  const untilMs = opts.untilMs !== null ? opts.untilMs : nowMs;
  const sinceMs = opts.sinceMs !== null ? opts.sinceMs : untilMs - opts.days * DAY_MS;
  if (sinceMs > untilMs) {
    throw badRequest('since must be earlier than or equal to until');
  }
  if (untilMs - sinceMs > CACHE_AUDIT_MAX_SPAN_DAYS * DAY_MS) {
    throw badRequest(`time range between since and until must not exceed ${CACHE_AUDIT_MAX_SPAN_DAYS} days`);
  }

  if (opts.profile !== 'ledger') {
    const budget = source && typeof source.getBudget === 'function' ? source.getBudget() : null;
    return computeCacheAudit({
      ...options,
      rows: [],
      budget,
      nowMs,
      truncated: false,
      appVersion,
    });
  }

  if (source && typeof source.getLedgerCacheAuditRows === 'function') {
    const sinceIso = new Date(sinceMs).toISOString();
    const untilIso = new Date(untilMs).toISOString();
    const snap = source.getLedgerCacheAuditRows({ sinceIso, untilIso, limit: CACHE_AUDIT_MAX_ROWS });
    const budget = typeof source.getBudget === 'function' ? source.getBudget() : snap.pricing || null;
    return computeCacheAudit({
      ...options,
      rows: snap.rows,
      budget,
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
    const snap = source.getLedgerCompareRows({ days: spanDaysFromNow, limit: CACHE_AUDIT_MAX_ROWS });
    const budget = typeof source.getBudget === 'function' ? source.getBudget() : snap.pricing || null;
    return computeCacheAudit({
      ...options,
      rows: snap.rows,
      budget,
      nowMs: snap.nowMs,
      truncated: snap.truncated,
      appVersion,
    });
  }

  if (source && typeof source.prepare === 'function') {
    const sinceIso = new Date(sinceMs).toISOString();
    const untilIso = new Date(untilMs).toISOString();
    const data = readCacheAuditRowsFromSqlite(source, sinceIso, untilIso);
    return computeCacheAudit({ ...options, ...data, nowMs, appVersion });
  }

  if (typeof source === 'string' && source.trim()) {
    const trimmedPath = source.trim();
    const sinceIso = new Date(sinceMs).toISOString();
    const untilIso = new Date(untilMs).toISOString();
    if (trimmedPath === ':memory:') {
      const db = new DatabaseSync(':memory:', { readOnly: true });
      try {
        const data = readCacheAuditRowsFromSqlite(db, sinceIso, untilIso);
        return computeCacheAudit({ ...options, ...data, nowMs, appVersion });
      } finally {
        db.close();
      }
    }

    if (CACHE_AUDIT_CONTROL_CHARS_RE.test(trimmedPath)) {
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
        }
      }

      if (process.platform === 'linux' && !hasWalSidecar) {
        db = new DatabaseSync(`/proc/self/fd/${fd}`, { readOnly: true });
      } else {
        const pre = fs.lstatSync(resolvedDbPath);
        if (pre.isSymbolicLink() || !pre.isFile() || pre.dev !== fdStat.dev || pre.ino !== fdStat.ino) {
          throw new Error('Refusing to open database file that changed during validation');
        }
        db = new DatabaseSync(resolvedDbPath, { readOnly: true });
        const post = fs.lstatSync(resolvedDbPath);
        if (post.isSymbolicLink() || !post.isFile() || post.dev !== fdStat.dev || post.ino !== fdStat.ino) {
          throw new Error('Refusing to open database file that changed during open');
        }
      }

      const data = readCacheAuditRowsFromSqlite(db, sinceIso, untilIso);
      return computeCacheAudit({ ...options, ...data, nowMs, appVersion });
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

  throw new Error('Cache-audit ledger report requires an AgentRelay hub, a SQLite database, or a SQLite path');
}

export function buildCacheAuditHtmlReport(source, options = {}, ctx = {}) {
  const report = buildCacheAuditReport(source, options, ctx);
  return { report, html: formatCacheAuditHtml(report) };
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

const fmtPct = (n) => `${Math.max(0, Math.min(100, finiteNum(n))).toFixed(1)}%`;
const fmtRatio = (n) => `${Math.max(0, Math.min(MAX_IO_RATIO, finiteNum(n))).toFixed(1)}:1`;
const fmtInt = (n) => String(Math.max(0, Math.round(finiteNum(n))));

const safeText = (s) => cleanWhitespaceSafe(s);
const safeMd = (s) =>
  cleanSecretSafe(
    defangUrls(cleanWhitespaceSafe(s).replace(/([\\|`*_[\]<>])/g, '\\$1'))
  );
const safeMdCode = (s) => {
  const scrubbed = defangUrls(cleanSecretSafe(cleanWhitespaceSafe(s).replace(/`/g, '')));
  const escaped = scrubbed.replace(/\\/g, '\\\\').replace(/\|/g, '\\|');
  return `\`${escaped || 'none'}\``;
};

function safeBucketList(arr, max = CACHE_AUDIT_MAX_BUCKETS) {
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
export function sanitizeCacheAuditCsvCell(value) {
  if (typeof value === 'number' && Number.isFinite(value)) return String(value);
  if (typeof value === 'boolean') return value ? 'true' : 'false';
  if (value === null || value === undefined) return '';
  const raw = String(value).replace(BIDI_OVERRIDE_ISOLATE_RE, '');
  const hadLeadingTabOrCr = /^[\t\r]/.test(raw);
  const trimmedLead = raw.replace(/^[\t\r\n]+/, '');
  const cleaned = cleanWhitespaceSafe(trimmedLead);
  const neutralized = hadLeadingTabOrCr || isFormulaLike(cleaned) ? `'${cleaned}` : cleaned;
  return `"${neutralized.replace(/"/g, '""')}"`;
}

export function formatCacheAuditText(report) {
  const r = report && typeof report === 'object' ? report : computeCacheAudit();
  const s = r.summary && typeof r.summary === 'object' ? r.summary : {};
  const bd = r.breakdowns && typeof r.breakdowns === 'object' ? r.breakdowns : {};
  const workspaces = safeBucketList(bd.workspaces, 15);
  const models = safeBucketList(bd.models, 15);
  const recs = safeRecs(r);

  const lines = [
    'AgentRelay Prompt-Cache Efficiency & Token-Waste Audit Report',
    `Profile: ${safeText(r.profile || CACHE_AUDIT_DEFAULT_PROFILE)} | Window: ${round2(r.days || CACHE_AUDIT_DEFAULT_DAYS)}d | Workspace: ${safeText(r.workspace || 'all')} | Target Hit Rate: ${fmtPct(r.targetHitRatePct ?? CACHE_AUDIT_DEFAULT_TARGET_HIT_RATE)}`,
    `Grade: ${safeText(s.grade || 'OPTIMAL')} (Efficiency Score ${Math.max(0, Math.min(100, Math.round(finiteNum(s.efficiencyScore))))}/100) | Reconciliation: ${s.reconciliationOk ? 'PENNY EXACT' : 'MISMATCH'}`,
    `Totals: ${fmtInt(s.totalRequests)} reqs (${fmtInt(s.paidRequests)} paid, ${fmtInt(s.localRequests)} local) | Bloat Reqs: ${fmtInt(s.bloatRequestCount)} (${fmtPct(s.bloatRatePct)})`,
    `Tokens: in ${fmtInt(s.inputTokens)} | out ${fmtInt(s.outputTokens)} | cache-read ${fmtInt(s.cacheReadTokens)} | cache-write ${fmtInt(s.cacheWriteTokens)} | Hit Rate ${fmtPct(s.effectiveCacheHitRatePct)} | I/O Ratio ${fmtRatio(s.avgInputToOutputRatio)}`,
    `Spend: Actual ${fmtUsd(s.actualSpendUsd)} | Realized Cache Savings ${fmtUsd(s.estimatedCacheSavingsUsd)} | Recoverable Waste ${fmtUsd(s.recoverableWasteUsd)} (${fmtPct(s.wasteSharePct)}) | Optimized ${fmtUsd(s.optimizedSpendUsd)} | 30d Waste ${fmtUsd(s.projectedMonthlyWasteUsd)}/mo`,
    '',
    'Workspace Breakdown:',
  ];

  if (!workspaces.length) {
    lines.push('  (no workspace usage in window)');
  } else {
    for (const w of workspaces) {
      lines.push(
        `  - ${safeText(w.workspace || 'default')}: ${fmtInt(w.requests)} reqs (${fmtInt(w.bloatRequests)} bloat) | ` +
          `hit ${fmtPct(w.cacheHitRatePct)} | I/O ${fmtRatio(w.avgInputToOutputRatio)} | ` +
          `actual ${fmtUsd(w.actualSpendUsd)} | saved ${fmtUsd(w.estimatedCacheSavingsUsd)} | waste ${fmtUsd(w.recoverableWasteUsd)} (${fmtPct(w.wasteSharePct)})`
      );
    }
  }

  if (models.length) {
    lines.push('');
    lines.push('Model Breakdown:');
    for (const m of models) {
      lines.push(
        `  - ${safeText(m.model || 'unknown')}: ${fmtInt(m.requests)} reqs (${fmtInt(m.bloatRequests)} bloat) | ` +
          `hit ${fmtPct(m.cacheHitRatePct)} | I/O ${fmtRatio(m.avgInputToOutputRatio)} | ` +
          `actual ${fmtUsd(m.actualSpendUsd)} | waste ${fmtUsd(m.recoverableWasteUsd)}`
      );
    }
  }

  if (recs.length) {
    lines.push('');
    lines.push('Prioritized Caching Recommendations:');
    for (const rec of recs) {
      lines.push(
        `  - [${safeText(rec.priority || 'LOW')}] ${safeText(rec.title || '')} (est. savings ${fmtUsd(rec.estimatedMonthlySavingsUsd)}/mo): ${safeText(rec.action || '')}`
      );
    }
  }

  return `${lines.join('\n')}\n`;
}

export function formatCacheAuditJson(report) {
  const r = report && typeof report === 'object' ? report : computeCacheAudit();
  return `${JSON.stringify(r, (_k, v) => (typeof v === 'string' ? cleanSecretSafe(v) : v), 2)}\n`;
}

export const CACHE_AUDIT_CSV_COLUMNS = Object.freeze([
  'scope_type',
  'scope_name',
  'requests',
  'paid_requests',
  'bloat_requests',
  'input_tokens',
  'output_tokens',
  'cache_read_tokens',
  'cache_write_tokens',
  'cache_hit_rate_pct',
  'input_output_ratio',
  'actual_spend_usd',
  'estimated_cache_savings_usd',
  'recoverable_waste_usd',
  'waste_share_pct',
  'efficiency_score',
  'grade',
  'profile',
  'workspace_filter',
]);

export function formatCacheAuditCsv(report) {
  const r = report && typeof report === 'object' ? report : computeCacheAudit();
  const s = r.summary && typeof r.summary === 'object' ? r.summary : {};
  const bd = r.breakdowns && typeof r.breakdowns === 'object' ? r.breakdowns : {};
  const score = Math.max(0, Math.min(100, Math.round(finiteNum(s.efficiencyScore))));
  const grade = String(s.grade ?? 'OPTIMAL');
  const prof = String(r.profile ?? CACHE_AUDIT_DEFAULT_PROFILE);
  const wsFilter = String(r.workspace ?? 'all');

  const lines = [CACHE_AUDIT_CSV_COLUMNS.map((h) => sanitizeCacheAuditCsvCell(h)).join(',')];

  const emitRow = (scopeType, scopeName, b) => {
    const row = [
      scopeType,
      String(scopeName ?? ''),
      Math.max(0, Math.round(finiteNum(b.requests))),
      Math.max(0, Math.round(finiteNum(b.paidRequests))),
      Math.max(0, Math.round(finiteNum(b.bloatRequests))),
      Math.max(0, Math.round(finiteNum(b.inputTokens))),
      Math.max(0, Math.round(finiteNum(b.outputTokens))),
      Math.max(0, Math.round(finiteNum(b.cacheReadTokens))),
      Math.max(0, Math.round(finiteNum(b.cacheWriteTokens))),
      round2(safeNonNeg(b.cacheHitRatePct, 100)),
      round2(safeNonNeg(b.avgInputToOutputRatio, MAX_IO_RATIO)),
      round2(safeNonNeg(b.actualSpendUsd, MAX_TOTAL_COST_USD)),
      round2(safeNonNeg(b.estimatedCacheSavingsUsd, MAX_TOTAL_COST_USD)),
      round2(safeNonNeg(b.recoverableWasteUsd, MAX_TOTAL_COST_USD)),
      round2(safeNonNeg(b.wasteSharePct, 100)),
      score,
      grade,
      prof,
      wsFilter,
    ];
    lines.push(row.map(sanitizeCacheAuditCsvCell).join(','));
  };

  for (const w of safeBucketList(bd.workspaces)) emitRow('workspace', w.workspace, w);
  for (const m of safeBucketList(bd.models)) emitRow('model', m.model, m);
  for (const p of safeBucketList(bd.providers)) emitRow('provider', p.provider, p);

  return `${lines.join('\r\n')}\r\n`;
}

export function formatCacheAuditMarkdown(report) {
  const r = report && typeof report === 'object' ? report : computeCacheAudit();
  const s = r.summary && typeof r.summary === 'object' ? r.summary : {};
  const bd = r.breakdowns && typeof r.breakdowns === 'object' ? r.breakdowns : {};
  const workspaces = safeBucketList(bd.workspaces, 20);
  const models = safeBucketList(bd.models, 20);
  const recs = safeRecs(r);

  const lines = [
    '# AgentRelay Prompt-Cache Efficiency & Token-Waste Audit Report',
    '',
    `- **Profile:** ${safeMdCode(r.profile || CACHE_AUDIT_DEFAULT_PROFILE)} | **Window:** ${round2(r.days || CACHE_AUDIT_DEFAULT_DAYS)}d | **Workspace:** ${safeMdCode(r.workspace || 'all')} | **Target Hit Rate:** **${fmtPct(r.targetHitRatePct ?? CACHE_AUDIT_DEFAULT_TARGET_HIT_RATE)}**`,
    `- **Grade:** **${safeMd(s.grade || 'OPTIMAL')}** (Efficiency Score \`${Math.max(0, Math.min(100, Math.round(finiteNum(s.efficiencyScore))))}/100\`) | **Reconciliation:** ${s.reconciliationOk ? 'PENNY EXACT (`$0.00` drift)' : 'MISMATCH'}`,
    `- **Tokens & Caching:** ${fmtInt(s.totalRequests)} requests (${fmtInt(s.bloatRequestCount)} bloat) | Cache Hit Rate **${fmtPct(s.effectiveCacheHitRatePct)}** | I/O Ratio **${fmtRatio(s.avgInputToOutputRatio)}** | Cache Reads **${fmtInt(s.cacheReadTokens)}**`,
    `- **Financials:** Actual **${fmtUsd(s.actualSpendUsd)}** | Realized Cache Savings **${fmtUsd(s.estimatedCacheSavingsUsd)}** | Recoverable Waste **${fmtUsd(s.recoverableWasteUsd)}** (${fmtPct(s.wasteSharePct)}) | Optimized **${fmtUsd(s.optimizedSpendUsd)}** (30d waste **${fmtUsd(s.projectedMonthlyWasteUsd)}/mo**)`,
    '',
    '## Workspace Token-Waste Breakdown',
    '',
    '| Workspace | Reqs (Bloat) | Cache Hit Rate | I/O Ratio | Actual Spend | Cache Savings | Recoverable Waste | Waste Share |',
    '|---|---:|---:|---:|---:|---:|---:|---:|',
  ];

  if (!workspaces.length) {
    lines.push('| _No workspace usage_ | 0 (0) | 0.0% | 0.0:1 | $0.00 | $0.00 | $0.00 | 0.0% |');
  } else {
    for (const w of workspaces) {
      lines.push(
        `| **${safeMd(w.workspace || 'default')}** | ${fmtInt(w.requests)} (${fmtInt(w.bloatRequests)}) | ${fmtPct(w.cacheHitRatePct)} | ${fmtRatio(w.avgInputToOutputRatio)} | ${fmtUsd(w.actualSpendUsd)} | ${fmtUsd(w.estimatedCacheSavingsUsd)} | **${fmtUsd(w.recoverableWasteUsd)}** | ${fmtPct(w.wasteSharePct)} |`
      );
    }
  }

  lines.push('');
  lines.push('## Model Cache-Efficiency Breakdown');
  lines.push('');
  lines.push('| Model | Reqs (Bloat) | Cache Hit Rate | I/O Ratio | Actual Spend | Cache Savings | Recoverable Waste |');
  lines.push('|---|---:|---:|---:|---:|---:|---:|');

  if (!models.length) {
    lines.push('| _No model usage_ | 0 (0) | 0.0% | 0.0:1 | $0.00 | $0.00 | $0.00 |');
  } else {
    for (const m of models) {
      lines.push(
        `| ${safeMdCode(m.model || 'unknown')} | ${fmtInt(m.requests)} (${fmtInt(m.bloatRequests)}) | ${fmtPct(m.cacheHitRatePct)} | ${fmtRatio(m.avgInputToOutputRatio)} | ${fmtUsd(m.actualSpendUsd)} | ${fmtUsd(m.estimatedCacheSavingsUsd)} | **${fmtUsd(m.recoverableWasteUsd)}** |`
      );
    }
  }

  if (recs.length) {
    lines.push('');
    lines.push('## Prioritized Caching Recommendations');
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
/* Standalone Airgapped Dark-Mode Executive SVG HTML Report                  */
/* ------------------------------------------------------------------------- */

export const CACHE_AUDIT_HTML_CSS = `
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
.svg-label { fill: #94a3b8; font-family: ui-monospace, "SFMono-Regular", Menlo, Consolas, monospace; font-size: 11px; }
.svg-val { fill: #e2e8f0; font-family: ui-monospace, "SFMono-Regular", Menlo, Consolas, monospace; font-size: 10.5px; font-weight: 700; }
.bar-actual { fill: #38bdf8; fill-opacity: 0.88; }
.bar-waste { fill: #f87171; fill-opacity: 0.92; }
.bar-saved { fill: #34d399; fill-opacity: 0.9; }
.legend { display: flex; gap: 14px; flex-wrap: wrap; margin-top: 8px; font-size: 12px; color: var(--muted); }
.leg-item { display: inline-flex; align-items: center; gap: 6px; }
.leg-swatch { display: inline-block; width: 10px; height: 10px; border-radius: 2px; }
.sw-actual { background: #38bdf8; }
.sw-waste { background: #f87171; }
.sw-saved { background: #34d399; }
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

export const CACHE_AUDIT_HTML_STYLE_HASH = `sha256-${crypto
  .createHash('sha256')
  .update(CACHE_AUDIT_HTML_CSS, 'utf8')
  .digest('base64')}`;

export const CACHE_AUDIT_HTML_CSP = `default-src 'none'; style-src '${CACHE_AUDIT_HTML_STYLE_HASH}'; img-src 'none'; font-src 'none'; script-src 'none'; connect-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'`;

export const escCacheAuditHtml = (v) => escHtml(defangUrls(cleanWhitespaceSafe(v)));

const ALLOWED_HTML_GRADE = Object.assign(Object.create(null), {
  OPTIMAL: 'b-ok',
  HEALTHY: 'b-info',
  DRIFTING: 'b-warn',
  WASTEFUL: 'b-fail',
});

const ALLOWED_HTML_PRIO = Object.assign(Object.create(null), {
  LOW: 'b-ok',
  MEDIUM: 'b-info',
  HIGH: 'b-warn',
  CRITICAL: 'b-fail',
});

const gradeCls = (grade) => {
  const k = String(grade ?? '').toUpperCase();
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

function renderCacheAuditChartSvg(report) {
  const W = 960;
  const H = 290;
  const padL = 78;
  const padR = 24;
  const padT = 26;
  const padB = 72;
  const plotW = W - padL - padR;
  const plotH = H - padT - padB;

  const bd = report && typeof report.breakdowns === 'object' && report.breakdowns ? report.breakdowns : {};
  const items = safeBucketList(bd.workspaces, 8);

  let maxVal = 0;
  for (const w of items) {
    maxVal = Math.max(
      maxVal,
      safeNonNeg(w.actualSpendUsd, MAX_TOTAL_COST_USD),
      safeNonNeg(w.recoverableWasteUsd, MAX_TOTAL_COST_USD),
      safeNonNeg(w.estimatedCacheSavingsUsd, MAX_TOTAL_COST_USD)
    );
  }
  if (!Number.isFinite(maxVal) || maxVal <= 0) maxVal = 1;

  const gridLines = [];
  for (let i = 0; i <= 4; i++) {
    const frac = (4 - i) / 4;
    const val = maxVal * frac;
    const y = padT + (plotH * i) / 4;
    gridLines.push(
      `<line class="svg-grid" x1="${fmtSvgCoord(padL, 0, W)}" y1="${fmtSvgCoord(y, 0, H)}" x2="${fmtSvgCoord(W - padR, 0, W)}" y2="${fmtSvgCoord(y, 0, H)}"/>` +
        `<text class="svg-label" x="${fmtSvgCoord(padL - 8, 0, W)}" y="${fmtSvgCoord(y + 4, 0, H)}" text-anchor="end">${escCacheAuditHtml(fmtUsd(val))}</text>`
    );
  }

  const bars = [];
  if (!items.length) {
    bars.push(
      `<text class="svg-label" x="${fmtSvgCoord(padL + plotW / 2, 0, W)}" y="${fmtSvgCoord(padT + plotH / 2, 0, H)}" text-anchor="middle">No workspace usage in selected window</text>`
    );
  } else {
    const slotW = plotW / items.length;
    const groupW = Math.max(30, Math.min(84, slotW * 0.72));
    const singleW = Math.max(8, (groupW - 6) / 3);
    const baseY = padT + plotH;

    items.forEach((w, idx) => {
      const actUsd = safeNonNeg(w.actualSpendUsd, MAX_TOTAL_COST_USD);
      const wstUsd = safeNonNeg(w.recoverableWasteUsd, MAX_TOTAL_COST_USD);
      const savUsd = safeNonNeg(w.estimatedCacheSavingsUsd, MAX_TOTAL_COST_USD);
      const cx = padL + idx * slotW + slotW / 2;
      const x1 = cx - groupW / 2;
      const x2 = x1 + singleW + 3;
      const x3 = x2 + singleW + 3;

      const hAct = Math.min(plotH, Math.max(actUsd > 0 ? 2 : 0, (actUsd / maxVal) * plotH));
      const hWst = Math.min(plotH, Math.max(wstUsd > 0 ? 2 : 0, (wstUsd / maxVal) * plotH));
      const hSav = Math.min(plotH, Math.max(savUsd > 0 ? 2 : 0, (savUsd / maxVal) * plotH));

      const yAct = Math.max(padT, baseY - hAct);
      const yWst = Math.max(padT, baseY - hWst);
      const ySav = Math.max(padT, baseY - hSav);

      const rawLabel = safeText(w.workspace || 'default');
      const shortLabel = rawLabel.length > 14 ? `${rawLabel.slice(0, 13)}…` : rawLabel;

      bars.push(
        `<rect class="bar-actual" x="${fmtSvgCoord(x1, padL, W - padR)}" y="${fmtSvgCoord(yAct, padT, baseY)}" width="${fmtSvgCoord(singleW, 0, plotW)}" height="${fmtSvgCoord(hAct, 0, plotH)}"/>` +
          `<rect class="bar-waste" x="${fmtSvgCoord(x2, padL, W - padR)}" y="${fmtSvgCoord(yWst, padT, baseY)}" width="${fmtSvgCoord(singleW, 0, plotW)}" height="${fmtSvgCoord(hWst, 0, plotH)}"/>` +
          `<rect class="bar-saved" x="${fmtSvgCoord(x3, padL, W - padR)}" y="${fmtSvgCoord(ySav, padT, baseY)}" width="${fmtSvgCoord(singleW, 0, plotW)}" height="${fmtSvgCoord(hSav, 0, plotH)}"/>` +
          `<text class="svg-val" x="${fmtSvgCoord(cx, padL, W - padR)}" y="${fmtSvgCoord(Math.max(14, Math.min(yAct, yWst, ySav) - 6), 12, baseY)}" text-anchor="middle">${escCacheAuditHtml(fmtPct(w.cacheHitRatePct))}</text>` +
          `<text class="svg-label" x="${fmtSvgCoord(cx, padL, W - padR)}" y="${fmtSvgCoord(H - 28, padT, H)}" text-anchor="middle">${escCacheAuditHtml(shortLabel)}</text>`
      );
    });
  }

  return `<svg class="chart" id="cacheAuditChart" viewBox="0 0 ${W} ${H}" role="img" aria-label="Prompt-Cache Efficiency and Token-Waste Chart comparing Actual Spend, Recoverable Waste, and Realized Cache Savings by Workspace">
${gridLines.join('\n')}
<line class="svg-axis" x1="${fmtSvgCoord(padL, 0, W)}" y1="${fmtSvgCoord(padT, 0, H)}" x2="${fmtSvgCoord(padL, 0, W)}" y2="${fmtSvgCoord(padT + plotH, 0, H)}"/>
<line class="svg-axis" x1="${fmtSvgCoord(padL, 0, W)}" y1="${fmtSvgCoord(padT + plotH, 0, H)}" x2="${fmtSvgCoord(W - padR, 0, W)}" y2="${fmtSvgCoord(padT + plotH, 0, H)}"/>
${bars.join('\n')}
</svg>`;
}

/**
 * Standalone, 100% airgapped dark-mode executive SVG HTML Prompt-Cache Audit Report.
 * Zero <script>, zero on*=, zero inline style=, zero <form>, zero external URLs.
 */
export function formatCacheAuditHtml(report) {
  const r = report && typeof report === 'object' ? report : computeCacheAudit();
  const s = r.summary && typeof r.summary === 'object' ? r.summary : {};
  const bd = r.breakdowns && typeof r.breakdowns === 'object' ? r.breakdowns : {};
  const workspaces = safeBucketList(bd.workspaces, 25);
  const models = safeBucketList(bd.models, 25);
  const recs = safeRecs(r);

  const safeGenAt = cleanSecretSafe(String(r.generatedAt || '').replace('T', ' ').replace(/\.\d+Z$/, ' UTC'));
  const grade = safeText(s.grade || 'OPTIMAL').toUpperCase();
  const score = Math.max(0, Math.min(100, Math.round(finiteNum(s.efficiencyScore))));

  const kpi = (label, value, note = '') =>
    `<div class="kpi"><div class="kpi-label">${escCacheAuditHtml(label)}</div><div class="kpi-value">${escCacheAuditHtml(value)}</div>${note ? `<div class="kpi-note">${escCacheAuditHtml(note)}</div>` : ''}</div>`;

  const wsRows = workspaces.length
    ? workspaces
        .map(
          (w) =>
            `<tr>` +
            `<td><strong>${escCacheAuditHtml(w.workspace || 'default')}</strong></td>` +
            `<td class="num">${escCacheAuditHtml(fmtInt(w.requests))}<span class="sub">${escCacheAuditHtml(`${fmtInt(w.bloatRequests)} bloat`)}</span></td>` +
            `<td class="num">${escCacheAuditHtml(fmtPct(w.cacheHitRatePct))}</td>` +
            `<td class="num">${escCacheAuditHtml(fmtRatio(w.avgInputToOutputRatio))}</td>` +
            `<td class="num">${escCacheAuditHtml(fmtUsd(w.actualSpendUsd))}</td>` +
            `<td class="num">${escCacheAuditHtml(fmtUsd(w.estimatedCacheSavingsUsd))}</td>` +
            `<td class="num"><strong>${escCacheAuditHtml(fmtUsd(w.recoverableWasteUsd))}</strong><span class="sub">${escCacheAuditHtml(`${fmtPct(w.wasteSharePct)} share`)}</span></td>` +
            `</tr>`
        )
        .join('\n')
    : '<tr><td colspan="7">No workspace usage recorded in this window.</td></tr>';

  const modelRows = models.length
    ? models
        .map(
          (m) =>
            `<tr>` +
            `<td class="mono"><strong>${escCacheAuditHtml(m.model || 'unknown')}</strong></td>` +
            `<td class="num">${escCacheAuditHtml(fmtInt(m.requests))}<span class="sub">${escCacheAuditHtml(`${fmtInt(m.bloatRequests)} bloat`)}</span></td>` +
            `<td class="num">${escCacheAuditHtml(fmtPct(m.cacheHitRatePct))}</td>` +
            `<td class="num">${escCacheAuditHtml(fmtRatio(m.avgInputToOutputRatio))}</td>` +
            `<td class="num">${escCacheAuditHtml(fmtUsd(m.actualSpendUsd))}</td>` +
            `<td class="num">${escCacheAuditHtml(fmtUsd(m.estimatedCacheSavingsUsd))}</td>` +
            `<td class="num"><strong>${escCacheAuditHtml(fmtUsd(m.recoverableWasteUsd))}</strong></td>` +
            `</tr>`
        )
        .join('\n')
    : '<tr><td colspan="7">No model usage recorded in this window.</td></tr>';

  const recItems = recs.length
    ? recs
        .map(
          (rec) =>
            `<li>` +
            `<span class="badge ${prioCls(rec.priority)}">${escCacheAuditHtml(rec.priority || 'LOW')}</span> ` +
            `<strong>${escCacheAuditHtml(rec.title || '')}</strong> ` +
            `<span class="mono">(est. ${escCacheAuditHtml(fmtUsd(rec.estimatedMonthlySavingsUsd))}/mo)</span>` +
            `<span class="sub">${escCacheAuditHtml(rec.action || '')}</span>` +
            `</li>`
        )
        .join('\n')
    : '<li>No caching optimizations required.</li>';

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="${CACHE_AUDIT_HTML_CSP}">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<meta name="color-scheme" content="dark">
<title>AgentRelay Prompt-Cache Efficiency &amp; Token-Waste Audit · ${escCacheAuditHtml(r.profile || CACHE_AUDIT_DEFAULT_PROFILE)}</title>
<style>${CACHE_AUDIT_HTML_CSS}</style>
</head>
<body>
<main>
<header>
  <div>
    <h1>AgentRelay Prompt-Cache Efficiency &amp; Token-Waste Audit</h1>
    <p class="meta">Profile: ${escCacheAuditHtml(r.profile || CACHE_AUDIT_DEFAULT_PROFILE)} · Window: ${escCacheAuditHtml(String(round2(r.days || CACHE_AUDIT_DEFAULT_DAYS)))}d · Workspace: ${escCacheAuditHtml(r.workspace || 'all')} · Target Hit Rate: ${escCacheAuditHtml(fmtPct(r.targetHitRatePct ?? CACHE_AUDIT_DEFAULT_TARGET_HIT_RATE))} · Generated ${escCacheAuditHtml(safeGenAt)}${r.appVersion ? ` · AgentRelay v${escCacheAuditHtml(r.appVersion)}` : ''}</p>
  </div>
  <div class="badges">
    <span class="badge ${gradeCls(grade)}">${escCacheAuditHtml(grade)}</span>
    <span class="badge b-info">SCORE ${escCacheAuditHtml(String(score))}/100</span>
    <span class="badge ${s.reconciliationOk ? 'b-ok' : 'b-fail'}">${s.reconciliationOk ? 'PENNY EXACT' : 'MISMATCH'}</span>
    <span class="badge b-ok">AIRGAPPED · 0 EXTERNAL URLS</span>
  </div>
</header>

<section>
  <h2>Executive Summary</h2>
  <div class="kpis">
    ${kpi('Actual Spend', fmtUsd(s.actualSpendUsd), `${fmtUsd(s.projectedMonthlyActualUsd)}/mo projected`)}
    ${kpi('Recoverable Waste', fmtUsd(s.recoverableWasteUsd), `${fmtPct(s.wasteSharePct)} · ${fmtUsd(s.projectedMonthlyWasteUsd)}/mo`)}
    ${kpi('Realized Cache Savings', fmtUsd(s.estimatedCacheSavingsUsd), `${fmtInt(s.cacheReadTokens)} cache-read tokens`)}
    ${kpi('Cache Hit Rate', fmtPct(s.effectiveCacheHitRatePct), `Target ${fmtPct(r.targetHitRatePct ?? CACHE_AUDIT_DEFAULT_TARGET_HIT_RATE)}`)}
    ${kpi('Context-Bloat Reqs', fmtInt(s.bloatRequestCount), `${fmtPct(s.bloatRatePct)} of ${fmtInt(s.paidRequests)} paid reqs`)}
    ${kpi('Input / Output Ratio', fmtRatio(s.avgInputToOutputRatio), `${fmtInt(s.totalRequests)} total reqs`)}
  </div>
</section>

<section>
  <h2>Workspace Spend vs Recoverable Waste &amp; Cache Savings</h2>
  <div class="chart-wrap">
    <p class="chart-title">Actual Spend, Recoverable Waste &amp; Realized Cache Savings by Workspace</p>
    <p class="chart-sub">Top label shows each workspace's observed prompt-cache hit rate. Exact BigInt micro-dollar math guarantees Optimized + Waste = Actual.</p>
    ${renderCacheAuditChartSvg(r)}
    <div class="legend">
      <span class="leg-item"><span class="leg-swatch sw-actual"></span>Actual Spend (USD)</span>
      <span class="leg-item"><span class="leg-swatch sw-waste"></span>Recoverable Waste (USD)</span>
      <span class="leg-item"><span class="leg-swatch sw-saved"></span>Realized Cache Savings (USD)</span>
    </div>
  </div>
</section>

<section>
  <h2>Workspace Token-Waste Breakdown</h2>
  <table>
    <thead>
      <tr>
        <th scope="col">Workspace</th>
        <th scope="col" class="num">Requests</th>
        <th scope="col" class="num">Hit Rate</th>
        <th scope="col" class="num">I/O Ratio</th>
        <th scope="col" class="num">Actual Spend</th>
        <th scope="col" class="num">Cache Savings</th>
        <th scope="col" class="num">Recoverable Waste</th>
      </tr>
    </thead>
    <tbody>
${wsRows}
    </tbody>
  </table>
</section>

<section>
  <h2>Model Cache-Efficiency Breakdown</h2>
  <table>
    <thead>
      <tr>
        <th scope="col">Model</th>
        <th scope="col" class="num">Requests</th>
        <th scope="col" class="num">Hit Rate</th>
        <th scope="col" class="num">I/O Ratio</th>
        <th scope="col" class="num">Actual Spend</th>
        <th scope="col" class="num">Cache Savings</th>
        <th scope="col" class="num">Recoverable Waste</th>
      </tr>
    </thead>
    <tbody>
${modelRows}
    </tbody>
  </table>
</section>

<section>
  <h2>Prioritized Actionable Caching Recommendations</h2>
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
