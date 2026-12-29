/**
 * v3.3.0 — LLM Pricing-Shock & Provider-Outage Sensitivity Simulator
 * (zero external dependencies, zero network calls, 100% read-only).
 *
 * Simulates deterministic pricing-shock & provider-outage stress scenarios against
 * real historical SQLite ledger rows (opened with `{ readOnly: true }` + `PRAGMA query_only = ON`,
 * bounded <= 250,000 rows) OR deterministic synthetic multi-provider profiles
 * (`multi-provider`, `cloud-heavy`, `local-first`):
 *
 *   1. Built-In Stress Scenarios (8 scenarios + `all` sensitivity suite + `custom` overrides):
 *      - `flagship-hike-25`    : Tier 3 flagship/cloud pricing jumps +25% (1.25x)
 *      - `flagship-hike-50`    : Tier 3 flagship/cloud pricing jumps +50% (1.50x)
 *      - `outage-openai`       : OpenAI unavailable -> failover to Anthropic cloud (1.15x)
 *      - `outage-anthropic`    : Anthropic unavailable -> failover to OpenAI cloud (1.10x)
 *      - `outage-google`       : Google Gemini unavailable -> failover to Anthropic cloud (1.20x)
 *      - `outage-openrouter`   : OpenRouter Tier 2 overflow unavailable -> spills to Tier 3 cloud
 *      - `cache-degradation`   : Prompt cache-hit collapse -> +35% effective paid-tier token cost
 *      - `local-offline-cloud` : Tier 1 local (LM Studio/Ollama) offline -> falls back to Tier 3 cloud
 *      - `custom`              : Custom `--shock-provider`, `--shock-multiplier` (`0.1..10.0`),
 *                                and/or `--outage-provider` overrides
 *   2. Exact BigInt Micro-Dollar & Penny-Safe Integer Math:
 *      - All per-row costs and basis-point multipliers (`10_000n = 1.0000x`) use exact `BigInt`
 *        micro-dollar arithmetic, clamped per row against overflow so
 *        `baselineCostCents + deltaCostCents === simulatedCostCents` holds to the exact penny.
 *      - Computes delta cost, % spend & monthly budget impact, affected request count,
 *        failover tier/provider/model redistribution, runway & budget breach days,
 *        severity (`LOW`/`MEDIUM`/`HIGH`/`CRITICAL`), overall resilience grade
 *        (`RESILIENT`/`ELEVATED`/`VULNERABLE`), and actionable mitigation recommendations.
 *   3. Renderers:
 *      - `formatShockText()`, `formatShockJson()`, `formatShockMarkdown()`,
 *      - `formatShockCsv()` (formula-injection safe: runs `cleanSecretSafe()` first and
 *        neutralizes any cell starting with `=`, `+`, `-`, `@`, `\t`, `\r` or full-width triggers),
 *      - `formatShockHtml()` — Standalone 100% airgapped dark-mode executive SVG HTML report
 *        with exact SHA-256 `<meta>` CSP, inline SVG sensitivity comparison chart
 *        (`#shockSensitivityChart`) with bounded finite coordinates, zero external assets/scripts.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import { cleanSecretSafe } from './anomalies.mjs';
import { isFormulaLike } from './csv.mjs';
import { defangUrls, escHtml } from './report-html.mjs';
import { DEFAULT_BUDGET } from './router.mjs';

export const SHOCK_FORMAT = 'agentrelay-pricing-shock';
export const SHOCK_SCHEMA_VERSION = 1;
export const SHOCK_MIN_DAYS = 1;
export const SHOCK_MAX_DAYS = 90;
export const SHOCK_DEFAULT_DAYS = 30;
export const SHOCK_MAX_SPAN_DAYS = 366;
export const SHOCK_MAX_ROWS = 250_000;
export const SHOCK_MAX_BUCKETS = 50;
export const SHOCK_MAX_WORKSPACE_LENGTH = 128;
export const SHOCK_MAX_PROVIDER_LENGTH = 64;
export const SHOCK_MAX_QUERY_PARAMS = 16;
export const SHOCK_MAX_PARAM_VALUE_LEN = 256;

export const SHOCK_MIN_MULTIPLIER = 0.1;
export const SHOCK_MAX_MULTIPLIER = 10.0;
export const SHOCK_DEFAULT_MULTIPLIER = 1.25;

export const SHOCK_MIN_BUDGET_USD = 0.01;
export const SHOCK_MAX_BUDGET_USD = 1_000_000;

export const SHOCK_PROFILES = Object.freeze([
  'ledger',
  'multi-provider',
  'cloud-heavy',
  'local-first',
]);
export const SHOCK_DEFAULT_PROFILE = 'ledger';

export const SHOCK_BUILTIN_SCENARIOS = Object.freeze([
  'flagship-hike-25',
  'flagship-hike-50',
  'outage-openai',
  'outage-anthropic',
  'outage-google',
  'outage-openrouter',
  'cache-degradation',
  'local-offline-cloud',
]);

export const SHOCK_SCENARIOS = Object.freeze([
  'all',
  ...SHOCK_BUILTIN_SCENARIOS,
  'custom',
]);
export const SHOCK_DEFAULT_SCENARIO = 'all';

export const SHOCK_GRADES = Object.freeze(['RESILIENT', 'ELEVATED', 'VULNERABLE']);
export const SHOCK_SEVERITIES = Object.freeze(['LOW', 'MEDIUM', 'HIGH', 'CRITICAL']);
export const SHOCK_TIERS = Object.freeze(['local', 'overflow', 'cloud']);

export const SHOCK_QUERY_PARAMS = Object.freeze([
  'days',
  'window',
  'since',
  'until',
  'profile',
  'workspace',
  'scenario',
  'shockProvider',
  'shockMultiplier',
  'outageProvider',
  'monthlyBudgetUsd',
]);

const DAY_MS = 86_400_000;
const MINUTE_MS = 60_000;
const MAX_ENTRY_COST_USD = 1e9;
const MAX_ENTRY_MICRO_BIG = BigInt(MAX_ENTRY_COST_USD) * 1_000_000n;
const MAX_SHOCKED_ENTRY_MICRO_BIG = MAX_ENTRY_MICRO_BIG * 10n;
const MAX_SAFE_CENTS_MICRO_BIG = BigInt(Number.MAX_SAFE_INTEGER) * 10_000n;
const MAX_BUCKET_MAP_KEYS = 2_000;
const OTHER_BUCKET_KEY = '(other)';
const BUCKET_META = Symbol('bucketMeta');
const MAX_TOTAL_COST_USD = MAX_ENTRY_COST_USD * SHOCK_MAX_ROWS * 10;
const MAX_ENTRY_TOKENS = 1e12;
const MAX_SAFE_DATE_MS = 8.64e15;
const MAX_MODEL_LEN = 128;
const MAX_DELTA_PCT = 99999.99;
const MIN_DELTA_PCT = -100;
const MAX_RUNWAY_DAYS = 9999;

// eslint-disable-next-line no-control-regex
const SHOCK_CONTROL_CHARS_RE = /[\u0000-\u001f\u007f-\u009f\u2028\u2029]/;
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
  flagship: 'cloud',
  primary: 'cloud',
  cloud: 'cloud',
  overflow: 'overflow',
  paid: 'paid',
  all: 'all',
});

const DEFAULT_MODEL_BY_TIER = Object.assign(Object.create(null), {
  local: 'qwen3.5-9b',
  overflow: 'qwen/qwen4-35b-a3b',
  cloud: 'claude-sonnet-4',
});

const FAILOVER_TARGETS = Object.assign(Object.create(null), {
  local: Object.freeze({
    provider: 'anthropic',
    tier: 'cloud',
    model: 'claude-sonnet-4',
    mode: 'cloud-baseline',
    factorBps: 10_000n,
    note: 'Local Tier 1 offline -> fails over directly to Tier 3 cloud pricing',
  }),
  openrouter: Object.freeze({
    provider: 'anthropic',
    tier: 'cloud',
    model: 'claude-sonnet-4',
    mode: 'cloud-baseline',
    factorBps: 10_000n,
    note: 'Tier 2 OpenRouter overflow offline -> spills to Tier 3 cloud pricing',
  }),
  openai: Object.freeze({
    provider: 'anthropic',
    tier: 'cloud',
    model: 'claude-sonnet-4',
    mode: 'multiply',
    factorBps: 11_500n,
    note: 'OpenAI outage -> fails over to Anthropic cloud (+15% failover cost factor)',
  }),
  anthropic: Object.freeze({
    provider: 'openai',
    tier: 'cloud',
    model: 'gpt-4.1',
    mode: 'multiply',
    factorBps: 11_000n,
    note: 'Anthropic outage -> fails over to OpenAI cloud (+10% failover cost factor)',
  }),
  google: Object.freeze({
    provider: 'anthropic',
    tier: 'cloud',
    model: 'claude-sonnet-4',
    mode: 'multiply',
    factorBps: 12_000n,
    note: 'Google Gemini outage -> fails over to Anthropic cloud (+20% failover cost factor)',
  }),
});

const FALLBACK_CUSTOM_OUTAGE_TARGET = Object.freeze({
  provider: 'fallback-cloud',
  tier: 'cloud',
  model: 'primary-cloud',
  mode: 'multiply',
  factorBps: 12_000n,
  note: 'Provider outage -> fails over to backup Tier 3 cloud (+20% failover cost factor)',
});

const BUILTIN_SCENARIO_DEFS = Object.assign(Object.create(null), {
  'flagship-hike-25': Object.freeze({
    id: 'flagship-hike-25',
    category: 'pricing-shock',
    label: 'Flagship Price Hike (+25%)',
    description: 'Tier 3 flagship cloud model pricing increases by +25% (1.25x).',
    shockProvider: 'cloud',
    shockMultiplier: 1.25,
    outageProvider: null,
    cacheDegradationBps: 0n,
  }),
  'flagship-hike-50': Object.freeze({
    id: 'flagship-hike-50',
    category: 'pricing-shock',
    label: 'Flagship Price Hike (+50%)',
    description: 'Tier 3 flagship cloud model pricing increases by +50% (1.50x).',
    shockProvider: 'cloud',
    shockMultiplier: 1.5,
    outageProvider: null,
    cacheDegradationBps: 0n,
  }),
  'outage-openai': Object.freeze({
    id: 'outage-openai',
    category: 'provider-outage',
    label: 'OpenAI Provider Outage',
    description: 'OpenAI API outage forces all OpenAI traffic to Anthropic cloud failover (1.15x).',
    shockProvider: null,
    shockMultiplier: null,
    outageProvider: 'openai',
    cacheDegradationBps: 0n,
  }),
  'outage-anthropic': Object.freeze({
    id: 'outage-anthropic',
    category: 'provider-outage',
    label: 'Anthropic Provider Outage',
    description: 'Anthropic API outage forces all Anthropic traffic to OpenAI cloud failover (1.10x).',
    shockProvider: null,
    shockMultiplier: null,
    outageProvider: 'anthropic',
    cacheDegradationBps: 0n,
  }),
  'outage-google': Object.freeze({
    id: 'outage-google',
    category: 'provider-outage',
    label: 'Google Gemini Provider Outage',
    description: 'Google Gemini outage forces all Google traffic to Anthropic cloud failover (1.20x).',
    shockProvider: null,
    shockMultiplier: null,
    outageProvider: 'google',
    cacheDegradationBps: 0n,
  }),
  'outage-openrouter': Object.freeze({
    id: 'outage-openrouter',
    category: 'provider-outage',
    label: 'OpenRouter Overflow Outage',
    description: 'Tier 2 OpenRouter unavailable; overflow traffic spills to Tier 3 cloud pricing.',
    shockProvider: null,
    shockMultiplier: null,
    outageProvider: 'openrouter',
    cacheDegradationBps: 0n,
  }),
  'cache-degradation': Object.freeze({
    id: 'cache-degradation',
    category: 'cache-shock',
    label: 'Prompt Cache-Hit Degradation',
    description: 'Prompt cache hit rate collapses; effective paid-tier token spend rises +35% (1.35x).',
    shockProvider: null,
    shockMultiplier: null,
    outageProvider: null,
    cacheDegradationBps: 13_500n,
  }),
  'local-offline-cloud': Object.freeze({
    id: 'local-offline-cloud',
    category: 'provider-outage',
    label: 'Local Tier Offline -> Cloud Fallback',
    description: 'Tier 1 local AI (LM Studio/Ollama) goes offline; local traffic falls back to Tier 3 cloud.',
    shockProvider: null,
    shockMultiplier: null,
    outageProvider: 'local',
    cacheDegradationBps: 0n,
  }),
});

const SEVERITY_RANK = Object.assign(Object.create(null), {
  LOW: 0,
  MEDIUM: 1,
  HIGH: 2,
  CRITICAL: 3,
});

const badRequest = (message) => Object.assign(new Error(message), { statusCode: 400 });
const isShockBlank = (v) => v === undefined || v === null || v === '';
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

const round1 = (n) => {
  const v = finiteNum(n);
  const scaled = v * 10;
  return Number.isFinite(scaled) ? Math.round(scaled) / 10 : 0;
};

const pct = (part, whole) =>
  Number.isFinite(part) && Number.isFinite(whole) && whole > 0 ? round2((part / whole) * 100) : 0;

const microBigToCentsBig = (microBig) => {
  if (microBig >= 0n) return (microBig + 5_000n) / 10_000n;
  return -((-microBig + 5_000n) / 10_000n);
};

const centsBigToUsd = (centsBig) => Number(centsBig) / 100;
const microBigToUsd = (microBig) => round6(Number(microBig) / 1e6);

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

function cleanWhitespaceSafe(value) {
  const raw = String(value ?? '');
  if (!/[\r\n\t]/.test(raw)) return cleanSecretSafe(raw);
  const spaced = cleanSecretSafe(raw.replace(/[\r\n\t]+/g, ' '));
  const collapsed = cleanSecretSafe(raw);
  return spaced.replace(/ +/g, '') === collapsed.replace(/ +/g, '') ? spaced : collapsed;
}

/**
 * Normalize whitespace delimiters -> strip ANSI/C1-CSI/control/bidi & scrub secrets/URL credentials BEFORE truncation.
 */
export function sanitizeShockLabel(value, maxLen = SHOCK_MAX_WORKSPACE_LENGTH, fallback = 'default') {
  const cleaned = cleanWhitespaceSafe(value)
    .trim()
    .slice(0, maxLen)
    .trim();
  return cleaned || fallback;
}

/* ------------------------------------------------------------------------- */
/* Strict Option Validation & Query Allowlist                                */
/* ------------------------------------------------------------------------- */

function parseShockDays(val, fieldName = 'days') {
  if (isShockBlank(val)) return null;
  if (typeof val === 'boolean') {
    throw badRequest(`${fieldName} must be a whole number between ${SHOCK_MIN_DAYS} and ${SHOCK_MAX_DAYS}`);
  }
  const n =
    typeof val === 'number'
      ? val
      : typeof val === 'string' && STRICT_INT_RE.test(val)
        ? Number(val)
        : NaN;
  if (!Number.isInteger(n) || n < SHOCK_MIN_DAYS || n > SHOCK_MAX_DAYS) {
    throw badRequest(`${fieldName} must be a whole number between ${SHOCK_MIN_DAYS} and ${SHOCK_MAX_DAYS}`);
  }
  return n;
}

function parseShockWindow(val) {
  if (isShockBlank(val)) return null;
  if (typeof val === 'boolean') {
    throw badRequest(`window must be between ${SHOCK_MIN_DAYS} and ${SHOCK_MAX_DAYS} days (e.g. 30 or 30d)`);
  }
  if (typeof val === 'number') {
    return parseShockDays(val, 'window');
  }
  if (typeof val !== 'string') {
    throw badRequest(`window must be between ${SHOCK_MIN_DAYS} and ${SHOCK_MAX_DAYS} days (e.g. 30 or 30d)`);
  }
  const m = val.match(WINDOW_STR_RE);
  if (!m) {
    throw badRequest(`window must be between ${SHOCK_MIN_DAYS} and ${SHOCK_MAX_DAYS} days (e.g. 30 or 30d)`);
  }
  const n = Number(m[1]);
  if (!Number.isInteger(n) || n < SHOCK_MIN_DAYS || n > SHOCK_MAX_DAYS) {
    throw badRequest(`window must be between ${SHOCK_MIN_DAYS} and ${SHOCK_MAX_DAYS} days (e.g. 30 or 30d)`);
  }
  return n;
}

function parseShockIsoTimestamp(val, fieldName, isEndBoundary = false) {
  if (isShockBlank(val)) return null;
  if (typeof val !== 'string') {
    throw badRequest(`${fieldName} must be an ISO-8601 date or timestamp`);
  }
  const trimmed = val.trim();
  if (!trimmed || trimmed.length > 64 || SHOCK_CONTROL_CHARS_RE.test(trimmed)) {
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
  // Reject calendar rollovers like 2026-02-31 or 2026-02-31T00:00:00Z unconditionally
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
  const parsedDate = new Date(ms);
  return { ms, iso: parsedDate.toISOString() };
}

function parseShockProfile(val) {
  if (isShockBlank(val)) return SHOCK_DEFAULT_PROFILE;
  if (typeof val !== 'string') {
    throw badRequest(`profile must be one of: ${SHOCK_PROFILES.join(', ')}`);
  }
  const norm = val.trim().toLowerCase();
  if (!SHOCK_PROFILES.includes(norm)) {
    throw badRequest(`profile must be one of: ${SHOCK_PROFILES.join(', ')}`);
  }
  return norm;
}

function parseShockWorkspace(val) {
  if (isShockBlank(val)) return null;
  if (typeof val !== 'string') throw badRequest('workspace must be a string');
  if (val.length > SHOCK_MAX_WORKSPACE_LENGTH) {
    throw badRequest(`workspace must be ${SHOCK_MAX_WORKSPACE_LENGTH} characters or fewer`);
  }
  if (SHOCK_CONTROL_CHARS_RE.test(val)) {
    throw badRequest('workspace must contain printable characters only');
  }
  const trimmed = val.trim();
  if (!trimmed || trimmed.toLowerCase() === 'all') return null;
  return trimmed;
}

function parseShockScenario(val) {
  if (isShockBlank(val)) return null;
  if (typeof val !== 'string') {
    throw badRequest(`scenario must be one of: ${SHOCK_SCENARIOS.join(', ')}`);
  }
  const norm = val.trim().toLowerCase();
  if (!SHOCK_SCENARIOS.includes(norm)) {
    throw badRequest(`scenario must be one of: ${SHOCK_SCENARIOS.join(', ')}`);
  }
  return norm;
}

function parseShockProviderParam(val, fieldName) {
  if (isShockBlank(val)) return null;
  if (typeof val !== 'string') {
    throw badRequest(`${fieldName} must be a valid provider identifier`);
  }
  const trimmed = val.trim();
  const norm = trimmed.toLowerCase();
  if (!norm || norm.length > SHOCK_MAX_PROVIDER_LENGTH || !PROVIDER_SLUG_RE.test(norm)) {
    throw badRequest(`${fieldName} must be 1-${SHOCK_MAX_PROVIDER_LENGTH} lowercase alphanumeric/dot/dash/underscore characters`);
  }
  if (cleanSecretSafe(trimmed) !== trimmed || cleanSecretSafe(norm) !== norm) {
    throw badRequest(`${fieldName} must not contain credential-like values`);
  }
  if (norm === '__proto__' || norm === 'constructor' || norm === 'prototype') {
    throw badRequest(`${fieldName} contains a reserved identifier`);
  }
  return Object.hasOwn(PROVIDER_ALIASES, norm) ? PROVIDER_ALIASES[norm] : norm;
}

function parseShockMultiplier(val) {
  if (isShockBlank(val)) return null;
  if (typeof val === 'boolean') {
    throw badRequest(`shockMultiplier must be a number between ${SHOCK_MIN_MULTIPLIER} and ${SHOCK_MAX_MULTIPLIER}`);
  }
  const n =
    typeof val === 'number'
      ? val
      : typeof val === 'string' && STRICT_DEC_RE.test(val)
        ? Number(val)
        : NaN;
  if (!Number.isFinite(n) || n < SHOCK_MIN_MULTIPLIER || n > SHOCK_MAX_MULTIPLIER) {
    throw badRequest(`shockMultiplier must be a number between ${SHOCK_MIN_MULTIPLIER} and ${SHOCK_MAX_MULTIPLIER}`);
  }
  return Math.round(n * 10000) / 10000;
}

function parseShockMonthlyBudgetUsd(val) {
  if (isShockBlank(val)) return null;
  if (typeof val === 'boolean') {
    throw badRequest(`monthlyBudgetUsd must be a number between ${SHOCK_MIN_BUDGET_USD} and ${SHOCK_MAX_BUDGET_USD}`);
  }
  const n =
    typeof val === 'number'
      ? val
      : typeof val === 'string' && STRICT_DEC_RE.test(val)
        ? Number(val)
        : NaN;
  if (!Number.isFinite(n) || n < SHOCK_MIN_BUDGET_USD || n > SHOCK_MAX_BUDGET_USD) {
    throw badRequest(`monthlyBudgetUsd must be a number between ${SHOCK_MIN_BUDGET_USD} and ${SHOCK_MAX_BUDGET_USD}`);
  }
  return round2(n);
}

/**
 * Validate & normalize v3.3.0 pricing-shock options.
 * Throws Error with `statusCode: 400` on invalid input (never reflects untrusted input).
 */
export function normalizeShockOptions({
  days,
  window: windowVal,
  since,
  until,
  profile,
  workspace,
  scenario,
  shockProvider,
  shockMultiplier,
  outageProvider,
  monthlyBudgetUsd,
} = {}) {
  const parsedDays = parseShockDays(days, 'days');
  const parsedWindow = parseShockWindow(windowVal);
  if (parsedDays !== null && parsedWindow !== null) {
    throw badRequest('specify either days or window, not both');
  }
  const resolvedDays = parsedDays ?? parsedWindow ?? SHOCK_DEFAULT_DAYS;

  const parsedSince = parseShockIsoTimestamp(since, 'since', false);
  const parsedUntil = parseShockIsoTimestamp(until, 'until', true);
  if (parsedSince && parsedUntil) {
    if (parsedSince.ms > parsedUntil.ms) {
      throw badRequest('since must be earlier than or equal to until');
    }
    if (parsedUntil.ms - parsedSince.ms > SHOCK_MAX_SPAN_DAYS * DAY_MS) {
      throw badRequest(`time range between since and until must not exceed ${SHOCK_MAX_SPAN_DAYS} days`);
    }
  }

  const parsedProfile = parseShockProfile(profile);
  const parsedWorkspace = parseShockWorkspace(workspace);
  const parsedScenario = parseShockScenario(scenario);
  const parsedShockProvider = parseShockProviderParam(shockProvider, 'shockProvider');
  const parsedShockMultiplier = parseShockMultiplier(shockMultiplier);
  const parsedOutageProvider = parseShockProviderParam(outageProvider, 'outageProvider');
  const parsedBudget = parseShockMonthlyBudgetUsd(monthlyBudgetUsd);

  if (parsedOutageProvider === 'all' || parsedOutageProvider === 'paid') {
    throw badRequest('outageProvider must name a specific provider (e.g. openai, anthropic, google, openrouter, local)');
  }

  const hasCustomOverride =
    parsedShockProvider !== null || parsedShockMultiplier !== null || parsedOutageProvider !== null;

  let resolvedScenario = parsedScenario;
  if (resolvedScenario === null) {
    resolvedScenario = hasCustomOverride ? 'custom' : SHOCK_DEFAULT_SCENARIO;
  } else if (resolvedScenario === 'custom' && !hasCustomOverride) {
    throw badRequest('custom scenario requires at least one of shockProvider, shockMultiplier, or outageProvider');
  } else if (resolvedScenario !== 'custom' && hasCustomOverride) {
    throw badRequest('cannot combine scenario with custom shock/outage overrides (use scenario=custom or omit scenario)');
  }

  const effectiveShockMultiplier =
    parsedShockMultiplier !== null
      ? parsedShockMultiplier
      : parsedShockProvider !== null
        ? SHOCK_DEFAULT_MULTIPLIER
        : null;

  const effectiveShockProvider =
    parsedShockProvider !== null
      ? parsedShockProvider
      : effectiveShockMultiplier !== null
        ? 'paid'
        : null;

  return {
    days: resolvedDays,
    since: parsedSince ? parsedSince.iso : null,
    until: parsedUntil ? parsedUntil.iso : null,
    sinceMs: parsedSince ? parsedSince.ms : null,
    untilMs: parsedUntil ? parsedUntil.ms : null,
    sinceIso: parsedSince ? parsedSince.iso : null,
    untilIso: parsedUntil ? parsedUntil.iso : null,
    profile: parsedProfile,
    workspace: parsedWorkspace,
    scenario: resolvedScenario,
    shockProvider: effectiveShockProvider,
    shockMultiplier: effectiveShockMultiplier,
    outageProvider: parsedOutageProvider,
    monthlyBudgetUsd: parsedBudget,
  };
}

/**
 * Strict query allowlist for GET /api/shock.
 * Caps parameter count & lengths; rejects unknown, duplicate, prototype, blank (non-workspace),
 * and out-of-bounds params with HTTP 400 (never reflects untrusted input).
 */
export function parseShockQuery(searchParams) {
  const keys = Array.from(searchParams.keys());
  if (keys.length > SHOCK_MAX_QUERY_PARAMS) {
    throw badRequest(`too many query parameters (max ${SHOCK_MAX_QUERY_PARAMS})`);
  }
  const raw = Object.create(null);
  for (const name of new Set(keys)) {
    if (!SHOCK_QUERY_PARAMS.includes(name)) {
      throw badRequest(`unknown query parameter (allowed: ${SHOCK_QUERY_PARAMS.join(', ')})`);
    }
    if (searchParams.getAll(name).length > 1) {
      throw badRequest(`${name} may only be given once`);
    }
    const val = searchParams.get(name);
    if (val !== null && String(val).length > SHOCK_MAX_PARAM_VALUE_LEN) {
      throw badRequest(`${name} exceeds maximum length`);
    }
    if (name !== 'workspace' && (val === null || !String(val).trim())) {
      throw badRequest(`${name} must not be blank`);
    }
    raw[name] = val;
  }
  return normalizeShockOptions(raw);
}

/* ------------------------------------------------------------------------- */
/* Provider Normalization & Deterministic Synthetic Multi-Provider Profiles  */
/* ------------------------------------------------------------------------- */

function normalizeProviderForRow(rawProvider, model, tier) {
  const cleanedProv = sanitizeShockLabel(rawProvider || '', SHOCK_MAX_PROVIDER_LENGTH, '').toLowerCase();
  if (cleanedProv && Object.hasOwn(PROVIDER_ALIASES, cleanedProv)) {
    const mapped = PROVIDER_ALIASES[cleanedProv];
    if (mapped !== 'all' && mapped !== 'paid' && mapped !== 'cloud' && mapped !== 'overflow') {
      return mapped;
    }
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
 * `multi-provider`, `cloud-heavy`, or `local-first`.
 */
export function generateSyntheticShockRows(
  profile,
  { days = SHOCK_DEFAULT_DAYS, nowMs = Date.now() } = {}
) {
  const spanDays = Math.max(
    SHOCK_MIN_DAYS,
    Math.min(SHOCK_MAX_DAYS, Math.round(finiteNum(days) || SHOCK_DEFAULT_DAYS))
  );
  const safeNow = resolveSafeNowMs(nowMs, spanDays);

  if (profile !== 'multi-provider' && profile !== 'cloud-heavy' && profile !== 'local-first') {
    return [];
  }

  const rows = [];
  const cloudInRate = DEFAULT_BUDGET.cloudInputPerM / 1e6;
  const cloudOutRate = DEFAULT_BUDGET.cloudOutputPerM / 1e6;
  const estCloud = (inTok, outTok) => round6(inTok * cloudInRate + outTok * cloudOutRate);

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
      actualCostUsd: round6(costUsd),
      estimatedCloudCostUsd: round6(baseUsd),
      createdAt: ts,
    });
  };

  const sampleDays = Math.min(spanDays, 14);

  if (profile === 'multi-provider') {
    const workload = [
      { ws: 'core-api', tier: 'local', provider: 'lm-studio', model: 'qwen3.5-9b', inTok: 1800, outTok: 220, cost: 0 },
      { ws: 'core-api', tier: 'local', provider: 'lm-studio', model: 'qwen3.5-9b', inTok: 1400, outTok: 180, cost: 0 },
      { ws: 'docs-etl', tier: 'overflow', provider: 'openrouter', model: 'qwen/qwen4-35b-a3b', inTok: 22000, outTok: 680, cost: 0.016 },
      { ws: 'docs-etl', tier: 'overflow', provider: 'openrouter', model: 'deepseek/deepseek-v3.2', inTok: 14000, outTok: 840, cost: 0.024 },
      { ws: 'core-api', tier: 'cloud', provider: 'anthropic', model: 'claude-sonnet-4', inTok: 6400, outTok: 1200, cost: 0.095 },
      { ws: 'web-app', tier: 'cloud', provider: 'openai', model: 'gpt-4.1', inTok: 5800, outTok: 1100, cost: 0.082 },
      { ws: 'analytics', tier: 'cloud', provider: 'google', model: 'gemini-2.5-pro', inTok: 9200, outTok: 950, cost: 0.068 },
    ];
    for (let d = sampleDays - 1; d >= 0; d--) {
      const anchor = safeNow - d * DAY_MS - 20 * MINUTE_MS;
      workload.forEach((w, idx) => {
        pushRow(w.ws, w.tier, w.provider, w.model, w.inTok, w.outTok, w.cost, anchor - idx * 45 * MINUTE_MS);
      });
    }
    return rows;
  }

  if (profile === 'cloud-heavy') {
    const workload = [
      { ws: 'flagship-prod', tier: 'cloud', provider: 'anthropic', model: 'claude-opus-4', inTok: 11000, outTok: 2200, cost: 0.245 },
      { ws: 'flagship-prod', tier: 'cloud', provider: 'anthropic', model: 'claude-sonnet-4', inTok: 8500, outTok: 1600, cost: 0.142 },
      { ws: 'flagship-prod', tier: 'cloud', provider: 'openai', model: 'gpt-4.1', inTok: 9400, outTok: 1700, cost: 0.155 },
      { ws: 'research-team', tier: 'cloud', provider: 'google', model: 'gemini-2.5-pro', inTok: 14000, outTok: 1300, cost: 0.118 },
      { ws: 'research-team', tier: 'overflow', provider: 'openrouter', model: 'deepseek/deepseek-v3.2', inTok: 26000, outTok: 1100, cost: 0.032 },
      { ws: 'ops-scripts', tier: 'local', provider: 'lm-studio', model: 'qwen3.5-9b', inTok: 1500, outTok: 200, cost: 0 },
    ];
    for (let d = sampleDays - 1; d >= 0; d--) {
      const anchor = safeNow - d * DAY_MS - 15 * MINUTE_MS;
      workload.forEach((w, idx) => {
        pushRow(w.ws, w.tier, w.provider, w.model, w.inTok, w.outTok, w.cost, anchor - idx * 40 * MINUTE_MS);
      });
    }
    return rows;
  }

  // profile === 'local-first'
  const workload = [
    { ws: 'solo-dev', tier: 'local', provider: 'lm-studio', model: 'qwen3.5-9b', inTok: 2200, outTok: 240, cost: 0 },
    { ws: 'solo-dev', tier: 'local', provider: 'lm-studio', model: 'qwen3.5-9b', inTok: 1900, outTok: 210, cost: 0 },
    { ws: 'solo-dev', tier: 'local', provider: 'lm-studio', model: 'qwen3.5-9b', inTok: 1600, outTok: 190, cost: 0 },
    { ws: 'solo-dev', tier: 'local', provider: 'lm-studio', model: 'qwen3.5-9b', inTok: 2400, outTok: 230, cost: 0 },
    { ws: 'solo-dev', tier: 'local', provider: 'lm-studio', model: 'qwen3.5-9b', inTok: 1500, outTok: 180, cost: 0 },
    { ws: 'batch-jobs', tier: 'overflow', provider: 'openrouter', model: 'qwen/qwen4-35b-a3b', inTok: 19000, outTok: 540, cost: 0.012 },
    { ws: 'solo-dev', tier: 'cloud', provider: 'anthropic', model: 'claude-sonnet-4', inTok: 4200, outTok: 800, cost: 0.052 },
  ];
  for (let d = sampleDays - 1; d >= 0; d--) {
    const anchor = safeNow - d * DAY_MS - 18 * MINUTE_MS;
    workload.forEach((w, idx) => {
      pushRow(w.ws, w.tier, w.provider, w.model, w.inTok, w.outTok, w.cost, anchor - idx * 50 * MINUTE_MS);
    });
  }
  return rows;
}

/* ------------------------------------------------------------------------- */
/* Core Pure Pricing-Shock & Outage Sensitivity Engine                       */
/* ------------------------------------------------------------------------- */

function normalizeShockRow(row, pricing) {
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

  const workspace = sanitizeShockLabel(row.workspace || 'default', SHOCK_MAX_WORKSPACE_LENGTH, 'default');
  const model = sanitizeShockLabel(
    row.model || DEFAULT_MODEL_BY_TIER[tier],
    MAX_MODEL_LEN,
    DEFAULT_MODEL_BY_TIER[tier]
  );
  const provider = normalizeProviderForRow(row.provider, model, tier);

  const inputTokens = Math.round(safeNonNeg(row.inputTokens ?? row.input_tokens_est, MAX_ENTRY_TOKENS));
  const outputTokens = Math.round(safeNonNeg(row.outputTokens ?? row.output_tokens_est, MAX_ENTRY_TOKENS));
  const actualCostUsd = round6(safeNonNeg(row.actualCostUsd ?? row.actual_cost_usd, MAX_ENTRY_COST_USD));

  const rawEst = row.estimatedCloudCostUsd ?? row.estimated_cloud_cost_usd;
  let estimatedCloudCostUsd = round6(safeNonNeg(rawEst, MAX_ENTRY_COST_USD));
  if (estimatedCloudCostUsd <= 0 && (inputTokens > 0 || outputTokens > 0 || actualCostUsd > 0)) {
    const derived =
      (inputTokens * safeNonNeg(pricing.cloudInputPerM, 1e6)) / 1e6 +
      (outputTokens * safeNonNeg(pricing.cloudOutputPerM, 1e6)) / 1e6;
    estimatedCloudCostUsd = round6(Math.min(MAX_ENTRY_COST_USD, Math.max(actualCostUsd, derived)));
  }

  const derivedOverflowUsd = round6(
    Math.min(
      MAX_ENTRY_COST_USD,
      (inputTokens * safeNonNeg(pricing.overflowInputPerM, 1e6)) / 1e6 +
        (outputTokens * safeNonNeg(pricing.overflowOutputPerM, 1e6)) / 1e6
    )
  );

  const actualCostMicroUsd = clampBig(BigInt(Math.round(actualCostUsd * 1e6)), 0n, MAX_ENTRY_MICRO_BIG);
  const estimatedCloudCostMicroUsd = clampBig(
    BigInt(Math.round(estimatedCloudCostUsd * 1e6)),
    0n,
    MAX_ENTRY_MICRO_BIG
  );
  const overflowCostMicroUsd = clampBig(BigInt(Math.round(derivedOverflowUsd * 1e6)), 0n, MAX_ENTRY_MICRO_BIG);

  return {
    workspace,
    tier,
    provider,
    model,
    inputTokensBig: BigInt(inputTokens),
    outputTokensBig: BigInt(outputTokens),
    totalTokensBig: BigInt(inputTokens) + BigInt(outputTokens),
    actualCostMicroUsd,
    estimatedCloudCostMicroUsd,
    overflowCostMicroUsd,
    ts,
  };
}

function rowMatchesShockTarget(target, provider, tier) {
  if (!target) return false;
  if (target === 'all') return true;
  if (target === 'paid') return tier === 'overflow' || tier === 'cloud';
  if (target === 'cloud') return tier === 'cloud';
  if (target === 'overflow') return tier === 'overflow';
  if (target === 'local') return tier === 'local' || provider === 'local';
  return provider === target;
}

function rowMatchesOutageTarget(outageProvider, provider, tier) {
  if (!outageProvider) return false;
  if (outageProvider === 'local') return tier === 'local' || provider === 'local';
  if (outageProvider === 'openrouter') return provider === 'openrouter' || tier === 'overflow';
  return provider === outageProvider;
}

function computeDeltaPct(deltaMicroBig, baselineMicroBig) {
  if (baselineMicroBig <= 0n) {
    return deltaMicroBig > 0n ? 100 : 0;
  }
  const scaled = Number((deltaMicroBig * 10000n) / baselineMicroBig) / 100;
  if (!Number.isFinite(scaled)) return deltaMicroBig > 0n ? MAX_DELTA_PCT : 0;
  return round2(Math.max(MIN_DELTA_PCT, Math.min(MAX_DELTA_PCT, scaled)));
}

function computeRunwayDays(monthlyBudgetUsd, dailySpendUsd) {
  if (!Number.isFinite(monthlyBudgetUsd) || monthlyBudgetUsd <= 0) return null;
  if (!Number.isFinite(dailySpendUsd) || dailySpendUsd <= 0) return null;
  const days = monthlyBudgetUsd / dailySpendUsd;
  if (!Number.isFinite(days)) return null;
  return round1(Math.max(0, Math.min(MAX_RUNWAY_DAYS, days)));
}

function classifyScenarioSeverity({
  deltaPct,
  budgetImpactPct,
  breachesMonthlyBudget,
  simulatedBreachDays,
  affectedPct,
  deltaCostCents,
}) {
  if (deltaCostCents <= 0 && affectedPct < 25) return 'LOW';
  if (
    (breachesMonthlyBudget && simulatedBreachDays !== null && simulatedBreachDays <= 10) ||
    (deltaPct >= 100 && (breachesMonthlyBudget || budgetImpactPct >= 25))
  ) {
    return 'CRITICAL';
  }
  if (breachesMonthlyBudget || (deltaPct >= 40 && budgetImpactPct >= 15) || budgetImpactPct >= 40) {
    return 'HIGH';
  }
  if (
    (deltaPct >= 15 && budgetImpactPct >= 5) ||
    budgetImpactPct >= 15 ||
    (affectedPct >= 25 && deltaCostCents > 0 && budgetImpactPct >= 3)
  ) {
    return 'MEDIUM';
  }
  return 'LOW';
}

function createBucketMap() {
  const m = Object.create(null);
  m[BUCKET_META] = { size: 0, overflowed: false };
  return m;
}

function addBucket(map, key, baseReq, simReq, baseMicro, simMicro) {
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
        baselineRequests: 0,
        simulatedRequests: 0,
        baselineMicroUsd: 0n,
        simulatedMicroUsd: 0n,
      };
      map[targetKey] = b;
      if (meta && targetKey !== OTHER_BUCKET_KEY) {
        meta.size += 1;
      }
    }
  }
  b.baselineRequests += baseReq;
  b.simulatedRequests += simReq;
  b.baselineMicroUsd += baseMicro;
  b.simulatedMicroUsd += simMicro;
}

function finalizeBuckets(map, labelKey, maxItems = SHOCK_MAX_BUCKETS) {
  const meta = map[BUCKET_META];
  const all = Object.keys(map).map((k) => {
    const b = map[k];
    const baseMicro = clampBig(b.baselineMicroUsd, 0n, MAX_SAFE_CENTS_MICRO_BIG);
    const simMicro = clampBig(b.simulatedMicroUsd, 0n, MAX_SAFE_CENTS_MICRO_BIG);
    const baseCents = microBigToCentsBig(baseMicro);
    const simCents = microBigToCentsBig(simMicro);
    const deltaCents = simCents - baseCents;
    return {
      [labelKey]: b.key,
      baselineRequests: b.baselineRequests,
      simulatedRequests: b.simulatedRequests,
      requestDelta: b.simulatedRequests - b.baselineRequests,
      baselineCostCents: Number(baseCents),
      baselineCostUsd: centsBigToUsd(baseCents),
      simulatedCostCents: Number(simCents),
      simulatedCostUsd: centsBigToUsd(simCents),
      deltaCostCents: Number(deltaCents),
      deltaCostUsd: centsBigToUsd(deltaCents),
      _absDelta: deltaCents < 0n ? -deltaCents : deltaCents,
      _simMicro: simMicro,
    };
  });
  all.sort((a, b) => {
    if (b._absDelta !== a._absDelta) return b._absDelta > a._absDelta ? 1 : -1;
    if (b._simMicro !== a._simMicro) return b._simMicro > a._simMicro ? 1 : -1;
    if (b.simulatedRequests !== a.simulatedRequests) return b.simulatedRequests - a.simulatedRequests;
    return cmpStr(a[labelKey], b[labelKey]);
  });
  return {
    items: all.slice(0, maxItems).map(({ _absDelta, _simMicro, ...rest }) => rest),
    truncated: Boolean(all.length > maxItems || (meta && meta.overflowed)),
    totalCount: all.length,
  };
}

function evaluateScenario(def, rows, { effectiveDays, monthlyBudgetUsd }) {
  const effectiveDaysMilli = BigInt(Math.max(1, Math.round(effectiveDays * 1000)));
  const multBps =
    def.shockMultiplier !== null && def.shockMultiplier !== undefined
      ? BigInt(Math.round(def.shockMultiplier * 10_000))
      : null;

  let baselineMicroBig = 0n;
  let simulatedMicroBig = 0n;
  let affectedRequests = 0;

  const tierMap = createBucketMap();
  for (const t of SHOCK_TIERS) {
    tierMap[t] = {
      key: t,
      baselineRequests: 0,
      simulatedRequests: 0,
      baselineMicroUsd: 0n,
      simulatedMicroUsd: 0n,
    };
  }
  const providerMap = createBucketMap();
  const modelMap = createBucketMap();
  const transitionMap = createBucketMap();

  for (const r of rows) {
    const baseMicro = r.actualCostMicroUsd;
    let simMicro = baseMicro;
    let simTier = r.tier;
    let simProvider = r.provider;
    let simModel = r.model;
    let affected = false;

    // 1. Outage failover redistribution
    if (def.outageProvider && rowMatchesOutageTarget(def.outageProvider, r.provider, r.tier)) {
      affected = true;
      const target = Object.hasOwn(FAILOVER_TARGETS, def.outageProvider)
        ? FAILOVER_TARGETS[def.outageProvider]
        : FALLBACK_CUSTOM_OUTAGE_TARGET;
      simTier = target.tier;
      simProvider = target.provider;
      simModel = target.model;

      if (target.mode === 'cloud-baseline') {
        simMicro = r.estimatedCloudCostMicroUsd > baseMicro ? r.estimatedCloudCostMicroUsd : baseMicro;
      } else {
        const multiplied = (baseMicro * target.factorBps + 5_000n) / 10_000n;
        simMicro = multiplied > r.estimatedCloudCostMicroUsd ? multiplied : r.estimatedCloudCostMicroUsd;
      }
      simMicro = clampBig(simMicro, 0n, MAX_SHOCKED_ENTRY_MICRO_BIG);
    }

    // 2. Price multiplier shock
    if (multBps !== null && def.shockProvider && rowMatchesShockTarget(def.shockProvider, simProvider, simTier)) {
      affected = true;
      simMicro = clampBig((simMicro * multBps + 5_000n) / 10_000n, 0n, MAX_SHOCKED_ENTRY_MICRO_BIG);
    }

    // 3. Prompt cache-hit degradation shock (paid tiers)
    if (def.cacheDegradationBps > 0n && (simTier === 'overflow' || simTier === 'cloud')) {
      affected = true;
      simMicro = clampBig(
        (simMicro * def.cacheDegradationBps + 5_000n) / 10_000n,
        0n,
        MAX_SHOCKED_ENTRY_MICRO_BIG
      );
    }

    if (affected) affectedRequests += 1;

    baselineMicroBig += baseMicro;
    simulatedMicroBig += simMicro;

    // Update redistribution buckets
    addBucket(tierMap, r.tier, 1, 0, baseMicro, 0n);
    addBucket(tierMap, simTier, 0, 1, 0n, simMicro);

    addBucket(providerMap, r.provider, 1, 0, baseMicro, 0n);
    addBucket(providerMap, simProvider, 0, 1, 0n, simMicro);

    addBucket(modelMap, r.model, 1, 0, baseMicro, 0n);
    addBucket(modelMap, simModel, 0, 1, 0n, simMicro);

    if (simProvider !== r.provider || simTier !== r.tier) {
      const routeKey = `${r.provider} (${r.tier}) -> ${simProvider} (${simTier})`;
      addBucket(transitionMap, routeKey, 1, 1, baseMicro, simMicro);
    }
  }

  baselineMicroBig = clampBig(baselineMicroBig, 0n, MAX_SAFE_CENTS_MICRO_BIG);
  simulatedMicroBig = clampBig(simulatedMicroBig, 0n, MAX_SAFE_CENTS_MICRO_BIG);
  const deltaMicroBig = simulatedMicroBig - baselineMicroBig;
  const baselineCentsBig = microBigToCentsBig(baselineMicroBig);
  const simulatedCentsBig = microBigToCentsBig(simulatedMicroBig);
  const deltaCentsBig = simulatedCentsBig - baselineCentsBig;

  const projMonthlyBaseMicro = clampBig(
    (baselineMicroBig * 30_000n + effectiveDaysMilli / 2n) / effectiveDaysMilli,
    0n,
    MAX_SAFE_CENTS_MICRO_BIG
  );
  const projMonthlySimMicro = clampBig(
    (simulatedMicroBig * 30_000n + effectiveDaysMilli / 2n) / effectiveDaysMilli,
    0n,
    MAX_SAFE_CENTS_MICRO_BIG
  );
  const projMonthlyBaseCents = microBigToCentsBig(projMonthlyBaseMicro);
  const projMonthlySimCents = microBigToCentsBig(projMonthlySimMicro);
  const projMonthlyDeltaCents = projMonthlySimCents - projMonthlyBaseCents;

  const baselineCostUsd = centsBigToUsd(baselineCentsBig);
  const simulatedCostUsd = centsBigToUsd(simulatedCentsBig);
  const deltaCostUsd = centsBigToUsd(deltaCentsBig);

  const projectedMonthlyBaselineUsd = centsBigToUsd(projMonthlyBaseCents);
  const projectedMonthlySimulatedUsd = centsBigToUsd(projMonthlySimCents);
  const projectedMonthlyDeltaUsd = centsBigToUsd(projMonthlyDeltaCents);

  const deltaPct = computeDeltaPct(deltaMicroBig, baselineMicroBig);
  const budgetImpactPct =
    monthlyBudgetUsd > 0
      ? round2(
          Math.max(
            MIN_DELTA_PCT,
            Math.min(MAX_DELTA_PCT, (projectedMonthlyDeltaUsd / monthlyBudgetUsd) * 100)
          )
        )
      : 0;

  const baselineDailyUsd = effectiveDays > 0 ? microBigToUsd(baselineMicroBig) / effectiveDays : 0;
  const simulatedDailyUsd = effectiveDays > 0 ? microBigToUsd(simulatedMicroBig) / effectiveDays : 0;
  const baselineBreachDays = computeRunwayDays(monthlyBudgetUsd, baselineDailyUsd);
  const simulatedBreachDays = computeRunwayDays(monthlyBudgetUsd, simulatedDailyUsd);

  let runwayLossDays = 0;
  if (baselineBreachDays !== null && simulatedBreachDays !== null) {
    runwayLossDays = round1(Math.max(0, baselineBreachDays - simulatedBreachDays));
  } else if (baselineBreachDays === null && simulatedBreachDays !== null) {
    runwayLossDays = round1(Math.max(0, 30 - Math.min(30, simulatedBreachDays)));
  }

  const breachesMonthlyBudget =
    monthlyBudgetUsd > 0 && projectedMonthlySimulatedUsd > monthlyBudgetUsd;
  const totalRequests = rows.length;
  const affectedPct = pct(affectedRequests, totalRequests);

  const severity = classifyScenarioSeverity({
    deltaPct,
    budgetImpactPct,
    breachesMonthlyBudget,
    simulatedBreachDays,
    affectedPct,
    deltaCostCents: Number(deltaCentsBig),
  });

  const tierRedistribution = SHOCK_TIERS.map((t) => {
    const b = tierMap[t];
    const bc = microBigToCentsBig(clampBig(b.baselineMicroUsd, 0n, MAX_SAFE_CENTS_MICRO_BIG));
    const sc = microBigToCentsBig(clampBig(b.simulatedMicroUsd, 0n, MAX_SAFE_CENTS_MICRO_BIG));
    const dc = sc - bc;
    return {
      tier: t,
      baselineRequests: b.baselineRequests,
      simulatedRequests: b.simulatedRequests,
      requestDelta: b.simulatedRequests - b.baselineRequests,
      baselineCostCents: Number(bc),
      baselineCostUsd: centsBigToUsd(bc),
      simulatedCostCents: Number(sc),
      simulatedCostUsd: centsBigToUsd(sc),
      deltaCostCents: Number(dc),
      deltaCostUsd: centsBigToUsd(dc),
    };
  });

  const provRes = finalizeBuckets(providerMap, 'provider', SHOCK_MAX_BUCKETS);
  const modelRes = finalizeBuckets(modelMap, 'model', SHOCK_MAX_BUCKETS);
  const transRes = finalizeBuckets(transitionMap, 'route', 20);

  return {
    id: def.id,
    category: def.category,
    label: def.label,
    description: def.description,
    parameters: {
      shockProvider: def.shockProvider,
      shockMultiplier: def.shockMultiplier,
      outageProvider: def.outageProvider,
      cacheDegradationPct: def.cacheDegradationBps > 0n ? Number(def.cacheDegradationBps - 10_000n) / 100 : 0,
    },
    severity,
    totalRequests,
    affectedRequests,
    affectedPct,
    baselineCostMicroUsd: baselineMicroBig.toString(),
    simulatedCostMicroUsd: simulatedMicroBig.toString(),
    deltaCostMicroUsd: deltaMicroBig.toString(),
    baselineCostCents: Number(baselineCentsBig),
    simulatedCostCents: Number(simulatedCentsBig),
    deltaCostCents: Number(deltaCentsBig),
    baselineCostUsd,
    simulatedCostUsd,
    deltaCostUsd,
    deltaPct,
    projectedMonthlyBaselineCents: Number(projMonthlyBaseCents),
    projectedMonthlySimulatedCents: Number(projMonthlySimCents),
    projectedMonthlyDeltaCents: Number(projMonthlyDeltaCents),
    projectedMonthlyBaselineUsd,
    projectedMonthlySimulatedUsd,
    projectedMonthlyDeltaUsd,
    budgetImpactPct,
    monthlyBudgetUsd,
    breachesMonthlyBudget,
    baselineBreachDays,
    simulatedBreachDays,
    runwayLossDays,
    reconciliationOk: baselineCentsBig + deltaCentsBig === simulatedCentsBig,
    redistribution: {
      tiers: tierRedistribution,
      providers: provRes.items,
      providersTruncated: provRes.truncated,
      models: modelRes.items,
      modelsTruncated: modelRes.truncated,
      failoverRoutes: transRes.items,
      failoverRoutesTruncated: transRes.truncated,
    },
  };
}

function buildMitigations(scenarios, baseline, rows, { effectiveDays, monthlyBudgetUsd }) {
  const recs = [];
  const byId = Object.create(null);
  for (const s of scenarios) byId[s.id] = s;

  const scale30 = effectiveDays > 0 ? 30 / effectiveDays : 1;

  // 1. Local offline fallback mitigation (if local-offline-cloud or custom local outage has big impact)
  const localOutage = byId['local-offline-cloud'] || scenarios.find((s) => s.parameters.outageProvider === 'local');
  if (localOutage && localOutage.projectedMonthlyDeltaUsd > 0) {
    const localOverflowCostMicro = rows
      .filter((r) => r.tier === 'local')
      .reduce((acc, r) => acc + r.overflowCostMicroUsd, 0n);
    const localCloudCostMicro = rows
      .filter((r) => r.tier === 'local')
      .reduce((acc, r) => acc + r.estimatedCloudCostMicroUsd, 0n);
    const savedMicro = localCloudCostMicro > localOverflowCostMicro ? localCloudCostMicro - localOverflowCostMicro : 0n;
    const estMitigation = round2(microBigToUsd(savedMicro) * scale30);
    recs.push({
      id: 'MIT_LOCAL_OVERFLOW_BUFFER',
      priority: localOutage.severity === 'CRITICAL' || localOutage.severity === 'HIGH' ? 'HIGH' : 'MEDIUM',
      scenarioId: localOutage.id,
      title: 'Configure Tier 2 OpenRouter ZDR as local-offline fallback buffer',
      action:
        'Route Tier 1 local outages to low-cost Tier 2 OpenRouter ZDR instead of falling straight through to Tier 3 cloud pricing.',
      estimatedMitigationUsd: estMitigation,
    });
  }

  // 2. Flagship price hike mitigation
  const hike = byId['flagship-hike-50'] || byId['flagship-hike-25'] || scenarios.find((s) => s.category === 'pricing-shock');
  if (hike && hike.projectedMonthlyDeltaUsd > 0) {
    recs.push({
      id: 'MIT_FLAGSHIP_OFFLOAD',
      priority: hike.severity === 'CRITICAL' || hike.severity === 'HIGH' ? 'HIGH' : 'MEDIUM',
      scenarioId: hike.id,
      title: 'Shift routine & long-context prompts off Tier 3 flagship models',
      action:
        'Lower overflowMinChars and route summaries/drafts to Tier 1 local or Tier 2 OpenRouter to cut flagship price-hike exposure by ~40%.',
      estimatedMitigationUsd: round2(hike.projectedMonthlyDeltaUsd * 0.4),
    });
  }

  // 3. Single-provider concentration risk
  const topProv = baseline.topProviders[0];
  if (topProv && baseline.totalRequests > 0 && topProv.requestSharePct >= 50 && topProv.provider !== 'local') {
    const worstOutage = scenarios
      .filter((s) => s.category === 'provider-outage' && s.parameters.outageProvider === topProv.provider)
      .sort((a, b) => b.projectedMonthlyDeltaCents - a.projectedMonthlyDeltaCents)[0];
    recs.push({
      id: 'MIT_MULTI_PROVIDER_DIVERSIFY',
      priority: topProv.requestSharePct >= 75 ? 'HIGH' : 'MEDIUM',
      scenarioId: worstOutage ? worstOutage.id : scenarios[0]?.id || 'all',
      title: `Reduce ${sanitizeShockLabel(topProv.provider, 40, 'provider')} single-provider concentration (${topProv.requestSharePct.toFixed(1)}% of traffic)`,
      action:
        'Pre-configure secondary provider failover keys and health checks so single-provider outages do not trigger unbudgeted fallback spikes.',
      estimatedMitigationUsd: worstOutage ? round2(worstOutage.projectedMonthlyDeltaUsd * 0.5) : 0,
    });
  }

  // 4. Prompt cache degradation mitigation
  const cacheShock = byId['cache-degradation'];
  if (cacheShock && cacheShock.projectedMonthlyDeltaUsd > 0) {
    recs.push({
      id: 'MIT_CACHE_PREFIX_STABILITY',
      priority: cacheShock.severity === 'HIGH' || cacheShock.severity === 'CRITICAL' ? 'HIGH' : 'MEDIUM',
      scenarioId: cacheShock.id,
      title: 'Stabilize prompt prefixes & enable explicit prompt-caching breakpoints',
      action:
        'Keep system prompts and tool schemas static at the start of requests to preserve prompt cache hit rates and avoid +35% token inflation.',
      estimatedMitigationUsd: round2(cacheShock.projectedMonthlyDeltaUsd * 0.65),
    });
  }

  // 5. Budget breach circuit-breaker recommendation
  const breaching = scenarios.filter((s) => s.breachesMonthlyBudget);
  if (breaching.length > 0) {
    const worstBreach = breaching.reduce((a, b) =>
      b.projectedMonthlySimulatedCents > a.projectedMonthlySimulatedCents ? b : a
    );
    const excessUsd = round2(Math.max(0, worstBreach.projectedMonthlySimulatedUsd - monthlyBudgetUsd));
    recs.push({
      id: 'MIT_HARD_BUDGET_CAP',
      priority: 'CRITICAL',
      scenarioId: worstBreach.id,
      title: `Enforce hard monthly budget cap ($${monthlyBudgetUsd.toFixed(2)}) with autoDowngradeToLocal`,
      action:
        'Enable autoDowngradeToLocal: true and configure budget alert webhooks at 80% utilization to prevent shock-driven budget overruns.',
      estimatedMitigationUsd: excessUsd,
    });
  }

  if (recs.length === 0) {
    recs.push({
      id: 'MIT_MAINTAIN_POSTURE',
      priority: 'LOW',
      scenarioId: scenarios[0]?.id || 'all',
      title: 'Maintain current 3-tier routing & multi-provider resilience posture',
      action:
        'Simulated pricing shocks and provider outages remain within monthly budget headroom. Re-run sensitivity checks as traffic scales.',
      estimatedMitigationUsd: 0,
    });
  }

  const prioOrder = Object.assign(Object.create(null), { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 });
  recs.sort((a, b) => {
    const pa = Object.hasOwn(prioOrder, a.priority) ? prioOrder[a.priority] : 9;
    const pb = Object.hasOwn(prioOrder, b.priority) ? prioOrder[b.priority] : 9;
    if (pa !== pb) return pa - pb;
    if (b.estimatedMitigationUsd !== a.estimatedMitigationUsd) {
      return b.estimatedMitigationUsd - a.estimatedMitigationUsd;
    }
    return cmpStr(a.id, b.id);
  });

  return recs.slice(0, 8);
}

/**
 * Pure, deterministic, zero-dependency LLM Pricing-Shock & Provider-Outage Sensitivity Engine.
 */
export function computePricingShock({
  rows = [],
  days,
  window: windowVal,
  since,
  until,
  profile = SHOCK_DEFAULT_PROFILE,
  workspace = null,
  scenario,
  shockProvider,
  shockMultiplier,
  outageProvider,
  monthlyBudgetUsd,
  budget = null,
  nowMs = Date.now(),
  truncated = false,
  appVersion = '',
} = {}) {
  const opts = normalizeShockOptions({
    days,
    window: windowVal,
    since,
    until,
    profile,
    workspace,
    scenario,
    shockProvider,
    shockMultiplier,
    outageProvider,
    monthlyBudgetUsd,
  });

  const safeAppVersion = sanitizeShockLabel(appVersion || '3.3.0', 32, '3.3.0');
  const safeWsFilter = opts.workspace
    ? sanitizeShockLabel(opts.workspace, SHOCK_MAX_WORKSPACE_LENGTH, 'all')
    : 'all';
  const wsFilterLower = opts.workspace ? opts.workspace.toLowerCase() : null;
  const wsFilterSanitizedLower = opts.workspace ? safeWsFilter.toLowerCase() : null;

  const nowTs = resolveSafeNowMs(nowMs, opts.days);
  const untilTs = opts.untilMs !== null ? opts.untilMs : nowTs;
  const sinceTs = opts.sinceMs !== null ? opts.sinceMs : untilTs - opts.days * DAY_MS;
  if (sinceTs > untilTs) {
    throw badRequest('since must be earlier than or equal to until');
  }
  if (untilTs - sinceTs > SHOCK_MAX_SPAN_DAYS * DAY_MS) {
    throw badRequest(`time range between since and until must not exceed ${SHOCK_MAX_SPAN_DAYS} days`);
  }
  const effectiveDays = Math.max(1 / 24, (untilTs - sinceTs) / DAY_MS);

  const pricing = {
    ...DEFAULT_BUDGET,
    ...(budget && typeof budget === 'object' ? budget : {}),
  };

  const resolvedMonthlyBudgetUsd =
    opts.monthlyBudgetUsd !== null
      ? opts.monthlyBudgetUsd
      : safeNonNeg(pricing.monthlyCapUsd, SHOCK_MAX_BUDGET_USD) > 0
        ? round2(safeNonNeg(pricing.monthlyCapUsd, SHOCK_MAX_BUDGET_USD))
        : DEFAULT_BUDGET.monthlyCapUsd;

  const sourceRows =
    opts.profile === 'ledger'
      ? Array.isArray(rows)
        ? rows
        : []
      : generateSyntheticShockRows(opts.profile, {
          days: Math.max(1, Math.min(SHOCK_MAX_DAYS, Math.ceil(effectiveDays))),
          nowMs: untilTs,
        });

  const boundedInput = sourceRows.length > SHOCK_MAX_ROWS ? sourceRows.slice(0, SHOCK_MAX_ROWS) : sourceRows;
  const rowsTruncated = Boolean(truncated || sourceRows.length > SHOCK_MAX_ROWS);

  const filteredRows = [];
  let baselineMicroBig = 0n;
  let totalInputTokensBig = 0n;
  let totalOutputTokensBig = 0n;
  const baseTierCounts = Object.assign(Object.create(null), { local: 0, overflow: 0, cloud: 0 });
  const baseTierMicro = Object.assign(Object.create(null), { local: 0n, overflow: 0n, cloud: 0n });
  const baseProviderAcc = createBucketMap();

  for (const rawRow of boundedInput) {
    const r = normalizeShockRow(rawRow, pricing);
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
    filteredRows.push(r);
    baselineMicroBig += r.actualCostMicroUsd;
    totalInputTokensBig += r.inputTokensBig;
    totalOutputTokensBig += r.outputTokensBig;
    baseTierCounts[r.tier] += 1;
    baseTierMicro[r.tier] += r.actualCostMicroUsd;
    addBucket(baseProviderAcc, r.provider, 1, 1, r.actualCostMicroUsd, r.actualCostMicroUsd);
  }

  baselineMicroBig = clampBig(baselineMicroBig, 0n, MAX_SAFE_CENTS_MICRO_BIG);
  const effectiveDaysMilli = BigInt(Math.max(1, Math.round(effectiveDays * 1000)));
  const baselineCentsBig = microBigToCentsBig(baselineMicroBig);
  const projMonthlyBaseMicro = clampBig(
    (baselineMicroBig * 30_000n + effectiveDaysMilli / 2n) / effectiveDaysMilli,
    0n,
    MAX_SAFE_CENTS_MICRO_BIG
  );
  const projMonthlyBaseCents = microBigToCentsBig(projMonthlyBaseMicro);
  const baselineDailyUsd = effectiveDays > 0 ? microBigToUsd(baselineMicroBig) / effectiveDays : 0;

  const topProvidersRaw = Object.keys(baseProviderAcc).map((p) => {
    const b = baseProviderAcc[p];
    const c = microBigToCentsBig(clampBig(b.baselineMicroUsd, 0n, MAX_SAFE_CENTS_MICRO_BIG));
    return {
      provider: p,
      requests: b.baselineRequests,
      requestSharePct: pct(b.baselineRequests, filteredRows.length),
      spendCents: Number(c),
      spendUsd: centsBigToUsd(c),
      spendSharePct: pct(Number(c), Number(baselineCentsBig)),
    };
  });
  topProvidersRaw.sort((a, b) => {
    if (b.spendCents !== a.spendCents) return b.spendCents - a.spendCents;
    if (b.requests !== a.requests) return b.requests - a.requests;
    return cmpStr(a.provider, b.provider);
  });

  const baseline = {
    totalRequests: filteredRows.length,
    inputTokens: Number(totalInputTokensBig),
    outputTokens: Number(totalOutputTokensBig),
    totalTokens: Number(totalInputTokensBig + totalOutputTokensBig),
    costMicroUsd: baselineMicroBig.toString(),
    costCents: Number(baselineCentsBig),
    costUsd: centsBigToUsd(baselineCentsBig),
    projectedMonthlyCostCents: Number(projMonthlyBaseCents),
    projectedMonthlyCostUsd: centsBigToUsd(projMonthlyBaseCents),
    dailyBurnUsd: round2(baselineDailyUsd),
    monthlyBudgetUsd: resolvedMonthlyBudgetUsd,
    breachDays: computeRunwayDays(resolvedMonthlyBudgetUsd, baselineDailyUsd),
    tiers: {
      local: {
        requests: baseTierCounts.local,
        spendUsd: centsBigToUsd(microBigToCentsBig(clampBig(baseTierMicro.local, 0n, MAX_SAFE_CENTS_MICRO_BIG))),
      },
      overflow: {
        requests: baseTierCounts.overflow,
        spendUsd: centsBigToUsd(microBigToCentsBig(clampBig(baseTierMicro.overflow, 0n, MAX_SAFE_CENTS_MICRO_BIG))),
      },
      cloud: {
        requests: baseTierCounts.cloud,
        spendUsd: centsBigToUsd(microBigToCentsBig(clampBig(baseTierMicro.cloud, 0n, MAX_SAFE_CENTS_MICRO_BIG))),
      },
    },
    topProviders: topProvidersRaw.slice(0, SHOCK_MAX_BUCKETS),
    providersTruncated: Boolean(
      topProvidersRaw.length > SHOCK_MAX_BUCKETS ||
        (baseProviderAcc[BUCKET_META] && baseProviderAcc[BUCKET_META].overflowed)
    ),
  };

  // Build list of scenarios to evaluate
  const defsToRun = [];
  if (opts.scenario === 'all') {
    for (const id of SHOCK_BUILTIN_SCENARIOS) {
      defsToRun.push(BUILTIN_SCENARIO_DEFS[id]);
    }
  } else if (opts.scenario === 'custom') {
    const parts = [];
    if (opts.shockProvider && opts.shockMultiplier !== null) {
      parts.push(`${opts.shockProvider} x${opts.shockMultiplier}`);
    }
    if (opts.outageProvider) {
      parts.push(`${opts.outageProvider} outage`);
    }
    defsToRun.push({
      id: 'custom',
      category: opts.outageProvider && !opts.shockMultiplier ? 'provider-outage' : 'custom-shock',
      label: `Custom Shock (${parts.join(' + ')})`,
      description: `User-configured sensitivity scenario: ${parts.join(', ')}.`,
      shockProvider: opts.shockProvider,
      shockMultiplier: opts.shockMultiplier,
      outageProvider: opts.outageProvider,
      cacheDegradationBps: 0n,
    });
  } else {
    defsToRun.push(BUILTIN_SCENARIO_DEFS[opts.scenario]);
  }

  const scenarios = defsToRun.map((def) =>
    evaluateScenario(def, filteredRows, {
      effectiveDays,
      monthlyBudgetUsd: resolvedMonthlyBudgetUsd,
    })
  );

  // Determine worst-case scenario & overall resilience grade
  let worstCase = scenarios[0] || null;
  let criticalCount = 0;
  let highCount = 0;
  let mediumCount = 0;
  let lowCount = 0;
  let breachingCount = 0;
  let shortestBreachDays = null;
  let allReconciled = true;

  for (const s of scenarios) {
    if (!s.reconciliationOk) allReconciled = false;
    if (s.severity === 'CRITICAL') criticalCount++;
    else if (s.severity === 'HIGH') highCount++;
    else if (s.severity === 'MEDIUM') mediumCount++;
    else lowCount++;
    if (s.breachesMonthlyBudget) breachingCount++;
    if (s.simulatedBreachDays !== null) {
      shortestBreachDays =
        shortestBreachDays === null ? s.simulatedBreachDays : Math.min(shortestBreachDays, s.simulatedBreachDays);
    }
    if (
      worstCase &&
      (s.projectedMonthlyDeltaCents > worstCase.projectedMonthlyDeltaCents ||
        (s.projectedMonthlyDeltaCents === worstCase.projectedMonthlyDeltaCents &&
          SEVERITY_RANK[s.severity] > SEVERITY_RANK[worstCase.severity]))
    ) {
      worstCase = s;
    }
  }

  // Risk score 0..100 & Resilience Grade
  let riskScore = 0;
  if (worstCase) {
    const sevWeight = criticalCount * 35 + highCount * 20 + mediumCount * 8;
    const budgetWeight = worstCase.breachesMonthlyBudget
      ? 35
      : Math.min(30, Math.max(0, worstCase.budgetImpactPct * 0.6));
    const deltaWeight =
      worstCase.breachesMonthlyBudget || worstCase.budgetImpactPct >= 5
        ? Math.min(30, Math.max(0, worstCase.deltaPct * 0.3))
        : Math.min(10, Math.max(0, worstCase.budgetImpactPct * 2));
    riskScore = Math.max(0, Math.min(100, Math.round(sevWeight * 0.4 + budgetWeight + deltaWeight)));
  }

  let resilienceGrade = 'RESILIENT';
  if (criticalCount > 0 || (breachingCount >= 2 && highCount >= 2) || riskScore >= 65) {
    resilienceGrade = 'VULNERABLE';
  } else if (highCount > 0 || breachingCount > 0 || mediumCount >= 2 || riskScore >= 30) {
    resilienceGrade = 'ELEVATED';
  }

  const mitigations = buildMitigations(scenarios, baseline, filteredRows, {
    effectiveDays,
    monthlyBudgetUsd: resolvedMonthlyBudgetUsd,
  });

  const summary = {
    scenarioCount: scenarios.length,
    resilienceGrade,
    riskScore,
    reconciliationOk: allReconciled,
    severityCounts: {
      CRITICAL: criticalCount,
      HIGH: highCount,
      MEDIUM: mediumCount,
      LOW: lowCount,
    },
    breachingScenarioCount: breachingCount,
    shortestBreachDays,
    worstCaseScenarioId: worstCase ? worstCase.id : null,
    worstCaseLabel: worstCase ? worstCase.label : 'None',
    worstCaseSeverity: worstCase ? worstCase.severity : 'LOW',
    worstCaseDeltaCents: worstCase ? worstCase.deltaCostCents : 0,
    worstCaseDeltaUsd: worstCase ? worstCase.deltaCostUsd : 0,
    worstCaseDeltaPct: worstCase ? worstCase.deltaPct : 0,
    worstCaseMonthlyDeltaUsd: worstCase ? worstCase.projectedMonthlyDeltaUsd : 0,
    worstCaseMonthlySimulatedUsd: worstCase ? worstCase.projectedMonthlySimulatedUsd : 0,
    worstCaseBudgetImpactPct: worstCase ? worstCase.budgetImpactPct : 0,
    worstCaseAffectedRequests: worstCase ? worstCase.affectedRequests : 0,
  };

  return {
    format: SHOCK_FORMAT,
    schemaVersion: SHOCK_SCHEMA_VERSION,
    generatedAt: new Date(nowTs).toISOString(),
    appVersion: safeAppVersion,
    days: round2(effectiveDays),
    profile: opts.profile,
    workspace: safeWsFilter,
    scenario: opts.scenario,
    customOverrides: {
      shockProvider: opts.shockProvider,
      shockMultiplier: opts.shockMultiplier,
      outageProvider: opts.outageProvider,
    },
    monthlyBudgetUsd: resolvedMonthlyBudgetUsd,
    window: {
      since: new Date(sinceTs).toISOString(),
      until: new Date(untilTs).toISOString(),
    },
    rowsTruncated,
    baseline,
    summary,
    scenarios,
    mitigations,
  };
}

/* ------------------------------------------------------------------------- */
/* Read-Only SQLite & Hub Loader                                             */
/* ------------------------------------------------------------------------- */

function readShockBudgetFromSqlite(db) {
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

function readShockRowsFromSqlite(db, sinceIso, untilIso) {
  let prevQueryOnly = 0;
  try {
    const row = db.prepare('PRAGMA query_only;').get();
    prevQueryOnly = Number(row && (row.query_only ?? Object.values(row)[0])) || 0;
  } catch {
    prevQueryOnly = 0;
  }
  db.exec('PRAGMA query_only = ON;');
  try {
    const budget = readShockBudgetFromSqlite(db);
    let raw = [];
    try {
      const cols = new Set(db.prepare('PRAGMA table_info(savings_ledger);').all().map((c) => c.name));
      const selCols = [
        'workspace',
        'tier',
        cols.has('provider') ? 'provider' : "'' AS provider",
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
        .all(sinceIso, untilIso, SHOCK_MAX_ROWS + 1);
    } catch {
      raw = [];
    }
    const truncated = raw.length > SHOCK_MAX_ROWS;
    const rows = raw
      .slice(0, SHOCK_MAX_ROWS)
      .reverse()
      .map((r) => ({
        workspace: r.workspace,
        tier: r.tier,
        provider: r.provider,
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
 * Build the v3.3.0 Pricing-Shock & Provider-Outage report from an AgentRelay hub,
 * raw SQLite DatabaseSync, SQLite file path (opened read-only), or `null` (for synthetic profiles).
 */
export function buildPricingShockReport(source, options = {}, { now = () => Date.now() } = {}) {
  const opts = normalizeShockOptions(options);
  const { appVersion = '' } = options || {};
  const nowMs = resolveSafeNowMs(now(), opts.days);
  const untilMs = opts.untilMs !== null ? opts.untilMs : nowMs;
  const sinceMs = opts.sinceMs !== null ? opts.sinceMs : untilMs - opts.days * DAY_MS;
  if (sinceMs > untilMs) {
    throw badRequest('since must be earlier than or equal to until');
  }
  if (untilMs - sinceMs > SHOCK_MAX_SPAN_DAYS * DAY_MS) {
    throw badRequest(`time range between since and until must not exceed ${SHOCK_MAX_SPAN_DAYS} days`);
  }

  if (opts.profile !== 'ledger') {
    const budget = source && typeof source.getBudget === 'function' ? source.getBudget() : null;
    return computePricingShock({
      ...options,
      rows: [],
      budget,
      nowMs,
      truncated: false,
      appVersion,
    });
  }

  if (source && typeof source.getLedgerCompareRows === 'function') {
    const spanDaysFromNow = Math.max(
      opts.days,
      Math.min(3650, Math.ceil(Math.max(0, nowMs - sinceMs) / DAY_MS) + 1)
    );
    const snap = source.getLedgerCompareRows({ days: spanDaysFromNow, limit: SHOCK_MAX_ROWS });
    const budget = typeof source.getBudget === 'function' ? source.getBudget() : snap.pricing || null;
    return computePricingShock({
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
    const data = readShockRowsFromSqlite(source, sinceIso, untilIso);
    return computePricingShock({ ...options, ...data, nowMs, appVersion });
  }

  if (typeof source === 'string' && source.trim()) {
    const trimmedPath = source.trim();
    if (trimmedPath !== ':memory:') {
      if (SHOCK_CONTROL_CHARS_RE.test(trimmedPath)) {
        throw new Error('Database path must be a valid printable file path');
      }
      const openFlags =
        fs.constants.O_RDONLY |
        (fs.constants.O_NOFOLLOW || 0) |
        (fs.constants.O_NONBLOCK || 0);
      let fd;
      try {
        fd = fs.openSync(trimmedPath, openFlags);
      } catch (err) {
        if (err && err.code === 'ENOENT') {
          throw new Error('Database file not found');
        }
        if (err && err.code === 'ELOOP') {
          throw new Error('Refusing to open symlink as database file');
        }
        throw new Error(`Unable to open database file (${err?.code || 'ERR'})`);
      }
      try {
        if (!fs.fstatSync(fd).isFile()) {
          throw new Error('Refusing to open non-regular file as database');
        }
      } finally {
        fs.closeSync(fd);
      }
    }
    const sinceIso = new Date(sinceMs).toISOString();
    const untilIso = new Date(untilMs).toISOString();
    const db = new DatabaseSync(trimmedPath, { readOnly: true });
    try {
      const data = readShockRowsFromSqlite(db, sinceIso, untilIso);
      return computePricingShock({ ...options, ...data, nowMs, appVersion });
    } finally {
      db.close();
    }
  }

  throw new Error('Pricing-shock ledger report requires an AgentRelay hub, a SQLite database, or a SQLite path');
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

const fmtSignedUsd = (n, dp = 2) => {
  const v = finiteNum(n);
  const clamped = Math.max(-MAX_TOTAL_COST_USD, Math.min(MAX_TOTAL_COST_USD, v));
  const sign = clamped > 0 ? '+' : clamped < 0 ? '-' : '+';
  return `${sign}$${Math.abs(clamped).toFixed(dp)}`;
};

const fmtSignedPct = (n) => {
  const v = Math.max(MIN_DELTA_PCT, Math.min(MAX_DELTA_PCT, finiteNum(n)));
  return `${v >= 0 ? '+' : ''}${v.toFixed(1)}%`;
};

const fmtRunway = (d) => {
  if (d === null || d === undefined || !Number.isFinite(Number(d))) return 'No breach';
  const clamped = Math.max(0, Math.min(MAX_RUNWAY_DAYS, Number(d)));
  return `${clamped.toFixed(1)}d`;
};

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

function safeScenarios(report) {
  if (!report || !Array.isArray(report.scenarios)) return [];
  return report.scenarios
    .filter((s) => s && typeof s === 'object' && !Array.isArray(s))
    .slice(0, 32);
}

function safeMitigations(report) {
  if (!report || !Array.isArray(report.mitigations)) return [];
  return report.mitigations
    .filter((m) => m && typeof m === 'object' && !Array.isArray(m))
    .slice(0, 16);
}

/**
 * Formula-injection safe CSV cell sanitizer.
 * Normalizes whitespace delimiters, runs `cleanSecretSafe()`, neutralizes any cell starting with
 * `=`, `+`, `-`, `@`, `\t`, `\r` (including leading whitespace/full-width triggers) with a leading `'`,
 * and RFC 4180 quotes strings.
 */
export function sanitizeShockCsvCell(value) {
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

export function formatShockText(report) {
  const r = report && typeof report === 'object' ? report : computePricingShock();
  const b = r.baseline && typeof r.baseline === 'object' ? r.baseline : {};
  const s = r.summary && typeof r.summary === 'object' ? r.summary : {};
  const scens = safeScenarios(r);
  const mits = safeMitigations(r);

  const lines = [
    'AgentRelay LLM Pricing-Shock & Provider-Outage Sensitivity Report',
    `Profile: ${safeText(r.profile || SHOCK_DEFAULT_PROFILE)} | Window: ${round2(r.days || SHOCK_DEFAULT_DAYS)}d | Workspace: ${safeText(r.workspace || 'all')} | Budget: ${fmtUsd(r.monthlyBudgetUsd)}/mo`,
    `Resilience Grade: ${safeText(s.resilienceGrade || 'RESILIENT')} (Risk Score ${Math.max(0, Math.min(100, Math.round(finiteNum(s.riskScore))))}/100) | Reconciliation: ${s.reconciliationOk ? 'PENNY EXACT' : 'MISMATCH'}`,
    `Baseline: ${Math.max(0, Math.round(finiteNum(b.totalRequests)))} reqs | Window Spend ${fmtUsd(b.costUsd)} | Projected 30d ${fmtUsd(b.projectedMonthlyCostUsd)} | Runway ${fmtRunway(b.breachDays)}`,
    `Worst Case: ${safeText(s.worstCaseLabel || 'None')} (${safeText(s.worstCaseSeverity || 'LOW')}) | 30d Delta ${fmtSignedUsd(s.worstCaseMonthlyDeltaUsd)} (${fmtSignedPct(s.worstCaseDeltaPct)}) | Budget Impact ${fmtSignedPct(s.worstCaseBudgetImpactPct)}`,
    '',
    'Scenario Stress Matrix:',
  ];

  if (!scens.length) {
    lines.push('  (no scenarios evaluated)');
  } else {
    for (const sc of scens) {
      lines.push(
        `  - [${safeText(sc.severity || 'LOW')}] ${safeText(sc.id || 'scenario')} (${safeText(sc.label || '')}): ` +
          `window ${fmtUsd(sc.baselineCostUsd)} -> ${fmtUsd(sc.simulatedCostUsd)} (${fmtSignedUsd(sc.deltaCostUsd)}, ${fmtSignedPct(sc.deltaPct)}) | ` +
          `30d ${fmtUsd(sc.projectedMonthlySimulatedUsd)} (${fmtSignedPct(sc.budgetImpactPct)} budget) | ` +
          `affected ${Math.max(0, Math.round(finiteNum(sc.affectedRequests)))}/${Math.max(0, Math.round(finiteNum(sc.totalRequests)))} | ` +
          `runway ${fmtRunway(sc.simulatedBreachDays)}`
      );
    }
  }

  if (mits.length) {
    lines.push('');
    lines.push('Actionable Mitigations:');
    for (const m of mits) {
      lines.push(
        `  - [${safeText(m.priority || 'LOW')}] ${safeText(m.title || '')} (est. mitigation ${fmtUsd(m.estimatedMitigationUsd)}/mo): ${safeText(m.action || '')}`
      );
    }
  }

  return `${lines.join('\n')}\n`;
}

export function formatShockJson(report) {
  const r = report && typeof report === 'object' ? report : computePricingShock();
  return `${JSON.stringify(r, (_k, v) => (typeof v === 'string' ? cleanSecretSafe(v) : v), 2)}\n`;
}

export const SHOCK_CSV_COLUMNS = Object.freeze([
  'scenario_id',
  'category',
  'label',
  'severity',
  'total_requests',
  'affected_requests',
  'affected_pct',
  'baseline_cost_usd',
  'simulated_cost_usd',
  'delta_cost_usd',
  'delta_pct',
  'projected_monthly_baseline_usd',
  'projected_monthly_simulated_usd',
  'projected_monthly_delta_usd',
  'monthly_budget_usd',
  'budget_impact_pct',
  'breaches_monthly_budget',
  'baseline_breach_days',
  'simulated_breach_days',
  'runway_loss_days',
  'workspace',
  'profile',
]);

export function formatShockCsv(report) {
  const r = report && typeof report === 'object' ? report : computePricingShock();
  const scens = safeScenarios(r);
  const lines = [SHOCK_CSV_COLUMNS.map((h) => sanitizeShockCsvCell(h)).join(',')];
  for (const sc of scens) {
    const row = [
      String(sc.id ?? ''),
      String(sc.category ?? ''),
      String(sc.label ?? ''),
      String(sc.severity ?? 'LOW'),
      Math.max(0, Math.round(finiteNum(sc.totalRequests))),
      Math.max(0, Math.round(finiteNum(sc.affectedRequests))),
      round2(safeNonNeg(sc.affectedPct, 100)),
      round2(safeNonNeg(sc.baselineCostUsd, MAX_TOTAL_COST_USD)),
      round2(safeNonNeg(sc.simulatedCostUsd, MAX_TOTAL_COST_USD)),
      round2(Math.max(-MAX_TOTAL_COST_USD, Math.min(MAX_TOTAL_COST_USD, finiteNum(sc.deltaCostUsd)))),
      round2(Math.max(MIN_DELTA_PCT, Math.min(MAX_DELTA_PCT, finiteNum(sc.deltaPct)))),
      round2(safeNonNeg(sc.projectedMonthlyBaselineUsd, MAX_TOTAL_COST_USD)),
      round2(safeNonNeg(sc.projectedMonthlySimulatedUsd, MAX_TOTAL_COST_USD)),
      round2(Math.max(-MAX_TOTAL_COST_USD, Math.min(MAX_TOTAL_COST_USD, finiteNum(sc.projectedMonthlyDeltaUsd)))),
      round2(safeNonNeg(sc.monthlyBudgetUsd ?? r.monthlyBudgetUsd, SHOCK_MAX_BUDGET_USD)),
      round2(Math.max(MIN_DELTA_PCT, Math.min(MAX_DELTA_PCT, finiteNum(sc.budgetImpactPct)))),
      Boolean(sc.breachesMonthlyBudget),
      sc.baselineBreachDays === null || sc.baselineBreachDays === undefined
        ? ''
        : round1(safeNonNeg(sc.baselineBreachDays, MAX_RUNWAY_DAYS)),
      sc.simulatedBreachDays === null || sc.simulatedBreachDays === undefined
        ? ''
        : round1(safeNonNeg(sc.simulatedBreachDays, MAX_RUNWAY_DAYS)),
      round1(safeNonNeg(sc.runwayLossDays, MAX_RUNWAY_DAYS)),
      String(r.workspace ?? 'all'),
      String(r.profile ?? SHOCK_DEFAULT_PROFILE),
    ];
    lines.push(row.map(sanitizeShockCsvCell).join(','));
  }
  return `${lines.join('\r\n')}\r\n`;
}

export function formatShockMarkdown(report) {
  const r = report && typeof report === 'object' ? report : computePricingShock();
  const b = r.baseline && typeof r.baseline === 'object' ? r.baseline : {};
  const s = r.summary && typeof r.summary === 'object' ? r.summary : {};
  const scens = safeScenarios(r);
  const mits = safeMitigations(r);

  const lines = [
    '# AgentRelay LLM Pricing-Shock & Provider-Outage Sensitivity Report',
    '',
    `- **Profile:** ${safeMdCode(r.profile || SHOCK_DEFAULT_PROFILE)} | **Window:** ${round2(r.days || SHOCK_DEFAULT_DAYS)}d | **Workspace:** ${safeMdCode(r.workspace || 'all')} | **Monthly Budget:** **${fmtUsd(r.monthlyBudgetUsd)}**`,
    `- **Resilience Grade:** **${safeMd(s.resilienceGrade || 'RESILIENT')}** (Risk Score \`${Math.max(0, Math.min(100, Math.round(finiteNum(s.riskScore))))}/100\`) | **Reconciliation:** ${s.reconciliationOk ? 'PENNY EXACT (`$0.00` drift)' : 'MISMATCH'}`,
    `- **Baseline:** ${Math.max(0, Math.round(finiteNum(b.totalRequests)))} requests | Window Spend **${fmtUsd(b.costUsd)}** | Projected 30d **${fmtUsd(b.projectedMonthlyCostUsd)}** | Runway **${fmtRunway(b.breachDays)}**`,
    `- **Worst-Case Shock:** **${safeMd(s.worstCaseLabel || 'None')}** (${safeMdCode(s.worstCaseSeverity || 'LOW')}) -> 30d Delta **${fmtSignedUsd(s.worstCaseMonthlyDeltaUsd)}** (${fmtSignedPct(s.worstCaseDeltaPct)}), Budget Impact **${fmtSignedPct(s.worstCaseBudgetImpactPct)}**`,
    '',
    '## Scenario Stress Matrix',
    '',
    '| Scenario | Severity | Affected Reqs | Window Spend (Base -> Sim) | Window Delta | 30d Projected | Budget Impact | Runway |',
    '|---|---|---:|---:|---:|---:|---:|---:|',
  ];

  if (!scens.length) {
    lines.push('| _No scenarios_ | LOW | 0 | $0.00 -> $0.00 | +$0.00 (+0.0%) | $0.00 | +0.0% | No breach |');
  } else {
    for (const sc of scens) {
      lines.push(
        `| **${safeMd(sc.label || sc.id || 'scenario')}** (${safeMdCode(sc.id || 'scenario')}) | ${safeMdCode(sc.severity || 'LOW')} | ${Math.max(0, Math.round(finiteNum(sc.affectedRequests)))} (${round2(safeNonNeg(sc.affectedPct, 100)).toFixed(1)}%) | ${fmtUsd(sc.baselineCostUsd)} -> ${fmtUsd(sc.simulatedCostUsd)} | **${fmtSignedUsd(sc.deltaCostUsd)}** (${fmtSignedPct(sc.deltaPct)}) | ${fmtUsd(sc.projectedMonthlySimulatedUsd)} | ${fmtSignedPct(sc.budgetImpactPct)} | ${fmtRunway(sc.simulatedBreachDays)} |`
      );
    }
  }

  if (mits.length) {
    lines.push('');
    lines.push('## Actionable Mitigation Recommendations');
    lines.push('');
    for (const m of mits) {
      lines.push(
        `- **[${safeMd(m.priority || 'LOW')}] ${safeMd(m.title || '')}** _(est. mitigation: ${fmtUsd(m.estimatedMitigationUsd)}/mo)_: ${safeMd(m.action || '')}`
      );
    }
  }

  return `${lines.join('\n')}\n`;
}

/* ------------------------------------------------------------------------- */
/* Standalone Airgapped Dark-Mode Executive SVG HTML Report                  */
/* ------------------------------------------------------------------------- */

export const SHOCK_HTML_CSS = `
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
.svg-budget { stroke: #f87171; stroke-width: 1.8; stroke-dasharray: 6 4; }
.svg-label { fill: #94a3b8; font-family: ui-monospace, "SFMono-Regular", Menlo, Consolas, monospace; font-size: 11px; }
.svg-val { fill: #e2e8f0; font-family: ui-monospace, "SFMono-Regular", Menlo, Consolas, monospace; font-size: 10.5px; font-weight: 700; }
.bar-base { fill: #38bdf8; fill-opacity: 0.88; }
.bar-low { fill: #34d399; fill-opacity: 0.9; }
.bar-medium { fill: #818cf8; fill-opacity: 0.9; }
.bar-high { fill: #fbbf24; fill-opacity: 0.92; }
.bar-critical { fill: #f87171; fill-opacity: 0.92; }
.legend { display: flex; gap: 14px; flex-wrap: wrap; margin-top: 8px; font-size: 12px; color: var(--muted); }
.leg-item { display: inline-flex; align-items: center; gap: 6px; }
.leg-swatch { display: inline-block; width: 10px; height: 10px; border-radius: 2px; }
.sw-base { background: #38bdf8; }
.sw-low { background: #34d399; }
.sw-med { background: #818cf8; }
.sw-high { background: #fbbf24; }
.sw-crit { background: #f87171; }
table { width: 100%; border-collapse: collapse; margin-top: 10px; font-size: 13px; }
th, td { border-bottom: 1px solid var(--line); padding: 7px 8px; text-align: left; vertical-align: top; }
th { color: var(--muted); font-weight: 600; font-size: 12px; text-transform: uppercase; letter-spacing: 0.04em; }
td.num, th.num { text-align: right; font-family: var(--mono); white-space: nowrap; }
.mono { font-family: var(--mono); font-size: 12px; }
.sub { display: block; color: var(--muted); font-size: 12px; margin-top: 2px; }
ul.mit-list { list-style: none; padding: 0; margin: 8px 0 0; display: grid; gap: 8px; }
ul.mit-list li { background: var(--surface-2); border: 1px solid var(--line); border-radius: 8px; padding: 10px 12px; }
footer { color: var(--muted); font-size: 12px; text-align: center; margin-top: 20px; }
@media print {
  :root { color-scheme: light; --bg: #ffffff; --surface: #ffffff; --surface-2: #f8fafc; --ink: #0f172a; --muted: #475569; --line: #cbd5e1; }
  body { font-size: 10.5pt; }
  main { max-width: none; padding: 0; }
}
`;

export const SHOCK_HTML_STYLE_HASH = `sha256-${crypto
  .createHash('sha256')
  .update(SHOCK_HTML_CSS, 'utf8')
  .digest('base64')}`;

export const SHOCK_HTML_CSP = `default-src 'none'; style-src '${SHOCK_HTML_STYLE_HASH}'; img-src 'none'; font-src 'none'; script-src 'none'; connect-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'`;

export const escShockHtml = (v) => escHtml(defangUrls(cleanSecretSafe(v)));

const ALLOWED_HTML_SEV = Object.assign(Object.create(null), {
  LOW: { cls: 'b-ok', bar: 'bar-low' },
  MEDIUM: { cls: 'b-info', bar: 'bar-medium' },
  HIGH: { cls: 'b-warn', bar: 'bar-high' },
  CRITICAL: { cls: 'b-fail', bar: 'bar-critical' },
});

const ALLOWED_HTML_GRADE = Object.assign(Object.create(null), {
  RESILIENT: 'b-ok',
  ELEVATED: 'b-warn',
  VULNERABLE: 'b-fail',
});

const sevMeta = (sev) => {
  const k = String(sev ?? '').toUpperCase();
  return Object.hasOwn(ALLOWED_HTML_SEV, k) ? ALLOWED_HTML_SEV[k] : ALLOWED_HTML_SEV.LOW;
};

const gradeCls = (grade) => {
  const k = String(grade ?? '').toUpperCase();
  return Object.hasOwn(ALLOWED_HTML_GRADE, k) ? ALLOWED_HTML_GRADE[k] : 'b-info';
};

const fmtSvgCoord = (n, min = 0, max = 2000) => {
  const v = Number(n);
  if (!Number.isFinite(v)) return min.toFixed(1);
  return Math.max(min, Math.min(max, v)).toFixed(1);
};

function renderShockSensitivityChartSvg(report) {
  const W = 960;
  const H = 290;
  const padL = 78;
  const padR = 24;
  const padT = 26;
  const padB = 72;
  const plotW = W - padL - padR;
  const plotH = H - padT - padB;

  const scens = safeScenarios(report).slice(0, 10);
  const budgetUsd = safeNonNeg(report && report.monthlyBudgetUsd, SHOCK_MAX_BUDGET_USD);

  let maxVal = budgetUsd;
  for (const sc of scens) {
    maxVal = Math.max(
      maxVal,
      safeNonNeg(sc.projectedMonthlyBaselineUsd, MAX_TOTAL_COST_USD),
      safeNonNeg(sc.projectedMonthlySimulatedUsd, MAX_TOTAL_COST_USD)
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
        `<text class="svg-label" x="${fmtSvgCoord(padL - 8, 0, W)}" y="${fmtSvgCoord(y + 4, 0, H)}" text-anchor="end">${escShockHtml(fmtUsd(val))}</text>`
    );
  }

  const bars = [];
  if (!scens.length) {
    bars.push(
      `<text class="svg-label" x="${fmtSvgCoord(padL + plotW / 2, 0, W)}" y="${fmtSvgCoord(padT + plotH / 2, 0, H)}" text-anchor="middle">No sensitivity scenarios evaluated</text>`
    );
  } else {
    const slotW = plotW / scens.length;
    const pairW = Math.max(24, Math.min(72, slotW * 0.68));
    const singleW = Math.max(8, (pairW - 4) / 2);
    const baseY = padT + plotH;

    scens.forEach((sc, idx) => {
      const baseUsd = safeNonNeg(sc.projectedMonthlyBaselineUsd, MAX_TOTAL_COST_USD);
      const simUsd = safeNonNeg(sc.projectedMonthlySimulatedUsd, MAX_TOTAL_COST_USD);
      const cx = padL + idx * slotW + slotW / 2;
      const x1 = cx - singleW - 2;
      const x2 = cx + 2;

      const hBase = Math.min(plotH, Math.max(baseUsd > 0 ? 2 : 0, (baseUsd / maxVal) * plotH));
      const hSim = Math.min(plotH, Math.max(simUsd > 0 ? 2 : 0, (simUsd / maxVal) * plotH));
      const yBase = Math.max(padT, baseY - hBase);
      const ySim = Math.max(padT, baseY - hSim);
      const sm = sevMeta(sc.severity);

      const rawId = safeText(sc.id || 'scenario');
      const shortId = rawId.length > 13 ? `${rawId.slice(0, 12)}…` : rawId;

      bars.push(
        `<rect class="bar-base" x="${fmtSvgCoord(x1, padL, W - padR)}" y="${fmtSvgCoord(yBase, padT, baseY)}" width="${fmtSvgCoord(singleW, 0, plotW)}" height="${fmtSvgCoord(hBase, 0, plotH)}"/>` +
          `<rect class="${sm.bar}" x="${fmtSvgCoord(x2, padL, W - padR)}" y="${fmtSvgCoord(ySim, padT, baseY)}" width="${fmtSvgCoord(singleW, 0, plotW)}" height="${fmtSvgCoord(hSim, 0, plotH)}"/>` +
          `<text class="svg-val" x="${fmtSvgCoord(x2 + singleW / 2, padL, W - padR)}" y="${fmtSvgCoord(Math.max(14, ySim - 5), 12, baseY)}" text-anchor="middle">${escShockHtml(fmtUsd(simUsd))}</text>` +
          `<text class="svg-label" x="${fmtSvgCoord(cx, padL, W - padR)}" y="${fmtSvgCoord(H - 28, padT, H)}" text-anchor="middle">${escShockHtml(shortId)}</text>`
      );
    });
  }

  let budgetLine = '';
  if (budgetUsd > 0 && maxVal > 0) {
    const by = Math.max(padT, Math.min(padT + plotH, padT + plotH - (budgetUsd / maxVal) * plotH));
    budgetLine =
      `<line class="svg-budget" x1="${fmtSvgCoord(padL, 0, W)}" y1="${fmtSvgCoord(by, padT, padT + plotH)}" x2="${fmtSvgCoord(W - padR, 0, W)}" y2="${fmtSvgCoord(by, padT, padT + plotH)}"/>` +
      `<text class="svg-val" x="${fmtSvgCoord(W - padR - 4, padL, W)}" y="${fmtSvgCoord(Math.max(padT + 11, by - 4), padT, padT + plotH)}" text-anchor="end">Budget ${escShockHtml(fmtUsd(budgetUsd))}</text>`;
  }

  return `<svg class="chart" id="shockSensitivityChart" viewBox="0 0 ${W} ${H}" role="img" aria-label="Pricing-Shock and Provider-Outage Sensitivity Chart comparing Baseline vs Shocked 30-day Projected Spend against Monthly Budget Cap">
${gridLines.join('\n')}
<line class="svg-axis" x1="${fmtSvgCoord(padL, 0, W)}" y1="${fmtSvgCoord(padT, 0, H)}" x2="${fmtSvgCoord(padL, 0, W)}" y2="${fmtSvgCoord(padT + plotH, 0, H)}"/>
<line class="svg-axis" x1="${fmtSvgCoord(padL, 0, W)}" y1="${fmtSvgCoord(padT + plotH, 0, H)}" x2="${fmtSvgCoord(W - padR, 0, W)}" y2="${fmtSvgCoord(padT + plotH, 0, H)}"/>
${bars.join('\n')}
${budgetLine}
</svg>`;
}

/**
 * Standalone, 100% airgapped dark-mode executive SVG HTML Sensitivity Report.
 * Zero <script>, zero on*=, zero inline style=, zero <form>, zero external URLs.
 */
export function formatShockHtml(report) {
  const r = report && typeof report === 'object' ? report : computePricingShock();
  const b = r.baseline && typeof r.baseline === 'object' ? r.baseline : {};
  const s = r.summary && typeof r.summary === 'object' ? r.summary : {};
  const scens = safeScenarios(r);
  const mits = safeMitigations(r);

  const safeGenAt = cleanSecretSafe(String(r.generatedAt || '').replace('T', ' ').replace(/\.\d+Z$/, ' UTC'));
  const grade = safeText(s.resilienceGrade || 'RESILIENT').toUpperCase();
  const riskScore = Math.max(0, Math.min(100, Math.round(finiteNum(s.riskScore))));

  const kpi = (label, value, note = '') =>
    `<div class="kpi"><div class="kpi-label">${escShockHtml(label)}</div><div class="kpi-value">${escShockHtml(value)}</div>${note ? `<div class="kpi-note">${escShockHtml(note)}</div>` : ''}</div>`;

  const scenRows = scens.length
    ? scens
        .map((sc) => {
          const sm = sevMeta(sc.severity);
          const routes =
            sc.redistribution && Array.isArray(sc.redistribution.failoverRoutes)
              ? sc.redistribution.failoverRoutes
                  .filter((rt) => rt && typeof rt === 'object' && !Array.isArray(rt) && rt.route)
                  .slice(0, 2)
                  .map((rt) => safeText(rt.route))
                  .filter(Boolean)
                  .join(' · ')
              : '';
          return (
            `<tr>` +
            `<td><strong>${escShockHtml(sc.label || sc.id || 'scenario')}</strong><span class="sub mono">${escShockHtml(sc.id || '')}${routes ? ` · ${escShockHtml(routes)}` : ''}</span></td>` +
            `<td><span class="badge ${sm.cls}">${escShockHtml(sc.severity || 'LOW')}</span></td>` +
            `<td class="num">${escShockHtml(String(Math.max(0, Math.round(finiteNum(sc.affectedRequests)))))}<span class="sub">${escShockHtml(`${round2(safeNonNeg(sc.affectedPct, 100)).toFixed(1)}%`)}</span></td>` +
            `<td class="num">${escShockHtml(fmtUsd(sc.baselineCostUsd))} &rarr; <strong>${escShockHtml(fmtUsd(sc.simulatedCostUsd))}</strong></td>` +
            `<td class="num"><strong>${escShockHtml(fmtSignedUsd(sc.deltaCostUsd))}</strong><span class="sub">${escShockHtml(fmtSignedPct(sc.deltaPct))}</span></td>` +
            `<td class="num">${escShockHtml(fmtUsd(sc.projectedMonthlySimulatedUsd))}<span class="sub">${escShockHtml(`${fmtSignedPct(sc.budgetImpactPct)} budget`)}</span></td>` +
            `<td class="num">${escShockHtml(fmtRunway(sc.simulatedBreachDays))}<span class="sub">${sc.breachesMonthlyBudget ? 'OVER BUDGET' : 'Within cap'}</span></td>` +
            `</tr>`
          );
        })
        .join('\n')
    : '<tr><td colspan="7">No pricing-shock or outage scenarios evaluated.</td></tr>';

  const mitItems = mits.length
    ? mits
        .map((m) => {
          const sm = sevMeta(m.priority);
          return (
            `<li>` +
            `<span class="badge ${sm.cls}">${escShockHtml(m.priority || 'LOW')}</span> ` +
            `<strong>${escShockHtml(m.title || '')}</strong> ` +
            `<span class="mono">(est. ${escShockHtml(fmtUsd(m.estimatedMitigationUsd))}/mo)</span>` +
            `<span class="sub">${escShockHtml(m.action || '')}</span>` +
            `</li>`
          );
        })
        .join('\n')
    : '<li>No mitigation actions required.</li>';

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="${SHOCK_HTML_CSP}">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<meta name="color-scheme" content="dark">
<title>AgentRelay Pricing-Shock &amp; Provider-Outage Sensitivity · ${escShockHtml(r.profile || SHOCK_DEFAULT_PROFILE)}</title>
<style>${SHOCK_HTML_CSS}</style>
</head>
<body>
<main>
<header>
  <div>
    <h1>AgentRelay Pricing-Shock &amp; Provider-Outage Sensitivity Report</h1>
    <p class="meta">Profile: ${escShockHtml(r.profile || SHOCK_DEFAULT_PROFILE)} · Window: ${escShockHtml(String(round2(r.days || SHOCK_DEFAULT_DAYS)))}d · Workspace: ${escShockHtml(r.workspace || 'all')} · Budget: ${escShockHtml(fmtUsd(r.monthlyBudgetUsd))}/mo · Generated ${escShockHtml(safeGenAt)}${r.appVersion ? ` · AgentRelay v${escShockHtml(r.appVersion)}` : ''}</p>
  </div>
  <div class="badges">
    <span class="badge ${gradeCls(grade)}">${escShockHtml(grade)}</span>
    <span class="badge b-info">RISK ${escShockHtml(String(riskScore))}/100</span>
    <span class="badge ${s.reconciliationOk ? 'b-ok' : 'b-fail'}">${s.reconciliationOk ? 'PENNY EXACT' : 'MISMATCH'}</span>
    <span class="badge b-ok">AIRGAPPED · 0 EXTERNAL URLS</span>
  </div>
</header>

<section id="summary">
  <h2>Executive Sensitivity Summary</h2>
  <p class="meta">Deterministic BigInt micro-dollar stress test evaluating LLM vendor price hikes, provider outages, cache-hit degradation, and local-tier failover against real usage history.</p>
  <div class="kpis">
    ${kpi('Baseline 30d Run-Rate', fmtUsd(b.projectedMonthlyCostUsd), `${Math.max(0, Math.round(finiteNum(b.totalRequests)))} reqs · ${fmtUsd(b.costUsd)} window`)}
    ${kpi('Worst-Case 30d Delta', fmtSignedUsd(s.worstCaseMonthlyDeltaUsd), `${safeText(s.worstCaseLabel || 'None')} (${fmtSignedPct(s.worstCaseDeltaPct)})`)}
    ${kpi('Worst Budget Impact', fmtSignedPct(s.worstCaseBudgetImpactPct), `Cap ${fmtUsd(r.monthlyBudgetUsd)}/mo · ${Math.max(0, Math.round(finiteNum(s.breachingScenarioCount)))} breach(es)`)}
    ${kpi('Shortest Runway', fmtRunway(s.shortestBreachDays), `Baseline runway: ${fmtRunway(b.breachDays)}`)}
    ${kpi('Worst Affected Reqs', String(Math.max(0, Math.round(finiteNum(s.worstCaseAffectedRequests)))), `of ${Math.max(0, Math.round(finiteNum(b.totalRequests)))} total requests`)}
    ${kpi('Resilience Grade', grade, `Risk Score ${riskScore}/100 · ${scens.length} scenario(s)`)}
  </div>
</section>

<section id="chartSection">
  <h2>30-Day Spend Sensitivity vs Monthly Budget Cap</h2>
  <div class="chart-wrap">
    <p class="chart-title">Baseline vs Shocked 30-Day Projected Spend by Scenario (USD)</p>
    <p class="chart-sub">Grouped bars compare baseline monthly run-rate (cyan) against each stress scenario (color-coded by severity) relative to the red dashed monthly budget cap.</p>
    ${renderShockSensitivityChartSvg(r)}
    <div class="legend">
      <span class="leg-item"><span class="leg-swatch sw-base"></span>Baseline 30d</span>
      <span class="leg-item"><span class="leg-swatch sw-low"></span>Low Severity</span>
      <span class="leg-item"><span class="leg-swatch sw-med"></span>Medium Severity</span>
      <span class="leg-item"><span class="leg-swatch sw-high"></span>High Severity</span>
      <span class="leg-item"><span class="leg-swatch sw-crit"></span>Critical Severity</span>
    </div>
  </div>
</section>

<section id="scenariosTable">
  <h2>Scenario Stress Matrix (${escShockHtml(String(scens.length))})</h2>
  <table>
    <thead>
      <tr>
        <th scope="col">Scenario &amp; Failover Routes</th>
        <th scope="col">Severity</th>
        <th scope="col" class="num">Affected Reqs</th>
        <th scope="col" class="num">Window Spend</th>
        <th scope="col" class="num">Window Delta</th>
        <th scope="col" class="num">30d Projected</th>
        <th scope="col" class="num">Runway / Breach</th>
      </tr>
    </thead>
    <tbody>
${scenRows}
    </tbody>
  </table>
</section>

<section id="mitigationsSection">
  <h2>Actionable Mitigation Recommendations</h2>
  <ul class="mit-list">
${mitItems}
  </ul>
</section>

<footer>AgentRelay LLM Pricing-Shock &amp; Provider-Outage Sensitivity Report · 100% airgapped standalone HTML · zero JavaScript · zero external requests</footer>
</main>
</body>
</html>
`;
}

/** Convenience wrapper returning `{ report, html }`. */
export function buildPricingShockHtmlReport(source, options = {}, runtimeOpts = {}) {
  const report = buildPricingShockReport(source, options, runtimeOpts);
  return { report, html: formatShockHtml(report) };
}
