/**
 * v3.7.0 — Unified C-Suite AI FinOps Executive Board Pack
 * (zero external dependencies, zero network calls, 100% read-only).
 *
 * Synthesizes AgentRelay's 5 core deterministic FinOps engines from ONE single read-only
 * SQLite ledger snapshot (`{ readOnly: true }` + `PRAGMA query_only = ON`, bounded <= 250,000 rows,
 * full `hub.getLedgerExecBriefRows()` HTTP parity) OR deterministic synthetic profiles
 * (`multi-provider`, `enterprise-risk`, `optimized`):
 *
 *   1. Chargeback & Spend (`src/chargeback.mjs`)
 *      - Total direct spend cents, top workspace attribution, offload %, penny reconciliation.
 *   2. Pricing-Shock Resilience (`src/pricing-shock.mjs`)
 *      - Resilience grade (`RESILIENT` / `ELEVATED` / `VULNERABLE`), worst-case +30d shock delta, risk score.
 *   3. Prompt-Cache Efficiency (`src/cache-audit.mjs`)
 *      - Efficiency grade (`OPTIMAL` / `HEALTHY` / `DRIFTING` / `WASTEFUL`), score, hit rate %, recoverable waste.
 *   4. SLO & Pareto Frontier (`src/slo.mjs`)
 *      - SLO status (`HEALTHY` / `AT_RISK` / `BREACHED`), score, p95 latency, success rate %, frontier reclaimable.
 *   5. Vendor Lock-In & HHI (`src/vendor-risk.mjs`)
 *      - Lock-in grade (`DIVERSIFIED` / `MODERATE` / `CONCENTRATED` / `CRITICAL_LOCKIN`), risk score,
 *        provider spend HHI, Tier-1 local independence %, ZDR privacy coverage %.
 *
 * Produces:
 *   - Composite AI FinOps Maturity Score (`0–100`) & Executive Posture
 *     (`BOARD_READY` / `ACTION_RECOMMENDED` / `EXECUTIVE_ATTENTION`).
 *   - Conservatively Deduplicated Monthly & Annualized Reclaimable Savings (exact BigInt safe-cent math
 *     guaranteeing `projectedMonthlyOptimizedCents + deduplicatedMonthlyReclaimableCents === projectedMonthlySpendCents`).
 *   - Top-5 Prioritized Executive Action Plan ranked by priority, dollar impact, and risk severity.
 *   - All 5 hardened renderers: Text, JSON (`cleanWhitespaceSafe` replacer), Executive Markdown
 *     (pre-escape `scheme://`/`mailto:`/`xmpp:`/email/`www.` defang & `\` -> `\\` before `|` -> `\|`),
 *     formula-safe & bidi-safe CSV (`src/csv.mjs`), and Standalone Airgapped Dark-Mode Executive SVG
 *     HTML Board Pack (`#execBriefChart` 5-Pillar Scorecard Bar + Radar Chart, exact SHA-256 `<meta>` CSP,
 *     strictly bounded finite coordinates, zero scripts/forms/inline styles/external URLs).
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { cleanSecretSafe, cleanWhitespaceSafe, INVISIBLE_FORMAT_RE } from './anomalies.mjs';
import { computeCacheAudit } from './cache-audit.mjs';
import { computeChargeback } from './chargeback.mjs';
import { isFormulaLike } from './csv.mjs';
import { computePricingShock, SHOCK_MAX_BUDGET_USD, SHOCK_MIN_BUDGET_USD } from './pricing-shock.mjs';
import { defangUrls, escHtml } from './report-html.mjs';
import { DEFAULT_BUDGET } from './router.mjs';
import { computeSloScorecard } from './slo.mjs';
import { computeVendorRiskAudit } from './vendor-risk.mjs';

export const EXEC_BRIEF_FORMAT = 'agentrelay-exec-brief';
export const EXEC_BRIEF_SCHEMA_VERSION = 1;
export const EXEC_BRIEF_MIN_DAYS = 1;
export const EXEC_BRIEF_MAX_DAYS = 90;
export const EXEC_BRIEF_DEFAULT_DAYS = 30;
export const EXEC_BRIEF_MAX_SPAN_DAYS = 366;
export const EXEC_BRIEF_MAX_ROWS = 250_000;
export const EXEC_BRIEF_MAX_WORKSPACE_LENGTH = 128;
export const EXEC_BRIEF_MAX_QUERY_PARAMS = 16;
export const EXEC_BRIEF_MAX_PARAM_VALUE_LEN = 256;
export const EXEC_BRIEF_MIN_BUDGET_USD = SHOCK_MIN_BUDGET_USD;
export const EXEC_BRIEF_MAX_BUDGET_USD = SHOCK_MAX_BUDGET_USD;

export const EXEC_BRIEF_PROFILES = Object.freeze([
  'ledger',
  'multi-provider',
  'enterprise-risk',
  'optimized',
]);
export const EXEC_BRIEF_DEFAULT_PROFILE = 'ledger';

export const EXEC_BRIEF_POSTURES = Object.freeze([
  'BOARD_READY',
  'ACTION_RECOMMENDED',
  'EXECUTIVE_ATTENTION',
]);

export const EXEC_BRIEF_PILLAR_IDS = Object.freeze([
  'chargeback',
  'pricing-shock',
  'cache-audit',
  'slo',
  'vendor-risk',
]);

export const EXEC_BRIEF_PRIORITIES = Object.freeze(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']);

export const EXEC_BRIEF_QUERY_PARAMS = Object.freeze([
  'days',
  'window',
  'since',
  'until',
  'profile',
  'workspace',
  'monthlyBudgetUsd',
]);

const DAY_MS = 86_400_000;
const MINUTE_MS = 60_000;
const MAX_SAFE_DATE_MS = 8.64e15;
const MAX_SAFE_CENTS_BIG = BigInt(Number.MAX_SAFE_INTEGER);
const MAX_TOTAL_COST_USD = 2.5e15;

// eslint-disable-next-line no-control-regex
const EB_CONTROL_CHARS_RE = /[\u0000-\u001f\u007f-\u009f\u00ad\u034f\u061c\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff]/;
const STRICT_INT_RE = /^\s*-?\d+\s*$/;
const STRICT_DEC_RE = /^\s*\d+(?:\.\d+)?\s*$/;
const WINDOW_STR_RE = /^\s*(\d+)(?:d|days?)?\s*$/i;
const ISO_DATE_ONLY_RE = /^\d{4}-\d{2}-\d{2}$/;
const ISO_DATETIME_RE =
  /^\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d{1,6})?)?(?:Z|[+-]\d{2}:\d{2})?)?$/;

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

const round2 = (n) => {
  const v = finiteNum(n);
  const scaled = v * 100;
  return Number.isFinite(scaled) ? Math.round(scaled) / 100 : 0;
};

const round6 = (n) => {
  const v = finiteNum(n);
  const scaled = v * 1e6;
  return Number.isFinite(scaled) ? Math.round(scaled) / 1e6 : 0;
};

const clampScore = (n) => Math.max(0, Math.min(100, Math.round(finiteNum(n))));

function clampBig(val, minBig, maxBig) {
  if (val < minBig) return minBig;
  if (val > maxBig) return maxBig;
  return val;
}

const toSafeNonNegCentsBig = (n) => {
  const v = finiteNum(n);
  if (v <= 0) return 0n;
  const rounded = Math.round(v);
  if (rounded <= 0) return 0n;
  if (!Number.isSafeInteger(rounded)) return MAX_SAFE_CENTS_BIG;
  return clampBig(BigInt(rounded), 0n, MAX_SAFE_CENTS_BIG);
};

const centsBigToUsd = (centsBig) => Number(clampBig(centsBig, -MAX_SAFE_CENTS_BIG, MAX_SAFE_CENTS_BIG)) / 100;

const pctBig = (partBig, wholeBig) => {
  if (wholeBig <= 0n || partBig <= 0n) return 0;
  const scaled = (partBig * 10_000n + wholeBig / 2n) / wholeBig;
  const n = Number(scaled) / 100;
  return Number.isFinite(n) ? round2(Math.max(0, Math.min(100, n))) : 0;
};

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
export function sanitizeExecBriefLabel(value, maxLen = EXEC_BRIEF_MAX_WORKSPACE_LENGTH, fallback = 'default') {
  const cleaned = cleanWhitespaceSafe(value)
    .trim()
    .slice(0, maxLen)
    .trim();
  return cleaned || fallback;
}

/* ------------------------------------------------------------------------- */
/* Strict Option Validation & Query Allowlist                                */
/* ------------------------------------------------------------------------- */

function parseEbDays(val, fieldName = 'days') {
  if (isBlank(val)) return null;
  if (typeof val === 'boolean') {
    throw badRequest(`${fieldName} must be a whole number between ${EXEC_BRIEF_MIN_DAYS} and ${EXEC_BRIEF_MAX_DAYS}`);
  }
  const n =
    typeof val === 'number'
      ? val
      : typeof val === 'string' && STRICT_INT_RE.test(val)
        ? Number(val)
        : NaN;
  if (!Number.isInteger(n) || n < EXEC_BRIEF_MIN_DAYS || n > EXEC_BRIEF_MAX_DAYS) {
    throw badRequest(`${fieldName} must be a whole number between ${EXEC_BRIEF_MIN_DAYS} and ${EXEC_BRIEF_MAX_DAYS}`);
  }
  return n;
}

function parseEbWindow(val) {
  if (isBlank(val)) return null;
  if (typeof val === 'boolean') {
    throw badRequest(
      `window must be between ${EXEC_BRIEF_MIN_DAYS} and ${EXEC_BRIEF_MAX_DAYS} days (e.g. 30 or 30d)`
    );
  }
  if (typeof val === 'number') {
    return parseEbDays(val, 'window');
  }
  if (typeof val !== 'string') {
    throw badRequest(
      `window must be between ${EXEC_BRIEF_MIN_DAYS} and ${EXEC_BRIEF_MAX_DAYS} days (e.g. 30 or 30d)`
    );
  }
  const m = val.match(WINDOW_STR_RE);
  if (!m) {
    throw badRequest(
      `window must be between ${EXEC_BRIEF_MIN_DAYS} and ${EXEC_BRIEF_MAX_DAYS} days (e.g. 30 or 30d)`
    );
  }
  const n = Number(m[1]);
  if (!Number.isInteger(n) || n < EXEC_BRIEF_MIN_DAYS || n > EXEC_BRIEF_MAX_DAYS) {
    throw badRequest(
      `window must be between ${EXEC_BRIEF_MIN_DAYS} and ${EXEC_BRIEF_MAX_DAYS} days (e.g. 30 or 30d)`
    );
  }
  return n;
}

function parseEbIsoTimestamp(val, fieldName, isEndBoundary = false) {
  if (isBlank(val)) return null;
  if (typeof val !== 'string') {
    throw badRequest(`${fieldName} must be an ISO-8601 date or timestamp`);
  }
  const trimmed = val.trim();
  if (!trimmed || trimmed.length > 64 || EB_CONTROL_CHARS_RE.test(trimmed)) {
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

function parseEbProfile(val) {
  if (isBlank(val)) return EXEC_BRIEF_DEFAULT_PROFILE;
  if (typeof val !== 'string') {
    throw badRequest(`profile must be one of: ${EXEC_BRIEF_PROFILES.join(', ')}`);
  }
  const norm = val.trim().toLowerCase();
  if (!EXEC_BRIEF_PROFILES.includes(norm)) {
    throw badRequest(`profile must be one of: ${EXEC_BRIEF_PROFILES.join(', ')}`);
  }
  return norm;
}

function parseEbWorkspace(val) {
  if (isBlank(val)) return null;
  if (typeof val !== 'string') throw badRequest('workspace must be a string');
  if (val.length > EXEC_BRIEF_MAX_WORKSPACE_LENGTH) {
    throw badRequest(`workspace must be ${EXEC_BRIEF_MAX_WORKSPACE_LENGTH} characters or fewer`);
  }
  if (EB_CONTROL_CHARS_RE.test(val)) {
    throw badRequest('workspace must contain printable characters only');
  }
  const trimmed = val.trim();
  if (!trimmed || trimmed.toLowerCase() === 'all') return null;
  return trimmed;
}

function parseEbMonthlyBudgetUsd(val) {
  if (isBlank(val)) return null;
  if (typeof val === 'boolean') {
    throw badRequest(
      `monthlyBudgetUsd must be a number between ${EXEC_BRIEF_MIN_BUDGET_USD} and ${EXEC_BRIEF_MAX_BUDGET_USD}`
    );
  }
  const n =
    typeof val === 'number'
      ? val
      : typeof val === 'string' && STRICT_DEC_RE.test(val)
        ? Number(val)
        : NaN;
  if (!Number.isFinite(n) || n < EXEC_BRIEF_MIN_BUDGET_USD || n > EXEC_BRIEF_MAX_BUDGET_USD) {
    throw badRequest(
      `monthlyBudgetUsd must be a number between ${EXEC_BRIEF_MIN_BUDGET_USD} and ${EXEC_BRIEF_MAX_BUDGET_USD}`
    );
  }
  return round2(n);
}

/**
 * Validate & normalize v3.7.0 exec-brief options.
 * Throws Error with `statusCode: 400` on invalid input (never reflects untrusted input).
 */
export function normalizeExecBriefOptions({
  days,
  window: windowVal,
  since,
  until,
  profile,
  workspace,
  monthlyBudgetUsd,
} = {}) {
  const parsedDays = parseEbDays(days, 'days');
  const parsedWindow = parseEbWindow(windowVal);
  if (parsedDays !== null && parsedWindow !== null) {
    throw badRequest('specify either days or window, not both');
  }
  const resolvedDays = parsedDays ?? parsedWindow ?? EXEC_BRIEF_DEFAULT_DAYS;

  const parsedSince = parseEbIsoTimestamp(since, 'since', false);
  const parsedUntil = parseEbIsoTimestamp(until, 'until', true);
  if (parsedSince && parsedUntil) {
    if (parsedSince.ms > parsedUntil.ms) {
      throw badRequest('since must be earlier than or equal to until');
    }
    if (parsedUntil.ms - parsedSince.ms > EXEC_BRIEF_MAX_SPAN_DAYS * DAY_MS) {
      throw badRequest(`time range between since and until must not exceed ${EXEC_BRIEF_MAX_SPAN_DAYS} days`);
    }
  }

  return {
    days: resolvedDays,
    since: parsedSince ? parsedSince.iso : null,
    until: parsedUntil ? parsedUntil.iso : null,
    sinceMs: parsedSince ? parsedSince.ms : null,
    untilMs: parsedUntil ? parsedUntil.ms : null,
    profile: parseEbProfile(profile),
    workspace: parseEbWorkspace(workspace),
    monthlyBudgetUsd: parseEbMonthlyBudgetUsd(monthlyBudgetUsd),
  };
}

/**
 * Strict query allowlist for GET /api/exec-brief.
 * Caps param count & lengths; rejects unknown, duplicate, prototype, blank (non-workspace),
 * and out-of-bounds params with HTTP 400 (never reflects untrusted input).
 */
export function parseExecBriefQuery(searchParams) {
  const keys = Array.from(searchParams.keys());
  if (keys.length > EXEC_BRIEF_MAX_QUERY_PARAMS) {
    throw badRequest(`too many query parameters (max ${EXEC_BRIEF_MAX_QUERY_PARAMS})`);
  }
  const raw = Object.create(null);
  for (const name of new Set(keys)) {
    if (!EXEC_BRIEF_QUERY_PARAMS.includes(name)) {
      throw badRequest(`unknown query parameter (allowed: ${EXEC_BRIEF_QUERY_PARAMS.join(', ')})`);
    }
    if (searchParams.getAll(name).length > 1) {
      throw badRequest(`${name} may only be given once`);
    }
    const val = searchParams.get(name);
    if (val !== null && String(val).length > EXEC_BRIEF_MAX_PARAM_VALUE_LEN) {
      throw badRequest(`${name} exceeds maximum length`);
    }
    if (name !== 'workspace' && (val === null || !String(val).trim())) {
      throw badRequest(`${name} must not be blank`);
    }
    raw[name] = val;
  }
  return normalizeExecBriefOptions(raw);
}

/* ------------------------------------------------------------------------- */
/* Deterministic Synthetic Multi-Pillar Executive Profiles                   */
/* ------------------------------------------------------------------------- */

/**
 * Generate deterministic synthetic ledger rows containing full telemetry across all 5 FinOps pillars
 * (spend, provider/tier, prompt-cache read/write tokens, latency/status/fallback, ZDR/portability)
 * for `optimized` (BOARD_READY), `multi-provider` (ACTION_RECOMMENDED), or `enterprise-risk` (EXECUTIVE_ATTENTION).
 */
export function generateSyntheticExecBriefRows(
  profile,
  { days = EXEC_BRIEF_DEFAULT_DAYS, nowMs = Date.now() } = {}
) {
  const spanDays = Math.max(
    EXEC_BRIEF_MIN_DAYS,
    Math.min(EXEC_BRIEF_MAX_DAYS, Math.round(finiteNum(days) || EXEC_BRIEF_DEFAULT_DAYS))
  );
  const safeNow = resolveSafeNowMs(nowMs, spanDays);

  if (profile !== 'multi-provider' && profile !== 'enterprise-risk' && profile !== 'optimized') {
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
      cacheReadTokens: w.cacheRead ?? 0,
      cacheWriteTokens: w.cacheWrite ?? 0,
      latencyMs: w.latencyMs,
      status: w.status || 'ok',
      errorCode: w.errorCode || '',
      fallbackUsed: Boolean(w.fallbackUsed),
      zdr: w.zdr,
      portable: w.portable,
      actualCostUsd: round6(w.cost),
      estimatedCloudCostUsd: round6(baseUsd),
      createdAt: ts,
    });
  };

  const sampleDays = Math.min(spanDays, 14);

  if (profile === 'optimized') {
    // 8 diversified providers (local + 5 ZDR overflow + 3 balanced cloud) sitting cleanly on the
    // latency-vs-cost Pareto frontier (local: $0 / ~1450ms; overflow: low cost / ~720-950ms; cloud:
    // ultra-fast streaming ~320-480ms), high cache hit rate (~76%), 100% success, low spend HHI
    // (<1500 DIVERSIFIED), RESILIENT shock -> BOARD_READY (Maturity ~90+/100)!
    const workload = [
      { ws: 'core-api', tier: 'local', provider: 'lm-studio', model: 'qwen3.5-9b', taskType: 'routine', inTok: 1500, outTok: 240, cacheRead: 1120, cacheWrite: 100, latencyMs: 1480, status: 'ok', cost: 0, zdr: true, portable: true },
      { ws: 'docs-etl', tier: 'local', provider: 'ollama', model: 'qwen3.5-9b', taskType: 'draft', inTok: 1400, outTok: 220, cacheRead: 1050, cacheWrite: 80, latencyMs: 1420, status: 'ok', cost: 0, zdr: true, portable: true },
      { ws: 'docs-etl', tier: 'overflow', provider: 'openrouter', model: 'qwen/qwen4-35b-a3b', taskType: 'extract', inTok: 1200, outTok: 240, cacheRead: 920, cacheWrite: 60, latencyMs: 920, status: 'ok', cost: 0.0040, zdr: true, portable: true },
      { ws: 'analytics', tier: 'overflow', provider: 'together', model: 'deepseek-v3.2', taskType: 'analysis', inTok: 1300, outTok: 250, cacheRead: 1000, cacheWrite: 60, latencyMs: 840, status: 'ok', cost: 0.0043, zdr: true, portable: true },
      { ws: 'core-api', tier: 'overflow', provider: 'groq', model: 'llama-3.3-70b', taskType: 'classify', inTok: 1100, outTok: 220, cacheRead: 850, cacheWrite: 50, latencyMs: 680, status: 'ok', cost: 0.0045, zdr: true, portable: true },
      { ws: 'web-app', tier: 'overflow', provider: 'fireworks', model: 'qwen-2.5-72b', taskType: 'summarize', inTok: 1150, outTok: 230, cacheRead: 880, cacheWrite: 55, latencyMs: 760, status: 'ok', cost: 0.0044, zdr: true, portable: true },
      { ws: 'bid-intake', tier: 'overflow', provider: 'mistral', model: 'mistral-large', taskType: 'review', inTok: 1250, outTok: 240, cacheRead: 960, cacheWrite: 60, latencyMs: 620, status: 'ok', cost: 0.0048, zdr: true, portable: true },
      { ws: 'core-api', tier: 'cloud', provider: 'anthropic', model: 'claude-sonnet-4', taskType: 'code', inTok: 1200, outTok: 260, cacheRead: 920, cacheWrite: 60, latencyMs: 440, status: 'ok', cost: 0.0056, zdr: true, portable: true },
      { ws: 'web-app', tier: 'cloud', provider: 'openai', model: 'gpt-4o', taskType: 'code', inTok: 1150, outTok: 250, cacheRead: 880, cacheWrite: 55, latencyMs: 390, status: 'ok', cost: 0.0058, zdr: true, portable: true },
      { ws: 'analytics', tier: 'cloud', provider: 'google', model: 'gemini-2.5-pro', taskType: 'analysis', inTok: 1200, outTok: 240, cacheRead: 920, cacheWrite: 60, latencyMs: 340, status: 'ok', cost: 0.0060, zdr: true, portable: true },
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
    // Mid-maturity 3-tier enterprise fleet across 5 providers: moderate Anthropic concentration (~54% spend),
    // modest cache hit rate (~36%), fast frontier tiers + one slower dominated flagship model (claude-opus-4)
    // -> ACTION_RECOMMENDED (Maturity ~60-72/100)!
    const workload = [
      { ws: 'core-api', tier: 'local', provider: 'lm-studio', model: 'qwen3.5-9b', taskType: 'routine', inTok: 1600, outTok: 250, cacheRead: 950, cacheWrite: 120, latencyMs: 1450, status: 'ok', cost: 0 },
      { ws: 'web-app', tier: 'local', provider: 'lm-studio', model: 'qwen3.5-9b', taskType: 'draft', inTok: 1450, outTok: 210, cacheRead: 850, cacheWrite: 100, latencyMs: 1420, status: 'ok', cost: 0 },
      { ws: 'docs-etl', tier: 'local', provider: 'ollama', model: 'qwen3.5-9b', taskType: 'cleanup', inTok: 1350, outTok: 190, cacheRead: 800, cacheWrite: 90, latencyMs: 1390, status: 'ok', cost: 0 },
      { ws: 'docs-etl', tier: 'overflow', provider: 'openrouter', model: 'qwen/qwen4-35b-a3b', taskType: 'extract', inTok: 5400, outTok: 800, cacheRead: 2500, cacheWrite: 300, latencyMs: 920, status: 'ok', cost: 0.0045 },
      { ws: 'analytics', tier: 'overflow', provider: 'openrouter', model: 'deepseek/deepseek-v3.2', taskType: 'analysis', inTok: 4800, outTok: 750, cacheRead: 2200, cacheWrite: 260, latencyMs: 840, status: 'ok', cost: 0.0055 },
      { ws: 'core-api', tier: 'cloud', provider: 'anthropic', model: 'claude-sonnet-4', taskType: 'code', inTok: 5200, outTok: 850, cacheRead: 2200, cacheWrite: 350, latencyMs: 620, status: 'ok', cost: 0.0140 },
      { ws: 'bid-intake', tier: 'cloud', provider: 'anthropic', model: 'claude-opus-4', taskType: 'review', inTok: 11200, outTok: 1100, cacheRead: 1600, cacheWrite: 900, latencyMs: 2450, status: 'ok', cost: 0.0320 },
      { ws: 'web-app', tier: 'cloud', provider: 'openai', model: 'gpt-4o', taskType: 'code', inTok: 5000, outTok: 800, cacheRead: 1900, cacheWrite: 320, latencyMs: 680, status: 'ok', cost: 0.0115 },
      { ws: 'analytics', tier: 'cloud', provider: 'openai', model: 'gpt-4o-mini', taskType: 'classify', inTok: 3800, outTok: 500, cacheRead: 1500, cacheWrite: 180, latencyMs: 740, status: 'ok', cost: 0.0065 },
      { ws: 'ops-rag', tier: 'cloud', provider: 'google', model: 'gemini-2.5-pro', taskType: 'summarize', inTok: 5600, outTok: 760, cacheRead: 2100, cacheWrite: 340, latencyMs: 710, status: 'ok', cost: 0.0085 },
    ];
    for (let d = sampleDays - 1; d >= 0; d--) {
      const anchor = safeNow - d * DAY_MS - 18 * MINUTE_MS;
      workload.forEach((w, idx) => {
        // 1 occasional transient error across 140 reqs (~0.7% error rate, within 99% SLO)
        const isErr = d === 0 && idx === 6;
        pushRow(
          isErr ? { ...w, status: 'error', errorCode: '429_rate_limit', latencyMs: 2900 } : w,
          anchor - idx * 35 * MINUTE_MS
        );
      });
    }
    return rows;
  }

  // profile === 'enterprise-risk'
  // Severe single-vendor OpenAI lock-in (~95% spend, HHI > 8500 CRITICAL_LOCKIN),
  // <5% cache hit rate + bloated contexts (WASTEFUL), SLO p95 > 4500ms & ~10% error rate (BREACHED),
  // high spend causing VULNERABLE pricing shock -> EXECUTIVE_ATTENTION!
  const workload = [
    { ws: 'agent-swarm', tier: 'cloud', provider: 'openai', model: 'o3-pro', taskType: 'routine', inTok: 18500, outTok: 620, cacheRead: 200, cacheWrite: 1500, latencyMs: 5400, status: 'ok', cost: 0.165 },
    { ws: 'agent-swarm', tier: 'cloud', provider: 'openai', model: 'o3-pro', taskType: 'reasoning', inTok: 21000, outTok: 800, cacheRead: 300, cacheWrite: 1800, latencyMs: 6200, status: 'error', errorCode: '503_overloaded', cost: 0.195 },
    { ws: 'bid-intake', tier: 'cloud', provider: 'openai', model: 'gpt-4o', taskType: 'extract', inTok: 15200, outTok: 550, cacheRead: 150, cacheWrite: 1100, latencyMs: 3900, status: 'ok', cost: 0.088 },
    { ws: 'bid-intake', tier: 'cloud', provider: 'openai', model: 'o3-pro', taskType: 'review', inTok: 19400, outTok: 700, cacheRead: 250, cacheWrite: 1600, latencyMs: 5100, status: 'ok', cost: 0.175 },
    { ws: 'core-api', tier: 'cloud', provider: 'openai', model: 'gpt-4o', taskType: 'code', inTok: 14000, outTok: 600, cacheRead: 200, cacheWrite: 1000, latencyMs: 3600, status: 'ok', cost: 0.078 },
    { ws: 'core-api', tier: 'cloud', provider: 'openai', model: 'o3-pro', taskType: 'code', inTok: 17600, outTok: 750, cacheRead: 200, cacheWrite: 1400, latencyMs: 4950, status: 'error', errorCode: '429_rate_limit', cost: 0.162 },
    { ws: 'web-app', tier: 'cloud', provider: 'openai', model: 'gpt-4o', taskType: 'draft', inTok: 13800, outTok: 500, cacheRead: 100, cacheWrite: 900, latencyMs: 3400, status: 'ok', cost: 0.072 },
    { ws: 'ops-rag', tier: 'cloud', provider: 'openai', model: 'gpt-4o', taskType: 'summarize', inTok: 16500, outTok: 540, cacheRead: 150, cacheWrite: 1200, latencyMs: 4100, status: 'ok', cost: 0.092 },
    { ws: 'ops-rag', tier: 'cloud', provider: 'openai', model: 'gpt-4o', taskType: 'classify', inTok: 12400, outTok: 420, cacheRead: 100, cacheWrite: 800, latencyMs: 3250, status: 'ok', cost: 0.068 },
    { ws: 'analytics', tier: 'cloud', provider: 'openai', model: 'o3-pro', taskType: 'analysis', inTok: 20200, outTok: 760, cacheRead: 250, cacheWrite: 1700, latencyMs: 5800, status: 'ok', cost: 0.184 },
    { ws: 'analytics', tier: 'cloud', provider: 'openai', model: 'gpt-4o', taskType: 'analysis', inTok: 14600, outTok: 580, cacheRead: 180, cacheWrite: 1000, latencyMs: 3750, status: 'ok', cost: 0.082 },
    { ws: 'docs-etl', tier: 'cloud', provider: 'openai', model: 'gpt-4o', taskType: 'extract', inTok: 15800, outTok: 560, cacheRead: 120, cacheWrite: 1100, latencyMs: 3850, status: 'ok', cost: 0.086 },
    { ws: 'docs-etl', tier: 'cloud', provider: 'openai', model: 'gpt-4o', taskType: 'draft', inTok: 13200, outTok: 480, cacheRead: 100, cacheWrite: 850, latencyMs: 3450, status: 'ok', cost: 0.074 },
    { ws: 'web-app', tier: 'cloud', provider: 'openai', model: 'gpt-4o', taskType: 'routine', inTok: 12800, outTok: 460, cacheRead: 80, cacheWrite: 800, latencyMs: 3350, status: 'ok', cost: 0.071 },
    { ws: 'core-api', tier: 'cloud', provider: 'openai', model: 'gpt-4o', taskType: 'routine', inTok: 13400, outTok: 490, cacheRead: 100, cacheWrite: 860, latencyMs: 3500, status: 'ok', cost: 0.075 },
    { ws: 'agent-swarm', tier: 'cloud', provider: 'openai', model: 'gpt-4o', taskType: 'code', inTok: 14900, outTok: 580, cacheRead: 140, cacheWrite: 1020, latencyMs: 3800, status: 'ok', cost: 0.083 },
    { ws: 'bid-intake', tier: 'cloud', provider: 'openai', model: 'gpt-4o', taskType: 'summarize', inTok: 14200, outTok: 520, cacheRead: 120, cacheWrite: 960, latencyMs: 3700, status: 'ok', cost: 0.079 },
    { ws: 'ops-rag', tier: 'cloud', provider: 'openai', model: 'gpt-4o', taskType: 'extract', inTok: 15100, outTok: 540, cacheRead: 130, cacheWrite: 1040, latencyMs: 3920, status: 'ok', cost: 0.084 },
    { ws: 'docs-etl', tier: 'overflow', provider: 'openrouter', model: 'qwen/qwen4-35b-a3b', taskType: 'extract', inTok: 6000, outTok: 700, cacheRead: 2000, cacheWrite: 200, latencyMs: 950, status: 'ok', cost: 0.002 },
    { ws: 'core-api', tier: 'local', provider: 'lm-studio', model: 'qwen3.5-9b', taskType: 'draft', inTok: 1500, outTok: 200, cacheRead: 900, cacheWrite: 100, latencyMs: 380, status: 'ok', cost: 0 },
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
/* Core Pure Unified C-Suite AI FinOps Executive Board Pack Engine           */
/* ------------------------------------------------------------------------- */

function parseRowTimestampMs(row) {
  if (!row || typeof row !== 'object' || Array.isArray(row)) return NaN;
  const rawTs = row.createdAt ?? row.created_at;
  const ts =
    typeof rawTs === 'number'
      ? rawTs
      : rawTs instanceof Date
        ? rawTs.getTime()
        : typeof rawTs === 'string'
          ? Date.parse(rawTs)
          : NaN;
  return Number.isFinite(ts) && Math.abs(ts) <= MAX_SAFE_DATE_MS ? ts : NaN;
}

function computeChargebackPillarScore({
  totalRequests,
  totalSpendCents,
  offloadRatePct,
  budgetUtilizationPct,
  topWorkspaceSharePct,
  totalCostCenters,
  reconciliationOk,
}) {
  if (totalRequests <= 0) {
    return { score: 100, grade: 'OPTIMAL' };
  }
  if (totalSpendCents === 0 && offloadRatePct >= 100) {
    return { score: reconciliationOk ? 100 : 80, grade: reconciliationOk ? 'OPTIMAL' : 'HEALTHY' };
  }

  const reconPts = reconciliationOk ? 20 : 0;
  let budgetPts = 40;
  if (budgetUtilizationPct > 60) {
    budgetPts = Math.max(0, Math.round(40 * (1 - (budgetUtilizationPct - 60) / 60)));
  }
  const offloadPts = Math.min(25, Math.round((Math.max(0, Math.min(100, offloadRatePct)) / 60) * 25));
  const concentrationPts =
    totalCostCenters <= 1
      ? 10
      : topWorkspaceSharePct <= 50
        ? 15
        : Math.max(0, Math.round(15 * (1 - (topWorkspaceSharePct - 50) / 50)));

  const score = clampScore(reconPts + budgetPts + offloadPts + concentrationPts);
  const grade =
    !reconciliationOk || budgetUtilizationPct > 100 || score < 40
      ? 'OVER_EXPOSED'
      : score >= 80
        ? 'OPTIMAL'
        : score >= 60
          ? 'HEALTHY'
          : 'WATCH';
  return { score, grade };
}

function buildExecutiveActionPlan({
  summary,
  pillars,
  chargebackReport,
  pricingShockReport,
  cacheAuditReport,
  sloReport,
  vendorRiskReport,
}) {
  if (summary.totalRequests === 0) {
    return [
      {
        rank: 1,
        id: 'EXEC_ONBOARD_TELEMETRY',
        pillar: 'governance',
        priority: 'LOW',
        owner: 'FinOps / Platform',
        impactScore: 100,
        estimatedMonthlyImpactCents: 0,
        estimatedMonthlyImpactUsd: 0,
        title: 'No AI usage recorded in window — ready for 3-tier FinOps routing',
        action:
          'Configure Tier 1 local (LM Studio/Ollama), Tier 2 ZDR OpenRouter overflow, and monthly budget guardrails, then re-run agentrelay exec-brief after live traffic arrives.',
      },
    ];
  }

  const candidates = [];
  const pushCandidate = (c) => {
    const impactCentsBig = toSafeNonNegCentsBig(c.estimatedMonthlyImpactCents);
    candidates.push({
      id: sanitizeExecBriefLabel(c.id, 64, 'EXEC_ACTION'),
      pillar: c.pillar,
      priority: EXEC_BRIEF_PRIORITIES.includes(c.priority) ? c.priority : 'MEDIUM',
      owner: sanitizeExecBriefLabel(c.owner || 'FinOps / Platform', 48, 'FinOps / Platform'),
      impactScore: Math.max(0, Math.min(1000, Math.round(finiteNum(c.impactScore)))),
      estimatedMonthlyImpactCents: Number(impactCentsBig),
      estimatedMonthlyImpactUsd: centsBigToUsd(impactCentsBig),
      title: sanitizeExecBriefLabel(c.title, 180, 'Executive FinOps Action'),
      action: sanitizeExecBriefLabel(c.action, 320, 'Review FinOps pillar telemetry and apply policy guardrails.'),
    });
  };

  // 1. Vendor Lock-In / HHI pillar action
  const vr = pillars.vendorRisk;
  if (vr.lockInGrade === 'CRITICAL_LOCKIN' || vr.lockInGrade === 'CONCENTRATED') {
    const vrRec = Array.isArray(vendorRiskReport?.recommendations) ? vendorRiskReport.recommendations[0] : null;
    pushCandidate({
      id: 'EXEC_VENDOR_DIVERSIFY',
      pillar: 'vendor-risk',
      priority: vr.lockInGrade === 'CRITICAL_LOCKIN' ? 'CRITICAL' : 'HIGH',
      owner: 'Security & Procurement',
      impactScore: vr.lockInGrade === 'CRITICAL_LOCKIN' ? 960 : 740,
      estimatedMonthlyImpactCents: Math.round(finiteNum(vr.nonPortableSpendCents) * 0.25),
      title:
        vrRec?.title ||
        `Diversify ${vr.topProvider} lock-in (Spend HHI ${vr.providerSpendHhi}, grade ${vr.lockInGrade})`,
      action:
        vrRec?.action ||
        `Shift workloads off ${vr.topProvider} (${vr.topProviderSharePct.toFixed(1)}% share) to Tier 1 local and ZDR multi-provider routes to lower HHI below 2,500.`,
    });
  }

  // 2. SLO & Pareto Frontier pillar action
  const sl = pillars.slo;
  if (sl.sloStatus === 'BREACHED' || sl.sloStatus === 'AT_RISK' || sl.projectedMonthlyReclaimableCents > 0) {
    const sloRec = Array.isArray(sloReport?.recommendations) ? sloReport.recommendations[0] : null;
    pushCandidate({
      id: sl.sloStatus === 'BREACHED' ? 'EXEC_SLO_REMEDIATE_BREACH' : 'EXEC_SLO_PARETO_RECLAIM',
      pillar: 'slo',
      priority:
        sl.sloStatus === 'BREACHED'
          ? 'CRITICAL'
          : sl.sloStatus === 'AT_RISK'
            ? 'HIGH'
            : sl.projectedMonthlyReclaimableCents >= 500
              ? 'MEDIUM'
              : 'LOW',
      owner: 'Engineering / SRE',
      impactScore:
        sl.sloStatus === 'BREACHED' ? 940 : sl.sloStatus === 'AT_RISK' ? 760 : 520,
      estimatedMonthlyImpactCents: sl.projectedMonthlyReclaimableCents,
      title:
        sloRec?.title ||
        `Reclaim $${sl.projectedMonthlyReclaimableUsd.toFixed(2)}/mo from dominated models & restore SLO (${sl.sloStatus}, p95 ${Math.round(sl.p95LatencyMs)}ms)`,
      action:
        sloRec?.action ||
        `Route traffic from ${sl.dominatedModelCount} dominated model(s) to faster, lower-cost Pareto-optimal frontier tiers while keeping success rate >= 99.0%.`,
    });
  }

  // 3. Prompt-Cache Efficiency pillar action
  const ca = pillars.cacheAudit;
  if (ca.efficiencyGrade === 'WASTEFUL' || ca.efficiencyGrade === 'DRIFTING' || ca.projectedMonthlyWasteCents > 0) {
    const caRec = Array.isArray(cacheAuditReport?.recommendations) ? cacheAuditReport.recommendations[0] : null;
    pushCandidate({
      id: 'EXEC_CACHE_RECLAIM_WASTE',
      pillar: 'cache-audit',
      priority:
        ca.efficiencyGrade === 'WASTEFUL'
          ? 'CRITICAL'
          : ca.efficiencyGrade === 'DRIFTING'
            ? 'HIGH'
            : ca.projectedMonthlyWasteCents >= 500
              ? 'MEDIUM'
              : 'LOW',
      owner: 'AI Infrastructure',
      impactScore:
        ca.efficiencyGrade === 'WASTEFUL' ? 910 : ca.efficiencyGrade === 'DRIFTING' ? 710 : 480,
      estimatedMonthlyImpactCents: ca.projectedMonthlyWasteCents,
      title:
        caRec?.title ||
        `Capture $${ca.projectedMonthlyWasteUsd.toFixed(2)}/mo prompt-cache savings (hit rate ${ca.effectiveCacheHitRatePct.toFixed(1)}% vs ${ca.targetHitRatePct.toFixed(0)}% target)`,
      action:
        caRec?.action ||
        `Pin static system prompts/tool definitions at prefix start and trim ${ca.bloatRequestCount} context-bloated request(s) to lift cache hit rate.`,
    });
  }

  // 4. Pricing-Shock Resilience pillar action
  const ps = pillars.pricingShock;
  if (ps.resilienceGrade === 'VULNERABLE' || ps.resilienceGrade === 'ELEVATED') {
    const psMit = Array.isArray(pricingShockReport?.mitigations) ? pricingShockReport.mitigations[0] : null;
    pushCandidate({
      id: 'EXEC_SHOCK_HEDGE_BUDGET',
      pillar: 'pricing-shock',
      priority: ps.resilienceGrade === 'VULNERABLE' ? 'CRITICAL' : 'HIGH',
      owner: 'FinOps / CFO Office',
      impactScore: ps.resilienceGrade === 'VULNERABLE' ? 890 : 690,
      estimatedMonthlyImpactCents: ps.worstCaseMonthlyDeltaCents,
      title:
        psMit?.title ||
        `Hedge ${ps.worstCaseLabel} (+$${ps.worstCaseMonthlyDeltaUsd.toFixed(2)}/mo shock exposure, ${ps.breachingScenarioCount} budget-breaching scenario(s))`,
      action:
        psMit?.action ||
        `Enforce automated failover routing and increase Tier 1/2 offload so a +50% flagship price hike or primary cloud outage stays within the $${pillars.chargeback.monthlyBudgetUsd.toFixed(2)}/mo cap.`,
    });
  }

  // 5. Chargeback & Budget Governance pillar action
  const cb = pillars.chargeback;
  if (cb.grade === 'OVER_EXPOSED' || cb.grade === 'WATCH' || cb.budgetUtilizationPct >= 80) {
    const topWs = sanitizeExecBriefLabel(cb.topWorkspace || 'default', 48, 'default');
    const excessCents = Math.max(
      0,
      cb.projectedMonthlySpendCents - Math.round(cb.monthlyBudgetUsd * 100)
    );
    pushCandidate({
      id: 'EXEC_CHARGEBACK_GOVERNANCE',
      pillar: 'chargeback',
      priority: cb.grade === 'OVER_EXPOSED' ? 'HIGH' : 'MEDIUM',
      owner: 'FinOps / Department Leads',
      impactScore: cb.grade === 'OVER_EXPOSED' ? 820 : 610,
      estimatedMonthlyImpactCents: excessCents || Math.round(cb.topWorkspaceSpendCents * 0.2),
      title: `Enforce workspace spend caps on "${topWs}" (${cb.topWorkspaceSharePct.toFixed(1)}% of spend, ${cb.budgetUtilizationPct.toFixed(1)}% budget utilization)`,
      action: `Apply per-workspace Tier 3 quota ceilings and chargeback showback reports across ${cb.totalCostCenters} cost center(s) (current offload ${cb.offloadRatePct.toFixed(1)}%).`,
    });
  }

  // 6. Privacy / ZDR compliance guardrail if weak even when HHI is moderate
  if (vr.zdrCoveragePct < 50 && !candidates.some((c) => c.id === 'EXEC_PRIVACY_ZDR')) {
    pushCandidate({
      id: 'EXEC_PRIVACY_ZDR',
      pillar: 'vendor-risk',
      priority: vr.zdrCoveragePct < 25 ? 'HIGH' : 'MEDIUM',
      owner: 'Security & Compliance',
      impactScore: vr.zdrCoveragePct < 25 ? 730 : 540,
      estimatedMonthlyImpactCents: 0,
      title: `Expand Zero-Data-Retention (ZDR) coverage from ${vr.zdrCoveragePct.toFixed(1)}% to >= 75%`,
      action:
        'Enable denyDataCollection=true on Tier 2 OpenRouter overflow routes and steer sensitive customer/contract prompts to local LM Studio/Ollama or ZDR-contracted endpoints.',
    });
  }

  // 7. Healthy board-ready baseline maintenance item if few/no findings
  if (candidates.length === 0) {
    const topWs = sanitizeExecBriefLabel(chargebackReport?.costCenters?.[0]?.workspace || 'all', 48, 'all');
    pushCandidate({
      id: 'EXEC_MAINTAIN_POSTURE',
      pillar: 'governance',
      priority: 'LOW',
      owner: 'FinOps / Platform',
      impactScore: 150,
      estimatedMonthlyImpactCents: 0,
      title: `Maintain BOARD_READY AI FinOps posture (Maturity ${summary.compositeMaturityScore}/100)`,
      action: `All 5 pillars (Chargeback, Pricing-Shock, Prompt-Cache, SLO/Pareto, Vendor HHI) are within executive targets across "${topWs}" and peer workspaces. Re-run weekly and before major model migrations.`,
    });
  }

  const prioOrder = Object.assign(Object.create(null), { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 });
  candidates.sort((a, b) => {
    const pa = Object.hasOwn(prioOrder, a.priority) ? prioOrder[a.priority] : 9;
    const pb = Object.hasOwn(prioOrder, b.priority) ? prioOrder[b.priority] : 9;
    if (pa !== pb) return pa - pb;
    if (b.estimatedMonthlyImpactCents !== a.estimatedMonthlyImpactCents) {
      return b.estimatedMonthlyImpactCents - a.estimatedMonthlyImpactCents;
    }
    if (b.impactScore !== a.impactScore) return b.impactScore - a.impactScore;
    return cmpStr(a.id, b.id);
  });

  return candidates.slice(0, 5).map((item, idx) => ({ rank: idx + 1, ...item }));
}

/**
 * Pure, deterministic, zero-dependency Unified C-Suite AI FinOps Executive Board Pack engine.
 * Composes all 5 hardened FinOps engines (`chargeback`, `pricing-shock`, `cache-audit`, `slo`, `vendor-risk`)
 * over a single consistent row slice with conservative BigInt deduplicated savings reconciliation.
 */
export function computeExecBrief({
  rows = [],
  days,
  window: windowVal,
  since,
  until,
  profile = EXEC_BRIEF_DEFAULT_PROFILE,
  workspace = null,
  monthlyBudgetUsd,
  budget = null,
  privacyPolicy = null,
  nowMs = Date.now(),
  truncated = false,
  appVersion = '',
} = {}) {
  const opts = normalizeExecBriefOptions({
    days,
    window: windowVal,
    since,
    until,
    profile,
    workspace,
    monthlyBudgetUsd,
  });

  const safeAppVersion = sanitizeExecBriefLabel(appVersion || '3.7.0', 32, '3.7.0');
  const safeWsFilter = opts.workspace
    ? sanitizeExecBriefLabel(opts.workspace, EXEC_BRIEF_MAX_WORKSPACE_LENGTH, 'all')
    : 'all';

  const nowTs = resolveSafeNowMs(nowMs, opts.days);
  const untilTs = opts.untilMs !== null ? opts.untilMs : nowTs;
  const sinceTs = opts.sinceMs !== null ? opts.sinceMs : untilTs - opts.days * DAY_MS;
  if (sinceTs > untilTs) {
    throw badRequest('since must be earlier than or equal to until');
  }
  if (untilTs - sinceTs > EXEC_BRIEF_MAX_SPAN_DAYS * DAY_MS) {
    throw badRequest(`time range between since and until must not exceed ${EXEC_BRIEF_MAX_SPAN_DAYS} days`);
  }
  const effectiveDays = Math.max(1 / 24, (untilTs - sinceTs) / DAY_MS);
  const sinceIso = new Date(sinceTs).toISOString();
  const untilIso = new Date(untilTs).toISOString();

  const sourceRows =
    opts.profile === 'ledger'
      ? Array.isArray(rows)
        ? rows
        : []
      : generateSyntheticExecBriefRows(opts.profile, {
          days: Math.max(1, Math.min(EXEC_BRIEF_MAX_DAYS, Math.ceil(effectiveDays))),
          nowMs: untilTs,
        });

  const boundedInput =
    sourceRows.length > EXEC_BRIEF_MAX_ROWS ? sourceRows.slice(0, EXEC_BRIEF_MAX_ROWS) : sourceRows;
  const rowsTruncated = Boolean(truncated || sourceRows.length > EXEC_BRIEF_MAX_ROWS);

  // Defense-in-depth: pre-filter by [sinceTs, untilTs] & workspace and pre-scrub string fields
  // with cleanWhitespaceSafe() BEFORE feeding all 5 engines (protects older v3.2.0 chargeback
  // against mid-token \n secret splits and invisible formatters, and guarantees 100% row parity
  // across all 5 engines even on custom >90d --since/--until spans).
  const wsFilterLower = opts.workspace ? opts.workspace.toLowerCase() : null;
  const wsFilterSanitizedLower = opts.workspace ? safeWsFilter.toLowerCase() : null;
  const scrubbedWindowRows = [];
  const chargebackRows = [];
  const remapForLongSpan = effectiveDays > 90;
  const chargebackDays = Math.max(1, Math.min(90, Math.ceil(effectiveDays)));

  for (const r of boundedInput) {
    const ts = parseRowTimestampMs(r);
    if (!Number.isFinite(ts) || ts < sinceTs || ts > untilTs) continue;
    const rawWs = r && r.workspace !== undefined && r.workspace !== null ? String(r.workspace) : 'default';
    const cleanWs = sanitizeExecBriefLabel(rawWs, EXEC_BRIEF_MAX_WORKSPACE_LENGTH, 'default');
    if (wsFilterLower) {
      const rawWsLower = rawWs.trim().toLowerCase();
      const cleanWsLower = cleanWs.toLowerCase();
      if (rawWsLower !== wsFilterLower && cleanWsLower !== wsFilterLower && cleanWsLower !== wsFilterSanitizedLower) {
        continue;
      }
    }
    const scrubbedRow = {
      ...r,
      workspace: cleanWs,
      provider: r.provider !== undefined && r.provider !== null ? cleanWhitespaceSafe(r.provider).trim() : r.provider,
      model: r.model !== undefined && r.model !== null ? cleanWhitespaceSafe(r.model).trim() : r.model,
      taskType: r.taskType !== undefined && r.taskType !== null ? cleanWhitespaceSafe(r.taskType).trim() : r.taskType,
      task_type:
        r.task_type !== undefined && r.task_type !== null ? cleanWhitespaceSafe(r.task_type).trim() : r.task_type,
      errorCode:
        r.errorCode !== undefined && r.errorCode !== null ? cleanWhitespaceSafe(r.errorCode).trim() : r.errorCode,
      error_code:
        r.error_code !== undefined && r.error_code !== null ? cleanWhitespaceSafe(r.error_code).trim() : r.error_code,
    };
    scrubbedWindowRows.push(scrubbedRow);
    chargebackRows.push(remapForLongSpan ? { ...scrubbedRow, createdAt: untilTs } : scrubbedRow);
  }

  // Run all 5 hardened FinOps engines on the exact same bounded, scrubbed ledger snapshot
  const chargebackReport = computeChargeback({
    rows: chargebackRows,
    days: chargebackDays,
    profile: 'ledger',
    workspace: null,
    budget,
    nowMs: untilTs,
    truncated: rowsTruncated,
    appVersion: safeAppVersion,
  });

  const pricingShockReport = computePricingShock({
    rows: scrubbedWindowRows,
    since: sinceIso,
    until: untilIso,
    profile: 'ledger',
    workspace: null,
    scenario: 'all',
    monthlyBudgetUsd: opts.monthlyBudgetUsd ?? undefined,
    budget,
    nowMs: untilTs,
    truncated: rowsTruncated,
    appVersion: safeAppVersion,
  });

  const cacheAuditReport = computeCacheAudit({
    rows: scrubbedWindowRows,
    since: sinceIso,
    until: untilIso,
    profile: 'ledger',
    workspace: null,
    budget,
    nowMs: untilTs,
    truncated: rowsTruncated,
    appVersion: safeAppVersion,
  });

  const sloReport = computeSloScorecard({
    rows: scrubbedWindowRows,
    since: sinceIso,
    until: untilIso,
    profile: 'ledger',
    workspace: null,
    nowMs: untilTs,
    truncated: rowsTruncated,
    appVersion: safeAppVersion,
  });

  const vendorRiskReport = computeVendorRiskAudit({
    rows: scrubbedWindowRows,
    since: sinceIso,
    until: untilIso,
    profile: 'ledger',
    workspace: null,
    privacyPolicy,
    nowMs: untilTs,
    truncated: rowsTruncated,
    appVersion: safeAppVersion,
  });

  // Pillar 1: Chargeback & Spend
  const cbTotals = chargebackReport.totals || {};
  const cbRecon = chargebackReport.reconciliation || {};
  const topWsEntry = Array.isArray(chargebackReport.costCenters) && chargebackReport.costCenters[0]
    ? chargebackReport.costCenters[0]
    : null;
  const resolvedMonthlyBudgetUsd =
    opts.monthlyBudgetUsd !== null
      ? opts.monthlyBudgetUsd
      : safeNonNeg(pricingShockReport?.baseline?.monthlyBudgetUsd, EXEC_BRIEF_MAX_BUDGET_USD) > 0
        ? round2(pricingShockReport.baseline.monthlyBudgetUsd)
        : DEFAULT_BUDGET.monthlyCapUsd;

  const totalRequests = Math.max(0, Math.round(finiteNum(vendorRiskReport.summary.totalRequests)));
  const totalSpendCentsBig = toSafeNonNegCentsBig(chargebackReport.totals.directSpendCents);

  // Use exact BigInt projected monthly spend (anchored to cacheAudit/slo 30-day projection so savings <= monthly spend)
  const effectiveDaysMilli = BigInt(Math.max(1, Math.round(effectiveDays * 1000)));
  const cbProjectedMonthlyBig = clampBig(
    (totalSpendCentsBig * 30_000n + effectiveDaysMilli / 2n) / effectiveDaysMilli,
    0n,
    MAX_SAFE_CENTS_BIG
  );
  const caProjectedMonthlyBig = toSafeNonNegCentsBig(cacheAuditReport.summary.projectedMonthlyActualCents);
  const sloProjectedMonthlyBig = toSafeNonNegCentsBig(sloReport.summary.projectedMonthlySpendCents);
  const projectedMonthlySpendCentsBig =
    caProjectedMonthlyBig >= sloProjectedMonthlyBig && caProjectedMonthlyBig >= cbProjectedMonthlyBig
      ? caProjectedMonthlyBig
      : sloProjectedMonthlyBig >= cbProjectedMonthlyBig
        ? sloProjectedMonthlyBig
        : cbProjectedMonthlyBig;

  const projectedMonthlySpendUsd = centsBigToUsd(projectedMonthlySpendCentsBig);
  const budgetUtilizationPct =
    resolvedMonthlyBudgetUsd > 0
      ? round2(Math.min(9999, (projectedMonthlySpendUsd / resolvedMonthlyBudgetUsd) * 100))
      : 0;

  const topWsSpendCentsBig = toSafeNonNegCentsBig(topWsEntry?.directSpendCents);
  const topWsSharePct = topWsEntry
    ? totalSpendCentsBig > 0n
      ? pctBig(topWsSpendCentsBig, totalSpendCentsBig)
      : round2(safeNonNeg(topWsEntry.billableSharePct, 100))
    : 0;

  const cbScoreObj = computeChargebackPillarScore({
    totalRequests,
    totalSpendCents: Number(totalSpendCentsBig),
    offloadRatePct: safeNonNeg(cbTotals.offloadRatePct, 100),
    budgetUtilizationPct,
    topWorkspaceSharePct: topWsSharePct,
    totalCostCenters: Math.max(0, Math.round(finiteNum(cbTotals.totalCostCenters))),
    reconciliationOk: Boolean(cbRecon.ok),
  });

  const chargebackPillar = {
    id: 'chargeback',
    name: 'Chargeback & Spend',
    score: cbScoreObj.score,
    grade: cbScoreObj.grade,
    totalRequests,
    totalSpendCents: Number(totalSpendCentsBig),
    totalSpendUsd: centsBigToUsd(totalSpendCentsBig),
    billableCents: Number(toSafeNonNegCentsBig(cbTotals.billableCents)),
    billableUsd: centsBigToUsd(toSafeNonNegCentsBig(cbTotals.billableCents)),
    projectedMonthlySpendCents: Number(projectedMonthlySpendCentsBig),
    projectedMonthlySpendUsd,
    monthlyBudgetUsd: resolvedMonthlyBudgetUsd,
    budgetUtilizationPct,
    avoidedCloudSpendUsd: round2(safeNonNeg(cbTotals.avoidedCloudSpendUsd, MAX_TOTAL_COST_USD)),
    offloadRatePct: round2(safeNonNeg(cbTotals.offloadRatePct, 100)),
    netRoiPct: round2(finiteNum(cbTotals.netRoiPct)),
    totalCostCenters: Math.max(0, Math.round(finiteNum(cbTotals.totalCostCenters))),
    topWorkspace: topWsEntry ? sanitizeExecBriefLabel(topWsEntry.workspace, 64, 'default') : 'none',
    topWorkspaceSpendCents: Number(topWsSpendCentsBig),
    topWorkspaceSpendUsd: centsBigToUsd(topWsSpendCentsBig),
    topWorkspaceSharePct: topWsSharePct,
    reconciliationOk: Boolean(cbRecon.ok),
  };

  // Pillar 2: Pricing-Shock Resilience
  const psSum = pricingShockReport.summary || {};
  const psWorstMonthlyDeltaCentsBig = toSafeNonNegCentsBig(
    Math.round(safeNonNeg(psSum.worstCaseMonthlyDeltaUsd, MAX_TOTAL_COST_USD) * 100)
  );
  const psWorstDeltaCentsBig = toSafeNonNegCentsBig(psSum.worstCaseDeltaCents);
  const psRiskScore = clampScore(psSum.riskScore);
  const pricingShockPillar = {
    id: 'pricing-shock',
    name: 'Pricing-Shock Resilience',
    score: clampScore(100 - psRiskScore),
    grade: String(psSum.resilienceGrade || 'RESILIENT'),
    resilienceGrade: String(psSum.resilienceGrade || 'RESILIENT'),
    riskScore: psRiskScore,
    scenarioCount: Math.max(0, Math.round(finiteNum(psSum.scenarioCount))),
    breachingScenarioCount: Math.max(0, Math.round(finiteNum(psSum.breachingScenarioCount))),
    shortestBreachDays:
      psSum.shortestBreachDays === null || psSum.shortestBreachDays === undefined
        ? null
        : round2(safeNonNeg(psSum.shortestBreachDays, 36500)),
    worstCaseScenarioId: sanitizeExecBriefLabel(psSum.worstCaseScenarioId || 'none', 64, 'none'),
    worstCaseLabel: sanitizeExecBriefLabel(psSum.worstCaseLabel || 'None', 96, 'None'),
    worstCaseSeverity: String(psSum.worstCaseSeverity || 'LOW'),
    worstCaseDeltaCents: Number(psWorstDeltaCentsBig),
    worstCaseDeltaUsd: centsBigToUsd(psWorstDeltaCentsBig),
    worstCaseDeltaPct: round2(finiteNum(psSum.worstCaseDeltaPct)),
    worstCaseMonthlyDeltaCents: Number(psWorstMonthlyDeltaCentsBig),
    worstCaseMonthlyDeltaUsd: centsBigToUsd(psWorstMonthlyDeltaCentsBig),
    worstCaseBudgetImpactPct: round2(safeNonNeg(psSum.worstCaseBudgetImpactPct, 100_000)),
    reconciliationOk: Boolean(psSum.reconciliationOk),
  };

  // Pillar 3: Prompt-Cache Efficiency
  const caSum = cacheAuditReport.summary || {};
  const caWasteCentsBig = toSafeNonNegCentsBig(caSum.recoverableWasteCents);
  const caMonthlyWasteCentsBig = toSafeNonNegCentsBig(caSum.projectedMonthlyWasteCents);
  const caSavedCentsBig = toSafeNonNegCentsBig(caSum.estimatedCacheSavingsCents);
  const caEffScore = clampScore(caSum.efficiencyScore);
  const cacheAuditPillar = {
    id: 'cache-audit',
    name: 'Prompt-Cache Efficiency',
    score: caEffScore,
    grade: String(caSum.grade || 'OPTIMAL'),
    efficiencyGrade: String(caSum.grade || 'OPTIMAL'),
    efficiencyScore: caEffScore,
    effectiveCacheHitRatePct: round2(safeNonNeg(caSum.effectiveCacheHitRatePct, 100)),
    targetHitRatePct: round2(safeNonNeg(caSum.targetHitRatePct, 100)),
    bloatRequestCount: Math.max(0, Math.round(finiteNum(caSum.bloatRequestCount))),
    bloatRatePct: round2(safeNonNeg(caSum.bloatRatePct, 100)),
    recoverableWasteCents: Number(caWasteCentsBig),
    recoverableWasteUsd: centsBigToUsd(caWasteCentsBig),
    projectedMonthlyWasteCents: Number(caMonthlyWasteCentsBig),
    projectedMonthlyWasteUsd: centsBigToUsd(caMonthlyWasteCentsBig),
    estimatedCacheSavingsCents: Number(caSavedCentsBig),
    estimatedCacheSavingsUsd: centsBigToUsd(caSavedCentsBig),
    reconciliationOk: Boolean(caSum.reconciliationOk),
  };

  // Pillar 4: SLO & Pareto Frontier
  const sloSum = sloReport.summary || {};
  const sloFrontierCentsBig = toSafeNonNegCentsBig(sloSum.frontierReclaimableCents);
  const sloMonthlyReclaimCentsBig = toSafeNonNegCentsBig(sloSum.projectedMonthlyReclaimableCents);
  const sloScore = clampScore(sloSum.sloScore);
  const sloPillar = {
    id: 'slo',
    name: 'SLO & Pareto Frontier',
    score: sloScore,
    grade: String(sloSum.status || 'HEALTHY'),
    sloStatus: String(sloSum.status || 'HEALTHY'),
    sloScore,
    p50LatencyMs: round2(safeNonNeg(sloSum.p50LatencyMs, 600_000)),
    p95LatencyMs: round2(safeNonNeg(sloSum.p95LatencyMs, 600_000)),
    p99LatencyMs: round2(safeNonNeg(sloSum.p99LatencyMs, 600_000)),
    successRatePct: round2(safeNonNeg(sloSum.successRatePct, 100)),
    errorRatePct: round2(safeNonNeg(sloSum.errorRatePct, 100)),
    errorBudgetRemainingPct: round2(safeNonNeg(sloSum.errorBudgetRemainingPct, 100)),
    errorBudgetBurnRate: round2(safeNonNeg(sloSum.errorBudgetBurnRate, 1000)),
    paretoOptimalCount: Math.max(0, Math.round(finiteNum(sloSum.paretoOptimalCount))),
    dominatedModelCount: Math.max(0, Math.round(finiteNum(sloSum.dominatedModelCount))),
    frontierReclaimableCents: Number(sloFrontierCentsBig),
    frontierReclaimableUsd: centsBigToUsd(sloFrontierCentsBig),
    projectedMonthlyReclaimableCents: Number(sloMonthlyReclaimCentsBig),
    projectedMonthlyReclaimableUsd: centsBigToUsd(sloMonthlyReclaimCentsBig),
    reconciliationOk: Boolean(sloSum.reconciliationOk),
  };

  // Pillar 5: Vendor Lock-In & HHI
  const vrSum = vendorRiskReport.summary || {};
  const vrLockInScore = clampScore(vrSum.lockInRiskScore);
  const vrNonPortCentsBig = toSafeNonNegCentsBig(vrSum.nonPortableSpendCents);
  const vendorRiskPillar = {
    id: 'vendor-risk',
    name: 'Vendor Lock-In & HHI',
    score: clampScore(100 - vrLockInScore),
    grade: String(vrSum.grade || 'DIVERSIFIED'),
    lockInGrade: String(vrSum.grade || 'DIVERSIFIED'),
    lockInRiskScore: vrLockInScore,
    providerSpendHhi: Math.max(0, Math.min(10_000, Math.round(finiteNum(vrSum.providerSpendHhi)))),
    providerSpendHhiBand: String(vrSum.providerSpendHhiBand || 'DIVERSIFIED'),
    providerRequestHhi: Math.max(0, Math.min(10_000, Math.round(finiteNum(vrSum.providerRequestHhi)))),
    providerRequestHhiBand: String(vrSum.providerRequestHhiBand || 'DIVERSIFIED'),
    dominantHhi: Math.max(0, Math.min(10_000, Math.round(finiteNum(vrSum.dominantHhi)))),
    distinctProviders: Math.max(0, Math.round(finiteNum(vrSum.distinctProviders))),
    effectiveProviderCount: round2(safeNonNeg(vrSum.effectiveProviderCount, 10_000)),
    topProvider: sanitizeExecBriefLabel(vrSum.topProvider || 'none', 64, 'none'),
    topProviderSharePct: round2(safeNonNeg(vrSum.topProviderSharePct, 100)),
    localIndependencePct: round2(safeNonNeg(vrSum.localIndependencePct, 100)),
    zdrCoveragePct: round2(safeNonNeg(vrSum.zdrCoveragePct, 100)),
    portableFallbackCoveragePct: round2(safeNonNeg(vrSum.portableFallbackCoveragePct, 100)),
    nonPortableSpendCents: Number(vrNonPortCentsBig),
    nonPortableSpendUsd: centsBigToUsd(vrNonPortCentsBig),
    nonPortableSpendSharePct: round2(safeNonNeg(vrSum.nonPortableSpendSharePct, 100)),
    reconciliationOk: Boolean(vrSum.reconciliationOk),
  };

  const pillars = {
    chargeback: chargebackPillar,
    pricingShock: pricingShockPillar,
    cacheAudit: cacheAuditPillar,
    slo: sloPillar,
    vendorRisk: vendorRiskPillar,
  };

  const pillarList = [
    chargebackPillar,
    pricingShockPillar,
    cacheAuditPillar,
    sloPillar,
    vendorRiskPillar,
  ];

  // Composite AI FinOps Maturity Score (0-100, equal 20% weighting across all 5 pillars)
  const compositeMaturityScore =
    totalRequests === 0
      ? 100
      : clampScore(
          (chargebackPillar.score +
            pricingShockPillar.score +
            cacheAuditPillar.score +
            sloPillar.score +
            vendorRiskPillar.score) /
            5
        );

  // Critical & warning pillar counts
  const criticalFlags = [
    chargebackPillar.grade === 'OVER_EXPOSED' || !chargebackPillar.reconciliationOk,
    pricingShockPillar.resilienceGrade === 'VULNERABLE',
    cacheAuditPillar.efficiencyGrade === 'WASTEFUL',
    sloPillar.sloStatus === 'BREACHED',
    vendorRiskPillar.lockInGrade === 'CRITICAL_LOCKIN',
  ];
  const criticalPillars = criticalFlags.filter(Boolean).length;

  const warningFlags = [
    chargebackPillar.grade === 'WATCH',
    pricingShockPillar.resilienceGrade === 'ELEVATED',
    cacheAuditPillar.efficiencyGrade === 'DRIFTING',
    sloPillar.sloStatus === 'AT_RISK',
    vendorRiskPillar.lockInGrade === 'CONCENTRATED',
  ];
  const warningPillars = warningFlags.filter(Boolean).length;
  const healthyPillars = Math.max(0, 5 - criticalPillars - warningPillars);

  // Executive Posture
  let executivePosture = 'BOARD_READY';
  if (totalRequests > 0) {
    if (
      compositeMaturityScore < 55 ||
      criticalPillars >= 2 ||
      (sloPillar.sloStatus === 'BREACHED' && vendorRiskPillar.lockInGrade === 'CRITICAL_LOCKIN')
    ) {
      executivePosture = 'EXECUTIVE_ATTENTION';
    } else if (
      compositeMaturityScore < 80 ||
      criticalPillars >= 1 ||
      warningPillars >= 1
    ) {
      executivePosture = 'ACTION_RECOMMENDED';
    }
  }

  // Exact BigInt Conservative Deduplicated Monthly Reclaimable Savings
  // Primary lever + 50% of secondary lever (prevents double-counting cache + Pareto on same spend),
  // strictly capped at projectedMonthlySpendCentsBig so savings never exceed spend.
  const grossMonthlyOpportunityCentsBig = clampBig(
    caMonthlyWasteCentsBig + sloMonthlyReclaimCentsBig,
    0n,
    MAX_SAFE_CENTS_BIG
  );
  const primaryLeverBig =
    caMonthlyWasteCentsBig >= sloMonthlyReclaimCentsBig ? caMonthlyWasteCentsBig : sloMonthlyReclaimCentsBig;
  const secondaryLeverBig =
    caMonthlyWasteCentsBig >= sloMonthlyReclaimCentsBig ? sloMonthlyReclaimCentsBig : caMonthlyWasteCentsBig;
  const rawDeduplicatedBig = primaryLeverBig + secondaryLeverBig / 2n;
  const deduplicatedMonthlyReclaimableCentsBig = clampBig(
    rawDeduplicatedBig,
    0n,
    projectedMonthlySpendCentsBig
  );
  const overlapDiscountCentsBig =
    grossMonthlyOpportunityCentsBig >= deduplicatedMonthlyReclaimableCentsBig
      ? grossMonthlyOpportunityCentsBig - deduplicatedMonthlyReclaimableCentsBig
      : 0n;
  const projectedMonthlyOptimizedCentsBig =
    projectedMonthlySpendCentsBig - deduplicatedMonthlyReclaimableCentsBig;
  const annualizedReclaimableCentsBig = clampBig(
    deduplicatedMonthlyReclaimableCentsBig * 12n,
    0n,
    MAX_SAFE_CENTS_BIG
  );
  const monthlyReclaimableSharePct = pctBig(
    deduplicatedMonthlyReclaimableCentsBig,
    projectedMonthlySpendCentsBig
  );

  const allPillarsReconciled = pillarList.every((p) => p.reconciliationOk === true);
  const reconciliationOk =
    allPillarsReconciled &&
    projectedMonthlyOptimizedCentsBig + deduplicatedMonthlyReclaimableCentsBig === projectedMonthlySpendCentsBig &&
    deduplicatedMonthlyReclaimableCentsBig <= projectedMonthlySpendCentsBig &&
    deduplicatedMonthlyReclaimableCentsBig + overlapDiscountCentsBig === grossMonthlyOpportunityCentsBig;

  const summary = {
    totalRequests,
    compositeMaturityScore,
    executivePosture,
    healthyPillars,
    warningPillars,
    criticalPillars,
    totalSpendCents: chargebackPillar.totalSpendCents,
    totalSpendUsd: chargebackPillar.totalSpendUsd,
    projectedMonthlySpendCents: Number(projectedMonthlySpendCentsBig),
    projectedMonthlySpendUsd,
    monthlyBudgetUsd: resolvedMonthlyBudgetUsd,
    budgetUtilizationPct,
    grossMonthlyOpportunityCents: Number(grossMonthlyOpportunityCentsBig),
    grossMonthlyOpportunityUsd: centsBigToUsd(grossMonthlyOpportunityCentsBig),
    overlapDiscountCents: Number(overlapDiscountCentsBig),
    overlapDiscountUsd: centsBigToUsd(overlapDiscountCentsBig),
    deduplicatedMonthlyReclaimableCents: Number(deduplicatedMonthlyReclaimableCentsBig),
    deduplicatedMonthlyReclaimableUsd: centsBigToUsd(deduplicatedMonthlyReclaimableCentsBig),
    monthlyReclaimableSharePct,
    projectedMonthlyOptimizedCents: Number(projectedMonthlyOptimizedCentsBig),
    projectedMonthlyOptimizedUsd: centsBigToUsd(projectedMonthlyOptimizedCentsBig),
    annualizedReclaimableCents: Number(annualizedReclaimableCentsBig),
    annualizedReclaimableUsd: centsBigToUsd(annualizedReclaimableCentsBig),
    reconciliationOk,
    allPillarsReconciled,
  };

  const actionPlan = buildExecutiveActionPlan({
    summary,
    pillars,
    chargebackReport,
    pricingShockReport,
    cacheAuditReport,
    sloReport,
    vendorRiskReport,
  });

  // Top 10 workspaces rollup for executive appendix (from chargeback cost centers)
  const topWorkspaces = Array.isArray(chargebackReport.costCenters)
    ? chargebackReport.costCenters.slice(0, 10).map((cc) => ({
        workspace: sanitizeExecBriefLabel(cc.workspace, 64, 'default'),
        requests: Math.max(0, Math.round(finiteNum(cc.requests))),
        directSpendCents: Number(toSafeNonNegCentsBig(cc.directSpendCents)),
        directSpendUsd: centsBigToUsd(toSafeNonNegCentsBig(cc.directSpendCents)),
        offloadRatePct: round2(safeNonNeg(cc.offloadRatePct, 100)),
        avoidedCloudSpendUsd: round2(safeNonNeg(cc.avoidedCloudSpendUsd, MAX_TOTAL_COST_USD)),
        dominantTier: sanitizeExecBriefLabel(cc.dominantTier || 'cloud', 16, 'cloud'),
        dominantModel: sanitizeExecBriefLabel(cc.dominantModel || 'unknown', 64, 'unknown'),
      }))
    : [];

  return {
    format: EXEC_BRIEF_FORMAT,
    schemaVersion: EXEC_BRIEF_SCHEMA_VERSION,
    generatedAt: new Date(nowTs).toISOString(),
    appVersion: safeAppVersion,
    days: round2(effectiveDays),
    profile: opts.profile,
    workspace: safeWsFilter,
    window: {
      since: sinceIso,
      until: untilIso,
    },
    rowsTruncated,
    summary,
    pillars,
    actionPlan,
    topWorkspaces,
  };
}

/* ------------------------------------------------------------------------- */
/* Read-Only Single-Read SQLite & Hub Loader                                 */
/* ------------------------------------------------------------------------- */

function readJsonSettingFromSqlite(db, key) {
  try {
    const tbl = db
      .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'settings'")
      .get();
    if (!tbl) return null;
    const row = db.prepare('SELECT value_json FROM settings WHERE key = ?').get(key);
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

function parseOptionalBool(raw) {
  if (raw === true || raw === 1 || raw === '1') return true;
  if (raw === false || raw === 0 || raw === '0') return false;
  if (typeof raw === 'string') {
    const s = raw.trim().toLowerCase();
    if (s === 'true' || s === 'yes') return true;
    if (s === 'false' || s === 'no') return false;
  }
  return undefined;
}

function readExecBriefRowsFromSqlite(db, sinceIso, untilIso) {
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
    const budget = readJsonSettingFromSqlite(db, 'budget');
    const privacyPolicy = readJsonSettingFromSqlite(db, 'privacy');
    let raw = [];
    try {
      const cols = new Set(db.prepare('PRAGMA table_info(savings_ledger);').all().map((c) => c.name));
      if (cols.size === 0) {
        return { rows: [], truncated: false, budget, privacyPolicy };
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
        cols.has('cache_read_tokens') ? 'cache_read_tokens' : 'NULL AS cache_read_tokens',
        cols.has('cache_write_tokens') ? 'cache_write_tokens' : 'NULL AS cache_write_tokens',
        cols.has('actual_cost_usd') ? 'actual_cost_usd' : '0 AS actual_cost_usd',
        cols.has('estimated_cloud_cost_usd') ? 'estimated_cloud_cost_usd' : '0 AS estimated_cloud_cost_usd',
        cols.has('latency_ms') ? 'latency_ms' : 'NULL AS latency_ms',
        cols.has('status') ? 'status' : "'ok' AS status",
        cols.has('error_code') ? 'error_code' : "'' AS error_code",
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
        .all(sinceIso, untilIso, EXEC_BRIEF_MAX_ROWS + 1);
    } catch (err) {
      if (err && /no such table/i.test(String(err.message || ''))) {
        return { rows: [], truncated: false, budget, privacyPolicy };
      }
      throw new Error('Unable to read SQLite ledger database');
    }

    const truncated = raw.length > EXEC_BRIEF_MAX_ROWS;
    const rows = raw
      .slice(0, EXEC_BRIEF_MAX_ROWS)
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
          r.cache_read_tokens === null || r.cache_read_tokens === undefined
            ? undefined
            : Number(r.cache_read_tokens),
        cacheWriteTokens:
          r.cache_write_tokens === null || r.cache_write_tokens === undefined
            ? undefined
            : Number(r.cache_write_tokens),
        actualCostUsd: Number(r.actual_cost_usd || 0),
        estimatedCloudCostUsd: Number(r.estimated_cloud_cost_usd || 0),
        latencyMs:
          r.latency_ms === null || r.latency_ms === undefined ? undefined : Number(r.latency_ms),
        status: r.status ?? 'ok',
        errorCode: r.error_code ?? '',
        fallbackUsed: parseOptionalBool(r.fallback_used) === true,
        zdr: r.zdr_flag === null || r.zdr_flag === undefined ? undefined : parseOptionalBool(r.zdr_flag),
        portable:
          r.portable_flag === null || r.portable_flag === undefined
            ? undefined
            : parseOptionalBool(r.portable_flag),
        createdAt: r.created_at,
      }));
    return { rows, truncated, budget, privacyPolicy };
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
 * Build the v3.7.0 Unified C-Suite AI FinOps Executive Board Pack from an AgentRelay hub
 * (`hub.getLedgerExecBriefRows()`), raw SQLite DatabaseSync, SQLite file path
 * (opened read-only with O_NOFOLLOW | O_NONBLOCK + sidecar checks), or `null` (synthetic profiles).
 */
export function buildExecBriefReport(source, options = {}, ctx = {}) {
  const hasInjectedNow = Boolean(ctx && typeof ctx.now === 'function');
  const nowFn = hasInjectedNow ? ctx.now : () => Date.now();
  const opts = normalizeExecBriefOptions(options);
  const { appVersion = '' } = options || {};
  const nowMs = resolveSafeNowMs(nowFn(), opts.days);
  const untilMs = opts.untilMs !== null ? opts.untilMs : nowMs;
  const sinceMs = opts.sinceMs !== null ? opts.sinceMs : untilMs - opts.days * DAY_MS;
  if (sinceMs > untilMs) {
    throw badRequest('since must be earlier than or equal to until');
  }
  if (untilMs - sinceMs > EXEC_BRIEF_MAX_SPAN_DAYS * DAY_MS) {
    throw badRequest(`time range between since and until must not exceed ${EXEC_BRIEF_MAX_SPAN_DAYS} days`);
  }

  if (opts.profile !== 'ledger') {
    return computeExecBrief({
      ...options,
      rows: [],
      nowMs,
      truncated: false,
      appVersion,
    });
  }

  if (source && typeof source.getLedgerExecBriefRows === 'function') {
    const snap = source.getLedgerExecBriefRows({
      days: opts.days,
      ...(hasInjectedNow || opts.sinceMs !== null || opts.untilMs !== null
        ? { sinceIso: new Date(sinceMs).toISOString(), untilIso: new Date(untilMs).toISOString() }
        : {}),
      limit: EXEC_BRIEF_MAX_ROWS,
    });
    return computeExecBrief({
      ...options,
      rows: snap.rows,
      budget: snap.budget ?? options.budget ?? null,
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
    const snap = source.getLedgerCompareRows({ days: spanDaysFromNow, limit: EXEC_BRIEF_MAX_ROWS });
    const budget = typeof source.getBudget === 'function' ? source.getBudget() : null;
    const privacyPolicy = typeof source.getPrivacyPolicy === 'function' ? source.getPrivacyPolicy() : null;
    return computeExecBrief({
      ...options,
      rows: snap.rows,
      budget,
      privacyPolicy,
      nowMs: hasInjectedNow || opts.untilMs !== null ? nowMs : snap.nowMs ?? nowMs,
      truncated: snap.truncated,
      appVersion,
    });
  }

  if (source && typeof source.prepare === 'function') {
    const sinceIso = new Date(sinceMs).toISOString();
    const untilIso = new Date(untilMs).toISOString();
    const data = readExecBriefRowsFromSqlite(source, sinceIso, untilIso);
    return computeExecBrief({ ...options, ...data, nowMs, appVersion });
  }

  if (typeof source === 'string' && source.trim()) {
    if (EB_CONTROL_CHARS_RE.test(source)) {
      throw new Error('Database path must be a valid printable file path');
    }
    const trimmedPath = source.trim();
    const sinceIso = new Date(sinceMs).toISOString();
    const untilIso = new Date(untilMs).toISOString();
    if (trimmedPath === ':memory:') {
      const db = new DatabaseSync(':memory:', { readOnly: true });
      try {
        const data = readExecBriefRowsFromSqlite(db, sinceIso, untilIso);
        return computeExecBrief({ ...options, ...data, nowMs, appVersion });
      } finally {
        db.close();
      }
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

      const data = readExecBriefRowsFromSqlite(db, sinceIso, untilIso);
      return computeExecBrief({ ...options, ...data, nowMs, appVersion });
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

  throw new Error('Exec-brief ledger synthesis requires an AgentRelay hub, a SQLite database, or a SQLite path');
}

export function buildExecBriefHtmlReport(source, options = {}, ctx = {}) {
  const report = buildExecBriefReport(source, options, ctx);
  return { report, html: formatExecBriefHtml(report) };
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
const fmtPctUnbounded = (n, dp = 1) => `${Math.max(0, Math.min(9999, finiteNum(n))).toFixed(dp)}%`;
const fmtInt = (n) => String(Math.max(0, Math.round(finiteNum(n))));
const fmtHhi = (n) => String(Math.max(0, Math.min(10_000, Math.round(finiteNum(n)))));
const fmtMs = (n) => `${Math.max(0, Math.min(600_000, Math.round(finiteNum(n))))}ms`;

const safeText = (s) => cleanWhitespaceSafe(s);

const MD_DEFANG_COLON = '\u0000MDCOLON\u0000';
const MD_DEFANG_DOT = '\u0000MDDOT\u0000';
const MD_DEFANG_AT = '\u0000MDAT\u0000';

const defangMdLinksCore = (s, { colon = '[:]', dot = '[.]', at = '[@]' } = {}) =>
  String(s ?? '')
    .replace(/(?<![a-z0-9+.-])([0-9+.-]*[a-z][a-z0-9+.-]*):\/\//gi, `$1${colon}//`)
    .replace(/(?<![A-Za-z0-9+.-])(mailto|xmpp):(?=[^\s(])/gi, `$1${colon}`)
    .replace(/(?<![A-Za-z0-9._%+-])([A-Za-z0-9._%+-]+)@([A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)+)/g, `$1${at}$2`)
    .replace(/(?<![A-Za-z0-9.-])(www)\.(?=[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)/gi, `$1${dot}`);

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

function safeActionList(report) {
  if (!report || !Array.isArray(report.actionPlan)) return [];
  return report.actionPlan
    .filter((a) => a && typeof a === 'object' && !Array.isArray(a))
    .slice(0, 5);
}

function safeWorkspaceList(report) {
  if (!report || !Array.isArray(report.topWorkspaces)) return [];
  return report.topWorkspaces
    .filter((w) => w && typeof w === 'object' && !Array.isArray(w))
    .slice(0, 10);
}

function extractPillarRows(report) {
  const p = report && typeof report.pillars === 'object' && report.pillars ? report.pillars : {};
  const cb = p.chargeback && typeof p.chargeback === 'object' ? p.chargeback : {};
  const ps = p.pricingShock && typeof p.pricingShock === 'object' ? p.pricingShock : {};
  const ca = p.cacheAudit && typeof p.cacheAudit === 'object' ? p.cacheAudit : {};
  const sl = p.slo && typeof p.slo === 'object' ? p.slo : {};
  const vr = p.vendorRisk && typeof p.vendorRisk === 'object' ? p.vendorRisk : {};

  return [
    {
      id: 'chargeback',
      name: 'Chargeback & Spend',
      score: clampScore(cb.score),
      grade: safeText(cb.grade || 'OPTIMAL'),
      headlineMetric: `${fmtUsd(cb.totalSpendUsd)} (${fmtUsd(cb.projectedMonthlySpendUsd)}/mo)`,
      detail: `Top WS "${safeText(cb.topWorkspace || 'none')}" (${fmtPct(cb.topWorkspaceSharePct)}) · Offload ${fmtPct(cb.offloadRatePct)} · Budget ${fmtPctUnbounded(cb.budgetUtilizationPct)}`,
      reconciliationOk: Boolean(cb.reconciliationOk),
    },
    {
      id: 'pricing-shock',
      name: 'Pricing-Shock Resilience',
      score: clampScore(ps.score),
      grade: safeText(ps.resilienceGrade || ps.grade || 'RESILIENT'),
      headlineMetric: `+${fmtUsd(ps.worstCaseMonthlyDeltaUsd)}/mo worst shock`,
      detail: `${safeText(ps.worstCaseLabel || 'None')} (${safeText(ps.worstCaseSeverity || 'LOW')}) · Risk ${clampScore(ps.riskScore)}/100 · ${fmtInt(ps.breachingScenarioCount)} breach(es)`,
      reconciliationOk: Boolean(ps.reconciliationOk),
    },
    {
      id: 'cache-audit',
      name: 'Prompt-Cache Efficiency',
      score: clampScore(ca.efficiencyScore ?? ca.score),
      grade: safeText(ca.efficiencyGrade || ca.grade || 'OPTIMAL'),
      headlineMetric: `${fmtPct(ca.effectiveCacheHitRatePct)} hit rate · ${fmtUsd(ca.projectedMonthlyWasteUsd)}/mo waste`,
      detail: `Target ${fmtPct(ca.targetHitRatePct, 0)} · Bloat ${fmtInt(ca.bloatRequestCount)} reqs · Window waste ${fmtUsd(ca.recoverableWasteUsd)}`,
      reconciliationOk: Boolean(ca.reconciliationOk),
    },
    {
      id: 'slo',
      name: 'SLO & Pareto Frontier',
      score: clampScore(sl.sloScore ?? sl.score),
      grade: safeText(sl.sloStatus || sl.grade || 'HEALTHY'),
      headlineMetric: `p95 ${fmtMs(sl.p95LatencyMs)} · ${fmtPct(sl.successRatePct)} ok`,
      detail: `Budget left ${fmtPct(sl.errorBudgetRemainingPct)} · Frontier reclaim ${fmtUsd(sl.projectedMonthlyReclaimableUsd)}/mo (${fmtInt(sl.dominatedModelCount)} dominated)`,
      reconciliationOk: Boolean(sl.reconciliationOk),
    },
    {
      id: 'vendor-risk',
      name: 'Vendor Lock-In & HHI',
      score: clampScore(vr.score),
      grade: safeText(vr.lockInGrade || vr.grade || 'DIVERSIFIED'),
      headlineMetric: `Spend HHI ${fmtHhi(vr.providerSpendHhi)} · Top ${safeText(vr.topProvider || 'none')}`,
      detail: `Local ${fmtPct(vr.localIndependencePct)} · ZDR ${fmtPct(vr.zdrCoveragePct)} · Portable ${fmtPct(vr.portableFallbackCoveragePct)} · Risk ${clampScore(vr.lockInRiskScore)}/100`,
      reconciliationOk: Boolean(vr.reconciliationOk),
    },
  ];
}

/**
 * Formula-injection safe CSV cell sanitizer (OWASP CSV Injection + bidi strip + secret scrubbing).
 */
export function sanitizeExecBriefCsvCell(value) {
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

export function formatExecBriefText(report) {
  const r = report && typeof report === 'object' ? report : computeExecBrief();
  const s = r.summary && typeof r.summary === 'object' ? r.summary : {};
  const pillarRows = extractPillarRows(r);
  const actions = safeActionList(r);
  const workspaces = safeWorkspaceList(r);

  const lines = [
    'AgentRelay C-Suite AI FinOps Executive Board Pack',
    `Profile: ${safeText(r.profile || EXEC_BRIEF_DEFAULT_PROFILE)} | Window: ${round2(r.days || EXEC_BRIEF_DEFAULT_DAYS)}d | Workspace: ${safeText(r.workspace || 'all')} | Requests: ${fmtInt(s.totalRequests)}`,
    `Executive Posture: ${safeText(s.executivePosture || 'BOARD_READY')} | Composite Maturity Score: ${clampScore(s.compositeMaturityScore)}/100 | Reconciliation: ${s.reconciliationOk ? 'PENNY EXACT' : 'MISMATCH'}`,
    `Monthly Run-Rate: ${fmtUsd(s.projectedMonthlySpendUsd)}/mo vs ${fmtUsd(s.monthlyBudgetUsd)}/mo cap (${fmtPctUnbounded(s.budgetUtilizationPct)}) | Window Spend: ${fmtUsd(s.totalSpendUsd)}`,
    `Deduplicated Monthly Reclaimable: ${fmtUsd(s.deduplicatedMonthlyReclaimableUsd)}/mo (${fmtPct(s.monthlyReclaimableSharePct)} of spend, ${fmtUsd(s.annualizedReclaimableUsd)}/yr) | Optimized Run-Rate: ${fmtUsd(s.projectedMonthlyOptimizedUsd)}/mo`,
    '',
    '5-Pillar FinOps Health Scorecard:',
  ];

  for (const pr of pillarRows) {
    lines.push(
      `  - ${pr.name} [${pr.grade} | ${pr.score}/100]: ${pr.headlineMetric} | ${pr.detail}`
    );
  }

  if (workspaces.length) {
    lines.push('');
    lines.push('Top Workspaces (Chargeback Attribution):');
    for (const w of workspaces.slice(0, 5)) {
      lines.push(
        `  - ${safeText(w.workspace || 'default')}: ${fmtUsd(w.directSpendUsd)} (${fmtInt(w.requests)} reqs, offload ${fmtPct(w.offloadRatePct)}, avoided ${fmtUsd(w.avoidedCloudSpendUsd)}, ${safeText(w.dominantTier)}/${safeText(w.dominantModel)})`
      );
    }
  }

  if (actions.length) {
    lines.push('');
    lines.push('Top-5 Prioritized Executive Action Plan:');
    for (const a of actions) {
      const impact = a.estimatedMonthlyImpactCents > 0 ? ` (~${fmtUsd(a.estimatedMonthlyImpactUsd)}/mo)` : '';
      lines.push(
        `  ${fmtInt(a.rank)}. [${safeText(a.priority || 'LOW')} | ${safeText(a.pillar || 'governance')} | ${safeText(a.owner || 'FinOps')}] ${safeText(a.title || '')}${impact}: ${safeText(a.action || '')}`
      );
    }
  }

  return `${lines.join('\n')}\n`;
}

export function formatExecBriefJson(report) {
  const r = report && typeof report === 'object' ? report : computeExecBrief();
  return `${JSON.stringify(r, (_k, v) => (typeof v === 'string' ? cleanWhitespaceSafe(v) : v), 2)}\n`;
}

export const EXEC_BRIEF_CSV_COLUMNS = Object.freeze([
  'section',
  'item_id',
  'name',
  'grade_or_priority',
  'score_or_rank',
  'primary_metric',
  'monthly_impact_usd',
  'detail',
  'reconciliation_ok',
  'executive_posture',
  'composite_maturity_score',
  'profile',
  'workspace_filter',
]);

export function formatExecBriefCsv(report) {
  const r = report && typeof report === 'object' ? report : computeExecBrief();
  const s = r.summary && typeof r.summary === 'object' ? r.summary : {};
  const pillarRows = extractPillarRows(r);
  const actions = safeActionList(r);
  const workspaces = safeWorkspaceList(r);

  const posture = String(s.executivePosture ?? 'BOARD_READY');
  const compScore = clampScore(s.compositeMaturityScore);
  const prof = String(r.profile ?? EXEC_BRIEF_DEFAULT_PROFILE);
  const wsFilter = String(r.workspace ?? 'all');

  const lines = [EXEC_BRIEF_CSV_COLUMNS.map((h) => sanitizeExecBriefCsvCell(h)).join(',')];

  const emitRow = (section, itemId, name, gradeOrPrio, scoreOrRank, primaryMetric, monthlyImpactUsd, detail, reconOk) => {
    const row = [
      section,
      String(itemId ?? ''),
      String(name ?? ''),
      String(gradeOrPrio ?? ''),
      Math.max(0, Math.round(finiteNum(scoreOrRank))),
      String(primaryMetric ?? ''),
      round2(safeNonNeg(monthlyImpactUsd, MAX_TOTAL_COST_USD)),
      String(detail ?? ''),
      Boolean(reconOk),
      posture,
      compScore,
      prof,
      wsFilter,
    ];
    lines.push(row.map(sanitizeExecBriefCsvCell).join(','));
  };

  emitRow(
    'summary',
    'executive-board-pack',
    'Composite AI FinOps Maturity',
    posture,
    compScore,
    `${fmtUsd(s.projectedMonthlySpendUsd)}/mo`,
    s.deduplicatedMonthlyReclaimableUsd,
    `Annualized reclaimable ${fmtUsd(s.annualizedReclaimableUsd)}/yr; optimized ${fmtUsd(s.projectedMonthlyOptimizedUsd)}/mo`,
    s.reconciliationOk
  );

  for (const pr of pillarRows) {
    const pObj =
      pr.id === 'chargeback'
        ? r.pillars?.chargeback
        : pr.id === 'pricing-shock'
          ? r.pillars?.pricingShock
          : pr.id === 'cache-audit'
            ? r.pillars?.cacheAudit
            : pr.id === 'slo'
              ? r.pillars?.slo
              : r.pillars?.vendorRisk;
    const impact =
      pr.id === 'cache-audit'
        ? pObj?.projectedMonthlyWasteUsd
        : pr.id === 'slo'
          ? pObj?.projectedMonthlyReclaimableUsd
          : pr.id === 'pricing-shock'
            ? pObj?.worstCaseMonthlyDeltaUsd
            : 0;
    emitRow('pillar', pr.id, pr.name, pr.grade, pr.score, pr.headlineMetric, impact, pr.detail, pr.reconciliationOk);
  }

  for (const w of workspaces) {
    emitRow(
      'workspace',
      w.workspace,
      w.workspace,
      w.dominantTier || 'cloud',
      w.requests,
      fmtUsd(w.directSpendUsd),
      w.avoidedCloudSpendUsd,
      `Offload ${fmtPct(w.offloadRatePct)}; dominant model ${w.dominantModel || 'unknown'}`,
      s.reconciliationOk
    );
  }

  for (const a of actions) {
    emitRow(
      'action',
      a.id || `ACTION_${a.rank}`,
      a.title || '',
      a.priority || 'LOW',
      a.rank || 1,
      a.owner || 'FinOps',
      a.estimatedMonthlyImpactUsd,
      a.action || '',
      s.reconciliationOk
    );
  }

  return `${lines.join('\r\n')}\r\n`;
}

export function formatExecBriefMarkdown(report) {
  const r = report && typeof report === 'object' ? report : computeExecBrief();
  const s = r.summary && typeof r.summary === 'object' ? r.summary : {};
  const pillarRows = extractPillarRows(r);
  const actions = safeActionList(r);
  const workspaces = safeWorkspaceList(r);

  const lines = [
    '# AgentRelay C-Suite AI FinOps Executive Board Pack',
    '',
    `- **Profile:** ${safeMdCode(r.profile || EXEC_BRIEF_DEFAULT_PROFILE)} | **Window:** ${round2(r.days || EXEC_BRIEF_DEFAULT_DAYS)}d | **Workspace:** ${safeMdCode(r.workspace || 'all')} | **Requests:** ${fmtInt(s.totalRequests)}`,
    `- **Executive Posture:** **${safeMd(s.executivePosture || 'BOARD_READY')}** | **Composite Maturity Score:** \`${clampScore(s.compositeMaturityScore)}/100\` | **Reconciliation:** ${s.reconciliationOk ? 'PENNY EXACT (`$0.00` drift)' : 'MISMATCH'}`,
    `- **Monthly Run-Rate:** **${fmtUsd(s.projectedMonthlySpendUsd)}/mo** vs **${fmtUsd(s.monthlyBudgetUsd)}/mo** budget (${fmtPctUnbounded(s.budgetUtilizationPct)}) | **Window Spend:** ${fmtUsd(s.totalSpendUsd)}`,
    `- **Deduplicated Monthly Reclaimable Savings:** **${fmtUsd(s.deduplicatedMonthlyReclaimableUsd)}/mo** (${fmtPct(s.monthlyReclaimableSharePct)} of run-rate, **${fmtUsd(s.annualizedReclaimableUsd)}/yr**) | **Optimized Run-Rate:** **${fmtUsd(s.projectedMonthlyOptimizedUsd)}/mo**`,
    '',
    '## 5-Pillar AI FinOps Scorecard',
    '',
    '| Pillar | Status / Grade | Score | Headline Metric | Executive Detail |',
    '|---|---|---:|---|---|',
  ];

  for (const pr of pillarRows) {
    lines.push(
      `| **${safeMd(pr.name)}** | **${safeMd(pr.grade)}** | \`${pr.score}/100\` | ${safeMd(pr.headlineMetric)} | ${safeMd(pr.detail)} |`
    );
  }

  if (workspaces.length) {
    lines.push('');
    lines.push('## Top Workspaces (Chargeback Attribution)');
    lines.push('');
    lines.push('| Workspace | Requests | Direct Spend | Offload % | Cloud Avoided | Dominant Tier / Model |');
    lines.push('|---|---:|---:|---:|---:|---|');
    for (const w of workspaces) {
      lines.push(
        `| **${safeMd(w.workspace || 'default')}** | ${fmtInt(w.requests)} | ${fmtUsd(w.directSpendUsd)} | ${fmtPct(w.offloadRatePct)} | ${fmtUsd(w.avoidedCloudSpendUsd)} | ${safeMd(w.dominantTier || 'cloud')} / ${safeMdCode(w.dominantModel || 'unknown')} |`
      );
    }
  }

  lines.push('');
  lines.push('## Top-5 Prioritized Executive Action Plan');
  lines.push('');
  if (!actions.length) {
    lines.push('- No immediate FinOps remediation actions required.');
  } else {
    for (const a of actions) {
      const impact = a.estimatedMonthlyImpactCents > 0 ? ` — est. **${fmtUsd(a.estimatedMonthlyImpactUsd)}/mo**` : '';
      lines.push(
        `${fmtInt(a.rank)}. **[${safeMd(a.priority || 'LOW')}] ${safeMd(a.title || '')}** (${safeMdCode(a.pillar || 'governance')} · ${safeMd(a.owner || 'FinOps')}${impact}): ${safeMd(a.action || '')}`
      );
    }
  }

  return `${lines.join('\n')}\n`;
}

/* ------------------------------------------------------------------------- */
/* Standalone Airgapped Dark-Mode Executive SVG HTML Board Pack              */
/* ------------------------------------------------------------------------- */

export const EXEC_BRIEF_HTML_CSS = `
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
.svg-grid { stroke: #23304a; stroke-width: 1; fill: none; }
.svg-axis { stroke: #475569; stroke-width: 1.2; }
.svg-target { stroke: #34d399; stroke-width: 1.5; stroke-dasharray: 6 4; opacity: 0.9; }
.bar-track { fill: #0f172a; stroke: #23304a; stroke-width: 1; }
.bar-ok { fill: #34d399; opacity: 0.92; }
.bar-warn { fill: #fbbf24; opacity: 0.92; }
.bar-fail { fill: #f87171; opacity: 0.92; }
.radar-ring { fill: none; stroke: #23304a; stroke-width: 1; }
.radar-target { fill: none; stroke: #34d399; stroke-width: 1.2; stroke-dasharray: 4 3; opacity: 0.7; }
.radar-poly { fill: rgba(56, 189, 248, 0.24); stroke: #38bdf8; stroke-width: 2.2; }
.radar-dot { fill: #38bdf8; stroke: #070b14; stroke-width: 1.5; }
.svg-label { fill: #94a3b8; font-family: ui-monospace, "SFMono-Regular", Menlo, Consolas, monospace; font-size: 11px; }
.svg-title { fill: #e2e8f0; font-family: system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; font-size: 12px; font-weight: 700; }
.svg-val { fill: #e2e8f0; font-family: ui-monospace, "SFMono-Regular", Menlo, Consolas, monospace; font-size: 11px; font-weight: 700; }
.legend { display: flex; gap: 14px; flex-wrap: wrap; margin-top: 8px; font-size: 12px; color: var(--muted); }
.leg-item { display: inline-flex; align-items: center; gap: 6px; }
.leg-swatch { display: inline-block; width: 10px; height: 10px; border-radius: 2px; }
.sw-ok { background: #34d399; }
.sw-warn { background: #fbbf24; }
.sw-fail { background: #f87171; }
.sw-radar { background: #38bdf8; }
table { width: 100%; border-collapse: collapse; margin-top: 10px; font-size: 13px; }
th, td { border-bottom: 1px solid var(--line); padding: 7px 8px; text-align: left; vertical-align: top; }
th { color: var(--muted); font-weight: 600; font-size: 12px; text-transform: uppercase; letter-spacing: 0.04em; }
td.num, th.num { text-align: right; font-family: var(--mono); white-space: nowrap; }
.mono { font-family: var(--mono); font-size: 12px; }
.sub { display: block; color: var(--muted); font-size: 12px; margin-top: 2px; }
ol.action-list { list-style: none; padding: 0; margin: 8px 0 0; display: grid; gap: 8px; }
ol.action-list li { background: var(--surface-2); border: 1px solid var(--line); border-radius: 8px; padding: 10px 12px; }
footer { color: var(--muted); font-size: 12px; text-align: center; margin-top: 20px; }
@media print {
  :root { color-scheme: light; --bg: #ffffff; --surface: #ffffff; --surface-2: #f8fafc; --ink: #0f172a; --muted: #475569; --line: #cbd5e1; }
  body { font-size: 10.5pt; }
  main { max-width: none; padding: 0; }
}
`;

export const EXEC_BRIEF_HTML_STYLE_HASH = `sha256-${crypto
  .createHash('sha256')
  .update(EXEC_BRIEF_HTML_CSS, 'utf8')
  .digest('base64')}`;

export const EXEC_BRIEF_HTML_CSP = `default-src 'none'; style-src '${EXEC_BRIEF_HTML_STYLE_HASH}'; img-src 'none'; font-src 'none'; script-src 'none'; connect-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'`;

export const escExecBriefHtml = (v) => escHtml(defangUrls(cleanWhitespaceSafe(v)));

const ALLOWED_HTML_POSTURE = Object.assign(Object.create(null), {
  BOARD_READY: 'b-ok',
  ACTION_RECOMMENDED: 'b-warn',
  EXECUTIVE_ATTENTION: 'b-fail',
});

const ALLOWED_HTML_GRADE = Object.assign(Object.create(null), {
  OPTIMAL: 'b-ok',
  HEALTHY: 'b-ok',
  RESILIENT: 'b-ok',
  DIVERSIFIED: 'b-ok',
  MODERATE: 'b-info',
  WATCH: 'b-warn',
  ELEVATED: 'b-warn',
  DRIFTING: 'b-warn',
  AT_RISK: 'b-warn',
  CONCENTRATED: 'b-warn',
  OVER_EXPOSED: 'b-fail',
  VULNERABLE: 'b-fail',
  WASTEFUL: 'b-fail',
  BREACHED: 'b-fail',
  CRITICAL_LOCKIN: 'b-fail',
});

const ALLOWED_HTML_PRIO = Object.assign(Object.create(null), {
  LOW: 'b-ok',
  MEDIUM: 'b-info',
  HIGH: 'b-warn',
  CRITICAL: 'b-fail',
});

const postureCls = (p) => {
  const k = String(p ?? '').toUpperCase();
  return Object.hasOwn(ALLOWED_HTML_POSTURE, k) ? ALLOWED_HTML_POSTURE[k] : 'b-info';
};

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

function renderExecBriefChartSvg(report) {
  const W = 980;
  const H = 330;
  const pillarRows = extractPillarRows(report);

  // Left panel: 5-Pillar Horizontal Health Bar Chart (x: 190..540)
  const barX = 195;
  const barMaxW = 330;
  const barTop = 58;
  const barRowH = 48;
  const barH = 22;
  const targetX = barX + barMaxW * 0.8; // 80/100 Board-Ready threshold

  const barElements = [];
  for (let tick = 0; tick <= 100; tick += 25) {
    const tx = barX + (barMaxW * tick) / 100;
    barElements.push(
      `<line class="svg-grid" x1="${fmtSvgCoord(tx, 0, W)}" y1="${fmtSvgCoord(barTop - 10, 0, H)}" x2="${fmtSvgCoord(tx, 0, W)}" y2="${fmtSvgCoord(barTop + 5 * barRowH - 8, 0, H)}"/>` +
        `<text class="svg-label" x="${fmtSvgCoord(tx, 0, W)}" y="${fmtSvgCoord(barTop + 5 * barRowH + 8, 0, H)}" text-anchor="middle">${tick}</text>`
    );
  }
  barElements.push(
    `<line class="svg-target" x1="${fmtSvgCoord(targetX, 0, W)}" y1="${fmtSvgCoord(barTop - 14, 0, H)}" x2="${fmtSvgCoord(targetX, 0, W)}" y2="${fmtSvgCoord(barTop + 5 * barRowH - 8, 0, H)}"/>` +
      `<text class="svg-label" x="${fmtSvgCoord(targetX, 0, W)}" y="${fmtSvgCoord(barTop - 18, 0, H)}" text-anchor="middle">Board-Ready (80)</text>`
  );

  pillarRows.forEach((pr, idx) => {
    const sc = clampScore(pr.score);
    const y = barTop + idx * barRowH;
    const fillW = (barMaxW * sc) / 100;
    const barCls = sc >= 80 ? 'bar-ok' : sc >= 55 ? 'bar-warn' : 'bar-fail';
    barElements.push(
      `<text class="svg-label" x="${fmtSvgCoord(barX - 10, 0, W)}" y="${fmtSvgCoord(y + 15, 0, H)}" text-anchor="end">${escExecBriefHtml(pr.name)}</text>` +
        `<rect class="bar-track" x="${fmtSvgCoord(barX, 0, W)}" y="${fmtSvgCoord(y, 0, H)}" width="${fmtSvgCoord(barMaxW, 1, W)}" height="${fmtSvgCoord(barH, 1, H)}" rx="4"/>` +
        `<rect class="${barCls}" x="${fmtSvgCoord(barX, 0, W)}" y="${fmtSvgCoord(y, 0, H)}" width="${fmtSvgCoord(fillW, 0, barMaxW)}" height="${fmtSvgCoord(barH, 1, H)}" rx="4" data-pillar-id="${escExecBriefHtml(pr.id)}"/>` +
        `<text class="svg-val" x="${fmtSvgCoord(barX + barMaxW + 10, 0, W)}" y="${fmtSvgCoord(y + 15, 0, H)}" text-anchor="start">${escExecBriefHtml(`${sc}/100`)}</text>`
    );
  });

  // Right panel: 5-Axis Pentagon FinOps Maturity Radar Chart (cx: 785, cy: 175, r: 105)
  const cx = 785;
  const cy = 178;
  const radius = 104;
  const shortAxisLabels = ['Chargeback', 'Shock', 'Cache', 'SLO', 'Vendor HHI'];
  const axisPoint = (idx, pctVal) => {
    const angle = -Math.PI / 2 + (idx * 2 * Math.PI) / 5;
    const r = (radius * Math.max(0, Math.min(130, finiteNum(pctVal)))) / 100;
    return [cx + Math.cos(angle) * r, cy + Math.sin(angle) * r];
  };

  const radarElements = [];
  for (const ringPct of [25, 50, 75, 100]) {
    const pts = [0, 1, 2, 3, 4]
      .map((i) => {
        const [px, py] = axisPoint(i, ringPct);
        return `${fmtSvgCoord(px, 0, W)},${fmtSvgCoord(py, 0, H)}`;
      })
      .join(' ');
    radarElements.push(`<polygon class="radar-ring" points="${pts}"/>`);
  }
  const targetPts = [0, 1, 2, 3, 4]
    .map((i) => {
      const [px, py] = axisPoint(i, 80);
      return `${fmtSvgCoord(px, 0, W)},${fmtSvgCoord(py, 0, H)}`;
    })
    .join(' ');
  radarElements.push(`<polygon class="radar-target" points="${targetPts}"/>`);

  const scorePoints = [];
  pillarRows.forEach((pr, idx) => {
    const [ax, ay] = axisPoint(idx, 100);
    const [lx, ly] = axisPoint(idx, 122);
    const [vx, vy] = axisPoint(idx, clampScore(pr.score));
    scorePoints.push(`${fmtSvgCoord(vx, 0, W)},${fmtSvgCoord(vy, 0, H)}`);
    radarElements.push(
      `<line class="svg-grid" x1="${fmtSvgCoord(cx, 0, W)}" y1="${fmtSvgCoord(cy, 0, H)}" x2="${fmtSvgCoord(ax, 0, W)}" y2="${fmtSvgCoord(ay, 0, H)}"/>` +
        `<text class="svg-label" x="${fmtSvgCoord(lx, 0, W)}" y="${fmtSvgCoord(ly + 4, 0, H)}" text-anchor="middle">${escExecBriefHtml(shortAxisLabels[idx] || pr.id)}</text>`
    );
  });

  radarElements.push(`<polygon class="radar-poly" points="${scorePoints.join(' ')}"/>`);
  pillarRows.forEach((pr, idx) => {
    const [vx, vy] = axisPoint(idx, clampScore(pr.score));
    radarElements.push(
      `<circle class="radar-dot" cx="${fmtSvgCoord(vx, 0, W)}" cy="${fmtSvgCoord(vy, 0, H)}" r="4" data-radar-pillar="${escExecBriefHtml(pr.id)}"/>`
    );
  });

  return `<svg class="chart" id="execBriefChart" viewBox="0 0 ${W} ${H}" role="img" aria-label="5-Pillar AI FinOps Health Scorecard Bar and Radar Maturity Chart">
<text class="svg-title" x="${fmtSvgCoord(barX, 0, W)}" y="24">5-Pillar Health Scorecard (0–100)</text>
<text class="svg-title" x="${fmtSvgCoord(cx, 0, W)}" y="24" text-anchor="middle">FinOps Maturity Radar</text>
${barElements.join('\n')}
${radarElements.join('\n')}
</svg>`;
}

/**
 * Standalone, 100% airgapped dark-mode C-Suite AI FinOps Executive Board Pack HTML Report.
 * Zero <script>, zero on*=, zero inline style=, zero <form>, zero external URLs.
 */
export function formatExecBriefHtml(report) {
  const r = report && typeof report === 'object' ? report : computeExecBrief();
  const s = r.summary && typeof r.summary === 'object' ? r.summary : {};
  const pillarRows = extractPillarRows(r);
  const actions = safeActionList(r);
  const workspaces = safeWorkspaceList(r);

  const safeGenAt = cleanWhitespaceSafe(String(r.generatedAt || '').replace('T', ' ').replace(/\.\d+Z$/, ' UTC'));
  const posture = safeText(s.executivePosture || 'BOARD_READY').toUpperCase();
  const compScore = clampScore(s.compositeMaturityScore);

  const kpi = (label, value, note = '') =>
    `<div class="kpi"><div class="kpi-label">${escExecBriefHtml(label)}</div><div class="kpi-value">${escExecBriefHtml(value)}</div>${note ? `<div class="kpi-note">${escExecBriefHtml(note)}</div>` : ''}</div>`;

  const pillarTrs = pillarRows
    .map(
      (pr) =>
        `<tr>` +
        `<td><strong>${escExecBriefHtml(pr.name)}</strong></td>` +
        `<td><span class="badge ${gradeCls(pr.grade)}">${escExecBriefHtml(pr.grade)}</span></td>` +
        `<td class="num"><strong>${escExecBriefHtml(`${pr.score}/100`)}</strong></td>` +
        `<td class="mono">${escExecBriefHtml(pr.headlineMetric)}</td>` +
        `<td>${escExecBriefHtml(pr.detail)}</td>` +
        `</tr>`
    )
    .join('\n');

  const wsTrs = workspaces.length
    ? workspaces
        .map(
          (w) =>
            `<tr>` +
            `<td><strong>${escExecBriefHtml(w.workspace || 'default')}</strong></td>` +
            `<td class="num">${escExecBriefHtml(fmtInt(w.requests))}</td>` +
            `<td class="num"><strong>${escExecBriefHtml(fmtUsd(w.directSpendUsd))}</strong></td>` +
            `<td class="num">${escExecBriefHtml(fmtPct(w.offloadRatePct))}</td>` +
            `<td class="num">${escExecBriefHtml(fmtUsd(w.avoidedCloudSpendUsd))}</td>` +
            `<td class="mono">${escExecBriefHtml(`${w.dominantTier || 'cloud'} · ${w.dominantModel || 'unknown'}`)}</td>` +
            `</tr>`
        )
        .join('\n')
    : '<tr><td colspan="6">No workspace usage recorded in this window.</td></tr>';

  const actionItems = actions.length
    ? actions
        .map((a) => {
          const impact =
            a.estimatedMonthlyImpactCents > 0 ? ` · Est. ${fmtUsd(a.estimatedMonthlyImpactUsd)}/mo` : '';
          return (
            `<li>` +
            `<span class="badge ${prioCls(a.priority)}">#${escExecBriefHtml(fmtInt(a.rank))} ${escExecBriefHtml(a.priority || 'LOW')}</span> ` +
            `<span class="badge b-info">${escExecBriefHtml(a.pillar || 'governance')}</span> ` +
            `<strong>${escExecBriefHtml(a.title || '')}</strong>` +
            `<span class="sub">${escExecBriefHtml(`Owner: ${a.owner || 'FinOps'}${impact} — ${a.action || ''}`)}</span>` +
            `</li>`
          );
        })
        .join('\n')
    : '<li>No immediate FinOps remediation actions required.</li>';

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="${EXEC_BRIEF_HTML_CSP}">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<meta name="color-scheme" content="dark">
<title>AgentRelay C-Suite AI FinOps Executive Board Pack · ${escExecBriefHtml(r.profile || EXEC_BRIEF_DEFAULT_PROFILE)}</title>
<style>${EXEC_BRIEF_HTML_CSS}</style>
</head>
<body>
<main>
<header>
  <div>
    <h1>AgentRelay C-Suite AI FinOps Executive Board Pack</h1>
    <p class="meta">Profile: ${escExecBriefHtml(r.profile || EXEC_BRIEF_DEFAULT_PROFILE)} · Window: ${escExecBriefHtml(String(round2(r.days || EXEC_BRIEF_DEFAULT_DAYS)))}d · Workspace: ${escExecBriefHtml(r.workspace || 'all')} · Requests: ${escExecBriefHtml(fmtInt(s.totalRequests))} · Generated ${escExecBriefHtml(safeGenAt)}${r.appVersion ? ` · AgentRelay v${escExecBriefHtml(r.appVersion)}` : ''}</p>
  </div>
  <div class="badges">
    <span class="badge ${postureCls(posture)}">${escExecBriefHtml(posture)}</span>
    <span class="badge b-info">MATURITY ${escExecBriefHtml(String(compScore))}/100</span>
    <span class="badge ${s.reconciliationOk ? 'b-ok' : 'b-fail'}">${s.reconciliationOk ? 'PENNY EXACT' : 'MISMATCH'}</span>
    <span class="badge b-ok">AIRGAPPED · 0 EXTERNAL URLS</span>
  </div>
</header>

<section>
  <h2>Executive Financial &amp; Resilience Summary</h2>
  <div class="kpis">
    ${kpi('Composite Maturity', `${compScore}/100`, `${fmtInt(s.healthyPillars)} healthy · ${fmtInt(s.warningPillars)} warn · ${fmtInt(s.criticalPillars)} critical`)}
    ${kpi('Monthly Run-Rate', `${fmtUsd(s.projectedMonthlySpendUsd)}/mo`, `${fmtPctUnbounded(s.budgetUtilizationPct)} of ${fmtUsd(s.monthlyBudgetUsd)} cap`)}
    ${kpi('Monthly Reclaimable', `${fmtUsd(s.deduplicatedMonthlyReclaimableUsd)}/mo`, `${fmtPct(s.monthlyReclaimableSharePct)} deduplicated · ${fmtUsd(s.annualizedReclaimableUsd)}/yr`)}
    ${kpi('Optimized Run-Rate', `${fmtUsd(s.projectedMonthlyOptimizedUsd)}/mo`, `Overlap discount ${fmtUsd(s.overlapDiscountUsd)}/mo`)}
    ${kpi('Worst-Case Shock', `+${fmtUsd(r.pillars?.pricingShock?.worstCaseMonthlyDeltaUsd)}/mo`, `${safeText(r.pillars?.pricingShock?.resilienceGrade || 'RESILIENT')} · ${safeText(r.pillars?.pricingShock?.worstCaseLabel || 'None')}`)}
    ${kpi('Vendor HHI / SLO p95', `${fmtHhi(r.pillars?.vendorRisk?.providerSpendHhi)} / ${fmtMs(r.pillars?.slo?.p95LatencyMs)}`, `Local ${fmtPct(r.pillars?.vendorRisk?.localIndependencePct)} · ZDR ${fmtPct(r.pillars?.vendorRisk?.zdrCoveragePct)}`)}
  </div>
</section>

<section>
  <h2>5-Pillar FinOps Health Scorecard &amp; Maturity Radar</h2>
  <div class="chart-wrap">
    <p class="chart-title">Unified 5-Pillar Score Synthesis (Chargeback, Pricing-Shock, Prompt-Cache, SLO/Pareto, Vendor HHI)</p>
    <p class="chart-sub">Each pillar is scored 0–100 against deterministic FinOps guardrails. Exact BigInt safe-cent math guarantees Optimized Run-Rate + Deduplicated Reclaimable = Projected Monthly Spend.</p>
    ${renderExecBriefChartSvg(r)}
    <div class="legend">
      <span class="leg-item"><span class="leg-swatch sw-ok"></span>Board-Ready (&ge; 80)</span>
      <span class="leg-item"><span class="leg-swatch sw-warn"></span>Action Recommended (55–79)</span>
      <span class="leg-item"><span class="leg-swatch sw-fail"></span>Executive Attention (&lt; 55)</span>
      <span class="leg-item"><span class="leg-swatch sw-radar"></span>5-Axis Maturity Polygon</span>
    </div>
  </div>
</section>

<section>
  <h2>5-Pillar Executive Scorecard</h2>
  <table>
    <thead>
      <tr>
        <th scope="col">FinOps Pillar</th>
        <th scope="col">Grade / Status</th>
        <th scope="col" class="num">Score</th>
        <th scope="col">Headline Metric</th>
        <th scope="col">Executive Detail</th>
      </tr>
    </thead>
    <tbody>
${pillarTrs}
    </tbody>
  </table>
</section>

<section>
  <h2>Top Workspaces (Chargeback Attribution)</h2>
  <table>
    <thead>
      <tr>
        <th scope="col">Workspace</th>
        <th scope="col" class="num">Requests</th>
        <th scope="col" class="num">Direct Spend</th>
        <th scope="col" class="num">Offload %</th>
        <th scope="col" class="num">Cloud Avoided</th>
        <th scope="col">Dominant Tier / Model</th>
      </tr>
    </thead>
    <tbody>
${wsTrs}
    </tbody>
  </table>
</section>

<section>
  <h2>Top-5 Prioritized Executive Action Plan</h2>
  <ol class="action-list">
${actionItems}
  </ol>
</section>

<footer>
  Generated locally by AgentRelay · Zero external requests · Zero JavaScript · SHA-256 CSP hardened
</footer>
</main>
</body>
</html>
`;
}
