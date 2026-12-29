/**
 * v3.0.0 — Zero-Dependency OpenTelemetry OTLP/JSON GenAI FinOps Telemetry Exporter.
 *
 * Pure, read-only, 100% offline OTLP/JSON v1.3.0 exporter converting AgentRelay SQLite
 * ledger rows (opened with `{ readOnly: true }` + `PRAGMA query_only = ON`, bounded <= 250,000 rows,
 * lookback 1..90 days) OR deterministic synthetic profiles (`balanced`, `bulk-heavy`, `deep-review`)
 * into standards-compliant:
 *   - OTLP/JSON Traces (`resourceSpans`) with GenAI semantic convention attributes
 *     (`gen_ai.system`, `gen_ai.request.model`, `gen_ai.usage.input_tokens`, `gen_ai.usage.output_tokens`,
 *      `agentrelay.tier`, `agentrelay.workspace`, `agentrelay.cost_usd`, `agentrelay.cloud_savings_usd`,
 *      `agentrelay.latency_ms`) and deterministic SHA-256 32-hex `traceId` / 16-hex `spanId`,
 *     capped at <= 500 preview spans (`spansTruncated: boolean`).
 *   - OTLP/JSON Metrics (`resourceMetrics`) with exact aggregated Sum / Gauge data points per tier
 *     (`agentrelay.requests.total`, `agentrelay.spend.usd`, `agentrelay.savings.usd`,
 *      `agentrelay.tokens.total`, `agentrelay.offload.ratio`, `agentrelay.latency.p95_ms`).
 *   - Compliance & Redaction Self-Audit Summary (`zeroSecretLeaks`, `zeroOutboundNetwork`,
 *     `otlpSchemaVersion`, `spansExported`, `metricsExported`, `estimatedPayloadBytes`).
 *
 * Zero external dependencies. Zero outbound network calls.
 */
import crypto from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { cleanSecretSafe } from './anomalies.mjs';
import { defangUrls, escHtml } from './report-html.mjs';
import { DEFAULT_BUDGET } from './router.mjs';

export const OTEL_FORMAT = 'agentrelay-otel-export';
export const OTEL_SCHEMA_VERSION = '1.3.0';
export const OTEL_MIN_DAYS = 1;
export const OTEL_MAX_DAYS = 90;
export const OTEL_DEFAULT_DAYS = 30;
export const OTEL_PROFILES = Object.freeze(['ledger', 'balanced', 'bulk-heavy', 'deep-review']);
export const OTEL_DEFAULT_PROFILE = 'ledger';
export const OTEL_DEFAULT_SERVICE_NAME = 'agentrelay';
export const OTEL_MAX_SERVICE_NAME_LENGTH = 64;
export const OTEL_MAX_WORKSPACE_LENGTH = 128;
export const OTEL_MIN_MAX_SPANS = 1;
export const OTEL_MAX_SPANS = 500;
export const OTEL_DEFAULT_MAX_SPANS = 200;
export const OTEL_MAX_ROWS = 250_000;
export const OTEL_TIERS = Object.freeze(['local', 'overflow', 'cloud']);
export const OTEL_QUERY_PARAMS = Object.freeze(['days', 'profile', 'workspace', 'serviceName', 'maxSpans']);
export const OTEL_METRIC_NAMES = Object.freeze([
  'agentrelay.requests.total',
  'agentrelay.spend.usd',
  'agentrelay.savings.usd',
  'agentrelay.tokens.total',
  'agentrelay.offload.ratio',
  'agentrelay.latency.p95_ms',
]);

const DAY_MS = 86_400_000;
const MINUTE_MS = 60_000;
const MAX_ENTRY_COST_USD = 1e9;
const MAX_TOTAL_COST_USD = MAX_ENTRY_COST_USD * OTEL_MAX_ROWS;
const MAX_ENTRY_TOKENS = 1e12;
const MAX_TOTAL_TOKENS = MAX_ENTRY_TOKENS * OTEL_MAX_ROWS;
const MAX_ENTRY_LATENCY_MS = 3_600_000;
const MAX_SAFE_DATE_MS = 8.64e15;
const MAX_OTLP_UNIX_MS = 9_223_372_036_854;
const MAX_PROVIDER_LEN = 64;
const MAX_MODEL_LEN = 128;

// eslint-disable-next-line no-control-regex
const OTEL_CONTROL_CHARS_RE = /[\u0000-\u001f\u007f-\u009f\u2028\u2029]/;

const cleanOtelSecretSafe = (s) => cleanSecretSafe(s);

const OTEL_TIER_ALIASES = Object.assign(Object.create(null), {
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

const DEFAULT_PROVIDER_BY_TIER = Object.assign(Object.create(null), {
  local: 'lm-studio',
  overflow: 'openrouter',
  cloud: 'cloud-primary',
});

const DEFAULT_MODEL_BY_TIER = Object.assign(Object.create(null), {
  local: 'qwen3.5-9b',
  overflow: 'qwen/qwen4-35b-a3b',
  cloud: 'primary-cloud',
});

const badRequest = (message) => Object.assign(new Error(message), { statusCode: 400 });
const isOtelBlank = (v) => v === undefined || v === null || v === '';
const cmpStr = (a, b) => (a < b ? -1 : a > b ? 1 : 0);

const otelFiniteNum = (n) => {
  const v = Number(n);
  return Number.isFinite(v) ? v : 0;
};

const otelSafeNonNeg = (v, max = Infinity) => {
  const n = Number(v);
  if (!Number.isFinite(n) || n <= 0) return 0;
  return Number.isFinite(max) ? Math.min(n, max) : n;
};

const otelRound6 = (n) => {
  const v = otelFiniteNum(n);
  const scaled = v * 1e6;
  return Number.isFinite(scaled) ? Math.round(scaled) / 1e6 : 0;
};

const otelRound2 = (n) => {
  const v = otelFiniteNum(n);
  const scaled = v * 100;
  return Number.isFinite(scaled) ? Math.round(scaled) / 100 : 0;
};

const otelPct = (part, whole) =>
  Number.isFinite(part) && Number.isFinite(whole) && whole > 0 ? otelRound2((part / whole) * 100) : 0;

/**
 * Strip ANSI/control -> scrub secrets BEFORE truncation.
 * Ensures no prefix-split, mid-token ANSI-split, or truncated secret survives in any OTLP attribute.
 */
export function sanitizeOtelAttr(value, maxLen = OTEL_MAX_WORKSPACE_LENGTH, fallback = 'default') {
  const cleaned = cleanOtelSecretSafe(String(value ?? '').trim())
    .replace(/[\r\n\t]+/g, ' ')
    .slice(0, maxLen)
    .trim();
  return cleaned || fallback;
}

export function sanitizeOtelServiceName(value) {
  const stripped = cleanOtelSecretSafe(String(value ?? '').trim())
    .replace(/[\r\n\t]+/g, ' ')
    .replace(/[<>"'`\\]/g, '');
  const cleaned = cleanSecretSafe(stripped)
    .slice(0, OTEL_MAX_SERVICE_NAME_LENGTH)
    .trim();
  return cleaned || OTEL_DEFAULT_SERVICE_NAME;
}

function resolveSafeNowMs(rawNow, days) {
  if (rawNow === null || rawNow === undefined || rawNow === '' || typeof rawNow === 'boolean') {
    return Date.now();
  }
  const n = Number(rawNow);
  const minNow = -MAX_SAFE_DATE_MS + days * DAY_MS;
  return Number.isFinite(n) && n >= minNow && n <= MAX_SAFE_DATE_MS ? n : Date.now();
}

function msToUnixNanoStr(ms) {
  const safe = Number.isFinite(ms) ? Math.min(MAX_OTLP_UNIX_MS, Math.max(0, Math.round(ms))) : 0;
  return (BigInt(safe) * 1_000_000n).toString();
}

function computePercentile(sortedNums, p) {
  if (!sortedNums.length) return null;
  if (sortedNums.length === 1) return otelRound2(sortedNums[0]);
  const rank = Math.ceil((p / 100) * sortedNums.length) - 1;
  const idx = Math.max(0, Math.min(sortedNums.length - 1, rank));
  return otelRound2(sortedNums[idx]);
}

function makeDeterministicIds(canonicalKey) {
  const digest = crypto.createHash('sha256').update(canonicalKey, 'utf8').digest('hex');
  // TraceId: 32 lowercase hex chars; SpanId: 16 lowercase hex chars (guaranteed non-zero)
  const traceId = digest.slice(0, 32);
  const spanId = digest.slice(32, 48);
  return {
    traceId: /^0+$/.test(traceId) ? '00000000000000000000000000000001' : traceId,
    spanId: /^0+$/.test(spanId) ? '0000000000000001' : spanId,
  };
}

/* ------------------------------------------------------------------------- */
/* Option Validation & Strict 5-Param Query Allowlist                        */
/* ------------------------------------------------------------------------- */

function parseOtelDays(val) {
  if (isOtelBlank(val)) return OTEL_DEFAULT_DAYS;
  const n =
    typeof val === 'number'
      ? val
      : typeof val === 'string' && /^\s*-?\d+\s*$/.test(val)
        ? Number(val)
        : NaN;
  if (!Number.isInteger(n) || n < OTEL_MIN_DAYS || n > OTEL_MAX_DAYS) {
    throw badRequest(`days must be a whole number between ${OTEL_MIN_DAYS} and ${OTEL_MAX_DAYS}`);
  }
  return n;
}

function parseOtelProfile(val) {
  if (isOtelBlank(val)) return OTEL_DEFAULT_PROFILE;
  if (typeof val !== 'string') {
    throw badRequest(`profile must be one of: ${OTEL_PROFILES.join(', ')}`);
  }
  const norm = val.trim().toLowerCase();
  if (!OTEL_PROFILES.includes(norm)) {
    throw badRequest(`profile must be one of: ${OTEL_PROFILES.join(', ')}`);
  }
  return norm;
}

function parseOtelWorkspace(val) {
  if (isOtelBlank(val)) return null;
  if (typeof val !== 'string') throw badRequest('workspace must be a string');
  if (val.length > OTEL_MAX_WORKSPACE_LENGTH) {
    throw badRequest(`workspace must be ${OTEL_MAX_WORKSPACE_LENGTH} characters or fewer`);
  }
  if (OTEL_CONTROL_CHARS_RE.test(val)) {
    throw badRequest('workspace must contain printable characters only');
  }
  const trimmed = val.trim();
  if (!trimmed || trimmed.toLowerCase() === 'all') return null;
  return trimmed;
}

function parseOtelServiceName(val) {
  if (isOtelBlank(val)) return OTEL_DEFAULT_SERVICE_NAME;
  if (typeof val !== 'string') throw badRequest('serviceName must be a string');
  if (val.length > OTEL_MAX_SERVICE_NAME_LENGTH) {
    throw badRequest(`serviceName must be ${OTEL_MAX_SERVICE_NAME_LENGTH} characters or fewer`);
  }
  if (OTEL_CONTROL_CHARS_RE.test(val)) {
    throw badRequest('serviceName must contain printable characters only');
  }
  const trimmed = val.trim();
  if (!trimmed) return OTEL_DEFAULT_SERVICE_NAME;
  return sanitizeOtelServiceName(trimmed);
}

function parseOtelMaxSpans(val) {
  if (isOtelBlank(val)) return OTEL_DEFAULT_MAX_SPANS;
  const n =
    typeof val === 'number'
      ? val
      : typeof val === 'string' && /^\s*-?\d+\s*$/.test(val)
        ? Number(val)
        : NaN;
  if (!Number.isInteger(n) || n < OTEL_MIN_MAX_SPANS || n > OTEL_MAX_SPANS) {
    throw badRequest(`maxSpans must be a whole number between ${OTEL_MIN_MAX_SPANS} and ${OTEL_MAX_SPANS}`);
  }
  return n;
}

/**
 * Validate & normalize v3.0.0 OTel exporter options.
 * Throws Error with `statusCode: 400` on invalid input (never reflects untrusted input).
 */
export function normalizeOtelOptions({ days, profile, workspace, serviceName, maxSpans } = {}) {
  return {
    days: parseOtelDays(days),
    profile: parseOtelProfile(profile),
    workspace: parseOtelWorkspace(workspace),
    serviceName: parseOtelServiceName(serviceName),
    maxSpans: parseOtelMaxSpans(maxSpans),
  };
}

/**
 * Strict 5-param query allowlist for GET /api/otel:
 * `days`, `profile`, `workspace`, `serviceName`, `maxSpans`.
 * Rejects unknown, duplicate, prototype, blank (non-workspace), and out-of-bounds params with 400.
 */
export function parseOtelQuery(searchParams) {
  const raw = Object.create(null);
  for (const name of new Set(searchParams.keys())) {
    if (!OTEL_QUERY_PARAMS.includes(name)) {
      throw badRequest(`unknown query parameter (allowed: ${OTEL_QUERY_PARAMS.join(', ')})`);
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
  return normalizeOtelOptions(raw);
}

/* ------------------------------------------------------------------------- */
/* Deterministic Synthetic FinOps Telemetry Profiles                         */
/* ------------------------------------------------------------------------- */

/**
 * Generate deterministic synthetic ledger rows across `days` for `balanced`, `bulk-heavy`, or `deep-review`.
 */
export function generateSyntheticOtelRows(
  profile,
  { days = OTEL_DEFAULT_DAYS, nowMs = Date.now() } = {}
) {
  const spanDays = Math.max(OTEL_MIN_DAYS, Math.min(OTEL_MAX_DAYS, Math.round(otelFiniteNum(days) || OTEL_DEFAULT_DAYS)));
  const safeNow = resolveSafeNowMs(nowMs, spanDays);

  if (profile !== 'balanced' && profile !== 'bulk-heavy' && profile !== 'deep-review') {
    return [];
  }

  const rows = [];
  const cloudInRate = DEFAULT_BUDGET.cloudInputPerM / 1e6;
  const cloudOutRate = DEFAULT_BUDGET.cloudOutputPerM / 1e6;
  const estCloud = (inTok, outTok) => otelRound6(inTok * cloudInRate + outTok * cloudOutRate);

  const pushRow = (ws, tier, provider, model, inTok, outTok, costUsd, latencyMs, ts) => {
    if (ts < safeNow - spanDays * DAY_MS || ts > safeNow) return;
    const baseUsd = Math.max(costUsd, estCloud(inTok, outTok));
    rows.push({
      workspace: ws,
      tier,
      provider,
      model,
      inputTokens: inTok,
      outputTokens: outTok,
      actualCostUsd: otelRound6(costUsd),
      estimatedCloudCostUsd: otelRound6(baseUsd),
      latencyMs,
      status: 'ok',
      fallback: false,
      createdAt: ts,
    });
  };

  const sampleDays = Math.min(spanDays, 14);

  if (profile === 'balanced') {
    const wss = ['hq', 'api', 'docs', 'research'];
    for (let d = sampleDays - 1; d >= 0; d--) {
      const anchor = safeNow - d * DAY_MS - 20 * MINUTE_MS;
      for (let i = 0; i < 12; i++) {
        const ts = anchor - i * 95 * MINUTE_MS;
        const ws = wss[(d + i) % wss.length];
        const tier = i < 8 ? 'local' : i < 11 ? 'overflow' : 'cloud';
        const provider = tier === 'local' ? 'lm-studio' : tier === 'overflow' ? 'openrouter' : 'anthropic';
        const model =
          tier === 'local' ? 'qwen3.5-9b' : tier === 'overflow' ? 'qwen/qwen4-35b-a3b' : 'claude-sonnet-4';
        const inTok = tier === 'overflow' ? 4800 + (i % 3) * 350 : tier === 'cloud' ? 2400 + (i % 3) * 200 : 900 + (i % 4) * 140;
        const outTok = tier === 'cloud' ? 540 + (i % 3) * 70 : tier === 'overflow' ? 320 + (i % 3) * 45 : 170 + (i % 4) * 25;
        const cost = tier === 'local' ? 0 : tier === 'overflow' ? 0.0085 : 0.036;
        const lat = tier === 'local' ? 320 + (i % 4) * 40 : tier === 'overflow' ? 810 + (i % 3) * 65 : 1420 + (i % 3) * 110;
        pushRow(ws, tier, provider, model, inTok, outTok, cost, lat, ts);
      }
    }
    return rows;
  }

  if (profile === 'bulk-heavy') {
    const wss = ['docs', 'ops', 'etl', 'hq'];
    for (let d = sampleDays - 1; d >= 0; d--) {
      const anchor = safeNow - d * DAY_MS - 15 * MINUTE_MS;
      for (let i = 0; i < 16; i++) {
        const ts = anchor - i * 70 * MINUTE_MS;
        const ws = wss[(d + i) % wss.length];
        const tier = i < 13 ? 'local' : i < 15 ? 'overflow' : 'cloud';
        const provider = tier === 'local' ? 'lm-studio' : tier === 'overflow' ? 'openrouter' : 'openai';
        const model =
          tier === 'local' ? 'qwen3.5-9b' : tier === 'overflow' ? 'qwen/qwen4-35b-a3b' : 'gpt-5';
        const inTok = tier === 'overflow' ? 12500 + (i % 3) * 1200 : tier === 'cloud' ? 3100 + (i % 2) * 300 : 1850 + (i % 4) * 240;
        const outTok = tier === 'local' ? 210 + (i % 3) * 20 : tier === 'overflow' ? 420 + (i % 2) * 40 : 620;
        const cost = tier === 'local' ? 0 : tier === 'overflow' ? 0.011 : 0.052;
        const lat = tier === 'local' ? 390 + (i % 4) * 45 : tier === 'overflow' ? 920 + (i % 3) * 80 : 1760 + (i % 2) * 150;
        pushRow(ws, tier, provider, model, inTok, outTok, cost, lat, ts);
      }
    }
    return rows;
  }

  // profile === 'deep-review'
  const wss = ['billing', 'security', 'compliance', 'architecture'];
  for (let d = sampleDays - 1; d >= 0; d--) {
    const anchor = safeNow - d * DAY_MS - 18 * MINUTE_MS;
    for (let i = 0; i < 12; i++) {
      const ts = anchor - i * 90 * MINUTE_MS;
      const ws = wss[(d + i) % wss.length];
      const tier = i < 3 ? 'local' : i < 8 ? 'overflow' : 'cloud';
      const provider = tier === 'local' ? 'lm-studio' : tier === 'overflow' ? 'openrouter' : 'anthropic';
      const model =
        tier === 'local' ? 'qwen3.5-9b' : tier === 'overflow' ? 'deepseek/deepseek-v3.2' : 'claude-opus-4';
      const inTok = tier === 'overflow' ? 9200 + (i % 3) * 900 : tier === 'cloud' ? 6400 + (i % 3) * 700 : 1100 + (i % 3) * 150;
      const outTok = tier === 'cloud' ? 1400 + (i % 3) * 180 : tier === 'overflow' ? 880 + (i % 3) * 110 : 210;
      const cost = tier === 'local' ? 0 : tier === 'overflow' ? 0.029 : 0.145;
      const lat = tier === 'local' ? 410 + (i % 3) * 35 : tier === 'overflow' ? 1350 + (i % 3) * 120 : 2650 + (i % 3) * 240;
      pushRow(ws, tier, provider, model, inTok, outTok, cost, lat, ts);
    }
  }
  return rows;
}

/* ------------------------------------------------------------------------- */
/* Core Pure OTLP/JSON Export Engine                                         */
/* ------------------------------------------------------------------------- */

function normalizeOtelRow(row, pricing) {
  if (!row || typeof row !== 'object') return null;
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
  if (!Object.hasOwn(OTEL_TIER_ALIASES, rawTier)) return null;
  const tier = OTEL_TIER_ALIASES[rawTier];

  const workspace = sanitizeOtelAttr(row.workspace || 'default', OTEL_MAX_WORKSPACE_LENGTH, 'default');
  const provider = sanitizeOtelAttr(
    row.provider || DEFAULT_PROVIDER_BY_TIER[tier],
    MAX_PROVIDER_LEN,
    DEFAULT_PROVIDER_BY_TIER[tier]
  );
  const model = sanitizeOtelAttr(
    row.model || DEFAULT_MODEL_BY_TIER[tier],
    MAX_MODEL_LEN,
    DEFAULT_MODEL_BY_TIER[tier]
  );

  const inputTokens = Math.round(otelSafeNonNeg(row.inputTokens ?? row.input_tokens_est, MAX_ENTRY_TOKENS));
  const outputTokens = Math.round(otelSafeNonNeg(row.outputTokens ?? row.output_tokens_est, MAX_ENTRY_TOKENS));
  const actualCostUsd = otelRound6(otelSafeNonNeg(row.actualCostUsd ?? row.actual_cost_usd, MAX_ENTRY_COST_USD));

  const rawEst = row.estimatedCloudCostUsd ?? row.estimated_cloud_cost_usd;
  let estimatedCloudCostUsd = otelRound6(otelSafeNonNeg(rawEst, MAX_ENTRY_COST_USD));
  if (estimatedCloudCostUsd <= 0 && (inputTokens > 0 || outputTokens > 0 || actualCostUsd > 0)) {
    const derived =
      (inputTokens * otelSafeNonNeg(pricing.cloudInputPerM, 1e6)) / 1e6 +
      (outputTokens * otelSafeNonNeg(pricing.cloudOutputPerM, 1e6)) / 1e6;
    estimatedCloudCostUsd = otelRound6(Math.min(MAX_ENTRY_COST_USD, Math.max(actualCostUsd, derived)));
  }
  const cloudSavingsUsd = otelRound6(Math.max(0, estimatedCloudCostUsd - actualCostUsd));

  const rawLat = row.latencyMs ?? row.latency_ms;
  const latNum =
    rawLat === null || rawLat === undefined || rawLat === '' || typeof rawLat === 'boolean' ? NaN : Number(rawLat);
  const latencyMs =
    Number.isFinite(latNum) && latNum >= 0 ? otelRound2(Math.min(MAX_ENTRY_LATENCY_MS, latNum)) : 0;
  const hasLatencySample = Number.isFinite(latNum) && latNum >= 0;

  const isError = String(row.status ?? 'ok').trim().toLowerCase() === 'error';

  return {
    workspace,
    tier,
    provider,
    model,
    inputTokens,
    outputTokens,
    actualCostUsd,
    estimatedCloudCostUsd,
    cloudSavingsUsd,
    latencyMs,
    hasLatencySample,
    isError,
    ts,
    createdAt: new Date(ts).toISOString(),
  };
}

function otlpStrAttr(key, value) {
  return { key, value: { stringValue: String(value ?? '') } };
}

function otlpIntAttr(key, value) {
  const n = Math.max(0, Math.round(otelFiniteNum(value)));
  return { key, value: { intValue: String(n) } };
}

function otlpDoubleAttr(key, value) {
  return { key, value: { doubleValue: otelRound6(value) } };
}

function emptyTierAcc() {
  return {
    requests: 0,
    spendUsd: 0,
    cloudBaselineUsd: 0,
    savingsUsd: 0,
    inputTokens: 0,
    outputTokens: 0,
    latencies: [],
  };
}

/**
 * Pure, deterministic, zero-dependency OTLP/JSON FinOps Telemetry Exporter.
 * Returns `{ resourceSpans, resourceMetrics, meta }`.
 */
export function computeOtelExport({
  rows = [],
  days = OTEL_DEFAULT_DAYS,
  profile = OTEL_DEFAULT_PROFILE,
  workspace = null,
  serviceName = OTEL_DEFAULT_SERVICE_NAME,
  maxSpans = OTEL_DEFAULT_MAX_SPANS,
  budget = null,
  nowMs = Date.now(),
  truncated = false,
  appVersion = '',
} = {}) {
  const opts = normalizeOtelOptions({ days, profile, workspace, serviceName, maxSpans });
  const safeAppVersion = sanitizeOtelAttr(appVersion || '3.0.0', 32, '3.0.0');
  const safeServiceName = sanitizeOtelServiceName(opts.serviceName);
  const safeWsFilter = opts.workspace ? sanitizeOtelAttr(opts.workspace, OTEL_MAX_WORKSPACE_LENGTH, 'all') : 'all';

  const nowTs = resolveSafeNowMs(nowMs, opts.days);
  const sinceTs = nowTs - opts.days * DAY_MS;

  const pricing = {
    ...DEFAULT_BUDGET,
    ...(budget && typeof budget === 'object' ? budget : {}),
  };

  const rawRows =
    opts.profile === 'ledger'
      ? Array.isArray(rows)
        ? rows
        : []
      : generateSyntheticOtelRows(opts.profile, { days: opts.days, nowMs: nowTs });

  const normalized = [];
  let rowsTruncated = Boolean(truncated);

  for (const r of rawRows) {
    const item = normalizeOtelRow(r, pricing);
    if (!item) continue;
    if (item.ts < sinceTs || item.ts > nowTs) continue;
    if (opts.workspace && item.workspace.toLowerCase() !== opts.workspace.toLowerCase()) continue;

    if (normalized.length >= OTEL_MAX_ROWS) {
      rowsTruncated = true;
      break;
    }
    normalized.push(item);
  }

  // Canonical chronological sort for 100% deterministic metrics, traceIds, and spanIds
  normalized.sort(
    (a, b) =>
      a.ts - b.ts ||
      cmpStr(a.workspace, b.workspace) ||
      cmpStr(a.tier, b.tier) ||
      cmpStr(a.provider, b.provider) ||
      cmpStr(a.model, b.model) ||
      a.inputTokens - b.inputTokens ||
      a.outputTokens - b.outputTokens ||
      a.actualCostUsd - b.actualCostUsd ||
      a.latencyMs - b.latencyMs
  );

  // Aggregate exact FinOps metrics across ALL rows in the window
  const tierAcc = Object.assign(Object.create(null), {
    local: emptyTierAcc(),
    overflow: emptyTierAcc(),
    cloud: emptyTierAcc(),
  });
  const allLatencies = [];

  for (const r of normalized) {
    const acc = tierAcc[r.tier];
    acc.requests += 1;
    acc.spendUsd = Math.min(MAX_TOTAL_COST_USD, acc.spendUsd + r.actualCostUsd);
    acc.cloudBaselineUsd = Math.min(MAX_TOTAL_COST_USD, acc.cloudBaselineUsd + r.estimatedCloudCostUsd);
    acc.savingsUsd = Math.min(MAX_TOTAL_COST_USD, acc.savingsUsd + r.cloudSavingsUsd);
    acc.inputTokens = Math.min(MAX_TOTAL_TOKENS, acc.inputTokens + r.inputTokens);
    acc.outputTokens = Math.min(MAX_TOTAL_TOKENS, acc.outputTokens + r.outputTokens);
    if (r.hasLatencySample) {
      acc.latencies.push(r.latencyMs);
      allLatencies.push(r.latencyMs);
    }
  }

  const tierSummary = Object.create(null);
  let totalRequests = 0;
  let totalSpendUsd = 0;
  let totalBaselineUsd = 0;
  let totalSavingsUsd = 0;
  let totalInputTokens = 0;
  let totalOutputTokens = 0;

  for (const tier of OTEL_TIERS) {
    const acc = tierAcc[tier];
    acc.latencies.sort((a, b) => a - b);
    const p95 = computePercentile(acc.latencies, 95);
    const tokensTotal = Math.round(Math.min(MAX_TOTAL_TOKENS, acc.inputTokens + acc.outputTokens));
    tierSummary[tier] = {
      tier,
      requests: acc.requests,
      spendUsd: otelRound6(acc.spendUsd),
      cloudBaselineUsd: otelRound6(acc.cloudBaselineUsd),
      savingsUsd: otelRound6(acc.savingsUsd),
      inputTokens: Math.round(acc.inputTokens),
      outputTokens: Math.round(acc.outputTokens),
      tokensTotal,
      p95LatencyMs: p95,
    };
    totalRequests += acc.requests;
    totalSpendUsd = Math.min(MAX_TOTAL_COST_USD, totalSpendUsd + acc.spendUsd);
    totalBaselineUsd = Math.min(MAX_TOTAL_COST_USD, totalBaselineUsd + acc.cloudBaselineUsd);
    totalSavingsUsd = Math.min(MAX_TOTAL_COST_USD, totalSavingsUsd + acc.savingsUsd);
    totalInputTokens = Math.min(MAX_TOTAL_TOKENS, totalInputTokens + acc.inputTokens);
    totalOutputTokens = Math.min(MAX_TOTAL_TOKENS, totalOutputTokens + acc.outputTokens);
  }

  allLatencies.sort((a, b) => a - b);
  const fleetP95Ms = computePercentile(allLatencies, 95);
  const offloadCount = tierSummary.local.requests + tierSummary.overflow.requests;
  const offloadRatePct = otelPct(offloadCount, totalRequests);
  const offloadRatio = totalRequests > 0 ? otelRound6(offloadCount / totalRequests) : 0;
  const totalTokens = Math.round(Math.min(MAX_TOTAL_TOKENS, totalInputTokens + totalOutputTokens));

  // Build OTLP/JSON Resource attributes (shared across resourceSpans and resourceMetrics)
  const resource = {
    attributes: [
      otlpStrAttr('service.name', safeServiceName),
      otlpStrAttr('service.version', safeAppVersion),
      otlpStrAttr('telemetry.sdk.name', 'agentrelay-otel-zero-dep'),
      otlpStrAttr('telemetry.sdk.language', 'nodejs'),
      otlpStrAttr('telemetry.sdk.version', safeAppVersion),
      otlpStrAttr('agentrelay.profile', opts.profile),
      otlpStrAttr('agentrelay.workspace_filter', safeWsFilter),
      otlpStrAttr('agentrelay.otlp_schema_version', OTEL_SCHEMA_VERSION),
    ],
  };

  // Export newest <= maxSpans rows as OTLP/JSON spans (strictly bounded <= 500)
  const spansTruncated = normalized.length > opts.maxSpans;
  const spanSlice = spansTruncated ? normalized.slice(normalized.length - opts.maxSpans) : normalized;
  const startOffset = normalized.length - spanSlice.length;

  const spans = spanSlice.map((r, idx) => {
    const ordinal = startOffset + idx;
    const canonicalKey = [
      safeServiceName,
      String(ordinal),
      String(r.ts),
      r.workspace,
      r.tier,
      r.provider,
      r.model,
      String(r.inputTokens),
      String(r.outputTokens),
      String(r.actualCostUsd),
      String(r.latencyMs),
    ].join('|');
    const { traceId, spanId } = makeDeterministicIds(canonicalKey);
    const endMs = r.ts;
    const startMs = Math.max(0, endMs - Math.round(r.latencyMs));
    return {
      traceId,
      spanId,
      name: `gen_ai.chat ${r.model}`,
      kind: 3, // SPAN_KIND_CLIENT
      startTimeUnixNano: msToUnixNanoStr(startMs),
      endTimeUnixNano: msToUnixNanoStr(endMs),
      attributes: [
        otlpStrAttr('gen_ai.system', r.provider),
        otlpStrAttr('gen_ai.request.model', r.model),
        otlpIntAttr('gen_ai.usage.input_tokens', r.inputTokens),
        otlpIntAttr('gen_ai.usage.output_tokens', r.outputTokens),
        otlpStrAttr('agentrelay.tier', r.tier),
        otlpStrAttr('agentrelay.workspace', r.workspace),
        otlpDoubleAttr('agentrelay.cost_usd', r.actualCostUsd),
        otlpDoubleAttr('agentrelay.cloud_savings_usd', r.cloudSavingsUsd),
        otlpDoubleAttr('agentrelay.latency_ms', r.latencyMs),
      ],
      status: { code: r.isError ? 2 : 1 }, // 1 = OK, 2 = ERROR
    };
  });

  const resourceSpans = [
    {
      resource,
      scopeSpans: [
        {
          scope: { name: 'agentrelay.finops', version: safeAppVersion },
          spans,
        },
      ],
    },
  ];

  // Build OTLP/JSON Metrics (Sum & Gauge data points per tier)
  const startNano = msToUnixNanoStr(sinceTs);
  const endNano = msToUnixNanoStr(nowTs);

  const metrics = [
    {
      name: 'agentrelay.requests.total',
      description: 'Total routed GenAI requests per AgentRelay tier',
      unit: '{request}',
      sum: {
        aggregationTemporality: 2, // CUMULATIVE
        isMonotonic: true,
        dataPoints: OTEL_TIERS.map((tier) => ({
          attributes: [otlpStrAttr('agentrelay.tier', tier)],
          startTimeUnixNano: startNano,
          timeUnixNano: endNano,
          asInt: String(tierSummary[tier].requests),
        })),
      },
    },
    {
      name: 'agentrelay.spend.usd',
      description: 'Total actual GenAI spend in USD per AgentRelay tier',
      unit: 'USD',
      sum: {
        aggregationTemporality: 2,
        isMonotonic: true,
        dataPoints: OTEL_TIERS.map((tier) => ({
          attributes: [otlpStrAttr('agentrelay.tier', tier)],
          startTimeUnixNano: startNano,
          timeUnixNano: endNano,
          asDouble: tierSummary[tier].spendUsd,
        })),
      },
    },
    {
      name: 'agentrelay.savings.usd',
      description: 'Estimated cloud cost savings in USD achieved per AgentRelay tier',
      unit: 'USD',
      sum: {
        aggregationTemporality: 2,
        isMonotonic: true,
        dataPoints: OTEL_TIERS.map((tier) => ({
          attributes: [otlpStrAttr('agentrelay.tier', tier)],
          startTimeUnixNano: startNano,
          timeUnixNano: endNano,
          asDouble: tierSummary[tier].savingsUsd,
        })),
      },
    },
    {
      name: 'agentrelay.tokens.total',
      description: 'Total input + output GenAI tokens processed per AgentRelay tier',
      unit: '{token}',
      sum: {
        aggregationTemporality: 2,
        isMonotonic: true,
        dataPoints: OTEL_TIERS.map((tier) => ({
          attributes: [otlpStrAttr('agentrelay.tier', tier)],
          startTimeUnixNano: startNano,
          timeUnixNano: endNano,
          asInt: String(tierSummary[tier].tokensTotal),
        })),
      },
    },
    {
      name: 'agentrelay.offload.ratio',
      description: 'Fraction of requests served by non-cloud tiers (local + overflow) in [0, 1]',
      unit: '1',
      gauge: {
        dataPoints: [
          {
            attributes: [otlpStrAttr('agentrelay.tier', 'all')],
            timeUnixNano: endNano,
            asDouble: offloadRatio,
          },
          ...OTEL_TIERS.map((tier) => ({
            attributes: [otlpStrAttr('agentrelay.tier', tier)],
            timeUnixNano: endNano,
            asDouble: totalRequests > 0 ? otelRound6(tierSummary[tier].requests / totalRequests) : 0,
          })),
        ],
      },
    },
    {
      name: 'agentrelay.latency.p95_ms',
      description: '95th-percentile GenAI request latency in milliseconds per AgentRelay tier',
      unit: 'ms',
      gauge: {
        dataPoints: OTEL_TIERS.map((tier) => ({
          attributes: [otlpStrAttr('agentrelay.tier', tier)],
          timeUnixNano: endNano,
          asDouble: tierSummary[tier].p95LatencyMs ?? 0,
        })),
      },
    },
  ];

  const metricDataPoints = metrics.reduce(
    (sum, m) => sum + ((m.sum && m.sum.dataPoints.length) || (m.gauge && m.gauge.dataPoints.length) || 0),
    0
  );

  const resourceMetrics = [
    {
      resource,
      scopeMetrics: [
        {
          scope: { name: 'agentrelay.finops', version: safeAppVersion },
          metrics,
        },
      ],
    },
  ];

  // Genuine runtime Compliance & Redaction Self-Audit over serialized OTLP payload
  const otlpBodyJson = JSON.stringify({ resourceSpans, resourceMetrics });
  const zeroSecretLeaks = cleanSecretSafe(otlpBodyJson) === otlpBodyJson;

  const meta = {
    format: OTEL_FORMAT,
    schemaVersion: 1,
    otlpSchemaVersion: OTEL_SCHEMA_VERSION,
    generatedAt: new Date(nowTs).toISOString(),
    appVersion: safeAppVersion,
    days: opts.days,
    profile: opts.profile,
    workspace: safeWsFilter,
    serviceName: safeServiceName,
    maxSpans: opts.maxSpans,
    window: {
      since: new Date(sinceTs).toISOString(),
      until: new Date(nowTs).toISOString(),
    },
    totalRows: normalized.length,
    rowsTruncated,
    spansExported: spans.length,
    spansTruncated,
    metricsExported: metrics.length,
    metricDataPoints,
    summary: {
      totalRequests,
      localRequests: tierSummary.local.requests,
      overflowRequests: tierSummary.overflow.requests,
      cloudRequests: tierSummary.cloud.requests,
      totalSpendUsd: otelRound6(totalSpendUsd),
      cloudBaselineUsd: otelRound6(totalBaselineUsd),
      totalSavingsUsd: otelRound6(totalSavingsUsd),
      offloadRatePct,
      offloadRatio,
      totalInputTokens: Math.round(totalInputTokens),
      totalOutputTokens: Math.round(totalOutputTokens),
      totalTokens,
      p95LatencyMs: fleetP95Ms,
    },
    tiers: {
      local: tierSummary.local,
      overflow: tierSummary.overflow,
      cloud: tierSummary.cloud,
    },
    compliance: {
      zeroSecretLeaks,
      zeroOutboundNetwork: true,
      otlpSchemaVersion: OTEL_SCHEMA_VERSION,
      spansExported: spans.length,
      metricsExported: metrics.length,
      estimatedPayloadBytes: 0,
      redactionEngine: 'cleanSecretSafe',
    },
  };

  const payload = { resourceSpans, resourceMetrics, meta };
  // Compute accurate payload byte length (two-pass convergence so digit count matches)
  const pass1 = Buffer.byteLength(JSON.stringify(payload), 'utf8');
  meta.compliance.estimatedPayloadBytes = pass1;
  meta.compliance.estimatedPayloadBytes = Buffer.byteLength(JSON.stringify(payload), 'utf8');

  return payload;
}

/* ------------------------------------------------------------------------- */
/* Read-Only SQLite & Hub Loader                                             */
/* ------------------------------------------------------------------------- */

function readOtelBudgetFromSqlite(db) {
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

function readOtelRowsFromSqlite(db, sinceIso, untilIso) {
  let prevQueryOnly = 0;
  try {
    const row = db.prepare('PRAGMA query_only;').get();
    prevQueryOnly = Number(row && (row.query_only ?? Object.values(row)[0])) || 0;
  } catch {
    prevQueryOnly = 0;
  }
  db.exec('PRAGMA query_only = ON;');
  try {
    const budget = readOtelBudgetFromSqlite(db);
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
        cols.has('latency_ms') ? 'latency_ms' : 'NULL AS latency_ms',
        cols.has('status') ? 'status' : "'ok' AS status",
        'created_at',
      ].join(', ');
      raw = db
        .prepare(
          `SELECT ${selCols} FROM savings_ledger WHERE created_at >= ? AND created_at <= ?
           ORDER BY created_at DESC, id DESC LIMIT ?`
        )
        .all(sinceIso, untilIso, OTEL_MAX_ROWS + 1);
    } catch {
      raw = [];
    }
    const truncated = raw.length > OTEL_MAX_ROWS;
    const rows = raw
      .slice(0, OTEL_MAX_ROWS)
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
        latencyMs: r.latency_ms === null || r.latency_ms === undefined ? null : Number(r.latency_ms),
        status: r.status,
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
 * Build the v3.0.0 OTLP/JSON FinOps Telemetry Export from an AgentRelay hub,
 * raw SQLite DatabaseSync, SQLite file path (opened read-only), or `null` (for synthetic profiles).
 */
export function buildOtelExport(source, options = {}, { now = () => Date.now() } = {}) {
  const opts = normalizeOtelOptions(options);
  const { appVersion = '' } = options || {};

  if (opts.profile !== 'ledger') {
    const budget = source && typeof source.getBudget === 'function' ? source.getBudget() : null;
    return computeOtelExport({
      ...opts,
      rows: [],
      budget,
      nowMs: now(),
      truncated: false,
      appVersion,
    });
  }

  if (source && typeof source.getLedgerCompareRows === 'function') {
    const snap = source.getLedgerCompareRows({ days: opts.days, limit: OTEL_MAX_ROWS });
    const budget = typeof source.getBudget === 'function' ? source.getBudget() : snap.pricing || null;
    return computeOtelExport({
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
    const data = readOtelRowsFromSqlite(source, sinceIso, untilIso);
    return computeOtelExport({ ...opts, ...data, nowMs, appVersion });
  }

  if (typeof source === 'string' && source.trim()) {
    const nowMs = resolveSafeNowMs(now(), opts.days);
    const sinceIso = new Date(nowMs - opts.days * DAY_MS).toISOString();
    const untilIso = new Date(nowMs).toISOString();
    const db = new DatabaseSync(source.trim(), { readOnly: true });
    try {
      const data = readOtelRowsFromSqlite(db, sinceIso, untilIso);
      return computeOtelExport({ ...opts, ...data, nowMs, appVersion });
    } finally {
      db.close();
    }
  }

  throw new Error('OTel ledger export requires an AgentRelay hub, a SQLite database, or a SQLite path');
}

/* ------------------------------------------------------------------------- */
/* Renderers: Text, Pure OTLP/JSON, NDJSON (Log Shippers), Markdown, HTML    */
/* ------------------------------------------------------------------------- */

const otelUsd = (n, dp = 4) => {
  const v = otelSafeNonNeg(n, MAX_TOTAL_COST_USD);
  return `$${v.toFixed(dp)}`;
};
const otelPctStr = (n) => `${Math.max(0, Math.min(100, otelRound2(n))).toFixed(1)}%`;
const otelMsStr = (n) => (n === null || n === undefined ? 'n/a' : `${Math.round(otelSafeNonNeg(n, MAX_ENTRY_LATENCY_MS))} ms`);
const otelKbStr = (bytes) => `${(otelSafeNonNeg(bytes, 1e12) / 1024).toFixed(1)} KB`;
const otelSafeText = (s) => cleanSecretSafe(s);
const otelMd = (s) =>
  cleanSecretSafe(s)
    .replace(/[\r\n\t]+/g, ' ')
    .replace(/([\\|`*_[\]<>])/g, '\\$1');
const otelSafeCode = (s) => cleanSecretSafe(otelSafeText(s).replace(/[\r\n\t`|]+/g, ''));

function extractSpans(report) {
  const rs = Array.isArray(report && report.resourceSpans) ? report.resourceSpans : [];
  const out = [];
  for (const r of rs) {
    if (!r || typeof r !== 'object') continue;
    const scopeSpans = Array.isArray(r.scopeSpans) ? r.scopeSpans : [];
    for (const ss of scopeSpans) {
      if (!ss || typeof ss !== 'object') continue;
      const list = Array.isArray(ss.spans) ? ss.spans : [];
      for (const sp of list) {
        if (sp && typeof sp === 'object') {
          out.push({ resource: r.resource || { attributes: [] }, scope: ss.scope || {}, span: sp });
          if (out.length >= OTEL_MAX_SPANS) return out;
        }
      }
    }
  }
  return out;
}

function readSpanAttr(span, key) {
  const attrs = Array.isArray(span && span.attributes) ? span.attributes : [];
  for (const a of attrs) {
    if (!a || a.key !== key || !a.value || typeof a.value !== 'object') continue;
    if (a.value.stringValue !== undefined) return a.value.stringValue;
    if (a.value.intValue !== undefined) return Number(a.value.intValue);
    if (a.value.doubleValue !== undefined) return Number(a.value.doubleValue);
  }
  return undefined;
}

/** Pure OTLP/JSON payload `{ resourceSpans, resourceMetrics, meta }`. */
export function formatOtelJson(report) {
  const r = report && typeof report === 'object' ? report : computeOtelExport();
  const payload = {
    resourceSpans: Array.isArray(r.resourceSpans) ? r.resourceSpans : [],
    resourceMetrics: Array.isArray(r.resourceMetrics) ? r.resourceMetrics : [],
    meta: r.meta && typeof r.meta === 'object' ? r.meta : {},
  };
  return `${JSON.stringify(payload, null, 2)}\n`;
}

/**
 * OTLP NDJSON renderer: 1 compact OTLP span record per line for log shippers
 * (Fluent Bit, Vector, OpenTelemetry Collector filelog, Loki, Datadog).
 */
export function formatOtelNdjson(report) {
  const r = report && typeof report === 'object' ? report : computeOtelExport();
  const entries = extractSpans(r);
  if (!entries.length) return '';
  return `${entries
    .map((entry) => JSON.stringify(entry).replace(/\u2028/g, '\\u2028').replace(/\u2029/g, '\\u2029'))
    .join('\n')}\n`;
}

export function formatOtelText(report) {
  const r = report && typeof report === 'object' ? report : computeOtelExport();
  const m = r.meta && typeof r.meta === 'object' ? r.meta : {};
  const s = m.summary && typeof m.summary === 'object' ? m.summary : {};
  const c = m.compliance && typeof m.compliance === 'object' ? m.compliance : {};
  const tiers = m.tiers && typeof m.tiers === 'object' ? m.tiers : {};
  const spanEntries = extractSpans(r);

  const lines = [
    `AgentRelay OpenTelemetry OTLP/JSON FinOps Export [OTLP v${otelSafeText(c.otlpSchemaVersion || OTEL_SCHEMA_VERSION)}]`,
    `Service  : ${otelSafeText(m.serviceName || OTEL_DEFAULT_SERVICE_NAME)} | Profile: ${otelSafeText(m.profile || OTEL_DEFAULT_PROFILE)} | Window: ${Math.max(1, Math.round(otelFiniteNum(m.days || OTEL_DEFAULT_DAYS)))}d | Workspace: ${otelSafeText(m.workspace || 'all')}`,
    `Export   : ${Math.max(0, Math.round(otelFiniteNum(m.spansExported)))} spans${m.spansTruncated ? ' (capped)' : ''} | ${Math.max(0, Math.round(otelFiniteNum(m.metricsExported)))} metrics (${Math.max(0, Math.round(otelFiniteNum(m.metricDataPoints)))} points) | Payload ${otelKbStr(c.estimatedPayloadBytes)}`,
    `FinOps   : ${Math.max(0, Math.round(otelFiniteNum(s.totalRequests)))} reqs | Spend ${otelUsd(s.totalSpendUsd)} | Saved ${otelUsd(s.totalSavingsUsd)} | Offload ${otelPctStr(s.offloadRatePct)} | p95 ${otelMsStr(s.p95LatencyMs)}`,
    `Audit    : zeroSecretLeaks=${Boolean(c.zeroSecretLeaks)} | zeroOutboundNetwork=${c.zeroOutboundNetwork !== false} | redaction=${otelSafeText(c.redactionEngine || 'cleanSecretSafe')}`,
    '',
    'Per-Tier OTLP Metric Rollup:',
  ];

  for (const tier of OTEL_TIERS) {
    const t = Object.hasOwn(tiers, tier) && tiers[tier] && typeof tiers[tier] === 'object' ? tiers[tier] : {};
    lines.push(
      `  - ${tier.padEnd(8)} : ${String(Math.max(0, Math.round(otelFiniteNum(t.requests)))).padStart(6)} reqs | spend ${otelUsd(t.spendUsd)} | saved ${otelUsd(t.savingsUsd)} | ${Math.max(0, Math.round(otelFiniteNum(t.tokensTotal)))} tokens | p95 ${otelMsStr(t.p95LatencyMs)}`
    );
  }

  lines.push('');
  if (!spanEntries.length) {
    lines.push('Sample Spans: none exported in this window.');
  } else {
    lines.push(`Sample OTLP Spans (showing ${Math.min(5, spanEntries.length)} of ${spanEntries.length}):`);
    for (const { span } of spanEntries.slice(0, 5)) {
      const tier = otelSafeText(readSpanAttr(span, 'agentrelay.tier') || 'local');
      const ws = otelSafeText(readSpanAttr(span, 'agentrelay.workspace') || 'default');
      const model = otelSafeText(readSpanAttr(span, 'gen_ai.request.model') || 'unknown');
      const inTok = Math.max(0, Math.round(otelFiniteNum(readSpanAttr(span, 'gen_ai.usage.input_tokens'))));
      const outTok = Math.max(0, Math.round(otelFiniteNum(readSpanAttr(span, 'gen_ai.usage.output_tokens'))));
      const cost = otelUsd(readSpanAttr(span, 'agentrelay.cost_usd'));
      const lat = otelMsStr(readSpanAttr(span, 'agentrelay.latency_ms'));
      lines.push(
        `  - ${otelSafeText(String(span.traceId || '').slice(0, 12))}/${otelSafeText(String(span.spanId || '').slice(0, 8))} [${tier}] ${ws} · ${model} · ${inTok}/${outTok} tok · ${cost} · ${lat}`
      );
    }
  }
  return `${lines.join('\n')}\n`;
}

export function formatOtelMarkdown(report) {
  const r = report && typeof report === 'object' ? report : computeOtelExport();
  const m = r.meta && typeof r.meta === 'object' ? r.meta : {};
  const s = m.summary && typeof m.summary === 'object' ? m.summary : {};
  const c = m.compliance && typeof m.compliance === 'object' ? m.compliance : {};
  const tiers = m.tiers && typeof m.tiers === 'object' ? m.tiers : {};
  const spanEntries = extractSpans(r);

  const lines = [
    '# AgentRelay OpenTelemetry OTLP/JSON FinOps Export',
    '',
    `- **OTLP Schema:** \`v${otelSafeCode(c.otlpSchemaVersion || OTEL_SCHEMA_VERSION)}\` · **Service:** \`${otelSafeCode(m.serviceName || OTEL_DEFAULT_SERVICE_NAME)}\` · **Profile:** \`${otelSafeCode(m.profile || OTEL_DEFAULT_PROFILE)}\` · **Window:** ${Math.max(1, Math.round(otelFiniteNum(m.days || OTEL_DEFAULT_DAYS)))}d · **Workspace:** ${otelMd(m.workspace || 'all')}`,
    `- **Compliance Self-Audit:** \`zeroSecretLeaks=${Boolean(c.zeroSecretLeaks)}\` · \`zeroOutboundNetwork=${c.zeroOutboundNetwork !== false}\` · **Payload:** ${otelKbStr(c.estimatedPayloadBytes)} (${Math.max(0, Math.round(otelFiniteNum(m.spansExported)))} spans, ${Math.max(0, Math.round(otelFiniteNum(m.metricsExported)))} metrics)`,
    `- **FinOps Totals:** ${Math.max(0, Math.round(otelFiniteNum(s.totalRequests)))} reqs · Spend ${otelUsd(s.totalSpendUsd)} · Cloud Savings ${otelUsd(s.totalSavingsUsd)} · Offload ${otelPctStr(s.offloadRatePct)} · Total Tokens ${Math.max(0, Math.round(otelFiniteNum(s.totalTokens)))} · p95 ${otelMsStr(s.p95LatencyMs)}`,
    '',
    '## Per-Tier OTLP Metric Rollup',
    '',
    '| Tier | Requests | Spend USD | Cloud Savings USD | Total Tokens | p95 Latency |',
    '|---|---:|---:|---:|---:|---:|',
  ];

  for (const tier of OTEL_TIERS) {
    const t = Object.hasOwn(tiers, tier) && tiers[tier] && typeof tiers[tier] === 'object' ? tiers[tier] : {};
    lines.push(
      `| \`${tier}\` | ${Math.max(0, Math.round(otelFiniteNum(t.requests)))} | ${otelUsd(t.spendUsd)} | ${otelUsd(t.savingsUsd)} | ${Math.max(0, Math.round(otelFiniteNum(t.tokensTotal)))} | ${otelMsStr(t.p95LatencyMs)} |`
    );
  }

  lines.push('', '## Sample OTLP Spans', '');
  if (!spanEntries.length) {
    lines.push('_No OTLP spans exported in this window._');
  } else {
    lines.push('| Trace / Span ID | Tier | Workspace | Model | Tokens (In / Out) | Cost USD | Latency |');
    lines.push('|---|---|---|---|---:|---:|---:|');
    for (const { span } of spanEntries.slice(0, 20)) {
      const tid = otelSafeCode(String(span.traceId || '').slice(0, 12));
      const sid = otelSafeCode(String(span.spanId || '').slice(0, 8));
      const tier = otelSafeCode(readSpanAttr(span, 'agentrelay.tier') || 'local');
      const ws = otelMd(readSpanAttr(span, 'agentrelay.workspace') || 'default');
      const model = otelSafeCode(readSpanAttr(span, 'gen_ai.request.model') || 'unknown');
      const inTok = Math.max(0, Math.round(otelFiniteNum(readSpanAttr(span, 'gen_ai.usage.input_tokens'))));
      const outTok = Math.max(0, Math.round(otelFiniteNum(readSpanAttr(span, 'gen_ai.usage.output_tokens'))));
      const cost = otelUsd(readSpanAttr(span, 'agentrelay.cost_usd'));
      const lat = otelMsStr(readSpanAttr(span, 'agentrelay.latency_ms'));
      lines.push(`| \`${tid}/${sid}\` | \`${tier}\` | ${ws} | \`${model}\` | ${inTok} / ${outTok} | ${cost} | ${lat} |`);
    }
  }
  lines.push('');
  return `${lines.join('\n')}\n`;
}

/* ------------------------------------------------------------------------- */
/* Standalone Airgapped Dark-Mode Executive SVG HTML Report                  */
/* ------------------------------------------------------------------------- */

export const OTEL_HTML_CSS = `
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
.bar-spans { fill: #38bdf8; fill-opacity: 0.9; }
.bar-tokens { fill: #34d399; fill-opacity: 0.88; }
.legend { display: flex; gap: 14px; flex-wrap: wrap; margin-top: 8px; font-size: 12px; color: var(--muted); }
.leg-item { display: inline-flex; align-items: center; gap: 6px; }
.leg-swatch { display: inline-block; width: 10px; height: 10px; border-radius: 2px; }
.sw-spans { background: #38bdf8; }
.sw-tokens { background: #34d399; }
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

export const OTEL_HTML_STYLE_HASH = `sha256-${crypto.createHash('sha256').update(OTEL_HTML_CSS, 'utf8').digest('base64')}`;
export const OTEL_HTML_CSP = `default-src 'none'; style-src '${OTEL_HTML_STYLE_HASH}'; img-src 'none'; font-src 'none'; script-src 'none'; connect-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'`;

const ALLOWED_HTML_TIERS = Object.assign(Object.create(null), {
  local: 'local',
  overflow: 'overflow',
  cloud: 'cloud',
});

export const escOtelHtml = (v) => escHtml(defangUrls(cleanOtelSecretSafe(v)));

const tierBadgeHtml = (tier) => {
  const k = String(tier ?? '').toLowerCase();
  const safe = Object.hasOwn(ALLOWED_HTML_TIERS, k) ? ALLOWED_HTML_TIERS[k] : 'local';
  return `<span class="badge b-tier-${safe}">${escOtelHtml(safe)}</span>`;
};

const fmtSvgCoord = (n) => (Number.isFinite(n) ? n.toFixed(1) : '0.0');

function renderOtelTierChartSvg(report) {
  const W = 960;
  const H = 260;
  const padL = 62;
  const padR = 24;
  const padT = 24;
  const padB = 46;
  const plotW = W - padL - padR;
  const plotH = H - padT - padB;

  const m = report && typeof report.meta === 'object' && report.meta ? report.meta : {};
  const tiers = m.tiers && typeof m.tiers === 'object' ? m.tiers : {};
  const series = OTEL_TIERS.map((tier) => {
    const t = Object.hasOwn(tiers, tier) && tiers[tier] && typeof tiers[tier] === 'object' ? tiers[tier] : {};
    return {
      tier,
      requests: Math.max(0, Math.round(otelFiniteNum(t.requests))),
      tokens: Math.max(0, Math.round(otelFiniteNum(t.tokensTotal))),
    };
  });

  const totalReqs = series.reduce((a, b) => a + b.requests, 0);
  const totalToks = series.reduce((a, b) => a + b.tokens, 0);

  const gridLines = [];
  for (let i = 0; i <= 4; i++) {
    const pctVal = 100 - i * 25;
    const y = padT + (plotH * i) / 4;
    gridLines.push(
      `<line class="svg-grid" x1="${fmtSvgCoord(padL)}" y1="${fmtSvgCoord(y)}" x2="${fmtSvgCoord(W - padR)}" y2="${fmtSvgCoord(y)}"/>` +
        `<text class="svg-label" x="${fmtSvgCoord(padL - 8)}" y="${fmtSvgCoord(y + 4)}" text-anchor="end">${pctVal}%</text>`
    );
  }

  const bars = [];
  if (totalReqs === 0 && totalToks === 0) {
    bars.push(
      `<text class="svg-label" x="${fmtSvgCoord(padL + plotW / 2)}" y="${fmtSvgCoord(padT + plotH / 2)}" text-anchor="middle">No OTLP spans or token volume in this window</text>`
    );
  } else {
    const slotW = plotW / series.length;
    const pairGap = 14;
    const barW = 54;
    series.forEach((item, idx) => {
      const reqShare = totalReqs > 0 ? Math.min(1, item.requests / totalReqs) : 0;
      const tokShare = totalToks > 0 ? Math.min(1, item.tokens / totalToks) : 0;
      const h1 = Math.max(2, reqShare * plotH);
      const h2 = Math.max(2, tokShare * plotH);
      const cx = padL + idx * slotW + slotW / 2;
      const x1 = cx - barW - pairGap / 2;
      const x2 = cx + pairGap / 2;
      const y1 = padT + plotH - h1;
      const y2 = padT + plotH - h2;

      bars.push(
        `<rect class="bar-spans" x="${fmtSvgCoord(x1)}" y="${fmtSvgCoord(y1)}" width="${fmtSvgCoord(barW)}" height="${fmtSvgCoord(h1)}" rx="3"/>` +
          `<text class="svg-val" x="${fmtSvgCoord(x1 + barW / 2)}" y="${fmtSvgCoord(Math.max(padT + 10, y1 - 5))}" text-anchor="middle">${escOtelHtml(String(item.requests))}</text>` +
          `<rect class="bar-tokens" x="${fmtSvgCoord(x2)}" y="${fmtSvgCoord(y2)}" width="${fmtSvgCoord(barW)}" height="${fmtSvgCoord(h2)}" rx="3"/>` +
          `<text class="svg-val" x="${fmtSvgCoord(x2 + barW / 2)}" y="${fmtSvgCoord(Math.max(padT + 10, y2 - 5))}" text-anchor="middle">${escOtelHtml((tokShare * 100).toFixed(0))}%</text>` +
          `<text class="svg-label" x="${fmtSvgCoord(cx)}" y="${fmtSvgCoord(H - 18)}" text-anchor="middle">${escOtelHtml(item.tier.toUpperCase())}</text>`
      );
    });
  }

  return `<svg class="chart" id="otelTierChart" viewBox="0 0 ${W} ${H}" role="img" aria-label="Per-Tier OTLP Span Count and Token Volume Share chart">
${gridLines.join('\n')}
<line class="svg-axis" x1="${fmtSvgCoord(padL)}" y1="${fmtSvgCoord(padT)}" x2="${fmtSvgCoord(padL)}" y2="${fmtSvgCoord(padT + plotH)}"/>
<line class="svg-axis" x1="${fmtSvgCoord(padL)}" y1="${fmtSvgCoord(padT + plotH)}" x2="${fmtSvgCoord(W - padR)}" y2="${fmtSvgCoord(padT + plotH)}"/>
${bars.join('\n')}
</svg>`;
}

/**
 * Standalone, 100% airgapped dark-mode executive SVG HTML report for OTLP/JSON FinOps Export.
 * Zero <script>, zero on*=, zero inline style=, zero <form>, zero external URLs.
 */
export function formatOtelHtml(report) {
  const r = report && typeof report === 'object' ? report : computeOtelExport();
  const m = r.meta && typeof r.meta === 'object' ? r.meta : {};
  const s = m.summary && typeof m.summary === 'object' ? m.summary : {};
  const c = m.compliance && typeof m.compliance === 'object' ? m.compliance : {};
  const tiers = m.tiers && typeof m.tiers === 'object' ? m.tiers : {};
  const spanEntries = extractSpans(r);

  const safeDays = Math.max(1, Math.round(otelFiniteNum(m.days || OTEL_DEFAULT_DAYS)));
  const safeGenAt = cleanSecretSafe(String(m.generatedAt || '').replace('T', ' ').replace(/\.\d+Z$/, ' UTC'));
  const schemaVer = otelSafeText(c.otlpSchemaVersion || OTEL_SCHEMA_VERSION);
  const zeroLeaks = Boolean(c.zeroSecretLeaks);

  const kpi = (label, value, note = '') =>
    `<div class="kpi"><div class="kpi-label">${escOtelHtml(label)}</div><div class="kpi-value">${escOtelHtml(value)}</div>${note ? `<div class="kpi-note">${escOtelHtml(note)}</div>` : ''}</div>`;

  const tierRows = OTEL_TIERS.map((tier) => {
    const t = Object.hasOwn(tiers, tier) && tiers[tier] && typeof tiers[tier] === 'object' ? tiers[tier] : {};
    return (
      `<tr><td>${tierBadgeHtml(tier)}</td>` +
      `<td class="num">${escOtelHtml(String(Math.max(0, Math.round(otelFiniteNum(t.requests)))))}</td>` +
      `<td class="num">${escOtelHtml(otelUsd(t.spendUsd))}</td>` +
      `<td class="num">${escOtelHtml(otelUsd(t.savingsUsd))}</td>` +
      `<td class="num">${escOtelHtml(String(Math.max(0, Math.round(otelFiniteNum(t.tokensTotal)))))}</td>` +
      `<td class="num">${escOtelHtml(otelMsStr(t.p95LatencyMs))}</td></tr>`
    );
  }).join('\n');

  const spanRows = spanEntries.length
    ? spanEntries
        .slice(0, 25)
        .map(({ span }) => {
          const tid = String(span.traceId || '').slice(0, 12);
          const sid = String(span.spanId || '').slice(0, 8);
          const tier = readSpanAttr(span, 'agentrelay.tier') || 'local';
          const ws = readSpanAttr(span, 'agentrelay.workspace') || 'default';
          const provider = readSpanAttr(span, 'gen_ai.system') || '';
          const model = readSpanAttr(span, 'gen_ai.request.model') || 'unknown';
          const inTok = Math.max(0, Math.round(otelFiniteNum(readSpanAttr(span, 'gen_ai.usage.input_tokens'))));
          const outTok = Math.max(0, Math.round(otelFiniteNum(readSpanAttr(span, 'gen_ai.usage.output_tokens'))));
          const cost = otelUsd(readSpanAttr(span, 'agentrelay.cost_usd'));
          const sav = otelUsd(readSpanAttr(span, 'agentrelay.cloud_savings_usd'));
          const lat = otelMsStr(readSpanAttr(span, 'agentrelay.latency_ms'));
          return (
            `<tr><td class="mono">${escOtelHtml(`${tid}/${sid}`)}</td>` +
            `<td>${tierBadgeHtml(tier)}<span class="sub">${escOtelHtml(`${provider} · ${model}`)}</span></td>` +
            `<td class="mono">${escOtelHtml(ws)}</td>` +
            `<td class="num">${escOtelHtml(`${inTok} / ${outTok}`)}</td>` +
            `<td class="num">${escOtelHtml(cost)}<span class="sub">saved ${escOtelHtml(sav)}</span></td>` +
            `<td class="num">${escOtelHtml(lat)}</td></tr>`
          );
        })
        .join('\n')
    : '<tr><td colspan="6">No OTLP spans exported in this window.</td></tr>';

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="${OTEL_HTML_CSP}">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<meta name="color-scheme" content="dark">
<title>AgentRelay OpenTelemetry OTLP/JSON FinOps Report · v${escOtelHtml(schemaVer)}</title>
<style>${OTEL_HTML_CSS}</style>
</head>
<body>
<main>
<header>
  <div>
    <h1>AgentRelay OpenTelemetry OTLP/JSON FinOps Export</h1>
    <p class="meta">Service: ${escOtelHtml(m.serviceName || OTEL_DEFAULT_SERVICE_NAME)} · Profile: ${escOtelHtml(m.profile || OTEL_DEFAULT_PROFILE)} · Window: ${escOtelHtml(String(safeDays))}d · Workspace: ${escOtelHtml(m.workspace || 'all')} · Generated ${escOtelHtml(safeGenAt)}${m.appVersion ? ` · AgentRelay v${escOtelHtml(m.appVersion)}` : ''}</p>
  </div>
  <div class="badges">
    <span class="badge b-info">OTLP v${escOtelHtml(schemaVer)} · AIRGAPPED</span>
    <span class="badge ${zeroLeaks ? 'b-ok' : 'b-warn'}">${zeroLeaks ? 'ZERO SECRET LEAKS' : 'REDACTION CHECK'}</span>
    <span class="badge b-ok">0 OUTBOUND NETWORK</span>
  </div>
</header>

<section id="summary">
  <h2>Telemetry Export &amp; Compliance Self-Audit</h2>
  <p class="meta">Zero-dependency OTLP/JSON GenAI traces and FinOps metrics exported read-only with deterministic SHA-256 IDs and cleanSecretSafe redaction.</p>
  <div class="kpis">
    ${kpi('Spans Exported', String(Math.max(0, Math.round(otelFiniteNum(m.spansExported)))), m.spansTruncated ? `Capped at ${Math.max(1, Math.round(otelFiniteNum(m.maxSpans || OTEL_DEFAULT_MAX_SPANS)))} of ${Math.max(0, Math.round(otelFiniteNum(m.totalRows)))}` : `${Math.max(0, Math.round(otelFiniteNum(m.totalRows)))} total rows`)}
    ${kpi('Metrics Exported', String(Math.max(0, Math.round(otelFiniteNum(m.metricsExported)))), `${Math.max(0, Math.round(otelFiniteNum(m.metricDataPoints)))} OTLP data points`)}
    ${kpi('Offload Rate', otelPctStr(s.offloadRatePct), `${Math.max(0, Math.round(otelFiniteNum(s.localRequests)))} local · ${Math.max(0, Math.round(otelFiniteNum(s.overflowRequests)))} overflow`)}
    ${kpi('Cloud Savings', otelUsd(s.totalSavingsUsd), `Actual spend ${otelUsd(s.totalSpendUsd)}`)}
    ${kpi('Payload Size', otelKbStr(c.estimatedPayloadBytes), `${Math.max(0, Math.round(otelFiniteNum(c.estimatedPayloadBytes)))} bytes OTLP/JSON`)}
    ${kpi('Redaction Status', zeroLeaks ? 'VERIFIED' : 'CHECK', 'zeroSecretLeaks · 0 outbound HTTP')}
  </div>
</section>

<section id="chartSection">
  <h2>Per-Tier OTLP Span &amp; Token Volume</h2>
  <div class="chart-wrap">
    <p class="chart-title">OTLP Telemetry Share by Routing Tier (Local / Overflow / Cloud)</p>
    <p class="chart-sub">Blue bars show relative request/span share (labeled with exact count); green bars show relative total token share (%).</p>
    ${renderOtelTierChartSvg(r)}
    <div class="legend">
      <span class="leg-item"><span class="leg-swatch sw-spans"></span>Span / Request Share</span>
      <span class="leg-item"><span class="leg-swatch sw-tokens"></span>Token Volume Share</span>
    </div>
  </div>
</section>

<section id="tierMetrics">
  <h2>Per-Tier OTLP Metric Rollup</h2>
  <table>
    <thead>
      <tr>
        <th scope="col">Tier</th>
        <th scope="col" class="num">Requests</th>
        <th scope="col" class="num">Spend USD</th>
        <th scope="col" class="num">Cloud Savings USD</th>
        <th scope="col" class="num">Total Tokens</th>
        <th scope="col" class="num">p95 Latency</th>
      </tr>
    </thead>
    <tbody>
${tierRows}
    </tbody>
  </table>
</section>

<section id="sampleSpans">
  <h2>Sample OTLP/JSON Spans (${escOtelHtml(String(Math.min(25, spanEntries.length)))} of ${escOtelHtml(String(spanEntries.length))})</h2>
  <table>
    <thead>
      <tr>
        <th scope="col">Trace / Span ID</th>
        <th scope="col">Tier &amp; GenAI Model</th>
        <th scope="col">Workspace</th>
        <th scope="col" class="num">Tokens (In / Out)</th>
        <th scope="col" class="num">Cost / Savings</th>
        <th scope="col" class="num">Latency</th>
      </tr>
    </thead>
    <tbody>
${spanRows}
    </tbody>
  </table>
</section>

<footer>AgentRelay OpenTelemetry OTLP/JSON FinOps Report · 100% airgapped standalone HTML · zero JavaScript · zero external requests</footer>
</main>
</body>
</html>
`;
}

/** Convenience wrapper returning `{ report, html }`. */
export function buildOtelHtmlReport(source, options = {}, runtimeOpts = {}) {
  const report = buildOtelExport(source, options, runtimeOpts);
  return { report, html: formatOtelHtml(report) };
}
