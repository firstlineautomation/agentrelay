/**
 * v2.2.0 — Provider SLA Monitor & Compliance Evaluator (zero external dependencies, zero network calls).
 *
 * Computes per-provider and per-tier SLA compliance from AgentRelay's SQLite ledger
 * (`hub.getLedgerCompareRows()`) or a standalone JSONL ledger file (`parseJsonlLedger()`).
 *
 * Per-provider & per-tier metrics:
 *   requests              = total ledger entries in the window (errors included)
 *   availabilityPct       = (requests - errorCount) / requests * 100 (2 dp; null if 0 requests)
 *   errorRatePct          = errorCount / requests * 100 (2 dp; 0 if 0 requests)
 *   failoverRatePct       = fallbackCount / requests * 100 (2 dp; 0 if 0 requests)
 *   p50 / p95 / p99 ms    = deterministic nearest-rank percentiles over latency samples (null if none)
 *   avgLatencyMs          = arithmetic mean of latency samples (2 dp; null if none)
 *   totalCostUsd          = sum of actual_cost_usd (6 dp)
 *   costPer1kRequestsUsd  = totalCostUsd / requests * 1000 (6 dp; 0 if 0 requests)
 *
 * Configurable SLA targets:
 *   minAvailabilityPct    = default 99.0  (0..100)
 *   maxP95Ms              = default 2500  (1..300000)
 *   maxErrorRatePct       = default 2.0   (0..100)
 *
 * Verdicts (per provider row and overall):
 *   BREACH  any SLA target violated (availability < min, p95 > max, or errorRate > max)
 *   WARN    no breach, but near a threshold (availability within 0.5 pp of min and < 100%,
 *           p95 >= 85% of max, errorRate >= 75% of max when > 0, or failoverRate >= 10%)
 *   PASS    within all SLA targets and warning margins
 *
 * Secrets: every string in the result and rendered outputs is scrubbed with `scrubSecrets()`.
 */
import { scrubSecrets } from './audit.mjs';
import { nearestRankPercentile } from './compare.mjs';

export const SLA_FORMAT = 'agentrelay-provider-sla';
export const SLA_MIN_DAYS = 1;
export const SLA_MAX_DAYS = 365;
export const SLA_DEFAULT_DAYS = 14;
export const SLA_MAX_WORKSPACE_LENGTH = 128;
export const SLA_MAX_ROWS = 250_000;
export const SLA_MAX_JSONL_BYTES = 10 * 1024 * 1024;
export const SLA_UNKNOWN = 'unknown';

export const SLA_VERDICTS = Object.freeze(['PASS', 'WARN', 'BREACH']);
export const SLA_DEFAULT_TARGETS = Object.freeze({
  minAvailabilityPct: 99.0,
  maxP95Ms: 2500,
  maxErrorRatePct: 2.0,
});
export const SLA_WARN_MARGINS = Object.freeze({
  availabilityHeadroomPct: 0.5,
  p95Ratio: 0.85,
  errorRateRatio: 0.75,
  failoverRatePct: 10.0,
});
export const SLA_QUERY_PARAMS = Object.freeze([
  'days',
  'workspace',
  'minAvailability',
  'maxP95Ms',
  'maxErrorRate',
]);

const TIERS = Object.freeze(['local', 'overflow', 'cloud']);
const TIER_LABELS = Object.freeze({
  local: 'Tier 1 free local',
  overflow: 'Tier 2 low-cost overflow',
  cloud: 'Tier 3 primary cloud',
});
const VERDICT_RANK = Object.freeze({ BREACH: 0, WARN: 1, PASS: 2 });
const DAY = 86400000;

const round6 = (n) => Math.round((Number(n) || 0) * 1e6) / 1e6;
const round2 = (n) => Math.round((Number(n) || 0) * 100) / 100;
const pct = (part, whole) => (whole > 0 ? round2((part / whole) * 100) : 0);
const cmpStr = (a, b) => (a < b ? -1 : a > b ? 1 : 0);
const isObj = (v) => Boolean(v) && typeof v === 'object' && !Array.isArray(v);
const badRequest = (message) => Object.assign(new Error(message), { statusCode: 400 });
const isBlank = (v) => v === undefined || v === null || v === '' || v === true;

/* ------------------------------------------------------------------------- */
/* Option & query validation                                                  */
/* ------------------------------------------------------------------------- */

function parseDays(value) {
  if (isBlank(value)) return SLA_DEFAULT_DAYS;
  const n = typeof value === 'number' ? value : /^\s*-?\d+\s*$/.test(String(value)) ? Number(value) : NaN;
  if (!Number.isInteger(n) || n < SLA_MIN_DAYS || n > SLA_MAX_DAYS) {
    throw badRequest(`days must be a whole number between ${SLA_MIN_DAYS} and ${SLA_MAX_DAYS}`);
  }
  return n;
}

function parseWorkspace(value) {
  if (isBlank(value)) return null;
  if (typeof value !== 'string') throw badRequest('workspace must be a string');
  const w = value.trim();
  if (!w || w.toLowerCase() === 'all') return null;
  // eslint-disable-next-line no-control-regex
  if (w.length > SLA_MAX_WORKSPACE_LENGTH || /[\u0000-\u001f\u007f]/.test(w)) {
    throw badRequest(`workspace must be at most ${SLA_MAX_WORKSPACE_LENGTH} printable characters`);
  }
  return w;
}

function parseBoundedNumber(value, defaultValue, min, max, label) {
  if (isBlank(value)) return defaultValue;
  const str = typeof value === 'number' ? String(value) : String(value).trim();
  if (!/^-?\d+(?:\.\d+)?$/.test(str)) {
    throw badRequest(`${label} must be a number between ${min} and ${max}`);
  }
  const n = Number(str);
  if (!Number.isFinite(n) || n < min || n > max) {
    throw badRequest(`${label} must be a number between ${min} and ${max}`);
  }
  return round2(n);
}

/**
 * Validate Provider SLA options. Throws Error with `statusCode: 400` on invalid input.
 */
export function normalizeSlaOptions({
  days,
  workspace,
  minAvailabilityPct,
  minAvailability,
  maxP95Ms,
  maxErrorRatePct,
  maxErrorRate,
} = {}) {
  const availRaw = minAvailabilityPct !== undefined ? minAvailabilityPct : minAvailability;
  const errRaw = maxErrorRatePct !== undefined ? maxErrorRatePct : maxErrorRate;
  return {
    days: parseDays(days),
    workspace: parseWorkspace(workspace),
    targets: {
      minAvailabilityPct: parseBoundedNumber(
        availRaw,
        SLA_DEFAULT_TARGETS.minAvailabilityPct,
        0,
        100,
        'minAvailability'
      ),
      maxP95Ms: parseBoundedNumber(maxP95Ms, SLA_DEFAULT_TARGETS.maxP95Ms, 1, 300000, 'maxP95Ms'),
      maxErrorRatePct: parseBoundedNumber(
        errRaw,
        SLA_DEFAULT_TARGETS.maxErrorRatePct,
        0,
        100,
        'maxErrorRate'
      ),
    },
  };
}

/**
 * Validate a raw query string (URLSearchParams) for GET /api/sla.
 * Only SLA_QUERY_PARAMS are accepted, once each; throws 400 otherwise.
 */
export function parseSlaQuery(searchParams) {
  const raw = {};
  for (const name of new Set(searchParams.keys())) {
    if (!SLA_QUERY_PARAMS.includes(name)) {
      throw badRequest(`unknown query parameter (allowed: ${SLA_QUERY_PARAMS.join(', ')})`);
    }
    if (searchParams.getAll(name).length > 1) {
      throw badRequest(`${name} may only be given once`);
    }
    raw[name] = searchParams.get(name);
  }
  return normalizeSlaOptions(raw);
}

/* ------------------------------------------------------------------------- */
/* JSONL ledger parser                                                        */
/* ------------------------------------------------------------------------- */

/**
 * Parse a newline-delimited JSON (JSONL) ledger into normalized ledger rows.
 * Accepts both camelCase and snake_case field names. Never echoes file content in errors.
 */
export function parseJsonlLedger(text) {
  if (typeof text !== 'string') throw badRequest('JSONL ledger input must be a string');
  const bytes = Buffer.byteLength(text, 'utf8');
  if (bytes > SLA_MAX_JSONL_BYTES) {
    throw badRequest(`JSONL ledger exceeds maximum size of ${SLA_MAX_JSONL_BYTES} bytes`);
  }
  const lines = text.split(/\r?\n/);
  const rows = [];
  let truncated = false;
  for (let i = 0; i < lines.length; i++) {
    const trimmed = lines[i].trim();
    if (!trimmed) continue;
    let obj;
    try {
      obj = JSON.parse(trimmed);
    } catch {
      throw badRequest(`invalid JSON in JSONL ledger at line ${i + 1}`);
    }
    if (!isObj(obj)) {
      throw badRequest(`JSONL ledger line ${i + 1} must be a JSON object`);
    }
    if (rows.length >= SLA_MAX_ROWS) {
      truncated = true;
      break;
    }
    const statusRaw = obj.status !== undefined ? obj.status : obj.error === true ? 'error' : 'ok';
    const fallbackRaw = obj.fallback !== undefined ? obj.fallback : obj.is_fallback;
    rows.push({
      workspace: obj.workspace ?? 'default',
      tier: obj.tier ?? obj.routing_tier ?? 'cloud',
      provider: obj.provider ?? obj.vendor ?? SLA_UNKNOWN,
      model: obj.model ?? SLA_UNKNOWN,
      inputTokens: obj.inputTokens ?? obj.input_tokens_est ?? obj.input_tokens ?? 0,
      outputTokens: obj.outputTokens ?? obj.output_tokens_est ?? obj.output_tokens ?? 0,
      actualCostUsd: obj.actualCostUsd ?? obj.actual_cost_usd ?? obj.costUsd ?? obj.cost_usd ?? 0,
      estimatedCloudCostUsd: obj.estimatedCloudCostUsd ?? obj.estimated_cloud_cost_usd ?? 0,
      latencyMs: obj.latencyMs ?? obj.latency_ms ?? null,
      status: statusRaw,
      fallback: fallbackRaw ?? false,
      createdAt: obj.createdAt ?? obj.created_at ?? obj.timestamp ?? obj.ts,
    });
  }
  return { rows, truncated };
}

/* ------------------------------------------------------------------------- */
/* Pure deterministic SLA computation                                         */
/* ------------------------------------------------------------------------- */

function deepScrub(value) {
  if (typeof value === 'string') return scrubSecrets(value);
  if (Array.isArray(value)) return value.map(deepScrub);
  if (isObj(value)) return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, deepScrub(v)]));
  return value;
}

function normalizeEntry(row) {
  const ts = typeof row.createdAt === 'number' ? row.createdAt : Date.parse(row.createdAt);
  if (!Number.isFinite(ts)) return null;
  const nonNeg = (v) => Math.max(0, Number(v) || 0);
  const label = (v) => scrubSecrets(String(v ?? '').trim().slice(0, 160)) || SLA_UNKNOWN;
  const lat =
    row.latencyMs === null || row.latencyMs === undefined || row.latencyMs === '' ? NaN : Number(row.latencyMs);
  return {
    ts,
    tier: TIERS.includes(String(row.tier || '').toLowerCase()) ? String(row.tier).toLowerCase() : 'cloud',
    provider: label(row.provider),
    model: label(row.model),
    workspace: scrubSecrets(String(row.workspace ?? 'default').trim().slice(0, 128)) || 'default',
    actualUsd: nonNeg(row.actualCostUsd),
    latencyMs: Number.isFinite(lat) && lat >= 0 ? lat : null,
    error: String(row.status ?? 'ok').toLowerCase() === 'error',
    fallback: row.fallback === true || row.fallback === 1 || row.fallback === '1' || row.fallback === 'true',
  };
}

function emptyGroup() {
  return { requests: 0, errors: 0, fallbacks: 0, actualUsd: 0, latencies: [] };
}

function addTo(g, e) {
  g.requests += 1;
  if (e.error) g.errors += 1;
  if (e.fallback) g.fallbacks += 1;
  g.actualUsd += e.actualUsd;
  if (e.latencyMs !== null) g.latencies.push(e.latencyMs);
}

function finalizeMetrics(g) {
  const lat = [...g.latencies].sort((a, b) => a - b);
  const latSum = lat.reduce((s, v) => s + v, 0);
  const successCount = g.requests - g.errors;
  return {
    requests: g.requests,
    successCount,
    errorCount: g.errors,
    fallbackCount: g.fallbacks,
    availabilityPct: g.requests > 0 ? pct(successCount, g.requests) : null,
    errorRatePct: pct(g.errors, g.requests),
    failoverRatePct: pct(g.fallbacks, g.requests),
    latencySamples: lat.length,
    p50LatencyMs: nearestRankPercentile(lat, 50),
    p95LatencyMs: nearestRankPercentile(lat, 95),
    p99LatencyMs: nearestRankPercentile(lat, 99),
    avgLatencyMs: lat.length ? round2(latSum / lat.length) : null,
    totalCostUsd: round6(g.actualUsd),
    costPer1kRequestsUsd: g.requests > 0 ? round6((g.actualUsd / g.requests) * 1000) : 0,
  };
}

/**
 * Evaluate PASS / WARN / BREACH verdict for a finalized metrics object against SLA targets.
 */
export function evaluateSlaVerdict(metrics, targets = SLA_DEFAULT_TARGETS) {
  const breaches = [];
  const warnings = [];
  if (!metrics || metrics.requests === 0) {
    return { verdict: 'PASS', breaches, warnings };
  }

  // Availability check
  if (metrics.availabilityPct !== null) {
    if (metrics.availabilityPct < targets.minAvailabilityPct) {
      breaches.push({
        metric: 'availability',
        actual: metrics.availabilityPct,
        target: targets.minAvailabilityPct,
        unit: '%',
        message: `Availability ${metrics.availabilityPct.toFixed(2)}% is below target ${targets.minAvailabilityPct.toFixed(2)}%`,
      });
    } else if (
      metrics.availabilityPct < 100 &&
      metrics.availabilityPct < Math.min(100, targets.minAvailabilityPct + SLA_WARN_MARGINS.availabilityHeadroomPct)
    ) {
      warnings.push({
        metric: 'availability',
        actual: metrics.availabilityPct,
        target: targets.minAvailabilityPct,
        unit: '%',
        message: `Availability ${metrics.availabilityPct.toFixed(2)}% is within ${SLA_WARN_MARGINS.availabilityHeadroomPct} pp of target ${targets.minAvailabilityPct.toFixed(2)}%`,
      });
    }
  }

  // p95 latency check
  if (metrics.p95LatencyMs !== null) {
    if (metrics.p95LatencyMs > targets.maxP95Ms) {
      breaches.push({
        metric: 'p95LatencyMs',
        actual: metrics.p95LatencyMs,
        target: targets.maxP95Ms,
        unit: 'ms',
        message: `p95 latency ${Math.round(metrics.p95LatencyMs)} ms exceeds target ${Math.round(targets.maxP95Ms)} ms`,
      });
    } else if (metrics.p95LatencyMs >= targets.maxP95Ms * SLA_WARN_MARGINS.p95Ratio) {
      warnings.push({
        metric: 'p95LatencyMs',
        actual: metrics.p95LatencyMs,
        target: targets.maxP95Ms,
        unit: 'ms',
        message: `p95 latency ${Math.round(metrics.p95LatencyMs)} ms is approaching target ${Math.round(targets.maxP95Ms)} ms`,
      });
    }
  }

  // Error rate check
  if (metrics.errorRatePct > targets.maxErrorRatePct) {
    breaches.push({
      metric: 'errorRate',
      actual: metrics.errorRatePct,
      target: targets.maxErrorRatePct,
      unit: '%',
      message: `Error rate ${metrics.errorRatePct.toFixed(2)}% exceeds target ${targets.maxErrorRatePct.toFixed(2)}%`,
    });
  } else if (
    metrics.errorRatePct > 0 &&
    targets.maxErrorRatePct > 0 &&
    metrics.errorRatePct >= targets.maxErrorRatePct * SLA_WARN_MARGINS.errorRateRatio
  ) {
    warnings.push({
      metric: 'errorRate',
      actual: metrics.errorRatePct,
      target: targets.maxErrorRatePct,
      unit: '%',
      message: `Error rate ${metrics.errorRatePct.toFixed(2)}% is approaching target ${targets.maxErrorRatePct.toFixed(2)}%`,
    });
  }

  // Elevated failover rate advisory warning
  if (metrics.failoverRatePct >= SLA_WARN_MARGINS.failoverRatePct) {
    warnings.push({
      metric: 'failoverRate',
      actual: metrics.failoverRatePct,
      target: SLA_WARN_MARGINS.failoverRatePct,
      unit: '%',
      message: `Failover rate ${metrics.failoverRatePct.toFixed(2)}% is at or above ${SLA_WARN_MARGINS.failoverRatePct.toFixed(2)}%`,
    });
  }

  const verdict = breaches.length > 0 ? 'BREACH' : warnings.length > 0 ? 'WARN' : 'PASS';
  return { verdict, breaches, warnings };
}

/**
 * Pure, deterministic Provider SLA computation.
 */
export function computeSlaReport({
  rows = [],
  nowMs = Date.now(),
  truncated = false,
  appVersion = '',
  source = 'ledger',
  ...options
} = {}) {
  const { days, workspace, targets } = normalizeSlaOptions(options);
  const since = nowMs - days * DAY;
  const workspaceSet = new Set();
  const entries = [];

  for (const row of Array.isArray(rows) ? rows : []) {
    const e = normalizeEntry(row || {});
    if (!e || e.ts > nowMs || e.ts < since) continue;
    workspaceSet.add(e.workspace);
    if (workspace !== null && e.workspace !== workspace) continue;
    entries.push(e);
  }

  // Canonical sort so floating-point sums never depend on input order.
  entries.sort(
    (a, b) =>
      a.ts - b.ts ||
      TIERS.indexOf(a.tier) - TIERS.indexOf(b.tier) ||
      cmpStr(a.provider, b.provider) ||
      cmpStr(a.model, b.model) ||
      cmpStr(a.workspace, b.workspace) ||
      a.actualUsd - b.actualUsd ||
      (a.latencyMs ?? -1) - (b.latencyMs ?? -1)
  );

  const totalGroup = emptyGroup();
  const byTierGroups = { local: emptyGroup(), overflow: emptyGroup(), cloud: emptyGroup() };
  const providerGroups = new Map();

  for (const e of entries) {
    const k = JSON.stringify([e.tier, e.provider]);
    if (!providerGroups.has(k)) {
      providerGroups.set(k, { tier: e.tier, provider: e.provider, g: emptyGroup() });
    }
    addTo(providerGroups.get(k).g, e);
    addTo(byTierGroups[e.tier], e);
    addTo(totalGroup, e);
  }

  const providers = [...providerGroups.values()]
    .map(({ tier, provider, g }) => {
      const m = finalizeMetrics(g);
      const evalRes = evaluateSlaVerdict(m, targets);
      return {
        tier,
        tierLabel: TIER_LABELS[tier],
        provider,
        ...m,
        ...evalRes,
      };
    })
    .sort(
      (a, b) =>
        VERDICT_RANK[a.verdict] - VERDICT_RANK[b.verdict] ||
        b.requests - a.requests ||
        TIERS.indexOf(a.tier) - TIERS.indexOf(b.tier) ||
        cmpStr(a.provider, b.provider)
    );

  const byTier = TIERS.map((tier) => {
    const m = finalizeMetrics(byTierGroups[tier]);
    const evalRes = evaluateSlaVerdict(m, targets);
    return {
      tier,
      tierLabel: TIER_LABELS[tier],
      ...m,
      ...evalRes,
    };
  });

  const totalsMetrics = finalizeMetrics(totalGroup);
  const totalsEval = evaluateSlaVerdict(totalsMetrics, targets);

  const counts = {
    pass: providers.filter((p) => p.verdict === 'PASS').length,
    warn: providers.filter((p) => p.verdict === 'WARN').length,
    breach: providers.filter((p) => p.verdict === 'BREACH').length,
    total: providers.length,
  };

  const verdict = counts.breach > 0 ? 'BREACH' : counts.warn > 0 ? 'WARN' : 'PASS';
  const summary =
    providers.length === 0
      ? `PASS: no requests logged in the last ${days} day(s) (targets: availability >= ${targets.minAvailabilityPct.toFixed(2)}%, p95 <= ${Math.round(targets.maxP95Ms)} ms, error rate <= ${targets.maxErrorRatePct.toFixed(2)}%).`
      : verdict === 'BREACH'
        ? `BREACH: ${counts.breach} breach, ${counts.warn} warn, ${counts.pass} pass across ${counts.total} provider route(s).`
        : verdict === 'WARN'
          ? `WARN: ${counts.warn} warning(s), ${counts.pass} pass across ${counts.total} provider route(s); no SLA breach.`
          : `PASS: all ${counts.total} provider route(s) within SLA targets.`;

  return deepScrub({
    format: SLA_FORMAT,
    schemaVersion: 1,
    appVersion: String(appVersion || ''),
    source: String(source || 'ledger'),
    generatedAt: new Date(nowMs).toISOString(),
    since: new Date(since).toISOString(),
    days,
    workspace: workspace ?? 'all',
    workspaces: [...workspaceSet].sort(cmpStr),
    truncated: Boolean(truncated),
    targets,
    verdict,
    counts,
    summary,
    totals: {
      ...totalsMetrics,
      ...totalsEval,
    },
    byTier,
    providers,
  });
}

/* ------------------------------------------------------------------------- */
/* Hub / SQLite / JSONL loaders (read-only, zero network)                     */
/* ------------------------------------------------------------------------- */

function readRawSqliteRows(db, days, nowMs) {
  const sinceIso = new Date(nowMs - days * DAY).toISOString();
  const nowIso = new Date(nowMs).toISOString();
  const rows = db
    .prepare(
      `SELECT workspace, tier, provider, model, input_tokens_est, output_tokens_est, actual_cost_usd,
              estimated_cloud_cost_usd, latency_ms, status, fallback, created_at
       FROM savings_ledger WHERE created_at >= ? AND created_at <= ?
       ORDER BY created_at DESC, id DESC LIMIT ?`
    )
    .all(sinceIso, nowIso, SLA_MAX_ROWS + 1);
  const truncated = rows.length > SLA_MAX_ROWS;
  return {
    nowMs,
    truncated,
    rows: rows
      .slice(0, SLA_MAX_ROWS)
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
        fallback: Number(r.fallback || 0) === 1,
        createdAt: r.created_at,
      })),
  };
}

/**
 * Read-only Provider SLA report from an AgentRelay hub or a raw SQLite DatabaseSync handle.
 */
export function buildSlaReport(source, options = {}) {
  const { days, workspace, targets } = normalizeSlaOptions(options);
  const appVersion = options.appVersion || '';
  if (source && typeof source.getLedgerCompareRows === 'function') {
    const snap = source.getLedgerCompareRows({ days, limit: SLA_MAX_ROWS });
    return computeSlaReport({
      rows: snap.rows,
      nowMs: options.nowMs ?? snap.nowMs,
      truncated: snap.truncated,
      appVersion,
      source: 'sqlite',
      days,
      workspace,
      minAvailabilityPct: targets.minAvailabilityPct,
      maxP95Ms: targets.maxP95Ms,
      maxErrorRatePct: targets.maxErrorRatePct,
    });
  }
  if (source && typeof source.prepare === 'function') {
    const nowMs = options.nowMs ?? Date.now();
    const snap = readRawSqliteRows(source, days, nowMs);
    return computeSlaReport({
      rows: snap.rows,
      nowMs: snap.nowMs,
      truncated: snap.truncated,
      appVersion,
      source: 'sqlite',
      days,
      workspace,
      minAvailabilityPct: targets.minAvailabilityPct,
      maxP95Ms: targets.maxP95Ms,
      maxErrorRatePct: targets.maxErrorRatePct,
    });
  }
  throw badRequest('SLA source must be an AgentRelay hub or SQLite database handle');
}

/**
 * Read-only Provider SLA report from a JSONL ledger string.
 */
export function buildSlaReportFromJsonl(jsonlText, options = {}) {
  const { days, workspace, targets } = normalizeSlaOptions(options);
  const parsed = parseJsonlLedger(jsonlText);
  return computeSlaReport({
    rows: parsed.rows,
    nowMs: options.nowMs ?? Date.now(),
    truncated: parsed.truncated,
    appVersion: options.appVersion || '',
    source: 'jsonl',
    days,
    workspace,
    minAvailabilityPct: targets.minAvailabilityPct,
    maxP95Ms: targets.maxP95Ms,
    maxErrorRatePct: targets.maxErrorRatePct,
  });
}

/* ------------------------------------------------------------------------- */
/* Formatters (text, Markdown, JSON)                                          */
/* ------------------------------------------------------------------------- */

const fmtPct = (v) => (v === null || v === undefined ? 'n/a' : `${Number(v).toFixed(2)}%`);
const fmtMs = (v) => (v === null || v === undefined ? 'n/a' : `${Math.round(Number(v))} ms`);
const fmtUsd = (v) => `$${(Number(v) || 0).toFixed(4)}`;
const escMd = (s) =>
  scrubSecrets(String(s ?? ''))
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/\|/g, '\\|')
    .replace(/`/g, '\\`')
    .replace(/[\r\n]+/g, ' ');

export function formatSlaJson(report) {
  return `${JSON.stringify(deepScrub(report), null, 2)}\n`;
}

export function formatSlaText(report) {
  const r = deepScrub(report);
  const lines = [
    `AgentRelay Provider SLA Report — Verdict: ${r.verdict}`,
    `Window: last ${r.days} day(s) (${r.since.slice(0, 10)} to ${r.generatedAt.slice(0, 10)}) | Workspace: ${r.workspace} | Source: ${r.source}`,
    `Targets: availability >= ${r.targets.minAvailabilityPct.toFixed(2)}% | p95 <= ${Math.round(r.targets.maxP95Ms)} ms | error rate <= ${r.targets.maxErrorRatePct.toFixed(2)}%`,
    `Summary: ${r.summary}`,
    '',
  ];

  if (!r.providers.length) {
    lines.push('No provider requests recorded in this window.');
    return `${lines.join('\n')}\n`;
  }

  lines.push('Per-Provider SLA Compliance:');
  for (const p of r.providers) {
    lines.push(
      `  [${p.verdict}] ${p.tier} / ${p.provider} — reqs: ${p.requests} | avail: ${fmtPct(p.availabilityPct)} | p50/p95/p99: ${fmtMs(p.p50LatencyMs)} / ${fmtMs(p.p95LatencyMs)} / ${fmtMs(p.p99LatencyMs)} | err: ${fmtPct(p.errorRatePct)} | failover: ${fmtPct(p.failoverRatePct)} | $/1k: ${fmtUsd(p.costPer1kRequestsUsd)}`
    );
    for (const b of p.breaches) lines.push(`    BREACH: ${b.message}`);
    for (const w of p.warnings) lines.push(`    WARN: ${w.message}`);
  }

  lines.push('');
  lines.push('Per-Tier Rollup:');
  for (const t of r.byTier) {
    if (t.requests === 0) continue;
    lines.push(
      `  [${t.verdict}] ${t.tierLabel} — reqs: ${t.requests} | avail: ${fmtPct(t.availabilityPct)} | p50/p95/p99: ${fmtMs(t.p50LatencyMs)} / ${fmtMs(t.p95LatencyMs)} / ${fmtMs(t.p99LatencyMs)} | err: ${fmtPct(t.errorRatePct)} | failover: ${fmtPct(t.failoverRatePct)} | $/1k: ${fmtUsd(t.costPer1kRequestsUsd)}`
    );
  }

  lines.push('');
  lines.push(
    `Totals: ${r.totals.requests} req(s) | avail ${fmtPct(r.totals.availabilityPct)} | p50/p95/p99 ${fmtMs(r.totals.p50LatencyMs)} / ${fmtMs(r.totals.p95LatencyMs)} / ${fmtMs(r.totals.p99LatencyMs)} | err ${fmtPct(r.totals.errorRatePct)} | failover ${fmtPct(r.totals.failoverRatePct)} | $/1k ${fmtUsd(r.totals.costPer1kRequestsUsd)}`
  );
  return `${lines.join('\n')}\n`;
}

export function formatSlaMarkdown(report) {
  const r = deepScrub(report);
  const lines = [
    `# Provider SLA Compliance — ${escMd(r.verdict)}`,
    '',
    `- **Window:** last ${r.days} day(s) (\`${escMd(r.since.slice(0, 10))}\` to \`${escMd(r.generatedAt.slice(0, 10))}\`)`,
    `- **Workspace:** ${escMd(r.workspace)}`,
    `- **Targets:** availability >= ${r.targets.minAvailabilityPct.toFixed(2)}%, p95 <= ${Math.round(r.targets.maxP95Ms)} ms, error rate <= ${r.targets.maxErrorRatePct.toFixed(2)}%`,
    `- **Counts:** ${r.counts.pass} PASS · ${r.counts.warn} WARN · ${r.counts.breach} BREACH (${r.counts.total} total)`,
    `- **Summary:** ${escMd(r.summary)}`,
    '',
  ];

  if (!r.providers.length) {
    lines.push('_No provider requests recorded in this window._');
    return `${lines.join('\n')}\n`;
  }

  lines.push('## Per-Provider SLA');
  lines.push('');
  lines.push('| Verdict | Tier | Provider | Requests | Availability | p50 | p95 | p99 | Error % | Failover % | Cost / 1k |');
  lines.push('| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |');
  for (const p of r.providers) {
    lines.push(
      `| **${escMd(p.verdict)}** | ${escMd(p.tier)} | ${escMd(p.provider)} | ${p.requests} | ${fmtPct(p.availabilityPct)} | ${fmtMs(p.p50LatencyMs)} | ${fmtMs(p.p95LatencyMs)} | ${fmtMs(p.p99LatencyMs)} | ${fmtPct(p.errorRatePct)} | ${fmtPct(p.failoverRatePct)} | ${fmtUsd(p.costPer1kRequestsUsd)} |`
    );
  }

  lines.push('');
  lines.push('## Per-Tier Summary');
  lines.push('');
  lines.push('| Verdict | Tier | Requests | Availability | p50 | p95 | p99 | Error % | Failover % | Cost / 1k |');
  lines.push('| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |');
  for (const t of r.byTier) {
    if (t.requests === 0) continue;
    lines.push(
      `| **${escMd(t.verdict)}** | ${escMd(t.tierLabel)} | ${t.requests} | ${fmtPct(t.availabilityPct)} | ${fmtMs(t.p50LatencyMs)} | ${fmtMs(t.p95LatencyMs)} | ${fmtMs(t.p99LatencyMs)} | ${fmtPct(t.errorRatePct)} | ${fmtPct(t.failoverRatePct)} | ${fmtUsd(t.costPer1kRequestsUsd)} |`
    );
  }

  const findings = [];
  for (const p of r.providers) {
    for (const b of p.breaches) findings.push(`- **[BREACH] ${escMd(p.tier)} / ${escMd(p.provider)}:** ${escMd(b.message)}`);
    for (const w of p.warnings) findings.push(`- **[WARN] ${escMd(p.tier)} / ${escMd(p.provider)}:** ${escMd(w.message)}`);
  }
  if (findings.length) {
    lines.push('');
    lines.push('## Findings');
    lines.push('');
    lines.push(...findings);
  }
  return `${lines.join('\n')}\n`;
}
