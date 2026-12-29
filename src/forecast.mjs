/**
 * v2.3.0 — Budget Burn & Quota Forecast Simulator + Airgapped Executive SVG HTML Report
 * (zero external dependencies, zero network calls).
 *
 * `buildBudgetForecast(source, opts)` reads ledger rows read-only from an AgentRelay hub
 * (`hub.getLedgerPaceRows()`, `hub.getBudget()`) or a raw `node:sqlite` DatabaseSync and hands
 * them to the pure, deterministic `computeBudgetForecast()`.
 *
 * Methodology:
 *   - Linear daily velocity    = lookbackSpend / lookbackDays (and requests/day, tokens/day)
 *   - Recent 7d daily velocity = recentSpend / min(7, lookbackDays)
 *   - 7d-weighted burn rate    = 0.65 * recent7d + 0.35 * linear (when lookbackDays > 7, else linear)
 *   - Horizons                 = 7-day, 30-day, and End-of-Month (MTD actual + weighted remaining UTC days)
 *   - Budget exhaustion        = exact days until monthly budget cap exhaustion from current UTC time
 *   - What-if offload          = shifts 0..100% of Tier 3 cloud burn to Tier 1 local ($0) or Tier 2 overflow
 *   - Status                   = ON_TRACK | AT_RISK | OVER_BUDGET
 *
 * Standalone Executive HTML Export (`formatForecastHtml()`):
 *   - 100% airgapped dark-mode report with inline SVG burn-curve & tier-savings bar charts
 *   - Zero <script>, zero on*= handlers, zero inline style= attributes, zero <form>, zero external URLs
 *   - Strict <meta> CSP (`default-src 'none'; style-src 'sha256-…'; script-src 'none'; …`)
 *   - Every dynamic string is secret-scrubbed, URL-defanged, and HTML-escaped via `escHtml()`
 */
import crypto from 'node:crypto';
import { scrubSecrets } from './audit.mjs';
import { escHtml } from './report-html.mjs';

export const FORECAST_FORMAT = 'agentrelay-budget-forecast';
export const FORECAST_SCHEMA_VERSION = 1;
export const FORECAST_MIN_DAYS = 1;
export const FORECAST_MAX_DAYS = 90;
export const FORECAST_DEFAULT_DAYS = 30;
export const FORECAST_RECENT_DAYS = 7;
export const FORECAST_RECENT_WEIGHT = 0.65;
export const FORECAST_LINEAR_WEIGHT = 0.35;
export const FORECAST_MAX_BUDGET_USD = 1_000_000;
export const FORECAST_MIN_OFFLOAD_PCT = 0;
export const FORECAST_MAX_OFFLOAD_PCT = 100;
export const FORECAST_DEFAULT_OFFLOAD_PCT = 0;
export const FORECAST_OFFLOAD_TARGETS = Object.freeze(['local', 'overflow']);
export const FORECAST_DEFAULT_OFFLOAD_TARGET = 'local';
export const FORECAST_DEFAULT_OVERFLOW_COST_RATIO = 0.15;
export const FORECAST_AT_RISK_PCT = 80;
export const FORECAST_STATUSES = Object.freeze(['ON_TRACK', 'AT_RISK', 'OVER_BUDGET']);
export const FORECAST_SCENARIO_PCTS = Object.freeze([0, 25, 50, 75, 100]);
export const FORECAST_MAX_WORKSPACE_LENGTH = 128;
export const FORECAST_MAX_ROWS = 250_000;
export const FORECAST_QUERY_PARAMS = Object.freeze([
  'days',
  'workspace',
  'monthlyBudgetUsd',
  'offloadPct',
  'offloadTarget',
]);

const TIERS = Object.freeze(['local', 'overflow', 'cloud']);
const TIER_LABELS = Object.freeze({
  local: 'Tier 1 free local',
  overflow: 'Tier 2 low-cost overflow',
  cloud: 'Tier 3 primary cloud',
});
const DAY = 86_400_000;
const HOUR = 3_600_000;
const MAX_ENTRY_COST_USD = 1e9;
const MAX_ENTRY_TOKENS = 1e12;
// eslint-disable-next-line no-control-regex
const CONTROL_CHARS_RE = /[\u0000-\u001f\u007f-\u009f\u2028\u2029]/;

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
const safeRoundInt = (n) => {
  const r = Math.round(finiteNum(n));
  return Number.isFinite(r) ? r : 0;
};
const pct = (part, whole) => (Number.isFinite(part) && Number.isFinite(whole) && whole > 0 ? round2((part / whole) * 100) : 0);
const cmpStr = (a, b) => (a < b ? -1 : a > b ? 1 : 0);
const badRequest = (message) => Object.assign(new Error(message), { statusCode: 400 });
const isBlank = (v) => v === undefined || v === null || v === '' || v === true;

/* ------------------------------------------------------------------------- */
/* Option & query validation                                                  */
/* ------------------------------------------------------------------------- */

function parseDays(value) {
  if (isBlank(value)) return FORECAST_DEFAULT_DAYS;
  const n = typeof value === 'number' ? value : /^\s*-?\d+\s*$/.test(String(value)) ? Number(value) : NaN;
  if (!Number.isInteger(n) || n < FORECAST_MIN_DAYS || n > FORECAST_MAX_DAYS) {
    throw badRequest(`days must be a whole number between ${FORECAST_MIN_DAYS} and ${FORECAST_MAX_DAYS}`);
  }
  return n;
}

function parseWorkspace(value) {
  if (isBlank(value)) return null;
  if (typeof value !== 'string') throw badRequest('workspace must be a string');
  if (value.length > FORECAST_MAX_WORKSPACE_LENGTH || CONTROL_CHARS_RE.test(value)) {
    throw badRequest(`workspace must be at most ${FORECAST_MAX_WORKSPACE_LENGTH} printable characters`);
  }
  const w = value.trim();
  if (!w || w.toLowerCase() === 'all') return null;
  return w;
}

function parseMonthlyBudget(value) {
  if (isBlank(value)) return null;
  const str = typeof value === 'number' ? String(value) : String(value).trim();
  if (!/^\d+(?:\.\d+)?$/.test(str)) {
    throw badRequest(`monthlyBudgetUsd must be a number between 0 and ${FORECAST_MAX_BUDGET_USD}`);
  }
  const n = Number(str);
  if (!Number.isFinite(n) || n < 0 || n > FORECAST_MAX_BUDGET_USD) {
    throw badRequest(`monthlyBudgetUsd must be a number between 0 and ${FORECAST_MAX_BUDGET_USD}`);
  }
  return round6(n);
}

function parseOffloadPct(value) {
  if (isBlank(value)) return FORECAST_DEFAULT_OFFLOAD_PCT;
  const str = typeof value === 'number' ? String(value) : String(value).trim();
  if (!/^-?\d+(?:\.\d+)?$/.test(str)) {
    throw badRequest(`offloadPct must be a number between ${FORECAST_MIN_OFFLOAD_PCT} and ${FORECAST_MAX_OFFLOAD_PCT}`);
  }
  const n = Number(str);
  if (!Number.isFinite(n) || n < FORECAST_MIN_OFFLOAD_PCT || n > FORECAST_MAX_OFFLOAD_PCT) {
    throw badRequest(`offloadPct must be a number between ${FORECAST_MIN_OFFLOAD_PCT} and ${FORECAST_MAX_OFFLOAD_PCT}`);
  }
  return round2(n);
}

function parseOffloadTarget(value) {
  if (isBlank(value)) return FORECAST_DEFAULT_OFFLOAD_TARGET;
  const t = String(value).trim().toLowerCase();
  if (!FORECAST_OFFLOAD_TARGETS.includes(t)) {
    throw badRequest(`offloadTarget must be one of: ${FORECAST_OFFLOAD_TARGETS.join(', ')}`);
  }
  return t;
}

/**
 * Validate forecast options. Throws Error with `statusCode: 400` on invalid input.
 */
export function normalizeForecastOptions({
  days,
  workspace,
  monthlyBudgetUsd,
  monthlyBudget,
  offloadPct,
  offloadTarget,
} = {}) {
  const budgetRaw = monthlyBudgetUsd !== undefined ? monthlyBudgetUsd : monthlyBudget;
  return {
    days: parseDays(days),
    workspace: parseWorkspace(workspace),
    monthlyBudgetUsd: parseMonthlyBudget(budgetRaw),
    offloadPct: parseOffloadPct(offloadPct),
    offloadTarget: parseOffloadTarget(offloadTarget),
  };
}

/**
 * Validate raw URLSearchParams for GET /api/forecast.
 * Strict allowlist: unknown, repeated, or out-of-bounds params throw 400 without echoing bad input.
 */
export function parseForecastQuery(searchParams) {
  const raw = Object.create(null);
  for (const name of new Set(searchParams.keys())) {
    if (!FORECAST_QUERY_PARAMS.includes(name)) {
      throw badRequest(`unknown query parameter (allowed: ${FORECAST_QUERY_PARAMS.join(', ')})`);
    }
    if (searchParams.getAll(name).length > 1) {
      throw badRequest(`${name} may only be given once`);
    }
    raw[name] = searchParams.get(name);
  }
  return normalizeForecastOptions(raw);
}

/* ------------------------------------------------------------------------- */
/* Pure deterministic forecast core                                           */
/* ------------------------------------------------------------------------- */

function emptyBucket() {
  return { requests: 0, tokens: 0, actualUsd: 0, baselineUsd: 0 };
}

function addTo(bucket, e) {
  bucket.requests += 1;
  bucket.tokens += e.tokens;
  bucket.actualUsd += e.actualUsd;
  bucket.baselineUsd += e.baselineUsd;
}

function normalizeEntry(row) {
  const ts = typeof row.createdAt === 'number' ? row.createdAt : Date.parse(row.createdAt);
  if (!Number.isFinite(ts)) return null;
  const rawTier = String(row.tier ?? '').trim().toLowerCase();
  const tier = TIERS.includes(rawTier) ? rawTier : 'cloud';
  const nonNeg = (v, max = MAX_ENTRY_TOKENS) => {
    const n = Number(v);
    return Number.isFinite(n) && n > 0 ? Math.min(n, max) : 0;
  };
  const ws = scrubSecrets(String(row.workspace ?? 'default').trim()).slice(0, FORECAST_MAX_WORKSPACE_LENGTH).trim() || 'default';
  return {
    ts,
    tier,
    workspace: ws,
    tokens: Math.min(MAX_ENTRY_TOKENS, nonNeg(row.inputTokens, MAX_ENTRY_TOKENS) + nonNeg(row.outputTokens, MAX_ENTRY_TOKENS)),
    actualUsd: nonNeg(row.actualCostUsd, MAX_ENTRY_COST_USD),
    baselineUsd: nonNeg(row.estimatedCloudCostUsd, MAX_ENTRY_COST_USD),
  };
}

function weightedRate(linearPerDay, recentPerDay, lookbackDays, recentDays) {
  if (lookbackDays <= recentDays) return linearPerDay;
  return FORECAST_RECENT_WEIGHT * recentPerDay + FORECAST_LINEAR_WEIGHT * linearPerDay;
}

function evaluateExhaustion({ monthlyBudgetUsd, mtdSpendUsd, dailyRateUsd, remainingDaysInMonth, nowMs }) {
  if (monthlyBudgetUsd === null) {
    return {
      remainingBudgetUsd: null,
      daysUntilExhaustion: null,
      exhaustionUnbounded: false,
      exhaustionDate: null,
      alreadyExhausted: false,
      projectedMonthEndSpendUsd: round6(mtdSpendUsd + dailyRateUsd * remainingDaysInMonth),
      projectedVarianceUsd: null,
      projectedUtilizationPct: null,
      status: 'ON_TRACK',
    };
  }

  const projectedMonthEndSpendUsd = round6(mtdSpendUsd + dailyRateUsd * remainingDaysInMonth);
  const remainingBudgetUsd = round6(Math.max(0, monthlyBudgetUsd - mtdSpendUsd));
  const projectedVarianceUsd = round6(projectedMonthEndSpendUsd - monthlyBudgetUsd);
  const projectedUtilizationPct =
    monthlyBudgetUsd > 0
      ? round2((projectedMonthEndSpendUsd / monthlyBudgetUsd) * 100)
      : projectedMonthEndSpendUsd > 0
        ? null
        : 0;

  const alreadyExhausted = (monthlyBudgetUsd > 0 && mtdSpendUsd >= monthlyBudgetUsd) || (monthlyBudgetUsd === 0 && mtdSpendUsd > 0);
  let daysUntilExhaustion = null;
  let exhaustionUnbounded = false;
  let exhaustionDate = null;

  if (alreadyExhausted) {
    daysUntilExhaustion = 0;
    exhaustionDate = new Date(nowMs).toISOString().slice(0, 10);
  } else if (!(dailyRateUsd > 0)) {
    exhaustionUnbounded = true;
  } else {
    daysUntilExhaustion = round2(remainingBudgetUsd / dailyRateUsd);
    const exMs = nowMs + daysUntilExhaustion * DAY;
    exhaustionDate = Number.isFinite(exMs) && exMs < 8.64e15 ? new Date(exMs).toISOString().slice(0, 10) : null;
  }

  let status = 'ON_TRACK';
  if (alreadyExhausted || projectedMonthEndSpendUsd > monthlyBudgetUsd) {
    status = 'OVER_BUDGET';
  } else if (
    (projectedUtilizationPct !== null && projectedUtilizationPct >= FORECAST_AT_RISK_PCT) ||
    (daysUntilExhaustion !== null && remainingDaysInMonth > 0 && daysUntilExhaustion <= remainingDaysInMonth * 1.15)
  ) {
    status = 'AT_RISK';
  }

  return {
    remainingBudgetUsd,
    daysUntilExhaustion,
    exhaustionUnbounded,
    exhaustionDate,
    alreadyExhausted,
    projectedMonthEndSpendUsd,
    projectedVarianceUsd,
    projectedUtilizationPct,
    status,
  };
}

const STATUS_ADVICE = Object.freeze({
  ON_TRACK: 'Projected month-end spend is within the monthly budget cap; keep routine workloads on free Tier 1 local.',
  AT_RISK: 'Projected spend is approaching the monthly budget cap (>=80% utilization or tight runway); shift routine cloud traffic to local Tier 1 or Tier 2 overflow.',
  OVER_BUDGET: 'Current burn velocity is projected to exceed the monthly budget cap; offload cloud traffic to Tier 1 local / Tier 2 overflow or increase the monthly cap.',
});

/**
 * Pure, deterministic budget burn & quota forecaster.
 * rows: [{ workspace, tier, inputTokens, outputTokens, actualCostUsd, estimatedCloudCostUsd, createdAt }]
 */
export function computeBudgetForecast({
  rows = [],
  nowMs = Date.now(),
  truncated = false,
  configuredMonthlyCapUsd = null,
  overflowRateRatio = null,
  appVersion = '',
  ...options
} = {}) {
  const opts = normalizeForecastOptions(options);
  const { days: lookbackDays, workspace, offloadPct, offloadTarget } = opts;
  const recentDays = Math.min(FORECAST_RECENT_DAYS, lookbackDays);

  const nowDate = new Date(nowMs);
  const utcYear = nowDate.getUTCFullYear();
  const utcMonth = nowDate.getUTCMonth();
  const monthStartMs = Date.UTC(utcYear, utcMonth, 1, 0, 0, 0, 0);
  const nextMonthStartMs = Date.UTC(utcYear, utcMonth + 1, 1, 0, 0, 0, 0);
  const daysInMonth = Math.round((nextMonthStartMs - monthStartMs) / DAY);
  const elapsedDaysRaw = Math.max(0, (nowMs - monthStartMs) / DAY);
  const remainingDaysRaw = Math.max(0, (nextMonthStartMs - nowMs) / DAY);
  const elapsedDaysInMonth = round2(Math.max(1 / 24, elapsedDaysRaw));
  const remainingDaysInMonth = round2(remainingDaysRaw);
  const monthLabel = `${utcYear}-${String(utcMonth + 1).padStart(2, '0')}`;
  const currentUtcDay = nowDate.getUTCDate(); // 1..daysInMonth

  const lookbackStart = nowMs - lookbackDays * DAY;
  const recentStart = nowMs - recentDays * DAY;
  const rangeStart = Math.min(lookbackStart, monthStartMs);

  const lookbackTotal = emptyBucket();
  const recentTotal = emptyBucket();
  const mtdTotal = emptyBucket();
  const lookbackByTier = { local: emptyBucket(), overflow: emptyBucket(), cloud: emptyBucket() };
  const recentByTier = { local: emptyBucket(), overflow: emptyBucket(), cloud: emptyBucket() };
  const mtdByTier = { local: emptyBucket(), overflow: emptyBucket(), cloud: emptyBucket() };
  const mtdDailySpend = new Array(daysInMonth).fill(0);
  const workspaceSet = new Set();

  for (const row of Array.isArray(rows) ? rows : []) {
    const e = normalizeEntry(row || {});
    if (!e || e.ts > nowMs || e.ts < rangeStart) continue;
    if (e.ts >= lookbackStart || e.ts >= monthStartMs) workspaceSet.add(e.workspace);
    if (workspace !== null && e.workspace !== workspace) continue;

    if (e.ts >= lookbackStart) {
      addTo(lookbackTotal, e);
      addTo(lookbackByTier[e.tier], e);
    }
    if (e.ts >= recentStart) {
      addTo(recentTotal, e);
      addTo(recentByTier[e.tier], e);
    }
    if (e.ts >= monthStartMs) {
      addTo(mtdTotal, e);
      addTo(mtdByTier[e.tier], e);
      const dayIdx = Math.min(daysInMonth - 1, Math.max(0, new Date(e.ts).getUTCDate() - 1));
      mtdDailySpend[dayIdx] += e.actualUsd;
    }
  }

  // Velocity (linear + 7d weighted) overall & per tier
  const linearUsdPerDay = lookbackTotal.actualUsd / lookbackDays;
  const recent7dUsdPerDay = recentTotal.actualUsd / recentDays;
  const weightedUsdPerDay = weightedRate(linearUsdPerDay, recent7dUsdPerDay, lookbackDays, recentDays);

  const linearRequestsPerDay = lookbackTotal.requests / lookbackDays;
  const recent7dRequestsPerDay = recentTotal.requests / recentDays;
  const weightedRequestsPerDay = weightedRate(linearRequestsPerDay, recent7dRequestsPerDay, lookbackDays, recentDays);

  const linearTokensPerDay = lookbackTotal.tokens / lookbackDays;
  const recent7dTokensPerDay = recentTotal.tokens / recentDays;
  const weightedTokensPerDay = weightedRate(linearTokensPerDay, recent7dTokensPerDay, lookbackDays, recentDays);

  const burnTrendPct = linearUsdPerDay > 0 ? round2(((recent7dUsdPerDay - linearUsdPerDay) / linearUsdPerDay) * 100) : 0;

  const tierVelocity = {};
  for (const t of TIERS) {
    const lb = lookbackByTier[t];
    const rc = recentByTier[t];
    const linUsd = lb.actualUsd / lookbackDays;
    const recUsd = rc.actualUsd / recentDays;
    const wUsd = weightedRate(linUsd, recUsd, lookbackDays, recentDays);
    const linReq = lb.requests / lookbackDays;
    const recReq = rc.requests / recentDays;
    const wReq = weightedRate(linReq, recReq, lookbackDays, recentDays);
    const linTok = lb.tokens / lookbackDays;
    const recTok = rc.tokens / recentDays;
    const wTok = weightedRate(linTok, recTok, lookbackDays, recentDays);
    tierVelocity[t] = {
      linearUsdPerDay: round6(linUsd),
      recent7dUsdPerDay: round6(recUsd),
      weightedUsdPerDay: round6(wUsd),
      linearRequestsPerDay: round2(linReq),
      recent7dRequestsPerDay: round2(recReq),
      weightedRequestsPerDay: round2(wReq),
      weightedTokensPerDay: round2(wTok),
      _rawWeightedUsdPerDay: wUsd,
      _rawLinearUsdPerDay: linUsd,
      _rawWeightedReqPerDay: wReq,
      _rawWeightedTokPerDay: wTok,
    };
  }

  const projectHorizon = (horizonDays) => ({
    days: horizonDays,
    linearSpendUsd: round6(linearUsdPerDay * horizonDays),
    weightedSpendUsd: round6(weightedUsdPerDay * horizonDays),
    spendUsd: round6(weightedUsdPerDay * horizonDays),
    requests: round2(weightedRequestsPerDay * horizonDays),
    tokens: safeRoundInt(weightedTokensPerDay * horizonDays),
    byTier: Object.fromEntries(
      TIERS.map((t) => [
        t,
        {
          linearSpendUsd: round6(tierVelocity[t]._rawLinearUsdPerDay * horizonDays),
          weightedSpendUsd: round6(tierVelocity[t]._rawWeightedUsdPerDay * horizonDays),
          spendUsd: round6(tierVelocity[t]._rawWeightedUsdPerDay * horizonDays),
          requests: round2(tierVelocity[t]._rawWeightedReqPerDay * horizonDays),
          tokens: safeRoundInt(tierVelocity[t]._rawWeightedTokPerDay * horizonDays),
        },
      ])
    ),
  });

  const eomByTier = Object.fromEntries(
    TIERS.map((t) => {
      const mtd = mtdByTier[t];
      const remLinear = tierVelocity[t]._rawLinearUsdPerDay * remainingDaysRaw;
      const remWeighted = tierVelocity[t]._rawWeightedUsdPerDay * remainingDaysRaw;
      return [
        t,
        {
          mtdSpendUsd: round6(mtd.actualUsd),
          remainingProjectedSpendUsd: round6(remWeighted),
          linearSpendUsd: round6(mtd.actualUsd + remLinear),
          weightedSpendUsd: round6(mtd.actualUsd + remWeighted),
          spendUsd: round6(mtd.actualUsd + remWeighted),
          requests: round2(mtd.requests + tierVelocity[t]._rawWeightedReqPerDay * remainingDaysRaw),
          tokens: safeRoundInt(mtd.tokens + tierVelocity[t]._rawWeightedTokPerDay * remainingDaysRaw),
        },
      ];
    })
  );

  const projections = {
    '7d': projectHorizon(7),
    '30d': projectHorizon(30),
    eom: {
      month: monthLabel,
      daysInMonth,
      elapsedDaysInMonth,
      remainingDaysInMonth,
      mtdSpendUsd: round6(mtdTotal.actualUsd),
      mtdRequests: mtdTotal.requests,
      remainingProjectedSpendUsd: round6(weightedUsdPerDay * remainingDaysRaw),
      linearSpendUsd: round6(mtdTotal.actualUsd + linearUsdPerDay * remainingDaysRaw),
      weightedSpendUsd: round6(mtdTotal.actualUsd + weightedUsdPerDay * remainingDaysRaw),
      spendUsd: round6(mtdTotal.actualUsd + weightedUsdPerDay * remainingDaysRaw),
      requests: round2(mtdTotal.requests + weightedRequestsPerDay * remainingDaysRaw),
      tokens: safeRoundInt(mtdTotal.tokens + weightedTokensPerDay * remainingDaysRaw),
      byTier: eomByTier,
    },
  };

  // Monthly budget & exhaustion evaluation
  let monthlyBudgetUsd = opts.monthlyBudgetUsd;
  let budgetSource = 'override';
  if (monthlyBudgetUsd === null) {
    const cap = Number(configuredMonthlyCapUsd);
    if (Number.isFinite(cap) && cap > 0) {
      monthlyBudgetUsd = round6(Math.min(cap, MAX_ENTRY_COST_USD));
      budgetSource = 'configured';
    } else {
      budgetSource = 'none';
    }
  }

  const budgetEval = evaluateExhaustion({
    monthlyBudgetUsd,
    mtdSpendUsd: mtdTotal.actualUsd,
    dailyRateUsd: weightedUsdPerDay,
    remainingDaysInMonth: remainingDaysRaw,
    nowMs,
  });

  // Determine effective Tier 2 overflow cost ratio relative to Tier 3 cloud
  let effectiveOverflowRatio = FORECAST_DEFAULT_OVERFLOW_COST_RATIO;
  if (
    lookbackByTier.overflow.requests > 0 &&
    lookbackByTier.cloud.requests > 0 &&
    lookbackByTier.cloud.actualUsd > 0 &&
    lookbackByTier.overflow.actualUsd > 0
  ) {
    const avgOv = lookbackByTier.overflow.actualUsd / lookbackByTier.overflow.requests;
    const avgCl = lookbackByTier.cloud.actualUsd / lookbackByTier.cloud.requests;
    effectiveOverflowRatio = Math.max(0, Math.min(1, avgOv / avgCl));
  } else if (typeof overflowRateRatio === 'number' && Number.isFinite(overflowRateRatio) && overflowRateRatio >= 0) {
    effectiveOverflowRatio = Math.max(0, Math.min(1, overflowRateRatio));
  }

  // What-if offload simulator (moving offloadPct% of Tier 3 cloud burn to local or overflow)
  const cloudDailySpend = tierVelocity.cloud._rawWeightedUsdPerDay;
  const cloudDailyReqs = tierVelocity.cloud._rawWeightedReqPerDay;

  const simulateAtPct = (pctVal, target) => {
    const frac = Math.max(0, Math.min(1, pctVal / 100));
    const targetCostRatio = target === 'local' ? 0 : effectiveOverflowRatio;
    const shiftedCloudDailySpendUsd = cloudDailySpend * frac;
    const shiftedCloudRequestsPerDay = cloudDailyReqs * frac;
    const newTierDailySpendUsd = shiftedCloudDailySpendUsd * targetCostRatio;
    const dailySavingsUsd = Math.max(0, shiftedCloudDailySpendUsd - newTierDailySpendUsd);
    const simulatedDailySpendUsd = Math.max(0, weightedUsdPerDay - dailySavingsUsd);

    const simEval = evaluateExhaustion({
      monthlyBudgetUsd,
      mtdSpendUsd: mtdTotal.actualUsd,
      dailyRateUsd: simulatedDailySpendUsd,
      remainingDaysInMonth: remainingDaysRaw,
      nowMs,
    });

    const extraRunwayDays =
      budgetEval.daysUntilExhaustion === null ||
      budgetEval.exhaustionUnbounded ||
      simEval.daysUntilExhaustion === null ||
      simEval.exhaustionUnbounded
        ? null
        : round2(simEval.daysUntilExhaustion - budgetEval.daysUntilExhaustion);

    const projectedTierMix30d = {
      local: {
        spendUsd: round6(tierVelocity.local._rawWeightedUsdPerDay * 30),
        requests: round2((tierVelocity.local._rawWeightedReqPerDay + (target === 'local' ? shiftedCloudRequestsPerDay : 0)) * 30),
      },
      overflow: {
        spendUsd: round6((tierVelocity.overflow._rawWeightedUsdPerDay + (target === 'overflow' ? newTierDailySpendUsd : 0)) * 30),
        requests: round2((tierVelocity.overflow._rawWeightedReqPerDay + (target === 'overflow' ? shiftedCloudRequestsPerDay : 0)) * 30),
      },
      cloud: {
        spendUsd: round6(Math.max(0, cloudDailySpend - shiftedCloudDailySpendUsd) * 30),
        requests: round2(Math.max(0, cloudDailyReqs - shiftedCloudRequestsPerDay) * 30),
      },
    };

    return {
      offloadPct: round2(pctVal),
      offloadTarget: target,
      targetCostRatio: round6(targetCostRatio),
      cloudDailySpendUsd: round6(cloudDailySpend),
      shiftedCloudRequestsPerDay: round2(shiftedCloudRequestsPerDay),
      shiftedCloudDailySpendUsd: round6(shiftedCloudDailySpendUsd),
      newTierDailySpendUsd: round6(newTierDailySpendUsd),
      dailySavingsUsd: round6(dailySavingsUsd),
      savings7dUsd: round6(dailySavingsUsd * 7),
      savings30dUsd: round6(dailySavingsUsd * 30),
      savingsEomUsd: round6(dailySavingsUsd * remainingDaysRaw),
      simulatedDailySpendUsd: round6(simulatedDailySpendUsd),
      _rawSimulatedDailySpendUsd: simulatedDailySpendUsd,
      simulated7dSpendUsd: round6(simulatedDailySpendUsd * 7),
      simulated30dSpendUsd: round6(simulatedDailySpendUsd * 30),
      simulatedMonthEndSpendUsd: simEval.projectedMonthEndSpendUsd,
      simulatedDaysUntilExhaustion: simEval.daysUntilExhaustion,
      simulatedExhaustionUnbounded: simEval.exhaustionUnbounded,
      simulatedExhaustionDate: simEval.exhaustionDate,
      extraRunwayDays,
      extraRunwayUnbounded: !budgetEval.exhaustionUnbounded && simEval.exhaustionUnbounded,
      simulatedStatus: simEval.status,
      projectedTierMix30d,
    };
  };

  const { _rawSimulatedDailySpendUsd: rawSimulatedDailySpendUsd, ...simulation } = simulateAtPct(offloadPct, offloadTarget);
  const scenarios = FORECAST_SCENARIO_PCTS.map((p) => {
    const s = simulateAtPct(p, offloadTarget);
    return {
      offloadPct: s.offloadPct,
      offloadTarget: s.offloadTarget,
      simulated30dSpendUsd: s.simulated30dSpendUsd,
      savings30dUsd: s.savings30dUsd,
      simulatedMonthEndSpendUsd: s.simulatedMonthEndSpendUsd,
      savingsEomUsd: s.savingsEomUsd,
      simulatedDaysUntilExhaustion: s.simulatedDaysUntilExhaustion,
      simulatedExhaustionUnbounded: s.simulatedExhaustionUnbounded,
      simulatedStatus: s.simulatedStatus,
    };
  });

  // Daily cumulative burn curve across current UTC month (days 1..daysInMonth), aligned to exact remainingDaysRaw
  const burnCurve = [];
  let runningActual = 0;
  for (let d = 1; d <= daysInMonth; d++) {
    const isPastOrToday = d <= currentUtcDay;
    if (isPastOrToday) {
      runningActual += mtdDailySpend[d - 1];
      burnCurve.push({
        day: d,
        date: `${monthLabel}-${String(d).padStart(2, '0')}`,
        kind: d === currentUtcDay ? 'today' : 'actual',
        actualCumulativeUsd: round6(runningActual),
        baselineCumulativeUsd: round6(runningActual),
        simulatedCumulativeUsd: round6(runningActual),
        budgetCapUsd: monthlyBudgetUsd,
      });
    } else {
      const dayEndMs = Date.UTC(utcYear, utcMonth, d + 1, 0, 0, 0, 0);
      const daysAhead = Math.max(0, (dayEndMs - nowMs) / DAY);
      burnCurve.push({
        day: d,
        date: `${monthLabel}-${String(d).padStart(2, '0')}`,
        kind: 'projected',
        actualCumulativeUsd: null,
        baselineCumulativeUsd: round6(mtdTotal.actualUsd + weightedUsdPerDay * daysAhead),
        simulatedCumulativeUsd: round6(mtdTotal.actualUsd + rawSimulatedDailySpendUsd * daysAhead),
        budgetCapUsd: monthlyBudgetUsd,
      });
    }
  }
  if (currentUtcDay === daysInMonth && remainingDaysRaw > 0) {
    burnCurve.push({
      day: daysInMonth,
      date: `${monthLabel}-${String(daysInMonth).padStart(2, '0')}`,
      kind: 'projected',
      actualCumulativeUsd: null,
      baselineCumulativeUsd: round6(mtdTotal.actualUsd + weightedUsdPerDay * remainingDaysRaw),
      simulatedCumulativeUsd: round6(mtdTotal.actualUsd + rawSimulatedDailySpendUsd * remainingDaysRaw),
      budgetCapUsd: monthlyBudgetUsd,
    });
  }

  const tiers = TIERS.map((t) => {
    const lb = lookbackByTier[t];
    const tv = tierVelocity[t];
    return {
      tier: t,
      label: TIER_LABELS[t],
      lookbackRequests: lb.requests,
      lookbackRequestPct: pct(lb.requests, lookbackTotal.requests),
      lookbackTokens: lb.tokens,
      lookbackSpendUsd: round6(lb.actualUsd),
      lookbackSpendPct: pct(lb.actualUsd, lookbackTotal.actualUsd),
      mtdSpendUsd: round6(mtdByTier[t].actualUsd),
      linearUsdPerDay: tv.linearUsdPerDay,
      recent7dUsdPerDay: tv.recent7dUsdPerDay,
      weightedUsdPerDay: tv.weightedUsdPerDay,
      weightedRequestsPerDay: tv.weightedRequestsPerDay,
      projected7dSpendUsd: projections['7d'].byTier[t].spendUsd,
      projected30dSpendUsd: projections['30d'].byTier[t].spendUsd,
      projectedEomSpendUsd: projections.eom.byTier[t].spendUsd,
      simulated30dSpendUsd: simulation.projectedTierMix30d[t].spendUsd,
      simulated30dRequests: simulation.projectedTierMix30d[t].requests,
    };
  });

  const cleanTierVelocity = Object.fromEntries(
    TIERS.map((t) => {
      const { _rawWeightedUsdPerDay, _rawLinearUsdPerDay, _rawWeightedReqPerDay, _rawWeightedTokPerDay, ...pub } = tierVelocity[t];
      return [t, pub];
    })
  );

  return {
    format: FORECAST_FORMAT,
    schemaVersion: FORECAST_SCHEMA_VERSION,
    appVersion: scrubSecrets(String(appVersion || '')),
    generatedAt: new Date(nowMs).toISOString(),
    lookbackDays,
    recentDays,
    weights: { recent7d: FORECAST_RECENT_WEIGHT, linear: FORECAST_LINEAR_WEIGHT },
    workspace: workspace ? scrubSecrets(workspace) : 'all',
    workspaces: [...workspaceSet].sort(cmpStr),
    truncated: Boolean(truncated),
    status: budgetEval.status,
    advice: STATUS_ADVICE[budgetEval.status],
    totals: {
      lookbackRequests: lookbackTotal.requests,
      lookbackTokens: lookbackTotal.tokens,
      lookbackSpendUsd: round6(lookbackTotal.actualUsd),
      lookbackBaselineCloudUsd: round6(lookbackTotal.baselineUsd),
      lookbackSavedUsd: round6(Math.max(0, lookbackTotal.baselineUsd - lookbackTotal.actualUsd)),
      mtdRequests: mtdTotal.requests,
      mtdSpendUsd: round6(mtdTotal.actualUsd),
    },
    velocity: {
      linearUsdPerDay: round6(linearUsdPerDay),
      recent7dUsdPerDay: round6(recent7dUsdPerDay),
      weightedUsdPerDay: round6(weightedUsdPerDay),
      linearRequestsPerDay: round2(linearRequestsPerDay),
      recent7dRequestsPerDay: round2(recent7dRequestsPerDay),
      weightedRequestsPerDay: round2(weightedRequestsPerDay),
      weightedTokensPerDay: round2(weightedTokensPerDay),
      burnTrendPct,
      byTier: cleanTierVelocity,
    },
    projections,
    budget: {
      monthlyBudgetUsd,
      budgetSource,
      month: monthLabel,
      daysInMonth,
      elapsedDaysInMonth,
      remainingDaysInMonth,
      mtdSpendUsd: round6(mtdTotal.actualUsd),
      remainingBudgetUsd: budgetEval.remainingBudgetUsd,
      projectedMonthEndSpendUsd: budgetEval.projectedMonthEndSpendUsd,
      projectedVarianceUsd: budgetEval.projectedVarianceUsd,
      projectedUtilizationPct: budgetEval.projectedUtilizationPct,
      daysUntilExhaustion: budgetEval.daysUntilExhaustion,
      exhaustionUnbounded: budgetEval.exhaustionUnbounded,
      exhaustionDate: budgetEval.exhaustionDate,
      alreadyExhausted: budgetEval.alreadyExhausted,
      atRiskThresholdPct: FORECAST_AT_RISK_PCT,
    },
    tiers,
    simulation,
    scenarios,
    burnCurve,
  };
}

function rowsFromDatabase(db, sinceIso, untilIso) {
  return db
    .prepare(
      `SELECT workspace, tier, input_tokens_est, output_tokens_est, actual_cost_usd, estimated_cloud_cost_usd, created_at
       FROM savings_ledger WHERE created_at >= ? AND created_at <= ? ORDER BY created_at DESC, id DESC LIMIT ?`
    )
    .all(sinceIso, untilIso, FORECAST_MAX_ROWS + 1)
    .reverse()
    .map((r) => ({
      workspace: r.workspace,
      tier: r.tier,
      inputTokens: Number(r.input_tokens_est || 0),
      outputTokens: Number(r.output_tokens_est || 0),
      actualCostUsd: Number(r.actual_cost_usd || 0),
      estimatedCloudCostUsd: Number(r.estimated_cloud_cost_usd || 0),
      createdAt: r.created_at,
    }));
}

/**
 * Build a budget burn & quota forecast from a live AgentRelay hub (read-only) or raw SQLite DatabaseSync.
 */
export function buildBudgetForecast(source, options = {}, { now = () => Date.now() } = {}) {
  const opts = normalizeForecastOptions(options);
  const { appVersion = '' } = options || {};
  const spanHours = Math.min(2160, Math.max(opts.days * 24, 31 * 24));

  if (source && typeof source.getLedgerPaceRows === 'function') {
    const data = source.getLedgerPaceRows({ hours: spanHours, limit: FORECAST_MAX_ROWS });
    let configuredMonthlyCapUsd = null;
    let overflowRateRatio = null;
    if (typeof source.getBudget === 'function') {
      const b = source.getBudget();
      if (b && Number(b.monthlyCapUsd) > 0) configuredMonthlyCapUsd = Number(b.monthlyCapUsd);
      const ovRate = Number(b?.overflowInputPerM || 0) + Number(b?.overflowOutputPerM || 0);
      const clRate = Number(b?.cloudInputPerM || 0) + Number(b?.cloudOutputPerM || 0);
      if (ovRate >= 0 && clRate > 0) overflowRateRatio = ovRate / clRate;
    }
    return computeBudgetForecast({
      ...opts,
      rows: data.rows,
      nowMs: data.nowMs,
      truncated: data.truncated,
      configuredMonthlyCapUsd,
      overflowRateRatio,
      appVersion,
    });
  }

  if (source && typeof source.prepare === 'function') {
    const nowMs = now();
    const rows = rowsFromDatabase(source, new Date(nowMs - spanHours * HOUR).toISOString(), new Date(nowMs).toISOString());
    const truncated = rows.length > FORECAST_MAX_ROWS;
    return computeBudgetForecast({
      ...opts,
      rows: truncated ? rows.slice(-FORECAST_MAX_ROWS) : rows,
      nowMs,
      truncated,
      appVersion,
    });
  }

  throw new Error('buildBudgetForecast requires an AgentRelay hub or a SQLite database');
}

/* ------------------------------------------------------------------------- */
/* Renderers: JSON, Text, Markdown                                            */
/* ------------------------------------------------------------------------- */

const usd = (n, dp = 4) => {
  const v = finiteNum(n);
  return `${v < 0 ? '-' : ''}$${Math.abs(v).toFixed(dp)}`;
};
const usd2 = (n) => usd(n, 2);
const pctText = (n) => (n === null || n === undefined || !Number.isFinite(Number(n)) ? 'n/a' : `${Number(n).toFixed(2)}%`);
const daysText = (d, unbounded, exhausted) => {
  if (exhausted) return '0.00 d (exhausted)';
  if (unbounded) return 'unlimited ($0/day)';
  if (d === null || d === undefined || !Number.isFinite(Number(d))) return 'n/a (no budget cap)';
  return `${Number(d).toFixed(2)} d`;
};
const md = (s) => scrubSecrets(String(s ?? '')).replace(/[\r\n\t]+/g, ' ').replace(/([\\|`*_[\]<>])/g, '\\$1');

export function formatForecastJson(forecast) {
  return `${JSON.stringify(forecast, null, 2)}\n`;
}

export function formatForecastText(forecast) {
  const f = forecast || computeBudgetForecast();
  const v = f.velocity;
  const b = f.budget;
  const p = f.projections;
  const s = f.simulation;
  const trendVal = finiteNum(v.burnTrendPct);
  const lines = [
    `AgentRelay Budget Burn & Quota Forecast [${f.status}]`,
    `Workspace: ${scrubSecrets(f.workspace)} | Lookback: ${f.lookbackDays}d (7d weight ${Math.round(f.weights.recent7d * 100)}%) | Month: ${b.month}`,
    `Velocity : linear ${usd(v.linearUsdPerDay)}/day | 7d ${usd(v.recent7dUsdPerDay)}/day | weighted ${usd(v.weightedUsdPerDay)}/day (trend ${trendVal >= 0 ? '+' : ''}${trendVal.toFixed(2)}%)`,
    `Horizon  : 7d ${usd(p['7d'].spendUsd)} (${p['7d'].requests} req) | 30d ${usd(p['30d'].spendUsd)} (${p['30d'].requests} req) | EOM ${usd(p.eom.spendUsd)} (${p.eom.requests} req)`,
    `Budget   : ${b.monthlyBudgetUsd === null ? 'none configured' : `${usd2(b.monthlyBudgetUsd)} cap (${b.budgetSource})`} | MTD ${usd(b.mtdSpendUsd)} | EOM ${usd(b.projectedMonthEndSpendUsd)} (${pctText(b.projectedUtilizationPct)}) | Runway ${daysText(b.daysUntilExhaustion, b.exhaustionUnbounded, b.alreadyExhausted)}${b.exhaustionDate ? ` (${b.exhaustionDate})` : ''}`,
    `Offload  : ${s.offloadPct}% cloud -> ${s.offloadTarget} | saves ${usd(s.savings7dUsd)} (7d), ${usd(s.savings30dUsd)} (30d), ${usd(s.savingsEomUsd)} (EOM) | sim EOM ${usd(s.simulatedMonthEndSpendUsd)} [${s.simulatedStatus}]`,
    '',
    'Tier breakdown (weighted daily / 7d / 30d / EOM / sim 30d):',
  ];
  for (const t of f.tiers || []) {
    lines.push(
      `  ${t.tier.padEnd(8)} : ${usd(t.weightedUsdPerDay)}/day | 7d ${usd(t.projected7dSpendUsd)} | 30d ${usd(t.projected30dSpendUsd)} | EOM ${usd(t.projectedEomSpendUsd)} | sim30d ${usd(t.simulated30dSpendUsd)} (${t.lookbackRequests} req)`
    );
  }
  lines.push('');
  lines.push(`Advice   : ${scrubSecrets(f.advice)}`);
  return `${lines.join('\n')}\n`;
}

export function formatForecastMarkdown(forecast) {
  const f = forecast || computeBudgetForecast();
  const v = f.velocity;
  const b = f.budget;
  const p = f.projections;
  const s = f.simulation;
  const trendVal = finiteNum(v.burnTrendPct);
  const lines = [
    '# AgentRelay Budget Burn & Quota Forecast',
    '',
    `- **Status:** \`${f.status}\` — ${md(f.advice)}`,
    `- **Workspace:** ${md(f.workspace)}`,
    `- **Lookback:** last ${f.lookbackDays} day(s) · 7d-weighted burn (${Math.round(f.weights.recent7d * 100)}% 7d / ${Math.round(f.weights.linear * 100)}% linear) · ${f.totals.lookbackRequests} request(s)`,
    `- **Daily Velocity:** linear ${usd(v.linearUsdPerDay)}/day · recent 7d ${usd(v.recent7dUsdPerDay)}/day · weighted **${usd(v.weightedUsdPerDay)}/day** (trend ${trendVal >= 0 ? '+' : ''}${trendVal.toFixed(2)}%)`,
    `- **Monthly Budget (${md(b.month)}):** ${b.monthlyBudgetUsd === null ? 'no cap set' : `${usd2(b.monthlyBudgetUsd)} (${b.budgetSource})`} · MTD ${usd(b.mtdSpendUsd)} · projected EOM **${usd(b.projectedMonthEndSpendUsd)}** (${pctText(b.projectedUtilizationPct)})`,
    `- **Days Until Cap Exhaustion:** ${daysText(b.daysUntilExhaustion, b.exhaustionUnbounded, b.alreadyExhausted)}${b.exhaustionDate ? ` (est. ${b.exhaustionDate})` : ''}`,
    '',
    '## Burn Projections',
    '',
    '| Horizon | Linear Spend | 7d-Weighted Spend | Requests | Tokens |',
    '|---|---:|---:|---:|---:|',
    `| 7-Day | ${usd(p['7d'].linearSpendUsd)} | ${usd(p['7d'].weightedSpendUsd)} | ${p['7d'].requests} | ${p['7d'].tokens} |`,
    `| 30-Day | ${usd(p['30d'].linearSpendUsd)} | ${usd(p['30d'].weightedSpendUsd)} | ${p['30d'].requests} | ${p['30d'].tokens} |`,
    `| End of Month (${md(b.month)}) | ${usd(p.eom.linearSpendUsd)} | ${usd(p.eom.weightedSpendUsd)} | ${p.eom.requests} | ${p.eom.tokens} |`,
    '',
    '## Tier Breakdown',
    '',
    '| Tier | Weighted $/day | 7d Spend | 30d Spend | EOM Spend | Sim 30d Spend | Lookback Reqs |',
    '|---|---:|---:|---:|---:|---:|---:|',
    ...(f.tiers || []).map(
      (t) =>
        `| ${md(t.label)} | ${usd(t.weightedUsdPerDay)} | ${usd(t.projected7dSpendUsd)} | ${usd(t.projected30dSpendUsd)} | ${usd(t.projectedEomSpendUsd)} | ${usd(t.simulated30dSpendUsd)} | ${t.lookbackRequests} |`
    ),
    '',
    `## What-If Offload Simulation (${s.offloadPct}% cloud → ${md(s.offloadTarget)})`,
    '',
    `- **Projected Savings:** ${usd(s.savings7dUsd)} (7d) · **${usd(s.savings30dUsd)} (30d)** · ${usd(s.savingsEomUsd)} (EOM)`,
    `- **Simulated EOM Spend:** ${usd(s.simulatedMonthEndSpendUsd)} · **Simulated Status:** \`${s.simulatedStatus}\` · **Simulated Runway:** ${daysText(s.simulatedDaysUntilExhaustion, s.simulatedExhaustionUnbounded, false)}`,
    '',
    '| Cloud Offload % | Target | Sim 30d Spend | 30d Savings | Sim EOM Spend | Status |',
    '|---:|---|---:|---:|---:|---|',
    ...(f.scenarios || []).map(
      (sc) =>
        `| ${sc.offloadPct}% | ${md(sc.offloadTarget)} | ${usd(sc.simulated30dSpendUsd)} | ${usd(sc.savings30dUsd)} | ${usd(sc.simulatedMonthEndSpendUsd)} | \`${sc.simulatedStatus}\` |`
    ),
    '',
  ];
  return `${lines.join('\n')}\n`;
}

/* ------------------------------------------------------------------------- */
/* Standalone Airgapped Dark-Mode Executive SVG HTML Report                   */
/* ------------------------------------------------------------------------- */

export const FORECAST_HTML_CSS = `
:root {
  color-scheme: dark;
  --bg: #070b14;
  --surface: #0f172a;
  --surface-2: #162033;
  --ink: #f1f5f9;
  --muted: #94a3b8;
  --line: #23304a;
  --accent: #6366f1;
  --accent-soft: rgba(99, 102, 241, 0.16);
  --green: #34d399;
  --green-soft: rgba(52, 211, 153, 0.16);
  --amber: #fbbf24;
  --amber-soft: rgba(251, 191, 36, 0.16);
  --red: #f87171;
  --red-soft: rgba(248, 113, 113, 0.16);
  --cyan: #38bdf8;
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
.badge { display: inline-block; padding: 3px 10px; border-radius: 999px; font: 800 12px/1.5 var(--mono); letter-spacing: 0.05em; border: 1px solid currentColor; }
.b-on_track { color: var(--green); background: var(--green-soft); }
.b-at_risk { color: var(--amber); background: var(--amber-soft); }
.b-over_budget { color: var(--red); background: var(--red-soft); }
.b-neutral { color: var(--muted); background: var(--surface-2); }
section { background: var(--surface); border: 1px solid var(--line); border-radius: 10px; padding: 18px 20px; margin: 0 0 18px; break-inside: avoid; }
.kpis { display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 10px; margin-top: 10px; }
.kpi { background: var(--surface-2); border: 1px solid var(--line); border-radius: 8px; padding: 10px 12px; }
.kpi-label { color: var(--muted); font-size: 11px; text-transform: uppercase; letter-spacing: 0.06em; }
.kpi-value { font: 700 19px/1.3 var(--mono); margin-top: 2px; }
.kpi-note { color: var(--muted); font-size: 12px; margin-top: 2px; }
.charts { display: grid; grid-template-columns: repeat(auto-fit, minmax(460px, 1fr)); gap: 16px; }
.chart-wrap { background: var(--surface-2); border: 1px solid var(--line); border-radius: 8px; padding: 12px; }
.chart-title { font-weight: 700; font-size: 13px; margin: 0 0 4px; }
.chart-sub { color: var(--muted); font-size: 12px; margin: 0 0 8px; }
svg.chart { width: 100%; height: auto; display: block; }
.svg-grid { stroke: #23304a; stroke-width: 1; }
.svg-axis { stroke: #475569; stroke-width: 1.2; }
.svg-label { fill: #94a3b8; font-family: ui-monospace, "SFMono-Regular", Menlo, Consolas, monospace; font-size: 11px; }
.svg-val { fill: #e2e8f0; font-family: ui-monospace, "SFMono-Regular", Menlo, Consolas, monospace; font-size: 11px; font-weight: 700; }
.svg-actual { fill: none; stroke: #38bdf8; stroke-width: 2.5; }
.svg-baseline { fill: none; stroke: #f87171; stroke-width: 2.2; stroke-dasharray: 6 4; }
.svg-sim { fill: none; stroke: #34d399; stroke-width: 2.4; }
.svg-cap { fill: none; stroke: #fbbf24; stroke-width: 1.8; stroke-dasharray: 4 4; }
.svg-dot { fill: #38bdf8; stroke: #0f172a; stroke-width: 1.5; }
.bar-local { fill: #34d399; }
.bar-overflow { fill: #38bdf8; }
.bar-cloud { fill: #818cf8; }
.bar-sim { fill: #10b981; }
.bar-save { fill: #fbbf24; }
.legend { display: flex; gap: 14px; flex-wrap: wrap; margin-top: 8px; font-size: 12px; color: var(--muted); }
.leg-item { display: inline-flex; align-items: center; gap: 6px; }
.leg-swatch { display: inline-block; width: 10px; height: 10px; border-radius: 2px; }
.sw-actual { background: #38bdf8; }
.sw-base { background: #f87171; }
.sw-sim { background: #34d399; }
.sw-cap { background: #fbbf24; }
.sw-cloud { background: #818cf8; }
table { width: 100%; border-collapse: collapse; margin-top: 10px; font-size: 13px; }
th, td { border-bottom: 1px solid var(--line); padding: 7px 8px; text-align: left; }
th { color: var(--muted); font-weight: 600; font-size: 12px; text-transform: uppercase; letter-spacing: 0.04em; }
td.num, th.num { text-align: right; font-family: var(--mono); white-space: nowrap; }
footer { color: var(--muted); font-size: 12px; text-align: center; margin-top: 20px; }
@media print {
  :root { color-scheme: light; --bg: #ffffff; --surface: #ffffff; --surface-2: #f8fafc; --ink: #0f172a; --muted: #475569; --line: #cbd5e1; }
  body { font-size: 10.5pt; }
  main { max-width: none; padding: 0; }
}
`;

export const FORECAST_HTML_STYLE_HASH = `sha256-${crypto.createHash('sha256').update(FORECAST_HTML_CSS, 'utf8').digest('base64')}`;
export const FORECAST_HTML_CSP = `default-src 'none'; style-src '${FORECAST_HTML_STYLE_HASH}'; img-src 'none'; font-src 'none'; script-src 'none'; connect-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'`;

const ALLOWED_STATUS_CLASSES = new Set(['on_track', 'at_risk', 'over_budget']);
const statusCls = (s) => {
  const c = String(s ?? '').toLowerCase();
  return ALLOWED_STATUS_CLASSES.has(c) ? c : 'neutral';
};
const statusBadge = (s) => `<span class="badge b-${statusCls(s)}">${escHtml(s ?? 'ON_TRACK')}</span>`;

function fmtCoord(n) {
  return Number.isFinite(n) ? n.toFixed(1) : '0.0';
}

function renderBurnCurveSvg(forecast) {
  const W = 520;
  const H = 220;
  const padL = 56;
  const padR = 16;
  const padT = 18;
  const padB = 30;
  const plotW = W - padL - padR;
  const plotH = H - padT - padB;
  const curve = Array.isArray(forecast.burnCurve) && forecast.burnCurve.length ? forecast.burnCurve : [{ day: 1, kind: 'today', actualCumulativeUsd: 0, baselineCumulativeUsd: 0, simulatedCumulativeUsd: 0 }];
  const maxDay = Math.max(2, curve.reduce((m, c) => (Number.isFinite(Number(c.day)) && Number(c.day) > m ? Number(c.day) : m), 0));
  const cap = forecast.budget?.monthlyBudgetUsd;
  const hasFiniteCap = cap !== null && cap !== undefined && Number.isFinite(Number(cap)) && Number(cap) >= 0;

  let rawMaxY = hasFiniteCap ? safeNonNeg(cap) : 0;
  for (const c of curve) {
    const ptMax = Math.max(safeNonNeg(c.actualCumulativeUsd), safeNonNeg(c.baselineCumulativeUsd), safeNonNeg(c.simulatedCumulativeUsd));
    if (Number.isFinite(ptMax) && ptMax > rawMaxY) rawMaxY = ptMax;
  }
  const yMax = rawMaxY > 0 && Number.isFinite(rawMaxY * 1.12) ? rawMaxY * 1.12 : 1;

  const xOf = (day) => padL + ((finiteNum(day) - 1) / Math.max(1, maxDay - 1)) * plotW;
  const yOf = (val) => padT + plotH - (safeNonNeg(val) / yMax) * plotH;

  // Horizontal grid lines (4 ticks)
  const gridLines = [];
  for (let i = 0; i <= 4; i++) {
    const frac = i / 4;
    const val = yMax * (1 - frac);
    const y = padT + plotH * frac;
    gridLines.push(
      `<line class="svg-grid" x1="${fmtCoord(padL)}" y1="${fmtCoord(y)}" x2="${fmtCoord(W - padR)}" y2="${fmtCoord(y)}"/>` +
        `<text class="svg-label" x="${fmtCoord(padL - 6)}" y="${fmtCoord(y + 4)}" text-anchor="end">${escHtml(usd2(val))}</text>`
    );
  }

  // X-axis labels (day 1, mid, last)
  const midDay = Math.round((1 + maxDay) / 2);
  const xTicks = [1, midDay, maxDay].map(
    (d) => `<text class="svg-label" x="${fmtCoord(xOf(d))}" y="${fmtCoord(H - 8)}" text-anchor="middle">${escHtml(`Day ${d}`)}</text>`
  );

  const actualPts = curve.filter((c) => c.actualCumulativeUsd !== null);
  const todayPt = actualPts[actualPts.length - 1] || curve[0];
  const futurePts = curve.filter((c) => c === todayPt || c.kind === 'projected');

  const polyPath = (pts, key) =>
    pts.map((p, idx) => `${idx === 0 ? 'M' : 'L'}${fmtCoord(xOf(p.day))} ${fmtCoord(yOf(p[key]))}`).join(' ');

  const actualPath = actualPts.length > 1 ? `<path class="svg-actual" d="${polyPath(actualPts, 'actualCumulativeUsd')}"/>` : '';
  const baselinePath = futurePts.length > 1 ? `<path class="svg-baseline" d="${polyPath(futurePts, 'baselineCumulativeUsd')}"/>` : '';
  const simPath = futurePts.length > 1 ? `<path class="svg-sim" d="${polyPath(futurePts, 'simulatedCumulativeUsd')}"/>` : '';
  const todayDot = `<circle class="svg-dot" cx="${fmtCoord(xOf(todayPt.day))}" cy="${fmtCoord(yOf(todayPt.actualCumulativeUsd ?? 0))}" r="4"/>`;

  let capLine = '';
  if (hasFiniteCap) {
    const cy = yOf(cap);
    capLine =
      `<line class="svg-cap" x1="${fmtCoord(padL)}" y1="${fmtCoord(cy)}" x2="${fmtCoord(W - padR)}" y2="${fmtCoord(cy)}"/>` +
      `<text class="svg-val" x="${fmtCoord(W - padR - 4)}" y="${fmtCoord(Math.max(padT + 12, cy - 5))}" text-anchor="end">${escHtml(`Cap ${usd2(cap)}`)}</text>`;
  }

  return `<svg class="chart" id="burnCurveChart" viewBox="0 0 ${W} ${H}" role="img" aria-label="Monthly cumulative budget burn curve">
${gridLines.join('\n')}
<line class="svg-axis" x1="${fmtCoord(padL)}" y1="${fmtCoord(padT)}" x2="${fmtCoord(padL)}" y2="${fmtCoord(padT + plotH)}"/>
<line class="svg-axis" x1="${fmtCoord(padL)}" y1="${fmtCoord(padT + plotH)}" x2="${fmtCoord(W - padR)}" y2="${fmtCoord(padT + plotH)}"/>
${capLine}
${baselinePath}
${simPath}
${actualPath}
${todayDot}
${xTicks.join('\n')}
</svg>`;
}

function renderTierSavingsSvg(forecast) {
  const W = 520;
  const H = 220;
  const padL = 56;
  const padR = 16;
  const padT = 22;
  const padB = 34;
  const plotW = W - padL - padR;
  const plotH = H - padT - padB;

  const p30 = forecast.projections?.['30d'] || {};
  const s = forecast.simulation || {};
  const bars = [
    { label: 'Local 30d', val: safeNonNeg(p30.byTier?.local?.spendUsd), cls: 'bar-local' },
    { label: 'Overflow 30d', val: safeNonNeg(p30.byTier?.overflow?.spendUsd), cls: 'bar-overflow' },
    { label: 'Cloud 30d', val: safeNonNeg(p30.byTier?.cloud?.spendUsd), cls: 'bar-cloud' },
    { label: 'Sim Total', val: safeNonNeg(s.simulated30dSpendUsd), cls: 'bar-sim' },
    { label: '30d Saved', val: safeNonNeg(s.savings30dUsd), cls: 'bar-save' },
  ];

  const rawMax = bars.reduce((m, b) => (Number.isFinite(b.val) && b.val > m ? b.val : m), 0);
  const yMax = rawMax > 0 && Number.isFinite(rawMax * 1.18) ? rawMax * 1.18 : 1;

  const gridLines = [];
  for (let i = 0; i <= 4; i++) {
    const frac = i / 4;
    const val = yMax * (1 - frac);
    const y = padT + plotH * frac;
    gridLines.push(
      `<line class="svg-grid" x1="${fmtCoord(padL)}" y1="${fmtCoord(y)}" x2="${fmtCoord(W - padR)}" y2="${fmtCoord(y)}"/>` +
        `<text class="svg-label" x="${fmtCoord(padL - 6)}" y="${fmtCoord(y + 4)}" text-anchor="end">${escHtml(usd2(val))}</text>`
    );
  }

  const slotW = plotW / bars.length;
  const barW = Math.max(24, slotW * 0.56);
  const rects = bars.map((b, i) => {
    const bh = Math.max(2, (b.val / yMax) * plotH);
    const x = padL + i * slotW + (slotW - barW) / 2;
    const y = padT + plotH - bh;
    const cx = x + barW / 2;
    return (
      `<rect class="${b.cls}" x="${fmtCoord(x)}" y="${fmtCoord(y)}" width="${fmtCoord(barW)}" height="${fmtCoord(bh)}" rx="4"/>` +
      `<text class="svg-val" x="${fmtCoord(cx)}" y="${fmtCoord(Math.max(padT + 10, y - 5))}" text-anchor="middle">${escHtml(usd2(b.val))}</text>` +
      `<text class="svg-label" x="${fmtCoord(cx)}" y="${fmtCoord(H - 10)}" text-anchor="middle">${escHtml(b.label)}</text>`
    );
  });

  return `<svg class="chart" id="tierSavingsChart" viewBox="0 0 ${W} ${H}" role="img" aria-label="30-day tier spend and offload savings bar chart">
${gridLines.join('\n')}
<line class="svg-axis" x1="${fmtCoord(padL)}" y1="${fmtCoord(padT)}" x2="${fmtCoord(padL)}" y2="${fmtCoord(padT + plotH)}"/>
<line class="svg-axis" x1="${fmtCoord(padL)}" y1="${fmtCoord(padT + plotH)}" x2="${fmtCoord(W - padR)}" y2="${fmtCoord(padT + plotH)}"/>
${rects.join('\n')}
</svg>`;
}

/**
 * Render a standalone, 100% airgapped dark-mode executive HTML report with inline SVG charts.
 * Zero <script>, zero on*= handlers, zero inline style=, zero <form>, zero external URLs.
 */
export function formatForecastHtml(forecast) {
  const f = forecast || computeBudgetForecast();
  const v = f.velocity || {};
  const b = f.budget || {};
  const p = f.projections || {};
  const s = f.simulation || {};

  const kpi = (label, value, note = '') =>
    `<div class="kpi"><div class="kpi-label">${escHtml(label)}</div><div class="kpi-value">${escHtml(value)}</div>${note ? `<div class="kpi-note">${escHtml(note)}</div>` : ''}</div>`;

  const tierRows = (f.tiers || [])
    .map(
      (t) =>
        `<tr><td><strong>${escHtml(t.label)}</strong></td>` +
        `<td class="num">${escHtml(usd(t.weightedUsdPerDay))}</td>` +
        `<td class="num">${escHtml(usd(t.projected7dSpendUsd))}</td>` +
        `<td class="num">${escHtml(usd(t.projected30dSpendUsd))}</td>` +
        `<td class="num">${escHtml(usd(t.projectedEomSpendUsd))}</td>` +
        `<td class="num">${escHtml(usd(t.simulated30dSpendUsd))}</td>` +
        `<td class="num">${escHtml(String(t.lookbackRequests))}</td></tr>`
    )
    .join('\n');

  const scenarioRows = (f.scenarios || [])
    .map(
      (sc) =>
        `<tr><td class="num">${escHtml(`${sc.offloadPct}%`)}</td>` +
        `<td>${escHtml(sc.offloadTarget)}</td>` +
        `<td class="num">${escHtml(usd(sc.simulated30dSpendUsd))}</td>` +
        `<td class="num">${escHtml(usd(sc.savings30dUsd))}</td>` +
        `<td class="num">${escHtml(usd(sc.simulatedMonthEndSpendUsd))}</td>` +
        `<td>${statusBadge(sc.simulatedStatus)}</td></tr>`
    )
    .join('\n');

  const capLabel = b.monthlyBudgetUsd === null ? 'No cap configured' : `${usd2(b.monthlyBudgetUsd)} (${b.budgetSource})`;
  const runwayLabel = daysText(b.daysUntilExhaustion, b.exhaustionUnbounded, b.alreadyExhausted);

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="${FORECAST_HTML_CSP}">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<meta name="color-scheme" content="dark">
<title>AgentRelay Budget Burn &amp; Quota Forecast · ${escHtml(b.month || '')}</title>
<style>${FORECAST_HTML_CSS}</style>
</head>
<body>
<main>
<header>
  <div>
    <h1>AgentRelay Budget Burn &amp; Quota Forecast</h1>
    <p class="meta">Workspace: ${escHtml(f.workspace)} · Lookback: ${escHtml(String(f.lookbackDays))}d (7d-weighted) · Month: ${escHtml(b.month || '')} · Generated ${escHtml(String(f.generatedAt || '').replace('T', ' ').replace(/\.\d+Z$/, ' UTC'))}${f.appVersion ? ` · AgentRelay v${escHtml(f.appVersion)}` : ''}</p>
  </div>
  <div>${statusBadge(f.status)}</div>
</header>

<section id="summary">
  <h2>Executive Burn Summary</h2>
  <p class="meta">${escHtml(f.advice)}</p>
  <div class="kpis">
    ${kpi('Weighted Daily Burn', `${usd(v.weightedUsdPerDay)}/d`, `Linear ${usd(v.linearUsdPerDay)}/d · 7d ${usd(v.recent7dUsdPerDay)}/d`)}
    ${kpi('Projected 7-Day', usd(p['7d']?.spendUsd), `${p['7d']?.requests ?? 0} est. requests`)}
    ${kpi('Projected 30-Day', usd(p['30d']?.spendUsd), `${p['30d']?.requests ?? 0} est. requests`)}
    ${kpi(`Projected EOM (${b.month || ''})`, usd(b.projectedMonthEndSpendUsd), `MTD ${usd(b.mtdSpendUsd)} · ${pctText(b.projectedUtilizationPct)} of cap`)}
    ${kpi('Days Until Cap Exhaustion', runwayLabel, b.exhaustionDate ? `Est. ${b.exhaustionDate} · ${capLabel}` : capLabel)}
    ${kpi(`What-If 30d Savings (${s.offloadPct}% → ${s.offloadTarget})`, usd(s.savings30dUsd), `Sim EOM ${usd(s.simulatedMonthEndSpendUsd)} (${s.simulatedStatus})`)}
  </div>
</section>

<section id="visuals">
  <h2>Burn Curve &amp; Tier Savings Analysis</h2>
  <div class="charts">
    <div class="chart-wrap">
      <p class="chart-title">Monthly Cumulative Burn Curve (${escHtml(b.month || '')})</p>
      <p class="chart-sub">Actual MTD spend vs. 7d-weighted baseline trajectory and ${escHtml(String(s.offloadPct))}% cloud offload simulation.</p>
      ${renderBurnCurveSvg(f)}
      <div class="legend">
        <span class="leg-item"><span class="leg-swatch sw-actual"></span>MTD actual</span>
        <span class="leg-item"><span class="leg-swatch sw-base"></span>Baseline projected</span>
        <span class="leg-item"><span class="leg-swatch sw-sim"></span>Offload simulated</span>
        <span class="leg-item"><span class="leg-swatch sw-cap"></span>Monthly cap</span>
      </div>
    </div>
    <div class="chart-wrap">
      <p class="chart-title">30-Day Tier Spend &amp; Offload Savings</p>
      <p class="chart-sub">Projected 30-day burn across Local / Overflow / Cloud vs. simulated total and net savings.</p>
      ${renderTierSavingsSvg(f)}
      <div class="legend">
        <span class="leg-item"><span class="leg-swatch sw-sim"></span>Local / Sim total</span>
        <span class="leg-item"><span class="leg-swatch sw-actual"></span>Overflow</span>
        <span class="leg-item"><span class="leg-swatch sw-cloud"></span>Cloud</span>
        <span class="leg-item"><span class="leg-swatch sw-cap"></span>30d Savings</span>
      </div>
    </div>
  </div>
</section>

<section id="tiers">
  <h2>Tier Burn Breakdown</h2>
  <table>
    <thead>
      <tr>
        <th scope="col">Tier</th>
        <th scope="col" class="num">Weighted $/day</th>
        <th scope="col" class="num">7d Spend</th>
        <th scope="col" class="num">30d Spend</th>
        <th scope="col" class="num">EOM Spend</th>
        <th scope="col" class="num">Sim 30d Spend</th>
        <th scope="col" class="num">Lookback Reqs</th>
      </tr>
    </thead>
    <tbody>
${tierRows}
    </tbody>
  </table>
</section>

<section id="scenarios">
  <h2>What-If Cloud Offload Ladder (Target: ${escHtml(s.offloadTarget || 'local')})</h2>
  <table>
    <thead>
      <tr>
        <th scope="col" class="num">Cloud Offload %</th>
        <th scope="col">Target Tier</th>
        <th scope="col" class="num">Sim 30d Spend</th>
        <th scope="col" class="num">30d Savings</th>
        <th scope="col" class="num">Sim EOM Spend</th>
        <th scope="col">Projected Status</th>
      </tr>
    </thead>
    <tbody>
${scenarioRows}
    </tbody>
  </table>
</section>

<footer>Generated offline by AgentRelay: 100% airgapped zero-CDN HTML with inline SVG charts, zero JavaScript, zero inline style attributes, secrets scrubbed and URLs defanged.</footer>
</main>
</body>
</html>
`;
}

/** Convenience wrapper: build forecast + render standalone airgapped HTML report. */
export function buildForecastHtmlReport(source, options = {}, extra = {}) {
  return formatForecastHtml(buildBudgetForecast(source, options, extra));
}
