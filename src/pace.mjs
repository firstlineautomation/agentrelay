/**
 * v1.5.0 — Per-tier quota pace & burn-rate forecaster (zero external dependencies).
 *
 * `buildPaceForecast(source, opts)` reads raw ledger entries for the lookback window and hands them
 * to the pure, deterministic `computePaceForecast()`. `source` is normally the hub returned by
 * `createHub()` (it exposes the read-only `getLedgerPaceRows()`); a raw `node:sqlite` DatabaseSync
 * with the `savings_ledger` table also works.
 *
 * Definitions (L = lookback hours, W = budget window hours, R = recent span = min(5, L) hours):
 *   overall velocity   = Σ actual_cost_usd (and tokens, requests) in the last L hours ÷ L
 *   recent velocity    = Σ actual_cost_usd in the last R hours ÷ R
 *   acceleration ratio = recent $/hr ÷ overall $/hr (0 when overall is 0)
 *   forecast velocity  = max(overall, recent) $/hr — conservative: a burst is assumed to continue
 *   projections        = forecast velocity × 5h / 24h / 7d (168h) / 30d (720h); tokens/hr and
 *                        requests/hr use the same max(overall, recent) rule
 *   spent in window    = Σ actual_cost_usd in the last W hours (rolling)
 *   projected window   = forecast velocity × W
 *   runway hours       = (budget − spent in window) ÷ forecast velocity (null = unbounded at $0/hr)
 *   status             = UNDER_PACE (no traffic, or < 75 % of budget) · ON_PACE · ACCELERATING
 *                        (ratio ≥ 1.5 with ≥ 3 recent requests) · PROJECTED_BREACH (projected or
 *                        actual window spend above budget)
 *   savings            = baseline (Σ estimated_cloud_cost_usd: every call on Tier 3) − actual;
 *                        multiplier = baseline ÷ actual (null + unbounded flag when actual is $0)
 *   shift scenarios    = move +10 / +25 percentage points of all requests from the paid tiers
 *                        (blended average paid cost per request) to free local Tier 1
 */
import { toCsv } from './csv.mjs';

export const PACE_FORMAT = 'agentrelay-quota-pace';
export const PACE_MIN_DAYS = 1;
export const PACE_MAX_DAYS = 90;
export const PACE_DEFAULT_DAYS = 7;
export const PACE_MIN_HOURS = 1;
export const PACE_MAX_HOURS = PACE_MAX_DAYS * 24;
export const PACE_MIN_WINDOW_HOURS = 1;
export const PACE_MAX_WINDOW_HOURS = 720;
export const PACE_DEFAULT_WINDOW_HOURS = 24;
export const PACE_MAX_BUDGET_USD = 1_000_000;
export const PACE_MAX_WORKSPACE_LENGTH = 128;
export const PACE_MAX_ROWS = 250_000;
export const PACE_RECENT_HOURS = 5;
export const PACE_ACCELERATION_RATIO = 1.5;
export const PACE_ACCELERATION_MIN_REQUESTS = 3;
export const PACE_ON_PACE_PCT = 75;
export const PACE_SHIFT_SCENARIOS_PCT = Object.freeze([10, 25]);
export const PACE_STATUSES = Object.freeze(['UNDER_PACE', 'ON_PACE', 'ACCELERATING', 'PROJECTED_BREACH']);
export const PACE_HORIZONS = Object.freeze([
  ['5h', 5],
  ['24h', 24],
  ['7d', 168],
  ['30d', 720],
]);

const TIERS = Object.freeze(['local', 'overflow', 'cloud']);
const HOUR = 3600000;

const round6 = (n) => Math.round((Number(n) || 0) * 1e6) / 1e6;
const round2 = (n) => Math.round((Number(n) || 0) * 100) / 100;
const pct = (part, whole) => (whole > 0 ? round2((part / whole) * 100) : 0);

const badRequest = (message) => Object.assign(new Error(message), { statusCode: 400 });
const isBlank = (v) => v === undefined || v === null || v === '' || v === true;

function parseBoundedInt(value, name, min, max, fallback) {
  if (isBlank(value)) return fallback;
  const n = typeof value === 'number' ? value : /^\s*-?\d+\s*$/.test(String(value)) ? Number(value) : NaN;
  if (!Number.isInteger(n) || n < min || n > max) throw badRequest(`${name} must be a whole number between ${min} and ${max}`);
  return n;
}

function parseBudget(value) {
  if (isBlank(value)) return null;
  const n = typeof value === 'number' ? value : /^\s*\d+(\.\d+)?\s*$/.test(String(value)) ? Number(value) : NaN;
  if (!Number.isFinite(n) || n < 0 || n > PACE_MAX_BUDGET_USD) {
    throw badRequest(`budgetUsd must be a number between 0 and ${PACE_MAX_BUDGET_USD}`);
  }
  return round6(n);
}

function parseWorkspace(value) {
  if (isBlank(value)) return null;
  if (typeof value !== 'string') throw badRequest('workspace must be a string');
  const w = value.trim();
  if (!w || w.toLowerCase() === 'all') return null;
  // eslint-disable-next-line no-control-regex
  if (w.length > PACE_MAX_WORKSPACE_LENGTH || /[\u0000-\u001f\u007f]/.test(w)) {
    throw badRequest(`workspace must be at most ${PACE_MAX_WORKSPACE_LENGTH} printable characters`);
  }
  return w;
}

/**
 * Validate forecaster options. Throws an Error with `statusCode: 400` on bad input.
 * `hours` (1..2160) overrides `days` (1..90, default 7) as the lookback; `windowHours` 1..720 (default 24);
 * `budgetUsd` 0..1,000,000 or null; `workspace` null = all workspaces.
 */
export function normalizePaceOptions({ days, hours, windowHours, budgetUsd, workspace } = {}) {
  const d = parseBoundedInt(days, 'days', PACE_MIN_DAYS, PACE_MAX_DAYS, PACE_DEFAULT_DAYS);
  const h = parseBoundedInt(hours, 'hours', PACE_MIN_HOURS, PACE_MAX_HOURS, null);
  return {
    lookbackHours: h ?? d * 24,
    windowHours: parseBoundedInt(windowHours, 'windowHours', PACE_MIN_WINDOW_HOURS, PACE_MAX_WINDOW_HOURS, PACE_DEFAULT_WINDOW_HOURS),
    budgetUsd: parseBudget(budgetUsd),
    workspace: parseWorkspace(workspace),
  };
}

const hoursLabel = (h) => (h % 24 === 0 ? `${h / 24}d` : `${h}h`);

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
  const tier = TIERS.includes(row.tier) ? row.tier : 'cloud';
  const nonNeg = (v) => Math.max(0, Number(v) || 0);
  return {
    ts,
    tier,
    workspace: String(row.workspace ?? 'default') || 'default',
    tokens: nonNeg(row.inputTokens) + nonNeg(row.outputTokens),
    actualUsd: nonNeg(row.actualCostUsd),
    baselineUsd: nonNeg(row.estimatedCloudCostUsd),
  };
}

function classify({ requests, budgetUsd, breach, accelerationRatio, recentRequests, budgetPacePct }) {
  if (requests === 0) return 'UNDER_PACE';
  if (breach) return 'PROJECTED_BREACH';
  if (accelerationRatio >= PACE_ACCELERATION_RATIO && recentRequests >= PACE_ACCELERATION_MIN_REQUESTS) return 'ACCELERATING';
  if (budgetUsd === null) return 'ON_PACE';
  return budgetPacePct >= PACE_ON_PACE_PCT ? 'ON_PACE' : 'UNDER_PACE';
}

const STATUS_ADVICE = Object.freeze({
  UNDER_PACE: 'Spend is comfortably below pace for this window.',
  ON_PACE: 'Spend is tracking the window budget; keep routing routine work to free local Tier 1.',
  ACCELERATING: 'Recent spend is well above the lookback average; shift routine calls to free local Tier 1 before the burst eats the budget.',
  PROJECTED_BREACH: 'At the current pace this window will exceed its budget; shift routine work to free local Tier 1 or raise the budget.',
});

function runwayFrom(remainingUsd, rateUsdPerHour) {
  if (remainingUsd === null) return { runwayHours: null, runwayUnbounded: false };
  // Nothing is being spent (e.g. 100 % free local Tier 1): the budget never runs out, even a $0 one.
  if (!(rateUsdPerHour > 0)) return { runwayHours: null, runwayUnbounded: true };
  if (remainingUsd <= 0) return { runwayHours: 0, runwayUnbounded: false };
  return { runwayHours: round2(remainingUsd / rateUsdPerHour), runwayUnbounded: false };
}

/**
 * Pure, deterministic forecaster core.
 * rows: [{ workspace, tier, createdAt (ISO or ms), inputTokens, outputTokens, actualCostUsd, estimatedCloudCostUsd }]
 * nowMs: the "now" the forecast is anchored to. Rows after `now` or before the loaded range are ignored.
 */
export function computePaceForecast({ rows = [], nowMs = Date.now(), truncated = false, ...options } = {}) {
  const opts = normalizePaceOptions(options);
  const { lookbackHours: L, windowHours: W, budgetUsd, workspace } = opts;
  const R = Math.min(PACE_RECENT_HOURS, L);
  const lookbackStart = nowMs - L * HOUR;
  const windowStart = nowMs - W * HOUR;
  const recentStart = nowMs - R * HOUR;
  const rangeStart = Math.min(lookbackStart, windowStart);

  const total = emptyBucket();
  const byTier = { local: emptyBucket(), overflow: emptyBucket(), cloud: emptyBucket() };
  const recent = emptyBucket();
  const inWindow = emptyBucket();
  const workspaceSet = new Set();
  let firstTs = null;
  let lastTs = null;

  for (const row of rows) {
    const e = normalizeEntry(row || {});
    if (!e || e.ts > nowMs || e.ts < rangeStart) continue;
    if (e.ts >= lookbackStart) workspaceSet.add(e.workspace);
    if (workspace !== null && e.workspace !== workspace) continue;
    if (e.ts >= windowStart) addTo(inWindow, e);
    if (e.ts < lookbackStart) continue;
    addTo(total, e);
    addTo(byTier[e.tier], e);
    if (e.ts >= recentStart) addTo(recent, e);
    if (firstTs === null || e.ts < firstTs) firstTs = e.ts;
    if (lastTs === null || e.ts > lastTs) lastTs = e.ts;
  }

  const overallUsdPerHour = total.actualUsd / L;
  const recentUsdPerHour = recent.actualUsd / R;
  const forecastUsdPerHour = Math.max(overallUsdPerHour, recentUsdPerHour);
  const accelerationRatio = overallUsdPerHour > 0 ? round2(recentUsdPerHour / overallUsdPerHour) : 0;
  // Tokens / requests use the same conservative rule as spend: the higher of the lookback and last-5h rates.
  const tokensPerHour = Math.max(total.tokens / L, recent.tokens / R);
  const requestsPerHour = Math.max(total.requests / L, recent.requests / R);

  const projections = Object.fromEntries(
    PACE_HORIZONS.map(([label, h]) => [
      label,
      { hours: h, spendUsd: round6(forecastUsdPerHour * h), tokens: Math.round(tokensPerHour * h), requests: round2(requestsPerHour * h) },
    ])
  );

  const spentInWindowUsd = round6(inWindow.actualUsd);
  const projectedWindowSpendUsd = round6(forecastUsdPerHour * W);
  const remainingUsd = budgetUsd === null ? null : round6(Math.max(0, budgetUsd - spentInWindowUsd));
  const { runwayHours, runwayUnbounded } = runwayFrom(remainingUsd, forecastUsdPerHour);
  const peakWindowSpend = Math.max(spentInWindowUsd, projectedWindowSpendUsd);
  const budgetPacePct = budgetUsd === null ? null : budgetUsd > 0 ? round2((peakWindowSpend / budgetUsd) * 100) : peakWindowSpend > 0 ? null : 0;
  const breach = budgetUsd !== null && (peakWindowSpend > budgetUsd || (budgetUsd > 0 && spentInWindowUsd >= budgetUsd));
  const status = classify({ requests: total.requests, budgetUsd, breach, accelerationRatio, recentRequests: recent.requests, budgetPacePct });

  const tierMix = Object.fromEntries(
    TIERS.map((t) => {
      const b = byTier[t];
      return [
        t,
        {
          requests: b.requests,
          requestPct: pct(b.requests, total.requests),
          tokens: b.tokens,
          spendUsd: round6(b.actualUsd),
          spendPct: pct(b.actualUsd, total.actualUsd),
          baselineCloudUsd: round6(b.baselineUsd),
        },
      ];
    })
  );

  const actualSpendUsd = round6(total.actualUsd);
  const baselineCloudUsd = round6(total.baselineUsd);
  const savedUsd = round6(baselineCloudUsd - actualSpendUsd);
  const local = byTier.local;
  const savings = {
    baselineCloudUsd,
    actualSpendUsd,
    savedUsd,
    savingsPct: pct(savedUsd, baselineCloudUsd),
    multiplier: actualSpendUsd > 0 ? round2(baselineCloudUsd / actualSpendUsd) : null,
    multiplierUnbounded: actualSpendUsd === 0 && baselineCloudUsd > 0,
    localOffloadSavedUsd: round6(Math.max(0, local.baselineUsd - local.actualUsd)),
  };

  // Shift scenarios: move +p percentage points of all requests from the paid tiers to free local Tier 1.
  const paidRequests = byTier.overflow.requests + byTier.cloud.requests;
  const paidSpend = byTier.overflow.actualUsd + byTier.cloud.actualUsd;
  const avgPaidUsd = paidRequests > 0 ? paidSpend / paidRequests : 0;
  const shiftScenarios = PACE_SHIFT_SCENARIOS_PCT.map((p) => {
    const shiftedRequests = Math.min(paidRequests, (total.requests * p) / 100);
    const savedLookbackUsd = shiftedRequests * avgPaidUsd;
    const savedFraction = total.actualUsd > 0 ? Math.min(1, savedLookbackUsd / total.actualUsd) : 0;
    const rate = forecastUsdPerHour * (1 - savedFraction);
    const after = runwayFrom(remainingUsd, rate);
    const extraRunwayHours =
      remainingUsd === null || runwayUnbounded || after.runwayUnbounded || after.runwayHours === null || runwayHours === null
        ? null
        : round2(after.runwayHours - runwayHours);
    return {
      shiftPct: p,
      shiftedRequests: round2(shiftedRequests),
      localPctAfter: pct(local.requests + shiftedRequests, total.requests),
      savedUsdOverLookback: round6(savedLookbackUsd),
      forecastUsdPerHour: round6(rate),
      projectedWindowSpendUsd: round6(rate * W),
      projected30dSavedUsd: round6((forecastUsdPerHour - rate) * 720),
      runwayHours: after.runwayHours,
      runwayUnbounded: after.runwayUnbounded,
      extraRunwayHours,
      extraRunwayUnbounded: !runwayUnbounded && after.runwayUnbounded,
    };
  });

  return {
    format: PACE_FORMAT,
    schemaVersion: 1,
    generatedAt: new Date(nowMs).toISOString(),
    lookbackHours: L,
    lookbackLabel: hoursLabel(L),
    since: new Date(lookbackStart).toISOString(),
    windowHours: W,
    windowLabel: hoursLabel(W),
    recentHours: R,
    workspace: workspace ?? 'all',
    workspaces: [...workspaceSet].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0)),
    truncated: Boolean(truncated),
    status,
    advice: STATUS_ADVICE[status],
    totals: {
      requests: total.requests,
      tokens: total.tokens,
      actualSpendUsd,
      baselineCloudUsd,
      firstAt: firstTs === null ? null : new Date(firstTs).toISOString(),
      lastAt: lastTs === null ? null : new Date(lastTs).toISOString(),
    },
    velocity: {
      usdPerHour: round6(overallUsdPerHour),
      recentUsdPerHour: round6(recentUsdPerHour),
      forecastUsdPerHour: round6(forecastUsdPerHour),
      tokensPerHour: round2(tokensPerHour),
      requestsPerHour: round2(requestsPerHour),
      recentRequests: recent.requests,
      accelerationRatio,
    },
    projections,
    budget: {
      budgetUsd,
      windowHours: W,
      spentInWindowUsd,
      projectedWindowSpendUsd,
      remainingUsd,
      budgetPacePct,
      runwayHours,
      runwayUnbounded,
      projectedBreach: breach,
    },
    tierMix,
    savings,
    shiftScenarios,
  };
}

function rowsFromDatabase(db, sinceIso, untilIso) {
  return db
    .prepare(
      `SELECT workspace, tier, input_tokens_est, output_tokens_est, actual_cost_usd, estimated_cloud_cost_usd, created_at
       FROM savings_ledger WHERE created_at >= ? AND created_at <= ? ORDER BY created_at DESC, id DESC LIMIT ?`
    )
    .all(sinceIso, untilIso, PACE_MAX_ROWS + 1)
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
 * Build the quota pace forecast. Options: { days, hours, windowHours, budgetUsd, workspace } (validated; 400 on bad input).
 * `source`: the AgentRelay hub (preferred) or a raw DatabaseSync with the `savings_ledger` table.
 */
export function buildPaceForecast(source, options = {}, { now = () => Date.now() } = {}) {
  const opts = normalizePaceOptions(options);
  const rangeHours = Math.max(opts.lookbackHours, opts.windowHours);
  if (source && typeof source.getLedgerPaceRows === 'function') {
    const data = source.getLedgerPaceRows({ hours: rangeHours, limit: PACE_MAX_ROWS });
    return computePaceForecast({ ...options, rows: data.rows, nowMs: data.nowMs, truncated: data.truncated });
  }
  if (source && typeof source.prepare === 'function') {
    const nowMs = now();
    const rows = rowsFromDatabase(source, new Date(nowMs - rangeHours * HOUR).toISOString(), new Date(nowMs).toISOString());
    const truncated = rows.length > PACE_MAX_ROWS;
    return computePaceForecast({ ...options, rows: truncated ? rows.slice(-PACE_MAX_ROWS) : rows, nowMs, truncated });
  }
  throw new Error('buildPaceForecast requires an AgentRelay hub or a SQLite database');
}

/* ------------------------------------------------------------------------- */
/* Renderers                                                                  */
/* ------------------------------------------------------------------------- */

const usd = (n) => {
  const v = Number(n) || 0;
  return `${v < 0 ? '-' : ''}$${Math.abs(v).toFixed(4)}`;
};
const pctText = (n) => `${(Number(n) || 0).toFixed(2)}%`;
const hoursText = (h, unbounded) => (unbounded ? 'unlimited ($0/hr)' : h === null || h === undefined ? 'n/a (no budget)' : `${Number(h).toFixed(2)} h`);
/** Markdown cell / inline text: flatten whitespace, escape Markdown + HTML-significant characters. */
const md = (s) => String(s ?? '').replace(/[\r\n\t]+/g, ' ').replace(/([\\|`*_[\]<>])/g, '\\$1');

/** Markdown quota pace report. */
export function formatPaceMarkdown(forecast) {
  const f = forecast || computePaceForecast();
  const v = f.velocity;
  const b = f.budget;
  const s = f.savings;
  const lines = [
    '# AgentRelay Quota Pace & Runway',
    '',
    `- **Status:** ${f.status} — ${f.advice}`,
    `- **Workspace:** ${md(f.workspace)}`,
    `- **Lookback:** last ${f.lookbackLabel} (since ${String(f.since).slice(0, 16).replace('T', ' ')} UTC) · ${f.totals.requests} request(s)`,
    `- **Velocity:** ${usd(v.usdPerHour)}/hr overall · ${usd(v.recentUsdPerHour)}/hr last ${f.recentHours}h · forecast ${usd(v.forecastUsdPerHour)}/hr (×${v.accelerationRatio.toFixed(2)})`,
    `- **Throughput:** ${v.tokensPerHour.toFixed(2)} tokens/hr · ${v.requestsPerHour.toFixed(2)} requests/hr`,
    `- **Budget window:** ${f.windowLabel} · ${b.budgetUsd === null ? 'no budget set' : `budget ${usd(b.budgetUsd)}`} · spent ${usd(b.spentInWindowUsd)} · projected ${usd(b.projectedWindowSpendUsd)}${b.budgetPacePct === null ? '' : ` (${pctText(b.budgetPacePct)} of budget)`}`,
    `- **Runway:** ${hoursText(b.runwayHours, b.runwayUnbounded)}${b.remainingUsd === null ? '' : ` · ${usd(b.remainingUsd)} remaining`}`,
    '',
    '## Projected spend at the current pace',
    '',
    '| Horizon | Spend | Tokens | Requests |',
    '| --- | ---: | ---: | ---: |',
    ...PACE_HORIZONS.map(([label]) => {
      const p = f.projections[label];
      return `| ${label} | ${usd(p.spendUsd)} | ${p.tokens} | ${p.requests.toFixed(2)} |`;
    }),
    '',
    '## Tier mix',
    '',
    '| Tier | Requests | Share | Spend | Spend share |',
    '| --- | ---: | ---: | ---: | ---: |',
    ...[
      ['local', 'Tier 1 free local'],
      ['overflow', 'Tier 2 low-cost overflow'],
      ['cloud', 'Tier 3 primary cloud'],
    ].map(([t, label]) => {
      const m = f.tierMix[t];
      return `| ${label} | ${m.requests} | ${pctText(m.requestPct)} | ${usd(m.spendUsd)} | ${pctText(m.spendPct)} |`;
    }),
    '',
    '## Local-offload savings',
    '',
    `- **100% primary cloud baseline:** ${usd(s.baselineCloudUsd)} · **actual:** ${usd(s.actualSpendUsd)} · **saved:** ${usd(s.savedUsd)} (${pctText(s.savingsPct)})`,
    `- **Savings multiplier:** ${s.multiplierUnbounded ? 'unbounded (everything ran free)' : s.multiplier === null ? 'n/a' : `${s.multiplier.toFixed(2)}× cheaper than all-cloud`}`,
    `- **Saved by free local Tier 1:** ${usd(s.localOffloadSavedUsd)}`,
    '',
    '| Shift to local | Local share after | Forecast $/hr | Runway | Extra runway | 30d saved |',
    '| --- | ---: | ---: | ---: | ---: | ---: |',
    ...f.shiftScenarios.map(
      (x) =>
        `| +${x.shiftPct}% | ${pctText(x.localPctAfter)} | ${usd(x.forecastUsdPerHour)} | ${hoursText(x.runwayHours, x.runwayUnbounded)} | ${
          x.extraRunwayUnbounded ? 'unlimited' : x.extraRunwayHours === null ? 'n/a' : `+${x.extraRunwayHours.toFixed(2)} h`
        } | ${usd(x.projected30dSavedUsd)} |`
    ),
    '',
    '_Forecast $/hr = the higher of the lookback average and the last-5h rate, so bursts are assumed to continue._',
  ];
  if (f.truncated) lines.push('', `_Only the newest ${PACE_MAX_ROWS} ledger rows were analysed._`);
  return `${lines.join('\n')}\n`;
}

/** Structured JSON rendering (pretty-printed, trailing newline). */
export function formatPaceJson(forecast) {
  return `${JSON.stringify(forecast, null, 2)}\n`;
}

/** Formula-safe RFC 4180 CSV (`metric,value` rows); text cells are neutralized by src/csv.mjs. */
export function formatPaceCsv(forecast) {
  const f = forecast || computePaceForecast();
  const rows = [
    ['status', f.status],
    ['workspace', f.workspace],
    ['lookback_hours', f.lookbackHours],
    ['window_hours', f.windowHours],
    ['requests', f.totals.requests],
    ['tokens', f.totals.tokens],
    ['actual_spend_usd', f.totals.actualSpendUsd],
    ['usd_per_hour', f.velocity.usdPerHour],
    ['recent_usd_per_hour', f.velocity.recentUsdPerHour],
    ['forecast_usd_per_hour', f.velocity.forecastUsdPerHour],
    ['tokens_per_hour', f.velocity.tokensPerHour],
    ['requests_per_hour', f.velocity.requestsPerHour],
    ['acceleration_ratio', f.velocity.accelerationRatio],
    ...PACE_HORIZONS.map(([label]) => [`projected_${label}_usd`, f.projections[label].spendUsd]),
    ['budget_usd', f.budget.budgetUsd],
    ['spent_in_window_usd', f.budget.spentInWindowUsd],
    ['projected_window_spend_usd', f.budget.projectedWindowSpendUsd],
    ['runway_hours', f.budget.runwayUnbounded ? 'unbounded' : f.budget.runwayHours],
    ...TIERS.map((t) => [`${t}_request_pct`, f.tierMix[t].requestPct]),
    ['baseline_cloud_usd', f.savings.baselineCloudUsd],
    ['saved_usd', f.savings.savedUsd],
    ['savings_multiplier', f.savings.multiplierUnbounded ? 'unbounded' : f.savings.multiplier],
    ...f.shiftScenarios.map((x) => [`shift_${x.shiftPct}pct_extra_runway_hours`, x.extraRunwayUnbounded ? 'unbounded' : x.extraRunwayHours]),
  ];
  return toCsv(['metric', 'value'], rows);
}
