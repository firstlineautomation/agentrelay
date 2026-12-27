/**
 * v1.7.0 — Executive daily spend digest & anomaly detector (zero external dependencies).
 *
 * `buildSpendDigest(hub, opts)` reads raw ledger entries through the read-only `hub.getLedgerCompareRows()`
 * and hands them to the pure, deterministic `computeSpendDigest()`.
 *
 * Window: the last `days` UTC calendar days (default 14, range 2–90), today (UTC) included. It starts at
 * 00:00:00.000Z of the oldest day and ends at `now`; future rows and older rows are ignored.
 *
 * Per UTC day (every day in the window, zero-filled, oldest first):
 *   requests, localRequests (Tier 1), paidRequests (Tier 2 + Tier 3), errorCount, fallbackCount,
 *   actualCostUsd, cloudBaselineUsd (Σ logged primary-cloud estimate), savingsUsd = baseline − actual,
 *   avgLatencyMs (mean over requests that recorded a latency; null without samples), latencySamples,
 *   localSharePct = local ÷ requests × 100, errorRatePct = errors ÷ requests × 100.
 *
 * Anomalies compare the LATEST ACTIVE DAY (newest day with ≥ 1 request) with its TRAILING BASELINE: the
 * active days in the window before it. Zero-request days never dilute the baseline, so sparse usage does
 * not false-alarm. Trailing means: cost = mean daily cost of those days; local share = pooled
 * Σ local ÷ Σ requests; latency = pooled mean over every trailing latency sample.
 *   SPEND_SPIKE        (alert) latest cost ≥ 2.0 × trailing mean AND latest − mean ≥ $0.05 (needs ≥ 1 trailing day)
 *   ERROR_RATE_SPIKE   (alert) latest error rate ≥ 10 % AND ≥ 2 errors (no history needed)
 *   LOCAL_OFFLOAD_DROP (watch) latest local share ≤ trailing share − 20 pp AND latest ≥ 5 requests (needs history)
 *   LATENCY_SPIKE      (watch) latest avg latency ≥ 2.0 × trailing mean AND ≥ 3 latest latency samples (needs history)
 * Health: ALERT when any alert-severity anomaly fires, WATCH when only watch-severity ones fire, else HEALTHY.
 *
 * Period-over-period: the most recent ⌊days ÷ 2⌋ days vs the earlier ⌈days ÷ 2⌉ days, compared on
 * per-day averages so unequal halves stay comparable.
 */
import { toCsv } from './csv.mjs';

export const DIGEST_FORMAT = 'agentrelay-spend-digest';
export const DIGEST_MIN_DAYS = 2;
export const DIGEST_MAX_DAYS = 90;
export const DIGEST_DEFAULT_DAYS = 14;
export const DIGEST_MAX_WORKSPACE_LENGTH = 128;
export const DIGEST_MAX_ROWS = 250_000;
export const DIGEST_QUERY_PARAMS = Object.freeze(['days', 'workspace']);
export const DIGEST_HEALTH = Object.freeze(['HEALTHY', 'WATCH', 'ALERT']);
export const DIGEST_ANOMALY_CODES = Object.freeze(['SPEND_SPIKE', 'ERROR_RATE_SPIKE', 'LOCAL_OFFLOAD_DROP', 'LATENCY_SPIKE']);
export const DIGEST_THRESHOLDS = Object.freeze({
  spendSpikeRatio: 2.0,
  spendSpikeMinDeltaUsd: 0.05,
  errorRatePct: 10,
  errorMinCount: 2,
  localDropPoints: 20,
  localDropMinRequests: 5,
  latencySpikeRatio: 2.0,
  latencyMinSamples: 3,
});

const TIERS = Object.freeze(['local', 'overflow', 'cloud']);
const DAY = 86400000;
const EPS = 1e-9;

const round6 = (n) => Math.round((Number(n) || 0) * 1e6) / 1e6;
const round2 = (n) => Math.round((Number(n) || 0) * 100) / 100;
const pct = (part, whole) => (whole > 0 ? round2((part / whole) * 100) : 0);
const gte = (a, b) => a - b >= -EPS;
const cmpStr = (a, b) => (a < b ? -1 : a > b ? 1 : 0);
const utcDayStart = (ms) => Math.floor(ms / DAY) * DAY;
const isoDate = (ms) => new Date(ms).toISOString().slice(0, 10);

const badRequest = (message) => Object.assign(new Error(message), { statusCode: 400 });
const isBlank = (v) => v === undefined || v === null || v === '' || v === true;

function parseDays(value) {
  if (isBlank(value)) return DIGEST_DEFAULT_DAYS;
  const n = typeof value === 'number' ? value : /^\s*-?\d+\s*$/.test(String(value)) ? Number(value) : NaN;
  if (!Number.isInteger(n) || n < DIGEST_MIN_DAYS || n > DIGEST_MAX_DAYS) {
    throw badRequest(`days must be a whole number between ${DIGEST_MIN_DAYS} and ${DIGEST_MAX_DAYS}`);
  }
  return n;
}

function parseWorkspace(value) {
  if (isBlank(value)) return null;
  if (typeof value !== 'string') throw badRequest('workspace must be a string');
  const w = value.trim();
  if (!w || w.toLowerCase() === 'all') return null;
  // eslint-disable-next-line no-control-regex
  if (w.length > DIGEST_MAX_WORKSPACE_LENGTH || /[\u0000-\u001f\u007f]/.test(w)) {
    throw badRequest(`workspace must be at most ${DIGEST_MAX_WORKSPACE_LENGTH} printable characters`);
  }
  return w;
}

/** Validate digest options. Throws an Error with `statusCode: 400` on bad input. */
export function normalizeDigestOptions({ days, workspace } = {}) {
  return { days: parseDays(days), workspace: parseWorkspace(workspace) };
}

/** Validate a raw query string (URLSearchParams) for GET /api/digest: only `days` and `workspace`, once each. */
export function parseDigestQuery(searchParams) {
  const raw = {};
  for (const name of new Set(searchParams.keys())) {
    if (!DIGEST_QUERY_PARAMS.includes(name)) throw badRequest(`unknown query parameter (allowed: ${DIGEST_QUERY_PARAMS.join(', ')})`);
    if (searchParams.getAll(name).length > 1) throw badRequest(`${name} may only be given once`);
    raw[name] = searchParams.get(name);
  }
  return normalizeDigestOptions(raw);
}

function normalizeEntry(row) {
  const ts = typeof row.createdAt === 'number' ? row.createdAt : Date.parse(row.createdAt);
  if (!Number.isFinite(ts)) return null;
  const nonNeg = (v) => Math.max(0, Number(v) || 0);
  const lat = row.latencyMs === null || row.latencyMs === undefined || row.latencyMs === '' ? NaN : Number(row.latencyMs);
  return {
    ts,
    tier: TIERS.includes(row.tier) ? row.tier : 'cloud',
    workspace: String(row.workspace ?? 'default') || 'default',
    actualUsd: nonNeg(row.actualCostUsd),
    baselineUsd: nonNeg(row.estimatedCloudCostUsd),
    latencyMs: Number.isFinite(lat) && lat >= 0 ? lat : null,
    error: String(row.status ?? 'ok').toLowerCase() === 'error',
    fallback: row.fallback === true || row.fallback === 1 || row.fallback === '1' || row.fallback === 'true',
  };
}

function emptyAcc() {
  return { requests: 0, local: 0, errors: 0, fallbacks: 0, actualUsd: 0, baselineUsd: 0, latSum: 0, latN: 0 };
}

function addTo(a, e) {
  a.requests += 1;
  if (e.tier === 'local') a.local += 1;
  if (e.error) a.errors += 1;
  if (e.fallback) a.fallbacks += 1;
  a.actualUsd += e.actualUsd;
  a.baselineUsd += e.baselineUsd;
  if (e.latencyMs !== null) {
    a.latSum += e.latencyMs;
    a.latN += 1;
  }
}

function mergeInto(a, b) {
  for (const k of Object.keys(a)) a[k] += b[k];
  return a;
}

function finalize(a) {
  const actual = round6(a.actualUsd);
  const baseline = round6(a.baselineUsd);
  return {
    requests: a.requests,
    localRequests: a.local,
    paidRequests: a.requests - a.local,
    errorCount: a.errors,
    fallbackCount: a.fallbacks,
    actualCostUsd: actual,
    cloudBaselineUsd: baseline,
    savingsUsd: round6(baseline - actual),
    avgLatencyMs: a.latN ? round2(a.latSum / a.latN) : null,
    latencySamples: a.latN,
    localSharePct: pct(a.local, a.requests),
    errorRatePct: pct(a.errors, a.requests),
  };
}

function periodSummary(accs, dates) {
  const acc = accs.reduce((sum, a) => mergeInto(sum, a), emptyAcc());
  const f = finalize(acc);
  const n = dates.length;
  return {
    from: dates[0] ?? null,
    to: dates[n - 1] ?? null,
    days: n,
    ...f,
    avgDailyCostUsd: n ? round6(acc.actualUsd / n) : 0,
    avgDailyRequests: n ? round2(acc.requests / n) : 0,
  };
}

const deltaPct = (now, before) => (before > 0 ? round2(((now - before) / before) * 100) : null);

const fmtUsd = (n) => `$${(Number(n) || 0).toFixed(4)}`;
const fmtMs = (n) => `${Math.round(Number(n) || 0)} ms`;

function detectAnomalies(latest, trailing, date) {
  const T = DIGEST_THRESHOLDS;
  const out = [];
  const hasHistory = trailing.activeDays > 0;
  if (hasHistory) {
    const mean = trailing.meanDailyCostUsd;
    const cost = latest.actualCostUsd;
    if (gte(cost, T.spendSpikeRatio * mean) && gte(cost - mean, T.spendSpikeMinDeltaUsd)) {
      out.push({
        code: 'SPEND_SPIKE',
        severity: 'alert',
        date,
        metric: 'actualCostUsd',
        value: cost,
        baseline: mean,
        ratio: mean > 0 ? round2(cost / mean) : null,
        message: `Spend on ${date} was ${fmtUsd(cost)} vs a trailing daily mean of ${fmtUsd(mean)} (${mean > 0 ? `${round2(cost / mean)}x` : 'up from $0'}).`,
      });
    }
  }
  if (gte(latest.errorRatePct, T.errorRatePct) && latest.errorCount >= T.errorMinCount) {
    out.push({
      code: 'ERROR_RATE_SPIKE',
      severity: 'alert',
      date,
      metric: 'errorRatePct',
      value: latest.errorRatePct,
      baseline: hasHistory ? trailing.errorRatePct : null,
      ratio: null,
      message: `${latest.errorCount} of ${latest.requests} request(s) failed on ${date} (${latest.errorRatePct.toFixed(2)}% error rate).`,
    });
  }
  if (hasHistory && latest.requests >= T.localDropMinRequests) {
    const drop = round2(trailing.localSharePct - latest.localSharePct);
    if (gte(drop, T.localDropPoints)) {
      out.push({
        code: 'LOCAL_OFFLOAD_DROP',
        severity: 'watch',
        date,
        metric: 'localSharePct',
        value: latest.localSharePct,
        baseline: trailing.localSharePct,
        ratio: null,
        message: `Free local Tier 1 share fell to ${latest.localSharePct.toFixed(2)}% on ${date} from a trailing ${trailing.localSharePct.toFixed(2)}% (-${drop.toFixed(2)} pp).`,
      });
    }
  }
  if (hasHistory && latest.latencySamples >= T.latencyMinSamples && trailing.meanLatencyMs !== null && latest.avgLatencyMs !== null) {
    const mean = trailing.meanLatencyMs;
    if (gte(latest.avgLatencyMs, T.latencySpikeRatio * mean)) {
      out.push({
        code: 'LATENCY_SPIKE',
        severity: 'watch',
        date,
        metric: 'avgLatencyMs',
        value: latest.avgLatencyMs,
        baseline: mean,
        ratio: mean > 0 ? round2(latest.avgLatencyMs / mean) : null,
        message: `Average latency on ${date} was ${fmtMs(latest.avgLatencyMs)} vs a trailing ${fmtMs(mean)}${mean > 0 ? ` (${round2(latest.avgLatencyMs / mean)}x)` : ''}.`,
      });
    }
  }
  return out;
}

const RECOMMENDATIONS = Object.freeze({
  SPEND_SPIKE: 'Review the latest day\'s paid Tier 2 / Tier 3 calls (agentrelay compare --days 1) and route routine summaries, drafts and parsing back to the free local Tier 1 model.',
  ERROR_RATE_SPIKE: 'Investigate failing requests: run agentrelay doctor and agentrelay verify-failover to check provider health, keys and the fallback chain.',
  LOCAL_OFFLOAD_DROP: 'The free local Tier 1 server may be down or unloaded: check LM Studio is reachable and the model is loaded, then re-route routine work locally.',
  LATENCY_SPIKE: 'Latency doubled: check local server load and cold starts (agentrelay cold-start status) and compare p95 per model with agentrelay compare --sort p95.',
});

function buildRecommendations({ anomalies, totals, latestDate, trailing }) {
  const recs = [];
  for (const a of anomalies) recs.push({ code: a.code, text: RECOMMENDATIONS[a.code] });
  if (totals.requests === 0) {
    recs.push({ code: 'NO_DATA', text: 'No ledger entries in this window yet: log usage with POST /api/ledger, relay_log_savings or agentrelay complete to start the digest.' });
  } else {
    if (latestDate && trailing.activeDays === 0) {
      recs.push({ code: 'BUILD_HISTORY', text: 'Only one active day so far: trend-based anomaly checks start once a second day of usage is logged.' });
    }
    if (totals.localSharePct < 50 && !anomalies.some((a) => a.code === 'LOCAL_OFFLOAD_DROP')) {
      recs.push({ code: 'RAISE_LOCAL_SHARE', text: `Only ${totals.localSharePct.toFixed(2)}% of requests used the free local Tier 1 model: route routine summaries, drafts and CSV parsing there first.` });
    }
    if (totals.fallbackCount > 0) {
      recs.push({ code: 'REVIEW_FALLBACKS', text: `${totals.fallbackCount} request(s) fell back to a paid tier: confirm the local server stays loaded so fallbacks stay rare.` });
    }
    recs.push({ code: 'KEEP_ROUTING', text: `Routing saved ${fmtUsd(totals.savingsUsd)} vs the primary cloud baseline in this window: keep Tier 1 first for routine work.` });
  }
  return recs.slice(0, 3);
}

/**
 * Pure, deterministic digest core.
 * rows: [{ workspace, tier, createdAt (ISO or ms), actualCostUsd, estimatedCloudCostUsd, latencyMs, status, fallback }]
 * Row order never changes the result.
 */
export function computeSpendDigest({ rows = [], nowMs = Date.now(), truncated = false, ...options } = {}) {
  const { days, workspace } = normalizeDigestOptions(options);
  const today = utcDayStart(nowMs);
  const since = today - (days - 1) * DAY;
  const dates = Array.from({ length: days }, (_, i) => isoDate(since + i * DAY));
  const workspaceSet = new Set();
  const entries = [];
  for (const row of rows) {
    const e = normalizeEntry(row || {});
    if (!e || e.ts > nowMs || e.ts < since) continue;
    workspaceSet.add(e.workspace);
    if (workspace !== null && e.workspace !== workspace) continue;
    entries.push(e);
  }
  // Canonical order so floating-point sums never depend on the caller's row order.
  entries.sort(
    (a, b) =>
      a.ts - b.ts ||
      TIERS.indexOf(a.tier) - TIERS.indexOf(b.tier) ||
      cmpStr(a.workspace, b.workspace) ||
      a.actualUsd - b.actualUsd ||
      a.baselineUsd - b.baselineUsd ||
      (a.latencyMs ?? -1) - (b.latencyMs ?? -1) ||
      Number(a.error) - Number(b.error) ||
      Number(a.fallback) - Number(b.fallback)
  );

  const accs = dates.map(() => emptyAcc());
  for (const e of entries) addTo(accs[Math.floor((e.ts - since) / DAY)], e);
  const daily = accs.map((a, i) => ({ date: dates[i], ...finalize(a) }));
  const totalAcc = accs.reduce((sum, a) => mergeInto(sum, a), emptyAcc());
  const totals = { ...finalize(totalAcc), activeDays: daily.filter((d) => d.requests > 0).length, avgDailyCostUsd: round6(totalAcc.actualUsd / days) };

  let latestIdx = -1;
  for (let i = daily.length - 1; i >= 0; i--) {
    if (daily[i].requests > 0) {
      latestIdx = i;
      break;
    }
  }
  const latest = latestIdx >= 0 ? daily[latestIdx] : null;
  const trailingIdx = latestIdx > 0 ? accs.slice(0, latestIdx).map((a, i) => i).filter((i) => accs[i].requests > 0) : [];
  const trailingAcc = trailingIdx.reduce((sum, i) => mergeInto(sum, accs[i]), emptyAcc());
  const trailing = {
    activeDays: trailingIdx.length,
    from: trailingIdx.length ? dates[trailingIdx[0]] : null,
    to: trailingIdx.length ? dates[trailingIdx[trailingIdx.length - 1]] : null,
    meanDailyCostUsd: trailingIdx.length ? round6(trailingAcc.actualUsd / trailingIdx.length) : 0,
    meanDailyRequests: trailingIdx.length ? round2(trailingAcc.requests / trailingIdx.length) : 0,
    localSharePct: pct(trailingAcc.local, trailingAcc.requests),
    errorRatePct: pct(trailingAcc.errors, trailingAcc.requests),
    meanLatencyMs: trailingAcc.latN ? round2(trailingAcc.latSum / trailingAcc.latN) : null,
    latencySamples: trailingAcc.latN,
  };

  const anomalies = latest ? detectAnomalies(latest, trailing, latest.date) : [];
  const health = anomalies.some((a) => a.severity === 'alert') ? 'ALERT' : anomalies.length ? 'WATCH' : 'HEALTHY';
  const healthReason = !latest
    ? 'No ledger entries in this window.'
    : anomalies.length
      ? `${anomalies.length} anomaly flag(s) on ${latest.date}: ${anomalies.map((a) => a.code).join(', ')}.`
      : trailing.activeDays
        ? `No anomalies on ${latest.date} vs ${trailing.activeDays} trailing active day(s).`
        : `No anomalies on ${latest.date}; trend checks need a second active day.`;

  const recentDays = Math.floor(days / 2);
  const priorSlice = [0, days - recentDays];
  const prior = periodSummary(accs.slice(...priorSlice), dates.slice(...priorSlice));
  const recent = periodSummary(accs.slice(days - recentDays), dates.slice(days - recentDays));
  const period = {
    recent,
    prior,
    delta: {
      avgDailyCostUsd: round6(recent.avgDailyCostUsd - prior.avgDailyCostUsd),
      avgDailyCostPct: deltaPct(recent.avgDailyCostUsd, prior.avgDailyCostUsd),
      avgDailyRequests: round2(recent.avgDailyRequests - prior.avgDailyRequests),
      avgDailyRequestsPct: deltaPct(recent.avgDailyRequests, prior.avgDailyRequests),
      localSharePoints: round2(recent.localSharePct - prior.localSharePct),
      errorRatePoints: round2(recent.errorRatePct - prior.errorRatePct),
    },
  };

  return {
    format: DIGEST_FORMAT,
    schemaVersion: 1,
    generatedAt: new Date(nowMs).toISOString(),
    days,
    since: new Date(since).toISOString(),
    until: new Date(nowMs).toISOString(),
    workspace: workspace ?? 'all',
    workspaces: [...workspaceSet].sort(cmpStr),
    truncated: Boolean(truncated),
    thresholds: { ...DIGEST_THRESHOLDS },
    health,
    healthReason,
    latestActiveDate: latest ? latest.date : null,
    latest,
    trailing,
    anomalies,
    recommendations: buildRecommendations({ anomalies, totals, latestDate: latest?.date ?? null, trailing }),
    totals,
    period,
    daily,
  };
}

/**
 * Build the spend digest. Options: { days, workspace } (validated; 400 on bad input).
 * `source`: the AgentRelay hub (uses the read-only getLedgerCompareRows()).
 */
export function buildSpendDigest(source, options = {}) {
  const opts = normalizeDigestOptions(options);
  if (!source || typeof source.getLedgerCompareRows !== 'function') {
    throw new Error('buildSpendDigest requires an AgentRelay hub');
  }
  const data = source.getLedgerCompareRows({ days: opts.days, limit: DIGEST_MAX_ROWS });
  return computeSpendDigest({ ...opts, rows: data.rows, nowMs: data.nowMs, truncated: data.truncated });
}

/* ------------------------------------------------------------------------- */
/* Renderers                                                                  */
/* ------------------------------------------------------------------------- */

const usd = (n) => {
  const v = Number(n) || 0;
  return `${v < 0 ? '-' : ''}$${Math.abs(v).toFixed(4)}`;
};
const pctText = (n) => `${(Number(n) || 0).toFixed(2)}%`;
const ms = (n) => (n === null || n === undefined ? 'n/a' : `${Number(n).toFixed(0)} ms`);
const signedPct = (n) => (n === null || n === undefined ? 'n/a' : `${n > 0 ? '+' : ''}${Number(n).toFixed(2)}%`);
/** Markdown cell / inline text: flatten whitespace, escape Markdown + HTML-significant characters. */
const md = (s) => String(s ?? '').replace(/[\r\n\t]+/g, ' ').replace(/([\\|`*_[\]<>])/g, '\\$1');

/** Markdown executive digest. */
export function formatDigestMarkdown(digest) {
  const d = digest || computeSpendDigest();
  const t = d.totals;
  const p = d.period;
  const lines = [
    '# AgentRelay Daily Spend Digest',
    '',
    `- **Health:** ${d.health} — ${md(d.healthReason)}`,
    `- **Workspace:** ${md(d.workspace)}`,
    `- **Window:** last ${d.days} UTC day(s) (${String(d.since).slice(0, 10)} → ${String(d.until).slice(0, 10)}) · ${t.activeDays} active day(s)`,
    `- **Spend:** ${usd(t.actualCostUsd)} actual vs ${usd(t.cloudBaselineUsd)} cloud baseline · saved ${usd(t.savingsUsd)} · ${usd(t.avgDailyCostUsd)}/day`,
    `- **Traffic:** ${t.requests} request(s) · ${t.localRequests} local / ${t.paidRequests} paid (${pctText(t.localSharePct)} local) · ${t.errorCount} error(s) · ${t.fallbackCount} fallback(s) · avg latency ${ms(t.avgLatencyMs)}`,
    `- **Period over period:** last ${p.recent.days} day(s) ${usd(p.recent.avgDailyCostUsd)}/day vs prior ${p.prior.days} day(s) ${usd(p.prior.avgDailyCostUsd)}/day (${signedPct(p.delta.avgDailyCostPct)})`,
    '',
    '## Anomalies',
    '',
  ];
  if (!d.anomalies.length) lines.push(d.latestActiveDate ? `_None on ${d.latestActiveDate}._` : '_No activity to check._');
  for (const a of d.anomalies) lines.push(`- **${a.code}** (${a.severity}) — ${md(a.message)}`);
  lines.push('', '## Recommendations', '');
  d.recommendations.forEach((r, i) => lines.push(`${i + 1}. ${md(r.text)}`));
  lines.push('', '## Daily trend (newest first)', '');
  lines.push('| Date (UTC) | Requests | Local | Paid | Errors | Fallbacks | Cost | Cloud baseline | Savings | Avg latency |');
  lines.push('| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |');
  for (const day of [...d.daily].reverse()) {
    lines.push(
      `| ${day.date}${day.date === d.latestActiveDate ? ' (latest)' : ''} | ${day.requests} | ${day.localRequests} | ${day.paidRequests} | ${day.errorCount} | ${day.fallbackCount} | ${usd(day.actualCostUsd)} | ${usd(day.cloudBaselineUsd)} | ${usd(day.savingsUsd)} | ${ms(day.avgLatencyMs)} |`
    );
  }
  lines.push('', '_Anomalies compare the latest active day with the earlier active days in the window._');
  if (d.truncated) lines.push('', `_Only the newest ${DIGEST_MAX_ROWS} ledger rows were analysed._`);
  return `${lines.join('\n')}\n`;
}

/** Structured JSON rendering (pretty-printed, trailing newline). */
export function formatDigestJson(digest) {
  return `${JSON.stringify(digest, null, 2)}\n`;
}

export const DIGEST_CSV_COLUMNS = Object.freeze([
  ['section', null],
  ['date', 'date'],
  ['label', null],
  ['severity', 'severity'],
  ['detail', 'detail'],
  ['requests', 'requests'],
  ['local_requests', 'localRequests'],
  ['paid_requests', 'paidRequests'],
  ['error_count', 'errorCount'],
  ['fallback_count', 'fallbackCount'],
  ['actual_cost_usd', 'actualCostUsd'],
  ['cloud_baseline_usd', 'cloudBaselineUsd'],
  ['savings_usd', 'savingsUsd'],
  ['avg_latency_ms', 'avgLatencyMs'],
  ['local_share_pct', 'localSharePct'],
  ['error_rate_pct', 'errorRatePct'],
  ['value', 'value'],
  ['baseline_value', 'baseline'],
]);

/**
 * Formula-safe RFC 4180 CSV: one `summary` row, one `day` row per UTC day (oldest first), one `anomaly` row
 * per flag and one `recommendation` row each. Text cells are neutralized by src/csv.mjs; numbers stay bare.
 */
export function formatDigestCsv(digest) {
  const d = digest || computeSpendDigest();
  const toRow = (section, label, obj) =>
    DIGEST_CSV_COLUMNS.map(([col, key]) => (col === 'section' ? section : col === 'label' ? label : obj[key] ?? ''));
  const rows = [
    toRow('summary', `workspace ${d.workspace}`, { ...d.totals, date: d.latestActiveDate ?? '', severity: d.health, detail: d.healthReason }),
    ...d.daily.map((day) => toRow('day', day.date === d.latestActiveDate ? 'latest' : '', day)),
    ...d.anomalies.map((a) => toRow('anomaly', a.code, { date: a.date, severity: a.severity, detail: a.message, value: a.value, baseline: a.baseline })),
    ...d.recommendations.map((r) => toRow('recommendation', r.code, { detail: r.text })),
  ];
  return toCsv(DIGEST_CSV_COLUMNS.map(([col]) => col), rows);
}
