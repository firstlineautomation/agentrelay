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
import crypto from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { computePolicyAdvice } from './advisor.mjs';
import {
  cleanSecretSafe,
  computeSpendAnomalies,
} from './anomalies.mjs';
import { toCsv } from './csv.mjs';
import { computeBudgetForecast } from './forecast.mjs';
import { defangUrls, escHtml } from './report-html.mjs';
import { DEFAULT_BUDGET, DEFAULT_ROUTING_RULES } from './router.mjs';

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

function readLegacySpendRowsFromSqlite(db, days, nowMs) {
  let prevQueryOnly = 0;
  try {
    const row = db.prepare('PRAGMA query_only;').get();
    prevQueryOnly = Number(row && (row.query_only ?? Object.values(row)[0])) || 0;
  } catch {
    prevQueryOnly = 0;
  }
  db.exec('PRAGMA query_only = ON;');
  try {
    const sinceIso = new Date(nowMs - days * DAY).toISOString();
    const untilIso = new Date(nowMs).toISOString();
    let raw = [];
    try {
      const cols = new Set(db.prepare('PRAGMA table_info(savings_ledger);').all().map((c) => c.name));
      const hasEst = cols.has('estimated_cloud_cost_usd');
      const hasLat = cols.has('latency_ms');
      const hasStatus = cols.has('status');
      const hasFallback = cols.has('fallback');
      const selCols = [
        'workspace',
        'tier',
        'actual_cost_usd',
        hasEst ? 'estimated_cloud_cost_usd' : '0 AS estimated_cloud_cost_usd',
        hasLat ? 'latency_ms' : 'NULL AS latency_ms',
        hasStatus ? 'status' : "'ok' AS status",
        hasFallback ? 'fallback' : '0 AS fallback',
        'created_at',
      ].join(', ');
      raw = db
        .prepare(
          `SELECT ${selCols} FROM savings_ledger WHERE created_at >= ? AND created_at <= ?
           ORDER BY created_at DESC, id DESC LIMIT ?`
        )
        .all(sinceIso, untilIso, DIGEST_MAX_ROWS + 1);
    } catch {
      raw = [];
    }
    const truncated = raw.length > DIGEST_MAX_ROWS;
    const rows = raw
      .slice(0, DIGEST_MAX_ROWS)
      .reverse()
      .map((r) => ({
        workspace: r.workspace,
        tier: r.tier,
        actualCostUsd: Number(r.actual_cost_usd || 0),
        estimatedCloudCostUsd: Number(r.estimated_cloud_cost_usd || 0),
        latencyMs: r.latency_ms === null || r.latency_ms === undefined ? null : Number(r.latency_ms),
        status: r.status,
        fallback: Boolean(r.fallback),
        createdAt: r.created_at,
      }));
    return { rows, nowMs, truncated };
  } finally {
    if (!prevQueryOnly) {
      try {
        db.exec('PRAGMA query_only = OFF;');
      } catch {
        // Ignore if database was opened with { readOnly: true }
      }
    }
  }
}

/**
 * Build the spend digest. Options: { days, workspace } (validated; 400 on bad input).
 * `source`: the AgentRelay hub (uses read-only getLedgerCompareRows()), a raw SQLite DatabaseSync,
 * or a SQLite file path (opened with `{ readOnly: true }` and `PRAGMA query_only = ON`).
 */
export function buildSpendDigest(source, options = {}, { now = () => Date.now() } = {}) {
  const opts = normalizeDigestOptions(options);
  if (source && typeof source.getLedgerCompareRows === 'function') {
    const data = source.getLedgerCompareRows({ days: opts.days, limit: DIGEST_MAX_ROWS });
    return computeSpendDigest({ ...opts, rows: data.rows, nowMs: data.nowMs, truncated: data.truncated });
  }
  if (source && typeof source.prepare === 'function') {
    const data = readLegacySpendRowsFromSqlite(source, opts.days, now());
    return computeSpendDigest({ ...opts, rows: data.rows, nowMs: data.nowMs, truncated: data.truncated });
  }
  if (typeof source === 'string' && source.trim()) {
    const db = new DatabaseSync(source.trim(), { readOnly: true });
    try {
      const data = readLegacySpendRowsFromSqlite(db, opts.days, now());
      return computeSpendDigest({ ...opts, rows: data.rows, nowMs: data.nowMs, truncated: data.truncated });
    } finally {
      db.close();
    }
  }
  throw new Error('buildSpendDigest requires an AgentRelay hub, SQLite database, or SQLite path');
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

/** Markdown executive digest (dispatches v2.8.0 multi-workspace executive digest vs v1.7.0 daily spend digest). */
export function formatDigestMarkdown(digest) {
  if (digest && typeof digest === 'object' && digest.format === EXEC_DIGEST_FORMAT) {
    return formatExecDigestMarkdown(digest);
  }
  const d = digest && typeof digest === 'object' ? digest : computeSpendDigest();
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

/* ========================================================================= */
/* v2.8.0 — Multi-Workspace Executive Digest & Quota-Pacing Rollup           */
/* (zero external dependencies, zero network calls, 100% read-only)          */
/* ========================================================================= */

export const EXEC_DIGEST_FORMAT = 'agentrelay-executive-digest';
export const EXEC_DIGEST_SCHEMA_VERSION = 1;
export const EXEC_DIGEST_PERIODS = Object.freeze(['daily', 'weekly', 'monthly']);
export const EXEC_DIGEST_DEFAULT_PERIOD = 'weekly';
export const EXEC_DIGEST_PERIOD_DAYS = Object.freeze({
  daily: 1,
  weekly: 7,
  monthly: 30,
});
export const EXEC_DIGEST_PROFILES = Object.freeze(['ledger', 'balanced', 'bulk-heavy', 'deep-review']);
export const EXEC_DIGEST_DEFAULT_PROFILE = 'ledger';
export const EXEC_DIGEST_STATUSES = Object.freeze(['HEALTHY', 'ATTENTION', 'ACTION_REQUIRED']);
export const EXEC_DIGEST_TRENDS = Object.freeze(['IMPROVING', 'STEADY', 'DRIFTING']);
export const EXEC_DIGEST_QUERY_PARAMS = Object.freeze(['period', 'profile', 'workspace', 'monthlyBudgetUsd']);
export const EXEC_DIGEST_MAX_WORKSPACES = 50;
export const EXEC_DIGEST_MAX_ACTIONS = 5;
export const EXEC_DIGEST_MAX_ROWS = 250_000;
export const EXEC_DIGEST_MIN_BUDGET_USD = 0.01;
export const EXEC_DIGEST_MAX_BUDGET_USD = 1_000_000;
export const EXEC_DIGEST_MAX_WORKSPACE_LENGTH = 128;

const EXEC_MINUTE = 60_000;
const EXEC_HOUR = 3_600_000;
const EXEC_MAX_ENTRY_COST_USD = 1e9;
const EXEC_MAX_TOTAL_COST_USD = EXEC_MAX_ENTRY_COST_USD * EXEC_DIGEST_MAX_ROWS;
const EXEC_MAX_ENTRY_TOKENS = 1e12;
const EXEC_MAX_TOTAL_TOKENS = EXEC_MAX_ENTRY_TOKENS * EXEC_DIGEST_MAX_ROWS;
const EXEC_MAX_ENTRY_LATENCY_MS = 3_600_000;
const EXEC_MAX_SAFE_DATE_MS = 8.64e15;

// eslint-disable-next-line no-control-regex
const EXEC_CONTROL_CHARS_RE = /[\u0000-\u001f\u007f-\u009f\u2028\u2029]/;

const EXEC_TIER_ALIASES = Object.assign(Object.create(null), {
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

const EXEC_PRIORITY_RANK = Object.assign(Object.create(null), {
  CRITICAL: 0,
  HIGH: 1,
  MEDIUM: 2,
  LOW: 3,
});

const EXEC_STATUS_ADVICE = Object.assign(Object.create(null), {
  HEALTHY: 'All workspaces are pacing within monthly budget, routing efficiently across tiers, and clear of spend anomalies.',
  ATTENTION: 'Optimization opportunities, pacing drift, or medium anomalies detected across workspaces; review action items below.',
  ACTION_REQUIRED: 'Immediate attention required: budget overrun trajectory, active circuit-breaker trigger, or severe misrouting detected.',
});

const execFiniteNum = (n) => {
  const v = Number(n);
  return Number.isFinite(v) ? v : 0;
};
const execSafeNonNeg = (v, max = Infinity) => {
  const n = Number(v);
  if (!Number.isFinite(n) || n <= 0) return 0;
  return Number.isFinite(max) ? Math.min(n, max) : n;
};
const execRound6 = (n) => {
  const v = execFiniteNum(n);
  const scaled = v * 1e6;
  return Number.isFinite(scaled) ? Math.round(scaled) / 1e6 : 0;
};
const execRound2 = (n) => {
  const v = execFiniteNum(n);
  const scaled = v * 100;
  return Number.isFinite(scaled) ? Math.round(scaled) / 100 : 0;
};
const execPct = (part, whole) =>
  Number.isFinite(part) && Number.isFinite(whole) && whole > 0 ? execRound2((part / whole) * 100) : 0;

const sanitizeExecLabel = (s, maxLen = EXEC_DIGEST_MAX_WORKSPACE_LENGTH, fallback = 'default') => {
  // Scrub secrets -> strip ANSI/control -> re-scrub secrets BEFORE truncation
  const cleaned = cleanSecretSafe(String(s ?? '').trim())
    .slice(0, maxLen)
    .trim();
  return cleaned || fallback;
};

const execHashTag = (s) => crypto.createHash('sha256').update(String(s ?? ''), 'utf8').digest('hex').slice(0, 8);

/* ------------------------------------------------------------------------- */
/* Option Validation & Strict 4-Param Query Allowlist                        */
/* ------------------------------------------------------------------------- */

const isExecBlank = (v) => v === undefined || v === null || v === '';

function parseExecPeriod(val) {
  if (isExecBlank(val)) return EXEC_DIGEST_DEFAULT_PERIOD;
  if (typeof val !== 'string') {
    throw badRequest(`period must be one of: ${EXEC_DIGEST_PERIODS.join(', ')}`);
  }
  const norm = val.trim().toLowerCase();
  if (!EXEC_DIGEST_PERIODS.includes(norm)) {
    throw badRequest(`period must be one of: ${EXEC_DIGEST_PERIODS.join(', ')}`);
  }
  return norm;
}

function parseExecProfile(val) {
  if (isExecBlank(val)) return EXEC_DIGEST_DEFAULT_PROFILE;
  if (typeof val !== 'string') {
    throw badRequest(`profile must be one of: ${EXEC_DIGEST_PROFILES.join(', ')}`);
  }
  const norm = val.trim().toLowerCase();
  if (!EXEC_DIGEST_PROFILES.includes(norm)) {
    throw badRequest(`profile must be one of: ${EXEC_DIGEST_PROFILES.join(', ')}`);
  }
  return norm;
}

function parseExecWorkspace(val) {
  if (isExecBlank(val)) return null;
  if (typeof val !== 'string') throw badRequest('workspace must be a string');
  if (val.length > EXEC_DIGEST_MAX_WORKSPACE_LENGTH) {
    throw badRequest(`workspace must be ${EXEC_DIGEST_MAX_WORKSPACE_LENGTH} characters or fewer`);
  }
  if (EXEC_CONTROL_CHARS_RE.test(val)) {
    throw badRequest('workspace must contain printable characters only');
  }
  const trimmed = val.trim();
  if (!trimmed || trimmed.toLowerCase() === 'all') return null;
  return trimmed;
}

function parseExecMonthlyBudget(val) {
  if (isExecBlank(val)) return null;
  const n =
    typeof val === 'number'
      ? val
      : typeof val === 'string' && /^\s*\d+(?:\.\d+)?\s*$/.test(val)
        ? Number(val)
        : NaN;
  if (!Number.isFinite(n) || n < EXEC_DIGEST_MIN_BUDGET_USD || execRound6(n) <= 0 || n > EXEC_DIGEST_MAX_BUDGET_USD) {
    throw badRequest(
      `monthlyBudgetUsd must be a finite number between ${EXEC_DIGEST_MIN_BUDGET_USD} and ${EXEC_DIGEST_MAX_BUDGET_USD}`
    );
  }
  return execRound6(n);
}

/**
 * Validate & normalize v2.8.0 executive digest options.
 * Throws Error with `statusCode: 400` on invalid input.
 */
export function normalizeExecDigestOptions({ period, profile, workspace, monthlyBudgetUsd } = {}) {
  const normalizedPeriod = parseExecPeriod(period);
  return {
    period: normalizedPeriod,
    periodDays: EXEC_DIGEST_PERIOD_DAYS[normalizedPeriod],
    profile: parseExecProfile(profile),
    workspace: parseExecWorkspace(workspace),
    monthlyBudgetUsd: parseExecMonthlyBudget(monthlyBudgetUsd),
  };
}

/**
 * Validate URLSearchParams for v2.8.0 GET /api/digest executive mode.
 * Strict 4-param allowlist: `period`, `profile`, `workspace`, `monthlyBudgetUsd`.
 * Unknown, duplicate, blank (non-workspace), prototype, or out-of-bounds params throw 400 without reflection.
 */
export function parseExecDigestQuery(searchParams) {
  const raw = Object.create(null);
  for (const name of new Set(searchParams.keys())) {
    if (!EXEC_DIGEST_QUERY_PARAMS.includes(name)) {
      throw badRequest(`unknown query parameter (allowed: ${EXEC_DIGEST_QUERY_PARAMS.join(', ')})`);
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
  return normalizeExecDigestOptions(raw);
}

/* ------------------------------------------------------------------------- */
/* Deterministic Synthetic Multi-Workspace Profiles                          */
/* (balanced -> HEALTHY | bulk-heavy -> ATTENTION | deep-review -> ACTION)   */
/* ------------------------------------------------------------------------- */

/**
 * Generate deterministic synthetic ledger rows across both current and prior periods
 * (`2 * periodDays` total span) for `balanced`, `bulk-heavy`, or `deep-review`.
 */
export function generateSyntheticExecDigestRows(
  profile,
  { period = EXEC_DIGEST_DEFAULT_PERIOD, nowMs = Date.now() } = {}
) {
  const p = EXEC_DIGEST_PERIODS.includes(String(period || '').toLowerCase())
    ? String(period).toLowerCase()
    : EXEC_DIGEST_DEFAULT_PERIOD;
  const periodDays = EXEC_DIGEST_PERIOD_DAYS[p];
  const totalDays = periodDays * 2;
  const rawNow = Number(nowMs);
  const safeNow =
    Number.isFinite(rawNow) && Math.abs(rawNow) <= EXEC_MAX_SAFE_DATE_MS - totalDays * DAY ? rawNow : Date.now();

  if (profile !== 'balanced' && profile !== 'bulk-heavy' && profile !== 'deep-review') {
    return [];
  }

  const rows = [];
  const cloudInRate = DEFAULT_BUDGET.cloudInputPerM / 1e6;
  const cloudOutRate = DEFAULT_BUDGET.cloudOutputPerM / 1e6;
  const estCloud = (inTok, outTok) => execRound6(inTok * cloudInRate + outTok * cloudOutRate);

  const pushRow = (ws, tier, inTok, outTok, costUsd, latencyMs, ts) => {
    if (ts < safeNow - totalDays * DAY || ts > safeNow) return;
    const baseUsd = Math.max(costUsd, estCloud(inTok, outTok));
    rows.push({
      workspace: ws,
      tier,
      inputTokens: inTok,
      outputTokens: outTok,
      actualCostUsd: execRound6(costUsd),
      estimatedCloudCostUsd: execRound6(baseUsd),
      latencyMs,
      status: 'ok',
      fallback: false,
      createdAt: ts,
    });
  };

  if (profile === 'balanced') {
    // Healthy multi-workspace offload (~88% offload current vs ~80% prior), ~$0.12/day (~$3.60/mo vs $10 budget)
    // Complex cloud calls use >= 500 output tokens (never short-output misroutes) & <= 11k chars -> Advisor OPTIMAL, Forecast ON_TRACK, Breaker CLOSED -> HEALTHY
    const wss = ['hq', 'api', 'docs', 'research'];
    for (let d = totalDays - 1; d >= 0; d--) {
      const isCurrent = d < periodDays;
      const dayAnchor = safeNow - d * DAY - 25 * EXEC_MINUTE;
      for (let i = 0; i < 12; i++) {
        const ts = dayAnchor - i * 110 * EXEC_MINUTE;
        const ws = wss[(d + i) % wss.length];
        let tier;
        if (isCurrent) {
          // 8 local, 3 overflow, 1 cloud -> 91.7% offload
          tier = i < 8 ? 'local' : i < 11 ? 'overflow' : 'cloud';
        } else {
          // 7 local, 3 overflow, 2 cloud -> 83.3% offload
          tier = i < 7 ? 'local' : i < 10 ? 'overflow' : 'cloud';
        }
        const inTok = tier === 'overflow' ? 4500 + (i % 3) * 300 : tier === 'cloud' ? 2200 + (i % 3) * 200 : 850 + (i % 4) * 120;
        const outTok = tier === 'cloud' ? 520 + (i % 3) * 60 : tier === 'overflow' ? 320 + (i % 3) * 40 : 160 + (i % 4) * 25;
        const cost = tier === 'local' ? 0 : tier === 'overflow' ? 0.008 : 0.032;
        const lat = tier === 'local' ? 340 + (i % 4) * 35 : tier === 'overflow' ? 780 + (i % 3) * 60 : 1350 + (i % 3) * 90;
        pushRow(ws, tier, inTok, outTok, cost, lat, ts);
      }
    }
    return rows;
  }

  if (profile === 'bulk-heavy') {
    // Moderate optimization opportunity: routine short summaries in 'docs' & 'ops' going to cloud (~$0.24/day -> ~$7.20/mo ON_TRACK/AT_RISK)
    // Advisor flags LOCAL_OFFLOAD_SHORT_CLOUD -> TUNABLE (not UNDER_OPTIMIZED), Breaker stays CLOSED/HALF_OPEN -> ATTENTION!
    const wss = ['docs', 'ops', 'hq', 'api'];
    for (let d = totalDays - 1; d >= 0; d--) {
      const isCurrent = d < periodDays;
      const dayAnchor = safeNow - d * DAY - 25 * EXEC_MINUTE;
      for (let i = 0; i < 12; i++) {
        const ts = dayAnchor - i * 110 * EXEC_MINUTE;
        const ws = wss[(d + i) % wss.length];
        let tier;
        let inTok;
        let outTok;
        let cost;
        if (isCurrent) {
          // 6 local, 2 overflow, 4 cloud (short outputs <= 180 tokens on docs/ops -> Advisor TUNABLE)
          tier = i < 6 ? 'local' : i < 8 ? 'overflow' : 'cloud';
          inTok = tier === 'overflow' ? 4200 : tier === 'cloud' ? 950 + (i % 3) * 150 : 800 + (i % 3) * 100;
          outTok = tier === 'cloud' ? 140 + (i % 3) * 20 : tier === 'overflow' ? 260 : 150 + (i % 3) * 20;
          cost = tier === 'local' ? 0 : tier === 'overflow' ? 0.012 : 0.048;
        } else {
          // Prior period: healthier 8 local, 2 overflow, 2 cloud -> docs/ops drifting mildly
          tier = i < 8 ? 'local' : i < 10 ? 'overflow' : 'cloud';
          inTok = tier === 'overflow' ? 4200 : tier === 'cloud' ? 1800 : 800 + (i % 3) * 100;
          outTok = tier === 'cloud' ? 420 : tier === 'overflow' ? 260 : 150 + (i % 3) * 20;
          cost = tier === 'local' ? 0 : tier === 'overflow' ? 0.012 : 0.045;
        }
        const lat = tier === 'local' ? 380 + (i % 4) * 40 : tier === 'overflow' ? 880 + (i % 3) * 70 : 1680 + (i % 3) * 120;
        pushRow(ws, tier, inTok, outTok, cost, lat, ts);
      }
    }
    return rows;
  }

  // profile === 'deep-review'
  // Heavy cloud spend surge + runaway retry burst in 'billing' + large-context cloud misroutes -> OVER_BUDGET + OPEN -> ACTION_REQUIRED!
  const wss = ['billing', 'research', 'api', 'hq'];
  for (let d = totalDays - 1; d >= 0; d--) {
    const isCurrent = d < periodDays;
    const dayAnchor = safeNow - d * DAY - 30 * EXEC_MINUTE;
    for (let i = 0; i < 12; i++) {
      const ts = dayAnchor - i * 105 * EXEC_MINUTE;
      const ws = wss[(d + i) % wss.length];
      if (isCurrent) {
        // 3 local, 2 overflow, 7 cloud (heavy spend ~$0.92/day -> ~$27.60/mo OVER_BUDGET)
        const tier = i < 3 ? 'local' : i < 5 ? 'overflow' : 'cloud';
        const isLargeCtx = tier === 'cloud' && i % 2 === 0;
        const inTok = isLargeCtx ? 6500 : tier === 'cloud' ? 1200 : tier === 'overflow' ? 4800 : 900;
        const outTok = isLargeCtx ? 680 : tier === 'cloud' ? 180 : 220;
        const cost = tier === 'local' ? 0 : tier === 'overflow' ? 0.025 : isLargeCtx ? 0.16 : 0.09;
        const lat = tier === 'local' ? 420 : tier === 'overflow' ? 1100 : 2450 + (i % 3) * 200;
        pushRow(ws, tier, inTok, outTok, cost, lat, ts);
      } else {
        // Prior period: steady modest spend (~$0.22/day)
        const tier = i < 7 ? 'local' : i < 10 ? 'overflow' : 'cloud';
        const inTok = tier === 'overflow' ? 4200 : 1000;
        const outTok = tier === 'cloud' ? 420 : 190;
        const cost = tier === 'local' ? 0 : tier === 'overflow' ? 0.02 : 0.08;
        const lat = tier === 'local' ? 350 : tier === 'overflow' ? 850 : 1500;
        pushRow(ws, tier, inTok, outTok, cost, lat, ts);
      }
    }
  }
  // Inject 12-request rapid cloud retry burst in 'billing' within 3 minutes (triggers OPEN circuit breaker!)
  const burstStart = safeNow - 5 * EXEC_MINUTE;
  for (let i = 0; i < 12; i++) {
    const ts = burstStart + i * 14_000;
    pushRow('billing', 'cloud', 5800 + i * 250, 950 + i * 90, 0.45, 2900 + i * 70, ts);
  }
  return rows;
}

/* ------------------------------------------------------------------------- */
/* Core Pure Computation Engine                                              */
/* ------------------------------------------------------------------------- */

function normalizeExecRow(row, pricing) {
  if (!row || typeof row !== 'object') return null;
  const rawTs = row.createdAt ?? row.created_at;
  const ts = typeof rawTs === 'number' ? rawTs : Date.parse(rawTs);
  if (!Number.isFinite(ts)) return null;

  const rawTier = String(row.tier ?? '').trim().toLowerCase();
  if (!Object.hasOwn(EXEC_TIER_ALIASES, rawTier)) return null;
  const tier = EXEC_TIER_ALIASES[rawTier];

  const workspace = sanitizeExecLabel(row.workspace || 'default', EXEC_DIGEST_MAX_WORKSPACE_LENGTH, 'default');
  const inputTokens = Math.round(execSafeNonNeg(row.inputTokens ?? row.input_tokens_est, EXEC_MAX_ENTRY_TOKENS));
  const outputTokens = Math.round(execSafeNonNeg(row.outputTokens ?? row.output_tokens_est, EXEC_MAX_ENTRY_TOKENS));
  const actualCostUsd = execRound6(execSafeNonNeg(row.actualCostUsd ?? row.actual_cost_usd, EXEC_MAX_ENTRY_COST_USD));

  const rawEst = row.estimatedCloudCostUsd ?? row.estimated_cloud_cost_usd;
  let estimatedCloudCostUsd = execRound6(execSafeNonNeg(rawEst, EXEC_MAX_ENTRY_COST_USD));
  if (estimatedCloudCostUsd <= 0 && (inputTokens > 0 || outputTokens > 0 || actualCostUsd > 0)) {
    const derived =
      (inputTokens * execSafeNonNeg(pricing.cloudInputPerM, 1e6)) / 1e6 +
      (outputTokens * execSafeNonNeg(pricing.cloudOutputPerM, 1e6)) / 1e6;
    estimatedCloudCostUsd = execRound6(Math.min(EXEC_MAX_ENTRY_COST_USD, Math.max(actualCostUsd, derived)));
  }

  const rawLat = row.latencyMs ?? row.latency_ms;
  const latNum =
    rawLat === null || rawLat === undefined || rawLat === '' || typeof rawLat === 'boolean' ? NaN : Number(rawLat);
  const latencyMs =
    Number.isFinite(latNum) && latNum >= 0 ? execRound2(Math.min(EXEC_MAX_ENTRY_LATENCY_MS, latNum)) : null;

  return {
    workspace,
    tier,
    inputTokens,
    outputTokens,
    actualCostUsd,
    estimatedCloudCostUsd,
    latencyMs,
    ts,
    createdAt: new Date(ts).toISOString(),
  };
}

function emptyExecAcc() {
  return {
    requests: 0,
    local: 0,
    overflow: 0,
    cloud: 0,
    spendUsd: 0,
    cloudBaselineUsd: 0,
    inputTokens: 0,
    outputTokens: 0,
    latSum: 0,
    latN: 0,
  };
}

function addExecAcc(acc, r) {
  acc.requests += 1;
  if (r.tier === 'local') acc.local += 1;
  else if (r.tier === 'overflow') acc.overflow += 1;
  else acc.cloud += 1;
  acc.spendUsd = Math.min(EXEC_MAX_TOTAL_COST_USD, acc.spendUsd + r.actualCostUsd);
  acc.cloudBaselineUsd = Math.min(EXEC_MAX_TOTAL_COST_USD, acc.cloudBaselineUsd + r.estimatedCloudCostUsd);
  acc.inputTokens = Math.min(EXEC_MAX_TOTAL_TOKENS, acc.inputTokens + r.inputTokens);
  acc.outputTokens = Math.min(EXEC_MAX_TOTAL_TOKENS, acc.outputTokens + r.outputTokens);
  if (r.latencyMs !== null) {
    acc.latSum += r.latencyMs;
    acc.latN += 1;
  }
}

function finalizeExecAcc(acc) {
  const spendUsd = execRound6(acc.spendUsd);
  const cloudBaselineUsd = execRound6(acc.cloudBaselineUsd);
  const savingsUsd = execRound6(Math.max(0, cloudBaselineUsd - spendUsd));
  const offloadCount = acc.local + acc.overflow;
  return {
    requests: acc.requests,
    localRequests: acc.local,
    overflowRequests: acc.overflow,
    cloudRequests: acc.cloud,
    spendUsd,
    cloudBaselineUsd,
    savingsUsd,
    offloadRatePct: execPct(offloadCount, acc.requests),
    localSharePct: execPct(acc.local, acc.requests),
    inputTokens: Math.round(acc.inputTokens),
    outputTokens: Math.round(acc.outputTokens),
    tokenVolume: Math.round(Math.min(EXEC_MAX_TOTAL_TOKENS, acc.inputTokens + acc.outputTokens)),
    avgLatencyMs: acc.latN > 0 ? execRound2(acc.latSum / acc.latN) : null,
    latencySamples: acc.latN,
  };
}

function popDelta(cur, prev, roundFn = execRound6) {
  const c = execFiniteNum(cur);
  const p = execFiniteNum(prev);
  const delta = roundFn(c - p);
  const deltaPct = p > 0 ? execRound2(Math.max(-1e6, Math.min(1e6, ((c - p) / p) * 100))) : null;
  return { current: roundFn(c), prior: roundFn(p), delta, deltaPct };
}

function dominantTierOf(acc, fallbackAcc) {
  const src = acc.requests > 0 ? acc : fallbackAcc;
  if (!src || src.requests === 0) return 'local';
  if (src.cloud >= src.overflow && src.cloud >= src.local) return 'cloud';
  if (src.overflow >= src.local) return 'overflow';
  return 'local';
}

function workspaceTrendOf(cur, prev, spendDeltaPct, offloadDeltaPp) {
  if (prev.requests === 0) {
    if (cur.requests > 0 && cur.spendUsd > 0 && cur.offloadRatePct < 50) return 'DRIFTING';
    return 'STEADY';
  }
  if (cur.requests === 0) return 'STEADY';
  if (
    offloadDeltaPp >= 5 ||
    (prev.spendUsd >= 0.05 && spendDeltaPct !== null && spendDeltaPct <= -10 && offloadDeltaPp >= -2)
  ) {
    return 'IMPROVING';
  }
  if (
    offloadDeltaPp <= -5 ||
    (prev.spendUsd >= 0.05 && spendDeltaPct !== null && spendDeltaPct >= 20) ||
    (prev.spendUsd === 0 && cur.spendUsd >= 0.1)
  ) {
    return 'DRIFTING';
  }
  return 'STEADY';
}

/**
 * Pure, deterministic Multi-Workspace Executive Digest & Quota-Pacing Rollup.
 * Synthesizes Period-over-Period scorecard, capped workspace leaderboard, and unified health
 * from Forecast, Policy Advisor, and Anomaly Circuit-Breaker engines.
 */
export function computeExecutiveDigest({
  rows = [],
  period = EXEC_DIGEST_DEFAULT_PERIOD,
  profile = EXEC_DIGEST_DEFAULT_PROFILE,
  workspace = null,
  monthlyBudgetUsd = null,
  budget = null,
  routingRules = null,
  nowMs = Date.now(),
  truncated = false,
  appVersion = '',
} = {}) {
  const opts = normalizeExecDigestOptions({ period, profile, workspace, monthlyBudgetUsd });
  const totalLookbackDays = opts.periodDays * 2;
  const rawNow = Number(nowMs);
  const nowTs =
    Number.isFinite(rawNow) && Math.abs(rawNow) <= EXEC_MAX_SAFE_DATE_MS - totalLookbackDays * DAY
      ? rawNow
      : Date.now();

  const currentStart = nowTs - opts.periodDays * DAY;
  const priorStart = nowTs - totalLookbackDays * DAY;

  const rawConfiguredMonthly = budget && typeof budget === 'object' ? Number(budget.monthlyCapUsd) : NaN;
  const configuredMonthly =
    Number.isFinite(rawConfiguredMonthly) && rawConfiguredMonthly > 0
      ? Math.max(EXEC_DIGEST_MIN_BUDGET_USD, Math.min(EXEC_DIGEST_MAX_BUDGET_USD, rawConfiguredMonthly))
      : DEFAULT_BUDGET.monthlyCapUsd;
  const effectiveMonthlyBudgetUsd = execRound6(opts.monthlyBudgetUsd ?? configuredMonthly);

  const clampedBudget = {
    ...DEFAULT_BUDGET,
    ...(budget && typeof budget === 'object' ? budget : {}),
    monthlyCapUsd: effectiveMonthlyBudgetUsd,
  };

  const rawRows =
    opts.profile === 'ledger'
      ? Array.isArray(rows)
        ? rows
        : []
      : generateSyntheticExecDigestRows(opts.profile, { period: opts.period, nowMs: nowTs });

  const allWindowRows = [];
  const currentRows = [];
  const priorRows = [];
  const wsMap = Object.create(null);
  let wasTruncated = Boolean(truncated);

  for (const r of rawRows) {
    const item = normalizeExecRow(r, clampedBudget);
    if (!item) continue;
    if (item.ts < priorStart || item.ts > nowTs) continue;
    if (opts.workspace && item.workspace.toLowerCase() !== opts.workspace.toLowerCase()) continue;

    if (allWindowRows.length >= EXEC_DIGEST_MAX_ROWS) {
      wasTruncated = true;
      break;
    }
    allWindowRows.push(item);
    if (item.ts >= currentStart) {
      currentRows.push(item);
    } else {
      priorRows.push(item);
    }
  }

  // Canonical sort for deterministic downstream math and wsMap accumulation
  const cmpExecRow = (a, b) =>
    a.ts - b.ts ||
    cmpStr(a.workspace, b.workspace) ||
    cmpStr(a.tier, b.tier) ||
    a.actualCostUsd - b.actualCostUsd ||
    a.estimatedCloudCostUsd - b.estimatedCloudCostUsd ||
    a.inputTokens - b.inputTokens ||
    a.outputTokens - b.outputTokens ||
    (a.latencyMs ?? -1) - (b.latencyMs ?? -1);
  allWindowRows.sort(cmpExecRow);
  currentRows.sort(cmpExecRow);
  priorRows.sort(cmpExecRow);

  const curAcc = emptyExecAcc();
  const prevAcc = emptyExecAcc();
  for (const r of currentRows) {
    addExecAcc(curAcc, r);
    if (!Object.hasOwn(wsMap, r.workspace)) {
      wsMap[r.workspace] = { current: emptyExecAcc(), prior: emptyExecAcc() };
    }
    addExecAcc(wsMap[r.workspace].current, r);
  }
  for (const r of priorRows) {
    addExecAcc(prevAcc, r);
    if (!Object.hasOwn(wsMap, r.workspace)) {
      wsMap[r.workspace] = { current: emptyExecAcc(), prior: emptyExecAcc() };
    }
    addExecAcc(wsMap[r.workspace].prior, r);
  }

  const currentSummary = finalizeExecAcc(curAcc);
  const priorSummary = finalizeExecAcc(prevAcc);

  const latencyDelta =
    currentSummary.avgLatencyMs !== null && priorSummary.avgLatencyMs !== null
      ? popDelta(currentSummary.avgLatencyMs, priorSummary.avgLatencyMs, execRound2)
      : {
          current: currentSummary.avgLatencyMs,
          prior: priorSummary.avgLatencyMs,
          delta: null,
          deltaPct: null,
        };

  const deltas = {
    spendUsd: popDelta(currentSummary.spendUsd, priorSummary.spendUsd, execRound6),
    savingsUsd: popDelta(currentSummary.savingsUsd, priorSummary.savingsUsd, execRound6),
    offloadRatePct: {
      current: currentSummary.offloadRatePct,
      prior: priorSummary.offloadRatePct,
      deltaPp: execRound2(currentSummary.offloadRatePct - priorSummary.offloadRatePct),
    },
    requests: popDelta(currentSummary.requests, priorSummary.requests, (v) => Math.round(execFiniteNum(v))),
    tokenVolume: popDelta(currentSummary.tokenVolume, priorSummary.tokenVolume, (v) => Math.round(execFiniteNum(v))),
    avgLatencyMs: latencyDelta,
  };

  // Multi-Workspace Leaderboard (sorted by spend DESC, savings DESC, requests DESC, workspace ASC; capped at 50)
  const allWorkspaces = Object.keys(wsMap).map((wsName) => {
    const pair = wsMap[wsName];
    const cur = finalizeExecAcc(pair.current);
    const prev = finalizeExecAcc(pair.prior);
    const spendDelta = popDelta(cur.spendUsd, prev.spendUsd, execRound6);
    const offloadDeltaPp = execRound2(cur.offloadRatePct - prev.offloadRatePct);
    const trend = workspaceTrendOf(cur, prev, spendDelta.deltaPct, offloadDeltaPp);
    return {
      workspace: wsName,
      requests: cur.requests,
      priorRequests: prev.requests,
      spendUsd: cur.spendUsd,
      priorSpendUsd: prev.spendUsd,
      spendDeltaUsd: spendDelta.delta,
      spendDeltaPct: spendDelta.deltaPct,
      cloudBaselineUsd: cur.cloudBaselineUsd,
      savingsUsd: cur.savingsUsd,
      priorSavingsUsd: prev.savingsUsd,
      offloadRatePct: cur.offloadRatePct,
      priorOffloadRatePct: prev.offloadRatePct,
      offloadDeltaPp,
      localSharePct: cur.localSharePct,
      tokenVolume: cur.tokenVolume,
      avgLatencyMs: cur.avgLatencyMs,
      dominantTier: dominantTierOf(pair.current, pair.prior),
      tierCounts: {
        local: cur.localRequests,
        overflow: cur.overflowRequests,
        cloud: cur.cloudRequests,
      },
      trend,
    };
  });

  allWorkspaces.sort(
    (a, b) =>
      b.spendUsd - a.spendUsd ||
      b.savingsUsd - a.savingsUsd ||
      b.requests - a.requests ||
      cmpStr(a.workspace, b.workspace)
  );
  const totalWorkspaces = allWorkspaces.length;
  const workspacesTruncated = totalWorkspaces > EXEC_DIGEST_MAX_WORKSPACES;
  const workspaces = allWorkspaces.slice(0, EXEC_DIGEST_MAX_WORKSPACES);

  // Unified Executive Health Synthesis across Forecast, Policy Advisor, and Anomaly Circuit-Breaker.
  // Pass workspace: null because currentRows/allWindowRows are already case-insensitively filtered above.
  const forecastReport = computeBudgetForecast({
    rows: currentRows,
    days: opts.periodDays,
    workspace: null,
    monthlyBudgetUsd: effectiveMonthlyBudgetUsd,
    budget: clampedBudget,
    nowMs: nowTs,
  });

  const advisorReport = computePolicyAdvice({
    rows: currentRows,
    days: opts.periodDays,
    profile: 'ledger',
    workspace: null,
    monthlyBudgetUsd: effectiveMonthlyBudgetUsd,
    budget: clampedBudget,
    routingRules: routingRules || DEFAULT_ROUTING_RULES,
    nowMs: nowTs,
  });

  const anomalyReport = computeSpendAnomalies({
    rows: allWindowRows,
    days: Math.min(90, totalLookbackDays),
    profile: 'ledger',
    workspace: null,
    monthlyBudgetUsd: effectiveMonthlyBudgetUsd,
    budget: clampedBudget,
    nowMs: nowTs,
  });

  const forecastStatus =
    forecastReport && typeof forecastReport.status === 'string' ? forecastReport.status : 'ON_TRACK';
  const advisorGrade = advisorReport && typeof advisorReport.grade === 'string' ? advisorReport.grade : 'OPTIMAL';
  const breakerStatus =
    anomalyReport && anomalyReport.circuitBreaker && typeof anomalyReport.circuitBreaker.status === 'string'
      ? anomalyReport.circuitBreaker.status
      : 'CLOSED';

  const driftingHotspots = workspaces.filter((w) => w.trend === 'DRIFTING' && w.spendUsd >= 0.25);

  const executiveStatus =
    forecastStatus === 'OVER_BUDGET' || breakerStatus === 'OPEN' || advisorGrade === 'UNDER_OPTIMIZED'
      ? 'ACTION_REQUIRED'
      : forecastStatus === 'AT_RISK' ||
          breakerStatus === 'HALF_OPEN' ||
          advisorGrade === 'TUNABLE' ||
          driftingHotspots.length > 0
        ? 'ATTENTION'
        : 'HEALTHY';

  const healthSynthesis = {
    forecast: {
      status: forecastStatus,
      monthlyBudgetUsd: effectiveMonthlyBudgetUsd,
      projectedMonthEndUsd: execRound6(
        forecastReport && forecastReport.budget ? forecastReport.budget.projectedMonthEndSpendUsd : 0
      ),
      projected30dUsd: execRound6(
        forecastReport && forecastReport.projections && forecastReport.projections['30d']
          ? forecastReport.projections['30d'].spendUsd
          : 0
      ),
      budgetUtilizationPct: execRound2(
        forecastReport && forecastReport.budget ? forecastReport.budget.projectedUtilizationPct : 0
      ),
      daysUntilExhaustion:
        forecastReport && forecastReport.budget && forecastReport.budget.daysUntilExhaustion !== undefined
          ? forecastReport.budget.daysUntilExhaustion
          : null,
    },
    advisor: {
      grade: advisorGrade,
      healthScore: Math.max(0, Math.min(100, Math.round(execFiniteNum(advisorReport && advisorReport.healthScore)))),
      projectedMonthlySavingsUsd: execRound6(
        advisorReport && advisorReport.projected ? advisorReport.projected.monthlySavingsUsd : 0
      ),
      cloudQuotaSavedPct: execRound2(
        advisorReport && advisorReport.projected ? advisorReport.projected.cloudQuotaSavedPct : 0
      ),
      recommendationCount: Array.isArray(advisorReport && advisorReport.recommendations)
        ? advisorReport.recommendations.length
        : 0,
    },
    anomalies: {
      status: breakerStatus,
      riskScore: Math.max(
        0,
        Math.min(
          100,
          Math.round(execFiniteNum(anomalyReport && anomalyReport.circuitBreaker && anomalyReport.circuitBreaker.riskScore))
        )
      ),
      throttleRecommended: Boolean(
        anomalyReport && anomalyReport.circuitBreaker && anomalyReport.circuitBreaker.throttleRecommended
      ),
      counts:
        (anomalyReport && anomalyReport.circuitBreaker && anomalyReport.circuitBreaker.counts) || {
          total: 0,
          critical: 0,
          high: 0,
          medium: 0,
          low: 0,
        },
    },
  };

  // Top 5 prioritized executive action items
  const rawActions = [];
  const seenActionIds = new Set();
  const pushAction = (a) => {
    if (!a || seenActionIds.has(a.id)) return;
    seenActionIds.add(a.id);
    rawActions.push(a);
  };

  const anomalyList = Array.isArray(anomalyReport && anomalyReport.anomalies) ? anomalyReport.anomalies : [];
  for (const a of anomalyList.slice(0, 3)) {
    if (!a || typeof a !== 'object') continue;
    pushAction({
      id: `ANOMALY:${cleanSecretSafe(a.code || 'UNKNOWN')}:${execHashTag(a.id || a.workspace || '')}`,
      priority: Object.hasOwn(EXEC_PRIORITY_RANK, a.severity) ? a.severity : 'MEDIUM',
      source: 'anomalies',
      title: cleanSecretSafe(a.title || `Anomaly ${a.code}`),
      detail: cleanSecretSafe(a.remediation || a.detail || ''),
      impact: `Circuit ${breakerStatus} · Risk ${healthSynthesis.anomalies.riskScore}/100`,
    });
  }

  if (forecastStatus === 'OVER_BUDGET' || forecastStatus === 'AT_RISK') {
    pushAction({
      id: `FORECAST:${forecastStatus}`,
      priority: forecastStatus === 'OVER_BUDGET' ? 'CRITICAL' : 'HIGH',
      source: 'forecast',
      title:
        forecastStatus === 'OVER_BUDGET'
          ? `Projected month-end spend ($${healthSynthesis.forecast.projectedMonthEndUsd.toFixed(2)}) exceeds $${effectiveMonthlyBudgetUsd.toFixed(2)} budget`
          : `Projected month-end spend ($${healthSynthesis.forecast.projectedMonthEndUsd.toFixed(2)}) is at ${healthSynthesis.forecast.budgetUtilizationPct.toFixed(1)}% of monthly budget`,
      detail:
        'Shift routine summaries, drafts, and parsing to free Tier 1 local or low-cost Tier 2 overflow to stay inside monthly quota.',
      impact:
        healthSynthesis.forecast.daysUntilExhaustion !== null
          ? `Budget exhaustion in ~${healthSynthesis.forecast.daysUntilExhaustion}d`
          : `${healthSynthesis.forecast.budgetUtilizationPct.toFixed(1)}% utilization`,
    });
  }

  const advisorRecs = Array.isArray(advisorReport && advisorReport.recommendations) ? advisorReport.recommendations : [];
  for (const rec of advisorRecs.slice(0, 2)) {
    if (!rec || typeof rec !== 'object') continue;
    const prio = rec.severity === 'HIGH' ? 'HIGH' : rec.severity === 'MEDIUM' ? 'MEDIUM' : 'LOW';
    pushAction({
      id: `ADVISOR:${cleanSecretSafe(rec.id || 'REC')}`,
      priority: prio,
      source: 'advisor',
      title: cleanSecretSafe(rec.title || 'Optimize routing thresholds'),
      detail: cleanSecretSafe(rec.action || rec.summary || ''),
      impact: `Est. save $${execRound2(rec.monthlySavingsUsd).toFixed(2)}/mo · ${execRound2(rec.cloudQuotaSavedPct).toFixed(1)}% cloud quota`,
    });
  }

  for (const ws of driftingHotspots.slice(0, 2)) {
    pushAction({
      id: `WORKSPACE_DRIFT:${execHashTag(ws.workspace)}`,
      priority: ws.spendUsd >= 2 ? 'HIGH' : 'MEDIUM',
      source: 'workspace',
      title: `Workspace "${ws.workspace}" drifting (${ws.offloadDeltaPp <= 0 ? `${ws.offloadDeltaPp.toFixed(1)}pp offload` : `+$${ws.spendDeltaUsd.toFixed(2)} spend`})`,
      detail: `Audit routing rules for "${ws.workspace}" (dominant tier: ${ws.dominantTier}, offload ${ws.offloadRatePct.toFixed(1)}%) and enable local-first caps.`,
      impact: `Spend $${ws.spendUsd.toFixed(4)} (${ws.spendDeltaPct !== null ? `${ws.spendDeltaPct >= 0 ? '+' : ''}${ws.spendDeltaPct.toFixed(1)}% PoP` : 'new'})`,
    });
  }

  if (rawActions.length === 0) {
    pushAction({
      id: currentSummary.requests === 0 ? 'DIGEST:NO_DATA' : 'DIGEST:HEALTHY',
      priority: 'LOW',
      source: 'digest',
      title:
        currentSummary.requests === 0
          ? 'No ledger activity in this period window'
          : 'Multi-workspace routing & quota pacing are healthy',
      detail:
        currentSummary.requests === 0
          ? 'Log usage via POST /api/ledger or preview with --profile balanced|bulk-heavy|deep-review.'
          : `Maintained ${currentSummary.offloadRatePct.toFixed(1)}% non-cloud offload and saved $${currentSummary.savingsUsd.toFixed(4)} vs primary cloud baseline.`,
      impact: `Status ${executiveStatus}`,
    });
  }

  rawActions.sort(
    (a, b) => (EXEC_PRIORITY_RANK[a.priority] ?? 9) - (EXEC_PRIORITY_RANK[b.priority] ?? 9) || cmpStr(a.id, b.id)
  );
  const actionItems = rawActions.slice(0, EXEC_DIGEST_MAX_ACTIONS);

  return {
    format: EXEC_DIGEST_FORMAT,
    schemaVersion: EXEC_DIGEST_SCHEMA_VERSION,
    generatedAt: new Date(nowTs).toISOString(),
    appVersion: cleanSecretSafe(appVersion || ''),
    period: opts.period,
    periodDays: opts.periodDays,
    profile: opts.profile,
    workspace: opts.workspace ? sanitizeExecLabel(opts.workspace, EXEC_DIGEST_MAX_WORKSPACE_LENGTH, 'all') : 'all',
    window: {
      currentStart: new Date(currentStart).toISOString(),
      currentEnd: new Date(nowTs).toISOString(),
      priorStart: new Date(priorStart).toISOString(),
      priorEnd: new Date(currentStart).toISOString(),
    },
    monthlyBudgetUsd: effectiveMonthlyBudgetUsd,
    truncated: wasTruncated,
    executiveStatus,
    advice: EXEC_STATUS_ADVICE[executiveStatus],
    scorecard: {
      current: currentSummary,
      prior: priorSummary,
      deltas,
    },
    healthSynthesis,
    workspaces,
    totalWorkspaces,
    workspacesTruncated,
    actionItems,
  };
}

/* ------------------------------------------------------------------------- */
/* Read-Only SQLite & Hub Loaders for v2.8.0 Executive Digest                */
/* ------------------------------------------------------------------------- */

function readExecSettingsFromSqlite(db) {
  let budget = { ...DEFAULT_BUDGET };
  let routingRules = { ...DEFAULT_ROUTING_RULES };
  const isNumericSetting = (v) => typeof v === 'number' || (typeof v === 'string' && v.trim() !== '');
  try {
    const bRow = db.prepare("SELECT value_json FROM settings WHERE key = 'budget'").get();
    if (bRow && typeof bRow.value_json === 'string') {
      const parsed = JSON.parse(bRow.value_json);
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        for (const k of ['overflowInputPerM', 'overflowOutputPerM', 'cloudInputPerM', 'cloudOutputPerM', 'dailyCapUsd', 'monthlyCapUsd']) {
          if (Object.hasOwn(parsed, k) && isNumericSetting(parsed[k])) {
            const num = Number(parsed[k]);
            if (Number.isFinite(num) && num >= 0) {
              budget[k] = k === 'monthlyCapUsd' ? Math.min(EXEC_DIGEST_MAX_BUDGET_USD, num) : num;
            }
          }
        }
      }
    }
  } catch {
    // Minimal SQLite schema without settings table — use defaults
  }
  try {
    const rRow = db.prepare("SELECT value_json FROM settings WHERE key = 'routing_rules'").get();
    if (rRow && typeof rRow.value_json === 'string') {
      const parsed = JSON.parse(rRow.value_json);
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        for (const k of ['longContextChars', 'localMaxChars', 'localMaxOutputTokens', 'cloudReservePct', 'charsPerToken']) {
          if (Object.hasOwn(parsed, k) && isNumericSetting(parsed[k])) {
            const num = Number(parsed[k]);
            if (Number.isFinite(num) && num >= 0) {
              routingRules[k] = num;
            }
          }
        }
      }
    }
  } catch {
    // Use defaults
  }
  return { budget, routingRules };
}

function readExecFromSqlite(db, sinceIso, untilIso, { readRows = true } = {}) {
  let prevQueryOnly = 0;
  try {
    const row = db.prepare('PRAGMA query_only;').get();
    prevQueryOnly = Number(row && (row.query_only ?? Object.values(row)[0])) || 0;
  } catch {
    prevQueryOnly = 0;
  }
  db.exec('PRAGMA query_only = ON;');
  try {
    const settings = readExecSettingsFromSqlite(db);
    if (!readRows) return { rows: [], truncated: false, ...settings };

    let raw = [];
    try {
      const cols = new Set(db.prepare('PRAGMA table_info(savings_ledger);').all().map((c) => c.name));
      const hasEst = cols.has('estimated_cloud_cost_usd');
      const hasLat = cols.has('latency_ms');
      const selCols = [
        'workspace',
        'tier',
        'input_tokens_est',
        'output_tokens_est',
        'actual_cost_usd',
        hasEst ? 'estimated_cloud_cost_usd' : '0 AS estimated_cloud_cost_usd',
        hasLat ? 'latency_ms' : 'NULL AS latency_ms',
        'created_at',
      ].join(', ');
      raw = db
        .prepare(
          `SELECT ${selCols} FROM savings_ledger WHERE created_at >= ? AND created_at <= ?
           ORDER BY created_at DESC, id DESC LIMIT ?`
        )
        .all(sinceIso, untilIso, EXEC_DIGEST_MAX_ROWS + 1);
    } catch {
      raw = [];
    }
    const truncated = raw.length > EXEC_DIGEST_MAX_ROWS;
    const rows = raw
      .slice(0, EXEC_DIGEST_MAX_ROWS)
      .reverse()
      .map((r) => ({
        workspace: r.workspace,
        tier: r.tier,
        inputTokens: Number(r.input_tokens_est || 0),
        outputTokens: Number(r.output_tokens_est || 0),
        actualCostUsd: Number(r.actual_cost_usd || 0),
        estimatedCloudCostUsd: Number(r.estimated_cloud_cost_usd || 0),
        latencyMs: r.latency_ms === null || r.latency_ms === undefined ? null : Number(r.latency_ms),
        createdAt: r.created_at,
      }));
    return { rows, truncated, ...settings };
  } finally {
    if (!prevQueryOnly) {
      try {
        db.exec('PRAGMA query_only = OFF;');
      } catch {
        // Ignore if database was opened with { readOnly: true }
      }
    }
  }
}

function loadExecDigestSource(source, opts, now) {
  const lookbackDays = opts.periodDays * 2;
  const fromHub = (hub) => ({
    budget: hub && typeof hub.getBudget === 'function' ? hub.getBudget() : null,
    routingRules: hub && typeof hub.getRoutingRules === 'function' ? hub.getRoutingRules() : null,
  });

  if (opts.profile !== 'ledger') {
    if (source && typeof source.getBudget === 'function') {
      return { rows: [], nowMs: now(), truncated: false, ...fromHub(source) };
    }
    if (source && typeof source.prepare === 'function') {
      return { rows: [], nowMs: now(), truncated: false, ...readExecFromSqlite(source, '', '', { readRows: false }) };
    }
    if (typeof source === 'string' && source.trim()) {
      const db = new DatabaseSync(source.trim(), { readOnly: true });
      try {
        return { rows: [], nowMs: now(), truncated: false, ...readExecFromSqlite(db, '', '', { readRows: false }) };
      } finally {
        db.close();
      }
    }
    return { rows: [], nowMs: now(), truncated: false, budget: null, routingRules: null };
  }

  if (source && typeof source.getLedgerCompareRows === 'function') {
    const snap = source.getLedgerCompareRows({ days: lookbackDays, limit: EXEC_DIGEST_MAX_ROWS });
    const meta = fromHub(source);
    return {
      rows: snap.rows,
      nowMs: snap.nowMs,
      truncated: snap.truncated,
      budget: meta.budget || snap.pricing || null,
      routingRules: meta.routingRules,
    };
  }

  if (source && typeof source.prepare === 'function') {
    const nowMs = now();
    const sinceIso = new Date(nowMs - lookbackDays * DAY).toISOString();
    const untilIso = new Date(nowMs).toISOString();
    return { nowMs, ...readExecFromSqlite(source, sinceIso, untilIso) };
  }

  if (typeof source === 'string' && source.trim()) {
    const nowMs = now();
    const sinceIso = new Date(nowMs - lookbackDays * DAY).toISOString();
    const untilIso = new Date(nowMs).toISOString();
    const db = new DatabaseSync(source.trim(), { readOnly: true });
    try {
      return { nowMs, ...readExecFromSqlite(db, sinceIso, untilIso) };
    } finally {
      db.close();
    }
  }

  throw new Error('Executive digest ledger scan requires an AgentRelay hub, a SQLite database, or a SQLite path');
}

/**
 * Build the v2.8.0 Multi-Workspace Executive Digest against an AgentRelay hub,
 * raw SQLite DatabaseSync, SQLite file path (opened read-only), or `null` (for synthetic profiles).
 */
export function buildExecutiveDigest(source, options = {}, { now = () => Date.now() } = {}) {
  const opts = normalizeExecDigestOptions(options);
  const { appVersion = '' } = options || {};
  const loaded = loadExecDigestSource(source, opts, now);
  return computeExecutiveDigest({
    period: opts.period,
    profile: opts.profile,
    workspace: opts.workspace,
    monthlyBudgetUsd: opts.monthlyBudgetUsd,
    rows: loaded.rows,
    nowMs: loaded.nowMs,
    truncated: loaded.truncated,
    budget: loaded.budget,
    routingRules: loaded.routingRules,
    appVersion,
  });
}

/* ------------------------------------------------------------------------- */
/* Renderers: Text, Markdown, Read-Only Webhook Payload, Standalone HTML     */
/* ------------------------------------------------------------------------- */

const execUsd = (n, dp = 4) => {
  const v = execFiniteNum(n);
  return `${v < 0 ? '-' : ''}$${Math.abs(v).toFixed(dp)}`;
};
const execPctStr = (n) => `${execRound2(n).toFixed(1)}%`;
const execPpStr = (n) => {
  const v = execRound2(n);
  return `${v >= 0 ? '+' : ''}${v.toFixed(1)}pp`;
};
const execDeltaPctStr = (n) => {
  if (n === null || n === undefined) return 'n/a';
  const v = execRound2(n);
  return `${v >= 0 ? '+' : ''}${v.toFixed(1)}%`;
};
const execMsStr = (n) => (n === null || n === undefined ? 'n/a' : `${Math.round(execFiniteNum(n))} ms`);
const execSafeText = (s) => cleanSecretSafe(s);
const execMd = (s) =>
  cleanSecretSafe(s)
    .replace(/[\r\n\t]+/g, ' ')
    .replace(/([\\|`*_[\]<>])/g, '\\$1');
const execSafeCode = (s) => execSafeText(s).replace(/[\r\n\t`|]+/g, '');

export function formatDigestText(report) {
  const r = report && typeof report === 'object' ? report : computeExecutiveDigest();
  const sc = r.scorecard && typeof r.scorecard === 'object' ? r.scorecard : {};
  const cur = sc.current && typeof sc.current === 'object' ? sc.current : {};
  const dlt = sc.deltas && typeof sc.deltas === 'object' ? sc.deltas : {};
  const hs = r.healthSynthesis && typeof r.healthSynthesis === 'object' ? r.healthSynthesis : {};
  const fc = hs.forecast && typeof hs.forecast === 'object' ? hs.forecast : {};
  const adv = hs.advisor && typeof hs.advisor === 'object' ? hs.advisor : {};
  const ano = hs.anomalies && typeof hs.anomalies === 'object' ? hs.anomalies : {};
  const wss = Array.isArray(r.workspaces) ? r.workspaces : [];
  const actions = Array.isArray(r.actionItems) ? r.actionItems : [];

  const lines = [
    `AgentRelay Executive Multi-Workspace Digest [${execSafeText(r.executiveStatus || 'HEALTHY')}]`,
    `Period   : ${execSafeText(r.period || 'weekly')} (${Math.max(1, Math.round(execFiniteNum(r.periodDays || 7)))}d vs prior) | Profile: ${execSafeText(r.profile || 'ledger')} | Workspace: ${execSafeText(r.workspace || 'all')}`,
    `PoP KPIs : Spend ${execUsd(cur.spendUsd)} (${execDeltaPctStr(dlt.spendUsd && dlt.spendUsd.deltaPct)}) | Saved ${execUsd(cur.savingsUsd)} (${execDeltaPctStr(dlt.savingsUsd && dlt.savingsUsd.deltaPct)}) | Offload ${execPctStr(cur.offloadRatePct)} (${execPpStr(dlt.offloadRatePct && dlt.offloadRatePct.deltaPp)})`,
    `Volume   : ${Math.round(execFiniteNum(cur.requests))} reqs (${execDeltaPctStr(dlt.requests && dlt.requests.deltaPct)}) | ${Math.round(execFiniteNum(cur.tokenVolume))} tokens (${execDeltaPctStr(dlt.tokenVolume && dlt.tokenVolume.deltaPct)}) | Avg Latency ${execMsStr(cur.avgLatencyMs)} (${execDeltaPctStr(dlt.avgLatencyMs && dlt.avgLatencyMs.deltaPct)})`,
    `Health   : Forecast=${execSafeText(fc.status || 'ON_TRACK')} (EOM ${execUsd(fc.projectedMonthEndUsd, 2)}/$${execRound2(execSafeNonNeg(r.monthlyBudgetUsd, EXEC_DIGEST_MAX_BUDGET_USD)).toFixed(2)}) | Advisor=${execSafeText(adv.grade || 'OPTIMAL')} (${Math.round(execFiniteNum(adv.healthScore))}/100) | Breaker=${execSafeText(ano.status || 'CLOSED')} (Risk ${Math.round(execFiniteNum(ano.riskScore))}/100)`,
    '',
  ];

  if (!wss.length) {
    lines.push('Workspaces: none active in this period.');
  } else {
    const shownWsCount = Math.min(wss.length, EXEC_DIGEST_MAX_WORKSPACES);
    lines.push(`Workspace Leaderboard (${shownWsCount} of ${Math.max(shownWsCount, wss.length, Math.round(execFiniteNum(r.totalWorkspaces)))}):`);
    for (const w of wss.slice(0, EXEC_DIGEST_MAX_WORKSPACES)) {
      if (!w || typeof w !== 'object') continue;
      lines.push(
        `  - ${execSafeText(w.workspace)} [${execSafeText(w.trend || 'STEADY')}]: spend ${execUsd(w.spendUsd)} | saved ${execUsd(w.savingsUsd)} | offload ${execPctStr(w.offloadRatePct)} | tier ${execSafeText(w.dominantTier || 'local')} | ${Math.round(execFiniteNum(w.requests))} reqs`
      );
    }
  }

  lines.push('');
  lines.push('Executive Action Items:');
  for (const a of actions.slice(0, EXEC_DIGEST_MAX_ACTIONS)) {
    if (!a || typeof a !== 'object') continue;
    lines.push(`  - [${execSafeText(a.priority || 'LOW')}] ${execSafeText(a.title)} — ${execSafeText(a.detail)} (${execSafeText(a.impact)})`);
  }
  lines.push('');
  lines.push(`Summary  : ${execSafeText(r.advice || EXEC_STATUS_ADVICE.HEALTHY)}`);
  return `${lines.join('\n')}\n`;
}

export function formatExecDigestMarkdown(report) {
  const r = report && typeof report === 'object' ? report : computeExecutiveDigest();
  const sc = r.scorecard && typeof r.scorecard === 'object' ? r.scorecard : {};
  const cur = sc.current && typeof sc.current === 'object' ? sc.current : {};
  const dlt = sc.deltas && typeof sc.deltas === 'object' ? sc.deltas : {};
  const hs = r.healthSynthesis && typeof r.healthSynthesis === 'object' ? r.healthSynthesis : {};
  const fc = hs.forecast && typeof hs.forecast === 'object' ? hs.forecast : {};
  const adv = hs.advisor && typeof hs.advisor === 'object' ? hs.advisor : {};
  const ano = hs.anomalies && typeof hs.anomalies === 'object' ? hs.anomalies : {};
  const wss = Array.isArray(r.workspaces) ? r.workspaces : [];
  const actions = Array.isArray(r.actionItems) ? r.actionItems : [];

  const lines = [
    '# AgentRelay Executive Multi-Workspace Digest',
    '',
    `- **Executive Status:** \`${execSafeCode(r.executiveStatus || 'HEALTHY')}\` — ${execMd(r.advice || EXEC_STATUS_ADVICE.HEALTHY)}`,
    `- **Period:** \`${execSafeCode(r.period || 'weekly')}\` (${Math.max(1, Math.round(execFiniteNum(r.periodDays || 7)))}d vs prior) · **Profile:** \`${execSafeCode(r.profile || 'ledger')}\` · **Workspace:** ${execMd(r.workspace || 'all')} · **Monthly Budget:** $${execRound2(execSafeNonNeg(r.monthlyBudgetUsd, EXEC_DIGEST_MAX_BUDGET_USD)).toFixed(2)}`,
    `- **Health Synthesis:** Forecast \`${execSafeCode(fc.status || 'ON_TRACK')}\` (EOM ${execUsd(fc.projectedMonthEndUsd, 2)}) · Advisor \`${execSafeCode(adv.grade || 'OPTIMAL')}\` (${Math.round(execFiniteNum(adv.healthScore))}/100) · Circuit Breaker \`${execSafeCode(ano.status || 'CLOSED')}\` (Risk ${Math.round(execFiniteNum(ano.riskScore))}/100)`,
    '',
    '## Period-over-Period Scorecard',
    '',
    '| Metric | Current | Prior | Change |',
    '|---|---:|---:|---:|',
    `| Spend USD | ${execUsd(cur.spendUsd)} | ${execUsd(dlt.spendUsd && dlt.spendUsd.prior)} | ${execDeltaPctStr(dlt.spendUsd && dlt.spendUsd.deltaPct)} |`,
    `| Cloud Savings USD | ${execUsd(cur.savingsUsd)} | ${execUsd(dlt.savingsUsd && dlt.savingsUsd.prior)} | ${execDeltaPctStr(dlt.savingsUsd && dlt.savingsUsd.deltaPct)} |`,
    `| Offload Rate % | ${execPctStr(cur.offloadRatePct)} | ${execPctStr(dlt.offloadRatePct && dlt.offloadRatePct.prior)} | ${execPpStr(dlt.offloadRatePct && dlt.offloadRatePct.deltaPp)} |`,
    `| Request Count | ${Math.round(execFiniteNum(cur.requests))} | ${Math.round(execFiniteNum(dlt.requests && dlt.requests.prior))} | ${execDeltaPctStr(dlt.requests && dlt.requests.deltaPct)} |`,
    `| Token Volume | ${Math.round(execFiniteNum(cur.tokenVolume))} | ${Math.round(execFiniteNum(dlt.tokenVolume && dlt.tokenVolume.prior))} | ${execDeltaPctStr(dlt.tokenVolume && dlt.tokenVolume.deltaPct)} |`,
    `| Avg Latency | ${execMsStr(cur.avgLatencyMs)} | ${execMsStr(dlt.avgLatencyMs && dlt.avgLatencyMs.prior)} | ${execDeltaPctStr(dlt.avgLatencyMs && dlt.avgLatencyMs.deltaPct)} |`,
    '',
    '## Workspace Leaderboard',
    '',
  ];

  if (!wss.length) {
    lines.push('_No active workspaces in this period._');
  } else {
    lines.push('| Workspace | Spend USD | Cloud Savings | Offload % | Dominant Tier | Trend |');
    lines.push('|---|---:|---:|---:|---|---|');
    for (const w of wss.slice(0, EXEC_DIGEST_MAX_WORKSPACES)) {
      if (!w || typeof w !== 'object') continue;
      lines.push(
        `| \`${execSafeCode(w.workspace || 'default')}\` | ${execUsd(w.spendUsd)} | ${execUsd(w.savingsUsd)} | ${execPctStr(w.offloadRatePct)} | \`${execSafeCode(w.dominantTier || 'local')}\` | \`${execSafeCode(w.trend || 'STEADY')}\` |`
      );
    }
  }

  lines.push('', '## Top Executive Action Items', '');
  for (const a of actions.slice(0, EXEC_DIGEST_MAX_ACTIONS)) {
    if (!a || typeof a !== 'object') continue;
    lines.push(`- [\`${execSafeCode(a.priority || 'LOW')}\`] **${execMd(a.title)}** — ${execMd(a.detail)} _(${execMd(a.impact)})_`);
  }
  lines.push('');
  return `${lines.join('\n')}\n`;
}

/**
 * Build a pure, read-only Slack / Discord / Generic webhook JSON preview payload.
 * NEVER sends any HTTP request or performs any DNS lookup; all strings are secret-scrubbed and URL-defanged.
 */
export function buildDigestWebhookPayload(report) {
  const r = report && typeof report === 'object' ? report : computeExecutiveDigest();
  const sc = r.scorecard && typeof r.scorecard === 'object' ? r.scorecard : {};
  const cur = sc.current && typeof sc.current === 'object' ? sc.current : {};
  const dlt = sc.deltas && typeof sc.deltas === 'object' ? sc.deltas : {};
  const hs = r.healthSynthesis && typeof r.healthSynthesis === 'object' ? r.healthSynthesis : {};
  const fc = hs.forecast && typeof hs.forecast === 'object' ? hs.forecast : {};
  const adv = hs.advisor && typeof hs.advisor === 'object' ? hs.advisor : {};
  const ano = hs.anomalies && typeof hs.anomalies === 'object' ? hs.anomalies : {};

  const status = EXEC_DIGEST_STATUSES.includes(String(r.executiveStatus)) ? String(r.executiveStatus) : 'HEALTHY';
  const period = EXEC_DIGEST_PERIODS.includes(String(r.period)) ? String(r.period) : 'weekly';
  const neutralizeMentions = (s) =>
    String(s ?? '')
      .replace(/<!(channel|here|everyone)>/gi, '<![$1]>')
      .replace(/@(everyone|here)\b/gi, '[@]$1');
  const cleanStr = (v) => neutralizeMentions(defangUrls(cleanSecretSafe(v)));

  const topWorkspaces = (Array.isArray(r.workspaces) ? r.workspaces : [])
    .filter((w) => w && typeof w === 'object')
    .slice(0, 10)
    .map((w) => {
      const rawTierKey = String(w.dominantTier ?? '').trim().toLowerCase();
      return {
        workspace: cleanStr(w.workspace || 'default'),
        spendUsd: execRound6(w.spendUsd),
        savingsUsd: execRound6(w.savingsUsd),
        offloadRatePct: execRound2(w.offloadRatePct),
        dominantTier: Object.hasOwn(EXEC_TIER_ALIASES, rawTierKey) ? EXEC_TIER_ALIASES[rawTierKey] : 'local',
        trend: EXEC_DIGEST_TRENDS.includes(String(w.trend)) ? String(w.trend) : 'STEADY',
      };
    });

  const actionItems = (Array.isArray(r.actionItems) ? r.actionItems : [])
    .filter((a) => a && typeof a === 'object')
    .slice(0, EXEC_DIGEST_MAX_ACTIONS)
    .map((a) => ({
      priority: Object.hasOwn(EXEC_PRIORITY_RANK, String(a.priority)) ? String(a.priority) : 'LOW',
      title: cleanStr(a.title || ''),
      detail: cleanStr(a.detail || ''),
      impact: cleanStr(a.impact || ''),
    }));

  const headline = `AgentRelay Executive Digest (${period}) — ${status}`;
  const summaryLine = cleanStr(
    `Spend ${execUsd(cur.spendUsd)} (${execDeltaPctStr(dlt.spendUsd && dlt.spendUsd.deltaPct)}) · Saved ${execUsd(cur.savingsUsd)} · Offload ${execPctStr(cur.offloadRatePct)} (${execPpStr(dlt.offloadRatePct && dlt.offloadRatePct.deltaPp)}) · Forecast ${fc.status || 'ON_TRACK'} · Advisor ${adv.grade || 'OPTIMAL'} · Breaker ${ano.status || 'CLOSED'}`
  );
  const discordColor = status === 'ACTION_REQUIRED' ? 0xdc2626 : status === 'ATTENTION' ? 0xd97706 : 0x16a34a;

  return {
    format: 'agentrelay-digest-webhook-payload',
    schemaVersion: 1,
    readOnlyPreview: true,
    networkSent: false,
    generatedAt: cleanStr(r.generatedAt || new Date().toISOString()),
    executiveStatus: status,
    period,
    generic: {
      event: 'agentrelay.executive_digest',
      executiveStatus: status,
      period,
      workspace: cleanStr(r.workspace || 'all'),
      summary: summaryLine,
      scorecard: {
        spendUsd: execRound6(cur.spendUsd),
        savingsUsd: execRound6(cur.savingsUsd),
        offloadRatePct: execRound2(cur.offloadRatePct),
        requests: Math.max(0, Math.round(execFiniteNum(cur.requests))),
        tokenVolume: Math.max(0, Math.round(execFiniteNum(cur.tokenVolume))),
        avgLatencyMs: cur.avgLatencyMs === null || cur.avgLatencyMs === undefined ? null : execRound2(cur.avgLatencyMs),
      },
      healthSynthesis: {
        forecast: cleanStr(fc.status || 'ON_TRACK'),
        advisor: cleanStr(adv.grade || 'OPTIMAL'),
        circuitBreaker: cleanStr(ano.status || 'CLOSED'),
      },
      topWorkspaces,
      actionItems,
    },
    slack: {
      text: `${headline}: ${summaryLine}`,
      blocks: [
        { type: 'header', text: { type: 'plain_text', text: headline } },
        { type: 'section', text: { type: 'mrkdwn', text: summaryLine } },
        {
          type: 'section',
          fields: [
            { type: 'mrkdwn', text: `*Spend:*\n${execUsd(cur.spendUsd)}` },
            { type: 'mrkdwn', text: `*Cloud Savings:*\n${execUsd(cur.savingsUsd)}` },
            { type: 'mrkdwn', text: `*Offload Rate:*\n${execPctStr(cur.offloadRatePct)}` },
            { type: 'mrkdwn', text: `*Health:*\n${cleanStr(`${fc.status || 'ON_TRACK'} / ${adv.grade || 'OPTIMAL'} / ${ano.status || 'CLOSED'}`)}` },
          ],
        },
        ...(actionItems.length
          ? [
              {
                type: 'section',
                text: {
                  type: 'mrkdwn',
                  text: `*Top Actions:*\n${actionItems.map((a) => `• [${a.priority}] ${a.title}`).join('\n')}`,
                },
              },
            ]
          : []),
      ],
    },
    discord: {
      content: headline,
      embeds: [
        {
          title: headline,
          description: summaryLine,
          color: discordColor,
          fields: [
            { name: 'Spend USD', value: execUsd(cur.spendUsd), inline: true },
            { name: 'Cloud Savings', value: execUsd(cur.savingsUsd), inline: true },
            { name: 'Offload Rate', value: execPctStr(cur.offloadRatePct), inline: true },
            {
              name: 'Health Synthesis',
              value: cleanStr(`Forecast ${fc.status || 'ON_TRACK'} · Advisor ${adv.grade || 'OPTIMAL'} · Breaker ${ano.status || 'CLOSED'}`),
              inline: false,
            },
            ...(actionItems.length
              ? [
                  {
                    name: 'Executive Action Items',
                    value: actionItems.map((a) => `[${a.priority}] ${a.title}`).join('\n').slice(0, 1000),
                    inline: false,
                  },
                ]
              : []),
          ],
        },
      ],
    },
  };
}

/** Pretty-printed JSON string of the read-only Slack/Discord/generic webhook payload preview. */
export function formatDigestWebhookPayload(report) {
  return `${JSON.stringify(buildDigestWebhookPayload(report), null, 2)}\n`;
}

/* ------------------------------------------------------------------------- */
/* Standalone Airgapped Dark-Mode Executive SVG HTML Report                  */
/* ------------------------------------------------------------------------- */

export const EXEC_DIGEST_HTML_CSS = `
:root {
  color-scheme: dark;
  --bg: #070b14;
  --surface: #0f172a;
  --surface-2: #162033;
  --ink: #f1f5f9;
  --muted: #94a3b8;
  --line: #23304a;
  --accent: #6366f1;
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
.b-healthy, .b-improving, .b-low { color: var(--green); background: var(--green-soft); }
.b-attention, .b-steady, .b-medium { color: var(--amber); background: var(--amber-soft); }
.b-action_required, .b-drifting, .b-critical, .b-high { color: var(--red); background: var(--red-soft); }
.b-info { color: var(--cyan); background: rgba(56, 189, 248, 0.14); }
section { background: var(--surface); border: 1px solid var(--line); border-radius: 10px; padding: 18px 20px; margin: 0 0 18px; break-inside: avoid; }
.kpis { display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 10px; margin-top: 10px; }
.kpi { background: var(--surface-2); border: 1px solid var(--line); border-radius: 8px; padding: 10px 12px; }
.kpi-label { color: var(--muted); font-size: 11px; text-transform: uppercase; letter-spacing: 0.06em; }
.kpi-value { font: 700 19px/1.3 var(--mono); margin-top: 2px; }
.kpi-note { color: var(--muted); font-size: 12px; margin-top: 2px; }
.pillars { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 10px; margin-top: 12px; }
.pillar { background: var(--surface-2); border: 1px solid var(--line); border-radius: 8px; padding: 12px; }
.pillar-title { font-size: 11px; text-transform: uppercase; letter-spacing: 0.06em; color: var(--muted); margin-bottom: 6px; }
.chart-wrap { background: var(--surface-2); border: 1px solid var(--line); border-radius: 8px; padding: 14px; }
.chart-title { font-weight: 700; font-size: 13px; margin: 0 0 4px; }
.chart-sub { color: var(--muted); font-size: 12px; margin: 0 0 10px; }
svg.chart { width: 100%; max-width: 1040px; height: auto; display: block; }
.svg-grid { stroke: #23304a; stroke-width: 1; }
.svg-axis { stroke: #475569; stroke-width: 1.2; }
.svg-label { fill: #94a3b8; font-family: ui-monospace, "SFMono-Regular", Menlo, Consolas, monospace; font-size: 10.5px; }
.svg-val { fill: #e2e8f0; font-family: ui-monospace, "SFMono-Regular", Menlo, Consolas, monospace; font-size: 10.5px; font-weight: 700; }
.bar-spend { fill: #f87171; fill-opacity: 0.88; }
.bar-savings { fill: #34d399; fill-opacity: 0.88; }
.legend { display: flex; gap: 14px; flex-wrap: wrap; margin-top: 8px; font-size: 12px; color: var(--muted); }
.leg-item { display: inline-flex; align-items: center; gap: 6px; }
.leg-swatch { display: inline-block; width: 10px; height: 10px; border-radius: 2px; }
.sw-spend { background: #f87171; }
.sw-savings { background: #34d399; }
table { width: 100%; border-collapse: collapse; margin-top: 10px; font-size: 13px; }
th, td { border-bottom: 1px solid var(--line); padding: 7px 8px; text-align: left; vertical-align: top; }
th { color: var(--muted); font-weight: 600; font-size: 12px; text-transform: uppercase; letter-spacing: 0.04em; }
td.num, th.num { text-align: right; font-family: var(--mono); white-space: nowrap; }
.sub { display: block; color: var(--muted); font-size: 12px; margin-top: 2px; }
footer { color: var(--muted); font-size: 12px; text-align: center; margin-top: 20px; }
@media print {
  :root { color-scheme: light; --bg: #ffffff; --surface: #ffffff; --surface-2: #f8fafc; --ink: #0f172a; --muted: #475569; --line: #cbd5e1; }
  body { font-size: 10.5pt; }
  main { max-width: none; padding: 0; }
}
`;

export const EXEC_DIGEST_HTML_STYLE_HASH = `sha256-${crypto.createHash('sha256').update(EXEC_DIGEST_HTML_CSS, 'utf8').digest('base64')}`;
export const EXEC_DIGEST_HTML_CSP = `default-src 'none'; style-src '${EXEC_DIGEST_HTML_STYLE_HASH}'; img-src 'none'; font-src 'none'; script-src 'none'; connect-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'`;

const ALLOWED_DIGEST_HTML_STATUSES = Object.assign(Object.create(null), {
  HEALTHY: 'healthy',
  ATTENTION: 'attention',
  ACTION_REQUIRED: 'action_required',
});

const ALLOWED_DIGEST_HTML_TRENDS = Object.assign(Object.create(null), {
  IMPROVING: 'improving',
  STEADY: 'steady',
  DRIFTING: 'drifting',
});

const ALLOWED_DIGEST_HTML_PRIORITIES = Object.assign(Object.create(null), {
  CRITICAL: 'critical',
  HIGH: 'high',
  MEDIUM: 'medium',
  LOW: 'low',
});

export const escDigestHtml = (v) => escHtml(defangUrls(cleanSecretSafe(v)));

const execStatusBadgeHtml = (s) => {
  const k = String(s ?? '').toUpperCase();
  const safeKey = Object.hasOwn(ALLOWED_DIGEST_HTML_STATUSES, k) ? k : 'HEALTHY';
  return `<span class="badge b-${ALLOWED_DIGEST_HTML_STATUSES[safeKey]}">${escDigestHtml(safeKey)}</span>`;
};

const execTrendBadgeHtml = (s) => {
  const k = String(s ?? '').toUpperCase();
  const safeKey = Object.hasOwn(ALLOWED_DIGEST_HTML_TRENDS, k) ? k : 'STEADY';
  return `<span class="badge b-${ALLOWED_DIGEST_HTML_TRENDS[safeKey]}">${escDigestHtml(safeKey)}</span>`;
};

const execPriorityBadgeHtml = (s) => {
  const k = String(s ?? '').toUpperCase();
  const safeKey = Object.hasOwn(ALLOWED_DIGEST_HTML_PRIORITIES, k) ? k : 'LOW';
  return `<span class="badge b-${ALLOWED_DIGEST_HTML_PRIORITIES[safeKey]}">${escDigestHtml(safeKey)}</span>`;
};

const fmtSvgCoord = (n) => (Number.isFinite(n) ? n.toFixed(1) : '0.0');

function renderWorkspaceComparisonChartSvg(report) {
  const W = 960;
  const H = 270;
  const padL = 68;
  const padR = 24;
  const padT = 22;
  const padB = 48;
  const plotW = W - padL - padR;
  const plotH = H - padT - padB;

  const list = (Array.isArray(report && report.workspaces) ? report.workspaces : [])
    .filter((w) => w && typeof w === 'object')
    .slice(0, 10);

  const maxVal = Math.max(
    1,
    ...list.flatMap((w) => [
      execSafeNonNeg(w.spendUsd, EXEC_MAX_TOTAL_COST_USD),
      execSafeNonNeg(w.savingsUsd, EXEC_MAX_TOTAL_COST_USD),
    ])
  );

  const gridLines = [];
  for (let i = 0; i <= 4; i++) {
    const val = (maxVal * (4 - i)) / 4;
    const y = padT + (plotH * i) / 4;
    gridLines.push(
      `<line class="svg-grid" x1="${fmtSvgCoord(padL)}" y1="${fmtSvgCoord(y)}" x2="${fmtSvgCoord(W - padR)}" y2="${fmtSvgCoord(y)}"/>` +
        `<text class="svg-label" x="${fmtSvgCoord(padL - 8)}" y="${fmtSvgCoord(y + 4)}" text-anchor="end">$${val.toFixed(2)}</text>`
    );
  }

  const bars = [];
  if (list.length === 0) {
    bars.push(
      `<text class="svg-label" x="${fmtSvgCoord(padL + plotW / 2)}" y="${fmtSvgCoord(padT + plotH / 2)}" text-anchor="middle">No active workspaces in this period</text>`
    );
  } else {
    const slotW = plotW / list.length;
    const pairGap = 4;
    const barW = Math.max(8, Math.min(34, (slotW * 0.72 - pairGap) / 2));

    list.forEach((w, idx) => {
      const spend = execSafeNonNeg(w.spendUsd, EXEC_MAX_TOTAL_COST_USD);
      const savings = execSafeNonNeg(w.savingsUsd, EXEC_MAX_TOTAL_COST_USD);
      const spendH = Math.max(2, Math.min(plotH, (spend / maxVal) * plotH));
      const savH = Math.max(2, Math.min(plotH, (savings / maxVal) * plotH));
      const cx = padL + idx * slotW + slotW / 2;
      const x1 = cx - barW - pairGap / 2;
      const x2 = cx + pairGap / 2;
      const y1 = padT + plotH - spendH;
      const y2 = padT + plotH - savH;

      bars.push(
        `<rect class="bar-spend" x="${fmtSvgCoord(x1)}" y="${fmtSvgCoord(y1)}" width="${fmtSvgCoord(barW)}" height="${fmtSvgCoord(spendH)}" rx="2"/>` +
          `<rect class="bar-savings" x="${fmtSvgCoord(x2)}" y="${fmtSvgCoord(y2)}" width="${fmtSvgCoord(barW)}" height="${fmtSvgCoord(savH)}" rx="2"/>`
      );
      const wsLabel = cleanSecretSafe(String(w.workspace || 'default')).slice(0, 14);
      bars.push(
        `<text class="svg-label" x="${fmtSvgCoord(cx)}" y="${fmtSvgCoord(H - 18)}" text-anchor="middle">${escDigestHtml(wsLabel)}</text>`
      );
    });
  }

  return `<svg class="chart" id="digestWorkspaceChart" viewBox="0 0 ${W} ${H}" role="img" aria-label="Workspace Actual Spend USD vs Cloud Savings USD grouped bar comparison chart">
${gridLines.join('\n')}
<line class="svg-axis" x1="${fmtSvgCoord(padL)}" y1="${fmtSvgCoord(padT)}" x2="${fmtSvgCoord(padL)}" y2="${fmtSvgCoord(padT + plotH)}"/>
<line class="svg-axis" x1="${fmtSvgCoord(padL)}" y1="${fmtSvgCoord(padT + plotH)}" x2="${fmtSvgCoord(W - padR)}" y2="${fmtSvgCoord(padT + plotH)}"/>
${bars.join('\n')}
</svg>`;
}

/**
 * Render a standalone, 100% airgapped dark-mode executive SVG HTML report
 * with inline SVG Workspace Spend vs Savings Comparison Chart (`#digestWorkspaceChart`).
 * Zero <script>, zero on*=, zero inline style=, zero <form>, zero external URLs.
 */
export function formatDigestHtml(report) {
  const r = report && typeof report === 'object' ? report : computeExecutiveDigest();
  const sc = r.scorecard && typeof r.scorecard === 'object' ? r.scorecard : {};
  const cur = sc.current && typeof sc.current === 'object' ? sc.current : {};
  const dlt = sc.deltas && typeof sc.deltas === 'object' ? sc.deltas : {};
  const hs = r.healthSynthesis && typeof r.healthSynthesis === 'object' ? r.healthSynthesis : {};
  const fc = hs.forecast && typeof hs.forecast === 'object' ? hs.forecast : {};
  const adv = hs.advisor && typeof hs.advisor === 'object' ? hs.advisor : {};
  const ano = hs.anomalies && typeof hs.anomalies === 'object' ? hs.anomalies : {};

  const rawStatus = String(r.executiveStatus ?? '').toUpperCase();
  const safeStatus = Object.hasOwn(ALLOWED_DIGEST_HTML_STATUSES, rawStatus) ? rawStatus : 'HEALTHY';
  const safeDays = Math.max(1, Math.round(execFiniteNum(r.periodDays || 7)));
  const safeGenAt = cleanSecretSafe(String(r.generatedAt || '').replace('T', ' ').replace(/\.\d+Z$/, ' UTC'));

  const kpi = (label, value, note = '') =>
    `<div class="kpi"><div class="kpi-label">${escDigestHtml(label)}</div><div class="kpi-value">${escDigestHtml(value)}</div>${note ? `<div class="kpi-note">${escDigestHtml(note)}</div>` : ''}</div>`;

  const wss = (Array.isArray(r.workspaces) ? r.workspaces : []).filter((w) => w && typeof w === 'object');
  const wsRows = wss.length
    ? wss
        .slice(0, EXEC_DIGEST_MAX_WORKSPACES)
        .map(
          (w) =>
            `<tr><td><strong>${escDigestHtml(w.workspace || 'default')}</strong><span class="sub">${escDigestHtml(String(Math.max(0, Math.round(execFiniteNum(w.requests)))))} reqs · ${escDigestHtml(String(Math.max(0, Math.round(execFiniteNum(w.tokenVolume)))))} tokens</span></td>` +
            `<td class="num">${escDigestHtml(execUsd(execSafeNonNeg(w.spendUsd, EXEC_MAX_TOTAL_COST_USD)))}</td>` +
            `<td class="num">${escDigestHtml(execUsd(execSafeNonNeg(w.savingsUsd, EXEC_MAX_TOTAL_COST_USD)))}</td>` +
            `<td class="num">${escDigestHtml(execPctStr(w.offloadRatePct))}</td>` +
            `<td><strong>${escDigestHtml(w.dominantTier || 'local')}</strong></td>` +
            `<td>${execTrendBadgeHtml(w.trend)}</td></tr>`
        )
        .join('\n')
    : '<tr><td colspan="6">No active workspaces recorded in this period.</td></tr>';

  const actions = (Array.isArray(r.actionItems) ? r.actionItems : []).filter((a) => a && typeof a === 'object');
  const actionRows = actions.length
    ? actions
        .slice(0, EXEC_DIGEST_MAX_ACTIONS)
        .map(
          (a) =>
            `<tr><td>${execPriorityBadgeHtml(a.priority)}</td>` +
            `<td><strong>${escDigestHtml(a.source || 'digest')}</strong></td>` +
            `<td><strong>${escDigestHtml(a.title || '')}</strong><span class="sub">${escDigestHtml(a.detail || '')}</span></td>` +
            `<td class="num">${escDigestHtml(a.impact || '')}</td></tr>`
        )
        .join('\n')
    : '<tr><td colspan="4">No action items — routing and quota pacing are healthy.</td></tr>';

  const safeMonthlyBudget = execRound2(execSafeNonNeg(r.monthlyBudgetUsd, EXEC_DIGEST_MAX_BUDGET_USD)).toFixed(2);
  const shownWsCount = Math.min(wss.length, EXEC_DIGEST_MAX_WORKSPACES);
  const totalWsCount = Math.max(shownWsCount, wss.length, Math.round(execFiniteNum(r.totalWorkspaces)));

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="${EXEC_DIGEST_HTML_CSP}">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<meta name="color-scheme" content="dark">
<title>AgentRelay Executive Digest · ${escDigestHtml(safeStatus)}</title>
<style>${EXEC_DIGEST_HTML_CSS}</style>
</head>
<body>
<main>
<header>
  <div>
    <h1>AgentRelay Multi-Workspace Executive Digest</h1>
    <p class="meta">Period: ${escDigestHtml(r.period || 'weekly')} (${escDigestHtml(String(safeDays))}d vs prior) · Profile: ${escDigestHtml(r.profile || 'ledger')} · Workspace: ${escDigestHtml(r.workspace || 'all')} · Budget: $${escDigestHtml(safeMonthlyBudget)}/mo · Generated ${escDigestHtml(safeGenAt)}${r.appVersion ? ` · AgentRelay v${escDigestHtml(r.appVersion)}` : ''}</p>
  </div>
  <div>${execStatusBadgeHtml(safeStatus)}</div>
</header>

<section id="scorecard">
  <h2>Period-over-Period Executive Scorecard</h2>
  <p class="meta">${escDigestHtml(r.advice || EXEC_STATUS_ADVICE[safeStatus])}</p>
  <div class="kpis">
    ${kpi('Spend USD', execUsd(execSafeNonNeg(cur.spendUsd, EXEC_MAX_TOTAL_COST_USD)), `vs ${execUsd(execSafeNonNeg(dlt.spendUsd && dlt.spendUsd.prior, EXEC_MAX_TOTAL_COST_USD))} (${execDeltaPctStr(dlt.spendUsd && dlt.spendUsd.deltaPct)})`)}
    ${kpi('Cloud Savings USD', execUsd(execSafeNonNeg(cur.savingsUsd, EXEC_MAX_TOTAL_COST_USD)), `vs ${execUsd(execSafeNonNeg(dlt.savingsUsd && dlt.savingsUsd.prior, EXEC_MAX_TOTAL_COST_USD))} (${execDeltaPctStr(dlt.savingsUsd && dlt.savingsUsd.deltaPct)})`)}
    ${kpi('Offload Rate', execPctStr(cur.offloadRatePct), `Prior ${execPctStr(dlt.offloadRatePct && dlt.offloadRatePct.prior)} (${execPpStr(dlt.offloadRatePct && dlt.offloadRatePct.deltaPp)})`)}
    ${kpi('Request Count', String(Math.max(0, Math.round(execFiniteNum(cur.requests)))), `Prior ${Math.max(0, Math.round(execFiniteNum(dlt.requests && dlt.requests.prior)))} (${execDeltaPctStr(dlt.requests && dlt.requests.deltaPct)})`)}
    ${kpi('Token Volume', String(Math.max(0, Math.round(execFiniteNum(cur.tokenVolume)))), `Prior ${Math.max(0, Math.round(execFiniteNum(dlt.tokenVolume && dlt.tokenVolume.prior)))} (${execDeltaPctStr(dlt.tokenVolume && dlt.tokenVolume.deltaPct)})`)}
    ${kpi('Avg Latency', execMsStr(cur.avgLatencyMs), `Prior ${execMsStr(dlt.avgLatencyMs && dlt.avgLatencyMs.prior)} (${execDeltaPctStr(dlt.avgLatencyMs && dlt.avgLatencyMs.deltaPct)})`)}
  </div>
  <div class="pillars">
    <div class="pillar">
      <div class="pillar-title">Budget Forecast Pacing</div>
      <div><strong>${escDigestHtml(fc.status || 'ON_TRACK')}</strong></div>
      <span class="sub">EOM ${escDigestHtml(execUsd(execSafeNonNeg(fc.projectedMonthEndUsd, EXEC_MAX_TOTAL_COST_USD), 2))} / $${escDigestHtml(safeMonthlyBudget)} (${escDigestHtml(execPctStr(fc.budgetUtilizationPct))})</span>
    </div>
    <div class="pillar">
      <div class="pillar-title">Routing Policy Advisor</div>
      <div><strong>${escDigestHtml(adv.grade || 'OPTIMAL')}</strong></div>
      <span class="sub">Health ${escDigestHtml(String(Math.max(0, Math.min(100, Math.round(execFiniteNum(adv.healthScore))))))} / 100 · Est. save ${escDigestHtml(execUsd(execSafeNonNeg(adv.projectedMonthlySavingsUsd, EXEC_MAX_TOTAL_COST_USD), 2))}/mo</span>
    </div>
    <div class="pillar">
      <div class="pillar-title">Anomaly Circuit-Breaker</div>
      <div><strong>${escDigestHtml(ano.status || 'CLOSED')}</strong></div>
      <span class="sub">Risk ${escDigestHtml(String(Math.max(0, Math.min(100, Math.round(execFiniteNum(ano.riskScore))))))} / 100 · ${escDigestHtml(String(Math.max(0, Math.round(execFiniteNum(ano.counts && ano.counts.total)))))} finding(s)</span>
    </div>
  </div>
</section>

<section id="chartSection">
  <h2>Workspace Spend vs. Cloud Savings Comparison</h2>
  <div class="chart-wrap">
    <p class="chart-title">Top Workspaces — Actual Spend USD vs. Cloud Savings USD (${escDigestHtml(r.period || 'weekly')})</p>
    <p class="chart-sub">Red bars show actual paid spend; green bars show estimated cloud savings achieved via Tier 1 local and Tier 2 overflow offload.</p>
    ${renderWorkspaceComparisonChartSvg(r)}
    <div class="legend">
      <span class="leg-item"><span class="leg-swatch sw-spend"></span>Actual Spend (USD)</span>
      <span class="leg-item"><span class="leg-swatch sw-savings"></span>Cloud Savings (USD)</span>
    </div>
  </div>
</section>

<section id="leaderboard">
  <h2>Workspace Leaderboard (${escDigestHtml(String(shownWsCount))} of ${escDigestHtml(String(totalWsCount))})</h2>
  <table>
    <thead>
      <tr>
        <th scope="col">Workspace</th>
        <th scope="col" class="num">Spend USD</th>
        <th scope="col" class="num">Cloud Savings</th>
        <th scope="col" class="num">Offload %</th>
        <th scope="col">Dominant Tier</th>
        <th scope="col">PoP Trend</th>
      </tr>
    </thead>
    <tbody>
${wsRows}
    </tbody>
  </table>
</section>

<section id="actions">
  <h2>Top Executive Action Items</h2>
  <table>
    <thead>
      <tr>
        <th scope="col">Priority</th>
        <th scope="col">Source</th>
        <th scope="col">Action &amp; Rationale</th>
        <th scope="col" class="num">Impact</th>
      </tr>
    </thead>
    <tbody>
${actionRows}
    </tbody>
  </table>
</section>

<footer>Generated offline by AgentRelay: 100% airgapped zero-CDN HTML with inline SVG chart, zero JavaScript, zero inline style attributes, secrets scrubbed and URLs defanged.</footer>
</main>
</body>
</html>
`;
}

/** Convenience wrapper: build executive digest + render standalone airgapped dark-mode HTML report. */
export function buildDigestHtmlReport(source, options = {}, extra = {}) {
  return formatDigestHtml(buildExecutiveDigest(source, options, extra));
}
