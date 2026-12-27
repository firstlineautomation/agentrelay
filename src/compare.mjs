/**
 * v1.6.0 — Multi-model cost & latency matrix comparator (zero external dependencies).
 *
 * `buildCompareMatrix(source, opts)` reads raw ledger entries for the lookback window and hands them to
 * the pure, deterministic `computeCompareMatrix()`. `source` is normally the hub returned by `createHub()`
 * (it exposes the read-only `getLedgerCompareRows()` plus the configured $/1M rates); a raw `node:sqlite`
 * DatabaseSync with the `savings_ledger` table also works (observed rates only).
 *
 * Grouping: one matrix row per (tier, provider, model). Blank provider / model → "unknown".
 *
 * Per row (and for the totals):
 *   requests            = ledger entries in the window (errors included)
 *   successRatePct      = ok entries ÷ requests × 100 (2 dp; 0 when there are no requests)
 *   errorCount          = entries logged with status 'error'
 *   fallbackCount       = entries served by a fallback tier (fallback = 1)
 *   totalCostUsd        = Σ actual_cost_usd
 *   avgCostPerReqUsd    = totalCostUsd ÷ requests
 *   costPer1MTokensUsd  = totalCostUsd ÷ (input + output tokens) × 1,000,000 (0 when no tokens)
 *   p50 / p95 latency   = nearest-rank percentile over entries that recorded a latency:
 *                         sort ascending, take the value at rank ⌈p/100 × n⌉ (1-based). null with no samples.
 *   avgLatencyMs        = arithmetic mean of the same samples (2 dp)
 *
 * What-if replay (all requests in the window, same input / output token counts):
 *   baseline   = Σ estimated_cloud_cost_usd (every call on the primary cloud, as priced when logged)
 *   tier X     = Σ input × X input $/1M + Σ output × X output $/1M (configured rates; local Tier 1 = $0).
 *                Without configured rates the tier's observed blended $/1M token rate is used.
 *   model M    = Σ tokens × M's observed blended $/1M token rate (or M's avg $/request × requests when M
 *                logged no tokens)
 *   savingsUsd = replay cost − actual blended cost   (positive: your real routing mix was cheaper)
 *   savingsPct = savingsUsd ÷ max(replay cost, actual cost) × 100, so it is always within −100 … +100:
 *                +p = your mix was p % cheaper than the replay; −p = the replay would cut your cost by p %
 *                (0 when both are 0)
 */
import { toCsv } from './csv.mjs';

export const COMPARE_FORMAT = 'agentrelay-compare-matrix';
export const COMPARE_MIN_DAYS = 1;
export const COMPARE_MAX_DAYS = 365;
export const COMPARE_DEFAULT_DAYS = 30;
export const COMPARE_MAX_WORKSPACE_LENGTH = 128;
export const COMPARE_MAX_ROWS = 250_000;
export const COMPARE_SORTS = Object.freeze(['cost', 'requests', 'p95', 'savings']);
export const COMPARE_DEFAULT_SORT = 'cost';
export const COMPARE_QUERY_PARAMS = Object.freeze(['days', 'workspace', 'sort']);
export const COMPARE_UNKNOWN = 'unknown';

const TIERS = Object.freeze(['local', 'overflow', 'cloud']);
const TIER_LABELS = Object.freeze({ local: 'Tier 1 free local', overflow: 'Tier 2 low-cost overflow', cloud: 'Tier 3 primary cloud' });
const DAY = 86400000;

const round6 = (n) => Math.round((Number(n) || 0) * 1e6) / 1e6;
const round2 = (n) => Math.round((Number(n) || 0) * 100) / 100;
const pct = (part, whole) => (whole > 0 ? round2((part / whole) * 100) : 0);
const cmpStr = (a, b) => (a < b ? -1 : a > b ? 1 : 0);

const badRequest = (message) => Object.assign(new Error(message), { statusCode: 400 });
const isBlank = (v) => v === undefined || v === null || v === '' || v === true;

function parseDays(value) {
  if (isBlank(value)) return COMPARE_DEFAULT_DAYS;
  const n = typeof value === 'number' ? value : /^\s*-?\d+\s*$/.test(String(value)) ? Number(value) : NaN;
  if (!Number.isInteger(n) || n < COMPARE_MIN_DAYS || n > COMPARE_MAX_DAYS) {
    throw badRequest(`days must be a whole number between ${COMPARE_MIN_DAYS} and ${COMPARE_MAX_DAYS}`);
  }
  return n;
}

function parseWorkspace(value) {
  if (isBlank(value)) return null;
  if (typeof value !== 'string') throw badRequest('workspace must be a string');
  const w = value.trim();
  if (!w || w.toLowerCase() === 'all') return null;
  // eslint-disable-next-line no-control-regex
  if (w.length > COMPARE_MAX_WORKSPACE_LENGTH || /[\u0000-\u001f\u007f]/.test(w)) {
    throw badRequest(`workspace must be at most ${COMPARE_MAX_WORKSPACE_LENGTH} printable characters`);
  }
  return w;
}

function parseSort(value) {
  if (isBlank(value)) return COMPARE_DEFAULT_SORT;
  const s = String(value).trim().toLowerCase();
  if (!COMPARE_SORTS.includes(s)) throw badRequest(`sort must be one of: ${COMPARE_SORTS.join(', ')}`);
  return s;
}

/**
 * Validate comparator options. Throws an Error with `statusCode: 400` on bad input.
 * `days` 1..365 (default 30); `workspace` null = all workspaces; `sort` cost | requests | p95 | savings.
 */
export function normalizeCompareOptions({ days, workspace, sort } = {}) {
  return { days: parseDays(days), workspace: parseWorkspace(workspace), sort: parseSort(sort) };
}

/**
 * Validate a raw query string (URLSearchParams) for GET /api/compare: only `days`, `workspace` and `sort`,
 * each at most once. Returns normalized options; throws a 400 error otherwise.
 */
export function parseCompareQuery(searchParams) {
  const raw = {};
  for (const name of new Set(searchParams.keys())) {
    if (!COMPARE_QUERY_PARAMS.includes(name)) throw badRequest(`unknown query parameter (allowed: ${COMPARE_QUERY_PARAMS.join(', ')})`);
    if (searchParams.getAll(name).length > 1) throw badRequest(`${name} may only be given once`);
    raw[name] = searchParams.get(name);
  }
  return normalizeCompareOptions(raw);
}

/** Deterministic nearest-rank percentile of an ascending-sorted numeric array (null when empty). */
export function nearestRankPercentile(sortedAsc, p) {
  const n = sortedAsc.length;
  if (!n) return null;
  const rank = Math.min(n, Math.max(1, Math.ceil((p / 100) * n)));
  return sortedAsc[rank - 1];
}

function normalizeEntry(row) {
  const ts = typeof row.createdAt === 'number' ? row.createdAt : Date.parse(row.createdAt);
  if (!Number.isFinite(ts)) return null;
  const nonNeg = (v) => Math.max(0, Number(v) || 0);
  const label = (v) => String(v ?? '').trim().slice(0, 160) || COMPARE_UNKNOWN;
  const lat = row.latencyMs === null || row.latencyMs === undefined || row.latencyMs === '' ? NaN : Number(row.latencyMs);
  return {
    ts,
    tier: TIERS.includes(row.tier) ? row.tier : 'cloud',
    provider: label(row.provider),
    model: label(row.model),
    workspace: String(row.workspace ?? 'default') || 'default',
    inputTokens: nonNeg(row.inputTokens),
    outputTokens: nonNeg(row.outputTokens),
    actualUsd: nonNeg(row.actualCostUsd),
    baselineUsd: nonNeg(row.estimatedCloudCostUsd),
    latencyMs: Number.isFinite(lat) && lat >= 0 ? lat : null,
    error: String(row.status ?? 'ok').toLowerCase() === 'error',
    fallback: row.fallback === true || row.fallback === 1 || row.fallback === '1' || row.fallback === 'true',
  };
}

function emptyGroup() {
  return { requests: 0, errors: 0, fallbacks: 0, inputTokens: 0, outputTokens: 0, actualUsd: 0, baselineUsd: 0, latencies: [] };
}

function addTo(g, e) {
  g.requests += 1;
  if (e.error) g.errors += 1;
  if (e.fallback) g.fallbacks += 1;
  g.inputTokens += e.inputTokens;
  g.outputTokens += e.outputTokens;
  g.actualUsd += e.actualUsd;
  g.baselineUsd += e.baselineUsd;
  if (e.latencyMs !== null) g.latencies.push(e.latencyMs);
}

function finalize(g) {
  const tokens = g.inputTokens + g.outputTokens;
  const lat = [...g.latencies].sort((a, b) => a - b);
  const latSum = lat.reduce((s, v) => s + v, 0);
  return {
    requests: g.requests,
    successCount: g.requests - g.errors,
    errorCount: g.errors,
    successRatePct: pct(g.requests - g.errors, g.requests),
    fallbackCount: g.fallbacks,
    totalInputTokens: g.inputTokens,
    totalOutputTokens: g.outputTokens,
    totalTokens: tokens,
    totalCostUsd: round6(g.actualUsd),
    avgCostPerReqUsd: g.requests > 0 ? round6(g.actualUsd / g.requests) : 0,
    costPer1MTokensUsd: tokens > 0 ? round6((g.actualUsd / tokens) * 1e6) : 0,
    latencySamples: lat.length,
    p50LatencyMs: nearestRankPercentile(lat, 50),
    p95LatencyMs: nearestRankPercentile(lat, 95),
    avgLatencyMs: lat.length ? round2(latSum / lat.length) : null,
    baselineCloudUsd: round6(g.baselineUsd),
  };
}

const finiteRate = (v) => (Number.isFinite(Number(v)) && Number(v) >= 0 ? Number(v) : null);

function replay(id, extra, replayCostUsd, actualUsd) {
  const cost = round6(replayCostUsd);
  const savingsUsd = round6(cost - actualUsd);
  return { id, ...extra, replayCostUsd: cost, savingsUsd, savingsPct: pct(savingsUsd, Math.max(cost, round6(actualUsd))) };
}

/** Sort comparators: every sort key is "biggest first"; ties → requests, tier order, provider, model. */
function sortRows(rows, sort) {
  const key = {
    cost: (r) => r.totalCostUsd,
    requests: (r) => r.requests,
    p95: (r) => (r.p95LatencyMs === null ? -Infinity : r.p95LatencyMs),
    savings: (r) => r.savingsUsd,
  }[sort];
  return [...rows].sort(
    (a, b) =>
      key(b) - key(a) ||
      b.requests - a.requests ||
      TIERS.indexOf(a.tier) - TIERS.indexOf(b.tier) ||
      cmpStr(a.provider, b.provider) ||
      cmpStr(a.model, b.model)
  );
}

/**
 * Pure, deterministic comparator core.
 * rows: [{ workspace, tier, provider, model, createdAt (ISO or ms), inputTokens, outputTokens, actualCostUsd,
 *          estimatedCloudCostUsd, latencyMs (null = not recorded), status ('ok' | 'error'), fallback }]
 * pricing: optional configured $/1M rates { overflowInputPerM, overflowOutputPerM, cloudInputPerM, cloudOutputPerM }.
 * Rows after `nowMs` or older than the lookback are ignored; row order never changes the result.
 */
export function computeCompareMatrix({ rows = [], nowMs = Date.now(), truncated = false, pricing = null, ...options } = {}) {
  const { days, workspace, sort } = normalizeCompareOptions(options);
  const since = nowMs - days * DAY;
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
      cmpStr(a.provider, b.provider) ||
      cmpStr(a.model, b.model) ||
      cmpStr(a.workspace, b.workspace) ||
      a.actualUsd - b.actualUsd ||
      a.inputTokens - b.inputTokens ||
      a.outputTokens - b.outputTokens ||
      (a.latencyMs ?? -1) - (b.latencyMs ?? -1)
  );

  const total = emptyGroup();
  const groups = new Map();
  const byTier = { local: emptyGroup(), overflow: emptyGroup(), cloud: emptyGroup() };
  for (const e of entries) {
    const k = JSON.stringify([e.tier, e.provider, e.model]);
    if (!groups.has(k)) groups.set(k, { tier: e.tier, provider: e.provider, model: e.model, g: emptyGroup() });
    addTo(groups.get(k).g, e);
    addTo(byTier[e.tier], e);
    addTo(total, e);
  }

  const totals = finalize(total);
  const actualUsd = totals.totalCostUsd;
  const allTokens = totals.totalTokens;

  // Replay every request on one model at its observed blended rate.
  const modelReplayCost = (s) => (s.totalTokens > 0 ? (allTokens * s.totalCostUsd) / s.totalTokens : s.avgCostPerReqUsd * totals.requests);

  const matrixRows = [...groups.values()].map(({ tier, provider, model, g }) => {
    const s = finalize(g);
    const r = replay('', {}, modelReplayCost(s), actualUsd);
    return {
      tier,
      tierLabel: TIER_LABELS[tier],
      provider,
      model,
      ...s,
      requestSharePct: pct(s.requests, totals.requests),
      costSharePct: pct(s.totalCostUsd, actualUsd),
      replayCostUsd: r.replayCostUsd,
      savingsUsd: r.savingsUsd,
      savingsPct: r.savingsPct,
    };
  });
  const sorted = sortRows(matrixRows, sort);

  const scenarios = [
    replay('baseline:cloud', { kind: 'baseline', label: 'Primary cloud baseline (as logged)', tier: 'cloud', provider: null, model: null, rateSource: 'logged-estimate' }, totals.baselineCloudUsd, actualUsd),
  ];
  const rates = pricing && typeof pricing === 'object' ? pricing : null;
  for (const tier of TIERS) {
    let inPerM = null;
    let outPerM = null;
    let rateSource = 'configured';
    if (tier === 'local') {
      inPerM = 0;
      outPerM = 0;
      rateSource = 'free';
    } else if (rates) {
      inPerM = finiteRate(rates[`${tier}InputPerM`]);
      outPerM = finiteRate(rates[`${tier}OutputPerM`]);
    }
    let cost;
    if (inPerM !== null && outPerM !== null) {
      cost = (totals.totalInputTokens * inPerM + totals.totalOutputTokens * outPerM) / 1e6;
    } else {
      const s = finalize(byTier[tier]);
      if (s.requests === 0) continue; // no configured rate and nothing observed: nothing to replay with
      cost = modelReplayCost(s);
      rateSource = 'observed';
      inPerM = null;
      outPerM = null;
    }
    scenarios.push(
      replay(`tier:${tier}`, { kind: 'tier', label: `All on ${TIER_LABELS[tier]}`, tier, provider: null, model: null, rateSource, inputPerM: inPerM, outputPerM: outPerM }, cost, actualUsd)
    );
  }
  for (const r of sorted) {
    scenarios.push(
      replay(
        `model:${r.tier}/${r.provider}/${r.model}`,
        { kind: 'model', label: `All on ${r.provider} / ${r.model}`, tier: r.tier, provider: r.provider, model: r.model, rateSource: r.totalTokens > 0 ? 'observed' : 'observed-per-request' },
        r.replayCostUsd,
        actualUsd
      )
    );
  }
  const cheapest = scenarios.length
    ? scenarios.reduce((best, s) => (s.replayCostUsd < best.replayCostUsd ? s : best), scenarios[0]).id
    : null;

  return {
    format: COMPARE_FORMAT,
    schemaVersion: 1,
    generatedAt: new Date(nowMs).toISOString(),
    days,
    since: new Date(since).toISOString(),
    workspace: workspace ?? 'all',
    workspaces: [...workspaceSet].sort(cmpStr),
    sort,
    sorts: [...COMPARE_SORTS],
    truncated: Boolean(truncated),
    percentileMethod: 'nearest-rank',
    totals: { ...totals, groups: sorted.length },
    rows: sorted,
    whatIf: { actualCostUsd: actualUsd, cheapestScenarioId: totals.requests > 0 ? cheapest : null, scenarios },
  };
}

function rowsFromDatabase(db, sinceIso, untilIso) {
  const cols = new Set(db.prepare('PRAGMA table_info(savings_ledger)').all().map((c) => c.name));
  const opt = (name, fallback) => (cols.has(name) ? name : `${fallback} AS ${name}`);
  return db
    .prepare(
      `SELECT workspace, tier, provider, ${opt('model', "''")}, input_tokens_est, output_tokens_est, actual_cost_usd,
              estimated_cloud_cost_usd, ${opt('latency_ms', 'NULL')}, ${opt('status', "'ok'")}, ${opt('fallback', '0')}, created_at
       FROM savings_ledger WHERE created_at >= ? AND created_at <= ? ORDER BY created_at DESC, id DESC LIMIT ?`
    )
    .all(sinceIso, untilIso, COMPARE_MAX_ROWS + 1)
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
      latencyMs: r.latency_ms === null ? null : Number(r.latency_ms),
      status: r.status,
      fallback: Boolean(r.fallback),
      createdAt: r.created_at,
    }));
}

/**
 * Build the cost & latency matrix. Options: { days, workspace, sort } (validated; 400 on bad input).
 * `source`: the AgentRelay hub (preferred) or a raw DatabaseSync with the `savings_ledger` table.
 */
export function buildCompareMatrix(source, options = {}, { now = () => Date.now() } = {}) {
  const opts = normalizeCompareOptions(options);
  if (source && typeof source.getLedgerCompareRows === 'function') {
    const data = source.getLedgerCompareRows({ days: opts.days, limit: COMPARE_MAX_ROWS });
    return computeCompareMatrix({ ...opts, rows: data.rows, nowMs: data.nowMs, truncated: data.truncated, pricing: data.pricing });
  }
  if (source && typeof source.prepare === 'function') {
    const nowMs = now();
    const rows = rowsFromDatabase(source, new Date(nowMs - opts.days * DAY).toISOString(), new Date(nowMs).toISOString());
    const truncated = rows.length > COMPARE_MAX_ROWS;
    return computeCompareMatrix({ ...opts, rows: truncated ? rows.slice(-COMPARE_MAX_ROWS) : rows, nowMs, truncated });
  }
  throw new Error('buildCompareMatrix requires an AgentRelay hub or a SQLite database');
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
/** Markdown cell / inline text: flatten whitespace, escape Markdown + HTML-significant characters. */
const md = (s) => String(s ?? '').replace(/[\r\n\t]+/g, ' ').replace(/([\\|`*_[\]<>])/g, '\\$1');

/** Markdown cost & latency matrix. */
export function formatCompareMarkdown(matrix) {
  const m = matrix || computeCompareMatrix();
  const t = m.totals;
  const lines = [
    '# AgentRelay Model Cost & Latency Matrix',
    '',
    `- **Workspace:** ${md(m.workspace)}`,
    `- **Lookback:** last ${m.days} day(s) (since ${String(m.since).slice(0, 10)}) · ${t.requests} request(s) across ${t.groups} tier/provider/model group(s)`,
    `- **Sorted by:** ${m.sort}`,
    `- **Actual blended cost:** ${usd(t.totalCostUsd)} · ${usd(t.avgCostPerReqUsd)}/request · ${usd(t.costPer1MTokensUsd)}/1M tokens`,
    `- **Reliability:** ${pctText(t.successRatePct)} success · ${t.errorCount} error(s) · ${t.fallbackCount} fallback(s)`,
    `- **Latency:** p50 ${ms(t.p50LatencyMs)} · p95 ${ms(t.p95LatencyMs)} · avg ${ms(t.avgLatencyMs)} (${t.latencySamples} sample(s), nearest-rank)`,
    '',
    '## Matrix',
    '',
  ];
  if (!m.rows.length) {
    lines.push('_No ledger entries in this window._');
  } else {
    lines.push('| Tier | Provider | Model | Requests | Success | Errors | Fallbacks | Tokens in / out | Cost | $/req | $/1M tok | p50 | p95 | Avg | Replay all here | Savings |');
    lines.push('| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |');
    for (const r of m.rows) {
      lines.push(
        `| ${md(r.tierLabel)} | ${md(r.provider)} | ${md(r.model)} | ${r.requests} | ${pctText(r.successRatePct)} | ${r.errorCount} | ${r.fallbackCount} | ${r.totalInputTokens} / ${r.totalOutputTokens} | ${usd(r.totalCostUsd)} | ${usd(r.avgCostPerReqUsd)} | ${usd(r.costPer1MTokensUsd)} | ${ms(r.p50LatencyMs)} | ${ms(r.p95LatencyMs)} | ${ms(r.avgLatencyMs)} | ${usd(r.replayCostUsd)} | ${usd(r.savingsUsd)} (${pctText(r.savingsPct)}) |`
      );
    }
  }
  lines.push('', '## What-if replay', '', `Actual blended cost: ${usd(m.whatIf.actualCostUsd)}. Savings = replay cost − actual (positive = your routing mix was cheaper; negative = the replay would have been cheaper).`, '');
  lines.push('| Scenario | Rate source | Replay cost | Savings | Savings % |');
  lines.push('| --- | --- | ---: | ---: | ---: |');
  for (const s of m.whatIf.scenarios) {
    lines.push(`| ${md(s.label)}${s.id === m.whatIf.cheapestScenarioId ? ' (cheapest)' : ''} | ${md(s.rateSource)} | ${usd(s.replayCostUsd)} | ${usd(s.savingsUsd)} | ${pctText(s.savingsPct)} |`);
  }
  lines.push('', '_Latency percentiles use the nearest-rank method over requests that recorded a latency._');
  if (m.truncated) lines.push('', `_Only the newest ${COMPARE_MAX_ROWS} ledger rows were analysed._`);
  return `${lines.join('\n')}\n`;
}

/** Structured JSON rendering (pretty-printed, trailing newline). */
export function formatCompareJson(matrix) {
  return `${JSON.stringify(matrix, null, 2)}\n`;
}

export const COMPARE_CSV_COLUMNS = Object.freeze([
  ['section', null],
  ['label', null],
  ['tier', 'tier'],
  ['provider', 'provider'],
  ['model', 'model'],
  ['requests', 'requests'],
  ['success_rate_pct', 'successRatePct'],
  ['error_count', 'errorCount'],
  ['fallback_count', 'fallbackCount'],
  ['total_input_tokens', 'totalInputTokens'],
  ['total_output_tokens', 'totalOutputTokens'],
  ['total_cost_usd', 'totalCostUsd'],
  ['avg_cost_per_req_usd', 'avgCostPerReqUsd'],
  ['cost_per_1m_tokens_usd', 'costPer1MTokensUsd'],
  ['p50_latency_ms', 'p50LatencyMs'],
  ['p95_latency_ms', 'p95LatencyMs'],
  ['avg_latency_ms', 'avgLatencyMs'],
  ['replay_cost_usd', 'replayCostUsd'],
  ['savings_usd', 'savingsUsd'],
  ['savings_pct', 'savingsPct'],
]);

/**
 * Formula-safe RFC 4180 CSV: one `total` row, one `model` row per matrix row (in sort order), then one
 * `whatif` row per replay scenario. Provider / model / workspace text is neutralized by src/csv.mjs.
 */
export function formatCompareCsv(matrix) {
  const m = matrix || computeCompareMatrix();
  const toRow = (section, label, obj) =>
    COMPARE_CSV_COLUMNS.map(([col, key]) => (col === 'section' ? section : col === 'label' ? label : obj[key] ?? ''));
  const rows = [
    toRow('total', `workspace ${m.workspace}`, { ...m.totals, tier: 'all', provider: 'all', model: 'all', replayCostUsd: '', savingsUsd: '', savingsPct: '' }),
    ...m.rows.map((r) => toRow('model', r.tierLabel, r)),
    ...m.whatIf.scenarios.map((s) => toRow('whatif', s.label, { tier: s.tier ?? '', provider: s.provider ?? '', model: s.model ?? '', replayCostUsd: s.replayCostUsd, savingsUsd: s.savingsUsd, savingsPct: s.savingsPct })),
  ];
  return toCsv(COMPARE_CSV_COLUMNS.map(([col]) => col), rows);
}
