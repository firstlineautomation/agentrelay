/**
 * v1.3.0 — Executive multi-workspace savings & routing summary (zero external dependencies).
 *
 * `buildExecutiveReport(source, { days })` gathers ledger aggregates for the window and hands them
 * to the pure, deterministic `computeExecutiveReport()`. `source` is normally the hub returned by
 * `createHub()` (budget health + masked alert webhook included); a raw `node:sqlite` DatabaseSync
 * also works (ledger-only report).
 *
 * Math (per window and per workspace):
 *   tasks            = ledger rows in the window
 *   tierN %          = tierN tasks / tasks × 100 (2 dp; 0 when there are no tasks)
 *   paid overflow    = Σ actual_cost_usd where tier = 'overflow'
 *   actual spend     = Σ actual_cost_usd (all tiers)
 *   baseline cloud   = Σ estimated_cloud_cost_usd (all tiers: what every task would cost on Tier 3)
 *   net saved        = baseline cloud − actual spend
 *   cost reduction % = net saved / baseline cloud × 100 (2 dp; 0 when baseline is 0)
 */
import { publicAlertWebhookView } from './alerts.mjs';
import { toCsv } from './csv.mjs';

export const EXECUTIVE_REPORT_FORMAT = 'agentrelay-executive-report';
export const REPORT_MIN_DAYS = 1;
export const REPORT_MAX_DAYS = 365;
export const REPORT_DEFAULT_DAYS = 30;
export const REPORT_FORMATS = Object.freeze(['text', 'json', 'csv']);

const TIERS = Object.freeze(['local', 'overflow', 'cloud']);

const round6 = (n) => Math.round((Number(n) || 0) * 1e6) / 1e6;
const round2 = (n) => Math.round((Number(n) || 0) * 100) / 100;
const pct = (part, whole) => (whole > 0 ? round2((part / whole) * 100) : 0);

/** Validate a report window: whole number of days in 1..365 (default 30). Throws on bad input. */
export function normalizeReportDays(value) {
  if (value === undefined || value === null || value === '') return REPORT_DEFAULT_DAYS;
  const n = typeof value === 'number' ? value : /^\s*-?\d+\s*$/.test(String(value)) ? Number(value) : NaN;
  if (!Number.isInteger(n) || n < REPORT_MIN_DAYS || n > REPORT_MAX_DAYS) {
    throw Object.assign(new Error(`days must be a whole number between ${REPORT_MIN_DAYS} and ${REPORT_MAX_DAYS}`), { statusCode: 400 });
  }
  return n;
}

/** Validate an output format (text | json | csv; `markdown` / `md` are aliases for text). */
export function normalizeReportFormat(value) {
  const f = String(value ?? 'text').trim().toLowerCase();
  if (f === 'markdown' || f === 'md') return 'text';
  if (!REPORT_FORMATS.includes(f)) throw new Error(`format must be one of: ${REPORT_FORMATS.join(', ')}`);
  return f;
}

function emptyStats() {
  return {
    tasks: 0,
    tiers: { local: 0, overflow: 0, cloud: 0 },
    paidOverflowUsd: 0,
    actualSpendUsd: 0,
    baselineCloudUsd: 0,
  };
}

function finalizeStats(s) {
  const net = round6(s.baselineCloudUsd - s.actualSpendUsd);
  return {
    tasks: s.tasks,
    tier1LocalTasks: s.tiers.local,
    tier2OverflowTasks: s.tiers.overflow,
    tier3CloudTasks: s.tiers.cloud,
    tier1LocalPct: pct(s.tiers.local, s.tasks),
    tier2OverflowPct: pct(s.tiers.overflow, s.tasks),
    tier3CloudPct: pct(s.tiers.cloud, s.tasks),
    paidOverflowUsd: round6(s.paidOverflowUsd),
    actualSpendUsd: round6(s.actualSpendUsd),
    baselineCloudUsd: round6(s.baselineCloudUsd),
    netSavedUsd: net,
    costReductionPct: pct(net, round6(s.baselineCloudUsd)),
  };
}

function addRow(stats, row) {
  const runs = Number(row.runs) || 0;
  const tier = TIERS.includes(row.tier) ? row.tier : 'cloud';
  stats.tasks += runs;
  stats.tiers[tier] += runs;
  const actual = Number(row.actualCostUsd) || 0;
  if (tier === 'overflow') stats.paidOverflowUsd += actual;
  stats.actualSpendUsd += actual;
  stats.baselineCloudUsd += Number(row.estimatedCloudCostUsd) || 0;
}

function summarizeBudget(budget) {
  if (!budget || typeof budget !== 'object') return { status: 'unknown', withinBudget: null, message: 'Budget status unavailable.' };
  return {
    status: budget.status || 'unknown',
    withinBudget: budget.withinBudget ?? null,
    spentTodayUsd: round6(budget.spentTodayUsd),
    spentMonthUsd: round6(budget.spentMonthUsd),
    dailyCapUsd: Number(budget.dailyCapUsd) || null,
    monthlyCapUsd: Number(budget.monthlyCapUsd) || null,
    workspacesOverCap: Array.isArray(budget.workspacesOverCap) ? [...budget.workspacesOverCap] : [],
    message: String(budget.message || ''),
  };
}

function summarizeWebhook(webhook) {
  // Always re-mask: only scheme://host/*** may ever leave this module.
  if (!webhook || typeof webhook !== 'object') return { configured: false, enabled: false, url: '', events: [] };
  const view = publicAlertWebhookView(webhook);
  return { configured: view.configured, enabled: view.enabled, url: view.url, events: view.events };
}

/**
 * Pure, deterministic report core.
 * rows: [{ workspace, tier, runs, actualCostUsd, estimatedCloudCostUsd }] (any grouping; rows are summed).
 * webhook: the raw stored webhook config (it is masked here) or null.
 */
export function computeExecutiveReport({ rows = [], days = REPORT_DEFAULT_DAYS, since = null, generatedAt = null, budget = null, webhook = null } = {}) {
  const totals = emptyStats();
  const byWorkspace = new Map();
  for (const row of rows) {
    const ws = String(row.workspace ?? 'default') || 'default';
    if (!byWorkspace.has(ws)) byWorkspace.set(ws, emptyStats());
    addRow(byWorkspace.get(ws), row);
    addRow(totals, row);
  }
  const workspaces = [...byWorkspace.entries()]
    .map(([workspace, s]) => ({ workspace, ...finalizeStats(s) }))
    .sort((a, b) => b.netSavedUsd - a.netSavedUsd || b.tasks - a.tasks || (a.workspace < b.workspace ? -1 : a.workspace > b.workspace ? 1 : 0));
  return {
    format: EXECUTIVE_REPORT_FORMAT,
    schemaVersion: 1,
    generatedAt,
    days,
    since,
    summary: { ...finalizeStats(totals), workspaceCount: workspaces.length },
    budget: summarizeBudget(budget),
    alertWebhook: summarizeWebhook(webhook),
    workspaces,
  };
}

function rollupFromDatabase(db, since) {
  return db
    .prepare(
      `SELECT workspace, tier, COUNT(*) AS runs,
              COALESCE(SUM(actual_cost_usd), 0) AS actual,
              COALESCE(SUM(estimated_cloud_cost_usd), 0) AS cloud_est
       FROM savings_ledger WHERE created_at >= ?
       GROUP BY workspace, tier ORDER BY workspace, tier`
    )
    .all(since)
    .map((r) => ({ workspace: r.workspace, tier: r.tier, runs: Number(r.runs), actualCostUsd: r.actual, estimatedCloudCostUsd: r.cloud_est }));
}

/**
 * Build the executive report for the last `days` days (1..365, default 30).
 * `source`: the AgentRelay hub (preferred) or a raw DatabaseSync with the `savings_ledger` table.
 */
export function buildExecutiveReport(source, { days = REPORT_DEFAULT_DAYS, now = () => Date.now() } = {}) {
  const span = normalizeReportDays(days);
  if (source && typeof source.getLedgerRollup === 'function') {
    const rollup = source.getLedgerRollup({ days: span });
    return computeExecutiveReport({
      rows: rollup.rows,
      days: span,
      since: rollup.since,
      generatedAt: rollup.generatedAt,
      budget: source.getBudgetStatus(),
      webhook: typeof source.getAlertWebhookSettings === 'function' ? source.getAlertWebhookSettings() : null,
    });
  }
  if (source && typeof source.prepare === 'function') {
    const nowMs = now();
    const since = new Date(nowMs - span * 86400000).toISOString();
    return computeExecutiveReport({ rows: rollupFromDatabase(source, since), days: span, since, generatedAt: new Date(nowMs).toISOString() });
  }
  throw new Error('buildExecutiveReport requires an AgentRelay hub or a SQLite database');
}

/* ------------------------------------------------------------------------- */
/* Renderers                                                                  */
/* ------------------------------------------------------------------------- */

const usd = (n) => {
  const v = Number(n) || 0;
  return `${v < 0 ? '-' : ''}$${Math.abs(v).toFixed(4)}`;
};
const pctText = (n) => `${(Number(n) || 0).toFixed(2)}%`;
/** Markdown table cell: flatten whitespace, escape pipes / backslashes / backticks. */
const mdCell = (s) => String(s ?? '').replace(/[\r\n\t]+/g, ' ').replace(/([\\|`*_[\]<>])/g, '\\$1');

/** Plain-text / Markdown executive summary. */
export function formatReportText(report) {
  const r = report || computeExecutiveReport();
  const s = r.summary;
  const hook = r.alertWebhook;
  const lines = [
    '# AgentRelay Executive Savings Report',
    '',
    `- **Window:** last ${r.days} day(s)${r.since ? ` (since ${String(r.since).slice(0, 10)})` : ''}`,
    `- **Tasks routed:** ${s.tasks} across ${s.workspaceCount} workspace(s)`,
    `- **Tier mix:** Tier 1 free local ${pctText(s.tier1LocalPct)} · Tier 2 low-cost overflow ${pctText(s.tier2OverflowPct)} · Tier 3 cloud ${pctText(s.tier3CloudPct)}`,
    `- **Paid overflow spend:** ${usd(s.paidOverflowUsd)}`,
    `- **Total actual spend:** ${usd(s.actualSpendUsd)}`,
    `- **Estimated cloud baseline:** ${usd(s.baselineCloudUsd)}`,
    `- **Net saved:** ${usd(s.netSavedUsd)} (${pctText(s.costReductionPct)} cost reduction)`,
    `- **Budget health:** ${String(r.budget.status).toUpperCase()}${r.budget.message ? ` — ${mdCell(r.budget.message)}` : ''}`,
    `- **Alert webhook:** ${hook.configured ? `${hook.enabled ? 'enabled' : 'disabled'} → ${hook.url} (${hook.events.join(', ')})` : 'not configured'}`,
    '',
    '## Per-workspace breakdown (by net saved)',
    '',
  ];
  if (!r.workspaces.length) {
    lines.push('_No routed tasks in this window._');
  } else {
    lines.push('| Workspace | Tasks | Tier 1 % | Tier 2 % | Tier 3 % | Paid overflow | Cloud baseline | Net saved | Reduction % |');
    lines.push('| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |');
    for (const w of r.workspaces) {
      lines.push(
        `| ${mdCell(w.workspace)} | ${w.tasks} | ${pctText(w.tier1LocalPct)} | ${pctText(w.tier2OverflowPct)} | ${pctText(w.tier3CloudPct)} | ${usd(w.paidOverflowUsd)} | ${usd(w.baselineCloudUsd)} | ${usd(w.netSavedUsd)} | ${pctText(w.costReductionPct)} |`
      );
    }
  }
  lines.push('');
  lines.push('_Baseline = every task priced on your primary cloud AI at the configured $/1M rates. Net saved = baseline − actual spend._');
  return `${lines.join('\n')}\n`;
}

/** Structured JSON rendering (pretty-printed, trailing newline). */
export function formatReportJson(report) {
  return `${JSON.stringify(report, null, 2)}\n`;
}

export const REPORT_CSV_COLUMNS = Object.freeze([
  ['scope', null],
  ['workspace', 'workspace'],
  ['tasks', 'tasks'],
  ['tier1_local_tasks', 'tier1LocalTasks'],
  ['tier1_local_pct', 'tier1LocalPct'],
  ['tier2_overflow_tasks', 'tier2OverflowTasks'],
  ['tier2_overflow_pct', 'tier2OverflowPct'],
  ['tier3_cloud_tasks', 'tier3CloudTasks'],
  ['tier3_cloud_pct', 'tier3CloudPct'],
  ['paid_overflow_usd', 'paidOverflowUsd'],
  ['actual_spend_usd', 'actualSpendUsd'],
  ['baseline_cloud_usd', 'baselineCloudUsd'],
  ['net_saved_usd', 'netSavedUsd'],
  ['cost_reduction_pct', 'costReductionPct'],
]);

/** Formula-safe RFC 4180 CSV: one `total` row, then one `workspace` row each (sorted by net saved). */
export function formatReportCsv(report) {
  const r = report || computeExecutiveReport();
  const toRow = (scope, stats) => REPORT_CSV_COLUMNS.map(([col, key]) => (col === 'scope' ? scope : stats[key] ?? ''));
  const rows = [toRow('total', { ...r.summary, workspace: 'all' }), ...r.workspaces.map((w) => toRow('workspace', w))];
  return toCsv(REPORT_CSV_COLUMNS.map(([col]) => col), rows);
}

/** Render a report in `format` (text | json | csv). */
export function renderExecutiveReport(report, format = 'text') {
  const f = normalizeReportFormat(format);
  if (f === 'json') return formatReportJson(report);
  if (f === 'csv') return formatReportCsv(report);
  return formatReportText(report);
}
