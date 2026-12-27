/**
 * v2.1.0 — Deterministic routing & budget incident alert center (zero external dependencies, zero network calls).
 *
 * `buildAlertCenter(hub, opts)` gathers read-only signals from the existing engines and hands them to the pure,
 * deterministic `computeAlertCenter()`:
 *   pace     buildPaceForecast()   (budget = global Tier 2 daily cap, 24 h window; workspace scope → its monthly cap, 720 h)
 *   digest   buildSpendDigest()    (latest active day vs trailing active days)
 *   audit    buildPostureAudit()   (10-check security & policy rubric; global, never workspace-scoped)
 *   compare  buildCompareMatrix()  (top-cost route, used only to make the spend-spike runbook concrete)
 *   budget   hub.getBudgetStatus() (daily / monthly Tier 2 cap usage) + hub.getWorkspaceReport() (workspace caps)
 *   tiers    hub.listAgents()      (live Tier 1 health as last reported by the watchers / check-ins)
 *
 * Triggers (one alert per distinct cause; `id` = `<CODE>:<scope>` is stable across runs):
 *   BUDGET_PROJECTED_BREACH    CRITICAL BUDGET        pace PROJECTED_BREACH, or a daily / monthly / workspace cap ≥ 90 % used
 *   SECURITY_POSTURE_FAIL      CRITICAL SECURITY      one per audit check with status FAIL
 *   ERROR_RATE_SPIKE           HIGH     RELIABILITY   digest ERROR_RATE_SPIKE (≥ 10 % errors with ≥ 2 errors)
 *   SPEND_SPIKE                HIGH     COST_DRIFT    digest SPEND_SPIKE (≥ 2x trailing mean and ≥ +$0.05)
 *   LOCAL_TIER_OFFLINE_OR_DROP MEDIUM   LOCAL_OFFLOAD every registered local Tier 1 AI offline, or digest LOCAL_OFFLOAD_DROP
 *   LATENCY_DEGRADATION        MEDIUM   RELIABILITY   digest LATENCY_SPIKE (≥ 2x trailing mean latency)
 *   SECURITY_POSTURE_WARN      INFO     SECURITY      one summary of every remaining audit WARN check
 * Order: severity (CRITICAL → INFO), then category, then id. Alert level (over ALL alerts, before the
 * `minSeverity` display filter): CRITICAL if any CRITICAL · DEGRADED if any HIGH / MEDIUM · ADVISORY if only INFO ·
 * CLEAR if none.
 *
 * Secrets: workspace names never appear in ids (a short SHA-256 tag is used instead), and every string in the result
 * is scrubbed of API-key / bearer-token shaped substrings before it is returned. Renderers scrub again.
 */
import crypto from 'node:crypto';
import { buildPostureAudit, scrubSecrets } from './audit.mjs';
import { buildCompareMatrix } from './compare.mjs';
import { toCsv } from './csv.mjs';
import { DIGEST_THRESHOLDS, buildSpendDigest } from './digest.mjs';
import { buildPaceForecast } from './pace.mjs';

export const ALERTS_FORMAT = 'agentrelay-alert-center';
export const ALERTS_MIN_DAYS = 2;
export const ALERTS_MAX_DAYS = 90;
export const ALERTS_DEFAULT_DAYS = 14;
export const ALERTS_MAX_WORKSPACE_LENGTH = 128;
export const ALERTS_QUERY_PARAMS = Object.freeze(['days', 'workspace', 'minSeverity']);
export const ALERT_SEVERITIES = Object.freeze(['CRITICAL', 'HIGH', 'MEDIUM', 'INFO']);
export const ALERT_MIN_SEVERITIES = Object.freeze(['info', 'medium', 'high', 'critical']);
export const ALERT_FAIL_ON = Object.freeze(['high', 'critical']);
export const ALERT_CATEGORIES = Object.freeze(['BUDGET', 'SECURITY', 'RELIABILITY', 'COST_DRIFT', 'LOCAL_OFFLOAD']);
export const ALERT_LEVELS = Object.freeze(['CLEAR', 'ADVISORY', 'DEGRADED', 'CRITICAL']);
export const ALERT_CODES = Object.freeze([
  'BUDGET_PROJECTED_BREACH',
  'SECURITY_POSTURE_FAIL',
  'ERROR_RATE_SPIKE',
  'SPEND_SPIKE',
  'LOCAL_TIER_OFFLINE_OR_DROP',
  'LATENCY_DEGRADATION',
  'SECURITY_POSTURE_WARN',
]);
export const ALERT_THRESHOLDS = Object.freeze({
  budgetCapPct: 90,
  errorRatePct: DIGEST_THRESHOLDS.errorRatePct,
  spendSpikeRatio: DIGEST_THRESHOLDS.spendSpikeRatio,
  localDropPoints: DIGEST_THRESHOLDS.localDropPoints,
  latencySpikeRatio: DIGEST_THRESHOLDS.latencySpikeRatio,
});

const SEVERITY_RANK = Object.freeze({ CRITICAL: 0, HIGH: 1, MEDIUM: 2, INFO: 3 });
const isObj = (v) => Boolean(v) && typeof v === 'object' && !Array.isArray(v);
const cmpStr = (a, b) => (a < b ? -1 : a > b ? 1 : 0);
const num = (v) => (typeof v === 'number' && Number.isFinite(v) ? v : null);
const round2 = (n) => Math.round((Number(n) || 0) * 100) / 100;
const round6 = (n) => Math.round((Number(n) || 0) * 1e6) / 1e6;
const badRequest = (message) => Object.assign(new Error(message), { statusCode: 400 });
const isBlank = (v) => v === undefined || v === null || v === '' || v === true;
const fmtUsd = (n) => `$${(Number(n) || 0).toFixed(4)}`;
const plural = (n, one, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

/* ------------------------------------------------------------------------- */
/* Options                                                                    */
/* ------------------------------------------------------------------------- */

function parseDays(value) {
  if (isBlank(value)) return ALERTS_DEFAULT_DAYS;
  const n = typeof value === 'number' ? value : /^\s*-?\d+\s*$/.test(String(value)) ? Number(value) : NaN;
  if (!Number.isInteger(n) || n < ALERTS_MIN_DAYS || n > ALERTS_MAX_DAYS) {
    throw badRequest(`days must be a whole number between ${ALERTS_MIN_DAYS} and ${ALERTS_MAX_DAYS}`);
  }
  return n;
}

function parseWorkspace(value) {
  if (isBlank(value)) return null;
  if (typeof value !== 'string') throw badRequest('workspace must be a string');
  const w = value.trim();
  if (!w || w.toLowerCase() === 'all') return null;
  // eslint-disable-next-line no-control-regex
  if (w.length > ALERTS_MAX_WORKSPACE_LENGTH || /[\u0000-\u001f\u007f]/.test(w)) {
    throw badRequest(`workspace must be at most ${ALERTS_MAX_WORKSPACE_LENGTH} printable characters`);
  }
  return w;
}

function parseMinSeverity(value) {
  if (isBlank(value)) return 'INFO';
  const v = typeof value === 'string' ? value.trim().toLowerCase() : '';
  if (!ALERT_MIN_SEVERITIES.includes(v)) throw badRequest(`minSeverity must be one of ${ALERT_MIN_SEVERITIES.join(', ')}`);
  return v.toUpperCase();
}

/** Validate alert-center options. Throws an Error with `statusCode: 400` on bad input. */
export function normalizeAlertOptions({ days, workspace, minSeverity } = {}) {
  return { days: parseDays(days), workspace: parseWorkspace(workspace), minSeverity: parseMinSeverity(minSeverity) };
}

/** Validate a raw query string (URLSearchParams) for GET /api/alerts: only days / workspace / minSeverity, once each. */
export function parseAlertsQuery(searchParams) {
  const raw = {};
  for (const name of new Set(searchParams.keys())) {
    if (!ALERTS_QUERY_PARAMS.includes(name)) throw badRequest(`unknown query parameter (allowed: ${ALERTS_QUERY_PARAMS.join(', ')})`);
    if (searchParams.getAll(name).length > 1) throw badRequest(`${name} may only be given once`);
    raw[name] = searchParams.get(name);
  }
  return normalizeAlertOptions(raw);
}

/** Validate a --fail-on value (high | critical). Throws a 400-style error otherwise. */
export function normalizeFailOn(value) {
  const v = typeof value === 'string' ? value.trim().toLowerCase() : '';
  if (!ALERT_FAIL_ON.includes(v)) throw badRequest(`fail-on must be one of ${ALERT_FAIL_ON.join(', ')}`);
  return v.toUpperCase();
}

/** True when any alert (before the display filter) is at or above the --fail-on severity. */
export function alertsMeetFailOn(center, failOn) {
  const level = normalizeFailOn(failOn);
  const counts = (center && center.counts) || {};
  return ALERT_SEVERITIES.filter((s) => SEVERITY_RANK[s] <= SEVERITY_RANK[level]).some((s) => (counts[s] || 0) > 0);
}

/* ------------------------------------------------------------------------- */
/* Helpers                                                                    */
/* ------------------------------------------------------------------------- */

function deepScrub(value) {
  if (typeof value === 'string') return scrubSecrets(value);
  if (Array.isArray(value)) return value.map(deepScrub);
  if (isObj(value)) return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, deepScrub(v)]));
  return value;
}

/** Stable, secret-free scope tag for a workspace name (the name itself never enters an id). */
export function workspaceTag(name) {
  return `ws-${crypto.createHash('sha256').update(String(name ?? ''), 'utf8').digest('hex').slice(0, 10)}`;
}

const oneLine = (s) => scrubSecrets(String(s ?? '').replace(/[\r\n\t]+/g, ' ').replace(/\s{2,}/g, ' ').trim());

function makeAlert({ code, scope, severity, category, title, summary, metricValue, threshold, unit, runbookAction, workspace = null, source }) {
  return {
    id: `${code}:${scope}`,
    code,
    severity,
    category,
    title: oneLine(title),
    summary: oneLine(summary),
    metricValue,
    threshold,
    unit,
    runbookAction: oneLine(runbookAction),
    workspace: workspace === null || workspace === undefined ? null : oneLine(workspace),
    source,
  };
}

function tierOf(agent) {
  const t = String(agent?.tier ?? agent?.routingTier ?? '').toLowerCase();
  return t === 'local' || t === 'overflow' || t === 'cloud' ? t : 'cloud';
}

const isAgentUp = (agent) => String(agent?.status ?? '').toLowerCase() !== 'offline';

function levelFor(counts) {
  if (counts.CRITICAL) return 'CRITICAL';
  if (counts.HIGH || counts.MEDIUM) return 'DEGRADED';
  if (counts.INFO) return 'ADVISORY';
  return 'CLEAR';
}

const LEVEL_REASON = Object.freeze({
  CLEAR: 'No active alerts: budget, security posture, reliability and local offload are all within thresholds.',
  ADVISORY: 'Only informational advisories are open; no incident needs immediate action.',
  DEGRADED: 'High / medium alerts are open: reliability, cost drift or local offload needs attention.',
  CRITICAL: 'Critical alerts are open: a budget breach or a failed security check needs action now.',
});

/* ------------------------------------------------------------------------- */
/* Trigger evaluation                                                         */
/* ------------------------------------------------------------------------- */

function budgetAlerts({ pace, budgetStatus, workspaceCaps, workspace }) {
  const out = [];
  const capPct = ALERT_THRESHOLDS.budgetCapPct;
  if (isObj(pace) && pace.status === 'PROJECTED_BREACH') {
    const b = isObj(pace.budget) ? pace.budget : {};
    const budgetUsd = num(b.budgetUsd) ?? 0;
    const projected = Math.max(num(b.projectedWindowSpendUsd) ?? 0, num(b.spentInWindowUsd) ?? 0);
    const label = String(pace.windowLabel || `${pace.windowHours || 24}h`);
    out.push(makeAlert({
      code: 'BUDGET_PROJECTED_BREACH',
      scope: workspace === null ? 'pace' : `pace-${workspaceTag(workspace)}`,
      severity: 'CRITICAL',
      category: 'BUDGET',
      title: `Projected budget breach in the ${label} window`,
      summary: `At ${fmtUsd(pace.velocity?.forecastUsdPerHour)}/hr the ${label} window is projected to spend ${fmtUsd(projected)} against a ${fmtUsd(budgetUsd)} budget (${fmtUsd(b.spentInWindowUsd)} spent so far).`,
      metricValue: round6(projected),
      threshold: round6(budgetUsd),
      unit: 'USD',
      runbookAction: 'Route routine summaries, drafts and parsing to free local Tier 1 now (agentrelay pace shows the shift savings) or raise the cap via the configure_budget MCP tool / dashboard budget card.',
      workspace,
      source: 'pace',
    }));
  }
  if (workspace === null && isObj(budgetStatus)) {
    for (const [scope, key, label, flag] of [['daily-cap', 'daily', 'daily', 'dailyCapUsd'], ['monthly-cap', 'monthly', 'monthly', 'monthlyCapUsd']]) {
      const cap = isObj(budgetStatus[key]) ? budgetStatus[key] : {};
      const pctUsed = num(cap.pctUsed);
      const limit = num(cap.limitUsd) ?? 0;
      if (!(limit > 0) || pctUsed === null || pctUsed < capPct) continue;
      out.push(makeAlert({
        code: 'BUDGET_PROJECTED_BREACH',
        scope,
        severity: 'CRITICAL',
        category: 'BUDGET',
        title: `Tier 2 ${label} cap ${pctUsed >= 100 ? 'reached' : 'nearly exhausted'} (${pctUsed.toFixed(2)}%)`,
        summary: `${fmtUsd(cap.spentUsd)} of the $${limit.toFixed(2)} ${label} Tier 2 cap is spent (${pctUsed.toFixed(2)}% ≥ ${capPct}%).${budgetStatus.autoDowngradeToLocal ? ' Overflow work auto-downgrades to free local Tier 1 at the cap.' : ' Overflow work falls back to Tier 3 cloud at the cap.'}`,
        metricValue: round2(pctUsed),
        threshold: capPct,
        unit: '%',
        runbookAction: `Shift routine work to free local Tier 1 and turn on autoDowngradeToLocal, or raise ${flag} via the configure_budget MCP tool / dashboard budget card.`,
        workspace: null,
        source: 'budget',
      }));
    }
  }
  for (const w of Array.isArray(workspaceCaps) ? workspaceCaps : []) {
    if (!isObj(w)) continue;
    const name = String(w.workspace ?? '');
    if (workspace !== null && name !== workspace) continue;
    const limit = num(w.monthlyCapUsd) ?? 0;
    const pctUsed = num(w.pctUsed);
    if (!(limit > 0) || pctUsed === null || pctUsed < capPct) continue;
    out.push(makeAlert({
      code: 'BUDGET_PROJECTED_BREACH',
      scope: `workspace-cap-${workspaceTag(name)}`,
      severity: 'CRITICAL',
      category: 'BUDGET',
      title: `Workspace monthly cap ${pctUsed >= 100 ? 'reached' : 'nearly exhausted'} (${pctUsed.toFixed(2)}%)`,
      summary: `Workspace "${name}" spent ${fmtUsd(w.overflowSpendUsd)} of its $${limit.toFixed(2)} monthly Tier 2 cap (${pctUsed.toFixed(2)}% ≥ ${capPct}%).`,
      metricValue: round2(pctUsed),
      threshold: capPct,
      unit: '%',
      runbookAction: 'Turn on preferLocal for this workspace (agentrelay workspace set --workspace <name> --prefer-local true) or raise its cap with --cap <usd>.',
      workspace: name,
      source: 'budget',
    }));
  }
  return out;
}

function securityAlerts({ audit }) {
  if (!isObj(audit) || !Array.isArray(audit.checks)) return [];
  const checks = audit.checks.filter(isObj);
  const out = checks
    .filter((c) => c.status === 'FAIL')
    .map((c) => makeAlert({
      code: 'SECURITY_POSTURE_FAIL',
      scope: String(c.id || `check-${c.number}`).replace(/[^a-z0-9_-]/gi, '').slice(0, 64) || 'check',
      severity: 'CRITICAL',
      category: 'SECURITY',
      title: `Security check failed: ${c.title}`,
      summary: c.detail,
      metricValue: 'FAIL',
      threshold: 'PASS',
      unit: 'status',
      runbookAction: c.remediation,
      workspace: null,
      source: 'audit',
    }));
  const warns = checks.filter((c) => c.status === 'WARN');
  if (warns.length) {
    out.push(makeAlert({
      code: 'SECURITY_POSTURE_WARN',
      scope: 'summary',
      severity: 'INFO',
      category: 'SECURITY',
      title: `${plural(warns.length, 'posture check')} at WARN`,
      summary: `Posture ${audit.grade ?? '?'} (${audit.score ?? 0}/${audit.maxScore ?? 100}). Warnings: ${warns.map((c) => c.title).join('; ')}.`,
      metricValue: warns.length,
      threshold: 0,
      unit: 'checks',
      runbookAction: `Run agentrelay audit and clear the WARN items, starting with ${warns[0].title}: ${warns[0].remediation}`,
      workspace: null,
      source: 'audit',
    }));
  }
  return out;
}

function topCostRoute(compare) {
  const rows = isObj(compare) && Array.isArray(compare.rows) ? compare.rows.filter(isObj) : [];
  let best = null;
  for (const r of rows) {
    if (r.tier === 'local') continue;
    const cost = num(r.totalCostUsd) ?? 0;
    if (!(cost > 0)) continue;
    const key = `${r.tier}|${r.provider}|${r.model}`;
    if (!best || cost > best.cost || (cost === best.cost && cmpStr(key, best.key) < 0)) best = { cost, key, row: r };
  }
  return best;
}

function digestAlerts({ digest, compare, workspace }) {
  if (!isObj(digest) || !Array.isArray(digest.anomalies)) return [];
  const out = [];
  const ws = workspace;
  const scopeFor = (base) => (ws === null ? base : `${base}-${workspaceTag(ws)}`);
  for (const a of digest.anomalies.filter(isObj)) {
    const date = String(a.date ?? digest.latestActiveDate ?? '');
    if (a.code === 'ERROR_RATE_SPIKE') {
      out.push(makeAlert({
        code: 'ERROR_RATE_SPIKE',
        scope: scopeFor('digest'),
        severity: 'HIGH',
        category: 'RELIABILITY',
        title: `Error rate spike on ${date} (${(num(a.value) ?? 0).toFixed(2)}%)`,
        summary: a.message,
        metricValue: round2(a.value),
        threshold: ALERT_THRESHOLDS.errorRatePct,
        unit: '%',
        runbookAction: 'Run agentrelay verify-failover and agentrelay doctor, then check the failing tier\'s endpoint and API key; failover moves traffic to the next healthy tier meanwhile.',
        workspace: ws,
        source: 'digest',
      }));
    } else if (a.code === 'SPEND_SPIKE') {
      const top = topCostRoute(compare);
      const route = top ? `${top.row.provider || 'unknown'} / ${top.row.model || 'unknown'} (${fmtUsd(top.cost)} in the window)` : null;
      out.push(makeAlert({
        code: 'SPEND_SPIKE',
        scope: scopeFor('digest'),
        severity: 'HIGH',
        category: 'COST_DRIFT',
        title: `Spend spike on ${date}${num(a.ratio) !== null ? ` (${a.ratio}x trailing mean)` : ''}`,
        summary: a.message,
        metricValue: round6(a.value),
        threshold: round6(ALERT_THRESHOLDS.spendSpikeRatio * (num(a.baseline) ?? 0)),
        unit: 'USD',
        runbookAction: route
          ? `Review the top-cost route ${route} with agentrelay compare --sort cost and move its routine calls to free local Tier 1.`
          : 'Review agentrelay compare --sort cost and move routine calls to free local Tier 1.',
        workspace: ws,
        source: 'digest',
      }));
    } else if (a.code === 'LOCAL_OFFLOAD_DROP') {
      out.push(makeAlert({
        code: 'LOCAL_TIER_OFFLINE_OR_DROP',
        scope: scopeFor('drop'),
        severity: 'MEDIUM',
        category: 'LOCAL_OFFLOAD',
        title: `Free local Tier 1 share dropped on ${date}`,
        summary: a.message,
        metricValue: round2(a.value),
        threshold: round2((num(a.baseline) ?? 0) - ALERT_THRESHOLDS.localDropPoints),
        unit: '%',
        runbookAction: 'Check the local AI server is loaded (agentrelay probe-local) and that routine work is tagged so the router prefers Tier 1.',
        workspace: ws,
        source: 'digest',
      }));
    } else if (a.code === 'LATENCY_SPIKE') {
      out.push(makeAlert({
        code: 'LATENCY_DEGRADATION',
        scope: scopeFor('digest'),
        severity: 'MEDIUM',
        category: 'RELIABILITY',
        title: `Latency degradation on ${date}${num(a.ratio) !== null ? ` (${a.ratio}x trailing mean)` : ''}`,
        summary: a.message,
        metricValue: round2(a.value),
        threshold: round2(ALERT_THRESHOLDS.latencySpikeRatio * (num(a.baseline) ?? 0)),
        unit: 'ms',
        runbookAction: 'Compare p95 latency per model with agentrelay compare --sort p95 and move slow routes to a faster tier or a smaller model.',
        workspace: ws,
        source: 'digest',
      }));
    }
  }
  return out;
}

function localTierAlerts({ agents }) {
  const local = (Array.isArray(agents) ? agents : []).filter(isObj).filter((a) => tierOf(a) === 'local');
  const up = local.filter(isAgentUp);
  if (!local.length || up.length) return [];
  return [makeAlert({
    code: 'LOCAL_TIER_OFFLINE_OR_DROP',
    scope: 'offline',
    severity: 'MEDIUM',
    category: 'LOCAL_OFFLOAD',
    title: `Local Tier 1 offline (${plural(local.length, 'local AI')} registered, 0 online)`,
    summary: 'Every registered free local Tier 1 AI is offline, so routine work is paying for Tier 2 / Tier 3.',
    metricValue: 0,
    threshold: 1,
    unit: 'online local AIs',
    runbookAction: 'Start LM Studio / Ollama, then re-register it with agentrelay probe-local --url http://127.0.0.1:1234 (a cold model wakes on the first request).',
    workspace: null,
    source: 'tiers',
  })];
}

/* ------------------------------------------------------------------------- */
/* Core                                                                       */
/* ------------------------------------------------------------------------- */

/**
 * Pure, deterministic alert-center core. Inputs are the plain outputs of the existing engines:
 *   { nowMs, days, workspace, minSeverity, pace, digest, audit, compare, budgetStatus, workspaceCaps, agents, appVersion }
 * Missing signals are simply skipped (no alert, never a crash).
 */
export function computeAlertCenter({
  nowMs = Date.now(),
  pace = null,
  digest = null,
  audit = null,
  compare = null,
  budgetStatus = null,
  workspaceCaps = [],
  agents = [],
  appVersion = '',
  ...options
} = {}) {
  const { days, workspace, minSeverity } = normalizeAlertOptions(options);
  const all = [
    ...budgetAlerts({ pace, budgetStatus, workspaceCaps, workspace }),
    ...securityAlerts({ audit }),
    ...digestAlerts({ digest, compare, workspace }),
    ...localTierAlerts({ agents }),
  ];
  // De-duplicate by id (first wins) and sort: severity → category → id.
  const byId = new Map();
  for (const a of all) if (!byId.has(a.id)) byId.set(a.id, a);
  const sorted = [...byId.values()].sort(
    (a, b) =>
      SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity] ||
      ALERT_CATEGORIES.indexOf(a.category) - ALERT_CATEGORIES.indexOf(b.category) ||
      cmpStr(a.id, b.id)
  );
  const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, INFO: 0, total: sorted.length };
  for (const a of sorted) counts[a.severity] += 1;
  const shown = sorted.filter((a) => SEVERITY_RANK[a.severity] <= SEVERITY_RANK[minSeverity]);
  const alertLevel = levelFor(counts);
  const local = (Array.isArray(agents) ? agents : []).filter(isObj).filter((a) => tierOf(a) === 'local');

  return deepScrub({
    format: ALERTS_FORMAT,
    schemaVersion: 1,
    appVersion: String(appVersion || ''),
    generatedAt: new Date(nowMs).toISOString(),
    days,
    since: new Date(nowMs - days * 86400000).toISOString(),
    until: new Date(nowMs).toISOString(),
    workspace: workspace ?? 'all',
    minSeverity,
    alertLevel,
    alertLevelReason: LEVEL_REASON[alertLevel],
    counts,
    shownCount: shown.length,
    hiddenCount: sorted.length - shown.length,
    summary: sorted.length
      ? `${alertLevel}: ${counts.CRITICAL} critical, ${counts.HIGH} high, ${counts.MEDIUM} medium, ${counts.INFO} info.`
      : 'CLEAR: no active alerts.',
    thresholds: { ...ALERT_THRESHOLDS },
    sources: {
      pace: isObj(pace) ? { status: String(pace.status ?? ''), windowLabel: String(pace.windowLabel ?? ''), budgetUsd: num(pace.budget?.budgetUsd) } : null,
      digest: isObj(digest) ? { health: String(digest.health ?? ''), latestActiveDate: digest.latestActiveDate ?? null, anomalies: (Array.isArray(digest.anomalies) ? digest.anomalies : []).map((a) => String(a?.code ?? '')).sort() } : null,
      audit: isObj(audit) ? { grade: String(audit.grade ?? ''), score: num(audit.score), status: String(audit.status ?? ''), counts: isObj(audit.counts) ? { ...audit.counts } : null } : null,
      compare: isObj(compare) ? { groups: num(compare.totals?.groups) ?? 0, requests: num(compare.totals?.requests) ?? 0 } : null,
      budget: isObj(budgetStatus) ? { status: String(budgetStatus.status ?? ''), pctUsedToday: num(budgetStatus.daily?.pctUsed), pctUsedMonth: num(budgetStatus.monthly?.pctUsed) } : null,
      localTier: { registered: local.length, online: local.filter(isAgentUp).length },
    },
    alerts: shown,
  });
}

/**
 * Build the alert center from a live hub (read-only; never touches the network).
 * Options: { days, workspace, minSeverity } (validated; 400 on bad input) plus runtime context
 * { passwordEnabled, host, appVersion } forwarded to the posture audit.
 */
export function buildAlertCenter(hub, { passwordEnabled = false, host = '127.0.0.1', appVersion = '', ...options } = {}) {
  const opts = normalizeAlertOptions(options);
  if (!hub || typeof hub.getLedgerCompareRows !== 'function' || typeof hub.getBudgetStatus !== 'function') {
    throw new Error('buildAlertCenter requires an AgentRelay hub');
  }
  const scope = opts.workspace ?? undefined;
  const budgetStatus = hub.getBudgetStatus();
  const workspaceCaps = typeof hub.getWorkspaceReport === 'function' ? hub.getWorkspaceReport().workspaces || [] : [];
  let paceBudget = { windowHours: 24, budgetUsd: Number(budgetStatus.dailyCapUsd) > 0 ? Number(budgetStatus.dailyCapUsd) : undefined };
  if (opts.workspace !== null) {
    const w = workspaceCaps.find((x) => x && x.workspace === opts.workspace);
    paceBudget = { windowHours: 720, budgetUsd: w && Number(w.monthlyCapUsd) > 0 ? Number(w.monthlyCapUsd) : undefined };
  }
  const pace = buildPaceForecast(hub, { days: opts.days, workspace: scope, ...paceBudget });
  const digest = buildSpendDigest(hub, { days: opts.days, workspace: scope });
  const compare = buildCompareMatrix(hub, { days: opts.days, workspace: scope, sort: 'cost' });
  const audit = buildPostureAudit(hub, { days: Math.min(opts.days, 90), passwordEnabled, host, appVersion });
  return computeAlertCenter({
    ...opts,
    workspace: scope,
    minSeverity: opts.minSeverity.toLowerCase(),
    nowMs: Date.parse(digest.until) || Date.now(),
    pace,
    digest,
    audit,
    compare,
    budgetStatus,
    workspaceCaps,
    agents: hub.listAgents(),
    appVersion,
  });
}

/* ------------------------------------------------------------------------- */
/* Renderers                                                                  */
/* ------------------------------------------------------------------------- */

/** Markdown cell / inline text: scrub, flatten whitespace, escape Markdown + HTML-significant characters. */
const md = (s) => scrubSecrets(String(s ?? '')).replace(/[\r\n\t]+/g, ' ').replace(/([\\|`*_[\]<>])/g, '\\$1');

export function formatMetric(value, unit) {
  if (value === null || value === undefined) return 'n/a';
  if (typeof value !== 'number') return String(value);
  if (unit === 'USD') return fmtUsd(value);
  if (unit === '%') return `${value.toFixed(2)}%`;
  if (unit === 'ms') return `${Math.round(value)} ms`;
  return `${value}${unit ? ` ${unit}` : ''}`;
}

/** Markdown incident queue with runbooks. */
export function formatAlertsMarkdown(center) {
  const c = center || computeAlertCenter();
  const k = c.counts;
  const lines = [
    '# AgentRelay Active Alerts & Incident Runbooks',
    '',
    `- **Alert level:** ${c.alertLevel} — ${md(c.alertLevelReason)}`,
    `- **Counts:** ${k.CRITICAL} CRITICAL · ${k.HIGH} HIGH · ${k.MEDIUM} MEDIUM · ${k.INFO} INFO (${k.total} total)`,
    `- **Workspace:** ${md(c.workspace)} · **Window:** last ${c.days} day(s) (${String(c.since).slice(0, 10)} → ${String(c.until).slice(0, 10)}) · **Showing:** ${c.minSeverity} and above (${c.shownCount} shown, ${c.hiddenCount} hidden)`,
    '',
    '## Incident queue',
    '',
  ];
  if (!c.alerts.length) {
    lines.push(k.total ? `_No alerts at ${c.minSeverity} or above._` : '_All clear — no active alerts._');
  } else {
    lines.push('| # | Severity | Category | Alert | Metric | Threshold | Workspace | Runbook action |');
    lines.push('| ---: | --- | --- | --- | ---: | ---: | --- | --- |');
    c.alerts.forEach((a, i) => {
      lines.push(`| ${i + 1} | ${a.severity} | ${a.category} | **${md(a.title)}** — ${md(a.summary)} | ${md(formatMetric(a.metricValue, a.unit))} | ${md(formatMetric(a.threshold, a.unit))} | ${md(a.workspace ?? 'all')} | ${md(a.runbookAction)} |`);
    });
    lines.push('', '## Runbooks', '');
    c.alerts.forEach((a, i) => lines.push(`${i + 1}. \`${md(a.id).replace(/\\/g, '')}\` — ${md(a.runbookAction)}`));
  }
  lines.push('', '_Read-only: alerts are derived from the pace, digest, audit and compare engines plus live tier health. No network calls were made and secret values are never printed._');
  return `${lines.join('\n')}\n`;
}

/** Structured JSON rendering (pretty-printed, trailing newline). */
export function formatAlertsJson(center) {
  return `${JSON.stringify(center, null, 2)}\n`;
}

export const ALERTS_CSV_COLUMNS = Object.freeze(['section', 'id', 'severity', 'category', 'title', 'summary', 'metric_value', 'threshold', 'unit', 'workspace', 'runbook_action']);

/**
 * Formula-safe RFC 4180 CSV: one `summary` row, then one `alert` row per shown alert (priority order).
 * Text cells are neutralized by src/csv.mjs and scrubbed of secret-shaped tokens; numbers stay bare.
 */
export function formatAlertsCsv(center) {
  const c = center || computeAlertCenter();
  const s = (v) => (typeof v === 'string' ? scrubSecrets(v) : v);
  const rows = [
    ['summary', 'alert-level', c.alertLevel, '', `${c.counts.total} alert(s)`, s(c.summary), c.counts.total, '', 'alerts', s(c.workspace), s(c.alertLevelReason)],
    ...c.alerts.map((a) => ['alert', a.id, a.severity, a.category, s(a.title), s(a.summary), s(a.metricValue), s(a.threshold), a.unit ?? '', s(a.workspace ?? 'all'), s(a.runbookAction)]),
  ];
  return toCsv(ALERTS_CSV_COLUMNS, rows);
}
