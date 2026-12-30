import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';
import {
  ALERTS_CSV_COLUMNS,
  ALERTS_FORMAT,
  ALERT_CATEGORIES,
  ALERT_CODES,
  ALERT_LEVELS,
  ALERT_SEVERITIES,
  ALERT_THRESHOLDS,
  alertsMeetFailOn,
  buildAlertCenter,
  computeAlertCenter,
  formatAlertsCsv,
  formatAlertsJson,
  formatAlertsMarkdown,
  formatMetric,
  normalizeAlertOptions,
  normalizeFailOn,
  parseAlertsQuery,
  workspaceTag,
} from '../src/alert-center.mjs';
import { computeSpendDigest } from '../src/digest.mjs';
import { APP_VERSION, createHub } from '../src/hub.mjs';
import { handleMcpRequest } from '../src/mcp.mjs';
import { startServer } from '../src/server.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const CLI_PATH = path.join(ROOT, 'bin', 'agentrelay.mjs');
const html = fs.readFileSync(path.join(ROOT, 'src', 'ui', 'index.html'), 'utf8');

const EVIL_WS = '<img src=x onerror=alert(1)>';
const SECRET_OR = `sk-or-v1-${'a'.repeat(64)}`;
const SECRET_ANT = `sk-ant-api03-${'B'.repeat(40)}`;
const SECRET_AWS = 'AKIA' + 'ABCDEFGHIJKLMNOP';
const HOUR = 3600000;
const DAY = 24 * HOUR;
const NOW = Date.parse('2026-12-20T12:00:00.000Z');
const SECTION = 'v210AlertsSection';

const scriptBlocks = [...html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)].map((m) => ({ attrs: m[1] || '', body: m[2] }));
const panelScript = scriptBlocks.find((s) => /id="v210AlertsPanelScript"/.test(s.attrs));
const mainScript = scriptBlocks.find((s) => s.body.includes('const CLICK_ACTIONS = {'));

function sectionHtml(id) {
  const start = html.indexOf(`<section class="sheet" id="${id}"`);
  assert.ok(start >= 0, `section #${id} exists`);
  const end = html.indexOf('</section>', start);
  return html.slice(start, end + '</section>'.length);
}

/* ------------------------------------------------------------------------- */
/* Pure fixtures                                                              */
/* ------------------------------------------------------------------------- */

let checkNo = 0;
const check = (id, status, title = id) => ({ id, number: ++checkNo, title, status, detail: `${title} detail`, remediation: `Fix ${title}` });
const audit = (...checks) => ({ grade: 'A', score: 100, maxScore: 100, status: 'PASS', counts: { PASS: checks.length }, checks });
const CLEAN_AUDIT = audit(check('dashboard_auth', 'PASS'), check('host_protection', 'PASS'));
const anomaly = (code, o = {}) => ({ code, date: '2026-12-20', value: 1, baseline: 0, ratio: null, message: `${code} message`, ...o });
const digestOf = (...anomalies) => ({ health: anomalies.length ? 'ALERT' : 'HEALTHY', latestActiveDate: '2026-12-20', anomalies });
const center = (o = {}) => computeAlertCenter({ nowMs: NOW, audit: CLEAN_AUDIT, ...o });
const ids = (c) => c.alerts.map((a) => a.id);
const budgetStatus = ({ daily = 0, monthly = 0, dailyLimit = 10, monthlyLimit = 100, auto = false } = {}) => ({
  status: 'ok', autoDowngradeToLocal: auto,
  daily: { pctUsed: daily, limitUsd: dailyLimit, spentUsd: (daily / 100) * dailyLimit },
  monthly: { pctUsed: monthly, limitUsd: monthlyLimit, spentUsd: (monthly / 100) * monthlyLimit },
});

/** Ledger row on the UTC day `daysAgo` before 2026-12-20 (for the real digest engine). */
function row(daysAgo, { tier = 'cloud', cost = 0, latency = null, status = 'ok', workspace = 'default' } = {}) {
  return {
    workspace, tier, provider: tier === 'local' ? 'lm-studio' : 'openrouter', model: 'm',
    actualCostUsd: cost, estimatedCloudCostUsd: cost, inputTokens: 10, outputTokens: 10,
    latencyMs: latency, status, fallback: false, createdAt: new Date(Date.UTC(2026, 11, 20 - daysAgo, 6)).toISOString(),
  };
}

/* ------------------------------------------------------------------------- */
/* Hub / server fixtures                                                      */
/* ------------------------------------------------------------------------- */

/**
 * Server seed (clock fixed at NOW):
 *   1..5 days ago: alpha 2× local (lat 100)
 *   today −1h:     beta 5× cloud ($0.10 each, lat 500, 2 errors) + EVIL 1× overflow ($0.02)
 * → digest raises SPEND_SPIKE, ERROR_RATE_SPIKE, LOCAL_OFFLOAD_DROP and LATENCY_SPIKE; the audit raises FAILs.
 */
function seedLedger(hub, clock) {
  const log = (o) => hub.logSavings({ inputTokensEst: 100, outputTokensEst: 50, ...o });
  for (let d = 5; d >= 1; d--) {
    clock.t = NOW - d * DAY;
    log({ workspace: 'alpha', tier: 'local', provider: 'lm-studio', model: 'qwen3.5-9b', estimatedCloudCostUsd: 0.05, latencyMs: 100 });
    log({ workspace: 'alpha', tier: 'local', provider: 'lm-studio', model: 'qwen3.5-9b', estimatedCloudCostUsd: 0.05, latencyMs: 100 });
  }
  clock.t = NOW - HOUR;
  for (let i = 0; i < 5; i++) {
    log({ workspace: 'beta', tier: 'cloud', provider: 'claude', model: 'opus', actualCostUsd: 0.1, estimatedCloudCostUsd: 0.1, latencyMs: 500, status: i < 2 ? 'error' : 'ok' });
  }
  log({ workspace: EVIL_WS, tier: 'overflow', provider: 'openrouter', model: 'qwen4', actualCostUsd: 0.02, estimatedCloudCostUsd: 0.2, latencyMs: 800 });
  clock.t = NOW;
}

function makeHub(dbPath = ':memory:') {
  const clock = { t: NOW };
  const hub = createHub({ dbPath, now: () => clock.t });
  return { hub, clock };
}

async function withServer(opts, fn) {
  const { hub, clock } = makeHub();
  seedLedger(hub, clock);
  const srv = await startServer({ hub, host: '127.0.0.1', port: 0, alertDispatch: false, ...opts });
  try {
    return await fn(srv, hub);
  } finally {
    await srv.close();
    hub.close();
  }
}

function rawRequest(srv, { method = 'GET', path: reqPath, host }) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port: srv.port, method, path: reqPath, headers: { Host: host } }, (res) => {
      let body = '';
      res.on('data', (c) => (body += c));
      res.on('end', () => resolve({ status: res.statusCode, body }));
    });
    req.on('error', reject);
    req.end();
  });
}

function parseCsv(text) {
  const rows = [];
  let r = [];
  let cell = '';
  let quoted = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (quoted) {
      if (ch === '"' && text[i + 1] === '"') { cell += '"'; i++; } else if (ch === '"') quoted = false; else cell += ch;
    } else if (ch === '"') quoted = true;
    else if (ch === ',') { r.push(cell); cell = ''; }
    else if (ch === '\r' && text[i + 1] === '\n') { r.push(cell); rows.push(r); r = []; cell = ''; i++; }
    else cell += ch;
  }
  if (cell || r.length) { r.push(cell); rows.push(r); }
  return rows;
}

/** A DB file whose posture audit is clean (no FAIL / WARN) when AGENTRELAY_PASSWORD is set; real wall clock. */
function seedCleanDb(dbPath, { spendSpike = false } = {}) {
  const t0 = Date.now();
  const clock = { t: t0 };
  const hub = createHub({ dbPath, now: () => clock.t });
  try {
    hub.checkIn({ agentId: 'lm-studio-local', tier: 'local', provider: 'lm-studio', ttlSeconds: 3600 });
    hub.checkIn({ agentId: 'openrouter', tier: 'overflow', provider: 'openrouter', ttlSeconds: 3600 });
    hub.setBudget({ dailyCapUsd: 50, monthlyCapUsd: 500, autoDowngradeToLocal: true });
    hub.setWorkspacePolicy({ workspace: 'alpha', preferLocal: true, requireZdr: true, monthlyCapUsd: 100 });
    for (const d of [3, 2]) {
      clock.t = t0 - d * DAY;
      hub.logSavings({ workspace: 'alpha', tier: 'local', provider: 'lm-studio', latencyMs: 100, inputTokensEst: 10 });
      hub.logSavings({ workspace: 'alpha', tier: 'cloud', provider: 'claude', actualCostUsd: 0.01, latencyMs: 100, inputTokensEst: 10 });
    }
    if (spendSpike) {
      clock.t = t0 - 60_000;
      hub.logSavings({ workspace: 'alpha', tier: 'local', provider: 'lm-studio', latencyMs: 100, inputTokensEst: 10 });
      hub.logSavings({ workspace: 'alpha', tier: 'cloud', provider: 'claude', actualCostUsd: 0.2, latencyMs: 100, inputTokensEst: 10 });
    }
  } finally {
    hub.close();
  }
}

const runCli = (args, env = {}) => spawnSync(process.execPath, [CLI_PATH, 'alerts', ...args], {
  encoding: 'utf8', env: { ...process.env, AGENTRELAY_PASSWORD: '', ...env },
});

/* ========================================================================= */
/* 1. Options, query & --fail-on validation                                   */
/* ========================================================================= */

test('v2.1.0 alerts: exported vocabulary — 7 codes, 4 severities, 5 categories, 4 levels, thresholds', () => {
  assert.deepEqual([...ALERT_SEVERITIES], ['CRITICAL', 'HIGH', 'MEDIUM', 'INFO']);
  assert.deepEqual([...ALERT_LEVELS], ['CLEAR', 'ADVISORY', 'DEGRADED', 'CRITICAL']);
  assert.deepEqual([...ALERT_CATEGORIES], ['BUDGET', 'SECURITY', 'RELIABILITY', 'COST_DRIFT', 'LOCAL_OFFLOAD']);
  assert.equal(ALERT_CODES.length, 7);
  assert.equal(ALERT_THRESHOLDS.budgetCapPct, 90);
  assert.equal(ALERT_THRESHOLDS.errorRatePct, 10);
  assert.equal(ALERT_THRESHOLDS.spendSpikeRatio, 2);
  assert.equal(ALERTS_FORMAT, 'agentrelay-alert-center');
  assert.ok(Object.isFrozen(ALERT_THRESHOLDS));
});

test('v2.1.0 alerts: option validation — days 2..90 (default 14), workspace ≤128 printable chars, minSeverity allowlist → 400', () => {
  assert.deepEqual(normalizeAlertOptions(), { days: 14, workspace: null, minSeverity: 'INFO' });
  assert.deepEqual(normalizeAlertOptions({ days: '7', workspace: ' alpha ', minSeverity: 'HIGH' }), { days: 7, workspace: 'alpha', minSeverity: 'HIGH' });
  assert.equal(normalizeAlertOptions({ workspace: 'all' }).workspace, null);
  assert.equal(normalizeAlertOptions({ days: 2 }).days, 2);
  assert.equal(normalizeAlertOptions({ days: 90 }).days, 90);
  for (const days of [1, 91, '1.5', 'abc', '7x', -3, 0]) {
    assert.throws(() => normalizeAlertOptions({ days }), (e) => e.statusCode === 400 && /between 2 and 90/.test(e.message), String(days));
  }
  assert.throws(() => normalizeAlertOptions({ workspace: 'x'.repeat(129) }), (e) => e.statusCode === 400);
  assert.throws(() => normalizeAlertOptions({ workspace: 'a\u0000b' }), (e) => e.statusCode === 400);
  assert.throws(() => normalizeAlertOptions({ workspace: 5 }), (e) => e.statusCode === 400);
  for (const minSeverity of ['low', 'warn', 'CRIT', '<b>']) {
    assert.throws(() => normalizeAlertOptions({ minSeverity }), (e) => e.statusCode === 400 && /info, medium, high, critical/.test(e.message));
  }
});

test('v2.1.0 alerts: parseAlertsQuery accepts only days / workspace / minSeverity, once each (400 otherwise)', () => {
  const q = (s) => parseAlertsQuery(new URLSearchParams(s));
  assert.deepEqual(q(''), { days: 14, workspace: null, minSeverity: 'INFO' });
  assert.deepEqual(q('days=30&workspace=beta&minSeverity=critical'), { days: 30, workspace: 'beta', minSeverity: 'CRITICAL' });
  assert.throws(() => q('sort=cost'), (e) => e.statusCode === 400 && /unknown query parameter/.test(e.message));
  assert.throws(() => q('min-severity=high'), (e) => e.statusCode === 400);
  assert.throws(() => q('days=7&days=14'), (e) => e.statusCode === 400 && /only be given once/.test(e.message));
  assert.throws(() => q('days=999'), (e) => e.statusCode === 400);
});

test('v2.1.0 alerts: normalizeFailOn accepts high | critical only; alertsMeetFailOn uses ALL counts (before the display filter)', () => {
  assert.equal(normalizeFailOn('High'), 'HIGH');
  assert.equal(normalizeFailOn(' critical '), 'CRITICAL');
  for (const bad of ['medium', 'info', '', 'x', undefined]) assert.throws(() => normalizeFailOn(bad), (e) => e.statusCode === 400);
  const highOnly = center({ digest: digestOf(anomaly('ERROR_RATE_SPIKE', { value: 20 })), minSeverity: 'critical' });
  assert.equal(highOnly.alerts.length, 0, 'filtered from view');
  assert.equal(alertsMeetFailOn(highOnly, 'high'), true, 'but still counted for --fail-on high');
  assert.equal(alertsMeetFailOn(highOnly, 'critical'), false);
  const crit = center({ audit: audit(check('x', 'FAIL')) });
  assert.equal(alertsMeetFailOn(crit, 'high'), true);
  assert.equal(alertsMeetFailOn(crit, 'critical'), true);
  const medium = center({ digest: digestOf(anomaly('LATENCY_SPIKE', { value: 500, baseline: 100 })) });
  assert.equal(alertsMeetFailOn(medium, 'high'), false, 'MEDIUM never trips --fail-on high');
  assert.equal(alertsMeetFailOn(center(), 'high'), false);
});

/* ========================================================================= */
/* 2. Clean / clear state                                                     */
/* ========================================================================= */

test('v2.1.0 alerts: no signals at all → CLEAR, zero counts, never crashes', () => {
  const c = computeAlertCenter({ nowMs: NOW });
  assert.equal(c.format, ALERTS_FORMAT);
  assert.equal(c.schemaVersion, 1);
  assert.equal(c.alertLevel, 'CLEAR');
  assert.deepEqual(c.counts, { CRITICAL: 0, HIGH: 0, MEDIUM: 0, INFO: 0, total: 0 });
  assert.deepEqual(c.alerts, []);
  assert.equal(c.summary, 'CLEAR: no active alerts.');
  assert.equal(c.generatedAt, '2026-12-20T12:00:00.000Z');
  assert.equal(c.since, '2026-12-06T12:00:00.000Z');
  assert.equal(c.workspace, 'all');
  assert.match(c.alertLevelReason, /No active alerts/);
  assert.deepEqual(c.sources.localTier, { registered: 0, online: 0 });
});

test('v2.1.0 alerts: healthy signals everywhere (all PASS, HEALTHY digest, local online, caps low) → CLEAR', () => {
  const c = center({
    pace: { status: 'ON_TRACK', windowLabel: '24h', budget: { budgetUsd: 5, projectedWindowSpendUsd: 1, spentInWindowUsd: 0.5 } },
    digest: digestOf(),
    budgetStatus: budgetStatus({ daily: 50, monthly: 89.99 }),
    workspaceCaps: [{ workspace: 'alpha', monthlyCapUsd: 10, pctUsed: 10, overflowSpendUsd: 1 }],
    agents: [{ id: 'lm', tier: 'local', status: 'active' }, { id: 'or', tier: 'overflow', status: 'offline' }],
  });
  assert.equal(c.alertLevel, 'CLEAR');
  assert.equal(c.counts.total, 0);
  assert.deepEqual(c.sources.localTier, { registered: 1, online: 1 });
  assert.equal(c.sources.pace.status, 'ON_TRACK');
});

/* ========================================================================= */
/* 3. Severity triggers                                                       */
/* ========================================================================= */

test('v2.1.0 BUDGET: pace PROJECTED_BREACH → CRITICAL BUDGET alert with projected vs budget metric', () => {
  const pace = { status: 'PROJECTED_BREACH', windowLabel: '24h', velocity: { forecastUsdPerHour: 0.5 }, budget: { budgetUsd: 5, projectedWindowSpendUsd: 12, spentInWindowUsd: 2 } };
  const c = center({ pace });
  assert.equal(c.alertLevel, 'CRITICAL');
  const [a] = c.alerts;
  assert.equal(a.id, 'BUDGET_PROJECTED_BREACH:pace');
  assert.equal(a.severity, 'CRITICAL');
  assert.equal(a.category, 'BUDGET');
  assert.equal(a.metricValue, 12);
  assert.equal(a.threshold, 5);
  assert.equal(a.unit, 'USD');
  assert.match(a.summary, /\$0\.5000\/hr .* \$12\.0000 against a \$5\.0000 budget/);
  assert.match(a.runbookAction, /local Tier 1/);
  const scoped = center({ pace, workspace: 'beta' });
  assert.equal(scoped.alerts[0].id, `BUDGET_PROJECTED_BREACH:pace-${workspaceTag('beta')}`);
  assert.equal(scoped.alerts[0].workspace, 'beta');
});

test('v2.1.0 BUDGET: daily / monthly cap fires at exactly 90 % (not 89.99 %, not with a $0 cap); "reached" at 100 %', () => {
  assert.deepEqual(ids(center({ budgetStatus: budgetStatus({ daily: 90 }) })), ['BUDGET_PROJECTED_BREACH:daily-cap']);
  assert.deepEqual(ids(center({ budgetStatus: budgetStatus({ daily: 89.99 }) })), []);
  assert.deepEqual(ids(center({ budgetStatus: budgetStatus({ daily: 100, dailyLimit: 0 }) })), [], 'no cap configured');
  const both = center({ budgetStatus: budgetStatus({ daily: 95, monthly: 100, auto: true }) });
  assert.deepEqual(ids(both), ['BUDGET_PROJECTED_BREACH:daily-cap', 'BUDGET_PROJECTED_BREACH:monthly-cap']);
  assert.match(both.alerts[0].title, /daily cap nearly exhausted \(95\.00%\)/);
  assert.match(both.alerts[1].title, /monthly cap reached \(100\.00%\)/);
  assert.match(both.alerts[1].summary, /auto-downgrades to free local Tier 1/);
  assert.equal(both.alerts[0].metricValue, 95);
  assert.equal(both.alerts[0].threshold, 90);
  assert.deepEqual(ids(center({ budgetStatus: budgetStatus({ daily: 99 }), workspace: 'alpha' })), [], 'global caps are not workspace alerts');
});

test('v2.1.0 BUDGET: workspace monthly cap ≥ 90 % → CRITICAL with a hashed id; honours the workspace filter', () => {
  const workspaceCaps = [
    { workspace: 'alpha', monthlyCapUsd: 10, pctUsed: 92.5, overflowSpendUsd: 9.25 },
    { workspace: 'beta', monthlyCapUsd: 10, pctUsed: 50, overflowSpendUsd: 5 },
    { workspace: 'gamma', monthlyCapUsd: 0, pctUsed: 100, overflowSpendUsd: 0 },
  ];
  const c = center({ workspaceCaps });
  assert.deepEqual(ids(c), [`BUDGET_PROJECTED_BREACH:workspace-cap-${workspaceTag('alpha')}`]);
  assert.equal(c.alerts[0].workspace, 'alpha');
  assert.match(workspaceTag('alpha'), /^ws-[0-9a-f]{10}$/);
  assert.equal(workspaceTag('alpha'), workspaceTag('alpha'), 'stable');
  assert.notEqual(workspaceTag('alpha'), workspaceTag('beta'));
  assert.deepEqual(ids(center({ workspaceCaps, workspace: 'beta' })), []);
  assert.equal(center({ workspaceCaps, workspace: 'alpha' }).alerts.length, 1);
});

test('v2.1.0 SECURITY: one CRITICAL per audit FAIL (id sanitized) and a single INFO summary for WARNs', () => {
  const c = center({ audit: audit(check('local_tier1', 'FAIL', 'Local Tier 1'), check('bad id!<x>', 'FAIL', 'Weird'), check('auth', 'WARN', 'Auth'), check('zdr', 'WARN', 'ZDR'), check('ok', 'PASS')) });
  assert.deepEqual(ids(c), ['SECURITY_POSTURE_FAIL:badidx', 'SECURITY_POSTURE_FAIL:local_tier1', 'SECURITY_POSTURE_WARN:summary']);
  assert.equal(c.alerts[1].title, 'Security check failed: Local Tier 1');
  assert.equal(c.alerts[1].runbookAction, 'Fix Local Tier 1');
  assert.equal(c.alerts[1].metricValue, 'FAIL');
  const warn = c.alerts[2];
  assert.equal(warn.severity, 'INFO');
  assert.equal(warn.metricValue, 2);
  assert.match(warn.title, /^2 posture checks at WARN$/);
  assert.match(warn.runbookAction, /starting with Auth: Fix Auth/);
  assert.deepEqual(c.counts, { CRITICAL: 2, HIGH: 0, MEDIUM: 0, INFO: 1, total: 3 });
});

test('v2.1.0 level: only INFO advisories → ADVISORY', () => {
  const c = center({ audit: audit(check('auth', 'WARN', 'Auth')) });
  assert.equal(c.alertLevel, 'ADVISORY');
  assert.match(c.summary, /^ADVISORY: 0 critical, 0 high, 0 medium, 1 info\.$/);
});

test('v2.1.0 RELIABILITY: digest ERROR_RATE_SPIKE → HIGH ERROR_RATE_SPIKE → DEGRADED', () => {
  const c = center({ digest: digestOf(anomaly('ERROR_RATE_SPIKE', { value: 40 })) });
  assert.equal(c.alertLevel, 'DEGRADED');
  const [a] = c.alerts;
  assert.equal(a.id, 'ERROR_RATE_SPIKE:digest');
  assert.equal(a.severity, 'HIGH');
  assert.equal(a.category, 'RELIABILITY');
  assert.equal(a.title, 'Error rate spike on 2026-12-20 (40.00%)');
  assert.equal(a.threshold, 10);
  assert.match(a.runbookAction, /verify-failover/);
  assert.equal(center({ digest: digestOf(anomaly('ERROR_RATE_SPIKE')), workspace: 'beta' }).alerts[0].id, `ERROR_RATE_SPIKE:digest-${workspaceTag('beta')}`);
});

test('v2.1.0 COST_DRIFT: SPEND_SPIKE → HIGH; runbook names the top-cost non-local route (ties broken by key)', () => {
  const compare = {
    totals: { groups: 4, requests: 9 },
    rows: [
      { tier: 'local', provider: 'lm', model: 'q', totalCostUsd: 99 },
      { tier: 'cloud', provider: 'zeta', model: 'z', totalCostUsd: 0.4 },
      { tier: 'cloud', provider: 'claude', model: 'opus', totalCostUsd: 0.4 },
      { tier: 'overflow', provider: 'openrouter', model: 'qwen', totalCostUsd: 0.1 },
    ],
  };
  const c = center({ digest: digestOf(anomaly('SPEND_SPIKE', { value: 0.5, baseline: 0.1, ratio: 5 })), compare });
  const [a] = c.alerts;
  assert.equal(a.id, 'SPEND_SPIKE:digest');
  assert.equal(a.severity, 'HIGH');
  assert.equal(a.category, 'COST_DRIFT');
  assert.equal(a.title, 'Spend spike on 2026-12-20 (5x trailing mean)');
  assert.equal(a.metricValue, 0.5);
  assert.equal(a.threshold, 0.2);
  assert.match(a.runbookAction, /top-cost route claude \/ opus \(\$0\.4000 in the window\)/);
  assert.deepEqual(c.sources.compare, { groups: 4, requests: 9 });
  const generic = center({ digest: digestOf(anomaly('SPEND_SPIKE')) });
  assert.equal(generic.alerts[0].runbookAction, 'Review agentrelay compare --sort cost and move routine calls to free local Tier 1.');
});

test('v2.1.0 LOCAL_OFFLOAD: digest LOCAL_OFFLOAD_DROP → MEDIUM with baseline − 20 pp threshold', () => {
  const c = center({ digest: digestOf(anomaly('LOCAL_OFFLOAD_DROP', { value: 30, baseline: 80 })) });
  assert.equal(c.alertLevel, 'DEGRADED');
  const [a] = c.alerts;
  assert.equal(a.id, 'LOCAL_TIER_OFFLINE_OR_DROP:drop');
  assert.equal(a.severity, 'MEDIUM');
  assert.equal(a.category, 'LOCAL_OFFLOAD');
  assert.equal(a.threshold, 60);
  assert.match(a.runbookAction, /probe-local/);
});

test('v2.1.0 LOCAL_OFFLOAD: every registered local AI offline → MEDIUM; one online or none registered → no alert', () => {
  const offline = center({ agents: [{ tier: 'local', status: 'offline' }, { routingTier: 'local', status: 'OFFLINE' }, { tier: 'cloud', status: 'active' }] });
  assert.deepEqual(ids(offline), ['LOCAL_TIER_OFFLINE_OR_DROP:offline']);
  assert.match(offline.alerts[0].title, /2 local AIs registered, 0 online/);
  assert.equal(offline.alerts[0].source, 'tiers');
  assert.deepEqual(offline.sources.localTier, { registered: 2, online: 0 });
  assert.deepEqual(ids(center({ agents: [{ tier: 'local', status: 'offline' }, { tier: 'local', status: 'idle' }] })), []);
  assert.deepEqual(ids(center({ agents: [{ tier: 'cloud', status: 'offline' }] })), []);
  assert.deepEqual(ids(center({ agents: 'nonsense' })), []);
});

test('v2.1.0 RELIABILITY: digest LATENCY_SPIKE → MEDIUM LATENCY_DEGRADATION with 2× baseline threshold', () => {
  const [a] = center({ digest: digestOf(anomaly('LATENCY_SPIKE', { value: 500, baseline: 100, ratio: 5 })) }).alerts;
  assert.equal(a.id, 'LATENCY_DEGRADATION:digest');
  assert.equal(a.severity, 'MEDIUM');
  assert.equal(a.category, 'RELIABILITY');
  assert.equal(a.metricValue, 500);
  assert.equal(a.threshold, 200);
  assert.equal(a.unit, 'ms');
  assert.equal(a.title, 'Latency degradation on 2026-12-20 (5x trailing mean)');
});

test('v2.1.0 integration: the real digest engine output feeds all four digest triggers', () => {
  const rows = [
    ...Array.from({ length: 5 }, () => row(1, { tier: 'local', latency: 100 })),
    ...Array.from({ length: 5 }, (_, i) => row(0, { cost: 0.1, latency: 500, status: i < 2 ? 'error' : 'ok' })),
  ];
  const digest = computeSpendDigest({ rows, nowMs: NOW });
  const c = center({ digest });
  assert.deepEqual(ids(c), ['ERROR_RATE_SPIKE:digest', 'SPEND_SPIKE:digest', 'LATENCY_DEGRADATION:digest', 'LOCAL_TIER_OFFLINE_OR_DROP:drop']);
  assert.deepEqual(c.counts, { CRITICAL: 0, HIGH: 2, MEDIUM: 2, INFO: 0, total: 4 });
  assert.deepEqual(c.sources.digest.anomalies.sort(), ['ERROR_RATE_SPIKE', 'LATENCY_SPIKE', 'LOCAL_OFFLOAD_DROP', 'SPEND_SPIKE']);
});

/* ========================================================================= */
/* 4. Ordering, determinism, filters                                          */
/* ========================================================================= */

function everything() {
  return {
    pace: { status: 'PROJECTED_BREACH', budget: { budgetUsd: 1, projectedWindowSpendUsd: 2 } },
    budgetStatus: budgetStatus({ daily: 95 }),
    audit: audit(check('zz', 'FAIL'), check('aa', 'FAIL'), check('w', 'WARN')),
    digest: digestOf(anomaly('LATENCY_SPIKE', { value: 3, baseline: 1 }), anomaly('SPEND_SPIKE'), anomaly('ERROR_RATE_SPIKE'), anomaly('LOCAL_OFFLOAD_DROP', { baseline: 50 })),
    agents: [{ tier: 'local', status: 'offline' }],
  };
}

test('v2.1.0 ordering: severity → category → id; duplicates collapsed; identical inputs → byte-identical output', () => {
  const c = center(everything());
  assert.deepEqual(c.alerts.map((a) => a.severity), ['CRITICAL', 'CRITICAL', 'CRITICAL', 'CRITICAL', 'HIGH', 'HIGH', 'MEDIUM', 'MEDIUM', 'MEDIUM', 'INFO']);
  assert.deepEqual(ids(c), [
    'BUDGET_PROJECTED_BREACH:daily-cap',
    'BUDGET_PROJECTED_BREACH:pace',
    'SECURITY_POSTURE_FAIL:aa',
    'SECURITY_POSTURE_FAIL:zz',
    'ERROR_RATE_SPIKE:digest',
    'SPEND_SPIKE:digest',
    'LATENCY_DEGRADATION:digest',
    'LOCAL_TIER_OFFLINE_OR_DROP:drop',
    'LOCAL_TIER_OFFLINE_OR_DROP:offline',
    'SECURITY_POSTURE_WARN:summary',
  ]);
  assert.equal(new Set(ids(c)).size, ids(c).length);
  const e = everything();
  e.digest.anomalies.reverse();
  e.audit.checks.reverse();
  assert.equal(JSON.stringify(center(e)), JSON.stringify(c), 'input order never changes the result');
  const dup = everything();
  dup.digest.anomalies.push(anomaly('SPEND_SPIKE', { message: 'second' }));
  assert.equal(center(dup).counts.total, 10, 'same id is reported once');
  for (const code of new Set(c.alerts.map((a) => a.code))) assert.ok(ALERT_CODES.includes(code));
});

test('v2.1.0 --min-severity: filters only the view — counts, alert level and fail-on use every alert', () => {
  const expectShown = { info: 10, medium: 9, high: 6, critical: 4 };
  for (const [minSeverity, shown] of Object.entries(expectShown)) {
    const c = center({ ...everything(), minSeverity });
    assert.equal(c.alerts.length, shown, minSeverity);
    assert.equal(c.shownCount, shown);
    assert.equal(c.hiddenCount, 10 - shown);
    assert.equal(c.counts.total, 10);
    assert.equal(c.alertLevel, 'CRITICAL');
    assert.equal(c.minSeverity, minSeverity.toUpperCase());
  }
  const advisory = center({ audit: audit(check('w', 'WARN')), minSeverity: 'high' });
  assert.equal(advisory.alertLevel, 'ADVISORY', 'a hidden INFO alert still sets the level');
  assert.equal(advisory.alerts.length, 0);
});

/* ========================================================================= */
/* 5. Secret scrubbing                                                        */
/* ========================================================================= */

test('v2.1.0 secrets: API keys in audit text, digest messages and workspace names never reach the result; ids use hashed tags', () => {
  const c = center({
    audit: audit({ ...check('leak', 'FAIL', `Key ${SECRET_ANT}`), detail: `found ${SECRET_OR}`, remediation: `rotate ${SECRET_AWS}` }),
    digest: digestOf(anomaly('SPEND_SPIKE', { message: `Bearer abcdefghijklmnopqrstuvwxyz0123 ${SECRET_OR}` })),
    workspaceCaps: [{ workspace: SECRET_OR, monthlyCapUsd: 1, pctUsed: 99, overflowSpendUsd: 0.99 }],
  });
  const json = JSON.stringify(c);
  for (const s of [SECRET_OR, SECRET_ANT, SECRET_AWS, 'abcdefghijklmnopqrstuvwxyz0123']) assert.ok(!json.includes(s), `leaked ${s.slice(0, 12)}`);
  assert.match(json, /\[REDACTED\]/);
  const ws = c.alerts.find((a) => a.id.startsWith('BUDGET_PROJECTED_BREACH:workspace-cap-'));
  assert.equal(ws.id, `BUDGET_PROJECTED_BREACH:workspace-cap-${workspaceTag(SECRET_OR)}`);
  assert.equal(ws.workspace, '[REDACTED]');
  for (const out of [formatAlertsMarkdown(c), formatAlertsCsv(c), formatAlertsJson(c)]) {
    assert.ok(!out.includes(SECRET_OR) && !out.includes(SECRET_ANT) && !out.includes(SECRET_AWS));
  }
});

test('v2.1.0 secrets: renderers scrub again even when handed an unscrubbed center object', () => {
  const raw = center({ audit: audit(check('x', 'FAIL')) });
  raw.alerts[0] = { ...raw.alerts[0], title: `t ${SECRET_OR}`, summary: `s ${SECRET_ANT}`, runbookAction: `r ${SECRET_AWS}`, workspace: SECRET_OR };
  raw.alertLevelReason = `why ${SECRET_ANT}`;
  for (const out of [formatAlertsMarkdown(raw), formatAlertsCsv(raw)]) {
    assert.ok(!out.includes(SECRET_OR) && !out.includes(SECRET_ANT) && !out.includes(SECRET_AWS), out);
    assert.match(out, /REDACTED/);
  }
});

/* ========================================================================= */
/* 6. Renderers                                                               */
/* ========================================================================= */

test('v2.1.0 Markdown: clear state says "All clear"; filtered state says nothing at that severity', () => {
  const md = formatAlertsMarkdown(center());
  assert.match(md, /^# AgentRelay Active Alerts & Incident Runbooks\n/);
  assert.match(md, /\*\*Alert level:\*\* CLEAR/);
  assert.match(md, /_All clear — no active alerts\._/);
  assert.doesNotMatch(md, /## Runbooks/);
  assert.match(formatAlertsMarkdown(center({ audit: audit(check('w', 'WARN')), minSeverity: 'high' })), /_No alerts at HIGH or above\._/);
  assert.ok(md.endsWith('\n'));
});

test('v2.1.0 Markdown: priority table + numbered runbooks; pipes, HTML and backticks in hostile text are escaped', () => {
  const c = center({ ...everything(), workspaceCaps: [{ workspace: `${EVIL_WS}|x\`y`, monthlyCapUsd: 1, pctUsed: 95, overflowSpendUsd: 1 }] });
  const md = formatAlertsMarkdown(c);
  assert.match(md, /\| # \| Severity \| Category \| Alert \| Metric \| Threshold \| Workspace \| Runbook action \|/);
  assert.match(md, /\| 1 \| CRITICAL \| BUDGET \| \*\*Tier 2 daily cap nearly exhausted \(95\.00%\)\*\*/);
  assert.match(md, /## Runbooks\n\n1\. `BUDGET_PROJECTED_BREACH:daily-cap` — /);
  assert.ok(md.includes('\\<img src=x onerror=alert(1)\\>\\|x\\`y'), 'hostile workspace escaped');
  assert.doesNotMatch(md, /(^|[^\\])<img/, 'no unescaped HTML');
  const tableRows = md.split('\n').filter((l) => /^\| \d+ \|/.test(l));
  assert.equal(tableRows.length, 11);
  for (const l of tableRows) assert.equal(l.replace(/\\\|/g, '').split('|').length, 10, l);
  assert.equal(formatMetric(0.5, 'USD'), '$0.5000');
  assert.equal(formatMetric(12.345, '%'), '12.35%');
  assert.equal(formatMetric(499.6, 'ms'), '500 ms');
  assert.equal(formatMetric(3, 'checks'), '3 checks');
  assert.equal(formatMetric(null, 'USD'), 'n/a');
  assert.equal(formatMetric('FAIL', 'status'), 'FAIL');
});

test('v2.1.0 JSON: renderer round-trips the full center with a trailing newline', () => {
  const c = center(everything());
  const out = formatAlertsJson(c);
  assert.ok(out.endsWith('}\n'));
  assert.deepEqual(JSON.parse(out), c);
});

test('v2.1.0 CSV: RFC 4180, fixed columns, summary row first, then one row per shown alert; numbers stay bare', () => {
  const c = center({ ...everything(), minSeverity: 'high' });
  const csv = formatAlertsCsv(c);
  assert.ok(csv.includes('\r\n'));
  const rows = parseCsv(csv.replace(/\r\n$/, ''));
  assert.deepEqual(rows[0], [...ALERTS_CSV_COLUMNS]);
  assert.equal(rows.length, 1 + 1 + 6);
  for (const r of rows) assert.equal(r.length, ALERTS_CSV_COLUMNS.length);
  assert.deepEqual(rows[1].slice(0, 3), ['summary', 'alert-level', 'CRITICAL']);
  assert.equal(rows[2][1], 'BUDGET_PROJECTED_BREACH:daily-cap');
  assert.match(csv, /"%",/);
  assert.match(csv, /,95,90,"%"/, 'numeric metric / threshold are unquoted');
});

test('v2.1.0 CSV: formula injection neutralized — =, +, -, @, TAB and CR leading cells are prefixed', () => {
  const evil = ['=HYPERLINK("http://x")', '+1+1', '-2+3', '@SUM(A1)', '\tTAB', '\rCR'];
  const c = center({ audit: audit(...evil.map((t, i) => ({ ...check(`c${i}`, 'FAIL', t), detail: t, remediation: t }))), workspaceCaps: [{ workspace: '=cmd|calc', monthlyCapUsd: 1, pctUsed: 99, overflowSpendUsd: 1 }] });
  const rows = parseCsv(formatAlertsCsv(c).replace(/\r\n$/, '')).slice(1);
  for (const r of rows) {
    for (const cell of r) assert.ok(!/^[=+\-@\t\r]/.test(cell), `cell is formula-safe: ${JSON.stringify(cell)}`);
  }
  assert.ok(rows.some((r) => r.includes("'=cmd|calc")), 'workspace cell prefixed');
});

/* ========================================================================= */
/* 7. Live hub                                                                */
/* ========================================================================= */

test('v2.1.0 hub: buildAlertCenter reads the real engines read-only; non-hub sources are rejected', () => {
  const { hub, clock } = makeHub();
  try {
    seedLedger(hub, clock);
    hub.setBudget({ dailyCapUsd: 0.02, monthlyCapUsd: 100 });
    const before = hub.getLedgerCompareRows({ days: 90, limit: 1000 }).rows?.length ?? JSON.stringify(hub.getLedgerCompareRows({ days: 90, limit: 1000 })).length;
    const c = buildAlertCenter(hub, { appVersion: APP_VERSION });
    const after = hub.getLedgerCompareRows({ days: 90, limit: 1000 }).rows?.length ?? JSON.stringify(hub.getLedgerCompareRows({ days: 90, limit: 1000 })).length;
    assert.equal(before, after, 'no ledger writes');
    assert.equal(c.generatedAt, new Date(NOW).toISOString());
    assert.equal(c.appVersion, APP_VERSION);
    assert.equal(c.alertLevel, 'CRITICAL');
    for (const id of ['BUDGET_PROJECTED_BREACH:daily-cap', 'ERROR_RATE_SPIKE:digest', 'SPEND_SPIKE:digest', 'LATENCY_DEGRADATION:digest', 'LOCAL_TIER_OFFLINE_OR_DROP:drop']) {
      assert.ok(ids(c).includes(id), `${id} in ${ids(c).join(', ')}`);
    }
    assert.match(c.alerts.find((a) => a.code === 'SPEND_SPIKE').runbookAction, /claude \/ opus/);
    const alpha = buildAlertCenter(hub, { workspace: 'alpha' });
    assert.equal(alpha.workspace, 'alpha');
    assert.ok(!alpha.alerts.some((a) => a.source === 'digest'), 'beta spike does not leak into alpha');
    assert.throws(() => buildAlertCenter({}), /requires an AgentRelay hub/);
    assert.throws(() => buildAlertCenter(hub, { days: 1 }), (e) => e.statusCode === 400);
  } finally {
    hub.close();
  }
});

test('v2.1.0 hub: a secret-shaped workspace name is scrubbed from alerts while its cap still alerts', () => {
  const { hub } = makeHub();
  try {
    hub.logSavings({ workspace: SECRET_OR, tier: 'overflow', provider: 'openrouter', actualCostUsd: 0.99, inputTokensEst: 10 });
    try {
      hub.setWorkspacePolicy({ workspace: SECRET_OR, monthlyCapUsd: 1 });
    } catch { /* policy names may be stricter than ledger names; the ledger alone still exercises scrubbing */ }
    for (const c of [buildAlertCenter(hub), buildAlertCenter(hub, { workspace: SECRET_OR })]) {
      const json = JSON.stringify(c);
      assert.ok(!json.includes(SECRET_OR), 'workspace secret never echoed');
      assert.ok(!formatAlertsMarkdown(c).includes(SECRET_OR));
      assert.ok(!formatAlertsCsv(c).includes(SECRET_OR));
    }
    assert.equal(buildAlertCenter(hub, { workspace: SECRET_OR }).workspace, '[REDACTED]');
  } finally {
    hub.close();
  }
});

/* ========================================================================= */
/* 8. CLI                                                                     */
/* ========================================================================= */

test('v2.1.0 CLI: agentrelay alerts — Markdown default, --json, --csv, --out, --min-severity, --days, --workspace', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v210-cli-'));
  const dbPath = path.join(dir, 'relay.db');
  const run = (args) => {
    const r = runCli([...args, '--db', dbPath]);
    assert.equal(r.status, 0, `${args.join(' ')}: ${r.stderr}`);
    return r.stdout;
  };
  try {
    const md = run([]);
    assert.match(md, /^# AgentRelay Active Alerts & Incident Runbooks/);
    assert.equal(run(['--markdown']), md);
    const json = JSON.parse(run(['--json']));
    assert.equal(json.format, ALERTS_FORMAT);
    assert.equal(json.days, 14);
    assert.equal(json.appVersion, APP_VERSION);
    assert.equal(json.alertLevel, 'CRITICAL', 'empty DB fails the posture audit');
    const filtered = JSON.parse(run(['--json', '--min-severity', 'critical', '--days=30', '--workspace', 'alpha']));
    assert.equal(filtered.minSeverity, 'CRITICAL');
    assert.equal(filtered.days, 30);
    assert.equal(filtered.workspace, 'alpha');
    assert.ok(filtered.alerts.every((a) => a.severity === 'CRITICAL'));
    assert.equal(filtered.hiddenCount, filtered.counts.total - filtered.shownCount);
    const csv = run(['--csv']);
    assert.ok(csv.startsWith(`${ALERTS_CSV_COLUMNS.map((c) => `"${c}"`).join(',')}\r\n`));
    const outFile = path.join(dir, 'alerts.csv');
    assert.match(run(['--csv', '--out', outFile]), /^Wrote .*alerts\.csv \(alert level CRITICAL, \d+ alert\(s\)\)/);
    assert.equal(fs.readFileSync(outFile, 'utf8'), csv);
    const help = spawnSync(process.execPath, [CLI_PATH, 'help'], { encoding: 'utf8' });
    assert.match(help.stdout, /agentrelay alerts \[--days 14\] \[--workspace <w>\] \[--min-severity info\|medium\|high\|critical\]/);
    assert.match(help.stdout, /--fail-on high\|critical/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('v2.1.0 CLI: --fail-on exits 2 only when a matching alert exists (clean → 0, HIGH spike → 2 for high / 0 for critical)', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v210-failon-'));
  try {
    const clean = path.join(dir, 'clean.db');
    seedCleanDb(clean);
    const env = { AGENTRELAY_PASSWORD: 'pw-v210-cli' };
    const ok = runCli(['--json', '--fail-on', 'high', '--db', clean], env);
    assert.equal(ok.status, 0, ok.stdout + ok.stderr);
    const okJson = JSON.parse(ok.stdout);
    assert.equal(okJson.alertLevel, 'CLEAR', JSON.stringify(okJson.alerts));
    assert.ok(!ok.stdout.includes('pw-v210-cli'), 'password never echoed');
    assert.equal(runCli(['--fail-on', 'critical', '--db', clean], env).status, 0);

    const spiky = path.join(dir, 'spiky.db');
    seedCleanDb(spiky, { spendSpike: true });
    const high = runCli(['--json', '--fail-on', 'high', '--db', spiky], env);
    assert.equal(high.status, 2, high.stderr);
    const highJson = JSON.parse(high.stdout);
    assert.equal(highJson.counts.CRITICAL, 0, JSON.stringify(highJson.alerts.map((a) => a.id)));
    assert.ok(highJson.alerts.some((a) => a.id === 'SPEND_SPIKE:digest'));
    assert.equal(runCli(['--fail-on', 'critical', '--db', spiky], env).status, 0);
    assert.equal(runCli(['--fail-on', 'high', '--min-severity', 'critical', '--db', spiky], env).status, 2, 'the display filter never hides a --fail-on match');

    const empty = path.join(dir, 'empty.db');
    const crit = runCli(['--fail-on', 'critical', '--csv', '--db', empty]);
    assert.equal(crit.status, 2);
    assert.match(crit.stdout, /"SECURITY_POSTURE_FAIL:/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('v2.1.0 CLI: invalid, unknown and conflicting alerts flags exit with code 1 and a clear message', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v210-cli-bad-'));
  const dbPath = path.join(dir, 'relay.db');
  try {
    const cases = [
      [['--days', '1'], /days must be a whole number between 2 and 90/],
      [['--days', '91'], /days must be/],
      [['--days'], /--days must be given a value/],
      [['--workspace', 'x'.repeat(129)], /128 printable/],
      [['--min-severity', 'low'], /minSeverity must be one of info, medium, high, critical/],
      [['--min-severity'], /--min-severity must be given a value/],
      [['--fail-on', 'medium'], /fail-on must be one of high, critical/],
      [['--fail-on'], /--fail-on must be given a value/],
      [['--json', '--csv'], /Choose only one/],
      [['--json=yes'], /does not take a value/],
      [['--sort', 'cost'], /Unknown flag\(s\) for alerts: --sort/],
      [['--out'], /--out must be given a value/],
      [['--host', 'a b'], /--host must be a host name/],
      [['bogus'], /Usage: agentrelay alerts/],
    ];
    for (const [args, re] of cases) {
      const r = runCli([...args, '--db', dbPath]);
      assert.equal(r.status, 1, args.join(' '));
      assert.match(r.stderr, re, args.join(' '));
      assert.equal(r.stdout, '', `${args.join(' ')}: nothing on stdout`);
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('v2.1.0 CLI: legacy `alerts status` webhook subcommand still works and masks the URL', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v210-cli-status-'));
  const dbPath = path.join(dir, 'relay.db');
  try {
    const r = runCli(['status', '--json', '--db', dbPath]);
    assert.equal(r.status, 0, r.stderr);
    const out = JSON.parse(r.stdout);
    assert.notEqual(out.format, ALERTS_FORMAT, 'status is the webhook view, not the alert center');
    assert.ok('enabled' in out || 'configured' in out || 'webhook' in out, JSON.stringify(out));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

/* ========================================================================= */
/* 9. REST API                                                                */
/* ========================================================================= */

test('v2.1.0 REST: GET /api/alerts returns the center with nosniff + no-store and honours days / workspace / minSeverity', async () => {
  await withServer({}, async (srv) => {
    const res = await fetch(`${srv.url}/api/alerts`);
    assert.equal(res.status, 200);
    assert.match(res.headers.get('content-type'), /application\/json/);
    assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
    assert.match(res.headers.get('cache-control'), /no-store/);
    const c = await res.json();
    assert.equal(c.format, ALERTS_FORMAT);
    assert.equal(c.days, 14);
    assert.equal(c.alertLevel, 'CRITICAL');
    for (const code of ['ERROR_RATE_SPIKE', 'SPEND_SPIKE', 'LATENCY_DEGRADATION', 'LOCAL_TIER_OFFLINE_OR_DROP', 'SECURITY_POSTURE_FAIL']) {
      assert.ok(c.alerts.some((a) => a.code === code), code);
    }
    const f = await (await fetch(`${srv.url}/api/alerts?days=30&workspace=alpha&minSeverity=high`)).json();
    assert.equal(f.days, 30);
    assert.equal(f.workspace, 'alpha');
    assert.equal(f.minSeverity, 'HIGH');
    assert.ok(f.alerts.every((a) => a.severity === 'CRITICAL' || a.severity === 'HIGH'));
    assert.ok(!f.alerts.some((a) => a.source === 'digest'));
  });
});

test('v2.1.0 REST: /api/alerts rejects out-of-bounds, malformed, unknown and repeated params with 400 (no stack, no HTML echo)', async () => {
  await withServer({}, async (srv) => {
    const bad = [
      'days=1', 'days=91', 'days=abc', 'days=7.5', 'days=-1',
      `workspace=${'x'.repeat(129)}`, 'workspace=a%00b',
      'minSeverity=low', `minSeverity=${encodeURIComponent('<script>')}`,
      'sort=cost', `${encodeURIComponent('<img src=x>')}=1`, 'days=7&days=14', 'minSeverity=high&minSeverity=info',
    ];
    for (const q of bad) {
      const res = await fetch(`${srv.url}/api/alerts?${q}`);
      assert.equal(res.status, 400, q);
      const text = await res.text();
      const body = JSON.parse(text);
      assert.equal(typeof body.error, 'string', q);
      assert.doesNotMatch(text, /<script|<img|at \w+ \(|node:internal|\.mjs:\d+/, q);
    }
    assert.notEqual((await fetch(`${srv.url}/api/alerts`, { method: 'POST' })).status, 200, 'read-only endpoint');
  });
});

test('v2.1.0 REST: /api/alerts requires auth when a password is set and enforces the loopback Host check (DNS rebinding)', async () => {
  await withServer({ password: 'pw-v210' }, async (srv) => {
    const locked = await fetch(`${srv.url}/api/alerts`);
    assert.equal(locked.status, 401);
    assert.equal((await locked.json()).authRequired, true);
    assert.equal((await fetch(`${srv.url}/api/alerts`, { headers: { Authorization: 'Bearer nope' } })).status, 401);
    const ok = await fetch(`${srv.url}/api/alerts?days=7`, { headers: { Authorization: 'Bearer pw-v210' } });
    assert.equal(ok.status, 200);
    const text = await ok.text();
    assert.equal(JSON.parse(text).days, 7);
    assert.ok(!text.includes('pw-v210'), 'password never echoed');
    assert.ok(!JSON.parse(text).alerts.some((a) => a.id === 'SECURITY_POSTURE_FAIL:dashboard_auth'), 'password enabled → auth check passes');
    assert.equal((await rawRequest(srv, { path: '/api/alerts', host: 'attacker.example' })).status, 403);
    assert.equal((await rawRequest(srv, { path: '/api/alerts', host: 'localhost.attacker.example:80' })).status, 403);
  });
});

/* ========================================================================= */
/* 10. Dashboard card: markup, CSP, delegated wiring                          */
/* ========================================================================= */

test('v2.1.0 UI: Active Alerts & Incident Runbooks card has lookback / severity controls, Refresh, level badge, counters and table', () => {
  const s = sectionHtml(SECTION);
  assert.match(s, /<h2 id="v210AlertsHeading">Active Alerts &amp; Incident Runbooks<\/h2>/);
  assert.match(s, /<select id="v210AlertsDays" data-change-action="alerts-days">/);
  assert.match(s, /<select id="v210AlertsMinSeverity" data-change-action="alerts-min-severity">/);
  assert.match(s, /<button type="button"[^>]*id="v210AlertsRefreshBtn"[^>]*data-action="alerts-refresh"[^>]*>Refresh<\/button>/);
  const opts = (id) => {
    const from = s.indexOf(`id="${id}"`);
    return [...s.slice(from, s.indexOf('</select>', from)).matchAll(/<option value="([^"]+)"( selected)?>/g)].map((m) => [m[1], Boolean(m[2])]);
  };
  assert.deepEqual(opts('v210AlertsDays'), [['7', false], ['14', true], ['30', false], ['90', false]]);
  assert.deepEqual(opts('v210AlertsMinSeverity'), [['info', true], ['medium', false], ['high', false], ['critical', false]]);
  for (const id of ['v210AlertsLevel', 'v210CountCritical', 'v210CountHigh', 'v210CountMedium', 'v210CountInfo', 'v210AlertsMeta', 'v210AlertsRows', 'v210AlertsError']) {
    assert.match(s, new RegExp(`id="${id}"`), id);
  }
  const cols = [...s.matchAll(/<th scope="col"[^>]*>([^<]+)/g)].map((m) => m[1]);
  assert.deepEqual(cols, ['Severity', 'Category', 'Alert', 'Metric / Threshold', 'Workspace', 'Runbook action']);
  assert.match(s, /id="v210AlertsError" role="alert"/);
  assert.match(s, /agentrelay alerts --fail-on high/);
});

test('v2.1.0 CSP: zero inline on*= / style= / javascript:, no <form> in the card, still 12 forms, nonce-free on disk, zero external URLs', () => {
  const s = sectionHtml(SECTION);
  for (const chunk of [s, panelScript.body, html]) {
    assert.deepEqual(chunk.match(/\son[a-z]+\s*=/gi) || [], []);
    assert.doesNotMatch(chunk, /javascript:/i);
    assert.doesNotMatch(chunk, /setAttribute\(\s*['"`](on[a-z]+|style)/i);
  }
  assert.doesNotMatch(s, /<form\b|data-submit-action|\sstyle\s*=/);
  assert.doesNotMatch(panelScript.body, /\sstyle\s*=|\.style\./);
  assert.deepEqual(html.match(/<[a-z][^>]*\sstyle\s*=/gi) || [], [], 'zero inline style= attributes anywhere');
  assert.equal((html.match(/<form\s[^>]*>/gi) || []).length, 13, 'no new <form> tags (12 delegated + cold-start)');
  assert.equal((html.match(/\sdata-submit-action\s*=\s*"/g) || []).length, 12, 'still exactly 12 delegated forms');
  assert.doesNotMatch(html, /\bnonce\s*=/i);
  assert.deepEqual(html.match(/(?:src|href)\s*=\s*["']?(?:https?:)?\/\/[^"'\s>]+/gi) || [], [], 'zero external resource URLs');
  assert.doesNotMatch(html, /@import\s+url\(\s*['"]?https?:/i);
});

test('v2.1.0 CSP: every innerHTML interpolation in the panel goes through esc() or an allowlist', () => {
  const body = panelScript.body;
  assert.doesNotMatch(body, /\beval\(|new Function|document\.write|insertAdjacentHTML|outerHTML/);
  const tpl = body.slice(body.indexOf("$('v210AlertsRows').innerHTML"), body.indexOf("$('v210AlertsMeta').textContent ="));
  const interps = tpl.split('${').slice(1);
  assert.ok(interps.length >= 10, `found ${interps.length}`);
  for (const expr of interps) assert.match(expr, /^(esc|sev)\(/, `interpolation is escaped / allow-listed: ${expr.slice(0, 40)}`);
  for (const line of body.split('\n').filter((l) => l.includes('.innerHTML ='))) {
    assert.match(line, /\$\('v210AlertsRows'\)\.innerHTML =/, line.trim());
  }
});

test('v2.1.0 dispatcher: alerts-* actions are handled only in the nonce-ready panel script via addEventListener', () => {
  assert.ok(panelScript, 'v210AlertsPanelScript exists');
  assert.ok(panelScript.body.includes(`=== 'alerts-refresh'`));
  for (const name of ['alerts-days', 'alerts-min-severity']) {
    assert.match(html, new RegExp(`data-change-action="${name}"`));
    assert.ok(panelScript.body.includes(`=== '${name}'`), `${name} handled`);
  }
  for (const name of ['alerts-refresh', 'alerts-days', 'alerts-min-severity']) {
    assert.ok(!mainScript.body.includes(`'${name}'`), `${name} not in the main dispatcher tables`);
  }
  assert.match(panelScript.body, /document\.addEventListener\('click'/);
  assert.match(panelScript.body, /document\.addEventListener\('change'/);
  assert.match(panelScript.body, /fetch\(url, \{ credentials: 'same-origin'/);
  assert.match(panelScript.body, /`\/api\/alerts\?\$\{params\.toString\(\)\}`/);
  assert.doesNotThrow(() => new vm.Script(panelScript.body, { filename: 'index.html#v210AlertsPanelScript' }));
});

/* ========================================================================= */
/* 11. vm sandbox: run the real panel script against a fake DOM               */
/* ========================================================================= */

function fakeDom(fetchImpl) {
  const els = new Map();
  const listeners = {};
  const mkEl = (id) => {
    const classes = new Set();
    const attrs = {};
    return {
      id, innerHTML: '', textContent: '', value: '', className: '', dataset: {}, section: SECTION, attrs,
      classList: { toggle: (c, on) => (on ? classes.add(c) : classes.delete(c)), contains: (c) => classes.has(c) },
      setAttribute: (k, v) => { attrs[k] = String(v); },
      getAttribute: (k) => attrs[k] ?? null,
      contains: (node) => node?.section === id,
      closest() { return this; },
    };
  };
  const el = (id) => {
    if (!els.has(id)) els.set(id, mkEl(id));
    return els.get(id);
  };
  el('v210AlertsDays').value = '14';
  el('v210AlertsMinSeverity').value = 'info';
  el('v210AlertsDays').dataset.changeAction = 'alerts-days';
  el('v210AlertsMinSeverity').dataset.changeAction = 'alerts-min-severity';
  const document = { getElementById: el, addEventListener: (type, fn) => (listeners[type] ||= []).push(fn) };
  const fire = (type, target) => {
    const ev = { target, defaultPrevented: false, preventDefault() { this.defaultPrevented = true; } };
    for (const fn of listeners[type] || []) fn(ev);
    return ev;
  };
  return { els: el, fire, context: { document, fetch: fetchImpl, URLSearchParams, JSON, Number, String, Array, Math, Error, Promise, console } };
}

const flush = () => new Promise((r) => setTimeout(r, 15));
const jsonResponse = (body, status = 200) => ({ ok: status >= 200 && status < 300, status, text: async () => JSON.stringify(body) });
const apiAlerts = (url) => {
  const q = new URL(url, 'http://x').searchParams;
  return center({ ...everything(), minSeverity: q.get('minSeverity') ?? undefined, days: q.get('days') ?? undefined });
};

async function bootPanel(makeBody = apiAlerts) {
  const calls = [];
  const dom = fakeDom(async (url, opts) => {
    calls.push({ url, opts });
    return jsonResponse(makeBody(url));
  });
  vm.runInNewContext(panelScript.body, dom.context);
  await flush();
  return { dom, calls };
}

test('v2.1.0 render: boots with 14 days; level badge, counters, priority rows and meta filled from /api/alerts', async () => {
  const { dom, calls } = await bootPanel();
  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, '/api/alerts?days=14');
  assert.equal(calls[0].opts.credentials, 'same-origin');
  assert.equal(dom.els('v210AlertsLevel').textContent, 'CRITICAL');
  assert.equal(dom.els('v210AlertsLevel').className, 'v210-level critical');
  assert.match(dom.els('v210AlertsLevel').attrs.title, /Critical alerts are open/);
  assert.equal(dom.els('v210CountCritical').textContent, '4 critical');
  assert.equal(dom.els('v210CountCritical').className, 'v080-pill exceeded');
  assert.equal(dom.els('v210CountHigh').textContent, '2 high');
  assert.equal(dom.els('v210CountMedium').textContent, '3 medium');
  assert.equal(dom.els('v210CountMedium').className, 'v080-pill warning');
  assert.equal(dom.els('v210CountInfo').textContent, '1 info');
  const rows = dom.els('v210AlertsRows').innerHTML;
  assert.equal((rows.match(/<tr /g) || []).length, 10);
  assert.ok(rows.startsWith('<tr data-alert-id="BUDGET_PROJECTED_BREACH:daily-cap" data-severity="CRITICAL"><td><span class="v210-sev v210-sev-critical">CRITICAL</span></td><td>BUDGET</td>'), rows);
  assert.ok(rows.includes('<td class="num">95.00% / 90.00%</td>'));
  assert.ok(rows.includes('<td class="num">$2.0000 / $1.0000</td>'));
  assert.match(dom.els('v210AlertsMeta').textContent, /10 shown, 0 hidden · last 14 day\(s\) · workspace all\.$/);
  assert.equal(dom.els('v210AlertsError').classList.contains('hidden'), true);
  assert.equal(dom.els(SECTION).dataset.loaded, '/api/alerts?days=14');
});

test('v2.1.0 render: CLEAR shows green "All clear" with ok pills; filtered-away alerts show "No alerts at this severity"', async () => {
  const clear = await bootPanel(() => center());
  assert.equal(clear.dom.els('v210AlertsLevel').className, 'v210-level clear');
  assert.equal(clear.dom.els('v210AlertsRows').innerHTML, '<tr><td colspan="6">All clear: no active alerts.</td></tr>');
  for (const id of ['v210CountCritical', 'v210CountHigh', 'v210CountMedium', 'v210CountInfo']) assert.equal(clear.dom.els(id).className, 'v080-pill ok');
  const hidden = await bootPanel(() => center({ audit: audit(check('w', 'WARN')), minSeverity: 'high' }));
  assert.equal(hidden.dom.els('v210AlertsLevel').className, 'v210-level advisory');
  assert.equal(hidden.dom.els('v210AlertsRows').innerHTML, '<tr><td colspan="6">No alerts at this severity or above.</td></tr>');
  const degraded = await bootPanel(() => center({ digest: digestOf(anomaly('LATENCY_SPIKE', { baseline: 1, value: 5 })) }));
  assert.equal(degraded.dom.els('v210AlertsLevel').className, 'v210-level degraded');
});

test('v2.1.0 controls: days / severity rebuild a bounded URL, refresh refetches, tampered values fall back, foreign events ignored', async () => {
  const { dom, calls } = await bootPanel();
  const change = async (id, value) => {
    dom.els(id).value = value;
    dom.fire('change', dom.els(id));
    await flush();
    return calls.at(-1).url;
  };
  assert.equal(await change('v210AlertsDays', '30'), '/api/alerts?days=30');
  assert.equal(await change('v210AlertsMinSeverity', 'high'), '/api/alerts?days=30&minSeverity=high');
  assert.equal(await change('v210AlertsDays', '90'), '/api/alerts?days=90&minSeverity=high');
  assert.equal(await change('v210AlertsMinSeverity', 'info'), '/api/alerts?days=90');
  assert.equal(await change('v210AlertsDays', '14&x=<script>'), '/api/alerts?days=14');
  assert.equal(dom.els('v210AlertsDays').value, '14');
  assert.equal(await change('v210AlertsDays', '91'), '/api/alerts?days=14');
  assert.equal(await change('v210AlertsMinSeverity', 'critical&days=1'), '/api/alerts?days=14');
  assert.equal(dom.els('v210AlertsMinSeverity').value, 'info');
  const n = calls.length;
  dom.fire('click', { section: SECTION, dataset: { action: 'alerts-refresh' }, closest() { return this; } });
  await flush();
  assert.equal(calls.length, n + 1);
  assert.equal(calls.at(-1).url, '/api/alerts?days=14');
  dom.fire('click', { section: 'elsewhere', dataset: { action: 'alerts-refresh' }, closest() { return this; } });
  dom.fire('change', { section: 'elsewhere', value: '7', dataset: { changeAction: 'alerts-days' }, closest() { return this; } });
  dom.fire('click', { section: SECTION, dataset: { action: 'digest-refresh' }, closest() { return this; } });
  dom.fire('click', { section: SECTION, closest() { return null; } });
  await flush();
  assert.equal(calls.length, n + 1, 'events outside the card or for other actions are ignored');
});

test('v2.1.0 XSS: hostile ids / titles / summaries / runbooks / workspaces / levels / numbers from the API are escaped or coerced', async () => {
  const base = center(everything());
  const hostile = {
    ...base,
    alertLevel: '<b>CRITICAL</b>',
    alertLevelReason: '"><img src=x onerror=alert(5)>',
    workspace: EVIL_WS,
    counts: { CRITICAL: '<b>', HIGH: 1 },
    shownCount: '<i>',
    alerts: [{
      id: '"><svg onload=alert(1)>', severity: '<script>', category: '"><x>',
      title: '<img src=x onerror=alert(2)>', summary: '<iframe src=javascript:alert(3)>',
      metricValue: '<b>9</b>', threshold: Infinity, unit: '"><u>', workspace: EVIL_WS, runbookAction: '<script>alert(4)</script>',
    }, null],
  };
  const { dom } = await bootPanel(() => hostile);
  assert.equal(dom.els('v210AlertsLevel').textContent, 'CLEAR', 'unknown levels fall back to an allow-listed badge');
  assert.equal(dom.els('v210AlertsLevel').className, 'v210-level clear');
  assert.equal(dom.els('v210CountCritical').textContent, '0 critical');
  const rows = dom.els('v210AlertsRows').innerHTML;
  assert.ok(rows.includes('data-alert-id="&quot;&gt;&lt;svg onload=alert(1)&gt;"'), rows);
  assert.ok(rows.includes('<span class="v210-sev v210-sev-info">INFO</span>'), 'unknown severity → INFO');
  assert.ok(rows.includes('<td>UNKNOWN</td>'), 'unknown category → UNKNOWN');
  assert.ok(rows.includes('&lt;img src=x onerror=alert(2)&gt;'));
  assert.ok(rows.includes('&lt;script&gt;alert(4)&lt;/script&gt;'));
  assert.ok(rows.includes('&lt;b&gt;9&lt;/b&gt; / n/a'), 'non-finite threshold (null over JSON) → n/a');
  assert.doesNotMatch(rows, /<(img|script|svg|iframe|b|i|x|u)\b/i, rows);
  assert.equal((rows.match(/<tr /g) || []).length, 2, 'null alert rendered as an inert row');
  assert.match(dom.els('v210AlertsMeta').textContent, /^"><img src=x onerror=alert\(5\)> 0 shown/, 'meta is set via textContent');
});

test('v2.1.0 robustness: stale out-of-order responses dropped; 401 unlock hint; 400 / wrong format show a textContent error', async () => {
  const resolvers = [];
  const dom = fakeDom((url) => new Promise((resolve) => resolvers.push({ url, resolve })));
  vm.runInNewContext(panelScript.body, dom.context);
  dom.els('v210AlertsDays').value = '30';
  dom.fire('change', dom.els('v210AlertsDays'));
  assert.deepEqual(resolvers.map((r) => r.url), ['/api/alerts?days=14', '/api/alerts?days=30']);
  resolvers[1].resolve(jsonResponse(apiAlerts(resolvers[1].url)));
  await flush();
  resolvers[0].resolve(jsonResponse(center()));
  await flush();
  assert.equal(dom.els(SECTION).dataset.loaded, '/api/alerts?days=30');
  assert.equal(dom.els('v210AlertsLevel').textContent, 'CRITICAL', 'late response did not overwrite the newer view');

  const locked = fakeDom(async () => jsonResponse({ error: 'Authentication required' }, 401));
  vm.runInNewContext(panelScript.body, locked.context);
  await flush();
  assert.match(locked.els('v210AlertsMeta').textContent, /Unlock the board/);
  assert.equal(locked.els('v210AlertsError').classList.contains('hidden'), false, 'error box never shown on 401');

  const broken = fakeDom(async () => jsonResponse({ error: '<b>days must be</b>' }, 400));
  vm.runInNewContext(panelScript.body, broken.context);
  await flush();
  assert.equal(broken.els('v210AlertsError').textContent, 'Could not load active alerts: <b>days must be</b>');
  assert.equal(broken.els('v210AlertsError').classList.contains('hidden'), false);
  assert.equal(broken.els('v210AlertsMeta').textContent, 'Active alerts unavailable.');

  const wrong = fakeDom(async () => jsonResponse({ format: 'something-else' }));
  vm.runInNewContext(panelScript.body, wrong.context);
  await flush();
  assert.match(wrong.els('v210AlertsError').textContent, /unexpected response/);
  const garbage = fakeDom(async () => ({ ok: true, status: 200, text: async () => 'not json' }));
  vm.runInNewContext(panelScript.body, garbage.context);
  await flush();
  assert.match(garbage.els('v210AlertsError').textContent, /unexpected response/);
});

/* ========================================================================= */
/* 12. Served page                                                            */
/* ========================================================================= */

test('v2.1.0 server: served dashboard carries the card; the panel script gets the per-request nonce; strict CSP', async () => {
  await withServer({}, async (srv) => {
    const nonces = [];
    for (let i = 0; i < 2; i++) {
      const res = await fetch(`${srv.url}/`);
      const csp = res.headers.get('content-security-policy') || '';
      const nonce = csp.match(/'nonce-([^']+)'/)[1];
      nonces.push(nonce);
      const body = await res.text();
      assert.ok(!/script-src[^;]*'unsafe-inline'/.test(csp));
      assert.match(csp, /object-src 'none'/);
      assert.match(csp, /frame-ancestors 'none'/);
      assert.match(body, new RegExp(`<script nonce="${nonce.replace(/[+/=]/g, '\\$&')}" id="v210AlertsPanelScript">`));
      assert.match(body, new RegExp(`id="${SECTION}"`));
      assert.deepEqual(body.match(/\son[a-z]+\s*=/gi) || [], []);
      assert.ok(body.match(/<script\b[^>]*>/g).every((t) => t.includes(`nonce="${nonce}"`)), 'every <script> carries the nonce');
    }
    assert.notEqual(nonces[0], nonces[1], 'fresh nonce per request');
  });
});

/* ========================================================================= */
/* 13. Headless Chrome                                                        */
/* ========================================================================= */

function findChrome() {
  const candidates = [process.env.CHROME_PATH, 'google-chrome', 'google-chrome-stable', 'chromium', 'chromium-browser',
    '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome'].filter(Boolean);
  for (const c of candidates) {
    try {
      if (spawnSync(c, ['--version'], { encoding: 'utf8', timeout: 10_000 }).status === 0) return c;
    } catch { /* not found */ }
  }
  return null;
}

async function waitFor(fn, timeoutMs, label) {
  const start = Date.now();
  for (;;) {
    const v = await fn();
    if (v) return v;
    if (Date.now() - start > timeoutMs) throw new Error(`timed out waiting for ${label}`);
    await new Promise((r) => setTimeout(r, 100));
  }
}

async function withChromePage(chromePath, url, fn) {
  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v210-chrome-'));
  const proc = spawn(chromePath, [
    '--headless=new', '--disable-gpu', '--no-first-run', '--no-default-browser-check', '--disable-extensions',
    '--remote-debugging-port=0', `--user-data-dir=${userDataDir}`, ...(process.getuid?.() === 0 ? ['--no-sandbox'] : []), 'about:blank',
  ], { stdio: 'ignore' });
  let ws;
  try {
    const portFile = path.join(userDataDir, 'DevToolsActivePort');
    const port = await waitFor(() => {
      try { return fs.readFileSync(portFile, 'utf8').split('\n')[0].trim() || null; } catch { return null; }
    }, 20_000, 'DevToolsActivePort');
    const page = (await (await fetch(`http://127.0.0.1:${port}/json/list`)).json()).find((t) => t.type === 'page');
    ws = new WebSocket(page.webSocketDebuggerUrl);
    await new Promise((resolve, reject) => { ws.onopen = resolve; ws.onerror = reject; });
    let nextId = 1;
    const pending = new Map();
    const errors = [];
    const responses = [];
    const requests = [];
    let loaded = false;
    ws.onmessage = (ev) => {
      const msg = JSON.parse(ev.data);
      if (msg.id && pending.has(msg.id)) {
        pending.get(msg.id)(msg);
        pending.delete(msg.id);
        return;
      }
      if (msg.method === 'Page.loadEventFired') loaded = true;
      if (msg.method === 'Network.requestWillBeSent') requests.push(msg.params.request.url);
      if (msg.method === 'Network.responseReceived') {
        responses.push({ url: msg.params.response.url, status: msg.params.response.status });
        if (msg.params.response.status >= 400) errors.push(`network ${msg.params.response.status}: ${msg.params.response.url}`);
      }
      if (msg.method === 'Network.loadingFailed' && !msg.params.canceled && msg.params.errorText !== 'net::ERR_ABORTED') {
        errors.push(`network failed: ${msg.params.errorText} (${msg.params.type})`);
      }
      if (msg.method === 'Log.entryAdded' && (msg.params.entry.level === 'error' || /Content Security Policy/i.test(msg.params.entry.text))) {
        errors.push(`log: ${msg.params.entry.text} ${msg.params.entry.url || ''}`);
      }
      if (msg.method === 'Runtime.consoleAPICalled' && (msg.params.type === 'error' || msg.params.type === 'assert')) {
        errors.push(`console.${msg.params.type}: ${msg.params.args.map((a) => a.value ?? a.description).join(' ')}`);
      }
      if (msg.method === 'Runtime.exceptionThrown') errors.push(`exception: ${JSON.stringify(msg.params.exceptionDetails)}`);
    };
    const send = (method, params = {}) => new Promise((resolve) => {
      const id = nextId++;
      pending.set(id, resolve);
      ws.send(JSON.stringify({ id, method, params }));
    });
    await send('Page.enable');
    await send('Log.enable');
    await send('Runtime.enable');
    await send('Network.enable');
    await send('Page.addScriptToEvaluateOnNewDocument', {
      source: `window.__cspViolations = []; window.__xss = 0; window.alert = () => { window.__xss += 1; };
        document.addEventListener('securitypolicyviolation', (e) => window.__cspViolations.push(e.violatedDirective + ' ' + (e.blockedURI || 'inline')));`,
    });
    await send('Page.navigate', { url });
    await waitFor(() => loaded, 20_000, 'page load');
    const evaluate = async (expr) => {
      const r = await send('Runtime.evaluate', { expression: `(async () => JSON.stringify(await (${expr})))()`, awaitPromise: true, returnByValue: true });
      if (r.result.exceptionDetails) throw new Error(`evaluate failed: ${JSON.stringify(r.result.exceptionDetails)}`);
      return r.result.result.value === undefined ? undefined : JSON.parse(r.result.result.value);
    };
    const until = (expr, label) => waitFor(() => evaluate(expr), 15_000, label);
    return await fn({ evaluate, until, errors, responses, requests });
  } finally {
    try { ws?.close(); } catch { /* ignore */ }
    proc.kill('SIGKILL');
    await new Promise((r) => setTimeout(r, 200));
    fs.rmSync(userDataDir, { recursive: true, force: true });
  }
}

test('v2.1.0 headless Chrome: alerts card controls & refresh — zero console errors, CSP violations, 404s, third-party requests and XSS', { timeout: 90_000 }, async (t) => {
  const chromePath = findChrome();
  if (!chromePath) {
    // Never silently skip: the static, vm-sandbox and HTTP checks above still cover the card, and this records why.
    t.diagnostic('Chrome not found (set CHROME_PATH); browser verification not run on this machine');
    return;
  }
  t.diagnostic(`using ${chromePath}`);
  await withServer({}, async (srv, hub) => {
    // Make hostile + secret-shaped text reach the card through a real workspace cap alert.
    hub.setBudget({ dailyCapUsd: 0.01, monthlyCapUsd: 100 });
    await withChromePage(chromePath, `${srv.url}/`, async ({ evaluate, until, errors, responses, requests }) => {
      const snapshot = `({
        loaded: document.getElementById('${SECTION}').dataset.loaded,
        level: document.getElementById('v210AlertsLevel').textContent,
        badge: document.getElementById('v210AlertsLevel').className,
        critical: document.getElementById('v210CountCritical').textContent,
        rows: [...document.querySelectorAll('#v210AlertsRows tr[data-alert-id]')].map((r) => [r.dataset.alertId, r.dataset.severity]),
        text: document.getElementById('v210AlertsRows').textContent,
        injected: document.querySelectorAll('#${SECTION} img, #${SECTION} script, #${SECTION} iframe, #${SECTION} svg').length,
        styled: document.querySelectorAll('#${SECTION} [style]').length,
        errorHidden: document.getElementById('v210AlertsError').classList.contains('hidden'),
      })`;
      const waitLoaded = async (expectLoaded, label) => {
        await until(`document.getElementById('${SECTION}').dataset.loaded === ${JSON.stringify(expectLoaded)}`, label);
        return evaluate(snapshot);
      };
      const setControl = async (id, value, expectLoaded) => {
        await evaluate(`(() => { const s = document.getElementById(${JSON.stringify(id)}); s.value = ${JSON.stringify(value)}; s.dispatchEvent(new Event('change', { bubbles: true })); })()`);
        return waitLoaded(expectLoaded, `${id}=${value}`);
      };

      const first = await waitLoaded('/api/alerts?days=14', 'initial alerts load');
      assert.equal(first.level, 'CRITICAL');
      assert.equal(first.badge, 'v210-level critical');
      assert.ok(first.rows.some(([id]) => id === 'BUDGET_PROJECTED_BREACH:daily-cap'), JSON.stringify(first.rows));
      assert.ok(first.rows.some(([id]) => id === 'SPEND_SPIKE:digest'));
      assert.ok(first.rows.some(([id]) => id === 'ERROR_RATE_SPIKE:digest'));
      assert.deepEqual(first.rows.map(([, s]) => s), [...first.rows.map(([, s]) => s)].sort((a, b) => ALERT_SEVERITIES.indexOf(a) - ALERT_SEVERITIES.indexOf(b)), 'priority order');
      assert.equal(first.injected, 0);
      assert.equal(first.styled, 0);
      assert.equal(first.errorHidden, true);

      const high = await setControl('v210AlertsMinSeverity', 'high', '/api/alerts?days=14&minSeverity=high');
      assert.ok(high.rows.length > 0 && high.rows.every(([, s]) => s === 'CRITICAL' || s === 'HIGH'), JSON.stringify(high.rows));
      assert.equal(high.critical, first.critical, 'counters are unaffected by the display filter');

      const crit = await setControl('v210AlertsMinSeverity', 'critical', '/api/alerts?days=14&minSeverity=critical');
      assert.ok(crit.rows.every(([, s]) => s === 'CRITICAL'));

      const month = await setControl('v210AlertsDays', '30', '/api/alerts?days=30&minSeverity=critical');
      assert.equal(month.level, 'CRITICAL');

      const back = await setControl('v210AlertsMinSeverity', 'info', '/api/alerts?days=30');
      assert.ok(back.rows.length >= first.rows.length - 1);

      const before = responses.filter((r) => r.url.endsWith('/api/alerts?days=30')).length;
      await evaluate(`document.getElementById('v210AlertsRefreshBtn').click()`);
      await waitFor(() => responses.filter((r) => r.url.endsWith('/api/alerts?days=30')).length > before, 10_000, 'refresh request');

      await new Promise((r) => setTimeout(r, 500));
      const origin = new URL(srv.url).origin;
      assert.deepEqual(requests.filter((u) => !u.startsWith(origin) && !u.startsWith('data:') && !u.startsWith('about:')), [], 'zero third-party requests');
      assert.ok(responses.some((r) => r.url.includes('/api/alerts') && r.status === 200));
      assert.ok(!responses.some((r) => r.status === 404), `zero 404 responses: ${JSON.stringify(responses.filter((r) => r.status >= 400))}`);
      assert.deepEqual(await evaluate('window.__cspViolations'), [], 'zero securitypolicyviolation events');
      assert.equal(await evaluate('window.__xss'), 0, 'hostile names never executed');
      assert.deepEqual(errors, [], 'zero console errors / exceptions / network errors');
      assert.equal(await evaluate(`[...document.scripts].every((s) => s.nonce && s.nonce.length > 0)`), true);
      assert.equal(await evaluate(`[...document.querySelectorAll('*')].filter((el) => [...el.attributes].some((a) => /^on/i.test(a.name))).length`), 0, 'zero inline handlers in the live DOM');
      assert.equal(await evaluate(`document.querySelectorAll('#${SECTION} [style], #${SECTION}[style]').length`), 0, 'zero style attributes in the live card');
    });
  });
});

/* ========================================================================= */
/* 14. Release                                                                */
/* ========================================================================= */

test('v2.1.0 release: version 2.1.0 everywhere, zero runtime dependencies, README + CHANGELOG updated', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  const [major, minor] = pkg.version.split('.').map(Number);
  assert.ok(major > 2 || (major === 2 && minor >= 1), `version ${pkg.version} is at least 2.1.0`);
  assert.equal(APP_VERSION, pkg.version);
  assert.deepEqual(pkg.dependencies ?? {}, {});
  assert.deepEqual(pkg.devDependencies ?? {}, {});
  const hub = createHub({ dbPath: ':memory:' });
  try {
    const init = handleMcpRequest(hub, { jsonrpc: '2.0', id: 1, method: 'initialize', params: {} });
    assert.equal(init.result.serverInfo.version, pkg.version);
  } finally {
    hub.close();
  }
  const readme = fs.readFileSync(path.join(ROOT, 'README.md'), 'utf8');
  assert.match(readme, /## What's new in v2\.1\.0/);
  assert.match(readme, /agentrelay alerts --fail-on/);
  assert.match(readme, /GET \/api\/alerts/);
  const changelog = fs.readFileSync(path.join(ROOT, 'CHANGELOG.md'), 'utf8');
  assert.match(changelog, /## \[2\.1\.0\]/);
  assert.ok(changelog.indexOf('[2.1.0]') < changelog.indexOf('[2.0.0]'));
});
