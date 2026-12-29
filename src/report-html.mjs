/**
 * v2.0.0 — Airgapped, self-contained executive HTML report (zero external dependencies, zero network calls).
 *
 * `buildHtmlReport(hub, { days, workspace, passwordEnabled, host, appVersion })` composes the existing read-only
 * analytics into ONE printable HTML file:
 *
 *   - executive savings   (src/report.mjs   buildExecutiveReport — global, all workspaces)
 *   - quota pace          (src/pace.mjs     buildPaceForecast    — optional workspace filter)
 *   - model cost matrix   (src/compare.mjs  buildCompareMatrix   — optional workspace filter)
 *   - spend digest        (src/digest.mjs   buildSpendDigest     — optional workspace filter)
 *   - posture audit       (src/audit.mjs    buildPostureAudit    — global)
 *
 * The file is airgap-safe by construction:
 *   - zero JavaScript (no <script>, no on*= handlers), zero <form>, zero inline style= attributes;
 *   - zero external resources: no <link>, <img>, src= / href= attributes, url(), @import or web fonts;
 *   - a <meta> CSP of `default-src 'none'` that only allows the single embedded <style> block by its SHA-256 hash;
 *   - every dynamic value is HTML-escaped, scrubbed of API-key / bearer-token shaped substrings, and any
 *     scheme://… text is defanged to scheme[:]//… so the document contains zero URLs;
 *   - light + dark colour schemes (prefers-color-scheme) and a print stylesheet.
 */
import crypto from 'node:crypto';
import { buildPostureAudit, scrubSecrets } from './audit.mjs';
import { buildCompareMatrix } from './compare.mjs';
import { buildSpendDigest } from './digest.mjs';
import { buildPaceForecast } from './pace.mjs';
import { buildExecutiveReport } from './report.mjs';

export const REPORT_HTML_MIN_DAYS = 1;
export const REPORT_HTML_MAX_DAYS = 90;
export const REPORT_HTML_DEFAULT_DAYS = 30;
export const REPORT_HTML_MAX_WORKSPACE_CHARS = 128;

// eslint-disable-next-line no-control-regex
const CONTROL_CHARS_RE = /[\u0000-\u001f\u007f-\u009f\u2028\u2029]/;
const badRequest = (message) => Object.assign(new Error(message), { statusCode: 400 });
const isBlank = (v) => v === undefined || v === null || v === '';

/** Validate report options: days 1–90 (default 30); workspace ≤ 128 printable chars (blank / "all" → all). */
export function normalizeReportHtmlOptions({ days, workspace } = {}) {
  let d = REPORT_HTML_DEFAULT_DAYS;
  if (!isBlank(days)) {
    d = typeof days === 'number' ? days : typeof days === 'string' && /^\s*\d+\s*$/.test(days) ? Number(days) : NaN;
    if (!Number.isInteger(d) || d < REPORT_HTML_MIN_DAYS || d > REPORT_HTML_MAX_DAYS) {
      throw badRequest(`days must be a whole number between ${REPORT_HTML_MIN_DAYS} and ${REPORT_HTML_MAX_DAYS}`);
    }
  }
  let ws = null;
  if (!isBlank(workspace)) {
    if (typeof workspace !== 'string') throw badRequest('workspace must be a string');
    if (workspace.length > REPORT_HTML_MAX_WORKSPACE_CHARS) throw badRequest(`workspace must be ${REPORT_HTML_MAX_WORKSPACE_CHARS} characters or fewer`);
    if (CONTROL_CHARS_RE.test(workspace)) throw badRequest('workspace must contain printable characters only');
    const t = workspace.trim();
    ws = !t || t.toLowerCase() === 'all' ? null : t;
  }
  return { days: d, workspace: ws };
}

/* ------------------------------------------------------------------------- */
/* Escaping                                                                   */
/* ------------------------------------------------------------------------- */

const HTML_ESCAPES = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;', '`': '&#96;' };
/** Defang scheme://host text so the report contains zero URLs. */
export const defangUrls = (s) => String(s ?? '').replace(/(?<![a-z0-9+.-])([0-9+.-]*[a-z][a-z0-9+.-]*):\/\//gi, '$1[:]//');
/** Scrub secrets → defang URLs → HTML-escape. Every dynamic value goes through this. */
export const escHtml = (value) => defangUrls(scrubSecrets(String(value ?? ''))).replace(/[&<>"'`]/g, (ch) => HTML_ESCAPES[ch]);

const finite = (n) => (typeof n === 'number' && Number.isFinite(n) ? n : null);
const usd = (n, dp = 2) => (finite(n) === null ? '–' : `${n < 0 ? '-' : ''}$${Math.abs(n).toFixed(dp)}`);
const pct = (n) => (finite(n) === null ? '–' : `${n.toFixed(2)}%`);
const int = (n) => (finite(n) === null ? '–' : Math.round(n).toLocaleString('en-US'));
const ms = (n) => (finite(n) === null ? '–' : `${Math.round(n).toLocaleString('en-US')} ms`);
const ALLOWED_STATUS_CLASSES = new Set(['pass', 'warn', 'fail', 'ok', 'watch', 'alert', 'healthy', 'on_pace', 'under_pace', 'accelerating', 'projected_breach']);
const statusClass = (s) => {
  const c = String(s ?? '').toLowerCase();
  return ALLOWED_STATUS_CLASSES.has(c) ? c : 'neutral';
};
const badge = (s) => `<span class="badge b-${statusClass(s)}">${escHtml(s ?? '–')}</span>`;

function table(caption, headers, rows, numericCols = []) {
  const head = headers.map((h, i) => `<th scope="col"${numericCols.includes(i) ? ' class="num"' : ''}>${escHtml(h)}</th>`).join('');
  const body = rows.length
    ? rows.map((r) => `<tr>${r.map((c, i) => `<td${numericCols.includes(i) ? ' class="num"' : ''}>${c}</td>`).join('')}</tr>`).join('\n')
    : `<tr><td colspan="${headers.length}" class="empty">No data in this window.</td></tr>`;
  return `<table><caption>${escHtml(caption)}</caption><thead><tr>${head}</tr></thead><tbody>\n${body}\n</tbody></table>`;
}

const tile = (label, value, note = '') =>
  `<div class="tile"><div class="tile-label">${escHtml(label)}</div><div class="tile-value">${escHtml(value)}</div>${note ? `<div class="tile-note">${escHtml(note)}</div>` : ''}</div>`;

/* ------------------------------------------------------------------------- */
/* Styles (single <style> block, allowed by hash)                             */
/* ------------------------------------------------------------------------- */

export const REPORT_HTML_CSS = `
:root { color-scheme: light dark; --bg: #f8fafc; --card: #ffffff; --ink: #0f172a; --muted: #475569; --line: #e2e8f0; --accent: #4f46e5;
  --pass: #15803d; --warn: #b45309; --fail: #b91c1c; --font: system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; --mono: ui-monospace, "SFMono-Regular", Menlo, Consolas, monospace; }
@media (prefers-color-scheme: dark) { :root { --bg: #0b1120; --card: #111827; --ink: #e5e7eb; --muted: #9ca3af; --line: #1f2937; --accent: #818cf8;
  --pass: #4ade80; --warn: #fbbf24; --fail: #f87171; } }
* { box-sizing: border-box; }
body { margin: 0; background: var(--bg); color: var(--ink); font: 14px/1.5 var(--font); }
main { max-width: 1100px; margin: 0 auto; padding: 24px; }
header { border-bottom: 3px solid var(--accent); margin-bottom: 16px; padding-bottom: 8px; }
h1 { margin: 0 0 4px; font-size: 24px; }
h2 { margin: 0 0 8px; font-size: 18px; }
.meta { color: var(--muted); margin: 0; }
section { background: var(--card); border: 1px solid var(--line); border-radius: 8px; padding: 16px; margin: 0 0 16px; break-inside: avoid; page-break-inside: avoid; }
.tiles { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 8px; margin: 8px 0; }
.tile { border: 1px solid var(--line); border-radius: 6px; padding: 8px 10px; }
.tile-label { color: var(--muted); font-size: 12px; text-transform: uppercase; letter-spacing: 0.04em; }
.tile-value { font: 700 18px/1.3 var(--mono); }
.tile-note { color: var(--muted); font-size: 12px; }
table { width: 100%; border-collapse: collapse; margin: 8px 0; font-size: 13px; }
caption { text-align: left; color: var(--muted); font-size: 12px; padding-bottom: 4px; }
th, td { border-bottom: 1px solid var(--line); padding: 4px 6px; text-align: left; vertical-align: top; }
th { font-weight: 600; }
td.num, th.num { text-align: right; font-family: var(--mono); white-space: nowrap; }
td.empty { color: var(--muted); font-style: italic; }
.badge { display: inline-block; padding: 0 6px; border-radius: 4px; border: 1px solid currentColor; font: 700 12px/1.6 var(--mono); }
.b-pass, .b-ok, .b-healthy, .b-on_pace, .b-under_pace { color: var(--pass); }
.b-warn, .b-watch, .b-accelerating { color: var(--warn); }
.b-fail, .b-alert, .b-projected_breach { color: var(--fail); }
.b-neutral { color: var(--muted); }
ul { margin: 4px 0; padding-left: 20px; }
footer { color: var(--muted); font-size: 12px; text-align: center; padding: 8px 0 24px; }
@media print {
  :root { --bg: #ffffff; --card: #ffffff; --ink: #000000; --muted: #333333; --line: #bbbbbb; --accent: #000000; --pass: #000000; --warn: #000000; --fail: #000000; }
  body { font-size: 11pt; }
  main { max-width: none; padding: 0; }
  section { border: 1px solid #999999; border-radius: 0; }
}
`;

export const REPORT_HTML_STYLE_HASH = `sha256-${crypto.createHash('sha256').update(REPORT_HTML_CSS, 'utf8').digest('base64')}`;
export const REPORT_HTML_CSP = `default-src 'none'; style-src '${REPORT_HTML_STYLE_HASH}'; img-src 'none'; font-src 'none'; script-src 'none'; connect-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'`;

/* ------------------------------------------------------------------------- */
/* Composition                                                                */
/* ------------------------------------------------------------------------- */

/** Gather every analytic (read-only) for the report. */
export function collectReportData(hub, { passwordEnabled = false, host = '127.0.0.1', appVersion = '', now, ...options } = {}) {
  const opts = normalizeReportHtmlOptions(options);
  if (!hub || typeof hub.getLedgerCompareRows !== 'function') throw new Error('buildHtmlReport requires an AgentRelay hub');
  const ws = opts.workspace ?? undefined;
  const clock = typeof now === 'function' ? now : null; // injectable clock for byte-identical output (tests)
  return {
    options: opts,
    appVersion: String(appVersion || ''),
    executive: buildExecutiveReport(hub, { days: opts.days, ...(clock ? { now: clock } : {}) }),
    pace: buildPaceForecast(hub, { days: opts.days, workspace: ws }, clock ? { now: clock } : {}),
    compare: buildCompareMatrix(hub, { days: opts.days, workspace: ws }, clock ? { now: clock } : {}),
    digest: buildSpendDigest(hub, { days: Math.max(2, opts.days), workspace: ws }),
    audit: buildPostureAudit(hub, { days: opts.days, passwordEnabled: Boolean(passwordEnabled), host, appVersion }),
  };
}

/** Pure renderer: report data → complete HTML document string. */
export function renderHtmlReport(data) {
  const { options, appVersion, executive: ex, pace, compare, digest, audit } = data;
  const s = ex.summary || {};
  const scope = options.workspace ? `workspace "${options.workspace}"` : 'all workspaces';
  const parts = [];

  parts.push(`<header><h1>AgentRelay Executive Report</h1>
<p class="meta">Last ${escHtml(options.days)} day(s) · ${escHtml(scope)} · generated ${escHtml(String(ex.generatedAt || '').replace('T', ' ').replace(/\.\d+Z$/, ' UTC'))} · AgentRelay v${escHtml(appVersion)}</p></header>`);

  parts.push(`<section id="savings"><h2>Executive savings</h2>
<p class="meta">All workspaces. Net saved = what every task would have cost on Tier 3 cloud minus actual spend.</p>
<div class="tiles">
${tile('Tasks routed', int(s.tasks))}
${tile('Tier 1 local share', pct(s.tier1LocalPct), `${int(s.tier1LocalTasks)} task(s)`)}
${tile('Actual spend', usd(s.actualSpendUsd, 4))}
${tile('Cloud baseline', usd(s.baselineCloudUsd, 4))}
${tile('Net saved', usd(s.netSavedUsd, 4))}
${tile('Cost reduction', pct(s.costReductionPct))}
</div>
${table('Per-workspace savings', ['Workspace', 'Tasks', 'Local %', 'Overflow %', 'Cloud %', 'Spend', 'Baseline', 'Net saved'],
    (ex.workspaces || []).map((w) => [escHtml(w.workspace), int(w.tasks), pct(w.tier1LocalPct), pct(w.tier2OverflowPct), pct(w.tier3CloudPct),
      usd(w.actualSpendUsd, 4), usd(w.baselineCloudUsd, 4), usd(w.netSavedUsd, 4)]), [1, 2, 3, 4, 5, 6, 7])}
<p class="meta">Tier 2 budget: ${badge(ex.budget?.status || 'n/a')} today ${escHtml(usd(ex.budget?.spentTodayUsd, 4))} of ${escHtml(usd(ex.budget?.dailyCapUsd))}, this month ${escHtml(usd(ex.budget?.spentMonthUsd, 4))} of ${escHtml(usd(ex.budget?.monthlyCapUsd))}.</p>
</section>`);

  const v = pace.velocity || {};
  const pr = pace.projections || {};
  parts.push(`<section id="pace"><h2>Quota pace &amp; burn rate ${badge(pace.status)}</h2>
<p class="meta">${escHtml(pace.advice)}</p>
<div class="tiles">
${tile('Forecast burn', `${usd(v.forecastUsdPerHour, 4)}/hr`)}
${tile('Projected 24h', usd(pr['24h']?.spendUsd, 4))}
${tile('Projected 7d', usd(pr['7d']?.spendUsd, 4))}
${tile('Projected 30d', usd(pr['30d']?.spendUsd, 4))}
${tile('Local offload saved', usd(pace.savings?.localOffloadSavedUsd, 4))}
</div>
${table('Tier mix', ['Tier', 'Requests', 'Request %', 'Tokens', 'Spend', 'Spend %'],
    ['local', 'overflow', 'cloud'].map((t) => {
      const m = (pace.tierMix || {})[t] || {};
      return [escHtml(t), int(m.requests), pct(m.requestPct), int(m.tokens), usd(m.spendUsd, 4), pct(m.spendPct)];
    }), [1, 2, 3, 4, 5])}
</section>`);

  parts.push(`<section id="compare"><h2>Model cost &amp; latency</h2>
${table('Per tier / provider / model', ['Tier', 'Provider', 'Model', 'Requests', 'Success', 'Cost', '$/1M tok', 'p50', 'p95', 'Savings'],
    (compare.rows || []).slice(0, 50).map((r) => [escHtml(r.tier), escHtml(r.provider), escHtml(r.model), int(r.requests), pct(r.successRatePct),
      usd(r.totalCostUsd, 4), usd(r.costPer1MTokensUsd, 2), ms(r.p50LatencyMs), ms(r.p95LatencyMs), usd(r.savingsUsd, 4)]), [3, 4, 5, 6, 7, 8, 9])}
</section>`);

  const anomalies = (digest.anomalies || []).slice(0, 20);
  const recs = (digest.recommendations || []).slice(0, 20);
  parts.push(`<section id="digest"><h2>Daily spend digest ${badge(digest.health)}</h2>
<p class="meta">${escHtml(digest.healthReason)}</p>
<h3>Anomalies</h3>
<ul>${anomalies.length ? anomalies.map((a) => `<li>${badge(a.severity || a.level || 'watch')} ${escHtml(a.message || a.detail || a.code || '')}</li>`).join('') : '<li>None detected.</li>'}</ul>
<h3>Recommendations</h3>
<ul>${recs.length ? recs.map((r) => `<li>${escHtml(r.text || r.message || '')}</li>`).join('') : '<li>No action needed.</li>'}</ul>
${table('Most recent 14 days (UTC)', ['Date', 'Requests', 'Local %', 'Errors', 'Spend', 'Baseline', 'Saved'],
    (digest.daily || []).slice(-14).reverse().map((d) => [escHtml(d.date), int(d.requests), pct(d.localSharePct), int(d.errorCount), usd(d.actualCostUsd, 4), usd(d.cloudBaselineUsd, 4), usd(d.savingsUsd, 4)]),
    [1, 2, 3, 4, 5, 6])}
</section>`);

  parts.push(`<section id="audit"><h2>Security &amp; policy posture ${badge(audit.status)}</h2>
<p class="meta">Grade ${escHtml(audit.grade)} · score ${escHtml(audit.score)}/${escHtml(audit.maxScore)} · ${escHtml(audit.counts?.pass)} pass, ${escHtml(audit.counts?.warn)} warn, ${escHtml(audit.counts?.fail)} fail. Secret values are never printed.</p>
${table('Posture checks', ['#', 'Check', 'Status', 'Detail', 'Remediation'],
    (audit.checks || []).map((c) => [int(c.number), escHtml(c.title), badge(c.status), escHtml(c.detail), escHtml(c.remediation)]), [0])}
</section>`);

  parts.push('<footer>Generated offline by AgentRelay: zero network calls, zero JavaScript, zero external resources. Secrets are scrubbed and URLs are defanged.</footer>');

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="${REPORT_HTML_CSP}">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<meta name="color-scheme" content="light dark">
<title>AgentRelay Executive Report · ${escHtml(options.days)}d · ${escHtml(scope)}</title>
<style>${REPORT_HTML_CSS}</style>
</head>
<body>
<main>
${parts.join('\n')}
</main>
</body>
</html>
`;
}

/** Build the complete self-contained HTML report from a live hub (read-only). */
export function buildHtmlReport(hub, options = {}) {
  return renderHtmlReport(collectReportData(hub, options));
}
