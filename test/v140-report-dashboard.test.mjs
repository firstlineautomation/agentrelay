import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';
import { APP_VERSION, createHub } from '../src/hub.mjs';
import { handleMcpRequest } from '../src/mcp.mjs';
import { startServer } from '../src/server.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const html = fs.readFileSync(path.join(ROOT, 'src', 'ui', 'index.html'), 'utf8');

const EVIL_WS = '<img src=x onerror=alert(1)>';
const DAY = 86400000;
const NOW = Date.parse('2026-12-20T12:00:00.000Z');

const scriptBlocks = [...html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)].map((m) => ({ attrs: m[1] || '', body: m[2] }));
const panelScript = scriptBlocks.find((s) => /id="v140ReportPanelScript"/.test(s.attrs));
const mainScript = scriptBlocks.find((s) => s.body.includes('const CLICK_ACTIONS = {'));

function sectionHtml(id) {
  const start = html.indexOf(`<section class="sheet" id="${id}"`);
  assert.ok(start >= 0, `section #${id} exists`);
  const end = html.indexOf('</section>', start);
  return html.slice(start, end + '</section>'.length);
}

/**
 * Seeded ledger (relative to NOW):
 *   2 days ago:  alpha 2× local (cloud .10 each), EVIL 1× overflow (.02 actual / .20 cloud)
 *   20 days ago: beta 1× cloud (.30 / .30)
 *   60 days ago: gamma 1× local (cloud 1.00)
 * => 7d: 3 tasks / 2 workspaces · 30d: 4 / 3 · 90d: 5 / 4
 */
function seedLedger(hub, clock) {
  clock.t = NOW - 60 * DAY;
  hub.logSavings({ workspace: 'gamma', tier: 'local', provider: 'lm-studio', actualCostUsd: 0, estimatedCloudCostUsd: 1 });
  clock.t = NOW - 20 * DAY;
  hub.logSavings({ workspace: 'beta', tier: 'cloud', provider: 'claude', actualCostUsd: 0.3, estimatedCloudCostUsd: 0.3 });
  clock.t = NOW - 2 * DAY;
  hub.logSavings({ workspace: 'alpha', tier: 'local', provider: 'lm-studio', actualCostUsd: 0, estimatedCloudCostUsd: 0.1 });
  hub.logSavings({ workspace: 'alpha', tier: 'local', provider: 'lm-studio', actualCostUsd: 0, estimatedCloudCostUsd: 0.1 });
  hub.logSavings({ workspace: EVIL_WS, tier: 'overflow', provider: 'openrouter', actualCostUsd: 0.02, estimatedCloudCostUsd: 0.2 });
  clock.t = NOW;
}

async function withServer(fn) {
  const clock = { t: NOW };
  const hub = createHub({ dbPath: ':memory:', now: () => clock.t });
  seedLedger(hub, clock);
  const srv = await startServer({ hub, host: '127.0.0.1', port: 0, alertDispatch: false });
  try {
    return await fn(srv, hub);
  } finally {
    await srv.close();
    hub.close();
  }
}

/* ------------------------------------------------------------------------- */
/* Fake DOM: run the real panel script in a vm sandbox                        */
/* ------------------------------------------------------------------------- */

const SECTION = 'v140ReportSection';

function fakeDom(fetchImpl) {
  const els = new Map();
  const listeners = {};
  const el = (id) => {
    if (!els.has(id)) {
      const classes = new Set();
      const attrs = {};
      els.set(id, {
        id, innerHTML: '', textContent: '', value: '', disabled: false, dataset: {}, section: SECTION, attrs,
        classList: { toggle: (c, on) => (on ? classes.add(c) : classes.delete(c)), contains: (c) => classes.has(c) },
        setAttribute: (k, v) => { attrs[k] = String(v); },
        getAttribute: (k) => attrs[k] ?? null,
        querySelectorAll: () => [],
        contains: (node) => node?.section === id,
        closest() { return this; },
      });
    }
    return els.get(id);
  };
  el('v140ReportDays').value = '30';
  const document = { getElementById: el, addEventListener: (type, fn) => (listeners[type] ||= []).push(fn) };
  const fire = (type, target) => {
    const ev = { target, defaultPrevented: false, preventDefault() { this.defaultPrevented = true; } };
    for (const fn of listeners[type] || []) fn(ev);
    return ev;
  };
  return { els: el, listeners, fire, context: { document, fetch: fetchImpl, JSON, Number, String, Array, Math, Error, Promise, console } };
}

const flush = () => new Promise((r) => setTimeout(r, 15));
const jsonResponse = (body, status = 200) => ({ ok: status >= 200 && status < 300, status, text: async () => JSON.stringify(body) });

function sampleReport(days, overrides = {}) {
  return {
    format: 'agentrelay-executive-report', days, since: '2026-11-20T12:00:00.000Z',
    summary: { tasks: 4, tier1LocalPct: 50, paidOverflowUsd: 0.02, netSavedUsd: 0.38, costReductionPct: 54.29, workspaceCount: 2 },
    budget: { status: 'ok', message: 'Within budget.' },
    workspaces: [
      { workspace: 'alpha', tasks: 3, actualSpendUsd: 0.32, netSavedUsd: 0.38 },
      { workspace: 'beta', tasks: 1, actualSpendUsd: 0, netSavedUsd: 0 },
    ],
    ...overrides,
  };
}

/** Boot the panel script against a fetch stub that answers with sampleReport(days). Returns dom + call log. */
async function bootPanel(makeBody = (days) => sampleReport(days)) {
  const calls = [];
  const dom = fakeDom(async (url, opts) => {
    calls.push({ url, opts });
    const days = Number(new URL(url, 'http://x').searchParams.get('days'));
    return jsonResponse(makeBody(days));
  });
  vm.runInNewContext(panelScript.body, dom.context);
  await flush();
  return { dom, calls };
}

/* ------------------------------------------------------------------------- */
/* 1. Static markup                                                           */
/* ------------------------------------------------------------------------- */

test('v1.4.0 UI: Executive Savings Report card has a 7/30/90 window, Refresh, Download CSV, KPI strip and workspace table', () => {
  const s = sectionHtml(SECTION);
  assert.match(s, /<h2 id="v140ReportHeading">Executive Savings Report<\/h2>/);
  assert.match(s, /<select id="v140ReportDays" data-change-action="report-window">/);
  const options = [...s.matchAll(/<option value="(\d+)"( selected)?>/g)].map((m) => [m[1], Boolean(m[2])]);
  assert.deepEqual(options, [['7', false], ['30', true], ['90', false]]);
  assert.match(s, /<button type="button"[^>]*id="v140ReportRefreshBtn"[^>]*data-action="report-refresh"[^>]*>Refresh<\/button>/);
  assert.match(s, /<a [^>]*id="v140ReportCsvLink" href="\/api\/report\/export\.csv\?days=30" download="agentrelay-executive-report-30d\.csv" data-action="report-download-csv">Download CSV<\/a>/);
  const kpis = { v140KpiRouted: 'Total Routed', v140KpiTier1: 'Free Local (Tier 1)', v140KpiOverflow: 'Paid Overflow Spend', v140KpiNetSaved: 'Net Saved', v140KpiReduction: 'Cost Reduction', v140KpiBudget: 'Budget Health' };
  for (const [id, label] of Object.entries(kpis)) {
    assert.match(s, new RegExp(`<span class="v140-kpi-label">${label.replace(/[()]/g, '\\$&')}</span><span class="v140-kpi-value" id="${id}">`), id);
  }
  const cols = [...s.matchAll(/<th scope="col"[^>]*>([^<]+)<\/th>/g)].map((m) => m[1]);
  assert.deepEqual(cols, ['Workspace', 'Routed', 'Spend', 'Net Saved']);
  for (const id of ['v140ReportRows', 'v140ReportError', 'v140ReportMeta', 'v140ReportTable']) assert.match(s, new RegExp(`id="${id}"`));
  assert.match(s, /id="v140ReportError" role="alert"/);
});

test('v1.4.0 CSP: zero inline on*= handlers / javascript: URLs; no new <form>; still exactly 12 delegated forms', () => {
  for (const chunk of [sectionHtml(SECTION), panelScript.body, html]) {
    assert.deepEqual(chunk.match(/\son[a-z]+\s*=/gi) || [], []);
    assert.deepEqual(chunk.match(/<[a-zA-Z][\w-]*\b[^<>]*?[\s"'/]on[a-z]+\s*=/g) || [], []);
    assert.doesNotMatch(chunk, /javascript:/i);
    assert.doesNotMatch(chunk, /setAttribute\(\s*['"`]on[a-z]+/i);
  }
  assert.doesNotMatch(sectionHtml(SECTION), /<form\b|data-submit-action/);
  assert.equal((html.match(/\sdata-submit-action\s*=\s*"/g) || []).length, 12, 'still exactly 12 delegated forms');
  assert.doesNotMatch(html, /\bnonce\s*=/i, 'on-disk HTML stays nonce-free');
  // The panel never builds markup from un-escaped report fields: every ${...} inside innerHTML templates goes through esc()
  // (or is the allow-listed pill class).
  const templates = panelScript.body.slice(panelScript.body.indexOf('function renderReport'), panelScript.body.indexOf('async function loadReport'));
  for (const m of templates.matchAll(/\$\{([^}]+)\}/g)) {
    assert.ok(/^esc\(|^cls$|^int\(|^pct\(|^usd\(|^since$|^String\(report\.since\)/.test(m[1].trim()), `interpolation is escaped / formatted: ${m[1]}`);
  }
});

/* ------------------------------------------------------------------------- */
/* 2. Delegated wiring                                                        */
/* ------------------------------------------------------------------------- */

test('v1.4.0 dispatcher: report-refresh / report-download-csv / report-window live only in the v1.4.0 panel script', () => {
  assert.ok(panelScript, 'v140ReportPanelScript exists');
  for (const name of ['report-refresh', 'report-download-csv']) {
    assert.match(html, new RegExp(`data-action="${name}"`));
    assert.ok(panelScript.body.includes(`=== '${name}'`), `${name} handled in panel script`);
    assert.ok(!mainScript.body.includes(`'${name}'`), `${name} is not a main-table entry`);
  }
  assert.match(html, /data-change-action="report-window"/);
  assert.ok(panelScript.body.includes(`=== 'report-window'`));
  assert.ok(!mainScript.body.includes(`'report-window'`));
  assert.match(panelScript.body, /document\.addEventListener\('click'/);
  assert.match(panelScript.body, /document\.addEventListener\('change'/);
  assert.match(panelScript.body, /fetch\(`\/api\/report\?days=\$\{d\}`/);
  assert.match(panelScript.body, /\/api\/report\/export\.csv\?days=\$\{d\}/);
  assert.doesNotThrow(() => new vm.Script(panelScript.body, { filename: 'index.html#v140ReportPanelScript' }));
});

/* ------------------------------------------------------------------------- */
/* 3. vm sandbox: rendering, escaping, windows, CSV link                     */
/* ------------------------------------------------------------------------- */

test('v1.4.0 render: KPI strip shows routed, Tier 1 %, paid overflow $, net saved $, reduction % and budget badge', async () => {
  const { dom, calls } = await bootPanel();
  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, '/api/report?days=30', 'loads the default 30-day window on boot');
  assert.equal(calls[0].opts.credentials, 'same-origin');
  assert.equal(dom.els('v140KpiRouted').textContent, '4');
  assert.equal(dom.els('v140KpiTier1').textContent, '50.00%');
  assert.equal(dom.els('v140KpiOverflow').textContent, '$0.0200');
  assert.equal(dom.els('v140KpiNetSaved').textContent, '$0.3800');
  assert.equal(dom.els('v140KpiReduction').textContent, '54.29%');
  assert.match(dom.els('v140KpiBudget').innerHTML, /^<span class="v080-pill ok" data-v140-budget="ok" title="Within budget\.">OK<\/span>$/);
  const rows = dom.els('v140ReportRows').innerHTML;
  assert.equal((rows.match(/<tr /g) || []).length, 2);
  assert.ok(rows.indexOf('alpha') < rows.indexOf('beta'), 'server order (net saved) preserved');
  assert.ok(rows.includes('<td class="num">3</td><td class="num">$0.3200</td><td class="num">$0.3800</td>'), rows);
  assert.match(dom.els('v140ReportMeta').textContent, /^Last 30 day\(s\) \(since 2026-11-20\) · 2 workspace\(s\)\.$/);
  assert.equal(dom.els('v140ReportError').classList.contains('hidden'), true);
  assert.equal(dom.els(SECTION).dataset.days, '30');
});

test('v1.4.0 escaping: hostile workspace names and budget fields are HTML-escaped (no tag survives)', async () => {
  const hostile = sampleReport(30, {
    budget: { status: '"><script>x()</script>', message: `"><svg/onload=alert(2)>` },
    workspaces: [
      { workspace: EVIL_WS, tasks: '<b>9</b>', actualSpendUsd: '<i>1</i>', netSavedUsd: 1 },
      { workspace: `"><iframe src=javascript:alert(3)>`, tasks: 1, actualSpendUsd: 0, netSavedUsd: 0 },
      { workspace: `a'&"b`, tasks: 1, actualSpendUsd: 0, netSavedUsd: 0 },
    ],
  });
  const { dom } = await bootPanel(() => hostile);
  const rows = dom.els('v140ReportRows').innerHTML;
  const badge = dom.els('v140KpiBudget').innerHTML;
  assert.ok(rows.includes('<td>&lt;img src=x onerror=alert(1)&gt;</td>'), rows);
  assert.ok(rows.includes('data-workspace="&lt;img src=x onerror=alert(1)&gt;"'), 'attribute escaped too');
  assert.ok(rows.includes('&quot;&gt;&lt;iframe src=javascript:alert(3)&gt;'));
  assert.ok(rows.includes('a&#39;&amp;&quot;b'));
  assert.ok(rows.includes('<td class="num">0</td><td class="num">$0.0000</td>'), 'non-numeric tasks / spend coerced, never echoed');
  for (const out of [rows, badge]) assert.doesNotMatch(out, /<(img|script|svg|iframe|b|i)\b/i, `no hostile tag survived: ${out}`);
  assert.match(badge, /^<span class="v080-pill " data-v140-budget="&quot;&gt;&lt;script&gt;x\(\)&lt;\/script&gt;"/, 'unknown status gets no pill class');
  assert.ok(badge.includes('title="&quot;&gt;&lt;svg/onload=alert(2)&gt;"'));
});

test('v1.4.0 windows: switching 7 / 90 / 30 days refetches and keeps the CSV download URL + filename in sync', async () => {
  const { dom, calls } = await bootPanel();
  const select = dom.els('v140ReportDays');
  const link = dom.els('v140ReportCsvLink');
  assert.equal(link.getAttribute('href'), '/api/report/export.csv?days=30');
  select.dataset.changeAction = 'report-window';
  for (const d of ['7', '90', '30']) {
    select.value = d;
    dom.fire('change', select);
    await flush();
    assert.equal(calls.at(-1).url, `/api/report?days=${d}`);
    assert.equal(link.getAttribute('href'), `/api/report/export.csv?days=${d}`);
    assert.equal(link.getAttribute('download'), `agentrelay-executive-report-${d}d.csv`);
    assert.match(dom.els('v140ReportMeta').textContent, new RegExp(`^Last ${d} day\\(s\\)`));
    assert.equal(dom.els(SECTION).dataset.days, d);
  }
  assert.deepEqual(calls.map((c) => c.url), ['/api/report?days=30', '/api/report?days=7', '/api/report?days=90', '/api/report?days=30']);

  // A tampered option value can never reach the URL: it falls back to 30.
  select.value = '30&x=<script>';
  dom.fire('change', select);
  await flush();
  assert.equal(calls.at(-1).url, '/api/report?days=30');
  assert.equal(select.value, '30');
  assert.equal(link.getAttribute('href'), '/api/report/export.csv?days=30');
});

test('v1.4.0 buttons: Refresh refetches the current window; Download CSV follows the link (no preventDefault)', async () => {
  const { dom, calls } = await bootPanel();
  const select = dom.els('v140ReportDays');
  select.dataset.changeAction = 'report-window';
  select.value = '90';
  dom.fire('change', select);
  await flush();
  const refresh = { section: SECTION, dataset: { action: 'report-refresh' }, closest() { return this; } };
  dom.fire('click', refresh);
  await flush();
  assert.equal(calls.at(-1).url, '/api/report?days=90');
  assert.equal(calls.length, 3);

  const link = dom.els('v140ReportCsvLink');
  link.setAttribute('href', '/stale');
  const download = { section: SECTION, dataset: { action: 'report-download-csv' }, closest() { return this; } };
  const ev = dom.fire('click', download);
  assert.equal(ev.defaultPrevented, false, 'browser performs the same-origin attachment download itself');
  assert.equal(link.getAttribute('href'), '/api/report/export.csv?days=90', 'href re-synced to the window before the download');
  assert.match(dom.els('v140ReportMeta').textContent, /Downloading CSV for the last 90 days/);
  assert.equal(calls.length, 3, 'download does not hit /api/report');

  // Clicks on controls outside the card are ignored.
  const outside = { section: 'elsewhere', dataset: { action: 'report-refresh' }, closest() { return this; } };
  dom.fire('click', outside);
  await flush();
  assert.equal(calls.length, 3);
});

test('v1.4.0 robustness: stale out-of-order responses are dropped; 401 shows an unlock hint; 500 shows an error', async () => {
  const resolvers = [];
  const dom = fakeDom((url) => new Promise((resolve) => resolvers.push({ url, resolve })));
  vm.runInNewContext(panelScript.body, dom.context);
  const select = dom.els('v140ReportDays');
  select.dataset.changeAction = 'report-window';
  select.value = '7';
  dom.fire('change', select);
  assert.deepEqual(resolvers.map((r) => r.url), ['/api/report?days=30', '/api/report?days=7']);
  resolvers[1].resolve(jsonResponse(sampleReport(7, { summary: { tasks: 7 } })));
  await flush();
  resolvers[0].resolve(jsonResponse(sampleReport(30, { summary: { tasks: 30 } })));
  await flush();
  assert.equal(dom.els('v140KpiRouted').textContent, '7', 'late 30-day response did not overwrite the 7-day view');

  const locked = fakeDom(async () => jsonResponse({ error: 'Authentication required' }, 401));
  vm.runInNewContext(panelScript.body, locked.context);
  await flush();
  assert.match(locked.els('v140ReportMeta').textContent, /Unlock the board/);
  assert.equal(locked.els('v140ReportError').classList.contains('hidden'), false, 'error box never un-hidden on 401');

  const broken = fakeDom(async () => jsonResponse({ error: '<b>boom</b>' }, 500));
  vm.runInNewContext(panelScript.body, broken.context);
  await flush();
  assert.equal(broken.els('v140ReportError').textContent, 'Could not load the executive report: <b>boom</b>', 'error shown via textContent');
  assert.equal(broken.els('v140ReportError').classList.contains('hidden'), false);
  assert.equal(broken.els('v140ReportMeta').textContent, 'Report unavailable.');
});

/* ------------------------------------------------------------------------- */
/* 4. Served page + REST contract used by the card                           */
/* ------------------------------------------------------------------------- */

test('v1.4.0 server: served dashboard carries the card; the new script has the per-request nonce; strict CSP', async () => {
  await withServer(async (srv) => {
    const res = await fetch(`${srv.url}/`);
    const csp = res.headers.get('content-security-policy') || '';
    const nonce = csp.match(/'nonce-([^']+)'/)[1];
    const body = await res.text();
    assert.ok(!/script-src[^;]*'unsafe-inline'/.test(csp));
    assert.match(csp, /connect-src 'self'/);
    assert.match(body, new RegExp(`<script nonce="${nonce.replace(/[+/=]/g, '\\$&')}" id="v140ReportPanelScript">`));
    assert.match(body, /id="v140ReportSection"/);
    assert.deepEqual(body.match(/\son[a-z]+\s*=/gi) || [], []);
  });
});

test('v1.4.0 REST contract: /api/report?days=7|30|90 windows and matching CSV attachments (hostile name stays JSON / CSV data)', async () => {
  await withServer(async (srv) => {
    const expected = { 7: [3, 2], 30: [4, 3], 90: [5, 4] };
    for (const [d, [tasks, wsCount]] of Object.entries(expected)) {
      const res = await fetch(`${srv.url}/api/report?days=${d}`);
      assert.equal(res.status, 200);
      assert.match(res.headers.get('content-type'), /application\/json/);
      assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
      const r = await res.json();
      assert.equal(r.days, Number(d));
      assert.equal(r.summary.tasks, tasks, `${d}d tasks`);
      assert.equal(r.summary.workspaceCount, wsCount, `${d}d workspaces`);
      for (const key of ['tier1LocalPct', 'paidOverflowUsd', 'netSavedUsd', 'costReductionPct']) assert.equal(typeof r.summary[key], 'number', key);
      assert.equal(typeof r.budget.status, 'string');
      for (const w of r.workspaces) for (const key of ['workspace', 'tasks', 'actualSpendUsd', 'netSavedUsd']) assert.ok(key in w, key);
      assert.ok(r.workspaces.some((w) => w.workspace === EVIL_WS), 'hostile name returned verbatim as JSON data');

      const csv = await fetch(`${srv.url}/api/report/export.csv?days=${d}`);
      assert.equal(csv.status, 200);
      assert.match(csv.headers.get('content-type'), /text\/csv/);
      assert.equal(csv.headers.get('content-disposition'), `attachment; filename="agentrelay-executive-report-${d}d.csv"`);
      const text = await csv.text();
      assert.equal(text.trim().split('\r\n').length, 1 + 1 + wsCount, `${d}d CSV rows`);
    }
    const r7 = await (await fetch(`${srv.url}/api/report?days=7`)).json();
    assert.equal(r7.summary.tier1LocalPct, 66.67);
    assert.equal(r7.summary.paidOverflowUsd, 0.02);
    assert.equal(r7.summary.netSavedUsd, 0.38);
  });
});

/* ------------------------------------------------------------------------- */
/* 5. Headless Chrome: real clicks, zero console / CSP errors, zero 404s      */
/* ------------------------------------------------------------------------- */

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

async function withChromePage(chromePath, url, downloadDir, fn) {
  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v140-chrome-'));
  const proc = spawn(chromePath, [
    '--headless=new', '--disable-gpu', '--no-first-run', '--no-default-browser-check', '--disable-extensions',
    '--remote-debugging-port=0', `--user-data-dir=${userDataDir}`, ...(process.getuid?.() === 0 ? ['--no-sandbox'] : []), 'about:blank',
  ], { stdio: 'ignore' });
  let ws;
  let browserWs;
  try {
    const portFile = path.join(userDataDir, 'DevToolsActivePort');
    const port = await waitFor(() => {
      try { return fs.readFileSync(portFile, 'utf8').split('\n')[0].trim() || null; } catch { return null; }
    }, 20_000, 'DevToolsActivePort');
    const version = await (await fetch(`http://127.0.0.1:${port}/json/version`)).json();
    const page = (await (await fetch(`http://127.0.0.1:${port}/json/list`)).json()).find((t) => t.type === 'page');

    // Browser-level session: allow downloads into a temp dir so the CSV click really downloads.
    browserWs = new WebSocket(version.webSocketDebuggerUrl);
    await new Promise((resolve, reject) => { browserWs.onopen = resolve; browserWs.onerror = reject; });
    await new Promise((resolve) => {
      browserWs.onmessage = (ev) => { if (JSON.parse(ev.data).id === 1) resolve(); };
      browserWs.send(JSON.stringify({ id: 1, method: 'Browser.setDownloadBehavior', params: { behavior: 'allow', downloadPath: downloadDir } }));
    });

    ws = new WebSocket(page.webSocketDebuggerUrl);
    await new Promise((resolve, reject) => { ws.onopen = resolve; ws.onerror = reject; });
    let nextId = 1;
    const pending = new Map();
    const errors = [];
    const responses = [];
    let loaded = false;
    ws.onmessage = (ev) => {
      const msg = JSON.parse(ev.data);
      if (msg.id && pending.has(msg.id)) {
        pending.get(msg.id)(msg);
        pending.delete(msg.id);
        return;
      }
      if (msg.method === 'Page.loadEventFired') loaded = true;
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
    return await fn({ evaluate, until, errors, responses });
  } finally {
    try { ws?.close(); } catch { /* ignore */ }
    try { browserWs?.close(); } catch { /* ignore */ }
    proc.kill('SIGKILL');
    await new Promise((r) => setTimeout(r, 200));
    fs.rmSync(userDataDir, { recursive: true, force: true });
  }
}

test('v1.4.0 headless Chrome: switch 7/30/90 windows, refresh, download CSV — zero console errors, CSP violations and 404s', { timeout: 90_000 }, async (t) => {
  const chromePath = findChrome();
  if (!chromePath) {
    t.skip('Chrome not found (set CHROME_PATH); static, vm-sandbox and HTTP checks above still cover the card');
    return;
  }
  t.diagnostic(`using ${chromePath}`);
  const downloadDir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v140-dl-'));
  try {
    await withServer(async (srv) => {
      await withChromePage(chromePath, `${srv.url}/`, downloadDir, async ({ evaluate, until, errors, responses }) => {
        const snapshot = `({
          days: document.getElementById('v140ReportSection').dataset.days,
          routed: document.getElementById('v140KpiRouted').textContent,
          tier1: document.getElementById('v140KpiTier1').textContent,
          overflow: document.getElementById('v140KpiOverflow').textContent,
          net: document.getElementById('v140KpiNetSaved').textContent,
          reduction: document.getElementById('v140KpiReduction').textContent,
          budget: document.getElementById('v140KpiBudget').textContent,
          href: document.getElementById('v140ReportCsvLink').getAttribute('href'),
          workspaces: [...document.querySelectorAll('#v140ReportRows tr')].map((r) => r.cells[0].textContent),
          imgs: document.querySelectorAll('#v140ReportRows img, #v140ReportSection img').length,
          error: document.getElementById('v140ReportError').classList.contains('hidden'),
        })`;
        const pick = async (d) => {
          await evaluate(`(() => { const s = document.getElementById('v140ReportDays'); s.value = '${d}'; s.dispatchEvent(new Event('change', { bubbles: true })); })()`);
          await until(`document.getElementById('v140ReportSection').dataset.days === '${d}' && /^Last ${d} /.test(document.getElementById('v140ReportMeta').textContent)`, `${d}-day window`);
          return evaluate(snapshot);
        };

        // Default 30-day window on load
        await until(`document.getElementById('v140ReportSection').dataset.days === '30'`, 'initial 30-day report');
        const d30 = await evaluate(snapshot);
        assert.equal(d30.routed, '4');
        assert.deepEqual(d30.workspaces, ['alpha', EVIL_WS, 'beta'], 'sorted by net saved; hostile name rendered as text');
        assert.equal(d30.imgs, 0, 'no <img> injected');
        assert.equal(d30.href, '/api/report/export.csv?days=30');
        assert.match(d30.budget, /^(OK|WARNING|EXCEEDED|UNKNOWN)$/);
        assert.equal(d30.error, true);

        const d7 = await pick(7);
        assert.equal(d7.routed, '3');
        assert.equal(d7.tier1, '66.67%');
        assert.equal(d7.overflow, '$0.0200');
        assert.equal(d7.net, '$0.3800');
        assert.equal(d7.reduction, '95.00%');
        assert.deepEqual(d7.workspaces, ['alpha', EVIL_WS]);
        assert.equal(d7.href, '/api/report/export.csv?days=7');

        const d90 = await pick(90);
        assert.equal(d90.routed, '5');
        assert.equal(d90.workspaces.length, 4);
        assert.equal(d90.workspaces[0], 'gamma', 'largest net saved first');
        assert.equal(d90.href, '/api/report/export.csv?days=90');

        // Refresh via a real click keeps the 90-day window
        const before = responses.filter((r) => r.url.endsWith('/api/report?days=90')).length;
        await evaluate(`document.getElementById('v140ReportRefreshBtn').click()`);
        await until(`/^Last 90 /.test(document.getElementById('v140ReportMeta').textContent)`, 'refresh done');
        await waitFor(() => responses.filter((r) => r.url.endsWith('/api/report?days=90')).length > before, 10_000, 'refresh request');

        // Download CSV via a real click on the link
        await evaluate(`document.getElementById('v140ReportCsvLink').click()`);
        const file = path.join(downloadDir, 'agentrelay-executive-report-90d.csv');
        await waitFor(() => fs.existsSync(file) && fs.readFileSync(file, 'utf8').includes('\r\n'), 15_000, 'CSV download');
        const csv = fs.readFileSync(file, 'utf8');
        assert.match(csv, /^"?scope"?,"?workspace"?,"?tasks"?,/);
        assert.equal(csv.trim().split('\r\n').length, 1 + 1 + 4);
        // Downloads are handled by the browser process (no page-level Network event), so compare bytes with the route.
        assert.equal(csv, await (await fetch(`${srv.url}/api/report/export.csv?days=90`)).text(), 'downloaded file is the 90-day export');

        await new Promise((r) => setTimeout(r, 500));
        assert.ok(!responses.some((r) => r.status === 404), `zero 404 responses: ${JSON.stringify(responses.filter((r) => r.status >= 400))}`);
        assert.deepEqual(await evaluate('window.__cspViolations'), [], 'zero securitypolicyviolation events');
        assert.equal(await evaluate('window.__xss'), 0, 'hostile workspace name never executed');
        assert.deepEqual(errors, [], 'zero console errors / exceptions / network errors');
        assert.equal(await evaluate(`[...document.scripts].every((s) => s.nonce && s.nonce.length > 0)`), true);
      });
    });
  } finally {
    fs.rmSync(downloadDir, { recursive: true, force: true });
  }
});

/* ------------------------------------------------------------------------- */
/* 6. Version bump                                                            */
/* ------------------------------------------------------------------------- */

test('v1.4.0 version bump: package.json, APP_VERSION, MCP, README, CHANGELOG; zero runtime dependencies', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  const [major, minor] = pkg.version.split('.').map(Number);
  assert.ok(major > 1 || (major === 1 && minor >= 4), `version ${pkg.version} is at least 1.4.0`);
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
  assert.match(readme, /## What's new in v1\.4\.0/);
  assert.match(readme, /## What's new in v1\.3\.0/);
  const changelog = fs.readFileSync(path.join(ROOT, 'CHANGELOG.md'), 'utf8');
  assert.match(changelog, /## \[1\.4\.0\]/);
  assert.ok(changelog.indexOf('[1.4.0]') < changelog.indexOf('[1.3.0]'));
});
