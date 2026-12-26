import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';
import { DEFAULT_FAILOVER_SCENARIOS } from '../src/failover.mjs';
import { APP_VERSION, createHub } from '../src/hub.mjs';
import { handleMcpRequest } from '../src/mcp.mjs';
import { startServer } from '../src/server.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const html = fs.readFileSync(path.join(ROOT, 'src', 'ui', 'index.html'), 'utf8');

const SECRET_PATH = '/services/T0V120SECRET/B0V120/xoxV120Path';
const SECRET_QUERY = 'token=v120-s3cret-q';
const WEBHOOK_URL = `https://hooks.example.com${SECRET_PATH}?${SECRET_QUERY}`;

const scriptBlocks = [...html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)].map((m) => ({ attrs: m[1] || '', body: m[2] }));
const panelScript = scriptBlocks.find((s) => /id="v120FailoverAlertsPanelScript"/.test(s.attrs));
const mainScript = scriptBlocks.find((s) => s.body.includes('const CLICK_ACTIONS = {'));

function sectionHtml(id) {
  const start = html.indexOf(`<section class="sheet" id="${id}"`);
  assert.ok(start >= 0, `section #${id} exists`);
  const end = html.indexOf('</section>', start);
  return html.slice(start, end + '</section>'.length);
}

async function withServer(opts, fn) {
  const hub = createHub({ dbPath: ':memory:' });
  const srv = await startServer({ hub, host: '127.0.0.1', port: 0, alertDispatch: false, ...opts });
  try {
    return await fn(srv, hub);
  } finally {
    await srv.close();
    hub.close();
  }
}

/* ------------------------------------------------------------------------- */
/* 1. Static markup                                                           */
/* ------------------------------------------------------------------------- */

test('v1.2.0 UI: Failover Chain Self-Test card has a run button, summary, error box and scenario table', () => {
  const s = sectionHtml('v120FailoverSection');
  assert.match(s, /<h2 id="v120FailoverHeading">Failover Chain Self-Test<\/h2>/);
  assert.match(s, /<button type="button"[^>]*data-action="failover-verify-run"[^>]*>Run self-test<\/button>/);
  for (const id of ['v120FailoverSummary', 'v120FailoverError', 'v120FailoverRows', 'v120FailoverTable']) assert.match(s, new RegExp(`id="${id}"`));
  for (const col of ['Scenario', 'Status', 'Expected', 'Actual', 'Checks']) assert.match(s, new RegExp(`<th scope="col">${col}</th>`));
  assert.match(s, /role="alert"/);
});

test('v1.2.0 UI: Budget Alert Webhook card has masked URL, toggle, events, cooldown and Save / Clear', () => {
  const s = sectionHtml('v120AlertWebhookSection');
  assert.match(s, /<h2 id="v120AlertWebhookHeading">Budget Alert Webhook<\/h2>/);
  assert.match(s, /id="v120AlertMaskedUrl"/);
  assert.match(s, /<input type="url" id="v120AlertUrl"[^>]*autocomplete="off"/);
  assert.match(s, /<input type="checkbox" id="v120AlertEnabled" data-change-action="alert-webhook-toggle" \/>/);
  assert.match(s, /<input type="checkbox" id="v120AlertEventWarning" value="warning"/);
  assert.match(s, /<input type="checkbox" id="v120AlertEventExceeded" value="exceeded"/);
  assert.match(s, /<input type="number" id="v120AlertCooldown" min="0" max="10080" step="1"/);
  assert.match(s, /data-action="alert-webhook-save"[^>]*>Save webhook</);
  assert.match(s, /data-action="alert-webhook-clear"[^>]*>Clear webhook</);
  assert.match(s, /data-action="alert-webhook-refresh"/);
  // No <form>: the 12-form delegated submit count from v1.0.1 stays intact; no pre-filled URL value.
  assert.doesNotMatch(s, /<form\b/);
  assert.doesNotMatch(s, /id="v120AlertUrl"[^>]*\svalue=/);
});

test('v1.2.0 CSP: zero inline on*= handlers, javascript: URLs or setAttribute("on…") in the new cards and script', () => {
  for (const chunk of [sectionHtml('v120FailoverSection'), sectionHtml('v120AlertWebhookSection'), panelScript.body, html]) {
    assert.deepEqual(chunk.match(/\son[a-z]+\s*=/gi) || [], []);
    assert.deepEqual(chunk.match(/<[a-zA-Z][\w-]*\b[^<>]*?[\s"'/]on[a-z]+\s*=/g) || [], []);
    assert.doesNotMatch(chunk, /javascript:/i);
    assert.doesNotMatch(chunk, /setAttribute\(\s*['"`]on[a-z]+/i);
  }
  assert.doesNotMatch(html, /\bnonce\s*=/i, 'on-disk HTML stays nonce-free');
  assert.equal((html.match(/\sdata-submit-action\s*=\s*"/g) || []).length, 12, 'still exactly 12 delegated forms');
});

/* ------------------------------------------------------------------------- */
/* 2. Delegated wiring                                                        */
/* ------------------------------------------------------------------------- */

test('v1.2.0 dispatcher: every new data-action / data-change-action is handled by the v1.2.0 panel script only', () => {
  assert.ok(panelScript, 'v120FailoverAlertsPanelScript exists');
  const clicks = ['failover-verify-run', 'alert-webhook-refresh', 'alert-webhook-save', 'alert-webhook-clear'];
  const changes = ['alert-webhook-toggle'];
  for (const name of clicks) {
    assert.match(html, new RegExp(`data-action="${name}"`), `${name} control exists`);
    assert.ok(panelScript.body.includes(`=== '${name}'`), `${name} handled in panel script`);
    assert.ok(!mainScript.body.includes(`'${name}'`), `${name} is not a dead main-table entry`);
  }
  for (const name of changes) {
    assert.match(html, new RegExp(`data-change-action="${name}"`));
    assert.ok(panelScript.body.includes(`=== '${name}'`));
  }
  assert.match(panelScript.body, /document\.addEventListener\('click'/);
  assert.match(panelScript.body, /document\.addEventListener\('change'/);
  assert.match(panelScript.body, /'Content-Type': 'application\/json'/);
  assert.match(panelScript.body, /api\('\/api\/failover\/verify'\)/);
  assert.match(panelScript.body, /api\('\/api\/alerts\/webhook', \{ method: 'POST'/);
  assert.doesNotThrow(() => new vm.Script(panelScript.body, { filename: 'index.html#v120FailoverAlertsPanelScript' }));
});

/* ------------------------------------------------------------------------- */
/* 3. Escaping: run the real panel script against a tiny fake DOM             */
/* ------------------------------------------------------------------------- */

function fakeDom(fetchImpl) {
  const els = new Map();
  const listeners = {};
  const el = (id) => {
    if (!els.has(id)) {
      const classes = new Set();
      els.set(id, {
        id, innerHTML: '', textContent: '', value: '', checked: false, disabled: false, dataset: {},
        classList: { toggle: (c, on) => (on ? classes.add(c) : classes.delete(c)), contains: (c) => classes.has(c) },
        querySelectorAll: () => [],
        contains: (node) => node === null || node?.section === id,
        closest() { return this; },
      });
    }
    return els.get(id);
  };
  const document = {
    activeElement: null,
    getElementById: el,
    addEventListener: (type, fn) => (listeners[type] ||= []).push(fn),
  };
  return { els: el, listeners, context: { document, fetch: fetchImpl, JSON, Number, String, Array, Error, Promise, console } };
}

const flush = () => new Promise((r) => setTimeout(r, 10));

test('v1.2.0 escaping: hostile scenario names, descriptions, errors and check values are HTML-escaped', async () => {
  const evil = '<img src=x onerror=alert(1)>';
  const report = {
    ok: false, passed: 0, failed: 1, total: 1,
    scenarios: [{
      id: `"><script>x()</script>`, name: evil, description: `</td>${evil}`, passed: false,
      expectedTier: 'local', expectedTierNumber: 1, actualTier: `<b>mars</b>`, actualTierNumber: '<i>9</i>',
      error: `<svg/onload=alert(2)>`,
      checks: [{ name: '<u>check</u>', expected: '<x>', actual: '"&\'', passed: false }],
    }],
  };
  const dom = fakeDom(async () => ({ ok: true, status: 200, text: async () => JSON.stringify(report) }));
  vm.runInNewContext(panelScript.body, dom.context);
  await flush();
  const btn = { section: 'v120FailoverSection', dataset: { action: 'failover-verify-run' }, closest() { return this; } };
  for (const fn of dom.listeners.click) fn({ target: btn });
  await flush();
  const rows = dom.els('v120FailoverRows').innerHTML;
  const summary = dom.els('v120FailoverSummary').innerHTML;
  assert.ok(rows.includes('&lt;img src=x onerror=alert(1)&gt;'), rows);
  for (const out of [rows, summary]) {
    assert.doesNotMatch(out, /<(img|script|svg|b|i|u|x)\b/i, `no hostile tag survived: ${out}`);
  }
  assert.ok(rows.includes('&lt;svg/onload=alert(2)&gt;'));
  assert.ok(rows.includes('&quot;&gt;&lt;script&gt;'), 'attribute value escaped');
  assert.ok(rows.includes('expected &quot;&lt;x&gt;&quot;, got &quot;\\&quot;&amp;&#39;&quot;'), `check values escaped: ${rows}`);
  assert.match(summary, /0 \/ 1 passed/);
});

test('v1.2.0 escaping: webhook card shows the masked URL via textContent and POSTs JSON with the typed URL', async () => {
  const calls = [];
  const masked = { webhook: { configured: true, enabled: true, url: 'https://hooks.example.com/***', urlRedacted: true, events: ['exceeded'], cooldownMinutes: 15 }, budgetStatus: 'ok', lastResult: null };
  const dom = fakeDom(async (url, opts = {}) => {
    calls.push({ url, opts });
    const body = opts.method === 'POST' ? { ok: true, status: masked } : masked;
    return { ok: true, status: 200, text: async () => JSON.stringify(body) };
  });
  vm.runInNewContext(panelScript.body, dom.context);
  await flush();
  assert.equal(calls[0].url, '/api/alerts/webhook');
  assert.equal(dom.els('v120AlertMaskedUrl').textContent, 'https://hooks.example.com/***');
  assert.equal(dom.els('v120AlertEventExceeded').checked, true);
  assert.equal(dom.els('v120AlertEventWarning').checked, false);
  assert.equal(dom.els('v120AlertCooldown').value, '15');

  dom.els('v120AlertUrl').value = WEBHOOK_URL;
  dom.els('v120AlertEventWarning').checked = true;
  const save = { section: 'v120AlertWebhookSection', dataset: { action: 'alert-webhook-save' }, closest() { return this; } };
  for (const fn of dom.listeners.click) fn({ target: save });
  await flush();
  const post = calls.find((c) => c.opts.method === 'POST');
  assert.ok(post, 'Save issued a POST');
  assert.equal(post.opts.headers['Content-Type'], 'application/json');
  assert.deepEqual(JSON.parse(post.opts.body), { enabled: true, events: ['warning', 'exceeded'], cooldownMinutes: 15, url: WEBHOOK_URL });
  assert.equal(dom.els('v120AlertUrl').value, '', 'typed secret removed from the input after saving');

  // Invalid cooldown never reaches the server
  const before = calls.length;
  dom.els('v120AlertCooldown').value = '1.5';
  for (const fn of dom.listeners.click) fn({ target: save });
  await flush();
  assert.equal(calls.length, before);
  assert.match(dom.els('v120AlertError').textContent, /Cooldown must be a whole number/);
});

/* ------------------------------------------------------------------------- */
/* 4. Served page + API contract used by the cards                            */
/* ------------------------------------------------------------------------- */

test('v1.2.0 server: served dashboard includes both cards; the new script carries the per-request nonce; strict CSP', async () => {
  await withServer({}, async (srv) => {
    const res = await fetch(`${srv.url}/`);
    const csp = res.headers.get('content-security-policy') || '';
    const nonce = csp.match(/'nonce-([^']+)'/)[1];
    const body = await res.text();
    assert.ok(!/script-src[^;]*'unsafe-inline'/.test(csp));
    assert.match(body, new RegExp(`<script nonce="${nonce.replace(/[+/=]/g, '\\$&')}" id="v120FailoverAlertsPanelScript">`));
    assert.match(body, /id="v120FailoverSection"/);
    assert.match(body, /id="v120AlertWebhookSection"/);
    assert.deepEqual(body.match(/\son[a-z]+\s*=/gi) || [], []);
  });
});

test('v1.2.0 API contract: the self-test card gets 7 scenarios; Save / Clear round-trip stays masked', async () => {
  await withServer({}, async (srv, hub) => {
    const report = await (await fetch(`${srv.url}/api/failover/verify`)).json();
    assert.equal(report.total, 7);
    assert.equal(DEFAULT_FAILOVER_SCENARIOS.length, 7);
    assert.equal(report.passed, 7);
    for (const s of report.scenarios) {
      for (const key of ['id', 'name', 'description', 'passed', 'expectedTier', 'actualTier', 'checks']) assert.ok(key in s, `${s.id}.${key}`);
    }

    const headers = { 'Content-Type': 'application/json', Origin: srv.url, 'Sec-Fetch-Site': 'same-origin' };
    const save = await fetch(`${srv.url}/api/alerts/webhook`, {
      method: 'POST', headers, body: JSON.stringify({ enabled: true, events: ['warning', 'exceeded'], cooldownMinutes: 30, url: WEBHOOK_URL }),
    });
    assert.equal(save.status, 200);
    const saveText = await save.text();
    assert.ok(!saveText.includes('T0V120SECRET') && !saveText.includes('v120-s3cret-q'));
    assert.equal(JSON.parse(saveText).status.webhook.url, 'https://hooks.example.com/***');

    // Saving again without a URL keeps the stored one (the card's blank-field behaviour)
    const keep = await fetch(`${srv.url}/api/alerts/webhook`, { method: 'POST', headers, body: JSON.stringify({ enabled: false, events: ['exceeded'], cooldownMinutes: 5 }) });
    assert.equal((await keep.json()).status.webhook.configured, true);
    assert.equal(hub.getAlertWebhookSettings().url, WEBHOOK_URL);

    const clear = await fetch(`${srv.url}/api/alerts/webhook`, { method: 'POST', headers, body: JSON.stringify({ url: '' }) });
    const cleared = await clear.json();
    assert.equal(cleared.status.webhook.configured, false);
    assert.equal(cleared.status.webhook.enabled, false);
    assert.equal(hub.getAlertWebhookSettings().url, '');
  });
});

/* ------------------------------------------------------------------------- */
/* 5. Headless Chrome: real clicks, zero console / CSP errors                 */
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

async function withChromePage(chromePath, url, fn) {
  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v120-chrome-'));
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
    let loaded = false;
    ws.onmessage = (ev) => {
      const msg = JSON.parse(ev.data);
      if (msg.id && pending.has(msg.id)) {
        pending.get(msg.id)(msg);
        pending.delete(msg.id);
        return;
      }
      if (msg.method === 'Page.loadEventFired') loaded = true;
      // Chrome always requests /favicon.ico; AgentRelay serves none, so that single 404 is browser noise, not a dashboard error.
      const isFavicon = msg.method === 'Log.entryAdded' && /\/favicon\.ico$/.test(msg.params.entry.url || '');
      if (msg.method === 'Log.entryAdded' && !isFavicon && (msg.params.entry.level === 'error' || /Content Security Policy/i.test(msg.params.entry.text))) {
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
    await send('Page.addScriptToEvaluateOnNewDocument', {
      source: `window.__cspViolations = [];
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
    return await fn({ evaluate, until, errors });
  } finally {
    try { ws?.close(); } catch { /* ignore */ }
    proc.kill('SIGKILL');
    await new Promise((r) => setTimeout(r, 200));
    fs.rmSync(userDataDir, { recursive: true, force: true });
  }
}

test('v1.2.0 headless Chrome: click Failover Self-Test, save + clear a masked webhook — zero console / CSP errors', { timeout: 90_000 }, async (t) => {
  const chromePath = findChrome();
  if (!chromePath) {
    t.skip('Chrome not found (set CHROME_PATH); static, vm-sandbox and HTTP checks above still cover the cards');
    return;
  }
  t.diagnostic(`using ${chromePath}`);
  await withServer({}, async (srv, hub) => {
    await withChromePage(chromePath, `${srv.url}/`, async ({ evaluate, until, errors }) => {
      // Webhook card loaded its (empty) state
      await until(`document.getElementById('v120AlertMaskedUrl').textContent === 'not configured' && /Not configured/.test(document.getElementById('v120AlertStatus').textContent)`, 'webhook card initial state');

      // 1. Failover self-test via a real click on the button
      await evaluate(`document.getElementById('v120FailoverRunBtn').click()`);
      await until(`document.querySelectorAll('#v120FailoverRows tr').length === 7`, '7 scenario rows');
      const fo = await evaluate(`({
        summary: document.getElementById('v120FailoverSummary').textContent,
        pass: [...document.querySelectorAll('#v120FailoverRows .v080-pill')].map((p) => p.textContent),
        ids: [...document.querySelectorAll('#v120FailoverRows tr')].map((r) => r.dataset.scenarioId),
        error: document.getElementById('v120FailoverError').classList.contains('hidden'),
        disabled: document.getElementById('v120FailoverRunBtn').disabled,
      })`);
      assert.match(fo.summary, /7 \/ 7 passed/);
      assert.deepEqual(fo.pass, Array(7).fill('PASS'));
      assert.deepEqual(fo.ids, DEFAULT_FAILOVER_SCENARIOS.map((s) => s.id));
      assert.equal(fo.error, true, 'no error shown');
      assert.equal(fo.disabled, false, 'button re-enabled');

      // 2. Save a webhook through the card
      await evaluate(`(() => {
        document.getElementById('v120AlertUrl').value = ${JSON.stringify(WEBHOOK_URL)};
        document.getElementById('v120AlertEnabled').checked = true;
        document.getElementById('v120AlertEventWarning').checked = false;
        document.getElementById('v120AlertCooldown').value = '25';
        document.getElementById('v120AlertSaveBtn').click();
      })()`);
      await until(`document.getElementById('v120AlertMaskedUrl').textContent === 'https://hooks.example.com/***'`, 'masked URL shown');
      const saved = await evaluate(`({
        status: document.getElementById('v120AlertStatus').textContent,
        input: document.getElementById('v120AlertUrl').value,
        html: document.documentElement.outerHTML,
        clearDisabled: document.getElementById('v120AlertClearBtn').disabled,
      })`);
      assert.match(saved.status, /Enabled/);
      assert.equal(saved.input, '', 'typed URL removed from the DOM');
      assert.ok(!saved.html.includes('T0V120SECRET') && !saved.html.includes('v120-s3cret-q'), 'secret never rendered');
      assert.equal(saved.clearDisabled, false);
      const stored = hub.getAlertWebhookSettings();
      assert.equal(stored.url, WEBHOOK_URL);
      assert.equal(stored.enabled, true);
      assert.deepEqual(stored.events, ['exceeded']);
      assert.equal(stored.cooldownMinutes, 25);

      // 3. Clear it
      await evaluate(`document.getElementById('v120AlertClearBtn').click()`);
      await until(`document.getElementById('v120AlertMaskedUrl').textContent === 'not configured'`, 'webhook cleared');
      assert.equal(hub.getAlertWebhookSettings().url, '');
      assert.equal(await evaluate(`document.getElementById('v120AlertClearBtn').disabled`), true);

      await new Promise((r) => setTimeout(r, 300));
      assert.deepEqual(await evaluate('window.__cspViolations'), [], 'zero securitypolicyviolation events');
      assert.deepEqual(errors, [], 'zero console errors / exceptions');
      assert.equal(await evaluate(`[...document.scripts].every((s) => s.nonce && s.nonce.length > 0)`), true);
    });
  });
});

/* ------------------------------------------------------------------------- */
/* 6. Version bump                                                            */
/* ------------------------------------------------------------------------- */

test('v1.2.0 version bump: package.json, APP_VERSION, MCP, README, CHANGELOG; zero runtime dependencies', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  const [major, minor] = pkg.version.split('.').map(Number);
  assert.ok(major > 1 || (major === 1 && minor >= 2), `version ${pkg.version} is at least 1.2.0`);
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
  assert.match(readme, /## What's new in v1\.2\.0/);
  assert.match(readme, /## What's new in v1\.1\.0/);
  const changelog = fs.readFileSync(path.join(ROOT, 'CHANGELOG.md'), 'utf8');
  assert.match(changelog, /## \[1\.2\.0\]/);
  assert.ok(changelog.indexOf('[1.2.0]') < changelog.indexOf('[1.1.0]'));
});
