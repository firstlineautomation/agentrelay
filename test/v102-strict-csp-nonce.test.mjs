import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { APP_VERSION, createHub } from '../src/hub.mjs';
import { handleMcpRequest } from '../src/mcp.mjs';
import { injectScriptNonce, startServer } from '../src/server.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const DISK_HTML = fs.readFileSync(path.join(ROOT, 'src', 'ui', 'index.html'), 'utf8');

async function withServer(fn) {
  const hub = createHub({ dbPath: ':memory:' });
  const srv = await startServer({ hub, host: '127.0.0.1', port: 0 });
  try {
    return await fn(srv);
  } finally {
    await srv.close();
    hub.close();
  }
}

function scriptSrcOf(csp) {
  return (csp.split(';').map((d) => d.trim()).find((d) => d.startsWith('script-src ')) || '');
}

function nonceFromCsp(csp) {
  const m = scriptSrcOf(csp).match(/'nonce-([A-Za-z0-9+/]+={0,2})'/);
  return m ? m[1] : null;
}

async function getDashboard(srv) {
  const res = await fetch(`${srv.url}/`);
  assert.equal(res.status, 200);
  const csp = res.headers.get('content-security-policy') || '';
  return { res, csp, nonce: nonceFromCsp(csp), body: await res.text() };
}

/* ------------------------------------------------------------------------- */
/* 1. Nonce generation, CSP header, script tags, caching                      */
/* ------------------------------------------------------------------------- */

test('v1.0.2 CSP nonce: two consecutive GET / requests get different high-entropy nonces', async () => {
  await withServer(async (srv) => {
    const a = await getDashboard(srv);
    const b = await getDashboard(srv);
    assert.ok(a.nonce, `first CSP has a nonce: ${a.csp}`);
    assert.ok(b.nonce, `second CSP has a nonce: ${b.csp}`);
    assert.notEqual(a.nonce, b.nonce, 'nonce must be fresh per request');
    for (const n of [a.nonce, b.nonce]) {
      assert.ok(Buffer.from(n, 'base64').length >= 16, `nonce ${n} decodes to >= 16 bytes`);
      assert.equal(Buffer.from(n, 'base64').toString('base64'), n, 'nonce is canonical base64');
    }
    // /index.html alias is nonced too
    const c = await fetch(`${srv.url}/index.html`);
    const cNonce = nonceFromCsp(c.headers.get('content-security-policy') || '');
    assert.ok(cNonce && cNonce !== a.nonce && cNonce !== b.nonce);
    await c.text();
  });
});

test("v1.0.2 CSP header: script-src has 'nonce-<nonce>' and NO 'unsafe-inline'; other directives intact", async () => {
  await withServer(async (srv) => {
    const { csp, nonce } = await getDashboard(srv);
    const scriptSrc = scriptSrcOf(csp);
    assert.ok(scriptSrc.includes(`'nonce-${nonce}'`), scriptSrc);
    assert.ok(!scriptSrc.includes("'unsafe-inline'"), `script-src must not allow unsafe-inline: ${scriptSrc}`);
    assert.ok(!scriptSrc.includes("'unsafe-eval'"), scriptSrc);
    assert.ok(!csp.includes(`'unsafe-inline' https://unpkg.com`), 'legacy script-src gone');
    assert.match(csp, /style-src 'self' 'unsafe-inline'/, 'inline CSS still allowed');
    assert.match(csp, /object-src 'none'/);
    assert.match(csp, /base-uri 'self'/);
    assert.match(csp, /frame-ancestors 'none'/);
    assert.match(csp, /default-src 'self'/);
  });
});

test('v1.0.2 HTML: every <script> tag carries the exact matching nonce attribute', async () => {
  await withServer(async (srv) => {
    const { body, nonce } = await getDashboard(srv);
    const tags = body.match(/<script\b[^>]*>/gi) || [];
    const diskCount = (DISK_HTML.match(/<script\b/gi) || []).length;
    assert.ok(tags.length >= 6, `expected >= 6 script tags, got ${tags.length}`);
    assert.equal(tags.length, diskCount, 'no script tags added or lost');
    for (const tag of tags) {
      const attrs = [...tag.matchAll(/\bnonce\s*=\s*"([^"]*)"/gi)].map((m) => m[1]);
      assert.deepEqual(attrs, [nonce], `tag has exactly one matching nonce: ${tag}`);
    }
    // Body is otherwise identical to the readable on-disk file.
    assert.equal(body.replaceAll(` nonce="${nonce}"`, ''), DISK_HTML);
  });
});

test('v1.0.2 HTML: on-disk index.html stays nonce-free; injectScriptNonce only touches opening tags', () => {
  assert.doesNotMatch(DISK_HTML, /\bnonce\s*=/i, 'src/ui/index.html has no hard-coded nonce');
  const out = injectScriptNonce('<p></p><script type="module">a()</script><SCRIPT>b()</SCRIPT>', 'abc=');
  assert.equal(out, '<p></p><script nonce="abc=" type="module">a()</script><script nonce="abc=">b()</SCRIPT>');
});

test('v1.0.2 HTML: Cache-Control no-store so nonces are never cached or reused', async () => {
  await withServer(async (srv) => {
    const { res } = await getDashboard(srv);
    assert.match(res.headers.get('cache-control') || '', /no-store/);
    assert.match(res.headers.get('content-type') || '', /text\/html/);
    assert.equal(res.headers.get('x-frame-options'), 'DENY');
  });
});

/* ------------------------------------------------------------------------- */
/* 2. Real headless Chrome smoke test (falls back to HTTP/DOM check)          */
/* ------------------------------------------------------------------------- */

function findChrome() {
  const candidates = [
    process.env.CHROME_PATH,
    'google-chrome', 'google-chrome-stable', 'chromium', 'chromium-browser',
    '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
  ].filter(Boolean);
  for (const c of candidates) {
    try {
      const r = spawnSync(c, ['--version'], { encoding: 'utf8', timeout: 10_000 });
      if (r.status === 0) return c;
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

async function chromeCspSmoke(chromePath, url) {
  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-chrome-'));
  const proc = spawn(chromePath, [
    '--headless=new', '--disable-gpu', '--no-first-run', '--no-default-browser-check',
    '--disable-extensions', '--remote-debugging-port=0', `--user-data-dir=${userDataDir}`,
    ...(process.getuid?.() === 0 ? ['--no-sandbox'] : []),
    'about:blank',
  ], { stdio: 'ignore' });
  let ws;
  try {
    const portFile = path.join(userDataDir, 'DevToolsActivePort');
    const port = await waitFor(() => {
      try { return fs.readFileSync(portFile, 'utf8').split('\n')[0].trim() || null; } catch { return null; }
    }, 20_000, 'DevToolsActivePort');
    const targets = await (await fetch(`http://127.0.0.1:${port}/json/list`)).json();
    const page = targets.find((t) => t.type === 'page');
    assert.ok(page, 'Chrome exposes a page target');

    ws = new WebSocket(page.webSocketDebuggerUrl);
    await new Promise((resolve, reject) => { ws.onopen = resolve; ws.onerror = reject; });
    let nextId = 1;
    const pending = new Map();
    const consoleCsp = [];
    let loaded = false;
    ws.onmessage = (ev) => {
      const msg = JSON.parse(ev.data);
      if (msg.id && pending.has(msg.id)) {
        pending.get(msg.id)(msg);
        pending.delete(msg.id);
        return;
      }
      if (msg.method === 'Page.loadEventFired') loaded = true;
      const text = msg.method === 'Log.entryAdded' ? msg.params.entry.text
        : msg.method === 'Runtime.consoleAPICalled' ? msg.params.args.map((a) => a.value).join(' ')
        : msg.method === 'Runtime.exceptionThrown' ? JSON.stringify(msg.params.exceptionDetails)
        : '';
      if (/Content Security Policy|Refused to (execute|load)/i.test(text || '')) consoleCsp.push(text);
    };
    const send = (method, params = {}) => new Promise((resolve) => {
      const id = nextId++;
      pending.set(id, resolve);
      ws.send(JSON.stringify({ id, method, params }));
    });

    await send('Page.enable');
    await send('Log.enable');
    await send('Runtime.enable');
    // Runs before page scripts and is not subject to the page CSP.
    await send('Page.addScriptToEvaluateOnNewDocument', {
      source: `window.__cspViolations = [];
        document.addEventListener('securitypolicyviolation', (e) => {
          window.__cspViolations.push(e.violatedDirective + ' ' + (e.blockedURI || 'inline'));
        });`,
    });
    await send('Page.navigate', { url });
    await waitFor(() => loaded, 20_000, 'page load');
    await new Promise((r) => setTimeout(r, 750)); // let deferred/module scripts settle

    const evalJson = async (expr) => {
      const r = await send('Runtime.evaluate', { expression: `JSON.stringify(${expr})`, returnByValue: true });
      return JSON.parse(r.result.result.value);
    };
    return {
      violations: await evalJson('window.__cspViolations'),
      consoleCsp,
      // The main script declares top-level `let appMode` and `const CLICK_ACTIONS`; both exist only if it executed.
      mainScriptRan: await evalJson(`typeof appMode !== 'undefined' && typeof CLICK_ACTIONS === 'object'`),
      scriptCount: await evalJson(`document.scripts.length`),
      allNonced: await evalJson(`[...document.scripts].every((s) => s.nonce && s.nonce.length > 0)`),
    };
  } finally {
    try { ws?.close(); } catch { /* ignore */ }
    proc.kill('SIGKILL');
    await new Promise((r) => setTimeout(r, 200));
    fs.rmSync(userDataDir, { recursive: true, force: true });
  }
}

test('v1.0.2 smoke: dashboard loads in headless Chrome with zero CSP violations (HTTP/DOM fallback)', { timeout: 60_000 }, async (t) => {
  await withServer(async (srv) => {
    const chromePath = findChrome();
    if (!chromePath) {
      t.diagnostic('Chrome not found; running HTTP/DOM fallback check');
      const { body, nonce, csp } = await getDashboard(srv);
      const blocks = [...body.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)];
      assert.ok(blocks.length >= 6);
      for (const [, attrs] of blocks) assert.ok(attrs.includes(`nonce="${nonce}"`), attrs);
      assert.deepEqual(body.match(/\son[a-z]+\s*=/gi) || [], [], 'no inline handlers that a nonce CSP would block');
      assert.ok(!scriptSrcOf(csp).includes("'unsafe-inline'"));
      return;
    }
    t.diagnostic(`using ${chromePath}`);
    const r = await chromeCspSmoke(chromePath, `${srv.url}/`);
    assert.deepEqual(r.violations, [], 'no securitypolicyviolation events');
    assert.deepEqual(r.consoleCsp, [], 'no CSP errors in the console');
    assert.equal(r.mainScriptRan, true, 'nonced main dashboard script executed');
    assert.ok(r.scriptCount >= 6, `scripts in DOM: ${r.scriptCount}`);
    assert.equal(r.allNonced, true, 'every DOM script element has a nonce');
  });
});

/* ------------------------------------------------------------------------- */
/* 3. Version bump                                                            */
/* ------------------------------------------------------------------------- */

test('v1.0.2 version is bumped consistently (package.json, APP_VERSION, MCP, README, CHANGELOG) with zero dependencies', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  const [major, minor, patch] = pkg.version.split('.').map(Number);
  assert.ok(major > 1 || (major === 1 && (minor > 0 || patch >= 2)), `version ${pkg.version} is at least 1.0.2`);
  assert.equal(APP_VERSION, pkg.version);
  assert.deepEqual(pkg.dependencies ?? {}, {}, 'still zero runtime dependencies');
  assert.deepEqual(pkg.devDependencies ?? {}, {});

  const hub = createHub({ dbPath: ':memory:' });
  try {
    const init = handleMcpRequest(hub, { jsonrpc: '2.0', id: 1, method: 'initialize', params: {} });
    assert.equal(init.result.serverInfo.version, pkg.version);
  } finally {
    hub.close();
  }

  const readme = fs.readFileSync(path.join(ROOT, 'README.md'), 'utf8');
  assert.match(readme, /## What's new in v1\.0\.2/);
  assert.match(readme, /## What's new in v1\.0\.1/, 'earlier release notes kept');
  const changelog = fs.readFileSync(path.join(ROOT, 'CHANGELOG.md'), 'utf8');
  assert.match(changelog, /## \[1\.0\.2\]/);
  assert.ok(changelog.indexOf('[1.0.2]') < changelog.indexOf('[1.0.1]'), 'newest release first');
});
