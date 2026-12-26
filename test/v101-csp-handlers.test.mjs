import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';
import { APP_VERSION, createHub } from '../src/hub.mjs';
import { handleMcpRequest } from '../src/mcp.mjs';
import { startServer } from '../src/server.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const HTML_PATH = path.join(ROOT, 'src', 'ui', 'index.html');
const html = fs.readFileSync(HTML_PATH, 'utf8');

const scriptBlocks = [...html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)].map((m, idx) => ({
  idx,
  attrs: m[1] || '',
  body: m[2],
  id: (m[1].match(/\bid\s*=\s*"([^"]+)"/) || [])[1] || `script-${idx}`,
}));
const mainScript = scriptBlocks.find((s) => s.body.includes('const CLICK_ACTIONS = {'));

/** Evaluate a top-level `const NAME = { ... };` lookup table from the main script and return its keys. */
function tableKeys(name) {
  assert.ok(mainScript, 'main dashboard script defines the delegated lookup tables');
  const start = mainScript.body.indexOf(`const ${name} = {`);
  assert.ok(start >= 0, `${name} is defined`);
  const end = mainScript.body.indexOf('\n    };', start);
  assert.ok(end > start, `${name} is terminated`);
  const literal = mainScript.body.slice(start + `const ${name} = `.length, end + '\n    }'.length);
  // Handlers are arrow functions; evaluating the literal never calls them, so no DOM is needed.
  const table = vm.runInNewContext(`(${literal})`, {});
  for (const [key, fn] of Object.entries(table)) assert.equal(typeof fn, 'function', `${name}['${key}'] is a function`);
  return new Set(Object.keys(table));
}

/** Literal attribute values for e.g. data-action="x" anywhere in the file (static HTML + rendered templates). */
function attrValues(attr) {
  const values = new Set();
  for (const m of html.matchAll(new RegExp(`\\s${attr}\\s*=\\s*"([^"]*)"`, 'g'))) values.add(m[1]);
  return values;
}

/** `=== 'name'` comparisons inside the self-contained panel scripts (budget / workspace / simulator / privacy). */
function panelComparisons() {
  const names = new Set();
  for (const s of scriptBlocks) {
    if (s === mainScript) continue;
    for (const m of s.body.matchAll(/===\s*'([a-z0-9-]+)'/g)) names.add(m[1]);
  }
  return names;
}

/* ------------------------------------------------------------------------- */
/* 1. Zero inline on*= attributes anywhere in src/ui/index.html               */
/* ------------------------------------------------------------------------- */

test('v1.0.1 CSP: ZERO inline on[a-z]+= event-handler attributes anywhere in src/ui/index.html', () => {
  // Whole-file guard: static HTML, template strings inside <script>, comments, everything.
  const bare = html.match(/\son[a-z]+\s*=/gi) || [];
  assert.deepEqual(bare, [], `inline on*= found: ${bare.join(' | ')}`);

  // Belt and braces: no HTML start tag (static or inside a JS template literal) carries an on* attribute,
  // even without a leading space (e.g. `<button"onclick=` or newline-separated attributes).
  const tagHandlers = html.match(/<[a-zA-Z][\w-]*\b[^<>]*?[\s"'/]on[a-z]+\s*=/g) || [];
  assert.deepEqual(tagHandlers, [], `tags with on* attributes: ${tagHandlers.join(' | ')}`);

  // No javascript: URLs as a back door for inline handlers.
  assert.deepEqual(html.match(/\b(?:href|src|action|formaction)\s*=\s*["']\s*javascript:/gi) || [], []);

  // No string-built handlers via setAttribute('on...') either.
  assert.deepEqual(html.match(/setAttribute\(\s*['"`]on[a-z]+/gi) || [], []);
});

test('v1.0.1 CSP: the four delegated listeners (click / change / input / submit) are wired at document level', () => {
  for (const ev of ['click', 'change', 'input', 'submit']) {
    assert.match(mainScript.body, new RegExp(`document\\.addEventListener\\('${ev}'`), `${ev} delegated listener`);
  }
  assert.match(mainScript.body, /closest\('form\[data-submit-action\]'\)/);
  assert.match(mainScript.body, /closest\('\[data-input-action\]'\)/);
  // The `N` keyboard shortcut is still wired through addEventListener, not an attribute.
  assert.match(mainScript.body, /document\.addEventListener\('keydown'/);
});

/* ------------------------------------------------------------------------- */
/* 2. Every data-*-action in HTML has a matching handler (no dead buttons)    */
/* ------------------------------------------------------------------------- */

test('v1.0.1 dispatcher: every data-action / data-change-action / data-input-action / data-submit-action has a handler', () => {
  const click = tableKeys('CLICK_ACTIONS');
  const change = tableKeys('CHANGE_ACTIONS');
  const input = tableKeys('INPUT_ACTIONS');
  const submit = tableKeys('SUBMIT_ACTIONS');
  const panel = panelComparisons();

  const cases = [
    ['data-action', click],
    ['data-change-action', change],
    ['data-input-action', input],
    ['data-submit-action', submit],
  ];
  for (const [attr, table] of cases) {
    const used = attrValues(attr);
    assert.ok(used.size > 0 || attr === 'data-input-action', `${attr} is used`);
    for (const name of used) {
      assert.ok(table.has(name) || panel.has(name), `${attr}="${name}" has no delegated handler (dead control or typo)`);
    }
  }

  // v0.7.0 privacy panel uses its own namespaced attribute.
  for (const name of attrValues('data-v070-action')) assert.ok(panel.has(name), `data-v070-action="${name}" has a handler`);

  // Every migrated control type is actually present.
  for (const name of ['close-modal', 'open-modal', 'set-app-mode', 'copy-snippet', 'choose-usage-preset', 'open-import-picker', 'logout']) {
    assert.ok(attrValues('data-action').has(name), `data-action="${name}" used`);
  }
  assert.deepEqual([...attrValues('data-input-action')], ['sync-usage-slider']);
  assert.equal(attrValues('data-submit-action').size, 12, 'all 12 forms submit through the delegated dispatcher');
});

test('v1.0.1 dispatcher: no dead handlers — every lookup-table entry is referenced by some control', () => {
  for (const [name, attr] of [
    ['CLICK_ACTIONS', 'data-action'],
    ['CHANGE_ACTIONS', 'data-change-action'],
    ['INPUT_ACTIONS', 'data-input-action'],
    ['SUBMIT_ACTIONS', 'data-submit-action'],
  ]) {
    const used = attrValues(attr);
    for (const key of tableKeys(name)) assert.ok(used.has(key), `${name}['${key}'] is never referenced by ${attr}`);
  }
});

test('v1.0.1 dispatcher: modal/data-* targets referenced by controls exist in the document', () => {
  const ids = new Set([...html.matchAll(/\sid="([^"$]+)"/g)].map((m) => m[1]));
  for (const id of attrValues('data-modal-id')) assert.ok(ids.has(id), `data-modal-id="${id}" points at an existing element`);
  for (const m of html.matchAll(/data-action="copy-snippet" data-target="([^"$]+)"/g)) assert.ok(ids.has(m[1]), `copy target ${m[1]} exists`);
  for (const m of html.matchAll(/data-action="open-import-picker" data-target="([^"$]+)"/g)) assert.ok(ids.has(m[1]), `picker ${m[1]} exists`);
  for (const m of html.matchAll(/<button[^>]*data-action="set-app-mode"[^>]*>/g)) assert.match(m[0], /data-mode="(simple|technical)"/, m[0]);
  for (const m of html.matchAll(/<button[^>]*data-action="choose-usage-preset"[^>]*>/g)) assert.match(m[0], /data-preset="(plenty|some|low|free)"/, m[0]);
});

/* ------------------------------------------------------------------------- */
/* 3. Clean vm.Script parse of all <script> blocks                            */
/* ------------------------------------------------------------------------- */

test('v1.0.1 scripts: every <script> block parses cleanly via vm.Script', () => {
  assert.ok(scriptBlocks.length >= 6, `expected the main + panel scripts, got ${scriptBlocks.length}`);
  for (const s of scriptBlocks) {
    if (/\bsrc\s*=/.test(s.attrs)) continue;
    // The popover-polyfill module block only uses dynamic import(), which is valid classic-script syntax too.
    assert.ok(!/^\s*import\s[^(]/m.test(s.body), `${s.id} has no static imports`);
    assert.doesNotThrow(() => new vm.Script(s.body, { filename: `index.html#${s.id}` }), s.id);
  }
});

/* ------------------------------------------------------------------------- */
/* 4. Served dashboard + version bump                                         */
/* ------------------------------------------------------------------------- */

test('v1.0.1 server: served dashboard HTML has zero inline handlers and keeps the CSP header', async () => {
  const hub = createHub({ dbPath: ':memory:' });
  const srv = await startServer({ hub, host: '127.0.0.1', port: 0 });
  try {
    const res = await fetch(`${srv.url}/`);
    assert.equal(res.status, 200);
    assert.match(res.headers.get('content-security-policy') || '', /script-src/);
    const body = await res.text();
    assert.deepEqual(body.match(/\son[a-z]+\s*=/gi) || [], []);
    assert.match(body, /const CLICK_ACTIONS = \{/);
  } finally {
    await srv.close();
    hub.close();
  }
});

test('v1.0.1 version is bumped consistently (package.json, APP_VERSION, MCP, README, CHANGELOG) with zero dependencies', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  const [major, minor, patch] = pkg.version.split('.').map(Number);
  assert.ok(major > 1 || (major === 1 && (minor > 0 || patch >= 1)), `version ${pkg.version} is at least 1.0.1`);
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
  assert.match(readme, /## What's new in v1\.0\.1/);
  assert.match(readme, /## What's new in v1\.0\.0/, 'earlier release notes kept');
  const changelog = fs.readFileSync(path.join(ROOT, 'CHANGELOG.md'), 'utf8');
  assert.match(changelog, /## \[1\.0\.1\]/);
  assert.ok(changelog.indexOf('[1.0.1]') < changelog.indexOf('[1.0.0]'), 'newest release first');
});
