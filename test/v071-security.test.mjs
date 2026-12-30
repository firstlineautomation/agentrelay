import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';
import { buildLauncherScript } from '../src/autoconnect.mjs';
import { installPreCommitHook } from '../src/hooks.mjs';
import { APP_VERSION, createHub } from '../src/hub.mjs';
import { handleMcpRequest } from '../src/mcp.mjs';
import { isColdStartResponse, isSafeRegexPattern, normalizeColdStartPolicy } from '../src/providers.mjs';
import { startServer } from '../src/server.mjs';
import { isAllowedLocalUrl, probeLocalProvider, runTaskOnLocalAi, scanLocalProviders } from '../src/watchers.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');

function rawHttpRequest({ port, host = '127.0.0.1', method = 'GET', reqPath = '/', headers = {}, body = '' }) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host, port, method, path: reqPath, headers }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8');
        let json = null;
        try {
          json = JSON.parse(text);
        } catch {
          json = null;
        }
        resolve({ status: res.statusCode, headers: res.headers, text, json });
      });
    });
    req.on('error', reject);
    if (body) req.write(body);
    req.end();
  });
}

/* ------------------------------------------------------------------------- */
/* 1. [CRITICAL #2a] Stored XSS elimination in src/ui/index.html              */
/* ------------------------------------------------------------------------- */

test('v0.7.1 XSS: dashboard has zero inline event handler JS interpolations with untrusted fields', () => {
  const html = fs.readFileSync(path.join(ROOT, 'src', 'ui', 'index.html'), 'utf8');

  // No HTML event attribute anywhere in the file may contain template interpolation `${...}`
  const inlineInterpolatedHandlers = html.match(/\bon[a-z]+\s*=\s*"[^"]*\$\{[^"]*?"/gi) || [];
  assert.deepEqual(
    inlineInterpolatedHandlers,
    [],
    `Found unsafe inline event handlers with template interpolation: ${inlineInterpolatedHandlers.join(' | ')}`
  );

  // Extract all <script> blocks, verify valid JS syntax, and ensure zero dynamic HTML onclick=/onchange= attributes remain
  const scriptMatches = [...html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)];
  assert.ok(scriptMatches.length >= 2, 'expected inline dashboard scripts');
  for (const [idx, m] of scriptMatches.entries()) {
    const attrs = m[1] || '';
    const scriptBody = m[2];
    if (!/type\s*=\s*["']module["']/i.test(attrs)) {
      assert.doesNotThrow(() => new vm.Script(scriptBody, { filename: `index.html#script-${idx}` }));
    }
    const htmlEventAttrs = scriptBody.match(/\s+on(?:click|change|input|submit|focus|blur|mouseover|error)\s*=\s*["']/gi) || [];
    assert.deepEqual(
      htmlEventAttrs,
      [],
      `Found inline HTML event handler attributes inside <script>: ${htmlEventAttrs.join(', ')}`
    );
  }

  // Confirm delegated event listeners + data-action attributes are wired up
  assert.match(html, /document\.addEventListener\('click'/);
  assert.match(html, /document\.addEventListener\('change'/);
  assert.match(html, /data-action="select-agent"/);
  assert.match(html, /data-action="open-review-modal"/);
  assert.match(html, /data-change-action="reassign-task"/);
});

/* ------------------------------------------------------------------------- */
/* 2. [CRITICAL #2b] Localhost CSRF, DNS Rebinding, Security Headers & Health */
/* ------------------------------------------------------------------------- */

test('v0.7.1 CSRF & DNS rebinding: loopback server rejects hostile Host, cross-site Origin/Sec-Fetch-Site, and simple-CORS Content-Types', async () => {
  const hub = createHub({ dbPath: ':memory:' });
  const srv = await startServer({ hub, host: '127.0.0.1', port: 0 });

  try {
    // 1. DNS rebinding: non-loopback Host headers rejected on both HTML and API routes
    for (const badHost of [
      'evil.com:4310',
      '127.0.0.1.evil.com:4310',
      'localhost.attacker.test',
      '192.168.1.5:4310',
      '[::1].evil.com',
    ]) {
      const rHtml = await rawHttpRequest({ port: srv.port, reqPath: '/', headers: { Host: badHost } });
      assert.equal(rHtml.status, 403, `GET / must reject Host: ${badHost}`);
      const rApi = await rawHttpRequest({ port: srv.port, reqPath: '/api/board', headers: { Host: badHost } });
      assert.equal(rApi.status, 403, `GET /api/board must reject Host: ${badHost}`);
    }

    // Valid loopback Host headers accepted
    for (const okHost of [`127.0.0.1:${srv.port}`, `localhost:${srv.port}`, `[::1]:${srv.port}`]) {
      const r = await rawHttpRequest({ port: srv.port, reqPath: '/api/health', headers: { Host: okHost } });
      assert.equal(r.status, 200, `GET /api/health must accept loopback Host: ${okHost}`);
    }

    // 2. Baseline security headers on HTML and JSON responses
    const htmlRes = await fetch(`${srv.url}/`);
    assert.equal(htmlRes.status, 200);
    assert.equal(htmlRes.headers.get('x-frame-options'), 'DENY');
    assert.equal(htmlRes.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(htmlRes.headers.get('referrer-policy'), 'no-referrer');
    const htmlCsp = htmlRes.headers.get('content-security-policy') || '';
    assert.match(htmlCsp, /default-src 'self'/);
    // v1.0.2+: script-src uses a per-request nonce instead of 'unsafe-inline'.
    assert.match(htmlCsp, /script-src[^;]*'nonce-[A-Za-z0-9+/=]+'/);
    assert.doesNotMatch(htmlCsp, /script-src[^;]*'unsafe-inline'/);
    assert.match(htmlCsp, /frame-ancestors 'none'/);

    const healthRes = await fetch(`${srv.url}/api/health`);
    assert.equal(healthRes.headers.get('x-frame-options'), 'DENY');
    assert.equal(healthRes.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(healthRes.headers.get('referrer-policy'), 'no-referrer');
    assert.match(healthRes.headers.get('content-security-policy') || '', /frame-ancestors 'none'/);

    // Unprotected local server still exposes dbPath & cliPath for local backward compat
    const localHealth = await healthRes.json();
    assert.ok(localHealth.dbPath);
    assert.ok(localHealth.cliPath);

    // 3. Cross-origin Origin header rejected on mutating /api/* routes
    for (const badOrigin of ['http://evil.com', 'https://attacker.test', 'null', 'http://127.0.0.1:9999']) {
      const r = await fetch(`${srv.url}/api/tasks`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Origin: badOrigin },
        body: JSON.stringify({ title: 'CSRF task' }),
      });
      assert.equal(r.status, 403, `POST /api/tasks must reject Origin: ${badOrigin}`);
    }

    // 4. Cross-site Sec-Fetch-Site rejected on mutating /api/* routes
    for (const badSite of ['cross-site', 'same-site']) {
      const r = await fetch(`${srv.url}/api/tasks`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'Sec-Fetch-Site': badSite },
        body: JSON.stringify({ title: 'CSRF task' }),
      });
      assert.equal(r.status, 403, `POST /api/tasks must reject Sec-Fetch-Site: ${badSite}`);
    }

    // 5. Simple-CORS Content-Types (text/plain, form-urlencoded, multipart) rejected with 415
    for (const badCt of [
      'text/plain',
      'text/plain; charset=utf-8',
      'application/x-www-form-urlencoded',
      'multipart/form-data; boundary=----abc',
    ]) {
      const r = await fetch(`${srv.url}/api/tasks`, {
        method: 'POST',
        headers: { 'Content-Type': badCt },
        body: JSON.stringify({ title: 'Simple-CORS CSRF' }),
      });
      assert.equal(r.status, 415, `POST /api/tasks must reject Content-Type: ${badCt}`);
    }

    // Body sent with no Content-Type header at all is also rejected with 415
    const missingCt = await rawHttpRequest({
      port: srv.port,
      method: 'POST',
      reqPath: '/api/tasks',
      headers: { Host: `127.0.0.1:${srv.port}`, 'Content-Length': Buffer.byteLength('{"title":"x"}') },
      body: '{"title":"x"}',
    });
    assert.equal(missingCt.status, 415);

    // 6. Legitimate same-origin browser request and Node/CLI requests succeed
    const sameOriginOk = await fetch(`${srv.url}/api/tasks`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: srv.url,
        'Sec-Fetch-Site': 'same-origin',
      },
      body: JSON.stringify({ title: 'Legit same-origin task' }),
    });
    assert.equal(sameOriginOk.status, 201);

    // Empty-body POST/DELETE without Content-Type (CLI/test compat) still works
    const demoEmptyBody = await fetch(`${srv.url}/api/demo`, { method: 'POST' });
    assert.equal(demoEmptyBody.status, 200);
  } finally {
    await srv.close();
    hub.close();
  }
});

test('v0.7.1 Health redaction: strips dbPath and cliPath from unauthenticated GET /api/health when password is enabled', async () => {
  const hub = createHub({ dbPath: ':memory:' });
  const srv = await startServer({ hub, host: '127.0.0.1', port: 0, password: 'super-secret-password' });

  try {
    const unauth = await (await fetch(`${srv.url}/api/health`)).json();
    assert.equal(unauth.ok, true);
    assert.equal(unauth.authRequired, true);
    assert.equal(unauth.authenticated, false);
    assert.equal(unauth.dbPath, undefined, 'unauthenticated health must not leak dbPath');
    assert.equal(unauth.cliPath, undefined, 'unauthenticated health must not leak cliPath');

    const authed = await (
      await fetch(`${srv.url}/api/health`, {
        headers: { Authorization: 'Bearer super-secret-password' },
      })
    ).json();
    assert.equal(authed.authenticated, true);
    assert.equal(authed.dbPath, ':memory:');
    assert.ok(typeof authed.cliPath === 'string' && authed.cliPath.endsWith('agentrelay.mjs'));
  } finally {
    await srv.close();
    hub.close();
  }
});

/* ------------------------------------------------------------------------- */
/* 3. [HIGH #7] Strict SSRF prevention in src/watchers.mjs                    */
/* ------------------------------------------------------------------------- */

test('v0.7.1 SSRF: isAllowedLocalUrl strictly validates IPs/hostnames and watchers enforce it with redirect: error', async () => {
  // Allowed loopback, RFC1918 private IPs, exact localhost, and *.local
  for (const okUrl of [
    'http://localhost:1234',
    'http://127.0.0.1:1234',
    'http://127.0.1.1:11434',
    'http://[::1]:1234',
    'http://10.0.0.5:1234',
    'http://172.16.0.1:1234',
    'http://172.31.255.254:1234',
    'http://192.168.1.109:1235',
    'https://rog-server.local:1235',
  ]) {
    assert.equal(isAllowedLocalUrl(okUrl), true, `Expected allowed local URL: ${okUrl}`);
  }

  // Rejected SSRF targets: cloud metadata, spoofed prefix domains, out-of-range 172.*, IPv4-mapped IPv6, public IPs
  const blockedUrls = [
    'http://169.254.169.254/latest/meta-data/',
    'http://169.254.0.1:80',
    'http://192.168.attacker.com:1234',
    'http://10.evil.com:1234',
    'http://172.16.evil.com:1234',
    'http://172.15.0.1:1234',
    'http://172.32.0.1:1234',
    'http://localhost.evil.com:1234',
    'http://[::ffff:169.254.169.254]/latest/meta-data/',
    'http://0.0.0.0:1234',
    'http://8.8.8.8:1234',
    'http://.local:1234',
    'file:///etc/passwd',
  ];
  for (const badUrl of blockedUrls) {
    assert.equal(isAllowedLocalUrl(badUrl), false, `Expected blocked SSRF URL: ${badUrl}`);
  }

  const hub = createHub({ dbPath: ':memory:' });
  try {
    let fetchCalled = false;
    const neverFetch = async () => {
      fetchCalled = true;
      throw new Error('fetch must not be called for SSRF URLs');
    };

    // probeLocalProvider rejects SSRF URLs before fetching
    for (const badUrl of ['http://169.254.169.254', 'http://192.168.attacker.com:1234', 'http://10.evil.com']) {
      await assert.rejects(
        () => probeLocalProvider({ hub, url: badUrl, fetchImpl: neverFetch }),
        /localhost or private LAN/
      );
    }
    assert.equal(fetchCalled, false, 'probeLocalProvider must never invoke fetch for blocked URLs');

    // scanLocalProviders rejects SSRF customUrls before fetching
    for (const badUrl of ['http://169.254.169.254/latest', 'http://192.168.attacker.com', 'http://10.evil.com']) {
      await assert.rejects(
        () => scanLocalProviders({ hub, customUrls: [badUrl], fetchImpl: neverFetch }),
        /localhost or private LAN/
      );
    }
    assert.equal(fetchCalled, false, 'scanLocalProviders must never invoke fetch for blocked customUrls');

    // runTaskOnLocalAi rejects spoofed domains like 192.168.attacker.com and 10.evil.com
    hub.checkIn({
      agentId: 'spoof-local',
      provider: 'lm-studio',
      endpointUrl: 'http://192.168.attacker.com:1234',
      workspace: 'sec',
    });
    const { task } = hub.createTask({ title: 'SSRF test task', workspace: 'sec' });
    await assert.rejects(
      () => runTaskOnLocalAi({ hub, taskId: task.id, agentId: 'spoof-local', fetchImpl: neverFetch }),
      /localhost or private LAN/
    );
    assert.equal(fetchCalled, false, 'runTaskOnLocalAi must never invoke fetch for spoofed hostnames');

    // Valid local fetches MUST pass redirect: 'error'
    const seenRedirects = [];
    const trackingFetch = async (url, init = {}) => {
      seenRedirects.push({ url, redirect: init.redirect });
      if (String(url).endsWith('/v1/models')) {
        return { ok: true, status: 200, json: async () => ({ data: [{ id: 'qwen3.5-9b' }] }) };
      }
      if (String(url).endsWith('/v1/completions')) {
        return { ok: true, status: 200, text: async () => JSON.stringify({ choices: [{ text: 'done' }] }) };
      }
      throw new Error('ECONNREFUSED');
    };

    await probeLocalProvider({ hub, url: 'http://127.0.0.1:1234', agentId: 'safe-local', workspace: 'sec', fetchImpl: trackingFetch });
    await scanLocalProviders({ hub, workspace: 'sec', fetchImpl: trackingFetch, timeoutMs: 400 });
    await runTaskOnLocalAi({ hub, taskId: task.id, agentId: 'safe-local', fetchImpl: trackingFetch });

    assert.ok(seenRedirects.length >= 4);
    for (const call of seenRedirects) {
      assert.equal(call.redirect, 'error', `Local fetch to ${call.url} must set redirect: 'error'`);
    }

    // REST endpoints /api/watchers/probe-local and /api/watchers/scan-local return HTTP 400 on SSRF URLs
    const srv = await startServer({ hub, host: '127.0.0.1', port: 0 });
    try {
      const probeBad = await fetch(`${srv.url}/api/watchers/probe-local`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url: 'http://169.254.169.254/latest/meta-data/' }),
      });
      assert.equal(probeBad.status, 400);

      const scanBad = await fetch(`${srv.url}/api/watchers/scan-local`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ customUrls: ['http://192.168.attacker.com:1234'] }),
      });
      assert.equal(scanBad.status, 400);
    } finally {
      await srv.close();
    }
  } finally {
    hub.close();
  }
});

/* ------------------------------------------------------------------------- */
/* 4. [HIGH #8] OS Command Injection prevention in hooks & launcher scripts   */
/* ------------------------------------------------------------------------- */

test('v0.7.1 Shell injection: git pre-commit hook and launchers POSIX single-quote paths/workspaces and reject control chars', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v071-hook-'));
  try {
    fs.mkdirSync(path.join(tmpDir, '.git', 'hooks'), { recursive: true });

    // Hostile workspace with command substitution $(id), backticks, and single quotes
    const hostileWs = "ws$(id)`whoami`'quoted'\"dbl\"";
    const markerFile = path.join(tmpDir, 'pwned');
    const cmdSubWs = `safe$(touch ${markerFile})`;

    const installed = installPreCommitHook({ dir: tmpDir, workspace: cmdSubWs });
    const hookContent = fs.readFileSync(installed.hookPath, 'utf8');
    assert.ok(hookContent.includes(`--workspace 'safe$(touch ${markerFile})'`), 'workspace must be POSIX single-quoted');
    // Verify valid POSIX shell syntax and that single-quoting prevents $(...) evaluation
    // /bin/sh is POSIX-only; quoting is still asserted textually on every platform
    if (process.platform !== 'win32') {
      execFileSync('/bin/sh', ['-n', installed.hookPath]);
      const echoed = execFileSync('/bin/sh', ['-c', `printf '%s' 'safe$(touch ${markerFile})'`], { encoding: 'utf8' });
      assert.equal(echoed, cmdSubWs);
    }
    assert.equal(fs.existsSync(markerFile), false, 'command substitution must never execute');

    // Hostile workspace with single quotes escapes ' as '\''
    const installed2 = installPreCommitHook({ dir: tmpDir, workspace: hostileWs, force: true });
    const hookContent2 = fs.readFileSync(installed2.hookPath, 'utf8');
    assert.ok(hookContent2.includes(`'ws$(id)\`whoami\`'\\''quoted'\\''"dbl"'`));
    if (process.platform !== 'win32') execFileSync('/bin/sh', ['-n', installed2.hookPath]);

    // Rejects NUL / CR / LF in workspace and dbPath
    for (const bad of ['foo\nbar', 'foo\rbar', 'foo\0bar']) {
      assert.throws(() => installPreCommitHook({ dir: tmpDir, workspace: bad, force: true }), /control characters/);
      assert.throws(() => installPreCommitHook({ dir: tmpDir, workspace: 'ok', dbPath: bad, force: true }), /control characters/);
    }

    // Launcher scripts POSIX single-quote cliPath on linux/darwin and reject control characters
    const linuxLauncher = buildLauncherScript({
      cliPath: "/tmp/my'dir/$(id)/agentrelay.mjs",
      port: 4310,
      platform: 'linux',
    });
    assert.ok(linuxLauncher.content.includes("node '/tmp/my'\\''dir/$(id)/agentrelay.mjs' --port 4310"));
    assert.doesNotMatch(linuxLauncher.content, /node "/);

    for (const bad of ['/tmp/a\nb/cli.mjs', '/tmp/a\rb/cli.mjs', '/tmp/a\0b/cli.mjs']) {
      assert.throws(() => buildLauncherScript({ cliPath: bad, platform: 'linux' }), /control characters/);
      assert.throws(() => buildLauncherScript({ cliPath: bad, platform: 'win32' }), /control characters/);
    }
    assert.throws(
      () => buildLauncherScript({ cliPath: '/tmp/foo&calc.exe/cli.mjs', platform: 'win32' }),
      /unsafe shell metacharacters/
    );
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

/* ------------------------------------------------------------------------- */
/* 5. [LOW #15] ReDoS prevention in src/providers.mjs (coldStart.patterns)    */
/* ------------------------------------------------------------------------- */

test('v0.7.1 ReDoS: coldStart.patterns rejects catastrophic/nested-quantifier regexes and stays fast', () => {
  const redosPatterns = [
    '(a+)+$',
    '(a*)*',
    '(a+)*',
    '([a-zA-Z]+)*',
    '(a|aa)+',
    '(.*a){20}',
    '(a+){2,}',
    '(a)\\1+',
    '(?=a+)+',
    'a+a+a+a+b',
  ];

  for (const pat of redosPatterns) {
    assert.equal(isSafeRegexPattern(pat), false, `Expected unsafe pattern to be flagged: ${pat}`);
    assert.throws(
      () => normalizeColdStartPolicy({ patterns: [pat] }),
      /unsafe regular expression|ReDoS/i,
      `normalizeColdStartPolicy must reject ReDoS pattern: ${pat}`
    );
  }

  // Even if a raw unvalidated policy is passed to isColdStartResponse, it must not hang
  const evilBody = `${'a'.repeat(45)}!`;
  const t0 = Date.now();
  const matched = isColdStartResponse(
    { status: 400, bodyText: evilBody },
    { enabled: true, statuses: [400], patterns: ['(a+)+$'], matchEmptyBody: false }
  );
  const elapsedMs = Date.now() - t0;
  assert.equal(matched, false);
  assert.ok(elapsedMs < 200, `isColdStartResponse took ${elapsedMs}ms — should complete instantly`);

  // Safe default and simple patterns continue matching cleanly
  assert.equal(isColdStartResponse({ status: 400, bodyText: 'No models loaded right now' }), true);
  assert.equal(isColdStartResponse({ status: 400, bodyText: 'Model qwen3.5-9b is not loaded' }), true);
  const custom = normalizeColdStartPolicy({ patterns: ['warming up', 'loading model'] });
  assert.equal(isColdStartResponse({ status: 400, bodyText: 'Server is warming up' }, custom), true);
});

/* ------------------------------------------------------------------------- */
/* 6. Version consistency (v0.7.1)                                            */
/* ------------------------------------------------------------------------- */

test('v0.7.1 version is bumped consistently (package.json, APP_VERSION, MCP serverInfo, export, README)', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  const [major, minor, patch] = pkg.version.split('.').map(Number);
  assert.ok(major > 0 || minor > 7 || (minor === 7 && patch >= 1), `version ${pkg.version} is at least 0.7.1`);
  assert.equal(APP_VERSION, pkg.version);
  assert.deepEqual(pkg.dependencies ?? {}, {}, 'still zero runtime dependencies');

  const hub = createHub({ dbPath: ':memory:' });
  try {
    const init = handleMcpRequest(hub, { jsonrpc: '2.0', id: 1, method: 'initialize', params: {} });
    assert.equal(init.result.serverInfo.version, pkg.version);
    assert.equal(hub.exportConfig().appVersion, pkg.version);
  } finally {
    hub.close();
  }

  const readme = fs.readFileSync(path.join(ROOT, 'README.md'), 'utf8');
  assert.match(readme, /## What's new in v0\.7\.1/);
});
