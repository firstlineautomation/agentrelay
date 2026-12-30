/**
 * v3.1.0 — Comprehensive test suite for Policy-as-Code FinOps Compliance & CI Gate Validator:
 *   - Core engine: 8 Enterprise AI FinOps Compliance Rules, Score (0..100), Verdict
 *     (COMPLIANT / WARNINGS / NON_COMPLIANT), deterministic 16-hex SHA-256 policyFingerprint,
 *     all 3 presets (strict-finops, balanced-team, permissive-dev), flat & nested config schemas.
 *   - Security hardening: symlink --config rejected via O_NOFOLLOW, > 256 KB config rejected,
 *     nested __proto__ / constructor / prototype rejected (JSON & direct JS), plaintext API keys &
 *     ANSI/colon-SGR/8-bit C1 CSI split secrets caught by Rule #7 & redacted with ZERO leakage,
 *     O_NOFOLLOW + 0o600 on --out/--html, chmod 444 read-only DB, zero DB creation on invalid /
 *     preset / config runs, exact SHA-256 CSP, zero innerHTML / style= / on*= / <form>.
 *   - CLI: --config / --preset / --source db, --text / --json / --markdown / --html / --out / --strict
 *     (exit 0, 1, 2), blank =-syntax rejected on EVERY valueFlag, conflicts rejected.
 *   - REST: GET /api/policy-check auth, Host guard, security headers, strict 2-param allowlist, static 500.
 *   - UI: #v310PolicyCheckSection + #v310PolicyCheckPanelScript static CSP, VM sandbox, and real
 *     headless google-chrome verification (dashboard card + file:// airgapped SVG HTML report).
 *   - Release checks: version 3.1.0 everywhere, zero runtime & dev deps, README + CHANGELOG updated.
 */
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { spawn, spawnSync } from 'node:child_process';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { fileURLToPath, pathToFileURL } from 'node:url';
import vm from 'node:vm';

import { cleanSecretSafe } from '../src/anomalies.mjs';
import { detectSecretKind } from '../src/audit.mjs';
import { APP_VERSION, createHub, redactSecretValues } from '../src/hub.mjs';
import { handleMcpRequest } from '../src/mcp.mjs';
import { startServer } from '../src/server.mjs';
import {
  POLICY_CHECK_BOUNDS,
  POLICY_CHECK_DEFAULT_PRESET,
  POLICY_CHECK_DEFAULT_SOURCE,
  POLICY_CHECK_FORMAT,
  POLICY_CHECK_HTML_CSP,
  POLICY_CHECK_HTML_CSS,
  POLICY_CHECK_HTML_STYLE_HASH,
  POLICY_CHECK_MAX_CONFIG_BYTES,
  POLICY_CHECK_MAX_DEPTH,
  POLICY_CHECK_MAX_SCAN_NODES,
  POLICY_CHECK_PRESETS,
  POLICY_CHECK_QUERY_PARAMS,
  POLICY_CHECK_REST_SOURCES,
  POLICY_CHECK_RULE_IDS,
  POLICY_CHECK_RULE_STATUSES,
  POLICY_CHECK_SCHEMA_VERSION,
  POLICY_CHECK_SOURCES,
  POLICY_CHECK_VERDICTS,
  assertNoPrototypePollution,
  buildPolicyCheck,
  buildPolicyCheckHtmlReport,
  computePolicyCheck,
  escPolicyHtml,
  formatPolicyCheckHtml,
  formatPolicyCheckJson,
  formatPolicyCheckMarkdown,
  formatPolicyCheckText,
  getPolicyPreset,
  isValidPolicyHost,
  loadPolicyConfigFile,
  normalizePolicyCheckOptions,
  parsePolicyCheckQuery,
  parsePolicyConfigText,
  sanitizePolicyText,
  scanPolicyForSecrets,
} from '../src/policy-check.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const CLI = path.join(ROOT, 'bin', 'agentrelay.mjs');
const DISK_HTML = fs.readFileSync(path.join(ROOT, 'src', 'ui', 'index.html'), 'utf8');
const NOW = Date.parse('2026-12-29T16:00:00.000Z');
const SECTION = 'v310PolicyCheckSection';
const SCRIPT_ID = 'v310PolicyCheckPanelScript';
const EVIL_STR = '<img src=x onerror="window.__xss=1">';

function extractScript(id) {
  const re = new RegExp(`<script([^>]*id="${id}"[^>]*)>([\\s\\S]*?)<\\/script>`, 'i');
  const m = DISK_HTML.match(re);
  return m ? { attrs: m[1], body: m[2] } : null;
}

function sectionHtml(id) {
  const idx = DISK_HTML.indexOf(`id="${id}"`);
  assert.ok(idx !== -1, `section ${id} exists in index.html`);
  const start = DISK_HTML.lastIndexOf('<section', idx);
  const end = DISK_HTML.indexOf('</section>', idx) + '</section>'.length;
  return DISK_HTML.slice(start, end);
}

const panelScript = extractScript(SCRIPT_ID);

function runCli(args, env = {}) {
  return spawnSync(process.execPath, [CLI, ...args], {
    encoding: 'utf8',
    timeout: 20_000,
    env: { ...process.env, AGENTRELAY_NO_OPEN: '1', ...env },
  });
}

async function withServer(opts = {}, fn) {
  const hub = createHub({ dbPath: ':memory:' });
  if (opts.seed) opts.seed(hub);
  const srv = await startServer({
    hub,
    host: opts.host || '127.0.0.1',
    port: 0,
    password: opts.password || '',
  });
  try {
    return await fn(srv, hub);
  } finally {
    await srv.close();
    hub.close();
  }
}

function httpGetRaw(urlStr, headers = {}) {
  const u = new URL(urlStr);
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        hostname: u.hostname,
        port: u.port,
        path: `${u.pathname}${u.search}`,
        method: 'GET',
        headers,
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () =>
          resolve({
            status: res.statusCode,
            headers: res.headers,
            body: Buffer.concat(chunks).toString('utf8'),
          })
        );
      }
    );
    req.on('error', reject);
    req.end();
  });
}

/* ========================================================================= */
/* 1. Vocabulary, Bounds, Presets & Exact SHA-256 CSP Hash                   */
/* ========================================================================= */

test('v3.1.0 policy-check: exported vocabulary, 8 rules, bounds, and exact SHA-256 CSP hash match', () => {
  assert.equal(POLICY_CHECK_FORMAT, 'agentrelay-policy-check');
  assert.equal(POLICY_CHECK_SCHEMA_VERSION, 1);
  assert.equal(POLICY_CHECK_MAX_CONFIG_BYTES, 256 * 1024);
  assert.deepEqual(POLICY_CHECK_SOURCES, ['db', 'preset', 'config']);
  assert.deepEqual(POLICY_CHECK_REST_SOURCES, ['db', 'preset']);
  assert.equal(POLICY_CHECK_DEFAULT_SOURCE, 'db');
  assert.deepEqual(POLICY_CHECK_PRESETS, ['strict-finops', 'balanced-team', 'permissive-dev']);
  assert.equal(POLICY_CHECK_DEFAULT_PRESET, 'balanced-team');
  assert.deepEqual(POLICY_CHECK_VERDICTS, ['COMPLIANT', 'WARNINGS', 'NON_COMPLIANT']);
  assert.deepEqual(POLICY_CHECK_RULE_STATUSES, ['PASS', 'WARN', 'FAIL']);
  assert.deepEqual(POLICY_CHECK_QUERY_PARAMS, ['source', 'preset']);
  assert.equal(POLICY_CHECK_RULE_IDS.length, 8);
  assert.deepEqual(POLICY_CHECK_RULE_IDS, [
    'LOCAL_TIER_ENABLED',
    'OVERFLOW_THRESHOLD_VALID',
    'MONTHLY_BUDGET_CAPPED',
    'ZDR_PRIVACY_ENFORCED',
    'CLOUD_RESERVE_GUARDRAIL',
    'LOOPBACK_BIND_SAFE',
    'NO_PLAINTEXT_SECRETS_IN_POLICY',
    'SLA_AND_ANOMALY_THRESHOLDS_BOUNDED',
  ]);
  assert.equal(POLICY_CHECK_BOUNDS.localMaxOutputTokensMax, 500);
  assert.equal(POLICY_CHECK_BOUNDS.overflowMinCharsMax, 100_000);
  assert.equal(POLICY_CHECK_BOUNDS.monthlyCapUsdMin, 0.01);
  assert.equal(POLICY_CHECK_BOUNDS.monthlyCapUsdMax, 1_000_000);
  assert.equal(POLICY_CHECK_BOUNDS.cloudReservePctMin, 5);
  assert.equal(POLICY_CHECK_BOUNDS.cloudReservePctMax, 50);
  assert.equal(POLICY_CHECK_BOUNDS.slaMsMin, 500);
  assert.equal(POLICY_CHECK_BOUNDS.slaMsMax, 120_000);
  assert.equal(POLICY_CHECK_BOUNDS.zThresholdMin, 1.5);
  assert.equal(POLICY_CHECK_BOUNDS.zThresholdMax, 10.0);

  const expectedHash = `sha256-${crypto.createHash('sha256').update(POLICY_CHECK_HTML_CSS, 'utf8').digest('base64')}`;
  assert.equal(POLICY_CHECK_HTML_STYLE_HASH, expectedHash);
  assert.ok(POLICY_CHECK_HTML_CSP.includes(`style-src '${expectedHash}'`));
  assert.ok(POLICY_CHECK_HTML_CSP.includes("script-src 'none'"));
  assert.ok(POLICY_CHECK_HTML_CSP.includes("default-src 'none'"));
});

test('v3.1.0 policy-check: normalizePolicyCheckOptions & parsePolicyCheckQuery strict 2-param allowlist (400 zero reflection)', () => {
  assert.deepEqual(parsePolicyCheckQuery(new URLSearchParams('')), { source: 'db', preset: null, configPath: null });
  assert.deepEqual(parsePolicyCheckQuery(new URLSearchParams('source=db')), { source: 'db', preset: null, configPath: null });
  assert.deepEqual(parsePolicyCheckQuery(new URLSearchParams('source=preset')), {
    source: 'preset',
    preset: 'balanced-team',
    configPath: null,
  });
  assert.deepEqual(parsePolicyCheckQuery(new URLSearchParams('preset=strict-finops')), {
    source: 'preset',
    preset: 'strict-finops',
    configPath: null,
  });
  assert.deepEqual(parsePolicyCheckQuery(new URLSearchParams('source=preset&preset=permissive-dev')), {
    source: 'preset',
    preset: 'permissive-dev',
    configPath: null,
  });

  const badQueries = [
    'config=/etc/passwd',
    'unknown=EVIL_REFLECT_PROBE',
    '__proto__=polluted',
    'constructor=bad',
    'source=config',
    'source=EVIL_SOURCE',
    'preset=EVIL_PRESET',
    'source=db&preset=strict-finops',
    'source=',
    'preset=',
    'source=db&source=preset',
    'preset=strict-finops&preset=balanced-team',
  ];
  for (const qs of badQueries) {
    assert.throws(
      () => parsePolicyCheckQuery(new URLSearchParams(qs)),
      (err) => err && err.statusCode === 400 && !err.message.includes('EVIL_'),
      `expected 400 zero-reflection for ?${qs}`
    );
  }

  assert.throws(() => normalizePolicyCheckOptions({ configPath: 'a.json', preset: 'strict-finops' }), /not both/i);
  assert.throws(() => normalizePolicyCheckOptions({ configPath: 'a.json', source: 'db' }), /Cannot combine/i);
  assert.throws(() => normalizePolicyCheckOptions({ source: 'config' }), /requires --config/i);
  assert.throws(() => getPolicyPreset('nonexistent'), (err) => err && err.statusCode === 400);
});

/* ========================================================================= */
/* 2. Built-in Presets & All 8 Enterprise AI FinOps Compliance Rules         */
/* ========================================================================= */

test('v3.1.0 presets: strict-finops -> COMPLIANT (100), balanced-team -> WARNINGS, permissive-dev -> NON_COMPLIANT', () => {
  const strict = computePolicyCheck({ source: 'preset', preset: 'strict-finops', nowMs: NOW, appVersion: APP_VERSION });
  assert.equal(strict.verdict, 'COMPLIANT');
  assert.equal(strict.score, 100);
  assert.equal(strict.summary.passed, 8);
  assert.equal(strict.summary.warned, 0);
  assert.equal(strict.summary.failed, 0);
  assert.equal(strict.summary.ciGatePass, true);
  assert.match(strict.policyFingerprint, /^[a-f0-9]{16}$/);

  const balanced = computePolicyCheck({ source: 'preset', preset: 'balanced-team', nowMs: NOW });
  assert.equal(balanced.verdict, 'WARNINGS');
  assert.ok(balanced.score > 70 && balanced.score < 100);
  assert.equal(balanced.summary.failed, 0);
  assert.ok(balanced.summary.warned >= 1);
  assert.equal(balanced.summary.ciGatePass, true);

  const permissive = computePolicyCheck({ source: 'preset', preset: 'permissive-dev', nowMs: NOW });
  assert.equal(permissive.verdict, 'NON_COMPLIANT');
  assert.ok(permissive.score < 50);
  assert.equal(permissive.summary.failed, 7);
  assert.equal(permissive.summary.ciGatePass, false);
  assert.ok(permissive.remediations.length >= 7);
});

test('v3.1.0 rules #1-#8: individual boundary conditions (PASS / WARN / FAIL) and deterministic policyFingerprint', () => {
  const base = getPolicyPreset('strict-finops');
  const ruleById = (rep, id) => rep.rules.find((r) => r.id === id);

  // Rule 1: LOCAL_TIER_ENABLED
  assert.equal(ruleById(computePolicyCheck({ policy: { ...base, localEnabled: false } }), 'LOCAL_TIER_ENABLED').status, 'FAIL');
  assert.equal(ruleById(computePolicyCheck({ policy: { ...base, localMaxOutputTokens: 501 } }), 'LOCAL_TIER_ENABLED').status, 'FAIL');
  assert.equal(ruleById(computePolicyCheck({ policy: { ...base, localMaxChars: 20000, overflowMinChars: 15000 } }), 'LOCAL_TIER_ENABLED').status, 'FAIL');
  assert.equal(ruleById(computePolicyCheck({ policy: { ...base, localMaxOutputTokens: 350 } }), 'LOCAL_TIER_ENABLED').status, 'WARN');
  assert.equal(ruleById(computePolicyCheck({ policy: { ...base, localMaxOutputTokens: 250 } }), 'LOCAL_TIER_ENABLED').status, 'PASS');

  // Rule 2: OVERFLOW_THRESHOLD_VALID
  assert.equal(ruleById(computePolicyCheck({ policy: { ...base, overflowMinChars: 100_001 } }), 'OVERFLOW_THRESHOLD_VALID').status, 'FAIL');
  assert.equal(ruleById(computePolicyCheck({ policy: { ...base, overflowMinChars: 5000, localMaxChars: 8000 } }), 'OVERFLOW_THRESHOLD_VALID').status, 'FAIL');
  assert.equal(ruleById(computePolicyCheck({ policy: { ...base, denyDataCollection: false } }), 'OVERFLOW_THRESHOLD_VALID').status, 'FAIL');
  assert.equal(ruleById(computePolicyCheck({ policy: { ...base, overflowMinChars: 75_000 } }), 'OVERFLOW_THRESHOLD_VALID').status, 'WARN');
  assert.equal(ruleById(computePolicyCheck({ policy: { ...base, overflowMinChars: 15_000 } }), 'OVERFLOW_THRESHOLD_VALID').status, 'PASS');

  // Rule 3: MONTHLY_BUDGET_CAPPED
  assert.equal(ruleById(computePolicyCheck({ policy: { ...base, monthlyCapUsd: null } }), 'MONTHLY_BUDGET_CAPPED').status, 'FAIL');
  assert.equal(ruleById(computePolicyCheck({ policy: { ...base, monthlyCapUsd: 0.005 } }), 'MONTHLY_BUDGET_CAPPED').status, 'FAIL');
  assert.equal(ruleById(computePolicyCheck({ policy: { ...base, monthlyCapUsd: 1_000_001 } }), 'MONTHLY_BUDGET_CAPPED').status, 'FAIL');
  assert.equal(ruleById(computePolicyCheck({ policy: { ...base, monthlyCapUsd: 10, dailyCapUsd: 20 } }), 'MONTHLY_BUDGET_CAPPED').status, 'WARN');
  assert.equal(ruleById(computePolicyCheck({ policy: { ...base, monthlyCapUsd: 0.01, dailyCapUsd: 0.01 } }), 'MONTHLY_BUDGET_CAPPED').status, 'PASS');

  // Rule 4: ZDR_PRIVACY_ENFORCED
  assert.equal(ruleById(computePolicyCheck({ policy: { ...base, denyDataCollection: false } }), 'ZDR_PRIVACY_ENFORCED').status, 'FAIL');
  assert.equal(ruleById(computePolicyCheck({ policy: { ...base, secretScrubbingEnabled: false } }), 'ZDR_PRIVACY_ENFORCED').status, 'FAIL');
  assert.equal(
    ruleById(computePolicyCheck({ policy: { ...base, privacy: { denyDataCollection: true, agentOverrides: { a1: false } } } }), 'ZDR_PRIVACY_ENFORCED').status,
    'WARN'
  );

  // Rule 5: CLOUD_RESERVE_GUARDRAIL
  assert.equal(ruleById(computePolicyCheck({ policy: { ...base, cloudReservePct: 4.9 } }), 'CLOUD_RESERVE_GUARDRAIL').status, 'FAIL');
  assert.equal(ruleById(computePolicyCheck({ policy: { ...base, cloudReservePct: 50.1 } }), 'CLOUD_RESERVE_GUARDRAIL').status, 'FAIL');
  assert.equal(ruleById(computePolicyCheck({ policy: { ...base, cloudReservePct: 5 } }), 'CLOUD_RESERVE_GUARDRAIL').status, 'WARN');
  assert.equal(ruleById(computePolicyCheck({ policy: { ...base, cloudReservePct: 45 } }), 'CLOUD_RESERVE_GUARDRAIL').status, 'WARN');
  assert.equal(ruleById(computePolicyCheck({ policy: { ...base, cloudReservePct: 20 } }), 'CLOUD_RESERVE_GUARDRAIL').status, 'PASS');

  // Rule 6: LOOPBACK_BIND_SAFE
  assert.equal(ruleById(computePolicyCheck({ policy: { ...base, host: '0.0.0.0', authEnabled: false } }), 'LOOPBACK_BIND_SAFE').status, 'FAIL');
  assert.equal(ruleById(computePolicyCheck({ policy: { ...base, host: '0.0.0.0', authEnabled: true } }), 'LOOPBACK_BIND_SAFE').status, 'WARN');
  assert.equal(ruleById(computePolicyCheck({ policy: { ...base, host: 'localhost', authEnabled: false } }), 'LOOPBACK_BIND_SAFE').status, 'PASS');
  assert.equal(ruleById(computePolicyCheck({ policy: { ...base, host: '::1', authEnabled: false } }), 'LOOPBACK_BIND_SAFE').status, 'PASS');

  // Rule 8: SLA_AND_ANOMALY_THRESHOLDS_BOUNDED
  assert.equal(ruleById(computePolicyCheck({ policy: { ...base, slaMs: 499 } }), 'SLA_AND_ANOMALY_THRESHOLDS_BOUNDED').status, 'FAIL');
  assert.equal(ruleById(computePolicyCheck({ policy: { ...base, slaMs: 120_001 } }), 'SLA_AND_ANOMALY_THRESHOLDS_BOUNDED').status, 'FAIL');
  assert.equal(ruleById(computePolicyCheck({ policy: { ...base, zThreshold: 1.4 } }), 'SLA_AND_ANOMALY_THRESHOLDS_BOUNDED').status, 'FAIL');
  assert.equal(ruleById(computePolicyCheck({ policy: { ...base, zThreshold: 10.1 } }), 'SLA_AND_ANOMALY_THRESHOLDS_BOUNDED').status, 'FAIL');
  assert.equal(ruleById(computePolicyCheck({ policy: { ...base, slaMs: 90_000, zThreshold: 8.0 } }), 'SLA_AND_ANOMALY_THRESHOLDS_BOUNDED').status, 'WARN');
  assert.equal(ruleById(computePolicyCheck({ policy: { ...base, slaMs: 500, zThreshold: 1.5 } }), 'SLA_AND_ANOMALY_THRESHOLDS_BOUNDED').status, 'PASS');

  // Key-order independent deterministic policyFingerprint
  const a = computePolicyCheck({ policy: { monthlyCapUsd: 25, host: '127.0.0.1', slaMs: 10000 }, nowMs: NOW });
  const b = computePolicyCheck({ policy: { slaMs: 10000, host: '127.0.0.1', monthlyCapUsd: 25 }, nowMs: NOW + 5000 });
  assert.equal(a.policyFingerprint, b.policyFingerprint);
});

test('v3.1.0 schema support: nested AgentRelay config/bundle payloads evaluate accurately', () => {
  const nested = {
    payload: {
      routingRules: { localEnabled: true, localMaxOutputTokens: 200, localMaxChars: 6000, longContextChars: 15000, cloudReservePct: 25 },
      budget: { monthlyCapUsd: 40, dailyCapUsd: 5, autoDowngradeToLocal: true },
      privacy: { denyDataCollection: true, secretScrubbingEnabled: true, agentOverrides: {} },
      server: { host: '127.0.0.1', authEnabled: true },
      sla: { slaMs: 12000 },
      anomalies: { zThreshold: 3.5 },
    },
  };
  const rep = computePolicyCheck({ policy: nested, source: 'config', configLabel: 'bundle.json', nowMs: NOW });
  assert.equal(rep.verdict, 'COMPLIANT');
  assert.equal(rep.score, 100);
  assert.equal(rep.configLabel, 'bundle.json');
});

/* ========================================================================= */
/* 3. Security Hardening: Symlinks, >256 KB, Prototype Pollution, Secrets    */
/* ========================================================================= */

test('v3.1.0 security #1: symlink --config rejected via O_NOFOLLOW, >256 KB config rejected, directories rejected', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v310-sec1-'));
  try {
    const validFile = path.join(dir, 'valid.json');
    fs.writeFileSync(validFile, JSON.stringify(getPolicyPreset('strict-finops')), 'utf8');
    const symFile = path.join(dir, 'link.json');
    // O_NOFOLLOW is POSIX-only; Windows has no equivalent open flag.
    if (process.platform !== 'win32') {
      fs.symlinkSync(validFile, symFile);
      assert.throws(
        () => loadPolicyConfigFile(symFile),
        (err) => err && err.statusCode === 400 && /symbolic link/i.test(err.message)
      );
    }

    const bigFile = path.join(dir, 'big.json');
    const pad = 'x'.repeat(POLICY_CHECK_MAX_CONFIG_BYTES + 1024);
    fs.writeFileSync(bigFile, JSON.stringify({ monthlyCapUsd: 25, notes: pad }), 'utf8');
    assert.throws(
      () => loadPolicyConfigFile(bigFile),
      (err) => err && err.statusCode === 400 && /256 KB/i.test(err.message)
    );

    assert.throws(
      () => loadPolicyConfigFile(dir),
      (err) => err && err.statusCode === 400 && /regular file/i.test(err.message)
    );

    assert.throws(
      () => loadPolicyConfigFile(path.join(dir, 'missing.json')),
      (err) => err && err.statusCode === 400 && /not found/i.test(err.message)
    );

    assert.throws(() => parsePolicyConfigText('[]'), (err) => err && err.statusCode === 400);
    assert.throws(() => parsePolicyConfigText('not json'), (err) => err && err.statusCode === 400);
    assert.throws(() => parsePolicyConfigText('   '), (err) => err && err.statusCode === 400);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('v3.1.0 security #2: nested __proto__, constructor & prototype keys rejected at any depth (JSON + direct JS)', () => {
  const payloads = [
    '{"__proto__":{"polluted":true}}',
    '{"nested":{"deep":{"__proto__":{"isAdmin":true}}}}',
    '{"arr":[{"constructor":{"prototype":{"polluted":true}}}]}',
    '{"budget":{"prototype":{"x":1}}}',
    '{"routingRules":{"constructor":"evil"}}',
  ];
  for (const json of payloads) {
    assert.throws(
      () => parsePolicyConfigText(json),
      (err) => err && err.statusCode === 400 && /forbidden prototype key/i.test(err.message),
      `expected prototype rejection for ${json}`
    );
  }

  // Direct JS object passed to computePolicyCheck / assertNoPrototypePollution
  const direct = { budget: Object.defineProperty({}, '__proto__', { value: { p: 1 }, enumerable: true }) };
  assert.throws(() => assertNoPrototypePollution(direct), /forbidden prototype key/i);
  assert.throws(() => computePolicyCheck({ policy: direct }), /forbidden prototype key/i);
  assert.equal(({}).polluted, undefined, 'Object.prototype untouched');
});

test('v3.1.0 security #3: plaintext API keys & ANSI/colon-SGR/8-bit C1 CSI split secrets caught by Rule #7 & ZERO leaked', () => {
  const secrets = [
    'sk-or-v1-LEAKPROBE9876543210ABCDEF',
    'sk-ant-api03-LEAKPROBE1234567890XYZ',
    'ghp_LEAKPROBE1234567890ABCDEFGHIJ',
    'AKIA' + 'IOSFODNN7EXAMPLE',
    'Bearer LEAKPROBE_BEARER_TOKEN_9999',
    'https://admin:SUPERSECRETPASS99@hooks.example.com/notify',
  ];
  const ansiColonSplit = 'sk-\u001b[38:2:255:0:0mant-api03-COLON_SPLIT_SECRET_123456';
  const c1Split = 'sk-\u009b31mor-v1-C1_SPLIT_SECRET_987654321';

  const pollutedPolicy = {
    ...getPolicyPreset('strict-finops'),
    host: '127.0.0.1',
    notes: `openrouter ${secrets[0]}`,
    extra: {
      nestedKey: secrets[1],
      github: secrets[2],
      aws: secrets[3],
      authHeader: secrets[4],
      webhookUrl: secrets[5],
      ansiSplit: ansiColonSplit,
      c1Split,
      customApiKey: 'plain-custom-api-secret-xyz',
    },
  };

  const scan = scanPolicyForSecrets(pollutedPolicy);
  assert.ok(scan.totalDetected >= 9, `expected >= 9 secrets detected, got ${scan.totalDetected}`);

  const report = computePolicyCheck({ policy: pollutedPolicy, source: 'config', configLabel: `${secrets[0]}.json`, nowMs: NOW });
  assert.equal(report.verdict, 'NON_COMPLIANT');
  assert.equal(report.summary.ciGatePass, false);
  assert.ok(report.summary.secretsDetected >= 9);
  const r7 = report.rules.find((r) => r.id === 'NO_PLAINTEXT_SECRETS_IN_POLICY');
  assert.equal(r7.status, 'FAIL');
  assert.equal(r7.points, 0);

  const outputs = [
    formatPolicyCheckJson(report),
    formatPolicyCheckText(report),
    formatPolicyCheckMarkdown(report),
    formatPolicyCheckHtml(report),
  ];
  const forbiddenTokens = [
    'LEAKPROBE9876543210ABCDEF',
    'LEAKPROBE1234567890XYZ',
    'LEAKPROBE1234567890ABCDEFGHIJ',
    'AKIA' + 'IOSFODNN7EXAMPLE',
    'LEAKPROBE_BEARER_TOKEN_9999',
    'SUPERSECRETPASS99',
    'COLON_SPLIT_SECRET_123456',
    'C1_SPLIT_SECRET_987654321',
    'plain-custom-api-secret-xyz',
  ];
  for (const out of outputs) {
    for (const tok of forbiddenTokens) {
      assert.ok(!out.includes(tok), `secret fragment "${tok}" must NEVER leak into output`);
    }
  }
  assert.ok(!report.configLabel.includes('LEAKPROBE9876543210ABCDEF'));
  // Literal [REDACTED] alone must NOT cause a false positive
  const cleanRedacted = computePolicyCheck({
    policy: { ...getPolicyPreset('strict-finops'), notes: 'Previously [REDACTED] by export', apiKey: '[REDACTED]' },
  });
  assert.equal(cleanRedacted.rules.find((r) => r.id === 'NO_PLAINTEXT_SECRETS_IN_POLICY').status, 'PASS');
});

test('v3.1.0 security #4: [null] rules, malformed renderer inputs, pipe-stripped Markdown & HTML zero-URL/XSS safety', () => {
  const hostile = {
    verdict: '__proto__',
    score: NaN,
    source: 'config',
    configLabel: `evil|pipe\`tick ${EVIL_STR} https://evil.example/a`,
    policyFingerprint: 'sk-or-v1-LEAK99999999999',
    summary: { passed: Infinity, warned: -5, failed: NaN, totalRules: 8, secretsDetected: -1 },
    rules: [
      null,
      'bad',
      {
        id: 'RULE`|PIPE',
        title: EVIL_STR,
        status: 'constructor',
        points: Infinity,
        maxPoints: -10,
        message: `Check https://evil.example/x ${EVIL_STR}`,
        remediation: `Fix \`|bad ${EVIL_STR}`,
      },
    ],
  };

  const txt = formatPolicyCheckText(hostile);
  const md = formatPolicyCheckMarkdown(hostile);
  const html = formatPolicyCheckHtml(hostile);

  for (const out of [txt, md, html]) {
    assert.ok(!out.includes('NaN'), 'zero NaN');
    assert.ok(!out.includes('Infinity'), 'zero Infinity');
    assert.ok(!out.includes('LEAK99999999999'), 'secret scrubbed');
  }
  assert.ok(!md.includes('`RULE`|PIPE`'), 'pipes/backticks stripped from code span');
  assert.ok(!html.includes('<img src=x'), 'HTML escaped');
  assert.ok(!html.includes('https://evil.example'), 'URLs defanged in HTML');
  assert.ok(!html.includes('-10'), 'negative maxPoints clamped cleanly');
  assert.ok(html.includes('id="policyCheckSvg"'));
  assert.doesNotMatch(html, /<script\b/i);
  assert.doesNotMatch(html, /<[a-z][^>]*\sstyle\s*=/i);
  assert.doesNotMatch(html, /<[a-z][^>]*\son[a-z]+\s*=/i);
  assert.doesNotMatch(html, /<form\b/i);

  // Direct null/empty renderer calls never throw
  assert.ok(formatPolicyCheckText(null).includes('AgentRelay Policy-as-Code'));
  assert.ok(formatPolicyCheckMarkdown(null).includes('# AgentRelay Policy-as-Code'));
  assert.ok(formatPolicyCheckHtml(null).includes('id="policyCheckSvg"'));
  assert.ok(JSON.parse(formatPolicyCheckJson(null)).format === POLICY_CHECK_FORMAT);
  assert.ok(!escPolicyHtml('https://example.com <script>').includes('<script>'));
  assert.equal(sanitizePolicyText('   \x1b[31mok\x1b[0m   '), 'ok');
});

/* ========================================================================= */
/* 4. Read-Only SQLite Loader: Hub, Raw DatabaseSync & chmod 444 DB          */
/* ========================================================================= */

test('v3.1.0 SQLite loader: Hub, raw DatabaseSync (restores PRAGMA query_only + minimal schema) & chmod 444 read-only DB', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v310-db-'));
  try {
    const dbFile = path.join(dir, 'readonly.db');
    const hub = createHub({ dbPath: dbFile });
    try {
      hub.setBudget({ monthlyCapUsd: 50, dailyCapUsd: 5, autoDowngradeToLocal: true });
      hub.setPrivacyPolicy({ denyDataCollection: true });
      const hubReport = buildPolicyCheck(hub, { source: 'db', host: '127.0.0.1', authEnabled: true, appVersion: APP_VERSION });
      assert.equal(hubReport.verdict, 'COMPLIANT');
      assert.equal(hubReport.score, 100);
      assert.equal(hubReport.policy.monthlyCapUsd, 50);
    } finally {
      hub.close();
    }

    // Remove WAL/SHM if present and lock DB to chmod 444 (read-only)
    for (const suf of ['-wal', '-shm']) {
      if (fs.existsSync(dbFile + suf)) fs.rmSync(dbFile + suf);
    }
    fs.chmodSync(dbFile, 0o444);

    const roReport = buildPolicyCheck(dbFile, { source: 'db', host: '127.0.0.1', authEnabled: true });
    assert.equal(roReport.verdict, 'COMPLIANT');
    assert.equal(roReport.score, 100);
    assert.equal(roReport.policy.monthlyCapUsd, 50);

    // Raw DatabaseSync with minimal schema (no settings table) & PRAGMA query_only restored to 0
    const mem = new DatabaseSync(':memory:');
    try {
      mem.exec('CREATE TABLE t (id INTEGER PRIMARY KEY);');
      const memRep = buildPolicyCheck(mem, { source: 'db', host: '127.0.0.1', authEnabled: false });
      assert.equal(memRep.format, POLICY_CHECK_FORMAT);
      assert.equal(memRep.rules.length, 8);
      const q = mem.prepare('PRAGMA query_only;').get();
      assert.equal(Number(q.query_only ?? Object.values(q)[0]), 0, 'PRAGMA query_only restored to OFF');
    } finally {
      mem.close();
    }
  } finally {
    try {
      fs.chmodSync(path.join(dir, 'readonly.db'), 0o644);
    } catch {
      /* ignore */
    }
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

/* ========================================================================= */
/* 5. CLI Tests: Security, Flags, Strict Exit Codes (0/1/2), O_NOFOLLOW      */
/* ========================================================================= */

test('v3.1.0 CLI security: rejects blank =-syntax on EVERY valueFlag, conflicts, symlinks (O_NOFOLLOW) & never creates DB', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v310-cli-sec-'));
  const ghostDb = path.join(dir, 'must-not-exist.db');
  try {
    const valueFlags = ['config', 'preset', 'source', 'html', 'out', 'db', 'host'];
    for (const f of valueFlags) {
      const r = runCli(['policy-check', `--${f}=`], { AGENTRELAY_DB: ghostDb });
      assert.equal(r.status, 1, `--${f}= must exit 1`);
      assert.equal(fs.existsSync(ghostDb), false, `--${f}= must not create DB`);
    }

    const badInvocations = [
      ['policy-check', '--unknown-flag'],
      ['policy-check', 'extra-pos'],
      ['policy-check', '--strict=yes'],
      ['policy-check', '--json=1'],
      ['policy-check', '--text', '--json'],
      ['policy-check', '--html', path.join(dir, 'a.html'), '--out', path.join(dir, 'a.txt')],
      ['policy-check', '--preset', 'strict-finops', '--source', 'db'],
      ['policy-check', '--config', path.join(dir, 'c.json'), '--preset', 'strict-finops'],
      ['policy-check', '--preset', 'bad-preset'],
      ['policy-check', '--source', 'bogus'],
    ];
    for (const args of badInvocations) {
      const r = runCli(args, { AGENTRELAY_DB: ghostDb });
      assert.equal(r.status, 1, `expected exit 1 for ${args.join(' ')}`);
      assert.equal(fs.existsSync(ghostDb), false, `must never create DB for ${args.join(' ')}`);
    }

    // Symlink --out and --html rejected via O_NOFOLLOW
    const target = path.join(dir, 'target.txt');
    fs.writeFileSync(target, 'ORIGINAL', 'utf8');
    const symOut = path.join(dir, 'sym-out.txt');
    fs.symlinkSync(target, symOut);

    const rOut = runCli(['policy-check', '--preset', 'strict-finops', '--out', symOut], { AGENTRELAY_DB: ghostDb });
    assert.equal(rOut.status, 1, 'symlink --out rejected');
    assert.equal(fs.readFileSync(target, 'utf8'), 'ORIGINAL');

    const rHtml = runCli(['policy-check', '--preset', 'strict-finops', '--html', symOut], { AGENTRELAY_DB: ghostDb });
    assert.equal(rHtml.status, 1, 'symlink --html rejected');
    assert.equal(fs.readFileSync(target, 'utf8'), 'ORIGINAL');

    // Symlink --config rejected via O_NOFOLLOW (POSIX-only open flag)
    if (process.platform !== 'win32') {
      const cfgReal = path.join(dir, 'cfg.json');
      fs.writeFileSync(cfgReal, JSON.stringify(getPolicyPreset('strict-finops')), 'utf8');
      const cfgSym = path.join(dir, 'cfg-sym.json');
      fs.symlinkSync(cfgReal, cfgSym);
      const rCfgSym = runCli(['policy-check', '--config', cfgSym], { AGENTRELAY_DB: ghostDb });
      assert.equal(rCfgSym.status, 1, 'symlink --config rejected');
    }

    // Prototype pollution in --config rejected
    const protoCfg = path.join(dir, 'proto.json');
    fs.writeFileSync(protoCfg, '{"budget":{"__proto__":{"polluted":true}}}', 'utf8');
    const rProto = runCli(['policy-check', '--config', protoCfg], { AGENTRELAY_DB: ghostDb });
    assert.equal(rProto.status, 1, 'prototype pollution --config rejected');

    // Oversized > 256 KB --config rejected
    const bigCfg = path.join(dir, 'big.json');
    fs.writeFileSync(bigCfg, JSON.stringify({ monthlyCapUsd: 25, pad: 'a'.repeat(POLICY_CHECK_MAX_CONFIG_BYTES + 100) }), 'utf8');
    const rBig = runCli(['policy-check', '--config', bigCfg], { AGENTRELAY_DB: ghostDb });
    assert.equal(rBig.status, 1, 'oversized >256 KB --config rejected');

    assert.equal(fs.existsSync(ghostDb), false, 'DB never created across all security tests');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('v3.1.0 CLI: --config/--preset/--source db, --text/--json/--markdown/--html/--out (0o600), --strict (exit 0 & 2) & chmod 444 DB', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v310-cli-'));
  const ghostDb = path.join(dir, 'no-create.db');
  try {
    // 1. --preset strict-finops --json --strict -> exit 0
    const rStrict = runCli(['policy-check', '--preset', 'strict-finops', '--json', '--strict'], { AGENTRELAY_DB: ghostDb });
    assert.equal(rStrict.status, 0);
    const jStrict = JSON.parse(rStrict.stdout);
    assert.equal(jStrict.verdict, 'COMPLIANT');
    assert.equal(jStrict.score, 100);
    assert.equal(fs.existsSync(ghostDb), false);

    // 2. --preset balanced-team --markdown --strict -> exit 0 (WARNINGS passes CI gate)
    const rBal = runCli(['policy-check', '--preset', 'balanced-team', '--markdown', '--strict'], { AGENTRELAY_DB: ghostDb });
    assert.equal(rBal.status, 0);
    assert.match(rBal.stdout, /# AgentRelay Policy-as-Code FinOps Compliance Gate/);
    assert.match(rBal.stdout, /WARNINGS/);

    // 3. --preset permissive-dev --text --strict -> exit 2 (NON_COMPLIANT blocks CI gate)
    const rPerm = runCli(['policy-check', '--preset', 'permissive-dev', '--text', '--strict'], { AGENTRELAY_DB: ghostDb });
    assert.equal(rPerm.status, 2);
    assert.match(rPerm.stdout, /NON_COMPLIANT/);

    // 4. --config <path> with plaintext secret -> exit 2 on --strict, zero leak!
    const secretVal = 'sk-or-v1-CLISECRETLEAKTEST99999';
    const secCfg = path.join(dir, 'sec.json');
    fs.writeFileSync(secCfg, JSON.stringify({ ...getPolicyPreset('strict-finops'), notes: secretVal }), 'utf8');
    const rSec = runCli(['policy-check', '--config', secCfg, '--json', '--strict'], { AGENTRELAY_DB: ghostDb });
    assert.equal(rSec.status, 2);
    assert.ok(!rSec.stdout.includes(secretVal), 'CLI JSON output must never leak plaintext secret');
    const jSec = JSON.parse(rSec.stdout);
    assert.equal(jSec.verdict, 'NON_COMPLIANT');
    assert.equal(jSec.rules.find((r) => r.id === 'NO_PLAINTEXT_SECRETS_IN_POLICY').status, 'FAIL');

    // 5. --html and --out write files with 0o600 permissions
    const htmlOut = path.join(dir, 'gate.html');
    const rHtml = runCli(['policy-check', '--preset', 'strict-finops', '--html', htmlOut], { AGENTRELAY_DB: ghostDb });
    assert.equal(rHtml.status, 0);
    if (process.platform !== 'win32') assert.equal(fs.statSync(htmlOut).mode & 0o777, 0o600);
    const htmlBody = fs.readFileSync(htmlOut, 'utf8');
    assert.ok(htmlBody.includes('id="policyCheckSvg"'));
    assert.ok(htmlBody.includes(POLICY_CHECK_HTML_STYLE_HASH));

    const jsonOut = path.join(dir, 'gate.json');
    const rJsonOut = runCli(['policy-check', '--preset', 'balanced-team', '--json', '--out', jsonOut], { AGENTRELAY_DB: ghostDb });
    assert.equal(rJsonOut.status, 0);
    if (process.platform !== 'win32') assert.equal(fs.statSync(jsonOut).mode & 0o777, 0o600);
    assert.equal(JSON.parse(fs.readFileSync(jsonOut, 'utf8')).verdict, 'WARNINGS');

    // 6. --html combined with --json writes HTML AND emits JSON to stdout
    const htmlBoth = path.join(dir, 'both.html');
    const rBoth = runCli(['policy-check', '--preset', 'strict-finops', '--html', htmlBoth, '--json'], { AGENTRELAY_DB: ghostDb });
    assert.equal(rBoth.status, 0);
    assert.equal(JSON.parse(rBoth.stdout).verdict, 'COMPLIANT');
    assert.ok(fs.readFileSync(htmlBoth, 'utf8').includes('id="policyCheckSvg"'));

    // 7. chmod 444 read-only SQLite DB via --source db --db
    const roDb = path.join(dir, 'ro.db');
    const h = createHub({ dbPath: roDb });
    h.setBudget({ monthlyCapUsd: 35, dailyCapUsd: 3, autoDowngradeToLocal: true });
    h.close();
    for (const suf of ['-wal', '-shm']) if (fs.existsSync(roDb + suf)) fs.rmSync(roDb + suf);
    fs.chmodSync(roDb, 0o444);

    const rDb = runCli(['policy-check', '--source', 'db', '--db', roDb, '--json', '--strict']);
    assert.equal(rDb.status, 0);
    const jDb = JSON.parse(rDb.stdout);
    assert.equal(jDb.verdict, 'COMPLIANT');
    assert.equal(jDb.policy.monthlyCapUsd, 35);
    assert.equal(fs.existsSync(ghostDb), false);
  } finally {
    try {
      fs.chmodSync(path.join(dir, 'ro.db'), 0o644);
    } catch {
      /* ignore */
    }
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

/* ========================================================================= */
/* 6. REST Endpoint Tests: GET /api/policy-check                             */
/* ========================================================================= */

test('v3.1.0 REST: GET /api/policy-check auth, Host guard, security headers, 2-param allowlist & static 500', async () => {
  await withServer({ password: 'test-password-310' }, async (srv, hub) => {
    // 1. Unauthenticated -> 401
    const unauth = await fetch(`${srv.url}/api/policy-check`);
    assert.equal(unauth.status, 401);

    // 2. DNS rebinding Host header -> 403
    const rebind = await httpGetRaw(`${srv.url}/api/policy-check`, {
      Host: 'evil.example.com',
      Authorization: 'Bearer test-password-310',
    });
    assert.equal(rebind.status, 403);

    // 3. Authenticated live DB -> 200 + full security headers
    const authHeaders = { Authorization: 'Bearer test-password-310' };
    const okDb = await fetch(`${srv.url}/api/policy-check?source=db`, { headers: authHeaders });
    assert.equal(okDb.status, 200);
    assert.equal(okDb.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(okDb.headers.get('cache-control'), 'no-store');
    assert.equal(okDb.headers.get('x-frame-options'), 'DENY');
    assert.equal(okDb.headers.get('referrer-policy'), 'no-referrer');
    assert.match(okDb.headers.get('content-security-policy') || '', /default-src 'none'/);
    const dbBody = await okDb.json();
    assert.equal(dbBody.format, POLICY_CHECK_FORMAT);
    assert.equal(dbBody.source, 'db');
    assert.equal(dbBody.policy.authEnabled, true);
    assert.equal(dbBody.rules.length, 8);

    // 4. Presets via REST
    const okStrict = await fetch(`${srv.url}/api/policy-check?source=preset&preset=strict-finops`, { headers: authHeaders });
    assert.equal(okStrict.status, 200);
    const strictBody = await okStrict.json();
    assert.equal(strictBody.verdict, 'COMPLIANT');
    assert.equal(strictBody.score, 100);

    const okPerm = await fetch(`${srv.url}/api/policy-check?preset=permissive-dev`, { headers: authHeaders });
    assert.equal(okPerm.status, 200);
    const permBody = await okPerm.json();
    assert.equal(permBody.verdict, 'NON_COMPLIANT');

    // 5. Strict 2-param allowlist -> 400 zero reflection
    for (const qs of ['config=/etc/passwd', 'bad=REFLECT_NO', 'source=config', 'source=db&preset=strict-finops', 'preset=']) {
      const bad = await fetch(`${srv.url}/api/policy-check?${qs}`, { headers: authHeaders });
      assert.equal(bad.status, 400, `expected 400 for ?${qs}`);
      const txt = await bad.text();
      assert.ok(!txt.includes('REFLECT_NO') && !txt.includes('/etc/passwd'), 'zero reflection on 400');
    }

    // 6. Static 500 error (never leaks internal message/stack)
    const origGetBudget = hub.getBudget;
    hub.getBudget = () => {
      throw new Error('SENSITIVE_INTERNAL_DB_FAILURE_TOKEN');
    };
    try {
      const failRes = await fetch(`${srv.url}/api/policy-check?source=db`, { headers: authHeaders });
      assert.equal(failRes.status, 500);
      const failBody = await failRes.json();
      assert.deepEqual(failBody, { error: 'internal policy-check error' });
    } finally {
      hub.getBudget = origGetBudget;
    }
  });
});

/* ========================================================================= */
/* 7. Static HTML, CSP Nonces & VM Sandbox Verification                      */
/* ========================================================================= */

test('v3.1.0 HTML & CSP: #v310PolicyCheckSection has zero <form>, zero style=, zero on*=, zero innerHTML, still 13 forms, nonce-free on disk', async () => {
  assert.ok(panelScript, `#${SCRIPT_ID} script exists`);
  const snippet = sectionHtml(SECTION);
  assert.doesNotMatch(snippet, /<form\b/i);
  assert.doesNotMatch(snippet, /\sstyle\s*=/i);
  assert.doesNotMatch(snippet, /\son[a-z]+\s*=/i);
  assert.doesNotMatch(panelScript.body, /innerHTML|outerHTML|insertAdjacentHTML|document\.write/i);
  assert.doesNotMatch(panelScript.attrs, /\bnonce\s*=/i);
  assert.equal((DISK_HTML.match(/<form\s[^>]*>/gi) || []).length, 13, 'still 13 <form> tags total (12 delegated + cold-start)');

  await withServer({}, async (srv) => {
    const res = await fetch(`${srv.url}/`);
    assert.equal(res.status, 200);
    const csp = res.headers.get('content-security-policy') || '';
    const nonce = (csp.match(/'nonce-([A-Za-z0-9+/]+={0,2})'/) || [])[1];
    assert.ok(nonce);
    const body = await res.text();
    assert.ok(body.includes(`<script nonce="${nonce}" id="${SCRIPT_ID}">`));
  });
});

function createV310MockDom() {
  const byId = new Map();
  const listeners = { click: [], change: [] };
  class MockClassList {
    constructor(el) {
      this.el = el;
      this.set = new Set();
    }
    add(...cls) {
      for (const c of cls) this.set.add(c);
      this.el._className = [...this.set].join(' ');
    }
    toggle(c, force) {
      if (force === undefined) {
        if (this.set.has(c)) this.set.delete(c);
        else this.set.add(c);
      } else if (force) this.set.add(c);
      else this.set.delete(c);
      this.el._className = [...this.set].join(' ');
    }
    contains(c) {
      return this.set.has(c);
    }
  }
  class MockElement {
    constructor(tag, id = '') {
      this.tagName = tag.toUpperCase();
      this.id = id;
      this.textContent = '';
      this.children = [];
      this.attrs = new Map();
      this.dataset = {};
      this.value = '';
      this._className = '';
      this.classList = new MockClassList(this);
    }
    get className() {
      return this._className;
    }
    set className(v) {
      this._className = String(v || '');
      this.classList.set = new Set(this._className.split(/\s+/).filter(Boolean));
    }
    setAttribute(k, v) {
      this.attrs.set(k, String(v));
    }
    getAttribute(k) {
      return this.attrs.get(k) ?? null;
    }
    appendChild(child) {
      this.children.push(child);
      return child;
    }
    replaceChildren(...nodes) {
      this.children = [...nodes];
    }
    contains() {
      return true;
    }
    closest() {
      return this;
    }
  }
  const ids = [
    SECTION,
    'v310PolicySource',
    'v310PolicyPreset',
    'v310PolicyRunBtn',
    'v310PolicyError',
    'v310PolicyVerdictBadge',
    'v310PolicyScorePill',
    'v310PolicyGatePill',
    'v310PolicySecretsPill',
    'v310PolicyFingerprintPill',
    'v310PolicyMeta',
    'v310KpiScore',
    'v310KpiScoreNote',
    'v310KpiPassed',
    'v310KpiPassedNote',
    'v310KpiWarned',
    'v310KpiWarnedNote',
    'v310KpiFailed',
    'v310KpiFailedNote',
    'v310KpiSecrets',
    'v310KpiSecretsNote',
    'v310KpiCiGate',
    'v310KpiCiGateNote',
    'v310PolicyRulesRows',
  ];
  for (const id of ids) byId.set(id, new MockElement('div', id));
  byId.get('v310PolicyError').classList.add('hidden');
  const document = {
    getElementById: (id) => byId.get(id) || null,
    createElement: (tag) => new MockElement(tag),
    addEventListener: (ev, fn) => {
      if (listeners[ev]) listeners[ev].push(fn);
    },
  };
  return { document, byId, listeners };
}

const flush = () => new Promise((r) => setTimeout(r, 15));

test('v3.1.0 VM sandbox: #v310PolicyCheckPanelScript neutralizes prototype keys, clamps NaN/Infinity/null, drops stale responses, clears error on 401 & coerces controls', async () => {
  const { document, byId, listeners } = createV310MockDom();
  const queue = [];
  const urls = [];
  vm.runInNewContext(panelScript.body, {
    document,
    fetch: (url) => {
      urls.push(url);
      return new Promise((resolve) => queue.push(resolve));
    },
    URLSearchParams,
    Object,
    Array,
    Number,
    String,
    Boolean,
    Math,
    Error,
  });

  const btn = byId.get('v310PolicyRunBtn');
  btn.dataset.action = 'v310-policy-run';
  listeners.click[0]({ target: btn });
  assert.equal(queue.length, 2);

  // Resolve #2 first with hostile / non-finite / prototype-key / [null] rules payload
  queue[1]({
    ok: true,
    status: 200,
    text: async () =>
      JSON.stringify({
        format: POLICY_CHECK_FORMAT,
        source: '__proto__',
        preset: 'constructor',
        verdict: '__proto__',
        score: Infinity,
        policyFingerprint: '<script>evil',
        summary: { passed: NaN, warned: -2, failed: 9, totalRules: 8, passRatePct: 999, secretsDetected: -3 },
        rules: [
          null,
          { id: 'TEST_RULE', title: EVIL_STR, status: 'constructor', points: Infinity, maxPoints: NaN, message: EVIL_STR, remediation: EVIL_STR },
        ],
      }),
  });
  await flush();
  assert.equal(byId.get('v310PolicyVerdictBadge').textContent, 'NON_COMPLIANT');
  assert.equal(byId.get('v310KpiScore').textContent, '0 / 100');
  assert.equal(byId.get('v310KpiPassedNote').textContent, '100.0% pass rate');
  assert.equal(byId.get('v310KpiSecrets').textContent, 'CLEAN');
  assert.equal(byId.get('v310PolicyFingerprintPill').textContent, 'FP: 0000000000000000');
  assert.equal(byId.get('v310PolicyRulesRows').children.length, 1);
  assert.equal(byId.get('v310PolicyRulesRows').children[0].getAttribute('data-policy-rule-status'), 'FAIL');

  // Resolve stale #1 -> dropped
  queue[0]({
    ok: true,
    status: 200,
    text: async () => JSON.stringify({ format: POLICY_CHECK_FORMAT, verdict: 'COMPLIANT', score: 100, summary: {}, rules: [] }),
  });
  await flush();
  assert.equal(byId.get('v310PolicyVerdictBadge').textContent, 'NON_COMPLIANT', 'stale response dropped');

  // JSON null -> shows error
  listeners.click[0]({ target: btn });
  queue[2]({ ok: true, status: 200, text: async () => 'null' });
  await flush();
  assert.equal(byId.get('v310PolicyError').classList.contains('hidden'), false);

  // HTTP 401 -> clears stale error & shows unlock hint
  listeners.click[0]({ target: btn });
  queue[3]({ ok: false, status: 401, text: async () => JSON.stringify({ error: 'unauthorized' }) });
  await flush();
  assert.equal(byId.get('v310PolicyError').classList.contains('hidden'), true, '401 clears stale error');
  assert.match(byId.get('v310PolicyMeta').textContent, /Unlock the board/);

  // Tampered controls coerced back to safe defaults
  const srcSel = byId.get('v310PolicySource');
  srcSel.dataset.changeAction = 'v310-policy-source';
  srcSel.value = 'evil-source';
  listeners.change[0]({ target: srcSel });
  assert.equal(srcSel.value, 'db');
  assert.equal(urls.at(-1), '/api/policy-check?source=db');

  const preSel = byId.get('v310PolicyPreset');
  preSel.dataset.changeAction = 'v310-policy-preset';
  preSel.value = '__proto__';
  listeners.change[0]({ target: preSel });
  assert.equal(preSel.value, 'balanced-team');
  assert.equal(srcSel.value, 'preset');
  assert.equal(urls.at(-1), '/api/policy-check?source=preset&preset=balanced-team');
});

/* ========================================================================= */
/* 8. Real Headless Google Chrome Verification (Dashboard Card + file://)    */
/* ========================================================================= */

function findChrome() {
  const candidates = [
    process.env.CHROME_PATH,
    'google-chrome',
    'google-chrome-stable',
    'chromium',
    'chromium-browser',
    '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
  ].filter(Boolean);
  for (const c of candidates) {
    try {
      const r = spawnSync(c, ['--version'], { encoding: 'utf8', timeout: 10_000 });
      if (r.status === 0) return c;
    } catch {
      /* not found */
    }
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
  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v310-chrome-'));
  const proc = spawn(
    chromePath,
    [
      '--headless=new',
      '--disable-gpu',
      '--no-first-run',
      '--no-default-browser-check',
      '--disable-extensions',
      '--remote-debugging-port=0',
      `--user-data-dir=${userDataDir}`,
      ...(process.getuid?.() === 0 ? ['--no-sandbox'] : []),
      'about:blank',
    ],
    { stdio: 'ignore' }
  );
  let ws;
  try {
    const portFile = path.join(userDataDir, 'DevToolsActivePort');
    const port = await waitFor(() => {
      try {
        return fs.readFileSync(portFile, 'utf8').split('\n')[0].trim() || null;
      } catch {
        return null;
      }
    }, 20_000, 'DevToolsActivePort');
    const targets = await (await fetch(`http://127.0.0.1:${port}/json/list`)).json();
    const page = targets.find((t) => t.type === 'page');
    assert.ok(page, 'Chrome exposes a page target');

    ws = new WebSocket(page.webSocketDebuggerUrl);
    await new Promise((resolve, reject) => {
      ws.onopen = resolve;
      ws.onerror = reject;
    });
    let nextId = 1;
    const pending = new Map();
    const errors = [];
    const requests = [];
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
      if (msg.method === 'Network.requestWillBeSent') requests.push(msg.params.request.url);
      if (msg.method === 'Network.responseReceived') {
        responses.push({ url: msg.params.response.url, status: msg.params.response.status });
      }
      if (msg.method === 'Log.entryAdded' && msg.params.entry.level === 'error') {
        errors.push(`log: ${msg.params.entry.text}`);
      }
      if (msg.method === 'Runtime.consoleAPICalled' && msg.params.type === 'error') {
        errors.push(`console: ${msg.params.args.map((a) => a.value ?? a.description).join(' ')}`);
      }
      if (msg.method === 'Runtime.exceptionThrown') {
        errors.push(`exception: ${JSON.stringify(msg.params.exceptionDetails)}`);
      }
    };

    const send = (method, params = {}) =>
      new Promise((resolve) => {
        const id = nextId++;
        pending.set(id, resolve);
        ws.send(JSON.stringify({ id, method, params }));
      });

    await send('Page.enable');
    await send('Runtime.enable');
    await send('Network.enable');
    await send('Log.enable');
    await send('Page.addScriptToEvaluateOnNewDocument', {
      source: `window.__cspViolations = []; window.__xss = 0; document.addEventListener('securitypolicyviolation', (e) => window.__cspViolations.push(e.violatedDirective + ':' + e.blockedURI));`,
    });

    await send('Page.navigate', { url });
    await waitFor(() => loaded, 20_000, `page load for ${url}`);

    const evaluate = async (expression) => {
      const res = await send('Runtime.evaluate', { expression, returnByValue: true, awaitPromise: true });
      if (res.result && res.result.exceptionDetails) {
        throw new Error(`evaluate error: ${JSON.stringify(res.result.exceptionDetails)}`);
      }
      return res.result?.result?.value;
    };
    const until = (expr, label) => waitFor(() => evaluate(expr), 15_000, label);
    await fn({ evaluate, until, errors, requests, responses });
  } finally {
    if (ws) {
      try {
        ws.close();
      } catch {
        /* ignore */
      }
    }
    proc.kill('SIGKILL');
    await new Promise((resolve) => {
      if (proc.exitCode !== null || proc.signalCode !== null) return resolve();
      proc.once('exit', resolve);
      setTimeout(resolve, 1000);
    });
    try {
      fs.rmSync(userDataDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
    } catch {
      /* ignore */
    }
  }
}

test('v3.1.0 headless Chrome: Policy-as-Code FinOps Compliance Gate card — presets, DB, KPIs & 8-rule table, zero CSP/console/404/third-party/XSS', { timeout: 90_000 }, async (t) => {
  const chromePath = findChrome();
  if (!chromePath) {
    t.diagnostic('Chrome not found (set CHROME_PATH); browser verification skipped');
    return;
  }
  t.diagnostic(`using ${chromePath}`);
  await withServer({}, async (srv) => {
    await withChromePage(chromePath, `${srv.url}/`, async ({ evaluate, until, errors, requests, responses }) => {
      const waitLoaded = async (expectedUrl, label) => {
        await until(`document.getElementById('${SECTION}').dataset.loaded === ${JSON.stringify(expectedUrl)}`, label);
        return evaluate(`({
          verdict: document.getElementById('v310PolicyVerdictBadge').textContent,
          score: document.getElementById('v310KpiScore').textContent,
          passed: document.getElementById('v310KpiPassed').textContent,
          secrets: document.getElementById('v310KpiSecrets').textContent,
          ciGate: document.getElementById('v310KpiCiGate').textContent,
          ruleRows: document.querySelectorAll('#v310PolicyRulesRows tr[data-policy-rule-id]').length,
          errorHidden: document.getElementById('v310PolicyError').classList.contains('hidden'),
          noFormsOrStyle: document.querySelectorAll('#${SECTION} form, #${SECTION} [style]').length,
          noInjectedImg: document.querySelectorAll('#${SECTION} img').length,
        })`);
      };

      const initial = await waitLoaded('/api/policy-check?source=db', 'initial v3.1.0 policy-check load');
      assert.equal(initial.ruleRows, 8);
      assert.equal(initial.secrets, 'CLEAN');
      assert.equal(initial.ciGate, 'PASS');
      assert.equal(initial.errorHidden, true);
      assert.equal(initial.noFormsOrStyle, 0);
      assert.equal(initial.noInjectedImg, 0);

      // Switch preset -> strict-finops -> COMPLIANT 100/100
      await evaluate(`(() => { const s = document.getElementById('v310PolicyPreset'); s.value = 'strict-finops'; s.dispatchEvent(new Event('change', { bubbles: true })); })()`);
      const strict = await waitLoaded('/api/policy-check?source=preset&preset=strict-finops', 'strict-finops load');
      assert.equal(strict.verdict, 'COMPLIANT');
      assert.equal(strict.score, '100 / 100');
      assert.equal(strict.passed, '8 / 8');
      assert.equal(strict.ciGate, 'PASS');

      // Switch preset -> permissive-dev -> NON_COMPLIANT / BLOCKED
      await evaluate(`(() => { const s = document.getElementById('v310PolicyPreset'); s.value = 'permissive-dev'; s.dispatchEvent(new Event('change', { bubbles: true })); })()`);
      const perm = await waitLoaded('/api/policy-check?source=preset&preset=permissive-dev', 'permissive-dev load');
      assert.equal(perm.verdict, 'NON_COMPLIANT');
      assert.equal(perm.ciGate, 'BLOCKED');
      assert.equal(perm.ruleRows, 8);

      // Click Run Check button
      await evaluate(`document.getElementById('v310PolicyRunBtn').click()`);
      await new Promise((r) => setTimeout(r, 250));

      assert.ok(responses.some((r) => r.url.includes('/api/policy-check?source=preset&preset=permissive-dev') && r.status === 200));
      assert.ok(!responses.some((r) => r.status === 404));
      assert.ok(requests.every((u) => u.startsWith(srv.url) || u.startsWith('data:')), 'zero third-party requests');
      assert.deepEqual(await evaluate('window.__cspViolations'), [], 'zero CSP violations');
      assert.equal(await evaluate('window.__xss'), 0, 'zero XSS');
      assert.deepEqual(errors, [], 'zero console/network errors');
      assert.equal(await evaluate(`[...document.scripts].every((s) => s.nonce && s.nonce.length > 0)`), true);
    });
  });
});

test('v3.1.0 headless Chrome: standalone file:// airgapped dark-mode SVG HTML report renders #policyCheckSvg with zero CSP violations & zero external requests', { timeout: 90_000 }, async (t) => {
  const chromePath = findChrome();
  if (!chromePath) {
    t.diagnostic('Chrome not found (set CHROME_PATH); file:// HTML verification skipped');
    return;
  }
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v310-html-'));
  try {
    const file = path.join(dir, 'policy-check.html');
    const { html: htmlDoc } = buildPolicyCheckHtmlReport(
      null,
      { source: 'preset', preset: 'balanced-team', appVersion: APP_VERSION },
      { now: () => NOW }
    );
    fs.writeFileSync(file, htmlDoc, 'utf8');
    const fileUrl = pathToFileURL(file).href;
    await withChromePage(chromePath, fileUrl, async ({ evaluate, errors, requests, responses }) => {
      await new Promise((r) => setTimeout(r, 300));
      const state = await evaluate(`({
        title: document.title,
        scripts: document.scripts.length,
        forms: document.forms.length,
        chartRect: document.getElementById('policyCheckSvg').getBoundingClientRect().toJSON(),
        passBars: document.querySelectorAll('#policyCheckSvg .bar-pass').length,
        warnBars: document.querySelectorAll('#policyCheckSvg .bar-warn').length,
        failBars: document.querySelectorAll('#policyCheckSvg .bar-fail').length,
        bg: getComputedStyle(document.body).backgroundColor,
        handlersOrStyle: [...document.querySelectorAll('*')].filter((el) => [...el.attributes].some((a) => /^on/i.test(a.name) || a.name === 'style')).length,
        injected: document.querySelectorAll('img, script, iframe, link, object, embed').length,
      })`);
      assert.match(state.title, /^AgentRelay Policy-as-Code FinOps Compliance Gate · WARNINGS/);
      assert.equal(state.scripts, 0);
      assert.equal(state.forms, 0);
      assert.ok(state.chartRect.width > 200 && state.chartRect.height > 100, '#policyCheckSvg rendered');
      assert.equal(state.passBars + state.warnBars + state.failBars, 8, 'all 8 rule bars rendered');
      assert.equal(state.bg, 'rgb(7, 11, 20)', 'dark-mode hashed <style> applied');
      assert.equal(state.handlersOrStyle, 0);
      assert.equal(state.injected, 0);
      assert.ok(requests.every((u) => u.startsWith('file://')), 'zero external network requests');
      assert.ok(!responses.some((r) => r.status >= 400));
      assert.deepEqual(errors, [], 'zero console/CSP errors');
      assert.deepEqual(await evaluate('window.__cspViolations'), [], 'zero CSP violations');
      assert.equal(await evaluate('window.__xss'), 0);
    });
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

/* ========================================================================= */
/* 9. Release Verification & Additional Edge Cases (790+ suite total)        */
/* ========================================================================= */

test('v3.1.0 release: version >= 3.1.0 everywhere, zero runtime & dev dependencies, README + CHANGELOG updated', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  const [maj, min] = String(pkg.version).split('.').map(Number);
  assert.ok(maj > 3 || (maj === 3 && min >= 1), `expected version >= 3.1.0, got ${pkg.version}`);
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
  assert.match(readme, /## What's new in v3\.1\.0/);
  assert.match(readme, /#v310PolicyCheckSection/);
  assert.match(readme, /agentrelay policy-check/);

  const changelog = fs.readFileSync(path.join(ROOT, 'CHANGELOG.md'), 'utf8');
  assert.match(changelog, /## \[3\.1\.0\]/);
  assert.ok(changelog.indexOf('[3.1.0]') < changelog.indexOf('[3.0.0]'));
});

test('v3.1.0 edge #1: non-boolean string "false" fails closed on denyDataCollection, localEnabled & authEnabled', () => {
  const rep = computePolicyCheck({
    policy: {
      ...getPolicyPreset('strict-finops'),
      denyDataCollection: 'false',
      localEnabled: 'false',
      host: '0.0.0.0',
      authEnabled: 'yes-garbage',
    },
  });
  assert.equal(rep.policy.denyDataCollection, false);
  assert.equal(rep.policy.localEnabled, false);
  assert.equal(rep.policy.authEnabled, false);
  assert.equal(rep.rules.find((r) => r.id === 'ZDR_PRIVACY_ENFORCED').status, 'FAIL');
  assert.equal(rep.rules.find((r) => r.id === 'LOCAL_TIER_ENABLED').status, 'FAIL');
  assert.equal(rep.rules.find((r) => r.id === 'LOOPBACK_BIND_SAFE').status, 'FAIL');
});

test('v3.1.0 edge #2: IPv6 loopback [::1] passes LOOPBACK_BIND_SAFE while private LAN IP without auth fails', () => {
  const ipv6 = computePolicyCheck({ policy: { ...getPolicyPreset('strict-finops'), host: '[::1]', authEnabled: false } });
  assert.equal(ipv6.rules.find((r) => r.id === 'LOOPBACK_BIND_SAFE').status, 'PASS');

  const lan = computePolicyCheck({ policy: { ...getPolicyPreset('strict-finops'), host: '192.168.1.50', authEnabled: false } });
  assert.equal(lan.rules.find((r) => r.id === 'LOOPBACK_BIND_SAFE').status, 'FAIL');
});

test('v3.1.0 edge #3: secret embedded inside object key name is caught by Rule #7 and redacted', () => {
  const keySecret = 'sk-or-v1-KEYSECRETPATTERN12345';
  const rep = computePolicyCheck({
    policy: {
      ...getPolicyPreset('strict-finops'),
      [keySecret]: 'benign',
    },
  });
  assert.equal(rep.rules.find((r) => r.id === 'NO_PLAINTEXT_SECRETS_IN_POLICY').status, 'FAIL');
  assert.ok(!formatPolicyCheckJson(rep).includes(keySecret));
});

test('v3.1.0 edge #4: deeply nested JSON exceeding POLICY_CHECK_MAX_DEPTH is rejected with 400', () => {
  const open = '{"a":'.repeat(40);
  const close = '}'.repeat(40);
  assert.throws(
    () => parsePolicyConfigText(`${open}1${close}`),
    (err) => err && err.statusCode === 400 && /nesting depth/i.test(err.message)
  );
});

test('v3.1.0 edge #5: empty policy config {} fails MONTHLY_BUDGET_CAPPED (explicit cap required)', () => {
  const rep = computePolicyCheck({ policy: {}, source: 'config' });
  assert.equal(rep.verdict, 'NON_COMPLIANT');
  assert.equal(rep.rules.find((r) => r.id === 'MONTHLY_BUDGET_CAPPED').status, 'FAIL');
});

test('v3.1.0 edge #6: CLI --host non-loopback without AGENTRELAY_PASSWORD fails LOOPBACK_BIND_SAFE, passes with password', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v310-host-'));
  const ghostDb = path.join(dir, 'no.db');
  try {
    const rNoAuth = runCli(['policy-check', '--source', 'db', '--host', '0.0.0.0', '--json', '--strict'], {
      AGENTRELAY_DB: ghostDb,
      AGENTRELAY_PASSWORD: '',
    });
    assert.equal(rNoAuth.status, 2);
    assert.equal(JSON.parse(rNoAuth.stdout).rules.find((r) => r.id === 'LOOPBACK_BIND_SAFE').status, 'FAIL');

    const rWithAuth = runCli(['policy-check', '--source', 'db', '--host', '0.0.0.0', '--json', '--strict'], {
      AGENTRELAY_DB: ghostDb,
      AGENTRELAY_PASSWORD: 'strong-ci-password',
    });
    assert.equal(rWithAuth.status, 0);
    assert.equal(JSON.parse(rWithAuth.stdout).rules.find((r) => r.id === 'LOOPBACK_BIND_SAFE').status, 'WARN');
    assert.equal(fs.existsSync(ghostDb), false);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('v3.1.0 edge #7: buildPolicyCheck with null dbPath returns clean defaults without touching disk', () => {
  const rep = buildPolicyCheck(null, { source: 'db', host: '127.0.0.1', authEnabled: true, appVersion: APP_VERSION });
  assert.equal(rep.source, 'db');
  assert.equal(rep.rules.length, 8);
  assert.equal(rep.summary.zeroOutboundNetwork, true);
  assert.equal(rep.summary.zeroSecretLeaks, true);
});

test('v3.1.0 edge #8: CLI help documents agentrelay policy-check', () => {
  const r = runCli(['--help']);
  assert.equal(r.status, 0);
  assert.match(r.stdout, /agentrelay policy-check/);
});

test('v3.1.0 edge #9: SQLite settings table with stored routing_rules, budget, privacy & policy_check JSON is honored', () => {
  const mem = new DatabaseSync(':memory:');
  try {
    mem.exec('CREATE TABLE settings (key TEXT PRIMARY KEY, value_json TEXT NOT NULL, updated_at TEXT NOT NULL);');
    const ts = new Date(NOW).toISOString();
    mem.prepare('INSERT INTO settings VALUES (?, ?, ?)').run('budget', JSON.stringify({ monthlyCapUsd: 80, dailyCapUsd: 8, autoDowngradeToLocal: true }), ts);
    mem.prepare('INSERT INTO settings VALUES (?, ?, ?)').run('routing_rules', JSON.stringify({ longContextChars: 20000, localMaxChars: 9000, localMaxOutputTokens: 240, cloudReservePct: 22 }), ts);
    mem.prepare('INSERT INTO settings VALUES (?, ?, ?)').run('privacy', JSON.stringify({ denyDataCollection: true }), ts);
    mem.prepare('INSERT INTO settings VALUES (?, ?, ?)').run('policy_check', JSON.stringify({ slaMs: 9000, zThreshold: 2.5 }), ts);

    const rep = buildPolicyCheck(mem, { source: 'db', host: '127.0.0.1', authEnabled: true });
    assert.equal(rep.verdict, 'COMPLIANT');
    assert.equal(rep.score, 100);
    assert.equal(rep.policy.monthlyCapUsd, 80);
    assert.equal(rep.policy.overflowMinChars, 20000);
    assert.equal(rep.policy.slaMs, 9000);
    assert.equal(rep.policy.zThreshold, 2.5);
  } finally {
    mem.close();
  }
});

test('v3.1.0 edge #10: HTML report renders empty rules fallback cleanly when called directly with rules: []', () => {
  const html = formatPolicyCheckHtml({ verdict: 'NON_COMPLIANT', score: 0, rules: [], summary: {} });
  assert.ok(html.includes('id="policyCheckSvg"'));
  assert.ok(html.includes('No compliance rules evaluated'));
});

test('v3.1.0 edge #11: VM sandbox renders empty rules fallback cleanly', async () => {
  const { document, byId } = createV310MockDom();
  vm.runInNewContext(panelScript.body, {
    document,
    fetch: async () => ({
      ok: true,
      status: 200,
      text: async () =>
        JSON.stringify({
          format: POLICY_CHECK_FORMAT,
          source: 'db',
          verdict: 'COMPLIANT',
          score: 100,
          policyFingerprint: 'abcdef0123456789',
          summary: { passed: 0, warned: 0, failed: 0, totalRules: 0, passRatePct: 0, secretsDetected: 0 },
          rules: [],
        }),
    }),
    URLSearchParams,
    Object,
    Array,
    Number,
    String,
    Boolean,
    Math,
    Error,
  });
  await flush();
  assert.equal(byId.get('v310PolicyRulesRows').children[0].children[0].textContent, 'No compliance rules returned.');
});

test('v3.1.0 edge #12: non-finite numeric fields (NaN/Infinity) in policy config fail their respective rules cleanly', () => {
  const rep = computePolicyCheck({
    policy: {
      ...getPolicyPreset('strict-finops'),
      monthlyCapUsd: Infinity,
      cloudReservePct: NaN,
      slaMs: -Infinity,
      zThreshold: NaN,
    },
  });
  assert.equal(rep.verdict, 'NON_COMPLIANT');
  assert.equal(rep.rules.find((r) => r.id === 'MONTHLY_BUDGET_CAPPED').status, 'FAIL');
  assert.equal(rep.rules.find((r) => r.id === 'CLOUD_RESERVE_GUARDRAIL').status, 'FAIL');
  assert.equal(rep.rules.find((r) => r.id === 'SLA_AND_ANOMALY_THRESHOLDS_BOUNDED').status, 'FAIL');
  assert.ok(!formatPolicyCheckJson(rep).includes('NaN'));
});

test('v3.1.0 edge #13: REST GET /api/policy-check works without password when server has no password set', async () => {
  await withServer({}, async (srv) => {
    const res = await fetch(`${srv.url}/api/policy-check?source=preset&preset=strict-finops`);
    assert.equal(res.status, 200);
    const body = await res.json();
    assert.equal(body.verdict, 'COMPLIANT');
    assert.equal(body.score, 100);
  });
});

test('v3.1.0 edge #14: exact 256 KB policy config file is accepted while 256 KB + 1 byte is rejected', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v310-boundary-'));
  try {
    const baseJson = JSON.stringify({ monthlyCapUsd: 25, notes: '' });
    const exactPadLen = POLICY_CHECK_MAX_CONFIG_BYTES - Buffer.byteLength(baseJson, 'utf8');
    const exactFile = path.join(dir, 'exact-256k.json');
    fs.writeFileSync(exactFile, JSON.stringify({ monthlyCapUsd: 25, notes: 'a'.repeat(exactPadLen) }), 'utf8');
    assert.equal(fs.statSync(exactFile).size, POLICY_CHECK_MAX_CONFIG_BYTES);
    const loaded = loadPolicyConfigFile(exactFile);
    assert.equal(loaded.byteSize, POLICY_CHECK_MAX_CONFIG_BYTES);

    const overFile = path.join(dir, 'over-256k.json');
    fs.writeFileSync(overFile, JSON.stringify({ monthlyCapUsd: 25, notes: 'a'.repeat(exactPadLen + 1) }), 'utf8');
    assert.equal(fs.statSync(overFile).size, POLICY_CHECK_MAX_CONFIG_BYTES + 1);
    assert.throws(() => loadPolicyConfigFile(overFile), /256 KB/i);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('v3.1.0 edge #15: remediations list sorts FAIL rules before WARN rules and omits PASS rules', () => {
  const rep = computePolicyCheck({
    policy: {
      ...getPolicyPreset('balanced-team'),
      cloudReservePct: 90, // FAIL (rule #5)
    },
  });
  assert.equal(rep.verdict, 'NON_COMPLIANT');
  assert.ok(rep.remediations.length >= 3);
  assert.equal(rep.remediations[0].status, 'FAIL');
  assert.equal(rep.remediations[0].ruleId, 'CLOUD_RESERVE_GUARDRAIL');
  assert.ok(rep.remediations.every((r) => r.status !== 'PASS'));
});

test('v3.1.0 edge #16: ANSI-split secret in config filename is scrubbed from configLabel and HTML title/meta', () => {
  const rep = computePolicyCheck({
    policy: getPolicyPreset('strict-finops'),
    source: 'config',
    configLabel: 'sk-\u001b[31mant-api03-FILENAME_SECRET_123456.json',
  });
  assert.ok(!rep.configLabel.includes('FILENAME_SECRET_123456'));
  assert.ok(!formatPolicyCheckHtml(rep).includes('FILENAME_SECRET_123456'));
});

test('v3.1.0 edge #17: credential-bearing URL with query api_key is caught by Rule #7 without leaking key', () => {
  const rep = computePolicyCheck({
    policy: {
      ...getPolicyPreset('strict-finops'),
      webhookUrl: 'https://hooks.example.com/alert?api_key=MY_SUPER_SECRET_QUERY_VAL_123',
    },
  });
  assert.equal(rep.rules.find((r) => r.id === 'NO_PLAINTEXT_SECRETS_IN_POLICY').status, 'FAIL');
  assert.ok(!formatPolicyCheckJson(rep).includes('MY_SUPER_SECRET_QUERY_VAL_123'));
  assert.ok(!formatPolicyCheckHtml(rep).includes('MY_SUPER_SECRET_QUERY_VAL_123'));
});

/* ========================================================================= */
/* 10. Security Audit Regression Tests (Findings #1-#7)                      */
/* ========================================================================= */

test('v3.1.0 audit fix #1 [HIGH]: credential-URL in object key & host redacted across all 4 renderers + [REDACTED_KEY]', () => {
  const keyCredUrl = 'https://keyadmin:KEY_URL_SECRET_9911@db.internal:5432/prod?api_key=QSECRET_8822';
  const hostCredUrl = 'https://hostadmin:HOST_URL_SECRET_7733@127.0.0.1';
  const rep = computePolicyCheck({
    policy: {
      ...getPolicyPreset('strict-finops'),
      host: hostCredUrl,
      [keyCredUrl]: { nested: 'ok' },
    },
    source: 'config',
    configLabel: 'https://lbluser:LABEL_SECRET_6644@cfg.internal/policy.json',
    nowMs: NOW,
  });

  const r6 = rep.rules.find((r) => r.id === 'LOOPBACK_BIND_SAFE');
  const r7 = rep.rules.find((r) => r.id === 'NO_PLAINTEXT_SECRETS_IN_POLICY');
  assert.equal(r6.status, 'FAIL', 'credential URL in host must fail LOOPBACK_BIND_SAFE');
  assert.equal(r6.observed.hostValid, false);
  assert.equal(r7.status, 'FAIL', 'credential URLs in key & host must fail Rule #7');
  assert.ok(
    r7.observed.findings.some((f) => f.path === '[REDACTED_KEY] (key)' && f.kind === 'credential-url'),
    'object key credential-URL must substitute [REDACTED_KEY]'
  );

  // sanitizePolicyText & cleanSecretSafe scrub embedded URL credentials
  assert.ok(!sanitizePolicyText(`connect ${keyCredUrl}`).includes('KEY_URL_SECRET_9911'));
  assert.ok(!sanitizePolicyText(`connect ${keyCredUrl}`).includes('QSECRET_8822'));
  assert.ok(!cleanSecretSafe(`see postgres://u:CLEAN_SECRET_5500@db:5432/app`).includes('CLEAN_SECRET_5500'));
  assert.equal(isValidPolicyHost(hostCredUrl), false);
  assert.equal(isValidPolicyHost('127.0.0.1'), true);
  assert.equal(isValidPolicyHost('[::1]'), true);

  const outputs = [
    formatPolicyCheckJson(rep),
    formatPolicyCheckText(rep),
    formatPolicyCheckMarkdown(rep),
    formatPolicyCheckHtml(rep),
  ];
  for (const out of outputs) {
    for (const tok of ['KEY_URL_SECRET_9911', 'QSECRET_8822', 'HOST_URL_SECRET_7733', 'LABEL_SECRET_6644', 'keyadmin', 'hostadmin']) {
      assert.ok(!out.includes(tok), `credential token "${tok}" must never leak into any renderer`);
    }
  }
});

test('v3.1.0 audit fix #2 [HIGH]: 10,001-element primitive array hiding a secret fails closed (400 & scanLimitExceeded)', () => {
  const arr = new Array(POLICY_CHECK_MAX_SCAN_NODES + 1).fill(0);
  arr[POLICY_CHECK_MAX_SCAN_NODES] = 'sk-or-v1-HIDDEN_PAST_BUDGET_999999';
  const payload = { ...getPolicyPreset('strict-finops'), pad: arr };

  // assertNoPrototypePollution, parsePolicyConfigText & computePolicyCheck reject with 400
  assert.throws(
    () => assertNoPrototypePollution(payload),
    (err) => err && err.statusCode === 400 && /maximum node limit/i.test(err.message)
  );
  assert.throws(
    () => parsePolicyConfigText(JSON.stringify(payload)),
    (err) => err && err.statusCode === 400 && /maximum node limit/i.test(err.message)
  );
  assert.throws(
    () => computePolicyCheck({ policy: payload }),
    (err) => err && err.statusCode === 400 && /maximum node limit/i.test(err.message)
  );

  // Direct scanPolicyForSecrets NEVER silently returns clean on node or depth overflow
  const directScan = scanPolicyForSecrets(payload);
  assert.equal(directScan.scanLimitExceeded, true);
  assert.ok(directScan.totalDetected >= 1);
  assert.ok(directScan.findings.some((f) => f.kind === 'scan-limit-exceeded'));

  let deep = { secret: 'sk-or-v1-DEEP_HIDDEN_SECRET_12345' };
  for (let i = 0; i < POLICY_CHECK_MAX_DEPTH + 4; i++) deep = { next: deep };
  const deepScan = scanPolicyForSecrets(deep);
  assert.equal(deepScan.scanLimitExceeded, true);
  assert.ok(deepScan.findings.some((f) => f.kind === 'scan-limit-exceeded'));
});

test('v3.1.0 audit fix #3 [MEDIUM]: FIFO named pipe & non-regular file rejected immediately without hanging (O_NONBLOCK)', (t) => {
  if (process.platform === 'win32') {
    t.diagnostic('FIFOs are POSIX-only; FIFO test skipped on Windows');
    return;
  }
  const mkfifoCheck = spawnSync('mkfifo', ['--version'], { encoding: 'utf8', timeout: 5000 });
  if (mkfifoCheck.error) {
    t.diagnostic('mkfifo not available on this platform; FIFO test skipped');
    return;
  }
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v310-fifo-'));
  const ghostDb = path.join(dir, 'no-create.db');
  try {
    const fifoPath = path.join(dir, 'pipe.json');
    const mk = spawnSync('mkfifo', [fifoPath], { encoding: 'utf8', timeout: 5000 });
    assert.equal(mk.status, 0, 'mkfifo created test FIFO');

    // loadPolicyConfigFile must reject FIFO immediately without blocking
    const t0 = Date.now();
    assert.throws(
      () => loadPolicyConfigFile(fifoPath),
      (err) => err && err.statusCode === 400 && /regular file/i.test(err.message)
    );
    assert.ok(Date.now() - t0 < 2000, 'loadPolicyConfigFile rejected FIFO non-blocking');

    // CLI --config, --out, and --html against FIFO must exit 1 immediately without blocking
    const rCfg = runCli(['policy-check', '--config', fifoPath], { AGENTRELAY_DB: ghostDb });
    assert.equal(rCfg.status, 1, 'CLI --config FIFO rejected');

    const rOut = runCli(['policy-check', '--preset', 'strict-finops', '--out', fifoPath], { AGENTRELAY_DB: ghostDb });
    assert.equal(rOut.status, 1, 'CLI --out FIFO rejected');

    const rHtml = runCli(['policy-check', '--preset', 'strict-finops', '--html', fifoPath], { AGENTRELAY_DB: ghostDb });
    assert.equal(rHtml.status, 1, 'CLI --html FIFO rejected');

    // Non-regular character device (/dev/null) also rejected by writeFileSecureNoFollow fstat check
    if (fs.existsSync('/dev/null')) {
      const rDev = runCli(['policy-check', '--preset', 'strict-finops', '--out', '/dev/null'], { AGENTRELAY_DB: ghostDb });
      assert.equal(rDev.status, 1, 'CLI --out /dev/null rejected as non-regular file');
      assert.match(rDev.stderr, /non-regular file/i);
    }
    assert.equal(fs.existsSync(ghostDb), false);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('v3.1.0 audit fix #4 [MEDIUM]: Rule #7 catches embedded postgres/redis/mongodb+srv/wss/http URLs, nested secret-field arrays/objects & decoy agentOverrides', () => {
  const rep = computePolicyCheck({
    policy: {
      ...getPolicyPreset('strict-finops'),
      notes: [
        'Primary DB postgres://pguser:PG_SECRET_111@db.internal:5432/prod',
        'Cache redis://:REDIS_SECRET_222@127.0.0.1:6379/0',
        'Atlas mongodb+srv://muser:MONGO_SECRET_333@cluster0.example.net/app',
        'Socket wss://wuser:WSS_SECRET_444@ws.example.com/live',
        'Hook see https://huser:HTTP_SECRET_555@hooks.example.com/alert in prod',
      ].join(' | '),
      apiKey: ['CUSTOM_ARRAY_SECRET_666'],
      credentials: { pass: 'HUNTER2_NESTED_SECRET_777' },
      agentOverrides: { apiKey: 'DECOY_OVERRIDE_SECRET_888' },
    },
    nowMs: NOW,
  });

  const r7 = rep.rules.find((r) => r.id === 'NO_PLAINTEXT_SECRETS_IN_POLICY');
  assert.equal(r7.status, 'FAIL');
  assert.ok(r7.observed.secretsDetected >= 4, `expected >= 4 findings, got ${r7.observed.secretsDetected}`);
  assert.ok(r7.observed.findings.some((f) => f.path === 'notes' && f.kind === 'credential-url'));
  assert.ok(r7.observed.findings.some((f) => f.path === 'apiKey[0]' && f.kind === 'secret-field-value'));
  assert.ok(r7.observed.findings.some((f) => f.path === 'credentials.pass' && f.kind === 'secret-field-value'));
  assert.ok(r7.observed.findings.some((f) => f.path === 'agentOverrides.apiKey' && f.kind === 'secret-field-value'));

  const allOut = [formatPolicyCheckJson(rep), formatPolicyCheckText(rep), formatPolicyCheckMarkdown(rep), formatPolicyCheckHtml(rep)];
  for (const out of allOut) {
    for (const secret of [
      'PG_SECRET_111',
      'REDIS_SECRET_222',
      'MONGO_SECRET_333',
      'WSS_SECRET_444',
      'HTTP_SECRET_555',
      'CUSTOM_ARRAY_SECRET_666',
      'HUNTER2_NESTED_SECRET_777',
      'DECOY_OVERRIDE_SECRET_888',
    ]) {
      assert.ok(!out.includes(secret), `secret "${secret}" must never leak`);
    }
  }

  // Real privacy.agentOverrides exemption still holds for boolean agent flags (and [REDACTED] in arrays stays clean)
  const cleanRep = computePolicyCheck({
    policy: {
      ...getPolicyPreset('strict-finops'),
      apiKey: ['[REDACTED]'],
      privacy: { denyDataCollection: true, zdrTiers: ['overflow'], agentOverrides: { my_token: true } },
    },
  });
  assert.equal(cleanRep.rules.find((r) => r.id === 'NO_PLAINTEXT_SECRETS_IN_POLICY').status, 'PASS');
});

test('v3.1.0 audit fix #5a [MEDIUM]: strict booleans reject "true"/1, autoDowngrade defaults false, and nested sections beat flat decoys', () => {
  const ruleById = (rep, id) => rep.rules.find((r) => r.id === id);

  // parseStrictBool rejects "true" and 1
  const nonBool = computePolicyCheck({
    policy: {
      ...getPolicyPreset('strict-finops'),
      localEnabled: 'true',
      denyDataCollection: 1,
      secretScrubbingEnabled: 'true',
      autoDowngradeToLocal: 'true',
      host: '0.0.0.0',
      authEnabled: 'true',
    },
  });
  assert.equal(nonBool.policy.localEnabled, false);
  assert.equal(nonBool.policy.denyDataCollection, false);
  assert.equal(nonBool.policy.secretScrubbingEnabled, false);
  assert.equal(nonBool.policy.autoDowngradeToLocal, false);
  assert.equal(nonBool.policy.authEnabled, false);
  assert.equal(ruleById(nonBool, 'LOCAL_TIER_ENABLED').status, 'FAIL');
  assert.equal(ruleById(nonBool, 'ZDR_PRIVACY_ENFORCED').status, 'FAIL');
  assert.equal(ruleById(nonBool, 'LOOPBACK_BIND_SAFE').status, 'FAIL');

  // autoDowngradeToLocal defaults to DEFAULT_BUDGET.autoDowngradeToLocal (false) when omitted
  const omittedDowngrade = computePolicyCheck({
    policy: { monthlyCapUsd: 25, dailyCapUsd: 5, host: '127.0.0.1' },
  });
  assert.equal(omittedDowngrade.policy.autoDowngradeToLocal, false);
  assert.equal(ruleById(omittedDowngrade, 'MONTHLY_BUDGET_CAPPED').status, 'WARN');

  // Flat decoy keys cannot shadow unsafe nested sections
  const flatDecoy = computePolicyCheck({
    policy: {
      ...getPolicyPreset('strict-finops'),
      denyDataCollection: true,
      monthlyCapUsd: 50,
      localEnabled: true,
      host: '127.0.0.1',
      privacy: { denyDataCollection: false },
      budget: { monthlyCapUsd: 0 },
      routingRules: { localEnabled: false },
      server: { host: '0.0.0.0', authEnabled: false },
    },
  });
  assert.equal(flatDecoy.policy.denyDataCollection, false);
  assert.equal(flatDecoy.policy.monthlyCapUsd, 0);
  assert.equal(flatDecoy.policy.localEnabled, false);
  assert.equal(flatDecoy.policy.host, '0.0.0.0');
  assert.equal(ruleById(flatDecoy, 'ZDR_PRIVACY_ENFORCED').status, 'FAIL');
  assert.equal(ruleById(flatDecoy, 'OVERFLOW_THRESHOLD_VALID').status, 'FAIL');
  assert.equal(ruleById(flatDecoy, 'MONTHLY_BUDGET_CAPPED').status, 'FAIL');
  assert.equal(ruleById(flatDecoy, 'LOCAL_TIER_ENABLED').status, 'FAIL');
  assert.equal(ruleById(flatDecoy, 'LOOPBACK_BIND_SAFE').status, 'FAIL');
});

test('v3.1.0 audit fix #5b [MEDIUM]: finiteOrNull rejects [25] & "   ", negative dailyCapUsd fails Rule #3, agentOverrides non-true & zdrTiers checked', () => {
  const base = getPolicyPreset('strict-finops');
  const ruleById = (rep, id) => rep.rules.find((r) => r.id === id);

  // [25] array and blank "   " string rejected by finiteOrNull
  const arrNum = computePolicyCheck({
    policy: { ...base, monthlyCapUsd: [25], cloudReservePct: '   ', slaMs: [10000], zThreshold: '   ' },
  });
  assert.equal(arrNum.policy.monthlyCapUsd, null);
  assert.equal(arrNum.policy.cloudReservePct, null);
  assert.equal(arrNum.policy.slaMs, null);
  assert.equal(arrNum.policy.zThreshold, null);
  assert.equal(ruleById(arrNum, 'MONTHLY_BUDGET_CAPPED').status, 'FAIL');
  assert.equal(ruleById(arrNum, 'CLOUD_RESERVE_GUARDRAIL').status, 'FAIL');
  assert.equal(ruleById(arrNum, 'SLA_AND_ANOMALY_THRESHOLDS_BOUNDED').status, 'FAIL');

  // Negative dailyCapUsd fails Rule #3
  const negDaily = computePolicyCheck({
    policy: { ...base, monthlyCapUsd: 25, dailyCapUsd: -5 },
  });
  assert.equal(ruleById(negDaily, 'MONTHLY_BUDGET_CAPPED').status, 'FAIL');

  // Non-strict-true privacy.agentOverrides entries count as ZDR exceptions
  const weirdOverrides = computePolicyCheck({
    policy: {
      ...base,
      privacy: {
        denyDataCollection: true,
        zdrTiers: ['overflow'],
        agentOverrides: { a1: 'allow', a2: 0, a3: null, a4: true },
      },
    },
  });
  assert.equal(weirdOverrides.policy.zdrExceptionsCount, 3);
  assert.equal(ruleById(weirdOverrides, 'ZDR_PRIVACY_ENFORCED').status, 'WARN');

  // zdrTiers empty or missing 'overflow' fails Rule #4
  const emptyTiers = computePolicyCheck({
    policy: { ...base, privacy: { denyDataCollection: true, zdrTiers: [] } },
  });
  assert.equal(emptyTiers.policy.zdrOverflowCovered, false);
  assert.equal(ruleById(emptyTiers, 'ZDR_PRIVACY_ENFORCED').status, 'FAIL');

  const noOverflowTier = computePolicyCheck({
    policy: { ...base, privacy: { denyDataCollection: true, zdrTiers: ['local'] } },
  });
  assert.equal(noOverflowTier.policy.zdrOverflowCovered, false);
  assert.equal(ruleById(noOverflowTier, 'ZDR_PRIVACY_ENFORCED').status, 'FAIL');
});

test('v3.1.0 audit fix #6 [LOW]: raw NUL/ANSI host fails Rule #6, CLI validates --host & missing explicit --db exits 1, REST honors settings.policy_check', async () => {
  // Raw host with NUL byte or ANSI escape fails Rule #6 even with authEnabled: true
  const nulHost = computePolicyCheck({
    policy: { ...getPolicyPreset('strict-finops'), host: '127.\u00000.0.1', authEnabled: true },
  });
  assert.equal(nulHost.rules.find((r) => r.id === 'LOOPBACK_BIND_SAFE').status, 'FAIL');

  const ansiHost = computePolicyCheck({
    policy: { ...getPolicyPreset('strict-finops'), host: '127.\u001b[31m0.0.1', authEnabled: true },
  });
  assert.equal(ansiHost.rules.find((r) => r.id === 'LOOPBACK_BIND_SAFE').status, 'FAIL');

  // CLI rejects invalid --host values and missing explicit --db without creating DB
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v310-low6-'));
  const missingDb = path.join(dir, 'does-not-exist.db');
  try {
    for (const badHost of ['http://u:p@127.0.0.1', '127.0.0.1/path', '127.0.0.1?q=1', 'bad host', 'a'.repeat(254)]) {
      const r = runCli(['policy-check', '--preset', 'strict-finops', '--host', badHost], { AGENTRELAY_DB: missingDb });
      assert.equal(r.status, 1, `CLI --host "${badHost.slice(0, 24)}" must exit 1`);
    }

    const rMissingDb = runCli(['policy-check', '--source', 'db', '--db', missingDb]);
    assert.equal(rMissingDb.status, 1, 'explicit missing --db must exit 1 for --source db');
    assert.match(rMissingDb.stderr, /Database file not found/i);
    assert.equal(fs.existsSync(missingDb), false, 'missing --db must never be created');

    // REST /api/policy-check honors settings.policy_check consistently with SQLite path
    const dbFile = path.join(dir, 'parity.db');
    const hubSetup = createHub({ dbPath: dbFile });
    hubSetup.setBudget({ monthlyCapUsd: 60, dailyCapUsd: 6, autoDowngradeToLocal: true });
    hubSetup.close();

    const rawDb = new DatabaseSync(dbFile);
    try {
      rawDb
        .prepare('INSERT INTO settings (key, value_json, updated_at) VALUES (?, ?, ?) ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at')
        .run('policy_check', JSON.stringify({ slaMs: 7500, zThreshold: 2.25 }), new Date(NOW).toISOString());
    } finally {
      rawDb.close();
    }

    const hub = createHub({ dbPath: dbFile });
    const srv = await startServer({ hub, host: '127.0.0.1', port: 0 });
    try {
      const res = await fetch(`${srv.url}/api/policy-check?source=db`);
      assert.equal(res.status, 200);
      const restRep = await res.json();
      const sqliteRep = buildPolicyCheck(dbFile, { source: 'db', host: '127.0.0.1', authEnabled: false });
      assert.equal(restRep.policy.slaMs, 7500);
      assert.equal(restRep.policy.zThreshold, 2.25);
      assert.equal(restRep.policyFingerprint, sqliteRep.policyFingerprint);
    } finally {
      await srv.close();
      hub.close();
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('v3.1.0 audit fix #7 [INFO]: case-insensitive bearer scrubbing, 50-row cap in HTML & UI, and s.totalRules ?? 8', async () => {
  // Lowercase & mixed-case bearer tokens detected & scrubbed
  const lowerBearer = 'bearer LOWERCASE_SECRET_TOKEN_987654';
  const upperBearer = 'BEARER UPPERCASE_SECRET_TOKEN_123456';
  assert.equal(detectSecretKind(lowerBearer), 'bearer-token');
  assert.equal(detectSecretKind(upperBearer), 'bearer-token');
  assert.ok(!redactSecretValues(lowerBearer).includes('LOWERCASE_SECRET_TOKEN_987654'));
  assert.ok(!cleanSecretSafe(lowerBearer).includes('LOWERCASE_SECRET_TOKEN_987654'));

  const rep = computePolicyCheck({
    policy: { ...getPolicyPreset('strict-finops'), notes: `auth ${lowerBearer}` },
  });
  assert.equal(rep.rules.find((r) => r.id === 'NO_PLAINTEXT_SECRETS_IN_POLICY').status, 'FAIL');
  assert.ok(!formatPolicyCheckJson(rep).includes('LOWERCASE_SECRET_TOKEN_987654'));

  // HTML formatter caps rendered rule rows at 50
  const manyRules = Array.from({ length: 80 }, (_, i) => ({
    id: `RULE_${i + 1}`,
    title: `Rule ${i + 1}`,
    status: 'PASS',
    points: 12.5,
    maxPoints: 12.5,
    message: 'ok',
    remediation: '',
  }));
  const html = formatPolicyCheckHtml({ verdict: 'COMPLIANT', score: 100, summary: { passed: 80, totalRules: 80 }, rules: manyRules });
  assert.equal((html.match(/<tr><td class="num">/g) || []).length, 50, 'HTML table capped at 50 rows');

  // UI VM sandbox caps rendered rule rows at 50 and displays totalRules: 0 as "0 / 0" (not "0 / 8")
  const { document, byId, listeners } = createV310MockDom();
  let callIdx = 0;
  const responses = [
    {
      format: POLICY_CHECK_FORMAT,
      source: 'db',
      verdict: 'COMPLIANT',
      score: 100,
      policyFingerprint: 'abcdef0123456789',
      summary: { passed: 0, warned: 0, failed: 0, totalRules: 0, passRatePct: 0, secretsDetected: 0 },
      rules: [],
    },
    {
      format: POLICY_CHECK_FORMAT,
      source: 'db',
      verdict: 'COMPLIANT',
      score: 100,
      policyFingerprint: 'abcdef0123456789',
      summary: { passed: 80, warned: 0, failed: 0, totalRules: 80, passRatePct: 100, secretsDetected: 0 },
      rules: manyRules,
    },
  ];
  vm.runInNewContext(panelScript.body, {
    document,
    fetch: async () => ({
      ok: true,
      status: 200,
      text: async () => JSON.stringify(responses[callIdx++]),
    }),
    URLSearchParams,
    Object,
    Array,
    Number,
    String,
    Boolean,
    Math,
    Error,
  });
  await flush();
  assert.equal(byId.get('v310KpiPassed').textContent, '0 / 0', 'totalRules: 0 renders 0 / 0 (not 0 / 8)');

  const btn = byId.get('v310PolicyRunBtn');
  btn.dataset.action = 'v310-policy-run';
  listeners.click[0]({ target: btn });
  await flush();
  assert.equal(byId.get('v310PolicyRulesRows').children.length, 50, 'UI rules table capped at 50 rows');
  assert.ok(panelScript.body.includes('report && typeof report.policyFingerprint'));
});

test('v3.1.0 audit fix #1b [HIGH]: trailing-punctuation & malformed credential URLs scrubbed while clean URLs stay byte-identical', () => {
  const cleanUrl = 'https://example.com/docs/guide?tab=finops&page=2';
  assert.equal(cleanSecretSafe(cleanUrl), cleanUrl, 'clean URL round-trips byte-for-byte');
  assert.equal(sanitizePolicyText(cleanUrl), cleanUrl, 'sanitizePolicyText preserves clean URL');

  const parenCred = 'See (postgres://admin:PAREN_PASS_123@db.internal:5432) now';
  const cleanedParen = cleanSecretSafe(parenCred);
  assert.ok(!cleanedParen.includes('PAREN_PASS_123'), 'trailing-paren credential URL scrubbed');
  assert.ok(cleanedParen.includes('postgres://db.internal:5432)'), 'host & trailing paren preserved');

  const malformedCred = 'broken postgres://admin:MALFORMED_PASS_456@[invalid';
  assert.ok(!cleanSecretSafe(malformedCred).includes('MALFORMED_PASS_456'), 'malformed credential URL userinfo stripped');
});

test('v3.1.0 audit fix #5c [MEDIUM]: finiteOrNull accepts trimmed decimals and rejects scientific/hex strings; dailyCapUsd: 0 stays allowed', () => {
  const base = getPolicyPreset('strict-finops');
  const ruleById = (rep, id) => rep.rules.find((r) => r.id === id);

  const trimmedValid = computePolicyCheck({
    policy: { ...base, monthlyCapUsd: '  42.50  ', dailyCapUsd: '0', cloudReservePct: ' 20 ', slaMs: '10000', zThreshold: '3.0' },
  });
  assert.equal(trimmedValid.policy.monthlyCapUsd, 42.5);
  assert.equal(trimmedValid.policy.dailyCapUsd, 0);
  assert.equal(ruleById(trimmedValid, 'MONTHLY_BUDGET_CAPPED').status, 'PASS');
  assert.equal(ruleById(trimmedValid, 'CLOUD_RESERVE_GUARDRAIL').status, 'PASS');

  const nonDecimal = computePolicyCheck({
    policy: { ...base, monthlyCapUsd: '1e4', cloudReservePct: '0x14', slaMs: '1e4' },
  });
  assert.equal(nonDecimal.policy.monthlyCapUsd, null);
  assert.equal(nonDecimal.policy.cloudReservePct, null);
  assert.equal(nonDecimal.policy.slaMs, null);
  assert.equal(ruleById(nonDecimal, 'MONTHLY_BUDGET_CAPPED').status, 'FAIL');
  assert.equal(ruleById(nonDecimal, 'CLOUD_RESERVE_GUARDRAIL').status, 'FAIL');
  assert.equal(ruleById(nonDecimal, 'SLA_AND_ANOMALY_THRESHOLDS_BOUNDED').status, 'FAIL');
});
