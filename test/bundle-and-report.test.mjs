import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath, pathToFileURL } from 'node:url';
import vm from 'node:vm';
import { configureAlertWebhook } from '../src/alerts.mjs';
import {
  BUNDLE_DIFF_FORMAT,
  BUNDLE_FORMAT,
  BUNDLE_PAYLOAD_KEYS,
  BUNDLE_SCHEMA_VERSION,
  MAX_BUNDLE_BYTES,
  buildBundle,
  classifyHost,
  computeBundleChecksum,
  diffBundles,
  exportBundle,
  flattenPolicy,
  formatBundleJson,
  formatBundleMarkdown,
  formatDiffJson,
  formatDiffMarkdown,
  parseBundleQuery,
  parseBundleText,
  verifyBundle,
} from '../src/bundle.mjs';
import { APP_VERSION, createHub } from '../src/hub.mjs';
import { handleMcpRequest } from '../src/mcp.mjs';
import {
  REPORT_HTML_CSS,
  REPORT_HTML_STYLE_HASH,
  buildHtmlReport,
  defangUrls,
  escHtml,
  normalizeReportHtmlOptions,
} from '../src/report-html.mjs';
import { startServer } from '../src/server.mjs';
import { canonicalJson } from '../src/snapshot.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const CLI_PATH = path.join(ROOT, 'bin', 'agentrelay.mjs');
const html = fs.readFileSync(path.join(ROOT, 'src', 'ui', 'index.html'), 'utf8');

const NOW = Date.parse('2026-12-20T12:00:00.000Z');
const SECTION = 'v200BundleSection';
const EVIL_WS = '<img src=x onerror=alert(1)>';
const EVIL_MODEL = '"><script>alert(2)</script>';

/* Planted secrets: not even an 8-character window of any of these may appear in any output. */
const OR_KEY = 'sk-or-v1-0123456789abcdefABCDEF9876';
const ANT_KEY = 'sk-ant-api03-QwErTyUiOpAsDfGh1234';
const GH_TOKEN = 'ghp_A1b2C3d4E5f6G7h8I9j0K1l2M3n4';
const PASSWORD = 'pw-V200-Zq7Xk3Lm9Rt';
const HOOK_PATH_SECRET = 'T0SECRETPATHz9y8x7w6';
const HOOK_QUERY_TOKEN = 'QtokVal9988776655aa';
const ENDPOINT_KEY = 'EndPtKey44332211bb';
const USERINFO_PW = 'HookPa55Wd7Qcc';
const SECRETS = [OR_KEY, ANT_KEY, GH_TOKEN, PASSWORD, HOOK_PATH_SECRET, HOOK_QUERY_TOKEN, ENDPOINT_KEY, USERINFO_PW];
const WEBHOOK_URL = `https://hooks.example.com/services/${HOOK_PATH_SECRET}?token=${HOOK_QUERY_TOKEN}`;

function assertNoSecrets(text, label = 'output') {
  const s = String(text);
  for (const secret of SECRETS) {
    for (let i = 0; i + 8 <= secret.length; i++) {
      const win = secret.slice(i, i + 8);
      assert.ok(!s.includes(win), `${label} must not contain the 8-char secret window "${win}"`);
    }
  }
}

const sha256 = (s) => crypto.createHash('sha256').update(s, 'utf8').digest('hex');
const expect400 = (fn, re) => {
  assert.throws(fn, (err) => {
    assert.equal(err.statusCode, 400);
    if (re) assert.match(err.message, re);
    return true;
  });
};

/** A hub with secrets planted everywhere a careless export could pick them up. */
function seededHub({ now = () => NOW } = {}) {
  const hub = createHub({ dbPath: ':memory:', now });
  hub.checkIn({ agentId: 'lm', provider: 'lm-studio', tier: 'local', modelId: 'qwen3.5-9b', quotaUnit: 'unlimited',
    endpointUrl: `http://192.168.1.109:1235/v1?api_key=${ENDPOINT_KEY}`, task: `use ${OR_KEY}` });
  hub.checkIn({ agentId: 'openrouter', provider: 'openrouter', tier: 'overflow', modelId: 'qwen/qwen4-35b-a3b', name: `Bearer ${GH_TOKEN}` });
  hub.checkIn({ agentId: 'claude', provider: 'claude-code', tier: 'cloud', modelId: 'claude-opus-5-5', role: ANT_KEY });
  hub.setWorkspacePolicy({ workspace: 'alpha', preferLocal: true, requireZdr: true, monthlyCapUsd: 5, notes: `key ${OR_KEY} pw ${PASSWORD}` });
  hub.setWorkspacePolicy({ workspace: EVIL_WS, preferLocal: false, requireZdr: true, notes: `token ${ANT_KEY}` });
  hub.setWorkspacePolicy({ workspace: `leak ${OR_KEY}`, preferLocal: true, requireZdr: true });
  configureAlertWebhook(hub, { url: WEBHOOK_URL, enabled: true });
  return hub;
}

function seedLedger(hub) {
  hub.logSavings({ workspace: 'alpha', tier: 'local', provider: 'lm-studio', model: 'qwen3.5-9b', inputTokensEst: 4000, outputTokensEst: 300, latencyMs: 900 });
  hub.logSavings({ workspace: 'alpha', tier: 'overflow', provider: 'openrouter', model: 'qwen/qwen4-35b-a3b', actualCostUsd: 0.02, inputTokensEst: 30000, latencyMs: 2100 });
  hub.logSavings({ workspace: EVIL_WS, tier: 'cloud', provider: '<b>prov</b>', model: EVIL_MODEL, actualCostUsd: 0.4, inputTokensEst: 8000, latencyMs: 4000 });
  hub.logSavings({ workspace: `ws ${OR_KEY}`, tier: 'local', provider: 'lm-studio', model: 'qwen3.5-9b', inputTokensEst: 1000 });
}

const clone = (x) => JSON.parse(JSON.stringify(x));
/** Re-seal a hand-edited candidate so only intended flags fire. */
const reseal = (b) => ({ ...b, checksum: { ...b.checksum, value: computeBundleChecksum(b.payload) } });
const baseBundle = () => {
  const hub = seededHub();
  try {
    return exportBundle(hub, { appVersion: APP_VERSION });
  } finally {
    hub.close();
  }
};
const codes = (list) => list.map((f) => f.code);

/* ========================================================================= */
/* 1. Bundle export                                                           */
/* ========================================================================= */

test('v2.0.0 bundle: versioned envelope — format, schemaVersion "2.0", appVersion, stats, payload sections, sha256 checksum', () => {
  const b = baseBundle();
  assert.equal(b.format, BUNDLE_FORMAT);
  assert.equal(b.schemaVersion, '2.0');
  assert.equal(BUNDLE_SCHEMA_VERSION, '2.0');
  assert.equal(b.appVersion, APP_VERSION);
  assert.equal(b.secretFree, true);
  assert.deepEqual(Object.keys(b.payload).sort(), [...BUNDLE_PAYLOAD_KEYS].sort());
  assert.deepEqual(b.stats, { workspaceCount: 3, tierCount: 3, agentCount: 3, webhookCount: 1 });
  assert.equal(b.checksum.algorithm, 'sha256');
  assert.match(b.checksum.value, /^[0-9a-f]{64}$/);
  assert.deepEqual(b.payload.tiers.map((t) => [t.tier, t.tierNumber, t.zdrMarked]), [['local', 1, false], ['overflow', 2, true], ['cloud', 3, false]]);
  assert.deepEqual(b.payload.privacy, { agentOverrides: {}, denyDataCollection: true, zdrTiers: ['overflow'] });
  assert.equal(b.payload.budget.dailyCapUsd, 1);
  assert.equal(b.payload.routingRules.longContextChars, 15000);
});

test('v2.0.0 bundle: SHA-256 checksum = sha256(canonicalJson(payload)); exports are byte-identical and timestamp-free', () => {
  const hub = seededHub();
  try {
    const a = formatBundleJson(exportBundle(hub, { appVersion: APP_VERSION }));
    const b = formatBundleJson(exportBundle(hub, { appVersion: APP_VERSION }));
    assert.equal(a, b, 'byte-identical');
    const parsed = JSON.parse(a);
    assert.equal(parsed.checksum.value, sha256(canonicalJson(parsed.payload)));
    assert.equal(parsed.checksum.value, computeBundleChecksum(parsed.payload));
    assert.doesNotMatch(a, /\d{4}-\d{2}-\d{2}T\d{2}:\d{2}/, 'no ISO timestamps (createdAt / updatedAt / lastSeenAt)');
    assert.doesNotMatch(a, /createdAt|updatedAt|lastSeenAt|checkedInAt|status"/);
  } finally {
    hub.close();
  }
});

test('v2.0.0 bundle: checksum is independent of insertion order and of the clock; it tracks every policy change', () => {
  const h1 = createHub({ dbPath: ':memory:', now: () => NOW });
  const h2 = createHub({ dbPath: ':memory:', now: () => NOW + 86_400_000 });
  try {
    for (const ws of ['zeta', 'alpha', 'mid']) h1.setWorkspacePolicy({ workspace: ws, preferLocal: true, monthlyCapUsd: 2 });
    for (const ws of ['mid', 'zeta', 'alpha']) h2.setWorkspacePolicy({ workspace: ws, preferLocal: true, monthlyCapUsd: 2 });
    h1.checkIn({ agentId: 'b-local', provider: 'ollama', tier: 'local' });
    h1.checkIn({ agentId: 'a-local', provider: 'lm-studio', tier: 'local' });
    h2.checkIn({ agentId: 'a-local', provider: 'lm-studio', tier: 'local' });
    h2.checkIn({ agentId: 'b-local', provider: 'ollama', tier: 'local' });
    const c1 = exportBundle(h1).checksum.value;
    assert.equal(c1, exportBundle(h2).checksum.value);
    assert.deepEqual(exportBundle(h1).payload.workspacePolicies.map((w) => w.workspace), ['alpha', 'mid', 'zeta']);
    h1.setBudget({ dailyCapUsd: 2 });
    const c2 = exportBundle(h1).checksum.value;
    assert.notEqual(c2, c1);
    h1.setBudget({ dailyCapUsd: 1 });
    assert.equal(exportBundle(h1).checksum.value, c1, 'reverting the change restores the checksum');
  } finally {
    h1.close();
    h2.close();
  }
});

test('v2.0.0 bundle: zero secret leakage — no 8-char window of keys, tokens, passwords, webhook path/query or endpoint keys', () => {
  const b = baseBundle();
  const json = formatBundleJson(b);
  assertNoSecrets(json, 'bundle JSON');
  assertNoSecrets(formatBundleMarkdown(b), 'bundle Markdown');
  assert.ok(b.redactions >= 1, 'the secret-shaped workspace name was redacted');
  assert.ok(b.payload.workspacePolicies.some((w) => w.workspace === 'leak [REDACTED]'));
  assert.doesNotMatch(json, /"notes"/, 'workspace notes are never exported');
  assert.equal(verifyBundle(b).ok, true);
});

test('v2.0.0 bundle: webhooks and endpoints are masked to scheme + host + host class (no path, query, user-info)', () => {
  const b = baseBundle();
  assert.deepEqual(b.payload.webhooks, [{
    cooldownMinutes: 60, enabled: true, events: ['exceeded', 'warning'], host: 'hooks.example.com', hostClass: 'public', kind: 'budget-alert', scheme: 'https',
  }]);
  const lm = b.payload.tiers[0].agents.find((a) => a.id === 'lm');
  assert.equal(lm.endpointScheme, 'http');
  assert.equal(lm.endpointHost, '192.168.1.109:1235');
  assert.equal(lm.endpointHostClass, 'private');
  const pure = buildBundle({
    alertWebhook: { url: `https://admin:${USERINFO_PW}@10.0.0.5:8443/hook/${HOOK_PATH_SECRET}#frag`, enabled: false, events: ['warning'] },
    agents: [{ id: 'x', tier: 'local', endpointUrl: `http://user:${USERINFO_PW}@127.0.0.1:1234/?token=${HOOK_QUERY_TOKEN}` }],
  });
  assert.equal(pure.payload.webhooks[0].host, '10.0.0.5:8443');
  assert.equal(pure.payload.webhooks[0].hostClass, 'private');
  assert.equal(pure.payload.tiers[0].agents[0].endpointHost, '127.0.0.1:1234');
  assertNoSecrets(formatBundleJson(pure), 'pure bundle');
});

test('v2.0.0 bundle: secret-named keys and token-shaped keys / values in raw config are dropped or redacted', () => {
  const b = buildBundle({
    budget: { dailyCapUsd: 3, apiKey: OR_KEY, webhookSecret: HOOK_QUERY_TOKEN },
    routingRules: { longContextChars: 15000, authorization: `Bearer ${GH_TOKEN}` },
    coldStart: { enabled: true, wakePayload: { input: ANT_KEY, password: PASSWORD } },
    privacy: { denyDataCollection: true, zdrTiers: ['overflow'], agentOverrides: { [OR_KEY]: false, 'my-token-agent': true } },
  });
  assert.equal(b.payload.budget.apiKey, undefined);
  assert.equal(b.payload.budget.webhookSecret, undefined);
  assert.equal(b.payload.routingRules.authorization, undefined);
  assert.equal(b.payload.coldStart.wakePayload.password, undefined);
  assert.equal(b.payload.coldStart.wakePayload.input, '[REDACTED]');
  assert.equal(b.payload.privacy.agentOverrides['my-token-agent'], true, 'agent ids are data, not secret keys');
  assert.ok(b.redactions >= 5);
  assertNoSecrets(formatBundleJson(b), 'scrubbed raw config');
});

test('v2.0.0 bundle: classifyHost (no DNS) — public, loopback, private, link-local, internal, none', () => {
  const cases = {
    'hooks.example.com': 'public', '8.8.8.8': 'public', localhost: 'loopback', '127.0.0.9': 'loopback', '::1': 'loopback', '[::1]': 'loopback',
    '0.0.0.0': 'loopback', '10.1.2.3': 'private', '172.20.0.1': 'private', '192.168.1.109': 'private', '100.64.1.1': 'private',
    'fd12:3456::1': 'private', '169.254.169.254': 'link-local', 'metadata.google.internal': 'link-local', 'fe80::1': 'link-local',
    'printer.local': 'internal', 'api.corp': 'internal', intranet: 'internal', '': 'none',
  };
  for (const [host, cls] of Object.entries(cases)) assert.equal(classifyHost(host), cls, host);
});

test('v2.0.0 bundle: exportBundle is read-only (state version, events unchanged) and makes zero network calls', () => {
  const hub = seededHub();
  const realFetch = globalThis.fetch;
  const realRequest = http.request;
  let calls = 0;
  globalThis.fetch = async () => { calls += 1; throw new Error('network disabled'); };
  http.request = (...args) => { calls += 1; return realRequest(...args); };
  try {
    const version = hub.getStateVersion();
    const board = JSON.stringify(hub.getBoard());
    for (let i = 0; i < 3; i++) exportBundle(hub, { appVersion: APP_VERSION });
    assert.equal(hub.getStateVersion(), version);
    assert.equal(JSON.stringify(hub.getBoard()), board);
    assert.equal(calls, 0);
    assert.throws(() => exportBundle(null), /requires an AgentRelay hub/);
  } finally {
    globalThis.fetch = realFetch;
    http.request = realRequest;
    hub.close();
  }
});

test('v2.0.0 bundle: Markdown rendering — checksum, sections, tiers, workspace table; hostile names escaped', () => {
  const b = baseBundle();
  const md = formatBundleMarkdown(b);
  assert.match(md, /^# AgentRelay Policy Bundle\n/);
  assert.ok(md.includes(`\`${b.checksum.value}\``));
  for (const h of ['## Privacy / ZDR', '## Budget guardrails', '## Routing rules', '## Tiers', '## Workspace policies', '## Webhooks']) assert.ok(md.includes(h), h);
  assert.ok(md.includes('\\<img src=x onerror=alert(1)\\>'), 'hostile workspace escaped');
  assert.doesNotMatch(md, /(^|[^\\])<img/, 'no unescaped tag');
  assert.match(md, /budget-alert: enabled · https host hooks\.example\.com \(public\)/);
});

test('v2.0.0 bundle: verifyBundle detects tampering and secret material by path only', () => {
  const b = baseBundle();
  assert.deepEqual(verifyBundle(b), { ok: true, checksumValid: true, secretPaths: [], errors: [] });
  const tampered = clone(b);
  tampered.payload.budget.dailyCapUsd = 999;
  assert.equal(verifyBundle(tampered).checksumValid, false);
  const leaky = reseal(clone(b));
  leaky.payload.workspacePolicies[0].notes = `oops ${OR_KEY}`;
  const v = verifyBundle(reseal(leaky));
  assert.equal(v.checksumValid, true);
  assert.deepEqual(v.secretPaths, ['payload.workspacePolicies[0].notes']);
  assertNoSecrets(JSON.stringify(v), 'verify result');
  assert.equal(verifyBundle({}).ok, false);
});

test('v2.0.0 bundle: parseBundleText rejects malformed JSON, non-bundles and oversized input with 400 (never echoing content)', () => {
  const b = baseBundle();
  assert.deepEqual(parseBundleText(formatBundleJson(b)), b);
  expect400(() => parseBundleText(`{"x": "${OR_KEY}"`), /^bundle is not valid JSON$/);
  expect400(() => parseBundleText('[]', 'fileB'), /fileB is not an AgentRelay policy bundle: expected a JSON object/);
  expect400(() => parseBundleText(JSON.stringify({ ...b, format: 'agentrelay-config-snapshot' })), /format must be "agentrelay-policy-bundle"/);
  expect400(() => parseBundleText(JSON.stringify({ ...b, schemaVersion: 1 })), /schemaVersion must be "2\.x"/);
  expect400(() => parseBundleText(JSON.stringify({ ...b, checksum: { value: 'abc' } })), /64-character SHA-256/);
  expect400(() => parseBundleText(' '.repeat(MAX_BUNDLE_BYTES + 1)), /larger than/);
  try {
    parseBundleText(`{"x": "${OR_KEY}"`);
  } catch (err) {
    assertNoSecrets(err.message, 'parse error');
  }
});

/* ========================================================================= */
/* 2. Structural diff                                                         */
/* ========================================================================= */

test('v2.0.0 diff: identical bundles → IDENTICAL verdict, no changes, no flags', () => {
  const b = baseBundle();
  const d = diffBundles(b, clone(b));
  assert.equal(d.format, BUNDLE_DIFF_FORMAT);
  assert.equal(d.identical, true);
  assert.deepEqual(d.summary, { added: 0, removed: 0, changed: 0, breakingChanges: 0, costRiskFlags: 0, securityRiskFlags: 0, verdict: 'IDENTICAL' });
  assert.deepEqual([d.added, d.removed, d.changed, d.breakingChanges, d.costRiskFlags, d.securityRiskFlags], [[], [], [], [], [], []]);
});

test('v2.0.0 diff: flattenPolicy keys arrays by workspace / tier / id / kind and treats primitive arrays as sets', () => {
  const b = baseBundle();
  const flat = flattenPolicy(b.payload);
  assert.equal(flat.get('workspacePolicies["alpha"].monthlyCapUsd'), 5);
  assert.equal(flat.get('tiers["local"].agents["lm"].endpointHost'), '192.168.1.109:1235');
  assert.equal(flat.get('webhooks["budget-alert"].hostClass'), 'public');
  assert.equal(flat.get('privacy.zdrTiers["overflow"]'), true);
  assert.equal(flat.get('budget.dailyCapUsd'), 1);
  assert.ok([...flat.keys()].every((k) => !/\[\d+\]/.test(k) || k.startsWith('coldStart')), 'no positional indexes for keyed arrays');
});

test('v2.0.0 diff: added / removed / changed are sorted and deterministic regardless of input key or list order', () => {
  const a = baseBundle();
  const c = clone(a);
  c.payload.workspacePolicies.push({ workspace: 'beta', preferLocal: true, requireZdr: true, monthlyCapUsd: 1 });
  c.payload.workspacePolicies = c.payload.workspacePolicies.filter((w) => w.workspace !== 'alpha').reverse();
  c.payload.routingRules.defaultOutputTokens = 900;
  const d1 = diffBundles(a, reseal(c));
  const reverseKeys = (v) => (Array.isArray(v) ? v.map(reverseKeys) : v && typeof v === 'object'
    ? Object.fromEntries(Object.entries(v).reverse().map(([k, x]) => [k, reverseKeys(x)])) : v);
  const shuffledRaw = reverseKeys(c);
  shuffledRaw.payload.tiers.reverse();
  const d2 = diffBundles(a, reseal(shuffledRaw));
  // List order is part of the checksum (exports always sort), but never part of the structural diff.
  const sansChecksum = (d) => formatDiffJson({ ...d, candidate: { ...d.candidate, checksum: '' } });
  assert.equal(sansChecksum(d1), sansChecksum(d2));
  assert.equal(d2.candidate.checksumValid, true);
  assert.deepEqual(d1.added.map((x) => x.path), ['workspacePolicies["beta"].monthlyCapUsd', 'workspacePolicies["beta"].preferLocal', 'workspacePolicies["beta"].requireZdr', 'workspacePolicies["beta"].workspace']);
  assert.deepEqual(d1.removed.map((x) => x.path), ['workspacePolicies["alpha"].monthlyCapUsd', 'workspacePolicies["alpha"].preferLocal', 'workspacePolicies["alpha"].requireZdr', 'workspacePolicies["alpha"].workspace']);
  assert.deepEqual(d1.changed, [{ path: 'routingRules.defaultOutputTokens', from: 800, to: 900 }]);
});

test('v2.0.0 diff: cost risk flags — caps raised / removed, alert threshold raised, auto-downgrade off, long-context lowered', () => {
  const a = baseBundle();
  a.payload.budget.autoDowngradeToLocal = true;
  const cur = reseal(a);
  const c = clone(cur);
  c.payload.budget.dailyCapUsd = 25;
  c.payload.budget.monthlyCapUsd = 0;
  c.payload.budget.alertThresholdPct = 95;
  c.payload.budget.autoDowngradeToLocal = false;
  c.payload.routingRules.longContextChars = 4000;
  const d = diffBundles(cur, reseal(c));
  assert.deepEqual(codes(d.costRiskFlags), ['budget_cap_raised', 'budget_cap_removed', 'alert_threshold_raised', 'auto_downgrade_disabled', 'long_context_threshold_lowered']);
  assert.deepEqual(d.costRiskFlags[0], { code: 'budget_cap_raised', path: 'budget.dailyCapUsd', message: 'Tier 2 daily cap raised.', from: 1, to: 25 });
  assert.equal(d.summary.securityRiskFlags, 0);
  assert.equal(d.summary.verdict, 'REVIEW');
  const lower = clone(cur);
  lower.payload.budget.dailyCapUsd = 0.5;
  assert.deepEqual(diffBundles(cur, reseal(lower)).costRiskFlags, [], 'lowering a cap is not a cost risk');
});

test('v2.0.0 diff: cost risk flags — workspace cap raised / removed, preferLocal disabled, local Tier 1 disabled', () => {
  const cur = baseBundle();
  const c = clone(cur);
  const alpha = c.payload.workspacePolicies.find((w) => w.workspace === 'alpha');
  alpha.monthlyCapUsd = 50;
  alpha.preferLocal = false;
  c.payload.tiers.find((t) => t.tier === 'local').agents = [];
  let d = diffBundles(cur, reseal(c));
  assert.deepEqual(codes(d.costRiskFlags), ['workspace_cap_raised', 'workspace_local_offload_disabled', 'local_tier1_disabled']);
  assert.ok(codes(d.breakingChanges).includes('agent_removed'));
  alpha.monthlyCapUsd = null;
  d = diffBundles(cur, reseal(c));
  assert.equal(d.costRiskFlags[0].code, 'workspace_cap_removed');
  assert.equal(d.costRiskFlags[0].path, 'workspacePolicies["alpha"].monthlyCapUsd');
});

test('v2.0.0 diff: security risk flags — ZDR off, ZDR tier removed, per-AI "allow" override, workspace ZDR relaxed (existing + new)', () => {
  const cur = baseBundle();
  const c = clone(cur);
  c.payload.privacy.denyDataCollection = false;
  c.payload.privacy.zdrTiers = [];
  c.payload.privacy.agentOverrides = { openrouter: false };
  c.payload.workspacePolicies.find((w) => w.workspace === 'alpha').requireZdr = false;
  c.payload.workspacePolicies.push({ workspace: 'new-ws', preferLocal: false, requireZdr: false, monthlyCapUsd: null });
  const d = diffBundles(cur, reseal(c));
  assert.deepEqual(codes(d.securityRiskFlags), ['zdr_disabled', 'zdr_tier_removed', 'zdr_agent_allow_override', 'workspace_zdr_relaxed', 'workspace_zdr_relaxed']);
  assert.match(d.securityRiskFlags[4].message, /New workspace "new-ws" does not require ZDR/);
  assert.equal(d.summary.verdict, 'SECURITY_RISK');
  const tighten = clone(c);
  assert.deepEqual(diffBundles(reseal(tighten), cur).securityRiskFlags, [], 're-enabling ZDR is not a risk');
});

test('v2.0.0 diff: security risk flags — private / loopback / internal / link-local webhook hosts and plaintext http', () => {
  const cur = baseBundle();
  const withHook = (host, hostClass, scheme = 'https') => {
    const c = clone(cur);
    Object.assign(c.payload.webhooks[0], { host, hostClass, scheme });
    return diffBundles(cur, reseal(c));
  };
  for (const [host, cls] of [['10.0.0.5', 'private'], ['192.168.1.20', 'private'], ['127.0.0.1:9000', 'loopback'], ['hooks.corp', 'internal'], ['169.254.169.254', 'link-local']]) {
    const d = withHook(host, cls);
    assert.equal(d.securityRiskFlags[0].code, 'webhook_private_host', host);
    assert.equal(d.securityRiskFlags[0].to, host);
  }
  assert.deepEqual(codes(withHook('hooks.example.net', 'public', 'http').securityRiskFlags), ['webhook_plaintext_http']);
  assert.deepEqual(withHook('hooks.example.net', 'public').securityRiskFlags, [], 'another public https host is fine');
  const none = clone(cur);
  none.payload.webhooks = [];
  const added = diffBundles(reseal(none), (() => { const c = clone(cur); Object.assign(c.payload.webhooks[0], { host: '10.9.9.9', hostClass: 'private' }); return reseal(c); })());
  assert.match(added.securityRiskFlags[0].message, /added on a private host/);
});

test('v2.0.0 diff: security risk flag — a "local" Tier 1 AI repointed at a public host', () => {
  const cur = baseBundle();
  const c = clone(cur);
  Object.assign(c.payload.tiers[0].agents[0], { endpointHost: 'llm.attacker.example', endpointHostClass: 'public', endpointScheme: 'https' });
  const d = diffBundles(cur, reseal(c));
  assert.deepEqual(codes(d.securityRiskFlags), ['local_endpoint_public_host']);
  assert.equal(d.securityRiskFlags[0].path, 'tiers["local"].agents["lm"].endpointHost');
});

test('v2.0.0 diff: tampered checksum and smuggled secrets are flagged; the secret is never echoed in JSON or Markdown', () => {
  const cur = baseBundle();
  const c = clone(cur);
  c.payload.workspacePolicies[0].notes = `pasted ${OR_KEY}`;
  c.payload.budget[`x-${GH_TOKEN}`] = 1;
  c.payload.routingRules.longContextChars = 15001; // changed but checksum not re-sealed → tampered
  const d = diffBundles(cur, c);
  assert.deepEqual(codes(d.securityRiskFlags), ['checksum_mismatch', 'secret_material']);
  assert.equal(d.candidate.checksumValid, false);
  assert.equal(d.candidate.secretPathCount, 2);
  assertNoSecrets(formatDiffJson(d), 'diff JSON');
  assertNoSecrets(formatDiffMarkdown(d), 'diff Markdown');
  const badCurrent = clone(cur);
  badCurrent.payload.budget.dailyCapUsd = 7;
  assert.ok(codes(diffBundles(badCurrent, cur).securityRiskFlags).includes('current_checksum_mismatch'));
});

test('v2.0.0 diff: breaking changes — workspace / agent / tier / webhook removed, charsPerToken changed, schema version bumped', () => {
  const cur = baseBundle();
  const c = clone(cur);
  c.schemaVersion = '2.1';
  c.payload.workspacePolicies = c.payload.workspacePolicies.filter((w) => w.workspace !== 'alpha');
  c.payload.tiers = c.payload.tiers.filter((t) => t.tier !== 'cloud');
  c.payload.webhooks = [];
  c.payload.routingRules.charsPerToken = 3;
  const d = diffBundles(cur, reseal(c));
  assert.deepEqual(codes(d.breakingChanges), ['schema_version_changed', 'workspace_policy_removed', 'tier_removed', 'agent_removed', 'webhook_removed', 'chars_per_token_changed']);
  assert.equal(d.summary.breakingChanges, 6);
  assert.equal(d.summary.verdict, 'REVIEW');
});

test('v2.0.0 diff: SAFE verdict for benign edits; non-bundles rejected with 400', () => {
  const cur = baseBundle();
  const c = clone(cur);
  c.payload.budget.dailyCapUsd = 0.5;
  c.payload.workspacePolicies.push({ workspace: 'gamma', preferLocal: true, requireZdr: true, monthlyCapUsd: 1 });
  assert.equal(diffBundles(cur, reseal(c)).summary.verdict, 'SAFE');
  expect400(() => diffBundles(cur, { format: 'nope' }), /candidate bundle is not an AgentRelay policy bundle/);
  expect400(() => diffBundles(null, cur), /current bundle is not an AgentRelay policy bundle/);
});

test('v2.0.0 diff: Markdown — verdict, flag sections, change table; hostile names escaped', () => {
  const cur = baseBundle();
  const c = clone(cur);
  c.payload.workspacePolicies.find((w) => w.workspace === EVIL_WS).requireZdr = false;
  c.payload.budget.dailyCapUsd = 9;
  const md = formatDiffMarkdown(diffBundles(cur, reseal(c)));
  assert.match(md, /^# AgentRelay Policy Bundle Diff\n/);
  assert.match(md, /\*\*Verdict:\*\* SECURITY\\_RISK/);
  for (const h of ['## Security risk flags', '## Cost risk flags', '## Breaking changes', '## Changes']) assert.ok(md.includes(h));
  assert.match(md, /\| changed \| budget.dailyCapUsd \| 1 \| 9 \|/);
  assert.doesNotMatch(md, /(^|[^\\])<img/, 'no unescaped tag');
  assert.ok(md.includes('\\<img src=x onerror=alert(1)\\>'));
});

/* ========================================================================= */
/* 3. CLI                                                                     */
/* ========================================================================= */

const cliEnv = () => {
  const env = { ...process.env, NODE_NO_WARNINGS: '1' };
  delete env.AGENTRELAY_PASSWORD;
  return env;
};

function withCliDb(fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v200-cli-'));
  const dbPath = path.join(dir, 'relay.db');
  const hub = createHub({ dbPath });
  hub.checkIn({ agentId: 'lm', provider: 'lm-studio', tier: 'local', modelId: 'qwen3.5-9b', endpointUrl: `http://127.0.0.1:1234/?key=${ENDPOINT_KEY}` });
  hub.setWorkspacePolicy({ workspace: 'alpha', preferLocal: true, monthlyCapUsd: 3, notes: OR_KEY });
  configureAlertWebhook(hub, { url: WEBHOOK_URL, enabled: true });
  seedLedger(hub);
  hub.close();
  const run = (args, env = cliEnv()) => spawnSync(process.execPath, [CLI_PATH, ...args, '--db', dbPath], { encoding: 'utf8', env });
  try {
    return fn({ dir, dbPath, run });
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

test('v2.0.0 CLI: bundle export — JSON default, --markdown, --out FILE with checksum; deterministic; no secrets', () => {
  withCliDb(({ dir, run }) => {
    const r1 = run(['bundle', 'export']);
    assert.equal(r1.status, 0, r1.stderr);
    const b = JSON.parse(r1.stdout);
    assert.equal(b.format, BUNDLE_FORMAT);
    assert.equal(b.appVersion, APP_VERSION);
    assert.equal(run(['bundle', 'export', '--json']).stdout, r1.stdout, '--json equals the default, byte for byte');
    assertNoSecrets(r1.stdout, 'CLI bundle JSON');
    const md = run(['bundle', 'export', '--markdown']);
    assert.equal(md.status, 0);
    assert.match(md.stdout, /^# AgentRelay Policy Bundle/);
    assertNoSecrets(md.stdout, 'CLI bundle Markdown');
    const out = path.join(dir, 'bundle.json');
    const w = run(['bundle', 'export', '--out', out]);
    assert.equal(w.status, 0);
    assert.equal(w.stdout.trim(), `Wrote ${out} (sha256 ${b.checksum.value})`);
    assert.equal(fs.readFileSync(out, 'utf8'), r1.stdout);
  });
});

test('v2.0.0 CLI: bundle diff — Markdown default, --json; --strict exits 2 only on security flags', () => {
  withCliDb(({ dir, run }) => {
    const a = path.join(dir, 'a.json');
    assert.equal(run(['bundle', 'export', '--out', a]).status, 0);
    const bundle = JSON.parse(fs.readFileSync(a, 'utf8'));
    const write = (name, mutate) => {
      const c = clone(bundle);
      mutate(c);
      const file = path.join(dir, name);
      fs.writeFileSync(file, formatBundleJson(reseal(c)));
      return file;
    };
    const costOnly = write('cost.json', (c) => { c.payload.budget.dailyCapUsd = 40; });
    const risky = write('risky.json', (c) => { c.payload.privacy.denyDataCollection = false; });
    const same = run(['bundle', 'diff', a, a, '--strict']);
    assert.equal(same.status, 0);
    assert.match(same.stdout, /^# AgentRelay Policy Bundle Diff[\s\S]*IDENTICAL/);
    const cost = run(['bundle', 'diff', a, costOnly, '--strict', '--json']);
    assert.equal(cost.status, 0, 'cost-only flags do not fail --strict');
    assert.equal(JSON.parse(cost.stdout).costRiskFlags[0].code, 'budget_cap_raised');
    const sec = run(['bundle', 'diff', a, risky, '--strict']);
    assert.equal(sec.status, 2, 'security flags fail --strict with exit 2');
    assert.match(sec.stdout, /zdr\\_disabled/);
    assert.equal(run(['bundle', 'diff', a, risky]).status, 0, 'without --strict the diff is informational');
    assert.equal(JSON.parse(run(['bundle', 'diff', a, risky, '--json']).stdout).summary.verdict, 'SECURITY_RISK');
  });
});

test('v2.0.0 CLI: bundle bad flags, wrong arity, missing files and malformed JSON exit 1 with nothing on stdout', () => {
  withCliDb(({ dir, run }) => {
    const a = path.join(dir, 'a.json');
    run(['bundle', 'export', '--out', a]);
    const bad = path.join(dir, 'bad.json');
    fs.writeFileSync(bad, `{"format": "agentrelay-policy-bundle", "k": "${OR_KEY}"`);
    const notBundle = path.join(dir, 'nb.json');
    fs.writeFileSync(notBundle, '{"format":"other"}');
    for (const [args, re] of [
      [['bundle'], /Usage: agentrelay bundle export/],
      [['bundle', 'frobnicate'], /Usage: agentrelay bundle export/],
      [['bundle', 'export', '--bogus'], /Unknown flag\(s\) for bundle export: --bogus/],
      [['bundle', 'export', '--strict'], /Unknown flag\(s\) for bundle export: --strict/],
      [['bundle', 'export', '--json', '--markdown'], /Choose only one of --json or --markdown/],
      [['bundle', 'export', 'extra'], /Unexpected argument/],
      [['bundle', 'export', '--out'], /--out must be given a value/],
      [['bundle', 'diff', a], /Usage: agentrelay bundle diff/],
      [['bundle', 'diff', a, a, a], /Usage: agentrelay bundle diff/],
      [['bundle', 'diff', a, bad], /fileB is not valid JSON/],
      [['bundle', 'diff', notBundle, a], /fileA is not an AgentRelay policy bundle/],
      [['bundle', 'diff', a, path.join(dir, 'missing.json')], /fileB not found/],
      [['bundle', 'diff', a, dir], /fileB is not a file/],
      [['bundle', 'diff', a, a, '--out', 'x'], /Unknown flag\(s\) for bundle diff: --out/],
      [['bundle', 'diff', a, a, '--strict=yes'], /--strict does not take a value/],
    ]) {
      const r = run(args);
      assert.equal(r.status, 1, `${args.join(' ')} → exit 1`);
      assert.equal(r.stdout, '', `${args.join(' ')} → nothing on stdout`);
      assert.match(r.stderr, re, args.join(' '));
      assertNoSecrets(r.stderr, 'CLI error');
    }
  });
});

test('v2.0.0 CLI: report-html to stdout and --out; --days / --workspace honoured; bad flags exit 1; help lists both commands', () => {
  withCliDb(({ dir, run }) => {
    const r = run(['report-html']);
    assert.equal(r.status, 0, r.stderr);
    assert.match(r.stdout, /^<!DOCTYPE html>/);
    assertNoSecrets(r.stdout, 'CLI HTML report');
    const out = path.join(dir, 'report.html');
    const w = run(['report-html', '--days', '7', '--workspace', 'alpha', '--out', out]);
    assert.equal(w.status, 0, w.stderr);
    assert.match(w.stdout, /^Wrote .*report\.html \(\d+ bytes, zero external resources\)/);
    const file = fs.readFileSync(out, 'utf8');
    assert.match(file, /Last 7 day\(s\) · workspace &quot;alpha&quot;/);
    for (const [args, re] of [
      [['report-html', '--days', '0'], /days must be a whole number between 1 and 90/],
      [['report-html', '--days', '91'], /days must be a whole number between 1 and 90/],
      [['report-html', '--days', 'abc'], /days must be a whole number/],
      [['report-html', '--days'], /--days must be given a value/],
      [['report-html', '--workspace', ' '], /--workspace must not be blank/],
      [['report-html', '--json'], /Unknown flag\(s\) for report-html: --json/],
      [['report-html', 'extra'], /Unexpected argument/],
    ]) {
      const x = run(args);
      assert.equal(x.status, 1, args.join(' '));
      assert.equal(x.stdout, '');
      assert.match(x.stderr, re);
    }
    const help = spawnSync(process.execPath, [CLI_PATH, 'help'], { encoding: 'utf8', env: cliEnv() });
    assert.match(help.stdout, /agentrelay bundle export \[--out FILE\] \[--json \| --markdown\]/);
    assert.match(help.stdout, /agentrelay bundle diff <fileA> <fileB> \[--json \| --markdown\] \[--strict\]/);
    assert.match(help.stdout, /agentrelay report-html \[--days 30\] \[--workspace <w>\] \[--out file\.html\]/);
  });
});

/* ========================================================================= */
/* 4. Airgapped HTML executive report                                         */
/* ========================================================================= */

function reportHub() {
  const hub = seededHub();
  seedLedger(hub);
  return hub;
}
const buildReport = (opts = {}) => {
  const hub = reportHub();
  try {
    return buildHtmlReport(hub, { appVersion: APP_VERSION, now: () => NOW, ...opts });
  } finally {
    hub.close();
  }
};

test('v2.0.0 report-html: options — days 1–90 (default 30), workspace ≤ 128 printable chars, "all" → every workspace', () => {
  assert.deepEqual(normalizeReportHtmlOptions(), { days: 30, workspace: null });
  assert.deepEqual(normalizeReportHtmlOptions({ days: '7', workspace: ' alpha ' }), { days: 7, workspace: 'alpha' });
  assert.equal(normalizeReportHtmlOptions({ days: 90 }).days, 90);
  assert.equal(normalizeReportHtmlOptions({ workspace: 'ALL' }).workspace, null);
  for (const bad of [0, 91, -1, 1.5, '1e1', 'x', true]) expect400(() => normalizeReportHtmlOptions({ days: bad }), /days must be a whole number between 1 and 90/);
  expect400(() => normalizeReportHtmlOptions({ workspace: 'w'.repeat(129) }), /128 characters or fewer/);
  expect400(() => normalizeReportHtmlOptions({ workspace: 'a\nb' }), /printable characters only/);
  expect400(() => normalizeReportHtmlOptions({ workspace: 5 }), /must be a string/);
});

test('v2.0.0 report-html: single self-contained document — savings, pace, compare, digest and audit sections; meta CSP with style hash', () => {
  const doc = buildReport();
  assert.match(doc, /^<!DOCTYPE html>\n<html lang="en">/);
  for (const id of ['savings', 'pace', 'compare', 'digest', 'audit']) assert.match(doc, new RegExp(`<section id="${id}">`), id);
  assert.match(doc, /<h1>AgentRelay Executive Report<\/h1>/);
  assert.ok(doc.includes(`AgentRelay v${APP_VERSION}`));
  const styles = [...doc.matchAll(/<style>([\s\S]*?)<\/style>/g)];
  assert.equal(styles.length, 1, 'exactly one embedded <style> block');
  const hash = `sha256-${crypto.createHash('sha256').update(styles[0][1], 'utf8').digest('base64')}`;
  assert.equal(hash, REPORT_HTML_STYLE_HASH);
  assert.equal(styles[0][1], REPORT_HTML_CSS);
  const csp = doc.match(/<meta http-equiv="Content-Security-Policy" content="([^"]+)">/)[1];
  assert.match(csp, /^default-src 'none'; /);
  assert.ok(csp.includes(`style-src '${hash}'`));
  assert.match(csp, /script-src 'none'/);
  assert.doesNotMatch(csp, /unsafe-inline|https?:|frame-ancestors/);
  assert.match(doc, /@media \(prefers-color-scheme: dark\)/);
  assert.match(doc, /@media print/);
});

test('v2.0.0 report-html: zero JS, zero forms, zero inline handlers / styles, zero external resources or URLs', () => {
  const doc = buildReport();
  assert.doesNotMatch(doc, /<script\b/i);
  assert.doesNotMatch(doc, /<form\b/i);
  assert.doesNotMatch(doc, /<(link|img|iframe|object|embed|video|audio|source|base|svg|frame)\b/i);
  assert.doesNotMatch(doc, /\b[a-z][a-z0-9+.-]*:\/\//i, 'zero URLs (every scheme://… is defanged)');
  assert.doesNotMatch(doc, /url\(|@import|@font-face/i);
  const tags = [...doc.matchAll(/<([a-zA-Z][a-zA-Z0-9]*)\b([^>]*)>/g)];
  assert.ok(tags.length > 50);
  const ALLOWED_TAGS = new Set(['html', 'head', 'meta', 'title', 'style', 'body', 'main', 'header', 'h1', 'h2', 'h3', 'p', 'section', 'div', 'table', 'caption', 'thead', 'tbody', 'tr', 'th', 'td', 'span', 'ul', 'li', 'footer']);
  const ALLOWED_ATTRS = new Set(['lang', 'charset', 'http-equiv', 'content', 'name', 'id', 'class', 'scope', 'colspan']);
  for (const [, tag, attrs] of tags) {
    assert.ok(ALLOWED_TAGS.has(tag.toLowerCase()), `tag <${tag}> allowed`);
    for (const [, name] of attrs.matchAll(/\s([a-zA-Z-]+)="[^"]*"/g)) assert.ok(ALLOWED_ATTRS.has(name.toLowerCase()), `attribute ${name} on <${tag}> allowed`);
    assert.equal(attrs.replace(/\s([a-zA-Z-]+)="[^"]*"/g, '').trim(), '', `<${tag}> has only quoted, allow-listed attributes`);
  }
});

test('v2.0.0 report-html: hostile workspace / provider / model names are HTML-escaped; no tag injection', () => {
  const doc = buildReport();
  assert.ok(doc.includes('&lt;img src=x onerror=alert(1)&gt;'), 'hostile workspace shown as text');
  assert.ok(doc.includes('&quot;&gt;&lt;script&gt;alert(2)&lt;/script&gt;'), 'hostile model shown as text');
  assert.ok(doc.includes('&lt;b&gt;prov&lt;/b&gt;'));
  assert.doesNotMatch(doc, /<img|<script|<b>/i);
  const evil = buildReport({ workspace: '</title><script>alert(9)</script>' });
  assert.doesNotMatch(evil, /<\/title><script/);
  assert.ok(evil.includes('&lt;/title&gt;&lt;script&gt;alert(9)&lt;/script&gt;'));
});

test('v2.0.0 report-html: zero secret leakage — planted keys, tokens, passwords, webhook path / query and endpoint keys', () => {
  const doc = buildReport();
  assertNoSecrets(doc, 'HTML report');
  assert.ok(doc.includes('[REDACTED]'), 'secret-shaped workspace names are redacted');
  assert.ok(doc.includes('https[:]//hooks.example.com/***'), 'the masked webhook host is defanged, never a live URL');
});

test('v2.0.0 report-html: escHtml / defangUrls — escape all HTML-significant characters, scrub secrets, defang every scheme', () => {
  assert.equal(escHtml(`<a href="x">'&\`</a>`), '&lt;a href=&quot;x&quot;&gt;&#39;&amp;&#96;&lt;/a&gt;');
  assert.equal(defangUrls('see https://a.example/x and ftp://b and HTTP://C'), 'see https[:]//a.example/x and ftp[:]//b and HTTP[:]//C');
  assert.equal(escHtml(`key ${OR_KEY}`), 'key [REDACTED]');
  assert.equal(escHtml(null), '');
  assert.equal(escHtml(42), '42');
});

test('v2.0.0 report-html: deterministic for a fixed clock; workspace filter scopes pace / compare / digest', () => {
  assert.equal(buildReport(), buildReport(), 'byte-identical');
  const scoped = buildReport({ workspace: 'alpha', days: 14 });
  assert.match(scoped, /<title>AgentRelay Executive Report · 14d · workspace &quot;alpha&quot;<\/title>/);
  const compare = scoped.slice(scoped.indexOf('<section id="compare">'), scoped.indexOf('<section id="digest">'));
  assert.ok(compare.includes('qwen3.5-9b'));
  assert.ok(!compare.includes('&lt;b&gt;prov'), 'other workspaces are excluded from the compare matrix');
  assert.throws(() => buildHtmlReport(null), /requires an AgentRelay hub/);
});

test('v2.0.0 report-html: read-only and zero network calls', () => {
  const hub = reportHub();
  const realFetch = globalThis.fetch;
  const realRequest = http.request;
  let calls = 0;
  globalThis.fetch = async () => { calls += 1; throw new Error('network disabled'); };
  http.request = (...args) => { calls += 1; return realRequest(...args); };
  try {
    const version = hub.getStateVersion();
    const rows = hub.getLedgerCompareRows({ days: 30, limit: 1000 }).rows.length;
    buildHtmlReport(hub, { appVersion: APP_VERSION });
    assert.equal(hub.getStateVersion(), version);
    assert.equal(hub.getLedgerCompareRows({ days: 30, limit: 1000 }).rows.length, rows);
    assert.equal(calls, 0);
  } finally {
    globalThis.fetch = realFetch;
    http.request = realRequest;
    hub.close();
  }
});

/* ========================================================================= */
/* 5. REST API                                                                */
/* ========================================================================= */

async function withServer(opts, fn) {
  const hub = seededHub();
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

test('v2.0.0 REST: GET /api/bundle returns the secret-scrubbed bundle + checksum header with nosniff + no-store', async () => {
  await withServer({}, async (srv, hub) => {
    const res = await fetch(`${srv.url}/api/bundle`);
    assert.equal(res.status, 200);
    assert.match(res.headers.get('content-type'), /application\/json/);
    assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(res.headers.get('cache-control'), 'no-store');
    assert.equal(res.headers.get('content-disposition'), null);
    const text = await res.text();
    assert.equal(text, formatBundleJson(exportBundle(hub, { appVersion: APP_VERSION })), 'same bytes as the CLI / module export');
    const b = JSON.parse(text);
    assert.equal(res.headers.get('x-bundle-checksum'), `sha256=${b.checksum.value}`);
    assert.equal(verifyBundle(b).ok, true);
    assertNoSecrets(text, 'GET /api/bundle');
    const dl = await fetch(`${srv.url}/api/bundle?download=1`);
    assert.equal(dl.headers.get('content-disposition'), `attachment; filename="agentrelay-policy-bundle-${b.checksum.value.slice(0, 12)}.json"`);
    assert.equal(await dl.text(), text);
    assert.equal((await fetch(`${srv.url}/api/bundle?download=false`)).headers.get('content-disposition'), null);
  });
});

test('v2.0.0 REST: /api/bundle rejects unknown, repeated and invalid params with 400; write verbs are 404', async () => {
  assert.deepEqual(parseBundleQuery(new URLSearchParams('')), { download: false });
  assert.deepEqual(parseBundleQuery(new URLSearchParams('download=true')), { download: true });
  await withServer({}, async (srv) => {
    for (const qs of ['days=7', 'format=json', 'callback=x', 'download=yes', 'download=2', 'download=1&download=1', 'download=%3Cscript%3E', 'Download=1']) {
      const res = await fetch(`${srv.url}/api/bundle?${qs}`);
      assert.equal(res.status, 400, qs);
      assert.equal(res.headers.get('cache-control'), 'no-store');
      const body = await res.json();
      assert.match(body.error, /unknown query parameter|may only be given once|download must be one of 0, 1, true, false/, qs);
      assert.doesNotMatch(JSON.stringify(body), /<script|at .*\.mjs/i);
    }
    for (const qs of ['download=0', 'download=', 'download=true']) assert.equal((await fetch(`${srv.url}/api/bundle?${qs}`)).status, 200, qs);
    const post = await fetch(`${srv.url}/api/bundle`, { method: 'POST', headers: { 'Content-Type': 'application/json', Origin: srv.url }, body: '{}' });
    assert.equal(post.status, 404, 'read-only');
  });
});

test('v2.0.0 REST: /api/bundle requires the dashboard password and enforces the loopback Host check; password never echoed', async () => {
  await withServer({ password: PASSWORD }, async (srv) => {
    assert.equal((await fetch(`${srv.url}/api/bundle`)).status, 401);
    assert.equal((await fetch(`${srv.url}/api/bundle`, { headers: { Authorization: 'Bearer nope' } })).status, 401);
    const ok = await fetch(`${srv.url}/api/bundle`, { headers: { Authorization: `Bearer ${PASSWORD}` } });
    assert.equal(ok.status, 200);
    const text = await ok.text();
    assert.equal(JSON.parse(text).format, BUNDLE_FORMAT);
    assertNoSecrets(text, 'authenticated bundle');
    assert.equal((await rawRequest(srv, { path: '/api/bundle', host: 'attacker.example' })).status, 403);
    assert.equal((await rawRequest(srv, { path: '/api/bundle', host: 'localhost.attacker.example:80' })).status, 403);
  });
});

/* ========================================================================= */
/* 6. Dashboard card: markup, wiring, vm sandbox                              */
/* ========================================================================= */

const scriptBlocks = [...html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)].map((m) => ({ attrs: m[1] || '', body: m[2] }));
const panelScript = scriptBlocks.find((s) => /id="v200BundlePanelScript"/.test(s.attrs));
const mainScript = scriptBlocks.find((s) => s.body.includes('const CLICK_ACTIONS = {'));

function sectionHtml(id) {
  const start = html.indexOf(`<section class="sheet" id="${id}"`);
  assert.ok(start >= 0, `section #${id} exists`);
  return html.slice(start, html.indexOf('</section>', start) + '</section>'.length);
}

test('v2.0.0 UI: Policy Bundle & Checksum card — heading, Refresh / Copy JSON / Download Bundle buttons, schema, checksum, counts', () => {
  const s = sectionHtml(SECTION);
  assert.match(s, /<h2 id="v200BundleHeading">Policy Bundle &amp; Checksum<\/h2>/);
  assert.match(s, /<button type="button" class="btn-link" id="v200BundleRefreshBtn" data-action="bundle-refresh">Refresh<\/button>/);
  assert.match(s, /<button type="button" class="btn-link" id="v200BundleCopyBtn" data-action="bundle-copy" disabled>Copy JSON<\/button>/);
  assert.match(s, /<button type="button" class="btn-link accent" id="v200BundleDownloadBtn" data-action="bundle-download" disabled>Download Bundle<\/button>/);
  for (const id of ['v200BundleChecksum', 'v200BundleSchema', 'v200BundleWorkspaces', 'v200BundleTiers', 'v200BundleAgents', 'v200BundleWebhooks', 'v200BundleZdr', 'v200BundleSecretFree', 'v200BundleStatus', 'v200BundleWorkspaceList']) {
    assert.match(s, new RegExp(`id="${id}"`), id);
  }
  assert.match(s, /id="v200BundleError" role="alert"/);
  assert.ok(html.indexOf('id="v190ExplainSection"') < html.indexOf(`id="${SECTION}"`), 'card sits after the explainer card');
});

test('v2.0.0 CSP: card and page keep zero inline on*= handlers, zero style= attributes, exactly 13 <form> tags, nonce-free on disk', () => {
  assert.deepEqual(html.match(/\son[a-z]+\s*=/gi) || [], []);
  assert.deepEqual(html.match(/\sstyle\s*=\s*["'{$]/gi) || [], []);
  assert.equal((html.match(/<form\s/gi) || []).length, 13, 'no new <form> tags');
  assert.doesNotMatch(html, /\bnonce\s*=/i);
  assert.doesNotMatch(html, /fonts\.googleapis|fonts\.gstatic|unpkg\.com|cdn\.jsdelivr|cdnjs/i);
  const s = sectionHtml(SECTION);
  assert.doesNotMatch(s, /<form\b|data-submit-action|\sstyle\s*=|javascript:|https?:\/\//i);
});

test('v2.0.0 dispatcher: bundle-* actions live only in the panel script via addEventListener; every interpolation escaped', () => {
  assert.ok(panelScript, 'v200BundlePanelScript exists');
  const body = panelScript.body;
  for (const name of ['bundle-refresh', 'bundle-copy', 'bundle-download']) {
    assert.ok(body.includes(`=== '${name}'`), name);
    assert.ok(!mainScript.body.includes(`'${name}'`), `${name} not in the main dispatcher`);
  }
  assert.match(body, /document\.addEventListener\('click'/);
  assert.match(body, /fetch\('\/api\/bundle', \{ credentials: 'same-origin'/);
  assert.doesNotThrow(() => new vm.Script(body, { filename: 'index.html#v200BundlePanelScript' }));
  assert.doesNotMatch(body, /\.style\.|setAttribute\(\s*['"`](on[a-z]+|style)|\beval\(|new Function|document\.write|insertAdjacentHTML|outerHTML|https?:\/\//);
  const tpl = body.slice(body.indexOf('const markup = policies.length'), body.indexOf("$('v200BundleWorkspaceList').innerHTML"));
  const interps = [...tpl.matchAll(/\$\{([^}]+\}?)\}/g)].map((m) => m[1].trim());
  assert.ok(interps.length >= 4, `found ${interps.length}`);
  for (const expr of interps) assert.match(expr, /^esc\(/, `interpolation is escaped: ${expr}`);
  const assigns = body.split('\n').filter((l) => l.includes('.innerHTML ='));
  assert.equal(assigns.length, 1);
});

function fakeDom(fetchImpl, { clipboard } = {}) {
  const els = new Map();
  const listeners = {};
  const created = [];
  const mkEl = (id) => {
    const classes = new Set();
    return {
      id, innerHTML: '', textContent: '', className: '', disabled: false, dataset: {}, section: SECTION,
      classList: { toggle: (c, on) => (on ? classes.add(c) : classes.delete(c)), contains: (c) => classes.has(c) },
      contains: (node) => node?.section === id,
      closest() { return this; },
    };
  };
  const el = (id) => {
    if (!els.has(id)) els.set(id, mkEl(id));
    return els.get(id);
  };
  for (const id of ['v200BundleCopyBtn', 'v200BundleDownloadBtn']) el(id).disabled = true;
  const document = {
    getElementById: el,
    addEventListener: (type, fn) => (listeners[type] ||= []).push(fn),
    createElement: (tag) => {
      const node = { tag, href: '', download: '', className: '', clicked: 0, removed: false, click() { this.clicked += 1; }, remove() { this.removed = true; } };
      created.push(node);
      return node;
    },
    body: { appendChild: (n) => n },
  };
  const blobs = [];
  const URLx = { createObjectURL: (blob) => { blobs.push(blob); return `blob:test/${blobs.length}`; }, revokeObjectURL: () => {} };
  class FakeBlob { constructor(parts, opts) { this.text = parts.join(''); this.type = opts?.type; } }
  const fire = (type, target) => {
    const ev = { target, preventDefault() {} };
    for (const fn of listeners[type] || []) fn(ev);
  };
  const navigator = clipboard === undefined ? {} : { clipboard };
  return {
    els: el, fire, created, blobs,
    context: { document, fetch: fetchImpl, navigator, URL: URLx, Blob: FakeBlob, setTimeout, JSON, Number, String, Array, Object, Math, Error, Promise, console },
  };
}

const flush = () => new Promise((r) => setTimeout(r, 15));
const textResponse = (text, status = 200) => ({ ok: status >= 200 && status < 300, status, text: async () => text });

async function bootPanel(makeText = () => formatBundleJson(baseBundle()), opts = {}) {
  const calls = [];
  const dom = fakeDom(async (url, o) => {
    calls.push({ url, o });
    const r = makeText(url);
    return typeof r === 'string' ? textResponse(r) : r;
  }, opts);
  vm.runInNewContext(panelScript.body, dom.context);
  await flush();
  return { dom, calls };
}

test('v2.0.0 render: boots, fetches /api/bundle same-origin, fills schema, checksum, counts, ZDR, workspace list; enables buttons', async () => {
  const bundle = baseBundle();
  const { dom, calls } = await bootPanel();
  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, '/api/bundle');
  assert.equal(calls[0].o.credentials, 'same-origin');
  assert.equal(dom.els('v200BundleChecksum').textContent, bundle.checksum.value);
  assert.equal(dom.els('v200BundleSchema').textContent, '2.0');
  assert.equal(dom.els('v200BundleWorkspaces').textContent, '3');
  assert.equal(dom.els('v200BundleTiers').textContent, '3');
  assert.equal(dom.els('v200BundleAgents').textContent, '3');
  assert.equal(dom.els('v200BundleWebhooks').textContent, '1');
  assert.equal(dom.els('v200BundleZdr').textContent, 'ON');
  assert.equal(dom.els('v200BundleZdr').className, 'v200-flag-on');
  assert.equal(dom.els('v200BundleSecretFree').textContent, 'Secret-free');
  assert.equal(dom.els('v200BundleSecretFree').className, 'v080-pill ok');
  const list = dom.els('v200BundleWorkspaceList').innerHTML;
  assert.equal((list.match(/<li>/g) || []).length, 3);
  assert.ok(list.includes('<li><strong>&lt;img src=x onerror=alert(1)&gt;</strong> · prefer local no · require ZDR yes · cap none</li>'));
  assert.ok(list.includes('<li><strong>alpha</strong> · prefer local yes · require ZDR yes · cap $5.00</li>'));
  assert.doesNotMatch(list, /<img/);
  assert.equal(dom.els('v200BundleCopyBtn').disabled, false);
  assert.equal(dom.els('v200BundleDownloadBtn').disabled, false);
  assert.equal(dom.els(SECTION).dataset.loaded, bundle.checksum.value);
  assert.match(dom.els('v200BundleStatus').textContent, /^Bundle ready \([\d,]+ bytes\)\.$/);
  assert.equal(dom.els('v200BundleError').classList.contains('hidden'), true);
});

test('v2.0.0 actions: Copy JSON writes the exact served bytes; denied clipboard falls back; Download builds a blob link; Refresh refetches', async () => {
  const text = formatBundleJson(baseBundle());
  const copied = [];
  const { dom, calls } = await bootPanel(() => text, { clipboard: { writeText: async (t) => { copied.push(t); } } });
  dom.fire('click', { section: SECTION, dataset: { action: 'bundle-copy' }, closest() { return this; } });
  await flush();
  assert.deepEqual(copied, [text]);
  assert.match(dom.els('v200BundleStatus').textContent, /^Copied bundle JSON \(sha256 [0-9a-f]{12}…\)\.$/);
  dom.fire('click', { section: SECTION, dataset: { action: 'bundle-download' }, closest() { return this; } });
  assert.equal(dom.created.length, 1);
  const link = dom.created[0];
  assert.equal(link.tag, 'a');
  assert.equal(link.href, 'blob:test/1');
  assert.equal(link.download, `agentrelay-policy-bundle-${JSON.parse(text).checksum.value.slice(0, 12)}.json`);
  assert.equal(link.clicked, 1);
  assert.equal(link.removed, true);
  assert.equal(dom.blobs[0].text, text);
  assert.equal(dom.blobs[0].type, 'application/json');
  dom.fire('click', { section: SECTION, dataset: { action: 'bundle-refresh' }, closest() { return this; } });
  await flush();
  assert.equal(calls.length, 2);
  dom.fire('click', { section: 'elsewhere', dataset: { action: 'bundle-refresh' }, closest() { return this; } });
  dom.fire('click', { section: SECTION, dataset: { action: 'explain-run' }, closest() { return this; } });
  await flush();
  assert.equal(calls.length, 2, 'foreign events ignored');

  const denied = await bootPanel(() => text, { clipboard: { writeText: async () => { throw new Error('NotAllowedError'); } } });
  denied.dom.fire('click', { section: SECTION, dataset: { action: 'bundle-copy' }, closest() { return this; } });
  await flush();
  assert.equal(denied.dom.els('v200BundleStatus').textContent, 'Copy failed: clipboard access was denied. Use Download Bundle instead.');
  const noClip = await bootPanel(() => text);
  noClip.dom.fire('click', { section: SECTION, dataset: { action: 'bundle-copy' }, closest() { return this; } });
  await flush();
  assert.match(noClip.dom.els('v200BundleStatus').textContent, /^Copy failed/);
});

test('v2.0.0 robustness: 401 unlock hint, 500 error via textContent, non-bundle / garbage JSON rejected, buttons disabled', async () => {
  const locked = await bootPanel(() => textResponse('{"error":"Authentication required"}', 401));
  assert.equal(locked.dom.els('v200BundleStatus').textContent, 'Unlock the board to see the policy bundle.');
  assert.equal(locked.dom.els('v200BundleCopyBtn').disabled, true);
  const broken = await bootPanel(() => textResponse('{"error":"<b>boom</b>"}', 500));
  assert.equal(broken.dom.els('v200BundleError').textContent, 'Could not load the policy bundle: <b>boom</b>');
  assert.equal(broken.dom.els('v200BundleError').classList.contains('hidden'), false);
  assert.equal(broken.dom.els('v200BundleStatus').textContent, 'Policy bundle unavailable.');
  const garbage = await bootPanel(() => 'not json');
  assert.match(garbage.dom.els('v200BundleError').textContent, /response is not a policy bundle/);
  assert.equal(garbage.dom.els('v200BundleDownloadBtn').disabled, true);
  const hostile = await bootPanel(() => JSON.stringify({
    format: 'agentrelay-policy-bundle', schemaVersion: '<x>', secretFree: 'yes', checksum: { value: 'a'.repeat(64) },
    stats: { workspaceCount: '<b>', tierCount: -1, agentCount: 1.5, webhookCount: 1e9 },
    payload: { workspacePolicies: [{ workspace: '"><svg onload=alert(1)>', monthlyCapUsd: '<i>' }, null, 'x'] },
  }));
  const d = hostile.dom;
  assert.equal(d.els('v200BundleSchema').textContent, '–');
  assert.deepEqual(['v200BundleWorkspaces', 'v200BundleTiers', 'v200BundleAgents', 'v200BundleWebhooks'].map((id) => d.els(id).textContent), ['–', '–', '–', '–']);
  assert.equal(d.els('v200BundleSecretFree').textContent, 'Not verified');
  assert.equal(d.els('v200BundleZdr').textContent, '–');
  assert.equal(d.els('v200BundleWorkspaceList').innerHTML, '<li><strong>&quot;&gt;&lt;svg onload=alert(1)&gt;</strong> · prefer local no · require ZDR yes · cap none</li>');
});

test('v2.0.0 server: served dashboard carries the card; the panel script gets the fresh per-request nonce', async () => {
  await withServer({}, async (srv) => {
    const nonces = [];
    for (let i = 0; i < 2; i++) {
      const res = await fetch(`${srv.url}/`);
      const nonce = (res.headers.get('content-security-policy') || '').match(/'nonce-([^']+)'/)[1];
      nonces.push(nonce);
      const body = await res.text();
      assert.match(body, new RegExp(`<script nonce="${nonce.replace(/[+/=]/g, '\\$&')}" id="v200BundlePanelScript">`));
      assert.match(body, /id="v200BundleSection"/);
      assert.ok(body.match(/<script\b[^>]*>/g).every((t) => t.includes(`nonce="${nonce}"`)));
    }
    assert.notEqual(nonces[0], nonces[1]);
  });
});

/* ========================================================================= */
/* 7. Headless Chrome                                                         */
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
  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v200-chrome-'));
  const proc = spawn(chromePath, [
    '--headless=new', '--disable-gpu', '--no-first-run', '--no-default-browser-check', '--disable-extensions',
    '--disable-background-networking', '--disable-component-update', '--disable-sync',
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
      if (msg.method === 'Runtime.consoleAPICalled' && (msg.params.type === 'error' || msg.params.type === 'assert' || msg.params.type === 'warning')) {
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

test('v2.0.0 headless Chrome: Policy Bundle card end-to-end — zero third-party requests, console errors, CSP violations, 404s, XSS, secrets', { timeout: 90_000 }, async (t) => {
  const chromePath = findChrome();
  if (!chromePath && process.platform === 'win32') {
    t.skip('google-chrome not found on Windows runner (set CHROME_PATH); browser check is enforced on Linux');
    return;
  }
  assert.ok(chromePath, 'google-chrome is required for the airgap browser check (set CHROME_PATH)');
  await withServer({}, async (srv, hub) => {
    const expected = exportBundle(hub, { appVersion: APP_VERSION });
    await withChromePage(chromePath, `${srv.url}/`, async ({ evaluate, until, errors, responses, requests }) => {
      await until(`document.getElementById('${SECTION}').dataset.loaded === ${JSON.stringify(expected.checksum.value)}`, 'bundle card loaded');
      const snap = await evaluate(`({
        checksum: document.getElementById('v200BundleChecksum').textContent,
        schema: document.getElementById('v200BundleSchema').textContent,
        workspaces: document.getElementById('v200BundleWorkspaces').textContent,
        webhooks: document.getElementById('v200BundleWebhooks').textContent,
        items: [...document.querySelectorAll('#v200BundleWorkspaceList li strong')].map((s) => s.textContent),
        copyDisabled: document.getElementById('v200BundleCopyBtn').disabled,
        text: document.getElementById('${SECTION}').textContent,
        injected: document.querySelectorAll('#${SECTION} img, #${SECTION} script, #${SECTION} iframe, #${SECTION} svg').length,
      })`);
      assert.equal(snap.checksum, expected.checksum.value);
      assert.equal(snap.schema, '2.0');
      assert.equal(snap.workspaces, '3');
      assert.equal(snap.webhooks, '1');
      assert.ok(snap.items.includes(EVIL_WS), 'hostile workspace rendered as text');
      assert.equal(snap.injected, 0);
      assert.equal(snap.copyDisabled, false);
      assertNoSecrets(snap.text, 'rendered bundle card');

      // Download: capture the synthetic anchor click instead of writing a file.
      await evaluate(`(() => { window.__downloads = []; const orig = HTMLAnchorElement.prototype.click;
        HTMLAnchorElement.prototype.click = function () { if (this.download) { window.__downloads.push({ name: this.download, href: this.href }); return; } return orig.call(this); }; })()`);
      await evaluate(`document.getElementById('v200BundleDownloadBtn').click()`);
      const downloads = await until(`window.__downloads.length ? window.__downloads : null`, 'download captured');
      assert.equal(downloads[0].name, `agentrelay-policy-bundle-${expected.checksum.value.slice(0, 12)}.json`);
      assert.match(downloads[0].href, /^blob:/);
      await evaluate(`document.getElementById('v200BundleCopyBtn').click()`);
      await until(`/^(Copied bundle JSON|Copy failed)/.test(document.getElementById('v200BundleStatus').textContent)`, 'copy status');
      const before = requests.filter((u) => u.endsWith('/api/bundle')).length;
      await evaluate(`document.getElementById('v200BundleRefreshBtn').click()`);
      await waitFor(() => requests.filter((u) => u.endsWith('/api/bundle')).length > before, 10_000, 'refresh request');
      const served = await evaluate(`fetch('/api/bundle', { credentials: 'same-origin' }).then((r) => r.text())`);
      assertNoSecrets(served, 'in-page /api/bundle');

      await new Promise((r) => setTimeout(r, 500));
      const origin = new URL(srv.url).origin;
      const thirdParty = requests.filter((u) => !u.startsWith(`${origin}/`) && !/^(data|blob|about):/.test(u));
      assert.deepEqual(thirdParty, [], 'zero outbound third-party network requests');
      assert.ok(!responses.some((r) => r.status === 404), `zero 404s: ${JSON.stringify(responses.filter((r) => r.status >= 400))}`);
      assert.deepEqual(errors.filter((e) => !/^console\.warning/.test(e)), [], 'zero console errors / exceptions / network errors');
      assert.deepEqual(await evaluate('window.__cspViolations'), [], 'zero securitypolicyviolation events');
      assert.equal(await evaluate('window.__xss'), 0);
      assert.equal(await evaluate(`[...document.scripts].every((s) => s.nonce && s.nonce.length > 0)`), true);
      assert.equal(await evaluate(`[...document.querySelectorAll('*')].filter((el) => [...el.attributes].some((a) => /^on/i.test(a.name))).length`), 0);
      assert.equal(await evaluate(`document.querySelectorAll('#${SECTION} [style], #${SECTION} form').length`), 0);
      assert.equal(await evaluate(`[...document.styleSheets].every((s) => !s.href || s.href.startsWith(location.origin))`), true);
    });
  });
});

test('v2.0.0 headless Chrome: airgapped HTML report renders with zero requests beyond the file, zero CSP violations, zero scripts', { timeout: 90_000 }, async (t) => {
  const chromePath = findChrome();
  if (!chromePath && process.platform === 'win32') {
    t.skip('google-chrome not found on Windows runner (set CHROME_PATH); browser check is enforced on Linux');
    return;
  }
  assert.ok(chromePath, 'google-chrome is required for the airgap browser check (set CHROME_PATH)');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v200-report-'));
  try {
    const file = path.join(dir, 'report.html');
    fs.writeFileSync(file, buildReport());
    const fileUrl = pathToFileURL(file).href;
    await withChromePage(chromePath, fileUrl, async ({ evaluate, errors, responses, requests }) => {
      await new Promise((r) => setTimeout(r, 500));
      const state = await evaluate(`({
        title: document.title,
        sections: [...document.querySelectorAll('section')].map((s) => s.id),
        scripts: document.scripts.length,
        forms: document.forms.length,
        styled: getComputedStyle(document.body).fontFamily,
        tableCount: document.querySelectorAll('table').length,
        injected: document.querySelectorAll('img, script, iframe, svg, link, object, embed').length,
        handlers: [...document.querySelectorAll('*')].filter((el) => [...el.attributes].some((a) => /^on/i.test(a.name) || a.name === 'style')).length,
        text: document.body.textContent,
      })`);
      assert.match(state.title, /^AgentRelay Executive Report/);
      assert.deepEqual(state.sections, ['savings', 'pace', 'compare', 'digest', 'audit']);
      assert.equal(state.scripts, 0);
      assert.equal(state.forms, 0);
      assert.match(state.styled, /system-ui/, 'the hashed <style> block was applied (not blocked by the CSP)');
      assert.ok(state.tableCount >= 5);
      assert.equal(state.injected, 0);
      assert.equal(state.handlers, 0);
      assert.ok(state.text.includes(EVIL_WS), 'hostile name shown as inert text');
      assertNoSecrets(state.text, 'rendered HTML report');
      assert.deepEqual(requests.filter((u) => u !== fileUrl && !/^(data|about):/.test(u)), [], 'zero requests besides the report file');
      assert.ok(!responses.some((r) => r.status >= 400));
      assert.deepEqual(errors, [], 'zero console errors / warnings / CSP reports');
      assert.deepEqual(await evaluate('window.__cspViolations'), []);
      assert.equal(await evaluate('window.__xss'), 0);
    });
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

/* ========================================================================= */
/* 8. Release                                                                 */
/* ========================================================================= */

test('v2.0.0 release: version >= 2.0.0 everywhere, zero runtime dependencies, README + CHANGELOG document the milestone', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  assert.ok(Number(pkg.version.split('.')[0]) >= 2, `version ${pkg.version} is at least 2.0.0`);
  assert.equal(APP_VERSION, pkg.version);
  assert.deepEqual(pkg.dependencies ?? {}, {});
  assert.deepEqual(pkg.devDependencies ?? {}, {});
  const hub = createHub({ dbPath: ':memory:' });
  try {
    assert.equal(handleMcpRequest(hub, { jsonrpc: '2.0', id: 1, method: 'initialize', params: {} }).result.serverInfo.version, pkg.version);
  } finally {
    hub.close();
  }
  const readme = fs.readFileSync(path.join(ROOT, 'README.md'), 'utf8');
  assert.match(readme, /## What's new in v2\.0\.0/);
  for (const s of ['agentrelay bundle export', 'agentrelay bundle diff', 'agentrelay report-html', 'GET /api/bundle', '--strict']) assert.ok(readme.includes(s), s);
  const changelog = fs.readFileSync(path.join(ROOT, 'CHANGELOG.md'), 'utf8');
  assert.match(changelog, /## \[2\.0\.0\]/);
  assert.ok(changelog.indexOf('[2.0.0]') < changelog.indexOf('[1.9.0]'));
});
