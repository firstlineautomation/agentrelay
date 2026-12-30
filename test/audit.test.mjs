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
  AUDIT_CHECK_IDS,
  AUDIT_FORMAT,
  AUDIT_POINTS,
  buildPostureAudit,
  computePostureAudit,
  detectSecretKind,
  formatAuditCsv,
  formatAuditJson,
  formatAuditMarkdown,
  gradeForScore,
  normalizeAuditOptions,
  parseAuditQuery,
  scrubSecrets,
} from '../src/audit.mjs';
import { APP_VERSION, createHub } from '../src/hub.mjs';
import { handleMcpRequest } from '../src/mcp.mjs';
import { startServer } from '../src/server.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const CLI_PATH = path.join(ROOT, 'bin', 'agentrelay.mjs');
const html = fs.readFileSync(path.join(ROOT, 'src', 'ui', 'index.html'), 'utf8');

const EVIL_WS = '<img src=x onerror=alert(1)>';
const HOUR = 3600000;
const DAY = 24 * HOUR;
const NOW = Date.parse('2026-12-20T12:00:00.000Z');
const SECTION = 'v180AuditSection';
const OR_KEY = 'sk-or-v1-0123456789abcdefABCDEF9876';
const ANT_KEY = 'sk-ant-api03-QwErTyUiOpAsDfGh1234';
const GH_KEY = 'ghp_abcdefghijklmnopqrstuvwxyz0123456789';
const AWS_KEY = 'AKIA' + 'IOSFODNN7EXAMPLE';
const SECRETS = [OR_KEY, ANT_KEY, GH_KEY, AWS_KEY];

const scriptBlocks = [...html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)].map((m) => ({ attrs: m[1] || '', body: m[2] }));
const panelScript = scriptBlocks.find((s) => /id="v180AuditPanelScript"/.test(s.attrs));
const mainScript = scriptBlocks.find((s) => s.body.includes('const CLICK_ACTIONS = {'));

function sectionHtml(id) {
  const start = html.indexOf(`<section class="sheet" id="${id}"`);
  assert.ok(start >= 0, `section #${id} exists`);
  const end = html.indexOf('</section>', start);
  return html.slice(start, end + '</section>'.length);
}

/** Assert that neither a full secret nor any 8-character slice of it appears in `text`. */
function assertNoSecrets(text, label = 'output') {
  for (const secret of SECRETS) {
    assert.ok(!text.includes(secret), `${label} must not contain a raw secret`);
    for (let i = 0; i + 8 <= secret.length; i++) {
      const slice = secret.slice(i, i + 8);
      if (/^[a-z]+$/.test(slice) || /^(sk-or-v1|sk-ant-a|ghp_abcd)/.test(slice)) continue; // generic words / prefixes only
      assert.ok(!text.includes(slice), `${label} must not echo secret characters (${i})`);
    }
  }
}

const ledgerRow = (hoursAgo, { workspace = 'alpha', tier = 'local', status = 'ok', fallback = false } = {}) => ({
  workspace, tier, status, fallback, createdAt: new Date(NOW - hoursAgo * HOUR).toISOString(),
});

function hardenedInput(overrides = {}) {
  return {
    nowMs: NOW,
    days: 7,
    appVersion: APP_VERSION,
    server: { passwordEnabled: true, host: '127.0.0.1' },
    privacy: { denyDataCollection: true, zdrTiers: ['overflow'], agentOverrides: {} },
    budget: { dailyCapUsd: 1, monthlyCapUsd: 10, alertThresholdPct: 80, autoDowngradeToLocal: true },
    agents: [
      { id: 'local-llm', name: 'LM Studio', tier: 'local', status: 'active', endpointUrl: 'http://127.0.0.1:1234', capabilities: ['summaries'] },
      { id: 'openrouter', name: 'OpenRouter', tier: 'overflow', status: 'idle' },
      { id: 'claude', name: 'Claude', tier: 'cloud', status: 'active' },
    ],
    workspacePolicies: [
      { workspace: 'alpha', requireZdr: true, preferLocal: true, monthlyCapUsd: 5, notes: 'routine drafts' },
      { workspace: 'beta', requireZdr: true, preferLocal: true, monthlyCapUsd: 5, notes: '' },
    ],
    alertWebhook: { enabled: true, url: 'https://hooks.example.com/services/T000/B000/abc' },
    rows: [
      ...Array.from({ length: 15 }, (_, i) => ledgerRow(i + 1)),
      ...Array.from({ length: 5 }, (_, i) => ledgerRow(i + 2, { workspace: 'beta', tier: 'overflow', fallback: i === 0 })),
    ],
    ...overrides,
  };
}

function misconfiguredInput() {
  return {
    nowMs: NOW,
    days: 7,
    server: { passwordEnabled: false, host: '0.0.0.0' },
    privacy: { denyDataCollection: false, zdrTiers: [], agentOverrides: { claude: false } },
    budget: { dailyCapUsd: 0, monthlyCapUsd: 0, alertThresholdPct: 100, autoDowngradeToLocal: false },
    agents: [],
    workspacePolicies: [{ workspace: 'archived', requireZdr: false, notes: `old key ${OR_KEY} do not use` }],
    alertWebhook: { enabled: true, url: 'http://10.0.0.5/hook' },
    rows: [
      ...Array.from({ length: 7 }, (_, i) => ledgerRow(i + 1, { workspace: 'alpha', tier: 'cloud' })),
      ...Array.from({ length: 3 }, (_, i) => ledgerRow(i + 1, { workspace: 'beta', tier: 'cloud', status: 'error' })),
    ],
  };
}

const audit = (input) => computePostureAudit(input);
const statusOf = (a, id) => a.checks.find((c) => c.id === id).status;
const checkOf = (a, id) => a.checks.find((c) => c.id === id);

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

/* ========================================================================= */
/* 1. Options & query validation                                              */
/* ========================================================================= */

test('v1.8.0 audit: option validation — days 1..90 (default 7) → 400 otherwise', () => {
  assert.deepEqual(normalizeAuditOptions(), { days: 7 });
  assert.deepEqual(normalizeAuditOptions({ days: '' }), { days: 7 });
  assert.deepEqual(normalizeAuditOptions({ days: '1' }), { days: 1 });
  assert.deepEqual(normalizeAuditOptions({ days: 90 }), { days: 90 });
  for (const bad of ['0', '91', '-7', '1.5', 'abc', '7d', 0, 91, 2.5, '<script>']) {
    assert.throws(() => normalizeAuditOptions({ days: bad }), (e) => e.statusCode === 400 && /between 1 and 90/.test(e.message), String(bad));
  }
});

test('v1.8.0 audit: parseAuditQuery accepts only days, once (unknown / repeated → 400)', () => {
  assert.deepEqual(parseAuditQuery(new URLSearchParams('')), { days: 7 });
  assert.deepEqual(parseAuditQuery(new URLSearchParams('days=30')), { days: 30 });
  for (const qs of ['days=7&days=8', 'workspace=a', 'format=csv', 'days=7&x=1']) {
    assert.throws(() => parseAuditQuery(new URLSearchParams(qs)), (e) => e.statusCode === 400, qs);
  }
});

/* ========================================================================= */
/* 2. Scoring                                                                 */
/* ========================================================================= */

test('v1.8.0 scoring: hardened config → 10 PASS, score 100, grade A, status PASS', () => {
  const a = audit(hardenedInput());
  assert.equal(a.format, AUDIT_FORMAT);
  assert.equal(a.schemaVersion, 1);
  assert.deepEqual(a.checks.map((c) => c.id), [...AUDIT_CHECK_IDS]);
  assert.deepEqual(a.checks.map((c) => c.number), [1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
  assert.deepEqual(a.checks.filter((c) => c.status !== 'PASS').map((c) => `${c.id}: ${c.detail}`), []);
  assert.equal(a.score, 100);
  assert.equal(a.maxScore, 100);
  assert.equal(a.grade, 'A');
  assert.equal(a.status, 'PASS');
  assert.deepEqual(a.counts, { pass: 10, warn: 0, fail: 0 });
  assert.ok(a.checks.every((c) => c.remediation === 'No action needed.'));
});

test('v1.8.0 scoring: misconfigured config → 10 FAIL, score 0, grade F, status FAIL', () => {
  const a = audit(misconfiguredInput());
  assert.deepEqual(a.checks.filter((c) => c.status !== 'FAIL').map((c) => `${c.id}: ${c.status} ${c.detail}`), []);
  assert.equal(a.score, 0);
  assert.equal(a.grade, 'F');
  assert.equal(a.status, 'FAIL');
  assert.deepEqual(a.counts, { pass: 0, warn: 0, fail: 10 });
  for (const c of a.checks) assert.ok(c.remediation.length > 20 && c.remediation !== 'No action needed.', c.id);
});

test('v1.8.0 scoring: PASS = 10, WARN = 5, FAIL = 0 and grade boundaries A90 / B80 / C70 / D60 / F', () => {
  assert.deepEqual({ ...AUDIT_POINTS }, { PASS: 10, WARN: 5, FAIL: 0 });
  assert.deepEqual([100, 90, 89, 80, 79, 70, 69, 60, 59, 0].map(gradeForScore), ['A', 'A', 'B', 'B', 'C', 'C', 'D', 'D', 'F', 'F']);
  const a = audit(hardenedInput({ server: { passwordEnabled: false, host: '127.0.0.1' } }));
  assert.equal(a.score, 95);
  assert.equal(a.grade, 'A');
  assert.equal(a.status, 'WARN');
  assert.deepEqual(a.counts, { pass: 9, warn: 1, fail: 0 });
  const b = audit(hardenedInput({ server: { passwordEnabled: false, host: '0.0.0.0' } }));
  assert.equal(b.score, 80, 'auth FAIL (0) + host FAIL (0)');
  assert.equal(b.grade, 'B');
  assert.equal(b.status, 'FAIL');
});

test('v1.8.0 scoring: deterministic — identical input → identical report; row order never matters', () => {
  const a = audit(hardenedInput());
  const b = audit(hardenedInput());
  assert.deepEqual(a, b);
  const shuffled = hardenedInput();
  shuffled.rows = [...shuffled.rows].reverse();
  shuffled.agents = [...shuffled.agents].reverse();
  assert.deepEqual(audit(shuffled), a);
  assert.equal(a.generatedAt, '2026-12-20T12:00:00.000Z');
  assert.equal(a.since, '2026-12-13T12:00:00.000Z');
});

/* ========================================================================= */
/* 3. Individual checks                                                       */
/* ========================================================================= */

test('v1.8.0 check 1+2: dashboard auth and Host / DNS-rebinding posture matrix', () => {
  const cases = [
    [{ passwordEnabled: true, host: '127.0.0.1' }, 'PASS', 'PASS'],
    [{ passwordEnabled: false, host: 'localhost' }, 'WARN', 'PASS'],
    [{ passwordEnabled: false, host: '::1' }, 'WARN', 'PASS'],
    [{ passwordEnabled: true, host: '0.0.0.0' }, 'PASS', 'WARN'],
    [{ passwordEnabled: false, host: '192.168.1.20' }, 'FAIL', 'FAIL'],
  ];
  for (const [server, auth, hostGuard] of cases) {
    const a = audit(hardenedInput({ server }));
    assert.equal(statusOf(a, 'dashboard_auth'), auth, JSON.stringify(server));
    assert.equal(statusOf(a, 'host_protection'), hostGuard, JSON.stringify(server));
  }
});

test('v1.8.0 check 3: local Tier 1 — traffic or online agent PASS; offline / unused WARN; absent FAIL', () => {
  const offline = hardenedInput();
  offline.agents = offline.agents.map((a) => (a.tier === 'local' ? { ...a, status: 'offline' } : a));
  offline.rows = offline.rows.filter((r) => r.tier !== 'local');
  assert.equal(statusOf(audit(offline), 'local_tier1'), 'WARN');
  const idle = hardenedInput({ rows: [] });
  assert.equal(statusOf(audit(idle), 'local_tier1'), 'PASS', 'online local AI, no traffic yet');
  const unused = hardenedInput();
  unused.rows = unused.rows.filter((r) => r.tier !== 'local');
  assert.equal(statusOf(audit(unused), 'local_tier1'), 'WARN', 'online but every request paid');
  const none = hardenedInput();
  none.agents = none.agents.filter((a) => a.tier !== 'local');
  none.rows = none.rows.filter((r) => r.tier !== 'local');
  assert.equal(statusOf(audit(none), 'local_tier1'), 'FAIL');
  const trafficOnly = hardenedInput();
  trafficOnly.agents = trafficOnly.agents.filter((a) => a.tier !== 'local');
  assert.equal(statusOf(audit(trafficOnly), 'local_tier1'), 'PASS', 'local traffic in the ledger proves an active Tier 1');
});

test('v1.8.0 check 4: ZDR — guard off FAIL; allow override / relaxed workspace / unmarked overflow WARN', () => {
  assert.equal(statusOf(audit(hardenedInput({ privacy: { denyDataCollection: false, zdrTiers: ['overflow'] } })), 'zdr_privacy'), 'FAIL');
  const override = audit(hardenedInput({ privacy: { denyDataCollection: true, zdrTiers: ['overflow'], agentOverrides: { claude: false, x: true } } }));
  assert.equal(statusOf(override, 'zdr_privacy'), 'WARN');
  assert.equal(checkOf(override, 'zdr_privacy').evidence.allowOverrides, 1);
  assert.equal(statusOf(audit(hardenedInput({ privacy: { denyDataCollection: true, zdrTiers: ['cloud'] } })), 'zdr_privacy'), 'WARN');
  const relaxed = hardenedInput();
  relaxed.workspacePolicies[1] = { ...relaxed.workspacePolicies[1], requireZdr: false };
  const r = audit(relaxed);
  assert.equal(statusOf(r, 'zdr_privacy'), 'WARN');
  assert.deepEqual(checkOf(r, 'zdr_privacy').evidence.workspacesNotRequiringZdr, ['beta']);
});

test('v1.8.0 check 5: budget — no caps FAIL; daily > monthly, odd alert %, auto-downgrade OFF, one cap WARN', () => {
  const b = (budget) => statusOf(audit(hardenedInput({ budget: { dailyCapUsd: 1, monthlyCapUsd: 10, alertThresholdPct: 80, autoDowngradeToLocal: true, ...budget } })), 'budget_guardrails');
  assert.equal(b({}), 'PASS');
  assert.equal(b({ dailyCapUsd: 0, monthlyCapUsd: 0 }), 'FAIL');
  assert.equal(b({ dailyCapUsd: 'x', monthlyCapUsd: -5 }), 'FAIL', 'garbage caps count as none');
  assert.equal(b({ autoDowngradeToLocal: false }), 'WARN');
  assert.equal(b({ dailyCapUsd: 20 }), 'WARN', 'daily above monthly');
  assert.equal(b({ alertThresholdPct: 100 }), 'WARN');
  assert.equal(b({ alertThresholdPct: 0 }), 'WARN');
  assert.equal(b({ monthlyCapUsd: 0 }), 'WARN', 'one cap only');
  const detail = checkOf(audit(hardenedInput({ budget: { dailyCapUsd: 0, monthlyCapUsd: 0 } })), 'budget_guardrails').detail;
  assert.match(detail, /Daily cap none, monthly cap none/);
});

test('v1.8.0 check 6: failover — online overflow PASS; cloud-only / offline WARN; none FAIL', () => {
  const f = (agents) => statusOf(audit(hardenedInput({ agents })), 'failover_redundancy');
  const local = { id: 'l', tier: 'local', status: 'active' };
  assert.equal(f([local, { id: 'o', tier: 'overflow', status: 'idle' }]), 'PASS');
  assert.equal(f([local, { id: 'c', tier: 'cloud', status: 'active' }]), 'WARN');
  assert.equal(f([local, { id: 'o', tier: 'overflow', status: 'offline' }]), 'WARN');
  assert.equal(f([local]), 'FAIL');
  assert.equal(f([]), 'FAIL');
  assert.equal(f([local, { id: 'o', routingTier: 'overflow', status: 'blocked' }]), 'PASS', 'routingTier is honoured; blocked still counts as reachable');
});

test('v1.8.0 check 7: webhook SSRF / HTTPS — public https PASS; loopback http / internal names WARN; private, metadata, plaintext, creds FAIL', () => {
  const w = (url, enabled = true) => statusOf(audit(hardenedInput({ alertWebhook: { enabled, url } })), 'webhook_ssrf');
  assert.equal(w(''), 'PASS', 'no webhook, no surface');
  assert.equal(w('https://hooks.slack.com/services/T/B/x'), 'PASS');
  assert.equal(w('https://hooks.example.com/x', false), 'PASS');
  assert.equal(w('http://127.0.0.1:9999/hook'), 'WARN');
  assert.equal(w('https://alerts.corp.internal/hook'), 'WARN');
  assert.equal(w('https://webhookhost/hook'), 'WARN', 'single-label host');
  for (const bad of [
    'http://hooks.example.com/x', 'https://10.1.2.3/x', 'https://172.20.0.1/x', 'https://192.168.1.50/x', 'https://100.64.1.1/x',
    'https://[fd00::1]/x', 'https://169.254.169.254/latest', 'https://metadata.google.internal/x', 'https://user:pw@hooks.example.com/x',
    'ftp://hooks.example.com/x', 'https://[::ffff:10.0.0.1]/x', 'not a url',
  ]) {
    assert.equal(w(bad), 'FAIL', bad);
  }
});

test('v1.8.0 check 7: webhook evidence is masked to scheme + host; path tokens and credentials are never echoed', () => {
  const a = audit(hardenedInput({ alertWebhook: { enabled: true, url: 'https://hooks.example.com/services/T0SECRETPATH/B0/xyzzy' } }));
  const c = checkOf(a, 'webhook_ssrf');
  assert.equal(c.evidence.target, 'https://hooks.example.com/***');
  const out = JSON.stringify(a);
  assert.ok(!out.includes('T0SECRETPATH') && !out.includes('xyzzy'));
  const creds = JSON.stringify(audit(hardenedInput({ alertWebhook: { enabled: true, url: 'https://admin:hunter2pw@hooks.example.com/x' } })));
  assert.ok(!creds.includes('hunter2pw') && !creds.includes('admin:'));
});

test('v1.8.0 check 8: workspace policy coverage — all covered PASS; partial WARN; none FAIL; idle PASS', () => {
  const partial = hardenedInput();
  partial.workspacePolicies = partial.workspacePolicies.slice(0, 1);
  const p = audit(partial);
  assert.equal(statusOf(p, 'workspace_policy_coverage'), 'WARN');
  assert.deepEqual(checkOf(p, 'workspace_policy_coverage').evidence.uncoveredWorkspaces, ['beta']);
  assert.match(checkOf(p, 'workspace_policy_coverage').detail, /1 of 2 active workspace\(s\).*"beta"/);
  assert.equal(statusOf(audit(hardenedInput({ workspacePolicies: [] })), 'workspace_policy_coverage'), 'FAIL');
  assert.equal(statusOf(audit(hardenedInput({ rows: [] })), 'workspace_policy_coverage'), 'PASS');
  const many = hardenedInput({ workspacePolicies: [], rows: Array.from({ length: 14 }, (_, i) => ledgerRow(1, { workspace: `ws${String(i).padStart(2, '0')}` })) });
  const m = checkOf(audit(many), 'workspace_policy_coverage');
  assert.match(m.detail, /and 4 more\.$/);
  assert.equal(m.evidence.uncoveredWorkspaces.length, 10);
});

test('v1.8.0 check 9: secret hygiene detects API-key-shaped strings in notes, names, AI metadata and URLs', () => {
  const leaky = hardenedInput();
  leaky.workspacePolicies[0] = { ...leaky.workspacePolicies[0], notes: `use ${OR_KEY} for alpha` };
  leaky.agents = [
    { ...leaky.agents[0], currentTask: `deploy with ${GH_KEY}`, endpointUrl: 'http://127.0.0.1:1234/v1?api_key=plainvalue123' },
    { ...leaky.agents[1], name: `bot ${ANT_KEY}` },
    { ...leaky.agents[2], capabilities: ['review', AWS_KEY] },
  ];
  const a = audit(leaky);
  const c = checkOf(a, 'secret_hygiene');
  assert.equal(c.status, 'FAIL');
  assert.equal(c.evidence.findingCount, 5);
  const kinds = c.evidence.findings.map((f) => f.kind).sort();
  assert.deepEqual(kinds, ['anthropic-api-key', 'aws-access-key', 'credential-in-url', 'github-token', 'openrouter-api-key']);
  assert.ok(c.evidence.findings.every((f) => f.masked === '[REDACTED]'));
  assert.ok(c.evidence.findings.some((f) => f.location === 'workspace policy "alpha" notes'));
  assert.ok(c.evidence.findings.some((f) => f.location === 'AI "local-llm" endpointUrl' && f.kind === 'credential-in-url'));
  assert.match(c.remediation, /Rotate/);
});

test('v1.8.0 check 9: findings never echo secret characters — in JSON, Markdown and CSV', () => {
  const leaky = misconfiguredInput();
  leaky.agents = [{ id: `agent-${GH_KEY}`, name: ANT_KEY, tier: 'cloud', status: 'offline', endpointUrl: `https://x.example.com/?token=${AWS_KEY}` }];
  leaky.rows.push(ledgerRow(1, { workspace: `team ${OR_KEY}` }));
  const a = audit(leaky);
  assert.equal(statusOf(a, 'secret_hygiene'), 'FAIL');
  for (const [label, text] of [['json', formatAuditJson(a)], ['markdown', formatAuditMarkdown(a)], ['csv', formatAuditCsv(a)]]) {
    assertNoSecrets(text, label);
    assert.match(text, /\\?\[REDACTED\\?\]/, `${label} shows the masked marker`);
  }
  assert.ok(a.telemetry.workspaces.includes('team [REDACTED]'), 'workspace names carrying a key are redacted in telemetry');
});

test('v1.8.0 check 9: no false positives for ordinary words ("task-runner-helper-01", "desk-assistant-backend")', () => {
  const clean = hardenedInput();
  clean.agents = clean.agents.map((a) => ({ ...a, name: 'task-runner-helper-01', currentTask: 'desk-assistant-backend refactor' }));
  assert.equal(statusOf(audit(clean), 'secret_hygiene'), 'PASS');
  assert.equal(detectSecretKind('task-runner-helper-01-xyz'), null);
  assert.equal(detectSecretKind(`x ${OR_KEY}`), 'openrouter-api-key');
  assert.equal(detectSecretKind('Authorization: Bearer abcdefgh12345678'), 'bearer-token');
  assert.equal(detectSecretKind(42), null);
  assert.equal(scrubSecrets(`a ${OR_KEY} b ${AWS_KEY}`), 'a [REDACTED] b [REDACTED]');
});

test('v1.8.0 check 10: resilience — error rate ≥ 10 % FAIL (boundary), ≥ 5 % or fallback ≥ 25 % WARN, no telemetry WARN', () => {
  const rows = (n, errors, fallbacks = 0) =>
    Array.from({ length: n }, (_, i) => ledgerRow(1, { status: i < errors ? 'error' : 'ok', fallback: i >= n - fallbacks }));
  const r = (n, e, f) => statusOf(audit(hardenedInput({ rows: rows(n, e, f) })), 'error_resilience');
  assert.equal(r(10, 1), 'FAIL', 'exactly 10 %');
  assert.equal(r(100, 9), 'WARN', '9 %');
  assert.equal(r(100, 5), 'WARN', '5 %');
  assert.equal(r(100, 4), 'PASS', '4 %');
  assert.equal(r(20, 0, 5), 'WARN', '25 % fallbacks');
  assert.equal(r(20, 0, 4), 'PASS', '20 % fallbacks');
  assert.equal(statusOf(audit(hardenedInput({ rows: [] })), 'error_resilience'), 'WARN');
  const c = checkOf(audit(hardenedInput({ rows: rows(10, 1) })), 'error_resilience');
  assert.match(c.detail, /1 error\(s\) and 0 fallback\(s\) in 10 request\(s\) over the last 7 days \(10\.00% errors/);
});

test('v1.8.0 telemetry: only rows inside the rolling window count (older / future / unparsable ignored)', () => {
  const rows = [
    ledgerRow(1),
    ledgerRow(7 * 24 - 1, { status: 'error' }),
    ledgerRow(7 * 24 + 1, { status: 'error' }),
    { ...ledgerRow(1), createdAt: new Date(NOW + HOUR).toISOString() },
    { ...ledgerRow(1), createdAt: 'yesterday-ish' },
    null,
  ];
  const a = audit(hardenedInput({ rows }));
  assert.equal(a.telemetry.requests, 2);
  assert.equal(a.telemetry.errors, 1);
  const wide = audit(hardenedInput({ rows, days: 30 }));
  assert.equal(wide.telemetry.requests, 3);
  assert.equal(wide.days, 30);
});

test('v1.8.0 robustness: garbage config inputs never throw and fall back to safe interpretations', () => {
  const a = computePostureAudit({ nowMs: NOW, server: null, privacy: 'x', budget: [], agents: [null, 1, 'x'], workspacePolicies: 'nope', alertWebhook: 5, rows: 'bad' });
  assert.equal(a.checks.length, 10);
  assert.equal(statusOf(a, 'zdr_privacy'), 'WARN', 'missing privacy defaults to guard ON but overflow unmarked');
  assert.equal(statusOf(a, 'budget_guardrails'), 'FAIL');
  assert.equal(statusOf(a, 'webhook_ssrf'), 'PASS');
  assert.equal(typeof computePostureAudit().score, 'number');
});

/* ========================================================================= */
/* 4. Renderers                                                               */
/* ========================================================================= */

test('v1.8.0 Markdown: grade, score, counts, 10-row check table, remediation; hostile names escaped', () => {
  const input = misconfiguredInput();
  input.rows.push(ledgerRow(1, { workspace: EVIL_WS, tier: 'cloud' }));
  const text = formatAuditMarkdown(audit(input));
  assert.match(text, /^# AgentRelay Security & Policy Posture Audit\n/);
  assert.match(text, /- \*\*Grade:\*\* F · \*\*Score:\*\* 0\/100 · \*\*Status:\*\* FAIL/);
  assert.match(text, /- \*\*Checks:\*\* 0 PASS · 0 WARN · 10 FAIL/);
  assert.equal((text.match(/^\| \d+ \| /gm) || []).length, 10);
  assert.equal((text.match(/^- \*\*FAIL · /gm) || []).length, 10);
  assert.doesNotMatch(text, /(^|[^\\])<img/, 'raw markup escaped');
  assert.ok(text.includes('\\<img src=x onerror=alert(1)\\>'));
  const ok = formatAuditMarkdown(audit(hardenedInput()));
  assert.match(ok, /_All checks pass\. No action needed\._/);
});

test('v1.8.0 JSON: renderer round-trips the full report', () => {
  const a = audit(hardenedInput());
  const text = formatAuditJson(a);
  assert.ok(text.endsWith('}\n'));
  assert.deepEqual(JSON.parse(text), a);
});

test('v1.8.0 CSV: RFC 4180, one summary + 10 check rows, numbers bare, every row has every column', () => {
  const csv = formatAuditCsv(audit(hardenedInput()));
  assert.ok(csv.endsWith('\r\n'));
  const rows = parseCsv(csv);
  assert.deepEqual(rows[0], ['section', 'number', 'id', 'title', 'status', 'points', 'max_points', 'detail', 'remediation']);
  assert.equal(rows.length, 12);
  assert.ok(rows.every((r) => r.length === 9));
  assert.deepEqual(rows[1].slice(0, 7), ['summary', '', 'posture', 'grade A', 'PASS', '100', '100']);
  assert.deepEqual(rows.slice(2).map((r) => r[2]), [...AUDIT_CHECK_IDS]);
  assert.match(csv, /\r\n"check",1,"dashboard_auth","Dashboard authentication","PASS",10,10,/);
});

test('v1.8.0 CSV: formula triggers (=, +, -, @, TAB, CR) in workspace names are neutralized in every text cell', () => {
  const input = misconfiguredInput();
  input.rows = ['=HYPERLINK("http://evil.example","x")', '+cmd', '-2+3', '@SUM(A1)', '\tx', '\rx'].map((w) => ledgerRow(1, { workspace: w }));
  const csv = formatAuditCsv(audit(input));
  const cells = parseCsv(csv).flat();
  for (const cell of cells) {
    if (/^-?\d+(\.\d+)?$/.test(cell) || cell === '') continue;
    assert.ok(!/^[=+\-@\t\r]/.test(cell), `cell is neutralized: ${JSON.stringify(cell.slice(0, 40))}`);
  }
  const csvSummary = formatAuditCsv({ ...audit(hardenedInput()), summary: '=1+1' });
  assert.match(csvSummary, /"'=1\+1"/);
});

/* ========================================================================= */
/* 5. Hub integration                                                         */
/* ========================================================================= */

function makeHub(dbPath = ':memory:') {
  const clock = { t: NOW };
  const hub = createHub({ dbPath, now: () => clock.t });
  return { hub, clock };
}

/** Configure a real hub into the hardened posture (plus ledger traffic). */
function hardenHub(hub, clock) {
  hub.setBudget({ dailyCapUsd: 1, monthlyCapUsd: 10, alertThresholdPct: 80, autoDowngradeToLocal: true });
  hub.setPrivacyPolicy({ denyDataCollection: true, zdrTiers: ['overflow'] });
  hub.checkIn({ agentId: 'local-llm', name: 'LM Studio', provider: 'lm-studio', tier: 'local', endpointUrl: 'http://127.0.0.1:1234' });
  hub.checkIn({ agentId: 'openrouter', name: 'OpenRouter', provider: 'openrouter', tier: 'overflow' });
  hub.setWorkspacePolicy({ workspace: 'alpha', preferLocal: true, requireZdr: true, monthlyCapUsd: 5 });
  hub.setWorkspacePolicy({ workspace: 'beta', preferLocal: true, requireZdr: true, monthlyCapUsd: 5 });
  hub.saveAlertWebhookSettings({ enabled: true, url: 'https://hooks.example.com/services/T/B/token', events: ['warning', 'exceeded'], cooldownMinutes: 60 });
  for (let i = 0; i < 6; i++) {
    clock.t = NOW - (i + 1) * HOUR;
    hub.logSavings({ workspace: 'alpha', tier: 'local', provider: 'lm-studio', inputTokensEst: 100, latencyMs: 100 });
    hub.logSavings({ workspace: 'beta', tier: 'overflow', provider: 'openrouter', actualCostUsd: 0.001, inputTokensEst: 100 });
  }
  clock.t = NOW;
}

test('v1.8.0 hub: buildPostureAudit reads a hardened hub read-only → A / 100 and leaves the DB untouched', () => {
  const { hub, clock } = makeHub();
  try {
    hardenHub(hub, clock);
    const before = hub.getStateVersion();
    const ledgerBefore = hub.checkDatabaseIntegrity().counts;
    const a = buildPostureAudit(hub, { passwordEnabled: true, host: '127.0.0.1', appVersion: APP_VERSION });
    assert.deepEqual(a.checks.filter((c) => c.status !== 'PASS').map((c) => `${c.id}: ${c.detail}`), []);
    assert.equal(a.score, 100);
    assert.equal(a.grade, 'A');
    assert.equal(a.appVersion, APP_VERSION);
    assert.equal(a.telemetry.requests, 12);
    assert.equal(hub.getStateVersion(), before, 'audit writes nothing');
    assert.deepEqual(hub.checkDatabaseIntegrity().counts, ledgerBefore);
    assert.ok(!JSON.stringify(a).includes('/services/T/B/token'), 'raw webhook URL never leaves the module');
    assert.throws(() => buildPostureAudit({}), /requires an AgentRelay hub/);
    assert.throws(() => buildPostureAudit(hub, { days: 0 }), (e) => e.statusCode === 400);
  } finally {
    hub.close();
  }
});

test('v1.8.0 hub: default (fresh) hub scores D with FAIL on local tier and failover; notes secret leak detected and masked', () => {
  const { hub } = makeHub();
  try {
    const fresh = buildPostureAudit(hub);
    assert.equal(fresh.grade, 'D');
    assert.equal(fresh.score, 65);
    assert.equal(statusOf(fresh, 'local_tier1'), 'FAIL');
    assert.equal(statusOf(fresh, 'failover_redundancy'), 'FAIL');
    assert.equal(statusOf(fresh, 'budget_guardrails'), 'WARN', 'defaults: caps set, auto-downgrade OFF');
    hub.setWorkspacePolicy({ workspace: 'alpha', notes: `temp key ${OR_KEY}` });
    const leaked = buildPostureAudit(hub);
    assert.equal(statusOf(leaked, 'secret_hygiene'), 'FAIL');
    assertNoSecrets(formatAuditJson(leaked), 'hub json');
  } finally {
    hub.close();
  }
});

/* ========================================================================= */
/* 6. CLI                                                                     */
/* ========================================================================= */

function seedCliDb(dbPath, { hardened = false } = {}) {
  const hub = createHub({ dbPath });
  try {
    if (hardened) {
      hub.setBudget({ dailyCapUsd: 1, monthlyCapUsd: 10, alertThresholdPct: 80, autoDowngradeToLocal: true });
      hub.checkIn({ agentId: 'local-llm', provider: 'lm-studio', tier: 'local' });
      hub.checkIn({ agentId: 'openrouter', provider: 'openrouter', tier: 'overflow' });
      hub.setWorkspacePolicy({ workspace: 'alpha', requireZdr: true });
      hub.logSavings({ workspace: 'alpha', tier: 'local', provider: 'lm-studio', inputTokensEst: 100 });
    } else {
      hub.setWorkspacePolicy({ workspace: 'old', notes: `key ${OR_KEY}` });
      hub.logSavings({ workspace: '=evil', tier: 'cloud', provider: 'claude', actualCostUsd: 0.2, inputTokensEst: 100, status: 'error' });
    }
  } finally {
    hub.close();
  }
}

const cliEnv = (extra = {}) => {
  const env = { ...process.env, ...extra };
  if (!('AGENTRELAY_PASSWORD' in extra)) delete env.AGENTRELAY_PASSWORD;
  return env;
};

test('v1.8.0 CLI: agentrelay audit --json / --markdown (default) / --csv / --out / --days / --host', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v180-cli-'));
  const dbPath = path.join(dir, 'relay.db');
  const run = (args, env = cliEnv()) => {
    const r = spawnSync(process.execPath, [CLI_PATH, 'audit', ...args, '--db', dbPath], { encoding: 'utf8', env });
    assert.equal(r.status, 0, `${args.join(' ')}: ${r.stderr}`);
    return r.stdout;
  };
  try {
    seedCliDb(dbPath, { hardened: true });
    const json = JSON.parse(run(['--json'], cliEnv({ AGENTRELAY_PASSWORD: 'pw-v180-cli' })));
    assert.equal(json.format, AUDIT_FORMAT);
    assert.equal(json.days, 7);
    assert.equal(json.grade, 'A');
    assert.equal(json.score, 100);
    assert.equal(statusOf(json, 'dashboard_auth'), 'PASS');
    assert.ok(!JSON.stringify(json).includes('pw-v180-cli'), 'the password is never echoed');
    const open = JSON.parse(run(['--json', '--days=30']));
    assert.equal(open.days, 30);
    assert.equal(statusOf(open, 'dashboard_auth'), 'WARN');
    const lan = JSON.parse(run(['--json', '--host', '0.0.0.0']));
    assert.equal(statusOf(lan, 'host_protection'), 'FAIL');
    const md = run(['--markdown']);
    assert.match(md, /^# AgentRelay Security & Policy Posture Audit/);
    assert.equal(run([]), md, 'Markdown is the default');
    const csv = run(['--csv']);
    assert.match(csv, /^"section","number","id","title","status","points","max_points","detail","remediation"\r\n/);
    const outFile = path.join(dir, 'audit.csv');
    assert.match(run(['--csv', '--out', outFile]), /Wrote .*audit\.csv \(grade A, score 95\/100\)/);
    assert.equal(fs.readFileSync(outFile, 'utf8'), csv);
    const help = spawnSync(process.execPath, [CLI_PATH, 'help'], { encoding: 'utf8' });
    assert.match(help.stdout, /agentrelay audit \[--days 7\] \[--host <h>\] \[--json \| --markdown \| --csv\] \[--out file\] \[--strict\]/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('v1.8.0 CLI: --strict exits 2 when any check FAILs (output still written) and 0 when none fail', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v180-strict-'));
  try {
    const bad = path.join(dir, 'bad.db');
    seedCliDb(bad);
    const r = spawnSync(process.execPath, [CLI_PATH, 'audit', '--strict', '--json', '--db', bad], { encoding: 'utf8', env: cliEnv() });
    assert.equal(r.status, 2, r.stderr);
    const report = JSON.parse(r.stdout);
    assert.ok(report.counts.fail > 0);
    assert.equal(statusOf(report, 'secret_hygiene'), 'FAIL');
    assertNoSecrets(r.stdout + r.stderr, 'strict CLI output');
    const outFile = path.join(dir, 'audit.md');
    const withOut = spawnSync(process.execPath, [CLI_PATH, 'audit', '--strict', '--out', outFile, '--db', bad], { encoding: 'utf8', env: cliEnv() });
    assert.equal(withOut.status, 2);
    assert.match(fs.readFileSync(outFile, 'utf8'), /^# AgentRelay Security/);
    const nonStrict = spawnSync(process.execPath, [CLI_PATH, 'audit', '--db', bad], { encoding: 'utf8', env: cliEnv() });
    assert.equal(nonStrict.status, 0, 'without --strict a FAIL still exits 0');

    const good = path.join(dir, 'good.db');
    seedCliDb(good, { hardened: true });
    const ok = spawnSync(process.execPath, [CLI_PATH, 'audit', '--strict', '--db', good], { encoding: 'utf8', env: cliEnv() });
    assert.equal(ok.status, 0, `WARN-only posture passes --strict: ${ok.stderr}`);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('v1.8.0 CLI: invalid, unknown and conflicting audit flags exit 1 with a clear message and nothing on stdout', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v180-cli-bad-'));
  const dbPath = path.join(dir, 'relay.db');
  try {
    const cases = [
      [['--days', '0'], /days must be a whole number between 1 and 90/],
      [['--days', '91'], /days must be/],
      [['--days', 'abc'], /days must be/],
      [['--days'], /--days must be given a value/],
      [['--json', '--csv'], /Choose only one/],
      [['--markdown', '--json'], /Choose only one/],
      [['--json=yes'], /does not take a value/],
      [['--strict=1'], /does not take a value/],
      [['--workspace', 'alpha'], /Unknown flag\(s\) for audit: --workspace/],
      [['--password', 'x'], /Unknown flag\(s\) for audit: --password/],
      [['extra'], /Unexpected argument/],
      [['--out'], /--out must be given a value/],
      [['--host', 'evil.example/path'], /--host must be a host name/],
      [['--host'], /--host must be given a value/],
    ];
    for (const [args, re] of cases) {
      const r = spawnSync(process.execPath, [CLI_PATH, 'audit', ...args, '--db', dbPath], { encoding: 'utf8', env: cliEnv() });
      assert.equal(r.status, 1, args.join(' '));
      assert.match(r.stderr, re, args.join(' '));
      assert.equal(r.stdout, '', `${args.join(' ')}: nothing on stdout`);
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

/* ========================================================================= */
/* 7. REST API                                                                */
/* ========================================================================= */

/** Server seed: hardened-ish hub, a hostile workspace with no policy, and a secret leaked in policy notes. */
function seedServerHub(hub, clock) {
  hardenHub(hub, clock);
  hub.setWorkspacePolicy({ workspace: 'legacy', notes: `migrated from ${OR_KEY}` });
  clock.t = NOW - 2 * HOUR;
  hub.logSavings({ workspace: EVIL_WS, tier: 'cloud', provider: 'claude', actualCostUsd: 0.05, inputTokensEst: 100 });
  clock.t = NOW;
}

async function withServer(opts, fn) {
  const { hub, clock } = makeHub();
  seedServerHub(hub, clock);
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

test('v1.8.0 REST: GET /api/audit returns the JSON report with nosniff + no-store, honours days, never echoes secrets', async () => {
  await withServer({}, async (srv) => {
    const res = await fetch(`${srv.url}/api/audit`);
    assert.equal(res.status, 200);
    assert.match(res.headers.get('content-type'), /application\/json/);
    assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(res.headers.get('cache-control'), 'no-store');
    const text = await res.text();
    const a = JSON.parse(text);
    assert.equal(a.format, AUDIT_FORMAT);
    assert.equal(a.days, 7);
    assert.equal(a.appVersion, APP_VERSION);
    assert.equal(statusOf(a, 'dashboard_auth'), 'WARN', 'no password on this test server');
    assert.equal(statusOf(a, 'host_protection'), 'PASS');
    assert.equal(statusOf(a, 'secret_hygiene'), 'FAIL');
    assert.equal(statusOf(a, 'workspace_policy_coverage'), 'WARN');
    assert.deepEqual(checkOf(a, 'workspace_policy_coverage').evidence.uncoveredWorkspaces, [EVIL_WS]);
    assert.equal(a.score, 80);
    assert.equal(a.grade, 'B');
    assertNoSecrets(text, 'GET /api/audit');
    assert.ok(!text.includes('/services/T/B/token'), 'raw webhook path never returned');
    const month = await (await fetch(`${srv.url}/api/audit?days=30`)).json();
    assert.equal(month.days, 30);
  });
});

test('v1.8.0 REST: /api/audit rejects out-of-bounds, malformed, unknown and repeated params with 400 (no stack, no echo)', async () => {
  await withServer({}, async (srv) => {
    const bad = ['days=0', 'days=91', 'days=abc', 'days=1.5', 'days=-7', 'days=%3Cscript%3E', 'days=7&days=14', 'workspace=a', 'format=csv', 'callback=x'];
    for (const qs of bad) {
      const res = await fetch(`${srv.url}/api/audit?${qs}`);
      assert.equal(res.status, 400, qs);
      assert.equal(res.headers.get('cache-control'), 'no-store');
      const body = await res.json();
      assert.match(body.error, /must be|may only be given once|unknown query parameter/, qs);
      assert.doesNotMatch(JSON.stringify(body), /at .*\.mjs|<script/i);
    }
    assert.equal((await fetch(`${srv.url}/api/audit?days=`)).status, 200, 'blank value → default');
    assert.equal((await fetch(`${srv.url}/api/audit?days=1`)).status, 200);
    assert.equal((await fetch(`${srv.url}/api/audit?days=90`)).status, 200);
    const post = await fetch(`${srv.url}/api/audit`, { method: 'POST', headers: { 'Content-Type': 'application/json', Origin: srv.url }, body: '{}' });
    assert.equal(post.status, 404, 'read-only: no write verbs');
  });
});

test('v1.8.0 REST: /api/audit requires auth with a password (auth check then PASSes) and enforces the loopback Host check', async () => {
  await withServer({ password: 'pw-v180-rest' }, async (srv) => {
    const locked = await fetch(`${srv.url}/api/audit`);
    assert.equal(locked.status, 401);
    assert.equal((await fetch(`${srv.url}/api/audit`, { headers: { Authorization: 'Bearer nope' } })).status, 401);
    const ok = await fetch(`${srv.url}/api/audit?days=14`, { headers: { Authorization: 'Bearer pw-v180-rest' } });
    assert.equal(ok.status, 200);
    const text = await ok.text();
    const a = JSON.parse(text);
    assert.equal(a.days, 14);
    assert.equal(statusOf(a, 'dashboard_auth'), 'PASS');
    assert.ok(!text.includes('pw-v180-rest'), 'password never echoed');
    assert.equal((await rawRequest(srv, { path: '/api/audit', host: 'attacker.example' })).status, 403);
    assert.equal((await rawRequest(srv, { path: '/api/audit', host: 'localhost.attacker.example:80' })).status, 403);
  });
});

/* ========================================================================= */
/* 8. Dashboard card: markup, CSP, delegated wiring                           */
/* ========================================================================= */

test('v1.8.0 UI: Security & Policy Posture Audit card has days control, Refresh, grade badge, score, counters and check table', () => {
  const s = sectionHtml(SECTION);
  assert.match(s, /<h2 id="v180AuditHeading">Security &amp; Policy Posture Audit<\/h2>/);
  assert.match(s, /<select id="v180AuditDays" data-change-action="audit-days">/);
  assert.match(s, /<button type="button"[^>]*id="v180AuditRefreshBtn"[^>]*data-action="audit-refresh"[^>]*>Refresh<\/button>/);
  const from = s.indexOf('id="v180AuditDays"');
  const opts = [...s.slice(from, s.indexOf('</select>', from)).matchAll(/<option value="([^"]+)"( selected)?>/g)].map((m) => [m[1], Boolean(m[2])]);
  assert.deepEqual(opts, [['1', false], ['7', true], ['14', false], ['30', false], ['90', false]]);
  for (const id of ['v180AuditGrade', 'v180AuditScore', 'v180AuditPass', 'v180AuditWarn', 'v180AuditFail', 'v180AuditMeta', 'v180AuditRows', 'v180AuditError']) {
    assert.match(s, new RegExp(`id="${id}"`), id);
  }
  const cols = [...s.matchAll(/<th scope="col"[^>]*>([^<]+)/g)].map((m) => m[1]);
  assert.deepEqual(cols, ['#', 'Check', 'Status', 'Points', 'Detail', 'Remediation']);
  assert.match(s, /id="v180AuditError" role="alert"/);
  assert.ok(html.indexOf('id="v170DigestSection"') < html.indexOf(`id="${SECTION}"`), 'card sits after the digest card');
});

test('v1.8.0 CSP: zero inline on*= handlers, zero style= attributes, zero new forms, on-disk HTML nonce-free, every interpolation escaped', () => {
  for (const chunk of [sectionHtml(SECTION), panelScript.body, html]) {
    assert.deepEqual(chunk.match(/\son[a-z]+\s*=/gi) || [], []);
    assert.deepEqual(chunk.match(/<[a-zA-Z][\w-]*\b[^<>]*?[\s"'/]on[a-z]+\s*=/g) || [], []);
    assert.doesNotMatch(chunk, /javascript:/i);
    assert.doesNotMatch(chunk, /setAttribute\(\s*['"`](on[a-z]+|style)/i);
  }
  assert.doesNotMatch(sectionHtml(SECTION), /<form\b|data-submit-action|\sstyle\s*=/);
  assert.doesNotMatch(panelScript.body, /\sstyle\s*=|\.style\./);
  assert.equal((html.match(/<form\s/gi) || []).length, 13, 'still exactly 13 <form> tags (unchanged from v1.7.0)');
  assert.equal((html.match(/\sdata-submit-action\s*=\s*"/g) || []).length, 12);
  assert.doesNotMatch(html, /\bnonce\s*=/i);
  const body = panelScript.body;
  assert.doesNotMatch(body, /\beval\(|new Function|document\.write|insertAdjacentHTML|outerHTML/);
  const tpl = body.slice(body.indexOf("$('v180AuditRows').innerHTML"), body.indexOf("const t = (d && d.telemetry)"));
  const interps = [...tpl.matchAll(/\$\{([^}]+)\}/g)].map((m) => m[1].trim());
  assert.ok(interps.length >= 9, `found ${interps.length}`);
  for (const expr of interps) assert.match(expr, /^esc\(/, `interpolation is escaped: ${expr}`);
  const assigns = body.split('\n').filter((l) => l.includes('.innerHTML ='));
  assert.equal(assigns.length, 1);
  assert.match(assigns[0], /\$\('v180AuditRows'\)\.innerHTML =/);
});

test('v1.8.0 dispatcher: audit-* actions are handled only in the panel script via addEventListener', () => {
  assert.ok(panelScript, 'v180AuditPanelScript exists');
  assert.ok(panelScript.body.includes(`=== 'audit-refresh'`));
  assert.ok(panelScript.body.includes(`=== 'audit-days'`));
  for (const name of ['audit-refresh', 'audit-days']) assert.ok(!mainScript.body.includes(`'${name}'`), `${name} not in the main dispatcher`);
  assert.match(panelScript.body, /document\.addEventListener\('click'/);
  assert.match(panelScript.body, /document\.addEventListener\('change'/);
  assert.match(panelScript.body, /fetch\(url, \{ credentials: 'same-origin'/);
  assert.doesNotThrow(() => new vm.Script(panelScript.body, { filename: 'index.html#v180AuditPanelScript' }));
});

/* ========================================================================= */
/* 9. vm sandbox: run the real panel script against a fake DOM                */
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
  el('v180AuditDays').value = '7';
  el('v180AuditDays').dataset.changeAction = 'audit-days';
  const document = { getElementById: el, addEventListener: (type, fn) => (listeners[type] ||= []).push(fn) };
  const fire = (type, target) => {
    const ev = { target };
    for (const fn of listeners[type] || []) fn(ev);
    return ev;
  };
  return { els: el, fire, context: { document, fetch: fetchImpl, URLSearchParams, JSON, Number, String, Array, Math, Error, Promise, console } };
}

const flush = () => new Promise((r) => setTimeout(r, 15));
const jsonResponse = (body, status = 200) => ({ ok: status >= 200 && status < 300, status, text: async () => JSON.stringify(body) });

async function bootPanel(makeBody = () => audit(misconfiguredInput())) {
  const calls = [];
  const dom = fakeDom(async (url, opts) => {
    calls.push({ url, opts });
    return jsonResponse(makeBody(url));
  });
  vm.runInNewContext(panelScript.body, dom.context);
  await flush();
  return { dom, calls };
}

test('v1.8.0 render: boots with days=7; grade badge, score, counters, 10 check rows and meta filled from /api/audit', async () => {
  const { dom, calls } = await bootPanel();
  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, '/api/audit?days=7');
  assert.equal(calls[0].opts.credentials, 'same-origin');
  assert.equal(dom.els('v180AuditGrade').textContent, 'F');
  assert.equal(dom.els('v180AuditGrade').className, 'v180-grade grade-f');
  assert.equal(dom.els('v180AuditScore').textContent, '0/100');
  assert.equal(dom.els('v180AuditPass').textContent, '0 PASS');
  assert.equal(dom.els('v180AuditWarn').textContent, '0 WARN');
  assert.equal(dom.els('v180AuditFail').textContent, '10 FAIL');
  const rows = dom.els('v180AuditRows').innerHTML;
  assert.equal((rows.match(/<tr /g) || []).length, 10);
  assert.ok(rows.startsWith('<tr data-check="dashboard_auth" data-status="FAIL"><td class="num">1</td><td>Dashboard authentication</td><td class="v180-status-fail">FAIL</td><td class="num">0/10</td>'), rows.slice(0, 200));
  assert.match(dom.els('v180AuditMeta').textContent, /^Posture F \(0\/100\): .* Telemetry: last 7 day\(s\) · 10 request\(s\) · 30\.00% errors/);
  assert.equal(dom.els('v180AuditError').classList.contains('hidden'), true);
  assert.equal(dom.els(SECTION).dataset.loaded, '/api/audit?days=7');
  assertNoSecrets(rows, 'rendered rows');

  const good = await bootPanel(() => audit(hardenedInput()));
  assert.equal(good.dom.els('v180AuditGrade').className, 'v180-grade grade-a');
  assert.equal(good.dom.els('v180AuditPass').textContent, '10 PASS');
});

test('v1.8.0 controls: days select rebuilds a bounded URL, refresh refetches, tampered values fall back to 7, foreign events ignored', async () => {
  const { dom, calls } = await bootPanel();
  const change = async (value) => {
    dom.els('v180AuditDays').value = value;
    dom.fire('change', dom.els('v180AuditDays'));
    await flush();
    return calls.at(-1).url;
  };
  assert.equal(await change('30'), '/api/audit?days=30');
  assert.equal(await change('1'), '/api/audit?days=1');
  assert.equal(await change('90'), '/api/audit?days=90');
  assert.equal(await change('91'), '/api/audit?days=7');
  assert.equal(await change('7&x=<script>'), '/api/audit?days=7');
  assert.equal(dom.els('v180AuditDays').value, '7');
  const n = calls.length;
  dom.fire('click', { section: SECTION, dataset: { action: 'audit-refresh' }, closest() { return this; } });
  await flush();
  assert.equal(calls.length, n + 1);
  dom.fire('click', { section: 'elsewhere', dataset: { action: 'audit-refresh' }, closest() { return this; } });
  dom.fire('change', { section: 'elsewhere', value: '30', dataset: { changeAction: 'audit-days' }, closest() { return this; } });
  dom.fire('click', { section: SECTION, dataset: { action: 'digest-refresh' }, closest() { return this; } });
  dom.fire('click', { section: SECTION, closest() { return null; } });
  await flush();
  assert.equal(calls.length, n + 1, 'events outside the card or for other actions are ignored');
});

test('v1.8.0 escaping: hostile grade / status / ids / titles / details / numbers from the API are escaped or allow-listed', async () => {
  const hostile = {
    grade: '<b>A</b>', score: '<i>', summary: '"><img src=x onerror=alert(5)>', counts: { pass: '<b>', warn: -3, fail: 1e9 },
    days: '<svg>', telemetry: { requests: '<x>', errorRatePct: 'NaN' },
    checks: [
      { id: '"><script>alert(1)</script>', number: '<b>1</b>', title: '<img src=x onerror=alert(2)>', status: '"><x>', points: 'x', maxPoints: 10,
        detail: `<iframe src=javascript:alert(3)> ${EVIL_WS}`, remediation: '<script>alert(4)</script>' },
      null,
    ],
  };
  const { dom } = await bootPanel(() => hostile);
  assert.equal(dom.els('v180AuditGrade').textContent, '–');
  assert.equal(dom.els('v180AuditGrade').className, 'v180-grade grade-none');
  assert.equal(dom.els('v180AuditScore').textContent, '0/100');
  assert.equal(dom.els('v180AuditPass').textContent, '0 PASS');
  assert.equal(dom.els('v180AuditWarn').textContent, '0 WARN');
  const rows = dom.els('v180AuditRows').innerHTML;
  assert.ok(rows.startsWith('<tr data-check="unknown" data-status="WARN"><td class="num">0</td><td>&lt;img src=x onerror=alert(2)&gt;</td><td class="v180-status-warn">WARN</td>'), rows);
  assert.ok(rows.includes('&lt;script&gt;alert(4)&lt;/script&gt;'));
  assert.equal((rows.match(/<tr /g) || []).length, 2, 'null check renders as an empty, safe row');
  assert.doesNotMatch(rows, /<(img|script|svg|iframe|b|i|x)\b/i);
  assert.match(dom.els('v180AuditMeta').textContent, /^"><img src=x onerror=alert\(5\)> Telemetry: last 0 day\(s\) · 0 request\(s\) · 0\.00% errors/);
});

test('v1.8.0 robustness: stale responses dropped; 401 unlock hint; 400 shows a textContent error; garbage JSON is safe', async () => {
  const resolvers = [];
  const dom = fakeDom((url) => new Promise((resolve) => resolvers.push({ url, resolve })));
  vm.runInNewContext(panelScript.body, dom.context);
  dom.els('v180AuditDays').value = '30';
  dom.fire('change', dom.els('v180AuditDays'));
  assert.deepEqual(resolvers.map((r) => r.url), ['/api/audit?days=7', '/api/audit?days=30']);
  resolvers[1].resolve(jsonResponse(audit(hardenedInput({ days: 30 }))));
  await flush();
  resolvers[0].resolve(jsonResponse(audit(misconfiguredInput())));
  await flush();
  assert.equal(dom.els(SECTION).dataset.loaded, '/api/audit?days=30');
  assert.equal(dom.els('v180AuditGrade').textContent, 'A', 'late response did not overwrite the newer view');

  const locked = fakeDom(async () => jsonResponse({ error: 'Authentication required' }, 401));
  vm.runInNewContext(panelScript.body, locked.context);
  await flush();
  assert.match(locked.els('v180AuditMeta').textContent, /Unlock the board/);
  assert.equal(locked.els('v180AuditError').classList.contains('hidden'), false, 'error box stays hidden on 401');

  const broken = fakeDom(async () => jsonResponse({ error: '<b>days must be</b>' }, 400));
  vm.runInNewContext(panelScript.body, broken.context);
  await flush();
  assert.equal(broken.els('v180AuditError').textContent, 'Could not load the posture audit: <b>days must be</b>');
  assert.equal(broken.els('v180AuditMeta').textContent, 'Posture audit unavailable.');

  const garbage = fakeDom(async () => ({ ok: true, status: 200, text: async () => 'not json' }));
  vm.runInNewContext(panelScript.body, garbage.context);
  await flush();
  assert.equal(garbage.els('v180AuditRows').innerHTML, '<tr><td colspan="6">No posture checks returned.</td></tr>');
  assert.equal(garbage.els('v180AuditGrade').className, 'v180-grade grade-none');
});

/* ========================================================================= */
/* 10. Served page                                                            */
/* ========================================================================= */

test('v1.8.0 server: served dashboard carries the card; the panel script gets the per-request nonce; strict CSP', async () => {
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
      assert.match(body, new RegExp(`<script nonce="${nonce.replace(/[+/=]/g, '\\$&')}" id="v180AuditPanelScript">`));
      assert.match(body, /id="v180AuditSection"/);
      assert.deepEqual(body.match(/\son[a-z]+\s*=/gi) || [], []);
      assert.ok(body.match(/<script\b[^>]*>/g).every((t) => t.includes(`nonce="${nonce}"`)), 'every <script> carries the nonce');
    }
    assert.notEqual(nonces[0], nonces[1], 'fresh nonce per request');
  });
});

/* ========================================================================= */
/* 11. Headless Chrome: real interactions, zero console / CSP errors, zero 404s */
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
  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v180-chrome-'));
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
    proc.kill('SIGKILL');
    await new Promise((r) => setTimeout(r, 200));
    fs.rmSync(userDataDir, { recursive: true, force: true });
  }
}

test('v1.8.0 headless Chrome: audit card loads, days control + refresh work — zero console errors, CSP violations, 404s, XSS and secret echo', { timeout: 90_000 }, async (t) => {
  const chromePath = findChrome();
  if (!chromePath) {
    // Never silently skip: the static, vm-sandbox and HTTP checks above still cover the card, and this records why.
    t.diagnostic('Chrome not found (set CHROME_PATH); browser verification not run on this machine');
    return;
  }
  t.diagnostic(`using ${chromePath}`);
  await withServer({}, async (srv) => {
    await withChromePage(chromePath, `${srv.url}/`, async ({ evaluate, until, errors, responses }) => {
      const snapshot = `({
        loaded: document.getElementById('v180AuditSection').dataset.loaded,
        grade: document.getElementById('v180AuditGrade').textContent,
        badge: document.getElementById('v180AuditGrade').className,
        score: document.getElementById('v180AuditScore').textContent,
        pass: document.getElementById('v180AuditPass').textContent,
        warn: document.getElementById('v180AuditWarn').textContent,
        fail: document.getElementById('v180AuditFail').textContent,
        checks: [...document.querySelectorAll('#v180AuditRows tr')].map((r) => r.dataset.check + ':' + r.dataset.status),
        text: document.getElementById('v180AuditSection').textContent,
        injected: document.querySelectorAll('#v180AuditSection img, #v180AuditSection script, #v180AuditSection iframe, #v180AuditSection svg').length,
        errorHidden: document.getElementById('v180AuditError').classList.contains('hidden'),
      })`;
      const waitLoaded = async (expectLoaded, label) => {
        await until(`document.getElementById('v180AuditSection').dataset.loaded === ${JSON.stringify(expectLoaded)}`, label);
        return evaluate(snapshot);
      };

      const first = await waitLoaded('/api/audit?days=7', 'initial audit load');
      assert.equal(first.grade, 'B');
      assert.equal(first.badge, 'v180-grade grade-b');
      assert.equal(first.score, '80/100');
      assert.deepEqual([first.pass, first.warn, first.fail], ['7 PASS', '2 WARN', '1 FAIL']);
      assert.equal(first.checks.length, 10);
      assert.equal(first.checks[0], 'dashboard_auth:WARN');
      assert.ok(first.checks.includes('secret_hygiene:FAIL'));
      assert.ok(first.text.includes(EVIL_WS), 'hostile workspace shown as text');
      assert.equal(first.injected, 0);
      assert.equal(first.errorHidden, true);
      assertNoSecrets(first.text, 'rendered card');

      await evaluate(`(() => { const s = document.getElementById('v180AuditDays'); s.value = '30'; s.dispatchEvent(new Event('change', { bubbles: true })); })()`);
      const month = await waitLoaded('/api/audit?days=30', 'days=30');
      assert.equal(month.checks.length, 10);

      const before = responses.filter((r) => r.url.includes('/api/audit?days=30')).length;
      await evaluate(`document.getElementById('v180AuditRefreshBtn').click()`);
      await waitFor(() => responses.filter((r) => r.url.includes('/api/audit?days=30')).length > before, 10_000, 'refresh request');

      await new Promise((r) => setTimeout(r, 500));
      assert.ok(responses.some((r) => r.url.includes('/api/audit') && r.status === 200));
      assert.ok(!responses.some((r) => r.status === 404), `zero 404 responses: ${JSON.stringify(responses.filter((r) => r.status >= 400))}`);
      assert.deepEqual(await evaluate('window.__cspViolations'), [], 'zero securitypolicyviolation events');
      assert.equal(await evaluate('window.__xss'), 0, 'hostile names never executed');
      assert.deepEqual(errors, [], 'zero console errors / exceptions / network errors');
      assert.equal(await evaluate(`[...document.scripts].every((s) => s.nonce && s.nonce.length > 0)`), true);
      assert.equal(await evaluate(`[...document.querySelectorAll('*')].filter((el) => [...el.attributes].some((a) => /^on/i.test(a.name))).length`), 0, 'zero inline handlers in the live DOM');
      assert.equal(await evaluate(`document.querySelectorAll('#v180AuditSection [style], #v180AuditSection form').length`), 0, 'no style= / <form> in the card');
    });
  });
});

/* ========================================================================= */
/* 12. Release                                                                */
/* ========================================================================= */

test('v1.8.0 release: version 1.8.0 everywhere, zero runtime dependencies, README + CHANGELOG updated', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  const [major, minor] = pkg.version.split('.').map(Number);
  assert.ok(major > 1 || (major === 1 && minor >= 8), `version ${pkg.version} is at least 1.8.0`);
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
  assert.match(readme, /## What's new in v1\.8\.0/);
  assert.match(readme, /agentrelay audit/);
  assert.match(readme, /GET \/api\/audit/);
  const changelog = fs.readFileSync(path.join(ROOT, 'CHANGELOG.md'), 'utf8');
  assert.match(changelog, /## \[1\.8\.0\]/);
  assert.ok(changelog.indexOf('[1.8.0]') < changelog.indexOf('[1.7.0]'));
});
