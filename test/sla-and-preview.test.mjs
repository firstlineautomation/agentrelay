import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import dns from 'node:dns';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';
import { APP_VERSION, createHub } from '../src/hub.mjs';
import { computePostureAudit, privateAddressReason } from '../src/audit.mjs';
import { blockedAddressReason, validateAlertWebhookUrl } from '../src/alerts.mjs';
import { handleMcpRequest } from '../src/mcp.mjs';
import { startServer } from '../src/server.mjs';
import {
  SLA_DEFAULT_DAYS,
  SLA_DEFAULT_TARGETS,
  SLA_FORMAT,
  SLA_QUERY_PARAMS,
  SLA_VERDICTS,
  SLA_WARN_MARGINS,
  buildSlaReport,
  buildSlaReportFromJsonl,
  computeSlaReport,
  evaluateSlaVerdict,
  formatSlaJson,
  formatSlaMarkdown,
  formatSlaText,
  normalizeSlaOptions,
  parseJsonlLedger,
  parseSlaQuery,
} from '../src/sla.mjs';
import {
  WEBHOOK_PREVIEW_EVENTS,
  WEBHOOK_PREVIEW_FORMAT,
  WEBHOOK_PREVIEW_QUERY_PARAMS,
  WEBHOOK_TARGETS,
  buildHubWebhookPreview,
  buildWebhookPreview,
  formatWebhookPreviewJson,
  formatWebhookPreviewMarkdown,
  formatWebhookPreviewText,
  normalizeWebhookPreviewOptions,
  parseWebhookPreviewQuery,
  validateWebhookUrlOffline,
} from '../src/webhook-preview.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const CLI_PATH = path.join(ROOT, 'bin', 'agentrelay.mjs');
const html = fs.readFileSync(path.join(ROOT, 'src', 'ui', 'index.html'), 'utf8');

const EVIL_STR = '<img src=x onerror=alert(1)>';
const SECRET_OR = `sk-or-v1-${'a'.repeat(64)}`;
const SECRET_SLACK_TOKEN = 'T00000000/B00000000/SUPERSECRETWEBHOOKTOKEN999';
const DAY = 86400000;
const HOUR = 3600000;
const NOW = Date.parse('2026-12-28T12:00:00.000Z');
const SECTION = 'v220SlaSection';

const scriptBlocks = [...html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)].map((m) => ({
  attrs: m[1] || '',
  body: m[2],
}));
const panelScript = scriptBlocks.find((s) => /id="v220SlaPanelScript"/.test(s.attrs));
const mainScript = scriptBlocks.find((s) => s.body.includes('const CLICK_ACTIONS = {'));

function sectionHtml(id) {
  const start = html.indexOf(`<section class="sheet" id="${id}"`);
  assert.ok(start >= 0, `section #${id} exists`);
  const end = html.indexOf('</section>', start);
  return html.slice(start, end + '</section>'.length);
}

function makeHub(dbPath = ':memory:') {
  const clock = { t: NOW };
  const hub = createHub({ dbPath, now: () => clock.t });
  return { hub, clock };
}

function seedSlaLedger(hub, clock) {
  // Healthy local Tier 1 provider: 20 ok requests, low latency (120..200 ms), $0
  clock.t = NOW - 2 * DAY;
  for (let i = 0; i < 20; i++) {
    hub.logSavings({
      workspace: 'alpha',
      tier: 'local',
      provider: 'lm-studio',
      model: 'qwen3.5-9b',
      inputTokensEst: 200,
      outputTokensEst: 100,
      actualCostUsd: 0,
      estimatedCloudCostUsd: 0.01,
      latencyMs: 120 + i * 4,
      status: 'ok',
      fallback: false,
    });
  }
  // Warning overflow Tier 2 provider: 100% avail, p95 = 2200 ms (within 85% of 2500 ms -> WARN), 10% failover
  clock.t = NOW - DAY;
  for (let i = 0; i < 10; i++) {
    hub.logSavings({
      workspace: 'alpha',
      tier: 'overflow',
      provider: 'openrouter',
      model: 'qwen4-35b',
      inputTokensEst: 500,
      outputTokensEst: 200,
      actualCostUsd: 0.002,
      estimatedCloudCostUsd: 0.02,
      latencyMs: i === 9 ? 2200 : 800 + i * 50,
      status: 'ok',
      fallback: i === 0,
    });
  }
  // Breaching cloud Tier 3 provider: 5 requests, 2 errors (60% avail, 40% error rate), p95 = 3500 ms
  clock.t = NOW - HOUR;
  for (let i = 0; i < 5; i++) {
    hub.logSavings({
      workspace: 'beta',
      tier: 'cloud',
      provider: 'claude',
      model: 'opus',
      inputTokensEst: 1000,
      outputTokensEst: 500,
      actualCostUsd: 0.05,
      estimatedCloudCostUsd: 0.05,
      latencyMs: i === 4 ? 3500 : 1200 + i * 100,
      status: i < 2 ? 'error' : 'ok',
      fallback: false,
    });
  }
  clock.t = NOW;
}

async function withServer(opts, fn) {
  const { hub, clock } = makeHub();
  seedSlaLedger(hub, clock);
  const srv = await startServer({ hub, host: '127.0.0.1', port: 0, alertDispatch: false, ...opts });
  try {
    return await fn(srv, hub, clock);
  } finally {
    await srv.close();
    hub.close();
  }
}

function rawRequest(srv, { method = 'GET', path: reqPath, host }) {
  return new Promise((resolve, reject) => {
    const req = http.request(
      { host: '127.0.0.1', port: srv.port, method, path: reqPath, headers: { Host: host } },
      (res) => {
        let body = '';
        res.on('data', (c) => (body += c));
        res.on('end', () => resolve({ status: res.statusCode, body }));
      }
    );
    req.on('error', reject);
    req.end();
  });
}

const runCli = (cmd, args = [], env = {}) =>
  spawnSync(process.execPath, [CLI_PATH, cmd, ...args], {
    encoding: 'utf8',
    env: { ...process.env, AGENTRELAY_PASSWORD: '', ...env },
  });

/* ========================================================================= */
/* 1. Provider SLA Monitor: Vocabulary, Options & Query Validation            */
/* ========================================================================= */

test('v2.2.0 sla: exported vocabulary, defaults, and frozen thresholds', () => {
  assert.equal(SLA_FORMAT, 'agentrelay-provider-sla');
  assert.equal(SLA_DEFAULT_DAYS, 14);
  assert.deepEqual([...SLA_VERDICTS], ['PASS', 'WARN', 'BREACH']);
  assert.deepEqual(SLA_DEFAULT_TARGETS, { minAvailabilityPct: 99.0, maxP95Ms: 2500, maxErrorRatePct: 2.0 });
  assert.equal(SLA_WARN_MARGINS.p95Ratio, 0.85);
  assert.equal(SLA_WARN_MARGINS.failoverRatePct, 10.0);
  assert.ok(Object.isFrozen(SLA_DEFAULT_TARGETS));
  assert.ok(Object.isFrozen(SLA_QUERY_PARAMS));
});

test('v2.2.0 sla: option and query validation enforces bounds, types, and allowlist (400)', () => {
  const def = normalizeSlaOptions();
  assert.deepEqual(def, {
    days: 14,
    workspace: null,
    targets: { minAvailabilityPct: 99, maxP95Ms: 2500, maxErrorRatePct: 2 },
  });
  const custom = normalizeSlaOptions({
    days: '30',
    workspace: ' alpha ',
    minAvailability: '99.5',
    maxP95Ms: '1500',
    maxErrorRate: '1.5',
  });
  assert.deepEqual(custom, {
    days: 30,
    workspace: 'alpha',
    targets: { minAvailabilityPct: 99.5, maxP95Ms: 1500, maxErrorRatePct: 1.5 },
  });
  assert.equal(normalizeSlaOptions({ workspace: 'all' }).workspace, null);

  for (const bad of [
    { days: 0 },
    { days: 366 },
    { days: '7.5' },
    { days: 'abc' },
    { workspace: 'x'.repeat(129) },
    { workspace: 'a\u0000b' },
    { minAvailability: -1 },
    { minAvailability: 100.1 },
    { minAvailability: 'nope' },
    { maxP95Ms: 0 },
    { maxP95Ms: 300001 },
    { maxErrorRate: -0.1 },
    { maxErrorRate: 101 },
  ]) {
    assert.throws(() => normalizeSlaOptions(bad), (e) => e.statusCode === 400, JSON.stringify(bad));
  }

  const q = (s) => parseSlaQuery(new URLSearchParams(s));
  assert.deepEqual(q('days=7&minAvailability=98.5&maxP95Ms=3000&maxErrorRate=3&workspace=beta'), {
    days: 7,
    workspace: 'beta',
    targets: { minAvailabilityPct: 98.5, maxP95Ms: 3000, maxErrorRatePct: 3 },
  });
  assert.throws(() => q('unknown=1'), (e) => e.statusCode === 400 && /unknown query parameter/.test(e.message));
  assert.throws(() => q('days=7&days=14'), (e) => e.statusCode === 400 && /only be given once/.test(e.message));
});

/* ========================================================================= */
/* 2. Provider SLA Monitor: Core Metrics, Percentiles & Verdicts              */
/* ========================================================================= */

test('v2.2.0 sla: empty ledger produces PASS with null availability / percentiles and zero cost', () => {
  const r = computeSlaReport({ rows: [], nowMs: NOW });
  assert.equal(r.format, SLA_FORMAT);
  assert.equal(r.verdict, 'PASS');
  assert.deepEqual(r.counts, { pass: 0, warn: 0, breach: 0, total: 0 });
  assert.equal(r.totals.requests, 0);
  assert.equal(r.totals.availabilityPct, null);
  assert.equal(r.totals.p50LatencyMs, null);
  assert.equal(r.totals.p95LatencyMs, null);
  assert.equal(r.totals.p99LatencyMs, null);
  assert.equal(r.totals.costPer1kRequestsUsd, 0);
  assert.match(r.summary, /no requests logged/);
});

test('v2.2.0 sla: exact p50/p95/p99, availability, error rate, failover rate, and cost per 1k requests', () => {
  // 100 requests: latencies 10, 20, ..., 1000 ms; 1 error (1% err, 99% avail); 5 fallbacks (5% failover); $0.003 each ($3/1k)
  const rows = [];
  for (let i = 1; i <= 100; i++) {
    rows.push({
      workspace: 'prod',
      tier: 'overflow',
      provider: 'openrouter',
      model: 'qwen4',
      actualCostUsd: 0.003,
      latencyMs: i * 10,
      status: i === 100 ? 'error' : 'ok',
      fallback: i <= 5,
      createdAt: NOW - i * 1000,
    });
  }
  const r = computeSlaReport({ rows, nowMs: NOW });
  assert.equal(r.providers.length, 1);
  const p = r.providers[0];
  assert.equal(p.requests, 100);
  assert.equal(p.availabilityPct, 99);
  assert.equal(p.errorRatePct, 1);
  assert.equal(p.failoverRatePct, 5);
  assert.equal(p.p50LatencyMs, 500);
  assert.equal(p.p95LatencyMs, 950);
  assert.equal(p.p99LatencyMs, 990);
  assert.equal(p.costPer1kRequestsUsd, 3);
  assert.equal(p.verdict, 'WARN', '99.00% is within 0.5pp headroom of 99.00% target and < 100%');
  assert.equal(p.breaches.length, 0);
  assert.equal(p.warnings.length, 1);
  assert.equal(p.warnings[0].metric, 'availability');

  // Reversed input order gives byte-identical JSON
  const rRev = computeSlaReport({ rows: [...rows].reverse(), nowMs: NOW });
  assert.equal(formatSlaJson(r), formatSlaJson(rRev));
});

test('v2.2.0 sla: evaluateSlaVerdict PASS / WARN / BREACH boundaries across all metrics', () => {
  const targets = { minAvailabilityPct: 99.0, maxP95Ms: 2500, maxErrorRatePct: 2.0 };
  // Clean PASS
  assert.equal(
    evaluateSlaVerdict({ requests: 100, availabilityPct: 100, p95LatencyMs: 1200, errorRatePct: 0, failoverRatePct: 0 }, targets).verdict,
    'PASS'
  );
  // WARN on p95 >= 85% of 2500 (2125 ms)
  const warnP95 = evaluateSlaVerdict({ requests: 10, availabilityPct: 100, p95LatencyMs: 2125, errorRatePct: 0, failoverRatePct: 0 }, targets);
  assert.equal(warnP95.verdict, 'WARN');
  assert.equal(warnP95.warnings[0].metric, 'p95LatencyMs');
  // WARN on error rate >= 75% of 2.0% (1.5%)
  const warnErr = evaluateSlaVerdict({ requests: 200, availabilityPct: 99.5, p95LatencyMs: 500, errorRatePct: 1.5, failoverRatePct: 0 }, targets);
  assert.equal(warnErr.verdict, 'WARN');
  assert.ok(warnErr.warnings.some((w) => w.metric === 'errorRate'));
  // WARN on failoverRate >= 10%
  const warnFo = evaluateSlaVerdict({ requests: 10, availabilityPct: 100, p95LatencyMs: 500, errorRatePct: 0, failoverRatePct: 10 }, targets);
  assert.equal(warnFo.verdict, 'WARN');
  assert.equal(warnFo.warnings[0].metric, 'failoverRate');
  // BREACH on availability < 99.0%
  const brAvail = evaluateSlaVerdict({ requests: 100, availabilityPct: 98.99, p95LatencyMs: 500, errorRatePct: 1.01, failoverRatePct: 0 }, targets);
  assert.equal(brAvail.verdict, 'BREACH');
  assert.equal(brAvail.breaches[0].metric, 'availability');
  // BREACH on p95 > 2500
  const brP95 = evaluateSlaVerdict({ requests: 10, availabilityPct: 100, p95LatencyMs: 2501, errorRatePct: 0, failoverRatePct: 0 }, targets);
  assert.equal(brP95.verdict, 'BREACH');
  assert.equal(brP95.breaches[0].metric, 'p95LatencyMs');
  // BREACH on errorRate > 2.0%
  const brErr = evaluateSlaVerdict({ requests: 100, availabilityPct: 99.0, p95LatencyMs: 500, errorRatePct: 2.01, failoverRatePct: 0 }, targets);
  assert.equal(brErr.verdict, 'BREACH');
  assert.equal(brErr.breaches[0].metric, 'errorRate');
});

test('v2.2.0 sla: JSONL ledger parser handles camelCase, snake_case, blank lines, and safe error reporting', () => {
  const jsonl = [
    '',
    JSON.stringify({ tier: 'local', provider: 'lm-studio', latency_ms: 150, status: 'ok', actual_cost_usd: 0, created_at: new Date(NOW - 1000).toISOString() }),
    JSON.stringify({ tier: 'overflow', provider: 'openrouter', latencyMs: 3100, error: true, is_fallback: true, costUsd: 0.01, timestamp: NOW - 500 }),
    '   ',
  ].join('\n');
  const parsed = parseJsonlLedger(jsonl);
  assert.equal(parsed.rows.length, 2);
  assert.equal(parsed.truncated, false);
  const report = buildSlaReportFromJsonl(jsonl, { nowMs: NOW });
  assert.equal(report.source, 'jsonl');
  assert.equal(report.verdict, 'BREACH');
  assert.equal(report.providers[0].provider, 'openrouter');
  assert.equal(report.providers[0].verdict, 'BREACH');
  assert.equal(report.providers[1].provider, 'lm-studio');
  assert.equal(report.providers[1].verdict, 'PASS');

  // Invalid JSON line reports line number without echoing secret content
  const badJsonl = `{"tier":"local","createdAt":${NOW}}\n{bad ${SECRET_OR}`;
  assert.throws(
    () => parseJsonlLedger(badJsonl),
    (e) => e.statusCode === 400 && /line 2/.test(e.message) && !e.message.includes('sk-or-v1')
  );
  assert.throws(() => parseJsonlLedger('123\n'), (e) => e.statusCode === 400 && /JSON object/.test(e.message));
});

test('v2.2.0 sla: hub & raw SQLite sources are read-only, preserve state version, and scrub secrets', () => {
  const { hub, clock } = makeHub();
  try {
    seedSlaLedger(hub, clock);
    hub.logSavings({
      workspace: `ws-${SECRET_OR}`,
      tier: 'cloud',
      provider: `prov-${SECRET_OR}`,
      model: 'm',
      actualCostUsd: 0.01,
      latencyMs: 200,
      status: 'ok',
    });
    const before = hub.getStateVersion();
    const r = buildSlaReport(hub, { appVersion: APP_VERSION });
    assert.equal(hub.getStateVersion(), before, 'read-only');
    assert.equal(r.verdict, 'BREACH');
    assert.equal(r.counts.breach, 1);
    assert.equal(r.counts.warn, 1);
    assert.equal(r.counts.pass, 2);
    assert.equal(r.providers[0].verdict, 'BREACH', 'BREACH sorted first');

    for (const rendered of [formatSlaJson(r), formatSlaText(r), formatSlaMarkdown(r)]) {
      assert.ok(!rendered.includes(SECRET_OR), 'secret scrubbed from all formats');
      assert.ok(rendered.includes('[REDACTED]'));
    }

    // Workspace scoping
    const alphaOnly = buildSlaReport(hub, { workspace: 'alpha' });
    assert.equal(alphaOnly.verdict, 'WARN');
    assert.equal(alphaOnly.counts.breach, 0);
    assert.equal(alphaOnly.counts.warn, 1);
    assert.equal(alphaOnly.counts.pass, 1);

    // Non-hub rejected
    assert.throws(() => buildSlaReport({}), (e) => e.statusCode === 400);
  } finally {
    hub.close();
  }

  // Raw SQLite handle
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v220-sqlite-'));
  const dbPath = path.join(dir, 'relay.db');
  try {
    const h = makeHub(dbPath);
    seedSlaLedger(h.hub, h.clock);
    h.hub.close();
    const rawDb = new DatabaseSync(dbPath, { readOnly: true });
    try {
      const r = buildSlaReport(rawDb, { nowMs: NOW });
      assert.equal(r.verdict, 'BREACH');
      assert.equal(r.totals.requests, 35);
    } finally {
      rawDb.close();
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('v2.2.0 sla: Markdown renderer escapes HTML, pipes, and backticks', () => {
  const r = computeSlaReport({
    rows: [
      {
        workspace: EVIL_STR,
        tier: 'cloud',
        provider: 'bad|prov`name<b>',
        actualCostUsd: 0.01,
        latencyMs: 3000,
        status: 'error',
        createdAt: NOW - 1000,
      },
    ],
    nowMs: NOW,
  });
  const md = formatSlaMarkdown(r);
  assert.ok(md.includes('bad\\|prov\\`name&lt;b&gt;'));
  assert.doesNotMatch(md, /<b>|<img/);
});

/* ========================================================================= */
/* 3. Read-Only Webhook Payload Preview & Offline SSRF Validator              */
/* ========================================================================= */

test('v2.2.0 webhook-preview: vocabulary and option/query validation', () => {
  assert.equal(WEBHOOK_PREVIEW_FORMAT, 'agentrelay-webhook-preview');
  assert.deepEqual([...WEBHOOK_TARGETS], ['generic', 'slack', 'discord']);
  assert.deepEqual([...WEBHOOK_PREVIEW_EVENTS], ['warning', 'exceeded', 'alert_center', 'sla_breach']);
  assert.deepEqual([...WEBHOOK_PREVIEW_QUERY_PARAMS], ['target', 'event']);

  assert.deepEqual(normalizeWebhookPreviewOptions(), { target: 'generic', event: 'warning', url: '' });
  assert.deepEqual(normalizeWebhookPreviewOptions({ format: 'Slack', event: 'SLA_BREACH' }), {
    target: 'slack',
    event: 'sla_breach',
    url: '',
  });
  assert.throws(() => normalizeWebhookPreviewOptions({ target: 'teams' }), (e) => e.statusCode === 400);
  assert.throws(() => normalizeWebhookPreviewOptions({ event: 'bogus' }), (e) => e.statusCode === 400);

  const q = (s) => parseWebhookPreviewQuery(new URLSearchParams(s));
  assert.deepEqual(q('target=discord&event=exceeded'), { target: 'discord', event: 'exceeded', url: '' });
  assert.throws(() => q('url=https://hooks.slack.com/x'), (e) => e.statusCode === 400 && /unknown query parameter/.test(e.message));
  assert.throws(() => q('target=slack&target=discord'), (e) => e.statusCode === 400 && /only be given once/.test(e.message));
});

test('v2.2.0 webhook-preview: 100% offline — ZERO outbound HTTP requests and ZERO DNS lookups', () => {
  const origFetch = globalThis.fetch;
  const origHttpReq = http.request;
  const origHttpsReq = https.request;
  const origDnsLookup = dns.promises.lookup;
  let calls = 0;
  const trap = () => {
    calls += 1;
    throw new Error('network or DNS call attempted during offline preview!');
  };
  globalThis.fetch = trap;
  http.request = trap;
  https.request = trap;
  dns.promises.lookup = trap;

  const { hub, clock } = makeHub();
  try {
    seedSlaLedger(hub, clock);
    hub.saveAlertWebhookSettings({
      enabled: true,
      url: `https://hooks.slack.com/services/${SECRET_SLACK_TOKEN}`,
      events: ['warning', 'exceeded'],
      cooldownMinutes: 60,
    });
    for (const target of WEBHOOK_TARGETS) {
      for (const event of WEBHOOK_PREVIEW_EVENTS) {
        const prev = buildHubWebhookPreview(hub, { target, event, appVersion: APP_VERSION, nowMs: NOW });
        assert.equal(prev.offlineOnly, true);
        assert.equal(prev.networkRequestsSent, 0);
        assert.equal(prev.payloadSecretFree, true);
        assert.equal(prev.ssrf.maskedUrl, 'https://hooks.slack.com/***');
        const json = formatWebhookPreviewJson(prev);
        assert.ok(!json.includes(SECRET_SLACK_TOKEN), 'raw webhook token never leaked');
      }
    }
    assert.equal(calls, 0, 'zero fetch/http/https/dns calls');
  } finally {
    hub.close();
    globalThis.fetch = origFetch;
    http.request = origHttpReq;
    https.request = origHttpsReq;
    dns.promises.lookup = origDnsLookup;
  }
});

test('v2.2.0 webhook-preview: static SSRF URL matrix blocks metadata/private/plaintext/creds and never echoes raw URL', () => {
  // Public Slack webhook -> PASS
  const slackOk = validateWebhookUrlOffline(`https://hooks.slack.com/services/${SECRET_SLACK_TOKEN}`, { target: 'slack' });
  assert.equal(slackOk.safe, true);
  assert.equal(slackOk.status, 'PASS');
  assert.equal(slackOk.maskedUrl, 'https://hooks.slack.com/***');
  assert.ok(!JSON.stringify(slackOk).includes(SECRET_SLACK_TOKEN));

  // Public Discord webhook -> PASS
  const discordOk = validateWebhookUrlOffline('https://discord.com/api/webhooks/12345/secret-token-xyz', { target: 'discord' });
  assert.equal(discordOk.safe, true);
  assert.equal(discordOk.status, 'PASS');
  assert.equal(discordOk.maskedUrl, 'https://discord.com/***');
  assert.ok(!JSON.stringify(discordOk).includes('secret-token-xyz'));

  // Slack target with custom public relay host -> WARN (safe: true)
  const slackCustom = validateWebhookUrlOffline('https://alerts.example.com/relay/secret', { target: 'slack' });
  assert.equal(slackCustom.safe, true);
  assert.equal(slackCustom.status, 'WARN');
  assert.ok(slackCustom.checks.some((c) => c.id === 'provider_match' && c.status === 'WARN'));

  // Loopback local test hook -> WARN (safe: true)
  const localTest = validateWebhookUrlOffline('http://127.0.0.1:9000/hook?token=supersecret', { target: 'generic' });
  assert.equal(localTest.safe, true);
  assert.equal(localTest.status, 'WARN');
  assert.ok(!JSON.stringify(localTest).includes('supersecret'));

  // Internal hostname suffix -> WARN (safe: true)
  const internalName = validateWebhookUrlOffline('https://relay.internal/hook/tok', { target: 'generic' });
  assert.equal(internalName.status, 'WARN');
  assert.equal(internalName.hostClass, 'internal');

  // Blocked SSRF URLs -> FAIL (safe: false) and raw URL/secret never echoed
  const blocked = [
    'http://hooks.slack.com/services/SECRET1',
    'https://169.254.169.254/latest/meta-data/?k=SECRET2',
    'https://metadata.google.internal/computeMetadata/v1/?k=SECRET3',
    'https://100.100.100.200/latest/?k=SECRET4',
    'https://10.0.0.12/hook/SECRET5',
    'https://192.168.1.109:1235/hook/SECRET6',
    'https://172.16.5.4/hook/SECRET7',
    'https://[fd00::1]/hook/SECRET8',
    'https://[fe80::1]/hook/SECRET9',
    'https://[::ffff:169.254.169.254]/hook/SECRET10',
    'https://[64:ff9b::169.254.169.254]/hook/SECRET14',
    'https://[64:ff9b:1::10.0.0.1]/hook/SECRET15',
    'https://[::ffff:0:169.254.169.254]/hook/SECRET16',
    'https://[::ffff:0:10.0.0.1]/hook/SECRET17',
    'https://[::10.0.0.1]/hook/SECRET18',
    'https://[fec0::1]/hook/SECRET19',
    'https://admin:SUPERPASS11@hooks.slack.com/services/T/B/X',
    'file:///etc/passwd?SECRET12',
    'not-a-url-SECRET13',
  ];
  for (const url of blocked) {
    const res = validateWebhookUrlOffline(url, { target: 'generic' });
    assert.equal(res.safe, false, `must fail SSRF: ${url}`);
    assert.equal(res.status, 'FAIL', `must be FAIL: ${url}`);
    const dump = JSON.stringify(res);
    assert.doesNotMatch(dump, /SECRET\d+|SUPERPASS11/, `secret must not leak for ${url}`);
  }

  // Posture audit webhook_ssrf check must also FAIL for NAT64, IPv4-translated, IPv4-compatible, and site-local IPv6
  for (const ipv6Url of [
    'https://[64:ff9b::169.254.169.254]/hook',
    'https://[64:ff9b:1::10.0.0.1]/hook',
    'https://[::ffff:0:169.254.169.254]/hook',
    'https://[::10.0.0.1]/hook',
    'https://[fec0::1]/hook',
  ]) {
    const posture = computePostureAudit({ alertWebhook: { enabled: true, url: ipv6Url }, nowMs: NOW });
    const whCheck = posture.checks.find((c) => c.id === 'webhook_ssrf');
    assert.equal(whCheck.status, 'FAIL', `audit webhook_ssrf must FAIL for ${ipv6Url}`);
  }

  // LOW #4: maskedUrl itself must scrub secret-shaped substrings (e.g. embedded in hostname)
  const secretHost = validateWebhookUrlOffline(`https://${SECRET_OR}.example.com/hook`, { target: 'generic' });
  assert.ok(!secretHost.maskedUrl.includes(SECRET_OR), 'maskedUrl must scrub API-key-shaped strings');
  assert.ok(secretHost.maskedUrl.includes('[REDACTED]'), 'maskedUrl should redact secret-shaped host token');
});

test('v2.2.0 webhook-preview: Slack, Discord, and Generic payload shapes + secret scrubbing', () => {
  const slack = buildWebhookPreview({ target: 'slack', event: 'exceeded', appVersion: APP_VERSION, nowMs: NOW });
  assert.equal(typeof slack.payload.text, 'string');
  assert.ok(Array.isArray(slack.payload.blocks) && slack.payload.blocks.length === 4);
  assert.equal(slack.payload.blocks[0].type, 'header');
  assert.equal(slack.payload.blocks[2].type, 'section');
  assert.ok(slack.payload.blocks[2].fields.length >= 4);

  const discord = buildWebhookPreview({ target: 'discord', event: 'sla_breach', appVersion: APP_VERSION, nowMs: NOW });
  assert.equal(discord.payload.username, 'AgentRelay');
  assert.ok(Array.isArray(discord.payload.embeds) && discord.payload.embeds.length === 1);
  assert.equal(typeof discord.payload.embeds[0].color, 'number');
  assert.ok(discord.payload.embeds[0].fields.length >= 3);

  const generic = buildWebhookPreview({
    target: 'generic',
    event: 'alert_center',
    alertCenter: {
      alertLevel: 'CRITICAL',
      counts: { CRITICAL: 1, HIGH: 0, MEDIUM: 0, INFO: 0, total: 1 },
      summary: `Leaked key ${SECRET_OR}`,
      alerts: [{ id: 'X:1', severity: 'CRITICAL', category: 'SECURITY', title: `Bad ${SECRET_OR}`, runbookAction: 'Rotate' }],
    },
    appVersion: APP_VERSION,
    nowMs: NOW,
  });
  assert.equal(generic.payload.source, 'agentrelay');
  assert.equal(generic.payloadSecretFree, true);
  assert.ok(!JSON.stringify(generic.payload).includes(SECRET_OR));
  assert.ok(JSON.stringify(generic.payload).includes('[REDACTED]'));

  assert.match(formatWebhookPreviewText(slack), /0 network requests sent/);
  assert.match(formatWebhookPreviewMarkdown(discord), /# Webhook Payload Preview — DISCORD \(sla_breach\)/);
});

/* ========================================================================= */
/* 4. CLI: `agentrelay sla`, `alerts --preview`, and `webhook-preview`        */
/* ========================================================================= */

test('v2.2.0 CLI: agentrelay sla — text, --json, --markdown, --out, --ledger JSONL, --strict exit 2, bad flags exit 1', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v220-cli-sla-'));
  const dbPath = path.join(dir, 'relay.db');
  const jsonlPath = path.join(dir, 'ledger.jsonl');
  try {
    const t0 = Date.now();
    const clock = { t: t0 };
    const hub = createHub({ dbPath, now: () => clock.t });
    hub.logSavings({ workspace: 'alpha', tier: 'local', provider: 'lm-studio', latencyMs: 100, status: 'ok' });
    hub.logSavings({ workspace: 'beta', tier: 'cloud', provider: 'claude', actualCostUsd: 0.05, latencyMs: 3200, status: 'error' });
    hub.close();

    // Default text + --strict exits 2 on BREACH
    const textRes = runCli('sla', ['--db', dbPath, '--strict']);
    assert.equal(textRes.status, 2, textRes.stderr);
    assert.match(textRes.stdout, /Verdict: BREACH/);
    assert.match(textRes.stdout, /\[BREACH\] cloud \/ claude/);

    // Workspace alpha only -> PASS -> --strict exits 0
    const passRes = runCli('sla', ['--db', dbPath, '--workspace', 'alpha', '--strict', '--json']);
    assert.equal(passRes.status, 0, passRes.stderr);
    const passJson = JSON.parse(passRes.stdout);
    assert.equal(passJson.format, SLA_FORMAT);
    assert.equal(passJson.verdict, 'PASS');
    assert.equal(passJson.appVersion, APP_VERSION);

    // Markdown + --out
    const outFile = path.join(dir, 'sla.md');
    const mdRes = runCli('sla', ['--db', dbPath, '--markdown', '--out', outFile]);
    assert.equal(mdRes.status, 0, mdRes.stderr);
    assert.match(mdRes.stdout, /^Wrote .*sla\.md \(SLA verdict BREACH/);
    assert.match(fs.readFileSync(outFile, 'utf8'), /# Provider SLA Compliance — BREACH/);

    // Standalone JSONL ledger file
    fs.writeFileSync(
      jsonlPath,
      [
        JSON.stringify({ tier: 'local', provider: 'ollama', latency_ms: 90, status: 'ok', created_at: new Date(t0 - 5000).toISOString() }),
        JSON.stringify({ tier: 'overflow', provider: 'openrouter', latency_ms: 4000, status: 'ok', created_at: new Date(t0 - 1000).toISOString() }),
      ].join('\n'),
      'utf8'
    );
    const jsonlRes = runCli('sla', ['--ledger', jsonlPath, '--max-p95-ms', '2500', '--json', '--strict']);
    assert.equal(jsonlRes.status, 2);
    const jsonlJson = JSON.parse(jsonlRes.stdout);
    assert.equal(jsonlJson.source, 'jsonl');
    assert.equal(jsonlJson.verdict, 'BREACH');

    // Relaxed threshold passes JSONL ledger
    const relaxedRes = runCli('sla', ['--ledger', jsonlPath, '--max-p95-ms', '5000', '--strict']);
    assert.equal(relaxedRes.status, 0);

    // Bad flags exit 1
    for (const bad of [
      ['--unknown', '1'],
      ['--days', '0'],
      ['--min-availability', '101'],
      ['--json', '--markdown'],
      ['--strict=yes'],
      ['extraArg'],
    ]) {
      const r = runCli('sla', [...bad, '--db', dbPath]);
      assert.equal(r.status, 1, bad.join(' '));
      assert.equal(r.stdout, '');
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('v2.2.0 CLI: alerts --preview and webhook-preview render Slack/Discord/Generic offline with --strict SSRF exit 2', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v220-cli-prev-'));
  const dbPath = path.join(dir, 'relay.db');
  try {
    // alerts --preview --target slack with valid Slack URL -> exit 0, token never echoed
    const ok = runCli('alerts', [
      '--preview',
      '--target',
      'slack',
      '--event',
      'exceeded',
      '--url',
      `https://hooks.slack.com/services/${SECRET_SLACK_TOKEN}`,
      '--json',
      '--strict',
      '--db',
      dbPath,
    ]);
    assert.equal(ok.status, 0, ok.stderr);
    assert.ok(!ok.stdout.includes(SECRET_SLACK_TOKEN));
    assert.ok(!ok.stderr.includes(SECRET_SLACK_TOKEN));
    const parsed = JSON.parse(ok.stdout);
    assert.equal(parsed.format, WEBHOOK_PREVIEW_FORMAT);
    assert.equal(parsed.offlineOnly, true);
    assert.equal(parsed.networkRequestsSent, 0);
    assert.equal(parsed.ssrf.status, 'PASS');
    assert.equal(parsed.ssrf.maskedUrl, 'https://hooks.slack.com/***');
    assert.ok(Array.isArray(parsed.payload.blocks));

    // webhook-preview alias with SSRF metadata IP + --strict -> exit 2
    const ssrfFail = runCli('webhook-preview', [
      '--format',
      'discord',
      '--event',
      'sla_breach',
      '--url',
      'https://169.254.169.254/latest/meta-data/SECRET_TOKEN_XYZ',
      '--markdown',
      '--strict',
      '--db',
      dbPath,
    ]);
    assert.equal(ssrfFail.status, 2, ssrfFail.stderr);
    assert.match(ssrfFail.stdout, /SSRF Verdict:\*\* \*\*FAIL\*\*/);
    assert.ok(!ssrfFail.stdout.includes('SECRET_TOKEN_XYZ'));

    // IPv6 transition/site-local SSRF vectors must all return FAIL / safe: false and exit 2 under --strict
    for (const ipv6Url of [
      'https://[64:ff9b::169.254.169.254]/hook/SECRET_NAT64',
      'https://[::ffff:0:169.254.169.254]/hook/SECRET_V4TRANS',
      'https://[::10.0.0.1]/hook/SECRET_V4COMPAT',
      'https://[fec0::1]/hook/SECRET_SITELOCAL',
    ]) {
      const r = runCli('webhook-preview', ['--url', ipv6Url, '--json', '--strict', '--db', dbPath]);
      assert.equal(r.status, 2, `must exit 2 under --strict for ${ipv6Url}: ${r.stderr}`);
      const parsedIpv6 = JSON.parse(r.stdout);
      assert.equal(parsedIpv6.ssrf.status, 'FAIL', ipv6Url);
      assert.equal(parsedIpv6.ssrf.safe, false, ipv6Url);
      assert.doesNotMatch(r.stdout, /SECRET_/, `raw token must not leak for ${ipv6Url}`);
    }

    // alerts preview subcommand + --out
    const outFile = path.join(dir, 'preview.json');
    const sub = runCli('alerts', ['preview', '--target', 'generic', '--event', 'alert_center', '--json', '--out', outFile, '--db', dbPath]);
    assert.equal(sub.status, 0, sub.stderr);
    assert.match(sub.stdout, /0 network requests/);
    assert.equal(JSON.parse(fs.readFileSync(outFile, 'utf8')).target, 'generic');

    // Help text documents new commands
    const help = runCli('help', []);
    assert.match(help.stdout, /agentrelay sla /);
    assert.match(help.stdout, /agentrelay alerts --preview/);
    assert.match(help.stdout, /agentrelay webhook-preview/);

    // Invalid flags exit 1
    for (const bad of [
      ['--target', 'invalid'],
      ['--event', 'nope'],
      ['--target', 'slack', '--format', 'discord'],
      ['--json', '--markdown'],
      ['--bogus'],
    ]) {
      const r = runCli('webhook-preview', [...bad, '--db', dbPath]);
      assert.equal(r.status, 1, bad.join(' '));
      assert.equal(r.stdout, '');
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

/* ========================================================================= */
/* 5. REST API: GET /api/sla & GET /api/alerts/preview                        */
/* ========================================================================= */

test('v2.2.0 REST: GET /api/sla returns compliance report with nosniff + no-store and rejects invalid params (400)', async () => {
  await withServer({}, async (srv) => {
    const res = await fetch(`${srv.url}/api/sla`);
    assert.equal(res.status, 200);
    assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
    assert.match(res.headers.get('cache-control'), /no-store/);
    const body = await res.json();
    assert.equal(body.format, SLA_FORMAT);
    assert.equal(body.verdict, 'BREACH');
    assert.equal(body.counts.breach, 1);
    assert.equal(body.counts.warn, 1);
    assert.equal(body.counts.pass, 1);

    const alpha = await (await fetch(`${srv.url}/api/sla?days=30&workspace=alpha&maxP95Ms=5000`)).json();
    assert.equal(alpha.workspace, 'alpha');
    assert.equal(alpha.verdict, 'WARN', 'failoverRate=10% still triggers WARN');
    assert.equal(alpha.counts.breach, 0);

    for (const q of ['days=0', 'days=999', 'minAvailability=105', 'maxP95Ms=0', 'maxErrorRate=-1', 'sort=cost', 'days=7&days=14']) {
      const bad = await fetch(`${srv.url}/api/sla?${q}`);
      assert.equal(bad.status, 400, q);
      const text = await bad.text();
      assert.doesNotMatch(text, /at \w+ \(|\.mjs:\d+/);
    }
    assert.notEqual((await fetch(`${srv.url}/api/sla`, { method: 'POST' })).status, 200);
  });
});

test('v2.2.0 REST: GET /api/alerts/preview is offline, masks saved URL, rejects url/unknown params, enforces auth & Host', async () => {
  await withServer({ password: 'pw-v220' }, async (srv, hub) => {
    hub.saveAlertWebhookSettings({
      enabled: true,
      url: `https://hooks.slack.com/services/${SECRET_SLACK_TOKEN}`,
      events: ['warning', 'exceeded'],
      cooldownMinutes: 60,
    });
    // Auth required
    assert.equal((await fetch(`${srv.url}/api/sla`)).status, 401);
    assert.equal((await fetch(`${srv.url}/api/alerts/preview`)).status, 401);

    // Authorized preview
    const res = await fetch(`${srv.url}/api/alerts/preview?target=slack&event=sla_breach`, {
      headers: { Authorization: 'Bearer pw-v220' },
    });
    assert.equal(res.status, 200);
    assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
    assert.match(res.headers.get('cache-control'), /no-store/);
    const text = await res.text();
    assert.ok(!text.includes('pw-v220'));
    assert.ok(!text.includes(SECRET_SLACK_TOKEN));
    const prev = JSON.parse(text);
    assert.equal(prev.format, WEBHOOK_PREVIEW_FORMAT);
    assert.equal(prev.offlineOnly, true);
    assert.equal(prev.networkRequestsSent, 0);
    assert.equal(prev.ssrf.maskedUrl, 'https://hooks.slack.com/***');
    assert.equal(prev.ssrf.status, 'PASS');

    // Rejects url query param or unknown/bad params
    for (const q of ['url=https://hooks.slack.com/x', 'target=teams', 'event=bad', 'target=slack&target=discord']) {
      const bad = await fetch(`${srv.url}/api/alerts/preview?${q}`, { headers: { Authorization: 'Bearer pw-v220' } });
      assert.equal(bad.status, 400, q);
    }

    // DNS rebinding Host check
    assert.equal((await rawRequest(srv, { path: '/api/sla', host: 'evil.example' })).status, 403);
    assert.equal((await rawRequest(srv, { path: '/api/alerts/preview', host: 'evil.example' })).status, 403);
  });
});

/* ========================================================================= */
/* 6. Dashboard Card: Markup, CSP, Delegated Wiring & vm Sandbox              */
/* ========================================================================= */

test('v2.2.0 UI & CSP: Provider SLA Health card has zero inline handlers/styles/forms/CDNs and valid wiring', () => {
  const s = sectionHtml(SECTION);
  assert.match(s, /<h2 id="v220SlaHeading">Provider SLA Health<\/h2>/);
  for (const id of [
    'v220SlaDays',
    'v220SlaMinAvail',
    'v220SlaMaxP95',
    'v220SlaMaxErr',
    'v220SlaRefreshBtn',
    'v220SlaVerdict',
    'v220CountPass',
    'v220CountWarn',
    'v220CountBreach',
    'v220SlaMeta',
    'v220SlaRows',
    'v220SlaError',
  ]) {
    assert.match(s, new RegExp(`id="${id}"`), id);
  }

  for (const chunk of [s, panelScript.body, html]) {
    assert.deepEqual(chunk.match(/\son[a-z]+\s*=/gi) || [], []);
    assert.doesNotMatch(chunk, /javascript:/i);
    assert.doesNotMatch(chunk, /setAttribute\(\s*['"`](on[a-z]+|style)/i);
  }
  assert.doesNotMatch(s, /<form\b|data-submit-action|\sstyle\s*=/);
  assert.doesNotMatch(panelScript.body, /\sstyle\s*=|\.style\.|\beval\(|new Function|document\.write|insertAdjacentHTML|outerHTML/);
  assert.deepEqual(html.match(/<[a-z][^>]*\sstyle\s*=/gi) || [], [], 'zero style= attributes anywhere');
  assert.equal((html.match(/<form\s[^>]*>/gi) || []).length, 13, 'still exactly 13 <form> tags');
  assert.equal((html.match(/\sdata-submit-action\s*=\s*"/g) || []).length, 12, 'still exactly 12 delegated forms');
  assert.doesNotMatch(html, /\bnonce\s*=/i, 'nonce-free on disk');
  assert.deepEqual(html.match(/(?:src|href)\s*=\s*["']?(?:https?:)?\/\/[^"'\s>]+/gi) || [], [], 'zero external CDN URLs');

  // Every action is handled inside #v220SlaPanelScript and not in mainScript
  for (const action of ['sla-refresh', 'sla-days', 'sla-min-avail', 'sla-max-p95', 'sla-max-err']) {
    assert.ok(panelScript.body.includes(`=== '${action}'`), action);
    assert.ok(!mainScript.body.includes(`'${action}'`), `${action} stays in v220 panel script`);
  }
  assert.doesNotThrow(() => new vm.Script(panelScript.body, { filename: 'index.html#v220SlaPanelScript' }));
});

function fakeDom(fetchImpl) {
  const els = new Map();
  const listeners = {};
  const mkEl = (id) => {
    const classes = new Set();
    const attrs = {};
    return {
      id,
      innerHTML: '',
      textContent: '',
      value: '',
      className: '',
      dataset: {},
      section: SECTION,
      attrs,
      classList: { toggle: (c, on) => (on ? classes.add(c) : classes.delete(c)), contains: (c) => classes.has(c) },
      setAttribute: (k, v) => {
        attrs[k] = String(v);
      },
      getAttribute: (k) => attrs[k] ?? null,
      contains: (node) => node?.section === id,
      closest() {
        return this;
      },
    };
  };
  const el = (id) => {
    if (!els.has(id)) els.set(id, mkEl(id));
    return els.get(id);
  };
  el('v220SlaDays').value = '14';
  el('v220SlaMinAvail').value = '99';
  el('v220SlaMaxP95').value = '2500';
  el('v220SlaMaxErr').value = '2';
  el('v220SlaDays').dataset.changeAction = 'sla-days';
  el('v220SlaMinAvail').dataset.changeAction = 'sla-min-avail';
  el('v220SlaMaxP95').dataset.changeAction = 'sla-max-p95';
  el('v220SlaMaxErr').dataset.changeAction = 'sla-max-err';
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

test('v2.2.0 vm sandbox: renders SLA report, handles controls, escapes hostile XSS, drops stale responses, handles 401/errors', async () => {
  const sample = computeSlaReport({
    rows: [
      { tier: 'local', provider: 'lm-studio', latencyMs: 100, status: 'ok', actualCostUsd: 0, createdAt: NOW - 1000 },
      { tier: 'cloud', provider: EVIL_STR, latencyMs: 4000, status: 'error', actualCostUsd: 0.1, createdAt: NOW - 500 },
    ],
    nowMs: NOW,
  });
  const calls = [];
  const dom = fakeDom(async (url) => {
    calls.push(url);
    return jsonResponse(sample);
  });
  vm.runInNewContext(panelScript.body, dom.context);
  await flush();

  assert.equal(calls[0], '/api/sla?days=14&minAvailability=99&maxP95Ms=2500&maxErrorRate=2');
  assert.equal(dom.els('v220SlaVerdict').textContent, 'BREACH');
  assert.equal(dom.els('v220SlaVerdict').className, 'v220-verdict breach');
  assert.equal(dom.els('v220CountBreach').textContent, '1 breach');
  assert.equal(dom.els('v220CountPass').textContent, '1 pass');
  assert.ok(dom.els('v220SlaRows').innerHTML.includes('&lt;img src=x onerror=alert(1)&gt;'));
  assert.doesNotMatch(dom.els('v220SlaRows').innerHTML, /<img\b/i);

  // Control change + tampered value fallback
  dom.els('v220SlaDays').value = '30';
  dom.fire('change', dom.els('v220SlaDays'));
  await flush();
  assert.equal(calls.at(-1), '/api/sla?days=30&minAvailability=99&maxP95Ms=2500&maxErrorRate=2');

  dom.els('v220SlaMaxP95').value = '999999&evil=1';
  dom.fire('change', dom.els('v220SlaMaxP95'));
  await flush();
  assert.equal(dom.els('v220SlaMaxP95').value, '2500');

  // 401 unlock hint
  const locked = fakeDom(async () => jsonResponse({ error: 'Authentication required' }, 401));
  vm.runInNewContext(panelScript.body, locked.context);
  await flush();
  assert.match(locked.els('v220SlaMeta').textContent, /Unlock the board/);

  // Wrong format -> error box
  const wrong = fakeDom(async () => jsonResponse({ format: 'wrong' }));
  vm.runInNewContext(panelScript.body, wrong.context);
  await flush();
  assert.match(wrong.els('v220SlaError').textContent, /unexpected response/);

  // Stale out-of-order response is dropped
  const resolvers = [];
  const raceDom = fakeDom((url) => new Promise((resolve) => resolvers.push({ url, resolve })));
  vm.runInNewContext(panelScript.body, raceDom.context);
  raceDom.els('v220SlaDays').value = '30';
  raceDom.fire('change', raceDom.els('v220SlaDays'));
  assert.equal(resolvers.length, 2);
  const passReport = computeSlaReport({ rows: [], nowMs: NOW });
  resolvers[1].resolve(jsonResponse(passReport));
  await flush();
  resolvers[0].resolve(jsonResponse(sample));
  await flush();
  assert.equal(raceDom.els('v220SlaVerdict').textContent, 'PASS', 'late response did not overwrite newer state');
  assert.equal(raceDom.els(SECTION).dataset.loaded, '/api/sla?days=30&minAvailability=99&maxP95Ms=2500&maxErrorRate=2');
});

test('v2.2.0 sla: per-tier rollup & window cutoffs exclude old and future rows deterministically', () => {
  const rows = [
    // Too old (15 days ago for 14-day window)
    { tier: 'local', provider: 'old-prov', latencyMs: 9999, status: 'error', createdAt: NOW - 15 * DAY },
    // Future row (> nowMs)
    { tier: 'local', provider: 'future-prov', latencyMs: 9999, status: 'error', createdAt: NOW + 60_000 },
    // Inside window: local + overflow + cloud
    { tier: 'local', provider: 'lm-studio', latencyMs: 100, status: 'ok', actualCostUsd: 0, createdAt: NOW - 10 * DAY },
    { tier: 'overflow', provider: 'openrouter', latencyMs: 500, status: 'ok', actualCostUsd: 0.005, createdAt: NOW - 2 * DAY },
    { tier: 'cloud', provider: 'anthropic', latencyMs: 900, status: 'ok', actualCostUsd: 0.02, createdAt: NOW - DAY },
  ];
  const r = computeSlaReport({ rows, days: 14, nowMs: NOW });
  assert.equal(r.totals.requests, 3);
  assert.equal(r.verdict, 'PASS');
  assert.deepEqual(
    r.byTier.map((t) => [t.tier, t.requests, t.verdict]),
    [
      ['local', 1, 'PASS'],
      ['overflow', 1, 'PASS'],
      ['cloud', 1, 'PASS'],
    ]
  );
  assert.equal(r.providers.some((p) => p.provider === 'old-prov' || p.provider === 'future-prov'), false);
});

test('v2.2.0 webhook-preview: NOT_CONFIGURED dry-run mode and alerts --preview error cases', () => {
  const unconfigured = buildWebhookPreview({ target: 'slack', event: 'warning', url: '', appVersion: APP_VERSION, nowMs: NOW });
  assert.equal(unconfigured.ssrf.configured, false);
  assert.equal(unconfigured.ssrf.status, 'NOT_CONFIGURED');
  assert.equal(unconfigured.ssrf.safe, null);
  assert.equal(unconfigured.networkRequestsSent, 0);

  // Missing JSONL file on CLI exits 1 cleanly
  const missing = runCli('sla', ['--ledger', '/tmp/does-not-exist-agentrelay-v220.jsonl']);
  assert.equal(missing.status, 1);
  assert.match(missing.stderr, /JSONL ledger not found/);

  // alerts --preview rejects value on --preview and unknown flags
  const badPreviewVal = runCli('alerts', ['--preview=yes']);
  assert.equal(badPreviewVal.status, 1);
  assert.match(badPreviewVal.stderr, /--preview does not take a value/);
});

/* ========================================================================= */
/* 7. Served Page & Headless Chrome Verification                              */
/* ========================================================================= */

test('v2.2.0 server: served dashboard injects per-request CSP nonce on #v220SlaPanelScript', async () => {
  await withServer({}, async (srv) => {
    const res = await fetch(`${srv.url}/`);
    const csp = res.headers.get('content-security-policy') || '';
    const nonce = csp.match(/'nonce-([^']+)'/)[1];
    const body = await res.text();
    assert.match(body, new RegExp(`<script nonce="${nonce.replace(/[+/=]/g, '\\$&')}" id="v220SlaPanelScript">`));
    assert.match(body, /id="v220SlaSection"/);
    assert.deepEqual(body.match(/\son[a-z]+\s*=/gi) || [], []);
  });
});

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
      if (spawnSync(c, ['--version'], { encoding: 'utf8', timeout: 10_000 }).status === 0) return c;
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
  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v220-chrome-'));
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
    const page = (await (await fetch(`http://127.0.0.1:${port}/json/list`)).json()).find((t) => t.type === 'page');
    ws = new WebSocket(page.webSocketDebuggerUrl);
    await new Promise((resolve, reject) => {
      ws.onopen = resolve;
      ws.onerror = reject;
    });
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
        errors.push(`log: ${msg.params.entry.text}`);
      }
      if (msg.method === 'Runtime.consoleAPICalled' && (msg.params.type === 'error' || msg.params.type === 'assert')) {
        errors.push(`console.${msg.params.type}: ${msg.params.args.map((a) => a.value ?? a.description).join(' ')}`);
      }
      if (msg.method === 'Runtime.exceptionThrown') errors.push(`exception: ${JSON.stringify(msg.params.exceptionDetails)}`);
    };
    const send = (method, params = {}) =>
      new Promise((resolve) => {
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
      const r = await send('Runtime.evaluate', {
        expression: `(async () => JSON.stringify(await (${expr})))()`,
        awaitPromise: true,
        returnByValue: true,
      });
      if (r.result.exceptionDetails) throw new Error(`evaluate failed: ${JSON.stringify(r.result.exceptionDetails)}`);
      return r.result.result.value === undefined ? undefined : JSON.parse(r.result.result.value);
    };
    const until = (expr, label) => waitFor(() => evaluate(expr), 15_000, label);
    return await fn({ evaluate, until, errors, responses, requests });
  } finally {
    try {
      ws?.close();
    } catch {
      /* ignore */
    }
    proc.kill('SIGKILL');
    await new Promise((r) => setTimeout(r, 200));
    fs.rmSync(userDataDir, { recursive: true, force: true });
  }
}

test('v2.2.0 headless Chrome: Provider SLA Health card controls & refresh — zero console/CSP/404/third-party/XSS errors', { timeout: 90_000 }, async (t) => {
  const chromePath = findChrome();
  if (!chromePath) {
    t.diagnostic('Chrome not found (set CHROME_PATH); browser verification not run on this machine');
    return;
  }
  t.diagnostic(`using ${chromePath}`);
  await withServer({}, async (srv, hub) => {
    hub.logSavings({ workspace: 'xss', tier: 'cloud', provider: EVIL_STR, latencyMs: 300, status: 'ok' });
    await withChromePage(chromePath, `${srv.url}/`, async ({ evaluate, until, errors, responses, requests }) => {
      const waitLoaded = async (expectUrl, label) => {
        await until(`document.getElementById('${SECTION}').dataset.loaded === ${JSON.stringify(expectUrl)}`, label);
        return evaluate(`({
          verdict: document.getElementById('v220SlaVerdict').textContent,
          badge: document.getElementById('v220SlaVerdict').className,
          rows: [...document.querySelectorAll('#v220SlaRows tr[data-sla-verdict]')].map((r) => [r.dataset.slaProvider, r.dataset.slaVerdict]),
          injected: document.querySelectorAll('#${SECTION} img, #${SECTION} script, #${SECTION} iframe, #${SECTION} svg').length,
          styled: document.querySelectorAll('#${SECTION} [style]').length,
          errorHidden: document.getElementById('v220SlaError').classList.contains('hidden'),
        })`);
      };

      const first = await waitLoaded('/api/sla?days=14&minAvailability=99&maxP95Ms=2500&maxErrorRate=2', 'initial SLA load');
      assert.equal(first.verdict, 'BREACH');
      assert.equal(first.badge, 'v220-verdict breach');
      assert.equal(first.rows[0][1], 'BREACH');
      assert.equal(first.injected, 0);
      assert.equal(first.styled, 0);
      assert.equal(first.errorHidden, true);

      // Change maxP95 to 5000 and refresh
      await evaluate(`(() => { const s = document.getElementById('v220SlaMaxP95'); s.value = '5000'; s.dispatchEvent(new Event('change', { bubbles: true })); })()`);
      await waitLoaded('/api/sla?days=14&minAvailability=99&maxP95Ms=5000&maxErrorRate=2', 'maxP95=5000');

      const before = responses.filter((r) => r.url.includes('/api/sla?')).length;
      await evaluate(`document.getElementById('v220SlaRefreshBtn').click()`);
      await waitFor(() => responses.filter((r) => r.url.includes('/api/sla?')).length > before, 10_000, 'refresh SLA');

      await new Promise((r) => setTimeout(r, 400));
      const origin = new URL(srv.url).origin;
      assert.deepEqual(
        requests.filter((u) => !u.startsWith(origin) && !u.startsWith('data:') && !u.startsWith('about:')),
        [],
        'zero third-party requests'
      );
      assert.ok(responses.some((r) => r.url.includes('/api/sla') && r.status === 200));
      assert.ok(!responses.some((r) => r.status === 404));
      assert.deepEqual(await evaluate('window.__cspViolations'), [], 'zero CSP violations');
      assert.equal(await evaluate('window.__xss'), 0, 'zero XSS executions');
      assert.deepEqual(errors, [], 'zero console/network errors');
      assert.equal(await evaluate(`[...document.scripts].every((s) => s.nonce && s.nonce.length > 0)`), true);
      assert.equal(
        await evaluate(`[...document.querySelectorAll('*')].filter((el) => [...el.attributes].some((a) => /^on/i.test(a.name))).length`),
        0
      );
    });
  });
});

/* ========================================================================= */
/* 8. Release Verification                                                    */
/* ========================================================================= */

test('v2.2.0 release: version >= 2.2.0 everywhere, zero runtime dependencies, README + CHANGELOG updated', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  const [major, minor] = pkg.version.split('.').map(Number);
  assert.ok(major > 2 || (major === 2 && minor >= 2), `version ${pkg.version} is at least 2.2.0`);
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
  assert.match(readme, /## What's new in v2\.2\.0/);
  assert.match(readme, /agentrelay sla /);
  assert.match(readme, /agentrelay alerts --preview/);
  assert.match(readme, /GET \/api\/sla/);
  const changelog = fs.readFileSync(path.join(ROOT, 'CHANGELOG.md'), 'utf8');
  assert.match(changelog, /## \[2\.2\.0\]/);
  assert.ok(changelog.indexOf('[2.2.0]') < changelog.indexOf('[2.1.0]'));
});

test('v2.2.0 security audit: IPv6 transition/site-local SSRF vectors blocked across alerts, audit, preview, and CLI --strict', () => {
  const vectors = [
    ['NAT64 well-known metadata', '64:ff9b::169.254.169.254', 'https://[64:ff9b::169.254.169.254]/hook/SECRET_N64'],
    ['NAT64 well-known hex metadata', '64:ff9b::a9fe:a9fe', 'https://[64:ff9b::a9fe:a9fe]/hook/SECRET_N64H'],
    ['NAT64 local-use /48', '64:ff9b:1::10.0.0.1', 'https://[64:ff9b:1::10.0.0.1]/hook/SECRET_N64L'],
    ['IPv4-translated metadata', '::ffff:0:169.254.169.254', 'https://[::ffff:0:169.254.169.254]/hook/SECRET_V4T'],
    ['IPv4-translated private', '::ffff:0:10.0.0.1', 'https://[::ffff:0:10.0.0.1]/hook/SECRET_V4TP'],
    ['IPv4-compatible private', '::10.0.0.1', 'https://[::10.0.0.1]/hook/SECRET_V4C'],
    ['IPv4-compatible metadata', '::169.254.169.254', 'https://[::169.254.169.254]/hook/SECRET_V4CM'],
    ['deprecated site-local fec0::/10', 'fec0::1', 'https://[fec0::1]/hook/SECRET_SL1'],
    ['deprecated site-local feff::/10', 'feff::abcd', 'https://[feff::abcd]/hook/SECRET_SL2'],
  ];
  for (const [label, ip, url] of vectors) {
    assert.ok(blockedAddressReason(ip), `blockedAddressReason must block ${label} (${ip})`);
    assert.ok(privateAddressReason(ip), `privateAddressReason must block ${label} (${ip})`);
    assert.equal(validateAlertWebhookUrl(url).ok, false, `validateAlertWebhookUrl must reject ${label}`);
    const prev = validateWebhookUrlOffline(url, { target: 'generic' });
    assert.equal(prev.status, 'FAIL', `validateWebhookUrlOffline status must be FAIL for ${label}`);
    assert.equal(prev.safe, false, `validateWebhookUrlOffline safe must be false for ${label}`);
    assert.doesNotMatch(JSON.stringify(prev), /SECRET_/, `raw token must not leak for ${label}`);
  }
});
