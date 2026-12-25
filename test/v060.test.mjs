import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { buildTierReport, formatTierReportMarkdown } from '../src/analytics.mjs';
import { APP_VERSION, createHub } from '../src/hub.mjs';
import { handleMcpRequest } from '../src/mcp.mjs';
import {
  DEFAULT_COLD_START_POLICY,
  MAX_WAKE_ATTEMPTS,
  applyZdrGuard,
  assertZdrPayload,
  buildOverflowRequest,
  isColdStartResponse,
  normalizeColdStartPolicy,
  normalizePrivacyPolicy,
  resolveDenyDataCollection,
  runRoutineCompletion,
  withColdStartRetry,
} from '../src/providers.mjs';
import { startServer } from '../src/server.mjs';
import { runTaskOnLocalAi } from '../src/watchers.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const CLI_PATH = path.join(ROOT, 'bin', 'agentrelay.mjs');

const LOCAL_BASE = 'http://127.0.0.1:1234';
const COMPLETIONS = `${LOCAL_BASE}/v1/completions`;
const RESPONSES = `${LOCAL_BASE}/v1/responses`;
const OPENROUTER = 'https://openrouter.ai/api/v1/chat/completions';
const NOT_LOADED = { error: 'No models loaded. Please load a model in the developer page or use the `lms load` command.' };

const close = (a, b, eps = 1e-6) => Math.abs(Number(a) - Number(b)) < eps;

function makeTmpDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v060-'));
}

/**
 * Scripted fetch double keyed by exact URL. Each URL has a queue of responses;
 * the last entry repeats once the queue is drained. Records every call.
 */
function scriptedFetch(script) {
  const calls = [];
  const queues = new Map(Object.entries(script).map(([url, list]) => [url, [...list]]));
  const impl = async (url, init = {}) => {
    let body = null;
    try {
      body = init.body ? JSON.parse(init.body) : null;
    } catch {
      body = init.body;
    }
    calls.push({ url, method: init.method || 'GET', headers: init.headers || {}, body });
    assert.ok(queues.has(url), `unexpected fetch to ${url}`);
    const queue = queues.get(url);
    const next = queue.length > 1 ? queue.shift() : queue[0];
    if (next instanceof Error) throw next;
    const text = next.body === undefined ? '' : typeof next.body === 'string' ? next.body : JSON.stringify(next.body);
    return new Response(text, { status: next.status, headers: { 'Content-Type': 'application/json' } });
  };
  const urls = () => calls.map((c) => c.url);
  const count = (url) => calls.filter((c) => c.url === url).length;
  return { impl, calls, urls, count };
}

const OVERFLOW_OK = { status: 200, body: { choices: [{ message: { content: 'from overflow' } }], usage: { prompt_tokens: 12, completion_tokens: 4 } } };

/* ------------------------------------------------------------------------- */
/* 1. ZDR routing guard                                                       */
/* ------------------------------------------------------------------------- */

test('v0.6.0 ZDR: applyZdrGuard / assertZdrPayload / buildOverflowRequest enforce provider.data_collection = "deny"', () => {
  const original = { model: 'qwen/qwen4-35b-a3b', provider: { order: ['deepinfra'], data_collection: 'allow' } };
  const guarded = applyZdrGuard(original);
  assert.deepEqual(guarded.provider, { order: ['deepinfra'], data_collection: 'deny' }, 'forces deny and keeps other provider keys');
  assert.equal(original.provider.data_collection, 'allow', 'input payload is not mutated');
  assert.equal(applyZdrGuard({ model: 'm' }).provider.data_collection, 'deny', 'adds provider block when missing');

  const untouched = applyZdrGuard({ model: 'm', messages: [] }, { denyDataCollection: false });
  assert.deepEqual(untouched, { model: 'm', messages: [] }, 'opt-out leaves payload untouched');

  assert.throws(() => assertZdrPayload({ model: 'm' }), /ZDR guard/);
  assert.throws(() => assertZdrPayload({ provider: { data_collection: 'allow' } }), /ZDR guard/);
  assert.equal(assertZdrPayload(guarded), true);

  const req = buildOverflowRequest({ apiKey: 'sk-test-key', model: 'qwen/qwen4-35b-a3b', prompt: 'Summarize', maxTokens: 100, temperature: 0.2 });
  assert.equal(req.url, OPENROUTER);
  assert.equal(req.init.method, 'POST');
  assert.equal(req.init.headers.Authorization, 'Bearer sk-test-key');
  const sent = JSON.parse(req.init.body);
  assert.equal(sent.provider.data_collection, 'deny');
  assert.equal(sent.model, 'qwen/qwen4-35b-a3b');
  assert.equal(sent.max_tokens, 100);
  assert.deepEqual(sent.messages, [{ role: 'user', content: 'Summarize' }]);

  // Caller-supplied extra provider settings cannot downgrade ZDR
  const sneaky = buildOverflowRequest({ model: 'm', prompt: 'x', extra: { provider: { data_collection: 'allow', sort: 'price' } } });
  assert.deepEqual(JSON.parse(sneaky.init.body).provider, { data_collection: 'deny', sort: 'price' });

  const optOut = buildOverflowRequest({ model: 'm', prompt: 'x', denyDataCollection: false });
  assert.equal(JSON.parse(optOut.init.body).provider, undefined);
  assert.equal(optOut.init.headers.Authorization, undefined, 'no auth header without a key');
});

test('v0.6.0 ZDR: resolveDenyDataCollection precedence (request > per-AI > policy) with safe defaults', () => {
  const overflowAgent = { id: 'or-qwen', tier: 'overflow', provider: 'openrouter' };
  assert.deepEqual(resolveDenyDataCollection({ agent: overflowAgent }), { deny: true, source: 'policy', zdrRoute: true });
  assert.equal(resolveDenyDataCollection({}).deny, true, 'unknown route defaults to deny');
  assert.deepEqual(resolveDenyDataCollection({ agent: { id: 'qwen-local', tier: 'local', provider: 'lm-studio' } }), {
    deny: false,
    source: 'not-zdr-route',
    zdrRoute: false,
  });
  assert.equal(
    resolveDenyDataCollection({ agent: { id: 'x', tier: 'cloud', provider: 'custom', endpointUrl: 'https://openrouter.ai/api/v1' } }).deny,
    true,
    'any OpenRouter profile is ZDR-marked'
  );

  const policyOff = normalizePrivacyPolicy({ denyDataCollection: false });
  assert.equal(resolveDenyDataCollection({ agent: overflowAgent, policy: policyOff }).deny, false);

  const withOverride = normalizePrivacyPolicy({ agentOverrides: { 'or-qwen': false } });
  assert.deepEqual(resolveDenyDataCollection({ agent: overflowAgent, policy: withOverride }), { deny: false, source: 'agent', zdrRoute: true });
  assert.deepEqual(resolveDenyDataCollection({ agent: overflowAgent, policy: withOverride, override: true }), {
    deny: true,
    source: 'request',
    zdrRoute: true,
  });

  const cloudToo = normalizePrivacyPolicy({ zdr: 'on', zdrTiers: ['overflow', 'cloud'] });
  assert.equal(resolveDenyDataCollection({ agent: { id: 'c', tier: 'cloud', provider: 'anthropic' }, policy: cloudToo }).deny, true);

  assert.throws(() => normalizePrivacyPolicy({ zdrTiers: ['bogus'] }), /invalid tier/);
  assert.throws(() => normalizePrivacyPolicy({ denyDataCollection: 'maybe' }), /true or false/);
  assert.deepEqual(normalizePrivacyPolicy({ agentOverrides: { a: true } }, withOverride).agentOverrides, { 'or-qwen': false, a: true });
  assert.deepEqual(normalizePrivacyPolicy({ agentOverrides: { 'or-qwen': null } }, withOverride).agentOverrides, {});
});

test('v0.6.0 ZDR: hub privacy config, per-AI override, export/import, and overflow requests carry the guard', async () => {
  const hub = createHub({ dbPath: ':memory:' });
  const hub2 = createHub({ dbPath: ':memory:' });
  try {
    assert.equal(hub.getPrivacyPolicy().denyDataCollection, true, 'ZDR on by default');
    assert.deepEqual(hub.getPrivacyPolicy().zdrTiers, ['overflow']);

    hub.checkIn({ agentId: 'or-qwen', provider: 'openrouter', costTier: 'low', tier: 'overflow', inputCostPerM: 0.024, outputCostPerM: 0.144 });
    assert.equal(hub.resolveAgentZdr({ agentId: 'or-qwen' }).deny, true);

    hub.setAgentZdr({ agentId: 'or-qwen', denyDataCollection: false });
    assert.deepEqual(hub.resolveAgentZdr({ agentId: 'or-qwen' }), { deny: false, source: 'agent', zdrRoute: true });
    hub.setAgentZdr({ agentId: 'or-qwen', denyDataCollection: null });
    assert.deepEqual(hub.resolveAgentZdr({ agentId: 'or-qwen' }), { deny: true, source: 'policy', zdrRoute: true });

    hub.setPrivacyPolicy({ zdr: false });
    assert.equal(hub.resolveAgentZdr({ agentId: 'or-qwen' }).deny, false);
    hub.setPrivacyPolicy({ denyDataCollection: true });
    assert.throws(() => hub.setPrivacyPolicy({ zdrTiers: 'overflow' }), /must be an array/);

    // Export / import round-trip carries privacy + cold-start config
    hub.setColdStartPolicy({ wakeEndpoint: '/api/v0/load' });
    const snap = hub.exportConfig();
    assert.equal(snap.appVersion, APP_VERSION);
    assert.equal(snap.privacy.denyDataCollection, true);
    assert.equal(snap.coldStart.wakeEndpoint, '/api/v0/load');
    const dry = hub2.importConfig({ ...snap, privacy: { ...snap.privacy, denyDataCollection: false } }, { dryRun: true });
    assert.equal(dry.ok, true);
    assert.equal(dry.plan.privacy.denyDataCollection, false);
    assert.equal(hub2.getPrivacyPolicy().denyDataCollection, true, 'dry run writes nothing');
    const applied = hub2.importConfig(snap);
    assert.equal(applied.applied, true);
    assert.equal(hub2.getColdStartPolicy().wakeEndpoint, '/api/v0/load');
    const bad = hub2.importConfig({ coldStart: { wakeEndpoint: 'http://169.254.169.254/latest' } }, { dryRun: true });
    assert.equal(bad.ok, false);
    assert.match(bad.errors.join(' '), /wakeEndpoint/);

    // Overflow-only routine completion: payload must carry ZDR + auth, ledger records real usage cost
    const f = scriptedFetch({
      [OPENROUTER]: [{ status: 200, body: { choices: [{ message: { content: 'ok' } }], usage: { prompt_tokens: 10, completion_tokens: 5, cost: 0.00001 } } }],
    });
    const result = await runRoutineCompletion({
      hub,
      prompt: 'Summarize this note',
      overflow: { model: 'qwen/qwen4-35b-a3b', apiKey: 'sk-test', agentId: 'or-qwen' },
      fetchImpl: f.impl,
    });
    assert.equal(result.tier, 'overflow');
    assert.equal(result.zdr, true);
    assert.equal(result.zdrSource, 'policy');
    assert.equal(f.calls.length, 1);
    assert.equal(f.calls[0].body.provider.data_collection, 'deny');
    assert.equal(f.calls[0].headers.Authorization, 'Bearer sk-test');
    assert.equal(result.ledgerEntry.tier, 'overflow');
    assert.equal(result.ledgerEntry.inputTokensEst, 10);
    assert.ok(close(result.ledgerEntry.actualCostUsd, 0.00001));

    // Per-AI opt-out is honored (no provider block sent)
    hub.setAgentZdr({ agentId: 'or-qwen', denyDataCollection: false });
    const f2 = scriptedFetch({ [OPENROUTER]: [OVERFLOW_OK] });
    const r2 = await runRoutineCompletion({ hub, prompt: 'x', overflow: { model: 'm', agentId: 'or-qwen' }, fetchImpl: f2.impl });
    assert.equal(r2.zdr, false);
    assert.equal(f2.calls[0].body.provider, undefined);
  } finally {
    hub.close();
    hub2.close();
  }
});

/* ------------------------------------------------------------------------- */
/* 2. LM Studio HTTP 400 cold-start: single wake-up + single retry            */
/* ------------------------------------------------------------------------- */

test('v0.6.0 cold-start: HTTP 400 "no models loaded" → exactly one wake-up, one retry, recovered on local', async () => {
  const f = scriptedFetch({
    [COMPLETIONS]: [
      { status: 400, body: NOT_LOADED },
      { status: 200, body: { choices: [{ text: '<think>planning</think>Summary ready' }] } },
    ],
    [RESPONSES]: [{ status: 200, body: { id: 'resp_1', status: 'completed' } }],
    [OPENROUTER]: [OVERFLOW_OK],
  });
  const result = await runRoutineCompletion({
    prompt: 'Summarize the notes',
    local: { baseUrl: `${LOCAL_BASE}/`, model: 'qwen3.5-9b' },
    overflow: { model: 'qwen/qwen4-35b-a3b' },
    fetchImpl: f.impl,
  });
  assert.deepEqual(f.urls(), [COMPLETIONS, RESPONSES, COMPLETIONS], 'completion → wake-up → retry, never overflow');
  assert.deepEqual(f.calls[1].body, { model: 'qwen3.5-9b', input: 'ping', max_output_tokens: 1 }, 'lightweight JIT-load wake-up payload');
  assert.equal(f.calls[1].method, 'POST');
  assert.deepEqual(f.calls[0].body, f.calls[2].body, 'retry resends the original completion unchanged');
  assert.equal(result.tier, 'local');
  assert.equal(result.text, 'Summary ready');
  assert.equal(result.failover, false);
  assert.equal(result.coldStart.coldStartDetected, true);
  assert.equal(result.coldStart.wakeAttempts, 1);
  assert.equal(result.coldStart.wakeOk, true);
  assert.equal(result.coldStart.retried, true);
  assert.equal(result.coldStart.recovered, true);
  assert.equal(result.coldStart.initialStatus, 400);
  assert.equal(MAX_WAKE_ATTEMPTS, 1);
});

test('v0.6.0 cold-start: wake-up fails (HTTP 500 or network error) → no retry, fail over to ZDR overflow', async () => {
  for (const wakeFailure of [{ status: 500, body: { error: 'boom' } }, new Error('ECONNREFUSED')]) {
    const f = scriptedFetch({
      [COMPLETIONS]: [{ status: 400, body: '' }], // bare 400 with empty body
      [RESPONSES]: [wakeFailure],
      [OPENROUTER]: [OVERFLOW_OK],
    });
    const result = await runRoutineCompletion({
      prompt: 'Draft an email',
      local: { baseUrl: LOCAL_BASE, model: 'qwen3.5-9b' },
      overflow: { model: 'qwen/qwen4-35b-a3b', apiKey: 'sk-x' },
      fetchImpl: f.impl,
    });
    assert.deepEqual(f.urls(), [COMPLETIONS, RESPONSES, OPENROUTER]);
    assert.equal(f.count(COMPLETIONS), 1, 'original completion is NOT retried when the wake-up fails');
    assert.equal(f.count(RESPONSES), 1, 'exactly one wake-up');
    assert.equal(result.tier, 'overflow');
    assert.equal(result.failover, true);
    assert.match(result.failoverReason, /HTTP 400 \(wake-up failed: /);
    assert.equal(result.text, 'from overflow');
    assert.equal(result.zdr, true);
    assert.equal(f.calls[2].body.provider.data_collection, 'deny', 'failover request carries the ZDR guard');
    assert.equal(result.coldStart.wakeAttempts, 1);
    assert.equal(result.coldStart.wakeOk, false);
    assert.equal(result.coldStart.retried, false);
    assert.equal(result.coldStart.recovered, false);
  }
});

test('v0.6.0 cold-start: retry still failing never triggers a second wake-up (no infinite loop)', async () => {
  const f = scriptedFetch({
    [COMPLETIONS]: [{ status: 400, body: NOT_LOADED }], // repeats forever
    [RESPONSES]: [{ status: 200, body: {} }],
    [OPENROUTER]: [OVERFLOW_OK],
  });
  const result = await runRoutineCompletion({
    prompt: 'x',
    local: { baseUrl: LOCAL_BASE, model: 'qwen3.5-9b' },
    overflow: { model: 'm' },
    fetchImpl: f.impl,
  });
  assert.deepEqual(f.urls(), [COMPLETIONS, RESPONSES, COMPLETIONS, OPENROUTER]);
  assert.equal(f.count(RESPONSES), 1);
  assert.equal(result.coldStart.retried, true);
  assert.equal(result.coldStart.recovered, false);
  assert.equal(result.tier, 'overflow');

  // Same guarantee at the primitive level
  let attempts = 0;
  let wakes = 0;
  const out = await withColdStartRetry({
    attempt: async () => {
      attempts++;
      return new Response(JSON.stringify(NOT_LOADED), { status: 400 });
    },
    wake: async () => {
      wakes++;
      return { ok: true, status: 200 };
    },
  });
  assert.equal(attempts, 2);
  assert.equal(wakes, 1);
  assert.equal(out.ok, false);
  assert.equal(out.status, 400);
});

test('v0.6.0 cold-start: genuine 400s, other statuses, and a disabled policy never wake; local failure without overflow rejects', async () => {
  const f = scriptedFetch({
    [COMPLETIONS]: [{ status: 400, body: { error: { message: 'max_tokens must be a positive integer' } } }],
  });
  await assert.rejects(
    () => runRoutineCompletion({ prompt: 'x', local: { baseUrl: LOCAL_BASE }, fetchImpl: f.impl }),
    /HTTP 400, and no overflow provider is configured/
  );
  assert.deepEqual(f.urls(), [COMPLETIONS], 'no wake-up for a genuine bad request');

  const f2 = scriptedFetch({ [COMPLETIONS]: [{ status: 400, body: NOT_LOADED }], [OPENROUTER]: [OVERFLOW_OK] });
  const r2 = await runRoutineCompletion({
    prompt: 'x',
    local: { baseUrl: LOCAL_BASE },
    overflow: { model: 'm' },
    coldStartPolicy: { enabled: false },
    fetchImpl: f2.impl,
  });
  assert.deepEqual(f2.urls(), [COMPLETIONS, OPENROUTER], 'disabled policy goes straight to overflow');
  assert.equal(r2.coldStart.coldStartDetected, false);

  // Detector unit checks
  assert.equal(isColdStartResponse({ status: 400, bodyText: JSON.stringify(NOT_LOADED) }), true);
  assert.equal(isColdStartResponse({ status: 400, bodyText: '{"error":{"message":"Model qwen3.5-9b is not loaded"}}' }), true);
  assert.equal(isColdStartResponse({ status: 400, bodyText: '' }), true, 'bare 400 counts by default');
  assert.equal(isColdStartResponse({ status: 400, bodyText: '' }, { ...DEFAULT_COLD_START_POLICY, matchEmptyBody: false }), false);
  assert.equal(isColdStartResponse({ status: 404, bodyText: JSON.stringify(NOT_LOADED) }), false, 'only configured statuses');
  assert.equal(isColdStartResponse({ status: 400, bodyText: 'prompt too long' }), false);
  const custom = normalizeColdStartPolicy({ statuses: [400, 503], patterns: ['warming up'] });
  assert.equal(isColdStartResponse({ status: 503, bodyText: 'Server warming up' }, custom), true);
  assert.equal(isColdStartResponse({ status: 400, bodyText: JSON.stringify(NOT_LOADED) }, custom), false);

  // Policy validation: wake-up must stay on the same local server
  assert.throws(() => normalizeColdStartPolicy({ wakeEndpoint: 'http://169.254.169.254/latest' }), /wakeEndpoint/);
  assert.throws(() => normalizeColdStartPolicy({ wakeEndpoint: '//evil.example/x' }), /wakeEndpoint/);
  assert.throws(() => normalizeColdStartPolicy({ patterns: ['('] }), /invalid regular expression/);
  assert.throws(() => normalizeColdStartPolicy({ statuses: [200] }), /400-599/);
  assert.throws(() => normalizeColdStartPolicy({ wakePayload: [] }), /JSON object/);
  assert.throws(() => normalizeColdStartPolicy({ wakeTimeoutMs: 10 }), /wakeTimeoutMs/);
});

test('v0.6.0 cold-start: runTaskOnLocalAi uses the hub policy (custom wake endpoint) and recovers once', async () => {
  const hub = createHub({ dbPath: ':memory:' });
  try {
    hub.checkIn({
      agentId: 'local-runner',
      name: 'Local Runner',
      provider: 'lm-studio',
      quotaUnit: 'unlimited',
      costTier: 'free',
      endpointUrl: LOCAL_BASE,
      modelId: 'qwen3.5-9b',
    });
    const { task } = hub.createTask({ title: 'Summarize launch notes', complexity: 'light' });
    const { coldStart: policy } = hub.setColdStartPolicy({ wakeEndpoint: '/api/v0/load', wakePayload: { ttl: 300 } });
    assert.equal(policy.wakeEndpoint, '/api/v0/load');

    const wakeUrl = `${LOCAL_BASE}/api/v0/load`;
    const f = scriptedFetch({
      [COMPLETIONS]: [
        { status: 400, body: { error: 'Model is not loaded' } },
        { status: 200, body: { choices: [{ text: 'Done: 3 bullets' }] } },
      ],
      [wakeUrl]: [{ status: 200, body: { loaded: true } }],
    });
    const runRes = await runTaskOnLocalAi({ hub, taskId: task.id, agentId: 'local-runner', submitForReview: false, fetchImpl: f.impl });
    assert.equal(runRes.ok, true);
    assert.equal(runRes.output, 'Done: 3 bullets');
    assert.equal(runRes.task.status, 'done');
    assert.deepEqual(f.urls(), [COMPLETIONS, wakeUrl, COMPLETIONS]);
    assert.deepEqual(f.calls[1].body, { model: 'qwen3.5-9b', ttl: 300 });
    assert.equal(runRes.coldStart.recovered, true);

    assert.equal(hub.setColdStartPolicy({ reset: true }).coldStart.wakeEndpoint, '/v1/responses');
  } finally {
    hub.close();
  }
});

/* ------------------------------------------------------------------------- */
/* 3. Per-tier cost & savings analytics                                       */
/* ------------------------------------------------------------------------- */

function seedLedger(hub) {
  hub.checkIn({ agentId: 'or-qwen', provider: 'openrouter', costTier: 'low', tier: 'overflow', inputCostPerM: 0.024, outputCostPerM: 0.144 });
  hub.logSavings({ tier: 'local', provider: 'lm-studio', inputTokensEst: 20000, outputTokensEst: 1000, taskType: 'routine' });
  hub.logSavings({ agentId: 'or-qwen', inputTokensEst: 100000, outputTokensEst: 2000, taskType: 'long_context' });
  hub.logSavings({ tier: 'cloud', provider: 'claude-code', inputTokensEst: 10000, outputTokensEst: 500, taskType: 'interactive_coding' });
}

test('v0.6.0 analytics: per-tier JSON report (local_free / low_cost_overflow / primary_cloud) with net $ and % savings', () => {
  const hub = createHub({ dbPath: ':memory:' });
  try {
    seedLedger(hub);
    const report = hub.getTierReport({ days: 30 });
    assert.equal(report.format, 'agentrelay-tier-report');
    assert.equal(report.days, 30);
    assert.equal(report.workspace, 'all');
    assert.deepEqual(report.tiers.map((t) => t.key), ['local_free', 'low_cost_overflow', 'primary_cloud']);

    const local = report.byKey.local_free;
    assert.equal(local.requests, 1);
    assert.equal(local.totalTokens, 21000);
    assert.equal(local.actualSpendUsd, 0);
    assert.ok(close(local.baselineCloudCostUsd, 0.075)); // 20k × $3/M + 1k × $15/M
    assert.ok(close(local.netSavingsUsd, 0.075));
    assert.equal(local.savingsPct, 100);

    const overflow = report.byKey.low_cost_overflow;
    assert.equal(overflow.requests, 1);
    assert.ok(close(overflow.actualSpendUsd, 0.002688)); // 100k × $0.024/M + 2k × $0.144/M
    assert.ok(close(overflow.baselineCloudCostUsd, 0.33));
    assert.ok(close(overflow.netSavingsUsd, 0.327312));
    assert.equal(overflow.savingsPct, 99.19);

    const cloud = report.byKey.primary_cloud;
    assert.ok(close(cloud.actualSpendUsd, 0.0375));
    assert.ok(close(cloud.baselineCloudCostUsd, 0.0375));
    assert.equal(cloud.netSavingsUsd, 0);
    assert.equal(cloud.savingsPct, 0);

    const t = report.totals;
    assert.equal(t.requests, 3);
    assert.equal(t.inputTokens, 130000);
    assert.equal(t.outputTokens, 3500);
    assert.equal(t.totalTokens, 133500);
    assert.ok(close(t.actualSpendUsd, 0.040188));
    assert.ok(close(t.baselineCloudCostUsd, 0.4425));
    assert.ok(close(t.netSavingsUsd, 0.402312));
    assert.equal(t.savingsPct, 90.92);
    assert.equal(local.shareOfRequestsPct, 33.33);

    // Additive field on the existing summary (backwards compatible)
    const summary = hub.getSavingsSummary({ days: 30 });
    assert.equal(summary.totals.runs, 3);
    assert.equal(summary.tierReport.totals.requests, 3);
    assert.equal(hub.getBoard({}).ledger.tierReport.byKey.low_cost_overflow.requests, 1);

    // Workspace filter + empty report
    assert.equal(hub.getTierReport({ workspace: 'nothing-here' }).totals.requests, 0);
    const empty = buildTierReport({});
    assert.equal(empty.totals.savingsPct, 0);
    assert.equal(empty.tiers.length, 3);
  } finally {
    hub.close();
  }
});

test('v0.6.0 analytics: Markdown report renders the per-tier table and totals', () => {
  const hub = createHub({ dbPath: ':memory:' });
  try {
    seedLedger(hub);
    const md = hub.getTierReportMarkdown({ days: 30 });
    assert.match(md, /^# AgentRelay Per-Tier Cost & Savings Report/);
    assert.match(md, /- \*\*Total requests:\*\* 3/);
    assert.match(md, /- \*\*Net savings:\*\* \$0\.4023 \(90\.92%\)/);
    assert.match(md, /\| Tier \| Requests \| Input tokens \| Output tokens \| Total tokens \| Actual spend \| Cloud baseline \| Net savings \| Savings % \|/);
    assert.ok(md.includes('| `local_free` (Tier 1 · Free local) | 1 | 20,000 | 1,000 | 21,000 | $0.0000 | $0.0750 | $0.0750 | 100.00% |'));
    assert.ok(md.includes('| `low_cost_overflow` (Tier 2 · Low-cost overflow) | 1 | 100,000 | 2,000 | 102,000 | $0.0027 | $0.3300 | $0.3273 | 99.19% |'));
    assert.ok(md.includes('| `primary_cloud` (Tier 3 · Primary cloud) | 1 | 10,000 | 500 | 10,500 | $0.0375 | $0.0375 | $0.0000 | 0.00% |'));
    assert.ok(md.includes('| **Total** | 3 | 130,000 | 3,500 | 133,500 | $0.0402 | $0.4425 | $0.4023 | 90.92% |'));
    assert.equal(formatTierReportMarkdown(hub.getTierReport({ days: 30 })), md);
  } finally {
    hub.close();
  }
});

test('v0.6.0 CLI: report --markdown/--json, savings --markdown, zdr, cold-start, checkin --zdr', () => {
  const dir = makeTmpDir();
  const dbPath = path.join(dir, 'relay.db');
  const run = (args) =>
    execFileSync(process.execPath, [CLI_PATH, ...args, '--db', dbPath], {
      encoding: 'utf8',
      env: { ...process.env, AGENTRELAY_NO_OPEN: '1' },
    });
  try {
    const seed = createHub({ dbPath });
    try {
      seedLedger(seed);
    } finally {
      seed.close();
    }

    const md = run(['report', '--markdown', '--days', '30']);
    assert.match(md, /# AgentRelay Per-Tier Cost & Savings Report/);
    assert.match(md, /`low_cost_overflow`/);
    assert.match(md, /\| \*\*Total\*\* \| 3 \|/);

    const json = JSON.parse(run(['report', '--json']));
    assert.equal(json.format, 'agentrelay-tier-report');
    assert.equal(json.byKey.local_free.requests, 1);
    assert.equal(json.totals.savingsPct, 90.92);

    const outFile = path.join(dir, 'tiers.md');
    assert.match(run(['report', '--out', outFile]), /Wrote/);
    assert.match(fs.readFileSync(outFile, 'utf8'), /primary_cloud/);

    assert.match(run(['savings', '--markdown']), /Per-Tier Cost & Savings Report/);
    const savingsJson = JSON.parse(run(['savings', '--json']));
    assert.equal(savingsJson.totals.runs, 3, 'existing savings --json shape preserved');
    assert.equal(savingsJson.tierReport.totals.requests, 3);
    assert.match(run(['savings']), /3-Tier Savings/, 'existing text output preserved');

    // ZDR config via CLI
    assert.equal(JSON.parse(run(['zdr', '--json'])).privacy.denyDataCollection, true);
    assert.equal(JSON.parse(run(['zdr', 'off', '--json'])).privacy.denyDataCollection, false);
    assert.match(run(['zdr', 'on']), /Zero Data Retention guard: ON/);
    const agentOff = JSON.parse(run(['zdr', 'off', '--agent', 'or-qwen', '--json']));
    assert.equal(agentOff.privacy.agentOverrides['or-qwen'], false);
    assert.equal(agentOff.agent.deny, false);
    assert.equal(agentOff.agent.source, 'agent');
    assert.equal(JSON.parse(run(['zdr', 'clear', '--agent', 'or-qwen', '--json'])).agent.deny, true);

    const checked = JSON.parse(run(['checkin', '--agent', 'or-deepseek', '--provider', 'openrouter', '--tier', 'overflow', '--zdr', 'false']));
    assert.deepEqual(checked.zdr, { deny: false, source: 'agent', zdrRoute: true });

    // Cold-start config via CLI
    const cs = JSON.parse(run(['cold-start', 'set', '--endpoint', '/api/v0/load', '--statuses', '400,503', '--payload', '{"ttl":120}', '--json']));
    assert.equal(cs.coldStart.wakeEndpoint, '/api/v0/load');
    assert.deepEqual(cs.coldStart.statuses, [400, 503]);
    assert.deepEqual(cs.coldStart.wakePayload, { ttl: 120 });
    assert.equal(JSON.parse(run(['cold-start', 'off', '--json'])).coldStart.enabled, false);
    assert.match(run(['cold-start', 'reset']), /POST \/v1\/responses/);
    assert.throws(() => run(['cold-start', 'set', '--endpoint', 'http://evil.example/x']), /wakeEndpoint/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('v0.6.0 REST: /api/ledger/report (json + markdown) and /api/privacy', async () => {
  const hub = createHub({ dbPath: ':memory:' });
  const srv = await startServer({ hub, host: '127.0.0.1', port: 0 });
  const post = (route, body) =>
    fetch(`${srv.url}${route}`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
  try {
    seedLedger(hub);
    let res = await fetch(`${srv.url}/api/ledger/report?days=30`);
    assert.equal(res.status, 200);
    const report = await res.json();
    assert.equal(report.totals.requests, 3);
    assert.equal(report.byKey.low_cost_overflow.savingsPct, 99.19);

    res = await fetch(`${srv.url}/api/ledger/report?format=markdown`);
    assert.equal(res.status, 200);
    assert.match(res.headers.get('content-type'), /text\/markdown/);
    assert.match(await res.text(), /\| \*\*Total\*\* \| 3 \|/);

    res = await fetch(`${srv.url}/api/privacy`);
    let body = await res.json();
    assert.equal(body.privacy.denyDataCollection, true);
    assert.equal(body.coldStart.wakeEndpoint, '/v1/responses');

    res = await post('/api/privacy', { privacy: { agentOverrides: { 'or-qwen': false } }, coldStart: { wakeTimeoutMs: 45000 } });
    assert.equal(res.status, 200);
    body = await res.json();
    assert.equal(body.privacy.agentOverrides['or-qwen'], false);
    assert.equal(body.coldStart.wakeTimeoutMs, 45000);

    res = await post('/api/privacy', { coldStart: { wakeEndpoint: 'http://169.254.169.254/' } });
    assert.equal(res.status, 400);
    assert.match((await res.json()).error, /wakeEndpoint/);
  } finally {
    await srv.close();
    hub.close();
  }
});

test('v0.6.0 version is bumped consistently (package.json, export snapshot, MCP serverInfo)', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  const [major, minor] = pkg.version.split('.').map(Number);
  assert.ok(major > 0 || minor >= 6, `version ${pkg.version} is at least 0.6.0`);
  assert.equal(APP_VERSION, pkg.version);
  assert.deepEqual(pkg.dependencies ?? {}, {}, 'still zero runtime dependencies');

  const hub = createHub({ dbPath: ':memory:' });
  try {
    const init = handleMcpRequest(hub, { jsonrpc: '2.0', id: 1, method: 'initialize', params: {} });
    assert.equal(init.result.serverInfo.version, pkg.version);
  } finally {
    hub.close();
  }
});
