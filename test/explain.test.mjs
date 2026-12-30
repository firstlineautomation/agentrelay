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
  EXPLAIN_FORMAT,
  EXPLAIN_LIMITS,
  EXPLAIN_TRIGGER_IDS,
  buildRoutingExplanation,
  explainRouting,
  formatExplainJson,
  formatExplainMarkdown,
  normalizeExplainInput,
  parseExplainQuery,
} from '../src/explain.mjs';
import { APP_VERSION, createHub } from '../src/hub.mjs';
import { handleMcpRequest } from '../src/mcp.mjs';
import { startServer } from '../src/server.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const CLI_PATH = path.join(ROOT, 'bin', 'agentrelay.mjs');
const html = fs.readFileSync(path.join(ROOT, 'src', 'ui', 'index.html'), 'utf8');
const serverSrc = fs.readFileSync(path.join(ROOT, 'src', 'server.mjs'), 'utf8');

const NOW = Date.parse('2026-12-20T12:00:00.000Z');
const SECTION = 'v190ExplainSection';
const EVIL_WS = '<img src=x onerror=alert(1)>';
const OR_KEY = 'sk-or-v1-0123456789abcdefABCDEF9876';
const ANT_KEY = 'sk-ant-api03-QwErTyUiOpAsDfGh1234';

const scriptBlocks = [...html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)].map((m) => ({ attrs: m[1] || '', body: m[2] }));
const panelScript = scriptBlocks.find((s) => /id="v190ExplainPanelScript"/.test(s.attrs));
const mainScript = scriptBlocks.find((s) => s.body.includes('const CLICK_ACTIONS = {'));

function sectionHtml(id) {
  const start = html.indexOf(`<section class="sheet" id="${id}"`);
  assert.ok(start >= 0, `section #${id} exists`);
  const end = html.indexOf('</section>', start);
  return html.slice(start, end + '</section>'.length);
}

function assertNoSecrets(text, label = 'output') {
  for (const secret of [OR_KEY, ANT_KEY]) {
    assert.ok(!text.includes(secret), `${label} must not contain a raw secret`);
    assert.ok(!text.includes(secret.slice(10, 26)), `${label} must not echo secret characters`);
  }
}

/* Snapshot helpers (plain data, as returned by hub.getRoutingSnapshot()) */
const agent = (id, tier, extra = {}) => ({
  id, tier, status: 'active', quotaUnit: 'unlimited', quotaRemainingPct: 100, quotaHealth: 'unlimited', ...extra,
});
const LOCAL = agent('lm-local', 'local', { provider: 'lm-studio', modelId: 'qwen3.5-9b' });
const OVERFLOW = agent('openrouter', 'overflow', { provider: 'openrouter', modelId: 'qwen/qwen4-35b-a3b', inputCostPerM: 0.024, outputCostPerM: 0.144 });
const CLOUD = agent('claude', 'cloud', { provider: 'claude-code', modelId: 'claude-opus-5-5', quotaUnit: 'percent', quotaRemainingPct: 80, quotaHealth: 'healthy' });

function snapshot(overrides = {}) {
  return {
    agents: [LOCAL, OVERFLOW, CLOUD],
    budget: { dailyCapUsd: 1, monthlyCapUsd: 10, alertThresholdPct: 80, autoDowngradeToLocal: false },
    spentTodayUsd: 0,
    spentMonthUsd: 0,
    rules: { longContextChars: 15000, charsPerToken: 4, defaultOutputTokens: 800 },
    privacy: { denyDataCollection: true, zdrTiers: ['overflow'], agentOverrides: {} },
    workspacePolicy: null,
    ...overrides,
  };
}

const explain = (input, snap = snapshot()) => explainRouting(input, snap, { appVersion: APP_VERSION });
const trig = (x, id) => x.triggers.find((t) => t.id === id);
const chainOf = (x) => x.fallbackChain.map((f) => `${f.tier}:${f.status}`);
const expect400 = (fn, re) => {
  assert.throws(fn, (err) => {
    assert.equal(err.statusCode, 400);
    if (re) assert.match(err.message, re);
    return true;
  });
};

/* ========================================================================= */
/* 1. Input validation                                                        */
/* ========================================================================= */

test('v1.9.0 input: defaults — auto task, 2000 chars, 800 output tokens, no workspace, flags off, no extra spend', () => {
  assert.deepEqual(normalizeExplainInput({}), {
    taskType: 'auto', promptChars: 2000, expectedOutputTokens: 800, workspace: null,
    accuracySensitive: false, requiresTools: false, simulatedSpendUsd: 0,
  });
  assert.equal(normalizeExplainInput({}, { defaultOutputTokens: 1200 }).expectedOutputTokens, 1200, 'routing rule default output');
  assert.equal(normalizeExplainInput({ promptChars: '', expectedOutputTokens: null }).promptChars, 2000, 'blank → default');
});

test('v1.9.0 input: promptChars 0–2,000,000 and expectedOutputTokens 0–200,000 whole numbers only (400 otherwise)', () => {
  assert.equal(normalizeExplainInput({ promptChars: 0 }).promptChars, 0);
  assert.equal(normalizeExplainInput({ promptChars: '2000000' }).promptChars, EXPLAIN_LIMITS.maxPromptChars);
  assert.equal(normalizeExplainInput({ expectedOutputTokens: '0' }).expectedOutputTokens, 0);
  assert.equal(normalizeExplainInput({ expectedOutputTokens: 200000 }).expectedOutputTokens, 200000);
  for (const bad of [-1, 2000001, 1.5, 'abc', '1e3', '0x10', ' 12a', NaN, Infinity, true, {}, []]) {
    expect400(() => normalizeExplainInput({ promptChars: bad }), /promptChars must be a whole number between 0 and 2,000,000/);
  }
  for (const bad of [-1, 200001, '2.5', 'many']) {
    expect400(() => normalizeExplainInput({ expectedOutputTokens: bad }), /expectedOutputTokens must be a whole number between 0 and 200,000/);
  }
});

test('v1.9.0 input: workspace ≤ 128 printable chars; "all" / blank → global; control chars and non-strings → 400', () => {
  assert.equal(normalizeExplainInput({ workspace: 'w'.repeat(128) }).workspace, 'w'.repeat(128));
  assert.equal(normalizeExplainInput({ workspace: '  alpha  ' }).workspace, 'alpha');
  assert.equal(normalizeExplainInput({ workspace: 'ALL' }).workspace, null);
  assert.equal(normalizeExplainInput({ workspace: '   ' }).workspace, null);
  assert.equal(normalizeExplainInput({ workspace: EVIL_WS }).workspace, EVIL_WS, 'printable hostile text is data, escaped at render');
  expect400(() => normalizeExplainInput({ workspace: 'w'.repeat(129) }), /128 characters or fewer/);
  for (const bad of ['a\nb', 'a\u0000b', 'tab\there', 'x\u2028y', 'del\u007f']) {
    expect400(() => normalizeExplainInput({ workspace: bad }), /printable characters only/);
  }
  expect400(() => normalizeExplainInput({ workspace: 42 }), /workspace must be a string/);
});

test('v1.9.0 input: accuracySensitive / requiresTools accept only 0|1|true|false; simulatedSpendUsd 0–1,000,000', () => {
  for (const v of [true, 1, '1', 'true']) assert.equal(normalizeExplainInput({ accuracySensitive: v }).accuracySensitive, true);
  for (const v of [false, 0, '0', 'false', '', undefined]) assert.equal(normalizeExplainInput({ requiresTools: v }).requiresTools, false);
  for (const bad of ['yes', 'TRUE', 'on', 2, '01']) {
    expect400(() => normalizeExplainInput({ requiresTools: bad }), /requiresTools must be one of 0, 1, true, false/);
  }
  assert.equal(normalizeExplainInput({ simulatedSpendUsd: '2.5' }).simulatedSpendUsd, 2.5);
  assert.equal(normalizeExplainInput({ simulatedSpendUsd: 1000000 }).simulatedSpendUsd, 1000000);
  for (const bad of [-0.01, 1000000.01, 'abc', '1e2', NaN]) {
    expect400(() => normalizeExplainInput({ simulatedSpendUsd: bad }), /simulatedSpendUsd must be a number between 0 and 1,000,000/);
  }
});

test('v1.9.0 input: task types + aliases accepted; unknown task / unknown keys / requiresTools conflicts → 400 without echoing input', () => {
  for (const t of ['auto', 'routine', 'long_context', 'deep_review', 'interactive_coding', 'bulk', 'summary', 'long', 'review', 'coding', 'ROUTINE']) {
    assert.doesNotThrow(() => normalizeExplainInput({ taskType: t }), t);
  }
  expect400(() => normalizeExplainInput({ taskType: '<script>alert(1)</script>' }), /taskType must be one of/);
  expect400(() => normalizeExplainInput({ taskType: 'x'.repeat(40) }), /taskType must be one of/);
  expect400(() => normalizeExplainInput({ prompt: 'hello' }), /unknown explain field/);
  expect400(() => normalizeExplainInput([]), /must be an object/);
  for (const t of ['routine', 'bulk', 'long_context', 'deep_review', 'review']) {
    expect400(() => normalizeExplainInput({ taskType: t, requiresTools: true }), /requiresTools conflicts with taskType/);
  }
  assert.doesNotThrow(() => normalizeExplainInput({ taskType: 'coding', requiresTools: true }));
  assert.doesNotThrow(() => normalizeExplainInput({ taskType: 'auto', requiresTools: true }));
  try {
    normalizeExplainInput({ promptChars: '<b>9</b>' });
  } catch (err) {
    assert.ok(!err.message.includes('<b>'), 'value is never echoed');
  }
});

test('v1.9.0 query: parseExplainQuery maps task/chars/outTokens/... and rejects unknown or repeated params', () => {
  const q = parseExplainQuery(new URLSearchParams('task=review&chars=100&outTokens=5&workspace=alpha&accuracySensitive=1&requiresTools=false&simulatedSpendUsd=3'));
  assert.deepEqual(q, {
    taskType: 'review', promptChars: '100', expectedOutputTokens: '5', workspace: 'alpha',
    accuracySensitive: '1', requiresTools: 'false', simulatedSpendUsd: '3',
  });
  expect400(() => parseExplainQuery(new URLSearchParams('days=7')), /unknown query parameter/);
  expect400(() => parseExplainQuery(new URLSearchParams('taskType=routine')), /unknown query parameter/);
  expect400(() => parseExplainQuery(new URLSearchParams('chars=1&chars=2')), /chars may only be given once/);
  assert.deepEqual(parseExplainQuery(new URLSearchParams('')), {});
});

/* ========================================================================= */
/* 2. Routing tiers & triggers                                                */
/* ========================================================================= */

test('v1.9.0 routing: routine → free local Tier 1, chain local → overflow → cloud, zero cost, 100% savings', () => {
  const x = explain({ taskType: 'routine' });
  assert.equal(x.decision.tier, 'local');
  assert.equal(x.decision.tierNumber, 1);
  assert.equal(x.decision.agentId, 'lm-local');
  assert.equal(x.decision.model, 'qwen3.5-9b');
  assert.equal(x.decision.provider, 'lm-studio');
  assert.equal(x.decision.hypotheticalAgent, false);
  assert.ok(x.matchedTriggers.includes('routine -> local'));
  assert.ok(trig(x, 'routine').matched);
  assert.deepEqual(chainOf(x), ['local:selected', 'overflow:standby', 'cloud:standby']);
  assert.deepEqual(x.fallbackChain.map((f) => f.agentId), ['lm-local', 'openrouter', 'claude']);
  assert.equal(x.cost.estimatedCostUsd, 0);
  assert.equal(x.cost.savingsPct, 100);
  assert.equal(x.privacy.posture, 'local-only');
  assert.equal(x.privacy.dataLeavesMachine, false);
});

test('v1.9.0 routing: promptChars > 15000 → overflow (boundary: 15000 stays local); explicit routine is promoted', () => {
  const at = explain({ promptChars: 15000 });
  assert.equal(at.decision.tier, 'local');
  assert.equal(trig(at, 'long_context').matched, false);
  const over = explain({ promptChars: 15001 });
  assert.equal(over.decision.tier, 'overflow');
  assert.equal(over.decision.taskType, 'long_context');
  assert.ok(over.matchedTriggers.includes('promptChars > 15000 -> overflow'));
  assert.deepEqual(chainOf(over), ['overflow:selected', 'cloud:standby', 'local:standby']);
  const promoted = explain({ taskType: 'routine', promptChars: 40000 });
  assert.equal(promoted.decision.taskType, 'long_context');
  assert.match(trig(promoted, 'long_context').detail, /routine promoted to long_context/);
  const custom = explain({ promptChars: 6000 }, snapshot({ rules: { longContextChars: 5000 } }));
  assert.ok(custom.matchedTriggers.includes('promptChars > 5000 -> overflow'), 'threshold comes from the live routing rules');
});

test('v1.9.0 routing: accuracySensitive → overflow deep review (deepseek default when no agent), escalates routine', () => {
  const x = explain({ accuracySensitive: true });
  assert.equal(x.decision.tier, 'overflow');
  assert.equal(x.decision.taskType, 'deep_review');
  assert.ok(x.matchedTriggers.includes('accuracySensitive -> overflow'));
  const assumed = explain({ accuracySensitive: true }, snapshot({ agents: [] }));
  assert.equal(assumed.decision.model, 'deepseek/deepseek-v3.2');
  assert.equal(assumed.decision.hypotheticalAgent, true);
  const esc = explain({ taskType: 'routine', accuracySensitive: true });
  assert.equal(esc.decision.taskType, 'deep_review');
  assert.match(esc.trace.find((s) => s.id === 'classify').detail, /accuracySensitive escalates taskType "routine" to "deep_review"/);
});

test('v1.9.0 routing: requiresTools → primary cloud only; local and overflow listed as excluded tiers', () => {
  const x = explain({ requiresTools: true, promptChars: 50000, accuracySensitive: true });
  assert.equal(x.decision.tier, 'cloud');
  assert.equal(x.decision.agentId, 'claude');
  assert.equal(x.decision.taskType, 'interactive_coding');
  assert.ok(x.matchedTriggers.includes('requiresTools -> primary'));
  assert.equal(trig(x, 'accuracy_sensitive').matched, false, 'accuracy is already satisfied by cloud');
  assert.deepEqual(chainOf(x), ['cloud:selected']);
  assert.deepEqual(x.excludedTiers.map((e) => e.tier), ['local', 'overflow']);
  assert.equal(x.cost.estimatedCostUsd, x.cost.cloudBaselineCostUsd);
  assert.equal(x.cost.estimatedSavingsUsd, 0);
  assert.equal(x.privacy.posture, 'primary-cloud');
  const coding = explain({ taskType: 'coding', accuracySensitive: true });
  assert.equal(coding.decision.tier, 'cloud');
  assert.ok(coding.matchedTriggers.includes('taskType=interactive_coding -> cloud'));
});

test('v1.9.0 routing: unhealthy local AI → routine falls back to overflow (local_unavailable trigger)', () => {
  const sickLocal = { ...LOCAL, quotaUnit: 'percent', quotaRemainingPct: 2, quotaHealth: 'critical' };
  const x = explain({ taskType: 'routine' }, snapshot({ agents: [sickLocal, OVERFLOW, CLOUD] }));
  assert.equal(x.decision.tier, 'overflow');
  assert.equal(x.decision.agentId, 'openrouter');
  assert.ok(x.matchedTriggers.includes('no healthy local AI -> next tier'));
  assert.equal(x.decision.fallback, true);
  assert.equal(x.decision.hypotheticalAgent, false, 'a sick registered local AI is never replaced by an assumed default');
  assert.deepEqual(chainOf(x), ['overflow:selected', 'local:blocked', 'cloud:standby']);
  assert.equal(x.privacy.posture, 'zdr-enforced');
  assert.equal(x.privacy.dataCollection, 'deny');
});

test('v1.9.0 routing: no registered agents → assumed default providers are labelled hypothetical', () => {
  const x = explain({}, snapshot({ agents: [] }));
  assert.equal(x.decision.tier, 'local');
  assert.equal(x.decision.hypotheticalAgent, true);
  assert.equal(x.decision.agentId, 'sim-local');
  assert.ok(x.fallbackChain.every((f) => f.hypotheticalAgent === true));
  assert.match(formatExplainMarkdown(x), /\(assumed default\)/);
});

/* ========================================================================= */
/* 3. Workspace policy & budget                                               */
/* ========================================================================= */

const policy = (extra = {}) => ({ workspace: 'alpha', configured: true, preferLocal: false, requireZdr: true, monthlyCapUsd: null, spentMonthUsd: 0, notes: '', ...extra });

test('v1.9.0 policy: workspace preferLocal override keeps long-context work on local Tier 1', () => {
  const x = explain({ workspace: 'alpha', promptChars: 30000 }, snapshot({ workspacePolicy: policy({ preferLocal: true }) }));
  assert.equal(x.policy.source, 'workspace');
  assert.equal(x.policy.configured, true);
  assert.equal(x.decision.tier, 'local');
  assert.ok(x.matchedTriggers.includes('workspace preferLocal -> local'));
  assert.deepEqual(chainOf(x), ['local:selected', 'overflow:standby', 'cloud:standby']);
  assert.match(x.trace.find((s) => s.id === 'policy').detail, /Workspace "alpha" override: preferLocal ON, requireZdr ON, no monthly cap/);
});

test('v1.9.0 policy: workspace without a stored policy (or none given) → global default', () => {
  const x = explain({ workspace: 'gamma', promptChars: 30000 });
  assert.equal(x.policy.source, 'global');
  assert.equal(x.policy.configured, false);
  assert.match(x.policy.detail, /Workspace "gamma" has no policy override: global defaults apply/);
  assert.equal(explain({}).policy.detail, 'No workspace given: global defaults apply.');
  const ignored = explain({}, snapshot({ workspacePolicy: policy({ preferLocal: true }) }));
  assert.equal(ignored.policy.source, 'global', 'a policy only applies when a workspace is named');
});

test('v1.9.0 policy: requireZdr excludes non-ZDR Tier 2 providers → cloud; overflow shown as blocked', () => {
  const custom = agent('custom-api', 'overflow', { provider: 'custom', modelId: 'm1', endpointUrl: 'https://api.example.com/v1' });
  const snap = snapshot({ agents: [LOCAL, custom, CLOUD], privacy: { denyDataCollection: true, zdrTiers: [], agentOverrides: {} }, workspacePolicy: policy() });
  const x = explain({ workspace: 'alpha', taskType: 'review' }, snap);
  assert.equal(x.decision.tier, 'cloud');
  assert.ok(x.matchedTriggers.includes('workspace requireZdr -> ZDR-only overflow'));
  assert.match(trig(x, 'workspace_require_zdr').detail, /excluded non-ZDR Tier 2 provider\(s\) custom-api/);
  assert.deepEqual(chainOf(x), ['cloud:selected', 'overflow:blocked', 'local:standby']);
  const global = explain({ taskType: 'review' }, snap);
  assert.equal(global.decision.tier, 'overflow', 'without the workspace the same provider is allowed');
  assert.equal(global.privacy.posture, 'zdr-off');
});

test('v1.9.0 policy: workspace $0 cap blocks paid overflow → cloud; with preferLocal the block downgrades to local', () => {
  const x = explain({ workspace: 'alpha', promptChars: 30000 }, snapshot({ workspacePolicy: policy({ monthlyCapUsd: 0 }) }));
  assert.equal(x.decision.tier, 'cloud');
  assert.equal(x.budget.workspaceCap.blocksOverflow, true);
  assert.ok(x.matchedTriggers.includes('budgetThresholdExceeded -> fallback'));
  assert.equal(x.fallbackChain.find((f) => f.tier === 'overflow').status, 'blocked');
  const local = explain({ workspace: 'alpha', promptChars: 30000 }, snapshot({ workspacePolicy: policy({ monthlyCapUsd: 0, preferLocal: true }) }));
  assert.equal(local.decision.tier, 'local');
  assert.equal(local.decision.downgradedToLocal, true);
  assert.ok(local.matchedTriggers.includes('budgetThresholdExceeded -> auto-downgrade'));
});

test('v1.9.0 budget: simulated spend over the daily cap with auto-downgrade OFF → Tier 2 paused, cloud fallback', () => {
  const x = explain({ promptChars: 30000, simulatedSpendUsd: 1.5 });
  assert.equal(x.decision.tier, 'cloud');
  assert.equal(x.budget.status, 'exceeded');
  assert.equal(x.budget.withinBudget, false);
  assert.equal(x.budget.simulatedSpendUsd, 1.5);
  assert.equal(x.budget.spentTodayUsd, 1.5);
  assert.ok(x.matchedTriggers.includes('budgetThresholdExceeded -> fallback'));
  assert.equal(trig(x, 'budget_threshold_exceeded').matched, false);
  assert.deepEqual(chainOf(x), ['cloud:selected', 'overflow:blocked', 'local:standby']);
  assert.match(x.fallbackChain[1].note, /Global Tier 2 daily cap blocks paid overflow/);
});

test('v1.9.0 budget: budgetThresholdExceeded -> auto-downgrade routes blocked overflow work to free local Tier 1', () => {
  const snap = snapshot({ budget: { dailyCapUsd: 1, monthlyCapUsd: 10, alertThresholdPct: 80, autoDowngradeToLocal: true } });
  const x = explain({ accuracySensitive: true, simulatedSpendUsd: 2 }, snap);
  assert.equal(x.decision.tier, 'local');
  assert.equal(x.decision.downgradedToLocal, true);
  assert.ok(x.matchedTriggers.includes('budgetThresholdExceeded -> auto-downgrade'));
  assert.deepEqual(chainOf(x), ['local:selected', 'overflow:blocked', 'cloud:standby']);
  assert.match(x.trace.find((s) => s.id === 'budget').detail, /auto-downgrade ON \(applied\)/);
  assert.equal(x.cost.estimatedCostUsd, 0);
  const within = explain({ accuracySensitive: true }, snap);
  assert.equal(within.decision.tier, 'overflow', 'no downgrade while within budget');
  assert.deepEqual(chainOf(within), ['overflow:selected', 'local:standby', 'cloud:standby'], 'auto-downgrade puts local before cloud');
});

test('v1.9.0 budget: simulated spend adds to actual spend; alert threshold warning trigger', () => {
  const x = explain({ promptChars: 30000, simulatedSpendUsd: 0.6 }, snapshot({ spentTodayUsd: 0.5, spentMonthUsd: 0.5 }));
  assert.equal(x.budget.spentTodayUsd, 1.1);
  assert.equal(x.decision.tier, 'cloud', '0.5 actual + 0.6 hypothetical > $1 daily cap');
  const warn = explain({ simulatedSpendUsd: 0.85 });
  assert.ok(warn.matchedTriggers.includes('spend >= 80% of cap -> alert'));
  assert.equal(warn.decision.tier, 'local', 'routine work is unaffected');
  assert.equal(explain({}).budget.status, 'ok');
});

/* ========================================================================= */
/* 4. Cost, privacy, determinism, output safety                               */
/* ========================================================================= */

test('v1.9.0 cost: token math — overflow vs cloud baseline and savings; expectedOutputTokens = 0 honoured', () => {
  const x = explain({ promptChars: 40000, expectedOutputTokens: 1000 });
  assert.equal(x.cost.inputTokens, 10000);
  assert.equal(x.cost.outputTokens, 1000);
  assert.equal(x.cost.cloudBaselineCostUsd, 0.045); // 10k × $3/M + 1k × $15/M
  assert.equal(x.cost.estimatedCostUsd, 0.000384); // 10k × $0.024/M + 1k × $0.144/M
  assert.equal(x.cost.estimatedSavingsUsd, 0.044616);
  assert.equal(x.cost.savingsPct, 99.15);
  const zero = explain({ promptChars: 40000, expectedOutputTokens: 0 });
  assert.equal(zero.cost.outputTokens, 0);
  assert.equal(zero.cost.cloudBaselineCostUsd, 0.03);
  assert.equal(zero.cost.estimatedCostUsd, 0.00024);
  const empty = explain({ promptChars: 0, expectedOutputTokens: 0 });
  assert.equal(empty.cost.savingsPct, 0);
});

test('v1.9.0 parity: decision and cost match the live routing simulator (hub.simulateRouting) across scenarios', () => {
  const hub = createHub({ dbPath: ':memory:', now: () => NOW });
  try {
    hub.checkIn({ agentId: 'lm', provider: 'lm-studio', tier: 'local', modelId: 'qwen3.5-9b', quotaUnit: 'unlimited' });
    hub.checkIn({ agentId: 'or', provider: 'openrouter', tier: 'overflow', modelId: 'qwen/qwen4-35b-a3b' });
    hub.checkIn({ agentId: 'cc', provider: 'claude-code', tier: 'cloud', modelId: 'claude-opus-5-5' });
    const scenarios = [
      ['auto', 500, 100], ['auto', 15001, 400], ['routine', 90000, 2000], ['review', 3000, 800], ['coding', 100, 5], ['long', 1, 1],
    ];
    for (const [taskType, chars, out] of scenarios) {
      const sim = hub.simulateRouting({ taskType, inputChars: chars, estimatedOutputTokens: out });
      const x = buildRoutingExplanation(hub, { taskType, promptChars: chars, expectedOutputTokens: out });
      const label = `${taskType}/${chars}/${out}`;
      assert.equal(x.decision.tier, sim.tier, label);
      assert.equal(x.decision.agentId, sim.agentId, label);
      assert.equal(x.decision.model, sim.model, label);
      assert.equal(x.cost.estimatedCostUsd, sim.estimate.estimatedCostUsd, label);
      assert.equal(x.cost.cloudBaselineCostUsd, sim.estimate.cloudBaselineUsd, label);
      assert.equal(x.cost.estimatedSavingsUsd, sim.estimate.estimatedSavingsUsd, label);
    }
  } finally {
    hub.close();
  }
});

test('v1.9.0 privacy: ZDR posture flag — local-only, zdr-enforced, zdr-off (global guard off), primary-cloud', () => {
  assert.equal(explain({}).privacy.posture, 'local-only');
  const enforced = explain({ promptChars: 20000 });
  assert.equal(enforced.privacy.posture, 'zdr-enforced');
  assert.equal(enforced.privacy.denyDataCollection, true);
  assert.equal(enforced.privacy.dataLeavesMachine, true);
  const off = explain({ promptChars: 20000 }, snapshot({ privacy: { denyDataCollection: false, zdrTiers: ['overflow'], agentOverrides: {} } }));
  assert.equal(off.privacy.posture, 'zdr-off');
  assert.equal(off.privacy.dataCollection, 'allow');
  const ws = explain({ workspace: 'alpha', promptChars: 20000 }, snapshot({ workspacePolicy: policy() }));
  assert.equal(ws.privacy.source, 'workspace');
  assert.equal(explain({ requiresTools: true }).privacy.posture, 'primary-cloud');
});

test('v1.9.0 trace: deterministic 8-step trace, every trigger evaluated, no timestamps, read-only markers', () => {
  const a = explain({ promptChars: 22222, workspace: 'alpha' }, snapshot({ workspacePolicy: policy() }));
  const b = explain({ promptChars: 22222, workspace: 'alpha' }, snapshot({ workspacePolicy: policy() }));
  assert.equal(formatExplainJson(a), formatExplainJson(b));
  assert.equal(a.format, EXPLAIN_FORMAT);
  assert.equal(a.schemaVersion, 1);
  assert.equal(a.appVersion, APP_VERSION);
  assert.equal(a.readOnly, true);
  assert.equal(a.networkCalls, 0);
  assert.deepEqual(a.trace.map((s) => s.id), ['input', 'policy', 'classify', 'budget', 'select', 'fallback', 'cost', 'privacy']);
  assert.deepEqual(a.trace.map((s) => s.step), [1, 2, 3, 4, 5, 6, 7, 8]);
  assert.deepEqual(a.triggers.map((t) => t.id), [...EXPLAIN_TRIGGER_IDS]);
  assert.deepEqual(a.matchedTriggers, a.triggers.filter((t) => t.matched).map((t) => t.rule));
  assert.doesNotMatch(formatExplainJson(a), /generatedAt|\d{4}-\d{2}-\d{2}T\d{2}:/);
  assert.match(a.summary, /^Tier 2 \(Low-cost overflow\) · openrouter \/ qwen\/qwen4-35b-a3b · \$0\.\d{6} vs \$0\.\d{6} cloud \(saves [\d.]+%\)\.$/);
});

test('v1.9.0 secrets: API keys in workspace names / agent metadata are scrubbed; policy notes never appear', () => {
  const leaky = agent('openrouter', 'overflow', { provider: 'openrouter', modelId: `model-${OR_KEY}` });
  const snap = snapshot({ agents: [LOCAL, leaky, CLOUD], workspacePolicy: policy({ workspace: `ws ${ANT_KEY}`, notes: `rotate ${OR_KEY}` }) });
  const x = explain({ workspace: `ws ${ANT_KEY}`, promptChars: 20000 }, snap);
  const json = formatExplainJson(x);
  const md = formatExplainMarkdown(x);
  assertNoSecrets(json, 'json');
  assertNoSecrets(md, 'markdown');
  assert.match(json, /\[REDACTED\]/);
  assert.doesNotMatch(json, /rotate/, 'policy notes are never included');
});

test('v1.9.0 markdown: headings, trace, trigger + fallback tables; hostile names escaped', () => {
  const x = explain({ workspace: EVIL_WS, promptChars: 30000 }, snapshot({ workspacePolicy: policy({ workspace: EVIL_WS }) }));
  const md = formatExplainMarkdown(x);
  assert.match(md, /^# AgentRelay Routing Decision Explainer\n/);
  for (const h of ['## Decision trace', '## Triggers evaluated', '## Fallback chain']) assert.ok(md.includes(h), h);
  assert.match(md, /- \*\*Decision:\*\* Tier 2 · Low-cost overflow → openrouter \/ qwen\/qwen4-35b-a3b/);
  assert.match(md, /\| Rule \| Matched \| Detail \|/);
  assert.match(md, /\| promptChars \\> 15000 -\\> overflow \| yes \|/);
  assert.equal((md.match(/^\d\. \*\*/gm) || []).length, 8);
  assert.doesNotMatch(md, /(?<!\\)<img/, 'raw HTML never emitted (only backslash-escaped)');
  assert.ok(md.includes('\\<img src=x onerror=alert(1)\\>'));
  assert.match(md, /no network or LLM calls were made/);
});

/* ========================================================================= */
/* 5. Hub integration: read-only, zero network                                */
/* ========================================================================= */

test('v1.9.0 hub: buildRoutingExplanation is read-only (state version, ledger, events unchanged) and makes zero network calls', async () => {
  const hub = createHub({ dbPath: ':memory:', now: () => NOW });
  const realFetch = globalThis.fetch;
  const realRequest = http.request;
  let calls = 0;
  globalThis.fetch = async () => { calls += 1; throw new Error('network disabled'); };
  http.request = (...args) => { calls += 1; return realRequest(...args); };
  try {
    hub.checkIn({ agentId: 'lm', provider: 'lm-studio', tier: 'local', quotaUnit: 'unlimited' });
    hub.setWorkspacePolicy({ workspace: 'alpha', preferLocal: true, requireZdr: true, monthlyCapUsd: 5 });
    hub.logSavings({ workspace: 'alpha', tier: 'overflow', provider: 'openrouter', actualCostUsd: 0.2, inputTokensEst: 100 });
    const version = hub.getStateVersion();
    const rows = hub.getLedgerCompareRows({ days: 30, limit: 1000 }).rows.length;
    const board = JSON.stringify(hub.getBoard());
    for (const input of [{}, { workspace: 'alpha', promptChars: 50000 }, { requiresTools: true }, { accuracySensitive: true, simulatedSpendUsd: 99 }]) {
      buildRoutingExplanation(hub, input, { appVersion: APP_VERSION });
    }
    assert.equal(hub.getStateVersion(), version);
    assert.equal(hub.getLedgerCompareRows({ days: 30, limit: 1000 }).rows.length, rows);
    assert.equal(JSON.stringify(hub.getBoard()), board);
    assert.equal(calls, 0, 'no fetch / http.request calls');
  } finally {
    globalThis.fetch = realFetch;
    http.request = realRequest;
    hub.close();
  }
});

test('v1.9.0 hub: live snapshot — workspace policy, workspace spend, workspace-scoped agents and budget settings are used', () => {
  const hub = createHub({ dbPath: ':memory:', now: () => NOW });
  try {
    hub.checkIn({ agentId: 'alpha-local', provider: 'lm-studio', tier: 'local', workspace: 'alpha', quotaUnit: 'unlimited' });
    hub.setWorkspacePolicy({ workspace: 'alpha', preferLocal: false, requireZdr: true, monthlyCapUsd: 0.1 });
    hub.logSavings({ workspace: 'alpha', tier: 'overflow', provider: 'openrouter', actualCostUsd: 0.2, inputTokensEst: 100 });
    const x = buildRoutingExplanation(hub, { workspace: 'alpha', promptChars: 30000 });
    assert.equal(x.policy.source, 'workspace');
    assert.equal(x.budget.workspaceCap.capStatus, 'exceeded');
    assert.equal(x.budget.workspaceCap.spentMonthUsd, 0.2);
    assert.equal(x.decision.tier, 'cloud');
    assert.equal(x.fallbackChain.find((f) => f.tier === 'local').agentId, 'alpha-local');
    hub.setBudget({ autoDowngradeToLocal: true });
    const down = buildRoutingExplanation(hub, { workspace: 'alpha', promptChars: 30000 });
    assert.equal(down.decision.tier, 'local');
    assert.equal(down.decision.agentId, 'alpha-local');
    assert.equal(buildRoutingExplanation(hub, {}).decision.agentId, 'alpha-local', 'global view sees every workspace');
    assert.throws(() => buildRoutingExplanation(null, {}), /requires an AgentRelay hub/);
  } finally {
    hub.close();
  }
});

/* ========================================================================= */
/* 6. CLI                                                                     */
/* ========================================================================= */

const cliEnv = () => {
  const env = { ...process.env };
  delete env.AGENTRELAY_PASSWORD;
  return env;
};

function withCliDb(fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v190-cli-'));
  const dbPath = path.join(dir, 'relay.db');
  const hub = createHub({ dbPath });
  hub.checkIn({ agentId: 'lm', provider: 'lm-studio', tier: 'local', modelId: 'qwen3.5-9b', quotaUnit: 'unlimited' });
  hub.setWorkspacePolicy({ workspace: 'alpha', preferLocal: true });
  hub.close();
  const run = (args) => spawnSync(process.execPath, [CLI_PATH, 'explain', ...args, '--db', dbPath], { encoding: 'utf8', env: cliEnv() });
  try {
    return fn({ dir, run });
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

test('v1.9.0 CLI: agentrelay explain --json / --markdown (default) / --out with every task flag', () => {
  withCliDb(({ dir, run }) => {
    const ok = (args) => {
      const r = run(args);
      assert.equal(r.status, 0, `${args.join(' ')}: ${r.stderr}`);
      return r.stdout;
    };
    const json = JSON.parse(ok(['--json']));
    assert.equal(json.format, EXPLAIN_FORMAT);
    assert.equal(json.appVersion, APP_VERSION);
    assert.equal(json.decision.agentId, 'lm');
    const long = JSON.parse(ok(['--json', '--chars', '20000', '--out-tokens', '50']));
    assert.equal(long.decision.tier, 'overflow');
    assert.equal(long.input.expectedOutputTokens, 50);
    assert.equal(JSON.parse(ok(['--json', '--requires-tools'])).decision.tier, 'cloud');
    assert.equal(JSON.parse(ok(['--json', '--accuracy-sensitive'])).decision.taskType, 'deep_review');
    assert.equal(JSON.parse(ok(['--json', '--task', 'long', '--workspace', 'alpha'])).decision.tier, 'local', 'workspace preferLocal');
    assert.equal(JSON.parse(ok(['--json', '--task=review', '--simulated-spend', '5'])).decision.tier, 'cloud', 'daily cap blocks Tier 2');
    const md = ok(['--markdown']);
    assert.match(md, /^# AgentRelay Routing Decision Explainer/);
    assert.equal(ok([]), md, 'Markdown is the default');
    const outFile = path.join(dir, 'explain.json');
    assert.match(ok(['--json', '--out', outFile]), /Wrote .*explain\.json \(Tier 1 · qwen3\.5-9b\)/);
    assert.equal(JSON.parse(fs.readFileSync(outFile, 'utf8')).decision.tier, 'local');
    const help = spawnSync(process.execPath, [CLI_PATH, 'help'], { encoding: 'utf8' });
    assert.match(help.stdout, /agentrelay explain \[--task /);
    assert.match(help.stdout, /\[--accuracy-sensitive\] \[--requires-tools\]/);
  });
});

test('v1.9.0 CLI: invalid, unknown and conflicting explain flags exit 1 with a clear message and nothing on stdout', () => {
  withCliDb(({ run }) => {
    const cases = [
      [['--json', '--markdown'], /Choose only one of --json or --markdown/],
      [['--task', 'routine', '--requires-tools'], /requiresTools conflicts with taskType "routine"/],
      [['--task', 'nope'], /taskType must be one of/],
      [['--chars', '-5'], /promptChars must be a whole number/],
      [['--chars', '2000001'], /promptChars must be a whole number/],
      [['--out-tokens', '200001'], /expectedOutputTokens must be a whole number/],
      [['--chars'], /--chars must be given a value/],
      [['--workspace', 'w'.repeat(129)], /128 characters or fewer/],
      [['--workspace', ' '], /--workspace must not be blank/],
      [['--simulated-spend', 'lots'], /simulatedSpendUsd must be a number/],
      [['--accuracy-sensitive', 'yes'], /--accuracy-sensitive does not take a value/],
      [['--json=1'], /--json does not take a value/],
      [['--csv'], /Unknown flag\(s\) for explain: --csv/],
      [['--days', '7'], /Unknown flag\(s\) for explain: --days/],
      [['extra'], /Unexpected argument/],
    ];
    for (const [args, re] of cases) {
      const r = run(args);
      assert.equal(r.status, 1, args.join(' '));
      assert.match(r.stderr, re, args.join(' '));
      assert.equal(r.stdout, '', `${args.join(' ')}: nothing on stdout`);
    }
  });
});

/* ========================================================================= */
/* 7. REST API                                                                */
/* ========================================================================= */

async function withServer(opts, fn) {
  const hub = createHub({ dbPath: ':memory:', now: () => NOW });
  hub.checkIn({ agentId: 'lm', provider: 'lm-studio', tier: 'local', modelId: 'qwen3.5-9b', quotaUnit: 'unlimited' });
  hub.checkIn({ agentId: 'openrouter', provider: 'openrouter', tier: 'overflow', modelId: 'qwen/qwen4-35b-a3b' });
  hub.setWorkspacePolicy({ workspace: EVIL_WS, preferLocal: false, requireZdr: true, notes: `key ${OR_KEY}` });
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

test('v1.9.0 REST: GET /api/explain returns the JSON explanation with nosniff + no-store; params map onto the trace', async () => {
  await withServer({}, async (srv) => {
    const res = await fetch(`${srv.url}/api/explain`);
    assert.equal(res.status, 200);
    assert.match(res.headers.get('content-type'), /application\/json/);
    assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(res.headers.get('cache-control'), 'no-store');
    const d = await res.json();
    assert.equal(d.format, EXPLAIN_FORMAT);
    assert.equal(d.decision.tier, 'local');
    const qs = new URLSearchParams({ task: 'auto', chars: '30000', outTokens: '10', workspace: EVIL_WS, accuracySensitive: 'false', requiresTools: '0', simulatedSpendUsd: '0' });
    const text = await (await fetch(`${srv.url}/api/explain?${qs}`)).text();
    const x = JSON.parse(text);
    assert.equal(x.decision.tier, 'overflow');
    assert.equal(x.policy.source, 'workspace');
    assert.equal(x.policy.workspace, EVIL_WS);
    assert.equal(x.input.expectedOutputTokens, 10);
    assertNoSecrets(text, 'GET /api/explain');
    const tools = await (await fetch(`${srv.url}/api/explain?requiresTools=true&task=coding`)).json();
    assert.equal(tools.decision.tier, 'cloud');
    assert.equal((await (await fetch(`${srv.url}/api/explain?accuracySensitive=1`)).json()).decision.taskType, 'deep_review');
  });
});

test('v1.9.0 REST: /api/explain rejects out-of-bounds, malformed, unknown, repeated and conflicting params with 400', async () => {
  await withServer({}, async (srv) => {
    const bad = [
      'chars=-1', 'chars=2000001', 'chars=1.5', 'chars=abc', 'outTokens=200001', 'outTokens=-2',
      `workspace=${'w'.repeat(129)}`, 'workspace=a%0Ab', 'workspace=%00', 'accuracySensitive=yes', 'requiresTools=2',
      'task=%3Cscript%3E', 'task=routine&requiresTools=1', 'chars=1&chars=2', 'task=auto&task=routine',
      'days=7', 'format=json', 'callback=x', 'simulatedSpendUsd=-1', 'simulatedSpendUsd=1000001',
    ];
    for (const qs of bad) {
      const res = await fetch(`${srv.url}/api/explain?${qs}`);
      assert.equal(res.status, 400, qs);
      assert.equal(res.headers.get('cache-control'), 'no-store');
      const body = await res.json();
      assert.match(body.error, /must be|must contain printable|may only be given once|unknown query parameter|conflicts with/, qs);
      assert.doesNotMatch(JSON.stringify(body), /at .*\.mjs|<script/i);
    }
    for (const qs of ['chars=0', 'chars=2000000', 'outTokens=0', 'outTokens=200000', `workspace=${'w'.repeat(128)}`, 'chars=', 'task=']) {
      assert.equal((await fetch(`${srv.url}/api/explain?${qs}`)).status, 200, qs);
    }
    const post = await fetch(`${srv.url}/api/explain`, { method: 'POST', headers: { 'Content-Type': 'application/json', Origin: srv.url }, body: '{}' });
    assert.equal(post.status, 404, 'read-only: no write verbs');
  });
});

test('v1.9.0 REST: /api/explain requires auth with a password and enforces the loopback Host check; password never echoed', async () => {
  await withServer({ password: 'pw-v190-rest' }, async (srv) => {
    assert.equal((await fetch(`${srv.url}/api/explain`)).status, 401);
    assert.equal((await fetch(`${srv.url}/api/explain`, { headers: { Authorization: 'Bearer nope' } })).status, 401);
    const ok = await fetch(`${srv.url}/api/explain?chars=20000`, { headers: { Authorization: 'Bearer pw-v190-rest' } });
    assert.equal(ok.status, 200);
    const text = await ok.text();
    assert.equal(JSON.parse(text).decision.tier, 'overflow');
    assert.ok(!text.includes('pw-v190-rest'));
    assert.equal((await rawRequest(srv, { path: '/api/explain', host: 'attacker.example' })).status, 403);
    assert.equal((await rawRequest(srv, { path: '/api/explain', host: 'localhost.attacker.example:80' })).status, 403);
  });
});

/* ========================================================================= */
/* 8. Zero-CDN airgap hardening                                               */
/* ========================================================================= */

test('v1.9.0 airgap: dashboard HTML references zero third-party origins (no Google Fonts, no CDN polyfill, no remote imports)', () => {
  assert.doesNotMatch(html, /fonts\.googleapis\.com|fonts\.gstatic\.com|unpkg\.com|cdn\.jsdelivr|cdnjs/i);
  assert.doesNotMatch(html, /<link\b[^>]*href\s*=\s*["']?(https?:)?\/\//i, 'no remote <link>');
  assert.doesNotMatch(html, /<script\b[^>]*\bsrc\s*=/i, 'no external <script src>');
  assert.doesNotMatch(html, /\bimport\s*\(\s*['"`]https?:/i, 'no remote dynamic import');
  assert.doesNotMatch(html, /@import|url\(\s*['"]?https?:/i, 'no remote CSS');
  assert.doesNotMatch(html, /<(img|iframe|video|audio|source|object|embed)\b[^>]*\ssrc\s*=\s*["']https?:/i);
  assert.doesNotMatch(html, /"Space Grotesk"|"IBM Plex Mono"/, 'web fonts replaced by system stacks');
  assert.match(html, /--font-sans: system-ui,/);
  assert.match(html, /--font-mono: ui-monospace,/);
});

test('v1.9.0 airgap: dashboard CSP allows no third-party origins (font-src / style-src / script-src self + nonce only)', async () => {
  assert.doesNotMatch(serverSrc, /fonts\.googleapis|fonts\.gstatic|unpkg\.com/);
  await withServer({}, async (srv) => {
    const res = await fetch(`${srv.url}/`);
    const csp = res.headers.get('content-security-policy') || '';
    await res.text();
    const dir = (name) => (csp.split(';').map((s) => s.trim()).find((s) => s.startsWith(`${name} `)) || '');
    assert.doesNotMatch(csp, /https?:/, `no http(s) origins in the CSP: ${csp}`);
    assert.equal(dir('font-src'), "font-src 'self'");
    assert.equal(dir('style-src'), "style-src 'self' 'unsafe-inline'");
    assert.match(dir('script-src'), /^script-src 'nonce-[A-Za-z0-9+/=]+' 'self'$/);
    assert.equal(dir('connect-src'), "connect-src 'self'");
    assert.match(csp, /object-src 'none'/);
  });
});

test('v1.9.0 CSP: whole dashboard has zero inline on*= handlers, zero style= attributes, still exactly 13 <form> tags, nonce-free on disk', () => {
  assert.deepEqual(html.match(/\son[a-z]+\s*=/gi) || [], []);
  assert.deepEqual(html.match(/\sstyle\s*=\s*["'{$]/gi) || [], [], 'no inline style= attribute anywhere (markup or templates)');
  assert.equal((html.match(/<form\s/gi) || []).length, 13, 'no new <form> tags');
  assert.doesNotMatch(html, /\bnonce\s*=/i);
  const s = sectionHtml(SECTION);
  assert.doesNotMatch(s, /<form\b|data-submit-action|\sstyle\s*=|javascript:/i);
  assert.doesNotMatch(panelScript.body, /\.style\.|setAttribute\(\s*['"`](on[a-z]+|style)|\beval\(|new Function|document\.write|insertAdjacentHTML|outerHTML/);
});

/* ========================================================================= */
/* 9. Dashboard card: markup, wiring, vm sandbox                              */
/* ========================================================================= */

test('v1.9.0 UI: Routing Decision Explainer card — controls, Explain button, tier badge, cost tiles, triggers, chain, trace', () => {
  const s = sectionHtml(SECTION);
  assert.match(s, /<h2 id="v190ExplainHeading">Routing Decision Explainer<\/h2>/);
  assert.match(s, /<button type="button"[^>]*id="v190ExplainRunBtn"[^>]*data-action="explain-run"[^>]*>Explain<\/button>/);
  const from = s.indexOf('id="v190ExplainTask"');
  const opts = [...s.slice(from, s.indexOf('</select>', from)).matchAll(/<option value="([^"]+)"/g)].map((m) => m[1]);
  assert.deepEqual(opts, ['auto', 'routine', 'long_context', 'deep_review', 'interactive_coding']);
  assert.match(s, /id="v190ExplainChars"[^>]*min="0" max="2000000"/);
  assert.match(s, /id="v190ExplainOut"[^>]*min="0" max="200000"/);
  assert.match(s, /id="v190ExplainWorkspace"[^>]*maxlength="128"/);
  assert.match(s, /<input type="checkbox" id="v190ExplainAccuracy" data-change-action="explain-input" \/>/);
  assert.match(s, /<input type="checkbox" id="v190ExplainTools" data-change-action="explain-input" \/>/);
  for (const id of ['v190ExplainTier', 'v190ExplainModel', 'v190ExplainPolicy', 'v190ExplainPrivacy', 'v190ExplainCost', 'v190ExplainBaseline',
    'v190ExplainSavings', 'v190ExplainMeta', 'v190ExplainTriggers', 'v190ExplainChain', 'v190ExplainTrace', 'v190ExplainSpend']) {
    assert.match(s, new RegExp(`id="${id}"`), id);
  }
  assert.match(s, /id="v190ExplainError" role="alert"/);
  assert.ok(html.indexOf('id="v180AuditSection"') < html.indexOf(`id="${SECTION}"`), 'card sits after the audit card');
});

test('v1.9.0 dispatcher: explain-* actions handled only in the nonce-ready panel script via addEventListener; every interpolation escaped', () => {
  assert.ok(panelScript, 'v190ExplainPanelScript exists');
  const body = panelScript.body;
  assert.ok(body.includes(`=== 'explain-run'`));
  assert.ok(body.includes(`=== 'explain-input'`));
  for (const name of ['explain-run', 'explain-input']) assert.ok(!mainScript.body.includes(`'${name}'`), `${name} not in the main dispatcher`);
  for (const type of ['click', 'change', 'keydown']) assert.match(body, new RegExp(`document\\.addEventListener\\('${type}'`));
  assert.match(body, /fetch\(url, \{ credentials: 'same-origin'/);
  assert.doesNotThrow(() => new vm.Script(body, { filename: 'index.html#v190ExplainPanelScript' }));
  const tpl = body.slice(body.indexOf('const lists = {'), body.indexOf('for (const [id, markup]'));
  const interps = [...tpl.matchAll(/\$\{([^}]+\}?)\}/g)].map((m) => m[1].trim());
  assert.ok(interps.length >= 10, `found ${interps.length}`);
  for (const expr of interps) assert.match(expr, /^esc\(/, `interpolation is escaped: ${expr}`);
  const assigns = body.split('\n').filter((l) => l.includes('.innerHTML ='));
  assert.equal(assigns.length, 1);
  assert.match(assigns[0], /\$\(id\)\.innerHTML = markup/);
});

function fakeDom(fetchImpl) {
  const els = new Map();
  const listeners = {};
  const mkEl = (id) => {
    const classes = new Set();
    const attrs = {};
    return {
      id, innerHTML: '', textContent: '', value: '', checked: false, className: '', dataset: {}, section: SECTION, attrs,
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
  el('v190ExplainTask').value = 'auto';
  el('v190ExplainChars').value = '2000';
  el('v190ExplainOut').value = '800';
  el('v190ExplainSpend').value = '0';
  for (const id of ['v190ExplainTask', 'v190ExplainChars', 'v190ExplainOut', 'v190ExplainWorkspace', 'v190ExplainSpend', 'v190ExplainAccuracy', 'v190ExplainTools']) {
    el(id).dataset.changeAction = 'explain-input';
  }
  const document = { getElementById: el, addEventListener: (type, fn) => (listeners[type] ||= []).push(fn) };
  const fire = (type, target, extra = {}) => {
    const ev = { target, preventDefault() { ev.prevented = true; }, ...extra };
    for (const fn of listeners[type] || []) fn(ev);
    return ev;
  };
  return { els: el, fire, context: { document, fetch: fetchImpl, URLSearchParams, JSON, Number, String, Array, Object, Math, Error, Promise, console } };
}

const flush = () => new Promise((r) => setTimeout(r, 15));
const jsonResponse = (body, status = 200) => ({ ok: status >= 200 && status < 300, status, text: async () => JSON.stringify(body) });

async function bootPanel(makeBody = () => explain({ promptChars: 30000 })) {
  const calls = [];
  const dom = fakeDom(async (url, opts) => {
    calls.push({ url, opts });
    return jsonResponse(makeBody(url));
  });
  vm.runInNewContext(panelScript.body, dom.context);
  await flush();
  return { dom, calls };
}

test('v1.9.0 render: boots with the default controls; badge, model, policy, privacy, cost tiles, triggers, chain and trace filled', async () => {
  const { dom, calls } = await bootPanel();
  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, '/api/explain?task=auto&chars=2000&outTokens=800');
  assert.equal(calls[0].opts.credentials, 'same-origin');
  assert.equal(dom.els('v190ExplainTier').textContent, 'Tier 2 · overflow');
  assert.equal(dom.els('v190ExplainTier').className, 'v190-tier tier-overflow');
  assert.equal(dom.els('v190ExplainModel').textContent, 'openrouter / qwen/qwen4-35b-a3b');
  assert.equal(dom.els('v190ExplainPolicy').textContent, 'Global default policy');
  assert.equal(dom.els('v190ExplainPrivacy').textContent, 'Privacy: zdr-enforced');
  assert.equal(dom.els('v190ExplainCost').textContent, '$0.000295'); // 7,500 in × $0.024/M + 800 out × $0.144/M
  assert.equal(dom.els('v190ExplainBaseline').textContent, '$0.034500'); // 7,500 in × $3/M + 800 out × $15/M
  assert.equal(dom.els('v190ExplainSavings').textContent, '$0.034205 (99.14%)');
  assert.match(dom.els('v190ExplainTriggers').innerHTML, /^<li><span class="v190-trigger">promptChars &gt; 15000 -&gt; overflow<\/span>/);
  const chain = dom.els('v190ExplainChain').innerHTML;
  assert.equal((chain.match(/<li /g) || []).length, 3);
  assert.ok(chain.startsWith('<li data-tier="overflow"><strong>Tier 2 · Low-cost overflow</strong> · openrouter / qwen/qwen4-35b-a3b <span class="v190-status-selected">selected</span>'), chain);
  assert.equal((dom.els('v190ExplainTrace').innerHTML.match(/<li>/g) || []).length, 8);
  assert.match(dom.els('v190ExplainMeta').textContent, /^Tier 2 \(Low-cost overflow\)/);
  assert.equal(dom.els(SECTION).dataset.loaded, '/api/explain?task=auto&chars=2000&outTokens=800');
  assert.equal(dom.els('v190ExplainError').classList.contains('hidden'), true);

  const tools = await bootPanel(() => explain({ requiresTools: true }));
  assert.match(tools.dom.els('v190ExplainChain').innerHTML, /<span class="v190-status-excluded">excluded<\/span>/);
  assert.equal(tools.dom.els('v190ExplainTier').className, 'v190-tier tier-cloud');
});

test('v1.9.0 controls: inputs rebuild a bounded URL; invalid values never fetch; tampered task falls back; Enter + Explain re-run; foreign events ignored', async () => {
  const { dom, calls } = await bootPanel();
  const change = async (id, value, prop = 'value') => {
    dom.els(id)[prop] = value;
    dom.fire('change', dom.els(id));
    await flush();
    return calls.at(-1).url;
  };
  assert.equal(await change('v190ExplainTask', 'deep_review'), '/api/explain?task=deep_review&chars=2000&outTokens=800');
  assert.equal(await change('v190ExplainTask', 'evil<script>'), '/api/explain?task=auto&chars=2000&outTokens=800');
  assert.equal(dom.els('v190ExplainTask').value, 'auto');
  assert.equal(await change('v190ExplainChars', '20000'), '/api/explain?task=auto&chars=20000&outTokens=800');
  assert.equal(await change('v190ExplainWorkspace', '  alpha '), '/api/explain?task=auto&chars=20000&outTokens=800&workspace=alpha');
  assert.equal(await change('v190ExplainAccuracy', true, 'checked'), '/api/explain?task=auto&chars=20000&outTokens=800&workspace=alpha&accuracySensitive=1');
  assert.equal(await change('v190ExplainTools', true, 'checked'), '/api/explain?task=auto&chars=20000&outTokens=800&workspace=alpha&accuracySensitive=1&requiresTools=1');
  assert.equal(await change('v190ExplainSpend', '2.5'), '/api/explain?task=auto&chars=20000&outTokens=800&workspace=alpha&accuracySensitive=1&requiresTools=1&simulatedSpendUsd=2.5');
  const n = calls.length;
  for (const [id, value, re] of [
    ['v190ExplainChars', '-3', /Prompt chars must be a whole number/],
    ['v190ExplainChars', '2000001', /Prompt chars must be a whole number/],
    ['v190ExplainOut', '1.5', /Output tokens must be a whole number/],
    ['v190ExplainSpend', 'abc', /Extra Tier 2 spend must be a number/],
    ['v190ExplainWorkspace', 'w'.repeat(129), /Workspace must be 128 characters or fewer/],
  ]) {
    const before = dom.els(id).value;
    dom.els(id).value = value;
    dom.fire('change', dom.els(id));
    await flush();
    assert.match(dom.els('v190ExplainError').textContent, re);
    assert.equal(dom.els('v190ExplainError').classList.contains('hidden'), false);
    dom.els(id).value = before;
  }
  assert.equal(calls.length, n, 'invalid input never reaches the API');
  dom.fire('click', { section: SECTION, dataset: { action: 'explain-run' }, closest() { return this; } });
  await flush();
  assert.equal(calls.length, n + 1);
  const enter = dom.fire('keydown', dom.els('v190ExplainChars'), { key: 'Enter' });
  await flush();
  assert.equal(calls.length, n + 2);
  assert.equal(enter.prevented, true);
  dom.fire('keydown', dom.els('v190ExplainChars'), { key: 'a' });
  dom.fire('click', { section: 'elsewhere', dataset: { action: 'explain-run' }, closest() { return this; } });
  dom.fire('change', { section: 'elsewhere', value: '1', dataset: { changeAction: 'explain-input' }, closest() { return this; } });
  dom.fire('click', { section: SECTION, dataset: { action: 'audit-refresh' }, closest() { return this; } });
  dom.fire('click', { section: SECTION, closest() { return null; } });
  await flush();
  assert.equal(calls.length, n + 2, 'events outside the card or for other actions are ignored');
});

test('v1.9.0 escaping: hostile tiers / models / rules / notes / trace text from the API are escaped or allow-listed', async () => {
  const hostile = {
    decision: { tier: '"><script>alert(1)</script>', model: '<img src=x onerror=alert(2)>', provider: '<b>p</b>', hypotheticalAgent: 'yes' },
    policy: { source: 'workspace', workspace: EVIL_WS },
    privacy: { posture: '<svg onload=alert(3)>' },
    cost: { estimatedCostUsd: '<x>', cloudBaselineCostUsd: -5, estimatedSavingsUsd: 'NaN', savingsPct: 1e9 },
    triggers: [{ matched: true, rule: '<script>alert(4)</script>', detail: '<iframe src=javascript:alert(5)>' }, null, { matched: 'true', rule: 'x' }],
    fallbackChain: [{ tier: '<x>', tierLabel: '<b>T</b>', provider: '"><img>', model: '<i>', status: '"><x>', note: EVIL_WS }, null],
    excludedTiers: [{ tier: 'local', tierLabel: '<u>L</u>', reason: '<script>x</script>' }],
    trace: [{ title: '<h1>t</h1>', outcome: '<a href=javascript:alert(6)>o</a>', detail: EVIL_WS }],
    summary: '"><img src=x onerror=alert(7)>',
  };
  const { dom } = await bootPanel(() => hostile);
  assert.equal(dom.els('v190ExplainTier').textContent, '–');
  assert.equal(dom.els('v190ExplainTier').className, 'v190-tier tier-none');
  assert.equal(dom.els('v190ExplainModel').textContent, '<b>p</b> / <img src=x onerror=alert(2)>', 'textContent only');
  assert.equal(dom.els('v190ExplainPolicy').textContent, `Workspace override: ${EVIL_WS}`);
  assert.equal(dom.els('v190ExplainPrivacy').textContent, 'Privacy: unknown');
  assert.equal(dom.els('v190ExplainCost').textContent, '$0.000000');
  assert.equal(dom.els('v190ExplainBaseline').textContent, '$0.000000');
  assert.equal(dom.els('v190ExplainSavings').textContent, '$0.000000 (100.00%)');
  const lists = ['v190ExplainTriggers', 'v190ExplainChain', 'v190ExplainTrace'].map((id) => dom.els(id).innerHTML).join('');
  assert.doesNotMatch(lists, /<(img|script|svg|iframe|b|i|u|x|h1|a)\b/i);
  assert.ok(lists.includes('&lt;script&gt;alert(4)&lt;/script&gt;'));
  assert.ok(lists.includes('<li data-tier="unknown"><strong>&lt;b&gt;T&lt;/b&gt;</strong>'));
  assert.ok(lists.includes('<span class="v190-status-standby">standby</span>'), 'unknown status allow-listed');
  assert.equal((dom.els('v190ExplainTriggers').innerHTML.match(/<li>/g) || []).length, 1, 'only matched === true triggers');
  assert.equal(dom.els('v190ExplainMeta').textContent, hostile.summary);
});

test('v1.9.0 robustness: stale responses dropped; 401 unlock hint; 400 conflict shown via textContent; garbage JSON is safe', async () => {
  const resolvers = [];
  const dom = fakeDom((url) => new Promise((resolve) => resolvers.push({ url, resolve })));
  vm.runInNewContext(panelScript.body, dom.context);
  dom.els('v190ExplainTools').checked = true;
  dom.fire('change', dom.els('v190ExplainTools'));
  assert.equal(resolvers.length, 2);
  resolvers[1].resolve(jsonResponse(explain({ requiresTools: true })));
  await flush();
  resolvers[0].resolve(jsonResponse(explain({})));
  await flush();
  assert.equal(dom.els('v190ExplainTier').textContent, 'Tier 3 · cloud', 'late response did not overwrite the newer view');
  assert.match(dom.els(SECTION).dataset.loaded, /requiresTools=1$/);

  const locked = fakeDom(async () => jsonResponse({ error: 'Authentication required' }, 401));
  vm.runInNewContext(panelScript.body, locked.context);
  await flush();
  assert.match(locked.els('v190ExplainMeta').textContent, /Unlock the board/);

  const conflict = fakeDom(async () => jsonResponse({ error: 'requiresTools conflicts with taskType "<b>routine</b>"' }, 400));
  vm.runInNewContext(panelScript.body, conflict.context);
  await flush();
  assert.equal(conflict.els('v190ExplainError').textContent, 'Could not explain the route: requiresTools conflicts with taskType "<b>routine</b>"');
  assert.equal(conflict.els('v190ExplainMeta').textContent, 'Routing explanation unavailable.');

  const garbage = fakeDom(async () => ({ ok: true, status: 200, text: async () => 'not json' }));
  vm.runInNewContext(panelScript.body, garbage.context);
  await flush();
  assert.equal(garbage.els('v190ExplainChain').innerHTML, '<li>No fallback chain returned.</li>');
  assert.equal(garbage.els('v190ExplainTrace').innerHTML, '<li>No decision trace returned.</li>');
  assert.equal(garbage.els('v190ExplainTier').className, 'v190-tier tier-none');
});

test('v1.9.0 server: served dashboard carries the card; the panel script gets the fresh per-request nonce', async () => {
  await withServer({}, async (srv) => {
    const nonces = [];
    for (let i = 0; i < 2; i++) {
      const res = await fetch(`${srv.url}/`);
      const nonce = (res.headers.get('content-security-policy') || '').match(/'nonce-([^']+)'/)[1];
      nonces.push(nonce);
      const body = await res.text();
      assert.match(body, new RegExp(`<script nonce="${nonce.replace(/[+/=]/g, '\\$&')}" id="v190ExplainPanelScript">`));
      assert.match(body, /id="v190ExplainSection"/);
      assert.ok(body.match(/<script\b[^>]*>/g).every((t) => t.includes(`nonce="${nonce}"`)), 'every <script> carries the nonce');
      assert.doesNotMatch(body, /fonts\.googleapis|unpkg\.com/);
    }
    assert.notEqual(nonces[0], nonces[1]);
  });
});

/* ========================================================================= */
/* 10. Headless Chrome: zero third-party requests, zero errors / CSP / 404s   */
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
  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v190-chrome-'));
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
    return await fn({ evaluate, until, errors, responses, requests });
  } finally {
    try { ws?.close(); } catch { /* ignore */ }
    proc.kill('SIGKILL');
    await new Promise((r) => setTimeout(r, 200));
    fs.rmSync(userDataDir, { recursive: true, force: true });
  }
}

test('v1.9.0 headless Chrome: explainer card works end-to-end — zero third-party requests, console errors, CSP violations, 404s and XSS', { timeout: 90_000 }, async (t) => {
  const chromePath = findChrome();
  if (!chromePath && process.platform === 'win32') {
    t.skip('google-chrome not found on Windows runner (set CHROME_PATH); browser check is enforced on Linux');
    return;
  }
  assert.ok(chromePath, 'google-chrome is required for the airgap browser check (set CHROME_PATH)');
  await withServer({}, async (srv) => {
    await withChromePage(chromePath, `${srv.url}/`, async ({ evaluate, until, errors, responses, requests }) => {
      const snapshotExpr = `({
        loaded: document.getElementById('v190ExplainSection').dataset.loaded,
        tier: document.getElementById('v190ExplainTier').textContent,
        badge: document.getElementById('v190ExplainTier').className,
        model: document.getElementById('v190ExplainModel').textContent,
        policy: document.getElementById('v190ExplainPolicy').textContent,
        chain: [...document.querySelectorAll('#v190ExplainChain li')].map((li) => li.dataset.tier),
        trace: document.querySelectorAll('#v190ExplainTrace li').length,
        text: document.getElementById('v190ExplainSection').textContent,
        injected: document.querySelectorAll('#v190ExplainSection img, #v190ExplainSection script, #v190ExplainSection iframe, #v190ExplainSection svg').length,
        errorHidden: document.getElementById('v190ExplainError').classList.contains('hidden'),
        errorText: document.getElementById('v190ExplainError').textContent,
      })`;
      const waitLoaded = async (expected, label) => {
        await until(`document.getElementById('v190ExplainSection').dataset.loaded === ${JSON.stringify(expected)}`, label);
        return evaluate(snapshotExpr);
      };
      const setValue = (id, value) => evaluate(`(() => { const el = document.getElementById(${JSON.stringify(id)}); el.value = ${JSON.stringify(value)}; el.dispatchEvent(new Event('change', { bubbles: true })); })()`);

      const first = await waitLoaded('/api/explain?task=auto&chars=2000&outTokens=800', 'initial explain');
      assert.equal(first.tier, 'Tier 1 · local');
      assert.equal(first.badge, 'v190-tier tier-local');
      assert.equal(first.model, 'lm-studio / qwen3.5-9b');
      assert.deepEqual(first.chain, ['local', 'overflow', 'cloud']);
      assert.equal(first.trace, 8);

      await setValue('v190ExplainChars', '30000');
      const long = await waitLoaded('/api/explain?task=auto&chars=30000&outTokens=800', 'long context');
      assert.equal(long.tier, 'Tier 2 · overflow');
      assert.deepEqual(long.chain, ['overflow', 'cloud', 'local']);

      await setValue('v190ExplainWorkspace', EVIL_WS);
      const hostile = await waitLoaded(`/api/explain?${new URLSearchParams({ task: 'auto', chars: '30000', outTokens: '800', workspace: EVIL_WS })}`, 'hostile workspace');
      assert.equal(hostile.policy, `Workspace override: ${EVIL_WS}`);
      assert.ok(hostile.text.includes(EVIL_WS), 'hostile workspace shown as text');
      assert.equal(hostile.injected, 0);
      assertNoSecrets(hostile.text, 'rendered card');

      await evaluate(`(() => { const el = document.getElementById('v190ExplainTools'); el.click(); })()`);
      const tools = await waitLoaded(`/api/explain?${new URLSearchParams({ task: 'auto', chars: '30000', outTokens: '800', workspace: EVIL_WS, requiresTools: '1' })}`, 'requires tools');
      assert.equal(tools.tier, 'Tier 3 · cloud');
      assert.deepEqual(tools.chain, ['cloud', 'local', 'overflow'], 'selected + excluded tiers listed');

      // Conflicting flags → 400 surfaced in the error box (expected, deliberately not counted as a page error below)
      await setValue('v190ExplainTask', 'routine');
      await until(`!document.getElementById('v190ExplainError').classList.contains('hidden')`, 'conflict error');
      const conflict = await evaluate(snapshotExpr);
      assert.match(conflict.errorText, /requiresTools conflicts with taskType "routine"/);
      await evaluate(`(() => { const el = document.getElementById('v190ExplainTools'); el.click(); })()`);
      await until(`document.getElementById('v190ExplainError').classList.contains('hidden')`, 'conflict cleared');

      const before = requests.filter((u) => u.includes('/api/explain')).length;
      await evaluate(`document.getElementById('v190ExplainRunBtn').click()`);
      await waitFor(() => requests.filter((u) => u.includes('/api/explain')).length > before, 10_000, 'Explain button request');

      await new Promise((r) => setTimeout(r, 500));
      const origin = new URL(srv.url).origin;
      const thirdParty = requests.filter((u) => !u.startsWith(`${origin}/`) && !/^(data|blob|about):/.test(u));
      assert.deepEqual(thirdParty, [], 'zero outbound third-party network requests');
      assert.ok(!requests.some((u) => /fonts\.googleapis|fonts\.gstatic|unpkg/.test(u)));
      assert.ok(!responses.some((r) => r.status === 404), `zero 404 responses: ${JSON.stringify(responses.filter((r) => r.status >= 400))}`);
      const unexpected = errors.filter((e) => !/network 400: .*\/api\/explain\?.*task=routine.*requiresTools=1/.test(e) && !/status of 400/.test(e));
      assert.deepEqual(unexpected, [], 'zero console errors / exceptions / network errors (besides the deliberate 400)');
      assert.ok(responses.filter((r) => r.status === 400).every((r) => r.url.includes('/api/explain?') && r.url.includes('requiresTools=1')), 'only the deliberate conflict returned 400');
      assert.deepEqual(await evaluate('window.__cspViolations'), [], 'zero securitypolicyviolation events');
      assert.equal(await evaluate('window.__xss'), 0, 'hostile names never executed');
      assert.equal(await evaluate(`[...document.scripts].every((s) => s.nonce && s.nonce.length > 0)`), true);
      assert.equal(await evaluate(`[...document.querySelectorAll('*')].filter((el) => [...el.attributes].some((a) => /^on/i.test(a.name))).length`), 0, 'zero inline handlers in the live DOM');
      // Served markup has zero style= attributes (checked statically above); scripts may still set CSSOM properties
      // (el.style.width), which CSP permits and which are not inline style= attributes. The card itself sets none.
      assert.equal(await evaluate(`document.querySelectorAll('#v190ExplainSection [style]').length`), 0, 'zero style attributes in the card');
      assert.equal(await evaluate(`document.querySelectorAll('#v190ExplainSection form').length`), 0);
      assert.equal(await evaluate(`[...document.styleSheets].every((s) => !s.href || s.href.startsWith(location.origin))`), true, 'no remote stylesheets');
      assert.equal(await evaluate(`[...document.fonts].filter((f) => f.status === 'error').length`), 0, 'no failed font loads');
    });
  });
});

/* ========================================================================= */
/* 11. Release                                                                */
/* ========================================================================= */

test('v1.9.0 release: version 1.9.0 everywhere, zero runtime dependencies, README + CHANGELOG updated', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  const [major, minor] = pkg.version.split('.').map(Number);
  assert.ok(major > 1 || (major === 1 && minor >= 9), `version ${pkg.version} is at least 1.9.0`);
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
  assert.match(readme, /## What's new in v1\.9\.0/);
  assert.match(readme, /agentrelay explain/);
  assert.match(readme, /GET \/api\/explain/);
  assert.match(readme, /airgap|zero-CDN/i);
  const changelog = fs.readFileSync(path.join(ROOT, 'CHANGELOG.md'), 'utf8');
  assert.match(changelog, /## \[1\.9\.0\]/);
  assert.ok(changelog.indexOf('[1.9.0]') < changelog.indexOf('[1.8.0]'));
});
