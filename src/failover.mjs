/**
 * v1.1.0 — Multi-Tier Failover Chain Verifier.
 *
 * `verifyFailoverChain()` proves, deterministically and offline, that AgentRelay's
 * 3-tier cascade behaves as designed:
 *
 *   Tier 1 local (LM Studio)  →  Tier 2 ZDR overflow (OpenRouter)  →  Tier 3 primary cloud
 *
 * Two kinds of scenario are run:
 *
 *  - `execution` scenarios drive the REAL production code path
 *    (`runRoutineCompletion()` with its single cold-start wake-up retry and the
 *    ZDR guard) against an in-memory mock `fetch`. Mock endpoints live under the
 *    reserved `.invalid` TLD (RFC 6761) and the mock never touches the network, so
 *    no real request can ever leave the process. When Tier 1 and Tier 2 both fail,
 *    the chain hands the work to Tier 3 (the primary cloud assistant itself).
 *  - `routing` scenarios run the REAL router (`recommendTier()` through the pure
 *    `simulateRouting()`) with explicit budget / health inputs.
 *
 * No hub, no SQLite, no ledger, no settings, no events: zero DB mutation by design.
 * Zero dependencies: only local modules and JS built-ins.
 */

import { DEFAULT_COLD_START_POLICY, DEFAULT_PRIVACY_POLICY, runRoutineCompletion } from './providers.mjs';
import { DEFAULT_BUDGET, TIER_LABELS } from './router.mjs';
import { TIER_NUMBERS, simulateRouting } from './simulator.mjs';

/** Mock endpoints: `.invalid` is guaranteed never to resolve (RFC 6761). */
export const MOCK_LOCAL_BASE_URL = 'http://tier1-local.failover.invalid:1234';
export const MOCK_OVERFLOW_BASE_URL = 'https://tier2-overflow.failover.invalid/api/v1';

const TIER1_MODES = new Set(['healthy', 'cold-start', 'down', 'error']);
const TIER2_MODES = new Set(['healthy', 'down', 'none']);
const VALID_TIERS = new Set(['local', 'overflow', 'cloud']);
const MAX_CUSTOM_SCENARIOS = 50;

const PROMPT =
  '<|im_start|>user\nSummarize: AgentRelay failover verification probe.<|im_end|>\n<|im_start|>assistant\n<think>\n\n</think>\n\n';

/** Built-in scenarios covering the full cascade. Frozen so callers can't mutate them. */
export const DEFAULT_FAILOVER_SCENARIOS = Object.freeze(
  [
    {
      id: 'tier1-healthy',
      name: 'Tier 1 local healthy',
      description: 'Routine work runs on the free local AI with no failover and no wake-up.',
      mode: 'execution',
      tier1: 'healthy',
      tier2: 'healthy',
      expect: { tier: 'local', failover: false, wakeAttempts: 0, overflowCalls: 0 },
    },
    {
      id: 'tier1-cold-start',
      name: 'Tier 1 cold-start HTTP 400 wake-up',
      description: 'An unloaded model answers HTTP 400; exactly ONE wake-up is sent, then the original request is retried once and succeeds locally.',
      mode: 'execution',
      tier1: 'cold-start',
      tier2: 'healthy',
      expect: { tier: 'local', failover: false, coldStartDetected: true, wakeAttempts: 1, coldStartRecovered: true, overflowCalls: 0 },
    },
    {
      id: 'tier1-down-tier2-zdr',
      name: 'Tier 1 down → Tier 2 ZDR overflow',
      description: 'The local AI is unreachable; work fails over to OpenRouter with provider.data_collection = "deny".',
      mode: 'execution',
      tier1: 'down',
      tier2: 'healthy',
      expect: { tier: 'overflow', failover: true, zdrDeny: true, overflowCalls: 1 },
    },
    {
      id: 'tier2-budget-exceeded-auto-downgrade',
      name: 'Tier 2 monthly budget exceeded + autoDowngradeToLocal',
      description: 'Long-context work that would use Tier 2 is downgraded to free local Tier 1 once the monthly cap is reached.',
      mode: 'routing',
      task: { taskType: 'long_context', inputChars: 60000, estimatedOutputTokens: 800 },
      localHealthy: true,
      budget: { monthlyCapUsd: 5, dailyCapUsd: 0, autoDowngradeToLocal: true },
      spentMonthUsd: 5.25,
      spentTodayUsd: 0,
      expect: { tier: 'local', downgradedToLocal: true, budgetStatus: 'exceeded' },
    },
    {
      id: 'tier2-budget-exceeded-no-downgrade',
      name: 'Tier 2 monthly budget exceeded, auto-downgrade OFF → Tier 3',
      description: 'With autoDowngradeToLocal off, capped Tier 2 work goes to the primary cloud AI instead.',
      mode: 'routing',
      task: { taskType: 'long_context', inputChars: 60000, estimatedOutputTokens: 800 },
      localHealthy: true,
      budget: { monthlyCapUsd: 5, dailyCapUsd: 0, autoDowngradeToLocal: false },
      spentMonthUsd: 5.25,
      spentTodayUsd: 0,
      expect: { tier: 'cloud', downgradedToLocal: false, budgetStatus: 'exceeded' },
    },
    {
      id: 'tier2-down-tier3-cloud',
      name: 'Tier 2 down → Tier 3 main cloud',
      description: 'Local is unreachable and OpenRouter answers HTTP 503; the chain hands the work to the primary cloud AI.',
      mode: 'execution',
      tier1: 'down',
      tier2: 'down',
      expect: { tier: 'cloud', failover: true, handoff: true, overflowCalls: 1 },
    },
    {
      id: 'interactive-coding-tier3',
      name: 'Interactive coding always Tier 3',
      description: 'Interactive multi-file coding stays on the primary cloud AI even when Tier 1 and Tier 2 are healthy and within budget.',
      mode: 'routing',
      task: { taskType: 'interactive_coding', inputChars: 2000, estimatedOutputTokens: 800 },
      localHealthy: true,
      budget: {},
      spentMonthUsd: 0,
      spentTodayUsd: 0,
      expect: { tier: 'cloud' },
    },
  ].map((s) => Object.freeze({ ...s, expect: Object.freeze({ ...s.expect }) }))
);

function isPlainObject(v) {
  return Boolean(v) && typeof v === 'object' && !Array.isArray(v);
}

function jsonResponse(status, body) {
  return new Response(body === undefined ? '' : JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

/**
 * In-memory fetch for one execution scenario. Records every call; any URL outside the
 * two mock endpoints throws, so an accidental real request is impossible.
 */
function createMockFetch({ tier1, tier2 }, calls) {
  let localCompletionAttempts = 0;
  return async function mockFetch(url, init = {}) {
    const href = String(url);
    let body = null;
    try {
      body = init.body ? JSON.parse(init.body) : null;
    } catch {
      body = null;
    }
    const record = (target, endpoint, status, error = '') => {
      calls.push({ target, endpoint, status, ...(error ? { error } : {}), ...(target === 'tier2' ? { dataCollection: body?.provider?.data_collection ?? null } : {}) });
    };
    if (init.redirect !== undefined && init.redirect !== 'error' && href.startsWith(MOCK_LOCAL_BASE_URL)) {
      throw new Error('local requests must use redirect: "error"');
    }

    if (href === `${MOCK_LOCAL_BASE_URL}/v1/completions`) {
      localCompletionAttempts++;
      if (tier1 === 'down') {
        record('tier1', '/v1/completions', null, 'ECONNREFUSED');
        throw new TypeError('fetch failed (ECONNREFUSED)');
      }
      if (tier1 === 'error') {
        record('tier1', '/v1/completions', 500);
        return jsonResponse(500, { error: 'internal error' });
      }
      if (tier1 === 'cold-start' && localCompletionAttempts === 1) {
        record('tier1', '/v1/completions', 400);
        return jsonResponse(400, { error: 'No models loaded. Please load a model in LM Studio.' });
      }
      record('tier1', '/v1/completions', 200);
      return jsonResponse(200, { choices: [{ text: 'Local summary OK.' }] });
    }
    if (href === `${MOCK_LOCAL_BASE_URL}/v1/responses`) {
      record('tier1', '/v1/responses (wake-up)', 200);
      return jsonResponse(200, { output: [] });
    }
    if (href === `${MOCK_OVERFLOW_BASE_URL}/chat/completions`) {
      if (tier2 === 'down') {
        record('tier2', '/chat/completions', 503);
        return jsonResponse(503, { error: { message: 'service unavailable' } });
      }
      record('tier2', '/chat/completions', 200);
      return jsonResponse(200, {
        choices: [{ message: { content: 'Overflow summary OK.' } }],
        usage: { prompt_tokens: 40, completion_tokens: 6 },
      });
    }
    record('unexpected', href, null, 'blocked');
    throw new Error('failover verifier: unexpected request blocked (no real network calls are allowed)');
  };
}

function check(name, expected, actual) {
  return { name, expected, actual, passed: expected === actual };
}

async function runExecutionScenario(def, { coldStartPolicy, privacyPolicy }) {
  const calls = [];
  const fetchImpl = createMockFetch(def, calls);
  let outcome;
  try {
    const r = await runRoutineCompletion({
      prompt: PROMPT,
      local: { baseUrl: MOCK_LOCAL_BASE_URL, model: 'qwen3.5-9b', agentId: 'failover-mock-local' },
      overflow:
        def.tier2 === 'none'
          ? null
          : {
              baseUrl: MOCK_OVERFLOW_BASE_URL,
              model: 'qwen/qwen4-35b-a3b',
              agentId: 'failover-mock-overflow',
              provider: 'openrouter',
              agent: { id: 'failover-mock-overflow', tier: 'overflow', provider: 'openrouter' },
              timeoutMs: 5000,
            },
      coldStartPolicy,
      privacyPolicy,
      fetchImpl,
      maxTokens: 250,
      temperature: 0.3,
      stop: ['<|im_end|>'],
      timeoutMs: 5000,
      hub: null,
    });
    outcome = {
      tier: r.tier,
      failover: Boolean(r.failover),
      handoff: false,
      failoverReason: r.failoverReason || '',
      coldStart: r.coldStart || null,
      zdrDeny: r.tier === 'overflow' ? r.zdr === true : null,
    };
  } catch (err) {
    // Tier 1 and Tier 2 both failed: the chain escalates to the primary cloud assistant (Tier 3)
    outcome = {
      tier: 'cloud',
      failover: true,
      handoff: true,
      failoverReason: String(err?.message || 'Tier 1 and Tier 2 failed'),
      coldStart: err?.coldStart || null,
      zdrDeny: null,
    };
  }

  const overflowCalls = calls.filter((c) => c.target === 'tier2');
  const e = def.expect;
  const checks = [check('tier', e.tier, outcome.tier)];
  if (e.failover !== undefined) checks.push(check('failover', e.failover, outcome.failover));
  if (e.handoff !== undefined) checks.push(check('handoff to Tier 3', e.handoff, outcome.handoff));
  if (e.wakeAttempts !== undefined) checks.push(check('wake-up attempts', e.wakeAttempts, outcome.coldStart?.wakeAttempts ?? 0));
  if (e.coldStartDetected !== undefined) checks.push(check('cold start detected', e.coldStartDetected, Boolean(outcome.coldStart?.coldStartDetected)));
  if (e.coldStartRecovered !== undefined) checks.push(check('cold start recovered', e.coldStartRecovered, Boolean(outcome.coldStart?.recovered)));
  if (e.overflowCalls !== undefined) checks.push(check('Tier 2 calls', e.overflowCalls, overflowCalls.length));
  if (e.zdrDeny !== undefined) {
    checks.push(check('ZDR provider.data_collection = "deny"', e.zdrDeny, outcome.zdrDeny === true && overflowCalls.every((c) => c.dataCollection === 'deny')));
  }
  // Every scenario: zero unexpected (real) requests and never more than one wake-up
  checks.push(check('unexpected network requests', 0, calls.filter((c) => c.target === 'unexpected').length));
  checks.push(check('at most one wake-up', true, calls.filter((c) => c.endpoint.includes('wake-up')).length <= 1));

  return {
    actualTier: outcome.tier,
    detail: {
      failover: outcome.failover,
      handoff: outcome.handoff,
      failoverReason: outcome.failoverReason,
      coldStart: outcome.coldStart,
      zdrDeny: outcome.zdrDeny,
    },
    trace: calls,
    checks,
  };
}

function runRoutingScenario(def, { privacyPolicy }) {
  const sim = simulateRouting({
    scenario: { ...def.task, localHealthy: def.localHealthy !== false },
    agents: [],
    budget: { ...DEFAULT_BUDGET, ...(def.budget || {}) },
    spentTodayUsd: Number(def.spentTodayUsd) || 0,
    spentMonthUsd: Number(def.spentMonthUsd) || 0,
    privacy: privacyPolicy,
  });
  const e = def.expect;
  const checks = [check('tier', e.tier, sim.tier)];
  if (e.downgradedToLocal !== undefined) checks.push(check('auto-downgraded to local', e.downgradedToLocal, sim.budget.downgradedToLocal));
  if (e.budgetStatus !== undefined) checks.push(check('budget status', e.budgetStatus, sim.budget.status));
  if (e.zdrDeny !== undefined) checks.push(check('ZDR provider.data_collection = "deny"', e.zdrDeny, sim.zdr.denyDataCollection === true));
  return {
    actualTier: sim.tier,
    detail: {
      taskType: sim.taskType,
      model: sim.model,
      downgradedToLocal: sim.budget.downgradedToLocal,
      budgetStatus: sim.budget.status,
      rulesTriggered: sim.rulesTriggered,
      reasons: sim.reasons,
    },
    trace: [],
    checks,
  };
}

/** Validates a custom scenario definition; throws a descriptive Error. */
export function normalizeFailoverScenario(raw, index = 0) {
  const where = `scenarios[${index}]`;
  if (!isPlainObject(raw)) throw new Error(`${where} must be an object or a built-in scenario id`);
  const id = typeof raw.id === 'string' && raw.id.trim() ? raw.id.trim().slice(0, 80) : `custom-${index + 1}`;
  const name = typeof raw.name === 'string' && raw.name.trim() ? raw.name.trim().slice(0, 200) : id;
  const mode = raw.mode === 'routing' ? 'routing' : 'execution';
  if (!isPlainObject(raw.expect) || !VALID_TIERS.has(raw.expect.tier)) {
    throw new Error(`${where}.expect.tier must be one of: local, overflow, cloud`);
  }
  const out = { id, name, description: typeof raw.description === 'string' ? raw.description.slice(0, 500) : '', mode, expect: { ...raw.expect } };
  if (mode === 'execution') {
    out.tier1 = raw.tier1 ?? 'healthy';
    out.tier2 = raw.tier2 ?? 'healthy';
    if (!TIER1_MODES.has(out.tier1)) throw new Error(`${where}.tier1 must be one of: ${[...TIER1_MODES].join(', ')}`);
    if (!TIER2_MODES.has(out.tier2)) throw new Error(`${where}.tier2 must be one of: ${[...TIER2_MODES].join(', ')}`);
  } else {
    out.task = isPlainObject(raw.task) ? { ...raw.task } : {};
    out.localHealthy = raw.localHealthy !== false;
    out.budget = isPlainObject(raw.budget) ? { ...raw.budget } : {};
    out.spentMonthUsd = Number(raw.spentMonthUsd) || 0;
    out.spentTodayUsd = Number(raw.spentTodayUsd) || 0;
  }
  return out;
}

function resolveScenarios(scenarios) {
  if (scenarios === undefined || scenarios === null) return DEFAULT_FAILOVER_SCENARIOS.map((s) => ({ ...s }));
  if (!Array.isArray(scenarios)) throw new Error('scenarios must be an array of scenario ids or scenario objects');
  if (scenarios.length > MAX_CUSTOM_SCENARIOS) throw new Error(`at most ${MAX_CUSTOM_SCENARIOS} scenarios can be verified at once`);
  return scenarios.map((s, i) => {
    if (typeof s === 'string') {
      const found = DEFAULT_FAILOVER_SCENARIOS.find((d) => d.id === s);
      if (!found) throw new Error(`Unknown failover scenario "${s.slice(0, 80)}" (known: ${DEFAULT_FAILOVER_SCENARIOS.map((d) => d.id).join(', ')})`);
      return { ...found };
    }
    return normalizeFailoverScenario(s, i);
  });
}

/**
 * Run every failover scenario (default: the built-in 3-tier cascade) and return a
 * structured pass/fail report. Deterministic, offline, and side-effect free.
 *
 * @param {Array<string|object>} [scenarios] built-in scenario ids and/or custom scenario objects
 * @param {object} [options]
 * @param {object} [options.coldStartPolicy] defaults to DEFAULT_COLD_START_POLICY
 * @param {object} [options.privacyPolicy]   defaults to DEFAULT_PRIVACY_POLICY (ZDR on)
 */
export async function verifyFailoverChain(scenarios, options = {}) {
  const list = resolveScenarios(scenarios);
  const coldStartPolicy = options.coldStartPolicy || DEFAULT_COLD_START_POLICY;
  const privacyPolicy = options.privacyPolicy || DEFAULT_PRIVACY_POLICY;
  const results = [];
  for (const def of list) {
    let run;
    let error = '';
    try {
      run = def.mode === 'routing' ? runRoutingScenario(def, { privacyPolicy }) : await runExecutionScenario(def, { coldStartPolicy, privacyPolicy });
    } catch (err) {
      error = String(err?.message || 'scenario failed');
      run = { actualTier: null, detail: null, trace: [], checks: [] };
    }
    const passed = !error && run.checks.length > 0 && run.checks.every((c) => c.passed);
    results.push({
      id: def.id,
      name: def.name,
      description: def.description || '',
      mode: def.mode,
      passed,
      expectedTier: def.expect.tier,
      expectedTierNumber: TIER_NUMBERS[def.expect.tier],
      actualTier: run.actualTier,
      actualTierNumber: run.actualTier ? TIER_NUMBERS[run.actualTier] : null,
      actualTierLabel: run.actualTier ? TIER_LABELS[run.actualTier] : null,
      checks: run.checks,
      detail: run.detail,
      trace: run.trace,
      ...(error ? { error } : {}),
    });
  }
  const passed = results.filter((r) => r.passed).length;
  return {
    ok: passed === results.length,
    passed,
    failed: results.length - passed,
    total: results.length,
    deterministic: true,
    sideEffects: 'none',
    realNetworkCalls: 0,
    dbMutations: 0,
    chain: ['Tier 1 · Free local', 'Tier 2 · Low-cost overflow (ZDR)', 'Tier 3 · Primary cloud'],
    scenarios: results,
  };
}

/** Plain-text rendering for `agentrelay verify-failover`. */
export function formatFailoverReportText(report) {
  const lines = [];
  lines.push('AgentRelay failover chain verification (offline — no network, no database writes)');
  lines.push(`  Chain: ${report.chain.join(' → ')}`);
  for (const s of report.scenarios) {
    const tierText = s.actualTier ? `Tier ${s.actualTierNumber}` : 'n/a';
    lines.push(`  ${s.passed ? 'PASS' : 'FAIL'}  ${s.name} — expected Tier ${s.expectedTierNumber}, got ${tierText}`);
    for (const c of s.checks) if (!c.passed) lines.push(`        x ${c.name}: expected ${JSON.stringify(c.expected)}, got ${JSON.stringify(c.actual)}`);
    if (s.error) lines.push(`        x error: ${s.error}`);
  }
  lines.push(`  Result: ${report.passed}/${report.total} scenarios passed${report.ok ? '' : ` (${report.failed} failed)`}`);
  return `${lines.join('\n')}\n`;
}
