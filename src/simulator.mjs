/**
 * v1.0.0 — Routing Policy Simulator.
 *
 * `simulateRouting()` is a pure, zero-side-effect dry run of the 3-tier router:
 * given a hypothetical task (workspace, task type, input size, expected output,
 * local health) plus a read-only view of the current agents / budget / privacy /
 * workspace policy, it explains exactly which tier, model, ZDR policy, workspace
 * override and budget / auto-downgrade rule WOULD apply — without writing to the
 * database, the savings ledger, or the network.
 *
 * Zero dependencies: only local modules.
 */

import { DEFAULT_PRIVACY_POLICY, resolveDenyDataCollection } from './providers.mjs';
import {
  DEFAULT_BUDGET,
  DEFAULT_ROUTING_RULES,
  TIER_LABELS,
  classifyTaskForTier,
  estimateTokensFromChars,
  recommendTier,
  resolveAgentTier,
} from './router.mjs';

export const SIMULATOR_TASK_TYPE_ALIASES = Object.freeze({
  bulk: 'routine',
  routine: 'routine',
  summary: 'routine',
  long: 'long_context',
  long_context: 'long_context',
  review: 'deep_review',
  deep_review: 'deep_review',
  coding: 'interactive_coding',
  interactive_coding: 'interactive_coding',
});

export const TIER_NUMBERS = Object.freeze({ local: 1, overflow: 2, cloud: 3 });

/** Hypothetical stand-ins used when no real agent is registered for a tier. */
export const SIMULATED_DEFAULT_AGENTS = Object.freeze({
  local: Object.freeze({ id: 'sim-local', name: 'Local AI (LM Studio)', provider: 'lm-studio', modelId: 'qwen3.5-9b', tier: 'local' }),
  overflow: Object.freeze({
    id: 'sim-overflow',
    name: 'OpenRouter overflow',
    provider: 'openrouter',
    modelId: 'qwen/qwen4-35b-a3b',
    tier: 'overflow',
    inputCostPerM: 0.024,
    outputCostPerM: 0.144,
  }),
  overflowReview: Object.freeze({
    id: 'sim-overflow',
    name: 'OpenRouter overflow (deep review)',
    provider: 'openrouter',
    modelId: 'deepseek/deepseek-v3.2',
    tier: 'overflow',
    inputCostPerM: 0.28,
    outputCostPerM: 0.42,
  }),
  cloud: Object.freeze({ id: 'sim-cloud', name: 'Primary cloud AI', provider: 'claude-code', modelId: 'claude-opus-5-5', tier: 'cloud' }),
});

const MAX_INPUT_CHARS = 100_000_000;
const MAX_OUTPUT_TOKENS = 1_000_000;
// eslint-disable-next-line no-control-regex
const CONTROL_CHARS_RE = /[\u0000-\u001f\u007f-\u009f\u2028\u2029]/;

function round6(n) {
  return Math.round((Number(n) || 0) * 1e6) / 1e6;
}

function parseBool(value, label) {
  if (value === true || value === false) return value;
  if (value === 'true' || value === '1' || value === 1) return true;
  if (value === 'false' || value === '0' || value === 0) return false;
  throw new Error(`${label} must be true or false`);
}

function parseCount(value, label, { min, max, fallback }) {
  if (value === undefined || value === null || value === '') return fallback;
  const n = Number(value);
  if (!Number.isFinite(n) || !Number.isInteger(n) || n < min || n > max) {
    throw new Error(`${label} must be a whole number between ${min} and ${max.toLocaleString('en-US')}`);
  }
  return n;
}

/**
 * Validate and normalize a hypothetical scenario. Throws a descriptive Error on bad input.
 * `taskType` accepts bulk | review | coding (CLI aliases), the canonical router types, or auto.
 */
export function normalizeSimulationInput(input = {}, rules = DEFAULT_ROUTING_RULES) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) throw new Error('simulation input must be an object');
  const effectiveRules = { ...DEFAULT_ROUTING_RULES, ...(rules || {}) };

  let workspace = null;
  if (input.workspace !== undefined && input.workspace !== null && input.workspace !== '') {
    if (typeof input.workspace !== 'string') throw new Error('workspace must be a string');
    const ws = input.workspace.trim();
    if (ws.length > 120) throw new Error('workspace must be 120 characters or fewer');
    if (CONTROL_CHARS_RE.test(ws)) throw new Error('workspace must not contain control characters');
    if (ws && ws.toLowerCase() !== 'all') workspace = ws;
  }

  let title = '';
  if (input.title !== undefined && input.title !== null) {
    if (typeof input.title !== 'string') throw new Error('title must be a string');
    title = input.title.trim().slice(0, 500);
  }

  const rawType = input.taskType === undefined || input.taskType === null ? 'auto' : String(input.taskType).trim().toLowerCase();
  if (rawType !== 'auto' && rawType !== '' && !SIMULATOR_TASK_TYPE_ALIASES[rawType]) {
    throw new Error(`taskType must be one of: auto, ${Object.keys(SIMULATOR_TASK_TYPE_ALIASES).join(', ')}`);
  }
  const requestedType = rawType === '' ? 'auto' : rawType;

  const inputChars = parseCount(input.inputChars, 'inputChars', { min: 0, max: MAX_INPUT_CHARS, fallback: 2000 });
  const estimatedOutputTokens = parseCount(input.estimatedOutputTokens, 'estimatedOutputTokens', {
    min: 1,
    max: MAX_OUTPUT_TOKENS,
    fallback: Number(effectiveRules.defaultOutputTokens) || DEFAULT_ROUTING_RULES.defaultOutputTokens,
  });
  const localHealthy = input.localHealthy === undefined || input.localHealthy === null ? true : parseBool(input.localHealthy, 'localHealthy');

  // Bulk work that is too large for the local model context becomes long-context work (Tier 2 rule)
  let taskType = requestedType === 'auto' ? null : SIMULATOR_TASK_TYPE_ALIASES[requestedType];
  let promotedToLongContext = false;
  if (taskType === 'routine' && inputChars > Number(effectiveRules.longContextChars)) {
    taskType = 'long_context';
    promotedToLongContext = true;
  }
  return { workspace, title, requestedType, taskType, inputChars, estimatedOutputTokens, localHealthy, promotedToLongContext };
}

function isAvailable(agent) {
  return (agent.status === 'active' || agent.status === 'idle') && agent.quotaHealth !== 'critical';
}

function hypothetical(base) {
  return { ...base, status: 'idle', quotaUnit: 'unlimited', quotaRemainingPct: 100, quotaHealth: 'unlimited', hypothetical: true };
}

/**
 * Pure dry-run of the router. Every argument is plain data; nothing is written anywhere.
 *
 * @param {object} args
 * @param {object} args.scenario         hypothetical task (see normalizeSimulationInput)
 * @param {object[]} args.agents         read-only snapshot of registered agents
 * @param {object} args.budget           effective Tier 2 budget
 * @param {number} args.spentTodayUsd    paid Tier 2 spend today
 * @param {number} args.spentMonthUsd    paid Tier 2 spend this month
 * @param {object} args.rules            routing rules
 * @param {object} args.privacy          ZDR privacy policy
 * @param {object|null} args.workspacePolicy stored workspace policy (+ spentMonthUsd), or null
 */
export function simulateRouting({
  scenario = {},
  agents = [],
  budget = DEFAULT_BUDGET,
  spentTodayUsd = 0,
  spentMonthUsd = 0,
  rules = DEFAULT_ROUTING_RULES,
  privacy = DEFAULT_PRIVACY_POLICY,
  workspacePolicy = null,
} = {}) {
  const effectiveRules = { ...DEFAULT_ROUTING_RULES, ...(rules || {}) };
  const effectiveBudget = { ...DEFAULT_BUDGET, ...(budget || {}) };
  const s = normalizeSimulationInput(scenario, effectiveRules);
  const reasons = [];
  const rulesTriggered = [];

  // 1. Candidate pool: registered agents (copied, never mutated) + hypothetical stand-ins for empty tiers
  const pool = (Array.isArray(agents) ? agents : []).map((a) => ({ ...a, tier: a.tier || resolveAgentTier(a) }));
  const policyConfigured = Boolean(workspacePolicy && workspacePolicy.configured !== false);
  const requireZdr = policyConfigured && workspacePolicy.requireZdr !== false;
  const zdrExcluded = [];
  let candidates = pool.filter((a) => {
    if (a.tier === 'local' && !s.localHealthy) return false;
    if (a.tier === 'overflow' && requireZdr) {
      const keep = resolveDenyDataCollection({ agent: a, policy: { ...(privacy || DEFAULT_PRIVACY_POLICY), agentOverrides: {} } }).zdrRoute;
      if (!keep) zdrExcluded.push(a.id);
      return keep;
    }
    return true;
  });

  const preliminaryType = s.taskType || classifyTaskForTier({ title: s.title, inputChars: s.inputChars }, effectiveRules).taskType;
  const hypotheticalTiers = [];
  for (const tier of ['local', 'overflow', 'cloud']) {
    if (tier === 'local' && !s.localHealthy) continue;
    const registeredInTier = pool.some((a) => a.tier === tier);
    if (candidates.some((a) => a.tier === tier && isAvailable(a))) continue;
    // Do not invent a ZDR-capable provider when the real ones were excluded for ZDR — that must stay visible
    if (tier === 'overflow' && registeredInTier && zdrExcluded.length) continue;
    const base = tier === 'overflow' && preliminaryType === 'deep_review' ? SIMULATED_DEFAULT_AGENTS.overflowReview : SIMULATED_DEFAULT_AGENTS[tier];
    candidates = [...candidates, hypothetical(base)];
    hypotheticalTiers.push(tier);
  }

  // 2. Route with the exact production decision function
  const rec = recommendTier({
    task: {
      title: s.title,
      taskType: s.taskType || undefined,
      inputChars: s.inputChars,
      outputTokensEst: s.estimatedOutputTokens,
    },
    agents: candidates,
    budget: effectiveBudget,
    spentTodayUsd,
    spentMonthUsd,
    rules: effectiveRules,
    workspacePolicy: policyConfigured
      ? {
          workspace: workspacePolicy.workspace || s.workspace || 'default',
          preferLocal: workspacePolicy.preferLocal === true,
          requireZdr: workspacePolicy.requireZdr !== false,
          monthlyCapUsd: workspacePolicy.monthlyCapUsd ?? null,
          spentMonthUsd: workspacePolicy.spentMonthUsd ?? 0,
          zdrExcluded,
        }
      : null,
  });

  // 3. Explain the decision
  rulesTriggered.push(`classify:${rec.taskType}`);
  if (s.promotedToLongContext) {
    reasons.push(
      `Bulk task promoted to long-context: ${s.inputChars.toLocaleString('en-US')} chars exceeds the ${Number(effectiveRules.longContextChars).toLocaleString('en-US')}-char local context threshold.`
    );
    rulesTriggered.push('long-context-threshold');
  }
  reasons.push(`Task classified as "${rec.taskType}": ${rec.reason}.`);
  if (!s.localHealthy) {
    reasons.push('Scenario assumes the local Tier 1 AI is offline/unhealthy, so Tier 1 is skipped.');
    rulesTriggered.push('local-unhealthy');
  }
  if (hypotheticalTiers.length) {
    reasons.push(`No registered AI is online for ${hypotheticalTiers.map((t) => `Tier ${TIER_NUMBERS[t]}`).join(', ')}; the simulator assumed a default provider there.`);
  }

  const ws = rec.workspacePolicy;
  let workspaceOverride = null;
  if (s.workspace && !policyConfigured) {
    reasons.push(`Workspace "${s.workspace}" has no policy override; global defaults apply.`);
  }
  if (ws) {
    workspaceOverride = {
      workspace: ws.workspace,
      configured: true,
      preferLocal: ws.preferLocal,
      requireZdr: ws.requireZdr,
      monthlyCapUsd: ws.monthlyCapUsd,
      spentMonthUsd: ws.spentMonthUsd,
      remainingUsd: ws.remainingUsd,
      capStatus: ws.capStatus,
      blockedOverflow: ws.blockedOverflow,
      zdrExcluded: ws.zdrExcluded,
      notes: typeof workspacePolicy.notes === 'string' ? workspacePolicy.notes : '',
    };
    const parts = [`preferLocal ${ws.preferLocal ? 'ON' : 'off'}`, `requireZdr ${ws.requireZdr ? 'ON' : 'off'}`];
    parts.push(ws.monthlyCapUsd === null ? 'no monthly cap' : `monthly cap $${ws.monthlyCapUsd.toFixed(2)} (${ws.capStatus}, $${ws.spentMonthUsd.toFixed(4)} spent)`);
    reasons.push(`Workspace "${ws.workspace}" override applies: ${parts.join(', ')}.`);
    rulesTriggered.push('workspace-override');
    if (ws.preferLocal && rec.tier === 'local' && !rec.downgradedToLocal && rec.taskType !== 'routine') rulesTriggered.push('workspace-prefer-local');
    if (ws.blockedOverflow) {
      rulesTriggered.push('workspace-cap');
      reasons.push(`Workspace cap blocks paid Tier 2 for this task.`);
    }
    if (ws.zdrExcluded.length) {
      rulesTriggered.push('workspace-zdr-exclusion');
      reasons.push(`Workspace requires Zero Data Retention: excluded non-ZDR Tier 2 provider(s) ${ws.zdrExcluded.join(', ')}.`);
    }
  }

  const b = rec.budget;
  if (!b.withinBudget && rec.available.overflow.length) {
    rulesTriggered.push(b.overDaily ? 'global-daily-cap' : 'global-monthly-cap');
    reasons.push(`Global Tier 2 budget: ${b.reason}.`);
  } else if (b.status === 'warning') {
    rulesTriggered.push('budget-warning');
    reasons.push(`Global Tier 2 spend is above the ${b.alertThresholdPct}% alert threshold.`);
  }
  if (rec.downgradedToLocal) {
    rulesTriggered.push('auto-downgrade-local');
    reasons.push('autoDowngradeToLocal is ON: blocked Tier 2 work is downgraded to free local Tier 1 instead of paid cloud.');
  }
  if (rec.fallback) reasons.push(`Fallback: ${rec.fallbackReason}`);

  // 4. Model, ZDR and cost
  const agent = rec.agent;
  const isHypothetical = Boolean(agent?.hypothetical);
  const defaultForTier =
    rec.tier === 'overflow' && rec.taskType === 'deep_review' ? SIMULATED_DEFAULT_AGENTS.overflowReview : SIMULATED_DEFAULT_AGENTS[rec.tier];
  const model = agent ? agent.modelId || 'provider default' : defaultForTier?.modelId || '';

  let zdr;
  if (rec.tier === 'overflow' && agent) {
    const resolved = resolveDenyDataCollection({ agent, policy: privacy || DEFAULT_PRIVACY_POLICY });
    const deny = (ws && ws.requireZdr) || resolved.deny === true;
    const source = ws && ws.requireZdr ? 'workspace' : resolved.source;
    zdr = { applies: true, denyDataCollection: deny, dataCollection: deny ? 'deny' : 'allow', source, zdrRoute: resolved.zdrRoute };
    rulesTriggered.push(deny ? 'zdr-deny' : 'zdr-allow');
    reasons.push(
      deny
        ? `ZDR guard: the Tier 2 request would carry provider.data_collection = "deny" (source: ${source}).`
        : `ZDR guard is OFF for this Tier 2 route (source: ${source}); provider.data_collection would be "allow".`
    );
  } else {
    zdr = {
      applies: false,
      denyDataCollection: null,
      dataCollection: null,
      source: rec.tier === 'local' ? 'local-network' : 'not-overflow',
      zdrRoute: false,
    };
    reasons.push(rec.tier === 'local' ? 'ZDR not applicable: Tier 1 runs on your own local/LAN AI.' : 'ZDR not applicable: no paid Tier 2 overflow call is made.');
  }

  const e = rec.estimate;
  const cloudBaselineUsd = e.cloudCostUsd;
  const estimatedCostUsd = e.estimatedCostUsd;
  const estimatedSavingsUsd = round6(Math.max(0, cloudBaselineUsd - estimatedCostUsd));
  const savingsPct = cloudBaselineUsd > 0 ? Math.round((estimatedSavingsUsd / cloudBaselineUsd) * 10000) / 100 : 0;
  reasons.push(
    `Estimated cost $${estimatedCostUsd.toFixed(6)} vs $${cloudBaselineUsd.toFixed(6)} on Tier 3 cloud → saves $${estimatedSavingsUsd.toFixed(6)} (${savingsPct}%).`
  );

  const tierNumber = TIER_NUMBERS[rec.tier];
  return {
    simulated: true,
    sideEffects: 'none',
    scenario: {
      workspace: s.workspace,
      title: s.title,
      requestedTaskType: s.requestedType,
      inputChars: s.inputChars,
      estimatedOutputTokens: s.estimatedOutputTokens,
      localHealthy: s.localHealthy,
    },
    tier: rec.tier,
    tierNumber,
    tierLabel: TIER_LABELS[rec.tier],
    taskType: rec.taskType,
    model,
    agentId: agent?.id || null,
    provider: agent?.provider || null,
    hypotheticalAgent: isHypothetical,
    routable: Boolean(agent),
    fallback: rec.fallback,
    fallbackReason: rec.fallbackReason,
    zdr,
    workspaceOverride,
    budget: {
      status: b.status,
      withinBudget: b.withinBudget,
      dailyCapUsd: b.dailyCapUsd,
      monthlyCapUsd: b.monthlyCapUsd,
      spentTodayUsd: b.spentTodayUsd,
      spentMonthUsd: b.spentMonthUsd,
      alertThresholdPct: b.alertThresholdPct,
      autoDowngradeToLocal: b.autoDowngradeToLocal,
      downgradedToLocal: rec.downgradedToLocal,
      alert: rec.budgetAlert ? rec.budgetAlert.message : null,
    },
    estimate: {
      inputChars: e.inputChars,
      inputTokens: e.inputTokens || estimateTokensFromChars(s.inputChars, effectiveRules.charsPerToken),
      outputTokens: e.outputTokens,
      estimatedCostUsd,
      cloudBaselineUsd,
      estimatedSavingsUsd,
      savingsPct,
    },
    rulesTriggered: [...new Set(rulesTriggered)],
    reasons,
  };
}

/** Plain-text rendering for `agentrelay simulate`. */
export function formatSimulationText(sim) {
  const lines = [];
  lines.push(`AgentRelay routing simulation (dry run — nothing is written)`);
  lines.push(`  Decision: Tier ${sim.tierNumber} · ${sim.tierLabel.replace(/^Tier \d · /, '')} — model ${sim.model || 'n/a'}${sim.agentId ? ` via ${sim.agentId}${sim.hypotheticalAgent ? ' (assumed)' : ''}` : ''}`);
  lines.push(`  Task type: ${sim.taskType} | input ${sim.estimate.inputChars.toLocaleString('en-US')} chars (~${sim.estimate.inputTokens.toLocaleString('en-US')} tokens), output ~${sim.estimate.outputTokens.toLocaleString('en-US')} tokens`);
  lines.push(`  ZDR: ${sim.zdr.applies ? `provider.data_collection = "${sim.zdr.dataCollection}" (${sim.zdr.source})` : 'not applicable'}`);
  lines.push(`  Workspace override: ${sim.workspaceOverride ? sim.workspaceOverride.workspace : 'none'}`);
  lines.push(`  Budget: ${sim.budget.status}${sim.budget.downgradedToLocal ? ' (auto-downgraded to local)' : ''}`);
  lines.push(
    `  Cost: $${sim.estimate.estimatedCostUsd.toFixed(6)} vs cloud $${sim.estimate.cloudBaselineUsd.toFixed(6)} → saves $${sim.estimate.estimatedSavingsUsd.toFixed(6)} (${sim.estimate.savingsPct}%)`
  );
  lines.push(`  Rules: ${sim.rulesTriggered.join(', ')}`);
  lines.push('  Why:');
  for (const r of sim.reasons) lines.push(`    - ${r}`);
  return `${lines.join('\n')}\n`;
}
