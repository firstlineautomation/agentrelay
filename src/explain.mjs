/**
 * v1.9.0 — Deterministic routing decision explainer (zero external dependencies, zero network / LLM calls).
 *
 * `explainRouting(input, snapshot)` takes a sample task
 *   { taskType, promptChars, expectedOutputTokens, workspace, accuracySensitive, requiresTools, simulatedSpendUsd }
 * plus a read-only snapshot of the live router state (`hub.getRoutingSnapshot()`: agents, Tier 2 budget and spend,
 * routing rules, privacy policy, stored workspace policy) and runs the exact production decision path
 * (src/simulator.mjs → src/router.mjs `recommendTier`) to produce a step-by-step decision trace:
 *
 *   1. input        validated, bounded sample task
 *   2. policy       workspace override vs global default
 *   3. triggers     every routing trigger evaluated, with the ones that matched
 *                   (requiresTools -> primary, accuracySensitive -> overflow, promptChars > N -> overflow,
 *                    routine -> local, workspace preferLocal / requireZdr, budgetThresholdExceeded -> auto-downgrade)
 *   4. budget       global daily / monthly caps and the workspace cap, including the hypothetical extra spend
 *   5. decision     selected (tier, provider, model)
 *   6. fallback     ordered fallback chain with each tier's standing (standby / blocked / excluded)
 *   7. cost         estimatedCostUsd vs cloudBaselineCostUsd → estimatedSavingsUsd
 *   8. privacy      ZDR / data-collection posture of the chosen route
 *
 * The output carries no timestamps, so identical input + snapshot → byte-identical output. Every string in the
 * result is scrubbed of API-key / bearer-token shaped substrings, and policy notes are never included.
 */
import { scrubSecrets } from './audit.mjs';
import { DEFAULT_PRIVACY_POLICY, resolveDenyDataCollection } from './providers.mjs';
import {
  DEFAULT_BUDGET,
  DEFAULT_ROUTING_RULES,
  TIER_LABELS,
  classifyTaskForTier,
  estimateCostUsd,
  estimateTokensFromChars,
  evaluateBudget,
  resolveAgentTier,
} from './router.mjs';
import { SIMULATED_DEFAULT_AGENTS, SIMULATOR_TASK_TYPE_ALIASES, TIER_NUMBERS, simulateRouting } from './simulator.mjs';

export const EXPLAIN_FORMAT = 'agentrelay-routing-explanation';
export const EXPLAIN_LIMITS = Object.freeze({
  maxPromptChars: 2_000_000,
  maxOutputTokens: 200_000,
  maxWorkspaceChars: 128,
  maxSimulatedSpendUsd: 1_000_000,
  defaultPromptChars: 2000,
});
export const EXPLAIN_TASK_TYPES = Object.freeze(['auto', ...Object.keys(SIMULATOR_TASK_TYPE_ALIASES)]);
export const EXPLAIN_INPUT_KEYS = Object.freeze([
  'taskType',
  'promptChars',
  'expectedOutputTokens',
  'workspace',
  'accuracySensitive',
  'requiresTools',
  'simulatedSpendUsd',
]);
/** GET /api/explain query name → input key. */
export const EXPLAIN_QUERY_PARAMS = Object.freeze({
  task: 'taskType',
  chars: 'promptChars',
  outTokens: 'expectedOutputTokens',
  workspace: 'workspace',
  accuracySensitive: 'accuracySensitive',
  requiresTools: 'requiresTools',
  simulatedSpendUsd: 'simulatedSpendUsd',
});
export const EXPLAIN_TRIGGER_IDS = Object.freeze([
  'requires_tools',
  'accuracy_sensitive',
  'long_context',
  'explicit_task_type',
  'routine',
  'workspace_prefer_local',
  'workspace_require_zdr',
  'budget_threshold_exceeded',
  'budget_paused',
  'budget_warning',
  'local_unavailable',
]);

// eslint-disable-next-line no-control-regex
const CONTROL_CHARS_RE = /[\u0000-\u001f\u007f-\u009f\u2028\u2029]/;
const INT_RE = /^\s*\d+\s*$/;
const USD_RE = /^\s*\d+(?:\.\d+)?\s*$/;
const TIERS = ['local', 'overflow', 'cloud'];

const badRequest = (message) => Object.assign(new Error(message), { statusCode: 400 });
const isBlank = (v) => v === undefined || v === null || v === '';
const isObj = (v) => Boolean(v) && typeof v === 'object' && !Array.isArray(v);
const round6 = (n) => Math.round((Number(n) || 0) * 1e6) / 1e6;
const fmtInt = (n) => Number(n || 0).toLocaleString('en-US');
const usd = (n) => `$${(Number(n) || 0).toFixed(6)}`;

function deepScrub(value) {
  if (typeof value === 'string') return scrubSecrets(value);
  if (Array.isArray(value)) return value.map(deepScrub);
  if (isObj(value)) return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, deepScrub(v)]));
  return value;
}

/* ------------------------------------------------------------------------- */
/* Validation                                                                 */
/* ------------------------------------------------------------------------- */

function parseInteger(value, label, max, fallback) {
  if (isBlank(value)) return fallback;
  const n = typeof value === 'number' ? value : typeof value === 'string' && INT_RE.test(value) ? Number(value) : NaN;
  if (!Number.isInteger(n) || n < 0 || n > max) {
    throw badRequest(`${label} must be a whole number between 0 and ${max.toLocaleString('en-US')}`);
  }
  return n;
}

function parseFlag(value, label) {
  if (isBlank(value)) return false;
  if (value === true || value === 1 || value === '1' || value === 'true') return true;
  if (value === false || value === 0 || value === '0' || value === 'false') return false;
  throw badRequest(`${label} must be one of 0, 1, true, false`);
}

function parseSpend(value) {
  if (isBlank(value)) return 0;
  const n = typeof value === 'number' ? value : typeof value === 'string' && USD_RE.test(value) ? Number(value) : NaN;
  if (!Number.isFinite(n) || n < 0 || n > EXPLAIN_LIMITS.maxSimulatedSpendUsd) {
    throw badRequest(`simulatedSpendUsd must be a number between 0 and ${EXPLAIN_LIMITS.maxSimulatedSpendUsd.toLocaleString('en-US')}`);
  }
  return round6(n);
}

function parseWorkspace(value) {
  if (isBlank(value)) return null;
  if (typeof value !== 'string') throw badRequest('workspace must be a string');
  if (value.length > EXPLAIN_LIMITS.maxWorkspaceChars) {
    throw badRequest(`workspace must be ${EXPLAIN_LIMITS.maxWorkspaceChars} characters or fewer`);
  }
  if (CONTROL_CHARS_RE.test(value)) throw badRequest('workspace must contain printable characters only');
  const ws = value.trim();
  return !ws || ws.toLowerCase() === 'all' ? null : ws;
}

function parseTaskType(value) {
  if (isBlank(value)) return 'auto';
  if (typeof value !== 'string' || value.length > 32) throw badRequest(`taskType must be one of: ${EXPLAIN_TASK_TYPES.join(', ')}`);
  const t = value.trim().toLowerCase();
  if (!EXPLAIN_TASK_TYPES.includes(t)) throw badRequest(`taskType must be one of: ${EXPLAIN_TASK_TYPES.join(', ')}`);
  return t;
}

/**
 * Validate a sample task. Throws an Error with `statusCode: 400` on unknown keys, out-of-bounds values or
 * conflicting flags (requiresTools with a non-coding task type). Error messages never echo the input value.
 */
export function normalizeExplainInput(input = {}, rules = DEFAULT_ROUTING_RULES) {
  if (!isObj(input)) throw badRequest('explain input must be an object');
  const unknown = Object.keys(input).filter((k) => !EXPLAIN_INPUT_KEYS.includes(k));
  if (unknown.length) throw badRequest(`unknown explain field (allowed: ${EXPLAIN_INPUT_KEYS.join(', ')})`);
  const effectiveRules = { ...DEFAULT_ROUTING_RULES, ...(rules || {}) };
  const requestedTaskType = parseTaskType(input.taskType);
  const canonical = requestedTaskType === 'auto' ? null : SIMULATOR_TASK_TYPE_ALIASES[requestedTaskType];
  const requiresTools = parseFlag(input.requiresTools, 'requiresTools');
  const accuracySensitive = parseFlag(input.accuracySensitive, 'accuracySensitive');
  if (requiresTools && canonical && canonical !== 'interactive_coding') {
    throw badRequest(`requiresTools conflicts with taskType "${requestedTaskType}": tool-driven work always runs on the primary cloud tier`);
  }
  const defaultOut = Number(effectiveRules.defaultOutputTokens);
  return {
    taskType: requestedTaskType,
    promptChars: parseInteger(input.promptChars, 'promptChars', EXPLAIN_LIMITS.maxPromptChars, EXPLAIN_LIMITS.defaultPromptChars),
    expectedOutputTokens: parseInteger(
      input.expectedOutputTokens,
      'expectedOutputTokens',
      EXPLAIN_LIMITS.maxOutputTokens,
      Number.isInteger(defaultOut) && defaultOut >= 0 && defaultOut <= EXPLAIN_LIMITS.maxOutputTokens ? defaultOut : DEFAULT_ROUTING_RULES.defaultOutputTokens
    ),
    workspace: parseWorkspace(input.workspace),
    accuracySensitive,
    requiresTools,
    simulatedSpendUsd: parseSpend(input.simulatedSpendUsd),
  };
}

/** Validate a raw query string (URLSearchParams) for GET /api/explain: known params only, each at most once. */
export function parseExplainQuery(searchParams) {
  const raw = {};
  for (const name of new Set(searchParams.keys())) {
    if (!Object.hasOwn(EXPLAIN_QUERY_PARAMS, name)) {
      throw badRequest(`unknown query parameter (allowed: ${Object.keys(EXPLAIN_QUERY_PARAMS).join(', ')})`);
    }
    if (searchParams.getAll(name).length > 1) throw badRequest(`${name} may only be given once`);
    raw[EXPLAIN_QUERY_PARAMS[name]] = searchParams.get(name);
  }
  return raw;
}

/* ------------------------------------------------------------------------- */
/* Core                                                                       */
/* ------------------------------------------------------------------------- */

function isAvailable(agent) {
  return (agent.status === 'active' || agent.status === 'idle') && agent.quotaHealth !== 'critical';
}

function quotaOf(a) {
  return a.quotaUnit === 'unlimited' ? 100 : a.quotaRemainingPct ?? 50;
}

/** Mirrors router.mjs pickBest(): highest remaining quota wins, stable on ties. */
function pickBest(agents) {
  return [...agents].sort((a, b) => quotaOf(b) - quotaOf(a))[0] || null;
}

/** Resolve the routing task type and record which classification triggers fired. */
function resolveTaskType(inp, rules) {
  const threshold = Number(rules.longContextChars) || DEFAULT_ROUTING_RULES.longContextChars;
  const canonical = inp.taskType === 'auto' ? null : SIMULATOR_TASK_TYPE_ALIASES[inp.taskType];
  const notes = [];
  let type;
  let source;
  if (inp.requiresTools) {
    type = 'interactive_coding';
    source = 'requires_tools';
  } else if (canonical === 'interactive_coding') {
    type = 'interactive_coding';
    source = 'explicit_task_type';
    if (inp.accuracySensitive) notes.push('accuracySensitive is already satisfied by the primary cloud tier for interactive coding.');
  } else if (inp.accuracySensitive) {
    type = 'deep_review';
    source = 'accuracy_sensitive';
    if (canonical && canonical !== 'deep_review') notes.push(`accuracySensitive escalates taskType "${canonical}" to "deep_review".`);
  } else if (canonical) {
    type = canonical;
    source = 'explicit_task_type';
  } else {
    type = classifyTaskForTier({ inputChars: inp.promptChars }, rules).taskType;
    source = type === 'long_context' ? 'long_context' : 'routine';
  }
  let promoted = false;
  if (type === 'routine' && inp.promptChars > threshold) {
    type = 'long_context';
    source = 'long_context';
    promoted = true;
  }
  return { type, source, canonical, promoted, threshold, notes };
}

/** Per-tier best candidate exactly as the simulator builds its pool (registered first, assumed default otherwise). */
function tierCandidates({ agents, taskType, requireZdr, privacy }) {
  const pool = (Array.isArray(agents) ? agents : []).filter(isObj).map((a) => ({ ...a, tier: a.tier || resolveAgentTier(a) }));
  const zdrExcluded = [];
  const kept = pool.filter((a) => {
    if (a.tier === 'overflow' && requireZdr) {
      const keep = resolveDenyDataCollection({ agent: a, policy: { ...(privacy || DEFAULT_PRIVACY_POLICY), agentOverrides: {} } }).zdrRoute;
      if (!keep) zdrExcluded.push(a.id);
      return keep;
    }
    return true;
  });
  const out = {};
  for (const tier of TIERS) {
    const best = pickBest(kept.filter((a) => a.tier === tier && isAvailable(a)));
    if (best) {
      out[tier] = { agent: best, hypothetical: false };
    } else if (tier === 'local' && pool.some((a) => a.tier === 'local')) {
      out[tier] = { agent: null, hypothetical: false };
    } else if (tier === 'overflow' && pool.some((a) => a.tier === 'overflow') && zdrExcluded.length) {
      out[tier] = { agent: null, hypothetical: false };
    } else {
      const base = tier === 'overflow' && taskType === 'deep_review' ? SIMULATED_DEFAULT_AGENTS.overflowReview : SIMULATED_DEFAULT_AGENTS[tier];
      out[tier] = { agent: { ...base }, hypothetical: true };
    }
  }
  return { byTier: out, zdrExcluded };
}

function tierOrder(taskType, { preferLocal, autoDowngrade }) {
  if (taskType === 'interactive_coding') return ['cloud'];
  if (taskType === 'routine') return ['local', 'overflow', 'cloud'];
  if (preferLocal) return ['local', 'overflow', 'cloud'];
  return autoDowngrade ? ['overflow', 'local', 'cloud'] : ['overflow', 'cloud', 'local'];
}

/**
 * Pure, deterministic explainer core.
 * @param {object} input     sample task (see normalizeExplainInput)
 * @param {object} snapshot  { agents, budget, spentTodayUsd, spentMonthUsd, rules, privacy, workspacePolicy } — plain data
 * @param {object} [meta]    { appVersion }
 */
export function explainRouting(input = {}, snapshot = {}, { appVersion = '' } = {}) {
  const snap = isObj(snapshot) ? snapshot : {};
  const rules = { ...DEFAULT_ROUTING_RULES, ...(isObj(snap.rules) ? snap.rules : {}) };
  const budget = { ...DEFAULT_BUDGET, ...(isObj(snap.budget) ? snap.budget : {}) };
  const privacy = isObj(snap.privacy) ? snap.privacy : DEFAULT_PRIVACY_POLICY;
  const inp = normalizeExplainInput(input, rules);
  const extra = inp.simulatedSpendUsd;
  const spentTodayUsd = round6(Math.max(0, Number(snap.spentTodayUsd) || 0) + extra);
  const spentMonthUsd = round6(Math.max(0, Number(snap.spentMonthUsd) || 0) + extra);

  const storedPolicy = isObj(snap.workspacePolicy) && snap.workspacePolicy.configured !== false ? snap.workspacePolicy : null;
  const policy = inp.workspace && storedPolicy ? { ...storedPolicy, spentMonthUsd: round6((Number(storedPolicy.spentMonthUsd) || 0) + extra) } : null;
  const policySource = policy ? 'workspace' : 'global';

  const resolved = resolveTaskType(inp, rules);
  const requireZdr = Boolean(policy) && policy.requireZdr !== false;

  // A registered local AI that is offline / out of quota is never replaced by an assumed default:
  // the live router would skip Tier 1, so the explainer does too.
  const agents = Array.isArray(snap.agents) ? snap.agents.filter(isObj) : [];
  const localAgents = agents.filter((a) => (a.tier || resolveAgentTier(a)) === 'local');
  const localHealthy = !localAgents.length || localAgents.some(isAvailable);

  // Production decision path: simulator (pool + ZDR exclusion + assumed defaults) → recommendTier.
  const sim = simulateRouting({
    scenario: { taskType: resolved.type, inputChars: inp.promptChars, estimatedOutputTokens: Math.max(1, inp.expectedOutputTokens), localHealthy },
    agents,
    budget,
    spentTodayUsd,
    spentMonthUsd,
    rules,
    privacy,
    workspacePolicy: policy ? { ...policy, workspace: policy.workspace || inp.workspace } : null,
  });

  const { byTier, zdrExcluded } = tierCandidates({ agents, taskType: sim.taskType, requireZdr, privacy });
  const ws = sim.workspaceOverride;
  const globalBlocked = !sim.budget.withinBudget;
  const wsBlocked = Boolean(ws && ws.blockedOverflow);
  const overflowBlocked = globalBlocked || wsBlocked;
  const wantsOverflow = sim.taskType === 'long_context' || sim.taskType === 'deep_review';
  const budgetEval = evaluateBudget({ budget, spentTodayUsd, spentMonthUsd });

  /* ---- Cost (exact, honours expectedOutputTokens = 0) ---- */
  const inputTokens = estimateTokensFromChars(inp.promptChars, rules.charsPerToken);
  const outputTokens = inp.expectedOutputTokens;
  const overflowPricing = byTier.overflow.agent || SIMULATED_DEFAULT_AGENTS.overflow;
  const overflowCostUsd = estimateCostUsd({
    inputTokens,
    outputTokens,
    inputPerM: overflowPricing.inputCostPerM ?? budget.overflowInputPerM,
    outputPerM: overflowPricing.outputCostPerM ?? budget.overflowOutputPerM,
  });
  const cloudBaselineCostUsd = estimateCostUsd({ inputTokens, outputTokens, inputPerM: budget.cloudInputPerM, outputPerM: budget.cloudOutputPerM });
  const estimatedCostUsd = sim.tier === 'overflow' ? overflowCostUsd : sim.tier === 'cloud' ? cloudBaselineCostUsd : 0;
  const estimatedSavingsUsd = round6(Math.max(0, cloudBaselineCostUsd - estimatedCostUsd));
  const savingsPct = cloudBaselineCostUsd > 0 ? Math.round((estimatedSavingsUsd / cloudBaselineCostUsd) * 10000) / 100 : 0;

  /* ---- Triggers ---- */
  const T = (id, rule, matched, effect, detail) => ({ id, rule, matched: Boolean(matched), effect, detail });
  const threshold = resolved.threshold;
  const selectedLocal = sim.tier === 'local';
  const triggers = [
    T('requires_tools', 'requiresTools -> primary', inp.requiresTools, 'cloud',
      inp.requiresTools ? 'Tool-driven work needs the primary cloud coding agent; Tier 1 / Tier 2 are never used for interactive tool loops.' : 'requiresTools is off.'),
    T('accuracy_sensitive', 'accuracySensitive -> overflow', resolved.source === 'accuracy_sensitive', 'overflow',
      inp.accuracySensitive
        ? resolved.source === 'accuracy_sensitive'
          ? 'Accuracy-sensitive work is routed as a deep review on a stronger Tier 2 model.'
          : 'accuracySensitive is set, but tool-driven / coding work already runs on the primary cloud tier.'
        : 'accuracySensitive is off.'),
    T('long_context', `promptChars > ${threshold} -> overflow`, resolved.source === 'long_context', 'overflow',
      `${fmtInt(inp.promptChars)} chars ${inp.promptChars > threshold ? '>' : '≤'} ${fmtInt(threshold)}-char local context threshold${resolved.promoted ? ' (routine promoted to long_context)' : ''}.`),
    T('explicit_task_type', `taskType=${resolved.canonical || 'auto'} -> ${resolved.canonical ? (resolved.canonical === 'routine' ? 'local' : resolved.canonical === 'interactive_coding' ? 'cloud' : 'overflow') : 'classify'}`,
      resolved.source === 'explicit_task_type', resolved.canonical === 'routine' ? 'local' : resolved.canonical === 'interactive_coding' ? 'cloud' : 'overflow',
      resolved.canonical ? `Task type "${inp.taskType}" requested explicitly (canonical "${resolved.canonical}").` : 'No explicit task type: classified from the prompt size.'),
    T('routine', 'routine -> local', sim.taskType === 'routine', 'local',
      sim.taskType === 'routine' ? 'Routine work goes to the free local Tier 1 AI first.' : `Task type is "${sim.taskType}", not routine.`),
    T('workspace_prefer_local', 'workspace preferLocal -> local', Boolean(policy && policy.preferLocal && wantsOverflow && selectedLocal && !sim.budget.downgradedToLocal), 'local',
      policy ? `Workspace preferLocal is ${policy.preferLocal ? 'ON' : 'off'}.` : 'No workspace override: global defaults apply.'),
    T('workspace_require_zdr', 'workspace requireZdr -> ZDR-only overflow', requireZdr, 'overflow',
      requireZdr
        ? zdrExcluded.length
          ? `Workspace requires Zero Data Retention: excluded non-ZDR Tier 2 provider(s) ${zdrExcluded.join(', ')}.`
          : 'Workspace requires Zero Data Retention: only ZDR-capable Tier 2 providers are eligible.'
        : 'No workspace ZDR requirement (the global ZDR guard still applies).'),
    T('budget_threshold_exceeded', 'budgetThresholdExceeded -> auto-downgrade', sim.budget.downgradedToLocal, 'local',
      sim.budget.downgradedToLocal
        ? 'Tier 2 cap reached and autoDowngradeToLocal is ON: blocked overflow work runs on free local Tier 1 instead of paid cloud.'
        : `Auto-downgrade ${sim.budget.autoDowngradeToLocal ? 'ON' : 'OFF'}; ${overflowBlocked ? 'Tier 2 is blocked' : 'Tier 2 is within budget'}.`),
    T('budget_paused', 'budgetThresholdExceeded -> fallback', overflowBlocked && wantsOverflow && !sim.budget.downgradedToLocal && sim.tier !== 'overflow', sim.tier,
      overflowBlocked
        ? `${globalBlocked ? 'Global' : 'Workspace'} Tier 2 cap blocks this task; auto-downgrade ${sim.budget.downgradedToLocal ? 'applied' : 'not applied'}.`
        : 'No Tier 2 cap blocks this task.'),
    T('budget_warning', `spend >= ${budgetEval.alertThresholdPct}% of cap -> alert`, budgetEval.status === 'warning', 'alert',
      `Global Tier 2 budget status: ${budgetEval.status}.`),
    T('local_unavailable', 'no healthy local AI -> next tier', sim.taskType === 'routine' && !selectedLocal, sim.tier,
      sim.taskType === 'routine' && !selectedLocal ? 'No healthy Tier 1 local AI could take this routine task.' : 'Not applicable.'),
  ];
  const matchedTriggers = triggers.filter((t) => t.matched).map((t) => t.rule);

  /* ---- Fallback chain ---- */
  const order = tierOrder(sim.taskType, { preferLocal: Boolean(policy && policy.preferLocal), autoDowngrade: sim.budget.autoDowngradeToLocal });
  const ordered = [sim.tier, ...order.filter((t) => t !== sim.tier)];
  const tierInfo = (tier) => {
    const c = byTier[tier];
    const agent = tier === sim.tier && sim.agentId ? { id: sim.agentId, provider: sim.provider, modelId: sim.model } : c.agent;
    return {
      agentId: agent?.id || null,
      provider: agent?.provider || null,
      model: agent ? agent.modelId || 'provider default' : null,
      hypotheticalAgent: tier === sim.tier ? sim.hypotheticalAgent : c.hypothetical,
    };
  };
  const fallbackChain = ordered.map((tier, i) => {
    let status = i === 0 ? 'selected' : 'standby';
    let note = i === 0 ? 'Chosen by the router.' : 'Used if the tiers above are unavailable.';
    if (i > 0 && tier === 'overflow' && overflowBlocked) {
      status = 'blocked';
      note = globalBlocked
        ? `Global Tier 2 ${sim.budget.dailyCapUsd > 0 && spentTodayUsd + overflowCostUsd > sim.budget.dailyCapUsd ? 'daily' : 'monthly'} cap blocks paid overflow for this task.`
        : 'Workspace Tier 2 cap blocks paid overflow for this task.';
    } else if (i > 0 && tier === 'overflow' && !byTier.overflow.agent) {
      status = 'blocked';
      note = 'No ZDR-capable Tier 2 provider is online for this workspace.';
    } else if (i > 0 && tier === 'local' && !byTier.local.agent) {
      status = 'blocked';
      note = 'Registered local AI is offline or out of quota.';
    }
    return { rank: i + 1, tier, tierNumber: TIER_NUMBERS[tier], tierLabel: TIER_LABELS[tier], ...tierInfo(tier), status, note };
  });
  const excludedTiers = TIERS.filter((t) => !ordered.includes(t)).map((tier) => ({
    tier,
    tierLabel: TIER_LABELS[tier],
    reason: 'Interactive / tool-driven work never routes through Tier 1 or Tier 2.',
  }));

  /* ---- Privacy posture ---- */
  let privacyOut;
  if (sim.tier === 'overflow' && sim.zdr.applies) {
    privacyOut = {
      posture: sim.zdr.denyDataCollection ? 'zdr-enforced' : 'zdr-off',
      zdrApplies: true,
      denyDataCollection: sim.zdr.denyDataCollection,
      dataCollection: sim.zdr.dataCollection,
      source: sim.zdr.source,
      dataLeavesMachine: true,
      detail: sim.zdr.denyDataCollection
        ? `Tier 2 request carries provider.data_collection = "deny" (source: ${sim.zdr.source}).`
        : `ZDR guard is OFF for this Tier 2 route (source: ${sim.zdr.source}).`,
    };
  } else if (sim.tier === 'local') {
    privacyOut = { posture: 'local-only', zdrApplies: false, denyDataCollection: null, dataCollection: null, source: 'local-network', dataLeavesMachine: false,
      detail: 'Runs on your own local / LAN AI: no prompt data goes to a third-party API.' };
  } else {
    privacyOut = { posture: 'primary-cloud', zdrApplies: false, denyDataCollection: null, dataCollection: null, source: 'cloud-subscription', dataLeavesMachine: true,
      detail: 'Runs on the primary cloud subscription agent under its own data policy; no paid Tier 2 call is made.' };
  }

  const decision = {
    tier: sim.tier,
    tierNumber: sim.tierNumber,
    tierLabel: sim.tierLabel,
    taskType: sim.taskType,
    provider: sim.provider,
    model: sim.model,
    agentId: sim.agentId,
    hypotheticalAgent: sim.hypotheticalAgent,
    routable: sim.routable,
    fallback: sim.fallback,
    fallbackReason: sim.fallbackReason,
    downgradedToLocal: sim.budget.downgradedToLocal,
  };

  const budgetOut = {
    status: overflowBlocked && wantsOverflow ? 'exceeded' : budgetEval.status,
    withinBudget: sim.budget.withinBudget,
    dailyCapUsd: sim.budget.dailyCapUsd,
    monthlyCapUsd: sim.budget.monthlyCapUsd,
    spentTodayUsd,
    spentMonthUsd,
    simulatedSpendUsd: extra,
    alertThresholdPct: budgetEval.alertThresholdPct,
    autoDowngradeToLocal: sim.budget.autoDowngradeToLocal,
    workspaceCap: ws
      ? { monthlyCapUsd: ws.monthlyCapUsd, spentMonthUsd: ws.spentMonthUsd, remainingUsd: ws.remainingUsd, capStatus: ws.capStatus, blocksOverflow: wsBlocked }
      : null,
    alert: sim.budget.alert,
  };

  const policyOut = {
    source: policySource,
    workspace: inp.workspace,
    configured: Boolean(policy),
    preferLocal: Boolean(policy && policy.preferLocal),
    requireZdr,
    monthlyCapUsd: policy ? (policy.monthlyCapUsd ?? null) : null,
    detail: policy
      ? `Workspace "${inp.workspace}" override: preferLocal ${policy.preferLocal ? 'ON' : 'off'}, requireZdr ${requireZdr ? 'ON' : 'off'}, ${policy.monthlyCapUsd === null || policy.monthlyCapUsd === undefined ? 'no monthly cap' : `monthly cap $${Number(policy.monthlyCapUsd).toFixed(2)}`}.`
      : inp.workspace
        ? `Workspace "${inp.workspace}" has no policy override: global defaults apply.`
        : 'No workspace given: global defaults apply.',
  };

  const cost = { inputTokens, outputTokens, estimatedCostUsd, cloudBaselineCostUsd, estimatedSavingsUsd, savingsPct };
  const agentLabel = decision.model ? `${decision.provider || 'provider'} / ${decision.model}${decision.hypotheticalAgent ? ' (assumed default)' : ''}` : 'no agent online';

  const trace = [
    { step: 1, id: 'input', title: 'Validate sample task', outcome: `${inp.taskType} · ${fmtInt(inp.promptChars)} chars · ${fmtInt(outputTokens)} output tokens`,
      detail: `accuracySensitive ${inp.accuracySensitive ? 'ON' : 'off'}, requiresTools ${inp.requiresTools ? 'ON' : 'off'}, simulated extra Tier 2 spend ${usd(extra)}.` },
    { step: 2, id: 'policy', title: 'Resolve routing policy', outcome: policySource === 'workspace' ? 'workspace override' : 'global default', detail: policyOut.detail },
    { step: 3, id: 'classify', title: 'Evaluate routing triggers', outcome: `task type "${sim.taskType}"`,
      detail: `Matched: ${matchedTriggers.length ? matchedTriggers.join('; ') : 'none'}.${resolved.notes.length ? ` ${resolved.notes.join(' ')}` : ''}` },
    { step: 4, id: 'budget', title: 'Check Tier 2 budget', outcome: budgetOut.status,
      detail: `Spent today ${usd(spentTodayUsd)} of ${budgetOut.dailyCapUsd ? `$${budgetOut.dailyCapUsd.toFixed(2)}` : 'no cap'}, this month ${usd(spentMonthUsd)} of ${budgetOut.monthlyCapUsd ? `$${budgetOut.monthlyCapUsd.toFixed(2)}` : 'no cap'}; auto-downgrade ${budgetOut.autoDowngradeToLocal ? 'ON' : 'OFF'}${sim.budget.downgradedToLocal ? ' (applied)' : ''}.${budgetOut.alert ? ` ${budgetOut.alert}` : ''}` },
    { step: 5, id: 'select', title: 'Select tier, provider and model', outcome: `Tier ${decision.tierNumber} · ${agentLabel}`,
      detail: `${sim.reasons.find((r) => r.startsWith('Task classified')) || ''}${decision.fallback ? ` Fallback: ${decision.fallbackReason}` : ''}`.trim() },
    { step: 6, id: 'fallback', title: 'Order the fallback chain', outcome: fallbackChain.map((f) => `T${f.tierNumber}`).join(' → '),
      detail: fallbackChain.map((f) => `${f.rank}. ${f.tierLabel} (${f.status})`).join('; ') + (excludedTiers.length ? `; excluded: ${excludedTiers.map((e) => e.tierLabel).join(', ')}` : '') + '.' },
    { step: 7, id: 'cost', title: 'Estimate token cost', outcome: `${usd(estimatedCostUsd)} vs ${usd(cloudBaselineCostUsd)} cloud`,
      detail: `~${fmtInt(inputTokens)} input + ${fmtInt(outputTokens)} output tokens → saves ${usd(estimatedSavingsUsd)} (${savingsPct}%).` },
    { step: 8, id: 'privacy', title: 'Check privacy / ZDR posture', outcome: privacyOut.posture, detail: privacyOut.detail },
  ];

  return deepScrub({
    format: EXPLAIN_FORMAT,
    schemaVersion: 1,
    appVersion: String(appVersion || ''),
    readOnly: true,
    networkCalls: 0,
    input: inp,
    policy: policyOut,
    triggers,
    matchedTriggers,
    decision,
    fallbackChain,
    excludedTiers,
    cost,
    budget: budgetOut,
    privacy: privacyOut,
    trace,
    summary: `Tier ${decision.tierNumber} (${decision.tierLabel.replace(/^Tier \d · /, '')}) · ${agentLabel} · ${usd(estimatedCostUsd)} vs ${usd(cloudBaselineCostUsd)} cloud (saves ${savingsPct}%).`,
  });
}

/**
 * Explain from a live hub (read-only: `hub.getRoutingSnapshot()` only SELECTs; no network, no writes).
 * Throws an Error with `statusCode: 400` on invalid input.
 */
export function buildRoutingExplanation(hub, input = {}, { appVersion = '' } = {}) {
  if (!hub || typeof hub.getRoutingSnapshot !== 'function') throw new Error('buildRoutingExplanation requires an AgentRelay hub');
  const rules = typeof hub.getRoutingRules === 'function' ? hub.getRoutingRules() : DEFAULT_ROUTING_RULES;
  const inp = normalizeExplainInput(input, rules);
  return explainRouting(inp, hub.getRoutingSnapshot({ workspace: inp.workspace }), { appVersion });
}

/* ------------------------------------------------------------------------- */
/* Renderers                                                                  */
/* ------------------------------------------------------------------------- */

/** Markdown cell / inline text: flatten whitespace, escape Markdown + HTML-significant characters. */
const md = (s) => String(s ?? '').replace(/[\r\n\t]+/g, ' ').replace(/([\\|`*_[\]<>])/g, '\\$1');

export function formatExplainMarkdown(x) {
  const d = x.decision;
  const c = x.cost;
  const lines = [
    '# AgentRelay Routing Decision Explainer',
    '',
    `- **Decision:** Tier ${d.tierNumber} · ${md(d.tierLabel.replace(/^Tier \d · /, ''))} → ${md(d.provider || 'n/a')} / ${md(d.model || 'n/a')}${d.hypotheticalAgent ? ' _(assumed default)_' : ''}`,
    `- **Task type:** ${md(d.taskType)} · **Policy:** ${x.policy.source === 'workspace' ? `workspace override (${md(x.policy.workspace)})` : 'global default'}`,
    `- **Cost:** ${usd(c.estimatedCostUsd)} vs ${usd(c.cloudBaselineCostUsd)} cloud baseline → saves ${usd(c.estimatedSavingsUsd)} (${c.savingsPct}%)`,
    `- **Privacy:** ${md(x.privacy.posture)} — ${md(x.privacy.detail)}`,
    `- **Matched triggers:** ${x.matchedTriggers.length ? x.matchedTriggers.map((r) => `\`${r.replace(/`/g, "'")}\``).join(', ') : 'none'}`,
    '',
    '## Decision trace',
    '',
  ];
  for (const s of x.trace) lines.push(`${s.step}. **${md(s.title)}** — ${md(s.outcome)}. ${md(s.detail)}`);
  lines.push('', '## Triggers evaluated', '', '| Rule | Matched | Detail |', '| --- | --- | --- |');
  for (const t of x.triggers) lines.push(`| ${md(t.rule)} | ${t.matched ? 'yes' : 'no'} | ${md(t.detail)} |`);
  lines.push('', '## Fallback chain', '', '| # | Tier | Provider | Model | Status | Note |', '| ---: | --- | --- | --- | --- | --- |');
  for (const f of x.fallbackChain) {
    lines.push(`| ${f.rank} | ${md(f.tierLabel)} | ${md(f.provider || '–')} | ${md(f.model || '–')}${f.hypotheticalAgent ? ' (assumed)' : ''} | ${f.status} | ${md(f.note)} |`);
  }
  for (const e of x.excludedTiers) lines.push(`| – | ${md(e.tierLabel)} | – | – | excluded | ${md(e.reason)} |`);
  lines.push('', '_Read-only explanation: no network or LLM calls were made, nothing was written, and secret values are never printed._');
  return `${lines.join('\n')}\n`;
}

export function formatExplainJson(x) {
  return `${JSON.stringify(x, null, 2)}\n`;
}
