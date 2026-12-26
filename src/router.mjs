import { scopesOverlap } from './scope.mjs';

export const VALID_COST_TIERS = new Set(['free', 'low', 'medium', 'high']);
export const VALID_COMPLEXITIES = new Set(['light', 'medium', 'heavy']);
export const VALID_PRIORITIES = new Set(['low', 'normal', 'high', 'urgent']);

const PRIORITY_RANK = { urgent: 0, high: 1, normal: 2, low: 3 };
const DEFAULT_USAGE_BY_COMPLEXITY = { light: 5, medium: 15, heavy: 30 };

/**
 * Computes normalized remaining percentage (0..100) from explicit percent,
 * used/limit ratio, or unlimited unit.
 */
export function computeQuotaRemainingPct({ quotaRemainingPct, quotaUsed, quotaLimit, quotaUnit }) {
  if (quotaUnit === 'unlimited') {
    return 100;
  }
  if (quotaRemainingPct !== undefined && quotaRemainingPct !== null && quotaRemainingPct !== '') {
    const n = Number(quotaRemainingPct);
    if (!Number.isFinite(n)) throw new Error('quotaRemainingPct must be a finite number');
    return Math.round(Math.max(0, Math.min(100, n)) * 10) / 10;
  }
  if (
    quotaUsed !== undefined &&
    quotaUsed !== null &&
    quotaLimit !== undefined &&
    quotaLimit !== null &&
    Number(quotaLimit) > 0
  ) {
    const used = Number(quotaUsed);
    const limit = Number(quotaLimit);
    if (!Number.isFinite(used) || !Number.isFinite(limit)) {
      throw new Error('quotaUsed and quotaLimit must be finite numbers');
    }
    const pct = ((limit - used) / limit) * 100;
    return Math.round(Math.max(0, Math.min(100, pct)) * 10) / 10;
  }
  return null;
}

export function getQuotaHealth(agent) {
  if (agent.quotaUnit === 'unlimited') return 'unlimited';
  if (agent.quotaRemainingPct === null || agent.quotaRemainingPct === undefined) return 'unknown';
  if (agent.quotaRemainingPct <= 5) return 'critical';
  if (agent.quotaRemainingPct <= 15) return 'low';
  if (agent.quotaRemainingPct <= 40) return 'moderate';
  return 'healthy';
}

export function resolveEstimatedUsagePct(estimatedUsagePct, complexity = 'medium') {
  if (estimatedUsagePct !== undefined && estimatedUsagePct !== null && estimatedUsagePct !== '') {
    const n = Number(estimatedUsagePct);
    if (Number.isFinite(n) && n > 0) return Math.min(100, n);
  }
  return DEFAULT_USAGE_BY_COMPLEXITY[complexity] ?? 15;
}

/**
 * Computes recommended thinking/cost effort for a task round.
 * Round 1 uses full complexity; follow-up fix rounds (round >= 2) step down
 * so targeted fixes don't burn flagship high-effort quota unnecessarily.
 */
export function computeRecommendedEffort({ complexity = 'medium', roundNumber = 1 } = {}) {
  const round = Math.max(1, Number(roundNumber) || 1);
  if (round === 1) {
    if (complexity === 'heavy') return 'high';
    if (complexity === 'light') return 'low';
    return 'medium';
  }
  if (complexity === 'heavy') return round === 2 ? 'medium' : 'low';
  return 'low';
}

/**
 * Pick the best active agent for a task based on:
 *  1. Remaining usage / quota headroom (respecting reservePct buffer)
 *  2. Scope conflict avoidance (and affinity if agent already holds the scope)
 *  3. Role & capability match
 *  4. Cost tier vs. task complexity (preserve expensive cloud quota for heavy tasks)
 *  5. Current assigned task load balancing
 */
export function selectAgentForTask({
  task,
  agents,
  activeClaims = [],
  projectedRemainingByAgent = new Map(),
  assignedCountByAgent = new Map(),
  excludeAgentIds = new Set(),
  reservePct = 10,
}) {
  const candidates = [];
  const rejected = [];
  const taskCost = resolveEstimatedUsagePct(task.estimatedUsagePct, task.complexity);
  const taskScopes = Array.isArray(task.scopes) ? task.scopes : [];
  const reqRole = (task.requiredRole || '').trim().toLowerCase();
  const reqCaps = (Array.isArray(task.requiredCapabilities) ? task.requiredCapabilities : [])
    .map((c) => c.trim().toLowerCase())
    .filter(Boolean);

  for (const agent of agents) {
    if (excludeAgentIds.has(agent.id)) {
      rejected.push({ agentId: agent.id, reason: 'excluded from target pool' });
      continue;
    }
    if (agent.status !== 'active' && agent.status !== 'idle') {
      rejected.push({ agentId: agent.id, reason: `status is ${agent.status}` });
      continue;
    }

    // Check scope conflicts with OTHER agents' active claims
    let blockedBy = null;
    let ownsMatchingScope = false;
    for (const reqScope of taskScopes) {
      for (const claim of activeClaims) {
        if (claim.workspace !== task.workspace) continue;
        if (!scopesOverlap(reqScope, claim.scope)) continue;
        if (claim.agentId === agent.id) {
          ownsMatchingScope = true;
        } else {
          blockedBy = `${claim.agentId} (${claim.scope})`;
          break;
        }
      }
      if (blockedBy) break;
    }
    if (blockedBy) {
      rejected.push({ agentId: agent.id, reason: `scope conflict with ${blockedBy}` });
      continue;
    }

    // Check quota headroom
    const isUnlimited = agent.quotaUnit === 'unlimited';
    const baseRemaining =
      projectedRemainingByAgent.has(agent.id)
        ? projectedRemainingByAgent.get(agent.id)
        : agent.quotaRemainingPct;

    // Unknown quota defaults to conservative 50% estimate so reported high-quota agents win
    const effectiveRemaining = isUnlimited ? 100 : baseRemaining ?? 50;
    const projectedAfter = isUnlimited ? 100 : effectiveRemaining - taskCost;

    if (!isUnlimited && effectiveRemaining <= reservePct) {
      rejected.push({
        agentId: agent.id,
        reason: `remaining quota (${effectiveRemaining}%) at or below ${reservePct}% reserve`,
      });
      continue;
    }

    if (!isUnlimited && projectedAfter < 0) {
      rejected.push({
        agentId: agent.id,
        reason: `insufficient quota (${effectiveRemaining}% left, task needs ~${taskCost}%)`,
      });
      continue;
    }

    // Score candidate transparently
    let score = 0;
    const reasons = [];

    // 1. Quota headroom (0..100 pts)
    score += projectedAfter;
    reasons.push(isUnlimited ? 'unlimited/local quota' : `${Math.round(effectiveRemaining)}% quota left`);

    // 2. Role & capability fit
    const agentRole = (agent.role || '').trim().toLowerCase();
    const agentCaps = new Set((agent.capabilities || []).map((c) => c.trim().toLowerCase()));

    if (reqRole) {
      if (agentRole === reqRole || agentCaps.has(reqRole)) {
        score += 35;
        reasons.push(`matches role "${reqRole}"`);
      } else {
        score -= 10;
      }
    }

    if (reqCaps.length) {
      const matched = reqCaps.filter((c) => agentCaps.has(c) || agentRole === c);
      if (matched.length) {
        score += matched.length * 18;
        reasons.push(`capabilities: ${matched.join(', ')}`);
      }
    }

    // 3. Cost-tier & round effort optimization:
    //    - Simple/light tasks (and low-effort fix rounds) strongly prefer free/local models (e.g. Qwen laptop)
    //      so paid subscription quota is preserved for normal/complex work.
    //    - Heavy Round 1 tasks prefer high-capability tiers.
    const tier = agent.costTier || 'medium';
    const roundNumber = Math.max(1, Number(task.roundNumber) || 1);
    const effort = task.recommendedEffort || computeRecommendedEffort({ complexity: task.complexity || 'medium', roundNumber });
    if (effort === 'low') {
      if (tier === 'free' || isUnlimited) {
        score += 75;
        reasons.push('free local model (saves paid usage)');
      } else if (tier === 'low') {
        score += 24;
        if (roundNumber > 1) reasons.push(`fix round ${roundNumber} step-down to low tier`);
      } else if (tier === 'high') {
        score -= 28;
      }
    } else if (effort === 'medium') {
      if (tier === 'medium' || tier === 'low') {
        score += 18;
        if (roundNumber > 1) reasons.push(`fix round ${roundNumber} step-down to medium effort`);
      } else if (tier === 'high' && roundNumber > 1) {
        score -= 10;
      } else if (tier === 'free') {
        score -= 18;
      }
    } else if (effort === 'high') {
      if (tier === 'high') {
        score += 28;
        reasons.push('high-capability tier for heavy round 1 task');
      } else if (tier === 'medium') {
        score += 16;
        reasons.push('paid plan with headroom for complex task');
      } else if (tier === 'free') {
        score -= 45;
      }
    }

    // 4. Existing scope ownership affinity
    if (ownsMatchingScope) {
      score += 30;
      reasons.push('already holds matching scope lock');
    }

    // 5. Workload spread penalty (lighter penalty for free unlimited models handling simple tasks)
    const currentAssigned = assignedCountByAgent.get(agent.id) || 0;
    if (currentAssigned > 0) {
      const penalty = effort === 'low' && (tier === 'free' || isUnlimited) ? 4 : 16;
      score -= currentAssigned * penalty;
    }

    candidates.push({
      agent,
      score: Math.round(score * 10) / 10,
      effectiveRemaining,
      projectedAfter: isUnlimited ? 100 : Math.round(Math.max(0, projectedAfter) * 10) / 10,
      reasons,
    });
  }

  candidates.sort((a, b) => b.score - a.score);
  return {
    winner: candidates[0] || null,
    candidates,
    rejected,
  };
}

/* ------------------------------------------------------------------------- */
/* v0.5.0 — 3-Tier AI Cost & Quota Router                                     */
/*   Tier 1 'local'    free local model (LM Studio / Ollama)                   */
/*   Tier 2 'overflow' low-cost pay-per-token API (e.g. OpenRouter qwen/deepseek) */
/*   Tier 3 'cloud'    primary subscription coding agent quota                 */
/* ------------------------------------------------------------------------- */

export const VALID_ROUTING_TIERS = new Set(['local', 'overflow', 'cloud']);
export const VALID_TASK_TYPES = new Set(['routine', 'long_context', 'deep_review', 'interactive_coding']);
export const TIER_LABELS = {
  local: 'Tier 1 · Free local',
  overflow: 'Tier 2 · Low-cost overflow',
  cloud: 'Tier 3 · Primary cloud',
};

export const DEFAULT_ROUTING_RULES = Object.freeze({
  longContextChars: 15000,
  charsPerToken: 4,
  defaultOutputTokens: 800,
});

export const DEFAULT_BUDGET = Object.freeze({
  dailyCapUsd: 1,
  monthlyCapUsd: 10,
  overflowInputPerM: 0.024,
  overflowOutputPerM: 0.144,
  cloudInputPerM: 3,
  cloudOutputPerM: 15,
  // v0.8.0 — soft alert threshold (% of a cap) and hard-cap policy
  alertThresholdPct: 80,
  autoDowngradeToLocal: false,
});

/** v0.8.0 — budget keys that hold a boolean policy instead of a number. */
export const BUDGET_BOOLEAN_KEYS = Object.freeze(['autoDowngradeToLocal']);

const DEEP_REVIEW_RE = /\b(review|audit|compliance|second opinion|evaluate|evaluation|trade-?offs?|assess|critique|dfars)/i;
const INTERACTIVE_CODING_RE =
  /\b(refactor|multi-file|multi file|architecture|architect|debug|debugging|implement|integrate|migration|migrate|build (a|the) feature|fix (the )?bug|codebase)\b/i;

function round6(n) {
  return Math.round((Number(n) || 0) * 1e6) / 1e6;
}

/**
 * Resolves an agent's routing tier. Explicit `tier` wins; otherwise derive
 * from cost tier / quota unit so pre-0.5 agents route sensibly with no config.
 */
export function resolveAgentTier(agent = {}) {
  const explicit = String(agent.tier || agent.routingTier || '').trim().toLowerCase();
  if (VALID_ROUTING_TIERS.has(explicit)) return explicit;
  if (agent.costTier === 'free' || agent.quotaUnit === 'unlimited') return 'local';
  if (agent.costTier === 'low') return 'overflow';
  return 'cloud';
}

export function estimateTokensFromChars(chars, charsPerToken = DEFAULT_ROUTING_RULES.charsPerToken) {
  const n = Number(chars);
  if (!Number.isFinite(n) || n <= 0) return 0;
  return Math.ceil(n / Math.max(1, Number(charsPerToken) || 4));
}

export function estimateCostUsd({ inputTokens = 0, outputTokens = 0, inputPerM = 0, outputPerM = 0 } = {}) {
  const inTok = Math.max(0, Number(inputTokens) || 0);
  const outTok = Math.max(0, Number(outputTokens) || 0);
  return round6((inTok / 1e6) * (Number(inputPerM) || 0) + (outTok / 1e6) * (Number(outputPerM) || 0));
}

/**
 * Classify a task into one of the 3-tier task types with a transparent reason.
 */
export function classifyTaskForTier(task = {}, rules = DEFAULT_ROUTING_RULES) {
  const threshold = Number(rules.longContextChars) || DEFAULT_ROUTING_RULES.longContextChars;
  const explicit = String(task.taskType || '').trim().toLowerCase();
  const text = `${task.title || ''} ${task.description || ''}`;
  const inputChars =
    Number(task.inputChars) > 0
      ? Number(task.inputChars)
      : String(task.text || task.inputText || '').length + String(task.description || '').length;

  if (VALID_TASK_TYPES.has(explicit)) {
    return { taskType: explicit, inputChars, reason: `task type set to "${explicit}"` };
  }
  if (task.interactive === true) {
    return { taskType: 'interactive_coding', inputChars, reason: 'interactive tool-driven work' };
  }
  if (DEEP_REVIEW_RE.test(text)) {
    return { taskType: 'deep_review', inputChars, reason: 'self-contained deep review / second opinion' };
  }
  if (inputChars > threshold) {
    return {
      taskType: 'long_context',
      inputChars,
      reason: `large context (${inputChars.toLocaleString('en-US')} chars > ${threshold.toLocaleString('en-US')})`,
    };
  }
  if (INTERACTIVE_CODING_RE.test(text) || task.complexity === 'heavy') {
    return { taskType: 'interactive_coding', inputChars, reason: 'complex multi-file coding / architecture / debugging' };
  }
  return { taskType: 'routine', inputChars, reason: 'simple routine / bulk task' };
}

/**
 * Evaluate whether an estimated overflow spend fits under the daily/monthly caps.
 * A cap of 0/null/undefined means "no cap".
 */
export function checkOverflowBudget({ budget = {}, spentTodayUsd = 0, spentMonthUsd = 0, estimatedCostUsd = 0 } = {}) {
  const daily = Number(budget.dailyCapUsd) || 0;
  const monthly = Number(budget.monthlyCapUsd) || 0;
  const est = Math.max(0, Number(estimatedCostUsd) || 0);
  const overDaily = daily > 0 && (spentTodayUsd >= daily || spentTodayUsd + est > daily);
  const overMonthly = monthly > 0 && (spentMonthUsd >= monthly || spentMonthUsd + est > monthly);
  let reason = '';
  if (overDaily) reason = `Tier 2 daily cap reached ($${round6(spentTodayUsd).toFixed(4)} of $${daily.toFixed(2)} spent today)`;
  else if (overMonthly) reason = `Tier 2 monthly cap reached ($${round6(spentMonthUsd).toFixed(4)} of $${monthly.toFixed(2)} spent this month)`;
  return { withinBudget: !overDaily && !overMonthly, overDaily, overMonthly, reason };
}

function round2(n) {
  return Math.round((Number(n) || 0) * 100) / 100;
}

function evaluateCap(limitUsd, spentUsd, thresholdPct) {
  const limit = Math.max(0, Number(limitUsd) || 0);
  const spent = round6(Math.max(0, Number(spentUsd) || 0));
  if (!limit) {
    return { limitUsd: 0, spentUsd: spent, remainingUsd: null, pctUsed: null, status: 'ok', capped: false };
  }
  const pctUsed = round2((spent / limit) * 100);
  const status = spent >= limit ? 'exceeded' : pctUsed >= thresholdPct ? 'warning' : 'ok';
  return { limitUsd: limit, spentUsd: spent, remainingUsd: round6(Math.max(0, limit - spent)), pctUsed, status, capped: true };
}

/**
 * v0.8.0 — Evaluate Tier 2 spend against the daily & monthly caps.
 * status: 'exceeded' when any cap is reached, 'warning' when any cap is at or
 * above `alertThresholdPct`, otherwise 'ok'. A cap of 0 means "no cap".
 */
export function evaluateBudget({ budget = {}, spentTodayUsd = 0, spentMonthUsd = 0 } = {}) {
  const b = { ...DEFAULT_BUDGET, ...(budget || {}) };
  const rawThreshold = Number(b.alertThresholdPct);
  const thresholdPct =
    Number.isFinite(rawThreshold) && rawThreshold > 0 ? Math.min(100, rawThreshold) : DEFAULT_BUDGET.alertThresholdPct;
  const daily = evaluateCap(b.dailyCapUsd, spentTodayUsd, thresholdPct);
  const monthly = evaluateCap(b.monthlyCapUsd, spentMonthUsd, thresholdPct);
  const rank = { ok: 0, warning: 1, exceeded: 2 };
  const status = rank[daily.status] >= rank[monthly.status] ? daily.status : monthly.status;
  const autoDowngradeToLocal = b.autoDowngradeToLocal === true;
  const exceeded = status === 'exceeded';
  const alerts = [];
  for (const [label, cap] of [
    ['daily', daily],
    ['monthly', monthly],
  ]) {
    if (cap.status === 'exceeded') {
      alerts.push(`Tier 2 ${label} cap reached: $${cap.spentUsd.toFixed(4)} of $${cap.limitUsd.toFixed(2)} spent (${cap.pctUsed}%).`);
    } else if (cap.status === 'warning') {
      alerts.push(`Tier 2 ${label} spend at ${cap.pctUsed}% of the $${cap.limitUsd.toFixed(2)} cap (alert threshold ${thresholdPct}%).`);
    }
  }
  return {
    status,
    alertThresholdPct: thresholdPct,
    autoDowngradeToLocal,
    daily,
    monthly,
    overflowPaused: exceeded,
    downgradedToLocal: exceeded && autoDowngradeToLocal,
    fallbackTier: exceeded ? (autoDowngradeToLocal ? 'local' : 'cloud') : null,
    alerts,
  };
}

/**
 * v0.9.0 — Evaluate one workspace's paid Tier 2 spend this month against its own
 * optional `monthlyCapUsd`. `null` = no workspace cap; `0` = no paid overflow at all.
 * capStatus: 'none' | 'ok' | 'warning' | 'exceeded'. `estimatedCostUsd` lets routing
 * block a task that would push the workspace over its cap.
 */
export function evaluateWorkspaceCap({ monthlyCapUsd = null, spentMonthUsd = 0, estimatedCostUsd = 0, alertThresholdPct } = {}) {
  const spent = round6(Math.max(0, Number(spentMonthUsd) || 0));
  const rawThreshold = Number(alertThresholdPct);
  const thresholdPct =
    Number.isFinite(rawThreshold) && rawThreshold > 0 ? Math.min(100, rawThreshold) : DEFAULT_BUDGET.alertThresholdPct;
  if (monthlyCapUsd === null || monthlyCapUsd === undefined || !Number.isFinite(Number(monthlyCapUsd))) {
    return { capped: false, monthlyCapUsd: null, spentMonthUsd: spent, remainingUsd: null, pctUsed: null, capStatus: 'none', capExceeded: false, blocksTask: false };
  }
  const cap = Math.max(0, Number(monthlyCapUsd));
  const est = Math.max(0, Number(estimatedCostUsd) || 0);
  const capExceeded = spent >= cap;
  const pctUsed = cap > 0 ? round2((spent / cap) * 100) : 100;
  const capStatus = capExceeded ? 'exceeded' : pctUsed >= thresholdPct ? 'warning' : 'ok';
  return {
    capped: true,
    monthlyCapUsd: cap,
    spentMonthUsd: spent,
    remainingUsd: round6(Math.max(0, cap - spent)),
    pctUsed,
    capStatus,
    capExceeded,
    blocksTask: capExceeded || spent + est > cap,
  };
}

function isAvailableAgent(agent) {
  if (agent.status !== 'active' && agent.status !== 'idle') return false;
  return agent.quotaHealth !== 'critical';
}

function pickBest(agents) {
  return (
    [...agents].sort((a, b) => {
      const ap = a.quotaUnit === 'unlimited' ? 100 : a.quotaRemainingPct ?? 50;
      const bp = b.quotaUnit === 'unlimited' ? 100 : b.quotaRemainingPct ?? 50;
      return bp - ap;
    })[0] || null
  );
}

/**
 * Recommend Tier 1 / 2 / 3 for a task. Never throws for missing tiers:
 * returns `fallback: true` with a plain-English explanation instead.
 */
export function recommendTier({
  task = {},
  agents = [],
  budget = DEFAULT_BUDGET,
  spentTodayUsd = 0,
  spentMonthUsd = 0,
  rules = DEFAULT_ROUTING_RULES,
  // v0.9.0 — optional per-workspace policy: { workspace, preferLocal, requireZdr, monthlyCapUsd, spentMonthUsd, zdrExcluded }
  workspacePolicy = null,
} = {}) {
  const effectiveBudget = { ...DEFAULT_BUDGET, ...(budget || {}) };
  const effectiveRules = { ...DEFAULT_ROUTING_RULES, ...(rules || {}) };
  const { taskType, inputChars, reason: classReason } = classifyTaskForTier(task, effectiveRules);

  const byTier = { local: [], overflow: [], cloud: [] };
  for (const agent of agents) {
    if (!isAvailableAgent(agent)) continue;
    byTier[resolveAgentTier(agent)].push(agent);
  }
  const best = {
    local: pickBest(byTier.local),
    overflow: pickBest(byTier.overflow),
    cloud: pickBest(byTier.cloud),
  };

  const inputTokens =
    Number(task.inputTokensEst) > 0
      ? Number(task.inputTokensEst)
      : estimateTokensFromChars(inputChars, effectiveRules.charsPerToken);
  const outputTokens =
    Number(task.outputTokensEst) > 0 ? Number(task.outputTokensEst) : Number(effectiveRules.defaultOutputTokens) || 0;
  const overflowAgent = best.overflow;
  const overflowCostUsd = estimateCostUsd({
    inputTokens,
    outputTokens,
    inputPerM: overflowAgent?.inputCostPerM ?? effectiveBudget.overflowInputPerM,
    outputPerM: overflowAgent?.outputCostPerM ?? effectiveBudget.overflowOutputPerM,
  });
  const cloudCostUsd = estimateCostUsd({
    inputTokens,
    outputTokens,
    inputPerM: effectiveBudget.cloudInputPerM,
    outputPerM: effectiveBudget.cloudOutputPerM,
  });
  const budgetCheck = checkOverflowBudget({
    budget: effectiveBudget,
    spentTodayUsd,
    spentMonthUsd,
    estimatedCostUsd: overflowCostUsd,
  });
  // v0.9.0 — the workspace's own monthly cap blocks paid overflow exactly like the global caps
  const wsPolicy = workspacePolicy && typeof workspacePolicy === 'object' ? workspacePolicy : null;
  const wsName = wsPolicy ? String(wsPolicy.workspace || 'default') : '';
  const wsCap = evaluateWorkspaceCap({
    monthlyCapUsd: wsPolicy ? wsPolicy.monthlyCapUsd : null,
    spentMonthUsd: wsPolicy?.spentMonthUsd,
    estimatedCostUsd: overflowCostUsd,
    alertThresholdPct: effectiveBudget.alertThresholdPct,
  });
  const wsBlocked = Boolean(wsPolicy) && wsCap.blocksTask;
  const wsReason = wsBlocked
    ? wsCap.monthlyCapUsd === 0
      ? `workspace "${wsName}" does not allow paid Tier 2 overflow (monthly cap $0.00)`
      : `workspace "${wsName}" monthly cap reached ($${wsCap.spentMonthUsd.toFixed(4)} of $${wsCap.monthlyCapUsd.toFixed(2)} spent this month)`
    : '';
  const preferLocal = wsPolicy?.preferLocal === true;
  const zdrExcluded = Array.isArray(wsPolicy?.zdrExcluded) ? wsPolicy.zdrExcluded : [];

  const overflowUsable = Boolean(overflowAgent) && budgetCheck.withinBudget && !wsBlocked;
  // v0.8.0 — when the Tier 2 cap is hit and the policy says so, send overflow work to free local Tier 1
  const budgetBlocked = Boolean(overflowAgent) && (!budgetCheck.withinBudget || wsBlocked);
  const blockReason = !budgetCheck.withinBudget ? budgetCheck.reason : wsReason;
  // v0.9.0 — a workspace that prefers local also downgrades to Tier 1 when its budget is blocked
  const autoDowngradeToLocal = effectiveBudget.autoDowngradeToLocal === true || (preferLocal && wsBlocked);
  const budgetEval = evaluateBudget({ budget: effectiveBudget, spentTodayUsd, spentMonthUsd });
  const overflowBlockedReason = !overflowAgent
    ? zdrExcluded.length
      ? `workspace "${wsName}" requires Zero Data Retention and no ZDR-capable Tier 2 provider is online (excluded: ${zdrExcluded.join(', ')})`
      : 'no Tier 2 overflow provider is configured'
    : blockReason;

  const result = (tier, agent, reason, fallbackReason = '', { downgraded = false } = {}) => ({
    tier,
    tierLabel: TIER_LABELS[tier],
    agent: agent || null,
    agentId: agent?.id || null,
    taskType,
    reason,
    fallback: Boolean(fallbackReason),
    fallbackReason,
    estimate: {
      inputChars,
      inputTokens,
      outputTokens,
      overflowCostUsd,
      cloudCostUsd,
      estimatedCostUsd: tier === 'overflow' ? overflowCostUsd : tier === 'cloud' ? cloudCostUsd : 0,
      estimatedSavingsUsd: tier === 'cloud' ? 0 : round6(cloudCostUsd - (tier === 'overflow' ? overflowCostUsd : 0)),
    },
    budget: {
      ...budgetCheck,
      spentTodayUsd: round6(spentTodayUsd),
      spentMonthUsd: round6(spentMonthUsd),
      dailyCapUsd: Number(effectiveBudget.dailyCapUsd) || 0,
      monthlyCapUsd: Number(effectiveBudget.monthlyCapUsd) || 0,
      status: budgetBlocked ? 'exceeded' : budgetEval.status,
      alertThresholdPct: budgetEval.alertThresholdPct,
      autoDowngradeToLocal,
    },
    downgradedToLocal: downgraded,
    workspacePolicy: wsPolicy
      ? {
          workspace: wsName,
          preferLocal,
          requireZdr: wsPolicy.requireZdr !== false,
          monthlyCapUsd: wsCap.monthlyCapUsd,
          spentMonthUsd: wsCap.spentMonthUsd,
          remainingUsd: wsCap.remainingUsd,
          pctUsed: wsCap.pctUsed,
          capStatus: wsCap.capStatus,
          capExceeded: wsCap.capExceeded,
          blockedOverflow: wsBlocked,
          zdrExcluded,
        }
      : null,
    // v0.9.0 — paid Tier 2 calls for a ZDR-required workspace must send provider.data_collection = "deny"
    zdr:
      tier === 'overflow' && wsPolicy && wsPolicy.requireZdr !== false
        ? { required: true, denyDataCollection: true, source: 'workspace' }
        : null,
    budgetAlert:
      budgetBlocked || budgetEval.status !== 'ok' || (wsPolicy && wsCap.capStatus === 'warning')
        ? {
            status: budgetBlocked ? 'exceeded' : budgetEval.status !== 'ok' ? budgetEval.status : 'warning',
            scope: budgetBlocked ? (!budgetCheck.withinBudget ? 'global' : 'workspace') : budgetEval.status !== 'ok' ? 'global' : 'workspace',
            message: budgetBlocked
              ? `${blockReason}. ${
                  downgraded
                    ? 'Auto-downgrade is ON: routed to free local Tier 1 instead.'
                    : autoDowngradeToLocal
                      ? 'Auto-downgrade is ON but no healthy local AI could take this task.'
                      : 'Tier 2 is paused until the cap resets.'
                }`
              : budgetEval.status !== 'ok'
                ? budgetEval.alerts.join(' ')
                : `Workspace "${wsName}" Tier 2 spend at ${wsCap.pctUsed}% of its $${wsCap.monthlyCapUsd.toFixed(2)} monthly cap.`,
            autoDowngradeToLocal,
            downgradedToLocal: downgraded,
          }
        : null,
    available: {
      local: byTier.local.map((a) => a.id),
      overflow: byTier.overflow.map((a) => a.id),
      cloud: byTier.cloud.map((a) => a.id),
    },
  });

  if (taskType === 'routine') {
    if (best.local) return result('local', best.local, `${classReason} → free local AI saves paid usage`);
    if (overflowUsable) {
      return result('overflow', overflowAgent, `${classReason} → low-cost overflow`, 'no healthy Tier 1 local AI is online');
    }
    const why = `no healthy Tier 1 local AI is online${overflowBlockedReason ? ` and ${overflowBlockedReason}` : ''}`;
    return result('cloud', best.cloud, `${classReason} → primary cloud as last resort`, why);
  }

  if (taskType === 'long_context' || taskType === 'deep_review') {
    const localUnsuitable =
      taskType === 'long_context' ? 'too large for the local model context' : 'deep reviews need a stronger model than Tier 1';
    // v0.9.0 — workspace preferLocal: keep self-contained heavy work on free Tier 1 (in chunks) when a local AI is healthy
    if (preferLocal && best.local && !budgetBlocked) {
      return result('local', best.local, `${classReason} → workspace "${wsName}" prefers free local AI (split the input into chunks)`);
    }
    if (overflowUsable) {
      return result('overflow', overflowAgent, `${classReason} (${localUnsuitable}) → low-cost overflow within budget`);
    }
    if (budgetBlocked && autoDowngradeToLocal && best.local) {
      return result(
        'local',
        best.local,
        `${classReason} → budget auto-downgrade to free local AI (split the input into chunks)`,
        `Tier 2 unavailable: ${overflowBlockedReason}. autoDowngradeToLocal is ON, so this runs on free local Tier 1 instead of paid cloud.`,
        { downgraded: true }
      );
    }
    if (best.cloud) {
      return result(
        'cloud',
        best.cloud,
        `${classReason} → primary cloud`,
        `Tier 2 unavailable: ${overflowBlockedReason}. Falling back to Tier 3 cloud quota.`
      );
    }
    if (best.local) {
      return result(
        'local',
        best.local,
        `${classReason} → local AI in smaller chunks`,
        `Tier 2 unavailable: ${overflowBlockedReason}, and no Tier 3 cloud agent is online. Split the input into chunks for the local AI.`
      );
    }
    return result('overflow', null, classReason, `Tier 2 unavailable: ${overflowBlockedReason}, and no other tier is online.`);
  }

  // interactive_coding → Tier 3 cloud (never route interactive tool loops through overflow)
  if (best.cloud) return result('cloud', best.cloud, `${classReason} → primary cloud coding agent`);
  return result(
    'cloud',
    null,
    classReason,
    'No Tier 3 cloud coding agent is online. Interactive multi-file work should wait for one rather than use Tier 1/2.'
  );
}

/**
 * Plans quota-aware distribution across a list of queued tasks.
 */
export function planDistribution({
  tasks,
  agents,
  activeClaims = [],
  existingAssignedCounts = new Map(),
  excludeAgentIds = new Set(),
  reservePct = 10,
}) {
  const orderedTasks = [...tasks].sort((a, b) => {
    const pa = PRIORITY_RANK[a.priority] ?? 2;
    const pb = PRIORITY_RANK[b.priority] ?? 2;
    if (pa !== pb) return pa - pb;
    return Date.parse(a.createdAt || 0) - Date.parse(b.createdAt || 0);
  });

  const projectedRemainingByAgent = new Map();
  for (const agent of agents) {
    if (agent.quotaUnit === 'unlimited') {
      projectedRemainingByAgent.set(agent.id, 100);
    } else if (agent.quotaRemainingPct !== null && agent.quotaRemainingPct !== undefined) {
      projectedRemainingByAgent.set(agent.id, agent.quotaRemainingPct);
    }
  }

  const assignedCountByAgent = new Map(existingAssignedCounts);
  const simulatedClaims = [...activeClaims];
  const assignments = [];
  const unassigned = [];

  for (const task of orderedTasks) {
    const decision = selectAgentForTask({
      task,
      agents,
      activeClaims: simulatedClaims,
      projectedRemainingByAgent,
      assignedCountByAgent,
      excludeAgentIds,
      reservePct,
    });

    if (!decision.winner) {
      unassigned.push({
        task,
        reason: decision.rejected.length
          ? decision.rejected.map((r) => `${r.agentId}: ${r.reason}`).join('; ')
          : 'No eligible active agents available in workspace',
      });
      continue;
    }

    const { agent, score, projectedAfter, reasons } = decision.winner;
    if (agent.quotaUnit !== 'unlimited') {
      projectedRemainingByAgent.set(agent.id, projectedAfter);
    }
    assignedCountByAgent.set(agent.id, (assignedCountByAgent.get(agent.id) || 0) + 1);

    for (const s of task.scopes || []) {
      simulatedClaims.push({ agentId: agent.id, workspace: task.workspace, scope: s });
    }

    assignments.push({
      task,
      agent,
      score,
      projectedRemainingAfterPct: projectedAfter,
      reason: reasons.join(' · '),
    });
  }

  return { assignments, unassigned };
}
