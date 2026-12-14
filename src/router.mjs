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
