import crypto from 'node:crypto';
import {
  DEFAULT_AGENT_TTL_SECONDS,
  DEFAULT_CLAIM_TTL_SECONDS,
  DEFAULT_WORKSPACE,
} from './config.mjs';
import { openDatabase } from './db.mjs';
import { captureGitEvidence } from './git.mjs';
import {
  VALID_COMPLEXITIES,
  VALID_COST_TIERS,
  VALID_PRIORITIES,
  computeQuotaRemainingPct,
  computeRecommendedEffort,
  getQuotaHealth,
  planDistribution,
  resolveEstimatedUsagePct,
} from './router.mjs';
import { normalizeScope, scopesOverlap } from './scope.mjs';

const VALID_AGENT_STATUSES = new Set(['active', 'idle', 'blocked', 'offline']);
const VALID_VERDICTS = new Set(['approved', 'changes_requested', 'comment']);
const VALID_TASK_STATUSES = new Set(['waiting', 'queued', 'assigned', 'in_progress', 'done', 'blocked']);

function makeId(prefix) {
  return `${prefix}_${crypto.randomBytes(4).toString('hex')}`;
}

function nowIso(nowMs = Date.now()) {
  return new Date(nowMs).toISOString();
}

function normalizeWorkspace(workspace) {
  const w = typeof workspace === 'string' ? workspace.trim() : '';
  return w || DEFAULT_WORKSPACE;
}

function normalizeAgentId(raw) {
  if (typeof raw !== 'string' || !raw.trim()) {
    throw new Error('agentId is required');
  }
  return raw.trim();
}

function parseJsonArray(text) {
  try {
    const parsed = JSON.parse(text);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

function parseJsonObject(text) {
  try {
    const parsed = JSON.parse(text);
    return parsed && typeof parsed === 'object' ? parsed : {};
  } catch {
    return {};
  }
}

function normalizeStringList(items, normalizer = (s) => s.trim()) {
  if (!Array.isArray(items)) return [];
  return [...new Set(items.filter((s) => typeof s === 'string' && s.trim()).map(normalizer))];
}

function formatAgent(row) {
  const agent = {
    id: row.id,
    name: row.name,
    provider: row.provider,
    role: row.role,
    status: row.status,
    currentTask: row.current_task,
    workspace: row.workspace,
    checkedInAt: row.checked_in_at,
    lastSeenAt: row.last_seen_at,
    ttlSeconds: row.ttl_seconds,
    quotaRemainingPct: row.quota_remaining_pct ?? null,
    quotaUsed: row.quota_used ?? null,
    quotaLimit: row.quota_limit ?? null,
    quotaUnit: row.quota_unit || 'percent',
    quotaResetsAt: row.quota_resets_at ?? null,
    costTier: row.cost_tier || 'medium',
    capabilities: parseJsonArray(row.capabilities_json || '[]'),
    endpointUrl: row.endpoint_url || '',
    modelId: row.model_id || '',
  };
  agent.quotaHealth = getQuotaHealth(agent);
  return agent;
}

function formatClaim(row) {
  return {
    id: row.id,
    agentId: row.agent_id,
    agentName: row.agent_name ?? row.agent_id,
    agentProvider: row.agent_provider ?? 'custom',
    agentTask: row.agent_task ?? '',
    workspace: row.workspace,
    scope: row.scope,
    reason: row.reason,
    status: row.status,
    createdAt: row.created_at,
    expiresAt: row.expires_at,
    releasedAt: row.released_at ?? null,
  };
}

function formatTask(row) {
  return {
    id: row.id,
    workspace: row.workspace,
    title: row.title,
    description: row.description,
    requiredRole: row.required_role,
    requiredCapabilities: parseJsonArray(row.required_capabilities_json || '[]'),
    scopes: parseJsonArray(row.scopes_json || '[]'),
    estimatedUsagePct: row.estimated_usage_pct,
    complexity: row.complexity || 'medium',
    priority: row.priority || 'normal',
    status: row.status,
    assignedAgentId: row.assigned_agent_id ?? null,
    assignedAgentName: row.assigned_agent_name ?? row.assigned_agent_id ?? null,
    assignedAgentProvider: row.assigned_agent_provider ?? null,
    assignmentReason: row.assignment_reason || '',
    dependsOn: parseJsonArray(row.depends_on_json || '[]'),
    requiresApproval: Boolean(row.requires_approval),
    roundNumber: row.round_number || 1,
    recommendedEffort:
      row.recommended_effort ||
      computeRecommendedEffort({ complexity: row.complexity || 'medium', roundNumber: row.round_number || 1 }),
    createdBy: row.created_by || 'user',
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

function formatReview(row) {
  return {
    id: row.id,
    workItemId: row.work_item_id,
    reviewerAgentId: row.reviewer_agent_id,
    reviewerName: row.reviewer_name ?? row.reviewer_agent_id,
    reviewerProvider: row.reviewer_provider ?? 'custom',
    verdict: row.verdict,
    verdictCode: row.verdict === 'approved' ? 'SHIP' : row.verdict === 'changes_requested' ? 'FIX' : 'COMMENT',
    notes: row.notes,
    missingItems: parseJsonArray(row.missing_items_json),
    checks: parseJsonArray(row.checks_json || '[]'),
    roundNumber: row.round_number || 1,
    createdAt: row.created_at,
  };
}

function formatWorkItem(row, reviews = []) {
  return {
    id: row.id,
    agentId: row.agent_id,
    agentName: row.agent_name ?? row.agent_id,
    agentProvider: row.agent_provider ?? 'custom',
    workspace: row.workspace,
    title: row.title,
    summary: row.summary,
    files: parseJsonArray(row.files_json),
    checksRun: row.checks_run,
    openQuestions: row.open_questions,
    gitBranch: row.git_branch || '',
    gitCommit: row.git_commit || '',
    gitDiffStat: row.git_diff_stat || '',
    gitDiffPatch: row.git_diff_patch || '',
    taskId: row.task_id ?? null,
    needsReview: Boolean(row.needs_review),
    maxReviewRounds: row.max_review_rounds || 3,
    reviewRound: row.review_round || 0,
    recommendedNextEffort:
      row.status === 'changes_requested'
        ? (row.review_round || 1) >= 2
          ? 'low'
          : 'medium'
        : null,
    status: row.status,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
    reviews,
  };
}

function formatActivity(row) {
  return {
    id: row.id,
    eventType: row.event_type,
    agentId: row.agent_id,
    workspace: row.workspace,
    summary: row.summary,
    metadata: parseJsonObject(row.metadata_json),
    createdAt: row.created_at,
  };
}

function extractMentions(text) {
  const matches = String(text || '').match(/@([a-zA-Z0-9._-]+)/g) || [];
  return [...new Set(matches.map((m) => m.slice(1).toLowerCase()))];
}

function formatMessage(row, forAgentId = null) {
  const readBy = parseJsonArray(row.read_by_json || '[]');
  return {
    id: row.id,
    workspace: row.workspace,
    fromAgentId: row.from_agent_id,
    fromAgentName: row.from_agent_name ?? row.from_agent_id,
    toTarget: row.to_target || 'all',
    subject: row.subject || '',
    body: row.body,
    mentions: parseJsonArray(row.mentions_json || '[]'),
    relatedId: row.related_id ?? null,
    readBy,
    isUnread: forAgentId ? !readBy.includes(forAgentId) : false,
    createdAt: row.created_at,
  };
}

export function createHub({ dbPath, now = () => Date.now() } = {}) {
  const { db, dbPath: resolvedDbPath } = openDatabase(dbPath);

  function logEvent(eventType, agentId, workspace, summary, metadata = {}) {
    db.prepare(
      `INSERT INTO activity_log (event_type, agent_id, workspace, summary, metadata_json, created_at)
       VALUES (?, ?, ?, ?, ?, ?)`
    ).run(
      eventType,
      agentId,
      normalizeWorkspace(workspace),
      summary,
      JSON.stringify(metadata),
      nowIso(now())
    );
  }

  function ensureAgentExists(agentId, workspace = DEFAULT_WORKSPACE) {
    const existing = db.prepare('SELECT * FROM agents WHERE id = ?').get(agentId);
    const ts = nowIso(now());
    if (existing) {
      db.prepare('UPDATE agents SET last_seen_at = ? WHERE id = ?').run(ts, agentId);
      return existing;
    }
    const ws = normalizeWorkspace(workspace);
    db.prepare(
      `INSERT INTO agents (id, name, provider, role, status, current_task, workspace, checked_in_at, last_seen_at, ttl_seconds)
       VALUES (?, ?, 'custom', 'general', 'active', '', ?, ?, ?, ?)`
    ).run(agentId, agentId, ws, ts, ts, DEFAULT_AGENT_TTL_SECONDS);
    return db.prepare('SELECT * FROM agents WHERE id = ?').get(agentId);
  }

  let isSweeping = false;

  function sweepExpired() {
    if (isSweeping) return { recoveredAgents: [] };
    isSweeping = true;
    const recoveredAgents = [];
    const workspacesToRedistribute = new Set();

    try {
      const currentMs = now();
      const ts = nowIso(currentMs);

      db.prepare(
        `UPDATE claims
         SET status = 'expired', released_at = ?
         WHERE status = 'active' AND expires_at <= ?`
      ).run(ts, ts);

      const liveAgents = db
        .prepare("SELECT id, last_seen_at, ttl_seconds FROM agents WHERE status != 'offline'")
        .all();

      for (const agent of liveAgents) {
        const lastSeenMs = Date.parse(agent.last_seen_at);
        const ttlMs = (agent.ttl_seconds || DEFAULT_AGENT_TTL_SECONDS) * 1000;
        if (Number.isFinite(lastSeenMs) && currentMs - lastSeenMs >= ttlMs) {
          db.prepare("UPDATE agents SET status = 'offline' WHERE id = ?").run(agent.id);
          db.prepare(
            `UPDATE claims
             SET status = 'expired', released_at = ?
             WHERE agent_id = ? AND status = 'active'`
          ).run(ts, agent.id);
        }
      }

      // Self-healing reset timers: automatically restore agents whose quota_resets_at has passed
      const resetCandidates = db
        .prepare(
          `SELECT id, name, workspace, status, quota_remaining_pct, quota_resets_at
           FROM agents
           WHERE quota_resets_at IS NOT NULL
             AND quota_unit != 'unlimited'
             AND cost_tier != 'free'
             AND quota_resets_at <= ?`
        )
        .all(ts);

      for (const ag of resetCandidates) {
        const nextStatus = ag.status === 'blocked' ? 'active' : ag.status;
        db.prepare(
          `UPDATE agents
           SET status = ?,
               quota_remaining_pct = 100,
               quota_used = 0,
               quota_resets_at = NULL,
               last_seen_at = ?,
               current_task = CASE WHEN status = 'blocked' THEN 'Usage limit refreshed and ready for tasks' ELSE current_task END
           WHERE id = ?`
        ).run(nextStatus, ts, ag.id);

        logEvent(
          'usage_updated',
          ag.id,
          ag.workspace,
          `${ag.name} usage limit refreshed automatically to 100%`,
          { quotaRemainingPct: 100, autoRecovered: true }
        );
        recoveredAgents.push(ag.id);
        if (nextStatus !== 'offline') {
          workspacesToRedistribute.add(ag.workspace);
        }
      }
    } finally {
      isSweeping = false;
    }

    for (const ws of workspacesToRedistribute) {
      const queued = db
        .prepare("SELECT COUNT(*) AS count FROM tasks WHERE workspace = ? AND status = 'queued'")
        .get(ws);
      if (Number(queued?.count || 0) > 0) {
        distributeTasks({ workspace: ws });
      }
    }

    return { recoveredAgents };
  }

  function getActiveClaims(workspace) {
    const sql = workspace
      ? `SELECT c.*, a.name AS agent_name, a.provider AS agent_provider, a.current_task AS agent_task
         FROM claims c
         LEFT JOIN agents a ON a.id = c.agent_id
         WHERE c.status = 'active' AND c.workspace = ?
         ORDER BY c.created_at DESC`
      : `SELECT c.*, a.name AS agent_name, a.provider AS agent_provider, a.current_task AS agent_task
         FROM claims c
         LEFT JOIN agents a ON a.id = c.agent_id
         WHERE c.status = 'active'
         ORDER BY c.created_at DESC`;
    const rows = workspace ? db.prepare(sql).all(workspace) : db.prepare(sql).all();
    return rows.map(formatClaim);
  }

  function hydrateWorkItems(rows) {
    if (!rows.length) return [];
    const reviewStmt = db.prepare(
      `SELECT r.*, a.name AS reviewer_name, a.provider AS reviewer_provider
       FROM reviews r
       LEFT JOIN agents a ON a.id = r.reviewer_agent_id
       WHERE r.work_item_id = ?
       ORDER BY r.created_at ASC`
    );
    return rows.map((row) => {
      const reviews = reviewStmt.all(row.id).map(formatReview);
      return formatWorkItem(row, reviews);
    });
  }

  function isPrerequisiteSatisfied(prereqId, requiresApproval = false) {
    if (prereqId.startsWith('wrk_')) {
      const w = db.prepare('SELECT status FROM work_items WHERE id = ?').get(prereqId);
      if (!w) return false;
      return w.status === 'approved' || w.status === 'completed';
    }
    const t = db.prepare('SELECT status FROM tasks WHERE id = ?').get(prereqId);
    if (!t) return false;
    if (t.status !== 'done') return false;
    if (requiresApproval) {
      const approved = db
        .prepare("SELECT id FROM work_items WHERE task_id = ? AND status = 'approved' LIMIT 1")
        .get(prereqId);
      return Boolean(approved);
    }
    return true;
  }

  function areAllPrerequisitesSatisfied(dependsOn, requiresApproval = false) {
    if (!dependsOn || !dependsOn.length) return true;
    return dependsOn.every((depId) => isPrerequisiteSatisfied(depId, requiresApproval));
  }

  function validateDependenciesExist(dependsOn) {
    for (const depId of dependsOn) {
      if (depId.startsWith('wrk_')) {
        const w = db.prepare('SELECT id FROM work_items WHERE id = ?').get(depId);
        if (!w) throw new Error(`Dependency work item "${depId}" not found`);
      } else {
        const t = db.prepare('SELECT id FROM tasks WHERE id = ?').get(depId);
        if (!t) throw new Error(`Dependency task "${depId}" not found`);
      }
    }
  }

  function unlockReadyTasks(workspace, { autoDistribute = true } = {}) {
    const ws = normalizeWorkspace(workspace);
    const waitingRows = db
      .prepare("SELECT * FROM tasks WHERE workspace = ? AND status = 'waiting'")
      .all(ws);

    const unlockedIds = [];
    const ts = nowIso(now());

    for (const row of waitingRows) {
      const deps = parseJsonArray(row.depends_on_json || '[]');
      const reqApproval = Boolean(row.requires_approval);
      if (areAllPrerequisitesSatisfied(deps, reqApproval)) {
        db.prepare("UPDATE tasks SET status = 'queued', updated_at = ? WHERE id = ?").run(ts, row.id);
        logEvent(
          'task_unlocked',
          'system',
          ws,
          `Baton passed: unlocked "${row.title}" after dependencies cleared (${deps.join(', ')})`,
          { taskId: row.id, dependsOn: deps }
        );
        unlockedIds.push(row.id);
      }
    }

    let distribution = null;
    if (unlockedIds.length && autoDistribute) {
      distribution = distributeTasks({ workspace: ws });
    }

    return { unlockedIds, distribution };
  }

  function checkIn({
    agentId,
    name,
    provider = 'custom',
    role = 'general',
    status = 'active',
    currentTask = '',
    workspace = DEFAULT_WORKSPACE,
    ttlSeconds = DEFAULT_AGENT_TTL_SECONDS,
    quotaRemainingPct,
    quotaUsed,
    quotaLimit,
    quotaUnit,
    quotaResetsAt,
    costTier,
    capabilities,
    endpointUrl,
    modelId,
  }) {
    sweepExpired();
    const id = normalizeAgentId(agentId);
    if (!VALID_AGENT_STATUSES.has(status)) {
      throw new Error(`Invalid status "${status}". Expected one of: ${[...VALID_AGENT_STATUSES].join(', ')}`);
    }
    if (costTier && !VALID_COST_TIERS.has(costTier)) {
      throw new Error(`Invalid costTier "${costTier}". Expected one of: ${[...VALID_COST_TIERS].join(', ')}`);
    }

    const ws = normalizeWorkspace(workspace);
    const ts = nowIso(now());
    const ttl = Math.max(60, Number(ttlSeconds) || DEFAULT_AGENT_TTL_SECONDS);
    const displayName = (typeof name === 'string' && name.trim()) || id;
    const computedPct = computeQuotaRemainingPct({ quotaRemainingPct, quotaUsed, quotaLimit, quotaUnit });

    const existing = db.prepare('SELECT * FROM agents WHERE id = ?').get(id);
    const finalPct = computedPct !== null ? computedPct : existing?.quota_remaining_pct ?? null;
    const finalUsed = quotaUsed !== undefined && quotaUsed !== '' ? Number(quotaUsed) : existing?.quota_used ?? null;
    const finalLimit = quotaLimit !== undefined && quotaLimit !== '' ? Number(quotaLimit) : existing?.quota_limit ?? null;
    const finalUnit = quotaUnit || existing?.quota_unit || 'percent';
    const finalResetsAt = quotaResetsAt !== undefined ? quotaResetsAt || null : existing?.quota_resets_at ?? null;
    const finalCostTier = costTier || existing?.cost_tier || 'medium';
    const finalCapsJson =
      capabilities !== undefined
        ? JSON.stringify(normalizeStringList(capabilities))
        : existing?.capabilities_json || '[]';
    const finalEndpointUrl =
      endpointUrl !== undefined ? String(endpointUrl || '').trim() : existing?.endpoint_url || '';
    const finalModelId =
      modelId !== undefined ? String(modelId || '').trim() : existing?.model_id || '';

    if (existing) {
      db.prepare(
        `UPDATE agents
         SET name = ?, provider = ?, role = ?, status = ?, current_task = ?, workspace = ?,
             last_seen_at = ?, ttl_seconds = ?, quota_remaining_pct = ?, quota_used = ?,
             quota_limit = ?, quota_unit = ?, quota_resets_at = ?, cost_tier = ?, capabilities_json = ?,
             endpoint_url = ?, model_id = ?
         WHERE id = ?`
      ).run(
        displayName,
        provider || existing.provider,
        role || existing.role,
        status,
        currentTask ?? existing.current_task,
        ws,
        ts,
        ttl,
        finalPct,
        finalUsed,
        finalLimit,
        finalUnit,
        finalResetsAt,
        finalCostTier,
        finalCapsJson,
        finalEndpointUrl,
        finalModelId,
        id
      );
    } else {
      db.prepare(
        `INSERT INTO agents (
           id, name, provider, role, status, current_task, workspace, checked_in_at, last_seen_at,
           ttl_seconds, quota_remaining_pct, quota_used, quota_limit, quota_unit, quota_resets_at,
           cost_tier, capabilities_json, endpoint_url, model_id
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      ).run(
        id,
        displayName,
        provider || 'custom',
        role || 'general',
        status,
        currentTask || '',
        ws,
        ts,
        ts,
        ttl,
        finalPct,
        finalUsed,
        finalLimit,
        finalUnit,
        finalResetsAt,
        finalCostTier,
        finalCapsJson,
        finalEndpointUrl,
        finalModelId
      );
    }

    const quotaNote =
      finalUnit === 'unlimited'
        ? ' [unlimited]'
        : finalPct !== null
          ? ` [${finalPct}% quota left]`
          : '';
    const summary = currentTask
      ? `${displayName} (${provider}) checked in [${status}]${quotaNote}: ${currentTask}`
      : `${displayName} (${provider}) checked in [${status}]${quotaNote}`;
    logEvent('check_in', id, ws, summary, {
      provider,
      role,
      status,
      currentTask,
      quotaRemainingPct: finalPct,
      costTier: finalCostTier,
    });

    const agent = formatAgent(db.prepare('SELECT * FROM agents WHERE id = ?').get(id));
    const activeClaims = getActiveClaims(ws);
    const pendingReviews = listWork({ workspace: ws, status: 'pending_review', excludeAgentId: id });
    const assignedTasks = listTasks({ workspace: ws, assignedAgentId: id }).filter((t) => t.status !== 'done');
    const unreadMessages = listMessages({ workspace: ws, forAgentId: id, role: agent.role, unreadOnly: true });
    const otherActiveAgents = db
      .prepare("SELECT * FROM agents WHERE workspace = ? AND status != 'offline' AND id != ? ORDER BY last_seen_at DESC")
      .all(ws, id)
      .map(formatAgent);

    return {
      agent,
      context: {
        otherActiveAgents,
        activeClaims,
        pendingReviewsForYou: pendingReviews,
        yourAssignedTasks: assignedTasks,
        unreadMessages,
      },
    };
  }

  function reportUsage({
    agentId,
    quotaRemainingPct,
    quotaUsed,
    quotaLimit,
    quotaUnit,
    quotaResetsAt,
    costTier,
    capabilities,
    workspace,
  }) {
    sweepExpired();
    const id = normalizeAgentId(agentId);
    if (costTier && !VALID_COST_TIERS.has(costTier)) {
      throw new Error(`Invalid costTier "${costTier}". Expected one of: ${[...VALID_COST_TIERS].join(', ')}`);
    }

    const existing = ensureAgentExists(id, workspace || DEFAULT_WORKSPACE);
    const finalUnit = quotaUnit || existing.quota_unit || 'percent';
    const computedPct = computeQuotaRemainingPct({
      quotaRemainingPct,
      quotaUsed,
      quotaLimit,
      quotaUnit: finalUnit,
    });

    if (computedPct === null && !costTier && capabilities === undefined && quotaResetsAt === undefined) {
      throw new Error('Provide quotaRemainingPct, quotaUsed + quotaLimit, or quotaUnit="unlimited"');
    }

    const ts = nowIso(now());
    const finalPct = computedPct !== null ? computedPct : existing.quota_remaining_pct;
    const finalUsed = quotaUsed !== undefined && quotaUsed !== '' ? Number(quotaUsed) : existing.quota_used;
    const finalLimit = quotaLimit !== undefined && quotaLimit !== '' ? Number(quotaLimit) : existing.quota_limit;
    const finalResetsAt = quotaResetsAt !== undefined ? quotaResetsAt || null : existing.quota_resets_at;
    const finalCostTier = costTier || existing.cost_tier || 'medium';
    const finalCapsJson =
      capabilities !== undefined
        ? JSON.stringify(normalizeStringList(capabilities))
        : existing.capabilities_json || '[]';

    db.prepare(
      `UPDATE agents
       SET last_seen_at = ?, quota_remaining_pct = ?, quota_used = ?, quota_limit = ?,
           quota_unit = ?, quota_resets_at = ?, cost_tier = ?, capabilities_json = ?
       WHERE id = ?`
    ).run(ts, finalPct, finalUsed, finalLimit, finalUnit, finalResetsAt, finalCostTier, finalCapsJson, id);

    const agent = formatAgent(db.prepare('SELECT * FROM agents WHERE id = ?').get(id));
    const isLow = agent.quotaHealth === 'low' || agent.quotaHealth === 'critical';
    const assignedOpen = listTasks({ workspace: agent.workspace, assignedAgentId: id }).filter(
      (t) => t.status === 'assigned' || t.status === 'in_progress'
    );

    const label =
      agent.quotaUnit === 'unlimited'
        ? 'unlimited quota'
        : `${agent.quotaRemainingPct}% remaining${agent.quotaLimit ? ` (${agent.quotaUsed ?? 0}/${agent.quotaLimit} ${agent.quotaUnit})` : ''}`;

    logEvent(
      isLow ? 'low_quota_alert' : 'usage_updated',
      id,
      agent.workspace,
      isLow
        ? `Low quota alert: ${agent.name} has ${label}${assignedOpen.length ? ` with ${assignedOpen.length} open task(s) eligible for rebalance` : ''}`
        : `${agent.name} reported ${label}`,
      {
        quotaRemainingPct: agent.quotaRemainingPct,
        quotaHealth: agent.quotaHealth,
        openAssignedTasks: assignedOpen.length,
      }
    );

    return {
      agent,
      lowQuota: isLow,
      openAssignedTasks: assignedOpen.length,
    };
  }

  function reportRateLimit({
    agentId,
    resetsAt,
    retryAfterSeconds = 3600,
    reason = 'HTTP 429 rate limit reached',
    workspace,
    autoRebalance = true,
    reservePct = 10,
  }) {
    sweepExpired();
    const id = normalizeAgentId(agentId);
    const existing = ensureAgentExists(id, workspace || DEFAULT_WORKSPACE);
    const currentMs = now();
    const ts = nowIso(currentMs);
    const computedReset =
      resetsAt || nowIso(currentMs + Math.max(60, Number(retryAfterSeconds) || 3600) * 1000);

    db.prepare(
      `UPDATE agents
       SET status = 'blocked', quota_remaining_pct = 0, quota_resets_at = ?,
           current_task = ?, last_seen_at = ?
       WHERE id = ?`
    ).run(computedReset, `Rate limited: ${reason}`, ts, id);

    const agent = formatAgent(db.prepare('SELECT * FROM agents WHERE id = ?').get(id));
    logEvent(
      'rate_limited',
      id,
      agent.workspace,
      `Rate limit (429): ${agent.name} exhausted quota (${reason}); resets at ${computedReset}`,
      { resetsAt: computedReset, reason, autoRebalance }
    );

    let rebalance = null;
    if (autoRebalance) {
      rebalance = rebalanceTasks({
        fromAgentId: id,
        workspace: agent.workspace,
        reservePct,
        autoClaim: true,
      });
    }

    return {
      agent,
      resetsAt: computedReset,
      rebalance,
    };
  }

  function checkOut({ agentId, releaseClaims = true, note = '' }) {
    sweepExpired();
    const id = normalizeAgentId(agentId);
    const existing = db.prepare('SELECT * FROM agents WHERE id = ?').get(id);
    if (!existing) {
      throw new Error(`Agent "${id}" not found`);
    }
    const ts = nowIso(now());
    db.prepare("UPDATE agents SET status = 'offline', last_seen_at = ? WHERE id = ?").run(ts, id);

    let releasedCount = 0;
    if (releaseClaims) {
      const res = db
        .prepare(
          `UPDATE claims
           SET status = 'released', released_at = ?
           WHERE agent_id = ? AND status = 'active'`
        )
        .run(ts, id);
      releasedCount = Number(res.changes || 0);
    }

    const suffix = note ? ` (${note})` : '';
    logEvent(
      'check_out',
      id,
      existing.workspace,
      `${existing.name} checked out (released ${releasedCount} claim${releasedCount === 1 ? '' : 's'})${suffix}`,
      { releasedCount, note }
    );

    return {
      agent: formatAgent(db.prepare('SELECT * FROM agents WHERE id = ?').get(id)),
      releasedCount,
    };
  }

  function checkConflicts({ agentId, scope, scopes, workspace = DEFAULT_WORKSPACE }) {
    sweepExpired();
    const ws = normalizeWorkspace(workspace);
    const requested = [];
    if (typeof scope === 'string' && scope.trim()) requested.push(normalizeScope(scope));
    if (Array.isArray(scopes)) {
      for (const s of scopes) {
        if (typeof s === 'string' && s.trim()) requested.push(normalizeScope(s));
      }
    }
    if (!requested.length) {
      throw new Error('At least one scope is required');
    }

    const activeClaims = getActiveClaims(ws);
    const conflicts = [];
    for (const reqScope of requested) {
      for (const claim of activeClaims) {
        if (agentId && claim.agentId === agentId) continue;
        if (scopesOverlap(reqScope, claim.scope)) {
          conflicts.push({
            requestedScope: reqScope,
            conflictingClaim: claim,
          });
        }
      }
    }

    return {
      hasConflicts: conflicts.length > 0,
      conflicts,
    };
  }

  function claimScope({
    agentId,
    scope,
    scopes,
    reason = '',
    workspace = DEFAULT_WORKSPACE,
    ttlSeconds = DEFAULT_CLAIM_TTL_SECONDS,
    force = false,
  }) {
    sweepExpired();
    const id = normalizeAgentId(agentId);
    const ws = normalizeWorkspace(workspace);
    ensureAgentExists(id, ws);

    const requested = [];
    if (typeof scope === 'string' && scope.trim()) requested.push(normalizeScope(scope));
    if (Array.isArray(scopes)) {
      for (const s of scopes) {
        if (typeof s === 'string' && s.trim()) requested.push(normalizeScope(s));
      }
    }
    const uniqueScopes = [...new Set(requested)];
    if (!uniqueScopes.length) {
      throw new Error('At least one scope is required');
    }

    const { hasConflicts, conflicts } = checkConflicts({ agentId: id, scopes: uniqueScopes, workspace: ws });
    if (hasConflicts && !force) {
      const holders = [...new Set(conflicts.map((c) => `${c.conflictingClaim.agentId} (${c.conflictingClaim.scope})`))];
      logEvent(
        'conflict_blocked',
        id,
        ws,
        `Overlap prevented: ${id} tried to claim [${uniqueScopes.join(', ')}], blocked by ${holders.join(', ')}`,
        { requestedScopes: uniqueScopes, conflicts }
      );
      return {
        ok: false,
        conflict: true,
        conflicts,
        message: `Scope overlap detected with ${holders.join(', ')}. Coordinate or wait until released.`,
      };
    }

    const currentMs = now();
    const ts = nowIso(currentMs);
    const ttl = Math.max(60, Number(ttlSeconds) || DEFAULT_CLAIM_TTL_SECONDS);
    const expiresAt = nowIso(currentMs + ttl * 1000);
    const createdOrUpdated = [];

    for (const normScope of uniqueScopes) {
      const existingOwn = db
        .prepare(
          `SELECT id FROM claims
           WHERE agent_id = ? AND workspace = ? AND scope = ? AND status = 'active'`
        )
        .get(id, ws, normScope);

      if (existingOwn) {
        db.prepare('UPDATE claims SET reason = ?, expires_at = ? WHERE id = ?').run(
          reason || '',
          expiresAt,
          existingOwn.id
        );
        createdOrUpdated.push(existingOwn.id);
      } else {
        const claimId = makeId('clm');
        db.prepare(
          `INSERT INTO claims (id, agent_id, workspace, scope, reason, status, created_at, expires_at)
           VALUES (?, ?, ?, ?, ?, 'active', ?, ?)`
        ).run(claimId, id, ws, normScope, reason || '', ts, expiresAt);
        createdOrUpdated.push(claimId);
      }
    }

    logEvent(
      'claim',
      id,
      ws,
      `${id} claimed [${uniqueScopes.join(', ')}]${reason ? `: ${reason}` : ''}`,
      { scopes: uniqueScopes, reason, force, claimIds: createdOrUpdated }
    );

    const claims = createdOrUpdated.map((cid) =>
      formatClaim(
        db
          .prepare(
            `SELECT c.*, a.name AS agent_name, a.provider AS agent_provider, a.current_task AS agent_task
             FROM claims c LEFT JOIN agents a ON a.id = c.agent_id
             WHERE c.id = ?`
          )
          .get(cid)
      )
    );

    return {
      ok: true,
      conflict: false,
      claims,
      overriddenConflicts: force ? conflicts : [],
    };
  }

  function releaseScope({ claimId, agentId, scope, workspace, releaseAll = false }) {
    sweepExpired();
    const ts = nowIso(now());

    if (claimId) {
      const existing = db.prepare("SELECT * FROM claims WHERE id = ? AND status = 'active'").get(claimId);
      if (!existing) {
        return { releasedCount: 0, message: `Active claim "${claimId}" not found` };
      }
      db.prepare("UPDATE claims SET status = 'released', released_at = ? WHERE id = ?").run(ts, claimId);
      logEvent(
        'release',
        existing.agent_id,
        existing.workspace,
        `${existing.agent_id} released scope [${existing.scope}]`,
        { claimId, scope: existing.scope }
      );
      return { releasedCount: 1, scope: existing.scope };
    }

    const id = normalizeAgentId(agentId);
    const ws = workspace ? normalizeWorkspace(workspace) : null;

    if (releaseAll) {
      const res = ws
        ? db
            .prepare("UPDATE claims SET status = 'released', released_at = ? WHERE agent_id = ? AND workspace = ? AND status = 'active'")
            .run(ts, id, ws)
        : db
            .prepare("UPDATE claims SET status = 'released', released_at = ? WHERE agent_id = ? AND status = 'active'")
            .run(ts, id);
      const count = Number(res.changes || 0);
      if (count > 0) {
        logEvent('release', id, ws || DEFAULT_WORKSPACE, `${id} released all ${count} active claim(s)`, { releasedCount: count });
      }
      return { releasedCount: count };
    }

    if (!scope) {
      throw new Error('Provide claimId, scope, or releaseAll=true');
    }

    const norm = normalizeScope(scope);
    const res = ws
      ? db
          .prepare(
            "UPDATE claims SET status = 'released', released_at = ? WHERE agent_id = ? AND workspace = ? AND scope = ? AND status = 'active'"
          )
          .run(ts, id, ws, norm)
      : db
          .prepare("UPDATE claims SET status = 'released', released_at = ? WHERE agent_id = ? AND scope = ? AND status = 'active'")
          .run(ts, id, norm);
    const count = Number(res.changes || 0);
    if (count > 0) {
      logEvent('release', id, ws || DEFAULT_WORKSPACE, `${id} released scope [${norm}]`, { scope: norm });
    }
    return { releasedCount: count, scope: norm };
  }

  function createTask({
    title,
    description = '',
    requiredRole = '',
    requiredCapabilities = [],
    scopes = [],
    estimatedUsagePct,
    complexity = 'medium',
    priority = 'normal',
    roundNumber = 1,
    dependsOn = [],
    requiresApproval = false,
    workspace = DEFAULT_WORKSPACE,
    createdBy = 'user',
  }) {
    sweepExpired();
    if (typeof title !== 'string' || !title.trim()) {
      throw new Error('title is required');
    }
    if (!VALID_COMPLEXITIES.has(complexity)) {
      throw new Error(`Invalid complexity "${complexity}". Expected one of: ${[...VALID_COMPLEXITIES].join(', ')}`);
    }
    if (!VALID_PRIORITIES.has(priority)) {
      throw new Error(`Invalid priority "${priority}". Expected one of: ${[...VALID_PRIORITIES].join(', ')}`);
    }

    const ws = normalizeWorkspace(workspace);
    const ts = nowIso(now());
    const taskId = makeId('tsk');
    const cleanCaps = normalizeStringList(requiredCapabilities);
    const cleanScopes = normalizeStringList(scopes, normalizeScope);
    const cleanDeps = normalizeStringList(dependsOn);
    if (cleanDeps.length) {
      validateDependenciesExist(cleanDeps);
    }

    const cleanRound = Math.max(1, Math.floor(Number(roundNumber) || 1));
    const recommendedEffort = computeRecommendedEffort({ complexity, roundNumber: cleanRound });
    const estUsage = resolveEstimatedUsagePct(estimatedUsagePct, complexity);
    const readyNow = areAllPrerequisitesSatisfied(cleanDeps, Boolean(requiresApproval));
    const initialStatus = readyNow ? 'queued' : 'waiting';

    db.prepare(
      `INSERT INTO tasks (
         id, workspace, title, description, required_role, required_capabilities_json, scopes_json,
         estimated_usage_pct, complexity, priority, status, assigned_agent_id, assignment_reason,
         depends_on_json, requires_approval, round_number, recommended_effort, created_by, created_at, updated_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, '', ?, ?, ?, ?, ?, ?, ?)`
    ).run(
      taskId,
      ws,
      title.trim(),
      description.trim(),
      requiredRole.trim(),
      JSON.stringify(cleanCaps),
      JSON.stringify(cleanScopes),
      estUsage,
      complexity,
      priority,
      initialStatus,
      JSON.stringify(cleanDeps),
      requiresApproval ? 1 : 0,
      cleanRound,
      recommendedEffort,
      createdBy || 'user',
      ts,
      ts
    );

    const depNote = cleanDeps.length ? ` (waiting on ${cleanDeps.join(', ')})` : '';
    const roundNote = cleanRound > 1 ? `, round ${cleanRound} -> ${recommendedEffort} effort` : '';
    logEvent(
      'task_created',
      createdBy || 'user',
      ws,
      `${initialStatus === 'waiting' ? 'Staged' : 'Queued'} task "${title.trim()}" [${priority}, ${complexity}${roundNote}, ~${estUsage}% est. usage]${depNote}`,
      { taskId, priority, complexity, roundNumber: cleanRound, recommendedEffort, estimatedUsagePct: estUsage, requiredRole, dependsOn: cleanDeps }
    );

    const row = db
      .prepare(
        `SELECT t.*, a.name AS assigned_agent_name, a.provider AS assigned_agent_provider
         FROM tasks t LEFT JOIN agents a ON a.id = t.assigned_agent_id
         WHERE t.id = ?`
      )
      .get(taskId);

    return { task: formatTask(row) };
  }

  function listTasks({ workspace, status, assignedAgentId, limit = 100 } = {}) {
    sweepExpired();
    const clauses = [];
    const params = [];

    if (workspace && workspace !== 'all') {
      clauses.push('t.workspace = ?');
      params.push(normalizeWorkspace(workspace));
    }
    if (status) {
      clauses.push('t.status = ?');
      params.push(status);
    }
    if (assignedAgentId) {
      clauses.push('t.assigned_agent_id = ?');
      params.push(assignedAgentId);
    }

    const where = clauses.length ? `WHERE ${clauses.join(' AND ')}` : '';
    const rows = db
      .prepare(
        `SELECT t.*, a.name AS assigned_agent_name, a.provider AS assigned_agent_provider
         FROM tasks t
         LEFT JOIN agents a ON a.id = t.assigned_agent_id
         ${where}
         ORDER BY CASE t.status
                    WHEN 'queued' THEN 0
                    WHEN 'assigned' THEN 1
                    WHEN 'in_progress' THEN 2
                    WHEN 'waiting' THEN 3
                    WHEN 'blocked' THEN 4
                    ELSE 5
                  END,
                  CASE t.priority WHEN 'urgent' THEN 0 WHEN 'high' THEN 1 WHEN 'normal' THEN 2 ELSE 3 END,
                  t.created_at ASC
         LIMIT ?`
      )
      .all(...params, Math.max(1, Math.min(200, Number(limit) || 100)));

    return rows.map(formatTask);
  }

  function updateTask({ taskId, status, assignedAgentId, assignmentReason, autoDistributeOnUnlock = true }) {
    sweepExpired();
    if (typeof taskId !== 'string' || !taskId.trim()) {
      throw new Error('taskId is required');
    }
    const existing = db.prepare('SELECT * FROM tasks WHERE id = ?').get(taskId.trim());
    if (!existing) {
      throw new Error(`Task "${taskId}" not found`);
    }
    const nextStatus = status || existing.status;
    if (!VALID_TASK_STATUSES.has(nextStatus)) {
      throw new Error(`Invalid task status "${nextStatus}". Expected one of: ${[...VALID_TASK_STATUSES].join(', ')}`);
    }

    const nextAgent =
      assignedAgentId === null
        ? null
        : assignedAgentId !== undefined
          ? assignedAgentId
          : nextStatus === 'queued' || nextStatus === 'waiting'
            ? null
            : existing.assigned_agent_id;

    if (nextAgent) {
      ensureAgentExists(nextAgent, existing.workspace);
    }

    const ts = nowIso(now());
    const nextReason = assignmentReason !== undefined ? assignmentReason : existing.assignment_reason;
    db.prepare(
      `UPDATE tasks SET status = ?, assigned_agent_id = ?, assignment_reason = ?, updated_at = ? WHERE id = ?`
    ).run(nextStatus, nextAgent, nextReason, ts, existing.id);

    logEvent(
      'task_updated',
      nextAgent || 'system',
      existing.workspace,
      `Task "${existing.title}" marked ${nextStatus}${nextAgent ? ` (${nextAgent})` : ''}`,
      { taskId: existing.id, status: nextStatus, assignedAgentId: nextAgent }
    );

    let unlocked = null;
    if (nextStatus === 'done') {
      unlocked = unlockReadyTasks(existing.workspace, { autoDistribute: autoDistributeOnUnlock });
    }

    const row = db
      .prepare(
        `SELECT t.*, a.name AS assigned_agent_name, a.provider AS assigned_agent_provider
         FROM tasks t LEFT JOIN agents a ON a.id = t.assigned_agent_id
         WHERE t.id = ?`
      )
      .get(existing.id);

    return { task: formatTask(row), unlocked };
  }

  function distributeTasks({ workspace, reservePct = 10, autoClaim = true, excludeAgentIds = [] } = {}) {
    sweepExpired();
    const wsFilter = workspace && workspace !== 'all' ? normalizeWorkspace(workspace) : null;

    const queuedTasks = listTasks({ workspace: wsFilter || undefined, status: 'queued', limit: 200 });
    const byWorkspace = new Map();
    for (const task of queuedTasks) {
      if (!byWorkspace.has(task.workspace)) byWorkspace.set(task.workspace, []);
      byWorkspace.get(task.workspace).push(task);
    }

    const assignedResults = [];
    const unassignedResults = [];
    const excludeSet = new Set(excludeAgentIds);

    for (const [ws, wsTasks] of byWorkspace.entries()) {
      const wsAgents = db
        .prepare("SELECT * FROM agents WHERE workspace = ? AND status IN ('active', 'idle')")
        .all(ws)
        .map(formatAgent);
      const wsClaims = getActiveClaims(ws);

      const existingAssignedCounts = new Map();
      const openTasks = db
        .prepare("SELECT assigned_agent_id FROM tasks WHERE workspace = ? AND status IN ('assigned', 'in_progress') AND assigned_agent_id IS NOT NULL")
        .all(ws);
      for (const row of openTasks) {
        existingAssignedCounts.set(row.assigned_agent_id, (existingAssignedCounts.get(row.assigned_agent_id) || 0) + 1);
      }

      const plan = planDistribution({
        tasks: wsTasks,
        agents: wsAgents,
        activeClaims: wsClaims,
        existingAssignedCounts,
        excludeAgentIds: excludeSet,
        reservePct: Number(reservePct) || 0,
      });

      const ts = nowIso(now());
      for (const item of plan.assignments) {
        db.prepare(
          `UPDATE tasks
           SET status = 'assigned', assigned_agent_id = ?, assignment_reason = ?, updated_at = ?
           WHERE id = ?`
        ).run(item.agent.id, item.reason, ts, item.task.id);

        if (autoClaim && item.task.scopes.length) {
          claimScope({
            agentId: item.agent.id,
            scopes: item.task.scopes,
            reason: `Auto-claimed for task ${item.task.id}: ${item.task.title}`,
            workspace: ws,
          });
        }

        logEvent(
          'task_distributed',
          item.agent.id,
          ws,
          `Routed "${item.task.title}" to ${item.agent.name} (${item.reason})`,
          {
            taskId: item.task.id,
            agentId: item.agent.id,
            score: item.score,
            projectedRemainingAfterPct: item.projectedRemainingAfterPct,
          }
        );

        const updatedRow = db
          .prepare(
            `SELECT t.*, a.name AS assigned_agent_name, a.provider AS assigned_agent_provider
             FROM tasks t LEFT JOIN agents a ON a.id = t.assigned_agent_id
             WHERE t.id = ?`
          )
          .get(item.task.id);

        assignedResults.push({
          task: formatTask(updatedRow),
          agent: item.agent,
          score: item.score,
          projectedRemainingAfterPct: item.projectedRemainingAfterPct,
          reason: item.reason,
        });
      }

      for (const u of plan.unassigned) {
        unassignedResults.push(u);
      }
    }

    return {
      assignedCount: assignedResults.length,
      unassignedCount: unassignedResults.length,
      assigned: assignedResults,
      unassigned: unassignedResults,
    };
  }

  function rebalanceTasks({ fromAgentId, workspace, reservePct = 10, autoClaim = true } = {}) {
    sweepExpired();
    const wsFilter = workspace && workspace !== 'all' ? normalizeWorkspace(workspace) : null;

    let sourceAgentIds = [];
    if (fromAgentId) {
      sourceAgentIds = [normalizeAgentId(fromAgentId)];
    } else {
      const agents = wsFilter
        ? db.prepare("SELECT * FROM agents WHERE workspace = ? AND status != 'offline'").all(wsFilter).map(formatAgent)
        : db.prepare("SELECT * FROM agents WHERE status != 'offline'").all().map(formatAgent);
      sourceAgentIds = agents
        .filter((a) => a.quotaHealth === 'low' || a.quotaHealth === 'critical')
        .map((a) => a.id);
    }

    if (!sourceAgentIds.length) {
      return { rebalancedFrom: [], requeuedCount: 0, assignedCount: 0, unassignedCount: 0, assigned: [], unassigned: [] };
    }

    const ts = nowIso(now());
    let requeuedCount = 0;

    for (const srcId of sourceAgentIds) {
      const movable = listTasks({ workspace: wsFilter || undefined, assignedAgentId: srcId }).filter(
        (t) => t.status === 'assigned' || t.status === 'in_progress'
      );

      for (const task of movable) {
        db.prepare(
          `UPDATE tasks
           SET status = 'queued', assigned_agent_id = NULL, assignment_reason = ?, updated_at = ?
           WHERE id = ?`
        ).run(`Rebalanced off ${srcId} (low quota)`, ts, task.id);

        for (const s of task.scopes) {
          releaseScope({ agentId: srcId, scope: s, workspace: task.workspace });
        }
        requeuedCount++;
      }
    }

    const dist = distributeTasks({
      workspace: wsFilter || undefined,
      reservePct,
      autoClaim,
      excludeAgentIds: sourceAgentIds,
    });

    return {
      rebalancedFrom: sourceAgentIds,
      requeuedCount,
      ...dist,
    };
  }

  function submitWork({
    agentId,
    title,
    summary,
    files = [],
    checksRun = '',
    openQuestions = '',
    gitDir,
    gitBranch = '',
    gitCommit = '',
    gitDiffStat = '',
    gitDiffPatch = '',
    taskId = null,
    needsReview = true,
    maxReviewRounds = 3,
    workspace = DEFAULT_WORKSPACE,
    releaseClaims = true,
  }) {
    sweepExpired();
    const id = normalizeAgentId(agentId);
    if (typeof title !== 'string' || !title.trim()) {
      throw new Error('title is required');
    }
    if (typeof summary !== 'string' || !summary.trim()) {
      throw new Error('summary is required');
    }

    let resolvedBranch = gitBranch || '';
    let resolvedCommit = gitCommit || '';
    let resolvedDiffStat = gitDiffStat || '';
    let resolvedDiffPatch = gitDiffPatch || '';
    let inputFiles = Array.isArray(files) ? files : [];

    if (gitDir) {
      const captured = captureGitEvidence({ cwd: gitDir });
      resolvedBranch = resolvedBranch || captured.gitBranch;
      resolvedCommit = resolvedCommit || captured.gitCommit;
      resolvedDiffStat = resolvedDiffStat || captured.gitDiffStat;
      resolvedDiffPatch = resolvedDiffPatch || captured.gitDiffPatch;
      if (!inputFiles.length && captured.changedFiles.length) {
        inputFiles = captured.changedFiles;
      }
    }

    const ws = normalizeWorkspace(workspace);
    ensureAgentExists(id, ws);
    const ts = nowIso(now());
    const workId = makeId('wrk');
    const cleanFiles = inputFiles
      .filter((f) => typeof f === 'string' && f.trim())
      .map((f) => normalizeScope(f));
    const status = needsReview ? 'pending_review' : 'completed';
    const maxRounds = Math.max(1, Math.min(10, Math.floor(Number(maxReviewRounds) || 3)));

    db.prepare(
      `INSERT INTO work_items (
         id, agent_id, workspace, title, summary, files_json, checks_run, open_questions,
         git_branch, git_commit, git_diff_stat, git_diff_patch, task_id,
         needs_review, max_review_rounds, review_round, status, created_at, updated_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?)`
    ).run(
      workId,
      id,
      ws,
      title.trim(),
      summary.trim(),
      JSON.stringify(cleanFiles),
      checksRun || '',
      openQuestions || '',
      resolvedBranch,
      resolvedCommit,
      resolvedDiffStat,
      resolvedDiffPatch,
      taskId || null,
      needsReview ? 1 : 0,
      maxRounds,
      status,
      ts,
      ts
    );

    let releasedClaims = 0;
    if (releaseClaims) {
      const res = db
        .prepare(
          `UPDATE claims
           SET status = 'released', released_at = ?
           WHERE agent_id = ? AND workspace = ? AND status = 'active'`
        )
        .run(ts, id, ws);
      releasedClaims = Number(res.changes || 0);
    }

    const gitTag = resolvedBranch ? ` [${resolvedBranch}${resolvedCommit ? `@${resolvedCommit}` : ''}]` : '';
    logEvent(
      'work_submitted',
      id,
      ws,
      `${id} submitted "${title.trim()}"${gitTag} (${needsReview ? 'awaiting peer review' : 'completed'})`,
      { workItemId: workId, files: cleanFiles, needsReview, releasedClaims, gitBranch: resolvedBranch, gitCommit: resolvedCommit, taskId }
    );

    let unlocked = null;
    if (!needsReview) {
      if (taskId) {
        const linkedTask = db.prepare('SELECT id FROM tasks WHERE id = ?').get(taskId);
        if (linkedTask) {
          db.prepare("UPDATE tasks SET status = 'done', updated_at = ? WHERE id = ?").run(ts, taskId);
        }
      }
      unlocked = unlockReadyTasks(ws, { autoDistribute: true });
    }

    const row = db
      .prepare(
        `SELECT w.*, a.name AS agent_name, a.provider AS agent_provider
         FROM work_items w LEFT JOIN agents a ON a.id = w.agent_id
         WHERE w.id = ?`
      )
      .get(workId);

    return {
      workItem: formatWorkItem(row, []),
      releasedClaims,
      unlocked,
    };
  }

  function listWork({ workspace, status, excludeAgentId, limit = 50 } = {}) {
    sweepExpired();
    const clauses = [];
    const params = [];

    if (workspace) {
      clauses.push('w.workspace = ?');
      params.push(normalizeWorkspace(workspace));
    }
    if (status) {
      clauses.push('w.status = ?');
      params.push(status);
    }
    if (excludeAgentId) {
      clauses.push('w.agent_id != ?');
      params.push(excludeAgentId);
    }

    const where = clauses.length ? `WHERE ${clauses.join(' AND ')}` : '';
    const rows = db
      .prepare(
        `SELECT w.*, a.name AS agent_name, a.provider AS agent_provider
         FROM work_items w
         LEFT JOIN agents a ON a.id = w.agent_id
         ${where}
         ORDER BY w.updated_at DESC
         LIMIT ?`
      )
      .all(...params, Math.max(1, Math.min(200, Number(limit) || 50)));

    return hydrateWorkItems(rows);
  }

  function submitReview({
    workItemId,
    reviewerAgentId,
    verdict,
    notes,
    missingItems = [],
    checks = [],
    humanOverride = false,
    autoDistributeOnUnlock = true,
  }) {
    sweepExpired();
    if (typeof workItemId !== 'string' || !workItemId.trim()) {
      throw new Error('workItemId is required');
    }
    const reviewerId = normalizeAgentId(reviewerAgentId);
    if (!VALID_VERDICTS.has(verdict)) {
      throw new Error(`Invalid verdict "${verdict}". Expected one of: ${[...VALID_VERDICTS].join(', ')}`);
    }
    if (typeof notes !== 'string' || !notes.trim()) {
      throw new Error('Review notes are required');
    }

    const workRow = db.prepare('SELECT * FROM work_items WHERE id = ?').get(workItemId.trim());
    if (!workRow) {
      throw new Error(`Work item "${workItemId}" not found`);
    }

    if (workRow.status === 'needs_human' && !humanOverride && verdict !== 'comment') {
      throw new Error(
        `Review loop capped after ${workRow.review_round}/${workRow.max_review_rounds || 3} rounds; escalated to human decision (pass humanOverride: true to resolve).`
      );
    }

    if (workRow.agent_id === reviewerId && verdict !== 'comment' && !humanOverride) {
      throw new Error(
        `Self-review blocked: "${reviewerId}" authored "${workRow.id}". A different agent must approve or request changes.`
      );
    }

    ensureAgentExists(reviewerId, workRow.workspace);
    const ts = nowIso(now());
    const reviewId = makeId('rev');
    const cleanMissing = Array.isArray(missingItems)
      ? missingItems.filter((item) => typeof item === 'string' && item.trim()).map((item) => item.trim())
      : [];
    const cleanChecks = Array.isArray(checks)
      ? checks
          .filter((c) => c && typeof c.check === 'string' && c.check.trim())
          .map((c) => ({
            check: c.check.trim(),
            status: c.status === 'ok' || c.status === 'ship' ? 'ok' : 'fix',
            detail: typeof c.detail === 'string' ? c.detail.trim() : '',
          }))
      : [];

    const maxRounds = workRow.max_review_rounds || 3;
    const isFormalPass = verdict === 'approved' || verdict === 'changes_requested';
    const nextRound = isFormalPass ? (workRow.review_round || 0) + 1 : Math.max(1, workRow.review_round || 1);

    db.prepare(
      `INSERT INTO reviews (id, work_item_id, reviewer_agent_id, verdict, notes, missing_items_json, checks_json, round_number, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).run(
      reviewId,
      workRow.id,
      reviewerId,
      verdict,
      notes.trim(),
      JSON.stringify(cleanMissing),
      JSON.stringify(cleanChecks),
      nextRound,
      ts
    );

    let nextStatus = workRow.status;
    let escalatedToHuman = false;
    if (verdict === 'approved') {
      nextStatus = 'approved';
    } else if (verdict === 'changes_requested') {
      if (!humanOverride && nextRound >= maxRounds) {
        nextStatus = 'needs_human';
        escalatedToHuman = true;
      } else {
        nextStatus = 'changes_requested';
      }
    }

    const storedRound = isFormalPass ? nextRound : workRow.review_round || 0;
    db.prepare('UPDATE work_items SET status = ?, review_round = ?, updated_at = ? WHERE id = ?').run(
      nextStatus,
      storedRound,
      ts,
      workRow.id
    );

    const verdictCode = verdict === 'approved' ? 'SHIP' : verdict === 'changes_requested' ? 'FIX' : 'COMMENT';
    logEvent(
      'review_submitted',
      reviewerId,
      workRow.workspace,
      `${reviewerId} graded "${workRow.title}" Round ${storedRound}/${maxRounds} as ${verdictCode}${cleanMissing.length ? ` (${cleanMissing.length} missed item${cleanMissing.length === 1 ? '' : 's'} flagged)` : ''}`,
      { workItemId: workRow.id, reviewId, verdict, verdictCode, roundNumber: storedRound, maxReviewRounds: maxRounds, missingItems: cleanMissing }
    );

    if (escalatedToHuman) {
      logEvent(
        'human_escalation',
        'system',
        workRow.workspace,
        `Review cap reached (${storedRound}/${maxRounds}): "${workRow.title}" escalated to human decision to prevent endless AI loops`,
        { workItemId: workRow.id, reviewRound: storedRound, maxReviewRounds: maxRounds }
      );
    }

    let unlocked = null;
    if (verdict === 'approved') {
      if (workRow.task_id) {
        const linkedTask = db.prepare('SELECT id FROM tasks WHERE id = ?').get(workRow.task_id);
        if (linkedTask) {
          db.prepare("UPDATE tasks SET status = 'done', updated_at = ? WHERE id = ?").run(ts, workRow.task_id);
        }
      }
      unlocked = unlockReadyTasks(workRow.workspace, { autoDistribute: autoDistributeOnUnlock });
    }

    const updatedWorkRow = db
      .prepare(
        `SELECT w.*, a.name AS agent_name, a.provider AS agent_provider
         FROM work_items w LEFT JOIN agents a ON a.id = w.agent_id
         WHERE w.id = ?`
      )
      .get(workRow.id);
    const workItem = hydrateWorkItems([updatedWorkRow])[0];
    const review = workItem.reviews.find((r) => r.id === reviewId);

    return {
      review,
      workItem,
      escalatedToHuman,
      recommendedNextEffort: workItem.recommendedNextEffort,
      unlocked,
    };
  }

  function exportReviewMarkdown(workItemId) {
    if (typeof workItemId !== 'string' || !workItemId.trim()) {
      throw new Error('workItemId is required');
    }
    const row = db
      .prepare(
        `SELECT w.*, a.name AS agent_name, a.provider AS agent_provider
         FROM work_items w LEFT JOIN agents a ON a.id = w.agent_id
         WHERE w.id = ?`
      )
      .get(workItemId.trim());
    if (!row) {
      throw new Error(`Work item "${workItemId}" not found`);
    }
    const item = hydrateWorkItems([row])[0];
    const finalVerdict =
      item.status === 'approved' || item.status === 'completed'
        ? 'SHIP'
        : item.status === 'needs_human'
          ? 'NEEDS HUMAN'
          : item.status === 'changes_requested'
            ? 'FIX'
            : 'PENDING';

    const lines = [
      `# Review Report: ${item.title}`,
      '',
      `- **Handoff ID:** \`${item.id}\``,
      `- **Workspace:** \`${item.workspace}\``,
      `- **Author:** ${item.agentName} (\`${item.agentId}\`)`,
      `- **Final Verdict:** **${finalVerdict}**`,
      `- **Review Rounds Used:** ${item.reviewRound} / ${item.maxReviewRounds}`,
    ];

    if (item.gitBranch || item.gitCommit) {
      lines.push(`- **Git Ref:** \`${item.gitBranch || 'HEAD'}${item.gitCommit ? `@${item.gitCommit}` : ''}\``);
    }
    if (item.gitDiffStat) {
      lines.push(`- **Diff Stat:** \`${item.gitDiffStat}\``);
    }

    lines.push('', '## Summary', '', item.summary);

    if (item.files.length) {
      lines.push('', '### Touched Files', ...item.files.map((f) => `- \`${f}\``));
    }
    if (item.checksRun) {
      lines.push('', '### Checks Run', '', item.checksRun);
    }
    if (item.openQuestions) {
      lines.push('', '### Open Questions', '', `> ${item.openQuestions}`);
    }

    lines.push('', '## Review Rounds');
    if (!item.reviews.length) {
      lines.push('', '_No peer reviews submitted yet._');
    } else {
      for (const r of item.reviews) {
        lines.push(
          '',
          `### Round ${r.roundNumber} — ${r.verdictCode} (${r.reviewerName} / \`${r.reviewerAgentId}\`)`,
          '',
          r.notes
        );
        if (r.checks.length) {
          lines.push('', '| Check | Verdict | Notes |', '| --- | --- | --- |');
          for (const c of r.checks) {
            lines.push(`| ${c.check} | ${c.status === 'ok' ? 'OK' : 'FIX'} | ${c.detail || '-'} |`);
          }
        }
        if (r.missingItems.length) {
          lines.push('', '**Action items:**', ...r.missingItems.map((m) => `- [ ] ${m}`));
        }
      }
    }

    if (item.status === 'needs_human') {
      lines.push(
        '',
        '---',
        `> **Escalated to human:** ${item.reviewRound} of ${item.maxReviewRounds} automated review rounds used without passing. Human decision required before continuing.`
      );
    }

    return {
      workItem: item,
      filename: `${item.id}-review.md`,
      markdown: `${lines.join('\n')}\n`,
    };
  }

  function postMessage({
    fromAgentId = 'user',
    to = 'all',
    subject = '',
    body,
    relatedId = null,
    workspace = DEFAULT_WORKSPACE,
  }) {
    sweepExpired();
    if (typeof body !== 'string' || !body.trim()) {
      throw new Error('Message body is required');
    }
    const sender = (typeof fromAgentId === 'string' && fromAgentId.trim()) || 'user';
    const ws = normalizeWorkspace(workspace);
    if (sender !== 'user' && sender !== 'system') {
      ensureAgentExists(sender, ws);
    }

    const target = (typeof to === 'string' && to.trim()) || 'all';
    const cleanSubject = typeof subject === 'string' ? subject.trim() : '';
    const cleanBody = body.trim();
    const mentions = extractMentions(`${cleanSubject} ${cleanBody} ${target.startsWith('@') ? target : ''}`);
    const ts = nowIso(now());
    const msgId = makeId('msg');
    const initialReadBy = sender !== 'user' && sender !== 'system' ? [sender] : [];

    db.prepare(
      `INSERT INTO messages (id, workspace, from_agent_id, to_target, subject, body, mentions_json, related_id, read_by_json, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).run(
      msgId,
      ws,
      sender,
      target,
      cleanSubject,
      cleanBody,
      JSON.stringify(mentions),
      relatedId || null,
      JSON.stringify(initialReadBy),
      ts
    );

    const preview = cleanSubject || (cleanBody.length > 72 ? `${cleanBody.slice(0, 72)}...` : cleanBody);
    logEvent(
      'message_posted',
      sender,
      ws,
      `${sender} posted note to ${target}: ${preview}`,
      { messageId: msgId, toTarget: target, mentions, relatedId }
    );

    const row = db
      .prepare(
        `SELECT m.*, a.name AS from_agent_name
         FROM messages m LEFT JOIN agents a ON a.id = m.from_agent_id
         WHERE m.id = ?`
      )
      .get(msgId);
    return { message: formatMessage(row, sender) };
  }

  function listMessages({ workspace, forAgentId, role, unreadOnly = false, limit = 50 } = {}) {
    sweepExpired();
    const clauses = [];
    const params = [];
    if (workspace && workspace !== 'all') {
      clauses.push('m.workspace = ?');
      params.push(normalizeWorkspace(workspace));
    }
    const where = clauses.length ? `WHERE ${clauses.join(' AND ')}` : '';
    const rows = db
      .prepare(
        `SELECT m.*, a.name AS from_agent_name
         FROM messages m LEFT JOIN agents a ON a.id = m.from_agent_id
         ${where}
         ORDER BY m.created_at DESC
         LIMIT ?`
      )
      .all(...params, Math.max(1, Math.min(200, Number(limit) || 50)));

    let effectiveRole = (role || '').trim().toLowerCase();
    if (forAgentId && !effectiveRole) {
      const a = db.prepare('SELECT role FROM agents WHERE id = ?').get(forAgentId);
      if (a?.role) effectiveRole = a.role.trim().toLowerCase();
    }

    let messages = rows.map((r) => formatMessage(r, forAgentId || null));
    if (forAgentId) {
      const idLower = forAgentId.trim().toLowerCase();
      messages = messages.filter((m) => {
        const toLower = m.toTarget.trim().toLowerCase();
        if (toLower === 'all' || toLower === idLower || toLower === `@${idLower}`) return true;
        if (effectiveRole && (toLower === `role:${effectiveRole}` || toLower === `@${effectiveRole}` || toLower === effectiveRole)) return true;
        if (m.mentions.includes(idLower)) return true;
        if (effectiveRole && m.mentions.includes(effectiveRole)) return true;
        return m.fromAgentId === forAgentId;
      });
      if (unreadOnly) {
        messages = messages.filter((m) => m.isUnread);
      }
    }
    return messages;
  }

  function markMessagesRead({ agentId, messageIds = [], workspace } = {}) {
    sweepExpired();
    const id = normalizeAgentId(agentId);
    const targets =
      Array.isArray(messageIds) && messageIds.length
        ? messageIds.map((mid) => db.prepare('SELECT id, read_by_json FROM messages WHERE id = ?').get(mid)).filter(Boolean)
        : listMessages({ workspace, forAgentId: id, unreadOnly: true }).map((m) => ({
            id: m.id,
            read_by_json: JSON.stringify(m.readBy),
          }));

    let updatedCount = 0;
    for (const row of targets) {
      const readBy = parseJsonArray(row.read_by_json || '[]');
      if (!readBy.includes(id)) {
        readBy.push(id);
        db.prepare('UPDATE messages SET read_by_json = ? WHERE id = ?').run(JSON.stringify(readBy), row.id);
        updatedCount++;
      }
    }
    return { agentId: id, acknowledgedCount: updatedCount };
  }

  function getStateVersion() {
    const row = db
      .prepare(
        `SELECT
          COALESCE((SELECT MAX(id) FROM activity_log), 0) AS max_activity_id,
          (SELECT COUNT(*) FROM claims WHERE status = 'active') AS active_claims,
          (SELECT COUNT(*) FROM agents WHERE status != 'offline') AS active_agents,
          (SELECT COUNT(*) FROM tasks) AS task_count,
          (SELECT COUNT(*) FROM work_items) AS work_count,
          (SELECT COUNT(*) FROM messages) AS message_count`
      )
      .get();
    return `${row.max_activity_id}:${row.active_claims}:${row.active_agents}:${row.task_count}:${row.work_count}:${row.message_count}`;
  }

  function getBoard({ workspace, includeOffline = true, activityLimit = 40 } = {}) {
    sweepExpired();
    const wsFilter = workspace && workspace !== 'all' ? normalizeWorkspace(workspace) : null;

    const workspacesRows = db
      .prepare(
        `SELECT DISTINCT workspace FROM (
           SELECT workspace FROM agents
           UNION SELECT workspace FROM claims
           UNION SELECT workspace FROM tasks
           UNION SELECT workspace FROM work_items
           UNION SELECT workspace FROM messages
           UNION SELECT workspace FROM activity_log
         ) ORDER BY workspace ASC`
      )
      .all();
    const workspaces = workspacesRows.map((r) => r.workspace);

    const agentClauses = [];
    const agentParams = [];
    if (wsFilter) {
      agentClauses.push('workspace = ?');
      agentParams.push(wsFilter);
    }
    if (!includeOffline) {
      agentClauses.push("status != 'offline'");
    }
    const agentsSql = `SELECT * FROM agents ${agentClauses.length ? 'WHERE ' + agentClauses.join(' AND ') : ''} ORDER BY CASE status WHEN 'blocked' THEN 0 WHEN 'active' THEN 1 WHEN 'idle' THEN 2 ELSE 3 END, last_seen_at DESC`;
    const agents = db.prepare(agentsSql).all(...agentParams).map(formatAgent);

    const claims = getActiveClaims(wsFilter);
    const tasks = listTasks({ workspace: wsFilter || undefined, limit: 100 });
    const workItems = listWork({ workspace: wsFilter || undefined, limit: 60 });
    const messages = listMessages({ workspace: wsFilter || undefined, limit: 40 });

    const activityRows = wsFilter
      ? db
          .prepare('SELECT * FROM activity_log WHERE workspace = ? ORDER BY id DESC LIMIT ?')
          .all(wsFilter, activityLimit)
      : db.prepare('SELECT * FROM activity_log ORDER BY id DESC LIMIT ?').all(activityLimit);
    const activity = activityRows.map(formatActivity);

    const conflictsPreventedRow = wsFilter
      ? db
          .prepare("SELECT COUNT(*) AS count FROM activity_log WHERE event_type = 'conflict_blocked' AND workspace = ?")
          .get(wsFilter)
      : db.prepare("SELECT COUNT(*) AS count FROM activity_log WHERE event_type = 'conflict_blocked'").get();

    const pendingReviews = workItems.filter((w) => w.status === 'pending_review');
    const changesRequested = workItems.filter((w) => w.status === 'changes_requested');
    const needsHuman = workItems.filter((w) => w.status === 'needs_human');
    const blockedAgents = agents.filter((a) => a.status === 'blocked');
    const lowQuotaAgents = agents.filter(
      (a) => a.status !== 'offline' && (a.quotaHealth === 'low' || a.quotaHealth === 'critical')
    );
    const queuedTasks = tasks.filter((t) => t.status === 'queued');
    const waitingTasks = tasks.filter((t) => t.status === 'waiting');

    const openMissingItems = [];
    for (const item of changesRequested) {
      const latestReview = [...item.reviews].reverse().find((r) => r.verdict === 'changes_requested');
      if (latestReview?.missingItems?.length) {
        for (const missing of latestReview.missingItems) {
          openMissingItems.push({
            workItemId: item.id,
            workTitle: item.title,
            flaggedBy: latestReview.reviewerAgentId,
            item: missing,
          });
        }
      }
    }

    const freeAgentIds = new Set(
      agents
        .filter((a) => a.quotaUnit === 'unlimited' || a.costTier === 'free')
        .map((a) => a.id)
    );
    const freeLocalTasksHandled = tasks.filter(
      (t) => t.assignedAgentId && freeAgentIds.has(t.assignedAgentId)
    ).length;
    const paidTasksHandled = tasks.filter(
      (t) => t.assignedAgentId && !freeAgentIds.has(t.assignedAgentId)
    ).length;
    const doneTasksCount = tasks.filter((t) => t.status === 'done').length;
    const demoWorkspaces = new Set(['acme-webapp', 'everyday-demo']);
    const isDemoActive = agents.some((a) => demoWorkspaces.has(a.workspace));
    const demoPreset = agents.some((a) => a.workspace === 'everyday-demo')
      ? 'everyday'
      : agents.some((a) => a.workspace === 'acme-webapp')
        ? 'coding'
        : null;

    return {
      workspace: wsFilter || 'all',
      workspaces,
      version: getStateVersion(),
      isDemoActive,
      demoPreset,
      savings: {
        freeLocalTasksHandled,
        paidTasksHandled,
        doneTasksCount,
        conflictsPrevented: Number(conflictsPreventedRow?.count || 0),
        approvedWork: workItems.filter((w) => w.status === 'approved').length,
      },
      stats: {
        activeAgents: agents.filter((a) => a.status !== 'offline').length,
        totalAgents: agents.length,
        activeClaims: claims.length,
        queuedTasks: queuedTasks.length,
        waitingTasks: waitingTasks.length,
        assignedTasks: tasks.filter((t) => t.status === 'assigned' || t.status === 'in_progress').length,
        doneTasks: doneTasksCount,
        lowQuotaAgents: lowQuotaAgents.length,
        pendingReviews: pendingReviews.length,
        changesRequested: changesRequested.length,
        needsHuman: needsHuman.length,
        approvedWork: workItems.filter((w) => w.status === 'approved').length,
        conflictsPrevented: Number(conflictsPreventedRow?.count || 0),
        messagesCount: messages.length,
      },
      attention: {
        needsHuman: needsHuman.map((w) => ({
          id: w.id,
          title: w.title,
          agentId: w.agentId,
          reviewRound: w.reviewRound,
          maxReviewRounds: w.maxReviewRounds,
        })),
        lowQuotaAgents: lowQuotaAgents.map((a) => ({
          id: a.id,
          name: a.name,
          quotaRemainingPct: a.quotaRemainingPct,
          quotaResetsAt: a.quotaResetsAt,
        })),
        queuedTasks: queuedTasks.map((t) => ({ id: t.id, title: t.title, priority: t.priority })),
        pendingReviews: pendingReviews.map((w) => ({ id: w.id, title: w.title, agentId: w.agentId })),
        changesRequested: changesRequested.map((w) => ({ id: w.id, title: w.title, agentId: w.agentId })),
        blockedAgents: blockedAgents.map((a) => ({ id: a.id, name: a.name, currentTask: a.currentTask })),
        openMissingItems,
      },
      agents,
      claims,
      tasks,
      workItems,
      messages,
      activity,
    };
  }

  function updateAgent({ agentId, name, costTier, role, currentTask, endpointUrl, modelId } = {}) {
    const id = normalizeAgentId(agentId);
    const existing = db.prepare('SELECT * FROM agents WHERE id = ?').get(id);
    if (!existing) throw new Error(`Agent "${id}" not found`);
    if (costTier && !VALID_COST_TIERS.has(costTier)) {
      throw new Error(`Invalid costTier "${costTier}". Expected one of: ${[...VALID_COST_TIERS].join(', ')}`);
    }
    const nextName = typeof name === 'string' && name.trim() ? name.trim() : existing.name;
    const nextCostTier = costTier || existing.cost_tier || 'medium';
    const nextUnit = nextCostTier === 'free' ? 'unlimited' : existing.quota_unit === 'unlimited' && costTier && costTier !== 'free' ? 'percent' : existing.quota_unit;
    const nextPct =
      nextCostTier === 'free'
        ? 100
        : nextUnit === 'percent' && existing.quota_remaining_pct == null
          ? 85
          : existing.quota_remaining_pct;
    const nextRole = typeof role === 'string' && role.trim() ? role.trim() : existing.role;
    const nextTask = currentTask !== undefined ? String(currentTask || '') : existing.current_task;
    const nextEndpoint = endpointUrl !== undefined ? String(endpointUrl || '').trim() : existing.endpoint_url || '';
    const nextModel = modelId !== undefined ? String(modelId || '').trim() : existing.model_id || '';
    const ts = nowIso(now());

    db.prepare(
      `UPDATE agents
       SET name = ?, cost_tier = ?, quota_unit = ?, quota_remaining_pct = ?,
           role = ?, current_task = ?, endpoint_url = ?, model_id = ?, last_seen_at = ?
       WHERE id = ?`
    ).run(nextName, nextCostTier, nextUnit, nextPct, nextRole, nextTask, nextEndpoint, nextModel, ts, id);

    const agent = formatAgent(db.prepare('SELECT * FROM agents WHERE id = ?').get(id));
    logEvent('check_in', id, agent.workspace, `Updated assistant settings for ${agent.name}`, {
      name: agent.name,
      costTier: agent.costTier,
      endpointUrl: agent.endpointUrl,
    });
    return { agent };
  }

  function deleteAgent({ agentId } = {}) {
    const id = normalizeAgentId(agentId);
    const existing = db.prepare('SELECT * FROM agents WHERE id = ?').get(id);
    if (!existing) throw new Error(`Agent "${id}" not found`);
    const ts = nowIso(now());

    // Return any unfinished tasks owned by this assistant back to queued so nothing is lost
    const requeued = db
      .prepare(
        `UPDATE tasks
         SET status = 'queued', assigned_agent_id = NULL, assignment_reason = 'Re-queued after assistant was removed', updated_at = ?
         WHERE assigned_agent_id = ? AND status IN ('assigned', 'in_progress')`
      )
      .run(ts, id);

    db.prepare('DELETE FROM agents WHERE id = ?').run(id);
    logEvent('check_out', id, existing.workspace, `Removed assistant ${existing.name} from board`, {
      requeuedTasks: Number(requeued.changes || 0),
    });
    return { ok: true, removedId: id, requeuedTasks: Number(requeued.changes || 0) };
  }

  function deleteTask({ taskId } = {}) {
    if (!taskId) throw new Error('taskId is required');
    const existing = db.prepare('SELECT * FROM tasks WHERE id = ?').get(taskId);
    if (!existing) throw new Error(`Task "${taskId}" not found`);
    db.prepare('DELETE FROM tasks WHERE id = ?').run(taskId);
    logEvent('task_updated', 'user', existing.workspace, `Removed task "${existing.title}"`, { taskId });
    return { ok: true, removedId: taskId };
  }

  function completeTaskWithResult({ taskId, resultSummary = '', submitForReview = true, agentId } = {}) {
    if (!taskId) throw new Error('taskId is required');
    const existing = db.prepare('SELECT * FROM tasks WHERE id = ?').get(taskId);
    if (!existing) throw new Error(`Task "${taskId}" not found`);

    const resolvedAgentId = agentId || existing.assigned_agent_id || 'web-assistant';
    if (!db.prepare('SELECT id FROM agents WHERE id = ?').get(resolvedAgentId)) {
      checkIn({
        agentId: resolvedAgentId,
        name: 'Web AI Assistant',
        provider: 'custom',
        role: 'general',
        status: 'active',
        currentTask: 'Finished task',
        workspace: existing.workspace,
      });
    }

    const updated = updateTask({
      taskId,
      status: 'done',
      assignedAgentId: resolvedAgentId,
      assignmentReason: resultSummary
        ? 'Completed with pasted AI result'
        : existing.assignment_reason || 'Marked done',
    });

    let workItem = null;
    const cleanSummary = String(resultSummary || '').trim();
    if (cleanSummary) {
      const submitted = submitWork({
        agentId: resolvedAgentId,
        title: existing.title,
        summary: cleanSummary,
        files: parseJsonArray(existing.scopes_json),
        taskId,
        needsReview: Boolean(submitForReview),
        workspace: existing.workspace,
        releaseClaims: true,
      });
      workItem = submitted.workItem;
    }

    return {
      task: updated.task,
      workItem,
      unlockedTasks: updated.unlockedTasks || [],
    };
  }

  function clearDemo() {
    const demoWorkspaces = ['acme-webapp', 'everyday-demo'];
    for (const ws of demoWorkspaces) {
      db.prepare('DELETE FROM tasks WHERE workspace = ?').run(ws);
      db.prepare('DELETE FROM work_items WHERE workspace = ?').run(ws);
      db.prepare('DELETE FROM claims WHERE workspace = ?').run(ws);
      db.prepare('DELETE FROM messages WHERE workspace = ?').run(ws);
      db.prepare('DELETE FROM activity_log WHERE workspace = ?').run(ws);
      db.prepare('DELETE FROM agents WHERE workspace = ?').run(ws);
    }
    return getBoard({});
  }

  function exportDailySummary({ workspace } = {}) {
    const board = getBoard({ workspace });
    const lines = [];
    const today = new Date(now()).toISOString().slice(0, 10);
    lines.push(`# AgentRelay Daily Summary (${today})`);
    lines.push('');
    lines.push(`- **Assistants online**: ${board.stats.activeAgents} of ${board.stats.totalAgents}`);
    lines.push(`- **Tasks completed**: ${board.stats.doneTasks} (${board.stats.assignedTasks} active, ${board.stats.queuedTasks} waiting)`);
    if (board.savings.freeLocalTasksHandled > 0) {
      lines.push(`- **Paid limits saved**: ${board.savings.freeLocalTasksHandled} simple task(s) handled by free local AI`);
    }
    if (board.stats.conflictsPrevented > 0) {
      lines.push(`- **Overlaps prevented**: ${board.stats.conflictsPrevented}`);
    }
    lines.push('');
    lines.push('## AI Assistants & Remaining Usage');
    if (board.agents.length) {
      for (const a of board.agents) {
        const usage =
          a.quotaUnit === 'unlimited' || a.costTier === 'free'
            ? 'Free · Unlimited'
            : a.quotaRemainingPct != null
              ? `${Math.round(a.quotaRemainingPct)}% left`
              : 'Usage not set';
        lines.push(`- **${a.name}** (${a.status}): ${usage}${a.currentTask ? ` — ${a.currentTask}` : ''}`);
      }
    } else {
      lines.push('- No assistants on the board yet.');
    }
    lines.push('');
    lines.push('## Tasks');
    if (board.tasks.length) {
      for (const t of board.tasks) {
        const owner = t.assignedAgentName || 'Unassigned';
        lines.push(`- [${t.status === 'done' ? 'x' : ' '}] **${t.title}** (${t.status}, ${owner})`);
        if (t.description) lines.push(`  - ${t.description}`);
      }
    } else {
      lines.push('- No tasks recorded.');
    }
    lines.push('');
    lines.push('## Finished Work');
    if (board.workItems.length) {
      for (const w of board.workItems) {
        lines.push(`- **${w.title}** by ${w.agentName} (${w.status})`);
        lines.push(`  - ${w.summary}`);
      }
    } else {
      lines.push('- No finished work submitted yet.');
    }
    lines.push('');
    return {
      filename: `agentrelay-summary-${today}.md`,
      markdown: lines.join('\n'),
    };
  }

  function seedEverydayDemo() {
    clearDemo();
    const ws = 'everyday-demo';
    const resetSoon = nowIso(now() + 2 * 60 * 60 * 1000);
    const resetTomorrow = nowIso(now() + 18 * 60 * 60 * 1000);

    checkIn({
      agentId: 'local-ai',
      name: 'Local AI (Free)',
      provider: 'lm-studio',
      role: 'docs',
      status: 'active',
      currentTask: 'Ready for summaries, drafts, and simple cleanup (free)',
      workspace: ws,
      quotaUnit: 'unlimited',
      costTier: 'free',
      capabilities: ['docs', 'summaries', 'boilerplate', 'cleanup'],
    });
    checkIn({
      agentId: 'gemini-web',
      name: 'Gemini',
      provider: 'antigravity',
      role: 'reviewer',
      status: 'active',
      currentTask: 'Ready for research and double-checking finished work',
      workspace: ws,
      quotaRemainingPct: 88,
      quotaUnit: 'percent',
      quotaResetsAt: resetTomorrow,
      costTier: 'medium',
      capabilities: ['reviewer', 'docs', 'summaries'],
    });
    checkIn({
      agentId: 'chatgpt-web',
      name: 'ChatGPT',
      provider: 'codex',
      role: 'general',
      status: 'active',
      currentTask: 'Writing customer newsletter draft',
      workspace: ws,
      quotaRemainingPct: 62,
      quotaUnit: 'percent',
      quotaResetsAt: resetTomorrow,
      costTier: 'medium',
      capabilities: ['general', 'docs', 'summaries'],
    });
    checkIn({
      agentId: 'claude-web',
      name: 'Claude',
      provider: 'claude-code',
      role: 'backend',
      status: 'active',
      currentTask: 'Deep analysis on Q3 vendor pricing spreadsheet',
      workspace: ws,
      quotaRemainingPct: 14,
      quotaUnit: 'percent',
      quotaResetsAt: resetSoon,
      costTier: 'high',
      capabilities: ['backend', 'architecture', 'reviewer'],
    });

    const t1 = createTask({
      title: 'Summarize 12 customer interview notes into bullet points',
      description: 'Pull out the top 5 recurring requests and exact customer quotes.',
      complexity: 'light',
      priority: 'normal',
      workspace: ws,
    });
    updateTask({ taskId: t1.task.id, status: 'in_progress', assignedAgentId: 'local-ai', assignmentReason: 'Routed to free local AI to save paid limits' });

    createTask({
      title: 'Draft a friendly launch email for returning customers',
      description: 'Keep it under 180 words with a clear call to action.',
      complexity: 'light',
      priority: 'normal',
      workspace: ws,
    });
    createTask({
      title: 'Compare 3 software vendor quotes and flag hidden fees',
      description: 'Build a simple side-by-side comparison table with total annual cost.',
      complexity: 'heavy',
      priority: 'high',
      workspace: ws,
    });

    const { workItem: newsletter } = submitWork({
      agentId: 'chatgpt-web',
      title: 'Draft customer launch announcement',
      summary: 'Wrote a 165-word launch announcement highlighting the new 1-click setup and free local mode.',
      needsReview: true,
      workspace: ws,
    });
    submitReview({
      workItemId: newsletter.id,
      reviewerAgentId: 'gemini-web',
      verdict: 'changes_requested',
      notes: 'Great tone overall, just tighten the opening sentence and add the signup link.',
      missingItems: ['Add direct link to the getting-started page in the closing line'],
    });

    return getBoard({ workspace: ws });
  }

  function seedDemo({ preset = 'coding' } = {}) {
    if (preset === 'everyday') {
      return seedEverydayDemo();
    }
    const ws = 'acme-webapp';
    db.prepare('DELETE FROM tasks WHERE workspace = ?').run(ws);
    db.prepare('DELETE FROM work_items WHERE workspace = ?').run(ws);
    db.prepare('DELETE FROM claims WHERE workspace = ?').run(ws);
    db.prepare('DELETE FROM messages WHERE workspace = ?').run(ws);
    db.prepare('DELETE FROM activity_log WHERE workspace = ?').run(ws);
    db.prepare('DELETE FROM agents WHERE workspace = ?').run(ws);

    const resetSoon = nowIso(now() + 2 * 60 * 60 * 1000);
    const resetTomorrow = nowIso(now() + 18 * 60 * 60 * 1000);

    checkIn({
      agentId: 'claude-backend',
      name: 'Claude Code (Backend)',
      provider: 'claude-code',
      role: 'backend',
      status: 'active',
      currentTask: 'Implementing JWT refresh tokens and session revocation',
      workspace: ws,
      quotaRemainingPct: 12,
      quotaUsed: 44,
      quotaLimit: 50,
      quotaUnit: 'requests',
      quotaResetsAt: resetSoon,
      costTier: 'high',
      capabilities: ['backend', 'architecture', 'security'],
    });
    checkIn({
      agentId: 'cursor-frontend',
      name: 'Cursor (Frontend)',
      provider: 'cursor',
      role: 'frontend',
      status: 'active',
      currentTask: 'Building login & account security settings page',
      workspace: ws,
      quotaRemainingPct: 68,
      quotaUsed: 160,
      quotaLimit: 500,
      quotaUnit: 'requests',
      quotaResetsAt: resetTomorrow,
      costTier: 'medium',
      capabilities: ['frontend', 'ui', 'tests'],
    });
    checkIn({
      agentId: 'antigravity-qa',
      name: 'Antigravity (Reviewer)',
      provider: 'antigravity',
      role: 'reviewer',
      status: 'active',
      currentTask: 'Auditing completed handoffs and checking edge cases',
      workspace: ws,
      quotaRemainingPct: 86,
      quotaUnit: 'percent',
      quotaResetsAt: resetTomorrow,
      costTier: 'medium',
      capabilities: ['reviewer', 'backend', 'security', 'tests'],
    });
    checkIn({
      agentId: 'local-ai',
      name: 'Local AI (LM Studio)',
      provider: 'lm-studio',
      role: 'general',
      status: 'active',
      currentTask: 'Ready for simple tasks, summaries, drafts, and cleanup (free local)',
      workspace: ws,
      quotaUnit: 'unlimited',
      costTier: 'free',
      capabilities: ['docs', 'summaries', 'boilerplate', 'tests', 'cleanup'],
    });

    claimScope({
      agentId: 'claude-backend',
      scopes: ['src/auth/**', 'src/db/sessions.sql'],
      reason: 'Auth token rotation and session table',
      workspace: ws,
    });
    claimScope({
      agentId: 'cursor-frontend',
      scopes: ['src/components/auth/*', 'src/pages/settings.tsx'],
      reason: 'Login form and security settings UI',
      workspace: ws,
    });

    // Demonstrate overlap prevention
    claimScope({
      agentId: 'cursor-frontend',
      scope: 'src/auth/token.ts',
      reason: 'Wanted to tweak token response shape',
      workspace: ws,
    });

    const sampleDiffPatch = `diff --git a/src/auth/token.ts b/src/auth/token.ts
--- a/src/auth/token.ts
+++ b/src/auth/token.ts
@@ -18,6 +18,14 @@ export async function rotateRefreshToken(tokenHash: string) {
   const session = await db.sessions.findByHash(tokenHash);
   if (!session || session.revokedAt) {
+    if (session?.familyId) {
+      await db.sessions.revokeFamily(session.familyId);
+    }
     throw new AuthError('Invalid refresh token');
   }
+  const nextToken = generateOpaqueToken();
+  await db.sessions.rotate(session.id, sha256(nextToken));
+  return { refreshToken: nextToken, expiresAt: addDays(14) };
 }`;

    const { workItem: authWork } = submitWork({
      agentId: 'claude-backend',
      title: 'Add JWT refresh rotation & logout revocation',
      summary: 'Implemented rotating refresh tokens stored as SHA-256 hashes in sessions table, plus POST /api/auth/logout endpoint.',
      files: ['src/auth/token.ts', 'src/auth/routes.ts', 'src/db/sessions.sql'],
      checksRun: 'npm test (42 passed), typecheck clean',
      openQuestions: 'Should /api/auth/refresh also rotate CSRF cookies on mobile clients?',
      gitBranch: 'feat/jwt-refresh',
      gitCommit: '8f3c2a1',
      gitDiffStat: '3 files changed, 84 insertions(+), 12 deletions(-)',
      gitDiffPatch: sampleDiffPatch,
      needsReview: true,
      workspace: ws,
      releaseClaims: false,
    });

    submitReview({
      workItemId: authWork.id,
      reviewerAgentId: 'antigravity-qa',
      verdict: 'changes_requested',
      notes: 'Token rotation logic looks solid, but two security gaps were caught before merge.',
      checks: [
        { check: 'token-rotation', status: 'ok', detail: 'SHA-256 hashed rotating tokens verified' },
        { check: 'rate-limiting', status: 'fix', detail: 'Missing rate limiter on POST /api/auth/refresh' },
        { check: 'reuse-detection', status: 'fix', detail: 'Add family revocation test on replay' },
      ],
      missingItems: [
        'Add rate limiting on POST /api/auth/refresh to prevent brute-force token probing',
        'Add integration test proving reused rotated token revokes entire session family',
      ],
    });

    submitWork({
      agentId: 'cursor-frontend',
      title: 'Build account security settings UI',
      summary: 'Added active sessions table, sign-out-all button, and inline error states matching design tokens.',
      files: ['src/components/auth/SessionsList.tsx', 'src/pages/settings.tsx'],
      checksRun: 'vite build succeeded, responsive check at 375px & 1440px',
      openQuestions: 'Needs backend pagination if a user has >50 historical sessions.',
      gitBranch: 'feat/security-ui',
      gitCommit: 'c41d9e0',
      gitDiffStat: '2 files changed, 142 insertions(+), 9 deletions(-)',
      needsReview: true,
      workspace: ws,
      releaseClaims: false,
    });

    // Queue workflow tasks: two ready now + one baton-passing task waiting on authWork peer-review approval
    createTask({
      title: 'Generate API changelog and onboarding docs',
      description: 'Draft release notes and update README examples for the new auth endpoints.',
      requiredRole: 'docs',
      requiredCapabilities: ['docs'],
      scopes: ['docs/auth.md'],
      complexity: 'light',
      priority: 'normal',
      workspace: ws,
    });
    createTask({
      title: 'Add mobile responsive drawer to settings UI',
      description: 'Ensure the sessions management drawer works cleanly at 375px width.',
      requiredRole: 'frontend',
      requiredCapabilities: ['frontend', 'ui'],
      scopes: ['src/components/auth/Drawer.tsx'],
      complexity: 'medium',
      priority: 'normal',
      workspace: ws,
    });
    createTask({
      title: 'Add rate limiter and reuse detection tests',
      description: 'Automatically unlocks and assigns as soon as the JWT refresh work is approved in review.',
      requiredRole: 'reviewer',
      requiredCapabilities: ['tests', 'security'],
      scopes: ['test/auth-security.test.ts'],
      complexity: 'heavy',
      priority: 'high',
      dependsOn: [authWork.id],
      workspace: ws,
    });

    postMessage({
      fromAgentId: 'antigravity-qa',
      to: 'claude-backend',
      subject: 'Rate limit threshold for /api/auth/refresh',
      body: 'Hey @claude-backend, 10 req/min per IP + session family revocation on reuse is enough to unblock approval.',
      relatedId: authWork.id,
      workspace: ws,
    });
    postMessage({
      fromAgentId: 'claude-backend',
      to: 'cursor-frontend',
      subject: 'Sessions API pagination contract',
      body: 'Heads up @cursor-frontend: GET /api/auth/sessions now returns { items, nextCursor } so the settings drawer can page cleanly.',
      workspace: ws,
    });

    return getBoard({ workspace: ws });
  }

  return {
    dbPath: resolvedDbPath,
    close: () => db.close(),
    sweepExpired,
    checkIn,
    updateAgent,
    deleteAgent,
    reportUsage,
    reportRateLimit,
    checkOut,
    checkConflicts,
    claimScope,
    releaseScope,
    createTask,
    listTasks,
    updateTask,
    deleteTask,
    completeTaskWithResult,
    unlockReadyTasks,
    distributeTasks,
    rebalanceTasks,
    submitWork,
    listWork,
    submitReview,
    exportReviewMarkdown,
    exportDailySummary,
    postMessage,
    listMessages,
    markMessagesRead,
    getBoard,
    getStateVersion,
    seedDemo,
    clearDemo,
  };
}
