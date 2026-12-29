import crypto from 'node:crypto';
import {
  DEFAULT_AGENT_TTL_SECONDS,
  DEFAULT_CLAIM_TTL_SECONDS,
  DEFAULT_WORKSPACE,
} from './config.mjs';
import { openDatabase } from './db.mjs';
import { captureGitEvidence } from './git.mjs';
import { exportLedgerRowsToCsv } from './csv.mjs';
import {
  BUDGET_BOOLEAN_KEYS,
  DEFAULT_BUDGET,
  DEFAULT_ROUTING_RULES,
  TIER_LABELS,
  VALID_COMPLEXITIES,
  VALID_COST_TIERS,
  VALID_PRIORITIES,
  VALID_ROUTING_TIERS,
  checkOverflowBudget,
  computeQuotaRemainingPct,
  evaluateBudget,
  evaluateWorkspaceCap,
  computeRecommendedEffort,
  estimateCostUsd,
  estimateTokensFromChars,
  getQuotaHealth,
  planDistribution,
  recommendTier,
  resolveAgentTier,
  resolveEstimatedUsagePct,
} from './router.mjs';
import { normalizeScope, scopesOverlap } from './scope.mjs';
import { buildTierReport, formatTierReportMarkdown } from './analytics.mjs';
import { simulateRouting as simulateRoutingPure } from './simulator.mjs';
import {
  DEFAULT_COLD_START_POLICY,
  DEFAULT_PRIVACY_POLICY,
  normalizeColdStartPolicy,
  normalizePrivacyPolicy,
  resolveDenyDataCollection,
} from './providers.mjs';
import { DEFAULT_ALERT_WEBHOOK, maskWebhookUrl, normalizeAlertWebhookConfig } from './alerts.mjs';

export const APP_VERSION = '3.7.0';
export const CONFIG_SNAPSHOT_FORMAT = 'agentrelay-config';
const REDACTED = '[REDACTED]';

const VALID_AGENT_STATUSES = new Set(['active', 'idle', 'blocked', 'offline']);

/* ---------------- Secret redaction helpers (v0.5.0 export/import) ---------------- */

const SECRET_KEY_SUFFIXES = [
  'apikey',
  'secret',
  'password',
  'passwd',
  'token',
  'privatekey',
  'accesskey',
  'credential',
  'credentials',
  'authorization',
  'cookie',
];
const SECRET_QUERY_PARAMS = new Set([
  'key',
  'apikey',
  'api_key',
  'access_token',
  'token',
  'auth',
  'secret',
  'password',
  'passwd',
  'sig',
  'signature',
]);
const SECRET_VALUE_RE =
  /(sk-or-v1-[A-Za-z0-9]{8,}|sk-(?:ant-|proj-)?[A-Za-z0-9_-]{12,}|(?:sk|rk)_live_[A-Za-z0-9]{12,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{12,}|(?<![A-Za-z0-9_])hf_[A-Za-z0-9]{16,}|xox[abp]-[A-Za-z0-9-]{10,}|xapp-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{20,}|(?<![A-Za-z0-9])[Bb][Ee][Aa][Rr][Ee][Rr]\s+[A-Za-z0-9._~+/=-]{8,})/g;

const SECRET_VALUE_TEST_RE = new RegExp(SECRET_VALUE_RE.source);

/** v1.0.0 — true when a string contains an API key / bearer token pattern. */
export function containsSecretValue(value) {
  return typeof value === 'string' && SECRET_VALUE_TEST_RE.test(value);
}

/** v1.0.0 — replace API key / bearer token patterns in a string with [REDACTED]. */
export function redactSecretValues(value, counter = { count: 0 }) {
  return redactSecretString(value, counter);
}

export function isSecretKey(key) {
  const k = String(key || '').toLowerCase().replace(/[^a-z0-9]/g, '');
  if (!k || k.endsWith('pertoken')) return false;
  return SECRET_KEY_SUFFIXES.some((suffix) => k.endsWith(suffix));
}

function isSecretParamName(rawKey) {
  let decodedKey = rawKey;
  try {
    decodedKey = decodeURIComponent(rawKey.replace(/\+/g, ' '));
  } catch {
    // Keep raw key on malformed percent-encoding
  }
  const normKey = decodedKey.trim().toLowerCase();
  const rawNormKey = rawKey.trim().toLowerCase();
  return (
    SECRET_QUERY_PARAMS.has(normKey) ||
    SECRET_QUERY_PARAMS.has(rawNormKey) ||
    isSecretKey(decodedKey) ||
    isSecretKey(rawKey)
  );
}

function scrubUrlParamPairs(body, counter, { requireEquals = false } = {}) {
  if (!body) return { value: body, changed: false };
  const parts = body.split(/([&;])/);
  const kept = [];
  let changed = false;
  for (let i = 0; i < parts.length; i += 2) {
    const seg = parts[i];
    if (seg === '') continue;
    const delim = i > 0 ? parts[i - 1] : '';
    const eqIdx = seg.indexOf('=');
    const hasEq = eqIdx !== -1;
    const rawKey = hasEq ? seg.slice(0, eqIdx) : seg;
    if ((hasEq || !requireEquals) && rawKey && isSecretParamName(rawKey)) {
      counter.count++;
      changed = true;
    } else {
      if (kept.length > 0) kept.push(delim || '&');
      kept.push(seg);
    }
  }
  if (!changed) return { value: body, changed: false };
  return { value: kept.join(''), changed: true };
}

function scrubUrlFragment(rawHash, counter) {
  if (!rawHash || rawHash.length <= 1) return { value: rawHash, changed: false };
  const body = rawHash.slice(1);
  const qIdx = body.indexOf('?');
  if (qIdx !== -1) {
    const pre = body.slice(0, qIdx);
    const post = body.slice(qIdx + 1);
    const preRes = scrubUrlParamPairs(pre, counter, { requireEquals: true });
    const postRes = scrubUrlParamPairs(post, counter, { requireEquals: false });
    if (!preRes.changed && !postRes.changed) return { value: rawHash, changed: false };
    const rebuilt = preRes.value + (postRes.value ? `?${postRes.value}` : '');
    return { value: rebuilt ? `#${rebuilt}` : '', changed: true };
  }
  const res = scrubUrlParamPairs(body, counter, { requireEquals: true });
  if (!res.changed) return { value: rawHash, changed: false };
  return { value: res.value ? `#${res.value}` : '', changed: true };
}

function scrubUrlPathMatrixParams(pathname, counter) {
  if (!pathname || !pathname.includes(';')) return { value: pathname, changed: false };
  const segments = pathname.split('/');
  let changed = false;
  const outSegs = segments.map((seg) => {
    if (!seg.includes(';')) return seg;
    const parts = seg.split(';');
    const kept = [parts[0]];
    for (let i = 1; i < parts.length; i++) {
      const param = parts[i];
      if (!param) continue;
      const eqIdx = param.indexOf('=');
      const hasEq = eqIdx !== -1;
      const rawKey = hasEq ? param.slice(0, eqIdx) : param;
      if (hasEq && rawKey && isSecretParamName(rawKey)) {
        counter.count++;
        changed = true;
      } else {
        kept.push(param);
      }
    }
    return kept.join(';');
  });
  if (!changed) return { value: pathname, changed: false };
  return { value: outSegs.join('/'), changed: true };
}

export function sanitizeUrl(raw, counter = { count: 0 }) {
  const str = String(raw || '').trim();
  if (!str) return '';
  let parsed;
  try {
    parsed = new URL(str);
  } catch {
    return redactSecretString(str, counter);
  }
  let changed = false;
  if (parsed.username || parsed.password) {
    parsed.username = '';
    parsed.password = '';
    counter.count++;
    changed = true;
  }
  if (parsed.pathname && parsed.pathname.includes(';')) {
    const pRes = scrubUrlPathMatrixParams(parsed.pathname, counter);
    if (pRes.changed) {
      parsed.pathname = pRes.value;
      changed = true;
    }
  }
  if (parsed.search && parsed.search.length > 1) {
    const qRes = scrubUrlParamPairs(parsed.search.slice(1), counter, { requireEquals: false });
    if (qRes.changed) {
      parsed.search = qRes.value ? `?${qRes.value}` : '';
      changed = true;
    }
  }
  if (parsed.hash && parsed.hash.length > 1) {
    const hRes = scrubUrlFragment(parsed.hash, counter);
    if (hRes.changed) {
      parsed.hash = hRes.value;
      changed = true;
    }
  }
  // Only re-serialize when something was stripped so clean URLs round-trip byte-for-byte
  return redactSecretString(changed ? parsed.toString() : str, counter);
}

function redactSecretString(str, counter) {
  return String(str).replace(SECRET_VALUE_RE, () => {
    counter.count++;
    return REDACTED;
  });
}

export function deepRedact(value, counter = { count: 0 }) {
  if (Array.isArray(value)) return value.map((v) => deepRedact(v, counter));
  if (value && typeof value === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      if (isSecretKey(k) && v !== null && v !== undefined && v !== '') {
        out[k] = REDACTED;
        counter.count++;
      } else if (/url$/i.test(k) && typeof v === 'string') {
        out[k] = sanitizeUrl(v, counter);
      } else {
        out[k] = deepRedact(v, counter);
      }
    }
    return out;
  }
  if (typeof value === 'string') return redactSecretString(value, counter);
  return value;
}

function round6(n) {
  const v = Number(n);
  if (!Number.isFinite(v)) return 0;
  const scaled = v * 1e6;
  return Number.isFinite(scaled) ? Math.round(scaled) / 1e6 : 0;
}

function optionalRate(value, label) {
  if (value === undefined) return undefined;
  if (value === null || value === '') return null;
  const n = Number(value);
  if (!Number.isFinite(n) || n < 0) throw new Error(`${label} must be a non-negative number`);
  return n;
}

function normalizeRoutingTier(value) {
  if (value === undefined) return undefined;
  const t = String(value || '').trim().toLowerCase();
  if (t === '' || t === 'auto') return '';
  if (!VALID_ROUTING_TIERS.has(t)) {
    throw new Error(`Invalid tier "${value}". Expected one of: ${[...VALID_ROUTING_TIERS].join(', ')} (or "auto")`);
  }
  return t;
}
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
    routingTier: row.routing_tier || '',
    inputCostPerM: row.input_cost_per_m ?? null,
    outputCostPerM: row.output_cost_per_m ?? null,
  };
  agent.quotaHealth = getQuotaHealth(agent);
  agent.tier = resolveAgentTier(agent);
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
    tier,
    routingTier,
    inputCostPerM,
    outputCostPerM,
  }) {
    sweepExpired();
    const id = normalizeAgentId(agentId);
    const nextRoutingTier = normalizeRoutingTier(tier !== undefined ? tier : routingTier);
    const nextInputRate = optionalRate(inputCostPerM, 'inputCostPerM');
    const nextOutputRate = optionalRate(outputCostPerM, 'outputCostPerM');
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

    applyTierSettings(id, { routingTier: nextRoutingTier, inputCostPerM: nextInputRate, outputCostPerM: nextOutputRate });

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
      ledger: getSavingsSummary({ days: 30, workspace: wsFilter || undefined, limit: 5 }),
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

  function updateAgent({
    agentId,
    name,
    costTier,
    role,
    currentTask,
    endpointUrl,
    modelId,
    tier,
    routingTier,
    inputCostPerM,
    outputCostPerM,
  } = {}) {
    const id = normalizeAgentId(agentId);
    const existing = db.prepare('SELECT * FROM agents WHERE id = ?').get(id);
    if (!existing) throw new Error(`Agent "${id}" not found`);
    const nextRoutingTier = normalizeRoutingTier(tier !== undefined ? tier : routingTier);
    const nextInputRate = optionalRate(inputCostPerM, 'inputCostPerM');
    const nextOutputRate = optionalRate(outputCostPerM, 'outputCostPerM');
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
    applyTierSettings(id, { routingTier: nextRoutingTier, inputCostPerM: nextInputRate, outputCostPerM: nextOutputRate });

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

  /* ======================================================================= */
  /* v0.5.0 — 3-Tier routing, budget guardrail, savings ledger, backup/restore */
  /* ======================================================================= */

  function applyTierSettings(agentId, { routingTier, inputCostPerM, outputCostPerM } = {}) {
    const sets = [];
    const params = [];
    if (routingTier !== undefined) {
      sets.push('routing_tier = ?');
      params.push(routingTier);
    }
    if (inputCostPerM !== undefined) {
      sets.push('input_cost_per_m = ?');
      params.push(inputCostPerM);
    }
    if (outputCostPerM !== undefined) {
      sets.push('output_cost_per_m = ?');
      params.push(outputCostPerM);
    }
    if (!sets.length) return;
    db.prepare(`UPDATE agents SET ${sets.join(', ')} WHERE id = ?`).run(...params, agentId);
  }

  function getSetting(key, fallback) {
    const row = db.prepare('SELECT value_json FROM settings WHERE key = ?').get(key);
    if (!row) return fallback;
    const parsed = parseJsonObject(row.value_json);
    return parsed;
  }

  function getPolicyCheckSettings() {
    const row = db.prepare('SELECT value_json FROM settings WHERE key = ?').get('policy_check');
    if (!row || typeof row.value_json !== 'string' || !row.value_json.trim()) return {};
    if (Buffer.byteLength(row.value_json, 'utf8') > 256 * 1024) return {};
    try {
      const parsed = JSON.parse(row.value_json, (k, v) => {
        if (k === '__proto__' || k === 'constructor' || k === 'prototype') {
          throw new Error('forbidden prototype key');
        }
        return v;
      });
      return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : {};
    } catch {
      return {};
    }
  }

  function putSetting(key, value) {
    db.prepare(
      `INSERT INTO settings (key, value_json, updated_at) VALUES (?, ?, ?)
       ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at`
    ).run(key, JSON.stringify(value), nowIso(now()));
  }

  function sanitizeNumericPatch(patch, allowedKeys, { label, min = 0 } = {}) {
    const clean = {};
    const ignored = [];
    if (!patch || typeof patch !== 'object' || Array.isArray(patch)) {
      throw new Error(`${label} must be an object`);
    }
    for (const [k, v] of Object.entries(patch)) {
      if (!allowedKeys.includes(k)) {
        ignored.push(k);
        continue;
      }
      if (v === null || v === '') {
        clean[k] = 0;
        continue;
      }
      const n = Number(v);
      if (!Number.isFinite(n) || n < min) {
        throw new Error(`${label}.${k} must be a number >= ${min}`);
      }
      clean[k] = n;
    }
    return { clean, ignored };
  }

  const BUDGET_KEYS = Object.keys(DEFAULT_BUDGET);
  const BUDGET_NUMERIC_KEYS = BUDGET_KEYS.filter((k) => !BUDGET_BOOLEAN_KEYS.includes(k));
  const ROUTING_RULE_KEYS = Object.keys(DEFAULT_ROUTING_RULES);
  // v0.8.0 — friendly aliases accepted by setBudget / configure_budget / POST /api/budget
  const BUDGET_ALIASES = { dailyLimitUsd: 'dailyCapUsd', monthlyLimitUsd: 'monthlyCapUsd' };

  function parseBooleanSetting(value, label) {
    if (value === true || value === false) return value;
    if (value === 1 || value === 'true' || value === '1') return true;
    if (value === 0 || value === 'false' || value === '0') return false;
    throw new Error(`${label} must be true or false`);
  }

  /**
   * v0.8.0 — Validate a budget patch: numeric caps/rates (>= 0), alertThresholdPct (1..100),
   * and the boolean autoDowngradeToLocal policy. Unknown keys are reported, never stored.
   */
  function normalizeBudgetPatch(patch, label = 'budget') {
    if (!patch || typeof patch !== 'object' || Array.isArray(patch)) throw new Error(`${label} must be an object`);
    const numeric = {};
    const clean = {};
    const ignored = [];
    for (const [rawKey, v] of Object.entries(patch)) {
      const k = BUDGET_ALIASES[rawKey] || rawKey;
      if (BUDGET_BOOLEAN_KEYS.includes(k)) clean[k] = parseBooleanSetting(v, `${label}.${k}`);
      else if (BUDGET_NUMERIC_KEYS.includes(k)) numeric[k] = v;
      else ignored.push(rawKey);
    }
    const { clean: nums } = sanitizeNumericPatch(numeric, BUDGET_NUMERIC_KEYS, { label });
    if (nums.alertThresholdPct !== undefined && (nums.alertThresholdPct < 1 || nums.alertThresholdPct > 100)) {
      throw new Error(`${label}.alertThresholdPct must be between 1 and 100`);
    }
    return { clean: { ...nums, ...clean }, ignored };
  }

  function getBudget() {
    const stored = getSetting('budget', {});
    const known = Object.fromEntries(Object.entries(stored || {}).filter(([k]) => BUDGET_KEYS.includes(k)));
    try {
      return { ...DEFAULT_BUDGET, ...normalizeBudgetPatch(known).clean };
    } catch {
      // Corrupt stored value: keep the numeric fields that still validate, fall back to defaults otherwise
      const { clean } = sanitizeNumericPatch(
        Object.fromEntries(
          Object.entries(known).filter(([k, v]) => BUDGET_NUMERIC_KEYS.includes(k) && Number.isFinite(Number(v)) && Number(v) >= 0)
        ),
        BUDGET_NUMERIC_KEYS,
        { label: 'budget' }
      );
      return { ...DEFAULT_BUDGET, ...clean };
    }
  }

  function setBudget(patch = {}) {
    const { clean, ignored } = normalizeBudgetPatch(patch);
    const next = { ...getBudget(), ...clean };
    putSetting('budget', next);
    logEvent(
      'budget_updated',
      'user',
      DEFAULT_WORKSPACE,
      `Tier 2 overflow budget set: $${next.dailyCapUsd}/day, $${next.monthlyCapUsd}/month, alert at ${next.alertThresholdPct}%, auto-downgrade to local ${next.autoDowngradeToLocal ? 'ON' : 'OFF'}`,
      next
    );
    return { budget: next, ignoredKeys: ignored, status: getBudgetStatus() };
  }

  function getRoutingRules() {
    const stored = getSetting('routing_rules', {});
    const filtered = Object.fromEntries(Object.entries(stored).filter(([k]) => ROUTING_RULE_KEYS.includes(k)));
    const { clean } = sanitizeNumericPatch(filtered, ROUTING_RULE_KEYS, { label: 'routingRules' });
    return { ...DEFAULT_ROUTING_RULES, ...clean };
  }

  function setRoutingRules(patch = {}) {
    const { clean, ignored } = sanitizeNumericPatch(patch, ROUTING_RULE_KEYS, { label: 'routingRules' });
    if (clean.charsPerToken !== undefined && clean.charsPerToken <= 0) {
      throw new Error('routingRules.charsPerToken must be greater than 0');
    }
    if (clean.longContextChars !== undefined && clean.longContextChars < 100) {
      throw new Error('routingRules.longContextChars must be at least 100');
    }
    const next = { ...getRoutingRules(), ...clean };
    putSetting('routing_rules', next);
    return { routingRules: next, ignoredKeys: ignored };
  }

  function getOverflowSpend() {
    const currentMs = now();
    const d = new Date(currentMs);
    const dayStart = new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate())).toISOString();
    const monthStart = new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), 1)).toISOString();
    const row = db
      .prepare(
        `SELECT
           COALESCE(SUM(CASE WHEN created_at >= ? THEN actual_cost_usd ELSE 0 END), 0) AS today,
           COALESCE(SUM(CASE WHEN created_at >= ? THEN actual_cost_usd ELSE 0 END), 0) AS month
         FROM savings_ledger
         WHERE tier = 'overflow'`
      )
      .get(dayStart, monthStart);
    return { spentTodayUsd: round6(row?.today), spentMonthUsd: round6(row?.month), dayStart, monthStart };
  }

  function getBudgetStatus() {
    const budget = getBudget();
    const { spentTodayUsd, spentMonthUsd } = getOverflowSpend();
    const check = checkOverflowBudget({ budget, spentTodayUsd, spentMonthUsd, estimatedCostUsd: 0 });
    const overflowAgents = db
      .prepare("SELECT * FROM agents WHERE status != 'offline'")
      .all()
      .map(formatAgent)
      .filter((a) => a.tier === 'overflow');
    const daily = Number(budget.dailyCapUsd) || 0;
    const monthly = Number(budget.monthlyCapUsd) || 0;
    const overflowConfigured = overflowAgents.length > 0;
    // v0.8.0 — ok / warning / exceeded against both caps with a configurable soft-alert threshold
    const evaluation = evaluateBudget({ budget, spentTodayUsd, spentMonthUsd });
    const fallbackText = budget.autoDowngradeToLocal
      ? 'overflow work is auto-downgraded to free local Tier 1'
      : 'work falls back to Tier 3 cloud';
    let message;
    if (!overflowConfigured) {
      message = 'No Tier 2 overflow provider configured. Large documents and deep reviews fall back to your primary cloud AI.';
    } else if (!check.withinBudget) {
      message = `${check.reason}. Tier 2 is paused; ${fallbackText} until the cap resets.`;
    } else if (evaluation.status === 'warning') {
      message = `Budget alert: ${evaluation.alerts.join(' ')}`;
    } else {
      message = `Tier 2 overflow ready: $${spentTodayUsd.toFixed(4)} spent today${daily ? ` of $${daily.toFixed(2)}` : ''}.`;
    }
    return {
      ...budget,
      status: evaluation.status,
      alertThresholdPct: evaluation.alertThresholdPct,
      autoDowngradeToLocal: evaluation.autoDowngradeToLocal,
      daily: evaluation.daily,
      monthly: evaluation.monthly,
      pctUsedToday: evaluation.daily.pctUsed,
      pctUsedMonth: evaluation.monthly.pctUsed,
      overflowPaused: evaluation.overflowPaused,
      downgradedToLocal: evaluation.downgradedToLocal,
      fallbackTier: evaluation.fallbackTier,
      alerts: evaluation.alerts,
      spentTodayUsd,
      spentMonthUsd,
      remainingTodayUsd: daily ? round6(Math.max(0, daily - spentTodayUsd)) : null,
      remainingMonthUsd: monthly ? round6(Math.max(0, monthly - spentMonthUsd)) : null,
      overDailyCap: check.overDaily,
      overMonthlyCap: check.overMonthly,
      withinBudget: check.withinBudget,
      overflowConfigured,
      overflowProviders: overflowAgents.map((a) => ({ id: a.id, name: a.name, provider: a.provider, modelId: a.modelId })),
      lowBudgetWarning: evaluation.status === 'warning',
      message,
      // v0.9.0 — per-workspace cap alerts (do not change the global status)
      ...(() => {
        const ws = getWorkspaceReport();
        return { workspaceAlerts: ws.alerts, workspacesOverCap: ws.workspacesOverCap };
      })(),
    };
  }

  function recommendRoute(input = {}) {
    sweepExpired();
    const wsFilter = input.workspace && input.workspace !== 'all' ? normalizeWorkspace(input.workspace) : null;
    const agents = (wsFilter
      ? db.prepare("SELECT * FROM agents WHERE workspace = ? AND status != 'offline'").all(wsFilter)
      : db.prepare("SELECT * FROM agents WHERE status != 'offline'").all()
    ).map(formatAgent);
    const { spentTodayUsd, spentMonthUsd } = getOverflowSpend();
    // v0.9.0 — apply the workspace's policy override when a workspace is named explicitly
    let workspacePolicy = null;
    let routable = agents;
    const storedPolicy = wsFilter ? getWorkspacePolicy(wsFilter) : null;
    if (storedPolicy?.configured) {
      const policy = storedPolicy;
      const zdrExcluded = [];
      if (policy.requireZdr) {
        // A ZDR-required workspace may only use Tier 2 providers on a ZDR route (deny can be enforced)
        const privacy = getPrivacyPolicy();
        routable = agents.filter((a) => {
          if (a.tier !== 'overflow') return true;
          const keep = resolveDenyDataCollection({ agent: a, policy: { ...privacy, agentOverrides: {} } }).zdrRoute;
          if (!keep) zdrExcluded.push(a.id);
          return keep;
        });
      }
      workspacePolicy = {
        workspace: policy.workspace,
        preferLocal: policy.preferLocal,
        requireZdr: policy.requireZdr,
        monthlyCapUsd: policy.monthlyCapUsd,
        spentMonthUsd: getWorkspaceOverflowSpend(policy.workspace),
        zdrExcluded,
      };
    }
    return recommendTier({
      task: input,
      agents: routable,
      budget: getBudget(),
      spentTodayUsd,
      spentMonthUsd,
      rules: getRoutingRules(),
      workspacePolicy,
    });
  }

  /**
   * v1.0.0 — Routing Policy Simulator. Strictly read-only: SELECTs only (no sweepExpired,
   * no ledger rows, no settings, no events). Agents whose TTL lapsed count as offline
   * without being marked offline in the database.
   */
  function simulateRouting(input = {}) {
    if (!input || typeof input !== 'object' || Array.isArray(input)) throw new Error('simulation input must be an object');
    const wsName = typeof input.workspace === 'string' && input.workspace.trim() && input.workspace.trim().toLowerCase() !== 'all'
      ? input.workspace.trim()
      : null;
    return simulateRoutingPure({ scenario: input, ...getRoutingSnapshot({ workspace: wsName }) });
  }

  /**
   * v1.9.0 — Read-only snapshot of everything the live router consults (agents, Tier 2 budget + spend,
   * routing rules, privacy policy, stored workspace policy). SELECTs only: no sweepExpired, no writes.
   * Agents whose TTL lapsed count as offline without being marked offline in the database.
   */
  function getRoutingSnapshot({ workspace = null } = {}) {
    const rules = getRoutingRules();
    const currentMs = now();
    const wsName = typeof workspace === 'string' && workspace.trim() && workspace.trim().toLowerCase() !== 'all' ? workspace.trim() : null;
    const rows = wsName
      ? db.prepare("SELECT * FROM agents WHERE workspace = ? AND status != 'offline'").all(wsName)
      : db.prepare("SELECT * FROM agents WHERE status != 'offline'").all();
    const agents = rows
      .map(formatAgent)
      .filter((a) => {
        const lastSeenMs = Date.parse(a.lastSeenAt);
        const ttlMs = (a.ttlSeconds || DEFAULT_AGENT_TTL_SECONDS) * 1000;
        return !Number.isFinite(lastSeenMs) || currentMs - lastSeenMs < ttlMs;
      });
    const { spentTodayUsd, spentMonthUsd } = getOverflowSpend();
    let workspacePolicy = null;
    if (wsName) {
      const stored = db.prepare('SELECT * FROM workspace_policies WHERE workspace = ?').get(wsName);
      if (stored) {
        const p = formatWorkspacePolicyRow(stored);
        workspacePolicy = { ...p, configured: true, spentMonthUsd: getWorkspaceOverflowSpend(p.workspace) };
      }
    }
    return {
      agents,
      budget: getBudget(),
      spentTodayUsd,
      spentMonthUsd,
      rules,
      privacy: getPrivacyPolicy(),
      workspacePolicy,
    };
  }

  function formatLedgerRow(row) {
    return {
      id: row.id,
      workspace: row.workspace,
      agentId: row.agent_id || null,
      provider: row.provider,
      tier: row.tier,
      tierLabel: TIER_LABELS[row.tier] || row.tier,
      taskType: row.task_type,
      inputTokensEst: row.input_tokens_est,
      outputTokensEst: row.output_tokens_est,
      actualCostUsd: round6(row.actual_cost_usd),
      estimatedCloudCostUsd: round6(row.estimated_cloud_cost_usd),
      savedUsd: round6(row.saved_usd),
      notes: row.notes || '',
      createdAt: row.created_at,
      // v1.6.0 — comparator fields (older rows: model '', latency null, status 'ok', fallback false)
      model: row.model || '',
      latencyMs: row.latency_ms === null || row.latency_ms === undefined ? null : Number(row.latency_ms),
      status: row.status === 'error' ? 'error' : 'ok',
      fallback: Boolean(row.fallback),
    };
  }

  /** v1.6.0 — ledger outcome: status 'ok' | 'error' (or success: boolean). */
  function normalizeLedgerStatus(status, success) {
    if (status !== undefined && status !== null && status !== '') {
      const s = String(status).trim().toLowerCase();
      if (s === 'ok' || s === 'success') return 'ok';
      if (s === 'error' || s === 'failed' || s === 'failure') return 'error';
      throw new Error("status must be 'ok' or 'error'");
    }
    if (success === false || success === 'false') return 'error';
    return 'ok';
  }

  function normalizeLatencyMs(value) {
    if (value === undefined || value === null || value === '') return null;
    const n = Number(value);
    if (!Number.isFinite(n) || n < 0 || n > 86400000) throw new Error('latencyMs must be a number between 0 and 86400000');
    return Math.round(n * 1000) / 1000;
  }

  const MAX_LOG_COST_USD = 1e9;
  const MAX_LOG_TOKENS = 1e12;
  const MAX_LOG_CHARS = 1e12;

  function nonNegativeOrUndefined(value, label, max = Infinity) {
    if (value === undefined || value === null || value === '') return undefined;
    const n = Number(value);
    if (!Number.isFinite(n) || n < 0) throw new Error(`${label} must be a non-negative number`);
    if (Number.isFinite(max) && n > max) throw new Error(`${label} must be at most ${max}`);
    return n;
  }

  function logSavings({
    provider,
    agentId,
    tier,
    taskType = 'routine',
    inputTokensEst,
    outputTokensEst,
    inputChars,
    outputChars,
    actualCostUsd,
    estimatedCloudCostUsd,
    workspace,
    notes = '',
    model,
    latencyMs,
    status,
    success,
    fallback = false,
  } = {}) {
    const agentRow = agentId ? db.prepare('SELECT * FROM agents WHERE id = ?').get(String(agentId).trim()) : null;
    const agent = agentRow ? formatAgent(agentRow) : null;
    const resolvedTier = String(tier || agent?.tier || '').trim().toLowerCase();
    if (!VALID_ROUTING_TIERS.has(resolvedTier)) {
      throw new Error(`tier is required. Expected one of: ${[...VALID_ROUTING_TIERS].join(', ')}`);
    }
    const cleanTaskType = String(taskType || 'routine').trim().slice(0, 64) || 'routine';
    const rules = getRoutingRules();
    const budget = getBudget();

    const inTok =
      nonNegativeOrUndefined(inputTokensEst, 'inputTokensEst', MAX_LOG_TOKENS) ??
      estimateTokensFromChars(nonNegativeOrUndefined(inputChars, 'inputChars', MAX_LOG_CHARS) || 0, rules.charsPerToken);
    const outTok =
      nonNegativeOrUndefined(outputTokensEst, 'outputTokensEst', MAX_LOG_TOKENS) ??
      estimateTokensFromChars(nonNegativeOrUndefined(outputChars, 'outputChars', MAX_LOG_CHARS) || 0, rules.charsPerToken);

    const cloudEst =
      nonNegativeOrUndefined(estimatedCloudCostUsd, 'estimatedCloudCostUsd', MAX_LOG_COST_USD) ??
      estimateCostUsd({ inputTokens: inTok, outputTokens: outTok, inputPerM: budget.cloudInputPerM, outputPerM: budget.cloudOutputPerM });
    if (!Number.isFinite(cloudEst) || cloudEst < 0 || cloudEst > MAX_LOG_COST_USD) {
      throw new Error(`estimatedCloudCostUsd must be a finite number between 0 and ${MAX_LOG_COST_USD}`);
    }

    let actual = nonNegativeOrUndefined(actualCostUsd, 'actualCostUsd', MAX_LOG_COST_USD);
    if (actual === undefined) {
      if (resolvedTier === 'local') actual = 0;
      else if (resolvedTier === 'overflow') {
        actual = estimateCostUsd({
          inputTokens: inTok,
          outputTokens: outTok,
          inputPerM: agent?.inputCostPerM ?? budget.overflowInputPerM,
          outputPerM: agent?.outputCostPerM ?? budget.overflowOutputPerM,
        });
      } else actual = cloudEst;
    }
    if (!Number.isFinite(actual) || actual < 0 || actual > MAX_LOG_COST_USD) {
      throw new Error(`actualCostUsd must be a finite number between 0 and ${MAX_LOG_COST_USD}`);
    }
    const saved = round6(Math.max(0, cloudEst - actual));
    const ws = normalizeWorkspace(workspace || agent?.workspace);
    const resolvedProvider = String(provider || agent?.provider || agentId || resolvedTier).trim().slice(0, 120);
    const ts = nowIso(now());
    // v1.6.0 — comparator fields
    const resolvedModel = String(model || agent?.modelId || '').trim().slice(0, 160);
    const resolvedLatency = normalizeLatencyMs(latencyMs);
    const resolvedStatus = normalizeLedgerStatus(status, success);
    const resolvedFallback = fallback === true || fallback === 'true' || fallback === 1 ? 1 : 0;

    const info = db
      .prepare(
        `INSERT INTO savings_ledger (
           workspace, agent_id, provider, tier, task_type, input_tokens_est, output_tokens_est,
           actual_cost_usd, estimated_cloud_cost_usd, saved_usd, notes, created_at,
           model, latency_ms, status, fallback
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        ws,
        agentId ? String(agentId).trim() : '',
        resolvedProvider,
        resolvedTier,
        cleanTaskType,
        Math.round(inTok),
        Math.round(outTok),
        round6(actual),
        round6(cloudEst),
        saved,
        String(notes || '').slice(0, 500),
        ts,
        resolvedModel,
        resolvedLatency,
        resolvedStatus,
        resolvedFallback
      );

    const entry = formatLedgerRow(db.prepare('SELECT * FROM savings_ledger WHERE id = ?').get(Number(info.lastInsertRowid)));
    logEvent(
      'savings_logged',
      agentId ? String(agentId).trim() : 'system',
      ws,
      `${TIER_LABELS[resolvedTier]} run via ${resolvedProvider}: cost $${entry.actualCostUsd.toFixed(4)}, saved $${entry.savedUsd.toFixed(4)} vs cloud`,
      { ledgerId: entry.id, tier: resolvedTier, savedUsd: entry.savedUsd, actualCostUsd: entry.actualCostUsd }
    );

    const budgetStatus = getBudgetStatus();
    let budgetWarning = null;
    if (resolvedTier === 'overflow' && !budgetStatus.withinBudget) {
      budgetWarning = budgetStatus.message;
    } else if (resolvedTier === 'overflow' && budgetStatus.status === 'warning') {
      budgetWarning = budgetStatus.alerts.join(' ');
    }
    return { entry, budget: budgetStatus, budgetWarning };
  }

  function getSavingsSummary({ days = 30, workspace, limit = 20 } = {}) {
    const span = Math.max(1, Math.min(3650, Math.floor(Number(days) || 30)));
    const since = nowIso(now() - span * 86400000);
    const wsFilter = workspace && workspace !== 'all' ? normalizeWorkspace(workspace) : null;
    const where = wsFilter ? 'WHERE created_at >= ? AND workspace = ?' : 'WHERE created_at >= ?';
    const params = wsFilter ? [since, wsFilter] : [since];

    const emptyBucket = () => ({
      runs: 0,
      inputTokens: 0,
      outputTokens: 0,
      actualCostUsd: 0,
      estimatedCloudCostUsd: 0,
      savedUsd: 0,
    });
    const byTier = { local: emptyBucket(), overflow: emptyBucket(), cloud: emptyBucket() };
    const totals = emptyBucket();

    const rows = db
      .prepare(
        `SELECT tier,
                COUNT(*) AS runs,
                COALESCE(SUM(input_tokens_est), 0) AS input_tokens,
                COALESCE(SUM(output_tokens_est), 0) AS output_tokens,
                COALESCE(SUM(actual_cost_usd), 0) AS actual,
                COALESCE(SUM(estimated_cloud_cost_usd), 0) AS cloud_est,
                COALESCE(SUM(saved_usd), 0) AS saved
         FROM savings_ledger ${where}
         GROUP BY tier`
      )
      .all(...params);

    for (const r of rows) {
      const bucket = byTier[r.tier] || (byTier[r.tier] = emptyBucket());
      bucket.runs = Number(r.runs || 0);
      bucket.inputTokens = Number(r.input_tokens || 0);
      bucket.outputTokens = Number(r.output_tokens || 0);
      bucket.actualCostUsd = round6(r.actual);
      bucket.estimatedCloudCostUsd = round6(r.cloud_est);
      bucket.savedUsd = round6(r.saved);
      totals.runs += bucket.runs;
      totals.inputTokens += bucket.inputTokens;
      totals.outputTokens += bucket.outputTokens;
      totals.actualCostUsd = round6(totals.actualCostUsd + bucket.actualCostUsd);
      totals.estimatedCloudCostUsd = round6(totals.estimatedCloudCostUsd + bucket.estimatedCloudCostUsd);
      totals.savedUsd = round6(totals.savedUsd + bucket.savedUsd);
    }

    const recent = db
      .prepare(`SELECT * FROM savings_ledger ${where} ORDER BY id DESC LIMIT ?`)
      .all(...params, Math.max(1, Math.min(200, Number(limit) || 20)))
      .map(formatLedgerRow);

    return {
      days: span,
      since,
      workspace: wsFilter || 'all',
      totals,
      byTier,
      recent,
      budget: getBudgetStatus(),
      // v0.6.0 — per-tier cost & savings analytics (local_free / low_cost_overflow / primary_cloud)
      tierReport: buildTierReport({
        byTier,
        days: span,
        since,
        workspace: wsFilter || 'all',
        generatedAt: nowIso(now()),
      }),
    };
  }

  /**
   * v1.3.0 — Ledger aggregates grouped by workspace + tier for the executive report (src/report.mjs).
   * Read-only; `days` is clamped to 1..3650 (the report itself validates 1..365).
   */
  function getLedgerRollup({ days = 30 } = {}) {
    const span = Math.max(1, Math.min(3650, Math.floor(Number(days) || 30)));
    const nowMs = now();
    const since = nowIso(nowMs - span * 86400000);
    const rows = db
      .prepare(
        `SELECT workspace, tier, COUNT(*) AS runs,
                COALESCE(SUM(actual_cost_usd), 0) AS actual,
                COALESCE(SUM(estimated_cloud_cost_usd), 0) AS cloud_est
         FROM savings_ledger WHERE created_at >= ?
         GROUP BY workspace, tier ORDER BY workspace, tier`
      )
      .all(since)
      .map((r) => ({
        workspace: r.workspace,
        tier: r.tier,
        runs: Number(r.runs || 0),
        actualCostUsd: round6(r.actual),
        estimatedCloudCostUsd: round6(r.cloud_est),
      }));
    return { days: span, since, generatedAt: nowIso(nowMs), rows };
  }

  /**
   * v1.5.0 — Raw ledger entries for the quota pace forecaster (src/pace.mjs), oldest-first.
   * Read-only; `hours` is clamped to 1..2160 and at most `limit` (newest) rows are returned.
   */
  function getLedgerPaceRows({ hours = 168, limit = 250000 } = {}) {
    const span = Math.max(1, Math.min(2160, Math.floor(Number(hours) || 168)));
    const cap = Math.max(1, Math.min(250000, Math.floor(Number(limit) || 250000)));
    const nowMs = now();
    const rows = db
      .prepare(
        `SELECT workspace, tier, input_tokens_est, output_tokens_est, actual_cost_usd, estimated_cloud_cost_usd, created_at
         FROM savings_ledger WHERE created_at >= ? AND created_at <= ?
         ORDER BY created_at DESC, id DESC LIMIT ?`
      )
      .all(nowIso(nowMs - span * 3600000), nowIso(nowMs), cap + 1);
    const truncated = rows.length > cap;
    return {
      hours: span,
      nowMs,
      generatedAt: nowIso(nowMs),
      truncated,
      rows: rows
        .slice(0, cap)
        .reverse()
        .map((r) => ({
          workspace: r.workspace,
          tier: r.tier,
          inputTokens: Number(r.input_tokens_est || 0),
          outputTokens: Number(r.output_tokens_est || 0),
          actualCostUsd: Number(r.actual_cost_usd || 0),
          estimatedCloudCostUsd: Number(r.estimated_cloud_cost_usd || 0),
          createdAt: r.created_at,
        })),
    };
  }

  /**
   * v1.6.0 — Raw ledger entries for the model cost & latency comparator (src/compare.mjs), oldest-first.
   * Read-only; `days` is clamped to 1..3650 and at most `limit` (newest) rows are returned.
   */
  function getLedgerCompareRows({ days = 30, limit = 250000 } = {}) {
    const span = Math.max(1, Math.min(3650, Math.floor(Number(days) || 30)));
    const cap = Math.max(1, Math.min(250000, Math.floor(Number(limit) || 250000)));
    const nowMs = now();
    const rows = db
      .prepare(
        `SELECT workspace, tier, provider, model, input_tokens_est, output_tokens_est, actual_cost_usd,
                estimated_cloud_cost_usd, latency_ms, status, fallback, created_at
         FROM savings_ledger WHERE created_at >= ? AND created_at <= ?
         ORDER BY created_at DESC, id DESC LIMIT ?`
      )
      .all(nowIso(nowMs - span * 86400000), nowIso(nowMs), cap + 1);
    const truncated = rows.length > cap;
    return {
      days: span,
      nowMs,
      generatedAt: nowIso(nowMs),
      truncated,
      pricing: getBudget(),
      rows: rows
        .slice(0, cap)
        .reverse()
        .map((r) => ({
          workspace: r.workspace,
          tier: r.tier,
          provider: r.provider,
          model: r.model,
          inputTokens: Number(r.input_tokens_est || 0),
          outputTokens: Number(r.output_tokens_est || 0),
          actualCostUsd: Number(r.actual_cost_usd || 0),
          estimatedCloudCostUsd: Number(r.estimated_cloud_cost_usd || 0),
          latencyMs: r.latency_ms === null || r.latency_ms === undefined ? null : Number(r.latency_ms),
          status: r.status,
          fallback: Boolean(r.fallback),
          createdAt: r.created_at,
        })),
    };
  }

  /**
   * v2.6.0 — Read-only savings ledger rows including task_type & notes for the Routing Policy Benchmark
   * & Misroute-Cost Evaluator. `days` is clamped to 1..3650 and at most `limit` (newest) rows are returned.
   */
  function getLedgerBenchRows({ days = 30, limit = 250000 } = {}) {
    const span = Math.max(1, Math.min(3650, Math.floor(Number(days) || 30)));
    const cap = Math.max(1, Math.min(250000, Math.floor(Number(limit) || 250000)));
    const nowMs = now();
    const rows = db
      .prepare(
        `SELECT workspace, tier, task_type, input_tokens_est, output_tokens_est, actual_cost_usd,
                estimated_cloud_cost_usd, notes, created_at
         FROM savings_ledger WHERE created_at >= ? AND created_at <= ?
         ORDER BY created_at DESC, id DESC LIMIT ?`
      )
      .all(nowIso(nowMs - span * 86400000), nowIso(nowMs), cap + 1);
    const truncated = rows.length > cap;
    return {
      days: span,
      nowMs,
      generatedAt: nowIso(nowMs),
      truncated,
      pricing: getBudget(),
      rows: rows
        .slice(0, cap)
        .reverse()
        .map((r) => ({
          workspace: r.workspace,
          tier: r.tier,
          taskType: r.task_type,
          inputTokens: Number(r.input_tokens_est || 0),
          outputTokens: Number(r.output_tokens_est || 0),
          actualCostUsd: Number(r.actual_cost_usd || 0),
          estimatedCloudCostUsd: Number(r.estimated_cloud_cost_usd || 0),
          notes: r.notes,
          createdAt: r.created_at,
        })),
    };
  }

  /**
   * v3.4.0 — Read-only savings ledger rows including task_type & optional cache_read_tokens /
   * cache_write_tokens columns for the Prompt-Cache Efficiency & Token-Waste Auditor (src/cache-audit.mjs).
   * Strictly bounded by `limit` (clamped to 1..250000); oldest-first ordering.
   */
  function getLedgerCacheAuditRows({ sinceIso, untilIso, days = 30, limit = 250000 } = {}) {
    const cap = Math.max(1, Math.min(250000, Math.floor(Number(limit) || 250000)));
    const nowMs = now();
    const span = Math.max(1, Math.min(3650, Math.floor(Number(days) || 30)));
    const effectiveUntilIso =
      typeof untilIso === 'string' && untilIso.trim() ? untilIso.trim() : nowIso(nowMs);
    const effectiveSinceIso =
      typeof sinceIso === 'string' && sinceIso.trim()
        ? sinceIso.trim()
        : nowIso(nowMs - span * 86400000);

    const cols = new Set(db.prepare('PRAGMA table_info(savings_ledger);').all().map((c) => c.name));
    const selCols = [
      'workspace',
      'tier',
      cols.has('provider') ? 'provider' : "'' AS provider",
      cols.has('model') ? 'model' : "'' AS model",
      cols.has('task_type') ? 'task_type' : "'general' AS task_type",
      cols.has('input_tokens_est') ? 'input_tokens_est' : '0 AS input_tokens_est',
      cols.has('output_tokens_est') ? 'output_tokens_est' : '0 AS output_tokens_est',
      cols.has('cache_read_tokens') ? 'cache_read_tokens' : 'NULL AS cache_read_tokens',
      cols.has('cache_write_tokens') ? 'cache_write_tokens' : 'NULL AS cache_write_tokens',
      cols.has('actual_cost_usd') ? 'actual_cost_usd' : '0 AS actual_cost_usd',
      cols.has('estimated_cloud_cost_usd') ? 'estimated_cloud_cost_usd' : '0 AS estimated_cloud_cost_usd',
      'created_at',
    ].join(', ');

    const rows = db
      .prepare(
        `SELECT ${selCols} FROM savings_ledger WHERE created_at >= ? AND created_at <= ?
         ORDER BY created_at DESC, id DESC LIMIT ?`
      )
      .all(effectiveSinceIso, effectiveUntilIso, cap + 1);
    const truncated = rows.length > cap;
    return {
      sinceIso: effectiveSinceIso,
      untilIso: effectiveUntilIso,
      nowMs,
      generatedAt: nowIso(nowMs),
      truncated,
      pricing: getBudget(),
      rows: rows
        .slice(0, cap)
        .reverse()
        .map((r) => ({
          workspace: r.workspace,
          tier: r.tier,
          provider: r.provider,
          model: r.model,
          taskType: r.task_type,
          inputTokens: Number(r.input_tokens_est || 0),
          outputTokens: Number(r.output_tokens_est || 0),
          cacheReadTokens:
            r.cache_read_tokens === null || r.cache_read_tokens === undefined
              ? undefined
              : Number(r.cache_read_tokens),
          cacheWriteTokens:
            r.cache_write_tokens === null || r.cache_write_tokens === undefined
              ? undefined
              : Number(r.cache_write_tokens),
          actualCostUsd: Number(r.actual_cost_usd || 0),
          estimatedCloudCostUsd: Number(r.estimated_cloud_cost_usd || 0),
          createdAt: r.created_at,
        })),
    };
  }

  function parseLedgerFallbackFlag(raw) {
    if (raw === true || raw === 1 || raw === '1') return true;
    if (typeof raw === 'string') {
      const s = raw.trim().toLowerCase();
      return s === 'true' || s === 'yes' || s === '1';
    }
    return false;
  }

  /**
   * v3.5.0 — Read-only savings ledger rows including optional latency_ms, status, error_code,
   * and fallback_used / fallback columns for the AI FinOps SLO, Error-Budget & Pareto Frontier Scorecard (src/slo.mjs).
   * Guarded with `PRAGMA query_only = ON` (restored in `finally`).
   * Strictly bounded by `limit` (clamped to 1..250000); oldest-first ordering.
   */
  function getLedgerSloRows({ sinceIso, untilIso, days = 30, limit = 250000 } = {}) {
    const cap = Math.max(1, Math.min(250000, Math.floor(Number(limit) || 250000)));
    const nowMs = now();
    const span = Math.max(1, Math.min(3650, Math.floor(Number(days) || 30)));
    const effectiveUntilIso =
      typeof untilIso === 'string' && untilIso.trim() ? untilIso.trim() : nowIso(nowMs);
    const effectiveSinceIso =
      typeof sinceIso === 'string' && sinceIso.trim()
        ? sinceIso.trim()
        : nowIso(nowMs - span * 86400000);

    let prevQueryOnly = 0;
    try {
      const qRow = db.prepare('PRAGMA query_only;').get();
      prevQueryOnly = Number(qRow && (qRow.query_only ?? Object.values(qRow)[0])) || 0;
    } catch {
      prevQueryOnly = 0;
    }
    db.exec('PRAGMA query_only = ON;');
    try {
      const cols = new Set(db.prepare('PRAGMA table_info(savings_ledger);').all().map((c) => c.name));
      const hasFallbackUsed = cols.has('fallback_used');
      const hasFallback = cols.has('fallback');
      const fallbackExpr =
        hasFallbackUsed && hasFallback
          ? 'COALESCE(fallback_used, fallback, 0) AS fallback_used'
          : hasFallbackUsed
            ? 'fallback_used'
            : hasFallback
              ? 'fallback AS fallback_used'
              : '0 AS fallback_used';

      const selCols = [
        'workspace',
        'tier',
        cols.has('provider') ? 'provider' : "'' AS provider",
        cols.has('model') ? 'model' : "'' AS model",
        cols.has('task_type') ? 'task_type' : "'general' AS task_type",
        cols.has('input_tokens_est') ? 'input_tokens_est' : '0 AS input_tokens_est',
        cols.has('output_tokens_est') ? 'output_tokens_est' : '0 AS output_tokens_est',
        cols.has('actual_cost_usd') ? 'actual_cost_usd' : '0 AS actual_cost_usd',
        cols.has('estimated_cloud_cost_usd') ? 'estimated_cloud_cost_usd' : '0 AS estimated_cloud_cost_usd',
        cols.has('latency_ms') ? 'latency_ms' : 'NULL AS latency_ms',
        cols.has('status') ? 'status' : "'ok' AS status",
        cols.has('error_code') ? 'error_code' : "'' AS error_code",
        fallbackExpr,
        'created_at',
      ].join(', ');

      const rows = db
        .prepare(
          `SELECT ${selCols} FROM savings_ledger WHERE created_at >= ? AND created_at <= ?
           ORDER BY created_at DESC, id DESC LIMIT ?`
        )
        .all(effectiveSinceIso, effectiveUntilIso, cap + 1);
      const truncated = rows.length > cap;
      return {
        sinceIso: effectiveSinceIso,
        untilIso: effectiveUntilIso,
        nowMs,
        generatedAt: nowIso(nowMs),
        truncated,
        pricing: getBudget(),
        rows: rows
          .slice(0, cap)
          .reverse()
          .map((r) => ({
            workspace: r.workspace,
            tier: r.tier,
            provider: r.provider,
            model: r.model,
            taskType: r.task_type,
            inputTokens: Number(r.input_tokens_est || 0),
            outputTokens: Number(r.output_tokens_est || 0),
            actualCostUsd: Number(r.actual_cost_usd || 0),
            estimatedCloudCostUsd: Number(r.estimated_cloud_cost_usd || 0),
            latencyMs:
              r.latency_ms === null || r.latency_ms === undefined ? undefined : Number(r.latency_ms),
            status: r.status ?? 'ok',
            errorCode: r.error_code ?? '',
            fallbackUsed: parseLedgerFallbackFlag(r.fallback_used),
            createdAt: r.created_at,
          })),
      };
    } finally {
      if (!prevQueryOnly) {
        try {
          db.exec('PRAGMA query_only = OFF;');
        } catch {
          // Ignore when opened read-only
        }
      }
    }
  }

  /**
   * v3.6.0 — Read-only savings ledger rows + privacy policy for the AI FinOps
   * Provider-Concentration (HHI) & Vendor Lock-In Risk Auditor (src/vendor-risk.mjs).
   * Guarded with `PRAGMA query_only = ON` (restored in `finally`).
   * Strictly bounded by `limit` (clamped to 1..250000); oldest-first ordering.
   */
  function getLedgerVendorRiskRows({ sinceIso, untilIso, days = 30, limit = 250000 } = {}) {
    const cap = Math.max(1, Math.min(250000, Math.floor(Number(limit) || 250000)));
    const nowMs = now();
    const span = Math.max(1, Math.min(3650, Math.floor(Number(days) || 30)));
    const effectiveUntilIso =
      typeof untilIso === 'string' && untilIso.trim() ? untilIso.trim() : nowIso(nowMs);
    const effectiveSinceIso =
      typeof sinceIso === 'string' && sinceIso.trim()
        ? sinceIso.trim()
        : nowIso(nowMs - span * 86400000);

    const parseOptBool = (raw) => {
      if (raw === true || raw === 1 || raw === '1') return true;
      if (raw === false || raw === 0 || raw === '0') return false;
      if (typeof raw === 'string') {
        const s = raw.trim().toLowerCase();
        if (s === 'true' || s === 'yes') return true;
        if (s === 'false' || s === 'no') return false;
      }
      return undefined;
    };

    let prevQueryOnly = 0;
    try {
      const qRow = db.prepare('PRAGMA query_only;').get();
      prevQueryOnly = Number(qRow && (qRow.query_only ?? Object.values(qRow)[0])) || 0;
    } catch {
      prevQueryOnly = 0;
    }
    db.exec('PRAGMA query_only = ON;');
    try {
      const cols = new Set(db.prepare('PRAGMA table_info(savings_ledger);').all().map((c) => c.name));
      const hasFallbackUsed = cols.has('fallback_used');
      const hasFallback = cols.has('fallback');
      const fallbackExpr =
        hasFallbackUsed && hasFallback
          ? 'COALESCE(fallback_used, fallback, 0) AS fallback_used'
          : hasFallbackUsed
            ? 'fallback_used'
            : hasFallback
              ? 'fallback AS fallback_used'
              : '0 AS fallback_used';
      const hasZdr = cols.has('zdr');
      const hasDenyDc = cols.has('deny_data_collection');
      const zdrExpr =
        hasZdr && hasDenyDc
          ? 'COALESCE(zdr, deny_data_collection) AS zdr_flag'
          : hasZdr
            ? 'zdr AS zdr_flag'
            : hasDenyDc
              ? 'deny_data_collection AS zdr_flag'
              : 'NULL AS zdr_flag';
      const hasPortable = cols.has('portable');
      const hasIsPortable = cols.has('is_portable');
      const portableExpr =
        hasPortable && hasIsPortable
          ? 'COALESCE(portable, is_portable) AS portable_flag'
          : hasPortable
            ? 'portable AS portable_flag'
            : hasIsPortable
              ? 'is_portable AS portable_flag'
              : 'NULL AS portable_flag';

      const selCols = [
        'workspace',
        'tier',
        cols.has('provider') ? 'provider' : "'' AS provider",
        cols.has('model') ? 'model' : "'' AS model",
        cols.has('task_type') ? 'task_type' : "'general' AS task_type",
        cols.has('input_tokens_est') ? 'input_tokens_est' : '0 AS input_tokens_est',
        cols.has('output_tokens_est') ? 'output_tokens_est' : '0 AS output_tokens_est',
        cols.has('actual_cost_usd') ? 'actual_cost_usd' : '0 AS actual_cost_usd',
        cols.has('estimated_cloud_cost_usd') ? 'estimated_cloud_cost_usd' : '0 AS estimated_cloud_cost_usd',
        fallbackExpr,
        zdrExpr,
        portableExpr,
        'created_at',
      ].join(', ');

      const rows = db
        .prepare(
          `SELECT ${selCols} FROM savings_ledger WHERE created_at >= ? AND created_at <= ?
           ORDER BY created_at DESC, id DESC LIMIT ?`
        )
        .all(effectiveSinceIso, effectiveUntilIso, cap + 1);
      const truncated = rows.length > cap;
      const privacyPolicy = getPrivacyPolicy();
      return {
        sinceIso: effectiveSinceIso,
        untilIso: effectiveUntilIso,
        nowMs,
        generatedAt: nowIso(nowMs),
        truncated,
        privacyPolicy,
        rows: rows
          .slice(0, cap)
          .reverse()
          .map((r) => ({
            workspace: r.workspace,
            tier: r.tier,
            provider: r.provider,
            model: r.model,
            taskType: r.task_type,
            inputTokens: Number(r.input_tokens_est || 0),
            outputTokens: Number(r.output_tokens_est || 0),
            actualCostUsd: Number(r.actual_cost_usd || 0),
            estimatedCloudCostUsd: Number(r.estimated_cloud_cost_usd || 0),
            fallbackUsed: parseLedgerFallbackFlag(r.fallback_used),
            zdr: r.zdr_flag === null || r.zdr_flag === undefined ? undefined : parseOptBool(r.zdr_flag),
            portable:
              r.portable_flag === null || r.portable_flag === undefined ? undefined : parseOptBool(r.portable_flag),
            createdAt: r.created_at,
          })),
      };
    } finally {
      if (!prevQueryOnly) {
        try {
          db.exec('PRAGMA query_only = OFF;');
        } catch {
          // Ignore when opened read-only
        }
      }
    }
  }

  /**
   * v3.7.0 — Single-read savings ledger rows + budget & privacy settings for the Unified
   * C-Suite AI FinOps Executive Board Pack (src/exec-brief.mjs), feeding all 5 FinOps pillars
   * from one consistent snapshot. Guarded with `PRAGMA query_only = ON` (restored in `finally`).
   * Strictly bounded by `limit` (clamped to 1..250000); oldest-first ordering.
   */
  function getLedgerExecBriefRows({ sinceIso, untilIso, days = 30, limit = 250000 } = {}) {
    const cap = Math.max(1, Math.min(250000, Math.floor(Number(limit) || 250000)));
    const nowMs = now();
    const span = Math.max(1, Math.min(3650, Math.floor(Number(days) || 30)));
    const effectiveUntilIso =
      typeof untilIso === 'string' && untilIso.trim() ? untilIso.trim() : nowIso(nowMs);
    const effectiveSinceIso =
      typeof sinceIso === 'string' && sinceIso.trim()
        ? sinceIso.trim()
        : nowIso(nowMs - span * 86400000);

    const parseOptBool = (raw) => {
      if (raw === true || raw === 1 || raw === '1') return true;
      if (raw === false || raw === 0 || raw === '0') return false;
      if (typeof raw === 'string') {
        const s = raw.trim().toLowerCase();
        if (s === 'true' || s === 'yes') return true;
        if (s === 'false' || s === 'no') return false;
      }
      return undefined;
    };

    let prevQueryOnly = 0;
    try {
      const qRow = db.prepare('PRAGMA query_only;').get();
      prevQueryOnly = Number(qRow && (qRow.query_only ?? Object.values(qRow)[0])) || 0;
    } catch {
      prevQueryOnly = 0;
    }
    db.exec('PRAGMA query_only = ON;');
    try {
      const cols = new Set(db.prepare('PRAGMA table_info(savings_ledger);').all().map((c) => c.name));
      const hasFallbackUsed = cols.has('fallback_used');
      const hasFallback = cols.has('fallback');
      const fallbackExpr =
        hasFallbackUsed && hasFallback
          ? 'COALESCE(fallback_used, fallback, 0) AS fallback_used'
          : hasFallbackUsed
            ? 'fallback_used'
            : hasFallback
              ? 'fallback AS fallback_used'
              : '0 AS fallback_used';
      const hasZdr = cols.has('zdr');
      const hasDenyDc = cols.has('deny_data_collection');
      const zdrExpr =
        hasZdr && hasDenyDc
          ? 'COALESCE(zdr, deny_data_collection) AS zdr_flag'
          : hasZdr
            ? 'zdr AS zdr_flag'
            : hasDenyDc
              ? 'deny_data_collection AS zdr_flag'
              : 'NULL AS zdr_flag';
      const hasPortable = cols.has('portable');
      const hasIsPortable = cols.has('is_portable');
      const portableExpr =
        hasPortable && hasIsPortable
          ? 'COALESCE(portable, is_portable) AS portable_flag'
          : hasPortable
            ? 'portable AS portable_flag'
            : hasIsPortable
              ? 'is_portable AS portable_flag'
              : 'NULL AS portable_flag';

      const selCols = [
        'workspace',
        'tier',
        cols.has('provider') ? 'provider' : "'' AS provider",
        cols.has('model') ? 'model' : "'' AS model",
        cols.has('task_type') ? 'task_type' : "'general' AS task_type",
        cols.has('input_tokens_est') ? 'input_tokens_est' : '0 AS input_tokens_est',
        cols.has('output_tokens_est') ? 'output_tokens_est' : '0 AS output_tokens_est',
        cols.has('cache_read_tokens') ? 'cache_read_tokens' : 'NULL AS cache_read_tokens',
        cols.has('cache_write_tokens') ? 'cache_write_tokens' : 'NULL AS cache_write_tokens',
        cols.has('actual_cost_usd') ? 'actual_cost_usd' : '0 AS actual_cost_usd',
        cols.has('estimated_cloud_cost_usd') ? 'estimated_cloud_cost_usd' : '0 AS estimated_cloud_cost_usd',
        cols.has('latency_ms') ? 'latency_ms' : 'NULL AS latency_ms',
        cols.has('status') ? 'status' : "'ok' AS status",
        cols.has('error_code') ? 'error_code' : "'' AS error_code",
        fallbackExpr,
        zdrExpr,
        portableExpr,
        'created_at',
      ].join(', ');

      const rows = db
        .prepare(
          `SELECT ${selCols} FROM savings_ledger WHERE created_at >= ? AND created_at <= ?
           ORDER BY created_at DESC, id DESC LIMIT ?`
        )
        .all(effectiveSinceIso, effectiveUntilIso, cap + 1);
      const truncated = rows.length > cap;
      const budget = getBudget();
      const privacyPolicy = getPrivacyPolicy();
      return {
        sinceIso: effectiveSinceIso,
        untilIso: effectiveUntilIso,
        nowMs,
        generatedAt: nowIso(nowMs),
        truncated,
        budget,
        privacyPolicy,
        rows: rows
          .slice(0, cap)
          .reverse()
          .map((r) => ({
            workspace: r.workspace,
            tier: r.tier,
            provider: r.provider,
            model: r.model,
            taskType: r.task_type,
            inputTokens: Number(r.input_tokens_est || 0),
            outputTokens: Number(r.output_tokens_est || 0),
            cacheReadTokens:
              r.cache_read_tokens === null || r.cache_read_tokens === undefined
                ? undefined
                : Number(r.cache_read_tokens),
            cacheWriteTokens:
              r.cache_write_tokens === null || r.cache_write_tokens === undefined
                ? undefined
                : Number(r.cache_write_tokens),
            actualCostUsd: Number(r.actual_cost_usd || 0),
            estimatedCloudCostUsd: Number(r.estimated_cloud_cost_usd || 0),
            latencyMs:
              r.latency_ms === null || r.latency_ms === undefined ? undefined : Number(r.latency_ms),
            status: r.status ?? 'ok',
            errorCode: r.error_code ?? '',
            fallbackUsed: parseLedgerFallbackFlag(r.fallback_used),
            zdr: r.zdr_flag === null || r.zdr_flag === undefined ? undefined : parseOptBool(r.zdr_flag),
            portable:
              r.portable_flag === null || r.portable_flag === undefined ? undefined : parseOptBool(r.portable_flag),
            createdAt: r.created_at,
          })),
      };
    } finally {
      if (!prevQueryOnly) {
        try {
          db.exec('PRAGMA query_only = OFF;');
        } catch {
          // Ignore when opened read-only
        }
      }
    }
  }

  /**
   * v0.8.0 — Formula-safe RFC 4180 CSV export of the savings & spend ledger.
   * `days` omitted / 0 = all time. Rows are oldest-first and capped at 100k.
   */
  function exportLedgerCsv({ days, workspace } = {}) {
    const clauses = [];
    const params = [];
    const span = Math.floor(Number(days) || 0);
    if (span > 0) {
      clauses.push('created_at >= ?');
      params.push(nowIso(now() - Math.min(3650, span) * 86400000));
    }
    const wsFilter = workspace && workspace !== 'all' ? normalizeWorkspace(workspace) : null;
    if (wsFilter) {
      clauses.push('workspace = ?');
      params.push(wsFilter);
    }
    const where = clauses.length ? `WHERE ${clauses.join(' AND ')}` : '';
    const rows = db
      .prepare(`SELECT * FROM savings_ledger ${where} ORDER BY id ASC LIMIT 100000`)
      .all(...params)
      .map(formatLedgerRow);
    return exportLedgerRowsToCsv(rows);
  }

  /* ======================================================================= */
  /* v0.6.0 — ZDR privacy guard, local cold-start policy, per-tier report     */
  /* ======================================================================= */

  function getTierReport({ days = 30, workspace } = {}) {
    return getSavingsSummary({ days, workspace, limit: 1 }).tierReport;
  }

  function getTierReportMarkdown(opts = {}) {
    return formatTierReportMarkdown(getTierReport(opts));
  }

  function getPrivacyPolicy() {
    const stored = getSetting('privacy', {});
    try {
      return normalizePrivacyPolicy(stored, DEFAULT_PRIVACY_POLICY);
    } catch {
      // Corrupt stored value: fall back to the safe default (ZDR on)
      return normalizePrivacyPolicy({}, DEFAULT_PRIVACY_POLICY);
    }
  }

  function setPrivacyPolicy(patch = {}) {
    const next = normalizePrivacyPolicy(patch, getPrivacyPolicy());
    putSetting('privacy', next);
    logEvent(
      'privacy_updated',
      'user',
      DEFAULT_WORKSPACE,
      `Zero Data Retention guard ${next.denyDataCollection ? 'ON' : 'OFF'} for ${next.zdrTiers.join(', ') || 'no'} route(s)${
        Object.keys(next.agentOverrides).length ? ` (${Object.keys(next.agentOverrides).length} per-AI override(s))` : ''
      }`,
      next
    );
    return { privacy: next };
  }

  function setAgentZdr({ agentId, denyDataCollection = null } = {}) {
    const id = normalizeAgentId(agentId);
    return setPrivacyPolicy({ agentOverrides: { [id]: denyDataCollection } });
  }

  function resolveAgentZdr({ agentId, override } = {}) {
    const row = agentId ? db.prepare('SELECT * FROM agents WHERE id = ?').get(String(agentId).trim()) : null;
    const agent = row ? formatAgent(row) : agentId ? { id: String(agentId).trim() } : null;
    return resolveDenyDataCollection({ agent, policy: getPrivacyPolicy(), override });
  }

  function getColdStartPolicy() {
    const stored = getSetting('cold_start', {});
    try {
      return normalizeColdStartPolicy(stored, DEFAULT_COLD_START_POLICY);
    } catch {
      return normalizeColdStartPolicy({}, DEFAULT_COLD_START_POLICY);
    }
  }

  /**
   * v1.1.0 — Budget alert webhook storage. The returned object contains the RAW webhook URL
   * (a secret): only src/alerts.mjs may use it. Everything user-facing goes through
   * publicAlertWebhookView() / maskWebhookUrl().
   */
  function getAlertWebhookSettings() {
    const stored = getSetting('alert_webhook', null);
    if (!stored) return { ...DEFAULT_ALERT_WEBHOOK, events: [...DEFAULT_ALERT_WEBHOOK.events] };
    try {
      return normalizeAlertWebhookConfig({}, stored);
    } catch {
      return { ...DEFAULT_ALERT_WEBHOOK, events: [...DEFAULT_ALERT_WEBHOOK.events] };
    }
  }

  function saveAlertWebhookSettings(config = {}) {
    // Re-validate (SSRF guard) even when called directly
    const next = normalizeAlertWebhookConfig({}, config);
    if (config && typeof config.url === 'string' && config.url && !next.url) {
      throw new Error('Alert webhook URL rejected by the SSRF guard');
    }
    putSetting('alert_webhook', next);
    // Never log the URL: only the masked host form
    logEvent(
      'alert_webhook_updated',
      'user',
      DEFAULT_WORKSPACE,
      `Budget alert webhook ${next.enabled ? 'ON' : 'OFF'}${next.url ? ` (${maskWebhookUrl(next.url)})` : ' (no URL)'} for ${next.events.join(', ')}, cooldown ${next.cooldownMinutes} min`,
      { enabled: next.enabled, configured: Boolean(next.url), events: next.events, cooldownMinutes: next.cooldownMinutes }
    );
    return next;
  }

  function getAlertWebhookState() {
    return getSetting('alert_webhook_state', {}) || {};
  }

  function saveAlertWebhookState(state = {}) {
    putSetting('alert_webhook_state', state && typeof state === 'object' && !Array.isArray(state) ? state : {});
  }

  function setColdStartPolicy(patch = {}) {
    const next =
      patch && patch.reset === true
        ? normalizeColdStartPolicy({}, DEFAULT_COLD_START_POLICY)
        : normalizeColdStartPolicy(
            Object.fromEntries(Object.entries(patch || {}).filter(([k]) => k !== 'reset')),
            getColdStartPolicy()
          );
    putSetting('cold_start', next);
    logEvent(
      'cold_start_updated',
      'user',
      DEFAULT_WORKSPACE,
      `Local cold-start wake-up ${next.enabled ? `ON (POST ${next.wakeEndpoint}, max 1 wake-up per request)` : 'OFF'}`,
      next
    );
    return { coldStart: next };
  }

  /* ======================================================================= */
  /* v0.9.0 — per-workspace routing / budget policy overrides                 */
  /* ======================================================================= */

  const WORKSPACE_POLICY_KEYS = ['preferLocal', 'requireZdr', 'monthlyCapUsd', 'notes'];
  const MAX_WORKSPACE_NAME = 120;
  const MAX_WORKSPACE_NOTES = 200;
  const MAX_WORKSPACE_CAP_USD = 1000000;
  // eslint-disable-next-line no-control-regex
  const CONTROL_CHARS_RE = /[\u0000-\u001f\u007f-\u009f\u2028\u2029]/;

  function defaultWorkspacePolicy(workspace) {
    return { workspace, preferLocal: false, requireZdr: true, monthlyCapUsd: null, notes: '', configured: false, createdAt: null, updatedAt: null };
  }

  /** Validates a workspace name used as a policy key (plain text, no control characters). */
  function normalizePolicyWorkspace(raw, label = 'workspace') {
    if (typeof raw !== 'string' || !raw.trim()) throw new Error(`${label} is required`);
    const ws = raw.trim();
    if (ws.length > MAX_WORKSPACE_NAME) throw new Error(`${label} must be ${MAX_WORKSPACE_NAME} characters or fewer`);
    if (CONTROL_CHARS_RE.test(ws)) throw new Error(`${label} must not contain control characters`);
    if (ws.toLowerCase() === 'all') throw new Error(`${label} "all" is reserved (it means every workspace)`);
    return ws;
  }

  /**
   * v0.9.0 — Validate a workspace policy patch. preferLocal / requireZdr are booleans,
   * monthlyCapUsd is a number >= 0 or null (null / "" = no workspace cap, 0 = no paid overflow),
   * notes is a short plain-text label. Unknown keys are reported, never stored.
   */
  function normalizeWorkspacePolicyPatch(patch, label = 'workspacePolicy') {
    if (!patch || typeof patch !== 'object' || Array.isArray(patch)) throw new Error(`${label} must be an object`);
    const clean = {};
    const ignored = [];
    for (const [k, v] of Object.entries(patch)) {
      if (v === undefined) continue;
      if (k === 'preferLocal' || k === 'requireZdr') {
        clean[k] = parseBooleanSetting(v, `${label}.${k}`);
      } else if (k === 'monthlyCapUsd') {
        if (v === null || v === '') {
          clean.monthlyCapUsd = null;
        } else {
          const n = typeof v === 'string' ? Number(v.trim()) : v;
          if (typeof n !== 'number' || !Number.isFinite(n) || n < 0 || n > MAX_WORKSPACE_CAP_USD) {
            throw new Error(`${label}.monthlyCapUsd must be null or a number between 0 and ${MAX_WORKSPACE_CAP_USD}`);
          }
          clean.monthlyCapUsd = round6(n);
        }
      } else if (k === 'notes') {
        if (v === null) {
          clean.notes = '';
          continue;
        }
        if (typeof v !== 'string') throw new Error(`${label}.notes must be a string`);
        const notes = v.trim();
        if (notes.length > MAX_WORKSPACE_NOTES) throw new Error(`${label}.notes must be ${MAX_WORKSPACE_NOTES} characters or fewer`);
        if (CONTROL_CHARS_RE.test(notes)) throw new Error(`${label}.notes must be plain text without control characters`);
        clean.notes = notes;
      } else {
        ignored.push(k);
      }
    }
    return { clean, ignored };
  }

  function formatWorkspacePolicyRow(row) {
    return {
      workspace: row.workspace,
      preferLocal: row.prefer_local === 1,
      requireZdr: row.require_zdr !== 0,
      monthlyCapUsd: row.monthly_cap_usd === null || row.monthly_cap_usd === undefined ? null : round6(row.monthly_cap_usd),
      notes: row.notes || '',
      configured: true,
      createdAt: row.created_at,
      updatedAt: row.updated_at,
    };
  }

  function listWorkspacePolicies() {
    return db.prepare('SELECT * FROM workspace_policies ORDER BY workspace ASC').all().map(formatWorkspacePolicyRow);
  }

  /** Effective policy for a workspace (stored override, or the safe defaults with configured: false). */
  function getWorkspacePolicy(workspace) {
    const ws = normalizeWorkspace(workspace);
    const row = db.prepare('SELECT * FROM workspace_policies WHERE workspace = ?').get(ws);
    return row ? formatWorkspacePolicyRow(row) : defaultWorkspacePolicy(ws);
  }

  function upsertWorkspacePolicy(policy, ts) {
    db.prepare(
      `INSERT INTO workspace_policies (workspace, prefer_local, require_zdr, monthly_cap_usd, notes, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(workspace) DO UPDATE SET
         prefer_local = excluded.prefer_local,
         require_zdr = excluded.require_zdr,
         monthly_cap_usd = excluded.monthly_cap_usd,
         notes = excluded.notes,
         updated_at = excluded.updated_at`
    ).run(
      policy.workspace,
      policy.preferLocal ? 1 : 0,
      policy.requireZdr === false ? 0 : 1,
      policy.monthlyCapUsd === null || policy.monthlyCapUsd === undefined ? null : policy.monthlyCapUsd,
      policy.notes || '',
      ts,
      ts
    );
  }

  /**
   * v0.9.0 — Create / update (or `reset: true` to remove) a workspace policy override.
   * Returns the effective policy, ignored keys, and the workspace's spend report.
   */
  function setWorkspacePolicy({ workspace, reset = false, ...patch } = {}) {
    const ws = normalizePolicyWorkspace(workspace);
    if (reset === true || reset === 'true') {
      const info = db.prepare('DELETE FROM workspace_policies WHERE workspace = ?').run(ws);
      logEvent('workspace_policy_reset', 'user', ws, `Workspace "${ws}" policy reset to defaults`, { workspace: ws });
      return { action: info.changes ? 'reset' : 'unchanged', policy: getWorkspacePolicy(ws), ignoredKeys: [], report: getWorkspaceReport(ws).workspaces[0] };
    }
    const { clean, ignored } = normalizeWorkspacePolicyPatch(patch);
    const current = getWorkspacePolicy(ws);
    const next = {
      workspace: ws,
      preferLocal: clean.preferLocal ?? current.preferLocal,
      requireZdr: clean.requireZdr ?? current.requireZdr,
      monthlyCapUsd: clean.monthlyCapUsd !== undefined ? clean.monthlyCapUsd : current.monthlyCapUsd,
      notes: clean.notes ?? current.notes,
    };
    upsertWorkspacePolicy(next, nowIso(now()));
    logEvent(
      'workspace_policy_updated',
      'user',
      ws,
      `Workspace "${ws}" policy: prefer local ${next.preferLocal ? 'ON' : 'OFF'}, ZDR ${next.requireZdr ? 'required' : 'not required'}, monthly cap ${
        next.monthlyCapUsd === null ? 'none' : `$${next.monthlyCapUsd.toFixed(2)}`
      }`,
      next
    );
    return {
      action: current.configured ? 'updated' : 'created',
      policy: getWorkspacePolicy(ws),
      ignoredKeys: ignored,
      report: getWorkspaceReport(ws).workspaces[0],
    };
  }

  function monthWindow() {
    const d = new Date(now());
    const start = new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), 1)).toISOString();
    const end = new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth() + 1, 1)).toISOString();
    return { start, end };
  }

  /** Month-to-date paid Tier 2 spend for one workspace. */
  function getWorkspaceOverflowSpend(workspace) {
    const { start } = monthWindow();
    const row = db
      .prepare(
        `SELECT COALESCE(SUM(actual_cost_usd), 0) AS spent FROM savings_ledger
         WHERE tier = 'overflow' AND workspace = ? AND created_at >= ?`
      )
      .get(normalizeWorkspace(workspace), start);
    return round6(row?.spent);
  }

  /**
   * v0.9.0 — Month-to-date (UTC calendar month) per-workspace report: call count, Tier 1/2/3 split,
   * paid overflow USD, estimated savings USD vs. Tier 3 cloud, and the workspace's own cap state.
   * Pass a workspace to get exactly that one; omit it for every workspace with ledger rows or a policy.
   */
  function getWorkspaceReport(workspace) {
    const { start, end } = monthWindow();
    const budget = getBudget();
    const only = workspace && workspace !== 'all' ? normalizeWorkspace(workspace) : null;
    const rows = db
      .prepare(
        `SELECT workspace, tier, COUNT(*) AS calls,
                COALESCE(SUM(actual_cost_usd), 0) AS cost,
                COALESCE(SUM(saved_usd), 0) AS saved
         FROM savings_ledger
         WHERE created_at >= ? AND created_at < ? ${only ? 'AND workspace = ?' : ''}
         GROUP BY workspace, tier`
      )
      .all(...(only ? [start, end, only] : [start, end]));
    const policies = new Map(listWorkspacePolicies().map((p) => [p.workspace, p]));
    const names = new Set(only ? [only] : [...policies.keys(), ...rows.map((r) => r.workspace)]);
    const emptyTier = () => ({ calls: 0, costUsd: 0, savedUsd: 0 });
    const byWs = new Map([...names].map((n) => [n, { local: emptyTier(), overflow: emptyTier(), cloud: emptyTier() }]));
    for (const r of rows) {
      const tiers = byWs.get(r.workspace);
      if (!tiers || !tiers[r.tier]) continue;
      tiers[r.tier] = { calls: Number(r.calls) || 0, costUsd: round6(r.cost), savedUsd: round6(r.saved) };
    }
    const pct = (n, total) => (total ? Math.round((n / total) * 10000) / 100 : 0);
    const alerts = [];
    const workspaces = [...byWs.entries()]
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([name, tiers]) => {
        const policy = policies.get(name) || defaultWorkspacePolicy(name);
        const calls = tiers.local.calls + tiers.overflow.calls + tiers.cloud.calls;
        const overflowSpendUsd = tiers.overflow.costUsd;
        const cap = evaluateWorkspaceCap({
          monthlyCapUsd: policy.monthlyCapUsd,
          spentMonthUsd: overflowSpendUsd,
          alertThresholdPct: budget.alertThresholdPct,
        });
        let alert = null;
        if (cap.capStatus === 'exceeded') {
          alert =
            cap.monthlyCapUsd === 0
              ? `Workspace "${name}" does not allow paid Tier 2 overflow (cap $0.00); overflow work is routed elsewhere.`
              : `Workspace "${name}" monthly cap reached: $${cap.spentMonthUsd.toFixed(4)} of $${cap.monthlyCapUsd.toFixed(2)} spent (${cap.pctUsed}%). Paid overflow is paused for this workspace.`;
        } else if (cap.capStatus === 'warning') {
          alert = `Workspace "${name}" Tier 2 spend at ${cap.pctUsed}% of its $${cap.monthlyCapUsd.toFixed(2)} monthly cap.`;
        }
        if (alert) alerts.push(alert);
        return {
          workspace: name,
          policy,
          calls,
          tiers,
          tierSplitPct: {
            local: pct(tiers.local.calls, calls),
            overflow: pct(tiers.overflow.calls, calls),
            cloud: pct(tiers.cloud.calls, calls),
          },
          overflowSpendUsd,
          totalSpendUsd: round6(tiers.local.costUsd + tiers.overflow.costUsd + tiers.cloud.costUsd),
          estimatedSavingsUsd: round6(tiers.local.savedUsd + tiers.overflow.savedUsd + tiers.cloud.savedUsd),
          monthlyCapUsd: cap.monthlyCapUsd,
          remainingUsd: cap.remainingUsd,
          pctUsed: cap.pctUsed,
          capStatus: cap.capStatus,
          capExceeded: cap.capExceeded,
          alert,
        };
      });
    const totals = workspaces.reduce(
      (acc, w) => ({
        calls: acc.calls + w.calls,
        overflowSpendUsd: round6(acc.overflowSpendUsd + w.overflowSpendUsd),
        estimatedSavingsUsd: round6(acc.estimatedSavingsUsd + w.estimatedSavingsUsd),
      }),
      { calls: 0, overflowSpendUsd: 0, estimatedSavingsUsd: 0 }
    );
    return {
      period: { label: 'month-to-date (UTC)', start, end },
      alertThresholdPct: budget.alertThresholdPct,
      workspaces,
      totals,
      workspacesOverCap: workspaces.filter((w) => w.capExceeded).map((w) => w.workspace),
      alerts,
    };
  }

  /** v0.9.0 — Runtime guard used by runRoutineCompletion before any paid Tier 2 call. */
  function checkWorkspaceOverflow({ workspace, estimatedCostUsd = 0 } = {}) {
    const policy = getWorkspacePolicy(workspace);
    const cap = evaluateWorkspaceCap({
      monthlyCapUsd: policy.monthlyCapUsd,
      spentMonthUsd: getWorkspaceOverflowSpend(policy.workspace),
      estimatedCostUsd,
      alertThresholdPct: getBudget().alertThresholdPct,
    });
    return {
      workspace: policy.workspace,
      policy,
      ...cap,
      allowed: !cap.blocksTask,
      reason: cap.blocksTask
        ? `workspace "${policy.workspace}" monthly cap reached ($${cap.spentMonthUsd.toFixed(4)} of $${cap.monthlyCapUsd.toFixed(2)})`
        : '',
    };
  }

  /** v0.9.0 — Read-only agent listing (no expiry sweep / writes), used by `agentrelay doctor`. */
  function listAgents() {
    return db.prepare('SELECT * FROM agents ORDER BY workspace ASC, id ASC').all().map(formatAgent);
  }

  /** v0.9.0 — Read-only SQLite health check for `agentrelay doctor`. */
  function checkDatabaseIntegrity() {
    const results = db.prepare('PRAGMA integrity_check').all().map((r) => String(Object.values(r)[0]));
    const journal = db.prepare('PRAGMA journal_mode').get();
    const count = (table) => Number(db.prepare(`SELECT COUNT(*) AS n FROM ${table}`).get()?.n || 0);
    return {
      ok: results.length === 1 && results[0] === 'ok',
      result: results.slice(0, 20),
      journalMode: journal ? String(Object.values(journal)[0]) : '',
      counts: {
        agents: count('agents'),
        ledgerRows: count('savings_ledger'),
        settings: count('settings'),
        workspacePolicies: count('workspace_policies'),
      },
    };
  }

  function exportConfig() {
    const counter = { count: 0 };
    const agents = db
      .prepare('SELECT * FROM agents ORDER BY workspace ASC, id ASC')
      .all()
      .map(formatAgent)
      .map((a) => ({
        id: a.id,
        name: a.name,
        provider: a.provider,
        role: a.role,
        workspace: a.workspace,
        costTier: a.costTier,
        tier: a.routingTier || '',
        resolvedTier: a.tier,
        capabilities: a.capabilities,
        endpointUrl: sanitizeUrl(a.endpointUrl, counter),
        modelId: a.modelId,
        quotaUnit: a.quotaUnit,
        ttlSeconds: a.ttlSeconds,
        inputCostPerM: a.inputCostPerM,
        outputCostPerM: a.outputCostPerM,
      }));

    const snapshot = deepRedact(
      {
        format: CONFIG_SNAPSHOT_FORMAT,
        schemaVersion: 1,
        appVersion: APP_VERSION,
        exportedAt: nowIso(now()),
        secretsRedacted: true,
        agents,
        budgets: getBudget(),
        routingRules: getRoutingRules(),
        // v0.6.0
        privacy: getPrivacyPolicy(),
        coldStart: getColdStartPolicy(),
        // v0.9.0
        workspacePolicies: listWorkspacePolicies().map(({ workspace, preferLocal, requireZdr, monthlyCapUsd, notes }) => ({
          workspace,
          preferLocal,
          requireZdr,
          monthlyCapUsd,
          notes,
        })),
      },
      counter
    );
    snapshot.redactedCount = counter.count;
    return snapshot;
  }

  const IMPORTABLE_AGENT_KEYS = new Set([
    'id',
    'name',
    'provider',
    'role',
    'workspace',
    'costTier',
    'tier',
    'resolvedTier',
    'capabilities',
    'endpointUrl',
    'modelId',
    'quotaUnit',
    'ttlSeconds',
    'inputCostPerM',
    'outputCostPerM',
  ]);

  function importConfig(input, { dryRun = false } = {}) {
    const errors = [];
    const warnings = [];
    let snapshot = input;
    if (typeof snapshot === 'string') {
      try {
        snapshot = JSON.parse(snapshot);
      } catch {
        errors.push('Snapshot is not valid JSON');
      }
    }
    if (!errors.length && (!snapshot || typeof snapshot !== 'object' || Array.isArray(snapshot))) {
      errors.push('Snapshot must be a JSON object');
    }
    if (errors.length) {
      return { ok: false, dryRun: Boolean(dryRun), applied: false, errors, warnings, plan: null };
    }

    if (snapshot.format !== undefined && snapshot.format !== CONFIG_SNAPSHOT_FORMAT) {
      errors.push(`Unsupported snapshot format "${snapshot.format}" (expected "${CONFIG_SNAPSHOT_FORMAT}")`);
    }
    const hasAgents = snapshot.agents !== undefined;
    const hasBudgets = snapshot.budgets !== undefined;
    const hasRules = snapshot.routingRules !== undefined;
    const hasPrivacy = snapshot.privacy !== undefined;
    const hasColdStart = snapshot.coldStart !== undefined;
    const hasWorkspacePolicies = snapshot.workspacePolicies !== undefined;
    if (!hasAgents && !hasBudgets && !hasRules && !hasPrivacy && !hasColdStart && !hasWorkspacePolicies) {
      errors.push('Snapshot has nothing to import (expected agents, budgets, or routingRules)');
    }
    if (hasAgents && !Array.isArray(snapshot.agents)) {
      errors.push('agents must be an array');
    }

    const agentPlan = [];
    const seenIds = new Set();
    for (const [idx, raw] of (Array.isArray(snapshot.agents) ? snapshot.agents : []).entries()) {
      const where = `agents[${idx}]`;
      if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
        errors.push(`${where} must be an object`);
        continue;
      }
      const id = typeof raw.id === 'string' ? raw.id.trim() : '';
      if (!id || id.length > 200) {
        errors.push(`${where}.id is required (1-200 chars)`);
        continue;
      }
      if (seenIds.has(id)) {
        errors.push(`${where}.id "${id}" is duplicated`);
        continue;
      }
      seenIds.add(id);

      for (const key of Object.keys(raw)) {
        if (isSecretKey(key)) warnings.push(`${where}.${key} skipped: secrets are never imported`);
        else if (!IMPORTABLE_AGENT_KEYS.has(key)) warnings.push(`${where}.${key} ignored (unknown field)`);
      }

      const clean = { id };
      if (typeof raw.name === 'string' && raw.name.trim()) clean.name = raw.name.trim().slice(0, 200);
      if (typeof raw.provider === 'string' && raw.provider.trim()) clean.provider = raw.provider.trim().slice(0, 120);
      if (typeof raw.role === 'string' && raw.role.trim()) clean.role = raw.role.trim().slice(0, 120);
      if (typeof raw.workspace === 'string' && raw.workspace.trim()) clean.workspace = normalizeWorkspace(raw.workspace);
      if (raw.costTier !== undefined) {
        if (!VALID_COST_TIERS.has(raw.costTier)) errors.push(`${where}.costTier "${raw.costTier}" is invalid`);
        else clean.costTier = raw.costTier;
      }
      if (raw.tier !== undefined) {
        try {
          clean.routingTier = normalizeRoutingTier(raw.tier);
        } catch (err) {
          errors.push(`${where}: ${err.message}`);
        }
      }
      if (raw.capabilities !== undefined) {
        if (!Array.isArray(raw.capabilities)) errors.push(`${where}.capabilities must be an array of strings`);
        else clean.capabilities = normalizeStringList(raw.capabilities);
      }
      if (typeof raw.endpointUrl === 'string') {
        if (raw.endpointUrl.includes(REDACTED)) {
          warnings.push(`${where}.endpointUrl contains redacted parts; keeping the existing address`);
        } else {
          const urlCounter = { count: 0 };
          clean.endpointUrl = sanitizeUrl(raw.endpointUrl, urlCounter);
          if (urlCounter.count) warnings.push(`${where}.endpointUrl had embedded credentials removed`);
        }
      }
      if (typeof raw.modelId === 'string') clean.modelId = raw.modelId.trim().slice(0, 200);
      if (typeof raw.quotaUnit === 'string' && raw.quotaUnit.trim()) clean.quotaUnit = raw.quotaUnit.trim().slice(0, 40);
      if (raw.ttlSeconds !== undefined) {
        const ttl = Number(raw.ttlSeconds);
        if (Number.isFinite(ttl) && ttl >= 60) clean.ttlSeconds = Math.floor(ttl);
      }
      for (const rateKey of ['inputCostPerM', 'outputCostPerM']) {
        if (raw[rateKey] === undefined) continue;
        try {
          clean[rateKey] = optionalRate(raw[rateKey], `${where}.${rateKey}`);
        } catch (err) {
          errors.push(err.message);
        }
      }

      const exists = Boolean(db.prepare('SELECT id FROM agents WHERE id = ?').get(id));
      agentPlan.push({ action: exists ? 'update' : 'create', agent: clean });
    }

    let budgetPlan = null;
    if (hasBudgets) {
      try {
        const { clean, ignored } = normalizeBudgetPatch(snapshot.budgets, 'budgets');
        for (const k of ignored) warnings.push(`budgets.${k} ignored (unknown or secret field)`);
        budgetPlan = { ...getBudget(), ...clean };
      } catch (err) {
        errors.push(err.message);
      }
    }

    let rulesPlan = null;
    if (hasRules) {
      try {
        const { clean, ignored } = sanitizeNumericPatch(snapshot.routingRules, ROUTING_RULE_KEYS, { label: 'routingRules' });
        for (const k of ignored) warnings.push(`routingRules.${k} ignored (unknown field)`);
        if (clean.charsPerToken !== undefined && clean.charsPerToken <= 0) errors.push('routingRules.charsPerToken must be greater than 0');
        if (clean.longContextChars !== undefined && clean.longContextChars < 100) errors.push('routingRules.longContextChars must be at least 100');
        rulesPlan = { ...getRoutingRules(), ...clean };
      } catch (err) {
        errors.push(err.message);
      }
    }

    let privacyPlan = null;
    if (hasPrivacy) {
      try {
        const rawPrivacy =
          snapshot.privacy && typeof snapshot.privacy === 'object' && !Array.isArray(snapshot.privacy)
            ? { ...snapshot.privacy }
            : snapshot.privacy;
        if (rawPrivacy?.agentOverrides && typeof rawPrivacy.agentOverrides === 'object') {
          rawPrivacy.agentOverrides = Object.fromEntries(
            Object.entries(rawPrivacy.agentOverrides).filter(([k, v]) => {
              if (v !== REDACTED) return true;
              warnings.push(`privacy.agentOverrides.${k} was redacted in the backup; keeping the current setting`);
              return false;
            })
          );
        }
        privacyPlan = normalizePrivacyPolicy(rawPrivacy, getPrivacyPolicy());
      } catch (err) {
        errors.push(err.message);
      }
    }

    let coldStartPlan = null;
    if (hasColdStart) {
      try {
        coldStartPlan = normalizeColdStartPolicy(snapshot.coldStart, getColdStartPolicy());
      } catch (err) {
        errors.push(err.message);
      }
    }

    // v0.9.0 — per-workspace policy overrides
    const workspacePolicyPlan = [];
    if (hasWorkspacePolicies) {
      if (!Array.isArray(snapshot.workspacePolicies)) {
        errors.push('workspacePolicies must be an array');
      } else {
        const seenWs = new Set();
        for (const [idx, raw] of snapshot.workspacePolicies.entries()) {
          const where = `workspacePolicies[${idx}]`;
          if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
            errors.push(`${where} must be an object`);
            continue;
          }
          try {
            const { workspace: rawWs, ...rest } = raw;
            const ws = normalizePolicyWorkspace(rawWs, `${where}.workspace`);
            if (seenWs.has(ws)) {
              errors.push(`${where}.workspace "${ws}" is duplicated`);
              continue;
            }
            seenWs.add(ws);
            const { clean, ignored } = normalizeWorkspacePolicyPatch(rest, where);
            for (const k of ignored) warnings.push(`${where}.${k} ignored (unknown field)`);
            const base = getWorkspacePolicy(ws);
            workspacePolicyPlan.push({
              action: base.configured ? 'update' : 'create',
              policy: {
                workspace: ws,
                preferLocal: clean.preferLocal ?? base.preferLocal,
                requireZdr: clean.requireZdr ?? base.requireZdr,
                monthlyCapUsd: clean.monthlyCapUsd !== undefined ? clean.monthlyCapUsd : base.monthlyCapUsd,
                notes: clean.notes ?? base.notes,
              },
            });
          } catch (err) {
            errors.push(err.message);
          }
        }
      }
    }

    const plan = {
      agents: agentPlan.map((p) => ({ id: p.agent.id, action: p.action, tier: p.agent.routingTier ?? null })),
      budgets: budgetPlan,
      routingRules: rulesPlan,
      privacy: privacyPlan,
      coldStart: coldStartPlan,
      workspacePolicies: workspacePolicyPlan.map((p) => ({ ...p.policy, action: p.action })),
      summary: {
        create: agentPlan.filter((p) => p.action === 'create').length,
        update: agentPlan.filter((p) => p.action === 'update').length,
      },
    };

    if (errors.length || dryRun) {
      return { ok: errors.length === 0, dryRun: Boolean(dryRun), applied: false, errors, warnings, plan };
    }

    const ts = nowIso(now());
    db.exec('BEGIN');
    try {
      for (const { action, agent: a } of agentPlan) {
        if (action === 'update') {
          const ex = db.prepare('SELECT * FROM agents WHERE id = ?').get(a.id);
          db.prepare(
            `UPDATE agents
             SET name = ?, provider = ?, role = ?, workspace = ?, cost_tier = ?, capabilities_json = ?,
                 endpoint_url = ?, model_id = ?, quota_unit = ?, ttl_seconds = ?
             WHERE id = ?`
          ).run(
            a.name ?? ex.name,
            a.provider ?? ex.provider,
            a.role ?? ex.role,
            a.workspace ?? ex.workspace,
            a.costTier ?? ex.cost_tier,
            a.capabilities !== undefined ? JSON.stringify(a.capabilities) : ex.capabilities_json,
            a.endpointUrl ?? ex.endpoint_url,
            a.modelId ?? ex.model_id,
            a.quotaUnit ?? ex.quota_unit,
            a.ttlSeconds ?? ex.ttl_seconds,
            a.id
          );
        } else {
          const unit = a.quotaUnit || (a.costTier === 'free' ? 'unlimited' : 'percent');
          db.prepare(
            `INSERT INTO agents (
               id, name, provider, role, status, current_task, workspace, checked_in_at, last_seen_at,
               ttl_seconds, quota_remaining_pct, quota_unit, cost_tier, capabilities_json, endpoint_url, model_id
             ) VALUES (?, ?, ?, ?, 'idle', 'Restored from settings backup', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
          ).run(
            a.id,
            a.name || a.id,
            a.provider || 'custom',
            a.role || 'general',
            a.workspace || DEFAULT_WORKSPACE,
            ts,
            ts,
            a.ttlSeconds || DEFAULT_AGENT_TTL_SECONDS,
            unit === 'unlimited' ? 100 : null,
            unit,
            a.costTier || 'medium',
            JSON.stringify(a.capabilities || []),
            a.endpointUrl || '',
            a.modelId || ''
          );
        }
        applyTierSettings(a.id, {
          routingTier: a.routingTier,
          inputCostPerM: a.inputCostPerM,
          outputCostPerM: a.outputCostPerM,
        });
      }
      if (budgetPlan) putSetting('budget', budgetPlan);
      if (rulesPlan) putSetting('routing_rules', rulesPlan);
      if (privacyPlan) putSetting('privacy', privacyPlan);
      if (coldStartPlan) putSetting('cold_start', coldStartPlan);
      for (const { policy } of workspacePolicyPlan) upsertWorkspacePolicy(policy, ts);
      logEvent(
        'config_imported',
        'user',
        DEFAULT_WORKSPACE,
        `Restored settings backup: ${plan.summary.create} new AI(s), ${plan.summary.update} updated${budgetPlan ? ', budget' : ''}${rulesPlan ? ', routing rules' : ''}${
          workspacePolicyPlan.length ? `, ${workspacePolicyPlan.length} workspace polic${workspacePolicyPlan.length === 1 ? 'y' : 'ies'}` : ''
        }`,
        plan.summary
      );
      db.exec('COMMIT');
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }

    return { ok: true, dryRun: false, applied: true, errors, warnings, plan };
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
    // v0.5.0
    getBudget,
    setBudget,
    getBudgetStatus,
    exportLedgerCsv,
    getRoutingRules,
    setRoutingRules,
    recommendRoute,
    // v1.0.0
    simulateRouting,
    // v1.9.0
    getRoutingSnapshot,
    logSavings,
    getSavingsSummary,
    // v1.3.0
    getLedgerRollup,
    // v1.5.0
    getLedgerPaceRows,
    getLedgerCompareRows,
    // v2.6.0
    getLedgerBenchRows,
    // v3.4.0
    getLedgerCacheAuditRows,
    // v3.5.0
    getLedgerSloRows,
    // v3.6.0
    getLedgerVendorRiskRows,
    // v3.7.0
    getLedgerExecBriefRows,
    exportConfig,
    importConfig,
    // v0.6.0
    getTierReport,
    getTierReportMarkdown,
    getPrivacyPolicy,
    setPrivacyPolicy,
    getPolicyCheckSettings,
    setAgentZdr,
    resolveAgentZdr,
    getColdStartPolicy,
    setColdStartPolicy,
    // v1.1.0 — budget alert webhook (raw URL only for src/alerts.mjs)
    getAlertWebhookSettings,
    saveAlertWebhookSettings,
    getAlertWebhookState,
    saveAlertWebhookState,
    // v0.9.0
    listWorkspacePolicies,
    getWorkspacePolicy,
    setWorkspacePolicy,
    getWorkspaceReport,
    checkWorkspaceOverflow,
    checkDatabaseIntegrity,
    listAgents,
  };
}
