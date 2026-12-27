import readline from 'node:readline';
import { APP_VERSION } from './hub.mjs';
import { MAX_WAKE_ATTEMPTS } from './providers.mjs';
import { verifyConfigSnapshot } from './snapshot.mjs';
import { ALERT_EVENTS, configureAlertWebhook, dispatchBudgetAlert, getAlertStatus } from './alerts.mjs';
import { DEFAULT_FAILOVER_SCENARIOS, verifyFailoverChain } from './failover.mjs';
import { REPORT_MAX_DAYS, REPORT_MIN_DAYS, buildExecutiveReport, formatReportCsv, formatReportText } from './report.mjs';

/** v0.7.0 tools whose arguments are strictly validated against their inputSchema. */
const STRICT_TOOL_NAMES = new Set([
  'get_savings_report',
  'configure_zdr',
  'configure_cold_start',
  'get_budget_status',
  'configure_budget',
  'get_workspace_report',
  'configure_workspace_policy',
  'simulate_routing',
  'verify_config_snapshot',
  'verify_failover_chain',
  'configure_alert_webhook',
  'get_alert_status',
  'get_executive_report',
]);

export const MCP_TOOLS = [
  {
    name: 'agent_check_in',
    description:
      'Register or update this AI agent on the shared AgentRelay hub. Always call this at the start of a session to see what other agents are doing, which scopes are claimed, and what work needs peer review.',
    inputSchema: {
      type: 'object',
      properties: {
        agentId: { type: 'string', description: 'Unique identifier for this agent session (e.g. claude-backend, cursor-ui).' },
        name: { type: 'string', description: 'Human-friendly display name.' },
        provider: { type: 'string', description: 'Tool/model provider (e.g. claude-code, cursor, antigravity, codex, lm-studio).' },
        role: { type: 'string', description: 'Agent specialty (e.g. backend, frontend, reviewer, qa, general).' },
        status: { type: 'string', enum: ['active', 'idle', 'blocked', 'offline'] },
        currentTask: { type: 'string', description: 'Short description of what this agent is currently working on.' },
        workspace: { type: 'string', description: 'Project or repository name (defaults to "default").' },
        ttlSeconds: { type: 'number', description: 'Seconds before session auto-expires if inactive (default 1800).' },
        quotaRemainingPct: { type: 'number', description: 'Remaining usage percentage (0-100) for quota-aware task routing.' },
        quotaUsed: { type: 'number', description: 'Optional raw usage consumed (paired with quotaLimit).' },
        quotaLimit: { type: 'number', description: 'Optional raw usage limit (paired with quotaUsed).' },
        quotaUnit: { type: 'string', description: 'Unit such as percent, requests, tokens, credits, or unlimited.' },
        quotaResetsAt: { type: 'string', description: 'Optional ISO timestamp when quota resets.' },
        costTier: { type: 'string', enum: ['free', 'low', 'medium', 'high'], description: 'Relative model/subscription cost tier.' },
        capabilities: { type: 'array', items: { type: 'string' }, description: 'Skills/specialties for smart routing (e.g. backend, tests, docs).' },
      },
      required: ['agentId'],
    },
  },
  {
    name: 'report_usage',
    description:
      'Report or update this agent\'s remaining usage/quota so other agents and the router know how much headroom is left and can redistribute work before hitting rate limits.',
    inputSchema: {
      type: 'object',
      properties: {
        agentId: { type: 'string' },
        quotaRemainingPct: { type: 'number', description: 'Remaining usage percentage (0-100).' },
        quotaUsed: { type: 'number' },
        quotaLimit: { type: 'number' },
        quotaUnit: { type: 'string', description: 'percent, requests, tokens, credits, or unlimited.' },
        quotaResetsAt: { type: 'string', description: 'ISO timestamp when quota resets.' },
        costTier: { type: 'string', enum: ['free', 'low', 'medium', 'high'] },
        capabilities: { type: 'array', items: { type: 'string' } },
        workspace: { type: 'string' },
      },
      required: ['agentId'],
    },
  },
  {
    name: 'report_rate_limit',
    description:
      'Report that this agent hit HTTP 429 or exhausted its quota window. Marks the agent blocked at 0% remaining, records its reset time, and automatically rebalances its unfinished tasks to teammates with remaining headroom.',
    inputSchema: {
      type: 'object',
      properties: {
        agentId: { type: 'string' },
        resetsAt: { type: 'string', description: 'Optional ISO timestamp when the rate limit resets.' },
        retryAfterSeconds: { type: 'number', description: 'Seconds until reset if resetsAt is omitted (default 3600).' },
        reason: { type: 'string', description: 'Short explanation (e.g. "HTTP 429 RESOURCE_EXHAUSTED").' },
        workspace: { type: 'string' },
        autoRebalance: { type: 'boolean', description: 'Automatically offload unfinished tasks to teammates (default true).' },
      },
      required: ['agentId'],
    },
  },
  {
    name: 'create_task',
    description:
      'Add a workflow task to the shared queue for quota-aware distribution across active agents. Optionally specify dependsOn task/work IDs so the task waits and automatically unlocks (baton-passing) when prerequisites complete or pass peer review.',
    inputSchema: {
      type: 'object',
      properties: {
        title: { type: 'string' },
        description: { type: 'string' },
        requiredRole: { type: 'string', description: 'Preferred agent role (e.g. backend, frontend, reviewer, docs).' },
        requiredCapabilities: { type: 'array', items: { type: 'string' } },
        scopes: { type: 'array', items: { type: 'string' }, description: 'File paths/globs this task will touch.' },
        estimatedUsagePct: { type: 'number', description: 'Estimated quota usage percentage (defaults by complexity).' },
        complexity: { type: 'string', enum: ['light', 'medium', 'heavy'] },
        priority: { type: 'string', enum: ['low', 'normal', 'high', 'urgent'] },
        roundNumber: { type: 'number', description: 'Iteration round (1 = initial build, 2+ = fix pass with effort step-down).' },
        dependsOn: { type: 'array', items: { type: 'string' }, description: 'Prerequisite task IDs (tsk_...) or work item IDs (wrk_...) that must finish/approve before unlocking.' },
        requiresApproval: { type: 'boolean', description: 'When true, prerequisite tasks must also have an approved peer review.' },
        workspace: { type: 'string' },
        createdBy: { type: 'string' },
      },
      required: ['title'],
    },
  },
  {
    name: 'distribute_workflow',
    description:
      'Automatically assign queued tasks to the best available agents based on remaining quota headroom, role/capability fit, cost tier, and scope locks.',
    inputSchema: {
      type: 'object',
      properties: {
        workspace: { type: 'string' },
        reservePct: { type: 'number', description: 'Minimum quota buffer to preserve on each agent (default 10%).' },
        autoClaim: { type: 'boolean', description: 'Automatically claim task scopes for assigned agents (default true).' },
      },
    },
  },
  {
    name: 'rebalance_agent_tasks',
    description:
      'Offload unfinished tasks from a low-quota agent (or all agents below 15% quota) and redistribute them to teammates with more remaining usage.',
    inputSchema: {
      type: 'object',
      properties: {
        fromAgentId: { type: 'string', description: 'Optional specific agent to offload from; omit to rebalance all low-quota agents.' },
        workspace: { type: 'string' },
        reservePct: { type: 'number' },
        autoClaim: { type: 'boolean' },
      },
    },
  },
  {
    name: 'update_task',
    description: 'Update a workflow task status (queued, assigned, in_progress, done, blocked).',
    inputSchema: {
      type: 'object',
      properties: {
        taskId: { type: 'string' },
        status: { type: 'string', enum: ['queued', 'assigned', 'in_progress', 'done', 'blocked'] },
        assignedAgentId: { type: 'string' },
      },
      required: ['taskId'],
    },
  },
  {
    name: 'agent_check_out',
    description: 'Mark this agent offline and release any active scope claims so other agents can work freely.',
    inputSchema: {
      type: 'object',
      properties: {
        agentId: { type: 'string' },
        releaseClaims: { type: 'boolean', description: 'Release all active scope claims (default true).' },
        note: { type: 'string', description: 'Optional sign-off note.' },
      },
      required: ['agentId'],
    },
  },
  {
    name: 'claim_scope',
    description:
      'Claim one or more file paths, globs (e.g. src/auth/**), or logical scopes (e.g. task:billing) before editing. Prevents overlap by blocking if another agent already holds a conflicting scope.',
    inputSchema: {
      type: 'object',
      properties: {
        agentId: { type: 'string' },
        scope: { type: 'string', description: 'Single file path, directory, glob, or task:scope.' },
        scopes: { type: 'array', items: { type: 'string' }, description: 'Multiple scopes to claim together.' },
        reason: { type: 'string', description: 'Why this agent needs these files/scopes.' },
        workspace: { type: 'string' },
        ttlSeconds: { type: 'number', description: 'Lease duration in seconds (default 1800).' },
        force: { type: 'boolean', description: 'Override existing conflicts (default false; avoid unless explicitly coordinated).' },
      },
      required: ['agentId'],
    },
  },
  {
    name: 'release_scope',
    description: 'Release a previously claimed scope by claimId, by scope string, or all claims for an agent.',
    inputSchema: {
      type: 'object',
      properties: {
        claimId: { type: 'string' },
        agentId: { type: 'string' },
        scope: { type: 'string' },
        workspace: { type: 'string' },
        releaseAll: { type: 'boolean' },
      },
    },
  },
  {
    name: 'check_conflicts',
    description: 'Dry-run check to see if any other agent currently holds an overlapping scope before starting work.',
    inputSchema: {
      type: 'object',
      properties: {
        agentId: { type: 'string' },
        scope: { type: 'string' },
        scopes: { type: 'array', items: { type: 'string' } },
        workspace: { type: 'string' },
      },
    },
  },
  {
    name: 'submit_work',
    description:
      'Log a completed task/handoff with summary, touched files, verification checks run, and open questions. Queues the item for another agent to peer-review so nothing gets missed.',
    inputSchema: {
      type: 'object',
      properties: {
        agentId: { type: 'string' },
        title: { type: 'string' },
        summary: { type: 'string' },
        files: { type: 'array', items: { type: 'string' } },
        checksRun: { type: 'string', description: 'Tests, builds, or manual checks performed.' },
        openQuestions: { type: 'string', description: 'Edge cases, uncertainties, or follow-up items.' },
        gitDir: { type: 'string', description: 'Optional repository path to auto-capture branch, commit, diff stat, and unified diff patch.' },
        gitBranch: { type: 'string' },
        gitCommit: { type: 'string' },
        gitDiffStat: { type: 'string' },
        gitDiffPatch: { type: 'string' },
        taskId: { type: 'string', description: 'Optional workflow task ID (tsk_...) linked to this handoff for automatic baton-passing on approval.' },
        needsReview: { type: 'boolean', description: 'Queue for cross-agent peer review (default true).' },
        maxReviewRounds: { type: 'number', description: 'Cap automated peer-review rounds before escalating to human (default 3).' },
        workspace: { type: 'string' },
        releaseClaims: { type: 'boolean', description: 'Auto-release active claims in this workspace (default true).' },
      },
      required: ['agentId', 'title', 'summary'],
    },
  },
  {
    name: 'list_review_queue',
    description:
      'List work items awaiting peer review or needing fixes. Pass excludeAgentId to find other agents\' work you can verify.',
    inputSchema: {
      type: 'object',
      properties: {
        workspace: { type: 'string' },
        status: { type: 'string', enum: ['pending_review', 'changes_requested', 'approved', 'completed'] },
        excludeAgentId: { type: 'string', description: 'Exclude items authored by this agent.' },
        limit: { type: 'number' },
      },
    },
  },
  {
    name: 'submit_review',
    description:
      'Peer-review another agent\'s completed work item. Self-approval is blocked so a second agent always verifies the work and flags anything missed.',
    inputSchema: {
      type: 'object',
      properties: {
        workItemId: { type: 'string' },
        reviewerAgentId: { type: 'string' },
        verdict: { type: 'string', enum: ['approved', 'changes_requested', 'comment'] },
        notes: { type: 'string', description: 'Review findings and verification details.' },
        missingItems: {
          type: 'array',
          items: { type: 'string' },
          description: 'Specific gaps, edge cases, or missed requirements to fix.',
        },
        checks: {
          type: 'array',
          items: {
            type: 'object',
            properties: {
              check: { type: 'string' },
              status: { type: 'string', enum: ['ok', 'fix'] },
              detail: { type: 'string' },
            },
            required: ['check', 'status'],
          },
          description: 'Optional structured per-check rubric grades (ok/fix).',
        },
        humanOverride: {
          type: 'boolean',
          description: 'Allow resolving a capped needs_human escalation.',
        },
      },
      required: ['workItemId', 'reviewerAgentId', 'verdict', 'notes'],
    },
  },
  {
    name: 'export_review_markdown',
    description: 'Generate a round-by-round review.md Markdown audit report (with SHIP/FIX verdict, rubric table, and checklist) for a handoff.',
    inputSchema: {
      type: 'object',
      properties: {
        workItemId: { type: 'string' },
      },
      required: ['workItemId'],
    },
  },
  {
    name: 'post_message',
    description:
      'Leave a persistent handoff note or @mention in the shared agent inbox so other agents (even across future sessions) see updates, API contracts, or follow-up answers.',
    inputSchema: {
      type: 'object',
      properties: {
        fromAgentId: { type: 'string' },
        to: { type: 'string', description: 'Recipient agentId, role:<name>, or "all" (default "all").' },
        subject: { type: 'string' },
        body: { type: 'string' },
        relatedId: { type: 'string', description: 'Optional linked task (tsk_...) or handoff (wrk_...) ID.' },
        workspace: { type: 'string' },
      },
      required: ['body'],
    },
  },
  {
    name: 'read_inbox',
    description: 'Read persistent inbox notes and @mentions for a workspace or specific agent/role.',
    inputSchema: {
      type: 'object',
      properties: {
        workspace: { type: 'string' },
        forAgentId: { type: 'string' },
        role: { type: 'string' },
        unreadOnly: { type: 'boolean' },
        limit: { type: 'number' },
      },
    },
  },
  {
    name: 'ack_messages',
    description: 'Mark inbox messages as read by this agent.',
    inputSchema: {
      type: 'object',
      properties: {
        agentId: { type: 'string' },
        messageIds: { type: 'array', items: { type: 'string' } },
        workspace: { type: 'string' },
      },
      required: ['agentId'],
    },
  },
  {
    name: 'relay_log_savings',
    description:
      'Log a routed AI run to the 3-Tier savings ledger (Tier 1 local, Tier 2 low-cost overflow, Tier 3 primary cloud). Computes actual cost and dollars saved versus running it on primary cloud, and returns the Tier 2 budget status.',
    inputSchema: {
      type: 'object',
      properties: {
        tier: { type: 'string', enum: ['local', 'overflow', 'cloud'], description: 'Tier that handled the run (inferred from agentId when omitted).' },
        provider: { type: 'string', description: 'Provider/model that ran it (e.g. lm-studio, openrouter/qwen, claude-code).' },
        agentId: { type: 'string', description: 'Optional AgentRelay agent ID (uses its tier and $/1M rates).' },
        taskType: { type: 'string', description: 'routine, long_context, deep_review, or interactive_coding.' },
        inputTokensEst: { type: 'number' },
        outputTokensEst: { type: 'number' },
        inputChars: { type: 'number', description: 'Alternative to inputTokensEst (estimated at ~4 chars/token).' },
        outputChars: { type: 'number' },
        actualCostUsd: { type: 'number', description: 'Exact cost if known (otherwise estimated from rates).' },
        estimatedCloudCostUsd: { type: 'number', description: 'Override the primary-cloud cost estimate.' },
        workspace: { type: 'string' },
        notes: { type: 'string' },
        model: { type: 'string', description: 'Model that served the request (e.g. qwen3.5-9b) for the cost & latency comparator.' },
        latencyMs: { type: 'number', description: 'End-to-end latency in milliseconds (0..86400000).' },
        status: { type: 'string', enum: ['ok', 'error'], description: 'Request outcome (default ok).' },
        fallback: { type: 'boolean', description: 'True when this request was served by a fallback tier.' },
      },
    },
  },
  {
    name: 'relay_savings_summary',
    description:
      'Get 3-Tier savings & spend totals by tier, recent ledger entries, and Tier 2 overflow budget status (daily/monthly caps). Optionally pass a task description to also get a Tier 1/2/3 routing recommendation.',
    inputSchema: {
      type: 'object',
      properties: {
        days: { type: 'number', description: 'Look-back window in days (default 30).' },
        workspace: { type: 'string' },
        limit: { type: 'number', description: 'Recent entries to include (default 20).' },
        recommendFor: {
          type: 'object',
          description: 'Optional task to route: { title, description, inputChars, taskType, complexity, interactive }.',
        },
      },
    },
  },
  {
    name: 'get_savings_report',
    description:
      'Get the per-tier cost & savings analytics report (local_free / low_cost_overflow / primary_cloud): requests, tokens, actual spend, primary-cloud baseline cost, and net $ and % savings per tier plus totals. Returns JSON (default) or a ready-to-paste Markdown table.',
    inputSchema: {
      type: 'object',
      properties: {
        format: { type: 'string', enum: ['json', 'markdown'], description: 'Output format (default "json").' },
        days: { type: 'number', minimum: 1, maximum: 3650, description: 'Look-back window in days (default 30).' },
        workspace: { type: 'string', maxLength: 200, description: 'Optional workspace filter (default: all workspaces).' },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'configure_zdr',
    description:
      'Inspect or change the OpenRouter Zero Data Retention guard (provider.data_collection = "deny"). Call with no arguments to read the current policy. Without agentId, denyDataCollection toggles the guard globally; with agentId it sets a per-AI override (clearAgentOverride: true removes it). zdrTiers always sets which routing tiers are ZDR-marked. Returns the resulting policy.',
    inputSchema: {
      type: 'object',
      properties: {
        denyDataCollection: {
          type: 'boolean',
          description: 'true = send provider.data_collection "deny" (ZDR on); false = turn the guard off. Global unless agentId is given.',
        },
        zdrTiers: {
          type: 'array',
          items: { type: 'string', enum: ['local', 'overflow', 'cloud'] },
          maxItems: 3,
          description: 'Routing tiers that are ZDR-marked (default ["overflow"]; OpenRouter profiles are always ZDR-marked).',
        },
        agentId: { type: 'string', minLength: 1, maxLength: 200, description: 'Apply denyDataCollection / clearAgentOverride to this AI only.' },
        clearAgentOverride: { type: 'boolean', description: 'Remove the per-AI override for agentId so it follows the global policy again.' },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'configure_cold_start',
    description:
      'Inspect or update the LM Studio HTTP 400 cold-start policy: on an "unloaded model" 400, send exactly ONE wake-up request to a path on the same local server, then retry the original completion ONCE. Call with no arguments to read the current policy. Full URLs / other hosts are rejected for wakeEndpoint.',
    inputSchema: {
      type: 'object',
      properties: {
        enabled: { type: 'boolean', description: 'Turn the single wake-up retry on or off.' },
        wakeEndpoint: {
          type: 'string',
          minLength: 1,
          maxLength: 200,
          description: 'Path on the local AI server to POST the wake-up to (e.g. "/v1/responses" or "/api/v0/load"). Must start with "/"; full URLs are rejected.',
        },
        wakePayload: { type: 'object', description: 'JSON body for the wake-up request (the model id is added automatically).' },
        wakeTimeoutMs: { type: 'integer', minimum: 1000, maximum: 600000, description: 'Wake-up timeout in milliseconds.' },
        statuses: {
          type: 'array',
          items: { type: 'integer', minimum: 400, maximum: 599 },
          minItems: 1,
          maxItems: 20,
          description: 'HTTP statuses that may indicate a cold model (default [400]).',
        },
        patterns: {
          type: 'array',
          items: { type: 'string', maxLength: 200 },
          maxItems: 20,
          description: 'Case-insensitive regular expressions matched against the error body.',
        },
        matchEmptyBody: { type: 'boolean', description: 'Treat a bare status with an empty body as a cold start (default true).' },
        reset: { type: 'boolean', description: 'Restore the default policy (cannot be combined with other fields).' },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'get_budget_status',
    description:
      'Get real-time Tier 2 overflow spend versus the daily and monthly USD budgets from the savings ledger: status ("ok" | "warning" | "exceeded"), exact USD spent, remaining USD and % used per cap, the soft alert threshold, and whether paid overflow is paused or auto-downgraded to free local Tier 1.',
    inputSchema: {
      type: 'object',
      properties: {},
      additionalProperties: false,
    },
  },
  {
    name: 'configure_budget',
    description:
      'Inspect or update the Tier 2 budget guardrails: daily / monthly USD caps (0 = no cap), the soft alert threshold %, and autoDowngradeToLocal (when a cap is hit, route overflow work to free local Tier 1 instead of paid cloud). Call with no arguments to read the current settings. Returns the resulting budget status.',
    inputSchema: {
      type: 'object',
      properties: {
        dailyCapUsd: { type: 'number', minimum: 0, maximum: 100000, description: 'Daily Tier 2 spend cap in USD (0 = no daily cap).' },
        monthlyCapUsd: { type: 'number', minimum: 0, maximum: 1000000, description: 'Monthly Tier 2 spend cap in USD (0 = no monthly cap).' },
        alertThresholdPct: { type: 'number', minimum: 1, maximum: 100, description: 'Soft alert threshold: status becomes "warning" at this % of a cap (default 80).' },
        autoDowngradeToLocal: { type: 'boolean', description: 'When a cap is exceeded, route overflow work to free local Tier 1 instead of Tier 3 cloud.' },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'get_workspace_report',
    description:
      'Month-to-date per-workspace spend & policy report from the savings ledger: call count, Tier 1/2/3 split, paid Tier 2 overflow USD, estimated savings USD vs. Tier 3 cloud, and whether the workspace hit its own monthlyCapUsd. Omit workspace to list every workspace.',
    inputSchema: {
      type: 'object',
      properties: {
        workspace: { type: 'string', minLength: 1, maxLength: 120, description: 'Only report this workspace (default: all).' },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'configure_workspace_policy',
    description:
      'Inspect or set a per-workspace routing / budget policy override: preferLocal (keep heavy self-contained work on free local Tier 1), requireZdr (paid Tier 2 calls must send provider.data_collection = "deny"; default true), monthlyCapUsd (workspace Tier 2 cap in USD; null = no cap, 0 = no paid overflow) and a short plain-text notes label. Call with no arguments to list all policies, with only workspace to inspect one, or with reset: true to remove an override.',
    inputSchema: {
      type: 'object',
      properties: {
        workspace: { type: 'string', minLength: 1, maxLength: 120, description: 'Workspace name the policy applies to.' },
        preferLocal: { type: 'boolean', description: 'Prefer free local Tier 1 for long-context / deep-review work in this workspace.' },
        requireZdr: { type: 'boolean', description: 'Require Zero Data Retention (data_collection: "deny") on paid Tier 2 calls (default true).' },
        monthlyCapUsd: { type: ['number', 'null'], minimum: 0, maximum: 1000000, description: 'Workspace monthly Tier 2 cap in USD (null = no cap, 0 = no paid overflow).' },
        notes: { type: 'string', maxLength: 200, description: 'Short plain-text label, e.g. "Client A — billable".' },
        reset: { type: 'boolean', description: 'Remove this workspace override and return to defaults.' },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'simulate_routing',
    description:
      'Dry-run the 3-tier router for a hypothetical task WITHOUT side effects (no ledger rows, no settings, no network). Explains which tier (1 local / 2 OpenRouter overflow / 3 primary cloud), model, ZDR policy (provider.data_collection), workspace override and budget / auto-downgrade rule would apply, with estimated cost vs. the cloud baseline and human-readable reasons[].',
    inputSchema: {
      type: 'object',
      properties: {
        workspace: { type: 'string', maxLength: 120, description: 'Workspace whose policy override should apply (default: global rules).' },
        taskType: {
          type: 'string',
          enum: ['auto', 'bulk', 'routine', 'long_context', 'review', 'deep_review', 'coding', 'interactive_coding'],
          description: 'bulk | review | coding (or canonical router types); auto classifies from title + size.',
        },
        title: { type: 'string', maxLength: 500, description: 'Optional task title used for auto classification.' },
        inputChars: { type: 'integer', minimum: 0, maximum: 100000000, description: 'Input size in characters (default 2000).' },
        estimatedOutputTokens: { type: 'integer', minimum: 1, maximum: 1000000, description: 'Expected output tokens (default: routing rule).' },
        localHealthy: { type: 'boolean', description: 'Assume the local Tier 1 AI is healthy (default true).' },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'verify_config_snapshot',
    description:
      'Verify an AgentRelay v1 config snapshot (from `agentrelay snapshot export` or GET /api/snapshot/export): schemaVersion, SHA-256 integrity digest, absence of secrets (API keys / passwords / bearer tokens), SSRF-safe local endpoints, and a dry-run validation of every setting. Read-only: never restores or writes anything.',
    inputSchema: {
      type: 'object',
      properties: {
        snapshot: { type: ['object', 'string'], description: 'The snapshot JSON object, or its JSON text.' },
      },
      required: ['snapshot'],
      additionalProperties: false,
    },
  },
  // v1.1.0
  {
    name: 'verify_failover_chain',
    description:
      'Verify the 3-tier failover cascade offline: Tier 1 local healthy, Tier 1 cold-start HTTP 400 wake-up (exactly one wake-up + one retry), Tier 1 down -> Tier 2 OpenRouter with ZDR provider.data_collection = "deny", Tier 2 monthly budget exceeded with autoDowngradeToLocal, Tier 2 down -> Tier 3 primary cloud, and interactive coding always Tier 3. Uses the real routing / completion code against an in-memory mock: zero network calls and zero database writes. Returns { ok, passed, total, scenarios[] }.',
    inputSchema: {
      type: 'object',
      properties: {
        scenarios: {
          type: 'array',
          maxItems: 50,
          items: { type: 'string', enum: DEFAULT_FAILOVER_SCENARIOS.map((s) => s.id) },
          description: 'Optional subset of built-in scenario ids (default: all).',
        },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'configure_alert_webhook',
    description:
      'Configure the optional budget alert webhook (fires on Tier 2 budget "warning" / "exceeded"). The URL must be https:// (http://127.0.0.1 or http://localhost only for local testing); cloud metadata (169.254.0.0/16, metadata.google.internal), 0.0.0.0/8, fe80::/10 and user:pass@ credentials are rejected. The stored URL is a secret and is only ever returned masked. Call with no arguments to inspect.',
    inputSchema: {
      type: 'object',
      properties: {
        enabled: { type: 'boolean' },
        url: { type: ['string', 'null'], maxLength: 2048, description: 'Webhook URL; empty string or null removes it (and disables alerts).' },
        events: { type: 'array', minItems: 1, maxItems: 2, items: { type: 'string', enum: [...ALERT_EVENTS] } },
        cooldownMinutes: { type: 'integer', minimum: 0, maximum: 10080 },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'get_alert_status',
    description:
      'Show the budget alert webhook status: enabled, masked URL, subscribed events, cooldown, current budget status, whether an alert would fire, and the last delivery result (never the raw URL).',
    inputSchema: { type: 'object', properties: {}, additionalProperties: false },
  },
  // v1.3.0
  {
    name: 'get_executive_report',
    description:
      'Executive multi-workspace savings & routing summary for the last N days: total tasks routed, Tier 1 free local / Tier 2 low-cost overflow / Tier 3 cloud share (%), paid overflow USD, estimated cloud baseline USD, net USD saved, cost-reduction %, budget health, the alert webhook (masked: scheme://host/*** only) and a per-workspace breakdown sorted by net USD saved. Read-only.',
    inputSchema: {
      type: 'object',
      properties: {
        days: { type: 'integer', minimum: REPORT_MIN_DAYS, maximum: REPORT_MAX_DAYS, description: 'Window in days (1-365, default 30).' },
        format: { type: 'string', enum: ['json', 'text', 'csv'], description: 'json (default) | text (Markdown summary) | csv (formula-safe RFC 4180).' },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'get_coordination_board',
    description:
      'Get the full live coordination snapshot: active agents, claimed scopes, work handoffs, attention items (pending reviews & missed items), and recent activity.',
    inputSchema: {
      type: 'object',
      properties: {
        workspace: { type: 'string' },
        includeOffline: { type: 'boolean' },
      },
    },
  },
];

/* ------------------------------------------------------------------------- */
/* v0.7.0 — minimal JSON-schema argument validation (zero dependencies)       */
/* ------------------------------------------------------------------------- */

function jsonType(value) {
  if (value === null) return 'null';
  if (Array.isArray(value)) return 'array';
  return typeof value;
}

function checkSchemaValue(label, spec = {}, value) {
  const allowed = Array.isArray(spec.type) ? spec.type : spec.type ? [spec.type] : [];
  const actual = jsonType(value);
  const typeOk =
    !allowed.length ||
    allowed.some((t) => {
      if (t === 'integer') return actual === 'number' && Number.isInteger(value);
      if (t === 'number') return actual === 'number' && Number.isFinite(value);
      return t === actual;
    });
  if (!typeOk) throw new Error(`${label} must be of type ${allowed.join(' | ')}`);

  if (Array.isArray(spec.enum) && !spec.enum.includes(value)) {
    throw new Error(`${label} must be one of: ${spec.enum.join(', ')}`);
  }
  if (actual === 'number') {
    if (spec.minimum !== undefined && value < spec.minimum) throw new Error(`${label} must be >= ${spec.minimum}`);
    if (spec.maximum !== undefined && value > spec.maximum) throw new Error(`${label} must be <= ${spec.maximum}`);
  }
  if (actual === 'string') {
    if (spec.minLength !== undefined && value.trim().length < spec.minLength) throw new Error(`${label} must not be empty`);
    if (spec.maxLength !== undefined && value.length > spec.maxLength) {
      throw new Error(`${label} must be ${spec.maxLength} characters or fewer`);
    }
  }
  if (actual === 'array') {
    if (spec.minItems !== undefined && value.length < spec.minItems) throw new Error(`${label} must have at least ${spec.minItems} item(s)`);
    if (spec.maxItems !== undefined && value.length > spec.maxItems) throw new Error(`${label} must have at most ${spec.maxItems} item(s)`);
    if (spec.items) value.forEach((item, i) => checkSchemaValue(`${label}[${i}]`, spec.items, item));
  }
}

/** Validates tool arguments against a tool's inputSchema; throws a descriptive Error on failure. */
export function validateToolArguments(tool, args) {
  const schema = tool?.inputSchema || {};
  const name = tool?.name || 'tool';
  if (jsonType(args) !== 'object') throw new Error(`${name}: arguments must be an object`);
  const props = schema.properties || {};
  if (schema.additionalProperties === false) {
    const unknown = Object.keys(args).filter((k) => !Object.prototype.hasOwnProperty.call(props, k));
    if (unknown.length) {
      throw new Error(`${name}: unknown argument(s): ${unknown.join(', ')} (allowed: ${Object.keys(props).join(', ')})`);
    }
  }
  for (const key of schema.required || []) {
    if (args[key] === undefined) throw new Error(`${name}: ${key} is required`);
  }
  for (const [key, value] of Object.entries(args)) {
    if (value === undefined || !props[key]) continue;
    checkSchemaValue(`${name}.${key}`, props[key], value);
  }
  return true;
}

const TOOLS_BY_NAME = new Map(MCP_TOOLS.map((t) => [t.name, t]));

/* ------------------------------------------------------------------------- */
/* v0.7.0 — privacy, cold-start & savings tool handlers                       */
/* ------------------------------------------------------------------------- */

function runGetSavingsReport(hub, args) {
  const format = args.format || 'json';
  const opts = { days: args.days ?? 30, workspace: args.workspace || undefined };
  if (format === 'markdown') {
    return { text: hub.getTierReportMarkdown(opts) };
  }
  return { result: hub.getTierReport(opts) };
}

function describeZdr(privacy) {
  return {
    field: 'provider.data_collection',
    value: privacy.denyDataCollection ? 'deny' : 'allow',
    summary: `Zero Data Retention guard ${privacy.denyDataCollection ? 'ON' : 'OFF'} for ${
      privacy.zdrTiers.length ? privacy.zdrTiers.join(', ') : 'no'
    } tier(s); OpenRouter profiles are always ZDR-marked`,
  };
}

function runConfigureZdr(hub, args) {
  const agentId = typeof args.agentId === 'string' ? args.agentId.trim() : '';
  if (args.clearAgentOverride === true && !agentId) {
    throw new Error('configure_zdr: clearAgentOverride requires agentId');
  }
  if (args.clearAgentOverride === true && args.denyDataCollection !== undefined) {
    throw new Error('configure_zdr: pass either denyDataCollection or clearAgentOverride for an AI, not both');
  }

  const changes = [];
  const globalPatch = {};
  if (args.zdrTiers !== undefined) globalPatch.zdrTiers = args.zdrTiers;
  if (!agentId && args.denyDataCollection !== undefined) globalPatch.denyDataCollection = args.denyDataCollection;
  if (Object.keys(globalPatch).length) {
    hub.setPrivacyPolicy(globalPatch);
    changes.push(...Object.keys(globalPatch).map((k) => `global.${k}`));
  }

  if (agentId && args.denyDataCollection !== undefined) {
    hub.setAgentZdr({ agentId, denyDataCollection: args.denyDataCollection });
    changes.push(`agentOverrides.${agentId}`);
  } else if (agentId && args.clearAgentOverride === true) {
    hub.setAgentZdr({ agentId, denyDataCollection: null });
    changes.push(`agentOverrides.${agentId} (cleared)`);
  }

  const privacy = hub.getPrivacyPolicy();
  const out = {
    action: changes.length ? 'updated' : 'inspect',
    changes,
    privacy,
    guard: describeZdr(privacy),
  };
  if (agentId) out.agent = { agentId, ...hub.resolveAgentZdr({ agentId }) };
  return out;
}

function runConfigureColdStart(hub, args) {
  const keys = Object.keys(args).filter((k) => args[k] !== undefined);
  if (args.reset === true && keys.some((k) => k !== 'reset')) {
    throw new Error('configure_cold_start: reset cannot be combined with other fields');
  }
  if (typeof args.wakeEndpoint === 'string') {
    const ep = args.wakeEndpoint.trim();
    if (/^[a-z][a-z0-9+.-]*:/i.test(ep) || ep.startsWith('//') || !ep.startsWith('/')) {
      throw new Error(
        'configure_cold_start: wakeEndpoint must be a path on the local AI server (e.g. "/v1/responses"); full URLs and other hosts are rejected'
      );
    }
  }
  const patch =
    args.reset === true ? { reset: true } : Object.fromEntries(keys.filter((k) => k !== 'reset').map((k) => [k, args[k]]));
  const changed = Object.keys(patch).length > 0;
  if (changed) hub.setColdStartPolicy(patch);
  const coldStart = hub.getColdStartPolicy();
  return {
    action: changed ? (args.reset === true ? 'reset' : 'updated') : 'inspect',
    changes: Object.keys(patch),
    coldStart,
    maxWakeAttempts: MAX_WAKE_ATTEMPTS,
    summary: coldStart.enabled
      ? `Cold-start wake-up ON: on HTTP ${coldStart.statuses.join('/')} "model not loaded", POST ${coldStart.wakeEndpoint} once, then retry once`
      : 'Cold-start wake-up OFF: local HTTP 400s fail over directly',
  };
}

/* ------------------------------------------------------------------------- */
/* v0.8.0 — budget guardrail tool handlers                                    */
/* ------------------------------------------------------------------------- */

function summarizeBudget(status) {
  const keys = [
    'status',
    'dailyCapUsd',
    'monthlyCapUsd',
    'alertThresholdPct',
    'autoDowngradeToLocal',
    'spentTodayUsd',
    'spentMonthUsd',
    'remainingTodayUsd',
    'remainingMonthUsd',
    'pctUsedToday',
    'pctUsedMonth',
    'daily',
    'monthly',
    'overflowPaused',
    'downgradedToLocal',
    'fallbackTier',
    'overflowConfigured',
    'alerts',
    'message',
    'workspaceAlerts',
    'workspacesOverCap',
  ];
  return Object.fromEntries(keys.map((k) => [k, status[k]]));
}

function runConfigureBudget(hub, args) {
  const patch = Object.fromEntries(Object.entries(args).filter(([, v]) => v !== undefined));
  const changes = Object.keys(patch);
  if (changes.length) hub.setBudget(patch);
  return { action: changes.length ? 'updated' : 'inspect', changes, budget: summarizeBudget(hub.getBudgetStatus()) };
}

/* ------------------------------------------------------------------------- */
/* v0.9.0 — per-workspace policy tool handlers                                */
/* ------------------------------------------------------------------------- */

function runConfigureWorkspacePolicy(hub, args) {
  const patch = Object.fromEntries(Object.entries(args).filter(([, v]) => v !== undefined));
  const { workspace, ...changes } = patch;
  if (workspace === undefined) {
    if (Object.keys(changes).length) throw new Error('configure_workspace_policy: workspace is required to change a policy');
    return { action: 'list', policies: hub.listWorkspacePolicies() };
  }
  if (!Object.keys(changes).length) {
    return { action: 'inspect', policy: hub.getWorkspacePolicy(workspace), report: hub.getWorkspaceReport(workspace).workspaces[0] };
  }
  const result = hub.setWorkspacePolicy({ workspace, ...changes });
  return { ...result, changes: Object.keys(changes) };
}

export function handleMcpRequest(hub, req) {
  const { id, method, params = {} } = req;

  // Notifications have no id and expect no reply
  if (id === undefined || id === null) {
    return null;
  }

  const ok = (result) => ({ jsonrpc: '2.0', id, result });
  const fail = (code, message) => ({ jsonrpc: '2.0', id, error: { code, message } });

  try {
    switch (method) {
      case 'initialize':
        return ok({
          protocolVersion: params.protocolVersion || '2024-11-05',
          capabilities: {
            tools: {},
            resources: {},
          },
          serverInfo: {
            name: 'agentrelay',
            version: APP_VERSION,
          },
        });

      case 'ping':
        return ok({});

      case 'tools/list':
        return ok({ tools: MCP_TOOLS });

      case 'tools/call': {
        const name = params.name;
        const args = params.arguments || {};
        let result;
        let isError = false;

        if (STRICT_TOOL_NAMES.has(name)) {
          validateToolArguments(TOOLS_BY_NAME.get(name), args);
        }

        switch (name) {
          case 'agent_check_in':
            result = hub.checkIn(args);
            break;
          case 'report_usage':
            result = hub.reportUsage(args);
            break;
          case 'report_rate_limit':
            result = hub.reportRateLimit(args);
            break;
          case 'create_task':
            result = hub.createTask(args);
            break;
          case 'distribute_workflow':
            result = hub.distributeTasks(args);
            break;
          case 'rebalance_agent_tasks':
            result = hub.rebalanceTasks(args);
            break;
          case 'update_task':
            result = hub.updateTask(args);
            break;
          case 'agent_check_out':
            result = hub.checkOut(args);
            break;
          case 'claim_scope':
            result = hub.claimScope(args);
            isError = Boolean(result.conflict);
            break;
          case 'release_scope':
            result = hub.releaseScope(args);
            break;
          case 'check_conflicts':
            result = hub.checkConflicts(args);
            break;
          case 'submit_work':
            result = hub.submitWork(args);
            break;
          case 'list_review_queue':
            result = { workItems: hub.listWork(args) };
            break;
          case 'submit_review':
            result = hub.submitReview(args);
            break;
          case 'export_review_markdown':
            result = hub.exportReviewMarkdown(args.workItemId);
            break;
          case 'post_message':
            result = hub.postMessage(args);
            break;
          case 'read_inbox':
            result = { messages: hub.listMessages(args) };
            break;
          case 'ack_messages':
            result = hub.markMessagesRead(args);
            break;
          case 'get_coordination_board':
            result = hub.getBoard(args);
            break;
          case 'relay_log_savings':
            result = hub.logSavings(args);
            // v1.1.0 — fire-and-forget budget alert (no-op unless a webhook is enabled)
            dispatchBudgetAlert(hub, { appVersion: APP_VERSION }).catch(() => {});
            break;
          case 'relay_savings_summary': {
            const { recommendFor, ...summaryArgs } = args;
            result = hub.getSavingsSummary(summaryArgs);
            if (recommendFor && typeof recommendFor === 'object') {
              const rec = hub.recommendRoute({ workspace: summaryArgs.workspace, ...recommendFor });
              result.recommendation = { ...rec, agent: rec.agent ? { id: rec.agent.id, name: rec.agent.name, tier: rec.agent.tier } : null };
            }
            break;
          }
          case 'get_savings_report': {
            const report = runGetSavingsReport(hub, args);
            if (report.text !== undefined) {
              return ok({ content: [{ type: 'text', text: report.text }], isError: false });
            }
            result = report.result;
            break;
          }
          case 'configure_zdr':
            result = runConfigureZdr(hub, args);
            break;
          case 'configure_cold_start':
            result = runConfigureColdStart(hub, args);
            break;
          case 'get_budget_status':
            result = summarizeBudget(hub.getBudgetStatus());
            break;
          case 'configure_budget':
            result = runConfigureBudget(hub, args);
            break;
          case 'get_workspace_report':
            result = hub.getWorkspaceReport(args.workspace);
            break;
          case 'configure_workspace_policy':
            result = runConfigureWorkspacePolicy(hub, args);
            break;
          // v1.0.0
          case 'simulate_routing':
            result = hub.simulateRouting(args);
            break;
          case 'verify_config_snapshot':
            result = verifyConfigSnapshot(args.snapshot, { hub });
            isError = !result.ok;
            break;
          // v1.1.0
          case 'verify_failover_chain':
            // Async (mocked fetch inside); the stdio loop awaits Promise responses
            return verifyFailoverChain(args.scenarios).then(
              (report) => ok({ content: [{ type: 'text', text: JSON.stringify(report, null, 2) }], isError: !report.ok }),
              (err) => ok({ content: [{ type: 'text', text: JSON.stringify({ error: err.message }, null, 2) }], isError: true })
            );
          case 'configure_alert_webhook': {
            const patch = Object.fromEntries(Object.entries(args).filter(([, v]) => v !== undefined));
            result = Object.keys(patch).length
              ? { ...configureAlertWebhook(hub, patch), action: 'updated' }
              : { ok: true, action: 'inspect', webhook: getAlertStatus(hub).webhook, changes: [] };
            break;
          }
          case 'get_alert_status':
            result = getAlertStatus(hub);
            break;
          // v1.3.0
          case 'get_executive_report': {
            const report = buildExecutiveReport(hub, { days: args.days });
            if (args.format === 'text' || args.format === 'csv') {
              const text = args.format === 'csv' ? formatReportCsv(report) : formatReportText(report);
              return ok({ content: [{ type: 'text', text }], isError: false });
            }
            result = report;
            break;
          }
          default:
            return fail(-32601, `Unknown tool: ${name}`);
        }

        return ok({
          content: [{ type: 'text', text: JSON.stringify(result, null, 2) }],
          isError,
        });
      }

      case 'resources/list':
        return ok({
          resources: [
            {
              uri: 'agentrelay://board',
              name: 'AgentRelay Coordination Board',
              description: 'Live JSON snapshot of active agents, scope claims, pending peer reviews, and activity.',
              mimeType: 'application/json',
            },
          ],
        });

      case 'resources/read': {
        const uri = String(params.uri || '');
        if (!uri.startsWith('agentrelay://board')) {
          return fail(-32602, `Unsupported resource URI: ${uri}`);
        }
        const suffix = uri.slice('agentrelay://board'.length).replace(/^\/+/, '');
        const board = hub.getBoard({ workspace: suffix || undefined });
        return ok({
          contents: [
            {
              uri,
              mimeType: 'application/json',
              text: JSON.stringify(board, null, 2),
            },
          ],
        });
      }

      default:
        return fail(-32601, `Method not found: ${method}`);
    }
  } catch (err) {
    if (method === 'tools/call') {
      return ok({
        content: [{ type: 'text', text: JSON.stringify({ error: err.message }, null, 2) }],
        isError: true,
      });
    }
    return fail(-32000, err.message || 'Internal error');
  }
}

export function startMcpServer({ hub, input = process.stdin, output = process.stdout }) {
  const rl = readline.createInterface({ input, crlfDelay: Infinity });

  rl.on('line', (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    let message;
    try {
      message = JSON.parse(trimmed);
    } catch {
      output.write(
        `${JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } })}\n`
      );
      return;
    }

    const response = handleMcpRequest(hub, message);
    if (response && typeof response.then === 'function') {
      // v1.1.0 — async tools (verify_failover_chain) resolve to a JSON-RPC response
      response.then((r) => {
        if (r) output.write(`${JSON.stringify(r)}\n`);
      });
    } else if (response) {
      output.write(`${JSON.stringify(response)}\n`);
    }
  });

  return {
    close: () => rl.close(),
  };
}
