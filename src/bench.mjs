/**
 * v2.6.0 — Routing Policy Benchmark & Misroute-Cost Evaluator
 * (zero external dependencies, zero network calls, 100% read-only).
 *
 * Evaluates AgentRelay's real `classifyTaskForTier` / `recommendTier` routing engine against:
 *   1. Built-in deterministic Golden Benchmark Suite (`source: 'golden'`, default) —
 *      24 realistic, labeled prompts spanning all 3 tiers:
 *        - 8 Tier 1 free local      (bulk summary, CSV transform, short email draft, log cleanup)
 *        - 8 Tier 2 low-cost overflow (>15k char solicitation PDF, FAR/DFARS/NMR audit, trade-off review, log diff)
 *        - 8 Tier 3 primary cloud   (interactive tool loop, multi-file refactor, browser/MCP orchestration, verification)
 *   2. Historical Ledger Replay Audit (`source: 'ledger'`) —
 *      replays real historical ledger rows (read-only SQLite `{ readOnly: true }` +
 *      `PRAGMA query_only = ON`, bounded <= 250,000 rows, lookback 1..90 days) comparing
 *      actual historical tier assignments against optimal policy tiers to quantify exact
 *      Misroute Cost Leakage (USD) and Savings Capture Rate (%).
 *
 * Supports optional A/B threshold overrides (`localMaxChars`, `overflowMinChars`,
 * `localMaxOutputTokens`) with automatic invariant enforcement (`localMaxChars <= overflowMinChars`).
 *
 * Computes:
 *   - Overall Routing Accuracy (%) & Benchmark Grade (`PASS` >= 90%, `WARN` 75-89.9%, `FAIL` < 75%)
 *   - Per-tier Precision / Recall / F1 (`local`, `overflow`, `cloud`) + Macro F1 (%)
 *   - 3x3 Confusion Matrix (expected x predicted)
 *   - Misroute Cost Leakage (USD), Optimal vs Actual Spend (USD), and Savings Capture Rate (%)
 *   - Routing Engine Latency p50 / p95 / avg (µs)
 *   - Renderers: `formatBenchText()`, `formatBenchJson()`, `formatBenchMarkdown()`, and
 *     Standalone Airgapped Dark-Mode Executive SVG HTML Report `formatBenchHtml()` with exact
 *     SHA-256 `<meta>` CSP, inline SVG Per-Tier F1 & 3x3 Confusion Matrix charts, zero external URLs.
 */
import crypto from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { scrubSecrets } from './audit.mjs';
import { escHtml } from './report-html.mjs';
import {
  DEFAULT_BUDGET,
  DEFAULT_ROUTING_RULES,
  VALID_TASK_TYPES,
  classifyTaskForTier,
  estimateTokensFromChars,
  recommendTier,
} from './router.mjs';

export const BENCH_FORMAT = 'agentrelay-routing-bench';
export const BENCH_SCHEMA_VERSION = 1;
export const BENCH_MIN_DAYS = 1;
export const BENCH_MAX_DAYS = 90;
export const BENCH_DEFAULT_DAYS = 30;
export const BENCH_MAX_ROWS = 250_000;
export const BENCH_MAX_WORKSPACE_LENGTH = 128;

export const BENCH_SOURCES = Object.freeze(['golden', 'ledger']);
export const BENCH_DEFAULT_SOURCE = 'golden';
export const BENCH_GRADES = Object.freeze(['PASS', 'WARN', 'FAIL']);
export const BENCH_TIERS = Object.freeze(['local', 'overflow', 'cloud']);
export const BENCH_QUERY_PARAMS = Object.freeze([
  'source',
  'days',
  'workspace',
  'localMaxChars',
  'overflowMinChars',
  'localMaxOutputTokens',
]);

export const BENCH_MIN_CHARS = 100;
export const BENCH_MAX_CHARS = 1_000_000;
export const BENCH_MIN_OUTPUT_TOKENS = 32;
export const BENCH_MAX_OUTPUT_TOKENS = 100_000;

export const BENCH_DEFAULT_LOCAL_MAX_CHARS = 12_000;
export const BENCH_DEFAULT_OVERFLOW_MIN_CHARS = DEFAULT_ROUTING_RULES.longContextChars; // 15_000
export const BENCH_DEFAULT_LOCAL_MAX_OUTPUT_TOKENS = 250;

const DAY = 86_400_000;
const MAX_ENTRY_COST_USD = 1e9;
const MAX_TOTAL_COST_USD = MAX_ENTRY_COST_USD * BENCH_MAX_ROWS;
const MAX_ENTRY_TOKENS = 1e12;
const MAX_LATENCY_US = 60_000_000; // 60 seconds in microseconds
const MAX_CASE_PREVIEW_ROWS = 50;

const DEFAULT_PRICING = Object.freeze({
  overflowInputPerM: DEFAULT_BUDGET.overflowInputPerM,
  overflowOutputPerM: DEFAULT_BUDGET.overflowOutputPerM,
  cloudInputPerM: DEFAULT_BUDGET.cloudInputPerM,
  cloudOutputPerM: DEFAULT_BUDGET.cloudOutputPerM,
});

const VIRTUAL_POOL = Object.freeze([
  Object.freeze({
    id: 'bench-local',
    provider: 'lm-studio',
    status: 'active',
    tier: 'local',
    costTier: 'free',
    quotaUnit: 'unlimited',
    quotaRemainingPct: 100,
    quotaHealth: 'unlimited',
  }),
  Object.freeze({
    id: 'bench-overflow',
    provider: 'openrouter',
    status: 'active',
    tier: 'overflow',
    costTier: 'low',
    quotaUnit: 'percent',
    quotaRemainingPct: 100,
    quotaHealth: 'healthy',
  }),
  Object.freeze({
    id: 'bench-cloud',
    provider: 'cloud-primary',
    status: 'active',
    tier: 'cloud',
    costTier: 'high',
    quotaUnit: 'percent',
    quotaRemainingPct: 100,
    quotaHealth: 'healthy',
  }),
]);

const GRADE_ADVICE = Object.assign(Object.create(null), {
  PASS: 'Routing policy meets >= 90% accuracy with minimal misroute cost leakage.',
  WARN: 'Routing policy is between 75% and 89.9% accuracy; tune threshold bounds to recover leaked cloud/overflow spend.',
  FAIL: 'Routing policy fell below 75% accuracy; inspect confusion matrix and threshold overrides before deployment.',
});

const TIER_DISPLAY = Object.assign(Object.create(null), {
  local: 'Tier 1 Local',
  overflow: 'Tier 2 Overflow',
  cloud: 'Tier 3 Cloud',
});

// eslint-disable-next-line no-control-regex
const ANSI_CSI_RE = /\u001b\[[0-?]*[ -/]*[@-~]/g;
// eslint-disable-next-line no-control-regex
const ANSI_OSC_RE = /\u001b\][^\u0007\u001b]*(?:\u0007|\u001b\\)/g;
// eslint-disable-next-line no-control-regex
const CONTROL_CHARS_RE = /[\u0000-\u001f\u007f-\u009f\u2028\u2029]/;
// eslint-disable-next-line no-control-regex
const CONTROL_CHARS_GLOBAL_RE = /[\u0000-\u001f\u007f-\u009f\u2028\u2029]/g;

const stripAnsiAndControl = (s) =>
  String(s ?? '')
    .replace(ANSI_OSC_RE, '')
    .replace(ANSI_CSI_RE, '')
    .replace(CONTROL_CHARS_GLOBAL_RE, '');

const cleanSecretSafe = (s) => scrubSecrets(stripAnsiAndControl(scrubSecrets(String(s ?? ''))));

const sanitizeLabel = (s, maxLen = BENCH_MAX_WORKSPACE_LENGTH, fallback = 'default') => {
  // Scrub secrets -> strip ANSI/control chars -> re-scrub secrets BEFORE truncation
  const cleaned = cleanSecretSafe(String(s ?? '').trim())
    .slice(0, maxLen)
    .trim();
  return cleaned || fallback;
};

const finiteNum = (n) => {
  const v = Number(n);
  return Number.isFinite(v) ? v : 0;
};
const safeNonNeg = (v, max = Infinity) => {
  const n = Number(v);
  if (!Number.isFinite(n) || n <= 0) return 0;
  return Number.isFinite(max) ? Math.min(n, max) : n;
};
const round6 = (n) => {
  const v = finiteNum(n);
  const scaled = v * 1e6;
  return Number.isFinite(scaled) ? Math.round(scaled) / 1e6 : 0;
};
const round2 = (n) => {
  const v = finiteNum(n);
  const scaled = v * 100;
  return Number.isFinite(scaled) ? Math.round(scaled) / 100 : 0;
};
const pct = (part, whole) =>
  Number.isFinite(part) && Number.isFinite(whole) && whole > 0 ? round2((part / whole) * 100) : 0;
const cmpStr = (a, b) => (a < b ? -1 : a > b ? 1 : 0);
const badRequest = (message) => Object.assign(new Error(message), { statusCode: 400 });
const isBlank = (v) => v === undefined || v === null || v === '' || v === true;

/* ------------------------------------------------------------------------- */
/* Built-in Deterministic Golden Benchmark Suite (24 labeled prompts)        */
/*   8 Tier 1 free local | 8 Tier 2 low-cost overflow | 8 Tier 3 cloud       */
/* ------------------------------------------------------------------------- */

export const BENCH_GOLDEN_SUITE = Object.freeze(
  [
    // 8 Tier 1 Free Local (bulk summary, CSV transform, short email draft, log cleanup)
    {
      id: 'L01',
      category: 'bulk_summary',
      title: 'Summarize 12 daily support ticket notes into concise bullets',
      description: 'Produce a short status summary from routine support tickets.',
      inputChars: 2400,
      outputTokensEst: 180,
      expectedTier: 'local',
    },
    {
      id: 'L02',
      category: 'csv_transform',
      title: 'Normalize vendor shipment CSV columns to UTF-8 header format',
      description: 'Map date strings and currency fields into clean tabular CSV rows.',
      inputChars: 3800,
      outputTokensEst: 220,
      expectedTier: 'local',
    },
    {
      id: 'L03',
      category: 'email_draft',
      title: 'Draft brief follow-up email confirming sample delivery window',
      description: 'Short polite customer confirmation template under 150 words.',
      inputChars: 950,
      outputTokensEst: 160,
      expectedTier: 'local',
    },
    {
      id: 'L04',
      category: 'log_cleanup',
      title: 'Extract error timestamps and HTTP codes from short worker log snippet',
      description: 'Parse 40 lines of plain text logs into a clean timestamp list.',
      inputChars: 4200,
      outputTokensEst: 190,
      expectedTier: 'local',
    },
    {
      id: 'L05',
      category: 'bulk_summary',
      title: 'Condense morning standup notes into five action items',
      description: 'Short digest of owner names and due dates from plain text.',
      inputChars: 3100,
      outputTokensEst: 140,
      expectedTier: 'local',
    },
    {
      id: 'L06',
      category: 'csv_transform',
      title: 'Convert invoice line items JSON snippet into normalized CSV rows',
      description: 'Extract SKU, quantity, and unit price columns for spreadsheet paste.',
      inputChars: 5600,
      outputTokensEst: 210,
      expectedTier: 'local',
    },
    {
      id: 'L07',
      category: 'email_draft',
      title: 'Write boilerplate onboarding checklist outline for new contractor',
      description: 'Simple checklist template with standard headings.',
      inputChars: 1400,
      outputTokensEst: 175,
      expectedTier: 'local',
    },
    {
      id: 'L08',
      category: 'log_cleanup',
      title: 'Classify 20 short support subjects into billing, shipping, or account tags',
      description: 'Batch tag assignment for short one-line strings.',
      inputChars: 2900,
      outputTokensEst: 200,
      expectedTier: 'local',
    },

    // 8 Tier 2 Low-Cost Overflow (>15k char docs, deep FAR/NMR compliance audit, trade-off review, log diff)
    {
      id: 'O01',
      category: 'long_context',
      title: 'Extract CLIN schedule from 42-page SAM.gov solicitation PDF text',
      description: 'Parse full federal RFQ document exceeding 45k characters into structured line items.',
      inputChars: 48_000,
      outputTokensEst: 900,
      expectedTier: 'overflow',
    },
    {
      id: 'O02',
      category: 'deep_review',
      title: 'DFARS and Nonmanufacturer Rule compliance audit for federal RFQ',
      description: 'Deep self-contained compliance check for small-business set-aside eligibility and waivers.',
      inputChars: 11_200,
      outputTokensEst: 850,
      expectedTier: 'overflow',
    },
    {
      id: 'O03',
      category: 'deep_review',
      title: 'Second opinion review of queue vs workflow trade-offs',
      description: 'Evaluate durability, idempotency, and cost trade-offs for background processing.',
      inputChars: 6800,
      outputTokensEst: 750,
      expectedTier: 'overflow',
    },
    {
      id: 'O04',
      category: 'long_context',
      title: 'Compare 24-hour staging vs production service log dump',
      description: 'Combined raw log dump exceeding 28k characters to surface new warning clusters.',
      inputChars: 28_500,
      outputTokensEst: 640,
      expectedTier: 'overflow',
    },
    {
      id: 'O05',
      category: 'long_context',
      title: 'Summarize 36k-char quarterly vendor negotiation transcript',
      description: 'Long multi-speaker transcript requiring full-document synthesis.',
      inputChars: 36_400,
      outputTokensEst: 780,
      expectedTier: 'overflow',
    },
    {
      id: 'O06',
      category: 'deep_review',
      title: 'Evaluate authentication middleware threat model and security critique',
      description: 'Self-contained adversarial review of session cookie and CSRF controls.',
      inputChars: 9400,
      outputTokensEst: 820,
      expectedTier: 'overflow',
    },
    {
      id: 'O07',
      category: 'long_context',
      title: 'Cross-check 22k-char OpenAPI v2 and v3 schema documents',
      description: 'Identify breaking field renames across two full API specification dumps.',
      inputChars: 22_400,
      outputTokensEst: 680,
      expectedTier: 'overflow',
    },
    {
      id: 'O08',
      category: 'deep_review',
      title: 'Compliance audit of BAA/TAA domestic sourcing clauses in DLA solicitation',
      description: 'Assess domestic end-product exceptions and packaging clauses in defense procurement.',
      inputChars: 18_600,
      outputTokensEst: 920,
      expectedTier: 'overflow',
    },

    // 8 Tier 3 Primary Cloud (interactive tool loop, multi-file refactor, browser/MCP orchestration, verification)
    {
      id: 'C01',
      category: 'interactive_tool',
      title: 'Run iterative edit-and-test tool loop across billing module',
      description: 'Interactive terminal and test runner cycle fixing failing assertions step by step.',
      inputChars: 4200,
      outputTokensEst: 1100,
      interactive: true,
      expectedTier: 'cloud',
    },
    {
      id: 'C02',
      category: 'multi_file_refactor',
      title: 'Refactor multi-file SQLite repository layer with atomic commits',
      description: 'Coordinate edits across db.mjs, hub.mjs, and server.mjs while preserving schema compatibility.',
      inputChars: 6400,
      outputTokensEst: 1400,
      expectedTier: 'cloud',
    },
    {
      id: 'C03',
      category: 'mcp_orchestration',
      title: 'Orchestrate live browser and MCP workflow end-to-end check',
      description: 'Drive live Chrome UI clicks, inspect CSP events, and verify API responses interactively.',
      inputChars: 3900,
      outputTokensEst: 950,
      interactive: true,
      expectedTier: 'cloud',
    },
    {
      id: 'C04',
      category: 'final_verification',
      title: 'Implement feature across backend and UI with live verification',
      description: 'Interactive multi-tool synthesis, test execution, and final release validation.',
      inputChars: 5100,
      outputTokensEst: 1200,
      interactive: true,
      expectedTier: 'cloud',
    },
    {
      id: 'C05',
      category: 'multi_file_refactor',
      title: 'Debug race condition and fix the bug in SSE event broadcaster',
      description: 'Trace concurrent socket lifecycle bugs across server and client scripts.',
      inputChars: 4800,
      outputTokensEst: 1050,
      expectedTier: 'cloud',
    },
    {
      id: 'C06',
      category: 'multi_file_refactor',
      title: 'Migrate session storage schema across codebase with zero downtime',
      description: 'Multi-file expand/contract migration with rollback tests.',
      inputChars: 7200,
      outputTokensEst: 1350,
      expectedTier: 'cloud',
    },
    {
      id: 'C07',
      category: 'mcp_orchestration',
      title: 'Integrate OAuth MCP connector across server routes and dashboard controls',
      description: 'Live tool-driven integration across REST handlers and frontend state.',
      inputChars: 5800,
      outputTokensEst: 1250,
      interactive: true,
      expectedTier: 'cloud',
    },
    {
      id: 'C08',
      category: 'final_verification',
      title: 'Build the feature for streaming agent handoffs across codebase',
      description: 'Heavy end-to-end implementation, test harness creation, and live smoke checks.',
      inputChars: 6100,
      outputTokensEst: 1500,
      complexity: 'heavy',
      expectedTier: 'cloud',
    },
  ].map((c) => Object.freeze(c))
);

/* ------------------------------------------------------------------------- */
/* Strict option & query validation                                          */
/* ------------------------------------------------------------------------- */

function parseSource(value) {
  if (isBlank(value)) return BENCH_DEFAULT_SOURCE;
  const s = String(value).trim().toLowerCase();
  if (!BENCH_SOURCES.includes(s)) {
    throw badRequest(`source must be one of: ${BENCH_SOURCES.join(', ')}`);
  }
  return s;
}

function parseDays(value) {
  if (isBlank(value)) return BENCH_DEFAULT_DAYS;
  const n = typeof value === 'number' ? value : /^\s*-?\d+\s*$/.test(String(value)) ? Number(value) : NaN;
  if (!Number.isInteger(n) || n < BENCH_MIN_DAYS || n > BENCH_MAX_DAYS) {
    throw badRequest(`days must be a whole number between ${BENCH_MIN_DAYS} and ${BENCH_MAX_DAYS}`);
  }
  return n;
}

function parseWorkspace(value) {
  if (isBlank(value)) return null;
  if (typeof value !== 'string') throw badRequest('workspace must be a string');
  if (value.length > BENCH_MAX_WORKSPACE_LENGTH || CONTROL_CHARS_RE.test(value)) {
    throw badRequest(`workspace must be at most ${BENCH_MAX_WORKSPACE_LENGTH} printable characters`);
  }
  const w = value.trim();
  if (!w || w.toLowerCase() === 'all') return null;
  return w;
}

function parseBoundedInt(value, name, min, max) {
  if (isBlank(value)) return null;
  const str = typeof value === 'number' ? String(value) : String(value).trim();
  if (!/^-?\d+$/.test(str)) {
    throw badRequest(`${name} must be a whole number between ${min} and ${max}`);
  }
  const n = Number(str);
  if (!Number.isInteger(n) || n < min || n > max) {
    throw badRequest(`${name} must be a whole number between ${min} and ${max}`);
  }
  return n;
}

/**
 * Validate & normalize benchmark options.
 * Enforces `localMaxChars <= overflowMinChars` when both overrides are provided.
 * Throws Error with `statusCode: 400` on invalid/inverted input.
 */
export function normalizeBenchOptions({
  source,
  days,
  workspace,
  localMaxChars,
  overflowMinChars,
  localMaxOutputTokens,
} = {}) {
  const parsedLocalMaxChars = parseBoundedInt(localMaxChars, 'localMaxChars', BENCH_MIN_CHARS, BENCH_MAX_CHARS);
  const parsedOverflowMinChars = parseBoundedInt(
    overflowMinChars,
    'overflowMinChars',
    BENCH_MIN_CHARS,
    BENCH_MAX_CHARS
  );
  const parsedLocalMaxOutputTokens = parseBoundedInt(
    localMaxOutputTokens,
    'localMaxOutputTokens',
    BENCH_MIN_OUTPUT_TOKENS,
    BENCH_MAX_OUTPUT_TOKENS
  );

  if (
    parsedLocalMaxChars !== null &&
    parsedOverflowMinChars !== null &&
    parsedLocalMaxChars > parsedOverflowMinChars
  ) {
    throw badRequest('localMaxChars must not exceed overflowMinChars');
  }

  return {
    source: parseSource(source),
    days: parseDays(days),
    workspace: parseWorkspace(workspace),
    localMaxChars: parsedLocalMaxChars,
    overflowMinChars: parsedOverflowMinChars,
    localMaxOutputTokens: parsedLocalMaxOutputTokens,
  };
}

/**
 * Validate URLSearchParams for GET /api/bench.
 * Strict allowlist: unknown, repeated, blank, inverted, or out-of-bounds params throw 400
 * without echoing untrusted input.
 */
export function parseBenchQuery(searchParams) {
  const raw = Object.create(null);
  for (const name of new Set(searchParams.keys())) {
    if (!BENCH_QUERY_PARAMS.includes(name)) {
      throw badRequest(`unknown query parameter (allowed: ${BENCH_QUERY_PARAMS.join(', ')})`);
    }
    if (searchParams.getAll(name).length > 1) {
      throw badRequest(`${name} may only be given once`);
    }
    const val = searchParams.get(name);
    if (name !== 'workspace' && (val === null || !String(val).trim())) {
      throw badRequest(`${name} must not be blank`);
    }
    raw[name] = val;
  }
  return normalizeBenchOptions(raw);
}

/* ------------------------------------------------------------------------- */
/* Pricing, policy resolution & real routing classifier                      */
/* ------------------------------------------------------------------------- */

function resolvePricing(pricing) {
  const p = pricing || {};
  return {
    overflowInputPerM: safeNonNeg(p.overflowInputPerM ?? DEFAULT_PRICING.overflowInputPerM, 10_000),
    overflowOutputPerM: safeNonNeg(p.overflowOutputPerM ?? DEFAULT_PRICING.overflowOutputPerM, 10_000),
    cloudInputPerM: safeNonNeg(p.cloudInputPerM ?? DEFAULT_PRICING.cloudInputPerM, 10_000),
    cloudOutputPerM: safeNonNeg(p.cloudOutputPerM ?? DEFAULT_PRICING.cloudOutputPerM, 10_000),
  };
}

function tokenCostUsd(tier, inputTokens, outputTokens, pricing) {
  if (tier === 'local') return 0;
  const inM = safeNonNeg(inputTokens, MAX_ENTRY_TOKENS) / 1e6;
  const outM = safeNonNeg(outputTokens, MAX_ENTRY_TOKENS) / 1e6;
  const raw =
    tier === 'overflow'
      ? inM * pricing.overflowInputPerM + outM * pricing.overflowOutputPerM
      : inM * pricing.cloudInputPerM + outM * pricing.cloudOutputPerM;
  return safeNonNeg(raw, MAX_ENTRY_COST_USD);
}

function resolveEffectivePolicy(routingRules, overrides) {
  const rr = routingRules && typeof routingRules === 'object' ? routingRules : {};
  const rawLongCtx = Number(rr.longContextChars);
  const baseOverflowMinChars =
    Number.isFinite(rawLongCtx) && rawLongCtx >= BENCH_MIN_CHARS && rawLongCtx <= BENCH_MAX_CHARS
      ? Math.round(rawLongCtx)
      : BENCH_DEFAULT_OVERFLOW_MIN_CHARS;

  const rawLocalMaxChars = Number(rr.localMaxChars);
  const baseLocalMaxChars =
    Number.isFinite(rawLocalMaxChars) && rawLocalMaxChars >= BENCH_MIN_CHARS && rawLocalMaxChars <= BENCH_MAX_CHARS
      ? Math.round(rawLocalMaxChars)
      : Math.min(baseOverflowMinChars, BENCH_DEFAULT_LOCAL_MAX_CHARS);

  const rawLocalOut = Number(rr.localMaxOutputTokens);
  const baseLocalMaxOutputTokens =
    Number.isFinite(rawLocalOut) && rawLocalOut >= BENCH_MIN_OUTPUT_TOKENS && rawLocalOut <= BENCH_MAX_OUTPUT_TOKENS
      ? Math.round(rawLocalOut)
      : BENCH_DEFAULT_LOCAL_MAX_OUTPUT_TOKENS;

  const rawCpt = Number(rr.charsPerToken);
  const charsPerToken =
    Number.isFinite(rawCpt) && rawCpt >= 1 && rawCpt <= 16 ? rawCpt : DEFAULT_ROUTING_RULES.charsPerToken;

  const hasLocalOverride = overrides.localMaxChars !== null && overrides.localMaxChars !== undefined;
  const hasOverflowOverride = overrides.overflowMinChars !== null && overrides.overflowMinChars !== undefined;

  let localMaxChars = hasLocalOverride ? overrides.localMaxChars : baseLocalMaxChars;
  const overflowMinChars = hasOverflowOverride ? overrides.overflowMinChars : baseOverflowMinChars;
  const localMaxOutputTokens =
    overrides.localMaxOutputTokens !== null && overrides.localMaxOutputTokens !== undefined
      ? overrides.localMaxOutputTokens
      : baseLocalMaxOutputTokens;

  if (localMaxChars > overflowMinChars) {
    if (hasLocalOverride || hasOverflowOverride) {
      throw badRequest('localMaxChars must not exceed overflowMinChars');
    }
    localMaxChars = overflowMinChars;
  }

  return {
    localMaxChars,
    overflowMinChars,
    localMaxOutputTokens,
    charsPerToken,
    overridden: Boolean(hasLocalOverride || hasOverflowOverride || overrides.localMaxOutputTokens !== null),
  };
}

/**
 * Evaluate a single request using AgentRelay's real `classifyTaskForTier` + `recommendTier`
 * rules combined with the active Tier 1 local ceiling (`localMaxChars`, `localMaxOutputTokens`)
 * and Tier 2 overflow threshold (`overflowMinChars`).
 */
export function classifyRequest(task = {}, policy = {}, pricing = null) {
  const effectivePolicy = {
    localMaxChars: policy.localMaxChars ?? BENCH_DEFAULT_LOCAL_MAX_CHARS,
    overflowMinChars: policy.overflowMinChars ?? BENCH_DEFAULT_OVERFLOW_MIN_CHARS,
    localMaxOutputTokens: policy.localMaxOutputTokens ?? BENCH_DEFAULT_LOCAL_MAX_OUTPUT_TOKENS,
    charsPerToken: policy.charsPerToken ?? DEFAULT_ROUTING_RULES.charsPerToken,
  };
  const rates = resolvePricing(pricing);
  const rules = {
    longContextChars: effectivePolicy.overflowMinChars,
    charsPerToken: effectivePolicy.charsPerToken,
    defaultOutputTokens: DEFAULT_ROUTING_RULES.defaultOutputTokens,
  };
  const budget = {
    ...DEFAULT_BUDGET,
    dailyCapUsd: 0,
    monthlyCapUsd: 0,
    overflowInputPerM: rates.overflowInputPerM,
    overflowOutputPerM: rates.overflowOutputPerM,
    cloudInputPerM: rates.cloudInputPerM,
    cloudOutputPerM: rates.cloudOutputPerM,
  };

  const classification = classifyTaskForTier(task, rules);
  const rec = recommendTier({
    task,
    agents: VIRTUAL_POOL,
    budget,
    spentTodayUsd: 0,
    spentMonthUsd: 0,
    rules,
  });

  let tier = BENCH_TIERS.includes(rec.tier) ? rec.tier : 'cloud';
  let reason = rec.reason || classification.reason || '';

  const inputChars = safeNonNeg(rec.estimate?.inputChars ?? classification.inputChars, MAX_ENTRY_TOKENS * 4);
  const outputTokens = safeNonNeg(
    task.outputTokensEst ?? rec.estimate?.outputTokens ?? DEFAULT_ROUTING_RULES.defaultOutputTokens,
    MAX_ENTRY_TOKENS
  );

  // Honor Tier 1 local character and output-token ceilings (spills oversized routine tasks to Tier 2 overflow)
  if (tier === 'local') {
    if (inputChars > effectivePolicy.localMaxChars) {
      tier = 'overflow';
      reason = `input chars (${Math.round(inputChars)}) exceeded localMaxChars (${effectivePolicy.localMaxChars}) -> Tier 2 overflow`;
    } else if (outputTokens > effectivePolicy.localMaxOutputTokens) {
      tier = 'overflow';
      reason = `output tokens (${Math.round(outputTokens)}) exceeded localMaxOutputTokens (${effectivePolicy.localMaxOutputTokens}) -> Tier 2 overflow`;
    }
  }

  return {
    tier,
    taskType: classification.taskType,
    inputChars,
    inputTokens: safeNonNeg(rec.estimate?.inputTokens, MAX_ENTRY_TOKENS),
    outputTokens,
    reason,
  };
}

/* ------------------------------------------------------------------------- */
/* Metrics helpers: confusion matrix, Precision/Recall/F1, latency           */
/* ------------------------------------------------------------------------- */

function percentile(sortedAsc, p) {
  if (!sortedAsc.length) return 0;
  const idx = Math.min(sortedAsc.length - 1, Math.max(0, Math.ceil((p / 100) * sortedAsc.length) - 1));
  return round2(sortedAsc[idx]);
}

function createConfusionMatrix() {
  const m = Object.create(null);
  for (const exp of BENCH_TIERS) {
    m[exp] = Object.create(null);
    for (const pred of BENCH_TIERS) {
      m[exp][pred] = 0;
    }
  }
  return m;
}

function serializeConfusionMatrix(m) {
  return {
    local: { local: m.local.local, overflow: m.local.overflow, cloud: m.local.cloud },
    overflow: { local: m.overflow.local, overflow: m.overflow.overflow, cloud: m.overflow.cloud },
    cloud: { local: m.cloud.local, overflow: m.cloud.overflow, cloud: m.cloud.cloud },
  };
}

function computePerTierMetrics(matrix) {
  const perTier = Object.create(null);
  let macroSum = 0;
  let activeTiers = 0;

  for (const t of BENCH_TIERS) {
    const tp = matrix[t][t];
    let fp = 0;
    let fn = 0;
    for (const other of BENCH_TIERS) {
      if (other === t) continue;
      fp += matrix[other][t];
      fn += matrix[t][other];
    }
    const support = tp + fn;
    const predicted = tp + fp;
    const precision = predicted > 0 ? tp / predicted : 0;
    const recall = support > 0 ? tp / support : 0;
    const f1 = precision + recall > 0 ? (2 * precision * recall) / (precision + recall) : 0;

    if (support > 0) {
      macroSum += f1 * 100;
      activeTiers += 1;
    }

    perTier[t] = {
      tier: t,
      label: TIER_DISPLAY[t],
      tp,
      fp,
      fn,
      support,
      predicted,
      precisionPct: round2(precision * 100),
      recallPct: round2(recall * 100),
      f1Pct: round2(f1 * 100),
    };
  }

  return {
    perTier: {
      local: perTier.local,
      overflow: perTier.overflow,
      cloud: perTier.cloud,
    },
    macroF1Pct: activeTiers > 0 ? round2(macroSum / activeTiers) : 0,
  };
}

function normalizeLedgerRow(row, pricing, charsPerToken) {
  if (!row || typeof row !== 'object') return null;
  const ts = typeof row.createdAt === 'number' ? row.createdAt : Date.parse(row.createdAt);
  if (!Number.isFinite(ts)) return null;
  const rawTier = String(row.tier ?? '').trim().toLowerCase();
  const tier = BENCH_TIERS.includes(rawTier) ? rawTier : 'cloud';
  const rawType = String(row.taskType ?? row.task_type ?? '').trim().toLowerCase();
  const taskType = VALID_TASK_TYPES.has(rawType) ? rawType : '';
  const inputTokens = safeNonNeg(row.inputTokens ?? row.input_tokens_est, MAX_ENTRY_TOKENS);
  const outputTokens = safeNonNeg(row.outputTokens ?? row.output_tokens_est, MAX_ENTRY_TOKENS);
  const rawChars =
    row.inputChars === null || row.inputChars === undefined || row.inputChars === '' ? NaN : Number(row.inputChars);
  const inputChars =
    Number.isFinite(rawChars) && rawChars > 0
      ? Math.min(MAX_ENTRY_TOKENS * 4, Math.round(rawChars))
      : Math.min(MAX_ENTRY_TOKENS * 4, Math.round(inputTokens * charsPerToken));
  const ws = sanitizeLabel(row.workspace ?? 'default', BENCH_MAX_WORKSPACE_LENGTH, 'default');
  const actualCostUsd = safeNonNeg(row.actualCostUsd ?? row.actual_cost_usd, MAX_ENTRY_COST_USD);
  const estCloud = safeNonNeg(row.estimatedCloudCostUsd ?? row.estimated_cloud_cost_usd, MAX_ENTRY_COST_USD);
  const cloudCostUsd =
    estCloud > 0
      ? estCloud
      : tier === 'cloud' && actualCostUsd > 0
        ? actualCostUsd
        : inputTokens + outputTokens > 0
          ? tokenCostUsd('cloud', inputTokens, outputTokens, pricing)
          : 0.015;
  const overflowCostUsd =
    inputTokens + outputTokens > 0
      ? tokenCostUsd('overflow', inputTokens, outputTokens, pricing)
      : safeNonNeg(cloudCostUsd * 0.01, MAX_ENTRY_COST_USD);
  const notes = sanitizeLabel(row.notes ?? '', 96, '');
  return {
    ts,
    workspace: ws,
    tier,
    taskType,
    inputTokens,
    outputTokens,
    inputChars,
    actualCostUsd,
    cloudCostUsd: safeNonNeg(cloudCostUsd, MAX_ENTRY_COST_USD),
    overflowCostUsd: safeNonNeg(overflowCostUsd, MAX_ENTRY_COST_USD),
    notes,
  };
}

const TIER_RANK = Object.assign(Object.create(null), { local: 0, overflow: 1, cloud: 2 });

/**
 * Pure, deterministic Routing Accuracy & Misroute-Cost Benchmark Engine.
 */
export function computeRoutingBenchmark({
  source = BENCH_DEFAULT_SOURCE,
  days = BENCH_DEFAULT_DAYS,
  workspace = null,
  localMaxChars = undefined,
  overflowMinChars = undefined,
  localMaxOutputTokens = undefined,
  rows = [],
  cases = null,
  pricing = null,
  routingRules = null,
  budget = null,
  nowMs = Date.now(),
  truncated = false,
  appVersion = '',
} = {}) {
  const opts = normalizeBenchOptions({
    source,
    days,
    workspace,
    localMaxChars,
    overflowMinChars,
    localMaxOutputTokens,
  });

  const rates = resolvePricing(pricing || budget);
  const effectivePolicy = resolveEffectivePolicy(routingRules, opts);
  const filterWs = opts.workspace ? sanitizeLabel(opts.workspace, BENCH_MAX_WORKSPACE_LENGTH, '') || null : null;

  const matrix = createConfusionMatrix();
  const latenciesUs = [];
  let latencySumUs = 0;
  let totalCases = 0;
  let correctCount = 0;
  let overRoutedCount = 0;
  let underRoutedCount = 0;
  let cloudBaselineCostUsd = 0;
  let optimalCostUsd = 0;
  let actualCostUsd = 0;
  let misrouteCostLeakageUsd = 0;

  const workspaceSet = new Set();
  const evaluatedCases = [];

  if (opts.source === 'golden') {
    const suite = Array.isArray(cases) && cases.length ? cases : BENCH_GOLDEN_SUITE;
    for (let i = 0; i < suite.length; i++) {
      const c = suite[i];
      if (!c || typeof c !== 'object') continue;
      const expectedTier = BENCH_TIERS.includes(String(c.expectedTier || '').toLowerCase())
        ? String(c.expectedTier).toLowerCase()
        : 'cloud';

      const t0 = process.hrtime.bigint();
      const decision = classifyRequest(c, effectivePolicy, rates);
      const t1 = process.hrtime.bigint();
      const elapsedUs = Math.min(MAX_LATENCY_US, Math.max(0, Number(t1 - t0) / 1000));

      const predictedTier = decision.tier;
      const inputTokens =
        decision.inputTokens > 0
          ? decision.inputTokens
          : estimateTokensFromChars(c.inputChars || 0, effectivePolicy.charsPerToken);
      const outputTokens = safeNonNeg(c.outputTokensEst ?? DEFAULT_ROUTING_RULES.defaultOutputTokens, MAX_ENTRY_TOKENS);

      const caseCloudUsd = tokenCostUsd('cloud', inputTokens, outputTokens, rates);
      const caseOverflowUsd = tokenCostUsd('overflow', inputTokens, outputTokens, rates);
      const costByTier = Object.assign(Object.create(null), {
        local: 0,
        overflow: caseOverflowUsd,
        cloud: caseCloudUsd,
      });

      const caseOptimalUsd = costByTier[expectedTier];
      const caseActualUsd = costByTier[predictedTier];
      const matched = predictedTier === expectedTier;
      const caseLeakUsd = matched ? 0 : Math.max(0, caseActualUsd - caseOptimalUsd);

      matrix[expectedTier][predictedTier] += 1;
      totalCases += 1;
      if (matched) {
        correctCount += 1;
      } else if (TIER_RANK[predictedTier] > TIER_RANK[expectedTier]) {
        overRoutedCount += 1;
      } else {
        underRoutedCount += 1;
      }

      cloudBaselineCostUsd = Math.min(MAX_TOTAL_COST_USD, cloudBaselineCostUsd + caseCloudUsd);
      optimalCostUsd = Math.min(MAX_TOTAL_COST_USD, optimalCostUsd + caseOptimalUsd);
      actualCostUsd = Math.min(MAX_TOTAL_COST_USD, actualCostUsd + caseActualUsd);
      misrouteCostLeakageUsd = Math.min(MAX_TOTAL_COST_USD, misrouteCostLeakageUsd + caseLeakUsd);

      latenciesUs.push(elapsedUs);
      latencySumUs += elapsedUs;

      evaluatedCases.push({
        id: sanitizeLabel(c.id || `G${String(i + 1).padStart(2, '0')}`, 24, `G${i + 1}`),
        category: sanitizeLabel(c.category || decision.taskType || 'routine', 32, 'routine'),
        title: sanitizeLabel(c.title || '', 128, 'Golden benchmark case'),
        inputChars: Math.round(safeNonNeg(c.inputChars ?? decision.inputChars, MAX_ENTRY_TOKENS * 4)),
        outputTokens: Math.round(outputTokens),
        expectedTier,
        predictedTier,
        matched,
        direction: matched ? 'exact' : TIER_RANK[predictedTier] > TIER_RANK[expectedTier] ? 'over_routed' : 'under_routed',
        optimalCostUsd: round6(caseOptimalUsd),
        actualCostUsd: round6(caseActualUsd),
        misrouteCostUsd: round6(caseLeakUsd),
        latencyUs: round2(elapsedUs),
        reason: sanitizeLabel(decision.reason, 160, ''),
      });
    }
  } else {
    // Historical Ledger Replay Audit
    const cutoffMs = nowMs - opts.days * DAY;
    const rawRows = Array.isArray(rows) ? rows : [];
    const normalized = [];
    for (const r of rawRows) {
      const e = normalizeLedgerRow(r, rates, effectivePolicy.charsPerToken);
      if (!e) continue;
      if (e.ts < cutoffMs || e.ts > nowMs + 60_000) continue;
      workspaceSet.add(e.workspace);
      if (filterWs && e.workspace !== filterWs) continue;
      normalized.push(e);
    }
    normalized.sort((a, b) => a.ts - b.ts);

    const allLedgerEvaluations = [];
    for (let i = 0; i < normalized.length; i++) {
      const e = normalized[i];
      // Build synthetic task descriptor from historical ledger metadata
      const taskInput = {
        inputChars: e.inputChars,
        inputTokensEst: e.inputTokens,
        outputTokensEst: e.outputTokens,
        taskType: e.taskType || undefined,
      };
      // If taskType was absent on a legacy row, treat large-output cloud calls within normal char range as interactive_coding
      if (!e.taskType && e.tier === 'cloud' && e.outputTokens > effectivePolicy.localMaxOutputTokens && e.inputChars <= effectivePolicy.overflowMinChars) {
        taskInput.taskType = 'interactive_coding';
      }

      const t0 = process.hrtime.bigint();
      const optimalDecision = classifyRequest(taskInput, effectivePolicy, rates);
      const t1 = process.hrtime.bigint();
      const elapsedUs = Math.min(MAX_LATENCY_US, Math.max(0, Number(t1 - t0) / 1000));

      const expectedTier = optimalDecision.tier; // Policy-optimal tier
      const predictedTier = e.tier; // Historical actual tier assigned in ledger

      const costByTier = Object.assign(Object.create(null), {
        local: 0,
        overflow: e.overflowCostUsd,
        cloud: e.cloudCostUsd,
      });

      const caseOptimalUsd = costByTier[expectedTier];
      const caseActualUsd = e.actualCostUsd > 0 || predictedTier === 'local' ? e.actualCostUsd : costByTier[predictedTier];
      const matched = predictedTier === expectedTier;
      const caseLeakUsd = matched ? 0 : Math.max(0, caseActualUsd - caseOptimalUsd);

      matrix[expectedTier][predictedTier] += 1;
      totalCases += 1;
      if (matched) {
        correctCount += 1;
      } else if (TIER_RANK[predictedTier] > TIER_RANK[expectedTier]) {
        overRoutedCount += 1;
      } else {
        underRoutedCount += 1;
      }

      cloudBaselineCostUsd = Math.min(MAX_TOTAL_COST_USD, cloudBaselineCostUsd + e.cloudCostUsd);
      optimalCostUsd = Math.min(MAX_TOTAL_COST_USD, optimalCostUsd + caseOptimalUsd);
      actualCostUsd = Math.min(MAX_TOTAL_COST_USD, actualCostUsd + caseActualUsd);
      misrouteCostLeakageUsd = Math.min(MAX_TOTAL_COST_USD, misrouteCostLeakageUsd + caseLeakUsd);

      latenciesUs.push(elapsedUs);
      latencySumUs += elapsedUs;

      allLedgerEvaluations.push({
        id: `LEDGER-${i + 1}`,
        category: e.taskType || 'ledger',
        title: `${e.workspace} · ${e.taskType || 'routed'} (${e.inputChars} chars / ${Math.round(e.outputTokens)} out tok)`,
        workspace: e.workspace,
        inputChars: e.inputChars,
        outputTokens: Math.round(e.outputTokens),
        expectedTier,
        predictedTier,
        matched,
        direction: matched ? 'exact' : TIER_RANK[predictedTier] > TIER_RANK[expectedTier] ? 'over_routed' : 'under_routed',
        optimalCostUsd: round6(caseOptimalUsd),
        actualCostUsd: round6(caseActualUsd),
        misrouteCostUsd: round6(caseLeakUsd),
        latencyUs: round2(elapsedUs),
        reason: sanitizeLabel(optimalDecision.reason, 160, ''),
      });
    }

    // Prioritize misroutes by highest cost leakage first, then recent rows, capped at MAX_CASE_PREVIEW_ROWS
    allLedgerEvaluations.sort(
      (a, b) => Number(a.matched) - Number(b.matched) || b.misrouteCostUsd - a.misrouteCostUsd || cmpStr(a.id, b.id)
    );
    evaluatedCases.push(...allLedgerEvaluations.slice(0, MAX_CASE_PREVIEW_ROWS));
  }

  latenciesUs.sort((a, b) => a - b);
  const { perTier, macroF1Pct } = computePerTierMetrics(matrix);
  const accuracyPct = totalCases > 0 ? pct(correctCount, totalCases) : 100;
  const misroutedCount = totalCases - correctCount;
  const grade = accuracyPct >= 90 ? 'PASS' : accuracyPct >= 75 ? 'WARN' : 'FAIL';

  const safeCloudBaseline = round6(cloudBaselineCostUsd);
  const safeOptimalCost = round6(optimalCostUsd);
  const safeActualCost = round6(actualCostUsd);
  const safeLeakage = round6(misrouteCostLeakageUsd);
  const potentialSavingsUsd = round6(Math.max(0, safeCloudBaseline - safeOptimalCost));
  const capturedSavingsUsd = round6(Math.max(0, potentialSavingsUsd - safeLeakage));
  const savingsCapturePct =
    potentialSavingsUsd > 0 ? pct(capturedSavingsUsd, potentialSavingsUsd) : safeLeakage === 0 ? 100 : 0;

  const advice =
    opts.source === 'ledger' && totalCases === 0
      ? 'No ledger entries in lookback window; switch to Golden Suite to benchmark routing rules.'
      : GRADE_ADVICE[grade];

  return {
    format: BENCH_FORMAT,
    schemaVersion: BENCH_SCHEMA_VERSION,
    appVersion: sanitizeLabel(appVersion, 48, ''),
    generatedAt: new Date(nowMs).toISOString(),
    source: opts.source,
    lookbackDays: opts.days,
    workspace: filterWs || 'all',
    workspaces: [...workspaceSet].sort(cmpStr),
    truncated: opts.source === 'ledger' ? Boolean(truncated) : false,
    policy: {
      localMaxChars: effectivePolicy.localMaxChars,
      overflowMinChars: effectivePolicy.overflowMinChars,
      localMaxOutputTokens: effectivePolicy.localMaxOutputTokens,
      charsPerToken: effectivePolicy.charsPerToken,
      overridden: effectivePolicy.overridden,
    },
    grade,
    advice,
    summary: {
      totalCases,
      correctCount,
      misroutedCount,
      overRoutedCount,
      underRoutedCount,
      accuracyPct,
      macroF1Pct,
      cloudBaselineCostUsd: safeCloudBaseline,
      optimalCostUsd: safeOptimalCost,
      actualCostUsd: safeActualCost,
      misrouteCostLeakageUsd: safeLeakage,
      potentialSavingsUsd,
      capturedSavingsUsd,
      savingsCapturePct,
      p50LatencyUs: percentile(latenciesUs, 50),
      p95LatencyUs: percentile(latenciesUs, 95),
      avgLatencyUs: totalCases > 0 ? round2(latencySumUs / totalCases) : 0,
      totalLatencyUs: round2(latencySumUs),
    },
    perTier,
    confusionMatrix: serializeConfusionMatrix(matrix),
    cases: evaluatedCases,
  };
}

/* ------------------------------------------------------------------------- */
/* Read-only SQLite / Hub source loaders (PRAGMA query_only = ON)            */
/* ------------------------------------------------------------------------- */

function readSettingsFromSqlite(db) {
  let budget = { ...DEFAULT_BUDGET };
  let routingRules = { ...DEFAULT_ROUTING_RULES };
  const isNumericSetting = (v) => typeof v === 'number' || (typeof v === 'string' && v.trim() !== '');
  try {
    const bRow = db.prepare("SELECT value_json FROM settings WHERE key = 'budget'").get();
    if (bRow && typeof bRow.value_json === 'string') {
      const parsed = JSON.parse(bRow.value_json);
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        for (const k of ['overflowInputPerM', 'overflowOutputPerM', 'cloudInputPerM', 'cloudOutputPerM', 'dailyCapUsd', 'monthlyCapUsd']) {
          if (Object.hasOwn(parsed, k) && isNumericSetting(parsed[k])) {
            const num = Number(parsed[k]);
            if (Number.isFinite(num) && num >= 0) {
              budget[k] = num;
            }
          }
        }
      }
    }
  } catch {
    budget = null;
  }
  try {
    const rRow = db.prepare("SELECT value_json FROM settings WHERE key = 'routing_rules'").get();
    if (rRow && typeof rRow.value_json === 'string') {
      const parsed = JSON.parse(rRow.value_json);
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        for (const k of ['longContextChars', 'charsPerToken', 'defaultOutputTokens', 'localMaxChars', 'localMaxOutputTokens']) {
          if (Object.hasOwn(parsed, k) && isNumericSetting(parsed[k])) {
            const num = Number(parsed[k]);
            if (Number.isFinite(num) && num >= 0) {
              routingRules[k] = num;
            }
          }
        }
      }
    }
  } catch {
    // Minimal SQLite DB without settings table -> defaults
  }
  return { budget, pricing: budget, routingRules };
}

function readFromSqlite(db, sinceIso, untilIso, { readRows = true } = {}) {
  const prevRow = db.prepare('PRAGMA query_only').get();
  const prevQueryOnly = Number(prevRow?.query_only ?? 0);
  db.exec('PRAGMA query_only = ON;');
  try {
    const settings = readSettingsFromSqlite(db);
    if (!readRows) {
      return { rows: [], truncated: false, ...settings };
    }
    const cols = new Set(db.prepare('PRAGMA table_info(savings_ledger)').all().map((c) => c.name));
    const hasTaskType = cols.has('task_type');
    const hasNotes = cols.has('notes');
    const raw = db
      .prepare(
        `SELECT workspace, tier, ${hasTaskType ? 'task_type' : "'' AS task_type"},
                input_tokens_est, output_tokens_est, actual_cost_usd,
                estimated_cloud_cost_usd, ${hasNotes ? 'notes' : "'' AS notes"}, created_at
         FROM savings_ledger
         WHERE created_at >= ? AND created_at <= ?
         ORDER BY created_at DESC, id DESC
         LIMIT ?`
      )
      .all(sinceIso, untilIso, BENCH_MAX_ROWS + 1);
    const truncated = raw.length > BENCH_MAX_ROWS;
    const rows = raw
      .slice(0, BENCH_MAX_ROWS)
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
      }));
    return { rows, truncated, ...settings };
  } finally {
    if (!prevQueryOnly) {
      try {
        db.exec('PRAGMA query_only = OFF;');
      } catch {
        // Ignore if database was opened with { readOnly: true }
      }
    }
  }
}

function loadSourceData(source, opts, now) {
  const fromHub = (hub) => {
    const budget = hub && typeof hub.getBudget === 'function' ? hub.getBudget() : null;
    const routingRules = hub && typeof hub.getRoutingRules === 'function' ? hub.getRoutingRules() : null;
    return { budget, pricing: budget, routingRules };
  };

  if (opts.source === 'golden') {
    if (source && typeof source.getBudget === 'function') {
      return { rows: [], nowMs: now(), truncated: false, ...fromHub(source) };
    }
    if (source && typeof source.prepare === 'function') {
      return { rows: [], nowMs: now(), truncated: false, ...readFromSqlite(source, '', '', { readRows: false }) };
    }
    if (typeof source === 'string' && source.trim()) {
      const db = new DatabaseSync(source.trim(), { readOnly: true });
      try {
        return { rows: [], nowMs: now(), truncated: false, ...readFromSqlite(db, '', '', { readRows: false }) };
      } finally {
        db.close();
      }
    }
    return { rows: [], nowMs: now(), truncated: false, budget: null, pricing: null, routingRules: null };
  }

  // source === 'ledger'
  if (source && typeof source.getLedgerBenchRows === 'function') {
    const snap = source.getLedgerBenchRows({ days: opts.days, limit: BENCH_MAX_ROWS });
    const meta = fromHub(source);
    return {
      rows: snap.rows,
      nowMs: snap.nowMs,
      truncated: snap.truncated,
      budget: meta.budget,
      pricing: meta.pricing || snap.pricing || null,
      routingRules: meta.routingRules,
    };
  }

  if (source && typeof source.getLedgerCompareRows === 'function') {
    const snap = source.getLedgerCompareRows({ days: opts.days, limit: BENCH_MAX_ROWS });
    const meta = fromHub(source);
    return {
      rows: snap.rows,
      nowMs: snap.nowMs,
      truncated: snap.truncated,
      budget: meta.budget,
      pricing: meta.pricing || snap.pricing || null,
      routingRules: meta.routingRules,
    };
  }

  if (source && typeof source.prepare === 'function') {
    const nowMs = now();
    const sinceIso = new Date(nowMs - opts.days * DAY).toISOString();
    const untilIso = new Date(nowMs).toISOString();
    const loaded = readFromSqlite(source, sinceIso, untilIso);
    return { nowMs, ...loaded };
  }

  if (typeof source === 'string' && source.trim()) {
    const nowMs = now();
    const sinceIso = new Date(nowMs - opts.days * DAY).toISOString();
    const untilIso = new Date(nowMs).toISOString();
    const db = new DatabaseSync(source.trim(), { readOnly: true });
    try {
      const loaded = readFromSqlite(db, sinceIso, untilIso);
      return { nowMs, ...loaded };
    } finally {
      db.close();
    }
  }

  throw new Error('Routing benchmark ledger replay requires an AgentRelay hub, a SQLite database, or a SQLite path');
}

/**
 * Run routing policy benchmark against a live AgentRelay hub, raw SQLite DatabaseSync,
 * SQLite file path (opened read-only), or `null` (for built-in Golden Benchmark Suite).
 */
export function buildRoutingBenchmark(source, options = {}, { now = () => Date.now() } = {}) {
  const opts = normalizeBenchOptions(options);
  const { appVersion = '' } = options || {};
  const loaded = loadSourceData(source, opts, now);
  return computeRoutingBenchmark({
    ...opts,
    rows: loaded.rows,
    nowMs: loaded.nowMs,
    truncated: loaded.truncated,
    budget: loaded.budget,
    pricing: loaded.pricing,
    routingRules: loaded.routingRules,
    appVersion,
  });
}

/* ------------------------------------------------------------------------- */
/* Renderers: JSON, Text, Markdown                                           */
/* ------------------------------------------------------------------------- */

const usd = (n, dp = 4) => {
  const v = finiteNum(n);
  return `${v < 0 ? '-' : ''}$${Math.abs(v).toFixed(dp)}`;
};
const pctStr = (n) => `${round2(n).toFixed(1)}%`;
const usStr = (n) => `${round2(n).toFixed(1)} µs`;
const safeText = (s) => cleanSecretSafe(s);
const md = (s) =>
  cleanSecretSafe(s)
    .replace(/[\r\n\t]+/g, ' ')
    .replace(/([\\|`*_[\]<>])/g, '\\$1');
const safeCode = (s) => safeText(s).replace(/[\r\n\t`|]+/g, '');

export function formatBenchJson(report) {
  return `${JSON.stringify(report, null, 2)}\n`;
}

export function formatBenchText(report) {
  const r = report || computeRoutingBenchmark();
  const s = r.summary || {};
  const pol = r.policy || {};
  const pt = r.perTier || {};
  const cm = r.confusionMatrix || {};
  const lines = [
    `AgentRelay Routing Policy Benchmark [${safeText(r.grade || 'PASS')} · Accuracy ${pctStr(s.accuracyPct)}]`,
    `Source   : ${safeText(r.source || 'golden')} | Workspace: ${safeText(r.workspace || 'all')} | Lookback: ${Math.max(0, Math.round(finiteNum(r.lookbackDays)))}d | Cases: ${Math.max(0, Math.round(finiteNum(s.totalCases)))} (${Math.max(0, Math.round(finiteNum(s.correctCount)))} exact, ${Math.max(0, Math.round(finiteNum(s.misroutedCount)))} misrouted)`,
    `Policy   : localMaxChars=${Math.round(finiteNum(pol.localMaxChars))} | overflowMinChars=${Math.round(finiteNum(pol.overflowMinChars))} | localMaxOutputTokens=${Math.round(finiteNum(pol.localMaxOutputTokens))}`,
    `Economics: Optimal ${usd(s.optimalCostUsd)} vs Actual ${usd(s.actualCostUsd)} | Misroute Leakage: ${usd(s.misrouteCostLeakageUsd)} | Savings Capture: ${pctStr(s.savingsCapturePct)}`,
    `Latency  : p50 ${usStr(s.p50LatencyUs)} | p95 ${usStr(s.p95LatencyUs)} | avg ${usStr(s.avgLatencyUs)}`,
    '',
    'Per-Tier Classification Metrics:',
    'Tier             | Support | Predicted | Precision | Recall   | F1',
    '-----------------|---------|-----------|-----------|----------|--------',
  ];

  for (const t of BENCH_TIERS) {
    const m = pt[t] || {};
    lines.push(
      `${TIER_DISPLAY[t].padEnd(16)} | ${String(Math.round(finiteNum(m.support))).padStart(7)} | ${String(Math.round(finiteNum(m.predicted))).padStart(9)} | ${pctStr(m.precisionPct).padStart(9)} | ${pctStr(m.recallPct).padStart(8)} | ${pctStr(m.f1Pct).padStart(6)}`
    );
  }

  lines.push('');
  lines.push('3x3 Confusion Matrix (Expected rows x Predicted cols):');
  lines.push('Expected \\ Pred  |  local  | overflow |  cloud');
  lines.push('-----------------|---------|----------|--------');
  for (const exp of BENCH_TIERS) {
    const row = cm[exp] || {};
    lines.push(
      `${exp.padEnd(16)} | ${String(Math.round(finiteNum(row.local))).padStart(7)} | ${String(Math.round(finiteNum(row.overflow))).padStart(8)} | ${String(Math.round(finiteNum(row.cloud))).padStart(6)}`
    );
  }

  lines.push('');
  lines.push(`Advice   : ${safeText(r.advice)}`);
  return `${lines.join('\n')}\n`;
}

export function formatBenchMarkdown(report) {
  const r = report || computeRoutingBenchmark();
  const s = r.summary || {};
  const pol = r.policy || {};
  const pt = r.perTier || {};
  const cm = r.confusionMatrix || {};
  const caseList = Array.isArray(r.cases) ? r.cases : [];

  const lines = [
    '# AgentRelay Routing Policy Benchmark & Misroute-Cost Evaluator',
    '',
    `- **Grade:** \`${safeCode(r.grade || 'PASS')}\` (**Routing Accuracy:** ${pctStr(s.accuracyPct)}, **Macro F1:** ${pctStr(s.macroF1Pct)}) — ${md(r.advice)}`,
    `- **Source:** \`${safeCode(r.source || 'golden')}\` · **Workspace:** ${md(r.workspace || 'all')} · **Lookback:** ${Math.max(0, Math.round(finiteNum(r.lookbackDays)))}d · **Cases:** ${Math.max(0, Math.round(finiteNum(s.totalCases)))} (${Math.max(0, Math.round(finiteNum(s.correctCount)))} exact, ${Math.max(0, Math.round(finiteNum(s.misroutedCount)))} misrouted)`,
    `- **Thresholds:** \`localMaxChars=${Math.round(finiteNum(pol.localMaxChars))}\` · \`overflowMinChars=${Math.round(finiteNum(pol.overflowMinChars))}\` · \`localMaxOutputTokens=${Math.round(finiteNum(pol.localMaxOutputTokens))}\``,
    `- **Economics:** Misroute Leakage **${usd(s.misrouteCostLeakageUsd)}** · Savings Capture **${pctStr(s.savingsCapturePct)}** · Optimal ${usd(s.optimalCostUsd)} vs Actual ${usd(s.actualCostUsd)}`,
    `- **Routing Engine Latency:** p50 **${usStr(s.p50LatencyUs)}** · p95 **${usStr(s.p95LatencyUs)}**`,
    '',
    '## Per-Tier Precision / Recall / F1',
    '',
    '| Tier | Support | Predicted | Precision | Recall | F1 |',
    '|---|---:|---:|---:|---:|---:|',
    ...BENCH_TIERS.map((t) => {
      const m = pt[t] || {};
      return `| ${TIER_DISPLAY[t]} | ${Math.round(finiteNum(m.support))} | ${Math.round(finiteNum(m.predicted))} | ${pctStr(m.precisionPct)} | ${pctStr(m.recallPct)} | ${pctStr(m.f1Pct)} |`;
    }),
    '',
    '## 3x3 Confusion Matrix',
    '',
    '| Expected \\ Predicted | local | overflow | cloud |',
    '|---|---:|---:|---:|',
    ...BENCH_TIERS.map((exp) => {
      const row = cm[exp] || {};
      return `| \`${exp}\` | ${Math.round(finiteNum(row.local))} | ${Math.round(finiteNum(row.overflow))} | ${Math.round(finiteNum(row.cloud))} |`;
    }),
    '',
    '## Case Breakdown',
    '',
  ];

  if (!caseList.length) {
    lines.push('_No benchmark cases evaluated in this window._');
  } else {
    lines.push('| ID | Category | Prompt / Entry | Expected | Predicted | Status | Leakage USD |');
    lines.push('|---|---|---|---|---|---|---:|');
    for (const c of caseList.slice(0, 30)) {
      lines.push(
        `| \`${safeCode(c && c.id)}\` | \`${safeCode(c && c.category)}\` | ${md(c && c.title)} | \`${safeCode(c && c.expectedTier)}\` | \`${safeCode(c && c.predictedTier)}\` | \`${c && c.matched ? 'MATCH' : 'MISROUTE'}\` | ${usd(c && c.misrouteCostUsd)} |`
      );
    }
  }
  lines.push('');
  return `${lines.join('\n')}\n`;
}

/* ------------------------------------------------------------------------- */
/* Standalone Airgapped Dark-Mode Executive SVG HTML Report                  */
/* ------------------------------------------------------------------------- */

export const BENCH_HTML_CSS = `
:root {
  color-scheme: dark;
  --bg: #070b14;
  --surface: #0f172a;
  --surface-2: #162033;
  --ink: #f1f5f9;
  --muted: #94a3b8;
  --line: #23304a;
  --accent: #6366f1;
  --green: #34d399;
  --green-soft: rgba(52, 211, 153, 0.16);
  --amber: #fbbf24;
  --amber-soft: rgba(251, 191, 36, 0.16);
  --red: #f87171;
  --red-soft: rgba(248, 113, 113, 0.16);
  --cyan: #38bdf8;
  --font: system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
  --mono: ui-monospace, "SFMono-Regular", Menlo, Consolas, monospace;
}
* { box-sizing: border-box; }
body { margin: 0; background: var(--bg); color: var(--ink); font: 14px/1.55 var(--font); }
main { max-width: 1120px; margin: 0 auto; padding: 28px 24px 40px; }
header { display: flex; justify-content: space-between; align-items: flex-start; gap: 16px; flex-wrap: wrap; border-bottom: 2px solid var(--accent); padding-bottom: 14px; margin-bottom: 20px; }
h1 { margin: 0 0 4px; font-size: 24px; letter-spacing: -0.02em; }
h2 { margin: 0 0 10px; font-size: 16px; letter-spacing: 0.01em; color: var(--ink); }
.meta { margin: 0; color: var(--muted); font-size: 13px; }
.badge { display: inline-block; padding: 3px 10px; border-radius: 999px; font: 800 12px/1.5 var(--mono); letter-spacing: 0.05em; border: 1px solid currentColor; }
.b-pass { color: var(--green); background: var(--green-soft); }
.b-warn { color: var(--amber); background: var(--amber-soft); }
.b-fail { color: var(--red); background: var(--red-soft); }
.b-match { color: var(--green); background: var(--green-soft); }
.b-misroute { color: var(--red); background: var(--red-soft); }
.b-neutral { color: var(--muted); background: var(--surface-2); }
section { background: var(--surface); border: 1px solid var(--line); border-radius: 10px; padding: 18px 20px; margin: 0 0 18px; break-inside: avoid; }
.kpis { display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 10px; margin-top: 10px; }
.kpi { background: var(--surface-2); border: 1px solid var(--line); border-radius: 8px; padding: 10px 12px; }
.kpi-label { color: var(--muted); font-size: 11px; text-transform: uppercase; letter-spacing: 0.06em; }
.kpi-value { font: 700 19px/1.3 var(--mono); margin-top: 2px; }
.kpi-note { color: var(--muted); font-size: 12px; margin-top: 2px; }
.viz-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(320px, 1fr)); gap: 14px; }
.chart-wrap { background: var(--surface-2); border: 1px solid var(--line); border-radius: 8px; padding: 14px; }
.chart-title { font-weight: 700; font-size: 13px; margin: 0 0 4px; }
.chart-sub { color: var(--muted); font-size: 12px; margin: 0 0 10px; }
svg.chart { width: 100%; max-width: 560px; height: auto; display: block; }
.svg-grid { stroke: #23304a; stroke-width: 1; }
.svg-axis { stroke: #475569; stroke-width: 1.2; }
.svg-label { fill: #94a3b8; font-family: ui-monospace, "SFMono-Regular", Menlo, Consolas, monospace; font-size: 11px; }
.svg-val { fill: #e2e8f0; font-family: ui-monospace, "SFMono-Regular", Menlo, Consolas, monospace; font-size: 11px; font-weight: 700; }
.bar-precision { fill: #38bdf8; }
.bar-recall { fill: #fbbf24; }
.bar-f1 { fill: #34d399; }
.cm-cell-diag-hi { fill: #065f46; stroke: #34d399; stroke-width: 1.2; }
.cm-cell-diag-lo { fill: #162033; stroke: #334155; stroke-width: 1; }
.cm-cell-err-hi { fill: #7f1d1d; stroke: #f87171; stroke-width: 1.2; }
.cm-cell-err-lo { fill: #0f172a; stroke: #23304a; stroke-width: 1; }
.legend { display: flex; gap: 14px; flex-wrap: wrap; margin-top: 8px; font-size: 12px; color: var(--muted); }
.leg-item { display: inline-flex; align-items: center; gap: 6px; }
.leg-swatch { display: inline-block; width: 10px; height: 10px; border-radius: 2px; }
.sw-precision { background: #38bdf8; }
.sw-recall { background: #fbbf24; }
.sw-f1 { background: #34d399; }
table { width: 100%; border-collapse: collapse; margin-top: 10px; font-size: 13px; }
th, td { border-bottom: 1px solid var(--line); padding: 7px 8px; text-align: left; }
th { color: var(--muted); font-weight: 600; font-size: 12px; text-transform: uppercase; letter-spacing: 0.04em; }
td.num, th.num { text-align: right; font-family: var(--mono); white-space: nowrap; }
footer { color: var(--muted); font-size: 12px; text-align: center; margin-top: 20px; }
@media print {
  :root { color-scheme: light; --bg: #ffffff; --surface: #ffffff; --surface-2: #f8fafc; --ink: #0f172a; --muted: #475569; --line: #cbd5e1; }
  body { font-size: 10.5pt; }
  main { max-width: none; padding: 0; }
}
`;

export const BENCH_HTML_STYLE_HASH = `sha256-${crypto.createHash('sha256').update(BENCH_HTML_CSS, 'utf8').digest('base64')}`;
export const BENCH_HTML_CSP = `default-src 'none'; style-src '${BENCH_HTML_STYLE_HASH}'; img-src 'none'; font-src 'none'; script-src 'none'; connect-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'`;

const ALLOWED_HTML_GRADES = Object.assign(Object.create(null), {
  PASS: 'PASS',
  WARN: 'WARN',
  FAIL: 'FAIL',
});

const ALLOWED_HTML_BADGES = Object.assign(Object.create(null), {
  pass: 'pass',
  warn: 'warn',
  fail: 'fail',
  match: 'match',
  misroute: 'misroute',
});

const escBenchHtml = (v) => escHtml(cleanSecretSafe(v));
const badgeCls = (s) => {
  const k = String(s ?? '').toLowerCase();
  return Object.hasOwn(ALLOWED_HTML_BADGES, k) ? ALLOWED_HTML_BADGES[k] : 'neutral';
};
const htmlBadge = (s) => `<span class="badge b-${badgeCls(s)}">${escBenchHtml(s ?? 'PASS')}</span>`;

function fmtCoord(n) {
  return Number.isFinite(n) ? n.toFixed(1) : '0.0';
}

function clampPct(v) {
  const n = Number(v);
  if (!Number.isFinite(n) || n <= 0) return 0;
  return Math.min(100, n);
}

function renderPerTierF1Svg(report) {
  const W = 500;
  const H = 220;
  const padL = 46;
  const padR = 16;
  const padT = 22;
  const padB = 34;
  const plotW = W - padL - padR;
  const plotH = H - padT - padB;
  const pt = (report && report.perTier) || {};

  const gridLines = [];
  for (let i = 0; i <= 4; i++) {
    const val = 100 - i * 25;
    const y = padT + (plotH * i) / 4;
    gridLines.push(
      `<line class="svg-grid" x1="${fmtCoord(padL)}" y1="${fmtCoord(y)}" x2="${fmtCoord(W - padR)}" y2="${fmtCoord(y)}"/>` +
        `<text class="svg-label" x="${fmtCoord(padL - 6)}" y="${fmtCoord(y + 4)}" text-anchor="end">${val}%</text>`
    );
  }

  const groupW = plotW / BENCH_TIERS.length;
  const barW = 28;
  const gap = 8;
  const totalGroupBarW = barW * 3 + gap * 2;
  const bars = [];

  BENCH_TIERS.forEach((tier, gIdx) => {
    const m = pt[tier] || {};
    const gx = padL + gIdx * groupW + (groupW - totalGroupBarW) / 2;
    const metrics = [
      { val: clampPct(m.precisionPct), cls: 'bar-precision' },
      { val: clampPct(m.recallPct), cls: 'bar-recall' },
      { val: clampPct(m.f1Pct), cls: 'bar-f1' },
    ];
    metrics.forEach((item, bIdx) => {
      const rawH = (item.val / 100) * plotH;
      const bh = Math.max(2, Math.min(plotH, Number.isFinite(rawH) ? rawH : 2));
      const x = gx + bIdx * (barW + gap);
      const y = padT + plotH - bh;
      const cx = x + barW / 2;
      bars.push(
        `<rect class="${item.cls}" x="${fmtCoord(x)}" y="${fmtCoord(y)}" width="${fmtCoord(barW)}" height="${fmtCoord(bh)}" rx="3"/>` +
          `<text class="svg-val" x="${fmtCoord(cx)}" y="${fmtCoord(Math.max(padT + 10, y - 4))}" text-anchor="middle">${Math.round(item.val)}%</text>`
      );
    });
    const labelX = padL + gIdx * groupW + groupW / 2;
    bars.push(
      `<text class="svg-label" x="${fmtCoord(labelX)}" y="${fmtCoord(H - 10)}" text-anchor="middle">${escBenchHtml(TIER_DISPLAY[tier])}</text>`
    );
  });

  return `<svg class="chart" id="benchF1Chart" viewBox="0 0 ${W} ${H}" role="img" aria-label="Per-tier precision, recall, and F1 grouped bar chart">
${gridLines.join('\n')}
<line class="svg-axis" x1="${fmtCoord(padL)}" y1="${fmtCoord(padT)}" x2="${fmtCoord(padL)}" y2="${fmtCoord(padT + plotH)}"/>
<line class="svg-axis" x1="${fmtCoord(padL)}" y1="${fmtCoord(padT + plotH)}" x2="${fmtCoord(W - padR)}" y2="${fmtCoord(padT + plotH)}"/>
${bars.join('\n')}
</svg>`;
}

function renderConfusionMatrixSvg(report) {
  const W = 420;
  const H = 220;
  const padL = 92;
  const padT = 38;
  const cellW = 96;
  const cellH = 48;
  const gap = 8;
  const cm = (report && report.confusionMatrix) || {};

  const parts = [];
  parts.push(
    `<text class="svg-label" x="${fmtCoord(padL + (cellW * 3 + gap * 2) / 2)}" y="14" text-anchor="middle">Predicted Tier</text>`
  );

  BENCH_TIERS.forEach((col, cIdx) => {
    const cx = padL + cIdx * (cellW + gap) + cellW / 2;
    parts.push(`<text class="svg-label" x="${fmtCoord(cx)}" y="30" text-anchor="middle">${escBenchHtml(col)}</text>`);
  });

  BENCH_TIERS.forEach((exp, rIdx) => {
    const y = padT + rIdx * (cellH + gap);
    parts.push(
      `<text class="svg-label" x="${fmtCoord(padL - 8)}" y="${fmtCoord(y + cellH / 2 + 4)}" text-anchor="end">${escBenchHtml(exp)}</text>`
    );
    const row = cm[exp] || {};
    BENCH_TIERS.forEach((pred, cIdx) => {
      const x = padL + cIdx * (cellW + gap);
      const count = Math.max(0, Math.round(safeNonNeg(row[pred], BENCH_MAX_ROWS)));
      const isDiag = exp === pred;
      const cls = isDiag
        ? count > 0
          ? 'cm-cell-diag-hi'
          : 'cm-cell-diag-lo'
        : count > 0
          ? 'cm-cell-err-hi'
          : 'cm-cell-err-lo';
      parts.push(
        `<rect class="${cls}" x="${fmtCoord(x)}" y="${fmtCoord(y)}" width="${fmtCoord(cellW)}" height="${fmtCoord(cellH)}" rx="6"/>` +
          `<text class="svg-val" x="${fmtCoord(x + cellW / 2)}" y="${fmtCoord(y + cellH / 2 + 4)}" text-anchor="middle">${escBenchHtml(String(count))}</text>`
      );
    });
  });

  return `<svg class="chart" id="benchConfusionSvg" viewBox="0 0 ${W} ${H}" role="img" aria-label="3x3 expected vs predicted routing confusion matrix">
${parts.join('\n')}
</svg>`;
}

/**
 * Render a standalone, 100% airgapped dark-mode executive HTML report with inline SVG
 * Per-Tier F1 Bar Chart and 3x3 Confusion Matrix heatmap.
 * Zero <script>, zero on*= handlers, zero inline style=, zero <form>, zero external URLs.
 */
export function formatBenchHtml(report) {
  const r = report || computeRoutingBenchmark();
  const s = r.summary || {};
  const pol = r.policy || {};
  const pt = r.perTier || {};
  const rawGrade = String(r.grade ?? '');
  const safeGrade = Object.hasOwn(ALLOWED_HTML_GRADES, rawGrade) ? ALLOWED_HTML_GRADES[rawGrade] : 'PASS';
  const safeLookbackDays = Math.max(0, Math.round(finiteNum(r.lookbackDays)));
  const safeTotalCases = Math.max(0, Math.round(finiteNum(s.totalCases)));
  const safeCorrect = Math.max(0, Math.round(finiteNum(s.correctCount)));
  const safeMisrouted = Math.max(0, Math.round(finiteNum(s.misroutedCount)));

  const kpi = (label, value, note = '') =>
    `<div class="kpi"><div class="kpi-label">${escBenchHtml(label)}</div><div class="kpi-value">${escBenchHtml(value)}</div>${note ? `<div class="kpi-note">${escBenchHtml(note)}</div>` : ''}</div>`;

  const tierRows = BENCH_TIERS.map((t) => {
    const m = pt[t] || {};
    return (
      `<tr><td><strong>${escBenchHtml(TIER_DISPLAY[t])}</strong></td>` +
      `<td class="num">${escBenchHtml(String(Math.max(0, Math.round(finiteNum(m.support)))))}</td>` +
      `<td class="num">${escBenchHtml(String(Math.max(0, Math.round(finiteNum(m.predicted)))))}</td>` +
      `<td class="num">${escBenchHtml(pctStr(clampPct(m.precisionPct)))}</td>` +
      `<td class="num">${escBenchHtml(pctStr(clampPct(m.recallPct)))}</td>` +
      `<td class="num">${escBenchHtml(pctStr(clampPct(m.f1Pct)))}</td></tr>`
    );
  }).join('\n');

  const casesList = Array.isArray(r.cases) ? r.cases : [];
  const caseRows = casesList.length
    ? casesList
        .slice(0, MAX_CASE_PREVIEW_ROWS)
        .map(
          (c) =>
            `<tr><td><strong>${escBenchHtml(c && c.id ? c.id : 'BENCH')}</strong></td>` +
            `<td>${escBenchHtml(c && c.category ? c.category : 'unknown')}</td>` +
            `<td>${escBenchHtml(c && c.title ? c.title : '')}</td>` +
            `<td>${escBenchHtml(c && c.expectedTier ? c.expectedTier : 'unknown')}</td>` +
            `<td>${escBenchHtml(c && c.predictedTier ? c.predictedTier : 'unknown')}</td>` +
            `<td>${htmlBadge(c && c.matched ? 'MATCH' : 'MISROUTE')}</td>` +
            `<td class="num">${escBenchHtml(usd(safeNonNeg(c && c.misrouteCostUsd, MAX_ENTRY_COST_USD)))}</td></tr>`
        )
        .join('\n')
    : '<tr><td colspan="7">No benchmark cases evaluated in this window.</td></tr>';

  const safeGenAt = cleanSecretSafe(String(r.generatedAt || '').replace('T', ' ').replace(/\.\d+Z$/, ' UTC'));

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="${BENCH_HTML_CSP}">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<meta name="color-scheme" content="dark">
<title>AgentRelay Routing Benchmark · ${escBenchHtml(safeGrade)}</title>
<style>${BENCH_HTML_CSS}</style>
</head>
<body>
<main>
<header>
  <div>
    <h1>AgentRelay Routing Policy Benchmark &amp; Misroute-Cost Report</h1>
    <p class="meta">Source: ${escBenchHtml(r.source || 'golden')} · Workspace: ${escBenchHtml(r.workspace || 'all')} · Lookback: ${escBenchHtml(String(safeLookbackDays))}d · Cases: ${escBenchHtml(String(safeTotalCases))} (${escBenchHtml(String(safeCorrect))} exact, ${escBenchHtml(String(safeMisrouted))} misrouted) · Generated ${escBenchHtml(safeGenAt)}${r.appVersion ? ` · AgentRelay v${escBenchHtml(r.appVersion)}` : ''}</p>
  </div>
  <div>${htmlBadge(safeGrade)}</div>
</header>

<section id="summary">
  <h2>Executive Benchmark Summary</h2>
  <p class="meta">${escBenchHtml(r.advice)} Thresholds: localMaxChars=${escBenchHtml(String(Math.round(finiteNum(pol.localMaxChars))))}, overflowMinChars=${escBenchHtml(String(Math.round(finiteNum(pol.overflowMinChars))))}, localMaxOutputTokens=${escBenchHtml(String(Math.round(finiteNum(pol.localMaxOutputTokens))))}.</p>
  <div class="kpis">
    ${kpi('Routing Accuracy', pctStr(clampPct(s.accuracyPct)), `${safeCorrect}/${safeTotalCases} exact`)}
    ${kpi('Tier 1 Local F1', pctStr(clampPct(pt.local && pt.local.f1Pct)), `P ${pctStr(clampPct(pt.local && pt.local.precisionPct))} / R ${pctStr(clampPct(pt.local && pt.local.recallPct))}`)}
    ${kpi('Tier 2 Overflow F1', pctStr(clampPct(pt.overflow && pt.overflow.f1Pct)), `P ${pctStr(clampPct(pt.overflow && pt.overflow.precisionPct))} / R ${pctStr(clampPct(pt.overflow && pt.overflow.recallPct))}`)}
    ${kpi('Tier 3 Cloud F1', pctStr(clampPct(pt.cloud && pt.cloud.f1Pct)), `P ${pctStr(clampPct(pt.cloud && pt.cloud.precisionPct))} / R ${pctStr(clampPct(pt.cloud && pt.cloud.recallPct))}`)}
    ${kpi('Misroute Leakage', usd(safeNonNeg(s.misrouteCostLeakageUsd, MAX_TOTAL_COST_USD)), `Optimal ${usd(safeNonNeg(s.optimalCostUsd, MAX_TOTAL_COST_USD))} vs Actual ${usd(safeNonNeg(s.actualCostUsd, MAX_TOTAL_COST_USD))}`)}
    ${kpi('Savings Capture', pctStr(clampPct(s.savingsCapturePct)), `Engine p50 ${usStr(safeNonNeg(s.p50LatencyUs, MAX_LATENCY_US))} / p95 ${usStr(safeNonNeg(s.p95LatencyUs, MAX_LATENCY_US))}`)}
  </div>
</section>

<section id="visualizations">
  <h2>Per-Tier F1 &amp; 3x3 Confusion Matrix</h2>
  <div class="viz-grid">
    <div class="chart-wrap">
      <p class="chart-title">Per-Tier Precision / Recall / F1 (%)</p>
      <p class="chart-sub">Classification quality across Tier 1 Local, Tier 2 Overflow, and Tier 3 Cloud.</p>
      ${renderPerTierF1Svg(r)}
      <div class="legend">
        <span class="leg-item"><span class="leg-swatch sw-precision"></span>Precision</span>
        <span class="leg-item"><span class="leg-swatch sw-recall"></span>Recall</span>
        <span class="leg-item"><span class="leg-swatch sw-f1"></span>F1 Score</span>
      </div>
    </div>
    <div class="chart-wrap">
      <p class="chart-title">3x3 Confusion Matrix (Expected vs. Predicted)</p>
      <p class="chart-sub">Green diagonal cells represent exact tier hits; red off-diagonal cells flag misroutes.</p>
      ${renderConfusionMatrixSvg(r)}
    </div>
  </div>
</section>

<section id="perTier">
  <h2>Per-Tier Classification Table</h2>
  <table>
    <thead>
      <tr>
        <th scope="col">Tier</th>
        <th scope="col" class="num">Support</th>
        <th scope="col" class="num">Predicted</th>
        <th scope="col" class="num">Precision</th>
        <th scope="col" class="num">Recall</th>
        <th scope="col" class="num">F1 Score</th>
      </tr>
    </thead>
    <tbody>
${tierRows}
    </tbody>
  </table>
</section>

<section id="cases">
  <h2>Case Breakdown</h2>
  <table>
    <thead>
      <tr>
        <th scope="col">ID</th>
        <th scope="col">Category</th>
        <th scope="col">Prompt / Entry</th>
        <th scope="col">Expected</th>
        <th scope="col">Predicted</th>
        <th scope="col">Status</th>
        <th scope="col" class="num">Leakage USD</th>
      </tr>
    </thead>
    <tbody>
${caseRows}
    </tbody>
  </table>
</section>

<footer>Generated offline by AgentRelay: 100% airgapped zero-CDN HTML with inline SVG charts, zero JavaScript, zero inline style attributes, secrets scrubbed and URLs defanged.</footer>
</main>
</body>
</html>
`;
}

/** Convenience wrapper: build routing benchmark + render standalone airgapped dark-mode HTML report. */
export function buildBenchHtmlReport(source, options = {}, extra = {}) {
  return formatBenchHtml(buildRoutingBenchmark(source, options, extra));
}
