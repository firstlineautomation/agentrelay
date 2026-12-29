/**
 * v2.5.0 — Routing Policy Diff & Cost/Quota Recommendation Advisor
 * (zero external dependencies, zero network calls, 100% read-only).
 *
 * Analyzes either real historical ledger rows (read-only SQLite `PRAGMA query_only = ON`,
 * bounded <= 250,000 rows, lookback 1..90 days) OR deterministic synthetic workload profiles
 * (`balanced`, `bulk-heavy`, `deep-review`) and produces:
 *
 *   1. Ranked Actionable Savings & Quota Recommendations (sorted by monthly USD & cloud-token impact):
 *      - `LOCAL_OFFLOAD_SHORT_CLOUD` : Tier 3 cloud calls <= 250 output tokens eligible for free Tier 1 local offload
 *      - `OVERFLOW_LARGE_CONTEXT`    : Large-context (> 15k chars) calls routing to Tier 3 cloud instead of Tier 2 overflow
 *      - `WORKSPACE_BURN_HOTSPOT`    : Dominant workspace spend concentration needing workspace preferLocal / cap
 *      - `PEAK_HOUR_QUOTA_PRESSURE`  : Peak UTC-hour cloud burst or budget cap pressure needing higher cloudReservePct
 *      - `SLA_LATENCY_BOTTLENECK`    : Tail latency bottleneck (oversized local outputs or > 10s SLA breach)
 *   2. Side-by-Side Routing Policy Diff (`current` vs `recommended` thresholds):
 *      - `localMaxChars`, `overflowMinChars`, `localMaxOutputTokens`, `cloudReservePct`
 *      - Exact non-double-counted counterfactual replay giving projected monthly USD savings,
 *        cloud quota % preserved, and p95 latency delta (ms).
 *   3. Health Score (0..100) + Optimization Grade (`OPTIMAL` | `TUNABLE` | `UNDER_OPTIMIZED`).
 *   4. Renderers:
 *      - `formatAdvisorText()`, `formatAdvisorJson()`, `formatAdvisorMarkdown()`
 *      - `formatAdvisorHtml()` — Standalone 100% airgapped dark-mode executive HTML report
 *        with SHA-256 `<meta>` CSP (`default-src 'none'; script-src 'none'; ...`),
 *        inline SVG Optimization Impact Bar Chart, zero external URLs, `defangUrls()`,
 *        `escHtml()`, and `scrubSecrets()`.
 */
import crypto from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { scrubSecrets } from './audit.mjs';
import { escHtml } from './report-html.mjs';
import { DEFAULT_BUDGET, DEFAULT_ROUTING_RULES } from './router.mjs';

export const ADVISOR_FORMAT = 'agentrelay-policy-advisor';
export const ADVISOR_SCHEMA_VERSION = 1;
export const ADVISOR_MIN_DAYS = 1;
export const ADVISOR_MAX_DAYS = 90;
export const ADVISOR_DEFAULT_DAYS = 30;
export const ADVISOR_MAX_ROWS = 250_000;
export const ADVISOR_MAX_BUDGET_USD = 1_000_000;
export const ADVISOR_MAX_WORKSPACE_LENGTH = 128;

export const ADVISOR_PROFILES = Object.freeze(['ledger', 'balanced', 'bulk-heavy', 'deep-review']);
export const ADVISOR_DEFAULT_PROFILE = 'ledger';
export const ADVISOR_GRADES = Object.freeze(['OPTIMAL', 'TUNABLE', 'UNDER_OPTIMIZED']);
export const ADVISOR_QUERY_PARAMS = Object.freeze(['days', 'profile', 'workspace', 'monthlyBudgetUsd']);

export const ADVISOR_SHORT_OUTPUT_CAP = 250;
export const ADVISOR_LARGE_CONTEXT_CHARS = 15_000;
export const ADVISOR_DEFAULT_LOCAL_MAX_CHARS = 12_000;
export const ADVISOR_DEFAULT_LOCAL_MAX_OUTPUT_TOKENS = 150;
export const ADVISOR_DEFAULT_CLOUD_RESERVE_PCT = 10;
export const ADVISOR_SLA_LATENCY_MS = 10_000;

const TIERS = Object.freeze(['local', 'overflow', 'cloud']);
const DAY = 86_400_000;
const HOUR = 3_600_000;
const MAX_ENTRY_COST_USD = 1e9;
const MAX_TOTAL_COST_USD = MAX_ENTRY_COST_USD * ADVISOR_MAX_ROWS;
const MAX_ENTRY_TOKENS = 1e12;
const MAX_TOTAL_TOKENS = MAX_ENTRY_TOKENS * ADVISOR_MAX_ROWS;
const MAX_ENTRY_LATENCY_MS = 3_600_000;

const DEFAULT_PRICING = Object.freeze({
  overflowInputPerM: DEFAULT_BUDGET.overflowInputPerM,
  overflowOutputPerM: DEFAULT_BUDGET.overflowOutputPerM,
  cloudInputPerM: DEFAULT_BUDGET.cloudInputPerM,
  cloudOutputPerM: DEFAULT_BUDGET.cloudOutputPerM,
});

const GRADE_ADVICE = Object.assign(Object.create(null), {
  OPTIMAL: 'Routing policy is well-tuned; local offload, overflow thresholds, and latency are within target.',
  TUNABLE: 'Routing policy has actionable optimization opportunities to cut monthly cloud spend and preserve quota.',
  UNDER_OPTIMIZED: 'Routing policy is leaking significant cloud spend or quota; apply the recommended threshold diff immediately.',
});

const SEVERITY_RANK = Object.assign(Object.create(null), {
  HIGH: 0,
  MEDIUM: 1,
  LOW: 2,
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
/* Strict option & query validation                                          */
/* ------------------------------------------------------------------------- */

function parseDays(value) {
  if (isBlank(value)) return ADVISOR_DEFAULT_DAYS;
  const n = typeof value === 'number' ? value : /^\s*-?\d+\s*$/.test(String(value)) ? Number(value) : NaN;
  if (!Number.isInteger(n) || n < ADVISOR_MIN_DAYS || n > ADVISOR_MAX_DAYS) {
    throw badRequest(`days must be a whole number between ${ADVISOR_MIN_DAYS} and ${ADVISOR_MAX_DAYS}`);
  }
  return n;
}

function parseProfile(value) {
  if (isBlank(value)) return ADVISOR_DEFAULT_PROFILE;
  const p = String(value).trim().toLowerCase();
  if (!ADVISOR_PROFILES.includes(p)) {
    throw badRequest(`profile must be one of: ${ADVISOR_PROFILES.join(', ')}`);
  }
  return p;
}

function parseWorkspace(value) {
  if (isBlank(value)) return null;
  if (typeof value !== 'string') throw badRequest('workspace must be a string');
  if (value.length > ADVISOR_MAX_WORKSPACE_LENGTH || CONTROL_CHARS_RE.test(value)) {
    throw badRequest(`workspace must be at most ${ADVISOR_MAX_WORKSPACE_LENGTH} printable characters`);
  }
  const w = value.trim();
  if (!w || w.toLowerCase() === 'all') return null;
  return w;
}

function parseMonthlyBudget(value) {
  if (isBlank(value)) return null;
  const str = typeof value === 'number' ? String(value) : String(value).trim();
  if (!/^\d+(?:\.\d+)?$/.test(str)) {
    throw badRequest(`monthlyBudgetUsd must be a number between 0 and ${ADVISOR_MAX_BUDGET_USD}`);
  }
  const n = Number(str);
  if (!Number.isFinite(n) || n < 0 || n > ADVISOR_MAX_BUDGET_USD) {
    throw badRequest(`monthlyBudgetUsd must be a number between 0 and ${ADVISOR_MAX_BUDGET_USD}`);
  }
  return round6(n);
}

/**
 * Validate & normalize advisor options. Throws Error with `statusCode: 400` on invalid input.
 */
export function normalizeAdvisorOptions({
  days,
  profile,
  workspace,
  monthlyBudgetUsd,
  monthlyBudget,
} = {}) {
  const budgetRaw = monthlyBudgetUsd !== undefined ? monthlyBudgetUsd : monthlyBudget;
  return {
    days: parseDays(days),
    profile: parseProfile(profile),
    workspace: parseWorkspace(workspace),
    monthlyBudgetUsd: parseMonthlyBudget(budgetRaw),
  };
}

/**
 * Validate URLSearchParams for GET /api/advise.
 * Strict allowlist: unknown, repeated, or out-of-bounds params throw 400 without echoing untrusted input.
 */
export function parseAdvisorQuery(searchParams) {
  const raw = Object.create(null);
  for (const name of new Set(searchParams.keys())) {
    if (!ADVISOR_QUERY_PARAMS.includes(name)) {
      throw badRequest(`unknown query parameter (allowed: ${ADVISOR_QUERY_PARAMS.join(', ')})`);
    }
    if (searchParams.getAll(name).length > 1) {
      throw badRequest(`${name} may only be given once`);
    }
    raw[name] = searchParams.get(name);
  }
  return normalizeAdvisorOptions(raw);
}

/* ------------------------------------------------------------------------- */
/* Pricing & deterministic synthetic workload profiles                       */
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

function estimateTierLatencyMs(tier, inputTokens, outputTokens) {
  const out = safeNonNeg(outputTokens, MAX_ENTRY_TOKENS);
  const inp = safeNonNeg(inputTokens, MAX_ENTRY_TOKENS);
  if (tier === 'local') {
    return Math.min(MAX_ENTRY_LATENCY_MS, Math.round(900 + Math.min(24_000, out * 9.5) + Math.min(2_500, inp * 0.12)));
  }
  if (tier === 'overflow') {
    return Math.min(MAX_ENTRY_LATENCY_MS, Math.round(1100 + Math.min(5_500, out * 0.85) + Math.min(1_500, inp * 0.04)));
  }
  return Math.min(MAX_ENTRY_LATENCY_MS, Math.round(1400 + Math.min(6_500, out * 0.75) + Math.min(1_800, inp * 0.05)));
}

/**
 * Generate a 100% deterministic synthetic workload for `balanced`, `bulk-heavy`, or `deep-review`.
 * Each profile exercises realistic optimization patterns:
 *   - `balanced`    : moderate local/overflow/cloud mix with tunable savings (TUNABLE)
 *   - `bulk-heavy`  : heavy short-output cloud waste + workspace burn hotspot + slow local burst (UNDER_OPTIMIZED)
 *   - `deep-review` : heavy >15k-char large-context cloud traffic + peak-hour cloud pressure (UNDER_OPTIMIZED)
 */
export function generateAdvisorSyntheticWorkload(
  profile,
  { days = ADVISOR_DEFAULT_DAYS, nowMs = Date.now(), workspace = null, pricing = null } = {}
) {
  const pName = parseProfile(profile);
  if (pName === 'ledger') return [];
  const rates = resolvePricing(pricing);
  const spanMs = Math.max(1, days) * DAY;
  const startMs = nowMs - spanMs;
  const fixedWs = workspace
    ? cleanSecretSafe(workspace).slice(0, ADVISOR_MAX_WORKSPACE_LENGTH).trim() || null
    : null;
  const rows = [];

  const pushRow = (idx, total, { ws, tier, inputTokens, outputTokens, latencyMs, hourOffset = null }) => {
    const cloudUsd = tokenCostUsd('cloud', inputTokens, outputTokens, rates);
    const actualUsd = tokenCostUsd(tier, inputTokens, outputTokens, rates);
    let ts = Math.round(startMs + ((idx + 0.5) / total) * spanMs);
    if (hourOffset !== null) {
      // Align timestamp to a deterministic UTC hour within the lookback window
      const dayBase = Math.floor(ts / DAY) * DAY;
      const candidate = dayBase + hourOffset * HOUR + (idx % 50) * 60_000;
      if (candidate >= startMs && candidate <= nowMs) ts = candidate;
    }
    rows.push({
      workspace: fixedWs || ws,
      tier,
      inputTokens,
      outputTokens,
      actualCostUsd: round6(actualUsd),
      estimatedCloudCostUsd: round6(cloudUsd),
      latencyMs,
      createdAt: new Date(ts).toISOString(),
    });
  };

  if (pName === 'balanced') {
    const total = 60;
    for (let i = 0; i < total; i++) {
      const wave = ((i * 7 + 3) % 11) / 10;
      if (i < 34) {
        // Healthy local routine calls
        pushRow(i, total, {
          ws: i % 2 === 0 ? 'core-app' : 'docs-ops',
          tier: 'local',
          inputTokens: Math.round(700 + 800 * wave),
          outputTokens: Math.round(120 + 100 * wave),
          latencyMs: Math.round(1300 + 900 * wave),
        });
      } else if (i < 48) {
        // Overflow calls
        pushRow(i, total, {
          ws: i % 3 === 0 ? 'docs-ops' : 'core-app',
          tier: 'overflow',
          inputTokens: Math.round(4500 + 3500 * wave),
          outputTokens: Math.round(500 + 350 * wave),
          latencyMs: Math.round(1800 + 1200 * wave),
        });
      } else if (i < 54) {
        // Short-output cloud calls (<= 250 out tokens) -> tunable offload to Tier 1 local
        pushRow(i, total, {
          ws: 'core-app',
          tier: 'cloud',
          inputTokens: Math.round(1100 + 900 * wave),
          outputTokens: Math.round(120 + 100 * wave),
          latencyMs: Math.round(2100 + 1100 * wave),
          hourOffset: 15,
        });
      } else {
        // Genuine interactive coding cloud calls
        pushRow(i, total, {
          ws: 'core-app',
          tier: 'cloud',
          inputTokens: Math.round(2400 + 1200 * wave),
          outputTokens: Math.round(750 + 450 * wave),
          latencyMs: Math.round(2400 + 1400 * wave),
        });
      }
    }
    return rows;
  }

  if (pName === 'bulk-heavy') {
    const total = 80;
    for (let i = 0; i < total; i++) {
      const wave = ((i * 5 + 1) % 10) / 10;
      if (i < 34) {
        // Routine short-output cloud waste (<= 250 out tokens) concentrated in bulk-pipeline + peak hour 16 UTC
        pushRow(i, total, {
          ws: 'bulk-pipeline',
          tier: 'cloud',
          inputTokens: Math.round(1200 + 1500 * wave),
          outputTokens: Math.round(90 + 140 * wave),
          latencyMs: Math.round(2000 + 1400 * wave),
          hourOffset: 16,
        });
      } else if (i < 46) {
        // Large-context >15k chars (inputTokens > 3750) hitting cloud
        pushRow(i, total, {
          ws: 'bulk-pipeline',
          tier: 'cloud',
          inputTokens: Math.round(6000 + 5000 * wave),
          outputTokens: Math.round(600 + 400 * wave),
          latencyMs: Math.round(3100 + 2200 * wave),
          hourOffset: 16,
        });
      } else if (i < 58) {
        // Oversized local outputs (> 250 tokens) creating SLA latency bottleneck
        pushRow(i, total, {
          ws: 'batch-jobs',
          tier: 'local',
          inputTokens: Math.round(2500 + 1200 * wave),
          outputTokens: Math.round(750 + 450 * wave),
          latencyMs: Math.round(10_800 + 4500 * wave),
        });
      } else if (i < 72) {
        pushRow(i, total, {
          ws: 'batch-jobs',
          tier: 'local',
          inputTokens: Math.round(700 + 600 * wave),
          outputTokens: Math.round(110 + 90 * wave),
          latencyMs: Math.round(1400 + 800 * wave),
        });
      } else {
        pushRow(i, total, {
          ws: 'docs-ops',
          tier: 'overflow',
          inputTokens: Math.round(5000 + 2500 * wave),
          outputTokens: Math.round(450 + 300 * wave),
          latencyMs: Math.round(1900 + 1100 * wave),
        });
      }
    }
    return rows;
  }

  // deep-review: heavy >15k-char large-context calls hitting Tier 3 cloud + peak-hour concentration + hotspot workspace
  const total = 72;
  for (let i = 0; i < total; i++) {
    const wave = ((i * 9 + 2) % 11) / 10;
    if (i < 32) {
      // Large-context (>15k chars = >3750 tokens) hitting Tier 3 cloud instead of Tier 2 overflow
      pushRow(i, total, {
        ws: 'bid-compliance',
        tier: 'cloud',
        inputTokens: Math.round(7500 + 9500 * wave),
        outputTokens: Math.round(900 + 700 * wave),
        latencyMs: Math.round(4200 + 4200 * wave),
        hourOffset: 14,
      });
    } else if (i < 44) {
      // Short-output cloud calls (<= 250 tokens)
      pushRow(i, total, {
        ws: 'bid-compliance',
        tier: 'cloud',
        inputTokens: Math.round(1300 + 1100 * wave),
        outputTokens: Math.round(110 + 120 * wave),
        latencyMs: Math.round(2200 + 1200 * wave),
        hourOffset: 14,
      });
    } else if (i < 58) {
      pushRow(i, total, {
        ws: 'legal-audit',
        tier: 'overflow',
        inputTokens: Math.round(6200 + 5000 * wave),
        outputTokens: Math.round(700 + 500 * wave),
        latencyMs: Math.round(2300 + 1800 * wave),
      });
    } else {
      pushRow(i, total, {
        ws: 'ops-notes',
        tier: 'local',
        inputTokens: Math.round(800 + 600 * wave),
        outputTokens: Math.round(130 + 90 * wave),
        latencyMs: Math.round(1350 + 850 * wave),
      });
    }
  }
  return rows;
}

/* ------------------------------------------------------------------------- */
/* Entry normalization & pure deterministic advisor engine                   */
/* ------------------------------------------------------------------------- */

function percentile(sortedAsc, p) {
  if (!sortedAsc.length) return 0;
  const idx = Math.min(sortedAsc.length - 1, Math.max(0, Math.ceil((p / 100) * sortedAsc.length) - 1));
  return round2(sortedAsc[idx]);
}

function normalizeEntry(row, pricing, charsPerToken) {
  if (!row || typeof row !== 'object') return null;
  const ts = typeof row.createdAt === 'number' ? row.createdAt : Date.parse(row.createdAt);
  if (!Number.isFinite(ts)) return null;
  const rawTier = String(row.tier ?? '').trim().toLowerCase();
  const tier = TIERS.includes(rawTier) ? rawTier : 'cloud';
  const inputTokens = safeNonNeg(row.inputTokens, MAX_ENTRY_TOKENS);
  const outputTokens = safeNonNeg(row.outputTokens, MAX_ENTRY_TOKENS);
  const totalTokens = Math.min(MAX_ENTRY_TOKENS, inputTokens + outputTokens);
  // Scrub secrets -> strip ANSI/control chars -> re-scrub secrets BEFORE truncating to 128-char workspace length limit
  const ws =
    cleanSecretSafe(String(row.workspace ?? 'default').trim())
      .slice(0, ADVISOR_MAX_WORKSPACE_LENGTH)
      .trim() || 'default';
  const actualCostUsd = safeNonNeg(row.actualCostUsd, MAX_ENTRY_COST_USD);
  const estCloud = safeNonNeg(row.estimatedCloudCostUsd, MAX_ENTRY_COST_USD);
  const rawChars = row.inputChars === null || row.inputChars === undefined || row.inputChars === '' ? NaN : Number(row.inputChars);
  const inputChars =
    Number.isFinite(rawChars) && rawChars > 0
      ? Math.min(MAX_ENTRY_TOKENS * 4, Math.round(rawChars))
      : Math.min(MAX_ENTRY_TOKENS * 4, Math.round(inputTokens * charsPerToken));
  const rawLatency = row.latencyMs === null || row.latencyMs === undefined || row.latencyMs === '' ? NaN : Number(row.latencyMs);
  const latencyMs =
    Number.isFinite(rawLatency) && rawLatency >= 0
      ? Math.min(MAX_ENTRY_LATENCY_MS, rawLatency)
      : estimateTierLatencyMs(tier, inputTokens, outputTokens);
  const inferredCloudUsd =
    estCloud > 0
      ? estCloud
      : tier === 'cloud' && actualCostUsd > 0
        ? actualCostUsd
        : totalTokens > 0
          ? tokenCostUsd('cloud', inputTokens, outputTokens, pricing)
          : 0.015;
  const utcHour = new Date(ts).getUTCHours();
  return {
    ts,
    utcHour: Number.isInteger(utcHour) && utcHour >= 0 && utcHour <= 23 ? utcHour : 0,
    tier,
    workspace: ws,
    inputTokens,
    outputTokens,
    totalTokens,
    inputChars,
    actualCostUsd,
    estimatedCloudCostUsd: safeNonNeg(inferredCloudUsd, MAX_ENTRY_COST_USD),
    latencyMs,
  };
}

function overflowCostForEntry(entry, pricing, overflowRatio) {
  if (entry.inputTokens + entry.outputTokens > 0) {
    return tokenCostUsd('overflow', entry.inputTokens, entry.outputTokens, pricing);
  }
  const base = entry.actualCostUsd > 0 ? entry.actualCostUsd : entry.estimatedCloudCostUsd;
  return safeNonNeg(base * overflowRatio, MAX_ENTRY_COST_USD);
}

function summarizeEntries(items, monthScale) {
  const counts = Object.assign(Object.create(null), { local: 0, overflow: 0, cloud: 0 });
  const costs = Object.assign(Object.create(null), { local: 0, overflow: 0, cloud: 0 });
  const tokens = Object.assign(Object.create(null), { local: 0, overflow: 0, cloud: 0 });
  const tierLatencies = Object.assign(Object.create(null), { local: [], overflow: [], cloud: [] });
  const allLatencies = [];
  let latencySum = 0;

  for (const item of items) {
    const t = Object.hasOwn(counts, item.tier) ? item.tier : 'cloud';
    counts[t] += 1;
    costs[t] = Math.min(MAX_TOTAL_COST_USD, costs[t] + safeNonNeg(item.costUsd, MAX_ENTRY_COST_USD));
    tokens[t] = Math.min(MAX_TOTAL_TOKENS, tokens[t] + safeNonNeg(item.totalTokens, MAX_ENTRY_TOKENS));
    tierLatencies[t].push(item.latencyMs);
    allLatencies.push(item.latencyMs);
    latencySum += item.latencyMs;
  }

  allLatencies.sort((a, b) => a - b);
  const requests = items.length;
  const tiers = Object.create(null);
  for (const t of TIERS) {
    tierLatencies[t].sort((a, b) => a - b);
    const lookbackCost = round6(costs[t]);
    tiers[t] = {
      requests: counts[t],
      pct: pct(counts[t], requests),
      tokens: Math.round(finiteNum(tokens[t])),
      costUsd: lookbackCost,
      monthlyCostUsd: round6(Math.min(MAX_TOTAL_COST_USD, lookbackCost * monthScale)),
      p95LatencyMs: percentile(tierLatencies[t], 95),
    };
  }

  const totalCostUsd = round6(tiers.local.costUsd + tiers.overflow.costUsd + tiers.cloud.costUsd);
  const monthlyCostUsd = round6(tiers.local.monthlyCostUsd + tiers.overflow.monthlyCostUsd + tiers.cloud.monthlyCostUsd);
  const totalTokens = Math.round(finiteNum(Math.min(MAX_TOTAL_TOKENS, tokens.local + tokens.overflow + tokens.cloud)));

  return {
    requests,
    totalTokens,
    cloudTokens: Math.round(finiteNum(tokens.cloud)),
    totalCostUsd,
    monthlyCostUsd,
    p50LatencyMs: percentile(allLatencies, 50),
    p95LatencyMs: percentile(allLatencies, 95),
    avgLatencyMs: requests > 0 ? round2(latencySum / requests) : 0,
    tiers: {
      local: tiers.local,
      overflow: tiers.overflow,
      cloud: tiers.cloud,
    },
  };
}

function resolveCurrentPolicy(routingRules, budget, resolvedCap) {
  const rr = routingRules && typeof routingRules === 'object' ? routingRules : {};
  const b = budget && typeof budget === 'object' ? budget : {};
  const rawLongCtx = Number(rr.longContextChars);
  const overflowMinChars =
    Number.isFinite(rawLongCtx) && rawLongCtx >= 100 && rawLongCtx <= 1_000_000
      ? Math.round(rawLongCtx)
      : DEFAULT_ROUTING_RULES.longContextChars;
  const rawLocalMaxChars = Number(rr.localMaxChars);
  const localMaxChars =
    Number.isFinite(rawLocalMaxChars) && rawLocalMaxChars >= 100 && rawLocalMaxChars <= 1_000_000
      ? Math.round(rawLocalMaxChars)
      : Math.min(overflowMinChars, ADVISOR_DEFAULT_LOCAL_MAX_CHARS);
  const rawLocalOut = Number(rr.localMaxOutputTokens);
  const localMaxOutputTokens =
    Number.isFinite(rawLocalOut) && rawLocalOut >= 32 && rawLocalOut <= 100_000
      ? Math.round(rawLocalOut)
      : ADVISOR_DEFAULT_LOCAL_MAX_OUTPUT_TOKENS;
  const rawReserve = Number(rr.cloudReservePct);
  const cloudReservePct =
    Number.isFinite(rawReserve) && rawReserve >= 0 && rawReserve <= 90
      ? Math.round(rawReserve)
      : ADVISOR_DEFAULT_CLOUD_RESERVE_PCT;
  const rawCpt = Number(rr.charsPerToken);
  const charsPerToken =
    Number.isFinite(rawCpt) && rawCpt >= 1 && rawCpt <= 16 ? rawCpt : DEFAULT_ROUTING_RULES.charsPerToken;

  return {
    localMaxChars,
    overflowMinChars,
    localMaxOutputTokens,
    cloudReservePct,
    charsPerToken,
    autoDowngradeToLocal: b.autoDowngradeToLocal === true,
    monthlyBudgetUsd: resolvedCap,
  };
}

/**
 * Pure, deterministic Routing Policy Optimizer & Recommendation Advisor.
 */
export function computePolicyAdvice({
  rows = [],
  days = ADVISOR_DEFAULT_DAYS,
  profile = ADVISOR_DEFAULT_PROFILE,
  workspace = null,
  monthlyBudgetUsd = undefined,
  monthlyBudget = undefined,
  configuredMonthlyCapUsd = null,
  pricing = null,
  routingRules = null,
  budget = null,
  nowMs = Date.now(),
  truncated = false,
  appVersion = '',
} = {}) {
  const opts = normalizeAdvisorOptions({
    days,
    profile,
    workspace,
    monthlyBudgetUsd: monthlyBudgetUsd !== undefined ? monthlyBudgetUsd : monthlyBudget,
  });

  const rates = resolvePricing(pricing || budget);
  const overflowRatio =
    rates.cloudInputPerM + rates.cloudOutputPerM > 0
      ? Math.max(
          0,
          Math.min(1, (rates.overflowInputPerM + rates.overflowOutputPerM) / (rates.cloudInputPerM + rates.cloudOutputPerM))
        )
      : 0.15;

  const cfgCap =
    configuredMonthlyCapUsd !== null &&
    configuredMonthlyCapUsd !== undefined &&
    Number.isFinite(Number(configuredMonthlyCapUsd)) &&
    Number(configuredMonthlyCapUsd) >= 0
      ? round6(Math.min(ADVISOR_MAX_BUDGET_USD, Number(configuredMonthlyCapUsd)))
      : budget && Number.isFinite(Number(budget.monthlyCapUsd)) && Number(budget.monthlyCapUsd) > 0
        ? round6(Math.min(ADVISOR_MAX_BUDGET_USD, Number(budget.monthlyCapUsd)))
        : null;

  let resolvedCap = null;
  let budgetCapSource = 'none';
  if (opts.monthlyBudgetUsd !== null) {
    resolvedCap = opts.monthlyBudgetUsd;
    budgetCapSource = 'override';
  } else if (cfgCap !== null) {
    resolvedCap = cfgCap;
    budgetCapSource = 'configured';
  }

  const filterWs = opts.workspace
    ? cleanSecretSafe(opts.workspace).slice(0, ADVISOR_MAX_WORKSPACE_LENGTH).trim() || null
    : null;

  const currentPolicy = resolveCurrentPolicy(routingRules, budget, resolvedCap);
  const workloadSource = opts.profile === 'ledger' ? 'ledger' : 'synthetic';
  const rawRows =
    workloadSource === 'synthetic'
      ? generateAdvisorSyntheticWorkload(opts.profile, {
          days: opts.days,
          nowMs,
          workspace: filterWs,
          pricing: rates,
        })
      : Array.isArray(rows)
        ? rows
        : [];

  const cutoffMs = nowMs - opts.days * DAY;
  const workspaceSet = new Set();
  const entries = [];
  for (const r of rawRows) {
    const e = normalizeEntry(r, rates, currentPolicy.charsPerToken);
    if (!e) continue;
    if (e.ts < cutoffMs || e.ts > nowMs + 60_000) continue;
    workspaceSet.add(e.workspace);
    if (filterWs && e.workspace !== filterWs) continue;
    entries.push(e);
  }
  entries.sort((a, b) => a.ts - b.ts);

  const monthScale = 30 / Math.max(1, opts.days);
  const baselineItems = entries.map((e) => ({
    tier: e.tier,
    costUsd: e.actualCostUsd,
    totalTokens: e.totalTokens,
    latencyMs: e.latencyMs,
  }));
  const baseline = summarizeEntries(baselineItems, monthScale);

  const totalReqs = entries.length;
  const baselineCloudTokensMonthly = Math.min(MAX_TOTAL_TOKENS, Math.round(baseline.cloudTokens * monthScale));

  // Aggregate per-workspace & per-UTC-hour stats using null-prototype maps
  const wsStats = Object.create(null);
  const hourCloudCounts = Object.create(null);
  const hourAllCounts = Object.create(null);
  const shortCloudEligible = [];
  const largeContextCloud = [];
  const oversizedLocal = [];
  const slaBreachEntries = [];

  for (const e of entries) {
    if (!Object.hasOwn(wsStats, e.workspace)) {
      wsStats[e.workspace] = {
        workspace: e.workspace,
        requests: 0,
        localRequests: 0,
        paidRequests: 0,
        costUsd: 0,
        cloudTokens: 0,
      };
    }
    const ws = wsStats[e.workspace];
    ws.requests += 1;
    if (e.tier === 'local') ws.localRequests += 1;
    else ws.paidRequests += 1;
    ws.costUsd = Math.min(MAX_TOTAL_COST_USD, ws.costUsd + e.actualCostUsd);
    if (e.tier === 'cloud') ws.cloudTokens = Math.min(MAX_TOTAL_TOKENS, ws.cloudTokens + e.totalTokens);

    const hKey = String(e.utcHour);
    hourAllCounts[hKey] = (Object.hasOwn(hourAllCounts, hKey) ? hourAllCounts[hKey] : 0) + 1;
    if (e.tier === 'cloud') {
      hourCloudCounts[hKey] = (Object.hasOwn(hourCloudCounts, hKey) ? hourCloudCounts[hKey] : 0) + 1;
    }

    if (e.tier === 'cloud' && e.outputTokens <= ADVISOR_SHORT_OUTPUT_CAP && e.inputChars <= ADVISOR_LARGE_CONTEXT_CHARS) {
      shortCloudEligible.push(e);
    } else if (e.tier === 'cloud' && e.inputChars > ADVISOR_LARGE_CONTEXT_CHARS) {
      largeContextCloud.push(e);
    }

    if (e.tier === 'local' && (e.outputTokens > ADVISOR_SHORT_OUTPUT_CAP || e.latencyMs > 6_000)) {
      oversizedLocal.push(e);
    }
    if (e.latencyMs > ADVISOR_SLA_LATENCY_MS) {
      slaBreachEntries.push(e);
    }
  }

  // Build workspace breakdown list
  const workspaceBreakdown = Object.keys(wsStats)
    .map((k) => {
      const w = wsStats[k];
      return {
        workspace: w.workspace,
        requests: w.requests,
        localSharePct: pct(w.localRequests, w.requests),
        costUsd: round6(w.costUsd),
        monthlyCostUsd: round6(Math.min(MAX_TOTAL_COST_USD, w.costUsd * monthScale)),
        spendSharePct: pct(w.costUsd, baseline.totalCostUsd),
      };
    })
    .sort((a, b) => b.monthlyCostUsd - a.monthlyCostUsd || cmpStr(a.workspace, b.workspace));

  // Build recommended policy thresholds based on observed findings
  const recommendedPolicy = {
    localMaxChars: currentPolicy.localMaxChars,
    overflowMinChars: currentPolicy.overflowMinChars,
    localMaxOutputTokens: currentPolicy.localMaxOutputTokens,
    cloudReservePct: currentPolicy.cloudReservePct,
    autoDowngradeToLocal: currentPolicy.autoDowngradeToLocal,
    monthlyBudgetUsd: currentPolicy.monthlyBudgetUsd,
  };

  const recommendations = [];
  let healthPenalty = 0;

  // 1. Tier 1 Free Local Offload (cloud requests <= 250 output tokens)
  if (shortCloudEligible.length > 0) {
    let rawUsd = 0;
    let rawTok = 0;
    let maxShortChars = 0;
    for (const e of shortCloudEligible) {
      rawUsd = Math.min(MAX_TOTAL_COST_USD, rawUsd + e.actualCostUsd);
      rawTok = Math.min(MAX_TOTAL_TOKENS, rawTok + e.totalTokens);
      if (e.inputChars > maxShortChars) maxShortChars = e.inputChars;
    }
    const monthlySavingsUsd = round6(Math.min(MAX_TOTAL_COST_USD, rawUsd * monthScale));
    const cloudTokensSavedMonthly = Math.round(finiteNum(Math.min(MAX_TOTAL_TOKENS, rawTok * monthScale)));
    const cloudQuotaSavedPct = pct(cloudTokensSavedMonthly, baselineCloudTokensMonthly);
    const affectedPct = pct(shortCloudEligible.length, totalReqs);

    recommendedPolicy.localMaxOutputTokens = ADVISOR_SHORT_OUTPUT_CAP;
    if (maxShortChars > recommendedPolicy.localMaxChars && maxShortChars <= ADVISOR_LARGE_CONTEXT_CHARS) {
      recommendedPolicy.localMaxChars = Math.min(ADVISOR_LARGE_CONTEXT_CHARS, Math.ceil(maxShortChars / 1000) * 1000);
    } else if (recommendedPolicy.localMaxChars < ADVISOR_LARGE_CONTEXT_CHARS && shortCloudEligible.length >= 3) {
      recommendedPolicy.localMaxChars = ADVISOR_LARGE_CONTEXT_CHARS;
    }

    const severity = affectedPct >= 20 || monthlySavingsUsd >= 10 ? 'HIGH' : affectedPct >= 8 || monthlySavingsUsd >= 2 ? 'MEDIUM' : 'LOW';
    const pen = Math.min(25, Math.round(6 + affectedPct * 0.6));
    healthPenalty += pen;

    recommendations.push({
      id: 'LOCAL_OFFLOAD_SHORT_CLOUD',
      category: 'LOCAL_OFFLOAD',
      severity,
      title: 'Offload short-output cloud calls (<= 250 tokens) to free Tier 1 local',
      summary: `${shortCloudEligible.length} cloud request(s) (${affectedPct}%) produced <= ${ADVISOR_SHORT_OUTPUT_CAP} output tokens within 15k chars and can run free on Tier 1 local.`,
      affectedRequests: shortCloudEligible.length,
      affectedPct,
      monthlySavingsUsd,
      cloudTokensSavedMonthly,
      cloudQuotaSavedPct,
      p95LatencyDeltaMs: 0,
      policyParam: 'localMaxOutputTokens',
      action: `Raise localMaxOutputTokens to ${ADVISOR_SHORT_OUTPUT_CAP} and localMaxChars to ${recommendedPolicy.localMaxChars} to route routine calls to Tier 1 local.`,
    });
  }

  // 2. Tier 2 Low-Cost Overflow for Large-Context (> 15k chars) Cloud Calls
  if (largeContextCloud.length > 0) {
    let rawSavedUsd = 0;
    let rawTok = 0;
    for (const e of largeContextCloud) {
      const ovCost = overflowCostForEntry(e, rates, overflowRatio);
      rawSavedUsd = Math.min(MAX_TOTAL_COST_USD, rawSavedUsd + Math.max(0, e.actualCostUsd - ovCost));
      rawTok = Math.min(MAX_TOTAL_TOKENS, rawTok + e.totalTokens);
    }
    const monthlySavingsUsd = round6(Math.min(MAX_TOTAL_COST_USD, rawSavedUsd * monthScale));
    const cloudTokensSavedMonthly = Math.round(finiteNum(Math.min(MAX_TOTAL_TOKENS, rawTok * monthScale)));
    const cloudQuotaSavedPct = pct(cloudTokensSavedMonthly, baselineCloudTokensMonthly);
    const affectedPct = pct(largeContextCloud.length, totalReqs);

    recommendedPolicy.overflowMinChars =
      currentPolicy.overflowMinChars > ADVISOR_LARGE_CONTEXT_CHARS
        ? ADVISOR_LARGE_CONTEXT_CHARS
        : Math.min(currentPolicy.overflowMinChars, 12_000);

    const severity = affectedPct >= 15 || monthlySavingsUsd >= 15 ? 'HIGH' : affectedPct >= 5 || monthlySavingsUsd >= 3 ? 'MEDIUM' : 'LOW';
    const pen = Math.min(25, Math.round(7 + affectedPct * 0.65));
    healthPenalty += pen;

    recommendations.push({
      id: 'OVERFLOW_LARGE_CONTEXT',
      category: 'OVERFLOW_ROUTING',
      severity,
      title: 'Route large-context (> 15k chars) cloud calls to Tier 2 low-cost overflow',
      summary: `${largeContextCloud.length} cloud request(s) (${affectedPct}%) exceeded 15,000 chars and can shift to Tier 2 low-cost overflow with ZDR enabled.`,
      affectedRequests: largeContextCloud.length,
      affectedPct,
      monthlySavingsUsd,
      cloudTokensSavedMonthly,
      cloudQuotaSavedPct,
      p95LatencyDeltaMs: 0,
      policyParam: 'overflowMinChars',
      action: `Enforce overflowMinChars = ${recommendedPolicy.overflowMinChars} chars so long prompts automatically route to Tier 2 overflow.`,
    });
  }

  // 3. Workspace Burn Hotspots
  const topWs = workspaceBreakdown[0] || null;
  if (
    topWs &&
    topWs.monthlyCostUsd > 0 &&
    ((workspaceBreakdown.length >= 2 && topWs.spendSharePct >= 45 && topWs.localSharePct < 60) ||
      (resolvedCap !== null && resolvedCap > 0 && topWs.monthlyCostUsd >= resolvedCap * 0.5) ||
      (topWs.monthlyCostUsd >= 5 && topWs.localSharePct < 35))
  ) {
    const estWsSaveUsd = round6(Math.min(MAX_TOTAL_COST_USD, topWs.monthlyCostUsd * 0.3));
    const wsObj = wsStats[topWs.workspace];
    const wsCloudTokMo = Math.round(finiteNum(Math.min(MAX_TOTAL_TOKENS, (wsObj ? wsObj.cloudTokens : 0) * monthScale * 0.3)));
    const severity = topWs.spendSharePct >= 65 || (resolvedCap !== null && topWs.monthlyCostUsd > resolvedCap) ? 'HIGH' : 'MEDIUM';
    healthPenalty += severity === 'HIGH' ? 14 : 8;

    recommendations.push({
      id: 'WORKSPACE_BURN_HOTSPOT',
      category: 'WORKSPACE_HOTSPOT',
      severity,
      title: `Contain burn hotspot in workspace "${topWs.workspace}"`,
      summary: `Workspace "${topWs.workspace}" drives ${topWs.spendSharePct}% of total spend ($${topWs.monthlyCostUsd.toFixed(2)}/mo, ${topWs.localSharePct}% local offload).`,
      affectedRequests: topWs.requests,
      affectedPct: pct(topWs.requests, totalReqs),
      monthlySavingsUsd: estWsSaveUsd,
      cloudTokensSavedMonthly: wsCloudTokMo,
      cloudQuotaSavedPct: pct(wsCloudTokMo, baselineCloudTokensMonthly),
      p95LatencyDeltaMs: 0,
      policyParam: 'cloudReservePct',
      workspace: topWs.workspace,
      action: `Set preferLocal=true and a dedicated monthly cap on workspace "${topWs.workspace}" via agentrelay workspace set.`,
    });
  }

  // 4. Peak-Hour Quota Pressure & Cloud Reserve Headroom
  let peakHour = 0;
  let peakHourCloudReqs = 0;
  for (const hKey of Object.keys(hourCloudCounts)) {
    const c = hourCloudCounts[hKey];
    if (c > peakHourCloudReqs) {
      peakHourCloudReqs = c;
      peakHour = Number(hKey);
    }
  }
  const cloudReqs = baseline.tiers.cloud.requests;
  const cloudSharePct = baseline.tiers.cloud.pct;
  const peakConcentrationPct = pct(peakHourCloudReqs, cloudReqs);
  const budgetOverPressure = resolvedCap !== null && resolvedCap > 0 && baseline.monthlyCostUsd >= resolvedCap * 0.8;

  if ((peakHourCloudReqs >= 3 && peakConcentrationPct >= 25) || cloudSharePct >= 35 || budgetOverPressure) {
    const targetReserve = cloudSharePct >= 50 || budgetOverPressure ? 25 : 20;
    recommendedPolicy.cloudReservePct = Math.max(currentPolicy.cloudReservePct, targetReserve);
    if (budgetOverPressure) recommendedPolicy.autoDowngradeToLocal = true;

    const peakLabel = `${String(peakHour).padStart(2, '0')}:00 UTC`;
    const estPeakSaveUsd = round6(Math.min(MAX_TOTAL_COST_USD, baseline.tiers.cloud.monthlyCostUsd * 0.15));
    const estPeakTok = Math.round(finiteNum(Math.min(MAX_TOTAL_TOKENS, baselineCloudTokensMonthly * 0.15)));
    const severity = cloudSharePct >= 50 || budgetOverPressure ? 'HIGH' : 'MEDIUM';
    healthPenalty += severity === 'HIGH' ? 18 : 10;

    recommendations.push({
      id: 'PEAK_HOUR_QUOTA_PRESSURE',
      category: 'PEAK_QUOTA_PRESSURE',
      severity,
      title: `Relieve peak-hour cloud quota pressure (${peakLabel})`,
      summary: `Tier 3 cloud absorbs ${cloudSharePct}% of traffic with ${peakConcentrationPct}% of cloud bursts at ${peakLabel}${budgetOverPressure ? ` (projected $${baseline.monthlyCostUsd.toFixed(2)}/mo vs $${resolvedCap.toFixed(2)} cap)` : ''}.`,
      affectedRequests: peakHourCloudReqs || cloudReqs,
      affectedPct: pct(peakHourCloudReqs || cloudReqs, totalReqs),
      monthlySavingsUsd: estPeakSaveUsd,
      cloudTokensSavedMonthly: estPeakTok,
      cloudQuotaSavedPct: pct(estPeakTok, baselineCloudTokensMonthly),
      p95LatencyDeltaMs: 0,
      policyParam: 'cloudReservePct',
      action: `Raise cloudReservePct from ${currentPolicy.cloudReservePct}% to ${recommendedPolicy.cloudReservePct}%${budgetOverPressure ? ' and enable autoDowngradeToLocal' : ''} to protect interactive coding quota during ${peakLabel} bursts.`,
    });
  }

  // 5. SLA Latency Bottleneck (oversized local outputs or >10s tail latency)
  const hasLocalLatencyIssue = oversizedLocal.length > 0 && (baseline.tiers.local.p95LatencyMs > 6_000 || slaBreachEntries.length > 0);
  const hasOverallLatencyIssue = baseline.p95LatencyMs > ADVISOR_SLA_LATENCY_MS || slaBreachEntries.length > 0;
  if (hasLocalLatencyIssue || hasOverallLatencyIssue) {
    if (oversizedLocal.length > 0) {
      recommendedPolicy.localMaxOutputTokens = Math.min(recommendedPolicy.localMaxOutputTokens, ADVISOR_SHORT_OUTPUT_CAP);
      if (recommendedPolicy.localMaxChars > 12_000 && baseline.tiers.local.p95LatencyMs > ADVISOR_SLA_LATENCY_MS) {
        recommendedPolicy.localMaxChars = 12_000;
      }
    } else if (recommendedPolicy.localMaxChars > 8_000) {
      recommendedPolicy.localMaxChars = 8_000;
    }
    const affected = oversizedLocal.length > 0 ? oversizedLocal.length : slaBreachEntries.length;
    const affectedPct = pct(affected, totalReqs);
    const severity = baseline.p95LatencyMs > ADVISOR_SLA_LATENCY_MS ? 'HIGH' : 'MEDIUM';
    healthPenalty += severity === 'HIGH' ? 15 : 8;

    recommendations.push({
      id: 'SLA_LATENCY_BOTTLENECK',
      category: 'SLA_LATENCY',
      severity,
      title: 'Eliminate SLA tail-latency bottleneck on oversized local / slow requests',
      summary: `Observed p95 latency is ${Math.round(baseline.p95LatencyMs)} ms (Tier 1 local p95: ${Math.round(baseline.tiers.local.p95LatencyMs)} ms, ${slaBreachEntries.length} request(s) > ${ADVISOR_SLA_LATENCY_MS} ms).`,
      affectedRequests: affected,
      affectedPct,
      monthlySavingsUsd: 0,
      cloudTokensSavedMonthly: 0,
      cloudQuotaSavedPct: 0,
      p95LatencyDeltaMs: 0, // populated from exact counterfactual replay below
      policyParam: 'localMaxChars',
      action: `Cap localMaxOutputTokens at ${recommendedPolicy.localMaxOutputTokens} and route longer generations to Tier 2 overflow to stay below ${ADVISOR_SLA_LATENCY_MS} ms SLA.`,
    });
  }

  // Enforce invariant: Tier 1 localMaxChars must never exceed Tier 2 overflowMinChars
  if (recommendedPolicy.localMaxChars > recommendedPolicy.overflowMinChars) {
    recommendedPolicy.localMaxChars = recommendedPolicy.overflowMinChars;
  }

  // Exact counterfactual replay under recommendedPolicy (zero double-counting!)
  const projectedItems = entries.map((e) => {
    // Cloud -> Tier 1 local if within recommended local output & char bounds
    if (
      e.tier === 'cloud' &&
      e.outputTokens <= recommendedPolicy.localMaxOutputTokens &&
      e.inputChars <= recommendedPolicy.localMaxChars &&
      shortCloudEligible.length > 0
    ) {
      return {
        tier: 'local',
        costUsd: 0,
        totalTokens: e.totalTokens,
        latencyMs: estimateTierLatencyMs('local', e.inputTokens, e.outputTokens),
      };
    }
    // Cloud -> Tier 2 overflow if above recommended overflowMinChars
    if (e.tier === 'cloud' && e.inputChars > recommendedPolicy.overflowMinChars && largeContextCloud.length > 0) {
      return {
        tier: 'overflow',
        costUsd: overflowCostForEntry(e, rates, overflowRatio),
        totalTokens: e.totalTokens,
        latencyMs: estimateTierLatencyMs('overflow', e.inputTokens, e.outputTokens),
      };
    }
    // Oversized Tier 1 local -> Tier 2 overflow when latency bottleneck detected
    if (
      e.tier === 'local' &&
      hasLocalLatencyIssue &&
      (e.outputTokens > recommendedPolicy.localMaxOutputTokens || e.latencyMs > 6_000)
    ) {
      return {
        tier: 'overflow',
        costUsd: overflowCostForEntry(e, rates, overflowRatio),
        totalTokens: e.totalTokens,
        latencyMs: estimateTierLatencyMs('overflow', e.inputTokens, e.outputTokens),
      };
    }
    return {
      tier: e.tier,
      costUsd: e.actualCostUsd,
      totalTokens: e.totalTokens,
      latencyMs: e.latencyMs,
    };
  });

  const projectedSummary = summarizeEntries(projectedItems, monthScale);
  const projectedMonthlySavingsUsd = round6(Math.max(0, baseline.monthlyCostUsd - projectedSummary.monthlyCostUsd));
  const projectedMonthlySavingsPct = pct(projectedMonthlySavingsUsd, baseline.monthlyCostUsd);
  const projectedCloudTokensMonthly = Math.min(MAX_TOTAL_TOKENS, Math.round(projectedSummary.cloudTokens * monthScale));
  const cloudTokensSavedMonthly = Math.max(0, baselineCloudTokensMonthly - projectedCloudTokensMonthly);
  const cloudQuotaSavedPct = pct(cloudTokensSavedMonthly, baselineCloudTokensMonthly);
  const p95LatencyDeltaMs = round2(projectedSummary.p95LatencyMs - baseline.p95LatencyMs);

  // Backfill exact p95LatencyDeltaMs and final clamped localMaxChars onto recommendations
  for (const rec of recommendations) {
    if (rec.id === 'SLA_LATENCY_BOTTLENECK') {
      rec.p95LatencyDeltaMs = p95LatencyDeltaMs;
    } else if (rec.id === 'LOCAL_OFFLOAD_SHORT_CLOUD') {
      const charClause =
        recommendedPolicy.localMaxChars > currentPolicy.localMaxChars
          ? `and localMaxChars to ${recommendedPolicy.localMaxChars}`
          : `with localMaxChars = ${recommendedPolicy.localMaxChars}`;
      rec.action = `Raise localMaxOutputTokens to ${recommendedPolicy.localMaxOutputTokens} ${charClause} to route routine calls to Tier 1 local.`;
    }
  }

  // Sort recommendations deterministically: monthly USD impact desc -> cloud tokens saved desc -> severity -> id
  recommendations.sort(
    (a, b) =>
      b.monthlySavingsUsd - a.monthlySavingsUsd ||
      b.cloudTokensSavedMonthly - a.cloudTokensSavedMonthly ||
      (SEVERITY_RANK[a.severity] ?? 9) - (SEVERITY_RANK[b.severity] ?? 9) ||
      cmpStr(a.id, b.id)
  );

  // Build Side-by-Side Routing Policy Diff
  const policyDiff = [
    {
      param: 'localMaxChars',
      label: 'Tier 1 Local Max Prompt Chars',
      unit: 'chars',
      current: currentPolicy.localMaxChars,
      recommended: recommendedPolicy.localMaxChars,
      changed: currentPolicy.localMaxChars !== recommendedPolicy.localMaxChars,
      impactSummary:
        currentPolicy.localMaxChars !== recommendedPolicy.localMaxChars
          ? recommendedPolicy.localMaxChars > currentPolicy.localMaxChars
            ? 'Expands free Tier 1 local coverage for routine prompts'
            : 'Caps local prompt size to prevent tail-latency bottlenecks'
          : 'Optimal for current workload',
    },
    {
      param: 'overflowMinChars',
      label: 'Tier 2 Overflow Min Context Chars',
      unit: 'chars',
      current: currentPolicy.overflowMinChars,
      recommended: recommendedPolicy.overflowMinChars,
      changed: currentPolicy.overflowMinChars !== recommendedPolicy.overflowMinChars,
      impactSummary:
        currentPolicy.overflowMinChars !== recommendedPolicy.overflowMinChars
          ? 'Redirects large-context cloud prompts to low-cost Tier 2 overflow'
          : 'Optimal for current workload',
    },
    {
      param: 'localMaxOutputTokens',
      label: 'Tier 1 Local Max Output Tokens',
      unit: 'tokens',
      current: currentPolicy.localMaxOutputTokens,
      recommended: recommendedPolicy.localMaxOutputTokens,
      changed: currentPolicy.localMaxOutputTokens !== recommendedPolicy.localMaxOutputTokens,
      impactSummary:
        currentPolicy.localMaxOutputTokens !== recommendedPolicy.localMaxOutputTokens
          ? 'Aligns Tier 1 output ceiling with 250-token fast local sweet spot'
          : 'Optimal for current workload',
    },
    {
      param: 'cloudReservePct',
      label: 'Tier 3 Cloud Quota Reserve',
      unit: '%',
      current: currentPolicy.cloudReservePct,
      recommended: recommendedPolicy.cloudReservePct,
      changed: currentPolicy.cloudReservePct !== recommendedPolicy.cloudReservePct,
      impactSummary:
        currentPolicy.cloudReservePct !== recommendedPolicy.cloudReservePct
          ? 'Preserves interactive coding headroom during peak cloud bursts'
          : 'Optimal for current workload',
    },
  ];

  // Health score 0..100 & optimization grade
  const healthScore = totalReqs === 0 ? 100 : Math.max(0, Math.min(100, Math.round(100 - healthPenalty)));
  const grade = healthScore >= 85 ? 'OPTIMAL' : healthScore >= 60 ? 'TUNABLE' : 'UNDER_OPTIMIZED';

  return {
    format: ADVISOR_FORMAT,
    schemaVersion: ADVISOR_SCHEMA_VERSION,
    appVersion: cleanSecretSafe(String(appVersion || '')),
    generatedAt: new Date(nowMs).toISOString(),
    lookbackDays: opts.days,
    profile: opts.profile,
    workloadSource,
    workspace: filterWs || 'all',
    workspaces: [...workspaceSet].sort(cmpStr),
    truncated: workloadSource === 'ledger' ? Boolean(truncated) : false,
    config: {
      monthlyBudgetUsd: resolvedCap,
      budgetCapSource,
    },
    healthScore,
    grade,
    advice: GRADE_ADVICE[grade],
    baseline,
    projected: {
      monthlyCostUsd: projectedSummary.monthlyCostUsd,
      monthlySavingsUsd: projectedMonthlySavingsUsd,
      monthlySavingsPct: projectedMonthlySavingsPct,
      cloudTokensSavedMonthly,
      cloudQuotaSavedPct,
      p50LatencyMs: projectedSummary.p50LatencyMs,
      p95LatencyMs: projectedSummary.p95LatencyMs,
      p95LatencyDeltaMs,
      tiers: projectedSummary.tiers,
    },
    currentPolicy: {
      localMaxChars: currentPolicy.localMaxChars,
      overflowMinChars: currentPolicy.overflowMinChars,
      localMaxOutputTokens: currentPolicy.localMaxOutputTokens,
      cloudReservePct: currentPolicy.cloudReservePct,
      autoDowngradeToLocal: currentPolicy.autoDowngradeToLocal,
    },
    recommendedPolicy: {
      localMaxChars: recommendedPolicy.localMaxChars,
      overflowMinChars: recommendedPolicy.overflowMinChars,
      localMaxOutputTokens: recommendedPolicy.localMaxOutputTokens,
      cloudReservePct: recommendedPolicy.cloudReservePct,
      autoDowngradeToLocal: recommendedPolicy.autoDowngradeToLocal,
    },
    policyDiff,
    recommendations,
    workspaceBreakdown: workspaceBreakdown.slice(0, 10),
  };
}

/* ------------------------------------------------------------------------- */
/* Read-only SQLite / Hub source loaders (PRAGMA query_only = ON)            */
/* ------------------------------------------------------------------------- */

function readSettingsFromSqlite(db) {
  let budget = { ...DEFAULT_BUDGET };
  let configuredMonthlyCapUsd = DEFAULT_BUDGET.monthlyCapUsd;
  let routingRules = { ...DEFAULT_ROUTING_RULES };
  const isNumericSetting = (v) => typeof v === 'number' || (typeof v === 'string' && v.trim() !== '');
  try {
    const bRow = db.prepare("SELECT value_json FROM settings WHERE key = 'budget'").get();
    if (bRow && typeof bRow.value_json === 'string') {
      const parsed = JSON.parse(bRow.value_json);
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        for (const k of ['overflowInputPerM', 'overflowOutputPerM', 'cloudInputPerM', 'cloudOutputPerM', 'dailyCapUsd', 'monthlyCapUsd', 'alertThresholdPct']) {
          if (Object.hasOwn(parsed, k) && isNumericSetting(parsed[k])) {
            const num = Number(parsed[k]);
            if (Number.isFinite(num) && num >= 0) {
              budget[k] = num;
            }
          }
        }
        if (Object.hasOwn(parsed, 'autoDowngradeToLocal') && typeof parsed.autoDowngradeToLocal === 'boolean') {
          budget.autoDowngradeToLocal = parsed.autoDowngradeToLocal;
        }
        configuredMonthlyCapUsd = budget.monthlyCapUsd > 0 ? budget.monthlyCapUsd : null;
      }
    }
  } catch {
    budget = null;
    configuredMonthlyCapUsd = null;
  }
  try {
    const rRow = db.prepare("SELECT value_json FROM settings WHERE key = 'routing_rules'").get();
    if (rRow && typeof rRow.value_json === 'string') {
      const parsed = JSON.parse(rRow.value_json);
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        for (const k of ['longContextChars', 'charsPerToken', 'defaultOutputTokens', 'localMaxChars', 'localMaxOutputTokens', 'cloudReservePct']) {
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
  return { budget, pricing: budget, configuredMonthlyCapUsd, routingRules };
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
    const raw = db
      .prepare(
        `SELECT workspace, tier, input_tokens_est, output_tokens_est, actual_cost_usd,
                estimated_cloud_cost_usd, latency_ms, created_at
         FROM savings_ledger
         WHERE created_at >= ? AND created_at <= ?
         ORDER BY created_at DESC, id DESC
         LIMIT ?`
      )
      .all(sinceIso, untilIso, ADVISOR_MAX_ROWS + 1);
    const truncated = raw.length > ADVISOR_MAX_ROWS;
    const rows = raw
      .slice(0, ADVISOR_MAX_ROWS)
      .reverse()
      .map((r) => ({
        workspace: r.workspace,
        tier: r.tier,
        inputTokens: Number(r.input_tokens_est || 0),
        outputTokens: Number(r.output_tokens_est || 0),
        actualCostUsd: Number(r.actual_cost_usd || 0),
        estimatedCloudCostUsd: Number(r.estimated_cloud_cost_usd || 0),
        latencyMs: r.latency_ms === null || r.latency_ms === undefined ? null : Number(r.latency_ms),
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
    const cap = budget && Number(budget.monthlyCapUsd) > 0 ? Number(budget.monthlyCapUsd) : null;
    return { budget, pricing: budget, configuredMonthlyCapUsd: cap, routingRules };
  };

  if (opts.profile !== 'ledger') {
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
    return { rows: [], nowMs: now(), truncated: false, budget: null, pricing: null, configuredMonthlyCapUsd: null, routingRules: null };
  }

  if (source && typeof source.getLedgerCompareRows === 'function') {
    const snap = source.getLedgerCompareRows({ days: opts.days, limit: ADVISOR_MAX_ROWS });
    const meta = fromHub(source);
    return {
      rows: snap.rows,
      nowMs: snap.nowMs,
      truncated: snap.truncated,
      budget: meta.budget,
      pricing: meta.pricing || snap.pricing || null,
      configuredMonthlyCapUsd: meta.configuredMonthlyCapUsd,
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

  throw new Error('Policy advisor requires an AgentRelay hub, a SQLite database, a SQLite path, or a synthetic profile');
}

/**
 * Run policy optimization advisor against a live AgentRelay hub, raw SQLite DatabaseSync,
 * SQLite file path (opened read-only), or synthetic workload profile.
 */
export function buildPolicyAdvice(source, options = {}, { now = () => Date.now() } = {}) {
  const opts = normalizeAdvisorOptions(options);
  const { appVersion = '' } = options || {};
  const loaded = loadSourceData(source, opts, now);
  return computePolicyAdvice({
    ...opts,
    rows: loaded.rows,
    nowMs: loaded.nowMs,
    truncated: loaded.truncated,
    budget: loaded.budget,
    pricing: loaded.pricing,
    configuredMonthlyCapUsd: loaded.configuredMonthlyCapUsd,
    routingRules: loaded.routingRules,
    appVersion,
  });
}

/* ------------------------------------------------------------------------- */
/* Renderers: JSON, Text, Markdown                                           */
/* ------------------------------------------------------------------------- */

const usd = (n, dp = 2) => {
  const v = finiteNum(n);
  return `${v < 0 ? '-' : ''}$${Math.abs(v).toFixed(dp)}`;
};
const usd4 = (n) => usd(n, 4);
const signedMs = (n) => {
  const v = Math.round(finiteNum(n));
  return `${v > 0 ? '+' : ''}${v} ms`;
};
const intStr = (n) => Math.round(finiteNum(n)).toLocaleString('en-US');
const safeText = (s) => cleanSecretSafe(s);
const clampHealthScore = (v) => Math.max(0, Math.min(100, Math.round(finiteNum(v))));
const md = (s) =>
  cleanSecretSafe(s)
    .replace(/[\r\n\t]+/g, ' ')
    .replace(/([\\|`*_[\]<>])/g, '\\$1');

export function formatAdvisorJson(report) {
  return `${JSON.stringify(report, null, 2)}\n`;
}

export function formatAdvisorText(report) {
  const r = report || computePolicyAdvice();
  const b = r.baseline || {};
  const p = r.projected || {};
  const score = clampHealthScore(r.healthScore);
  const lines = [
    `AgentRelay Routing Policy Advisor [${safeText(r.grade || 'OPTIMAL')} · Score ${score}/100]`,
    `Workspace: ${safeText(r.workspace || 'all')} | Profile: ${safeText(r.profile || 'ledger')} (${safeText(r.workloadSource || 'ledger')}) | Lookback: ${Math.max(0, Math.round(finiteNum(r.lookbackDays)))}d | Requests: ${Math.max(0, Math.round(finiteNum(b.requests)))}`,
    `Monthly  : current ${usd4(b.monthlyCostUsd)}/mo -> optimized ${usd4(p.monthlyCostUsd)}/mo | Projected Savings: ${usd4(p.monthlySavingsUsd)}/mo (${round2(p.monthlySavingsPct)}%)`,
    `Quota    : Cloud Quota Preserved ${round2(p.cloudQuotaSavedPct)}% (${intStr(p.cloudTokensSavedMonthly)} tokens/mo) | p95 Latency Delta: ${signedMs(p.p95LatencyDeltaMs)}`,
    '',
    'Routing Policy Diff (Current -> Recommended):',
    'Parameter                | Current   | Recommended | Status  | Impact',
    '-------------------------|-----------|-------------|---------|------------------------------------------------',
  ];
  for (const d of r.policyDiff || []) {
    const status = d.changed ? 'TUNE' : 'KEEP';
    const unit = safeText(d.unit);
    lines.push(
      `${safeText(d.param).padEnd(24)} | ${`${finiteNum(d.current)} ${unit}`.trim().padStart(9)} | ${`${finiteNum(d.recommended)} ${unit}`.trim().padStart(11)} | ${status.padEnd(7)} | ${safeText(d.impactSummary)}`
    );
  }
  lines.push('');
  lines.push(`Ranked Recommendations (${(r.recommendations || []).length}):`);
  if (!(r.recommendations || []).length) {
    lines.push('  (none — routing policy is already optimal for the observed workload)');
  } else {
    for (let i = 0; i < r.recommendations.length; i++) {
      const rec = r.recommendations[i];
      lines.push(
        `  ${i + 1}. [${safeText(rec.severity)}] ${safeText(rec.title)} — save ${usd4(rec.monthlySavingsUsd)}/mo, ${round2(rec.cloudQuotaSavedPct)}% cloud quota (${Math.max(0, Math.round(finiteNum(rec.affectedRequests)))} req)`
      );
      lines.push(`     Action: ${safeText(rec.action)}`);
    }
  }
  lines.push('');
  lines.push(`Advice   : ${safeText(r.advice)}`);
  return `${lines.join('\n')}\n`;
}

export function formatAdvisorMarkdown(report) {
  const r = report || computePolicyAdvice();
  const b = r.baseline || {};
  const p = r.projected || {};
  const score = clampHealthScore(r.healthScore);
  const safeCode = (s) => safeText(s).replace(/[\r\n\t`|]+/g, '');
  const lines = [
    '# AgentRelay Routing Policy Optimization Advisor',
    '',
    `- **Optimization Grade:** \`${safeCode(r.grade || 'OPTIMAL')}\` (**Health Score:** ${score}/100) — ${md(r.advice)}`,
    `- **Workspace:** ${md(r.workspace || 'all')} · **Profile:** \`${safeCode(r.profile || 'ledger')}\` (${md(r.workloadSource || 'ledger')}) · **Lookback:** ${Math.max(0, Math.round(finiteNum(r.lookbackDays)))}d · **Requests:** ${Math.max(0, Math.round(finiteNum(b.requests)))}`,
    `- **Projected Impact:** Save **${usd4(p.monthlySavingsUsd)}/mo** (${round2(p.monthlySavingsPct)}%) · Cloud Quota Preserved **${round2(p.cloudQuotaSavedPct)}%** (${intStr(p.cloudTokensSavedMonthly)} tok/mo) · p95 Delta **${signedMs(p.p95LatencyDeltaMs)}**`,
    '',
    '## Side-by-Side Routing Policy Diff',
    '',
    '| Parameter | Current | Recommended | Status | Impact |',
    '|---|---:|---:|---|---|',
    ...(r.policyDiff || []).map(
      (d) =>
        `| \`${safeCode(d.param)}\` | ${finiteNum(d.current)} ${md(d.unit)} | ${finiteNum(d.recommended)} ${md(d.unit)} | \`${d.changed ? 'TUNE' : 'KEEP'}\` | ${md(d.impactSummary)} |`
    ),
    '',
    '## Ranked Recommendations',
    '',
  ];
  if (!(r.recommendations || []).length) {
    lines.push('_No optimization changes required — routing policy is optimal for this window._');
  } else {
    lines.push('| # | Severity | Recommendation | Est. Monthly Savings | Cloud Quota Saved | Action |');
    lines.push('|---:|---|---|---:|---:|---|');
    for (let i = 0; i < r.recommendations.length; i++) {
      const rec = r.recommendations[i];
      lines.push(
        `| ${i + 1} | \`${safeCode(rec.severity)}\` | ${md(rec.title)} | ${usd4(rec.monthlySavingsUsd)} | ${round2(rec.cloudQuotaSavedPct)}% | ${md(rec.action)} |`
      );
    }
  }
  lines.push('');
  return `${lines.join('\n')}\n`;
}

/* ------------------------------------------------------------------------- */
/* Standalone Airgapped Dark-Mode Executive SVG HTML Report                  */
/* ------------------------------------------------------------------------- */

export const ADVISOR_HTML_CSS = `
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
.b-optimal { color: var(--green); background: var(--green-soft); }
.b-tunable { color: var(--amber); background: var(--amber-soft); }
.b-under_optimized { color: var(--red); background: var(--red-soft); }
.b-high { color: var(--red); background: var(--red-soft); }
.b-medium { color: var(--amber); background: var(--amber-soft); }
.b-low { color: var(--cyan); background: rgba(56, 189, 248, 0.16); }
.b-tune { color: var(--amber); background: var(--amber-soft); }
.b-keep { color: var(--green); background: var(--green-soft); }
.b-neutral { color: var(--muted); background: var(--surface-2); }
section { background: var(--surface); border: 1px solid var(--line); border-radius: 10px; padding: 18px 20px; margin: 0 0 18px; break-inside: avoid; }
.kpis { display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 10px; margin-top: 10px; }
.kpi { background: var(--surface-2); border: 1px solid var(--line); border-radius: 8px; padding: 10px 12px; }
.kpi-label { color: var(--muted); font-size: 11px; text-transform: uppercase; letter-spacing: 0.06em; }
.kpi-value { font: 700 19px/1.3 var(--mono); margin-top: 2px; }
.kpi-note { color: var(--muted); font-size: 12px; margin-top: 2px; }
.chart-wrap { background: var(--surface-2); border: 1px solid var(--line); border-radius: 8px; padding: 14px; }
.chart-title { font-weight: 700; font-size: 13px; margin: 0 0 4px; }
.chart-sub { color: var(--muted); font-size: 12px; margin: 0 0 10px; }
svg.chart { width: 100%; max-width: 760px; height: auto; display: block; }
.svg-grid { stroke: #23304a; stroke-width: 1; }
.svg-axis { stroke: #475569; stroke-width: 1.2; }
.svg-label { fill: #94a3b8; font-family: ui-monospace, "SFMono-Regular", Menlo, Consolas, monospace; font-size: 11px; }
.svg-val { fill: #e2e8f0; font-family: ui-monospace, "SFMono-Regular", Menlo, Consolas, monospace; font-size: 11px; font-weight: 700; }
.bar-current { fill: #f87171; }
.bar-optimized { fill: #34d399; }
.bar-savings { fill: #fbbf24; }
.bar-rec { fill: #38bdf8; }
.legend { display: flex; gap: 14px; flex-wrap: wrap; margin-top: 8px; font-size: 12px; color: var(--muted); }
.leg-item { display: inline-flex; align-items: center; gap: 6px; }
.leg-swatch { display: inline-block; width: 10px; height: 10px; border-radius: 2px; }
.sw-current { background: #f87171; }
.sw-optimized { background: #34d399; }
.sw-savings { background: #fbbf24; }
.sw-rec { background: #38bdf8; }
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

export const ADVISOR_HTML_STYLE_HASH = `sha256-${crypto.createHash('sha256').update(ADVISOR_HTML_CSS, 'utf8').digest('base64')}`;
export const ADVISOR_HTML_CSP = `default-src 'none'; style-src '${ADVISOR_HTML_STYLE_HASH}'; img-src 'none'; font-src 'none'; script-src 'none'; connect-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'`;

const ALLOWED_BADGE_CLASSES = Object.assign(Object.create(null), {
  optimal: 'optimal',
  tunable: 'tunable',
  under_optimized: 'under_optimized',
  high: 'high',
  medium: 'medium',
  low: 'low',
  tune: 'tune',
  keep: 'keep',
});

const escAdvisorHtml = (v) => escHtml(cleanSecretSafe(v));
const badgeCls = (s) => {
  const k = String(s ?? '').toLowerCase();
  return Object.hasOwn(ALLOWED_BADGE_CLASSES, k) ? ALLOWED_BADGE_CLASSES[k] : 'neutral';
};
const htmlBadge = (s) => `<span class="badge b-${badgeCls(s)}">${escAdvisorHtml(s ?? 'OPTIMAL')}</span>`;

function fmtCoord(n) {
  return Number.isFinite(n) ? n.toFixed(1) : '0.0';
}

function renderImpactBarChartSvg(report) {
  const W = 680;
  const H = 230;
  const padL = 62;
  const padR = 18;
  const padT = 24;
  const padB = 38;
  const plotW = W - padL - padR;
  const plotH = H - padT - padB;

  const b = report.baseline || {};
  const p = report.projected || {};
  const recs = Array.isArray(report.recommendations) ? report.recommendations : [];

  const bars = [
    { label: 'Current /mo', val: safeNonNeg(b.monthlyCostUsd, MAX_TOTAL_COST_USD), cls: 'bar-current' },
    { label: 'Optimized /mo', val: safeNonNeg(p.monthlyCostUsd, MAX_TOTAL_COST_USD), cls: 'bar-optimized' },
    { label: 'Net Saved /mo', val: safeNonNeg(p.monthlySavingsUsd, MAX_TOTAL_COST_USD), cls: 'bar-savings' },
  ];
  const shortLabels = Object.assign(Object.create(null), {
    LOCAL_OFFLOAD_SHORT_CLOUD: 'Local Offload',
    OVERFLOW_LARGE_CONTEXT: 'Overflow >15k',
    WORKSPACE_BURN_HOTSPOT: 'WS Hotspot',
    PEAK_HOUR_QUOTA_PRESSURE: 'Peak Quota',
    SLA_LATENCY_BOTTLENECK: 'SLA Latency',
  });
  for (const rec of recs.slice(0, 3)) {
    const label = rec && Object.hasOwn(shortLabels, rec.id) ? shortLabels[rec.id] : 'Rec';
    bars.push({ label, val: safeNonNeg(rec && rec.monthlySavingsUsd, MAX_TOTAL_COST_USD), cls: 'bar-rec' });
  }

  const rawMax = bars.reduce((m, item) => (Number.isFinite(item.val) && item.val > m ? item.val : m), 0);
  const yMax = rawMax > 0 && Number.isFinite(rawMax * 1.18) ? rawMax * 1.18 : 1;

  const gridLines = [];
  for (let i = 0; i <= 4; i++) {
    const frac = i / 4;
    const val = yMax * (1 - frac);
    const y = padT + plotH * frac;
    gridLines.push(
      `<line class="svg-grid" x1="${fmtCoord(padL)}" y1="${fmtCoord(y)}" x2="${fmtCoord(W - padR)}" y2="${fmtCoord(y)}"/>` +
        `<text class="svg-label" x="${fmtCoord(padL - 6)}" y="${fmtCoord(y + 4)}" text-anchor="end">${escHtml(usd(val, 2))}</text>`
    );
  }

  const slotW = plotW / bars.length;
  const barW = Math.max(26, slotW * 0.54);
  const rects = bars.map((bar, i) => {
    const rawBh = (bar.val / yMax) * plotH;
    const bh = Math.max(2, Math.min(plotH, Number.isFinite(rawBh) ? rawBh : 2));
    const x = padL + i * slotW + (slotW - barW) / 2;
    const y = padT + plotH - bh;
    const cx = x + barW / 2;
    return (
      `<rect class="${bar.cls}" x="${fmtCoord(x)}" y="${fmtCoord(y)}" width="${fmtCoord(barW)}" height="${fmtCoord(bh)}" rx="4"/>` +
      `<text class="svg-val" x="${fmtCoord(cx)}" y="${fmtCoord(Math.max(padT + 10, y - 5))}" text-anchor="middle">${escHtml(usd(bar.val, 2))}</text>` +
      `<text class="svg-label" x="${fmtCoord(cx)}" y="${fmtCoord(H - 12)}" text-anchor="middle">${escHtml(bar.label)}</text>`
    );
  });

  return `<svg class="chart" id="advisorImpactChart" viewBox="0 0 ${W} ${H}" role="img" aria-label="Monthly routing policy optimization impact bar chart">
${gridLines.join('\n')}
<line class="svg-axis" x1="${fmtCoord(padL)}" y1="${fmtCoord(padT)}" x2="${fmtCoord(padL)}" y2="${fmtCoord(padT + plotH)}"/>
<line class="svg-axis" x1="${fmtCoord(padL)}" y1="${fmtCoord(padT + plotH)}" x2="${fmtCoord(W - padR)}" y2="${fmtCoord(padT + plotH)}"/>
${rects.join('\n')}
</svg>`;
}

/**
 * Render a standalone, 100% airgapped dark-mode executive HTML report with an inline SVG
 * Optimization Impact Bar Chart.
 * Zero <script>, zero on*= handlers, zero inline style=, zero <form>, zero external URLs.
 */
export function formatAdvisorHtml(report) {
  const r = report || computePolicyAdvice();
  const b = r.baseline || {};
  const p = r.projected || {};
  const safeHealthScore = clampHealthScore(r.healthScore);
  const safeGrade = r.grade || 'OPTIMAL';
  const safeLookbackDays = Math.max(0, Math.round(finiteNum(r.lookbackDays)));
  const safeRequests = Math.max(0, Math.round(finiteNum(b.requests)));

  const kpi = (label, value, note = '') =>
    `<div class="kpi"><div class="kpi-label">${escAdvisorHtml(label)}</div><div class="kpi-value">${escAdvisorHtml(value)}</div>${note ? `<div class="kpi-note">${escAdvisorHtml(note)}</div>` : ''}</div>`;

  const diffRows = (Array.isArray(r.policyDiff) ? r.policyDiff : [])
    .map(
      (d) =>
        `<tr><td><strong>${escAdvisorHtml(d && d.param)}</strong><div class="meta">${escAdvisorHtml(d && d.label)}</div></td>` +
        `<td class="num">${escAdvisorHtml(`${finiteNum(d && d.current)} ${String((d && d.unit) ?? '')}`.trim())}</td>` +
        `<td class="num">${escAdvisorHtml(`${finiteNum(d && d.recommended)} ${String((d && d.unit) ?? '')}`.trim())}</td>` +
        `<td>${htmlBadge(d && d.changed ? 'TUNE' : 'KEEP')}</td>` +
        `<td>${escAdvisorHtml(d && d.impactSummary)}</td></tr>`
    )
    .join('\n');

  const recsList = Array.isArray(r.recommendations) ? r.recommendations : [];
  const recRows = recsList.length
    ? recsList
        .map(
          (rec, idx) =>
            `<tr><td class="num">${escAdvisorHtml(String(idx + 1))}</td>` +
            `<td>${htmlBadge(rec && rec.severity)}</td>` +
            `<td><strong>${escAdvisorHtml(rec && rec.title)}</strong><div class="meta">${escAdvisorHtml(rec && rec.summary)}</div></td>` +
            `<td class="num">${escAdvisorHtml(usd4(rec && rec.monthlySavingsUsd))}</td>` +
            `<td class="num">${escAdvisorHtml(`${round2(rec && rec.cloudQuotaSavedPct)}%`)}</td>` +
            `<td>${escAdvisorHtml(rec && rec.action)}</td></tr>`
        )
        .join('\n')
    : '<tr><td colspan="6">No optimization changes needed — routing policy is already optimal.</td></tr>';

  const safeGenAt = cleanSecretSafe(String(r.generatedAt || '').replace('T', ' ').replace(/\.\d+Z$/, ' UTC'));

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="${ADVISOR_HTML_CSP}">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<meta name="color-scheme" content="dark">
<title>AgentRelay Routing Policy Advisor · ${escAdvisorHtml(safeGrade)}</title>
<style>${ADVISOR_HTML_CSS}</style>
</head>
<body>
<main>
<header>
  <div>
    <h1>AgentRelay Routing Policy Optimization Advisor</h1>
    <p class="meta">Workspace: ${escAdvisorHtml(r.workspace || 'all')} · Profile: ${escAdvisorHtml(r.profile || 'ledger')} (${escAdvisorHtml(r.workloadSource || 'ledger')}) · Lookback: ${escAdvisorHtml(String(safeLookbackDays))}d · Requests: ${escAdvisorHtml(String(safeRequests))} · Generated ${escAdvisorHtml(safeGenAt)}${r.appVersion ? ` · AgentRelay v${escAdvisorHtml(r.appVersion)}` : ''}</p>
  </div>
  <div>${htmlBadge(safeGrade)}</div>
</header>

<section id="summary">
  <h2>Executive Optimization Summary</h2>
  <p class="meta">${escAdvisorHtml(r.advice)}</p>
  <div class="kpis">
    ${kpi('Health Score', `${safeHealthScore}/100`, `Grade: ${safeGrade}`)}
    ${kpi('Projected Monthly Savings', `${usd4(p.monthlySavingsUsd)}/mo`, `${round2(p.monthlySavingsPct)}% cost reduction`)}
    ${kpi('Cloud Quota Preserved', `${round2(p.cloudQuotaSavedPct)}%`, `${intStr(p.cloudTokensSavedMonthly)} tokens/mo saved`)}
    ${kpi('Current Monthly Spend', `${usd4(b.monthlyCostUsd)}/mo`, `Lookback ${usd4(b.totalCostUsd)}`)}
    ${kpi('Optimized Monthly Spend', `${usd4(p.monthlyCostUsd)}/mo`, `${recsList.length} recommendation(s)`)}
    ${kpi('p95 Latency Delta', signedMs(p.p95LatencyDeltaMs), `Baseline ${Math.round(finiteNum(b.p95LatencyMs))} ms -> ${Math.round(finiteNum(p.p95LatencyMs))} ms`)}
  </div>
</section>

<section id="impactChart">
  <h2>Optimization Impact Bar Chart</h2>
  <div class="chart-wrap">
    <p class="chart-title">Monthly Spend Before vs. After Policy Tuning &amp; Top Recommendation Savings</p>
    <p class="chart-sub">Projected monthly USD under current policy vs. recommended routing thresholds and top savings drivers.</p>
    ${renderImpactBarChartSvg(r)}
    <div class="legend">
      <span class="leg-item"><span class="leg-swatch sw-current"></span>Current /mo</span>
      <span class="leg-item"><span class="leg-swatch sw-optimized"></span>Optimized /mo</span>
      <span class="leg-item"><span class="leg-swatch sw-savings"></span>Net Saved /mo</span>
      <span class="leg-item"><span class="leg-swatch sw-rec"></span>Recommendation Impact</span>
    </div>
  </div>
</section>

<section id="policyDiff">
  <h2>Side-by-Side Routing Policy Diff</h2>
  <table>
    <thead>
      <tr>
        <th scope="col">Parameter</th>
        <th scope="col" class="num">Current</th>
        <th scope="col" class="num">Recommended</th>
        <th scope="col">Status</th>
        <th scope="col">Impact</th>
      </tr>
    </thead>
    <tbody>
${diffRows}
    </tbody>
  </table>
</section>

<section id="recommendations">
  <h2>Ranked Savings &amp; Quota Recommendations</h2>
  <table>
    <thead>
      <tr>
        <th scope="col" class="num">#</th>
        <th scope="col">Severity</th>
        <th scope="col">Recommendation</th>
        <th scope="col" class="num">Est. Savings/mo</th>
        <th scope="col" class="num">Quota Saved</th>
        <th scope="col">Recommended Action</th>
      </tr>
    </thead>
    <tbody>
${recRows}
    </tbody>
  </table>
</section>

<footer>Generated offline by AgentRelay: 100% airgapped zero-CDN HTML with inline SVG chart, zero JavaScript, zero inline style attributes, secrets scrubbed and URLs defanged.</footer>
</main>
</body>
</html>
`;
}

/** Convenience wrapper: build policy advice + render standalone airgapped dark-mode HTML report. */
export function buildAdvisorHtmlReport(source, options = {}, extra = {}) {
  return formatAdvisorHtml(buildPolicyAdvice(source, options, extra));
}
