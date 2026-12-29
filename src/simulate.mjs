/**
 * v2.4.0 — Routing Policy Chaos & Fallback Simulator
 * (zero external dependencies, zero network calls, 100% read-only).
 *
 * Replays either real historical ledger rows (read-only SQLite `PRAGMA query_only = ON`,
 * bounded <= 250,000 rows, lookback 1..90 days) OR deterministic synthetic workload profiles
 * (`balanced`, `bulk-heavy`, `deep-review`) under configurable fault scenarios:
 *
 *   - `baseline`            : All tiers healthy (reference baseline)
 *   - `local-down`          : Tier 1 (`lm-studio-local`) unreachable -> routes to overflow or cloud
 *   - `local-cold-start`    : Tier 1 VRAM cold-start wake-up latency + retry overhead on first burst / idle gaps
 *   - `overflow-quota-hit`  : Tier 2 (OpenRouter) credits exhausted -> spills to Tier 3 cloud
 *   - `budget-cap-enforced` : Monthly USD cap hard-stop triggers strict local-only / downgrade mode
 *
 * Computes side-by-side Baseline vs Simulated metrics:
 *   - Tier distribution (`local` / `overflow` / `cloud` counts, %, and USD spend)
 *   - Total USD spend, delta USD & delta %
 *   - p50 / p95 simulated vs baseline latency ms
 *   - SLA breach count & % (requests exceeding `--sla-ms`, default 15000 ms)
 *   - Resilience Grade: `RESILIENT` | `DEGRADED` | `EXPOSED`
 *
 * `compareSimulationScenarios()` runs all 5 scenarios in one pass and outputs a
 * deterministic Resilience Matrix (`--all-scenarios`).
 */
import { DatabaseSync } from 'node:sqlite';
import { scrubSecrets } from './audit.mjs';
import { DEFAULT_BUDGET } from './router.mjs';

export const SIMULATE_FORMAT = 'agentrelay-chaos-simulation';
export const SIMULATE_MATRIX_FORMAT = 'agentrelay-chaos-matrix';
export const SIMULATE_SCHEMA_VERSION = 1;
export const SIMULATE_MIN_DAYS = 1;
export const SIMULATE_MAX_DAYS = 90;
export const SIMULATE_DEFAULT_DAYS = 30;
export const SIMULATE_MAX_ROWS = 250_000;
export const SIMULATE_MAX_BUDGET_USD = 1_000_000;
export const SIMULATE_MIN_SLA_MS = 100;
export const SIMULATE_MAX_SLA_MS = 300_000;
export const SIMULATE_DEFAULT_SLA_MS = 15_000;
export const SIMULATE_MAX_WORKSPACE_LENGTH = 128;

export const SIMULATE_SCENARIOS = Object.freeze([
  'baseline',
  'local-down',
  'local-cold-start',
  'overflow-quota-hit',
  'budget-cap-enforced',
]);
export const SIMULATE_DEFAULT_SCENARIO = 'local-down';
export const SIMULATE_FALLBACK_TIERS = Object.freeze(['overflow', 'cloud']);
export const SIMULATE_DEFAULT_FALLBACK_TIER = 'overflow';
export const SIMULATE_PROFILES = Object.freeze(['ledger', 'balanced', 'bulk-heavy', 'deep-review']);
export const SIMULATE_DEFAULT_PROFILE = 'ledger';
export const SIMULATE_GRADES = Object.freeze(['RESILIENT', 'DEGRADED', 'EXPOSED']);
export const SIMULATE_QUERY_PARAMS = Object.freeze([
  'days',
  'scenario',
  'allScenarios',
  'fallbackTier',
  'monthlyBudgetUsd',
  'slaMs',
  'profile',
  'workspace',
]);

const TIERS = Object.freeze(['local', 'overflow', 'cloud']);
const DAY = 86_400_000;
const HOUR = 3_600_000;
const MAX_ENTRY_COST_USD = 1e9;
const MAX_TOTAL_COST_USD = MAX_ENTRY_COST_USD * SIMULATE_MAX_ROWS;
const MAX_ENTRY_TOKENS = 1e12;
const MAX_TOTAL_TOKENS = MAX_ENTRY_TOKENS * SIMULATE_MAX_ROWS;
const MAX_ENTRY_LATENCY_MS = 3_600_000;

const DEFAULT_PRICING = Object.freeze({
  overflowInputPerM: 0.2,
  overflowOutputPerM: 0.6,
  cloudInputPerM: 3.0,
  cloudOutputPerM: 15.0,
});

const SCENARIO_META = Object.assign(Object.create(null), {
  baseline: Object.freeze({
    label: 'Baseline (All Tiers Healthy)',
    description: 'All 3 tiers healthy; reference cost, latency, and tier distribution.',
  }),
  'local-down': Object.freeze({
    label: 'Local Tier 1 Down',
    description: 'Tier 1 local AI unreachable; local requests fail over to configured fallback tier.',
  }),
  'local-cold-start': Object.freeze({
    label: 'Local Cold-Start Wake-Up',
    description: 'Tier 1 unloaded from VRAM; first burst & post-idle local calls incur wake-up + retry latency.',
  }),
  'overflow-quota-hit': Object.freeze({
    label: 'Overflow Quota Exhausted',
    description: 'Tier 2 OpenRouter credits exhausted; overflow requests spill to Tier 3 primary cloud.',
  }),
  'budget-cap-enforced': Object.freeze({
    label: 'Budget Cap Hard-Stop',
    description: 'Monthly USD budget cap enforces strict local-only downgrade once spend reaches cap.',
  }),
});

const GRADE_RANK = Object.assign(Object.create(null), {
  RESILIENT: 0,
  DEGRADED: 1,
  EXPOSED: 2,
});

const GRADE_ADVICE = Object.assign(Object.create(null), {
  RESILIENT: 'Routing policy absorbed the simulated fault within SLA and cost bounds.',
  DEGRADED: 'Routing policy stayed operational under fault but incurred elevated spend, rerouting, or latency.',
  EXPOSED: 'Routing policy suffered severe cost spike, budget breach, or SLA failure under fault; harden fallbacks or budget caps.',
});

// eslint-disable-next-line no-control-regex
const CONTROL_CHARS_RE = /[\u0000-\u001f\u007f-\u009f\u2028\u2029]/;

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
  if (isBlank(value)) return SIMULATE_DEFAULT_DAYS;
  const n = typeof value === 'number' ? value : /^\s*-?\d+\s*$/.test(String(value)) ? Number(value) : NaN;
  if (!Number.isInteger(n) || n < SIMULATE_MIN_DAYS || n > SIMULATE_MAX_DAYS) {
    throw badRequest(`days must be a whole number between ${SIMULATE_MIN_DAYS} and ${SIMULATE_MAX_DAYS}`);
  }
  return n;
}

function parseScenario(value) {
  if (isBlank(value)) return SIMULATE_DEFAULT_SCENARIO;
  const s = String(value).trim().toLowerCase();
  if (!SIMULATE_SCENARIOS.includes(s)) {
    throw badRequest(`scenario must be one of: ${SIMULATE_SCENARIOS.join(', ')}`);
  }
  return s;
}

function parseFallbackTier(value) {
  if (isBlank(value)) return SIMULATE_DEFAULT_FALLBACK_TIER;
  const t = String(value).trim().toLowerCase();
  if (!SIMULATE_FALLBACK_TIERS.includes(t)) {
    throw badRequest(`fallbackTier must be one of: ${SIMULATE_FALLBACK_TIERS.join(', ')}`);
  }
  return t;
}

function parseProfile(value) {
  if (isBlank(value)) return SIMULATE_DEFAULT_PROFILE;
  const p = String(value).trim().toLowerCase();
  if (!SIMULATE_PROFILES.includes(p)) {
    throw badRequest(`profile must be one of: ${SIMULATE_PROFILES.join(', ')}`);
  }
  return p;
}

function parseMonthlyBudget(value) {
  if (isBlank(value)) return null;
  const str = typeof value === 'number' ? String(value) : String(value).trim();
  if (!/^\d+(?:\.\d+)?$/.test(str)) {
    throw badRequest(`monthlyBudgetUsd must be a number between 0 and ${SIMULATE_MAX_BUDGET_USD}`);
  }
  const n = Number(str);
  if (!Number.isFinite(n) || n < 0 || n > SIMULATE_MAX_BUDGET_USD) {
    throw badRequest(`monthlyBudgetUsd must be a number between 0 and ${SIMULATE_MAX_BUDGET_USD}`);
  }
  return round6(n);
}

function parseSlaMs(value) {
  if (isBlank(value)) return SIMULATE_DEFAULT_SLA_MS;
  const str = typeof value === 'number' ? String(value) : String(value).trim();
  if (!/^\d+(?:\.\d+)?$/.test(str)) {
    throw badRequest(`slaMs must be a number between ${SIMULATE_MIN_SLA_MS} and ${SIMULATE_MAX_SLA_MS}`);
  }
  const n = Number(str);
  if (!Number.isFinite(n) || n < SIMULATE_MIN_SLA_MS || n > SIMULATE_MAX_SLA_MS) {
    throw badRequest(`slaMs must be a number between ${SIMULATE_MIN_SLA_MS} and ${SIMULATE_MAX_SLA_MS}`);
  }
  return Math.round(n);
}

function parseWorkspace(value) {
  if (isBlank(value)) return null;
  if (typeof value !== 'string') throw badRequest('workspace must be a string');
  if (value.length > SIMULATE_MAX_WORKSPACE_LENGTH || CONTROL_CHARS_RE.test(value)) {
    throw badRequest(`workspace must be at most ${SIMULATE_MAX_WORKSPACE_LENGTH} printable characters`);
  }
  const w = value.trim();
  if (!w || w.toLowerCase() === 'all') return null;
  return w;
}

function parseBoolFlag(value, name) {
  if (value === undefined || value === null || value === '') return false;
  if (typeof value === 'boolean') return value;
  const s = String(value).trim().toLowerCase();
  if (s === '1' || s === 'true') return true;
  if (s === '0' || s === 'false') return false;
  throw badRequest(`${name} must be true, false, 1, or 0`);
}

/**
 * Validate & normalize chaos simulation options. Throws Error with `statusCode: 400` on invalid input.
 */
export function normalizeSimulationOptions({
  days,
  scenario,
  allScenarios,
  fallbackTier,
  monthlyBudgetUsd,
  monthlyBudget,
  slaMs,
  profile,
  workspace,
} = {}) {
  const budgetRaw = monthlyBudgetUsd !== undefined ? monthlyBudgetUsd : monthlyBudget;
  return {
    days: parseDays(days),
    scenario: parseScenario(scenario),
    allScenarios: parseBoolFlag(allScenarios, 'allScenarios'),
    fallbackTier: parseFallbackTier(fallbackTier),
    monthlyBudgetUsd: parseMonthlyBudget(budgetRaw),
    slaMs: parseSlaMs(slaMs),
    profile: parseProfile(profile),
    workspace: parseWorkspace(workspace),
  };
}

/**
 * Validate URLSearchParams for GET /api/simulate.
 * Strict allowlist: unknown, repeated, or out-of-bounds params throw 400 without echoing bad input.
 */
export function parseSimulateQuery(searchParams) {
  const raw = Object.create(null);
  for (const name of new Set(searchParams.keys())) {
    if (!SIMULATE_QUERY_PARAMS.includes(name)) {
      throw badRequest(`unknown query parameter (allowed: ${SIMULATE_QUERY_PARAMS.join(', ')})`);
    }
    if (searchParams.getAll(name).length > 1) {
      throw badRequest(`${name} may only be given once`);
    }
    raw[name] = searchParams.get(name);
  }
  return normalizeSimulationOptions(raw);
}

/* ------------------------------------------------------------------------- */
/* Deterministic synthetic workload profiles                                 */
/* ------------------------------------------------------------------------- */

const PROFILE_BLUEPRINTS = Object.assign(Object.create(null), {
  // 60 requests per profile: deterministic mix of local / overflow / cloud
  balanced: Object.freeze({
    localCount: 30,
    overflowCount: 18,
    cloudCount: 12,
    local: { inBase: 800, inSpan: 1000, outBase: 180, outSpan: 140, latBase: 1300, latSpan: 1200 },
    overflow: { inBase: 4800, inSpan: 4400, outBase: 620, outSpan: 480, latBase: 1900, latSpan: 1500 },
    cloud: { inBase: 2600, inSpan: 2400, outBase: 900, outSpan: 700, latBase: 2200, latSpan: 1900 },
  }),
  'bulk-heavy': Object.freeze({
    localCount: 45,
    overflowCount: 9,
    cloudCount: 6,
    local: { inBase: 950, inSpan: 1250, outBase: 210, outSpan: 140, latBase: 1450, latSpan: 1550 },
    overflow: { inBase: 4200, inSpan: 3000, outBase: 550, outSpan: 350, latBase: 1800, latSpan: 1200 },
    cloud: { inBase: 2200, inSpan: 1800, outBase: 820, outSpan: 480, latBase: 2100, latSpan: 1400 },
  }),
  'deep-review': Object.freeze({
    localCount: 12,
    overflowCount: 30,
    cloudCount: 18,
    local: { inBase: 650, inSpan: 750, outBase: 160, outSpan: 100, latBase: 1150, latSpan: 950 },
    overflow: { inBase: 8500, inSpan: 9500, outBase: 1250, outSpan: 950, latBase: 2500, latSpan: 2200 },
    cloud: { inBase: 3800, inSpan: 3400, outBase: 1250, outSpan: 850, latBase: 2700, latSpan: 2400 },
  }),
});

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

/**
 * Generate a 100% deterministic synthetic workload for `balanced`, `bulk-heavy`, or `deep-review`.
 */
export function generateSyntheticWorkload(
  profile,
  { days = SIMULATE_DEFAULT_DAYS, nowMs = Date.now(), workspace = null, pricing = null } = {}
) {
  const pName = parseProfile(profile);
  if (pName === 'ledger' || !Object.hasOwn(PROFILE_BLUEPRINTS, pName)) return [];
  const bp = PROFILE_BLUEPRINTS[pName];
  const rates = resolvePricing(pricing);
  const total = bp.localCount + bp.overflowCount + bp.cloudCount;
  const spanMs = Math.max(1, days) * DAY;
  const startMs = nowMs - spanMs;
  const ws = workspace ? scrubSecrets(workspace).slice(0, SIMULATE_MAX_WORKSPACE_LENGTH) : 'default';

  // Deterministic interleaved schedule across the lookback window so bursts & idle gaps are realistic
  const tierOrder = [];
  let l = bp.localCount;
  let o = bp.overflowCount;
  let c = bp.cloudCount;
  while (l > 0 || o > 0 || c > 0) {
    if (l > 0) {
      tierOrder.push('local');
      l--;
    }
    if (l > 0 && bp.localCount >= 30) {
      tierOrder.push('local');
      l--;
    }
    if (o > 0) {
      tierOrder.push('overflow');
      o--;
    }
    if (o > 0 && bp.overflowCount >= 30) {
      tierOrder.push('overflow');
      o--;
    }
    if (c > 0) {
      tierOrder.push('cloud');
      c--;
    }
  }

  const rows = [];
  for (let i = 0; i < total; i++) {
    const tier = tierOrder[i];
    const spec = bp[tier];
    const wave = ((i * 7 + 3) % 11) / 10; // deterministic 0.0..1.0
    const inputTokens = Math.round(spec.inBase + spec.inSpan * wave);
    const outputTokens = Math.round(spec.outBase + spec.outSpan * wave);
    const latencyMs = Math.round(spec.latBase + spec.latSpan * wave);
    const cloudUsd = tokenCostUsd('cloud', inputTokens, outputTokens, rates);
    const actualUsd = tokenCostUsd(tier, inputTokens, outputTokens, rates);
    // Spread requests evenly across the window with deterministic cluster gaps
    const ts = Math.round(startMs + ((i + 0.5) / total) * spanMs);
    rows.push({
      workspace: ws,
      tier,
      inputTokens,
      outputTokens,
      actualCostUsd: round6(actualUsd),
      estimatedCloudCostUsd: round6(cloudUsd),
      latencyMs,
      createdAt: new Date(ts).toISOString(),
    });
  }
  return rows;
}

/* ------------------------------------------------------------------------- */
/* Pure deterministic simulation engine                                      */
/* ------------------------------------------------------------------------- */

function estimateTierLatencyMs(tier, inputTokens, outputTokens) {
  const out = safeNonNeg(outputTokens, MAX_ENTRY_TOKENS);
  const inp = safeNonNeg(inputTokens, MAX_ENTRY_TOKENS);
  if (tier === 'local') {
    return Math.min(MAX_ENTRY_LATENCY_MS, Math.round(900 + Math.min(4500, out * 1.4) + Math.min(1500, inp * 0.08)));
  }
  if (tier === 'overflow') {
    return Math.min(MAX_ENTRY_LATENCY_MS, Math.round(1100 + Math.min(5000, out * 0.8) + Math.min(1200, inp * 0.04)));
  }
  return Math.min(MAX_ENTRY_LATENCY_MS, Math.round(1400 + Math.min(6000, out * 0.7) + Math.min(1500, inp * 0.05)));
}

function normalizeEntry(row, pricing) {
  const ts = typeof row.createdAt === 'number' ? row.createdAt : Date.parse(row.createdAt);
  if (!Number.isFinite(ts)) return null;
  const rawTier = String(row.tier ?? '').trim().toLowerCase();
  const tier = TIERS.includes(rawTier) ? rawTier : 'cloud';
  const inputTokens = safeNonNeg(row.inputTokens, MAX_ENTRY_TOKENS);
  const outputTokens = safeNonNeg(row.outputTokens, MAX_ENTRY_TOKENS);
  // Scrub secrets BEFORE truncating to workspace length limit
  const ws =
    scrubSecrets(String(row.workspace ?? 'default').trim())
      .slice(0, SIMULATE_MAX_WORKSPACE_LENGTH)
      .trim() || 'default';
  const actualCostUsd = safeNonNeg(row.actualCostUsd, MAX_ENTRY_COST_USD);
  const estCloud = safeNonNeg(row.estimatedCloudCostUsd, MAX_ENTRY_COST_USD);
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
        : inputTokens + outputTokens > 0
          ? tokenCostUsd('cloud', inputTokens, outputTokens, pricing)
          : 0.015;
  return {
    ts,
    tier,
    workspace: ws,
    inputTokens,
    outputTokens,
    totalTokens: Math.min(MAX_ENTRY_TOKENS, inputTokens + outputTokens),
    actualCostUsd,
    estimatedCloudCostUsd: safeNonNeg(inferredCloudUsd, MAX_ENTRY_COST_USD),
    latencyMs,
  };
}

function costForTier(entry, targetTier, pricing, overflowRatio) {
  if (targetTier === 'local') return 0;
  if (targetTier === entry.tier && entry.actualCostUsd > 0) {
    return entry.actualCostUsd;
  }
  if (targetTier === 'overflow') {
    if (entry.inputTokens + entry.outputTokens > 0) {
      return tokenCostUsd('overflow', entry.inputTokens, entry.outputTokens, pricing);
    }
    if (entry.estimatedCloudCostUsd > 0) {
      return safeNonNeg(entry.estimatedCloudCostUsd * overflowRatio, MAX_ENTRY_COST_USD);
    }
    return 0.0005;
  }
  // cloud
  if (entry.estimatedCloudCostUsd > 0) return entry.estimatedCloudCostUsd;
  if (entry.inputTokens + entry.outputTokens > 0) {
    return tokenCostUsd('cloud', entry.inputTokens, entry.outputTokens, pricing);
  }
  return 0.015;
}

function percentile(sortedAsc, p) {
  if (!sortedAsc.length) return 0;
  const idx = Math.min(sortedAsc.length - 1, Math.max(0, Math.ceil((p / 100) * sortedAsc.length) - 1));
  return round2(sortedAsc[idx]);
}

function summarizeRun(outcomes, slaMs) {
  const counts = Object.assign(Object.create(null), { local: 0, overflow: 0, cloud: 0 });
  const costs = Object.assign(Object.create(null), { local: 0, overflow: 0, cloud: 0 });
  const latencies = [];
  let totalTokens = 0;
  let latencySum = 0;
  let slaBreachCount = 0;
  let reroutedRequests = 0;
  let downgradedRequests = 0;

  for (const item of outcomes) {
    const t = Object.hasOwn(counts, item.tier) ? item.tier : 'cloud';
    counts[t] += 1;
    costs[t] = Math.min(MAX_TOTAL_COST_USD, costs[t] + safeNonNeg(item.costUsd, MAX_ENTRY_COST_USD));
    totalTokens = Math.min(MAX_TOTAL_TOKENS, totalTokens + safeNonNeg(item.totalTokens, MAX_ENTRY_TOKENS));
    latencySum += item.latencyMs;
    latencies.push(item.latencyMs);
    if (item.latencyMs > slaMs) slaBreachCount += 1;
    if (item.rerouted) reroutedRequests += 1;
    if (item.downgraded) downgradedRequests += 1;
  }

  latencies.sort((a, b) => a - b);
  const requests = outcomes.length;
  const tiers = Object.create(null);
  for (const t of TIERS) {
    tiers[t] = {
      requests: counts[t],
      pct: pct(counts[t], requests),
      costUsd: round6(costs[t]),
    };
  }
  const totalCostUsd = round6(costs.local + costs.overflow + costs.cloud);

  return {
    requests,
    totalTokens: Math.round(finiteNum(totalTokens)),
    totalCostUsd,
    p50LatencyMs: percentile(latencies, 50),
    p95LatencyMs: percentile(latencies, 95),
    avgLatencyMs: requests > 0 ? round2(latencySum / requests) : 0,
    slaBreachCount,
    slaBreachPct: pct(slaBreachCount, requests),
    reroutedRequests,
    reroutedPct: pct(reroutedRequests, requests),
    downgradedRequests,
    tiers: {
      local: tiers.local,
      overflow: tiers.overflow,
      cloud: tiers.cloud,
    },
  };
}

function evaluateGrade({ baseline, simulated, delta, slaMs, effectiveBudgetCapUsd }) {
  const reasons = [];
  if (simulated.requests === 0) {
    return { grade: 'RESILIENT', reasons: ['No workload requests in lookback window'] };
  }

  const exposed = [];
  const degraded = [];

  if (simulated.slaBreachPct >= 15) {
    exposed.push(`SLA breach rate ${simulated.slaBreachPct}% >= 15% threshold (> ${slaMs} ms)`);
  } else if (simulated.slaBreachCount > 0) {
    degraded.push(`${simulated.slaBreachCount} request(s) (${simulated.slaBreachPct}%) exceeded ${slaMs} ms SLA`);
  }

  if (simulated.p95LatencyMs > slaMs * 1.5) {
    exposed.push(`p95 latency ${simulated.p95LatencyMs} ms exceeds 1.5x SLA (${Math.round(slaMs * 1.5)} ms)`);
  } else if (simulated.p95LatencyMs > slaMs) {
    degraded.push(`p95 latency ${simulated.p95LatencyMs} ms exceeds ${slaMs} ms SLA`);
  }

  if (delta.costPct !== null && delta.costPct >= 100) {
    exposed.push(`Simulated spend spiked +${delta.costPct}% (+$${delta.costUsd.toFixed(4)})`);
  } else if (baseline.totalCostUsd === 0 && delta.costUsd >= 1.0) {
    exposed.push(`Free local baseline spilled to $${simulated.totalCostUsd.toFixed(4)} paid spend`);
  } else if (delta.costPct !== null && delta.costPct >= 20) {
    degraded.push(`Simulated spend rose +${delta.costPct}% (+$${delta.costUsd.toFixed(4)})`);
  } else if (baseline.totalCostUsd === 0 && delta.costUsd > 0) {
    degraded.push(`Free local baseline spilled to $${simulated.totalCostUsd.toFixed(4)} paid spend`);
  }

  if (effectiveBudgetCapUsd !== null && simulated.totalCostUsd > effectiveBudgetCapUsd && delta.costUsd > 0) {
    exposed.push(
      `Simulated spend $${simulated.totalCostUsd.toFixed(4)} breached monthly budget cap $${effectiveBudgetCapUsd.toFixed(2)}`
    );
  }

  if (simulated.reroutedPct >= 30) {
    degraded.push(`${simulated.reroutedPct}% of requests (${simulated.reroutedRequests}) rerouted under fault`);
  }

  if (exposed.length > 0) {
    reasons.push(...exposed, ...degraded);
    return { grade: 'EXPOSED', reasons };
  }
  if (degraded.length > 0) {
    reasons.push(...degraded);
    return { grade: 'DEGRADED', reasons };
  }
  reasons.push('All cost, fallback, and latency metrics stayed within resilience thresholds');
  return { grade: 'RESILIENT', reasons };
}

function replayEntriesForScenario(entries, { scenario, fallbackTier, pricing, overflowRatio, effectiveBudgetCapUsd }) {
  const outcomes = [];
  let lastLocalTs = null;
  let coldBurstRemaining = 0;
  let cumulativeUsd = 0;

  for (const e of entries) {
    if (scenario === 'baseline') {
      outcomes.push({
        tier: e.tier,
        costUsd: e.actualCostUsd,
        latencyMs: e.latencyMs,
        totalTokens: e.totalTokens,
        rerouted: false,
        downgraded: false,
      });
      continue;
    }

    if (scenario === 'local-down') {
      if (e.tier === 'local') {
        const dest = fallbackTier;
        const destCost = costForTier(e, dest, pricing, overflowRatio);
        // Probe timeout + failover overhead (+2500ms) + destination tier latency
        const destLat = Math.min(
          MAX_ENTRY_LATENCY_MS,
          2500 + estimateTierLatencyMs(dest, e.inputTokens, e.outputTokens)
        );
        outcomes.push({
          tier: dest,
          costUsd: destCost,
          latencyMs: destLat,
          totalTokens: e.totalTokens,
          rerouted: true,
          downgraded: false,
        });
      } else {
        outcomes.push({
          tier: e.tier,
          costUsd: e.actualCostUsd,
          latencyMs: e.latencyMs,
          totalTokens: e.totalTokens,
          rerouted: false,
          downgraded: false,
        });
      }
      continue;
    }

    if (scenario === 'local-cold-start') {
      if (e.tier === 'local') {
        const isIdleCold = lastLocalTs === null || e.ts - lastLocalTs >= 2 * HOUR;
        let penaltyMs = 0;
        if (isIdleCold) {
          // HTTP 400 cold-start detect + create_response VRAM wake-up + retry overhead
          penaltyMs = 14_500;
          coldBurstRemaining = 2;
        } else if (coldBurstRemaining === 2) {
          penaltyMs = 6_500;
          coldBurstRemaining = 1;
        } else if (coldBurstRemaining === 1) {
          penaltyMs = 2_500;
          coldBurstRemaining = 0;
        }
        lastLocalTs = e.ts;
        outcomes.push({
          tier: 'local',
          costUsd: 0,
          latencyMs: Math.min(MAX_ENTRY_LATENCY_MS, e.latencyMs + penaltyMs),
          totalTokens: e.totalTokens,
          rerouted: false,
          downgraded: false,
        });
      } else {
        outcomes.push({
          tier: e.tier,
          costUsd: e.actualCostUsd,
          latencyMs: e.latencyMs,
          totalTokens: e.totalTokens,
          rerouted: false,
          downgraded: false,
        });
      }
      continue;
    }

    if (scenario === 'overflow-quota-hit') {
      if (e.tier === 'overflow') {
        const destCost = costForTier(e, 'cloud', pricing, overflowRatio);
        // 402/quota check + failover to Tier 3 cloud (+1800ms)
        const destLat = Math.min(
          MAX_ENTRY_LATENCY_MS,
          1800 + estimateTierLatencyMs('cloud', e.inputTokens, e.outputTokens)
        );
        outcomes.push({
          tier: 'cloud',
          costUsd: destCost,
          latencyMs: destLat,
          totalTokens: e.totalTokens,
          rerouted: true,
          downgraded: false,
        });
      } else {
        outcomes.push({
          tier: e.tier,
          costUsd: e.actualCostUsd,
          latencyMs: e.latencyMs,
          totalTokens: e.totalTokens,
          rerouted: false,
          downgraded: false,
        });
      }
      continue;
    }

    if (scenario === 'budget-cap-enforced') {
      const cap = effectiveBudgetCapUsd ?? 0;
      if (e.tier === 'local' || cumulativeUsd + e.actualCostUsd <= cap) {
        cumulativeUsd += e.actualCostUsd;
        outcomes.push({
          tier: e.tier,
          costUsd: e.actualCostUsd,
          latencyMs: e.latencyMs,
          totalTokens: e.totalTokens,
          rerouted: false,
          downgraded: false,
        });
      } else {
        // Hard-stop: downgrade paid overflow/cloud task to Tier 1 local ($0 cost, chunking/congestion latency penalty)
        const localCongestionMs = Math.min(
          MAX_ENTRY_LATENCY_MS,
          3500 + estimateTierLatencyMs('local', e.inputTokens, e.outputTokens) + Math.min(18_000, Math.round(e.totalTokens * 1.15))
        );
        outcomes.push({
          tier: 'local',
          costUsd: 0,
          latencyMs: localCongestionMs,
          totalTokens: e.totalTokens,
          rerouted: true,
          downgraded: true,
        });
      }
      continue;
    }
  }

  return outcomes;
}

function cloneSummary(s) {
  return {
    ...s,
    tiers: {
      local: { ...s.tiers.local },
      overflow: { ...s.tiers.overflow },
      cloud: { ...s.tiers.cloud },
    },
  };
}

function prepareSimulationContext({
  rows = [],
  days = SIMULATE_DEFAULT_DAYS,
  scenario = SIMULATE_DEFAULT_SCENARIO,
  fallbackTier = SIMULATE_DEFAULT_FALLBACK_TIER,
  monthlyBudgetUsd = undefined,
  monthlyBudget = undefined,
  configuredMonthlyCapUsd = null,
  slaMs = SIMULATE_DEFAULT_SLA_MS,
  profile = SIMULATE_DEFAULT_PROFILE,
  workspace = null,
  pricing = null,
  nowMs = Date.now(),
  truncated = false,
  appVersion = '',
} = {}) {
  const opts = normalizeSimulationOptions({
    days,
    scenario,
    fallbackTier,
    monthlyBudgetUsd: monthlyBudgetUsd !== undefined ? monthlyBudgetUsd : monthlyBudget,
    slaMs,
    profile,
    workspace,
  });
  const rates = resolvePricing(pricing);
  const overflowRatio =
    rates.cloudInputPerM + rates.cloudOutputPerM > 0
      ? Math.max(
          0,
          Math.min(1, (rates.overflowInputPerM + rates.overflowOutputPerM) / (rates.cloudInputPerM + rates.cloudOutputPerM))
        )
      : 0.15;

  const workloadSource = opts.profile === 'ledger' ? 'ledger' : 'synthetic';
  const rawRows =
    workloadSource === 'synthetic'
      ? generateSyntheticWorkload(opts.profile, {
          days: opts.days,
          nowMs,
          workspace: opts.workspace,
          pricing: rates,
        })
      : Array.isArray(rows)
        ? rows
        : [];

  const cutoffMs = nowMs - opts.days * DAY;
  const workspaceSet = new Set();
  const entries = [];
  for (const r of rawRows) {
    const e = normalizeEntry(r, rates);
    if (!e) continue;
    if (e.ts < cutoffMs || e.ts > nowMs + 60_000) continue;
    workspaceSet.add(e.workspace);
    if (opts.workspace && e.workspace !== opts.workspace) continue;
    entries.push(e);
  }
  entries.sort((a, b) => a.ts - b.ts);

  const baselineOutcomes = replayEntriesForScenario(entries, {
    scenario: 'baseline',
    fallbackTier: opts.fallbackTier,
    pricing: rates,
    overflowRatio,
    effectiveBudgetCapUsd: null,
  });
  const baseline = summarizeRun(baselineOutcomes, opts.slaMs);

  // Resolve budget cap for reporting and budget-cap-enforced scenario
  const cfgCap =
    configuredMonthlyCapUsd !== null &&
    configuredMonthlyCapUsd !== undefined &&
    Number.isFinite(Number(configuredMonthlyCapUsd)) &&
    Number(configuredMonthlyCapUsd) >= 0
      ? round6(Math.min(SIMULATE_MAX_BUDGET_USD, Number(configuredMonthlyCapUsd)))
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

  return {
    opts,
    rates,
    overflowRatio,
    workloadSource,
    entries,
    baseline,
    resolvedCap,
    budgetCapSource,
    appVersion: scrubSecrets(String(appVersion || '')),
    generatedAt: new Date(nowMs).toISOString(),
    workspace: opts.workspace ? scrubSecrets(opts.workspace) : 'all',
    workspaces: [...workspaceSet].sort(cmpStr),
    truncated: workloadSource === 'ledger' ? Boolean(truncated) : false,
  };
}

function evaluateScenarioFromContext(ctx, scenarioName) {
  const { opts, rates, overflowRatio, entries, baseline, resolvedCap, budgetCapSource } = ctx;

  let effectiveBudgetCapUsd = resolvedCap;
  let scenarioCapSource = budgetCapSource;
  if (scenarioName === 'budget-cap-enforced' && effectiveBudgetCapUsd === null) {
    effectiveBudgetCapUsd = baseline.totalCostUsd > 0 ? round6(baseline.totalCostUsd * 0.5) : 10;
    scenarioCapSource = 'stress-50pct';
  }

  const simulated =
    scenarioName === 'baseline'
      ? cloneSummary(baseline)
      : summarizeRun(
          replayEntriesForScenario(entries, {
            scenario: scenarioName,
            fallbackTier: opts.fallbackTier,
            pricing: rates,
            overflowRatio,
            effectiveBudgetCapUsd,
          }),
          opts.slaMs
        );

  const deltaCostUsd = round6(simulated.totalCostUsd - baseline.totalCostUsd);
  const deltaCostPct =
    baseline.totalCostUsd > 0
      ? round2((deltaCostUsd / baseline.totalCostUsd) * 100)
      : simulated.totalCostUsd === 0
        ? 0
        : null;

  const delta = {
    costUsd: deltaCostUsd,
    costPct: deltaCostPct,
    p50LatencyMs: round2(simulated.p50LatencyMs - baseline.p50LatencyMs),
    p95LatencyMs: round2(simulated.p95LatencyMs - baseline.p95LatencyMs),
    slaBreachCount: simulated.slaBreachCount - baseline.slaBreachCount,
    reroutedRequests: simulated.reroutedRequests,
    reroutedPct: simulated.reroutedPct,
  };

  const { grade, reasons } = evaluateGrade({
    baseline,
    simulated,
    delta,
    slaMs: opts.slaMs,
    effectiveBudgetCapUsd: resolvedCap,
  });

  const meta = SCENARIO_META[scenarioName];

  return {
    format: SIMULATE_FORMAT,
    schemaVersion: SIMULATE_SCHEMA_VERSION,
    appVersion: ctx.appVersion,
    generatedAt: ctx.generatedAt,
    lookbackDays: opts.days,
    workspace: ctx.workspace,
    workspaces: ctx.workspaces,
    profile: opts.profile,
    workloadSource: ctx.workloadSource,
    truncated: ctx.truncated,
    scenario: scenarioName,
    scenarioLabel: meta.label,
    scenarioDescription: meta.description,
    config: {
      fallbackTier: opts.fallbackTier,
      slaMs: opts.slaMs,
      monthlyBudgetUsd: resolvedCap,
      effectiveBudgetCapUsd,
      budgetCapSource: scenarioCapSource,
    },
    grade,
    gradeReasons: reasons,
    advice: GRADE_ADVICE[grade],
    baseline: cloneSummary(baseline),
    simulated,
    delta,
  };
}

/**
 * Pure, deterministic single-scenario chaos simulation over normalized ledger or synthetic rows.
 */
export function computeChaosSimulation(input = {}) {
  const ctx = prepareSimulationContext(input);
  return evaluateScenarioFromContext(ctx, ctx.opts.scenario);
}

/**
 * Pure, deterministic comparison across ALL 5 scenarios in one pass -> Resilience Matrix.
 */
export function computeScenarioComparison(input = {}) {
  const ctx = prepareSimulationContext(input);
  const runs = SIMULATE_SCENARIOS.map((sc) => evaluateScenarioFromContext(ctx, sc));

  const gradeCounts = { RESILIENT: 0, DEGRADED: 0, EXPOSED: 0 };
  let worstGrade = 'RESILIENT';
  let worstScenario = 'baseline';

  for (const run of runs) {
    if (Object.hasOwn(gradeCounts, run.grade)) {
      gradeCounts[run.grade] += 1;
    }
    if (GRADE_RANK[run.grade] > GRADE_RANK[worstGrade]) {
      worstGrade = run.grade;
      worstScenario = run.scenario;
    }
  }

  const selected = runs.find((r) => r.scenario === ctx.opts.scenario) || runs[0];

  return {
    format: SIMULATE_MATRIX_FORMAT,
    schemaVersion: SIMULATE_SCHEMA_VERSION,
    appVersion: ctx.appVersion,
    generatedAt: ctx.generatedAt,
    lookbackDays: ctx.opts.days,
    workspace: ctx.workspace,
    workspaces: ctx.workspaces,
    profile: ctx.opts.profile,
    workloadSource: ctx.workloadSource,
    truncated: ctx.truncated,
    selectedScenario: selected.scenario,
    config: {
      fallbackTier: ctx.opts.fallbackTier,
      slaMs: ctx.opts.slaMs,
      monthlyBudgetUsd: ctx.resolvedCap,
    },
    grade: worstGrade,
    worstScenario,
    gradeCounts,
    advice: GRADE_ADVICE[worstGrade],
    baseline: cloneSummary(ctx.baseline),
    selected,
    scenarios: runs.map((r) => ({
      scenario: r.scenario,
      scenarioLabel: r.scenarioLabel,
      grade: r.grade,
      gradeReasons: r.gradeReasons,
      totalCostUsd: r.simulated.totalCostUsd,
      deltaCostUsd: r.delta.costUsd,
      deltaCostPct: r.delta.costPct,
      p50LatencyMs: r.simulated.p50LatencyMs,
      p95LatencyMs: r.simulated.p95LatencyMs,
      slaBreachCount: r.simulated.slaBreachCount,
      slaBreachPct: r.simulated.slaBreachPct,
      reroutedRequests: r.simulated.reroutedRequests,
      reroutedPct: r.simulated.reroutedPct,
      tiers: r.simulated.tiers,
    })),
  };
}

/* ------------------------------------------------------------------------- */
/* Read-only SQLite / Hub source loaders (PRAGMA query_only = ON)            */
/* ------------------------------------------------------------------------- */

function readBudgetFromSqlite(db) {
  try {
    const row = db.prepare("SELECT value_json FROM settings WHERE key = 'budget'").get();
    if (!row) {
      return { pricing: DEFAULT_BUDGET, configuredMonthlyCapUsd: DEFAULT_BUDGET.monthlyCapUsd };
    }
    const parsed = typeof row.value_json === 'string' ? JSON.parse(row.value_json) : null;
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return { pricing: DEFAULT_BUDGET, configuredMonthlyCapUsd: DEFAULT_BUDGET.monthlyCapUsd };
    }
    const merged = { ...DEFAULT_BUDGET };
    for (const k of ['overflowInputPerM', 'overflowOutputPerM', 'cloudInputPerM', 'cloudOutputPerM']) {
      if (Object.hasOwn(parsed, k) && Number.isFinite(Number(parsed[k])) && Number(parsed[k]) >= 0) {
        merged[k] = Number(parsed[k]);
      }
    }
    const rawCap = Object.hasOwn(parsed, 'monthlyCapUsd') ? Number(parsed.monthlyCapUsd) : DEFAULT_BUDGET.monthlyCapUsd;
    const configuredMonthlyCapUsd = Number.isFinite(rawCap) && rawCap > 0 ? rawCap : null;
    return { pricing: merged, configuredMonthlyCapUsd };
  } catch {
    // Minimal SQLite DB without settings table or corrupt JSON -> fall back to simulator defaults
    return { pricing: null, configuredMonthlyCapUsd: null };
  }
}

function readFromSqlite(db, sinceIso, untilIso, { readRows = true } = {}) {
  const prevRow = db.prepare('PRAGMA query_only').get();
  const prevQueryOnly = Number(prevRow?.query_only ?? 0);
  db.exec('PRAGMA query_only = ON;');
  try {
    const budget = readBudgetFromSqlite(db);
    if (!readRows) {
      return { rows: [], truncated: false, ...budget };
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
      .all(sinceIso, untilIso, SIMULATE_MAX_ROWS + 1);
    const truncated = raw.length > SIMULATE_MAX_ROWS;
    const rows = raw
      .slice(0, SIMULATE_MAX_ROWS)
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
    return { rows, truncated, ...budget };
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
  const pricingFromHub = (hub) => {
    if (!hub || typeof hub.getBudget !== 'function') return { pricing: null, configuredMonthlyCapUsd: null };
    const b = hub.getBudget();
    const cap = b && Number(b.monthlyCapUsd) > 0 ? Number(b.monthlyCapUsd) : null;
    return { pricing: b, configuredMonthlyCapUsd: cap };
  };

  if (opts.profile !== 'ledger') {
    if (source && typeof source.getBudget === 'function') {
      const { pricing, configuredMonthlyCapUsd } = pricingFromHub(source);
      return { rows: [], nowMs: now(), truncated: false, pricing, configuredMonthlyCapUsd };
    }
    if (source && typeof source.prepare === 'function') {
      const { pricing, configuredMonthlyCapUsd } = readFromSqlite(source, '', '', { readRows: false });
      return { rows: [], nowMs: now(), truncated: false, pricing, configuredMonthlyCapUsd };
    }
    if (typeof source === 'string' && source.trim()) {
      const db = new DatabaseSync(source.trim(), { readOnly: true });
      try {
        const { pricing, configuredMonthlyCapUsd } = readFromSqlite(db, '', '', { readRows: false });
        return { rows: [], nowMs: now(), truncated: false, pricing, configuredMonthlyCapUsd };
      } finally {
        db.close();
      }
    }
    return { rows: [], nowMs: now(), truncated: false, pricing: null, configuredMonthlyCapUsd: null };
  }

  if (source && typeof source.getLedgerCompareRows === 'function') {
    const snap = source.getLedgerCompareRows({ days: opts.days, limit: SIMULATE_MAX_ROWS });
    const { pricing, configuredMonthlyCapUsd } = pricingFromHub(source);
    return {
      rows: snap.rows,
      nowMs: snap.nowMs,
      truncated: snap.truncated,
      pricing: pricing || snap.pricing || null,
      configuredMonthlyCapUsd,
    };
  }

  if (source && typeof source.prepare === 'function') {
    const nowMs = now();
    const sinceIso = new Date(nowMs - opts.days * DAY).toISOString();
    const untilIso = new Date(nowMs).toISOString();
    const { rows, truncated, pricing, configuredMonthlyCapUsd } = readFromSqlite(source, sinceIso, untilIso);
    return { rows, nowMs, truncated, pricing, configuredMonthlyCapUsd };
  }

  if (typeof source === 'string' && source.trim()) {
    const nowMs = now();
    const sinceIso = new Date(nowMs - opts.days * DAY).toISOString();
    const untilIso = new Date(nowMs).toISOString();
    const db = new DatabaseSync(source.trim(), { readOnly: true });
    try {
      const { rows, truncated, pricing, configuredMonthlyCapUsd } = readFromSqlite(db, sinceIso, untilIso);
      return { rows, nowMs, truncated, pricing, configuredMonthlyCapUsd };
    } finally {
      db.close();
    }
  }

  throw new Error('Chaos simulator requires an AgentRelay hub, a SQLite database, a SQLite path, or a synthetic profile');
}

/**
 * Run a single chaos scenario against a live AgentRelay hub, raw SQLite DatabaseSync, SQLite path, or synthetic profile.
 */
export function buildChaosSimulation(source, options = {}, { now = () => Date.now() } = {}) {
  const opts = normalizeSimulationOptions(options);
  const { appVersion = '' } = options || {};
  const loaded = loadSourceData(source, opts, now);
  return computeChaosSimulation({
    ...opts,
    rows: loaded.rows,
    nowMs: loaded.nowMs,
    truncated: loaded.truncated,
    pricing: loaded.pricing,
    configuredMonthlyCapUsd: loaded.configuredMonthlyCapUsd,
    appVersion,
  });
}

/**
 * Run ALL 5 fault scenarios in one pass and output a deterministic Resilience Matrix.
 */
export function compareSimulationScenarios(source, options = {}, { now = () => Date.now() } = {}) {
  const opts = normalizeSimulationOptions(options);
  const { appVersion = '' } = options || {};
  const loaded = loadSourceData(source, opts, now);
  return computeScenarioComparison({
    ...opts,
    rows: loaded.rows,
    nowMs: loaded.nowMs,
    truncated: loaded.truncated,
    pricing: loaded.pricing,
    configuredMonthlyCapUsd: loaded.configuredMonthlyCapUsd,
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
const deltaUsdText = (n) => {
  const v = finiteNum(n);
  return `${v >= 0 ? '+' : '-'}$${Math.abs(v).toFixed(4)}`;
};
const deltaPctText = (n) => {
  if (n === null || n === undefined || !Number.isFinite(Number(n))) return 'n/a';
  const v = Number(n);
  return `${v >= 0 ? '+' : ''}${v.toFixed(2)}%`;
};
const msText = (n) => `${Math.round(finiteNum(n))} ms`;
const md = (s) => scrubSecrets(String(s ?? '')).replace(/[\r\n\t]+/g, ' ').replace(/([\\|`*_[\]<>])/g, '\\$1');

export function formatChaosSimulationJson(report) {
  return `${JSON.stringify(report, null, 2)}\n`;
}

export function formatChaosSimulationText(report) {
  if (report && report.format === SIMULATE_MATRIX_FORMAT) {
    const lines = [
      `AgentRelay Routing Chaos & Fallback Resilience Matrix [${report.grade}]`,
      `Workspace: ${scrubSecrets(report.workspace)} | Profile: ${report.profile} (${report.workloadSource}) | Lookback: ${report.lookbackDays}d | Requests: ${report.baseline.requests}`,
      `Policy   : fallback -> ${report.config.fallbackTier} | SLA ${msText(report.config.slaMs)} | Worst: ${report.worstScenario} (${report.grade})`,
      `Summary  : ${report.gradeCounts.RESILIENT} RESILIENT | ${report.gradeCounts.DEGRADED} DEGRADED | ${report.gradeCounts.EXPOSED} EXPOSED`,
      '',
      'Scenario               | Grade     | Spend     | Delta USD  | Delta %  | p50 ms  | p95 ms   | SLA Breaches | Rerouted',
      '-----------------------|-----------|-----------|------------|----------|---------|----------|--------------|---------',
    ];
    for (const sc of report.scenarios || []) {
      lines.push(
        `${sc.scenario.padEnd(22)} | ${sc.grade.padEnd(9)} | ${usd(sc.totalCostUsd).padStart(9)} | ${deltaUsdText(sc.deltaCostUsd).padStart(10)} | ${deltaPctText(sc.deltaCostPct).padStart(8)} | ${String(Math.round(sc.p50LatencyMs)).padStart(7)} | ${String(Math.round(sc.p95LatencyMs)).padStart(8)} | ${`${sc.slaBreachCount} (${sc.slaBreachPct}%)`.padStart(12)} | ${`${sc.reroutedRequests} (${sc.reroutedPct}%)`}`
      );
    }
    lines.push('');
    lines.push(`Advice   : ${scrubSecrets(report.advice)}`);
    return `${lines.join('\n')}\n`;
  }

  const r = report || computeChaosSimulation();
  const b = r.baseline;
  const s = r.simulated;
  const d = r.delta;
  const lines = [
    `AgentRelay Routing Chaos Simulation [${r.grade}] — ${r.scenarioLabel}`,
    `Workspace: ${scrubSecrets(r.workspace)} | Profile: ${r.profile} (${r.workloadSource}) | Lookback: ${r.lookbackDays}d | Requests: ${b.requests}`,
    `Policy   : scenario=${r.scenario} | fallback=${r.config.fallbackTier} | SLA=${msText(r.config.slaMs)}${r.config.effectiveBudgetCapUsd !== null ? ` | cap=${usd(r.config.effectiveBudgetCapUsd, 2)} (${r.config.budgetCapSource})` : ''}`,
    `Spend    : baseline ${usd(b.totalCostUsd)} -> simulated ${usd(s.totalCostUsd)} (${deltaUsdText(d.costUsd)}, ${deltaPctText(d.costPct)})`,
    `Latency  : p50 ${msText(b.p50LatencyMs)} -> ${msText(s.p50LatencyMs)} | p95 ${msText(b.p95LatencyMs)} -> ${msText(s.p95LatencyMs)}`,
    `SLA      : baseline ${b.slaBreachCount} (${b.slaBreachPct}%) -> simulated ${s.slaBreachCount} (${s.slaBreachPct}%) breaches | rerouted ${s.reroutedRequests} (${s.reroutedPct}%)`,
    '',
    'Tier distribution (baseline -> simulated):',
  ];
  for (const t of TIERS) {
    const bt = b.tiers[t];
    const st = s.tiers[t];
    lines.push(
      `  ${t.padEnd(8)} : ${bt.requests} (${bt.pct}%) ${usd(bt.costUsd)} -> ${st.requests} (${st.pct}%) ${usd(st.costUsd)}`
    );
  }
  lines.push('');
  lines.push(`Reasons  : ${(r.gradeReasons || []).map((x) => scrubSecrets(x)).join('; ')}`);
  lines.push(`Advice   : ${scrubSecrets(r.advice)}`);
  return `${lines.join('\n')}\n`;
}

export function formatChaosSimulationMarkdown(report) {
  if (report && report.format === SIMULATE_MATRIX_FORMAT) {
    const lines = [
      '# AgentRelay Routing Chaos & Fallback Resilience Matrix',
      '',
      `- **Overall Grade:** \`${report.grade}\` (worst: \`${md(report.worstScenario)}\`) — ${md(report.advice)}`,
      `- **Workspace:** ${md(report.workspace)} · **Profile:** \`${md(report.profile)}\` (${md(report.workloadSource)}) · **Lookback:** ${report.lookbackDays}d · **Requests:** ${report.baseline.requests}`,
      `- **Policy:** fallback \`${md(report.config.fallbackTier)}\` · SLA \`${msText(report.config.slaMs)}\` · Grades: ${report.gradeCounts.RESILIENT} RESILIENT / ${report.gradeCounts.DEGRADED} DEGRADED / ${report.gradeCounts.EXPOSED} EXPOSED`,
      '',
      '## 5-Scenario Resilience Matrix',
      '',
      '| Scenario | Grade | Sim Spend | Delta USD | Delta % | p50 ms | p95 ms | SLA Breaches | Rerouted |',
      '|---|---|---:|---:|---:|---:|---:|---:|---:|',
      ...(report.scenarios || []).map(
        (sc) =>
          `| \`${md(sc.scenario)}\` | \`${sc.grade}\` | ${usd(sc.totalCostUsd)} | ${deltaUsdText(sc.deltaCostUsd)} | ${deltaPctText(sc.deltaCostPct)} | ${Math.round(sc.p50LatencyMs)} | ${Math.round(sc.p95LatencyMs)} | ${sc.slaBreachCount} (${sc.slaBreachPct}%) | ${sc.reroutedRequests} (${sc.reroutedPct}%) |`
      ),
      '',
    ];
    return `${lines.join('\n')}\n`;
  }

  const r = report || computeChaosSimulation();
  const b = r.baseline;
  const s = r.simulated;
  const d = r.delta;
  const lines = [
    `# AgentRelay Routing Chaos Simulation — ${md(r.scenarioLabel)}`,
    '',
    `- **Resilience Grade:** \`${r.grade}\` — ${md(r.advice)}`,
    `- **Workspace:** ${md(r.workspace)} · **Profile:** \`${md(r.profile)}\` (${md(r.workloadSource)}) · **Lookback:** ${r.lookbackDays}d · **Requests:** ${b.requests}`,
    `- **Policy:** scenario \`${md(r.scenario)}\` · fallback \`${md(r.config.fallbackTier)}\` · SLA \`${msText(r.config.slaMs)}\`${r.config.effectiveBudgetCapUsd !== null ? ` · cap ${usd(r.config.effectiveBudgetCapUsd, 2)} (${md(r.config.budgetCapSource)})` : ''}`,
    '',
    '## Baseline vs Simulated',
    '',
    '| Metric | Baseline | Simulated | Delta |',
    '|---|---:|---:|---:|',
    `| Total Spend | ${usd(b.totalCostUsd)} | ${usd(s.totalCostUsd)} | ${deltaUsdText(d.costUsd)} (${deltaPctText(d.costPct)}) |`,
    `| p50 Latency | ${msText(b.p50LatencyMs)} | ${msText(s.p50LatencyMs)} | ${d.p50LatencyMs >= 0 ? '+' : ''}${Math.round(d.p50LatencyMs)} ms |`,
    `| p95 Latency | ${msText(b.p95LatencyMs)} | ${msText(s.p95LatencyMs)} | ${d.p95LatencyMs >= 0 ? '+' : ''}${Math.round(d.p95LatencyMs)} ms |`,
    `| SLA Breaches (> ${r.config.slaMs} ms) | ${b.slaBreachCount} (${b.slaBreachPct}%) | ${s.slaBreachCount} (${s.slaBreachPct}%) | ${d.slaBreachCount >= 0 ? '+' : ''}${d.slaBreachCount} |`,
    `| Rerouted Requests | 0 (0%) | ${s.reroutedRequests} (${s.reroutedPct}%) | +${s.reroutedRequests} |`,
    '',
    '## Tier Distribution',
    '',
    '| Tier | Baseline Reqs | Baseline % | Baseline Spend | Simulated Reqs | Simulated % | Simulated Spend |',
    '|---|---:|---:|---:|---:|---:|---:|',
    ...TIERS.map(
      (t) =>
        `| \`${t}\` | ${b.tiers[t].requests} | ${b.tiers[t].pct}% | ${usd(b.tiers[t].costUsd)} | ${s.tiers[t].requests} | ${s.tiers[t].pct}% | ${usd(s.tiers[t].costUsd)} |`
    ),
    '',
    '## Grade Factors',
    '',
    ...(r.gradeReasons || []).map((x) => `- ${md(x)}`),
    '',
  ];
  return `${lines.join('\n')}\n`;
}
