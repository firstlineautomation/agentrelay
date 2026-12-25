/**
 * v0.6.0 — Per-tier cost & savings analytics (zero external dependencies).
 *
 * Turns the savings-ledger rollup (`byTier` from hub.getSavingsSummary) into a
 * clean per-tier report keyed `local_free` / `low_cost_overflow` / `primary_cloud`,
 * with request count, tokens, actual spend, estimated primary-cloud baseline
 * cost, and net dollar & percentage savings — as JSON or Markdown.
 */

export const TIER_REPORT_FORMAT = 'agentrelay-tier-report';

export const TIER_REPORT_KEYS = Object.freeze({
  local: 'local_free',
  overflow: 'low_cost_overflow',
  cloud: 'primary_cloud',
});

export const TIER_REPORT_LABELS = Object.freeze({
  local_free: 'Tier 1 · Free local',
  low_cost_overflow: 'Tier 2 · Low-cost overflow',
  primary_cloud: 'Tier 3 · Primary cloud',
});

function round6(n) {
  return Math.round((Number(n) || 0) * 1e6) / 1e6;
}

function round2(n) {
  return Math.round((Number(n) || 0) * 100) / 100;
}

function pct(part, whole) {
  return whole > 0 ? round2((part / whole) * 100) : 0;
}

function buildRow({ key, tier, label, requests, inputTokens, outputTokens, actualSpendUsd, baselineCloudCostUsd }) {
  const actual = round6(actualSpendUsd);
  const baseline = round6(baselineCloudCostUsd);
  const net = round6(baseline - actual);
  return {
    key,
    tier,
    label,
    requests,
    inputTokens,
    outputTokens,
    totalTokens: inputTokens + outputTokens,
    actualSpendUsd: actual,
    baselineCloudCostUsd: baseline,
    netSavingsUsd: net,
    savingsPct: pct(net, baseline),
  };
}

/**
 * @param {object} input
 * @param {object} input.byTier  `{ local, overflow, cloud }` buckets from getSavingsSummary
 */
export function buildTierReport({ byTier = {}, days = null, since = null, workspace = 'all', generatedAt = null } = {}) {
  const tiers = Object.entries(TIER_REPORT_KEYS).map(([tier, key]) => {
    const b = byTier?.[tier] || {};
    return buildRow({
      key,
      tier,
      label: TIER_REPORT_LABELS[key],
      requests: Number(b.runs) || 0,
      inputTokens: Number(b.inputTokens) || 0,
      outputTokens: Number(b.outputTokens) || 0,
      actualSpendUsd: b.actualCostUsd,
      baselineCloudCostUsd: b.estimatedCloudCostUsd,
    });
  });

  const sum = (field) => tiers.reduce((acc, r) => acc + r[field], 0);
  const totals = buildRow({
    key: 'total',
    tier: 'all',
    label: 'Total',
    requests: sum('requests'),
    inputTokens: sum('inputTokens'),
    outputTokens: sum('outputTokens'),
    actualSpendUsd: sum('actualSpendUsd'),
    baselineCloudCostUsd: sum('baselineCloudCostUsd'),
  });

  for (const row of tiers) row.shareOfRequestsPct = pct(row.requests, totals.requests);
  totals.shareOfRequestsPct = totals.requests ? 100 : 0;

  return {
    format: TIER_REPORT_FORMAT,
    schemaVersion: 1,
    generatedAt,
    days,
    since,
    workspace,
    tiers,
    byKey: Object.fromEntries(tiers.map((r) => [r.key, r])),
    totals,
  };
}

function usd(n) {
  const v = Number(n) || 0;
  return `${v < 0 ? '-' : ''}$${Math.abs(v).toFixed(4)}`;
}

function int(n) {
  return (Number(n) || 0).toLocaleString('en-US');
}

export function formatTierReportMarkdown(report) {
  const r = report || buildTierReport({});
  const t = r.totals;
  const lines = [
    '# AgentRelay Per-Tier Cost & Savings Report',
    '',
    `- **Window:** ${r.days ? `last ${r.days} day(s)` : 'all time'}${r.since ? ` (since ${String(r.since).slice(0, 10)})` : ''}`,
    `- **Workspace:** ${r.workspace || 'all'}`,
    `- **Total requests:** ${int(t.requests)}`,
    `- **Actual spend:** ${usd(t.actualSpendUsd)}`,
    `- **Primary-cloud baseline:** ${usd(t.baselineCloudCostUsd)}`,
    `- **Net savings:** ${usd(t.netSavingsUsd)} (${t.savingsPct.toFixed(2)}%)`,
    '',
    '| Tier | Requests | Input tokens | Output tokens | Total tokens | Actual spend | Cloud baseline | Net savings | Savings % |',
    '| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |',
  ];
  const row = (label, x) =>
    `| ${label} | ${int(x.requests)} | ${int(x.inputTokens)} | ${int(x.outputTokens)} | ${int(x.totalTokens)} | ${usd(x.actualSpendUsd)} | ${usd(x.baselineCloudCostUsd)} | ${usd(x.netSavingsUsd)} | ${x.savingsPct.toFixed(2)}% |`;
  for (const x of r.tiers) lines.push(row(`\`${x.key}\` (${x.label})`, x));
  lines.push(row('**Total**', t));
  lines.push('');
  lines.push(
    '_Baseline = what the same tokens would have cost on your primary cloud AI at the configured $/1M rates. Net savings = baseline − actual spend._'
  );
  return `${lines.join('\n')}\n`;
}
