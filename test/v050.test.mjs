import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { APP_VERSION, createHub, deepRedact, isSecretKey, sanitizeUrl } from '../src/hub.mjs';
import { handleMcpRequest, MCP_TOOLS } from '../src/mcp.mjs';
import {
  classifyTaskForTier,
  estimateCostUsd,
  recommendTier,
  resolveAgentTier,
  selectAgentForTask,
} from '../src/router.mjs';
import { startServer } from '../src/server.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CLI_PATH = path.resolve(__dirname, '..', 'bin', 'agentrelay.mjs');

const close = (a, b, eps = 1e-6) => Math.abs(Number(a) - Number(b)) < eps;

function makeTmpDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v050-'));
}

const LOCAL = {
  id: 'qwen-local',
  name: 'Qwen (local)',
  status: 'active',
  costTier: 'free',
  quotaUnit: 'unlimited',
  quotaHealth: 'unlimited',
};
const OVERFLOW = {
  id: 'openrouter-qwen',
  name: 'OpenRouter qwen',
  status: 'active',
  tier: 'overflow',
  costTier: 'low',
  quotaUnit: 'percent',
  quotaHealth: 'unknown',
  quotaRemainingPct: null,
  inputCostPerM: 0.024,
  outputCostPerM: 0.144,
};
const CLOUD = {
  id: 'claude-code',
  name: 'Claude Code',
  status: 'active',
  costTier: 'high',
  quotaUnit: 'percent',
  quotaRemainingPct: 80,
  quotaHealth: 'healthy',
};

test('v0.5.0 router: tier resolution, classification, and cost estimates', () => {
  assert.equal(resolveAgentTier({ costTier: 'free' }), 'local');
  assert.equal(resolveAgentTier({ quotaUnit: 'unlimited', costTier: 'medium' }), 'local');
  assert.equal(resolveAgentTier({ costTier: 'low' }), 'overflow');
  assert.equal(resolveAgentTier({ costTier: 'high' }), 'cloud');
  assert.equal(resolveAgentTier({ costTier: 'medium' }), 'cloud');
  assert.equal(resolveAgentTier({ tier: 'overflow', costTier: 'high' }), 'overflow');
  assert.equal(resolveAgentTier({ routingTier: 'local', costTier: 'high' }), 'local');

  assert.equal(classifyTaskForTier({ title: 'Summarize meeting notes' }).taskType, 'routine');
  assert.equal(classifyTaskForTier({ title: 'Summarize PDF', inputChars: 20000 }).taskType, 'long_context');
  assert.equal(classifyTaskForTier({ title: 'Summarize PDF', inputChars: 20000 }, { longContextChars: 50000 }).taskType, 'routine');
  assert.equal(classifyTaskForTier({ title: 'Second opinion on bid compliance' }).taskType, 'deep_review');
  assert.equal(classifyTaskForTier({ title: 'Refactor the auth module across files' }).taskType, 'interactive_coding');
  assert.equal(classifyTaskForTier({ title: 'Anything', interactive: true }).taskType, 'interactive_coding');
  assert.equal(classifyTaskForTier({ title: 'Anything', taskType: 'deep_review' }).taskType, 'deep_review');
  assert.equal(classifyTaskForTier({ title: 'Big job', complexity: 'heavy' }).taskType, 'interactive_coding');

  assert.ok(close(estimateCostUsd({ inputTokens: 1_000_000, outputTokens: 0, inputPerM: 0.28, outputPerM: 0.42 }), 0.28));
  assert.ok(close(estimateCostUsd({ inputTokens: 10000, outputTokens: 800, inputPerM: 0.024, outputPerM: 0.144 }), 0.000355));
});

test('v0.5.0 router: Tier 1 local, Tier 2 overflow, Tier 3 cloud, and budget-cap fallback', () => {
  const agents = [LOCAL, OVERFLOW, CLOUD];
  const budget = { dailyCapUsd: 1, monthlyCapUsd: 10 };

  // Tier 1: simple routine task -> free local
  const routine = recommendTier({ task: { title: 'Summarize meeting notes', description: 'short' }, agents, budget });
  assert.equal(routine.tier, 'local');
  assert.equal(routine.agentId, 'qwen-local');
  assert.equal(routine.taskType, 'routine');
  assert.equal(routine.fallback, false);
  assert.equal(routine.estimate.estimatedCostUsd, 0);

  // Tier 2: long-context document -> overflow within budget
  const longDoc = recommendTier({ task: { title: 'Summarize solicitation', inputChars: 40000 }, agents, budget });
  assert.equal(longDoc.tier, 'overflow');
  assert.equal(longDoc.agentId, 'openrouter-qwen');
  assert.equal(longDoc.taskType, 'long_context');
  assert.equal(longDoc.fallback, false);
  assert.equal(longDoc.estimate.inputTokens, 10000);
  assert.ok(close(longDoc.estimate.overflowCostUsd, 0.000355));
  assert.ok(close(longDoc.estimate.cloudCostUsd, 0.042));
  assert.ok(longDoc.estimate.estimatedSavingsUsd > 0.04);
  assert.equal(longDoc.budget.withinBudget, true);

  // Tier 2: deep self-contained review -> overflow
  const review = recommendTier({ task: { title: 'Second opinion review of FAR compliance checklist' }, agents, budget });
  assert.equal(review.tier, 'overflow');
  assert.equal(review.taskType, 'deep_review');

  // Tier 3: complex interactive multi-file coding -> cloud (never overflow)
  const coding = recommendTier({ task: { title: 'Refactor auth module across multiple files', complexity: 'heavy' }, agents, budget });
  assert.equal(coding.tier, 'cloud');
  assert.equal(coding.agentId, 'claude-code');
  assert.equal(coding.taskType, 'interactive_coding');

  // Budget cap exceeded -> Tier 3 fallback with explanation
  const capped = recommendTier({
    task: { title: 'Summarize solicitation', inputChars: 40000 },
    agents,
    budget,
    spentTodayUsd: 1.0,
  });
  assert.equal(capped.tier, 'cloud');
  assert.equal(capped.fallback, true);
  assert.match(capped.fallbackReason, /daily cap/i);
  assert.equal(capped.budget.withinBudget, false);
  assert.equal(capped.budget.overDaily, true);

  const monthCapped = recommendTier({
    task: { title: 'Audit vendor contract', inputChars: 100 },
    agents,
    budget,
    spentMonthUsd: 10,
  });
  assert.equal(monthCapped.tier, 'cloud');
  assert.match(monthCapped.fallbackReason, /monthly cap/i);

  // No overflow provider configured -> clear fallback
  const noOverflow = recommendTier({ task: { title: 'Audit the bid package' }, agents: [LOCAL, CLOUD], budget });
  assert.equal(noOverflow.tier, 'cloud');
  assert.equal(noOverflow.fallback, true);
  assert.match(noOverflow.fallbackReason, /no Tier 2 overflow provider/i);

  // Routine with local offline -> overflow fallback
  const localOffline = recommendTier({
    task: { title: 'Tidy a CSV' },
    agents: [{ ...LOCAL, status: 'offline' }, OVERFLOW, CLOUD],
    budget,
  });
  assert.equal(localOffline.tier, 'overflow');
  assert.equal(localOffline.fallback, true);

  // Long doc, no overflow, no cloud -> local chunking fallback
  const chunked = recommendTier({ task: { title: 'Summarize', inputChars: 90000 }, agents: [LOCAL], budget });
  assert.equal(chunked.tier, 'local');
  assert.match(chunked.fallbackReason, /chunks/);

  // No agents at all never crashes
  const empty = recommendTier({ task: { title: 'Anything' }, agents: [] });
  assert.equal(empty.agent, null);
  assert.equal(empty.fallback, true);
  assert.equal(typeof empty.fallbackReason, 'string');

  // Interactive coding with no cloud agent -> explicit wait explanation, not overflow
  const noCloud = recommendTier({ task: { title: 'Debug the payment flow', interactive: true }, agents: [LOCAL, OVERFLOW] });
  assert.equal(noCloud.tier, 'cloud');
  assert.equal(noCloud.agent, null);
  assert.match(noCloud.fallbackReason, /No Tier 3 cloud/);

  // Legacy router unchanged (backward compatibility)
  const legacy = selectAgentForTask({
    task: { title: 't', complexity: 'light', workspace: 'w' },
    agents: [LOCAL, CLOUD],
  });
  assert.equal(legacy.winner.agent.id, 'qwen-local');
});

test('v0.5.0 db: savings_ledger + tier columns auto-migrate an existing pre-0.5 database', () => {
  const dir = makeTmpDir();
  const dbFile = path.join(dir, 'legacy.db');
  try {
    // Simulate a v0.1-era database with a minimal agents table and no ledger/settings tables
    const legacy = new DatabaseSync(dbFile);
    legacy.exec(`
      CREATE TABLE agents (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        provider TEXT NOT NULL DEFAULT 'custom',
        role TEXT NOT NULL DEFAULT 'general',
        status TEXT NOT NULL DEFAULT 'active',
        current_task TEXT NOT NULL DEFAULT '',
        workspace TEXT NOT NULL DEFAULT 'default',
        checked_in_at TEXT NOT NULL,
        last_seen_at TEXT NOT NULL,
        ttl_seconds INTEGER NOT NULL DEFAULT 1800
      );
    `);
    const ts = new Date().toISOString();
    legacy
      .prepare('INSERT INTO agents (id, name, checked_in_at, last_seen_at) VALUES (?, ?, ?, ?)')
      .run('old-agent', 'Old Agent', ts, ts);
    legacy.close();

    const hub = createHub({ dbPath: dbFile });
    try {
      const board = hub.getBoard({});
      const old = board.agents.find((a) => a.id === 'old-agent');
      assert.ok(old, 'legacy agent preserved');
      assert.equal(old.routingTier, '');
      assert.equal(old.tier, 'cloud');
      assert.equal(old.inputCostPerM, null);
      assert.equal(board.ledger.totals.runs, 0);

      const logged = hub.logSavings({ tier: 'local', provider: 'lm-studio', inputTokensEst: 100, outputTokensEst: 50 });
      assert.equal(logged.entry.tier, 'local');
    } finally {
      hub.close();
    }

    // Re-open: migrations are idempotent and data persists
    const hub2 = createHub({ dbPath: dbFile });
    try {
      assert.equal(hub2.getSavingsSummary({}).totals.runs, 1);
    } finally {
      hub2.close();
    }

    const check = new DatabaseSync(dbFile);
    const cols = new Set(check.prepare('PRAGMA table_info(savings_ledger)').all().map((c) => c.name));
    for (const col of [
      'provider',
      'tier',
      'task_type',
      'input_tokens_est',
      'output_tokens_est',
      'actual_cost_usd',
      'estimated_cloud_cost_usd',
      'saved_usd',
      'created_at',
    ]) {
      assert.ok(cols.has(col), `savings_ledger.${col} exists`);
    }
    const agentCols = new Set(check.prepare('PRAGMA table_info(agents)').all().map((c) => c.name));
    assert.ok(agentCols.has('routing_tier'));
    assert.ok(agentCols.has('input_cost_per_m'));
    assert.ok(agentCols.has('output_cost_per_m'));
    check.close();
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('v0.5.0 hub: tiered agents, savings logging, rollups, budget guardrail, and routing', () => {
  let fakeNow = Date.parse('2026-12-15T12:00:00.000Z');
  const hub = createHub({ dbPath: ':memory:', now: () => fakeNow });
  try {
    hub.checkIn({ agentId: 'qwen-local', provider: 'lm-studio', workspace: 'ws', quotaUnit: 'unlimited', costTier: 'free' });
    const ov = hub.checkIn({
      agentId: 'openrouter-qwen',
      provider: 'openrouter',
      workspace: 'ws',
      costTier: 'low',
      tier: 'overflow',
      inputCostPerM: 0.5,
      outputCostPerM: 1.0,
      modelId: 'qwen/qwen4-35b-a3b',
    });
    assert.equal(ov.agent.tier, 'overflow');
    assert.equal(ov.agent.routingTier, 'overflow');
    assert.equal(ov.agent.inputCostPerM, 0.5);
    hub.checkIn({ agentId: 'claude-code', provider: 'claude-code', workspace: 'ws', costTier: 'high', quotaRemainingPct: 70 });

    // Re-check-in without tier keeps the stored tier (no accidental reset)
    const again = hub.checkIn({ agentId: 'openrouter-qwen', provider: 'openrouter', workspace: 'ws' });
    assert.equal(again.agent.routingTier, 'overflow');
    assert.equal(again.agent.outputCostPerM, 1.0);

    assert.throws(() => hub.checkIn({ agentId: 'bad', tier: 'premium' }), /Invalid tier/);
    assert.throws(() => hub.updateAgent({ agentId: 'claude-code', inputCostPerM: -1 }), /non-negative/);
    const updated = hub.updateAgent({ agentId: 'claude-code', tier: 'cloud' });
    assert.equal(updated.agent.routingTier, 'cloud');

    const budget = hub.setBudget({ dailyCapUsd: 0.01, monthlyCapUsd: 1, cloudInputPerM: 3, cloudOutputPerM: 15 });
    assert.equal(budget.budget.dailyCapUsd, 0.01);
    assert.throws(() => hub.setBudget({ dailyCapUsd: -5 }), /dailyCapUsd/);

    // Tier 1 local: free, saved = full cloud estimate
    const local = hub.logSavings({ agentId: 'qwen-local', inputTokensEst: 2000, outputTokensEst: 500, taskType: 'routine' });
    assert.equal(local.entry.tier, 'local');
    assert.equal(local.entry.provider, 'lm-studio');
    assert.equal(local.entry.workspace, 'ws');
    assert.equal(local.entry.actualCostUsd, 0);
    assert.ok(close(local.entry.estimatedCloudCostUsd, 0.0135));
    assert.ok(close(local.entry.savedUsd, 0.0135));

    // Tier 2 overflow: uses the agent's own $/1M rates
    const overflow = hub.logSavings({ agentId: 'openrouter-qwen', inputTokensEst: 10000, outputTokensEst: 1000, taskType: 'long_context' });
    assert.equal(overflow.entry.tier, 'overflow');
    assert.ok(close(overflow.entry.actualCostUsd, 0.006));
    assert.ok(close(overflow.entry.estimatedCloudCostUsd, 0.045));
    assert.ok(close(overflow.entry.savedUsd, 0.039));
    assert.equal(overflow.budget.withinBudget, true);
    assert.equal(overflow.budgetWarning, null);

    // Explicit costs, pushes Tier 2 over the $0.01 daily cap
    const over = hub.logSavings({
      tier: 'overflow',
      provider: 'openrouter/deepseek',
      actualCostUsd: 0.005,
      estimatedCloudCostUsd: 0.05,
      taskType: 'deep_review',
      workspace: 'ws',
    });
    assert.ok(close(over.entry.savedUsd, 0.045));
    assert.equal(over.budget.withinBudget, false);
    assert.equal(over.budget.overDailyCap, true);
    assert.ok(over.budgetWarning);

    // Tier 3 cloud: costs the cloud estimate, saves nothing
    const cloud = hub.logSavings({ tier: 'cloud', provider: 'claude-code', inputChars: 4000, outputChars: 4000, workspace: 'ws' });
    assert.equal(cloud.entry.inputTokensEst, 1000);
    assert.ok(close(cloud.entry.actualCostUsd, 0.018));
    assert.equal(cloud.entry.savedUsd, 0);

    assert.throws(() => hub.logSavings({ tier: 'bogus' }), /tier/);
    assert.throws(() => hub.logSavings({ tier: 'local', inputTokensEst: -3 }), /non-negative/);

    const summary = hub.getSavingsSummary({ days: 30 });
    assert.equal(summary.totals.runs, 4);
    assert.equal(summary.byTier.local.runs, 1);
    assert.equal(summary.byTier.overflow.runs, 2);
    assert.equal(summary.byTier.cloud.runs, 1);
    assert.ok(close(summary.byTier.overflow.actualCostUsd, 0.011));
    assert.ok(close(summary.totals.savedUsd, 0.0975));
    assert.equal(summary.recent.length, 4);
    assert.equal(summary.recent[0].tier, 'cloud', 'recent entries are newest first');
    assert.ok(close(summary.budget.spentTodayUsd, 0.011));
    assert.equal(summary.budget.overflowConfigured, true);
    assert.equal(summary.budget.overflowProviders[0].id, 'openrouter-qwen');
    assert.equal(hub.getSavingsSummary({ workspace: 'other-ws' }).totals.runs, 0);

    // Board carries the ledger rollup for the Simple Home card
    const board = hub.getBoard({ workspace: 'ws' });
    assert.equal(board.ledger.totals.runs, 4);
    assert.ok(board.activity.some((e) => e.eventType === 'savings_logged'));

    // Routing: over daily cap -> long doc falls back to cloud with explanation
    const capped = hub.recommendRoute({ title: 'Summarize 50-page contract', inputChars: 60000, workspace: 'ws' });
    assert.equal(capped.tier, 'cloud');
    assert.equal(capped.agentId, 'claude-code');
    assert.equal(capped.fallback, true);
    assert.match(capped.fallbackReason, /daily cap/i);

    assert.equal(hub.recommendRoute({ title: 'Summarize notes', workspace: 'ws' }).tier, 'local');

    // Next UTC day: daily spend resets -> Tier 2 available again
    fakeNow += 24 * 60 * 60 * 1000;
    hub.checkIn({ agentId: 'openrouter-qwen', provider: 'openrouter', workspace: 'ws' });
    hub.checkIn({ agentId: 'claude-code', provider: 'claude-code', workspace: 'ws' });
    hub.checkIn({ agentId: 'qwen-local', provider: 'lm-studio', workspace: 'ws' });
    const nextDay = hub.recommendRoute({ title: 'Summarize 50-page contract', inputChars: 60000, workspace: 'ws' });
    assert.equal(nextDay.tier, 'overflow');
    assert.equal(nextDay.budget.spentTodayUsd, 0);

    // Look-back window excludes old entries
    fakeNow += 40 * 24 * 60 * 60 * 1000;
    assert.equal(hub.getSavingsSummary({ days: 30 }).totals.runs, 0);
    assert.equal(hub.getSavingsSummary({ days: 90 }).totals.runs, 4);
  } finally {
    hub.close();
  }
});

test('v0.5.0 redaction helpers strip secrets from keys, values, and URLs', () => {
  assert.equal(isSecretKey('apiKey'), true);
  assert.equal(isSecretKey('OPENROUTER_API_KEY'), true);
  assert.equal(isSecretKey('clientSecret'), true);
  assert.equal(isSecretKey('githubToken'), true);
  assert.equal(isSecretKey('password'), true);
  assert.equal(isSecretKey('charsPerToken'), false);
  assert.equal(isSecretKey('defaultOutputTokens'), false);
  assert.equal(isSecretKey('inputCostPerM'), false);

  assert.equal(sanitizeUrl('http://127.0.0.1:1234'), 'http://127.0.0.1:1234');
  assert.equal(
    sanitizeUrl('https://bob:hunter2@openrouter.ai/api/v1?api_key=abc123&model=qwen'),
    'https://openrouter.ai/api/v1?model=qwen'
  );

  const counter = { count: 0 };
  const out = deepRedact(
    {
      name: 'x',
      apiKey: 'sk-or-v1-0123456789abcdef',
      nested: { token: 'abc', note: 'use Bearer abcdefghijklmnop please', list: ['sk-ant-api03-abcdefghijklmnop'] },
      charsPerToken: 4,
    },
    counter
  );
  assert.equal(out.apiKey, '[REDACTED]');
  assert.equal(out.nested.token, '[REDACTED]');
  assert.equal(out.nested.note, 'use [REDACTED] please');
  assert.equal(out.nested.list[0], '[REDACTED]');
  assert.equal(out.charsPerToken, 4);
  assert.equal(counter.count, 4);
});

test('v0.5.0 REST: /api/ledger, /api/budget, /api/route/recommend, /api/export redaction, /api/import dry-run + apply round-trip', async () => {
  const hub = createHub({ dbPath: ':memory:' });
  const hub2 = createHub({ dbPath: ':memory:' });
  const srv = await startServer({ hub, host: '127.0.0.1', port: 0 });
  const srv2 = await startServer({ hub: hub2, host: '127.0.0.1', port: 0 });
  const post = (base, route, body) =>
    fetch(`${base}${route}`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });

  try {
    const SECRET_URL = 'https://bob:supersecret@openrouter.ai/api/v1?api_key=sk-or-v1-abcdef1234567890&model=qwen';
    let res = await post(srv.url, '/api/agents/checkin', {
      agentId: 'openrouter-qwen',
      name: 'OpenRouter qwen',
      provider: 'openrouter',
      workspace: 'biz',
      costTier: 'low',
      tier: 'overflow',
      inputCostPerM: 0.024,
      outputCostPerM: 0.144,
      endpointUrl: SECRET_URL,
      modelId: 'qwen/qwen4-35b-a3b',
      capabilities: ['summaries', 'long-docs'],
    });
    assert.equal(res.status, 200);
    res = await post(srv.url, '/api/agents/checkin', {
      agentId: 'local-ai',
      name: 'Local AI',
      provider: 'lm-studio',
      workspace: 'biz',
      costTier: 'free',
      quotaUnit: 'unlimited',
      endpointUrl: 'http://127.0.0.1:1234',
    });
    assert.equal(res.status, 200);

    // Budget endpoints
    res = await post(srv.url, '/api/budget', { dailyCapUsd: 2.5, monthlyCapUsd: 20, routingRules: { longContextChars: 12000 } });
    assert.equal(res.status, 200);
    let body = await res.json();
    assert.equal(body.budget.dailyCapUsd, 2.5);
    assert.equal(body.routingRules.longContextChars, 12000);
    res = await post(srv.url, '/api/budget', { dailyCapUsd: 'lots' });
    assert.equal(res.status, 400);
    res = await fetch(`${srv.url}/api/budget`);
    body = await res.json();
    assert.equal(body.budget.monthlyCapUsd, 20);
    assert.equal(body.budget.overflowConfigured, true);

    // Routing recommendation endpoint
    res = await post(srv.url, '/api/route/recommend', { title: 'Summarize RFP', inputChars: 13000, workspace: 'biz' });
    body = await res.json();
    assert.equal(body.tier, 'overflow', 'custom 12k long-context threshold applied');
    assert.equal(body.agentId, 'openrouter-qwen');

    // POST /api/ledger
    res = await post(srv.url, '/api/ledger', { agentId: 'openrouter-qwen', inputTokensEst: 50000, outputTokensEst: 2000, taskType: 'long_context' });
    assert.equal(res.status, 201);
    body = await res.json();
    assert.equal(body.entry.tier, 'overflow');
    assert.ok(body.entry.savedUsd > 0);
    res = await post(srv.url, '/api/ledger', { agentId: 'local-ai', inputChars: 2000 });
    assert.equal(res.status, 201);
    res = await post(srv.url, '/api/ledger', { tier: 'galaxy' });
    assert.equal(res.status, 400);

    // GET /api/ledger
    res = await fetch(`${srv.url}/api/ledger?days=30&limit=5`);
    assert.equal(res.status, 200);
    body = await res.json();
    assert.equal(body.totals.runs, 2);
    assert.equal(body.byTier.overflow.runs, 1);
    assert.equal(body.byTier.local.runs, 1);
    assert.equal(body.recent.length, 2);
    assert.equal(body.days, 30);
    assert.ok(body.budget && typeof body.budget.withinBudget === 'boolean');

    // GET /api/export: strictly redacted
    res = await fetch(`${srv.url}/api/export`);
    assert.equal(res.status, 200);
    const exportText = await res.text();
    assert.doesNotMatch(exportText, /supersecret/);
    assert.doesNotMatch(exportText, /sk-or-v1-abcdef/);
    assert.doesNotMatch(exportText, /api_key/);
    const snapshot = JSON.parse(exportText);
    assert.equal(snapshot.format, 'agentrelay-config');
    assert.equal(snapshot.appVersion, APP_VERSION);
    assert.equal(snapshot.secretsRedacted, true);
    assert.ok(snapshot.redactedCount >= 2);
    assert.equal(snapshot.budgets.dailyCapUsd, 2.5);
    assert.equal(snapshot.routingRules.longContextChars, 12000);
    const exOverflow = snapshot.agents.find((a) => a.id === 'openrouter-qwen');
    assert.equal(exOverflow.endpointUrl, 'https://openrouter.ai/api/v1?model=qwen');
    assert.equal(exOverflow.tier, 'overflow');
    assert.equal(exOverflow.inputCostPerM, 0.024);
    assert.equal(snapshot.agents.find((a) => a.id === 'local-ai').endpointUrl, 'http://127.0.0.1:1234');

    const dl = await fetch(`${srv.url}/api/export?download=1`);
    assert.match(dl.headers.get('content-disposition') || '', /attachment; filename="agentrelay-settings-/);
    await dl.text();

    // POST /api/import dry run: validates, changes nothing
    res = await post(srv2.url, '/api/import', { snapshot, dryRun: true });
    assert.equal(res.status, 200);
    body = await res.json();
    assert.equal(body.ok, true);
    assert.equal(body.dryRun, true);
    assert.equal(body.applied, false);
    assert.equal(body.plan.summary.create, 2);
    assert.equal(body.plan.summary.update, 0);
    assert.equal(hub2.getBoard({}).agents.length, 0);
    assert.equal(hub2.getBudget().dailyCapUsd, 1, 'budget untouched by dry run');

    // Query-string dryRun form also works
    res = await fetch(`${srv2.url}/api/import?dryRun=true`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(snapshot),
    });
    body = await res.json();
    assert.equal(body.applied, false);
    assert.equal(hub2.getBoard({}).agents.length, 0);

    // Apply
    res = await post(srv2.url, '/api/import', { snapshot });
    assert.equal(res.status, 200);
    body = await res.json();
    assert.equal(body.applied, true);
    const restored = hub2.getBoard({}).agents;
    assert.equal(restored.length, 2);
    const rOverflow = restored.find((a) => a.id === 'openrouter-qwen');
    assert.equal(rOverflow.tier, 'overflow');
    assert.equal(rOverflow.modelId, 'qwen/qwen4-35b-a3b');
    assert.equal(rOverflow.endpointUrl, 'https://openrouter.ai/api/v1?model=qwen');
    assert.equal(rOverflow.outputCostPerM, 0.144);
    assert.deepEqual(rOverflow.capabilities, ['summaries', 'long-docs']);
    const rLocal = restored.find((a) => a.id === 'local-ai');
    assert.equal(rLocal.tier, 'local');
    assert.equal(rLocal.quotaUnit, 'unlimited');
    assert.equal(hub2.getBudget().dailyCapUsd, 2.5);
    assert.equal(hub2.getRoutingRules().longContextChars, 12000);

    // Round-trip: re-export from hub2 matches config
    const reexport = hub2.exportConfig();
    const pick = (s) => s.agents.map((a) => ({ id: a.id, tier: a.resolvedTier, costTier: a.costTier, modelId: a.modelId })).sort((a, b) => a.id.localeCompare(b.id));
    assert.deepEqual(pick(reexport), pick(snapshot));
    assert.deepEqual(reexport.budgets, snapshot.budgets);

    // Re-import is an update, not a duplicate
    res = await post(srv2.url, '/api/import', { snapshot, dryRun: true });
    body = await res.json();
    assert.equal(body.plan.summary.update, 2);
    assert.equal(body.plan.summary.create, 0);

    // Secrets in an incoming snapshot are skipped with a warning, never stored
    res = await post(srv2.url, '/api/import', {
      snapshot: {
        format: 'agentrelay-config',
        agents: [{ id: 'sneaky', name: 'Sneaky', apiKey: 'sk-live-should-never-store', costTier: 'low', tier: 'overflow' }],
      },
    });
    body = await res.json();
    assert.equal(body.applied, true);
    assert.ok(body.warnings.some((w) => /apiKey skipped/.test(w)));
    assert.doesNotMatch(JSON.stringify(hub2.exportConfig()), /sk-live-should-never-store/);
    assert.doesNotMatch(JSON.stringify(hub2.getBoard({})), /sk-live-should-never-store/);

    // Invalid snapshots are rejected cleanly with 400 and no changes
    res = await post(srv2.url, '/api/import', { snapshot: { format: 'something-else', agents: [] } });
    assert.equal(res.status, 400);
    body = await res.json();
    assert.equal(body.ok, false);
    assert.ok(body.errors.length > 0);

    res = await post(srv2.url, '/api/import', { snapshot: { agents: [{ id: 'x', tier: 'platinum' }, { name: 'no id' }] } });
    assert.equal(res.status, 400);
    body = await res.json();
    assert.ok(body.errors.some((e) => /Invalid tier/.test(e)));
    assert.ok(body.errors.some((e) => /id is required/.test(e)));
    assert.equal(hub2.getBoard({}).agents.some((a) => a.id === 'x'), false);

    res = await post(srv2.url, '/api/import', { snapshot: { budgets: { dailyCapUsd: -1 } } });
    assert.equal(res.status, 400);
    assert.equal(hub2.getBudget().dailyCapUsd, 2.5);

    // Dashboard ships the new Simple Home card + Export/Import controls
    const html = await (await fetch(`${srv.url}/`)).text();
    assert.match(html, /Savings &amp; overflow budget/);
    assert.match(html, /\/api\/export\?download=1/);
    assert.match(html, /Import settings/);
  } finally {
    await srv.close();
    await srv2.close();
    hub.close();
    hub2.close();
  }
});

test('v0.5.0 MCP: relay_log_savings and relay_savings_summary tools', () => {
  const hub = createHub({ dbPath: ':memory:' });
  let nextId = 1;
  const call = (name, args = {}) => {
    const res = handleMcpRequest(hub, { jsonrpc: '2.0', id: nextId++, method: 'tools/call', params: { name, arguments: args } });
    return { isError: res.result.isError, payload: JSON.parse(res.result.content[0].text) };
  };

  try {
    const list = handleMcpRequest(hub, { jsonrpc: '2.0', id: nextId++, method: 'tools/list' });
    const names = list.result.tools.map((t) => t.name);
    assert.ok(names.includes('relay_log_savings'));
    assert.ok(names.includes('relay_savings_summary'));
    assert.ok(names.includes('agent_check_in'), 'existing tools preserved');
    for (const tool of MCP_TOOLS) {
      assert.equal(tool.inputSchema.type, 'object', `${tool.name} has an object schema`);
    }

    const logged = call('relay_log_savings', { tier: 'local', provider: 'lm-studio', inputChars: 8000, outputChars: 2000, taskType: 'routine' });
    assert.equal(logged.isError, false);
    assert.equal(logged.payload.entry.inputTokensEst, 2000);
    assert.equal(logged.payload.entry.outputTokensEst, 500);
    assert.equal(logged.payload.entry.actualCostUsd, 0);
    assert.ok(close(logged.payload.entry.savedUsd, 0.0135));
    assert.ok(logged.payload.budget);

    const overflow = call('relay_log_savings', { tier: 'overflow', provider: 'openrouter/qwen', actualCostUsd: 0.002, estimatedCloudCostUsd: 0.04 });
    assert.equal(overflow.isError, false);
    assert.ok(close(overflow.payload.entry.savedUsd, 0.038));

    const summary = call('relay_savings_summary', {
      days: 7,
      recommendFor: { title: 'Refactor billing module', interactive: true },
    });
    assert.equal(summary.isError, false);
    assert.equal(summary.payload.totals.runs, 2);
    assert.equal(summary.payload.byTier.local.runs, 1);
    assert.equal(summary.payload.byTier.overflow.runs, 1);
    assert.ok(close(summary.payload.totals.savedUsd, 0.0515));
    assert.equal(summary.payload.recommendation.tier, 'cloud');
    assert.equal(summary.payload.recommendation.fallback, true);
    assert.equal(summary.payload.recommendation.agent, null);

    const plain = call('relay_savings_summary', {});
    assert.equal(plain.payload.days, 30);
    assert.equal(plain.payload.recommendation, undefined);

    const bad = call('relay_log_savings', { tier: 'nope' });
    assert.equal(bad.isError, true);
    assert.match(bad.payload.error, /tier/);
  } finally {
    hub.close();
  }
});

test('v0.5.0 CLI: export --out, import --dry-run, import, and savings', () => {
  const dir = makeTmpDir();
  const srcDb = path.join(dir, 'src.db');
  const dstDb = path.join(dir, 'dst.db');
  const outFile = path.join(dir, 'backup.json');
  const run = (args) => execFileSync(process.execPath, [CLI_PATH, ...args], { encoding: 'utf8', env: { ...process.env, AGENTRELAY_NO_OPEN: '1' } });

  try {
    run(['checkin', '--agent', 'or-qwen', '--provider', 'openrouter', '--cost', 'low', '--tier', 'overflow', '--input-rate', '0.024', '--output-rate', '0.144', '--db', srcDb]);

    const seed = createHub({ dbPath: srcDb });
    try {
      seed.logSavings({ agentId: 'or-qwen', inputTokensEst: 20000, outputTokensEst: 1000, taskType: 'long_context' });
    } finally {
      seed.close();
    }

    const exportMsg = run(['export', '--out', outFile, '--db', srcDb]);
    assert.match(exportMsg, /Wrote/);
    const snap = JSON.parse(fs.readFileSync(outFile, 'utf8'));
    assert.equal(snap.format, 'agentrelay-config');
    const exported = snap.agents.find((a) => a.id === 'or-qwen');
    assert.equal(exported.tier, 'overflow');
    assert.equal(exported.inputCostPerM, 0.024);

    const dry = JSON.parse(run(['import', outFile, '--dry-run', '--json', '--db', dstDb]));
    assert.equal(dry.ok, true);
    assert.equal(dry.dryRun, true);
    assert.equal(dry.applied, false);
    assert.equal(dry.plan.summary.create, 1);

    // Flag-before-path form
    const dry2 = JSON.parse(run(['import', '--dry-run', outFile, '--json', '--db', dstDb]));
    assert.equal(dry2.applied, false);

    const applied = JSON.parse(run(['import', outFile, '--json', '--db', dstDb]));
    assert.equal(applied.applied, true);

    const dst = createHub({ dbPath: dstDb });
    try {
      const agent = dst.getBoard({}).agents.find((a) => a.id === 'or-qwen');
      assert.ok(agent);
      assert.equal(agent.tier, 'overflow');
    } finally {
      dst.close();
    }

    const savingsJson = JSON.parse(run(['savings', '--days', '30', '--json', '--db', srcDb]));
    assert.equal(savingsJson.totals.runs, 1);
    assert.equal(savingsJson.byTier.overflow.runs, 1);

    const savingsText = run(['savings', '--db', srcDb]);
    assert.match(savingsText, /3-Tier Savings/);
    assert.match(savingsText, /Tier 2 budget/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
