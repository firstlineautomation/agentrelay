import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import {
  autoConnectTool,
  buildLauncherScript,
  inspectAutoConnectTargets,
  saveDesktopLauncher,
} from '../src/autoconnect.mjs';
import { createHub } from '../src/hub.mjs';
import { startServer } from '../src/server.mjs';
import { runTaskOnLocalAi, scanLocalProviders } from '../src/watchers.mjs';

test('autoConnectTool safely merges MCP config, creates backup, and refuses corrupt JSON', () => {
  const tmpHome = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-autoconnect-'));
  try {
    // Initially nothing connected
    const initial = inspectAutoConnectTargets({ homeDir: tmpHome });
    assert.equal(initial.length, 4);
    assert.equal(initial.every((t) => !t.alreadyConnected), true);

    // Pre-seed a Cursor config with another MCP server
    const cursorDir = path.join(tmpHome, '.cursor');
    fs.mkdirSync(cursorDir, { recursive: true });
    const cursorConfig = path.join(cursorDir, 'mcp.json');
    fs.writeFileSync(
      cursorConfig,
      JSON.stringify({ mcpServers: { existingTool: { command: 'echo', args: ['hi'] } } }, null, 2),
      'utf8'
    );

    // Connect Cursor -> merges cleanly and writes backup
    const res = autoConnectTool({
      toolId: 'cursor',
      cliPath: '/abs/path/bin/agentrelay.mjs',
      homeDir: tmpHome,
    });
    assert.equal(res.ok, true);
    assert.ok(res.backupPath && fs.existsSync(res.backupPath));

    const merged = JSON.parse(fs.readFileSync(cursorConfig, 'utf8'));
    assert.ok(merged.mcpServers.existingTool);
    assert.equal(merged.mcpServers.agentrelay.command, 'node');
    assert.equal(merged.mcpServers.agentrelay.args[1], 'mcp');

    const after = inspectAutoConnectTargets({ homeDir: tmpHome });
    assert.equal(after.find((t) => t.id === 'cursor').alreadyConnected, true);

    // Corrupt Claude JSON must not be overwritten
    const claudeConfig = path.join(tmpHome, '.claude.json');
    fs.writeFileSync(claudeConfig, '{ broken json !!!', 'utf8');
    assert.throws(
      () => autoConnectTool({ toolId: 'claude-code', cliPath: '/abs/bin/agentrelay.mjs', homeDir: tmpHome }),
      /Cannot safely edit/
    );
    assert.equal(fs.readFileSync(claudeConfig, 'utf8'), '{ broken json !!!');

    // Launcher scripts across platforms + Desktop shortcut
    const winScript = buildLauncherScript({ cliPath: '/abs/bin/agentrelay.mjs', port: 4310, platform: 'win32' });
    assert.equal(winScript.filename, 'AgentRelay.bat');
    assert.match(winScript.content, /--port 4310/);

    const macScript = buildLauncherScript({ cliPath: '/abs/bin/agentrelay.mjs', port: 4310, platform: 'darwin' });
    assert.equal(macScript.filename, 'AgentRelay.command');

    fs.mkdirSync(path.join(tmpHome, 'Desktop'), { recursive: true });
    const saved = saveDesktopLauncher({
      cliPath: '/abs/bin/agentrelay.mjs',
      port: 4310,
      homeDir: tmpHome,
      platform: 'win32',
    });
    assert.ok(fs.existsSync(saved.path));
  } finally {
    fs.rmSync(tmpHome, { recursive: true, force: true });
  }
});

test('scanLocalProviders discovers reachable local model servers and registers free unlimited AI', async () => {
  const hub = createHub({ dbPath: ':memory:' });
  try {
    const fakeFetch = async (url) => {
      if (String(url).startsWith('http://127.0.0.1:1234/')) {
        return {
          ok: true,
          status: 200,
          json: async () => ({ data: [{ id: 'llama-3.2-local' }] }),
        };
      }
      throw new Error('ECONNREFUSED');
    };

    const result = await scanLocalProviders({
      hub,
      workspace: 'my-desk',
      fetchImpl: fakeFetch,
      timeoutMs: 500,
    });
    assert.equal(result.foundCount, 1);
    assert.equal(result.found[0].agent.costTier, 'free');
    assert.equal(result.found[0].agent.quotaUnit, 'unlimited');
    assert.match(result.found[0].agent.currentTask, /llama-3\.2-local/);
  } finally {
    hub.close();
  }
});

test('Retail REST endpoints: everyday demo, complete-with-result, summary.md, launcher, and clearDemo', async () => {
  const hub = createHub({ dbPath: ':memory:' });
  const srv = await startServer({ hub, host: '127.0.0.1', port: 0 });

  try {
    // Seed a real user workspace first to verify clearDemo does NOT touch it
    await fetch(`${srv.url}/api/agents/checkin`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ agentId: 'my-personal-ai', name: 'My AI', workspace: 'personal' }),
    });

    // Load everyday sample
    const demoRes = await fetch(`${srv.url}/api/demo?preset=everyday`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ preset: 'everyday' }),
    });
    assert.equal(demoRes.status, 200);
    const demoJson = await demoRes.json();
    assert.equal(demoJson.preset, 'everyday');
    assert.equal(demoJson.board.isDemoActive, true);
    assert.equal(demoJson.board.demoPreset, 'everyday');
    assert.ok(demoJson.board.savings.freeLocalTasksHandled >= 1);

    // Complete a task with pasted web AI result & submit for second look
    const openTask = demoJson.board.tasks.find((t) => t.status !== 'done');
    assert.ok(openTask);
    const compRes = await fetch(`${srv.url}/api/tasks/${encodeURIComponent(openTask.id)}/complete`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        resultSummary: 'Summarized all 12 customer interviews into top 5 requests.',
        submitForReview: true,
      }),
    });
    assert.equal(compRes.status, 200);
    const compJson = await compRes.json();
    assert.equal(compJson.task.status, 'done');
    assert.ok(compJson.workItem);
    assert.equal(compJson.workItem.status, 'pending_review');

    // Daily summary Markdown export
    const sumRes = await fetch(`${srv.url}/api/summary.md`);
    assert.equal(sumRes.status, 200);
    const sumMd = await sumRes.text();
    assert.match(sumMd, /# AgentRelay Daily Summary/);
    assert.match(sumMd, /Paid limits saved/);

    // Setup targets & launcher download
    const targetsRes = await fetch(`${srv.url}/api/setup/targets`);
    assert.equal(targetsRes.status, 200);
    const targetsJson = await targetsRes.json();
    assert.equal(targetsJson.canAutoConnect, true);
    assert.equal(targetsJson.targets.length, 4);

    const launcherRes = await fetch(`${srv.url}/api/setup/launcher`);
    assert.equal(launcherRes.status, 200);
    const launcherText = await launcherRes.text();
    assert.match(launcherText, /agentrelay\.mjs/);

    // Clear demo removes everyday-demo while keeping personal workspace intact
    const clearRes = await fetch(`${srv.url}/api/demo/clear`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({}),
    });
    assert.equal(clearRes.status, 200);
    const clearJson = await clearRes.json();
    assert.equal(clearJson.board.isDemoActive, false);
    assert.equal(clearJson.board.agents.some((a) => a.id === 'my-personal-ai'), true);
    assert.equal(clearJson.board.agents.some((a) => a.workspace === 'everyday-demo'), false);

    // Edit assistant (rename + set local endpoint URL)
    const editRes = await fetch(`${srv.url}/api/agents/my-personal-ai`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        name: 'Renamed Local AI',
        costTier: 'free',
        endpointUrl: 'http://127.0.0.1:1234',
        modelId: 'qwen3.5-9b',
      }),
    });
    assert.equal(editRes.status, 200);
    const editJson = await editRes.json();
    assert.equal(editJson.agent.name, 'Renamed Local AI');
    assert.equal(editJson.agent.endpointUrl, 'http://127.0.0.1:1234');
    assert.equal(editJson.agent.modelId, 'qwen3.5-9b');

    // Assign a task, then remove assistant -> task returns safely to queued, then delete task
    const createdTask = await fetch(`${srv.url}/api/tasks`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ title: 'Draft thank-you note', workspace: 'personal', complexity: 'light' }),
    }).then((r) => r.json());
    await fetch(`${srv.url}/api/tasks/${encodeURIComponent(createdTask.task.id)}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ status: 'assigned', assignedAgentId: 'my-personal-ai' }),
    });

    const delAgentRes = await fetch(`${srv.url}/api/agents/my-personal-ai`, { method: 'DELETE' });
    assert.equal(delAgentRes.status, 200);
    const delAgentJson = await delAgentRes.json();
    assert.equal(delAgentJson.requeuedTasks, 1);

    const tasksAfterDel = await fetch(`${srv.url}/api/tasks?workspace=personal`).then((r) => r.json());
    assert.equal(tasksAfterDel.tasks[0].status, 'queued');

    const delTaskRes = await fetch(`${srv.url}/api/tasks/${encodeURIComponent(createdTask.task.id)}`, {
      method: 'DELETE',
    });
    assert.equal(delTaskRes.status, 200);
    const tasksEmpty = await fetch(`${srv.url}/api/tasks?workspace=personal`).then((r) => r.json());
    assert.equal(tasksEmpty.tasks.length, 0);
  } finally {
    await srv.close();
    hub.close();
  }
});

test('runTaskOnLocalAi executes task on local model, strips think tags, saves Finished Work, and blocks non-local URLs', async () => {
  const hub = createHub({ dbPath: ':memory:' });
  try {
    hub.checkIn({
      agentId: 'local-runner',
      name: 'Local AI',
      provider: 'lm-studio',
      costTier: 'free',
      quotaUnit: 'unlimited',
      endpointUrl: 'http://127.0.0.1:1234',
      modelId: 'qwen3.5-9b',
      workspace: 'desk',
    });
    const { task } = hub.createTask({
      title: 'Summarize launch checklist',
      description: 'Return 3 crisp bullet points.',
      complexity: 'light',
      workspace: 'desk',
    });

    const fakeFetch = async (url) => {
      assert.equal(url, 'http://127.0.0.1:1234/v1/completions');
      return {
        ok: true,
        status: 200,
        json: async () => ({
          choices: [{ text: '<think>planning...</think>- Verify signup\n- Check billing\n- Announce launch' }],
        }),
      };
    };

    const runRes = await runTaskOnLocalAi({
      hub,
      taskId: task.id,
      agentId: 'local-runner',
      submitForReview: true,
      fetchImpl: fakeFetch,
    });
    assert.equal(runRes.ok, true);
    assert.equal(runRes.task.status, 'done');
    assert.equal(runRes.output, '- Verify signup\n- Check billing\n- Announce launch');
    assert.ok(runRes.workItem);
    assert.equal(runRes.workItem.status, 'pending_review');

    // SSRF guard rejects non-local public URLs
    hub.updateAgent({ agentId: 'local-runner', endpointUrl: 'http://169.254.169.254' });
    const { task: t2 } = hub.createTask({ title: 'Blocked external test', workspace: 'desk' });
    await assert.rejects(
      () => runTaskOnLocalAi({ hub, taskId: t2.id, agentId: 'local-runner', fetchImpl: fakeFetch }),
      /localhost or private LAN/
    );
  } finally {
    hub.close();
  }
});

test('Self-healing reset timers automatically restore blocked/low agents to 100% and assign waiting tasks', () => {
  let fakeNow = Date.parse('2026-12-14T10:00:00.000Z');
  const hub = createHub({ dbPath: ':memory:', now: () => fakeNow });
  try {
    hub.checkIn({
      agentId: 'claude-pro',
      name: 'Claude Pro',
      provider: 'claude-code',
      status: 'blocked',
      quotaRemainingPct: 0,
      quotaResetsAt: new Date(fakeNow + 60 * 1000).toISOString(),
      workspace: 'desk',
    });
    hub.createTask({
      title: 'Analyze quarterly revenue',
      complexity: 'heavy',
      workspace: 'desk',
    });

    // Advance clock 2 minutes past quotaResetsAt
    fakeNow += 120 * 1000;
    const swept = hub.sweepExpired();
    assert.deepEqual(swept.recoveredAgents, ['claude-pro']);

    const board = hub.getBoard({ workspace: 'desk' });
    const claude = board.agents.find((a) => a.id === 'claude-pro');
    assert.equal(claude.status, 'active');
    assert.equal(claude.quotaRemainingPct, 100);
    assert.equal(claude.quotaResetsAt, null);
    assert.equal(board.tasks[0].status, 'assigned');
    assert.equal(board.tasks[0].assignedAgentId, 'claude-pro');
  } finally {
    hub.close();
  }
});
