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
import { scanLocalProviders } from '../src/watchers.mjs';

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
  } finally {
    await srv.close();
    hub.close();
  }
});
