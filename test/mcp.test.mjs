import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import path from 'node:path';
import readline from 'node:readline';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CLI_PATH = path.resolve(__dirname, '..', 'bin', 'agentrelay.mjs');

test('MCP stdio server handles JSON-RPC lifecycle, tools, conflict detection, and resources', async () => {
  const child = spawn(process.execPath, [CLI_PATH, 'mcp', '--db', ':memory:'], {
    stdio: ['pipe', 'pipe', 'pipe'],
  });

  const rl = readline.createInterface({ input: child.stdout, crlfDelay: Infinity });
  const pending = new Map();

  rl.on('line', (line) => {
    const msg = JSON.parse(line);
    const resolver = pending.get(msg.id);
    if (resolver) {
      pending.delete(msg.id);
      resolver(msg);
    }
  });

  let nextId = 1;
  function callRpc(method, params = {}) {
    const id = nextId++;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error(`RPC timeout for ${method}`)), 5000);
      pending.set(id, (msg) => {
        clearTimeout(timer);
        resolve(msg);
      });
      child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id, method, params })}\n`);
    });
  }

  try {
    const init = await callRpc('initialize', { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'test', version: '1.0' } });
    assert.equal(init.result.serverInfo.name, 'agentrelay');

    const toolsList = await callRpc('tools/list');
    const toolNames = toolsList.result.tools.map((t) => t.name);
    assert.ok(toolNames.includes('agent_check_in'));
    assert.ok(toolNames.includes('report_usage'));
    assert.ok(toolNames.includes('report_rate_limit'));
    assert.ok(toolNames.includes('create_task'));
    assert.ok(toolNames.includes('distribute_workflow'));
    assert.ok(toolNames.includes('rebalance_agent_tasks'));
    assert.ok(toolNames.includes('claim_scope'));
    assert.ok(toolNames.includes('submit_work'));
    assert.ok(toolNames.includes('submit_review'));
    assert.ok(toolNames.includes('export_review_markdown'));
    assert.ok(toolNames.includes('post_message'));
    assert.ok(toolNames.includes('read_inbox'));
    assert.ok(toolNames.includes('ack_messages'));

    const checkIn = await callRpc('tools/call', {
      name: 'agent_check_in',
      arguments: { agentId: 'codex-1', provider: 'codex', currentTask: 'Write parser', workspace: 'proj', quotaRemainingPct: 80 },
    });
    assert.equal(checkIn.result.isError, false);

    const taskCreate = await callRpc('tools/call', {
      name: 'create_task',
      arguments: { title: 'Add AST tests', workspace: 'proj', complexity: 'light' },
    });
    assert.equal(taskCreate.result.isError, false);

    const distribute = await callRpc('tools/call', {
      name: 'distribute_workflow',
      arguments: { workspace: 'proj' },
    });
    assert.equal(distribute.result.isError, false);
    const distPayload = JSON.parse(distribute.result.content[0].text);
    assert.equal(distPayload.assignedCount, 1);
    assert.equal(distPayload.assigned[0].agent.id, 'codex-1');

    const claim1 = await callRpc('tools/call', {
      name: 'claim_scope',
      arguments: { agentId: 'codex-1', scope: 'src/parser/**', workspace: 'proj' },
    });
    assert.equal(claim1.result.isError, false);

    const claimOverlap = await callRpc('tools/call', {
      name: 'claim_scope',
      arguments: { agentId: 'claude-2', scope: 'src/parser/lexer.ts', workspace: 'proj' },
    });
    assert.equal(claimOverlap.result.isError, true);
    const overlapPayload = JSON.parse(claimOverlap.result.content[0].text);
    assert.equal(overlapPayload.conflict, true);

    const boardRes = await callRpc('resources/read', { uri: 'agentrelay://board/proj' });
    const board = JSON.parse(boardRes.result.contents[0].text);
    assert.equal(board.stats.conflictsPrevented, 1);
  } finally {
    rl.close();
    child.kill();
  }
});
