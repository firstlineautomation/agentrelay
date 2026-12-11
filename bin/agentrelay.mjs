#!/usr/bin/env node
import { DEFAULT_HOST, DEFAULT_PORT } from '../src/config.mjs';
import { createHub } from '../src/hub.mjs';
import { startMcpServer } from '../src/mcp.mjs';
import { startServer } from '../src/server.mjs';

function parseArgs(argv) {
  const [command = 'help', ...rest] = argv;
  const flags = {};
  const positional = [];

  for (let i = 0; i < rest.length; i++) {
    const token = rest[i];
    if (token.startsWith('--')) {
      const eqIdx = token.indexOf('=');
      if (eqIdx !== -1) {
        flags[token.slice(2, eqIdx)] = token.slice(eqIdx + 1);
      } else {
        const key = token.slice(2);
        const next = rest[i + 1];
        if (next && !next.startsWith('--')) {
          flags[key] = next;
          i++;
        } else {
          flags[key] = true;
        }
      }
    } else {
      positional.push(token);
    }
  }
  return { command, flags, positional };
}

function splitList(val, sep = ',') {
  if (!val || typeof val !== 'string') return [];
  return val
    .split(sep)
    .map((s) => s.trim())
    .filter(Boolean);
}

function printHelp() {
  console.log(`AgentRelay — Multi-agent check-in, scope locks, handoffs & peer review

Usage:
  agentrelay serve [--port 4310] [--host 127.0.0.1] [--db <path>] [--demo]
  agentrelay mcp [--db <path>]
  agentrelay status [--workspace <name>] [--json] [--db <path>]
  agentrelay checkin --agent <id> [--name <n>] [--provider <p>] [--role <r>] [--task <t>] [--remaining <pct>] [--cost <free|low|medium|high>] [--caps a,b] [--workspace <w>]
  agentrelay usage --agent <id> (--remaining <pct> | --used <n> --limit <n> | --unit unlimited) [--resets <iso>] [--cost <free|low|medium|high>]
  agentrelay checkout --agent <id> [--note <text>]
  agentrelay claim --agent <id> --scope <path-or-glob> [--reason <text>] [--workspace <w>] [--force]
  agentrelay release (--id <claimId> | --agent <id> --scope <scope> | --agent <id> --all)
  agentrelay task-add --title <t> [--desc <d>] [--role <r>] [--caps a,b] [--scopes a,b] [--complexity <light|medium|heavy>] [--weight <pct>] [--priority <low|normal|high|urgent>] [--workspace <w>]
  agentrelay distribute [--workspace <w>] [--reserve <pct>]
  agentrelay rebalance [--from <agentId>] [--workspace <w>] [--reserve <pct>]
  agentrelay handoff --agent <id> --title <t> --summary <s> [--files a,b] [--checks <c>] [--questions <q>] [--workspace <w>] [--keep-claims]
  agentrelay review --work <workId> --agent <reviewerId> --verdict <approved|changes_requested|comment> --notes <text> [--missing "item1;item2"]
  agentrelay demo [--db <path>]
`);
}

function printBoardText(board) {
  console.log(`AgentRelay Board (workspace: ${board.workspace})`);
  console.log(
    `Active agents: ${board.stats.activeAgents} | Active claims: ${board.stats.activeClaims} | Queued tasks: ${board.stats.queuedTasks} | Pending reviews: ${board.stats.pendingReviews} | Overlaps prevented: ${board.stats.conflictsPrevented}`
  );
  console.log('');

  console.log('AGENTS:');
  if (!board.agents.length) {
    console.log('  (none)');
  } else {
    for (const a of board.agents) {
      const quotaStr =
        a.quotaUnit === 'unlimited'
          ? 'unlimited/free'
          : a.quotaRemainingPct !== null
            ? `${a.quotaRemainingPct}% quota left`
            : 'quota n/a';
      console.log(`  - [${a.status}] ${a.id} (${a.provider}, ${a.role}, ${quotaStr}) — ${a.currentTask || 'no task'}`);
    }
  }

  console.log('\nWORKFLOW TASKS:');
  if (!board.tasks.length) {
    console.log('  (none)');
  } else {
    for (const t of board.tasks) {
      const owner = t.assignedAgentId ? ` -> ${t.assignedAgentId}` : '';
      console.log(`  - ${t.id} [${t.status}/${t.priority}/${t.complexity}] "${t.title}"${owner}${t.assignmentReason ? ` (${t.assignmentReason})` : ''}`);
    }
  }

  console.log('\nACTIVE SCOPE CLAIMS:');
  if (!board.claims.length) {
    console.log('  (none)');
  } else {
    for (const c of board.claims) {
      console.log(`  - ${c.id}: ${c.scope} -> ${c.agentId} (${c.workspace})${c.reason ? ` — ${c.reason}` : ''}`);
    }
  }

  console.log('\nWORK HANDOFFS & REVIEWS:');
  if (!board.workItems.length) {
    console.log('  (none)');
  } else {
    for (const w of board.workItems) {
      console.log(`  - ${w.id} [${w.status}] "${w.title}" by ${w.agentId} (${w.reviews.length} review(s))`);
      for (const r of w.reviews) {
        console.log(`      ↳ [${r.verdict}] by ${r.reviewerAgentId}: ${r.notes}`);
        for (const m of r.missingItems) {
          console.log(`         ! Missing: ${m}`);
        }
      }
    }
  }
}

async function main() {
  const { command, flags } = parseArgs(process.argv.slice(2));
  if (command === 'help' || command === '--help' || command === '-h') {
    printHelp();
    return;
  }

  const dbPath = typeof flags.db === 'string' ? flags.db : undefined;
  const hub = createHub({ dbPath });

  if (command === 'mcp') {
    startMcpServer({ hub });
    process.on('SIGINT', () => {
      hub.close();
      process.exit(0);
    });
    return;
  }

  if (command === 'serve') {
    if (flags.demo) {
      hub.seedDemo();
    }
    const port = flags.port !== undefined ? Number(flags.port) : DEFAULT_PORT;
    const host = typeof flags.host === 'string' ? flags.host : DEFAULT_HOST;
    const srv = await startServer({ hub, host, port });
    console.log(`AgentRelay dashboard & REST API listening at ${srv.url}`);
    console.log(`SQLite database: ${hub.dbPath}`);
    console.log('Press Ctrl+C to stop.');
    const shutdown = async () => {
      await srv.close();
      hub.close();
      process.exit(0);
    };
    process.on('SIGINT', shutdown);
    process.on('SIGTERM', shutdown);
    return;
  }

  try {
    switch (command) {
      case 'status':
      case 'board': {
        const board = hub.getBoard({ workspace: typeof flags.workspace === 'string' ? flags.workspace : undefined });
        if (flags.json) {
          console.log(JSON.stringify(board, null, 2));
        } else {
          printBoardText(board);
        }
        break;
      }

      case 'checkin': {
        const result = hub.checkIn({
          agentId: flags.agent,
          name: flags.name,
          provider: flags.provider || 'cli',
          role: flags.role || 'general',
          status: flags.status || 'active',
          currentTask: flags.task || '',
          workspace: flags.workspace,
          quotaRemainingPct: flags.remaining !== undefined ? Number(flags.remaining) : undefined,
          quotaUsed: flags.used !== undefined ? Number(flags.used) : undefined,
          quotaLimit: flags.limit !== undefined ? Number(flags.limit) : undefined,
          quotaUnit: flags.unit,
          quotaResetsAt: flags.resets,
          costTier: flags.cost,
          capabilities: flags.caps ? splitList(flags.caps, ',') : undefined,
        });
        console.log(JSON.stringify(result, null, 2));
        break;
      }

      case 'usage': {
        const result = hub.reportUsage({
          agentId: flags.agent,
          quotaRemainingPct: flags.remaining !== undefined ? Number(flags.remaining) : undefined,
          quotaUsed: flags.used !== undefined ? Number(flags.used) : undefined,
          quotaLimit: flags.limit !== undefined ? Number(flags.limit) : undefined,
          quotaUnit: flags.unit,
          quotaResetsAt: flags.resets,
          costTier: flags.cost,
          capabilities: flags.caps ? splitList(flags.caps, ',') : undefined,
          workspace: flags.workspace,
        });
        console.log(JSON.stringify(result, null, 2));
        break;
      }

      case 'task-add': {
        const result = hub.createTask({
          title: flags.title,
          description: flags.desc || '',
          requiredRole: flags.role || '',
          requiredCapabilities: splitList(flags.caps, ','),
          scopes: splitList(flags.scopes, ','),
          estimatedUsagePct: flags.weight !== undefined ? Number(flags.weight) : undefined,
          complexity: flags.complexity || 'medium',
          priority: flags.priority || 'normal',
          workspace: flags.workspace,
          createdBy: flags.agent || 'cli',
        });
        console.log(JSON.stringify(result, null, 2));
        break;
      }

      case 'distribute': {
        const result = hub.distributeTasks({
          workspace: typeof flags.workspace === 'string' ? flags.workspace : undefined,
          reservePct: flags.reserve !== undefined ? Number(flags.reserve) : 10,
          autoClaim: flags['no-claim'] !== true,
        });
        console.log(JSON.stringify(result, null, 2));
        break;
      }

      case 'rebalance': {
        const result = hub.rebalanceTasks({
          fromAgentId: typeof flags.from === 'string' ? flags.from : undefined,
          workspace: typeof flags.workspace === 'string' ? flags.workspace : undefined,
          reservePct: flags.reserve !== undefined ? Number(flags.reserve) : 10,
          autoClaim: flags['no-claim'] !== true,
        });
        console.log(JSON.stringify(result, null, 2));
        break;
      }

      case 'checkout': {
        const result = hub.checkOut({
          agentId: flags.agent,
          note: flags.note || '',
          releaseClaims: flags['keep-claims'] !== true,
        });
        console.log(JSON.stringify(result, null, 2));
        break;
      }

      case 'claim': {
        const result = hub.claimScope({
          agentId: flags.agent,
          scopes: splitList(flags.scope, ','),
          reason: flags.reason || '',
          workspace: flags.workspace,
          force: Boolean(flags.force),
        });
        console.log(JSON.stringify(result, null, 2));
        if (result.conflict) process.exitCode = 2;
        break;
      }

      case 'release': {
        const result = hub.releaseScope({
          claimId: typeof flags.id === 'string' ? flags.id : undefined,
          agentId: typeof flags.agent === 'string' ? flags.agent : undefined,
          scope: typeof flags.scope === 'string' ? flags.scope : undefined,
          workspace: typeof flags.workspace === 'string' ? flags.workspace : undefined,
          releaseAll: Boolean(flags.all),
        });
        console.log(JSON.stringify(result, null, 2));
        break;
      }

      case 'handoff': {
        const result = hub.submitWork({
          agentId: flags.agent,
          title: flags.title,
          summary: flags.summary,
          files: splitList(flags.files, ','),
          checksRun: flags.checks || '',
          openQuestions: flags.questions || '',
          workspace: flags.workspace,
          releaseClaims: flags['keep-claims'] !== true,
        });
        console.log(JSON.stringify(result, null, 2));
        break;
      }

      case 'review': {
        const result = hub.submitReview({
          workItemId: flags.work,
          reviewerAgentId: flags.agent,
          verdict: flags.verdict,
          notes: flags.notes,
          missingItems: splitList(flags.missing, ';'),
        });
        console.log(JSON.stringify(result, null, 2));
        break;
      }

      case 'demo': {
        const board = hub.seedDemo();
        printBoardText(board);
        break;
      }

      default:
        console.error(`Unknown command: ${command}`);
        printHelp();
        process.exitCode = 1;
    }
  } finally {
    hub.close();
  }
}

main().catch((err) => {
  console.error(`Error: ${err.message}`);
  process.exit(1);
});
