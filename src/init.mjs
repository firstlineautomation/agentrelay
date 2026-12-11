import fs from 'node:fs';
import path from 'node:path';

const START_MARKER = '<!-- agentrelay:start -->';
const END_MARKER = '<!-- agentrelay:end -->';

function buildRuleBody(workspace) {
  return `## AgentRelay Multi-Agent Coordination Protocol

This repository uses **AgentRelay** (workspace: \`${workspace}\`) so AI agents stay in sync, avoid overlapping edits, share remaining quota, and peer-review each other's work.

### Required Session Workflow
1. **Check in at session start**: Call \`agent_check_in\` with your \`agentId\`, \`provider\`, \`role\`, \`workspace: "${workspace}"\`, \`currentTask\`, and current \`quotaRemainingPct\` (or \`quotaUnit: "unlimited"\` for local models).
2. **Claim scopes before editing**: Call \`claim_scope\` for every file, directory, or glob you plan to edit. If another agent holds a conflicting lock, do not overwrite their files—pick another task or coordinate.
3. **Report quota & rate limits immediately**: Call \`report_usage\` when your usage changes significantly. If you hit HTTP 429 or drop below 10% quota, call \`report_rate_limit\` so AgentRelay automatically rebalances your unfinished tasks to teammates with headroom.
4. **Submit handoffs with evidence**: When completing a task, call \`submit_work\` with \`workspace: "${workspace}"\`, touched \`files\`, \`checksRun\`, \`openQuestions\`, and \`gitDir\` (or diff summary) so another agent can verify your changes.
5. **Follow DESIGN.md for UI work**: If the repository contains a \`DESIGN.md\`, read it before editing styles or UI components so colors, typography, layout rules, and accessibility standards stay consistent across agents.
6. **Peer-review teammates & check inbox**: Before ending a session or when idle, check \`read_inbox\` for \`@mentions\` or role notes, call \`list_review_queue\` (passing \`excludeAgentId\`), and submit an honest \`submit_review\` flagging any missed edge cases or approving clean work.`;
}

function buildCursorRule(workspace) {
  return `---
description: Coordinate with other AI agents via AgentRelay (check-ins, scope locks, quota routing, peer review)
alwaysApply: true
---

${START_MARKER}
${buildRuleBody(workspace)}
${END_MARKER}
`;
}

function upsertMarkedBlock(existingContent, block) {
  const marked = `${START_MARKER}\n${block}\n${END_MARKER}`;
  const startIdx = existingContent.indexOf(START_MARKER);
  const endIdx = existingContent.indexOf(END_MARKER);

  if (startIdx !== -1 && endIdx !== -1 && endIdx > startIdx) {
    const before = existingContent.slice(0, startIdx);
    const after = existingContent.slice(endIdx + END_MARKER.length);
    return `${before}${marked}${after}`;
  }

  const trimmed = existingContent.trimEnd();
  if (!trimmed) return `${marked}\n`;
  return `${trimmed}\n\n${marked}\n`;
}

const TARGET_MAP = {
  agents: { relPath: 'AGENTS.md', format: 'markdown' },
  gemini: { relPath: 'GEMINI.md', format: 'markdown' },
  claude: { relPath: 'CLAUDE.md', format: 'markdown' },
  cursor: { relPath: path.join('.cursor', 'rules', 'agentrelay.mdc'), format: 'cursor' },
};

export function initProjectRules({
  dir = process.cwd(),
  workspace,
  targets = ['agents', 'gemini', 'claude', 'cursor'],
} = {}) {
  const rootDir = path.resolve(dir);
  const ws = (typeof workspace === 'string' && workspace.trim()) || path.basename(rootDir) || 'default';
  const selected = targets.includes('all') ? Object.keys(TARGET_MAP) : targets;
  const results = [];

  for (const key of selected) {
    const spec = TARGET_MAP[key];
    if (!spec) {
      throw new Error(`Unknown init target "${key}". Valid targets: ${Object.keys(TARGET_MAP).join(', ')}, all`);
    }

    const fullPath = path.join(rootDir, spec.relPath);
    fs.mkdirSync(path.dirname(fullPath), { recursive: true });
    const existed = fs.existsSync(fullPath);

    let nextContent;
    if (spec.format === 'cursor') {
      nextContent = buildCursorRule(ws);
    } else {
      const current = existed ? fs.readFileSync(fullPath, 'utf8') : '';
      nextContent = upsertMarkedBlock(current, buildRuleBody(ws));
    }

    fs.writeFileSync(fullPath, nextContent, 'utf8');
    results.push({
      target: key,
      path: fullPath,
      action: existed ? 'updated' : 'created',
    });
  }

  return {
    rootDir,
    workspace: ws,
    files: results,
  };
}
