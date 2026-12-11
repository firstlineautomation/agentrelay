# AgentRelay

**A single point of contact where AI coding agents check in, share remaining usage/quota to distribute workflows automatically, claim scopes to eliminate overlap, hand off completed work, and peer-review each other so nothing gets missed.**

When you work with multiple AI agents at once (Claude Code, Cursor, Antigravity, Codex, local LLMs, or custom scripts), they usually operate blind to each other—editing the same files, duplicating tasks, or dropping edge cases between sessions.

**AgentRelay** solves this with one lightweight, **zero-dependency** Node.js coordination hub backed by SQLite (WAL mode) that exposes:

- **MCP Server (Model Context Protocol)** — plug directly into Claude Code, Cursor, Antigravity, Windsurf, Codex, or any MCP client.
- **Live Web Dashboard + REST API** — monitor every checked-in agent, active file lock, blocked overlap, and pending peer review in real time via Server-Sent Events (SSE).
- **CLI** — scriptable commands for terminal agents, git hooks, or manual coordination.

---

## Core Capabilities

| Problem | How AgentRelay Solves It |
| --- | --- |
| **Uneven AI rate limits & wasted quota** | Every agent reports its remaining quota (`%`, `used/limit`, or `unlimited` for local models), reset time, and cost tier. **Quota-aware routing** distributes queued tasks to agents with the best headroom, matching role/capabilities, and right cost tier—and **rebalances** unfinished tasks off low-quota agents automatically. |
| **Duplicate / overlapping work** | Agents claim file paths, directories, globs (`src/auth/**`), or logical scopes (`task:billing`) before starting. Overlapping claims by another agent are blocked immediately with the current owner's details. |
| **Things getting missed** | Completed work is submitted as a structured handoff (summary, touched files, checks run, open questions) and queued in an **Attention Needed** tracker until verified. |
| **Unchecked agent output** | **Cross-agent peer review** enforces no self-approval: a *different* agent must inspect the work and mark it `approved` or `changes_requested` with explicit missed items. |
| **Stale / abandoned sessions** | Agent check-ins and scope claims carry automatic TTL leases so crashed or forgotten sessions release locks cleanly. |
| **Multi-tool concurrency** | Multiple MCP servers, CLI commands, and the web dashboard share one local SQLite WAL database safely across processes. |

---

## Architecture

```mermaid
flowchart LR
  A1["Claude Code (MCP)"] --> HUB["AgentRelay Core (SQLite WAL)"]
  A2["Cursor / Antigravity (MCP)"] --> HUB
  A3["CLI / Scripts / Local Agents"] --> HUB
  HUB --> API["HTTP REST API + SSE"]
  API --> UI["Live Web Dashboard (localhost:4310)"]
```

---

## Quickstart

Requires **Node.js 22.13+ or 24+** (uses built-in `node:sqlite`, `node:http`, and `node:test` — **no `npm install` needed**).

### 1. Run the Live Dashboard (with a sample multi-agent scenario)

```bash
node bin/agentrelay.mjs serve --demo
```

Open **http://127.0.0.1:4310** in your browser. You'll see three simulated agents (`claude-backend`, `cursor-frontend`, `antigravity-qa`), active scope claims, a prevented overlap event, and a cross-agent peer review flagging missed security checks.

### 2. Run the Automated Test Suite

```bash
npm test
```

---

## Connecting AI Agents via MCP

Add AgentRelay as an MCP server in your AI client config (all connected agents automatically share `~/.agentrelay/relay.db`, or set `AGENTRELAY_DB` to point at a shared project database):

```json
{
  "mcpServers": {
    "agentrelay": {
      "command": "node",
      "args": ["/absolute/path/to/agentrelay/bin/agentrelay.mjs", "mcp"]
    }
  }
}
```

### Available MCP Tools

- `agent_check_in` — Register or update agent status, remaining quota, cost tier, capabilities, and current task.
- `report_usage` — Report remaining quota (`quotaRemainingPct`, `quotaUsed`/`quotaLimit`, `quotaUnit: "unlimited"`, `quotaResetsAt`).
- `create_task` — Add a workflow task to the shared queue with role/capabilities, scopes, complexity, and priority.
- `distribute_workflow` — Auto-assign queued tasks to the best available agents based on remaining quota, role fit, cost tier, and scope locks.
- `rebalance_agent_tasks` — Offload unfinished tasks from low-quota agents onto teammates with more remaining usage.
- `update_task` — Update task status (`queued`, `assigned`, `in_progress`, `done`, `blocked`).
- `agent_check_out` — Mark offline and release active scope claims.
- `claim_scope` — Claim file paths, globs, or task scopes; blocks on conflict with another agent.
- `release_scope` — Release a claim by ID, scope, or all claims for an agent.
- `check_conflicts` — Dry-run overlap check before touching files.
- `submit_work` — Submit a handoff summary with touched files, verification checks, and open questions.
- `list_review_queue` — Find other agents' work awaiting peer review or fixes.
- `submit_review` — Peer-review another agent's work (`approved`, `changes_requested`, or `comment`) and log missed items.
- `get_coordination_board` — Read the full live board snapshot.

### MCP Resource

- `agentrelay://board` (or `agentrelay://board/<workspace>`) — Live JSON snapshot of the coordination board.

---

## CLI Usage

```bash
# Check in an agent with remaining quota & cost tier
node bin/agentrelay.mjs checkin --agent claude-1 --provider claude-code --role backend --remaining 14 --cost high --caps backend,security --workspace myapp

# Report updated remaining usage
node bin/agentrelay.mjs usage --agent claude-1 --used 44 --limit 50 --unit requests

# Queue workflow tasks and auto-distribute them based on remaining quota
node bin/agentrelay.mjs task-add --title "Write auth integration tests" --role reviewer --complexity heavy --scopes test/auth.test.ts --workspace myapp
node bin/agentrelay.mjs distribute --workspace myapp

# Rebalance unfinished tasks off low-quota agents to teammates with headroom
node bin/agentrelay.mjs rebalance --workspace myapp

# Claim a scope before editing (exits with code 2 if another agent holds an overlapping scope)
node bin/agentrelay.mjs claim --agent claude-1 --scope "src/auth/**" --reason "Refresh token rotation" --workspace myapp

# Submit completed work for peer review (auto-releases claims)
node bin/agentrelay.mjs handoff --agent claude-1 --title "JWT rotation" --summary "Added refresh token rotation" --files "src/auth/token.ts,src/auth/routes.ts" --checks "npm test passed" --workspace myapp

# Another agent peer-reviews the handoff
node bin/agentrelay.mjs review --work wrk_xxxxxxxx --agent cursor-2 --verdict changes_requested --notes "Missing rate limit" --missing "Add rate limiting on /refresh;Revoke token family on reuse"

# Inspect the live board
node bin/agentrelay.mjs status --workspace myapp
```

---

## REST API Endpoints

| Method & Path | Description |
| --- | --- |
| `GET /` | Live Web Dashboard |
| `GET /api/health` | Service health & database path |
| `GET /api/board?workspace=...` | Full coordination board snapshot |
| `GET /api/events?workspace=...` | Server-Sent Events (SSE) live board stream |
| `POST /api/agents/checkin` | Check in or update an agent (including quota & capabilities) |
| `POST /api/agents/:id/usage` | Report or update remaining usage/quota for an agent |
| `POST /api/agents/:id/checkout` | Check out an agent and release claims |
| `GET /api/tasks` | List workflow tasks |
| `POST /api/tasks` | Queue a new workflow task |
| `POST /api/tasks/distribute` | Distribute queued tasks across agents by remaining quota |
| `POST /api/tasks/rebalance` | Rebalance unfinished tasks off low-quota agent(s) |
| `PATCH /api/tasks/:id` | Update a task's status or assignment |
| `POST /api/claims` | Claim one or more scopes (`409` on overlap) |
| `POST /api/claims/check` | Dry-run conflict check |
| `DELETE /api/claims/:id` | Release a scope claim |
| `GET /api/work` | List work handoffs & reviews |
| `POST /api/work` | Submit a work handoff |
| `POST /api/work/:id/reviews` | Submit a peer review (`409` on self-review) |
| `POST /api/demo` | Load the sample multi-agent scenario |

---

## License

[MIT](LICENSE)
