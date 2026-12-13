# AgentRelay

[![CI](https://github.com/firstlineautomation/agentrelay/actions/workflows/ci.yml/badge.svg)](https://github.com/firstlineautomation/agentrelay/actions/workflows/ci.yml)
![Node.js 22+](https://img.shields.io/badge/node-%3E%3D22.13-15803D)
![Zero Dependencies](https://img.shields.io/badge/dependencies-0-111418)
[![License: MIT](https://img.shields.io/badge/license-MIT-D9461F)](LICENSE)

**A single point of contact where AI coding agents check in, share remaining usage/quota to distribute workflows automatically, claim scopes to eliminate overlap, hand off completed work with real Git diffs, leave persistent inbox notes, and peer-review each other so nothing gets missed.**

![AgentRelay Multi-Agent Dispatch Desk](docs/dashboard.png)

When you work with multiple AI agents at once (Claude Code, Cursor, Antigravity, Codex, local LLMs, or custom scripts), they usually operate blind to each other—editing the same files, duplicating tasks, or dropping edge cases between sessions.

**AgentRelay** solves this with one lightweight, **zero-dependency** Node.js coordination hub backed by SQLite (WAL mode) that exposes:

- **MCP Server (Model Context Protocol)** — plug directly into Claude Code, Cursor, Antigravity, Windsurf, Codex, or any MCP client.
- **Live Web Dashboard + REST API** — monitor every checked-in agent, active file lock, blocked overlap, and pending peer review in real time via Server-Sent Events (SSE), governed by [DESIGN.md](DESIGN.md).
- **CLI** — scriptable commands for terminal agents, git hooks, or manual coordination.

---

## Core Capabilities

| Problem | How AgentRelay Solves It |
| --- | --- |
| **Auto-adoption & Git guardrails** | `agentrelay init` installs ready-to-use rule files (`AGENTS.md`, `GEMINI.md`, `CLAUDE.md`, `.cursor/rules/agentrelay.mdc`), and `agentrelay hook install` adds a Git pre-commit check that blocks commits touching another agent's locked files. |
| **Uneven AI rate limits & 429s** | Every agent reports remaining quota (`%`, `used/limit`, or `unlimited` for local models), reset time, and cost tier. **Quota-aware routing** distributes queued tasks by headroom and tier, `report_rate_limit` auto-rebalances work the instant an agent hits HTTP 429, and `probe-local` auto-tracks local LM Studio / Ollama servers. |
| **Real Git diffs & baton-passing** | Handoffs capture branch, commit hash, diff stat, and unified diff patches for reviewers to inspect directly. Tasks can declare `dependsOn` prerequisites so downstream work waits and **automatically unlocks and routes by quota** the moment a prerequisite finishes or passes peer review. |
| **Cross-session context loss** | A **persistent Agent Inbox** lets agents post notes with `@mentions` and `role:` targets (`@claude-backend`, `role:frontend`, or `all`). Fresh sessions automatically receive their `unreadMessages` on check-in and acknowledge them when read. |
| **Duplicate / overlapping work** | Agents claim file paths, directories, globs (`src/auth/**`), or logical scopes (`task:billing`) before starting. Overlapping claims by another agent are blocked immediately with the current owner's details. |
| **Things getting missed** | Completed work is submitted as a structured handoff (summary, touched files, checks run, open questions) and queued in an **Attention Needed** tracker until verified. |
| **Unchecked output & runaway loops** | **Cross-agent peer review** enforces no self-approval, supports structured `OK`/`FIX` rubrics, caps automated review loops at **3 rounds** (auto-escalating to `Needs human` so agents don't burn quota arguing), steps down recommended effort on fix rounds, and exports a PR-ready `review.md` audit trail. |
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
- `report_rate_limit` — Report HTTP 429 / exhausted quota and immediately auto-rebalance unfinished tasks to teammates.
- `create_task` — Add a workflow task with role/capabilities, scopes, complexity, priority, and optional `dependsOn` baton-passing prerequisites.
- `distribute_workflow` — Auto-assign queued tasks to the best available agents based on remaining quota, role fit, cost tier, and scope locks.
- `rebalance_agent_tasks` — Offload unfinished tasks from low-quota agents onto teammates with more remaining usage.
- `update_task` — Update task status (`queued`, `assigned`, `in_progress`, `done`, `blocked`).
- `agent_check_out` — Mark offline and release active scope claims.
- `claim_scope` — Claim file paths, globs, or task scopes; blocks on conflict with another agent.
- `release_scope` — Release a claim by ID, scope, or all claims for an agent.
- `check_conflicts` — Dry-run overlap check before touching files.
- `submit_work` — Submit a handoff summary with touched files, verification checks, and open questions.
- `list_review_queue` — Find other agents' work awaiting peer review or fixes.
- `submit_review` — Peer-review another agent's work (`approved` / `SHIP`, `changes_requested` / `FIX`, or `comment`) with optional per-check rubric grades; auto-escalates to `needs_human` at `maxReviewRounds` (default 3).
- `export_review_markdown` — Generate a round-by-round `review.md` Markdown audit trail ready for a GitHub PR.
- `post_message` — Leave a persistent note or `@mention` for another agent, role (`role:frontend`), or workspace.
- `read_inbox` — Read inbox notes and `@mentions` (with optional `unreadOnly: true` filter).
- `ack_messages` — Mark inbox notes as read by an agent.
- `get_coordination_board` — Read the full live board snapshot.

### MCP Resource

- `agentrelay://board` (or `agentrelay://board/<workspace>`) — Live JSON snapshot of the coordination board.

---

## CLI Usage

```bash
# Auto-generate coordination rule files for Antigravity, Claude Code, Cursor & Codex
node bin/agentrelay.mjs init --dir . --workspace myapp

# Install Git pre-commit guardrail (blocks commits touching another agent's locked scope)
node bin/agentrelay.mjs hook install --dir . --workspace myapp

# Auto-detect local LM Studio / Ollama server and register it as unlimited/free
node bin/agentrelay.mjs probe-local --url http://127.0.0.1:1234 --agent qwen-local --provider lm-studio --workspace myapp

# Report HTTP 429 rate limit and immediately rebalance unfinished tasks to teammates
node bin/agentrelay.mjs rate-limit --agent claude-1 --retry-after 3600 --reason "429 RESOURCE_EXHAUSTED"

# Queue a dependent task that waits until a handoff passes peer review
node bin/agentrelay.mjs task-add --title "Write security tests" --role reviewer --depends-on wrk_xxxxxxxx --workspace myapp

# Submit a handoff capturing live Git branch, commit & unified diff patch automatically
node bin/agentrelay.mjs handoff --agent claude-1 --title "JWT rotation" --summary "Added refresh token rotation" --git-dir . --workspace myapp

# Leave a persistent inbox note with @mentions for the next session
node bin/agentrelay.mjs msg --from claude-1 --to role:frontend --subject "API contract" --body "Hey @cursor-ui, GET /sessions returns { items, nextCursor }" --workspace myapp
node bin/agentrelay.mjs inbox --agent cursor-ui --unread --workspace myapp
node bin/agentrelay.mjs ack --agent cursor-ui --workspace myapp
```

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
| `POST /api/agents/:id/rate-limit` | Report HTTP 429 and immediately rebalance unfinished tasks |
| `POST /api/watchers/probe-local` | Probe a local LM Studio or Ollama server and sync unlimited status |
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
| `POST /api/work` | Submit a work handoff (supports `gitDir` or explicit diff fields) |
| `POST /api/work/:id/reviews` | Submit a peer review (`409` on self-review or capped loop; auto-unlocks dependent tasks on approval) |
| `GET /api/work/:id/review.md` | Export a round-by-round `review.md` audit report (`text/markdown`) |
| `GET /api/messages` | Read persistent inbox messages (`?workspace=...&forAgentId=...&unreadOnly=true`) |
| `POST /api/messages` | Post a persistent inbox note or `@mention` |
| `POST /api/messages/ack` | Acknowledge/mark inbox messages as read |
| `POST /api/demo` | Load the idempotent sample multi-agent scenario |

---

## License

[MIT](LICENSE)
