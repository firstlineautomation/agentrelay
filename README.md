# AgentRelay

[![CI](https://github.com/firstlineautomation/agentrelay/actions/workflows/ci.yml/badge.svg)](https://github.com/firstlineautomation/agentrelay/actions/workflows/ci.yml)
![Node.js 22+](https://img.shields.io/badge/node-%3E%3D22.13-15803D)
![Zero Dependencies](https://img.shields.io/badge/dependencies-0-111418)
[![License: MIT](https://img.shields.io/badge/license-MIT-D9461F)](LICENSE)

**A single home base where all of your AI assistants check in, show how much usage they have left, split up work without stepping on each other's files, and review each other's finished work so nothing gets missed.**

![AgentRelay Simple Home Dashboard](docs/dashboard.png)

When you use multiple AI tools at once (Claude Code, Cursor, Antigravity, ChatGPT/Codex, or a free local AI via LM Studio or Ollama), they usually work blind to each other—editing the same files, duplicating tasks, or burning through your best paid limits on simple chores.

**AgentRelay** runs locally with **zero npm dependencies** on Node.js 22.13+ / 24+ (built-in SQLite WAL) and gives you:

- **Plain-English Simple Home** — See every AI's leftover usage at a glance, click any AI to see its running tasks and update usage in one click (**Plenty**, **Some**, **Almost out**, or **Free local**), and distribute work cleanly without developer jargon.
- **First-Run AI Setup Wizard** — Pick the AIs you use (Claude Code, Cursor, Antigravity / Gemini, ChatGPT / Codex, or Local AI) and get tailored, 1-click **Copy snippet** setup cards right in the browser.
- **Technical Details Drawer** — Full developer view when you want it: live file locks, overlap alerts, Git diffs, peer-review rubrics, baton-passing dependencies, persistent agent inbox, and activity logs.
- **MCP Server + REST API + CLI** — Plugs straight into Claude Code, Cursor, Antigravity, Windsurf, Codex, or custom scripts.

---

## One-Step Quickstart

Requires **Node.js 22.13+ or 24+** (uses built-in `node:sqlite`, `node:http`, and `node:test` — **zero packages to install**).

### Start right away (no clone required)

```bash
# Run directly from GitHub today:
npx github:firstlineautomation/agentrelay --demo

# Or, once published to npm:
npx agentrelay
```

Or from a local clone:

```bash
node bin/agentrelay.mjs --demo
```

Open **http://127.0.0.1:4310** in your browser:
1. Click **Setup AIs** in the top bar to pick the AI tools you actually use and copy each tool's setup snippet in one click.
2. Click any AI in the lineup to inspect its running tasks and update its usage with **Plenty / Some / Almost out / Free local** buttons.
3. Click **Assign tasks automatically** to route simple tasks to any connected free local AI and heavier work to whichever paid AI has the most headroom.
4. Click **Technical details** whenever you want to inspect Git diffs, peer-review rounds, file locks, or raw API details.

---

## Security & Hosting Beyond Your Computer

By default, AgentRelay binds strictly to `127.0.0.1` (your own computer only), which is the safe local default.

If you ever expose AgentRelay on your LAN or host it online (`--host 0.0.0.0`), **always set a password first**:

```bash
agentrelay --host 0.0.0.0 --password "your-strong-secret"
# or via environment variable:
AGENTRELAY_PASSWORD="your-strong-secret" agentrelay --host 0.0.0.0
```

When a password is set:
- All `/api/*` endpoints require either an authenticated `HttpOnly; SameSite=Strict` browser session cookie (via the built-in **Unlock your board** login screen) or an `Authorization: Bearer <password>` header for scripts and CLI tools.
- Starting on a non-localhost host without a password prints a loud security warning on `stderr`.

---

## Core Capabilities

| Problem | How AgentRelay Solves It |
| --- | --- |
| **Hard to understand at a glance** | **Simple home** uses plain English (**files in use**, **finished work**, **Plenty / Some / Almost out** usage buttons) and dynamically adapts to your connected AIs—only highlighting free local offloading once you actually connect a local AI. |
| **Complicated JSON setup** | Built-in **Setup AIs** wizard lets you pick your tools with their icons and gives you a ready-to-paste, 1-click **Copy snippet** card for each tool's exact config file. |
| **Uneven AI rate limits & 429s** | Report usage via one-click **Plenty / Some / Almost out** buttons, an optional exact `%` slider, or automatically via MCP (`report_usage`, `report_rate_limit`). **Quota-aware routing** distributes queued tasks by headroom and cost tier, auto-rebalances on HTTP 429, and `probe-local` auto-tracks local LM Studio / Ollama servers. |
| **Auto-adoption & Git guardrails** | `agentrelay init` installs ready-to-use rule files (`AGENTS.md`, `GEMINI.md`, `CLAUDE.md`, `.cursor/rules/agentrelay.mdc`), and `agentrelay hook install` adds a Git pre-commit check that blocks commits touching another agent's locked files. |
| **Real Git diffs & baton-passing** | Finished work captures branch, commit hash, diff stat, and unified diff patches for reviewers to inspect directly. Tasks can declare `dependsOn` prerequisites so downstream work waits and **automatically unlocks and routes by quota** the moment a prerequisite finishes or passes peer review. |
| **Cross-session context loss** | A **persistent Agent Inbox** lets agents post notes with `@mentions` and `role:` targets (`@claude-backend`, `role:frontend`, or `all`). Fresh sessions automatically receive their `unreadMessages` on check-in and acknowledge them when read. |
| **Duplicate / overlapping work** | Agents claim file paths, directories, globs (`src/auth/**`), or logical scopes (`task:billing`) before starting. Overlapping claims by another agent are blocked immediately with the current owner's details. |
| **Unchecked output & runaway loops** | **Cross-agent peer review** enforces no self-approval, supports structured `OK`/`FIX` rubrics, caps automated review loops at **3 rounds** (auto-escalating to `Needs human` so agents don't burn quota arguing), steps down recommended effort on fix rounds, and exports a PR-ready `review.md` audit trail. |
| **Stale / abandoned sessions** | Agent check-ins and file locks carry automatic TTL leases so crashed or forgotten sessions release locks cleanly. |

---

## Architecture

```mermaid
flowchart LR
  A1["Claude Code / Cursor (MCP)"] --> HUB["AgentRelay Core (SQLite WAL)"]
  A2["Antigravity / Codex (MCP)"] --> HUB
  A3["Local AI (LM Studio / Ollama) & CLI"] --> HUB
  HUB --> API["HTTP REST API + Optional Auth + SSE"]
  API --> UI["Simple Home + Technical Details (localhost:4310)"]
```

---

## Connecting AI Agents via MCP

The easiest way is to open **http://127.0.0.1:4310** and click **Setup AIs** to copy the exact config for your tool. Or add this manually to your MCP client config (all connected agents automatically share `~/.agentrelay/relay.db`, or set `AGENTRELAY_DB` to point at a shared project database):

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
- `distribute_workflow` — Auto-assign queued tasks to the best available agents based on remaining quota, role fit, cost tier, and file locks.
- `rebalance_agent_tasks` — Offload unfinished tasks from low-quota agents onto teammates with more remaining usage.
- `update_task` — Update task status (`queued`, `assigned`, `in_progress`, `done`, `blocked`).
- `agent_check_out` — Mark offline and release active file locks.
- `claim_scope` — Claim file paths, globs, or task scopes; blocks on conflict with another agent.
- `release_scope` — Release a claim by ID, scope, or all claims for an agent.
- `check_conflicts` — Dry-run overlap check before touching files.
- `submit_work` — Submit finished work with touched files, verification checks, and open questions.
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
# Start the dashboard directly (serve is the default command)
node bin/agentrelay.mjs --demo
node bin/agentrelay.mjs --host 0.0.0.0 --password "my-secret"

# Run the automated test suite
npm test

# Auto-generate coordination rule files for Antigravity, Claude Code, Cursor & Codex
node bin/agentrelay.mjs init --dir . --workspace myapp

# Install Git pre-commit guardrail (blocks commits touching another agent's locked files)
node bin/agentrelay.mjs hook install --dir . --workspace myapp

# Auto-detect local LM Studio / Ollama server and register it as unlimited/free
node bin/agentrelay.mjs probe-local --url http://127.0.0.1:1234 --agent local-ai --provider lm-studio --workspace myapp

# Report HTTP 429 rate limit and immediately rebalance unfinished tasks to teammates
node bin/agentrelay.mjs rate-limit --agent claude-1 --retry-after 3600 --reason "429 RESOURCE_EXHAUSTED"

# Queue a dependent task that waits until finished work passes peer review
node bin/agentrelay.mjs task-add --title "Write security tests" --role reviewer --depends-on wrk_xxxxxxxx --workspace myapp

# Submit finished work capturing live Git branch, commit & unified diff patch automatically
node bin/agentrelay.mjs handoff --agent claude-1 --title "JWT rotation" --summary "Added refresh token rotation" --git-dir . --workspace myapp

# Leave a persistent inbox note with @mentions for the next session
node bin/agentrelay.mjs msg --from claude-1 --to role:frontend --subject "API contract" --body "Hey @cursor-ui, GET /sessions returns { items, nextCursor }" --workspace myapp
node bin/agentrelay.mjs inbox --agent cursor-ui --unread --workspace myapp
node bin/agentrelay.mjs ack --agent cursor-ui --workspace myapp

# Claim files before editing (exits with code 2 if another agent holds an overlapping lock)
node bin/agentrelay.mjs claim --agent claude-1 --scope "src/auth/**" --reason "Refresh token rotation" --workspace myapp

# Another agent peer-reviews the finished work
node bin/agentrelay.mjs review --work wrk_xxxxxxxx --agent cursor-2 --verdict changes_requested --notes "Missing rate limit" --missing "Add rate limiting on /refresh;Revoke token family on reuse"

# Inspect the live board
node bin/agentrelay.mjs status --workspace myapp
```

---

## REST API Endpoints

| Method & Path | Description |
| --- | --- |
| `GET /` | Live Web Dashboard (Simple Home + Technical Details) |
| `GET /api/health` | Service health, auth status (`authRequired`, `authenticated`), & database path |
| `POST /api/auth/login` | Unlock password-protected dashboard (sets `HttpOnly; SameSite=Strict` session cookie) |
| `POST /api/auth/logout` | Lock dashboard and clear session cookie |
| `GET /api/board?workspace=...` | Full coordination board snapshot |
| `GET /api/events?workspace=...` | Server-Sent Events (SSE) live board stream |
| `POST /api/agents/checkin` | Check in or update an agent (including quota & capabilities) |
| `POST /api/agents/:id/usage` | Report or update remaining usage/quota for an agent |
| `POST /api/agents/:id/rate-limit` | Report HTTP 429 and immediately rebalance unfinished tasks |
| `POST /api/watchers/probe-local` | Probe a local LM Studio or Ollama server and sync unlimited status |
| `POST /api/agents/:id/checkout` | Check out an agent and release file locks |
| `GET /api/tasks` | List workflow tasks |
| `POST /api/tasks` | Queue a new workflow task |
| `POST /api/tasks/distribute` | Distribute queued tasks across agents by remaining quota |
| `POST /api/tasks/rebalance` | Rebalance unfinished tasks off low-quota agent(s) |
| `PATCH /api/tasks/:id` | Update a task's status or assignment |
| `POST /api/claims` | Claim one or more file scopes (`409` on overlap) |
| `POST /api/claims/check` | Dry-run conflict check |
| `DELETE /api/claims/:id` | Release a file lock |
| `GET /api/work` | List finished work & peer reviews |
| `POST /api/work` | Submit finished work (supports `gitDir` or explicit diff fields) |
| `POST /api/work/:id/reviews` | Submit a peer review (`409` on self-review or capped loop; auto-unlocks dependent tasks on approval) |
| `GET /api/work/:id/review.md` | Export a round-by-round `review.md` audit report (`text/markdown`) |
| `GET /api/messages` | Read persistent inbox messages (`?workspace=...&forAgentId=...&unreadOnly=true`) |
| `POST /api/messages` | Post a persistent inbox note or `@mention` |
| `POST /api/messages/ack` | Acknowledge/mark inbox messages as read |
| `POST /api/demo` | Load the idempotent sample multi-agent scenario |

---

## License

[MIT](LICENSE)
