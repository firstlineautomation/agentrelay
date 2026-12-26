# AgentRelay

[![CI](https://github.com/firstlineautomation/agentrelay/actions/workflows/ci.yml/badge.svg)](https://github.com/firstlineautomation/agentrelay/actions/workflows/ci.yml)
![Node.js 22+](https://img.shields.io/badge/node-%3E%3D22.13-15803D)
![Zero Dependencies](https://img.shields.io/badge/dependencies-0-111418)
[![License: MIT](https://img.shields.io/badge/license-MIT-D9461F)](LICENSE)

**A single home base for all of your AI assistants—whether you use ChatGPT, Claude, or Gemini in browser tabs, desktop coding tools like Cursor and Claude Code, or a free local AI via LM Studio or Ollama. Track leftover usage at a glance, route simple tasks to free local AIs to save paid limits, and have one AI double-check another's work so nothing gets missed.**

![AgentRelay Simple Home Walkthrough](docs/walkthrough.gif)

When you bounce between multiple AIs, it's easy to burn through paid limits on simple chores, lose track of what each AI is doing, or miss mistakes between sessions.

**AgentRelay** runs locally with **zero npm dependencies** on Node.js 22.13+ / 24+ (built-in SQLite WAL) and works right out of the box for both everyday users and developers:

- **1-Click "Run now (free)" on Local AI** — Connect LM Studio or Ollama once (or click **Scan this computer**), and any simple task gets a **Run now (free)** button that executes directly on your local model, saves the real result to **Finished work**, and optionally queues it for a paid AI to double-check.
- **Works with Normal Web AIs (Zero Setup)** — Use ChatGPT.com, Claude.ai, or Gemini in your browser right away. Click **Copy instructions for AI** on any task, paste into your browser tab, then click **Finish & paste result** to save the answer and optionally send it to another AI for a second look.
- **1-Click Auto-Connect & Local AI Scanner** — In **Setup AIs**, connect desktop tools (Claude Code, Cursor, Antigravity / Gemini, Windsurf) with **1 click** (your existing config is safely backed up first), or click **Scan this computer** to auto-detect LM Studio / Ollama on common ports.
- **Plain-English Simple Home & Self-Healing Timers** — Friendly plan tags, local clock reset times (`Resets 11:30 PM`) that **automatically restore assistants to 100%** and resume queued work when the clock passes, a **paid limits saved** strip, 1-click **Plenty / Some / Almost out / Free local** usage buttons, **Edit / Remove** for AIs and tasks, optional background **Desktop alerts**, everyday **Quick start** templates, and 1-click **Daily summary** export.
- **No-Terminal Double-Click Launcher** — Auto-opens your browser on launch, plus a 1-click **Save Desktop shortcut** / **Download launcher** (`.bat` on Windows, `.command` on macOS, `.sh` on Linux).
- **Technical Details Drawer** — Switch to **Technical details** anytime for Git diffs, file scope locks, cross-agent peer-review rubrics, baton-passing dependencies, persistent agent inbox, and MCP/CLI tools.

---

## What's new in v0.9.0

Per-workspace routing/budget policies and a one-command health check. Still **zero runtime dependencies**, all v0.7.1 XSS / CSRF / Host / SSRF protections and v0.8.0 budget and CSV-export protections are kept, and every v0.8.x CLI command, REST route, MCP tool and database still works.

- **Per-workspace policies** — Each workspace (for example one per client) can override the global routing settings: `preferLocal` (keep large-document and deep-review work on a healthy free local Tier 1 AI, in chunks; interactive coding always stays on Tier 3), `requireZdr` (default `true`: paid Tier 2 calls must use a Zero Data Retention route with `provider.data_collection: "deny"`, and Tier 2 providers that can't do that are left out), `monthlyCapUsd` (the workspace's own monthly Tier 2 limit; `null` = no workspace limit, `0` = never pay for overflow in this workspace), and a short `notes` label. Policies are stored in SQLite; `reset: true` removes an override.
- **Workspace-aware routing** — When a route recommendation names a workspace, its policy is applied on top of the global budget. A workspace over its own limit stops using paid overflow (falls back to Tier 3 cloud, or to free local Tier 1 when `preferLocal` is on), while other workspaces keep Tier 2. Recommendations now include a `workspacePolicy` block (`capStatus`, `capExceeded`, `blockedOverflow`, `zdrExcluded`) and a `zdr` block for Tier 2 routes, and `budgetAlert.scope` says whether the `global` or `workspace` limit triggered the alert.
- **Workspace report** — `hub.getWorkspaceReport()` returns month-to-date calls, Tier 1 / 2 / 3 split, paid overflow spend, estimated savings and limit status for each workspace, plus `alerts`.
- **MCP tools** — `get_workspace_report` (optional `workspace`) and `configure_workspace_policy` (`workspace`, `preferLocal`, `requireZdr`, `monthlyCapUsd`, `notes`, `reset`; call it with no arguments to list all policies, or with only `workspace` to read one). Both use strict schemas: unknown or out-of-range arguments return `isError: true` and change nothing.
- **REST** — `GET /api/workspaces/policies` (all policies plus the report), `GET /api/workspaces/report[?workspace=…]`, and `POST /api/workspaces/policy`. POST requires a password if one is set, and goes through the same localhost Host / Origin / `Sec-Fetch-Site` / `Content-Type: application/json` CSRF guards as every other write. Invalid values return `400`.
- **`agentrelay doctor`** — Read-only diagnostics: Node.js runtime version, SQLite ledger integrity, dashboard access (password / loopback binding), Zero Data Retention guard, SSRF local-URL guard self-test, Tier 2 budget status, and (with `--probe-local [--url …]`) whether the local Tier 1 server responds. Prints a plain-text report, or JSON with `--json`; exits with code `2` if any check fails.
- **`GET /api/doctor`** — The same checks over HTTP, without network probing. Like `/api/health` it works while the dashboard is locked, but callers who are not logged in only get check ids and statuses (no paths, amounts, names or endpoints).
- **Dashboard card: Workspace policies** — A per-workspace table (calls, tier split, spend, savings, limit status, policy tags) with an edit form. It uses only delegated `data-action` listeners, with **no inline event handlers**, and all dynamic values are HTML-escaped.

---

## What's new in v0.8.0

Budget guardrails, automatic downgrade to your free local AI, and a spreadsheet-safe ledger export. Still **zero runtime dependencies**, all v0.7.1 security hardening is kept, and every v0.7.x CLI command, REST route, MCP tool and database still works.

- **Budget guardrails & spend alerts** — The Tier 2 overflow budget (stored in the SQLite `settings` table) now has a **daily USD limit** (`dailyCapUsd`), a **monthly USD limit** (`monthlyCapUsd`), a **soft alert threshold** (`alertThresholdPct`, default `80`), and an **`autoDowngradeToLocal`** policy (default `false`). A limit of `0` means no limit. `dailyLimitUsd` / `monthlyLimitUsd` are accepted as aliases.
- **`getBudgetStatus()`** — Reads the existing savings ledger and returns `status: "ok" | "warning" | "exceeded"`, exact USD spent, remaining USD and % used for each limit (`daily`, `monthly`, `pctUsedToday`, `pctUsedMonth`), any `alerts`, and whether paid overflow is paused (`overflowPaused`) or downgraded (`downgradedToLocal`, `fallbackTier`).
- **Auto-downgrade in routing** — When a limit is reached (or this task would go over it) and `autoDowngradeToLocal` is on, large-document and deep-review work goes to a healthy **free local Tier 1** AI, in chunks, instead of Tier 3 cloud. Every routing recommendation now includes `budget.status`, `downgradedToLocal`, and a `budgetAlert` (`null` when spend is under the threshold).
- **MCP tools** — `get_budget_status` (no arguments) and `configure_budget` (`dailyCapUsd`, `monthlyCapUsd`, `alertThresholdPct`, `autoDowngradeToLocal`; call it with no arguments to read the current settings). Both use strict schemas: unknown or out-of-range arguments return `isError: true` and change nothing.
- **REST** — `GET /api/budget` and `POST /api/budget` accept the new fields. POST requires a password if one is set, and goes through the same localhost Host / Origin / `Sec-Fetch-Site` / `Content-Type: application/json` CSRF guards as every other write. Invalid values return `400`.
- **Formula-safe CSV ledger export** — `GET /api/ledger/export.csv[?days=30&workspace=…]` (`hub.exportLedgerCsv()`) returns RFC 4180 CSV (every text cell quoted, embedded `"` doubled, CRLF line endings) with `Content-Type: text/csv; charset=utf-8`, `Content-Disposition: attachment; filename="agentrelay-ledger.csv"`, and `X-Content-Type-Options: nosniff`. Text cells that start with a formula trigger (`=`, `+`, `-`, `@`, TAB, CR, including after leading whitespace and the full-width forms) get a `'` prefix, so the file can't run formulas in Excel, LibreOffice or Google Sheets. A password is required if one is set.
- **Dashboard card: Budget guardrails & CSV export** — Shows status, spend meters for today and this month, alerts, inputs for the limits and alert threshold, an auto-downgrade toggle, and a **Download ledger (.csv)** link with a time-range picker. It uses only delegated `data-action` / `data-change-action` listeners, with **no inline `onclick` / `onchange`**, and all dynamic values are HTML-escaped.

---

## What's new in v0.7.1

Security hardening release — still **zero runtime dependencies** and 100% backwards compatible with existing v0.7.0 CLI commands, REST routes, MCP tools, and SQLite databases.

- **Stored XSS Elimination (Dashboard)** — Replaced every dynamic inline `onclick` / `onchange` interpolation in `src/ui/index.html` with HTML-escaped `data-*` attributes and delegated event listeners.
- **Localhost CSRF & DNS Rebinding Protection** — Loopback-bound servers reject non-loopback `Host` headers (`403`). Mutating `/api/*` requests (`POST`/`PUT`/`PATCH`/`DELETE`) verify `Origin` and `Sec-Fetch-Site` (`same-origin` or absent) and reject simple-CORS Content-Types (`text/plain`, `application/x-www-form-urlencoded`, `multipart/form-data`) with `415`.
- **Baseline Security Headers & Health Redaction** — All responses carry `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and `Content-Security-Policy`. When `--password` / `AGENTRELAY_PASSWORD` is enabled, unauthenticated `GET /api/health` responses omit `dbPath` and `cliPath`.
- **Strict SSRF Guard for Local AI Watchers** — Rewrote `isAllowedLocalUrl()` using `net.isIP()` to reject spoofed domains (`192.168.attacker.com`, `10.evil.com`), link-local/cloud metadata (`169.254.0.0/16`), and IPv4-mapped IPv6 addresses, enforced across `probeLocalProvider`, `scanLocalProviders`, and `runTaskOnLocalAi` with `redirect: 'error'` on local fetches.
- **OS Command Injection Hardening** — Generated `.git/hooks/pre-commit` hooks (`src/hooks.mjs`) and desktop launcher scripts (`src/autoconnect.mjs`) now POSIX single-quote all interpolated paths and workspace names and reject NUL/CR/LF control characters.
- **ReDoS Guard for Cold-Start Patterns** — `coldStart.patterns` validation (`src/providers.mjs`) rejects backreferences, lookarounds, nested quantifiers, and other catastrophic regexes, and bounds matched error text length.

---

## What's new in v0.7.0

Still **zero runtime dependencies**, and fully backwards compatible with every v0.6 CLI command, REST route, MCP tool, and database.

- **MCP tools for privacy, cold-start & savings** — Agents can now read and manage the v0.6.0 features directly over MCP. The three new tools validate their arguments against their schemas: unknown or mistyped arguments return `isError: true` and change nothing.
  - `get_savings_report` — Per-tier cost & savings report (`local_free` / `low_cost_overflow` / `primary_cloud` + totals). `{ "format": "json" | "markdown", "days": 30, "workspace": "..." }`. Markdown comes back as plain text, ready to paste.
  - `configure_zdr` — Call with no arguments to read the OpenRouter Zero Data Retention policy (`provider.data_collection = "deny"`). `{ "denyDataCollection": false }` toggles it globally, `{ "agentId": "or-qwen", "denyDataCollection": true }` sets a per-AI override, `{ "agentId": "or-qwen", "clearAgentOverride": true }` removes it, and `{ "zdrTiers": ["overflow", "cloud"] }` picks the ZDR-marked tiers. The response always includes the resulting policy.
  - `configure_cold_start` — Read or update the LM Studio HTTP 400 single wake-up retry (`enabled`, `wakeEndpoint`, `wakePayload`, `wakeTimeoutMs`, `statuses`, `patterns`, `matchEmptyBody`, or `{ "reset": true }`). **Non-local wake endpoints are rejected**: `http://…`, `//host/…`, `file:…` and relative paths all fail. Only a path on the same local server (e.g. `/v1/responses`, `/api/v0/load`) is accepted.
- **Dashboard card: Privacy (ZDR), cold-start & per-tier savings** — A new Simple Home card shows whether ZDR is on, any per-AI overrides (each with a **Clear** button), and the cold-start wake-up status. You can toggle ZDR, toggle the wake-up, change its path (full URLs are blocked), or reset it to the default. It also shows the per-tier spend / baseline / net savings table, with a **Download report (.md)** link. It uses the existing `GET /api/ledger/report` and `GET/POST /api/privacy` routes, with no external scripts, and all dynamic values are HTML-escaped.
- MCP `serverInfo.version` now comes from `APP_VERSION`, so the package, export snapshots and MCP handshake always report the same version.

| Surface | New in v0.7.0 |
| --- | --- |
| MCP | `get_savings_report`, `configure_zdr`, `configure_cold_start` |
| Dashboard | **Privacy (ZDR), cold-start & per-tier savings** card (Simple Home) |
| JS API | `src/mcp.mjs`: `validateToolArguments(tool, args)` |

```jsonc
// tools/call examples
{ "name": "get_savings_report", "arguments": { "format": "markdown", "days": 30 } }
{ "name": "configure_zdr", "arguments": { "agentId": "or-deepseek", "denyDataCollection": true } }
{ "name": "configure_cold_start", "arguments": { "wakeEndpoint": "/api/v0/load", "wakePayload": { "ttl": 300 } } }
```

---

## What's new in v0.6.0

Still **zero runtime dependencies**, and fully backwards compatible with every v0.5 CLI command, REST route, MCP tool, and database.

- **OpenRouter Zero Data Retention (ZDR) Routing Guard** — Every Tier 2 overflow request (and any OpenRouter profile) now sends `provider: { "data_collection": "deny" }` by default. The guard forces `"deny"` even if a caller passes `"allow"`, keeps your other `provider` routing keys, and refuses to send a ZDR-marked request without it.
  - Router config: `{ denyDataCollection: true, zdrTiers: ["overflow"], agentOverrides: { "<aiId>": false } }`. Turn on `cloud` too with `zdrTiers`.
  - Precedence: per-request override → per-AI override → policy for ZDR-marked routes.
  - CLI: `agentrelay zdr [status|on|off]`, `agentrelay zdr off --agent <id>` / `zdr clear --agent <id>`, `agentrelay zdr --tiers overflow,cloud`, `agentrelay checkin ... --zdr true|false|clear`, `agentrelay complete ... --no-zdr`.
- **Local LM Studio Cold-Start Wake-Up Retry** — When a routine local completion returns **HTTP 400** that looks like an unloaded model (`No models loaded`, `model not loaded`, a bare 400 with an empty body, or your own patterns), AgentRelay sends **one** lightweight wake-up request (default `POST /v1/responses` with `{ model, input: "ping", max_output_tokens: 1 }`, which makes LM Studio load the model just in time). Then it retries the original completion **once**.
  - **At most 1 wake-up and 1 retry per request.** No loops. If the wake-up fails or the retry still fails, the request fails over to Tier 2 overflow (with the ZDR guard).
  - Applies to **Run now (free)** (`runTaskOnLocalAi`) and the new `runRoutineCompletion` / `agentrelay complete`.
  - Configurable: `agentrelay cold-start [status|on|off|reset] [--endpoint /api/v0/load] [--payload '{"ttl":300}'] [--statuses 400,503] [--patterns "re1;re2"] [--empty-body false] [--timeout 90000]`. The wake-up endpoint must be a path on the same local server; full URLs are rejected.
- **Per-Tier Cost & Savings Analytics Report** — For each tier (`local_free`, `low_cost_overflow`, `primary_cloud`) plus totals: requests, input/output/total tokens, actual spend, estimated primary-cloud baseline cost, and net dollar and percentage savings.
  - `agentrelay report --markdown` (default) or `--json`, `--out tiers.md`, `--days 30`, `--workspace <w>`.
  - `agentrelay savings --markdown`. `savings --json` (and `GET /api/ledger`) also gain an additive `tierReport` field.

| Surface | New in v0.6.0 |
| --- | --- |
| REST | `GET /api/ledger/report?format=json\|markdown&days=30`, `GET/POST /api/privacy` (`{ privacy, coldStart }`) |
| CLI | `report`, `zdr`, `cold-start`, `complete`, `savings --markdown`, `checkin --zdr` |
| JS API | `src/providers.mjs`: `applyZdrGuard`, `buildOverflowRequest`, `callOverflowProvider`, `resolveDenyDataCollection`, `withColdStartRetry`, `wakeLocalModel`, `isColdStartResponse`, `runRoutineCompletion`. `src/analytics.mjs`: `buildTierReport`, `formatTierReportMarkdown` |
| Backup | `agentrelay export` / `import` now include the `privacy` and `coldStart` settings |

```bash
# Local first (one wake-up retry on a cold model), then ZDR-guarded OpenRouter overflow
OPENROUTER_API_KEY=sk-or-... agentrelay complete --prompt "Summarize these notes: ..." \
  --local-url http://192.168.1.109:1235 --local-model qwen3.5-9b \
  --overflow-model qwen/qwen4-35b-a3b

agentrelay report --markdown --days 30
```

---

## What's new in v0.5.0

- **3-Tier AI Cost & Quota Router** — Tag any AI as `local` (Tier 1, free LM Studio / Ollama), `overflow` (Tier 2, low-cost pay-per-token API such as OpenRouter qwen / deepseek with your own $/1M input & output rates), or `cloud` (Tier 3, your primary coding agent). Untagged AIs are auto-classified from their cost tier, so existing setups keep working.
  - Simple / routine / bulk work → **Tier 1** when a healthy local AI is online.
  - Long documents (> 15,000 chars, configurable) and self-contained deep reviews → **Tier 2**, only while under your daily / monthly spend cap.
  - Interactive multi-file coding, architecture, and debugging → **Tier 3**.
  - Cap reached or no overflow provider? You get a plain-English fallback explanation instead of an error.
- **Savings & Spend Ledger** — A new `savings_ledger` SQLite table (auto-migrated, no changes to existing data) records each routed run's tier, estimated tokens, actual cost, the equivalent primary-cloud cost, and dollars saved.
- **Config Backup / Restore** — Export AIs, budgets, and routing rules to JSON with **all API keys, tokens, passwords, and URL credentials redacted**, then validate (`--dry-run`) and restore on any machine.
- **Simple Home card** — A plain-English **Savings & overflow budget** card with a spend meter, **Set budget**, **Export settings**, and **Import settings** (with a preview before anything changes).

| Surface | New in v0.5.0 |
| --- | --- |
| REST | `GET/POST /api/ledger`, `GET/POST /api/budget`, `POST /api/route/recommend`, `GET /api/export`, `POST /api/import` (`{ snapshot, dryRun }`) |
| MCP | `relay_log_savings`, `relay_savings_summary` (pass `recommendFor` to get a Tier 1/2/3 recommendation) |
| CLI | `agentrelay export [--out file.json]`, `agentrelay import <file.json> [--dry-run]`, `agentrelay savings [--days 30]`, `checkin --tier overflow --input-rate 0.024 --output-rate 0.144` |

---

## One-Step Quickstart

Requires **Node.js 22.13+ or 24+** (uses built-in `node:sqlite`, `node:http`, and `node:test` — **zero packages to install**).

### Run right now (opens in your browser automatically)

```bash
# Run directly from GitHub with the everyday sample team:
npx github:firstlineautomation/agentrelay --demo everyday

# Or with the software-engineering sample team:
npx github:firstlineautomation/agentrelay --demo

# Or, once published to npm:
npx agentrelay
```

Or from a local clone:

```bash
node bin/agentrelay.mjs --demo everyday
```

Want a double-click Desktop icon so you never need a terminal again? Click **Desktop launcher** in the footer, **Save Desktop shortcut** inside **Setup AIs**, or run:

```bash
node bin/agentrelay.mjs shortcut
```

---

## Security & Hosting Beyond Your Computer

By default, AgentRelay listens strictly on `127.0.0.1` (your own computer only). Local filesystem helpers (**1-click Auto-Connect** and **Desktop shortcut**) are additionally locked to localhost requests only.

If you ever expose AgentRelay on your LAN or host it online (`--host 0.0.0.0`), **always set a password first**:

```bash
agentrelay --host 0.0.0.0 --password "your-strong-secret"
# or via environment variable:
AGENTRELAY_PASSWORD="your-strong-secret" agentrelay --host 0.0.0.0
```

When a password is set:
- All `/api/*` endpoints require either an authenticated `HttpOnly; SameSite=Strict` browser session cookie (via the built-in **Unlock your board** screen) or an `Authorization: Bearer <password>` header for scripts and CLI tools.
- Starting on a non-localhost host without a password prints a loud security warning on `stderr`.

---

## Core Capabilities

| Problem | How AgentRelay Solves It |
| --- | --- |
| **Works even if you only use browser AIs** | Click **Copy instructions for AI** on any task, paste into ChatGPT.com, Claude.ai, or Gemini, then click **Finish & paste result** to record the outcome and optionally send it to another AI for a second look. |
| **No manual JSON editing** | Built-in **Setup AIs** wizard detects Claude Code, Cursor, Antigravity, and Windsurf, safely backs up existing configs, and connects them in **1 click**—plus a **Scan this computer** button that auto-discovers LM Studio and Ollama. |
| **Everyday language & quick templates** | **Simple home** uses plain English (**Plenty / Some / Almost out**, **Resets at 11:30 PM**, **files in use**, **finished work**), offers 1-click task templates (*Summarize a doc*, *Draft email / post*, *Research a topic*, *Organize notes*, *Double-check work*, *Write or fix code*), and lets you switch or clear sample data in 1 click. |
| **Uneven AI rate limits & 429s** | **Quota-aware routing** sends simple tasks to any connected free local AI first (tracking paid limits saved), routes heavier work to whichever paid AI has the most headroom, and auto-rebalances instantly on HTTP 429. |
| **Auto-adoption & Git guardrails** | `agentrelay init` installs ready-to-use rule files (`AGENTS.md`, `GEMINI.md`, `CLAUDE.md`, `.cursor/rules/agentrelay.mdc`), and `agentrelay hook install` adds a Git pre-commit check that blocks commits touching another agent's locked files. |
| **Real Git diffs & baton-passing** | Finished work captures branch, commit hash, diff stat, and unified diff patches. Tasks can declare `dependsOn` prerequisites so downstream work waits and **automatically unlocks and assigns** the moment a prerequisite finishes or passes review. |
| **Cross-session context loss** | A **persistent Agent Inbox** lets agents post notes with `@mentions` and `role:` targets (`@claude-backend`, `role:frontend`, or `all`). Fresh sessions automatically receive their `unreadMessages` on check-in. |
| **Unchecked output & runaway loops** | **Cross-agent peer review** enforces no self-approval, supports structured `OK`/`FIX` rubrics, caps automated review loops at **3 rounds** (auto-escalating to `Needs human`), steps down recommended effort on fix rounds, and exports a PR-ready `review.md` or plain-English `daily summary`. |

---

## Architecture

```mermaid
flowchart LR
  A1["Web AIs (Copy & Paste Result)"] --> HUB["AgentRelay Core (SQLite WAL)"]
  A2["Claude Code / Cursor / Antigravity (1-Click MCP)"] --> HUB
  A3["Local AI Auto-Scanner (LM Studio / Ollama)"] --> HUB
  HUB --> API["HTTP REST API + Optional Auth + SSE"]
  API --> UI["Simple Home + Technical Details (localhost:4310)"]
```

---

## Connecting AI Agents via MCP

Open **http://127.0.0.1:4310** and click **Setup AIs → Next: Connect your AIs → Connect automatically**. Or add this manually to your MCP client config:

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
- `create_task` — Add a workflow task with role/capabilities, scopes, complexity, priority, and optional `dependsOn` prerequisites.
- `distribute_workflow` — Auto-assign queued tasks to the best available agents based on remaining quota, role fit, cost tier, and file locks.
- `rebalance_agent_tasks` — Offload unfinished tasks from low-quota agents onto teammates with more remaining usage.
- `update_task` — Update task status (`queued`, `assigned`, `in_progress`, `done`, `blocked`).
- `agent_check_out` — Mark offline and release active file locks.
- `claim_scope` / `release_scope` / `check_conflicts` — File and task scope locking with instant overlap prevention.
- `submit_work` / `list_review_queue` / `submit_review` / `export_review_markdown` — Cross-agent peer review with 3-round loop caps and PR-ready `review.md`.
- `post_message` / `read_inbox` / `ack_messages` — Persistent cross-session inbox with `@mentions`.
- `relay_log_savings` / `relay_savings_summary` — 3-Tier savings ledger and routing recommendations (v0.5.0).
- `get_savings_report` — Per-tier cost & savings report as JSON or Markdown (v0.7.0).
- `configure_zdr` — Inspect or toggle the OpenRouter Zero Data Retention guard globally or per AI (v0.7.0).
- `configure_cold_start` — Inspect or update the LM Studio HTTP 400 single wake-up retry policy; non-local wake endpoints are rejected (v0.7.0).
- `get_budget_status` — Real-time Tier 2 spend vs daily/monthly budgets: `ok` / `warning` / `exceeded`, USD spent & remaining, % used, paused/downgraded flags (v0.8.0).
- `configure_budget` — Inspect or set `dailyCapUsd`, `monthlyCapUsd`, `alertThresholdPct`, and `autoDowngradeToLocal` (v0.8.0).
- `get_workspace_report` — Month-to-date calls, tier split, Tier 2 spend, savings and limit status for each workspace (v0.9.0).
- `configure_workspace_policy` — Inspect, set or reset a workspace's `preferLocal`, `requireZdr`, `monthlyCapUsd` and `notes` (v0.9.0).
- `get_coordination_board` — Read the full live board snapshot (also exposed as MCP resource `agentrelay://board`).

---

## CLI Usage

```bash
# Start the dashboard (opens your browser automatically; pass --no-open to disable)
node bin/agentrelay.mjs --demo everyday
node bin/agentrelay.mjs --demo coding
node bin/agentrelay.mjs --host 0.0.0.0 --password "my-secret"

# Create a double-click Desktop launcher (.bat / .command / .sh)
node bin/agentrelay.mjs shortcut

# Run the automated test suite (node:test, zero dependencies)
npm test

# v0.6.0: per-tier savings report, ZDR guard, and LM Studio cold-start policy
node bin/agentrelay.mjs report --markdown
node bin/agentrelay.mjs zdr status
node bin/agentrelay.mjs cold-start status

# v0.9.0: read-only health check (add --json, or --probe-local [--url http://127.0.0.1:1234])
node bin/agentrelay.mjs doctor
agentrelay doctor --probe-local --json

# Auto-generate coordination rule files for Antigravity, Claude Code, Cursor & Codex
node bin/agentrelay.mjs init --dir . --workspace myapp

# Install Git pre-commit guardrail (blocks commits touching another agent's locked files)
node bin/agentrelay.mjs hook install --dir . --workspace myapp

# Auto-detect local LM Studio / Ollama server and register it as unlimited/free
node bin/agentrelay.mjs probe-local --url http://127.0.0.1:1234 --agent local-ai --provider lm-studio --workspace myapp

# Report HTTP 429 rate limit and immediately rebalance unfinished tasks to teammates
node bin/agentrelay.mjs rate-limit --agent claude-1 --retry-after 3600 --reason "429 RESOURCE_EXHAUSTED"
```

---

## REST API Endpoints

| Method & Path | Description |
| --- | --- |
| `GET /` | Live Web Dashboard (Simple Home + Technical Details) |
| `GET /api/health` | Service health, auth status (`authRequired`, `authenticated`), & database path |
| `POST /api/auth/login` / `logout` | Unlock or lock password-protected dashboard (`HttpOnly; SameSite=Strict` cookie) |
| `GET /api/board` / `GET /api/events` | Full board snapshot (incl. `savings` & `isDemoActive`) and live SSE stream |
| `GET /api/setup/targets` | Detect locally installed AI apps and check connection status |
| `POST /api/setup/connect` | 1-click safe MCP auto-connect with automatic backup (localhost only) |
| `GET /api/setup/launcher` | Download OS double-click launcher (`.bat` / `.command` / `.sh`) |
| `POST /api/setup/shortcut` | Save double-click launcher directly to Desktop (localhost only) |
| `POST /api/watchers/scan-local` | Auto-scan common LM Studio & Ollama ports (`1234`, `1235`, `11434`) |
| `POST /api/watchers/probe-local` | Probe a specific local LM Studio / Ollama URL |
| `POST /api/agents/checkin`, `PATCH / DELETE /api/agents/:id`, `:id/usage`, `:id/rate-limit` | Agent check-in, edit/remove, usage updates, self-healing reset timers, and instant 429 auto-rebalance |
| `GET / POST /api/tasks`, `PATCH / DELETE /api/tasks/:id`, `POST /api/tasks/:id/complete`, `POST /api/tasks/:id/run-local` | Queue, reassign, delete, complete with pasted web AI results, or run directly on a connected local AI |
| `POST /api/tasks/distribute` / `rebalance` | Quota-aware task assignment and low-quota offloading |
| `POST /api/claims` / `check`, `DELETE /api/claims/:id` | File scope locks with `409` overlap detection |
| `GET / POST /api/work`, `POST /api/work/:id/reviews`, `GET /api/work/:id/review.md` | Finished work, peer reviews, and PR-ready `review.md` export |
| `GET /api/summary.md` | Plain-English daily recap Markdown download |
| `GET / POST /api/messages`, `POST /api/messages/ack` | Persistent agent inbox notes & `@mentions` |
| `POST /api/demo` / `POST /api/demo/clear` | Load (`everyday` or `coding`) or clear sample data cleanly |
| `GET / POST /api/ledger`, `GET /api/ledger/report?format=json\|markdown` | Savings ledger and per-tier cost & savings report (v0.6.0) |
| `GET / POST /api/privacy` | Zero Data Retention guard and local cold-start wake-up policy (v0.6.0) |
| `GET / POST /api/budget` | Budget guardrails: caps, alert threshold, `autoDowngradeToLocal`, and live `ok`/`warning`/`exceeded` status (v0.8.0) |
| `GET /api/ledger/export.csv?days=&workspace=` | Formula-safe RFC 4180 CSV download of the savings & spend ledger (v0.8.0) |
| `GET /api/workspaces/policies`, `GET /api/workspaces/report?workspace=` | Per-workspace policies and month-to-date spend / tier split / limit report (v0.9.0) |
| `POST /api/workspaces/policy` | Set or reset a workspace's `preferLocal`, `requireZdr`, `monthlyCapUsd` and `notes` (v0.9.0) |
| `GET /api/doctor` | Read-only diagnostics; details hidden unless logged in (v0.9.0) |

---

## License

[MIT](LICENSE)
