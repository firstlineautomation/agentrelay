# AgentRelay

![AgentRelay](assets/social-preview.jpg)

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

> **Not affiliated:** AgentRelay (`firstlineautomation/agentrelay`) is an independent project and is **unrelated to AgentWorkforce/relay** or any other similarly named "relay" project.

**Tested:** 973 automated tests (`npm test`, zero dependencies), run in CI on both `ubuntu-latest` and `windows-latest`.

---

## What's new in v3.7.0

**Unified C-Suite AI FinOps Executive Board Pack (`agentrelay exec-brief`, `GET /api/exec-brief`) + Airgapped Dark-Mode 5-Pillar SVG Scorecard & Radar Report.** Still **zero runtime or dev dependencies**, 100% airgapped zero-CDN dashboard, strict per-request CSP nonces, zero inline handlers, zero `style=` attributes, and zero `innerHTML` sinks.

- **Unified C-Suite AI FinOps Executive Board Pack** (`src/exec-brief.mjs`). Pure, zero-dependency, read-only executive synthesis engine combining all 5 core AgentRelay FinOps engines (`chargeback`, `pricing-shock`, `cache-audit`, `slo`, `vendor-risk`) from **ONE single read-only SQLite ledger snapshot** (`{ readOnly: true }` + `PRAGMA query_only = ON`, bounded `<= 250,000` rows, with full `hub.getLedgerExecBriefRows()` HTTP parity) OR deterministic synthetic profiles (`multi-provider`, `enterprise-risk`, `optimized`):
  - **5-Pillar Executive Synthesis & Composite Maturity Score (`0–100`):** rolls up **Chargeback & Spend** (penny-reconciled total spend, top workspace attribution, budget utilization), **Pricing-Shock Resilience** (`RESILIENT`/`ELEVATED`/`VULNERABLE`, worst-case +30d shock delta, risk score), **Prompt-Cache Efficiency** (`OPTIMAL`/`HEALTHY`/`DRIFTING`/`WASTEFUL`, hit rate %, recoverable waste), **SLO & Pareto Frontier** (`HEALTHY`/`AT_RISK`/`BREACHED`, p95 latency, success rate %, frontier reclaimable), and **Vendor Lock-In & HHI** (`DIVERSIFIED`/`MODERATE`/`CONCENTRATED`/`CRITICAL_LOCKIN`, spend HHI, local independence %, ZDR coverage %) into ONE **Composite Maturity Score (`0–100`)** and **Executive Posture** (`BOARD_READY` / `ACTION_RECOMMENDED` / `EXECUTIVE_ATTENTION`).
  - **Conservatively Deduplicated Monthly Savings & Top-5 Executive Action Plan:** prevents double-counting overlapping cache + Pareto savings via exact BigInt safe-cent math (`projectedMonthlyOptimizedCents + deduplicatedMonthlyReclaimableCents === projectedMonthlySpendCents`, `reconciliationOk: true`), projects annualized savings, and ranks a **Top-5 Prioritized Executive Action Plan** by priority, dollar impact, and risk severity.
  - **Renderers:** Text, JSON (`--format json` with `cleanWhitespaceSafe` replacer), Executive Markdown (`--format md` with pre-escape `scheme://`/`mailto:`/`xmpp:`/email/`www.` defang and `\` -> `\\` before `|` -> `\|`), **formula-injection & bidi safe CSV** (`--format csv`), and **Standalone Airgapped Dark-Mode Executive SVG Board Pack** (`--format html` / `--html <path>`, inline SVG `#execBriefChart` 5-Pillar Health Scorecard Bar + Pentagon Maturity Radar Chart with strictly bounded finite coordinates, exact SHA-256 `<meta>` CSP, zero external URLs).
  - **CLI:** `agentrelay exec-brief [--days 30 | --window 30d] [--since <iso>] [--until <iso>] [--workspace <w>] [--profile ledger|multi-provider|enterprise-risk|optimized] [--monthly-budget <usd>] [--format text|json|md|csv|html | --text|--json|--csv|--markdown] [--html <path>|--out <path>] [--strict] [--db <path>]`. `--strict` exits **2** on `EXECUTIVE_ATTENTION`; fails closed on missing `AGENTRELAY_DB` / corrupt SQLite DBs / unsafe `-wal`/`-shm`/`-journal` sidecars; atomic `0o600` temp-rename writes rejecting symlinks & hardlinks; duplicate flag rejection with zero raw token reflection.
  - **REST:** read-only `GET /api/exec-brief?profile=multi-provider&monthlyBudgetUsd=500`, behind dashboard auth, loopback Host protection, `hub.getLedgerExecBriefRows()` SQLite parity, and strict bounded query allowlisting.
- **C-Suite AI FinOps Executive Board Pack dashboard card** (`#v370ExecBriefSection`). Dark-mode card with Profile and Monthly Cap controls, Generate Board Pack button (zero new `<form>`), Executive Posture badge (`BOARD_READY`/`ACTION_RECOMMENDED`/`EXECUTIVE_ATTENTION`), 6 KPI tiles, 5-Pillar AI FinOps Scorecard table, and Top-5 Prioritized Executive Action Plan built 100% with safe DOM APIs (zero `innerHTML`, 401 DOM clear, `event.target?.closest` guard).

## What's new in v3.6.0

**Deterministic AI FinOps Provider-Concentration (HHI) & Vendor Lock-In Risk Auditor + Formula-Safe CSV & Airgapped Dark-Mode SVG HTML Report.** Still **zero runtime or dev dependencies**, 100% airgapped zero-CDN dashboard, strict per-request CSP nonces, zero inline handlers, zero `style=` attributes, and zero `innerHTML` sinks.

- **AI FinOps Provider-Concentration (HHI) & Vendor Lock-In Risk Auditor** (`src/vendor-risk.mjs`). Pure, zero-dependency, read-only FinOps vendor-risk engine analyzing real SQLite ledger rows (`{ readOnly: true }` + `PRAGMA query_only = ON`, bounded `<= 250,000` rows, supporting `--days`, `--window`, `--since`, `--until`, `--workspace`, `--max-provider-share`, `--max-hhi`; with full `hub.getLedgerVendorRiskRows()` HTTP parity) OR deterministic synthetic profiles (`multi-provider`, `single-vendor-lockin`, `balanced`):
  - **Provider & Model Herfindahl-Hirschman Index (HHI, `0–10,000`):** computes exact BigInt HHI across both request share and spend share (`< 1,500` Diversified, `1,500–2,500` Moderate, `2,501–5,000` Concentrated, `> 5,000` Severe Lock-In), Top-1 provider & model shares, effective provider count, distinct active providers / tiers, **Tier-1 Local Independence %**, **Zero-Data-Retention (ZDR) / Privacy Coverage %**, and **Portable Fallback Coverage %**.
  - **Exact BigInt Penny Reconciliation & Risk Grade:** clamps micro-USD spend to `MAX_SAFE_CENTS_MICRO_BIG` so `topProviderSpendCents + otherProvidersSpendCents === totalSpendCents` and `portableSpendCents + nonPortableSpendCents === totalSpendCents` (`reconciliationOk: true`), computes `lockInRiskScore` (`0–100`) & grade (`DIVERSIFIED` / `MODERATE` / `CONCENTRATED` / `CRITICAL_LOCKIN`), capped per-provider / per-model / per-workspace breakdowns (2,000-key map cap + top-50 display with `truncated` flags), and prioritized vendor-diversification recommendations.
  - **Renderers:** Text, JSON (`--format json` with `cleanWhitespaceSafe` replacer), Executive Markdown (`--format md`, `\` -> `\\` before `|` -> `\|` in `safeMdCode`, URL & `www.` defang), **formula-injection & bidi safe CSV** (`--format csv`), and **Standalone Airgapped Dark-Mode Executive SVG HTML Report** (`--format html` / `--html <path>`, inline SVG `#vendorRiskChart` Provider Spend & Request HHI Concentration Chart with bounded finite coordinates, exact SHA-256 `<meta>` CSP, zero external URLs).
  - **CLI:** `agentrelay vendor-risk [--days 30 | --window 30d] [--since <iso>] [--until <iso>] [--workspace <w>] [--profile ledger|multi-provider|single-vendor-lockin|balanced] [--max-provider-share 10..100] [--max-hhi 1000..10000] [--format text|json|md|csv|html | --text|--json|--csv|--markdown] [--html <path>|--out <path>] [--strict] [--db <path>]`. `--strict` exits **2** on `CRITICAL_LOCKIN`; fails closed on missing `AGENTRELAY_DB` / corrupt SQLite DBs / unsafe WAL sidecars; validates `--db`/`--out`/`--html` with `O_NOFOLLOW | O_NONBLOCK`, ancestor symlink rejection, `isFile()`, and `fchmodSync(0o600)`; rejects duplicate flags with zero raw token reflection.
  - **REST:** read-only `GET /api/vendor-risk?profile=multi-provider&maxProviderShare=60&maxHhi=3500`, behind dashboard auth, loopback Host protection, `hub.getLedgerVendorRiskRows()` SQLite parity, and strict bounded query allowlisting.
- **Provider-Concentration (HHI) & Vendor Lock-In Risk dashboard card** (`#v360VendorRiskSection`). Dark-mode card with Profile, Max Share %, and Max HHI controls, Run Lock-In Audit button (zero new `<form>`), Lock-In Grade badge (`DIVERSIFIED`/`MODERATE`/`CONCENTRATED`/`CRITICAL_LOCKIN`), 6 KPI tiles, Provider Concentration table, and Prioritized Vendor-Diversification Recommendations list built 100% with safe DOM APIs (zero `innerHTML`).

## What's new in v3.5.0

**Deterministic AI FinOps SLO, Error-Budget & Latency-vs-Cost Pareto Frontier Scorecard + Formula-Safe CSV & Airgapped Dark-Mode SVG HTML Report.** Still **zero runtime or dev dependencies**, 100% airgapped zero-CDN dashboard, strict per-request CSP nonces, zero inline handlers, zero `style=` attributes, and zero `innerHTML` sinks.

- **AI FinOps SLO, Error-Budget & Latency-vs-Cost Pareto Frontier Scorecard** (`src/slo.mjs`). Pure, zero-dependency, read-only FinOps SLO engine analyzing real SQLite ledger rows (`{ readOnly: true }` + `PRAGMA query_only = ON`, bounded `<= 250,000` rows, auto-detecting optional `latency_ms`, `status`, `error_code`, and `fallback_used`/`fallback` columns; supporting `--days`, `--window`, `--since`, `--until`, `--workspace`, `--target-p95-ms`, `--target-success-pct`, `--target-cost-per-1k-cents`) OR deterministic multi-provider synthetic profiles (`multi-provider`, `slo-breach`, `optimal`):
  - **Exact Latency Percentiles & Error-Budget Burn Rate:** computes deterministic sorted-rank nearest-rank `p50`, `p95`, `p99`, and average latency (clamped `[0, 600_000]` ms), success/error/fallback rates, allowed error budget, burn rate (`actualErrorRate / allowedErrorRate`), remaining budget %, `sloScore` (`0–100`), and overall status (`HEALTHY` / `AT_RISK` / `BREACHED`).
  - **Latency-vs-Cost Pareto Frontier & Exact BigInt Penny Reconciliation:** classifies every model as `PARETO_OPTIMAL` vs `DOMINATED` (costing MORE and running SLOWER than an existing reliable frontier tier), linking dominated models to their lowest-cost frontier replacement (`dominatedBy`), with exact BigInt micro-dollar safe-cent math (`paretoOptimalSpendCents + dominatedSpendCents === totalSpendCents`, `optimizedFrontierSpendCents + frontierReclaimableCents === totalSpendCents`, `reconciliationOk: true`), capped per-model & per-workspace breakdowns (2,000-key map cap + top-50 display with `truncated` flags), and actionable recommendations.
  - **Renderers:** Text, JSON (`--format json` with whitespace/secret scrubbing replacer), Executive Markdown (`--format md`, backtick/pipe/URL-defang safe), **formula-injection & bidi safe CSV** (`--format csv`), and **Standalone Airgapped Dark-Mode Executive SVG HTML Scorecard** (`--format html` / `--html <path>`, inline SVG `#sloParetoChart` Latency-vs-Cost Pareto Scatter & Frontier Chart with bounded finite coordinates, exact SHA-256 `<meta>` CSP, zero external URLs).
  - **CLI:** `agentrelay slo [--days 30 | --window 30d] [--since <iso>] [--until <iso>] [--workspace <w>] [--profile ledger|multi-provider|slo-breach|optimal] [--target-p95-ms 50..120000] [--target-success-pct 50..99.99] [--target-cost-per-1k-cents 1..1000000] [--format text|json|md|csv|html | --text|--json|--csv|--markdown] [--html <path>|--out <path>] [--strict] [--db <path>]`. `--strict` exits **2** on `BREACHED`; validates `--db`/`--out`/`--html`/`AGENTRELAY_DB` with `O_NOFOLLOW | O_NONBLOCK`, ancestor symlink rejection, `isFile()`, and `fchmodSync(0o600)` + `ftruncateSync` after `fstat`; rejects duplicate flags with zero raw token reflection.
  - **REST:** read-only `GET /api/slo?profile=multi-provider&targetP95Ms=2500&targetSuccessPct=99`, behind dashboard auth, loopback Host protection, `hub.getLedgerSloRows()` SQLite parity, and strict bounded query allowlisting.
- **AI FinOps SLO & Pareto Frontier dashboard card** (`#v350SloSection`). Dark-mode card with Profile, p95 ms target, and SLO % controls, Run SLO Scorecard button (zero new `<form>`), Status badge (`HEALTHY`/`AT_RISK`/`BREACHED`), 6 KPI tiles, Model Pareto Frontier table, and Actionable Recommendations list built 100% with safe DOM APIs (zero `innerHTML`).

## What's new in v3.4.0

**Deterministic Prompt-Cache Efficiency & Token-Waste Auditor + Formula-Safe CSV & Airgapped Dark-Mode SVG HTML Report.** Still **zero runtime or dev dependencies**, 100% airgapped zero-CDN dashboard, strict per-request CSP nonces, zero inline handlers, zero `style=` attributes, and zero `innerHTML` sinks.

- **Prompt-Cache Efficiency & Token-Waste Auditor** (`src/cache-audit.mjs`). Pure, zero-dependency, read-only FinOps auditor analyzing real SQLite ledger rows (`{ readOnly: true }` + `PRAGMA query_only = ON`, bounded `<= 250,000` rows, supporting `--days`, `--window`, `--since`, `--until`, `--workspace`, and `--target-hit-rate 0..95`) OR deterministic multi-provider synthetic profiles (`multi-provider`, `cache-bleed`, `optimized`):
  - **Exact BigInt Micro-Dollar & Penny-Safe Reconciliation:** tracks prompt-cache hit rates (`effectiveCacheHitRatePct`), input/output token ratios (`avgInputToOutputRatio`), context-window bloat (`bloatRequestCount`), realized cache savings (`estimatedCacheSavingsCents`), and recoverable waste (`recoverableWasteCents` = repeated-prefix cache opportunity + oversized Tier 3 routine offload waste) with exact penny invariants (`optimizedSpendCents + recoverableWasteCents === actualSpendCents`), `efficiencyScore` (`0..100`) & grade (`OPTIMAL` / `HEALTHY` / `DRIFTING` / `WASTEFUL`), capped per-provider / per-model / per-workspace breakdowns (2,000-key map cap + top-50 rollup with `truncated` flags), and prioritized caching recommendations.
  - **Renderers:** Text, JSON (`--format json` with `cleanSecretSafe` replacer), Executive Markdown (`--format md`, backtick & pipe safe), **formula-injection & bidi safe CSV** (`--format csv`), and **Standalone Airgapped Dark-Mode Executive SVG HTML Report** (`--format html` / `--html <path>`, inline SVG `#cacheAuditChart` with strictly bounded finite coordinates, exact SHA-256 `<meta>` CSP, zero external URLs).
  - **CLI:** `agentrelay cache-audit [--days 30 | --window 30d] [--since <iso>] [--until <iso>] [--workspace <name>] [--profile ledger|multi-provider|cache-bleed|optimized] [--target-hit-rate 0..95] [--format text|json|md|csv|html | --text|--json|--csv|--markdown] [--html <path>|--out <path>] [--strict] [--db <path>]`. `--strict` exits **2** on `WASTEFUL`; validates `--db`/`--out`/`--html` with `O_NOFOLLOW | O_NONBLOCK`, `isFile()`, path-traversal rejection, and `fchmodSync(0o600)` before writing; never creates a DB on invalid/synthetic/missing-db/read-only runs.
  - **REST:** read-only `GET /api/cache-audit?profile=cache-bleed&targetHitRate=65`, behind dashboard auth, loopback Host protection, and strict bounded query allowlisting (`days`, `window`, `since`, `until`, `profile`, `workspace`, `targetHitRate`).
- **Prompt-Cache Efficiency & Token-Waste Auditor dashboard card** (`#v340CacheAuditSection`). Dark-mode card with Profile and Target Hit Rate % controls, Run Cache Audit button (zero new `<form>`), Efficiency Grade badge (`OPTIMAL`/`HEALTHY`/`DRIFTING`/`WASTEFUL`), 6 KPI tiles, Workspace Token-Waste Breakdown table, and Prioritized Caching Recommendations list built 100% with safe DOM APIs (zero `innerHTML`).

## What's new in v3.3.0

**LLM Pricing-Shock & Provider-Outage Sensitivity Simulator + Formula-Safe CSV & Airgapped Dark-Mode SVG HTML Report.** Still **zero runtime or dev dependencies**, 100% airgapped zero-CDN dashboard, strict per-request CSP nonces, zero inline handlers, zero `style=` attributes, and zero `innerHTML` sinks.

- **LLM Pricing-Shock & Provider-Outage Sensitivity Simulator** (`src/pricing-shock.mjs`). Pure, zero-dependency, read-only sensitivity engine replaying real SQLite ledger spend (`{ readOnly: true }` + `PRAGMA query_only = ON`, bounded `<= 250,000` rows, supporting `--days`, `--window`, `--since`, `--until`, and `--workspace`) OR deterministic multi-provider synthetic profiles (`multi-provider`, `cloud-heavy`, `local-first`):
  - **8 Built-In Stress Scenarios + Custom Overrides:** tests `flagship-hike-25` (`+25%`), `flagship-hike-50` (`+50%`), provider outages (`outage-openai`, `outage-anthropic`, `outage-google`, `outage-openrouter`), `cache-degradation` (`+35%` paid-tier inflation), `local-offline-cloud` (Tier 1 offline fallback to Tier 3 cloud), and custom `--shock-provider` / `--shock-multiplier` (`0.1..10.0`) / `--outage-provider` combinations.
  - **Exact BigInt Micro-Dollar & Penny-Safe Integer Math:** computes exact penny-reconciled delta costs (`baselineCostCents + deltaCostCents === simulatedCostCents`), % spend & monthly budget impact, affected request counts, failover tier/provider/model redistribution, runway & budget breach days, severity (`LOW`/`MEDIUM`/`HIGH`/`CRITICAL`), overall resilience grade (`RESILIENT`/`ELEVATED`/`VULNERABLE`), and prioritized actionable mitigations.
  - **Renderers:** Text, JSON (`--format json`), Executive Markdown (`--format md`), **formula-injection safe CSV** (`--format csv`), and **Standalone Airgapped Dark-Mode Executive SVG HTML Report** (`--format html` / `--html <path>`, inline SVG `#shockSensitivityChart` with strictly bounded finite coordinates, exact SHA-256 `<meta>` CSP, zero external URLs).
  - **CLI:** `agentrelay shock [--days 30 | --window 30d] [--since <iso>] [--until <iso>] [--workspace <name>] [--profile ledger|multi-provider|cloud-heavy|local-first] [--scenario <id>] [--shock-provider <p>] [--shock-multiplier <n>] [--outage-provider <p>] [--monthly-budget <usd>] [--format text|json|md|csv|html] [--html <path>|--out <path>] [--strict]`. `--strict` exits **2** on `VULNERABLE`; writes via `O_NOFOLLOW` + `O_NONBLOCK` + `fchmodSync(0o600)` before writing with path-traversal protection; never creates a DB on invalid/synthetic/missing-db/read-only runs.
  - **REST:** read-only `GET /api/shock?profile=multi-provider&scenario=all`, behind dashboard auth, loopback Host protection, and strict bounded query allowlisting (`days`, `window`, `since`, `until`, `profile`, `workspace`, `scenario`, `shockProvider`, `shockMultiplier`, `outageProvider`, `monthlyBudgetUsd`).
- **Pricing-Shock & Provider-Outage Sensitivity dashboard card** (`#v330ShockSection`). Dark-mode card with Profile, Scenario, and Monthly Budget controls, Run Stress Test button (zero new `<form>`), Resilience Grade badge (`RESILIENT`/`ELEVATED`/`VULNERABLE`), 6 KPI tiles, Scenario Stress Matrix table, and Top Mitigations list built 100% with safe DOM APIs (zero `innerHTML`).

## What's new in v3.2.0

**Multi-Workspace / Department AI Cost Attribution & FinOps Chargeback Engine + Formula-Safe CSV & Airgapped Dark-Mode SVG HTML Statement.** Still **zero runtime or dev dependencies**, 100% airgapped zero-CDN dashboard, strict per-request CSP nonces, zero inline handlers, zero `style=` attributes, and zero `innerHTML` sinks.

- **Multi-Workspace / Department AI FinOps Chargeback Engine** (`src/chargeback.mjs`). Pure, zero-dependency, read-only cost-attribution engine allocating real SQLite ledger spend (`{ readOnly: true }` + `PRAGMA query_only = ON`, bounded `<= 250,000` rows, `1..90` days) or deterministic synthetic profiles (`agency-multi-client`, `enterprise-depts`, `solo-founder`) across cost centers / workspaces:
  - **Exact Integer-Cent / Largest-Remainder Penny Reconciliation:** guarantees `sum(allocatedOverheadCents) === sharedOverheadCents` and `sum(billableCents) === totals.billableCents` to the exact penny (`$0.00` delta, even on odd splits like `$10.00 / 3`).
  - **Shared Overhead & Agency Pass-Through Margin:** allocates configurable `--overhead-usd` (`0..1,000,000` USD) proportionally by `--allocation-basis spend|requests|tokens`, plus optional `--markup-pct` (`0..100`%) agency/managed-service margin, reporting per-workspace direct Tier 1/2/3 spend, allocated overhead, margin, **Total Billable Chargeback (USD)**, avoided cloud spend, net ROI %, and dominant model/tier (capped at top `50` with `costCentersTruncated` while preserving exact `totals`).
  - **Renderers:** Text, JSON, **formula-injection safe CSV** (prefixes cells starting with `=`, `+`, `-`, `@`, `\t`, `\r` after `cleanSecretSafe()`), Markdown, and **Standalone Airgapped Dark-Mode Executive SVG HTML Statement** (`#chargebackStackChart` stacked bar chart, exact SHA-256 `<meta>` CSP, zero external URLs).
  - **CLI:** `agentrelay chargeback [--days 30] [--profile ledger|agency-multi-client|enterprise-depts|solo-founder] [--workspace <name>] [--overhead-usd <usd>] [--allocation-basis spend|requests|tokens] [--markup-pct <0..100>] [--text|--json|--csv|--markdown] [--html <path>|--out <path>] [--strict]`. `--strict` exits **2** if total billable is `$0` or unreconciled; `--html`/`--out` write via `O_NOFOLLOW` + `O_NONBLOCK` + `0o600`; invalid/blank/missing-db/synthetic runs and `chmod 444` read-only DBs never create or write a DB file.
  - **REST:** read-only `GET /api/chargeback?profile=agency-multi-client&overheadUsd=100&allocationBasis=spend&markupPct=15`, behind dashboard auth, loopback Host protection, and strict 6-param allowlisting (`days`, `profile`, `workspace`, `overheadUsd`, `allocationBasis`, `markupPct`).
- **FinOps Chargeback & Cost-Center Allocation dashboard card** (`#v320ChargebackSection`). Dark-mode card with Profile, Allocation Basis, Overhead USD, and Markup % controls, Calculate button (zero new `<form>`), Penny-Reconciled badge, 6 KPI tiles, and Cost-Center Chargeback Table built 100% with safe DOM APIs (zero `innerHTML`).

## What's new in v3.1.0

**Policy-as-Code FinOps Compliance & CI Gate Validator + Airgapped Dark-Mode SVG HTML Report.** Still **zero runtime or dev dependencies**, 100% airgapped zero-CDN dashboard, strict per-request CSP nonces, zero inline handlers, zero `style=` attributes, and zero `innerHTML` sinks.

- **Policy-as-Code FinOps Compliance & CI Gate Validator** (`src/policy-check.mjs`). Pure, zero-dependency, read-only compliance gate validating an AgentRelay JSON policy/config file (`--config <path>`, capped `<= 256 KB`, opened safely with `O_NOFOLLOW`, rejecting prototype pollution keys `__proto__`/`constructor`/`prototype` at any nesting depth), live read-only SQLite settings (`--source db`, `{ readOnly: true }` + `PRAGMA query_only = ON`), or built-in FinOps presets (`strict-finops`, `balanced-team`, `permissive-dev`) against **8 Enterprise AI FinOps Compliance Rules**:
  - `LOCAL_TIER_ENABLED`, `OVERFLOW_THRESHOLD_VALID`, `MONTHLY_BUDGET_CAPPED`, `ZDR_PRIVACY_ENFORCED`, `CLOUD_RESERVE_GUARDRAIL`, `LOOPBACK_BIND_SAFE`, `NO_PLAINTEXT_SECRETS_IN_POLICY` (deep `cleanSecretSafe()` scan with zero secret leakage), and `SLA_AND_ANOMALY_THRESHOLDS_BOUNDED`.
  - Computes **Compliance Score (`0..100`)**, **Verdict (`COMPLIANT` / `WARNINGS` / `NON_COMPLIANT`)**, per-rule PASS/WARN/FAIL breakdown with exact remediation hints, deterministic 16-hex SHA-256 `policyFingerprint`, and renders Text, JSON, Markdown, and a **Standalone Airgapped Dark-Mode Executive SVG HTML Report** (`#policyCheckSvg`, exact SHA-256 `<meta>` CSP, zero external URLs).
  - **CLI:** `agentrelay policy-check [--config <path> | --preset strict-finops|balanced-team|permissive-dev | --source db] [--text|--json|--markdown] [--html <path>|--out <path>] [--strict]`. `--strict` exits **2** on `NON_COMPLIANT`, **1** on invalid/blank/oversized/symlink/conflicting args, **0** on `COMPLIANT`/`WARNINGS`; `--html`/`--out` write via `O_NOFOLLOW` + `0o600`; invalid/preset/config runs and `chmod 444` read-only DBs never create or write a DB file.
  - **REST:** read-only `GET /api/policy-check?source=db` / `?source=preset&preset=strict-finops`, behind dashboard auth, loopback Host protection, and strict 2-param allowlisting (`source`, `preset`).
- **Policy-as-Code FinOps Compliance Gate dashboard card** (`#v310PolicyCheckSection`). Dark-mode card with Source & Preset selectors, Run Check button (zero new `<form>`), Verdict badge (`COMPLIANT`/`WARNINGS`/`NON_COMPLIANT`), Score + 6 KPI tiles, and 8-Rule Compliance Table built 100% with safe DOM APIs (zero `innerHTML`).

## What's new in v3.0.0

**Zero-Dependency OpenTelemetry OTLP/JSON GenAI FinOps Telemetry Exporter + Full Suite Release.** Still **zero runtime or dev dependencies**, 100% airgapped zero-CDN dashboard, strict per-request CSP nonces, zero inline handlers, zero `style=` attributes, and zero `innerHTML` sinks.

- **OpenTelemetry OTLP/JSON GenAI FinOps Telemetry Exporter** (`src/otel.mjs`). Pure, zero-dependency, read-only OTLP/JSON v1.3.0 exporter converting SQLite ledger rows (`{ readOnly: true }` + `PRAGMA query_only = ON`, bounded `<= 250,000` rows, `1..90` days) or deterministic synthetic profiles (`balanced`, `bulk-heavy`, `deep-review`) into standards-compliant OpenTelemetry payloads with **zero outbound network traffic**:
  - **OTLP/JSON Traces (`resourceSpans`):** GenAI semantic convention attributes (`gen_ai.system`, `gen_ai.request.model`, `gen_ai.usage.input_tokens`, `gen_ai.usage.output_tokens`, `agentrelay.tier`, `agentrelay.workspace`, `agentrelay.cost_usd`, `agentrelay.cloud_savings_usd`, `agentrelay.latency_ms`), deterministic SHA-256 32-hex `traceId` & 16-hex `spanId`, bounded at `<= 500` preview spans (`spansTruncated`).
  - **OTLP/JSON Metrics (`resourceMetrics`):** exact aggregated `Sum` / `Gauge` data points per tier (`agentrelay.requests.total`, `agentrelay.spend.usd`, `agentrelay.savings.usd`, `agentrelay.tokens.total`, `agentrelay.offload.ratio`, `agentrelay.latency.p95_ms`).
  - **Compliance Self-Audit & Renderers:** verifies `zeroSecretLeaks: true`, `zeroOutboundNetwork: true`, `otlpSchemaVersion: "1.3.0"`, and `estimatedPayloadBytes`; renders `formatOtelText()`, `formatOtelJson()` (`{ resourceSpans, resourceMetrics, meta }`), `formatOtelNdjson()` (1 OTLP span per line for log shippers), `formatOtelMarkdown()`, and **Standalone Airgapped Dark-Mode Executive SVG HTML Report** `formatOtelHtml()` (`#otelTierChart`, exact SHA-256 `<meta>` CSP, zero external URLs).
  - **CLI:** `agentrelay otel [--days 30] [--profile ledger|balanced|bulk-heavy|deep-review] [--workspace <name>] [--service-name <name>] [--max-spans 1..500] [--text|--json|--ndjson|--markdown] [--html <path>|--out <path>] [--strict]`. `--strict` exits **2** if `spansExported === 0`; `--html`/`--out` write via `O_NOFOLLOW` + `0o600`; invalid/synthetic runs and `chmod 444` read-only DBs never write to disk.
  - **REST:** read-only `GET /api/otel?days=30&profile=ledger&maxSpans=200`, behind dashboard auth, loopback Host protection, and strict 5-param query allowlisting (`days`, `profile`, `workspace`, `serviceName`, `maxSpans`).
- **OpenTelemetry (OTLP/JSON) FinOps Telemetry dashboard card** (`#v300OtelSection`). Dark-mode card with Profile, Lookback, and Max Spans controls, Generate Preview button, `OTLP v1.3.0 · Airgapped` badge, 6 KPI tiles (Spans, Metrics, Offload %, Savings USD, Payload KB, Redaction Status), Per-Tier OTLP Metric Rollup, and Sample OTLP Spans built 100% with safe DOM APIs (zero `innerHTML`).

## What's new in v2.8.0

**Multi-Workspace Executive Digest & Quota-Pacing Rollup + Airgapped Dark-Mode SVG HTML Report.** Still **zero runtime or dev dependencies**, 100% airgapped zero-CDN dashboard, strict per-request CSP nonces, zero inline handlers, zero `style=` attributes, and zero `innerHTML` sinks.

- **Multi-Workspace Executive Digest & Quota-Pacing Rollup** (`src/digest.mjs`). Pure, zero-dependency, read-only FinOps Executive Digest engine synthesizing a unified Period-over-Period scorecard (`--period daily|weekly|monthly` = `1d` / `7d` / `30d` vs exact prior period) across all workspaces:
  - **Period-over-Period Scorecard:** compares Current vs Prior period across `Spend USD`, `Cloud Savings USD`, `Offload Rate %`, `Request Count`, `Token Volume`, and `Avg Latency ms`.
  - **Workspace Leaderboard:** per-workspace spend, cloud savings, offload %, dominant tier, and PoP trend badge (`IMPROVING` / `STEADY` / `DRIFTING`), capped at top `50` with `workspacesTruncated`.
  - **Unified Executive Health Synthesis:** combines read-only evaluations from **Budget Forecast** (`ON_TRACK`/`AT_RISK`/`OVER_BUDGET`), **Policy Advisor** (`OPTIMAL`/`TUNABLE`/`UNDER_OPTIMIZED`), and **Anomaly Circuit-Breaker** (`CLOSED`/`HALF_OPEN`/`OPEN`) into ONE **Executive Status** (`HEALTHY` / `ATTENTION` / `ACTION_REQUIRED`) + top `5` prioritized executive action items.
  - **Renderers:** `formatDigestText()`, `formatDigestJson()`, `formatDigestMarkdown()`, `formatDigestWebhookPayload()` (read-only Slack/Discord/generic JSON payload preview — never sends outbound HTTP requests), and **Standalone Airgapped Dark-Mode Executive SVG HTML Report** `formatDigestHtml()` with inline SVG **Workspace Spend vs Savings Comparison Chart** (`#digestWorkspaceChart`), exact SHA-256 `<meta>` CSP, and zero external URLs.
  - **CLI:** `agentrelay digest --period daily|weekly|monthly [--profile ledger|balanced|bulk-heavy|deep-review] [--workspace <name>] [--monthly-budget <usd>] [--text|--json|--markdown|--webhook-json] [--html <path>|--out <path>] [--strict]`. `--strict` exits **2** on `ACTION_REQUIRED`; `--html`/`--out` write via `O_NOFOLLOW` + `0o600`; invalid/synthetic runs and `chmod 444` read-only DBs never write to disk.
  - **REST:** read-only `GET /api/digest?period=weekly&profile=ledger`, behind dashboard auth, loopback Host protection, and strict 4-param query allowlisting (`period`, `profile`, `workspace`, `monthlyBudgetUsd`).
- **Executive Multi-Workspace Digest dashboard card** (`#v280DigestSection`). Dark-mode card with Period & Profile controls, Refresh button, Executive Status badge (`HEALTHY`/`ATTENTION`/`ACTION_REQUIRED`), 6 PoP KPI tiles, Workspace Leaderboard, and Top Executive Action Items built 100% with safe DOM APIs (zero `innerHTML`).

## What's new in v2.7.0

**Spend Spike & Quota Anomaly Detector + Circuit-Breaker Evaluator + Airgapped Dark-Mode SVG HTML Report.** Still **zero runtime or dev dependencies**, 100% airgapped zero-CDN dashboard, strict per-request CSP nonces, zero inline handlers, zero `style=` attributes, and zero `innerHTML` sinks.

- **Spend Spike & Quota Anomaly Detector + Circuit-Breaker Evaluator** (`src/anomalies.mjs`). Pure, zero-dependency, read-only statistical anomaly engine analyzing real SQLite ledger rows (`{ readOnly: true }` + `PRAGMA query_only = ON`, bounded `<= 250,000` rows, `1..90` days) or deterministic synthetic profiles (`clean`, `runaway-loop`, `tier-drift`):
  - **Robust Baselines:** rolling daily spend & token baselines using **Median + MAD** and **Robust Z-scores** so a single outlier spike never corrupts its own baseline.
  - **5 Anomaly Classes:** `DAILY_SPEND_SPIKE` (robust-Z `> zThreshold` or `> 2.5×` median with `$0.50` floor), `RUNAWAY_RETRY_LOOP` (`>= 10` requests to the same `(workspace, tier)` in a 5-minute sliding window), `CLOUD_TIER_DRIFT` (recent 3-day cloud spend share jumped `>= +15pp` over prior baseline), `TOKEN_BLOAT_OUTLIER` (individual requests `> 5×` median input/output tokens), and `BUDGET_VELOCITY_BREACH` (trailing 24h burn `>= 2×` sustainable daily pace `monthlyBudgetUsd / 30`).
  - **Circuit-Breaker Evaluator & Risk Score (`0..100`):** evaluates `CLOSED` (healthy), `HALF_OPEN` (medium anomaly warning), and `OPEN` (high/critical runaway spend or velocity breach requiring immediate throttle).
  - **Standalone Airgapped Dark-Mode Executive SVG HTML Report** (`agentrelay anomalies --html <path>`): inline SVG **Daily Spend & Anomaly Threshold Sparkline/Bar Chart** (`#anomalyDailyChart`), exact SHA-256 `<meta>` CSP (`default-src 'none'; script-src 'none'; ...`), zero external URLs, `defangUrls()`, `escHtml()`, and `cleanSecretSafe()`.
  - **CLI:** `agentrelay anomalies [--days 30] [--profile ledger|clean|runaway-loop|tier-drift] [--workspace <w>] [--monthly-budget <usd>] [--z-threshold <n>] [--text|--json|--markdown] [--html <path>|--out <path>] [--strict]`. `--strict` exits with code **2** on `OPEN`; `--html`/`--out` write via `O_NOFOLLOW` + `0o600`; invalid/synthetic runs and `chmod 444` read-only DBs never write to disk.
  - **REST:** read-only `GET /api/anomalies?days=30&profile=ledger`, behind dashboard auth, loopback Host protection, and strict 5-param query allowlisting.
- **Spend Anomaly & Circuit-Breaker Monitor dashboard card** (`#v270AnomaliesSection`). Profile & Lookback selectors, Scan Anomalies button, Circuit-Breaker badge (`CLOSED`/`HALF_OPEN`/`OPEN`), Risk Score + 6 KPI tiles, and Ranked Anomalies table built 100% with safe DOM APIs (`document.createElement` + `textContent` + `replaceChildren()`, zero `innerHTML`).

## What's new in v2.6.0

**Routing Policy Benchmark & Misroute-Cost Evaluator + Airgapped Dark-Mode SVG HTML Report.** Still **zero runtime or dev dependencies**, 100% airgapped zero-CDN dashboard, strict per-request CSP nonces, zero inline handlers, zero `style=` attributes, and zero `innerHTML` sinks.

- **Routing Policy Benchmark & Misroute-Cost Evaluator** (`src/bench.mjs`). Evaluates AgentRelay's real `classifyTaskForTier` / `recommendTier` routing rules against:
  - **Golden Benchmark Suite (`--source golden`, default):** `24` realistic, labeled prompts spanning all 3 tiers (`8` Tier 1 free local, `8` Tier 2 low-cost overflow, `8` Tier 3 primary cloud).
  - **Ledger Replay Audit (`--source ledger`):** replays historical SQLite ledger rows (`{ readOnly: true }` + `PRAGMA query_only = ON`, bounded `<= 250,000` rows, `1..90` days) against optimal policy tiers to quantify exact **Misroute Cost Leakage (USD)** and **Savings Capture Rate (%)**.
  - **Metrics & A/B Threshold Testing:** overall **Routing Accuracy (%)**, per-tier **Precision / Recall / F1**, **3×3 Confusion Matrix**, **p50/p95 Routing Engine Latency (µs)**, **Benchmark Grade** (`PASS` `>= 90%`, `WARN` `75–89.9%`, `FAIL` `< 75%`), plus optional A/B overrides (`--local-max-chars`, `--overflow-min-chars`, `--local-max-output-tokens`) with automatic `localMaxChars <= overflowMinChars` invariant enforcement.
  - **Standalone Airgapped Dark-Mode Executive SVG HTML Report** (`agentrelay bench --html <path>`): inline SVG Per-Tier F1 Bar Chart and 3×3 Confusion Matrix heatmap, exact SHA-256 `<meta>` CSP (`default-src 'none'; script-src 'none'; ...`), zero external URLs, `defangUrls()`, `escHtml()`, and `scrubSecrets()`.
  - **CLI:** `agentrelay bench [--source golden|ledger] [--days 30] [--workspace <w>] [--local-max-chars <n>] [--overflow-min-chars <n>] [--local-max-output-tokens <n>] [--text|--json|--markdown] [--html <path>|--out <path>] [--strict]`. `--strict` exits with code **2** on `FAIL`; `--html`/`--out` write via `O_NOFOLLOW` + `0o600`; invalid/golden runs and `chmod 444` read-only DBs never write to disk.
  - **REST:** read-only `GET /api/bench?source=golden&days=30`, behind dashboard auth, loopback Host protection, and strict query allowlisting.
- **Routing Benchmark & Accuracy Evaluator dashboard card** (`#v260BenchSection`). Source (`golden`/`ledger`) & Lookback selectors, Run Benchmark button, Accuracy + Grade badge, 6 KPI tiles (Accuracy %, Local/Overflow/Cloud F1, Misroute Leakage USD, Savings Capture %), 3×3 Confusion Matrix, and Case Breakdown table built 100% with safe DOM APIs (`document.createElement` + `textContent` + `replaceChildren()`, zero `innerHTML`).

## What's new in v2.5.0

**Routing Policy Diff & Cost/Quota Recommendation Advisor + Airgapped Dark-Mode SVG HTML Report.** Still **zero runtime or dev dependencies**, 100% airgapped zero-CDN dashboard, strict per-request CSP nonces, zero inline handlers, zero `style=` attributes, and zero `innerHTML` sinks.

- **Routing Policy Optimizer & Recommendation Advisor** (`src/advisor.mjs`). Analyzes historical ledger rows (read-only SQLite `{ readOnly: true }` + `PRAGMA query_only = ON`, bounded `<= 250,000` rows, `1..90` days) or deterministic synthetic workload profiles (`balanced`, `bulk-heavy`, `deep-review`):
  - **Ranked Actionable Recommendations** sorted by monthly USD & cloud-token impact: short-output (`<= 250` tokens) cloud calls eligible for Tier 1 free local offload, large-context (`> 15k` chars) cloud calls eligible for Tier 2 overflow, workspace burn hotspots, peak-hour quota pressure, and SLA tail-latency bottlenecks.
  - **Side-by-Side Routing Policy Diff** (`localMaxChars`, `overflowMinChars`, `localMaxOutputTokens`, `cloudReservePct`) with exact non-double-counted counterfactual replay giving projected monthly USD savings, cloud quota % preserved, and p95 latency delta.
  - **Health Score (`0..100`) & Grade** (`OPTIMAL` / `TUNABLE` / `UNDER_OPTIMIZED`).
  - **Standalone Airgapped Dark-Mode Executive HTML Report** (`agentrelay advise --html <path>`): inline SVG Optimization Impact Bar Chart, SHA-256 `<meta>` CSP (`default-src 'none'; script-src 'none'; ...`), zero external URLs, `defangUrls()`, `escHtml()`, and `scrubSecrets()`.
  - **CLI:** `agentrelay advise [--days 30] [--profile ledger|balanced|bulk-heavy|deep-review] [--workspace <w>] [--monthly-budget <usd>] [--text|--json|--markdown] [--html <path>|--out <path>] [--strict]`. `--strict` exits with code **2** when graded `UNDER_OPTIMIZED`; `--html`/`--out` write via `O_NOFOLLOW` + `0o600`; read-only DBs and invalid flags never write to disk.
  - **REST:** read-only `GET /api/advise?days=30&profile=ledger`, behind dashboard auth, loopback Host protection, and strict query allowlisting.
- **Policy Optimization Advisor dashboard card** (`#v250AdvisorSection`). Lookback & workload selectors, Refresh button, Health Score + Grade badge, Projected Monthly Savings & Cloud Quota Saved KPI tiles, Side-by-Side Policy Diff table, and Ranked Recommendations table built exclusively with safe DOM APIs (`document.createElement` + `textContent` + `replaceChildren()`, zero `innerHTML`).

## What's new in v2.4.0

**Routing Policy Chaos & Fallback Simulator + 5-Scenario Resilience Matrix.** Still **zero runtime or dev dependencies**, 100% airgapped zero-CDN dashboard, strict per-request CSP nonces, zero inline handlers, zero `style=` attributes, and zero `innerHTML` sinks.

- **Routing Policy Chaos & Fallback Simulator** (`src/simulate.mjs`). Replays real historical ledger rows (read-only SQLite `PRAGMA query_only = ON`, bounded `<= 250,000` rows, `1..90` days) or deterministic synthetic workload profiles (`balanced`, `bulk-heavy`, `deep-review`) under 5 fault scenarios:
  - `baseline`, `local-down` (Tier 1 unreachable → `overflow` or `cloud`), `local-cold-start` (VRAM cold-start wake-up + retry latency), `overflow-quota-hit` (Tier 2 exhausted → `cloud`), and `budget-cap-enforced` (monthly USD cap hard-stop → strict local-only downgrade).
  - Computes side-by-side **Baseline vs Simulated** tier distribution, total USD spend, delta USD & %, p50/p95 latency ms, SLA breach count (`--sla-ms`, default `15000`), and resilience grade (`RESILIENT` / `DEGRADED` / `EXPOSED`).
  - **CLI:** `agentrelay simulate [--days 30] [--scenario local-down|local-cold-start|overflow-quota-hit|budget-cap-enforced|baseline] [--all-scenarios] [--fallback-tier overflow|cloud] [--monthly-budget <usd>] [--sla-ms <ms>] [--profile ledger|balanced|bulk-heavy|deep-review] [--workspace <w>] [--text|--json|--markdown] [--out <path>] [--strict]`. `--strict` exits with code **2** when graded `EXPOSED`; `--out` writes via `O_NOFOLLOW` + `0o600`.
  - **REST:** read-only `GET /api/simulate?scenario=local-down&fallbackTier=overflow&slaMs=15000&allScenarios=1`, behind dashboard auth, loopback Host protection, and strict query allowlisting.
- **Routing Chaos & Fallback Resilience dashboard card** (`#v240SimulateSection`). Scenario, fallback-tier, SLA threshold, and workload profile selectors, Run Simulation button, `RESILIENT`/`DEGRADED`/`EXPOSED` badge, 6-tile KPI strip, and 5-scenario resilience matrix table built exclusively with safe DOM APIs (`document.createElement` + `textContent` + `replaceChildren()`).

## What's new in v2.3.0

**Budget Burn & Quota Forecast Simulator + Airgapped Dark-Mode Executive SVG HTML Report.** Still **zero runtime or dev dependencies**, 100% airgapped zero-CDN dashboard, strict per-request CSP nonces, zero inline handlers, and zero `style=` attributes.

- **Budget Burn & Quota Forecast Simulator** (`src/forecast.mjs`). Projects 7-day, 30-day, and End-of-Month spend & request burn across `local`, `overflow`, and `cloud` tiers using linear + 7d-weighted ledger velocity:
  - Estimates exact **days until monthly budget cap exhaustion** (`--monthly-budget <usd>`, or falls back to the configured monthly cap).
  - Simulates **what-if cloud offload savings** (`--offload-pct 0..100`, `--offload-target local|overflow`) moving Tier 3 cloud burn to free Tier 1 local or low-cost Tier 2 overflow, with a `0% / 25% / 50% / 75% / 100%` scenario ladder.
  - Flags `ON_TRACK`, `AT_RISK`, and `OVER_BUDGET`.
  - **CLI:** `agentrelay forecast [--days 30] [--workspace <w>] [--monthly-budget <usd>] [--offload-pct 0..100] [--offload-target local|overflow] [--text | --json | --markdown] [--html <path>] [--out file] [--strict]`. `--strict` exits with code **2** on `OVER_BUDGET` for CI/cron budget gating.
  - **REST:** read-only `GET /api/forecast?days=30&monthlyBudgetUsd=50&offloadPct=40&offloadTarget=local`, behind dashboard auth and loopback Host protection.
- **Standalone Airgapped Dark-Mode Executive SVG HTML Report** (`agentrelay forecast --html <path>`). Generates a self-contained dark-mode executive HTML report with inline SVG **Monthly Cumulative Burn Curve** and **30-Day Tier Spend & Offload Savings Bar Chart** — zero `<script>`, zero `on*=` handlers, zero inline `style=` attributes, zero `<form>`, zero external URLs, strict `<meta>` SHA-256 CSP, secret-scrubbed and HTML-escaped.
- **Budget Forecast & Offload Simulator dashboard card** (`#v230ForecastSection`). Lookback, monthly cap, cloud offload %, and offload target controls, Refresh, `ON_TRACK`/`AT_RISK`/`OVER_BUDGET` badge, KPI strip, and per-tier burn projection table. Adds no `<form>`, `style=`, or `on*=` attributes and HTML-escapes every value.

## What's new in v2.2.0

**Provider SLA compliance monitor & read-only offline webhook preview.** Still **zero runtime dependencies**, 100% airgapped zero-CDN dashboard, strict per-request CSP nonces, zero inline handlers, and zero `style=` attributes.

- **Provider SLA Monitor** (`src/sla.mjs`). Computes per-provider (`(tier, provider)`) and per-tier SLA compliance from AgentRelay's SQLite ledger or any standalone JSONL ledger (`--ledger file.jsonl`):
  - Metrics: `availabilityPct`, `p50 / p95 / p99 latency ms`, `errorRatePct`, `failoverRatePct`, and `costPer1kRequestsUsd`.
  - Configurable targets: `--min-availability 99.0`, `--max-p95-ms 2500`, `--max-error-rate 2.0`.
  - Verdicts: `PASS`, `WARN` (near-threshold or failover rate ≥ 10%), and `BREACH` (any target violated).
  - **CLI:** `agentrelay sla [--days 14] [--workspace <w>] [--ledger file.jsonl] [--min-availability 99.0] [--max-p95-ms 2500] [--max-error-rate 2.0] [--text | --json | --markdown] [--out file] [--strict]`. `--strict` exits with code **2** on any `BREACH` for CI gating.
  - **REST:** read-only `GET /api/sla?days=14&minAvailability=99&maxP95Ms=2500&maxErrorRate=2`, behind dashboard auth and loopback Host protection.
- **Read-Only Offline Webhook Payload Preview & SSRF Validator** (`src/webhook-preview.mjs`). Renders exact `slack`, `discord`, and `generic` JSON alert payloads (`warning`, `exceeded`, `alert_center`, `sla_breach`) and runs static SSRF URL checks **100% offline with zero outbound HTTP requests and zero DNS lookups**:
  - **CLI:** `agentrelay alerts --preview` (or `agentrelay webhook-preview`) `[--target generic|slack|discord] [--event warning|exceeded|alert_center|sla_breach] [--url https://...] [--json | --markdown | --text] [--out file] [--strict]`. `--strict` exits with code **2** on SSRF failure. Raw webhook URLs are never echoed — only masked `https://host/***` appears.
  - **REST:** read-only `GET /api/alerts/preview?target=slack&event=warning`, behind dashboard auth and loopback Host protection.
- **Provider SLA Health dashboard card** (`#v220SlaSection`). Lookback and SLA target pickers, Refresh, `PASS`/`WARN`/`BREACH` badge, KPI strip, and per-provider SLA table. Adds no `<form>`, `style=`, or `on*=` attributes and HTML-escapes every value.

## What's new in v2.1.0

**Active alerts & incident runbooks.** One prioritized incident queue built from the engines AgentRelay already has. It still has **zero runtime dependencies** and keeps the strict per-request CSP nonce, the zero-CDN airgap dashboard, zero inline handlers and zero `style=` attributes.

- **Deterministic alert center** (`src/alert-center.mjs`). It turns the pace forecast, spend digest, posture audit, cost matrix, budget caps and live Tier 1 health into a sorted list of alerts. Each alert has a severity, a category, a metric and threshold, and a one-line **runbook action**:
  - **CRITICAL**: a projected budget breach or a Tier 2 / workspace cap ≥ 90 % used (`BUDGET_PROJECTED_BREACH`), or a failed security posture check (`SECURITY_POSTURE_FAIL`)
  - **HIGH**: an error-rate spike (`ERROR_RATE_SPIKE`), or a spend spike (`SPEND_SPIKE`) whose runbook names the top-cost route
  - **MEDIUM**: local Tier 1 offline or its share dropping (`LOCAL_TIER_OFFLINE_OR_DROP`), or a latency degradation (`LATENCY_DEGRADATION`)
  - **INFO**: a summary of the posture checks at WARN (`SECURITY_POSTURE_WARN`)
  - The overall level is `CLEAR`, `ADVISORY`, `DEGRADED` or `CRITICAL`. The same data always gives the same output, and secrets are never printed: workspace names are hashed in alert ids, and API-key shaped text is redacted everywhere.
- **CLI:** `agentrelay alerts [--days 14] [--workspace <w>] [--min-severity info|medium|high|critical] [--json | --markdown | --csv] [--out file]`. For cron or CI monitoring, run `agentrelay alerts --fail-on high` (or `--fail-on critical`). It exits with code **2** when a matching alert is open. The webhook status that bare `agentrelay alerts` used to print is now `agentrelay alerts status`.
- **REST:** read-only `GET /api/alerts?days=14&workspace=<w>&minSeverity=high`, behind the dashboard password and the loopback Host check. Out-of-bounds, unknown or repeated parameters return `400`.
- **Active Alerts & Incident Runbooks dashboard card.** It has lookback and severity pickers, Refresh, an alert-level badge, severity counters and the incident queue with runbooks. It adds no `<form>`, `style=` or `on*=` attributes and HTML-escapes every value.
- New `test/alerts.test.mjs` (47 tests) covers the clear state, every trigger and its threshold, ordering and determinism, `--min-severity`, `--fail-on` exit code 2, secret scrubbing, formula-safe CSV, HTTP bounds / auth / Host checks, the card in a `vm` sandbox, and a headless `google-chrome` run (zero console errors, CSP violations, 404s, third-party requests and XSS).

## What's new in v2.0.0

A milestone release with **zero runtime dependencies**. It keeps every v1.0.2–v1.9.0 protection: the strict per-request CSP nonce, zero inline handlers, zero `style=` attributes, the zero-CDN airgap dashboard, the Host / Origin / `Sec-Fetch-Site` / `Content-Type` CSRF guards, SSRF guards, masked webhook URLs and formula-safe CSV.

- **Secret-safe policy bundles** (`src/bundle.mjs`). `exportBundle(hub)` captures your routing *policy* as one deterministic, versioned JSON document (`format: "agentrelay-policy-bundle"`, `schemaVersion: "2.0"`):
  - privacy / ZDR (global guard, ZDR-marked tiers, per-AI overrides), budget guardrails, routing rules, the cold-start policy, workspace policies (`preferLocal`, `requireZdr`, `monthlyCapUsd`), tier definitions with their registered AIs, and webhooks
  - a **SHA-256 checksum** over the canonical (recursively key-sorted) payload. The bundle has no timestamps and every list is sorted, so the same configuration always gives byte-identical output and the same checksum
  - **secret-safe**: webhook and AI endpoint URLs are reduced to scheme + host + a host class (`public`, `loopback`, `private`, `link-local`, `internal`), so the path, query, user-info and fragment are dropped. Workspace notes are never exported. Secret-named keys are dropped, and API-key / bearer-token shaped strings are redacted. A final scan aborts the export instead of leaking anything that survived. Tests check that not even an 8-character window of a planted secret appears in any output.
- **Structural bundle diff.** `diffBundles(current, candidate)` lists every `added`, `removed` and `changed` leaf path. Lists are keyed by workspace, tier, AI id or webhook kind, so a reordered list is not a change. It also reports the impact:
  - `breakingChanges`: a workspace policy, tier, AI or webhook removed, `charsPerToken` changed, or the schema version bumped
  - `costRiskFlags`: daily / monthly / workspace caps raised or removed, the alert threshold raised, auto-downgrade to local turned off, the long-context threshold lowered, a workspace that stops preferring local, or no local Tier 1 AI left
  - `securityRiskFlags`: global ZDR turned off, a tier that is no longer ZDR-marked, a per-AI `"allow"` override, a workspace that relaxes ZDR, a webhook on a private / loopback / link-local / internal host or on plaintext `http://`, a "local" AI pointed at a public host, a checksum that doesn't match its payload (the bundle was edited), or secret-shaped material in the candidate (reported by path only, never by value)
  - a verdict: `IDENTICAL`, `SAFE`, `REVIEW` or `SECURITY_RISK`
- **CLI:** `agentrelay bundle export [--out FILE] [--json | --markdown]` (JSON by default) and `agentrelay bundle diff <fileA> <fileB> [--json | --markdown] [--strict]` (Markdown by default). With `--strict`, `bundle diff` exits with code **2** when there is any security risk flag, so you can gate a policy change in CI. A bad flag, wrong arguments, a missing file, malformed JSON or a file that isn't a bundle exits with code 1.
- **REST:** read-only `GET /api/bundle` returns the secret-scrubbed bundle, with its checksum in the body and in an `X-Bundle-Checksum: sha256=…` header. `?download=1` adds a `Content-Disposition` attachment. Any other parameter, a repeated parameter or a bad value returns `400`. The route sits behind the dashboard password and the loopback Host check, and responses are `nosniff` / `no-store`.
- **Airgapped executive HTML report** (`src/report-html.mjs`). `agentrelay report-html [--days 30] [--workspace <name>] [--out file.html]` (stdout when `--out` is omitted, days 1–90) builds one self-contained, printable HTML file. It combines the executive savings report, quota pace, the model cost & latency matrix, the daily spend digest and the posture audit. The file has:
  - **zero JavaScript**, zero `<form>`, zero `on*=` handlers and zero `style=` attributes
  - zero external resources (no `<link>`, `<img>`, `src=` / `href=`, `url()` or web fonts) and a `<meta>` CSP of `default-src 'none'` that allows only its single embedded `<style>` block, by SHA-256 hash
  - every value HTML-escaped and scrubbed of secrets, with any `scheme://…` text defanged to `scheme[:]//…`, so the document contains zero URLs
  - light and dark colour schemes and a print stylesheet
- **Policy Bundle & Checksum dashboard card** (`#v200BundleSection`). It shows the schema version, the SHA-256 checksum, a secret-free pill, workspace / tier / AI / webhook counts, global ZDR and the workspace policy list. It has **Refresh**, **Copy JSON** and **Download Bundle** buttons. Copy and Download use the exact bytes the API served, and Download names the file `agentrelay-policy-bundle-<first 12 hex>.json`. Everything is wired with `addEventListener` inside the nonce'd `#v200BundlePanelScript`. The card adds no `<form>`, `style=` or `on*=` attributes, and HTML-escapes every value it renders.
- New `test/bundle-and-report.test.mjs` (48 tests) covers:
  - deterministic checksums, including insertion-order and clock independence
  - zero secret leakage across JSON, Markdown, HTML, the API, the CLI and the rendered DOM
  - host classification, and every breaking / cost / security diff flag and verdict
  - the CLI, including `--strict` exit code 2
  - the HTML report's tag and attribute allowlist, XSS escaping and zero URLs
  - the API's bounds, auth and Host checks, and the card in a `vm` sandbox
  - two headless `google-chrome` runs (the dashboard card and the HTML report file), which require zero console errors, zero CSP violations, zero 404 responses and zero third-party requests

## What's new in v1.9.0

A privacy and transparency release with **zero runtime dependencies** that keeps every v1.0.2–v1.8.0 protection (strict per-request CSP nonce, zero inline handlers, zero-404 favicon, Host / Origin / `Sec-Fetch-Site` / `Content-Type` CSRF guards, SSRF guards, masked webhook URLs, formula-safe CSV).

- **Zero-CDN airgap hardening.** The dashboard no longer loads Google Fonts (`fonts.googleapis.com` / `fonts.gstatic.com`) or the unpkg popover polyfill. It uses system UI and monospace font stacks, so opening the board makes **zero outbound third-party network requests**: it works fully offline, leaks nothing to a CDN, and headless Chrome runs no longer flake on font downloads. The dashboard CSP lists no third-party origin: `script-src 'nonce-…' 'self'`, `style-src 'self' 'unsafe-inline'`, `font-src 'self'`, `connect-src 'self'`. The 11 remaining inline `style=` attributes were replaced with CSS classes, so the served HTML has **zero** `style=` attributes.
- **Routing decision explainer** (`src/explain.mjs`). Give it a sample task and it runs the same routing, workspace policy and budget auto-downgrade engine the router uses (read-only, with no network or LLM calls) and returns a step-by-step trace:
  - which policy applied (a workspace override or the global default)
  - every routing trigger it evaluated, and which matched: `requiresTools -> primary`, `accuracySensitive -> overflow`, `promptChars > 15000 -> overflow`, `routine -> local`, workspace `preferLocal` / `requireZdr`, `budgetThresholdExceeded -> auto-downgrade`, the budget alert threshold, and a local AI that is unavailable
  - the selected `(tier, provider, model)` and the ordered fallback chain, with each tier marked selected, standby, blocked or excluded
  - the cost estimate: `estimatedCostUsd` vs `cloudBaselineCostUsd`, plus `estimatedSavingsUsd` and the savings percentage
  - the privacy / ZDR posture (`local-only`, `zdr-enforced`, `zdr-off` or `primary-cloud`)
  - Markdown and JSON formatters. The output has no timestamps, so the same input always gives the same output. Every string is scrubbed of API-key-shaped values, and workspace policy notes are never included.
- **Inputs:** `taskType` (auto, routine, long_context, deep_review, interactive_coding or an alias), `promptChars` (0–2,000,000), `expectedOutputTokens` (0–200,000), `workspace` (up to 128 printable characters), `accuracySensitive`, `requiresTools`, and an optional `simulatedSpendUsd` (0–1,000,000) that adds hypothetical Tier 2 spend so you can see the budget caps and auto-downgrade trigger. `requiresTools` combined with a non-coding task type is a conflict and is rejected.
- **CLI:** `agentrelay explain [--task <type>] [--chars N] [--out-tokens N] [--workspace <w>] [--accuracy-sensitive] [--requires-tools] [--simulated-spend <usd>] [--json | --markdown] [--out file]`. Markdown is the default. An invalid, unknown or conflicting flag exits with code 1.
- **REST:** read-only `GET /api/explain?task=&chars=&outTokens=&workspace=&accuracySensitive=&requiresTools=&simulatedSpendUsd=`. The booleans accept `0|1|true|false`. An out-of-range, malformed, repeated, unknown or conflicting parameter returns `400`. The route sits behind the dashboard password and the loopback Host check, and responses are `nosniff` / `no-store`.
- **Routing Decision Explainer dashboard card** (`#v190ExplainSection`). It has task type, prompt size, output tokens, workspace and extra-spend controls, plus accuracy-sensitive and requires-tools checkboxes and an **Explain** button. It shows the selected tier and model, the policy and privacy pills, cost tiles against the cloud baseline, the matched triggers, the fallback chain and the full step-by-step trace. Everything is wired with `addEventListener` inside the nonce'd `#v190ExplainPanelScript`. The card adds no `<form>`, `style=` or `on*=` attributes, and HTML-escapes every value it renders.
- New `test/explain.test.mjs` (44 tests) covers input and query bounds, every routing tier and trigger, workspace overrides (preferLocal, requireZdr exclusion, a $0 cap), budget pause vs auto-downgrade, exact cost math, parity with the live simulator, privacy posture, determinism, secret scrubbing, read-only / zero-network behaviour, the CLI, the API's bounds, auth and Host checks, the card in a `vm` sandbox, and a headless `google-chrome` run that requires zero third-party requests, zero console errors, zero CSP violations, zero 404 responses and no executed XSS.

## What's new in v1.8.0

A security release with **zero runtime dependencies** that keeps every v1.0.2–v1.7.0 protection: the strict per-request CSP nonce, zero inline HTML handlers, the zero-404 favicon, the localhost Host / Origin / `Sec-Fetch-Site` / `Content-Type` CSRF guards, SSRF guards, masked webhook URLs and formula-safe CSV.

- **Security & routing policy posture audit** (`src/audit.mjs`). A read-only, deterministic check of your configuration against a **10-check rubric**. It makes no network calls and writes nothing:
  1. Dashboard authentication (password set vs open localhost)
  2. Host header / DNS-rebinding protection (loopback bind)
  3. Free local Tier 1 offload configured and in use
  4. Zero Data Retention on the overflow tier (no `data_collection: "allow"` overrides, no workspaces that relax ZDR)
  5. Budget guardrails (non-zero daily and monthly caps, daily ≤ monthly, alert threshold 1–99%, auto-downgrade to local ON)
  6. Failover redundancy (an online overflow tier behind Tier 1)
  7. Alert webhook SSRF / HTTPS posture (no plaintext remote `http://`, private / link-local / metadata IPs or embedded credentials)
  8. Workspace policy coverage (every active ledger workspace has an explicit policy)
  9. Secret hygiene: API-key-shaped strings (OpenRouter, Anthropic, OpenAI, GitHub, Slack, Google, AWS, bearer tokens) or credential URL parameters in workspace names and notes, AI metadata, endpoint URLs or the webhook URL. Findings name only the field and the key type, and never print the secret's characters.
  10. Recent error / fallback resilience (error rate ≥ 10% over the window fails)
- **Scoring:** PASS = 10, WARN = 5, FAIL = 0 points, for a **0–100 posture score** and a letter grade (A ≥ 90, B ≥ 80, C ≥ 70, D ≥ 60, F below 60), plus `PASS` / `WARN` / `FAIL` counts and remediation steps for every check that isn't a PASS.
- **CLI:** `agentrelay audit [--days 7] [--host <h>] [--json | --markdown | --csv] [--out file] [--strict]`. Markdown is the default output and the CSV is formula-safe. `--strict` exits with code **2** when any check fails, which makes it useful in CI. A bad, unknown or conflicting flag exits with code 1. Dashboard auth is read from `AGENTRELAY_PASSWORD`, which is never printed.
- **REST:** read-only `GET /api/audit?days=7` returns the JSON report. `days` must be 1–90. An invalid, repeated or unknown parameter returns `400`. The route sits behind the dashboard password and the loopback Host check, and it reports the server's real auth and bind posture.
- **Security & Policy Posture Audit dashboard card** (`#v180AuditSection`). It shows a grade badge, the score, PASS / WARN / FAIL counters and a check table with remediation. It also has a telemetry window picker (1 / 7 / 14 / 30 / 90 days) and a **Refresh** button. Both are wired with `addEventListener` inside the nonce'd `#v180AuditPanelScript`. The card adds no `<form>`, no `style=` and no `on*=` attributes, and HTML-escapes every value it renders.
- New `test/audit.test.mjs` (42 tests) covers a hardened config scoring A / 100 and a misconfigured one scoring F / 0, every check's PASS / WARN / FAIL boundaries, secret-leak detection that never echoes secret characters (JSON, Markdown, CSV, HTTP and the rendered card), formula-safe CSV, the CLI including `--strict` exit code 2, the API's bounds, auth and Host checks, and a headless Chrome run that requires zero console errors, zero CSP violations, zero 404 responses and no executed XSS.

## What's new in v1.7.0

A monitoring release with **zero runtime dependencies** that keeps every v1.0.2–v1.6.0 protection: the strict per-request CSP nonce, zero inline HTML handlers, the zero-404 favicon, the localhost Host / Origin / `Sec-Fetch-Site` / `Content-Type` CSRF guards, SSRF guards, masked webhook URLs and formula-safe CSV.

- **Daily spend digest** (`src/digest.mjs`). It rolls the savings ledger up by **UTC calendar day** over a lookback (default the last 14 days, 2–90, optionally one workspace). Each day has `requests`, `localRequests`, `paidRequests`, `errorCount`, `fallbackCount`, `actualCostUsd`, `cloudBaselineUsd`, `savingsUsd` and `avgLatencyMs`. A period-over-period block compares the recent half of the window with the earlier half on per-day averages.
- **Anomaly detector.** It compares the latest active day with the earlier active days in the window. Days with no requests are left out of that baseline, so light usage doesn't trigger false alarms:
  - `SPEND_SPIKE`: cost ≥ 2.0× the trailing daily mean and at least $0.05 above it
  - `ERROR_RATE_SPIKE`: error rate ≥ 10% with at least 2 errors
  - `LOCAL_OFFLOAD_DROP`: free local Tier 1 share down ≥ 20 percentage points, with at least 5 requests
  - `LATENCY_SPIKE`: average latency ≥ 2.0× the trailing mean, with at least 3 latency samples
  - The result is an overall **health status** (`HEALTHY`, `WATCH` or `ALERT`) and the top 3 recommendations.
- **CLI:** `agentrelay digest [--days 14] [--workspace <w>] [--json | --markdown | --csv] [--out file]`. Markdown is the default output. The CSV neutralizes text cells that start with `=`, `+`, `-`, `@`, TAB or CR and leaves numbers bare. A bad, unknown or conflicting flag exits with code 1.
- **REST:** read-only `GET /api/digest?days=14&workspace=` returns the JSON digest. `days` must be 2–90 and `workspace` up to 128 printable characters. An out-of-range, malformed, repeated or unknown parameter returns `400`. The route sits behind the dashboard password and the loopback Host check.
- **Daily Spend Digest & Anomalies dashboard card** (`#v170DigestSection`). It has lookback (7 / 14 / 30 / 90 days) and workspace pickers and a **Refresh** button. It shows a health badge, anomaly pills, a KPI strip, the top-3 recommendations and a newest-first daily trend table. Every control is wired with `addEventListener` inside the nonce'd `#v170DigestPanelScript`. The card adds no `<form>` and no `on*=` attributes, and HTML-escapes every value it renders.
- New `test/digest.test.mjs` (44 tests) covers the rollup math, the empty and single-day ledgers, all four anomaly triggers at their exact boundaries and just past them, multi-workspace isolation, formula-safe CSV, the CLI, the API's bounds, auth and Host checks, and the card's escaping and wiring. It ends with a headless Chrome run that requires zero console errors, zero CSP violations, zero 404 responses and no executed XSS.

## What's new in v1.6.0

A comparison release with **zero runtime dependencies** that keeps every v1.0.2–v1.5.0 protection: the strict per-request CSP nonce, zero inline HTML handlers, the zero-404 favicon, the localhost Host / Origin / `Sec-Fetch-Site` / `Content-Type` CSRF guards, SSRF guards, masked webhook URLs and formula-safe CSV.

- **Model cost & latency matrix** (`src/compare.mjs`). It reads the savings ledger for a lookback (default the last 30 days, optionally one workspace) and puts every **tier / provider / model** side by side:
  - `requests`, `successRatePct`, `errorCount`, `fallbackCount`
  - `totalInputTokens`, `totalOutputTokens`, `totalCostUsd`, `avgCostPerReqUsd`, `costPer1MTokensUsd`
  - `p50LatencyMs`, `p95LatencyMs` and `avgLatencyMs`. Percentiles use the deterministic **nearest-rank** method (sort ascending, take rank ⌈p/100 × n⌉) over requests that recorded a latency.
- **What-if replay.** What would the same requests have cost if every one of them had gone to the primary cloud baseline (as logged), to each tier at your configured $/1M rates (free local Tier 1 = $0), or to each observed model at its blended $/1M rate? Each scenario shows `replayCostUsd`, `savingsUsd` (replay − actual) and `savingsPct` (always between −100 and +100), and the cheapest scenario is flagged.
- **New ledger fields.** `model`, `latencyMs`, `status` (`ok` / `error`) and `fallback` can be logged with `POST /api/ledger`, the `relay_log_savings` MCP tool and `hub.logSavings()`. `agentrelay complete` / `runRoutineCompletion()` now record the model, the measured latency and the fallback flag automatically. Existing databases are migrated in place; older rows show up as model `unknown` with no latency.
- **CLI:** `agentrelay compare [--days 30] [--workspace <w>] [--sort cost|requests|p95|savings] [--json | --markdown | --csv] [--out file]`. Markdown is the default output. The CSV neutralizes cells that start with `=`, `+`, `-`, `@`, TAB or CR.
- **REST:** read-only `GET /api/compare?days=&workspace=&sort=` returns the JSON matrix. `days` must be 1–365, `workspace` up to 128 printable characters and `sort` one of `cost`, `requests`, `p95`, `savings`. An out-of-range, malformed, repeated or unknown parameter returns `400`. The route sits behind the dashboard password and the loopback Host check.
- **Model Cost & Latency Matrix dashboard card** (`#v160CompareSection`). It has lookback (7 / 30 / 90 / 365 days), workspace and sort pickers, **sortable column headers** (Requests, Cost, p95, Savings) and a **Refresh** button. It shows a KPI strip (requests, actual cost, success rate, p95 latency, savings vs cloud, cheapest replay), the matrix and the what-if replay table. Every control is wired with `addEventListener` inside the nonce'd `#v160ComparePanelScript`; the card adds no `<form>` and no `on*=` attributes, and HTML-escapes every value it renders.
- New `test/compare.test.mjs` (39 tests) covers the percentile math, the empty ledger, per-row and total metrics, grouping, determinism, window and workspace filtering, every sort, the what-if replay math, option and query bounds, the new ledger fields and in-place migration, the hub and raw-SQLite sources, the Markdown / JSON / formula-safe CSV renderers, the CLI, the API's bounds, auth and Host checks, and the card's markup, CSP compliance, escaping and wiring. It ends with a headless Chrome run that clicks the sort headers and changes every control, and requires zero console errors, zero CSP violations and zero 404 responses.

## What's new in v1.5.0

A forecasting release with **zero runtime dependencies** that keeps every v1.0.2–v1.4.0 protection: the strict per-request CSP nonce, zero inline HTML handlers, the zero-404 favicon, the localhost Host / Origin / `Sec-Fetch-Site` / `Content-Type` CSRF guards, masked webhook URLs and formula-safe CSV.

- **Quota pace & burn-rate forecaster** (`src/pace.mjs`). It reads the savings ledger for a lookback window (default the last 7 days) and works out:
  - spend velocity in `$/hr`, `tokens/hr` and `requests/hr`, comparing the lookback average with the last 5 hours. The forecast uses the higher of the two, so a burst is assumed to keep going.
  - projected spend for the next `5h`, `24h`, `7d` and `30d`
  - for an optional budget over a rolling window (default 24 hours): spend so far, projected spend, the remaining budget, and `runwayHours`, the hours until the budget runs out. Runway is unlimited when everything runs on free local Tier 1.
  - the tier mix: free local Tier 1 vs. low-cost overflow Tier 2 vs. primary cloud Tier 3, by requests and by spend
  - a status: `UNDER_PACE`, `ON_PACE`, `ACCELERATING` (the last 5 hours run at 1.5× the average or more, with at least 3 requests) or `PROJECTED_BREACH`
  - **local-offload savings**: the dollars saved compared with running every call on the primary cloud tier, a savings multiplier (baseline ÷ actual), and what-if scenarios that move **+10% / +25%** more calls from the paid tiers to free local Tier 1. Each scenario shows the new burn rate, the runway, the **extra runway gained** and the 30-day savings.
- **CLI:** `agentrelay pace [--days 7 | --hours N] [--window-hours 24] [--budget-usd N] [--workspace <w>] [--json | --markdown | --csv] [--out file]`. Markdown is the default output. The CSV is formula-safe.
- **REST:** read-only `GET /api/pace?days=&hours=&windowHours=&budgetUsd=&workspace=` returns the JSON forecast. Every parameter is bounded: `days` 1–90, `hours` 1–2160, `windowHours` 1–720, `budgetUsd` 0–1,000,000, and `workspace` up to 128 printable characters. A parameter that is out of range, malformed or repeated returns `400`. The route sits behind the dashboard password and the loopback Host check.
- **Quota Pace & Runway dashboard card** (`#v150PaceSection`). It has lookback (1 / 7 / 30 days), budget window (5h / 24h / 7d / 30d), budget and workspace pickers and a **Refresh** button. It shows a KPI strip (status, burn rate, projected window spend, runway, free local share, savings multiplier), a projections table and the +10% / +25% shift-to-local table. Every control is wired with `addEventListener` inside the nonce'd `#v150PacePanelScript`. The card adds no `<form>` and no `on*=` attributes, and HTML-escapes every value it renders.
- New `test/pace.test.mjs` (36 tests) covers the forecaster math (empty ledger, steady and bursty traffic, the noise guard, projected and actual breaches, $0 local-only runway, the tier mix, the savings multiplier, shift scenarios, multi-workspace filtering and determinism), the hub and raw-SQLite sources, the Markdown / JSON / CSV renderers, the CLI, the API's bounds, auth and Host checks, and the card's markup, CSP compliance, escaping and wiring. It ends with a headless Chrome run that requires zero console errors, zero CSP violations and zero 404 responses.

## What's new in v1.4.0

A dashboard release with **zero runtime dependencies** that keeps every v1.0.2–v1.3.0 protection: the strict per-request CSP nonce, zero inline HTML handlers, the zero-404 favicon, the localhost Host / Origin / `Sec-Fetch-Site` / `Content-Type` CSRF guards, and masked webhook URLs.

- **Executive Savings Report card** (`#v140ReportSection`). It calls `GET /api/report?days=N` and shows:
  - a KPI strip: Total Routed, Free Local (Tier 1) %, Paid Overflow Spend, Net Saved, Cost Reduction %, and a Budget Health badge (`OK` / `WARNING` / `EXCEEDED`)
  - a per-workspace breakdown (Workspace, Routed, Spend, Net Saved), sorted by net saved. Every value is HTML-escaped, so a workspace named `<img src=x onerror=alert(1)>` shows up as plain text.
- **7 / 30 / 90-day window selector**, a **Refresh** button, and a one-click **Download CSV** link. The link always points at `/api/report/export.csv?days=N` for the selected window, so the browser downloads the formula-safe CSV from v1.3.0.
- Every new control goes through the delegated `data-action` / `data-change-action` listeners. The card adds no `<form>` (the dashboard still has exactly 12 delegated forms) and there are still zero `on*=` attributes in `src/ui/index.html`.
- New `test/v140-report-dashboard.test.mjs` checks the card markup, wiring and escaping, then drives the card in headless Chrome: it switches 7 / 30 / 90-day windows, refreshes, and downloads the CSV, and requires zero console errors, zero CSP violations and zero 404 responses.

## What's new in v1.3.0

A reporting release with **zero runtime dependencies** that keeps every v1.0.2–v1.2.0 protection: the strict per-request CSP nonce, zero inline HTML handlers, the localhost Host / Origin / `Sec-Fetch-Site` / `Content-Type` CSRF guards, and masked webhook URLs.

- **Executive multi-workspace savings report** (`src/report.mjs`). `buildExecutiveReport(hub, { days })` summarizes the last 1–365 days (default 30):
  - total tasks routed and the Tier 1 (free local) / Tier 2 (low-cost overflow) / Tier 3 (cloud) share
  - paid overflow USD, estimated cloud baseline USD, net USD saved, and cost reduction %
  - budget health (`ok` / `warning` / `exceeded`) and the active alert webhook, masked as `https://host/***`
  - a per-workspace breakdown sorted by net USD saved, highest first

  Net saved = cloud baseline − actual spend. The report core (`computeExecutiveReport()`) is pure and deterministic.
- **Three formats:** a Markdown summary (`formatReportText()`), structured JSON, and a formula-safe RFC 4180 CSV (`formatReportCsv()`, built on `src/csv.mjs`). Workspace names that start with `=`, `+`, `-` or `@` are neutralized in the CSV.
  - CLI: `agentrelay report --format text|json|csv [--days 30] [--out file]`. Without `--format`, `agentrelay report` still prints the v0.6.0 per-tier report.
  - MCP: the `get_executive_report` tool (`days` must be an integer from 1 to 365; `format` is `json`, `text` or `csv`).
  - REST: `GET /api/report?days=30` (JSON) and `GET /api/report/export.csv?days=30` (`Content-Disposition: attachment`). Both send `X-Content-Type-Options: nosniff`, sit behind the password and loopback Host checks, and return `400` for an out-of-range `days`.
- **No more `/favicon.ico` 404.** `GET /favicon.ico` now serves a small static SVG (`image/svg+xml`, `nosniff`, `Cache-Control: public, max-age=86400`). The headless Chrome tests no longer make an exception for the favicon: they require zero network errors, zero console errors and zero CSP violations.

## What's new in v1.2.0

A dashboard release with **zero runtime dependencies** that keeps every v1.0.2–v1.1.0 protection: the strict per-request CSP nonce, zero inline HTML handlers, the localhost Host / Origin / `Sec-Fetch-Site` / `Content-Type` CSRF guards, and masked webhook URLs.

- **Failover Chain Self-Test card** — one click calls `GET /api/failover/verify` and shows `passed / total`, a PASS / FAIL badge for each of the 7 built-in scenarios, the expected vs. actual tier, and any failed checks with their expected and actual values. All output is HTML-escaped.
- **Budget Alert Webhook card** — reads `GET /api/alerts/webhook` and shows only the server-masked URL (`https://host/***`). It has an enable toggle, `warning` / `exceeded` event checkboxes, a cooldown in minutes, and Save / Clear buttons that call `POST /api/alerts/webhook` with `Content-Type: application/json`. Leaving the URL field blank keeps the saved URL, and a typed URL is removed from the page as soon as it is saved.
- Every new control goes through the delegated `data-action` / `data-change-action` listeners. There are still zero `on*=` attributes in `src/ui/index.html`.
- New `test/v120-dashboard-failover-alerts.test.mjs` checks the new cards and their escaping, then drives them in headless Chrome: it clicks the self-test button, then saves and clears a masked webhook, and requires zero console errors and zero CSP violations.

## What's new in v1.1.0

A feature release with **zero runtime dependencies** that keeps every v1.0.2 protection: the strict per-request CSP nonce, zero inline HTML handlers, the localhost Host / Origin / `Sec-Fetch-Site` / `Content-Type` CSRF guards, the SSRF local-URL guard, Zero Data Retention and secret-free snapshots.

- **Multi-tier failover chain verifier** — `verifyFailoverChain()` (in `src/failover.mjs`) proves the 3-tier cascade works, offline and deterministically. It drives the real `runRoutineCompletion()` path (single cold-start wake-up + ZDR guard) against an in-memory mock `fetch` on reserved `.invalid` hosts, and the real router through the simulator. It makes zero network calls and zero database writes. Built-in scenarios:
  - Tier 1 local healthy
  - Tier 1 cold-start HTTP 400 → exactly one wake-up, one retry, recovered locally
  - Tier 1 down → Tier 2 overflow with `provider.data_collection = "deny"`
  - Tier 2 monthly budget exceeded + `autoDowngradeToLocal` → Tier 1 (and → Tier 3 when auto-downgrade is off)
  - Tier 2 down → hand-off to Tier 3 primary cloud
  - Interactive coding always Tier 3

  It returns `{ ok, passed, failed, total, scenarios[] }` with per-check expected/actual values and a mock call trace. Use it from the CLI (`agentrelay verify-failover [--json]`, exit 2 on failure, never opens the database), MCP (`verify_failover_chain`) or REST (`GET /api/failover/verify`, behind auth when a password is set).
- **SSRF-safe budget alert webhooks** — `src/alerts.mjs` stores an optional webhook (`enabled`, `url`, `events: ['warning', 'exceeded']`, `cooldownMinutes`) in SQLite and posts a small, secret-free JSON payload when the Tier 2 budget hits the alert threshold or the cap. `validateAlertWebhookUrl()` requires `https://` (plain `http://` only for `127.0.0.1` / `localhost` testing) and blocks cloud metadata (`169.254.169.254`, all of `169.254.0.0/16`, `metadata.google.internal`), `0.0.0.0/8`, IPv6 link-local `fe80::/10` (including IPv4-mapped forms) and embedded `user:pass@` credentials. At send time the host is resolved again and re-checked; requests use `redirect: 'error'` and `AbortSignal.timeout(5000)`.
  - The stored URL is treated as a secret: `GET /api/alerts/webhook`, `get_alert_status`, `agentrelay alerts` and the activity log only show `https://host/***`. Snapshots carry only `urlConfigured: true`, `/api/health` never includes it, and error messages never echo the URL or raw fetch errors.
  - Configure it with `POST /api/alerts/webhook` (behind auth and the CSRF / Host / Content-Type guards), the `configure_alert_webhook` MCP tool, or `agentrelay alerts set --url https://… --enable`.
- New `test/v110-failover-alerts.test.mjs` covers every failover scenario, zero network / DB mutation, SSRF rejections, URL redaction, CSRF and auth on the new routes, the dispatcher (cooldown, redirects, HTTP errors, DNS rebinding), MCP tools, the CLI, and the preserved CSP nonce / zero-inline-handler hardening.

## What's new in v1.0.2

A security-hardening patch with no behaviour changes. The dashboard `Content-Security-Policy` no longer allows `'unsafe-inline'` scripts. Each `GET /` now gets a fresh 128-bit cryptographic nonce (`crypto.randomBytes(16)`, base64), and the server adds `nonce="…"` to every `<script>` tag as it serves the page. The CSP becomes `script-src 'nonce-<nonce>' 'self' https://unpkg.com` (unpkg is only for the popover polyfill). An injected `<script>` without the current nonce will not run, even if it gets into the page. `src/ui/index.html` on disk stays readable and nonce-free. The HTML response is sent with `Cache-Control: no-store`, so a nonce is never cached or reused. Inline CSS still works (`style-src 'self' 'unsafe-inline'`). There are still **zero runtime dependencies**.

- New `test/v102-strict-csp-nonce.test.mjs` checks that nonces differ between requests and are at least 16 bytes. It checks that `script-src` has the nonce and no `'unsafe-inline'`, that every `<script>` tag carries the matching nonce, and that the response has `no-store`. It also loads the dashboard in headless Chrome, when Chrome is installed, and checks that there are zero CSP violations.

## What's new in v1.0.1

A security-hardening patch with no behaviour changes. The dashboard (`src/ui/index.html`) now has **zero inline HTML event-handler attributes** — every `onclick` / `onchange` / `oninput` / `onsubmit` is gone. All 88 remaining static handlers (modal open/close, form submits, mode switching, copy buttons, setup wizard, usage presets and slider, import picker, local-AI provider select) now use `data-action` / `data-change-action` / `data-input-action` / `data-submit-action` attributes. A single set of delegated lookup tables (`CLICK_ACTIONS`, `CHANGE_ACTIONS`, `INPUT_ACTIONS`, `SUBMIT_ACTIONS`) in the main script handles them. This prepares the way for dropping `'unsafe-inline'` from the dashboard CSP later. There are still **zero runtime dependencies**, and every v1.0.0 CLI command, REST route, MCP tool and keyboard shortcut works as before.

- New `test/v101-csp-handlers.test.mjs` is a whole-file regression guard. It fails if any `on*=` attribute appears anywhere in `index.html`, or if any `data-*-action` in the HTML (static or rendered from a template) has no matching handler, which catches dead buttons and typos. It also checks that every `<script>` block parses with `vm.Script`.

## What's new in v1.0.0

The first production release. It adds a routing policy simulator and checksummed, secret-free config snapshots, and starts a [`CHANGELOG.md`](CHANGELOG.md). AgentRelay still has **zero runtime dependencies** (only Node.js built-ins). All v0.7.1–v0.9.0 protections are kept: no inline `onclick` / `onchange`, localhost Host / Origin / `Sec-Fetch-Site` / `Content-Type` CSRF guards, the SSRF local-URL guard, Zero Data Retention, and the budget and CSV protections. Every v0.9.x CLI command, REST route, MCP tool and database keeps working.

- **Routing policy simulator** — `hub.simulateRouting()` (in `src/simulator.mjs`) is a dry run of the real router for a task that doesn't exist yet. You describe it with `workspace`, `taskType` (`bulk` / `review` / `coding`, a router type such as `long_context`, or `auto`), `inputChars`, `estimatedOutputTokens` and `localHealthy`. It returns:
  - the tier it would use (`tierNumber` 1 / 2 / 3) and the `model` / `agentId`
  - the ZDR decision (`provider.data_collection` `deny` / `allow` and where that came from)
  - any workspace override that applies
  - the budget state, including whether auto-downgrade to local would kick in
  - estimated cost against the Tier 3 cloud baseline, savings in USD and %
  - `rulesTriggered[]` and plain-English `reasons[]`

  It uses the same `recommendTier()` decision function as live routing, but only reads data. It never runs `sweepExpired()`, adds ledger rows, saves settings, logs events or makes network calls. If no AI is registered for a tier, it assumes a default for that tier: local `qwen3.5-9b`, overflow `qwen/qwen4-35b-a3b` (`deepseek/deepseek-v3.2` for reviews), cloud primary. These assumed AIs are flagged `hypotheticalAgent: true`.
- **Checksummed, secret-free config snapshots** — `src/snapshot.mjs` exports and checks a `schemaVersion: 1` snapshot containing the ZDR policy, the cold-start wake-up policy, budget caps / threshold / `autoDowngradeToLocal`, routing rules, workspace policies, and custom local AI endpoints. Endpoints are checked with `isAllowedLocalUrl()`, and public URLs are skipped.
  - **Integrity:** `integrity.digest` is a SHA-256 hash (`crypto.createHash('sha256')`) of the snapshot's canonical JSON (keys sorted recursively). Verify compares it in constant time, so any edit is detected.
  - **Secrets:** API keys, passwords, bearer tokens and URL credentials are removed on export. If a snapshot contains any of them, it is **rejected** on verify / restore.
  - **Restore:** restore verifies the snapshot first, then applies it through the existing atomic `importConfig()` transaction. A snapshot with a bad digest, a secret, a non-local endpoint (SSRF) or an invalid value changes nothing.
- **CLI** — `agentrelay simulate [--workspace W] [--type bulk|review|coding] [--chars N] [--output-tokens N] [--local-down] [--json]` and `agentrelay snapshot export [--out file.json]` / `snapshot verify <file>` / `snapshot restore <file> [--dry-run]`. Verify and restore exit with code `2` if the snapshot is invalid. Exported files are written with mode `0600`.
- **MCP tools** — `simulate_routing` and `verify_config_snapshot`. Both use strict schemas and are read-only. A snapshot that fails verification returns `isError: true`.
- **REST** — `POST /api/route/simulate`, `GET /api/snapshot/export[?download=1]` and `POST /api/snapshot/verify` (send the snapshot itself, or `{ "snapshot": … }`). All three require a password if one is set. The POST routes go through the same localhost Host / Origin / `Sec-Fetch-Site` / `Content-Type: application/json` CSRF guards as every other write.
- **Dashboard card: Routing simulator** — Pick a task type, size, workspace and local-AI health to see the tier, model, ZDR rule, workspace rule, budget, cost, savings and reasons. It uses only delegated `data-action` / `data-change-action` listeners, and every value is HTML-escaped.
- **Tests** — The new `test/v100-release.test.mjs` brings the suite past 100 tests.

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
```

> AgentRelay is **not yet published to the npm registry**, so a bare `npx agentrelay` will not work yet. Use the `github:` form above or a local clone.

Or from a local clone:

```bash
node bin/agentrelay.mjs --demo everyday
```

Want a double-click Desktop icon so you never need a terminal again? Click **Desktop launcher** in the footer, **Save Desktop shortcut** inside **Setup AIs**, or run:

```bash
node bin/agentrelay.mjs shortcut
```

---

### At-a-glance screen

Open `http://127.0.0.1:4310/simple` for a plain-language view: one line that says whether anything needs you, each AI helper's leftover usage, and a short to-do list where you can add tasks and hand them out. The full dashboard is one click away.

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
- `simulate_routing` — Dry-run routing for a hypothetical task: tier, model, ZDR, workspace override, budget/auto-downgrade, cost vs cloud, and `reasons[]`; never writes anything (v1.0.0).
- `verify_config_snapshot` — Verify a v1 config snapshot's SHA-256 digest, secret-free content, SSRF-safe local endpoints and settings; read-only (v1.0.0).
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

# v1.0.0: dry-run the router (writes nothing) and checksummed, secret-free config snapshots
agentrelay simulate --workspace client-a --type review --chars 40000
agentrelay simulate --type bulk --local-down --json
agentrelay snapshot export --out agentrelay-snapshot.json
agentrelay snapshot verify agentrelay-snapshot.json
agentrelay snapshot restore agentrelay-snapshot.json --dry-run

# v1.5.0: quota pace & burn-rate forecast (runway, projections, tier mix, +10% / +25% local-offload what-ifs)
agentrelay pace --budget-usd 5 --window-hours 24
agentrelay pace --days 30 --workspace client-a --json

# v1.7.0: daily spend digest & anomaly detector (HEALTHY / WATCH / ALERT, spikes, top-3 recommendations)
agentrelay digest --days 14
agentrelay digest --workspace client-a --csv --out digest.csv

# v1.8.0: security & routing policy posture audit (10 checks, 0-100 score, A-F grade; --strict exits 2 on any FAIL)
agentrelay audit
agentrelay audit --days 30 --json --strict

# v1.6.0: model cost & latency matrix (p50 / p95, success rate, $/1M tokens, what-if replay savings)
agentrelay compare --days 30 --sort p95
agentrelay compare --workspace client-a --csv --out compare.csv

# v3.7.0: 5-pillar C-Suite AI FinOps Executive Board Pack
# (Chargeback & Spend, Pricing-Shock Resilience, Prompt-Cache Efficiency, SLO & Pareto Frontier,
#  Vendor Lock-In & HHI -> 0-100 Composite Maturity Score; --strict exits 2 on EXECUTIVE_ATTENTION)
agentrelay exec-brief --days 30
agentrelay exec-brief --profile multi-provider --monthly-budget 500 --markdown
agentrelay exec-brief --days 30 --html board-pack.html
agentrelay exec-brief --days 30 --json --strict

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
| `GET /api/report?days=30`, `GET /api/report/export.csv?days=30` | Executive multi-workspace savings report as JSON or a formula-safe CSV download; `days` 1–365 (v1.3.0) |
| `GET /api/pace?days=7&windowHours=24&budgetUsd=&workspace=` | Quota pace & burn-rate forecast: $/hr, tokens/hr, requests/hr, 5h / 24h / 7d / 30d projections, runway, tier mix, local-offload savings and +10% / +25% shift scenarios; bounded params, `400` if invalid (v1.5.0) |
| `GET /api/digest?days=14&workspace=` | Daily spend digest per UTC day with `SPEND_SPIKE` / `ERROR_RATE_SPIKE` / `LOCAL_OFFLOAD_DROP` / `LATENCY_SPIKE` flags, `HEALTHY` / `WATCH` / `ALERT` health, period-over-period deltas and top-3 recommendations; `days` 2–90; `400` if a param is invalid, repeated or unknown (v1.7.0) |
| `GET /api/audit?days=7` | Security & routing policy posture audit: 10 PASS / WARN / FAIL checks (auth, Host guard, local Tier 1, ZDR, budget, failover, webhook SSRF, workspace policy coverage, secret hygiene, error rate), 0–100 score, A–F grade and remediation; secrets never echoed; `days` 1–90; `400` if a param is invalid, repeated or unknown (v1.8.0) |
| `GET /api/compare?days=30&workspace=&sort=cost` | Model cost & latency matrix per tier / provider / model: requests, success rate, errors, fallbacks, tokens, cost, $/request, $/1M tokens, p50 / p95 / avg latency and what-if replay savings; `days` 1–365, `sort` `cost` / `requests` / `p95` / `savings`; `400` if a param is invalid, repeated or unknown (v1.6.0) |
| `GET /api/workspaces/policies`, `GET /api/workspaces/report?workspace=` | Per-workspace policies and month-to-date spend / tier split / limit report (v0.9.0) |
| `POST /api/workspaces/policy` | Set or reset a workspace's `preferLocal`, `requireZdr`, `monthlyCapUsd` and `notes` (v0.9.0) |
| `GET /api/doctor` | Read-only diagnostics; details hidden unless logged in (v0.9.0) |
| `POST /api/route/simulate` | Routing policy simulator: dry-run tier / model / ZDR / workspace / budget decision with cost vs cloud and `reasons[]`; never writes (v1.0.0) |
| `GET /api/snapshot/export[?download=1]` | Secret-free, SHA-256 checksummed `schemaVersion: 1` config snapshot (v1.0.0) |
| `POST /api/snapshot/verify` | Verify a snapshot's digest, secrets, SSRF-safe endpoints and settings; read-only, `400` if invalid (v1.0.0) |

---

## License

[MIT](LICENSE)
