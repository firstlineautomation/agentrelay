# Changelog

All notable changes to AgentRelay. This project follows [Semantic Versioning](https://semver.org/). Every release has **zero runtime dependencies** (Node.js 22.13+ built-ins only) and stays backwards compatible with existing CLI commands, REST routes, MCP tools and SQLite databases.

## [3.7.0] — 2026-12-29 — Unified C-Suite AI FinOps Executive Board Pack (`agentrelay exec-brief`, `GET /api/exec-brief`), 5-Pillar SVG Scorecard & Radar HTML Report, and Executive Board Pack Dashboard Card

### Added
- **Unified C-Suite AI FinOps Executive Board Pack** (`src/exec-brief.mjs`). Pure, zero-dependency, read-only executive FinOps engine (`computeExecBrief()`, `buildExecBriefReport()`, `buildExecBriefHtmlReport()`, `generateSyntheticExecBriefRows()`, `sanitizeExecBriefCsvCell()`, `normalizeExecBriefOptions()`, `parseExecBriefQuery()`) synthesizing all 5 core deterministic FinOps engines (`chargeback`, `pricing-shock`, `cache-audit`, `slo`, `vendor-risk`) from ONE single read-only SQLite ledger snapshot (`{ readOnly: true }` + `PRAGMA query_only = ON`, bounded `<= 250,000` rows, auto-detecting all optional telemetry columns + `budget` & `privacy` settings; with full `hub.getLedgerExecBriefRows()` HTTP parity) OR deterministic synthetic profiles (`multi-provider`, `enterprise-risk`, `optimized`):
  - **5-Pillar Composite Maturity Score (`0–100`) & Executive Posture:** unifies Chargeback & Spend, Pricing-Shock Resilience, Prompt-Cache Efficiency, SLO & Pareto Frontier, and Vendor Lock-In & HHI into ONE `compositeMaturityScore` (`0–100`) and `executivePosture` (`BOARD_READY` / `ACTION_RECOMMENDED` / `EXECUTIVE_ATTENTION`).
  - **Conservatively Deduplicated Monthly Savings (Exact BigInt Safe-Cent Math):** deduplicates overlapping prompt-cache and Pareto-frontier savings conservatively with exact penny invariants (`projectedMonthlyOptimizedCents + deduplicatedMonthlyReclaimableCents === projectedMonthlySpendCents`, `deduplicatedMonthlyReclaimableCents + overlapDiscountCents === grossMonthlyOpportunityCents`, `reconciliationOk: true`), projects annualized savings, and produces a **Top-5 Prioritized Executive Action Plan** ranked by priority, dollar impact, and risk severity.
  - **Renderers:** `formatExecBriefText()`, `formatExecBriefJson()` (`cleanWhitespaceSafe` replacer), `formatExecBriefMarkdown()` (pre-escape `scheme://`/`mailto:`/`xmpp:`/email/`www.` defang + `\` -> `\\` before `|` -> `\|` in `safeMdCode`), `formatExecBriefCsv()` (OWASP formula-injection & bidi safe via `src/csv.mjs`), and **Standalone Airgapped Dark-Mode Executive SVG HTML Board Pack** `formatExecBriefHtml()` with exact SHA-256 `<meta>` CSP (`default-src 'none'; script-src 'none'; ...`), inline SVG **5-Pillar Health Scorecard Bar + Pentagon Maturity Radar Chart** (`#execBriefChart`) with strictly bounded finite coordinates, zero scripts/forms/inline styles/external URLs, and `escExecBriefHtml()`.
- CLI `agentrelay exec-brief [--days 30 | --window 30d] [--since <iso>] [--until <iso>] [--workspace <w>] [--profile ledger|multi-provider|enterprise-risk|optimized] [--monthly-budget <usd>] [--format text|json|md|csv|html | --text|--json|--csv|--markdown] [--html <path>|--out <path>] [--strict] [--db <path>]`. Dispatched BEFORE `createHub()` via `resolveDbPathNoCreate()` + `{ readOnly: true }` + `PRAGMA query_only = ON` + Linux `/proc/self/fd/${fd}` (or dev/ino verification); enforces fail-closed `AGENTRELAY_DB` / corrupt SQLite DB / `-wal`/`-shm`/`-journal` sidecar checks, ancestor symlink rejection, `O_NOFOLLOW | O_NONBLOCK`, `fstatSync(fd).isFile()`, atomic `0o600` temp-rename writes rejecting symlinks & hardlinks, invisible-formatter/bidi rejection, duplicate flag rejection, and zero raw token/path reflection; `--strict` exits `2` on `EXECUTIVE_ATTENTION`.
- REST `GET /api/exec-brief` behind `isAuthorized(req)` + loopback Host guard, strict bounded allowlist (`days`, `window`, `since`, `until`, `profile`, `workspace`, `monthlyBudgetUsd`; `400` zero reflection; static `500` `{ error: 'internal exec-brief error' }`), and full security headers (`X-Content-Type-Options: nosniff`, `Cache-Control: no-store`).
- **C-Suite AI FinOps Executive Board Pack dashboard card** (`#v370ExecBriefSection`, nonce-free script `#v370ExecBriefPanelScript`). Dark-mode card with Profile and Monthly Cap controls, Generate Board Pack button (zero new `<form>`), Posture badge, 6 KPI tiles, 5-Pillar AI FinOps Scorecard table, and Top-5 Prioritized Executive Action Plan built 100% with safe DOM APIs (zero `innerHTML`, zero `style=`, zero `on*=`, zero CDNs, null-prototype maps, finite clamping, JSON `null` guard, HTTP `401` full DOM clear, `event.target?.closest` guard).
- `test/exec-brief.test.mjs` covering composite scoring, all 5 pillar integrations, BigInt conservative deduplicated safe-cent math, all 5 renderers + complete security regression suite, CLI (`--db`, `AGENTRELAY_DB` fail-closed, corrupt DB fail-closed, `--out`, `--html`, `--strict`, duplicate flags, invisible formatters, symlink/hardlink & `-wal`/`-shm`/`-journal` sidecars, `chmod 444`), HTTP API & `hub.getLedgerExecBriefRows()` parity, `vm` sandbox, and real headless `google-chrome` dashboard + `file://` SVG HTML report verification.

### Changed
- Version bumped to **3.7.0** (`package.json`, `APP_VERSION`, MCP `serverInfo.version`). Zero runtime & dev dependencies preserved.

## [3.6.0] — 2026-12-29 — Deterministic AI FinOps Provider-Concentration (HHI) & Vendor Lock-In Risk Auditor, Formula-Safe CSV & Airgapped Dark-Mode SVG HTML Report, `GET /api/vendor-risk`, and Vendor-Risk Dashboard Card

### Added
- **Deterministic AI FinOps Provider-Concentration (HHI) & Vendor Lock-In Risk Auditor** (`src/vendor-risk.mjs`). Pure, zero-dependency, read-only FinOps vendor-risk engine (`computeVendorRiskAudit()`, `buildVendorRiskReport()`, `buildVendorRiskHtmlReport()`, `computeHhi()`, `classifyHhiBand()`, `generateSyntheticVendorRiskRows()`, `sanitizeVendorRiskCsvCell()`, `normalizeVendorRiskOptions()`, `parseVendorRiskQuery()`) analyzing real SQLite ledger rows (`{ readOnly: true }` + `PRAGMA query_only = ON`, bounded `<= 250,000` rows, auto-detecting optional `zdr`/`deny_data_collection`, `portable`/`is_portable`, and `fallback_used`/`fallback` columns plus stored `privacy` policy; with full `hub.getLedgerVendorRiskRows()` HTTP parity) OR deterministic synthetic profiles (`multi-provider`, `single-vendor-lockin`, `balanced`):
  - **Provider & Model Herfindahl-Hirschman Index (HHI, `0–10,000`):** exact BigInt HHI computed by both request share and spend share (`< 1,500` Diversified, `1,500–2,500` Moderate, `2,501–5,000` Concentrated, `> 5,000` Severe Lock-In), Top-1 provider & model shares, effective provider count, distinct active providers / models / tiers, **Tier-1 Local Independence %**, **Zero-Data-Retention (ZDR) / Privacy Coverage %**, and **Portable Fallback Coverage %**.
  - **Exact BigInt Penny Reconciliation & Lock-In Grading:** clamps spend micro-USD to `MAX_SAFE_CENTS_MICRO_BIG` guaranteeing `topProviderSpendCents + otherProvidersSpendCents === totalSpendCents` and `portableSpendCents + nonPortableSpendCents === totalSpendCents` (`reconciliationOk: true`), computes `lockInRiskScore` (`0–100`) & grade (`DIVERSIFIED` / `MODERATE` / `CONCENTRATED` / `CRITICAL_LOCKIN`), capped per-provider / per-model / per-workspace tables (2,000-key map cap folding into `(other)` + top-50 display with `truncated` flags), and prioritized vendor-diversification recommendations.
  - **Renderers:** `formatVendorRiskText()`, `formatVendorRiskJson()` (`cleanWhitespaceSafe` replacer), `formatVendorRiskMarkdown()` (`\` -> `\\` before `|` -> `\|` in `safeMdCode`, URL & bare `www.` defanging), `formatVendorRiskCsv()` (OWASP formula-injection & bidi safe via `src/csv.mjs`), and **Standalone Airgapped Dark-Mode Executive SVG HTML Report** `formatVendorRiskHtml()` with exact SHA-256 `<meta>` CSP (`default-src 'none'; script-src 'none'; ...`), inline SVG **Provider Spend & Request HHI Concentration Chart** (`#vendorRiskChart`) with strictly bounded finite coordinates, zero scripts/forms/inline styles/external URLs, and `escVendorRiskHtml()`.
- CLI `agentrelay vendor-risk [--days 30 | --window 30d] [--since <iso>] [--until <iso>] [--workspace <w>] [--profile ledger|multi-provider|single-vendor-lockin|balanced] [--max-provider-share 10..100] [--max-hhi 1000..10000] [--format text|json|md|csv|html | --text|--json|--csv|--markdown] [--html <path>|--out <path>] [--strict] [--db <path>]`. Dispatched BEFORE `createHub()` via `resolveDbPathNoCreate()` + `{ readOnly: true }` + `PRAGMA query_only = ON` + Linux `/proc/self/fd/${fd}` (or dev/ino verification); enforces fail-closed `AGENTRELAY_DB` / corrupt SQLite DB / WAL sidecar checks, ancestor symlink rejection, `O_NOFOLLOW | O_NONBLOCK`, `fstatSync(fd).isFile()`, `ftruncateSync` + `fchmodSync(0o600)`, bidi rejection, duplicate flag rejection, and zero raw token/path reflection; `--strict` exits `2` on `CRITICAL_LOCKIN`.
- REST `GET /api/vendor-risk` behind `isAuthorized(req)` + loopback Host guard, strict bounded allowlist (`days`, `window`, `since`, `until`, `profile`, `workspace`, `maxProviderShare`, `maxHhi`; `400` zero reflection; static `500` `{ error: 'internal vendor-risk error' }`), and full security headers (`X-Content-Type-Options: nosniff`, `Cache-Control: no-store`).
- **Provider-Concentration (HHI) & Vendor Lock-In Risk dashboard card** (`#v360VendorRiskSection`, nonce-free script `#v360VendorRiskPanelScript`). Dark-mode card with Profile, Max Share %, and Max HHI controls, Run Lock-In Audit button (zero new `<form>` — still `13` total / `12` delegated), Lock-In Grade badge, 6 KPI tiles, Provider Concentration table, and Prioritized Vendor-Diversification Recommendations list built 100% with safe DOM APIs (zero `innerHTML`, zero `style=`, zero `on*=`, zero CDNs, null-prototype maps, finite clamping, JSON `null` guard, HTTP `401` clear).
- `test/vendor-risk.test.mjs` covering HHI math, BigInt penny reconciliation (including extreme scale), all 5 renderers + full v3.3.0–v3.5.0 security regression suite, CLI (`--db`, `AGENTRELAY_DB` fail-closed, corrupt DB fail-closed, `--out`, `--html`, `--strict`, duplicate flags, symlink parents, `chmod 444`), HTTP API & `hub.getLedgerVendorRiskRows()` parity, `vm` sandbox, and real headless `google-chrome` dashboard + `file://` SVG HTML report verification.

### Changed
- Version bumped to **3.6.0** (`package.json`, `APP_VERSION`, MCP `serverInfo.version`). Zero runtime & dev dependencies preserved.

## [3.5.0] — 2026-12-29 — Deterministic AI FinOps SLO, Error-Budget & Latency-vs-Cost Pareto Frontier Scorecard, Formula-Safe CSV & Airgapped Dark-Mode SVG HTML Report, `GET /api/slo`, and SLO Dashboard Card

### Added
- **Deterministic AI FinOps SLO, Error-Budget & Latency-vs-Cost Pareto Frontier Scorecard** (`src/slo.mjs`). Pure, zero-dependency, read-only FinOps SLO engine (`computeSloScorecard()`, `buildSloReport()`, `buildSloHtmlReport()`, `computeNearestRankPercentile()`, `generateSyntheticSloRows()`, `sanitizeSloCsvCell()`, `normalizeSloOptions()`, `parseSloQuery()`) analyzing real SQLite ledger rows (`{ readOnly: true }` + `PRAGMA query_only = ON`, bounded `<= 250,000` rows, auto-detecting optional `latency_ms`, `status`, `error_code`, and `fallback_used`/`fallback` columns; with full `hub.getLedgerSloRows()` HTTP parity) OR deterministic synthetic profiles (`multi-provider`, `slo-breach`, `optimal`):
  - **Exact Latency Percentiles & Error-Budget Burn Rate:** computes sorted-rank nearest-rank `p50`, `p95`, `p99`, and average latency (clamped `[0, 600_000]` ms), success/error/fallback rates, allowed error budget, burn rate (`actualErrorRate / allowedErrorRate`), remaining budget %, `sloScore` (`0–100`), and status (`HEALTHY` / `AT_RISK` / `BREACHED`) against configurable targets (`--target-p95-ms` default `2500`, `--target-success-pct` default `99.0`, `--target-cost-per-1k-cents` default `500`).
  - **Latency-vs-Cost Pareto Frontier & Exact BigInt Penny Reconciliation:** classifies each model as `PARETO_OPTIMAL` vs `DOMINATED` (costing more and running slower than an existing reliable frontier tier), linking dominated models to their lowest-cost frontier dominator (`dominatedBy`), with BigInt micro-dollar safe-cent math clamped to `MAX_SAFE_CENTS_MICRO_BIG` guaranteeing `paretoOptimalSpendCents + dominatedSpendCents === totalSpendCents`, `optimizedFrontierSpendCents + frontierReclaimableCents === totalSpendCents`, and `frontierReclaimableCents <= dominatedSpendCents` (`reconciliationOk: true`), capped per-model & per-workspace tables (2,000-key map cap folding into `(other)` + top-50 display with `truncated` flags), and prioritized actionable SLO/Pareto recommendations.
  - **Renderers:** `formatSloText()`, `formatSloJson()` (`cleanWhitespaceSafe` replacer), `formatSloMarkdown()` (`\` -> `\\` before `|` -> `\|` in `safeMdCode`, URL defanging), `formatSloCsv()` (OWASP formula-injection & bidi safe via `src/csv.mjs`), and **Standalone Airgapped Dark-Mode Executive SVG HTML Scorecard** `formatSloHtml()` with exact SHA-256 `<meta>` CSP (`default-src 'none'; script-src 'none'; ...`), inline SVG **Latency-vs-Cost Pareto Scatter & Frontier Chart** (`#sloParetoChart`) with bounded finite coordinates, zero scripts/forms/inline styles/external URLs, and `escSloHtml()`.
- CLI `agentrelay slo [--days 30 | --window 30d] [--since <iso>] [--until <iso>] [--workspace <w>] [--profile ledger|multi-provider|slo-breach|optimal] [--target-p95-ms 50..120000] [--target-success-pct 50..99.99] [--target-cost-per-1k-cents 1..1000000] [--format text|json|md|csv|html | --text|--json|--csv|--markdown] [--html <path>|--out <path>] [--strict] [--db <path>]`. Dispatched BEFORE `createHub()` via `resolveDbPathNoCreate()` + `{ readOnly: true }` + `PRAGMA query_only = ON` + Linux `/proc/self/fd/${fd}` (or dev/ino verification); enforces `AGENTRELAY_DB` validation, ancestor symlink rejection, `O_NOFOLLOW | O_NONBLOCK`, `fstatSync(fd).isFile()`, `ftruncateSync` + `fchmodSync(0o600)` after `fstat`, duplicate flag rejection, and zero raw token/path reflection; `--strict` exits `2` on `BREACHED`.
- REST `GET /api/slo` behind `isAuthorized(req)` + loopback Host guard, strict bounded allowlist (`days`, `window`, `since`, `until`, `profile`, `workspace`, `targetP95Ms`, `targetSuccessPct`, `targetCostPer1kCents`; `400` zero reflection; static `500` `{ error: 'internal slo error' }`), and full security headers (`X-Content-Type-Options: nosniff`, `Cache-Control: no-store`).
- **AI FinOps SLO, Error-Budget & Pareto Frontier Scorecard dashboard card** (`#v350SloSection`, nonce-free script `#v350SloPanelScript`). Dark-mode card with Profile, p95 ms target, and SLO % controls, Run SLO Scorecard button (zero new `<form>` — still `13` total / `12` delegated), Status badge, 6 KPI tiles, Model Pareto Frontier table, and Actionable Recommendations list built 100% with safe DOM APIs (zero `innerHTML`, zero `style=`, zero `on*=`, zero CDNs, null-prototype maps, finite clamping, JSON `null` guard, HTTP `401` clear).
- `test/slo.test.mjs` covering nearest-rank percentile & Pareto frontier math, BigInt penny reconciliation (including extreme scale), all 5 renderers + complete v3.3.0/v3.4.0 security hardening parity, CLI (`--db`, `--out`, `--html`, `--strict`, duplicate flags, `AGENTRELAY_DB`, symlink parent, `chmod 444`), HTTP API & `hub.getLedgerSloRows()` parity, `vm` sandbox, and real headless `google-chrome` dashboard + `file://` SVG HTML report verification.

### Changed
- Version bumped to **3.5.0** (`package.json`, `APP_VERSION`, MCP `serverInfo.version`). Zero runtime & dev dependencies preserved.

## [3.4.0] — 2026-12-29 — Deterministic Prompt-Cache Efficiency & Token-Waste Auditor, Formula-Safe CSV & Airgapped Dark-Mode SVG HTML Report, `GET /api/cache-audit`, and Cache-Audit Dashboard Card

### Added
- **Deterministic Prompt-Cache Efficiency & Token-Waste Auditor** (`src/cache-audit.mjs`). Pure, zero-dependency, read-only FinOps auditing engine (`computeCacheAudit()`, `buildCacheAuditReport()`, `buildCacheAuditHtmlReport()`, `generateSyntheticCacheAuditRows()`, `sanitizeCacheAuditCsvCell()`) analyzing real SQLite ledger usage (`{ readOnly: true }` + `PRAGMA query_only = ON`, bounded `<= 250,000` rows, supporting `--days`, `--window`, `--since`, `--until`, `--workspace`, `--target-hit-rate`) OR deterministic synthetic profiles (`multi-provider`, `cache-bleed`, `optimized`):
  - **Exact BigInt Micro-Dollar & Penny-Safe Reconciliation:** computes `actualSpendCents`, `estimatedCacheSavingsCents`, `recoverableWasteCents` (`cacheOpportunityCents + bloatRoutingWasteCents`), and `optimizedSpendCents` clamped to `MAX_SAFE_CENTS_MICRO_BIG` so `optimizedSpendCents + recoverableWasteCents === actualSpendCents` holds to the exact penny, alongside `effectiveCacheHitRatePct`, `avgInputToOutputRatio`, `bloatRequestCount`, `efficiencyScore` (`0–100`), grade (`OPTIMAL` / `HEALTHY` / `DRIFTING` / `WASTEFUL`), capped per-provider / per-model / per-workspace breakdowns (2,000-key map cap -> `(other)` rollup + top-50 display with `truncated` flags), and prioritized actionable caching recommendations.
  - **Renderers:** `formatCacheAuditText()`, `formatCacheAuditJson()` (with `cleanSecretSafe` string replacer), `formatCacheAuditMarkdown()` (backtick & pipe safe), `formatCacheAuditCsv()` (formula-injection & bidi safe via `cleanSecretSafe()` + `isFormulaLike()`), and **Standalone Airgapped Dark-Mode Executive SVG HTML Report** `formatCacheAuditHtml()` with exact SHA-256 `<meta>` CSP (`default-src 'none'; script-src 'none'; ...`), inline SVG grouped bar chart (`#cacheAuditChart`) with bounded finite coordinates, zero external assets/scripts, and `escCacheAuditHtml()`.
- CLI `agentrelay cache-audit [--days 30 | --window 30d] [--since <iso>] [--until <iso>] [--workspace <w>] [--profile ledger|multi-provider|cache-bleed|optimized] [--target-hit-rate 0..95] [--format text|json|md|csv|html | --text|--json|--csv|--markdown] [--html <path>|--out <path>] [--strict] [--db <path>]`. Dispatched BEFORE `createHub()` via `resolveDbPathNoCreate()` + `{ readOnly: true }` + `PRAGMA query_only = ON`; enforces path traversal & C0/C1/line-separator rejection, `O_NOFOLLOW | O_NONBLOCK` + `isFile()` on `--db`, `--out`, `--html`, and `fchmodSync(0o600)` before writing; `--strict` exits `2` on `WASTEFUL`, `1` on invalid/missing-db/conflicting args or IO error, `0` otherwise.
- REST `GET /api/cache-audit` behind `isAuthorized(req)` + loopback Host guard, strict bounded allowlist (`days`, `window`, `since`, `until`, `profile`, `workspace`, `targetHitRate`; capped param count & lengths; `400` zero reflection; static `500` `{ error: 'internal cache-audit error' }`), and full security headers (`X-Content-Type-Options: nosniff`, `Cache-Control: no-store`).
- **Prompt-Cache Efficiency & Token-Waste Auditor dashboard card** (`#v340CacheAuditSection`, script `#v340CacheAuditPanelScript`). Dark-mode card with Profile and Target Hit Rate % controls, Run Cache Audit button (zero new `<form>` — still `13` total / `12` delegated), Efficiency Grade badge, 6 KPI tiles, Workspace Token-Waste Breakdown table, and Prioritized Caching Recommendations list built 100% with safe DOM APIs (zero `innerHTML`, zero `style=`, zero `on*=`, zero CDNs, null-prototype maps, finite clamping, JSON `null` guard, HTTP `401` clear).
- `test/cache-audit.test.mjs` covering unit math & BigInt penny reconciliation (including extreme scale), all 3 synthetic profiles & real ledger/SQLite inputs, time filters (`--days`/`--window`/`--since`/`--until` with calendar rollover rejection), security hardening (CSV formula & bidi injection, ANSI/C1/OSC/DCS/nested-CSI/credential-URL secret scrubbing across all 5 renderers, 2,000-key map cap -> `(other)`, `O_NOFOLLOW`/`O_NONBLOCK`/FIFO/symlink/path-traversal/`0o600` pre-write hardening, `chmod 444` read-only DB, zero DB creation on invalid/synthetic runs, SHA-256 CSP), CLI, REST, `vm` sandbox, and real headless `google-chrome` UI + `file://` HTML report verification.

### Changed
- Version bumped to **3.4.0** (`package.json`, `APP_VERSION`, MCP `serverInfo.version`). Zero runtime & dev dependencies preserved.

## [3.3.0] — 2026-12-29 — LLM Pricing-Shock & Provider-Outage Sensitivity Simulator, Formula-Safe CSV & Airgapped Dark-Mode SVG HTML Report, `GET /api/shock`, and Sensitivity Dashboard Card

### Added
- **LLM Pricing-Shock & Provider-Outage Sensitivity Simulator** (`src/pricing-shock.mjs`). Pure, zero-dependency, read-only FinOps sensitivity engine (`computePricingShock()`, `buildPricingShockReport()`, `buildPricingShockHtmlReport()`, `generateSyntheticShockRows()`, `sanitizeShockCsvCell()`) replaying real SQLite ledger usage (`{ readOnly: true }` + `PRAGMA query_only = ON`, bounded `<= 250,000` rows, supporting `--days`, `--window`, `--since`, `--until`, `--workspace`) OR deterministic synthetic profiles (`multi-provider`, `cloud-heavy`, `local-first`):
  - **Built-In Stress Scenarios & Custom Overrides:** `flagship-hike-25` (`+25%`), `flagship-hike-50` (`+50%`), `outage-openai`, `outage-anthropic`, `outage-google`, `outage-openrouter`, `cache-degradation` (`+35%` paid-tier cost), `local-offline-cloud` (Tier 1 offline fallback to Tier 3 cloud), `all` (full 8-scenario suite), and `custom` (`--shock-provider`, `--shock-multiplier` `0.1..10.0`, `--outage-provider`).
  - **Exact BigInt Micro-Dollar & Penny-Safe Integer Math:** all per-row cost shocks and basis-point multipliers use clamped `BigInt` micro-dollar arithmetic guaranteeing `baselineCostCents + deltaCostCents === simulatedCostCents` to the exact penny, computing % budget impact, affected request counts, failover tier/provider/model redistribution, runway & budget breach days, per-scenario severity (`LOW`/`MEDIUM`/`HIGH`/`CRITICAL`), overall resilience grade (`RESILIENT`/`ELEVATED`/`VULNERABLE`), and prioritized mitigation recommendations.
  - **Renderers:** `formatShockText()`, `formatShockJson()`, `formatShockMarkdown()`, `formatShockCsv()` (formula-injection safe via `cleanSecretSafe()` + `isFormulaLike()` neutralization), and **Standalone Airgapped Dark-Mode Executive SVG HTML Report** `formatShockHtml()` with exact SHA-256 `<meta>` CSP (`default-src 'none'; script-src 'none'; ...`), inline SVG grouped bar & budget-cap chart (`#shockSensitivityChart`) with bounded finite coordinates, zero external assets/scripts, and `escShockHtml()`.
- CLI `agentrelay shock [--days 30 | --window 30d] [--since <iso>] [--until <iso>] [--workspace <w>] [--profile ledger|multi-provider|cloud-heavy|local-first] [--scenario <id>] [--shock-provider <p>] [--shock-multiplier <0.1..10>] [--outage-provider <p>] [--monthly-budget <usd>] [--format text|json|md|csv|html | --text|--json|--csv|--markdown] [--html <path>|--out <path>] [--strict] [--db <path>]`. Dispatched BEFORE `createHub()` via `resolveDbPathNoCreate()` + `{ readOnly: true }` + `PRAGMA query_only = ON`; enforces path traversal rejection, `O_NOFOLLOW` + `O_NONBLOCK` + `isFile()` + `fchmodSync(0o600)` before writing; `--strict` exits `2` on `VULNERABLE`, `1` on invalid/missing-db/conflicting args or IO error, `0` otherwise.
- REST `GET /api/shock` behind `isAuthorized(req)` + loopback Host guard, strict bounded allowlist (`days`, `window`, `since`, `until`, `profile`, `workspace`, `scenario`, `shockProvider`, `shockMultiplier`, `outageProvider`, `monthlyBudgetUsd`; capped param count & lengths; `400` zero reflection; static `500` `{ error: 'internal shock error' }`), and full security headers.
- **Pricing-Shock & Provider-Outage Sensitivity dashboard card** (`#v330ShockSection`, script `#v330ShockPanelScript`). Dark-mode card with Profile, Scenario, and Monthly Budget controls, Run Stress Test button (zero new `<form>` — still `13` total / `12` delegated), Resilience Grade badge, 6 KPI tiles, Scenario Stress Matrix table, and Top Mitigations list built 100% with safe DOM APIs (zero `innerHTML`, zero `style=`, zero `on*=`, zero CDNs, null-prototype maps, finite clamping, JSON `null` guard, HTTP `401` clear).
- `test/pricing-shock.test.mjs` covering unit math & BigInt penny reconciliation, all 8 built-in scenarios + custom overrides, time filters (`--days`/`--window`/`--since`/`--until`), security hardening (CSV formula injection, ANSI/C1-CSI/secret/credential-URL scrubbing across all 5 renderers, prototype pollution prevention, SVG bounded coordinates, `O_NOFOLLOW`/`O_NONBLOCK`/path-traversal/`0o600` pre-write hardening, `chmod 444` read-only DB, zero DB creation on invalid/synthetic runs, SHA-256 CSP), CLI, REST, `vm` sandbox, and real headless `google-chrome` UI + `file://` HTML report verification.

### Changed
- Version bumped to **3.3.0** (`package.json`, `APP_VERSION`, MCP `serverInfo.version`). Zero runtime & dev dependencies preserved.

## [3.2.0] — 2026-12-29 — Multi-Workspace / Department AI Cost Attribution & FinOps Chargeback Engine, Formula-Safe CSV & Airgapped Dark-Mode SVG HTML Statement, `GET /api/chargeback`, and FinOps Chargeback dashboard card

### Added
- **Multi-Workspace / Department AI Cost Attribution & FinOps Chargeback Engine** (`src/chargeback.mjs`). Pure, zero-dependency, read-only FinOps chargeback engine (`computeChargeback()`, `buildChargebackReport()`, `buildChargebackHtmlReport()`, `allocateCentsLargestRemainder()`, `generateSyntheticChargebackRows()`, `sanitizeChargebackCsvCell()`) allocating real SQLite ledger spend (`{ readOnly: true }` + `PRAGMA query_only = ON`, bounded `<= 250,000` rows, `1..90` days) OR deterministic synthetic profiles (`agency-multi-client`, `enterprise-depts`, `solo-founder`) across workspaces / cost centers:
  - **Exact Integer-Cent / Largest-Remainder (Hamilton Method) Penny Reconciliation:** uses exact `BigInt` quotient/remainder distribution so `sum(allocatedOverheadCents) === sharedOverheadCents` and `sum(billableCents) === totals.billableCents` hold to the exact penny (`$0.00` discrepancy, even on tricky odd splits like `$10.00 / 3` -> `$3.34 + $3.33 + $3.33`).
  - **Configurable Shared Overhead & Agency Margin:** allocates `--overhead-usd` (`0..1,000,000` USD) proportionally by `--allocation-basis spend|requests|tokens` (with deterministic fallback when direct spend is `$0`) plus optional `--markup-pct` (`0..100`%) managed-service/agency pass-through margin.
  - **Per-Workspace Chargeback Line Items:** capped at top `50` with `costCentersTruncated: boolean` while keeping exact `totals` across all cost centers — direct Tier 1/2/3 spend, allocated shared overhead, agency margin, **Total Billable Chargeback (USD & cents)**, avoided cloud spend (savings), net ROI %, and dominant tier & model.
  - **Renderers:** `formatChargebackText()`, `formatChargebackJson()`, `formatChargebackCsv()` (**formula-injection safe** — runs `cleanSecretSafe()` first and prefixes any cell starting with `=`, `+`, `-`, `@`, `\t`, `\r` with `'`), `formatChargebackMarkdown()`, and **Standalone Airgapped Dark-Mode Executive SVG HTML Statement** `formatChargebackHtml()` with exact SHA-256 `<meta>` CSP (`default-src 'none'; script-src 'none'; ...`), inline SVG **Cost-Center Chargeback Stacked Bar Chart** (`#chargebackStackChart`: Direct Spend vs Allocated Overhead vs Agency Margin), zero external URLs, and `escChargebackHtml()`.
- CLI `agentrelay chargeback [--days 30] [--profile ledger|agency-multi-client|enterprise-depts|solo-founder] [--workspace <name>] [--overhead-usd <usd>] [--allocation-basis spend|requests|tokens] [--markup-pct <0..100>] [--text|--json|--csv|--markdown] [--html <path>|--out <path>] [--strict] [--db <path>]`. Dispatched BEFORE `createHub()` via `resolveDbPathNoCreate()` + `{ readOnly: true }` + `PRAGMA query_only = ON` so invalid/blank `=`-syntax, missing explicit `--db`, synthetic profiles, and `chmod 444` read-only DBs never create or write a database; writes files via `O_NOFOLLOW` + `O_NONBLOCK` + `0o600`; `--strict` exits `2` when total billable is `$0` or any allocation invariant fails, `1` on invalid/missing-db/conflicting args or IO error, `0` otherwise.
- REST `GET /api/chargeback` behind `isAuthorized(req)` + loopback Host guard, strict 6-param allowlist (`days`, `profile`, `workspace`, `overheadUsd`, `allocationBasis`, `markupPct`; `400` zero reflection, static `500` `{ error: 'internal chargeback error' }`), and full security headers.
- **FinOps Chargeback & Cost-Center Allocation dashboard card** (`#v320ChargebackSection`, script `#v320ChargebackPanelScript`). Dark-mode card with Profile, Allocation Basis, Overhead USD, and Markup % controls, Calculate button (zero new `<form>` — still `13` total / `12` delegated), Penny-Reconciled badge, 6 KPI tiles (Direct Spend, Shared Overhead, Billable Total, Cloud Avoided, Cost Centers, Reconciliation Check), and Cost-Center Chargeback Table built 100% with safe DOM APIs (zero `innerHTML`, zero `style=`, zero `on*=`, zero CDNs, `Object.create(null)` + `Object.hasOwn`, finite guards, JSON `null` guard, HTTP `401` clear).
- `test/chargeback.test.mjs` covering unit math (exact largest-remainder penny reconciliation across `$10.00 / 3`, prime splits, overhead bases, agency markup, >50 cost-center truncation), security hardening (CSV formula injection `=CMD(...)` / `+` / `-` / `@` / `\t` / `\r`, ANSI/colon-SGR/C1-CSI/credential-URL secret scrubbing, `[null]` rows, `O_NOFOLLOW` + `O_NONBLOCK` + `0o600`, `chmod 444` read-only DB, zero DB creation on invalid/synthetic runs, SHA-256 CSP, zero `innerHTML`), CLI, REST, `vm` sandbox, and real headless `google-chrome` UI + `file://` HTML statement verification.

### Changed
- Version bumped to **3.2.0** (`package.json`, `APP_VERSION`, MCP `serverInfo.version`). Zero runtime & dev dependencies preserved.

## [3.1.0] — 2026-12-29 — Policy-as-Code FinOps Compliance & CI Gate Validator, Airgapped Dark-Mode SVG HTML Report, `GET /api/policy-check`, and Policy-as-Code Compliance Gate dashboard card

### Added
- **Policy-as-Code FinOps Compliance & CI Gate Validator** (`src/policy-check.mjs`). Pure, zero-dependency, read-only compliance engine (`computePolicyCheck()`, `buildPolicyCheck()`, `buildPolicyCheckHtmlReport()`, `loadPolicyConfigFile()`, `parsePolicyConfigText()`, `scanPolicyForSecrets()`) validating an AgentRelay JSON policy/config file (`--config <path>`, capped `<= 256 KB`, opened safely with `O_NOFOLLOW`, rejecting prototype pollution keys `__proto__` / `constructor` / `prototype` at any nesting depth), live read-only SQLite settings (`--source db`, opened `{ readOnly: true }` + `PRAGMA query_only = ON`), or built-in FinOps presets (`strict-finops`, `balanced-team`, `permissive-dev`) against **8 Enterprise AI FinOps Compliance Rules**:
  1. `LOCAL_TIER_ENABLED`: Tier 1 local routing enabled & bounded (`localMaxOutputTokens <= 500`, `localMaxChars <= overflowMinChars`).
  2. `OVERFLOW_THRESHOLD_VALID`: Tier 2 overflow threshold valid (`localMaxChars <= overflowMinChars <= 100,000`) with `denyDataCollection === true` (ZDR).
  3. `MONTHLY_BUDGET_CAPPED`: explicit `monthlyCapUsd` configured in `[$0.01, $1,000,000]`.
  4. `ZDR_PRIVACY_ENFORCED`: Zero Data Retention (`denyDataCollection: true`) & secret scrubbing enabled.
  5. `CLOUD_RESERVE_GUARDRAIL`: `cloudReservePct` within `[5, 50]`%.
  6. `LOOPBACK_BIND_SAFE`: hub host bound strictly to loopback (`127.0.0.1` / `localhost` / `::1`) unless `authEnabled: true`.
  7. `NO_PLAINTEXT_SECRETS_IN_POLICY`: deep scan of every string value and object key via `cleanSecretSafe()` confirming zero embedded API keys, bearer tokens, or credential URLs (and redacting findings without leaking any secret characters).
  8. `SLA_AND_ANOMALY_THRESHOLDS_BOUNDED`: `slaMs` in `[500, 120,000]` and `zThreshold` in `[1.5, 10.0]`.
  - Computes **Compliance Score (`0..100`)**, **Verdict (`COMPLIANT` / `WARNINGS` / `NON_COMPLIANT`)**, per-rule PASS/WARN/FAIL breakdown with exact remediation hints, and deterministic 16-hex SHA-256 `policyFingerprint` of the canonicalized sanitized policy.
  - **Renderers:** `formatPolicyCheckText()`, `formatPolicyCheckJson()`, `formatPolicyCheckMarkdown()`, and **Standalone Airgapped Dark-Mode Executive SVG HTML Report** `formatPolicyCheckHtml()` with exact SHA-256 `<meta>` CSP (`default-src 'none'; script-src 'none'; ...`), inline SVG **8-Rule Compliance Scorecard Bar** (`#policyCheckSvg`), zero external URLs, and `escPolicyHtml()`.
- CLI `agentrelay policy-check [--config <path> | --preset strict-finops|balanced-team|permissive-dev | --source db] [--text|--json|--markdown] [--html <path>|--out <path>] [--strict] [--host <h>] [--db <path>]`. Dispatched BEFORE `createHub()` via `resolveDbPathNoCreate()` + `{ readOnly: true }` + `PRAGMA query_only = ON` so invalid/blank `=`-syntax, oversized/symlink/conflicting flags, presets, config files, and `chmod 444` read-only DBs never create or write a database; writes files via `O_NOFOLLOW` + `0o600`; `--strict` exits `2` on `NON_COMPLIANT`, `1` on bad args / IO error, `0` on `COMPLIANT`/`WARNINGS`.
- REST `GET /api/policy-check` behind `isAuthorized(req)` + loopback Host guard, strict 2-param allowlist (`source` [`db`|`preset`], `preset` [`strict-finops`|`balanced-team`|`permissive-dev`]; `400` zero reflection, static `500` `{ error: 'internal policy-check error' }`), and full security headers.
- **Policy-as-Code FinOps Compliance Gate dashboard card** (`#v310PolicyCheckSection`, script `#v310PolicyCheckPanelScript`). Dark-mode card with Source/Preset selectors, Run Check button (zero new `<form>` — still `13` total / `12` delegated), Verdict badge (`COMPLIANT`/`WARNINGS`/`NON_COMPLIANT`), Score + 6 KPI tiles, and 8-Rule Compliance Table built 100% with safe DOM APIs (zero `innerHTML`, zero `style=`, zero `on*=`, zero CDNs, `Object.create(null)` + `Object.hasOwn`, finite guards, JSON `null` guard, HTTP `401` clear).
- `test/policy-check.test.mjs` covering all 8 compliance rules, presets, security hardening (symlink `--config` rejected via `O_NOFOLLOW`, `> 256 KB` cap, nested `__proto__`/`constructor`/`prototype` rejection, plaintext + ANSI/colon-SGR/C1-CSI split secret detection with zero leakage, `O_NOFOLLOW` + `0o600` output writes, `chmod 444` read-only DB, zero DB creation on invalid/preset/config runs, SHA-256 CSP, zero `innerHTML`), CLI, REST, `vm` sandbox, and real headless `google-chrome` UI + `file://` HTML report verification.

### Changed
- Version bumped to **3.1.0** (`package.json`, `APP_VERSION`, MCP `serverInfo.version`). Zero runtime & dev dependencies preserved.

## [3.0.0] — 2026-12-29 — Zero-Dependency OpenTelemetry OTLP/JSON GenAI FinOps Telemetry Exporter, NDJSON Log-Shipper Export, Airgapped Dark-Mode SVG HTML Report, `GET /api/otel`, and OpenTelemetry FinOps dashboard card

### Added
- **Zero-Dependency OpenTelemetry OTLP/JSON GenAI FinOps Telemetry Exporter** (`src/otel.mjs`). Pure, zero-dependency, read-only OTLP/JSON v1.3.0 telemetry exporter (`computeOtelExport()`, `buildOtelExport()`, `buildOtelHtmlReport()`) converting SQLite ledger rows (`{ readOnly: true }` + `PRAGMA query_only = ON`, bounded `<= 250,000` rows, `1..90` days) OR deterministic synthetic profiles (`balanced`, `bulk-heavy`, `deep-review`) into standards-compliant OpenTelemetry payloads with **zero outbound HTTP**:
  - **OTLP/JSON Traces (`resourceSpans`):** exports GenAI semantic convention span attributes (`gen_ai.system`, `gen_ai.request.model`, `gen_ai.usage.input_tokens`, `gen_ai.usage.output_tokens`, `agentrelay.tier`, `agentrelay.workspace`, `agentrelay.cost_usd`, `agentrelay.cloud_savings_usd`, `agentrelay.latency_ms`) with deterministic 32-hex `traceId` & 16-hex `spanId` via `node:crypto` SHA-256 and nanosecond `BigInt` timestamps, strictly capped at `<= 500` preview spans (`spansTruncated: boolean`).
  - **OTLP/JSON Metrics (`resourceMetrics`):** exact aggregated `Sum` / `Gauge` data points per tier (`local`, `overflow`, `cloud`) across the full lookback window for `agentrelay.requests.total`, `agentrelay.spend.usd`, `agentrelay.savings.usd`, `agentrelay.tokens.total`, `agentrelay.offload.ratio`, and `agentrelay.latency.p95_ms`.
  - **Compliance & Redaction Self-Audit Summary:** verifies `zeroSecretLeaks: true`, `zeroOutboundNetwork: true`, `otlpSchemaVersion: "1.3.0"`, `spansExported`, `metricsExported`, and accurate `estimatedPayloadBytes`.
  - **Renderers:** `formatOtelText()`, `formatOtelJson()` (pure `{ resourceSpans, resourceMetrics, meta }`), `formatOtelNdjson()` (1 compact OTLP span per line for Fluent Bit, Vector, Loki, Datadog, and OTel Collector filelog), `formatOtelMarkdown()`, and **Standalone Airgapped Dark-Mode Executive SVG HTML Report** `formatOtelHtml()` with exact SHA-256 `<meta>` CSP (`default-src 'none'; script-src 'none'; ...`), inline SVG **Per-Tier OTLP Span & Token Volume Chart** (`#otelTierChart`), zero external URLs, and `escOtelHtml = (v) => escHtml(defangUrls(cleanSecretSafe(v)))`.
- CLI `agentrelay otel [--days 30] [--profile ledger|balanced|bulk-heavy|deep-review] [--workspace <name>] [--service-name <name>] [--max-spans 1..500] [--text|--json|--ndjson|--markdown] [--html <path>|--out <path>] [--strict]`. Dispatched BEFORE `createHub()` so invalid/blank `=`-syntax flags, synthetic profiles, and `chmod 444` read-only SQLite files never create or write a database; writes files via `O_NOFOLLOW` + `0o600`; `--strict` exits `2` when `spansExported === 0`.
- REST `GET /api/otel` behind `isAuthorized(req)` + loopback Host guard, strict 5-param allowlist (`days`, `profile`, `workspace`, `serviceName`, `maxSpans`; `400` zero reflection, static `500` `{ error: 'internal otel error' }`), and full security headers.
- **OpenTelemetry (OTLP/JSON) FinOps Telemetry dashboard card** (`#v300OtelSection`, script `#v300OtelPanelScript`). Dark-mode card with Profile, Lookback, and Max Spans controls, Generate Preview button (zero new `<form>` — still `13` total / `12` delegated), OTLP Schema badge (`OTLP v1.3.0 · Airgapped`), 6 KPI tiles (Spans, Metrics, Offload %, Savings USD, Payload KB, Redaction Status), Per-Tier OTLP Metric Rollup table, and Sample OTLP Spans table built 100% with safe DOM APIs (zero `innerHTML`, zero `style=`, zero `on*=`, zero CDNs).
- `test/otel.test.mjs` covering unit logic, OTLP/JSON schema compliance, NDJSON log-shipper export, security hardening (ANSI-split secret scrubbing across all attributes, `serviceName` sanitization, `[null]` rows, bounded `<= 500` spans, `O_NOFOLLOW` + `0o600`, `chmod 444` read-only DB, zero DB creation on invalid/synthetic runs, SHA-256 CSP, zero `innerHTML`, null-prototype maps, JSON `null` guard, HTTP `401` error clearing), CLI, REST, `vm` sandbox, and real headless `google-chrome` UI + `file://` HTML report verification.

### Security
- Polished all 8 `v2.8.0` Executive Digest audit findings (`src/digest.mjs`, `bin/agentrelay.mjs`, `src/ui/index.html`): case-insensitive workspace propagation to forecast/advisor/anomalies, read-only SQLite `{ readOnly: true }` + `PRAGMA query_only = ON` support for legacy `agentrelay digest --db`, `truncated: true` & canonical `priorRows`/`wsMap` sorting above `250k` rows, numeric allowlist for `routing_rules` settings, `monthlyBudgetUsd` clamping & 50-row leaderboard header cap, normalized webhook `dominantTier` aliases + Slack/Discord broadcast mention neutralization, `isExecBlank` rejecting programmatic `true`, and `fmtScore100` `[0, 100]` clamping in `#v280DigestPanelScript`.

### Changed
- Version bumped to **3.0.0** (`package.json`, `APP_VERSION`, MCP `serverInfo.version`). Zero runtime & dev dependencies preserved.

## [2.8.0] — 2026-12-29 — Multi-Workspace Executive Digest & Quota-Pacing Rollup, Airgapped Dark-Mode SVG HTML Report, `GET /api/digest` Executive Mode, and Executive Digest dashboard card

### Added
- **Multi-Workspace Executive Digest & Quota-Pacing Rollup** (`src/digest.mjs`). Pure, zero-dependency, read-only FinOps Executive Digest engine (`computeExecutiveDigest()`, `buildExecutiveDigest()`, `buildDigestHtmlReport()`, `buildDigestWebhookPayload()`) synthesizing a unified Period-over-Period scorecard (`--period daily|weekly|monthly` = `1d` / `7d` / `30d` vs exact prior period) across all workspaces while preserving 100% backwards compatibility with the v1.7.0 daily spend digest API:
  - **Period-over-Period Scorecard:** compares Current vs Prior period across `Spend USD`, `Cloud Savings USD`, `Offload Rate %`, `Request Count`, `Token Volume`, and `Avg Latency ms` with bounded finite deltas.
  - **Multi-Workspace Leaderboard:** ranks per-workspace spend, cloud savings, offload %, dominant tier (`local`/`overflow`/`cloud`), and PoP trend badge (`IMPROVING` / `STEADY` / `DRIFTING`), capped at top `50` with `workspacesTruncated: boolean` and exact `totalWorkspaces`.
  - **Unified Executive Health Synthesis:** pulls read-only evaluations from **Budget Forecast** (`ON_TRACK` / `AT_RISK` / `OVER_BUDGET`), **Policy Advisor** (`OPTIMAL` / `TUNABLE` / `UNDER_OPTIMIZED`), and **Anomaly Circuit-Breaker** (`CLOSED` / `HALF_OPEN` / `OPEN`) into one **Executive Status** (`HEALTHY` / `ATTENTION` / `ACTION_REQUIRED`) plus up to `5` prioritized executive action items.
  - **Renderers:** `formatDigestText()`, `formatDigestJson()`, `formatDigestMarkdown()` / `formatExecDigestMarkdown()`, `formatDigestWebhookPayload()` (pure read-only Slack/Discord/generic JSON payload preview — NEVER sends outbound HTTP requests), and **Standalone Airgapped Dark-Mode Executive SVG HTML Report** `formatDigestHtml()` with exact SHA-256 `<meta>` CSP (`default-src 'none'; script-src 'none'; ...`), inline SVG **Workspace Spend vs Savings Comparison Chart** (`#digestWorkspaceChart`), zero external URLs, `escDigestHtml = (v) => escHtml(defangUrls(cleanSecretSafe(v)))`, and strict badge allowlists.
- CLI `agentrelay digest [--period daily|weekly|monthly] [--profile ledger|balanced|bulk-heavy|deep-review] [--workspace <name>] [--monthly-budget <usd>] [--text|--json|--markdown|--webhook-json] [--html <path>|--out <path>] [--strict]`. Dispatched BEFORE `createHub()` so invalid flags, blank `=`-syntax values, synthetic profiles, and `chmod 444` read-only SQLite files never create or write a database; writes files via `O_NOFOLLOW` + `0o600`; exits `2` on `--strict` + `ACTION_REQUIRED`. Legacy v1.7.0 `agentrelay digest [--days 14] [--csv]` remains 100% backwards compatible.
- REST `GET /api/digest` executive mode (triggered by `period`, `profile`, or `monthlyBudgetUsd`) behind `isAuthorized(req)` + loopback Host guard, strict 4-param allowlist (`period`, `profile`, `workspace`, `monthlyBudgetUsd`; `400` zero reflection, static `500` `{ error: 'internal digest error' }`), and full security headers.
- **Executive Multi-Workspace Digest dashboard card** (`#v280DigestSection`, script `#v280DigestPanelScript`). Dark-mode card with Period & Profile controls, Refresh button (zero new `<form>` — still `13` total / `12` delegated), Executive Status badge (`HEALTHY`/`ATTENTION`/`ACTION_REQUIRED`), Forecast/Advisor/Breaker pills, 6 PoP KPI tiles, Workspace Leaderboard, and Top Executive Action Items built 100% with safe DOM APIs (zero `innerHTML`, zero `style=`, zero `on*=`, zero CDNs).
- Expanded `test/digest.test.mjs` with comprehensive v2.8.0 unit, security, CLI, REST, `vm` sandbox, and real headless `google-chrome` UI + `file://` HTML report verification tests.

### Security
- Hardened `v2.7.0` Anomaly Detector (`src/anomalies.mjs` & `src/ui/index.html`) across all 5 audit findings (`F-01..F-05`): `ANOMALIES_MIN_BUDGET_USD = 0.01`, unrounded `rawDailyPace` velocity ratio clamped to `1e6`, `configuredMonthly`/SQLite `monthlyCapUsd` clamped to `<= 1_000_000`, `detectRunawayRetryLoops()` & `report.anomalies` capped at `50` with exact `circuitBreaker.counts` + `anomaliesTruncated`, `spendSpikeCutoffUsd` threshold monotonicity fix, overflow-safe `computeMedian()`, finite `computeRobustZ()`, bounded `nowMs`, UI `zThreshold` null/blank guard, and HTTP 401 stale error clearing.

### Changed
- Version bumped to **2.8.0** (`package.json`, `APP_VERSION`, MCP `serverInfo.version`). Zero runtime & dev dependencies preserved.

## [2.7.0] — 2026-12-29 — Spend Spike & Quota Anomaly Detector + Circuit-Breaker Evaluator, Airgapped Dark-Mode SVG HTML Report, `GET /api/anomalies`, and Spend Anomaly Monitor dashboard card

### Added
- **Spend Spike & Quota Anomaly Detector + Circuit-Breaker Evaluator** (`src/anomalies.mjs`). Pure, zero-dependency, read-only statistical anomaly engine (`computeSpendAnomalies()`, `buildSpendAnomalies()`, `buildAnomaliesHtmlReport()`) analyzing real SQLite ledger rows (`{ readOnly: true }` + `PRAGMA query_only = ON`, bounded `<= 250,000` rows, lookback `1..90` days) OR deterministic synthetic profiles (`clean`, `runaway-loop`, `tier-drift`):
  - **Robust Rolling Baselines:** computes rolling daily USD spend and token baselines using **Median + MAD** (Median Absolute Deviation) and **Robust Z-scores** (`0.6745 * (x - median) / MAD`) so a single spike never corrupts its own baseline.
  - **5 Concrete Anomaly Classes:**
    1. `DAILY_SPEND_SPIKE`: daily USD spend exceeding `zThreshold` (default `3.0`) robust-Z above rolling median (or `> 2.5×` median with `$0.50` floor).
    2. `RUNAWAY_RETRY_LOOP`: burst of `>= 10` requests to the same `(workspace, tier)` within a 5-minute sliding window.
    3. `CLOUD_TIER_DRIFT`: recent 3-day cloud spend share jumped `>= +15pp` over prior baseline share (silent fallback / misrouted bulk traffic).
    4. `TOKEN_BLOAT_OUTLIER`: individual requests exceeding `5×` median output or input tokens (runaway context or uncapped thinking).
    5. `BUDGET_VELOCITY_BREACH`: trailing 24h burn rate `>= 2×` sustainable daily pace (`monthlyBudgetUsd / 30`).
  - **Circuit-Breaker Evaluator & Risk Score (`0..100`):** evaluates `CLOSED` (healthy), `HALF_OPEN` (medium anomaly warning), and `OPEN` (high/critical runaway spend, loop, or velocity breach requiring immediate throttle).
  - **Renderers:** `formatAnomaliesText()`, `formatAnomaliesJson()`, `formatAnomaliesMarkdown()`, and **Standalone Airgapped Dark-Mode Executive SVG HTML Report** `formatAnomaliesHtml()` with exact SHA-256 `<meta>` CSP (`default-src 'none'; script-src 'none'; ...`), inline SVG **Daily Spend & Anomaly Threshold Sparkline/Bar Chart** (`#anomalyDailyChart`), zero external URLs, `escAnomalyHtml = (v) => escHtml(defangUrls(cleanSecretSafe(v)))`, strict state/severity badge allowlists, and resilience to direct malformed calls.
  - Hardened with `cleanSecretSafe(s)` (scrub → strip ANSI/control → re-scrub BEFORE truncation, immune to ANSI-split secrets), `null`/non-object row guards, finite numeric bounds (`<= 1e9` USD / `<= 1e12` tokens), pipe-stripped `safeCode()`, null-prototype lookup maps, and `Object.hasOwn(...)`.
- CLI `agentrelay anomalies [--days 30] [--profile ledger|clean|runaway-loop|tier-drift] [--workspace <name>] [--monthly-budget <usd>] [--z-threshold <n>] [--text|--json|--markdown] [--html <path>|--out <path>] [--strict]`. Dispatched BEFORE `createHub()` via `resolveDbPathNoCreate()` + `{ readOnly: true }` + `PRAGMA query_only = ON` so invalid/blank/synthetic runs and `chmod 444` read-only DBs never create or write a database file. Rejects blank `=`-syntax values across every `valueFlag`, writes files safely via `writeFileSecureNoFollow()` (`O_NOFOLLOW` + `0o600`), and exits `2` on `--strict` + `OPEN`.
- REST `GET /api/anomalies` (read-only JSON behind `isAuthorized(req)` and loopback Host guard, strict 5-param query allowlist `days`, `profile`, `workspace`, `monthlyBudgetUsd`, `zThreshold` returning `400` without reflecting untrusted input, static `500` `{ error: 'internal anomalies error' }`, `nosniff`, `no-store`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `CSP: default-src 'none'; frame-ancestors 'none'`).
- **Spend Anomaly & Circuit-Breaker Monitor dashboard card** (`#v270AnomaliesSection`, script `#v270AnomaliesPanelScript`). Features Profile & Lookback selectors, Scan Anomalies button (no new `<form>` — still `13` total / `12` delegated), Circuit-Breaker badge (`CLOSED`/`HALF_OPEN`/`OPEN`), Risk Score + 6 KPI tiles, and Ranked Anomalies table built 100% with safe DOM APIs (`document.createElement` + `textContent` + `replaceChildren()`, zero `innerHTML`, zero `style=`, zero `on*=`, zero external CDNs, null-prototype allowlist maps, finite guards, JSON `null` guard).
- `test/anomalies.test.mjs` covering statistical baselines, all 5 anomaly detectors, all 3 circuit-breaker states (`CLOSED`/`HALF_OPEN`/`OPEN`), synthetic profiles, security hardening (ANSI-split secret scrub, `[null]` rows, pipe chars in `safeCode()`, blank `=`-syntax rejection, `O_NOFOLLOW` + `0o600`, `chmod 444` read-only DB, zero DB creation on invalid/synthetic runs, SHA-256 CSP hash match, zero `innerHTML`, null-prototype fallbacks), CLI, REST, `vm` sandbox, and real headless `google-chrome` UI + `file://` HTML report verification.

### Changed
- Version bumped to **2.7.0** (`package.json`, `APP_VERSION`, MCP `serverInfo.version`). Zero runtime & dev dependencies preserved.

## [2.6.0] — 2026-12-29 — Routing Policy Benchmark & Misroute-Cost Evaluator, Airgapped Dark-Mode SVG HTML Report, `GET /api/bench`, and Routing Benchmark dashboard card

### Added
- **Routing Policy Benchmark & Misroute-Cost Evaluator** (`src/bench.mjs`). Pure, zero-dependency, read-only routing accuracy and misroute-cost evaluator (`classifyRequest()`, `computeRoutingBenchmark()`, `buildRoutingBenchmark()`, `buildBenchHtmlReport()`) evaluating AgentRelay's real `classifyTaskForTier` / `recommendTier` routing rules against:
  - **Built-in Deterministic Golden Benchmark Suite** (`--source golden`, default): `24` realistic, labeled prompts spanning all 3 tiers (`8` Tier 1 free local: bulk summary, CSV transform, short email draft, log cleanup; `8` Tier 2 low-cost overflow: >15k-char solicitation PDF, FAR/DFARS/NMR compliance audit, trade-off review, multi-file log diff; `8` Tier 3 primary cloud: interactive tool loop, multi-file refactor, live browser/MCP orchestration, final verification).
  - **Historical Ledger Replay Audit** (`--source ledger`): compares actual historical ledger tier assignments (read-only SQLite `{ readOnly: true }` + `PRAGMA query_only = ON`, bounded `<= 250,000` rows, lookback `1..90` days) against optimal policy tiers to quantify exact **Misroute Cost Leakage (USD)** and **Savings Capture Rate (%)**.
  - **Metrics:** overall **Routing Accuracy (%)**, per-tier **Precision / Recall / F1** (`local`, `overflow`, `cloud`) + **Macro F1 (%)**, **3×3 Confusion Matrix**, **Misroute Cost Leakage (USD)**, **Savings Capture (%)**, **p50/p95 Routing Engine Latency (µs)**, and **Benchmark Grade** (`PASS` `>= 90%`, `WARN` `75–89.9%`, `FAIL` `< 75%`).
  - **A/B Policy Threshold Overrides:** `--local-max-chars`, `--overflow-min-chars`, `--local-max-output-tokens` with automatic invariant enforcement (`localMaxChars <= overflowMinChars`, cleanly returning HTTP `400` / CLI exit `1` if inverted).
  - **Renderers:** `formatBenchText()`, `formatBenchJson()`, `formatBenchMarkdown()`, and **Standalone Airgapped Dark-Mode Executive SVG HTML Report** `formatBenchHtml()` with exact SHA-256 `<meta>` CSP (`default-src 'none'; script-src 'none'; ...`), inline SVG Per-Tier F1 Bar Chart and 3×3 Confusion Matrix heatmap, zero external URLs, `defangUrls()`, `escHtml()`, and `scrubSecrets()`.
  - Hardened with finite numeric bounds (`<= 1e9` USD / `<= 1e12` tokens), secret scrubbing + ANSI/control-char stripping before 128-char truncation, null-prototype lookup maps, and `Object.hasOwn(...)`.
- CLI `agentrelay bench [--source golden|ledger] [--days 30] [--workspace <name>] [--local-max-chars <n>] [--overflow-min-chars <n>] [--local-max-output-tokens <n>] [--text|--json|--markdown] [--html <path>|--out <path>] [--strict]`. Dispatched BEFORE `createHub()` via `resolveDbPathNoCreate()` + `{ readOnly: true }` + `PRAGMA query_only = ON` so invalid/blank/inverted invocations, golden runs, and `chmod 444` read-only DBs never create or write a database file. Rejects blank `=`-syntax values for every flag in `valueFlags`, writes files safely via `writeFileSecureNoFollow()` (`O_NOFOLLOW` + `0o600`), and exits `2` on `--strict` + `FAIL`.
- REST `GET /api/bench` (read-only JSON behind `isAuthorized(req)` and loopback Host guard, strict query allowlist returning `400` on unknown / duplicate / blank / inverted / out-of-bounds params without echoing untrusted input, static `500` on internal error, `nosniff`, `no-store`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `CSP: default-src 'none'; frame-ancestors 'none'`).
- **Routing Benchmark & Accuracy Evaluator dashboard card** (`#v260BenchSection`, script `#v260BenchPanelScript`). Features Source (`golden`/`ledger`) & Lookback selectors, Run Benchmark button (no new `<form>` — still `13` total / `12` delegated), Accuracy + Grade badge, 6 KPI tiles (Accuracy %, Local/Overflow/Cloud F1, Misroute Leakage USD, Savings Capture %), 3×3 Confusion Matrix table, and Case Breakdown table built 100% with safe DOM APIs (`document.createElement` + `textContent` + `replaceChildren()`, zero `innerHTML`, zero `style=`, zero `on*=`, zero external CDNs, null-prototype allowlist maps, finite guards, JSON `null` guard).
- `test/bench.test.mjs` covering unit logic, 24-prompt Golden Suite, Ledger Replay Audit, A/B threshold overrides & inverted-threshold rejection, security hardening (blank `=`-syntax rejection, ANSI/OSC-52 stripping, `Infinity`/`NaN` clamping, `O_NOFOLLOW` + `0o600`, `chmod 444` read-only DB, zero DB creation on invalid/golden runs, SHA-256 CSP hash match, zero `innerHTML`, null-prototype fallbacks), CLI, REST, `vm` sandbox, and real headless `google-chrome` verification for both the dashboard card and `file://` HTML report.

### Changed
- Version bumped to **2.6.0** (`package.json`, `APP_VERSION`, MCP `serverInfo.version`). Zero runtime & dev dependencies preserved.

## [2.5.0] — 2026-12-29 — Routing Policy Diff & Cost/Quota Recommendation Advisor, Airgapped Dark-Mode SVG HTML Report, `GET /api/advise`, and Policy Optimization Advisor dashboard card

### Added
- **Routing Policy Optimizer & Recommendation Advisor** (`src/advisor.mjs`). Pure, zero-dependency, read-only policy optimization engine (`computePolicyAdvice()`, `buildPolicyAdvice()`, `buildAdvisorHtmlReport()`) that analyzes historical ledger entries (read-only SQLite `{ readOnly: true }` + `PRAGMA query_only = ON`, bounded `<= 250,000` rows, lookback `1..90` days) OR deterministic synthetic workload profiles (`balanced`, `bulk-heavy`, `deep-review`):
  - **Ranked Actionable Savings & Quota Recommendations** (sorted by monthly USD & cloud-token impact):
    - `LOCAL_OFFLOAD_SHORT_CLOUD`: Tier 3 cloud calls `<= 250` output tokens eligible for free Tier 1 local offload
    - `OVERFLOW_LARGE_CONTEXT`: Large-context (`> 15k` chars) calls routing to cloud instead of low-cost Tier 2 overflow
    - `WORKSPACE_BURN_HOTSPOT`: Dominant workspace spend concentration needing `preferLocal` / dedicated monthly cap
    - `PEAK_HOUR_QUOTA_PRESSURE`: Peak UTC-hour cloud burst or budget cap pressure needing higher `cloudReservePct`
    - `SLA_LATENCY_BOTTLENECK`: Tail latency bottleneck (`> 10s` SLA or oversized Tier 1 local generations)
  - **Side-by-Side Routing Policy Diff** (`current` vs `recommended` thresholds for `localMaxChars`, `overflowMinChars`, `localMaxOutputTokens`, `cloudReservePct`) backed by an exact non-double-counted counterfactual replay computing projected monthly USD savings, cloud quota % preserved, and p95 latency delta (ms).
  - **Health Score (`0..100`) & Optimization Grade** (`OPTIMAL` / `TUNABLE` / `UNDER_OPTIMIZED`).
  - **Renderers:** `formatAdvisorText()`, `formatAdvisorJson()`, `formatAdvisorMarkdown()`, and **Standalone Airgapped Dark-Mode Executive HTML Report** `formatAdvisorHtml()` with SHA-256 `<meta>` CSP (`default-src 'none'; script-src 'none'; ...`), inline SVG Optimization Impact Bar Chart, zero external URLs, `defangUrls()`, `escHtml()`, and `scrubSecrets()`.
  - Hardened with finite numeric bounds (`<= 1e9` USD / `<= 1e12` tokens), secret scrubbing before 128-char workspace truncation, null-prototype lookup maps, and `Object.hasOwn(...)`.
- CLI `agentrelay advise [--days 30] [--profile ledger|balanced|bulk-heavy|deep-review] [--workspace <name>] [--monthly-budget <usd>] [--text|--json|--markdown] [--html <path>|--out <path>] [--strict]`. Dispatched BEFORE `createHub()` via `resolveDbPathNoCreate()` + `{ readOnly: true }` + `PRAGMA query_only = ON` so invalid invocations, synthetic profiles, and `chmod 444` read-only DBs never write to disk. Rejects blank `--out`/`--html` and mutual exclusion, writes files via `writeFileSecureNoFollow()` (`O_NOFOLLOW` + `0o600`), and exits `2` on `--strict` + `UNDER_OPTIMIZED`.
- REST `GET /api/advise` (read-only JSON behind `isAuthorized(req)` and loopback Host guard, strict query allowlist returning `400` on unknown / duplicate / out-of-bounds params without echoing untrusted input, `nosniff`, `no-store`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `CSP: default-src 'none'; frame-ancestors 'none'`).
- **Policy Optimization Advisor dashboard card** (`#v250AdvisorSection`, script `#v250AdvisorPanelScript`). Features lookback and workload profile selectors, Refresh button (no new `<form>` — still `13` total / `12` delegated), Health Score + Grade badge, Projected Monthly Savings & Cloud Quota Saved KPI tiles, Side-by-Side Policy Diff table, and Ranked Recommendations table built 100% with safe DOM APIs (`document.createElement` + `textContent` + `replaceChildren()`, zero `innerHTML`, zero `style=`, zero `on*=`, zero external CDNs).
- `test/advisor.test.mjs` covering unit logic, all 5 recommendation detectors, exact counterfactual policy diff, health score/grade transitions, security hardening (`Infinity`/`NaN`, `O_NOFOLLOW` + `0o600`, `chmod 444` read-only DB, zero DB creation on invalid/synthetic runs, secret scrubbing before truncation, `defangUrls()`, SHA-256 CSP hash match, zero `innerHTML`), CLI, REST, `vm` sandbox, and real headless `google-chrome` verification for both the dashboard card and `file://` HTML report.

### Changed
- Version bumped to **2.5.0** (`package.json`, `APP_VERSION`, MCP `serverInfo.version`). Zero runtime & dev dependencies preserved.

## [2.4.0] — 2026-12-29 — Routing Policy Chaos & Fallback Simulator, 5-Scenario Resilience Matrix, `GET /api/simulate`, and Routing Chaos & Fallback Resilience dashboard card

### Added
- **Routing Policy Chaos & Fallback Simulator** (`src/simulate.mjs`). Pure, zero-dependency, read-only chaos engine (`computeChaosSimulation()`, `buildChaosSimulation()`, `compareSimulationScenarios()`) that replays either the user's real historical ledger rows (read-only SQLite `PRAGMA query_only = ON`, bounded `<= 250,000` rows, lookback `1..90` days) OR deterministic synthetic workload profiles (`balanced`, `bulk-heavy`, `deep-review`) under 5 configurable fault scenarios:
  - `baseline` (all tiers healthy)
  - `local-down` (Tier 1 `lm-studio-local` unreachable → routes to Tier 2 `overflow` or Tier 3 `cloud` per `--fallback-tier`)
  - `local-cold-start` (Tier 1 VRAM cold-start wake-up + retry overhead on first burst and post-idle gaps)
  - `overflow-quota-hit` (Tier 2 OpenRouter credits exhausted → spills to Tier 3 `cloud`)
  - `budget-cap-enforced` (monthly USD cap hard-stop triggers strict local-only downgrade mode)
  - Computes side-by-side **Baseline vs Simulated** metrics: tier distribution (`local`/`overflow`/`cloud` counts, %, USD spend), total USD spend, delta USD & %, p50/p95 latency ms, SLA breach count & % (exceeding configurable `--sla-ms`, default `15000`), and resilience grade (`RESILIENT` / `DEGRADED` / `EXPOSED`).
  - `compareSimulationScenarios()` runs all 5 scenarios in one pass and outputs a deterministic **Resilience Matrix** (`--all-scenarios`), with `--text`, `--json`, and `--markdown` renderers.
  - Hardened with finite numeric bounds (`<= 1e9` USD / `<= 1e12` tokens), secret scrubbing before truncation, null-prototype lookup maps, and `Object.hasOwn(...)`.
- CLI `agentrelay simulate [--days 30] [--scenario local-down|local-cold-start|overflow-quota-hit|budget-cap-enforced|baseline] [--all-scenarios] [--fallback-tier overflow|cloud] [--monthly-budget <usd>] [--sla-ms <ms>] [--profile ledger|balanced|bulk-heavy|deep-review] [--workspace <name>] [--text|--json|--markdown] [--out <path>] [--strict]`. Enforces strict flag validation (`flags = Object.create(null)`), rejects blank `--out`, writes files safely via `writeFileSecureNoFollow()` (`O_NOFOLLOW` + `0o600`), exits `2` on `--strict` + `EXPOSED`, and preserves full backwards compatibility for v1.0.0 single-task `agentrelay simulate --type ...`.
- REST `GET /api/simulate` (read-only JSON behind `isAuthorized(req)` and loopback Host guard, strict query allowlist returning `400` on unknown / duplicate / out-of-bounds params without echoing untrusted input, `nosniff`, `no-store`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `CSP: default-src 'none'; frame-ancestors 'none'`).
- **Routing Chaos & Fallback Resilience dashboard card** (`#v240SimulateSection`, script `#v240SimulatePanelScript`). Features scenario, fallback-tier, SLA threshold, and workload profile selectors, Run Simulation button, Resilience Grade badge (`RESILIENT`/`DEGRADED`/`EXPOSED`), KPI summary strip, and 5-scenario resilience matrix table built 100% with safe DOM nodes (`document.createElement` + `textContent` + `replaceChildren()`, zero `innerHTML`, zero `<form>`, zero `style=`, zero `on*=`, zero external CDNs).
- `test/simulate.test.mjs` covering all 5 fault scenarios, synthetic profiles, `PRAGMA query_only = ON` read-only SQLite enforcement, `compareSimulationScenarios()` Resilience Matrix, security hardening (finite bounds, prototype keys, unknown query params, symlink `O_NOFOLLOW` + `0o600`, secret scrubbing before truncation, zero `innerHTML`), CLI, REST, `vm` sandbox, and real headless `google-chrome` dashboard verification.

### Changed
- Version bumped to **2.4.0** (`package.json`, `APP_VERSION`, MCP `serverInfo.version`). Zero runtime & dev dependencies preserved.

## [2.3.0] — 2026-12-29 — Budget Burn & Quota Forecast Simulator, Airgapped Dark-Mode Executive SVG HTML Report, Budget Forecast dashboard card

### Added
- **Budget Burn & Quota Forecast Simulator** (`src/forecast.mjs`). Pure, deterministic forecaster (`computeBudgetForecast()`, `buildBudgetForecast()`) reading AgentRelay's SQLite ledger (`hub.getLedgerPaceRows()` + `hub.getBudget()`) or a raw SQLite `DatabaseSync` read-only with zero network calls:
  - Computes linear + 7d-weighted daily spend, request, and token burn velocity (`65%` 7d recent / `35%` lookback linear) overall and across `local` / `overflow` / `cloud` tiers.
  - Projects **7-day**, **30-day**, and **End-of-Month (EOM)** spend & request burn (UTC calendar month MTD actual + weighted remainder).
  - Estimates exact **days until monthly budget cap exhaustion** and projected exhaustion date (`--monthly-budget <usd>`, falling back to the hub's configured monthly cap when omitted).
  - Simulates **what-if cloud offload savings** (`--offload-pct 0..100`, `--offload-target local|overflow`) shifting Tier 3 cloud burn to free Tier 1 local or low-cost Tier 2 overflow, including a `0% / 25% / 50% / 75% / 100%` scenario ladder and simulated status transition.
  - Flags `ON_TRACK`, `AT_RISK` (≥ 80% projected monthly utilization or tight runway), and `OVER_BUDGET`.
  - Renderers: `formatForecastText()`, `formatForecastJson()`, `formatForecastMarkdown()`, and `formatForecastHtml()`.
- **Standalone Airgapped Dark-Mode Executive SVG HTML Report** (`formatForecastHtml()`, `buildForecastHtmlReport()`):
  - Crisp dark-mode executive HTML report with two inline SVG charts (**Monthly Cumulative Burn Curve** and **30-Day Tier Spend & Offload Savings Bar Chart**), KPI summary cards, per-tier breakdown table, and offload scenario ladder.
  - 100% airgapped: zero `<script>`, zero `on*=` handlers, zero inline `style=` attributes, zero `<form>`, zero external URLs/CDNs, strict `<meta>` SHA-256 CSP, and full HTML escaping + secret scrubbing + URL defanging.
- CLI `agentrelay forecast [--days 30] [--workspace <w>] [--monthly-budget <usd>] [--offload-pct 0..100] [--offload-target local|overflow] [--text | --json | --markdown] [--html <path>] [--out file] [--strict]`. `--strict` exits with code **2** on `OVER_BUDGET`; bad, unknown, or conflicting flags exit with code 1.
- REST `GET /api/forecast` (read-only, behind password auth and loopback Host check, `nosniff`, `no-store`, strict query allowlist returning `400` on unknown / repeated / out-of-bounds params).
- **Budget Forecast & Offload Simulator dashboard card** (`#v230ForecastSection`, script `#v230ForecastPanelScript`). Includes lookback, monthly cap, cloud offload %, and offload target selectors, Refresh, `ON_TRACK`/`AT_RISK`/`OVER_BUDGET` status badge, runway & simulated status pills, 6-tile KPI strip, and per-tier projection table. Wired exclusively via `addEventListener` inside the nonce'd script with zero `<form>`, `style=`, `on*=`, or external CDN URLs.
- `test/forecast.test.mjs` covering velocity & horizon projections, exact exhaustion math, what-if offload simulation, secret scrubbing, standalone dark-mode SVG HTML report + `file://` headless Chrome airgap check, CLI (`--json`, `--markdown`, `--html`, `--strict` exit 2), REST contract, `vm` sandbox XSS/CSP checks, and dashboard headless Chrome verification.

### Changed
- Version bumped to **2.3.0** (`package.json`, `APP_VERSION`, MCP `serverInfo`). Zero runtime & dev dependencies preserved.

## [2.2.0] — 2026-12-28 — Provider SLA compliance monitor, read-only offline webhook payload preview & SSRF validator, Provider SLA Health dashboard card

### Added
- **Provider SLA Monitor** (`src/sla.mjs`). Computes per-provider and per-tier SLA compliance from AgentRelay's SQLite ledger (`hub.getLedgerCompareRows()`) or a standalone JSONL ledger file (`parseJsonlLedger()` / `buildSlaReportFromJsonl()`), read-only with zero network calls:
  - Per-provider (`(tier, provider)`), per-tier (`local`, `overflow`, `cloud`), and overall metrics: `requests`, `availabilityPct`, `p50LatencyMs`, `p95LatencyMs`, `p99LatencyMs`, `avgLatencyMs`, `errorRatePct`, `failoverRatePct`, `totalCostUsd`, and `costPer1kRequestsUsd`.
  - Configurable SLA targets: `--min-availability` (default `99.0%`, `0..100`), `--max-p95-ms` (default `2500 ms`, `1..300000`), and `--max-error-rate` (default `2.0%`, `0..100`).
  - Crisp `PASS` / `WARN` / `BREACH` verdicts per provider route and overall (`BREACH` when any target is violated; `WARN` when near a threshold or failover rate ≥ 10%; `PASS` otherwise), sorted `BREACH` → `WARN` → `PASS`.
  - Renderers: `formatSlaText()`, `formatSlaMarkdown()`, and `formatSlaJson()` — all secret-scrubbed and Markdown / HTML-escaped.
- CLI `agentrelay sla [--days 14] [--workspace <w>] [--ledger file.jsonl] [--min-availability 99.0] [--max-p95-ms 2500] [--max-error-rate 2.0] [--text | --json | --markdown] [--out file] [--strict]`. `--strict` exits with code **2** on any `BREACH` for CI gating; invalid, unknown, or conflicting flags exit with code 1.
- **Read-Only Offline Webhook Payload Preview & SSRF Validator** (`src/webhook-preview.mjs`). Renders exact `slack`, `discord`, and `generic` JSON alert payloads (`warning`, `exceeded`, `alert_center`, `sla_breach`) and runs static SSRF URL safety checks (`validateWebhookUrlOffline()`) **100% offline with zero outbound HTTP requests and zero DNS lookups**:
  - Checks URL syntax/limits, embedded credentials, HTTPS scheme, static SSRF host guard (blocking cloud metadata, link-local, RFC1918/CGNAT/ULA private IPs, IPv4-mapped IPv6, `0.0.0.0/8`, multicast/broadcast), target provider domain match, and payload secret hygiene.
  - Raw webhook URLs and path/query tokens are never echoed anywhere — only `maskWebhookUrl()` (`https://host/***`) and `hostClass` appear.
- CLI `agentrelay alerts --preview`, `agentrelay alerts preview`, and `agentrelay webhook-preview [--target generic|slack|discord] [--event warning|exceeded|alert_center|sla_breach] [--url https://...] [--json | --markdown | --text] [--out file] [--strict]`. `--strict` exits with code **2** when static SSRF checks fail.
- REST `GET /api/sla` and `GET /api/alerts/preview` (read-only, behind password auth and the loopback Host check, `nosniff`, `no-store`, strict query allowlists returning `400` on unknown / repeated / out-of-bounds params).
- **Provider SLA Health dashboard card** (`#v220SlaSection`, script `#v220SlaPanelScript`). Includes lookback, min availability, max p95 latency, and max error rate selectors, Refresh, overall `PASS`/`WARN`/`BREACH` badge, counter pills, 6-tile KPI strip, and per-provider SLA table. Wired exclusively via `addEventListener` inside the nonce'd script with zero `<form>`, `style=`, `on*=`, or external CDN URLs.
- `test/sla-and-preview.test.mjs` covering SLA metrics, verdict boundaries, JSONL parsing, 100% offline webhook preview & SSRF matrix, CLI & REST contracts, CSP/XSS checks in a `vm` sandbox, and a headless `google-chrome` browser verification.

### Changed
- Version bumped to **2.2.0** (`package.json`, `APP_VERSION`, MCP `serverInfo`). Zero runtime dependencies preserved.

## [2.1.0] — 2026-12-27 — Deterministic active alerts & incident runbook center, `agentrelay alerts`, `GET /api/alerts`, Active Alerts & Incident Runbooks card

### Added
- **Alert center** (`src/alert-center.mjs`). `buildAlertCenter(hub, { days, workspace, minSeverity, passwordEnabled, host, appVersion })` reads the existing engines read-only (pace forecast, spend digest, posture audit, cost matrix, budget status, workspace caps, live tier health) and hands them to the pure, deterministic `computeAlertCenter()`. It makes no network calls and no database writes.
  - Triggers, one alert per distinct cause with a stable `id` of `<CODE>:<scope>`:
    - `BUDGET_PROJECTED_BREACH` (CRITICAL, BUDGET): the pace forecast is `PROJECTED_BREACH`, or the daily / monthly / workspace Tier 2 cap is ≥ 90 % used
    - `SECURITY_POSTURE_FAIL` (CRITICAL, SECURITY): one alert per posture audit check at FAIL
    - `ERROR_RATE_SPIKE` (HIGH, RELIABILITY) and `SPEND_SPIKE` (HIGH, COST_DRIFT), from the digest. The spend-spike runbook names the top-cost non-local route.
    - `LOCAL_TIER_OFFLINE_OR_DROP` (MEDIUM, LOCAL_OFFLOAD): every registered local Tier 1 AI is offline, or the digest reports `LOCAL_OFFLOAD_DROP`
    - `LATENCY_DEGRADATION` (MEDIUM, RELIABILITY), from the digest's `LATENCY_SPIKE`
    - `SECURITY_POSTURE_WARN` (INFO, SECURITY): one summary of every audit WARN
  - Every alert carries `severity`, `category`, `title`, `summary`, `metricValue`, `threshold`, `unit`, `workspace`, `source` and a one-line **`runbookAction`**.
  - Alerts are sorted by severity, then category, then id. Duplicates are collapsed, and the same inputs always give byte-identical output.
  - The alert level is `CRITICAL` if any alert is CRITICAL, `DEGRADED` if any is HIGH / MEDIUM, `ADVISORY` if only INFO alerts are open, and `CLEAR` otherwise. It is computed over **all** alerts. `minSeverity` only filters the displayed list (`shownCount` / `hiddenCount`).
  - Secrets: workspace names never enter ids (a 10-hex SHA-256 tag is used instead). Every string is scrubbed of API-key / bearer-token / AWS-key shaped substrings, and the Markdown / CSV renderers scrub again.
  - Renderers: `formatAlertsMarkdown()` (incident queue + numbered runbooks, Markdown / HTML-escaped), `formatAlertsJson()` and `formatAlertsCsv()` (RFC 4180, formula-safe).
- CLI `agentrelay alerts [--days 14] [--workspace <w>] [--min-severity info|medium|high|critical] [--json | --markdown | --csv] [--out file] [--fail-on high|critical]`. Markdown is the default. `--fail-on` exits with code **2** when any alert at or above that severity is open, even one hidden by `--min-severity`, so cron / CI can page on it. A bad, unknown, valueless or conflicting flag exits with code 1.
- REST `GET /api/alerts` (read-only, behind the password and the loopback Host check, `nosniff`, `no-store`). Only `days` (2–90), `workspace` (≤ 128 printable characters) and `minSeverity` are accepted, once each. Anything else returns `400` without echoing the input.
- **Active Alerts & Incident Runbooks dashboard card** (`#v210AlertsSection`, script `#v210AlertsPanelScript`). It has lookback and minimum-severity pickers, Refresh, an alert-level badge, per-severity counters and a priority table with the runbook action for each alert. Everything is wired with `addEventListener` inside the nonce'd script, with no `<form>`, `style=` or `on*=` attributes. Every value is HTML-escaped, and severities, categories and levels are allow-listed.
- `test/alerts.test.mjs` (47 tests), including a headless `google-chrome` run that requires zero console errors, zero CSP violations, zero 404 responses, zero third-party requests and zero executed XSS.

### Changed
- Bare `agentrelay alerts` now prints the alert center. The budget webhook status that it used to print is still available as `agentrelay alerts status`. `alerts set` and `alerts clear` are unchanged.
- Version bumped to **2.1.0** (`package.json`, `APP_VERSION`, MCP `serverInfo`). There are still zero runtime dependencies.

## [2.0.0] — 2026-12-27 — Secret-safe policy bundle export / diff, airgapped HTML executive report, Policy Bundle & Checksum card

### Added
- **Policy bundle export** (`src/bundle.mjs`). `exportBundle(hub, { appVersion })` uses read-only getters to build a deterministic, versioned bundle: `{ format: 'agentrelay-policy-bundle', schemaVersion: '2.0', appVersion, secretFree, redactions, stats, payload, checksum }`.
  - `payload` holds `privacy`, `budget`, `routingRules`, `coldStart`, `workspacePolicies`, `tiers` (with their registered AIs) and `webhooks`.
  - `checksum.value` is the SHA-256 of `canonicalJson(payload)`.
  - Keys are sorted recursively and lists are sorted by their natural key. The bundle has no timestamps.
  - The pure core is `buildBundle()`. Helpers: `computeBundleChecksum()`, `verifyBundle()` (checksum and secret-material scan, by path only), `validateBundleShape()`, `parseBundleText()` (limited to 1 MB; errors never echo the content), `classifyHost()` (no DNS) and `parseBundleQuery()`.
- **Secret scrubbing for bundles.**
  - Webhook and endpoint URLs are reduced to scheme + host + host class. Workspace notes, AI names / tasks / roles and the dashboard password are never read.
  - `stripSecrets()` drops secret-named keys and credentialed URLs, and redacts token-shaped values. A second pass redacts token-shaped object keys too.
  - A final scan throws instead of exporting anything secret-shaped.
- **Structural diff.** `diffBundles(current, candidate)` returns `{ format: 'agentrelay-policy-bundle-diff', current, candidate, identical, summary, added, removed, changed, breakingChanges, costRiskFlags, securityRiskFlags }`. Paths are keyed by workspace, tier, id or kind (`workspacePolicies["alpha"].monthlyCapUsd`), and primitive lists are compared as sets. Each flag is `{ code, path, message, from, to }`. Everything in the output is scrubbed again.
  - Breaking: `schema_version_changed`, `workspace_policy_removed`, `tier_removed`, `agent_removed`, `webhook_removed`, `chars_per_token_changed`.
  - Cost: `budget_cap_raised`, `budget_cap_removed`, `alert_threshold_raised`, `auto_downgrade_disabled`, `long_context_threshold_lowered`, `workspace_cap_raised`, `workspace_cap_removed`, `workspace_local_offload_disabled`, `local_tier1_disabled`.
  - Security: `zdr_disabled`, `zdr_tier_removed`, `zdr_agent_allow_override`, `workspace_zdr_relaxed`, `webhook_private_host`, `webhook_plaintext_http`, `local_endpoint_public_host`, `checksum_mismatch`, `current_checksum_mismatch`, `secret_material`.
  - Verdicts: `IDENTICAL`, `SAFE`, `REVIEW`, `SECURITY_RISK`. Renderers: `formatBundleJson()`, `formatBundleMarkdown()`, `formatDiffJson()`, `formatDiffMarkdown()`, all Markdown / HTML-escaped.
- CLI `agentrelay bundle export [--out FILE] [--json | --markdown]` and `agentrelay bundle diff <fileA> <fileB> [--json | --markdown] [--strict]`. `--strict` exits with code 2 on any security risk flag. Exit code 1 covers an unknown flag, a value given to a boolean flag, `--json` with `--markdown`, wrong arity, a missing or non-file path, a file over 1 MB, malformed JSON or a non-bundle.
- REST `GET /api/bundle` (read-only, behind the password and the loopback Host check, `nosniff`, `no-store`, `X-Bundle-Checksum: sha256=<hex>`). `download=0|1|true|false` is the only parameter, and `download=1` adds `Content-Disposition: attachment`. An unknown parameter, a repeated parameter or a bad value returns `400`.
- **Airgapped executive HTML report** (`src/report-html.mjs`). `buildHtmlReport(hub, { days, workspace, passwordEnabled, host, appVersion, now })` combines `buildExecutiveReport`, `buildPaceForecast`, `buildCompareMatrix`, `buildSpendDigest` and `buildPostureAudit` into one HTML file.
  - The file has zero JavaScript, zero forms, zero inline handlers / styles and zero external resources. Its `<meta>` CSP is `default-src 'none'; style-src 'sha256-…'; script-src 'none'; …`.
  - It has light / dark / print styles and escapes every value with `escHtml()` (scrub → defang `scheme://` → escape).
  - CLI: `agentrelay report-html [--days 30] [--workspace <name>] [--host <h>] [--out file]`, with days 1–90. It writes to stdout when `--out` is omitted.
- **Policy Bundle & Checksum dashboard card** (`#v200BundleSection`, script `#v200BundlePanelScript`). It shows the schema version, SHA-256 checksum, secret-free pill, workspace / tier / AI / webhook counts, global ZDR and the workspace policy list. It has Refresh, Copy JSON (Clipboard API, with a fallback message when access is denied) and Download Bundle (a Blob of the exact bytes served) buttons. Only bundle-shaped responses with a 64-hex checksum enable Copy and Download, and a `401` shows an unlock hint.
- `test/bundle-and-report.test.mjs` (48 tests), including two headless Chrome runs: the dashboard card, and the report opened from `file://`.

### Changed
- `src/audit.mjs` now exports `isLoopbackHost()`, `privateAddressReason()` and `INTERNAL_SUFFIXES` for reuse by the bundle host classifier. Their behaviour is unchanged.
- Version bumped to **2.0.0** (`package.json`, `APP_VERSION`, MCP `serverInfo`). There are still zero runtime dependencies, and every existing CLI command, REST route, MCP tool and SQLite database keeps working.

## [1.9.0] — 2026-12-27 — Zero-CDN airgap dashboard, routing decision explainer, Routing Decision Explainer card, `agentrelay explain`

### Added
- **Routing decision explainer** (`src/explain.mjs`). `buildRoutingExplanation(hub, input)` reads the new read-only `hub.getRoutingSnapshot({ workspace })` (agents, Tier 2 budget and spend, routing rules, privacy policy, stored workspace policy; SELECTs only). The pure, deterministic `explainRouting(input, snapshot)` sends the sample task through the production decision path (`src/simulator.mjs` → `recommendTier()`) and returns:
  - `policy`: `source` is `workspace` (stored override) or `global`
  - `triggers`: every rule it evaluated, with `matched`, `effect` and `detail` (`requiresTools -> primary`, `accuracySensitive -> overflow`, `promptChars > <longContextChars> -> overflow`, `taskType=<t> -> <tier>`, `routine -> local`, `workspace preferLocal -> local`, `workspace requireZdr -> ZDR-only overflow`, `budgetThresholdExceeded -> auto-downgrade`, `budgetThresholdExceeded -> fallback`, `spend >= <alert>% of cap -> alert`, `no healthy local AI -> next tier`), plus `matchedTriggers`
  - `decision` (`tier`, `tierNumber`, `provider`, `model`, `agentId`, `hypotheticalAgent`, `fallback`, `downgradedToLocal`)
  - `fallbackChain`: ordered, each entry `selected` / `standby` / `blocked`; interactive work lists Tier 1 and Tier 2 under `excludedTiers`
  - `cost` (`estimatedCostUsd`, `cloudBaselineCostUsd`, `estimatedSavingsUsd`, `savingsPct`; honours `expectedOutputTokens = 0`)
  - `budget`, including the workspace cap and the hypothetical `simulatedSpendUsd`
  - `privacy` posture (`local-only` / `zdr-enforced` / `zdr-off` / `primary-cloud`)
  - an 8-step `trace`
  The output has no timestamps, so the same input and snapshot always give byte-identical output. Renderers: `formatExplainMarkdown()` (Markdown / HTML-escaped) and `formatExplainJson()`.
- CLI `agentrelay explain [--task <type>] [--chars N] [--out-tokens N] [--workspace <w>] [--accuracy-sensitive] [--requires-tools] [--simulated-spend <usd>] [--json | --markdown] [--out file]`. An invalid or missing value, an unknown flag, a stray argument, a value given to a boolean flag, `--json` with `--markdown`, or `--requires-tools` with a non-coding `--task` exits with code 1.
- REST `GET /api/explain` (read-only, behind the password and the loopback Host check, `nosniff`, `no-store`). Params: `task`, `chars` (0–2,000,000), `outTokens` (0–200,000), `workspace` (up to 128 printable characters), `accuracySensitive` and `requiresTools` (`0|1|true|false`), `simulatedSpendUsd` (0–1,000,000). An invalid, repeated, unknown or conflicting param returns `400`, and the error message never echoes the value.
- **Routing Decision Explainer dashboard card** (`#v190ExplainSection`, script `#v190ExplainPanelScript`). It has task, prompt chars, output tokens, workspace, extra Tier 2 spend, accuracy-sensitive and requires-tools controls plus an **Explain** button (Enter also works), and shows the tier badge, provider / model, policy and privacy pills, cost tiles, matched triggers, the fallback chain and the trace. Inputs are validated in the browser before any request is made. Responses that arrive after a newer request are dropped, and a locked board (`401`) shows an unlock hint.

### Changed
- **Zero-CDN airgap dashboard.** Removed the Google Fonts `<link>`s (`fonts.googleapis.com`, `fonts.gstatic.com`) and the `unpkg.com` popover polyfill. The dashboard now uses system UI and monospace font stacks and native `popover` support (Chrome 114+, Firefox 125+, Safari 17+). The CSP drops every third-party origin: `script-src 'nonce-…' 'self'`, `style-src 'self' 'unsafe-inline'`, `font-src 'self'`. The board makes zero outbound third-party requests, and headless Chrome tests no longer flake on font downloads.
- Replaced the last 11 inline `style=` attributes (markup and render templates) with utility classes. The budget meter width is now set through CSSOM. The served HTML has zero `style=` attributes.
- `hub.simulateRouting()` now builds its read-only snapshot through the shared `hub.getRoutingSnapshot()`; its behaviour is unchanged.

### Security
- Explainer output never contains secrets. Every string is scrubbed of API-key / bearer-token shaped substrings, workspace policy notes are never included, and the CLI reads no secret from argv. The card is wired only through `data-action="explain-run"` / `data-change-action="explain-input"` and `addEventListener`. It adds no `<form>` (still 13), no `style=` and no `on*=` attributes, and escapes every API value with `esc()` or sets it with `textContent`. Tiers, chain statuses and privacy postures are checked against allow-lists.

### Tests
- Added `test/explain.test.mjs` (44 tests). It covers input and query validation and bounds; every tier and trigger (the routine / long-context boundary at 15,000 chars, promotion, accuracy escalation, requires-tools exclusion, an unhealthy local AI, assumed defaults); workspace preferLocal, requireZdr exclusion and a $0 cap; budget pause vs auto-downgrade, including simulated spend stacking on real spend; exact token cost math; decision and cost parity with `hub.simulateRouting()`; privacy postures; determinism; secret scrubbing; read-only, zero-network hub use (fetch and `http.request` instrumented); the CLI (formats, `--out`, exit code 1 cases); the REST contract (bounds, repeated / unknown / conflicting params, auth, DNS-rebinding Host check, read-only); a third-party-origin scan of the dashboard HTML and CSP; the whole dashboard having zero `style=` and `on*=` attributes; the card's markup, wiring and escaping in a `vm` sandbox; the served nonce; and a headless `google-chrome` run. That run requires zero third-party requests, zero console errors, zero CSP violations, zero 404 responses, no executed XSS and no failed font loads.

## [1.8.0] — 2026-12-27 — Security & routing policy posture audit, Security & Policy Posture Audit card, `agentrelay audit`

### Added
- **Security & routing policy posture auditor** (`src/audit.mjs`). `buildPostureAudit(hub, { days, passwordEnabled, host })` takes a read-only snapshot of the privacy / ZDR policy, the Tier 2 budget, workspace policies, registered AIs, the alert webhook and recent ledger rows (`hub.getLedgerCompareRows()`). The pure, deterministic `computePostureAudit()` scores it against a fixed 10-check rubric without any network call:
  1. `dashboard_auth`: password set → PASS; open loopback → WARN; open non-loopback bind → FAIL
  2. `host_protection`: loopback bind (Host allow-list / DNS-rebinding guard active) → PASS; non-loopback with a password → WARN; without one → FAIL
  3. `local_tier1`: local traffic in the window, or an online local AI and no traffic yet → PASS; local AI offline or unused → WARN; none → FAIL
  4. `zdr_privacy`: global deny + overflow ZDR-marked + no "allow" overrides / relaxed workspaces → PASS; exceptions → WARN; guard OFF → FAIL
  5. `budget_guardrails`: both caps > 0, daily ≤ monthly, alert 1–99%, auto-downgrade ON → PASS; at least one cap but a weaker policy → WARN; no caps → FAIL
  6. `failover_redundancy`: an online overflow AI → PASS; only cloud or offline fallbacks → WARN; none → FAIL
  7. `webhook_ssrf`: none, or https on a public host → PASS; loopback `http://` test hook or an internal-looking name → WARN; anything the existing SSRF guard rejects (plaintext remote `http://`, metadata / link-local hosts, embedded credentials, non-https) or a private / CGNAT / unique-local IP (including IPv4-mapped IPv6) → FAIL
  8. `workspace_policy_coverage`: every active ledger workspace has an explicit policy → PASS; some → WARN; none → FAIL
  9. `secret_hygiene`: any API-key-shaped string (OpenRouter, Anthropic, OpenAI, GitHub, Slack, Google, AWS, bearer) or credential URL parameter in workspace names / notes, AI metadata, endpoint URLs or the webhook URL → FAIL
  10. `error_resilience`: error rate ≥ 10% → FAIL; ≥ 5%, fallback rate ≥ 25% or no telemetry → WARN
- Scoring: PASS = 10, WARN = 5, FAIL = 0, for a 0–100 `score`. `grade` is A ≥ 90, B ≥ 80, C ≥ 70, D ≥ 60, F below 60. The report also has `status` (FAIL if any check fails, else WARN if any warns, else PASS), `counts`, a `summary`, `telemetry` and, per check, `detail`, `remediation` and `evidence`.
- Renderers: `formatAuditMarkdown()` (names are Markdown / HTML-escaped), `formatAuditJson()` and `formatAuditCsv()` (RFC 4180, one `summary` row plus one `check` row per check, with `src/csv.mjs` formula neutralization).
- CLI `agentrelay audit [--days 7] [--host <h>] [--json | --markdown | --csv] [--out file] [--strict]`. `--strict` exits with code 2 when any check is `FAIL`, after writing the output. An invalid value, a missing value, an unknown flag (including `--password`, so secrets stay off argv), a stray argument or more than one output format exits with code 1. Dashboard auth is read from `AGENTRELAY_PASSWORD`; only whether it is set is used.
- REST `GET /api/audit` (read-only, behind the password and the loopback Host check, `nosniff`, `no-store`). It accepts only `days` (1–90, default 7). An out-of-range, malformed, repeated or unknown param returns `400`. The report reflects the running server's real auth and bind host.
- **Security & Policy Posture Audit dashboard card** (`src/ui/index.html`, `#v180AuditSection`, script `#v180AuditPanelScript`). It shows a grade badge, the score, PASS / WARN / FAIL counters, a meta line and a check table with status, points, detail and remediation, plus a telemetry window picker (1 / 7 / 14 / 30 / 90 days) and a Refresh button. Responses that arrive after a newer request are dropped, and a locked board (`401`) shows an unlock hint.

### Security
- Secrets never leave the auditor. Findings carry only a location label, the pattern family and `[REDACTED]`. Every string in the finished report is scrubbed again with the API-key / bearer patterns, so a key hidden in a workspace or AI name is masked too. The raw webhook URL is used only for validation; the report shows `maskWebhookUrl()` output (scheme + host). The server passes only a boolean "password set" into the audit.
- The card uses only `data-action="audit-refresh"` and `data-change-action="audit-days"`, handled with `addEventListener` in the nonce'd panel script. It adds no `<form>`, no `style=` attributes and no `on*=` attributes. Every API value goes through `esc()` before `innerHTML` or is set with `textContent`. Grades, statuses and check ids are checked against allow-lists, and numbers are coerced. The strict per-request CSP nonce, favicon, CSRF / Host / Origin checks, SSRF guards and webhook URL masking are unchanged.

### Tests
- Added `test/audit.test.mjs` (42 tests). It covers option and query validation; a hardened config scoring A / 100 and a misconfigured one scoring F / 0 (10 FAIL); point and grade boundaries; determinism; every check's PASS / WARN / FAIL matrix (auth × bind host, local tier, ZDR, budget, failover, 15 webhook SSRF cases, coverage, secret hygiene with five pattern families and no false positives on words like `task-runner-…`, and the 10% / 5% / 25% resilience boundaries); window edges; garbage inputs; proof that no secret characters are echoed in JSON, Markdown, CSV, HTTP responses or the rendered card; the hub source (read-only, state version unchanged); the Markdown / JSON / formula-safe CSV renderers; the CLI (formats, `--out`, `--host`, `AGENTRELAY_PASSWORD`, `--strict` exit code 2, exit code 1 on bad flags); the REST contract (bounds, repeated and unknown params, auth, DNS-rebinding Host check, read-only); the card's markup, CSP compliance, wiring and escaping in a `vm` sandbox; the served nonce; and a headless Chrome run with zero console errors, zero CSP violations, zero 404 responses, no executed XSS and no inline handlers, `style=` or `<form>` in the card.

## [1.7.0] — 2026-12-26 — Daily spend digest & anomaly detector, Daily Spend Digest & Anomalies card, `agentrelay digest`

### Added
- **Daily spend digest & anomaly detector** (`src/digest.mjs`). `buildSpendDigest(hub, { days, workspace })` reads raw ledger rows through the existing read-only `hub.getLedgerCompareRows()`; the pure, deterministic `computeSpendDigest()` returns:
  - `daily`: one zero-filled entry per UTC calendar day in the window (`days` 2–90, default 14, today included), oldest first, with `date`, `requests`, `localRequests`, `paidRequests`, `errorCount`, `fallbackCount`, `actualCostUsd`, `cloudBaselineUsd`, `savingsUsd`, `avgLatencyMs`, `latencySamples`, `localSharePct` and `errorRatePct`. Rows are summed in a canonical order, so the input order never changes the result.
  - `latest` / `trailing`: the latest active day (newest day with a request) and its trailing baseline, built from the earlier **active** days in the window, so zero-request days never dilute it.
  - `anomalies` with deterministic thresholds (`thresholds` in the output):
    - `SPEND_SPIKE` (alert): latest cost ≥ 2.0× the trailing daily mean **and** at least $0.05 above it
    - `ERROR_RATE_SPIKE` (alert): latest error rate ≥ 10% with at least 2 errors
    - `LOCAL_OFFLOAD_DROP` (watch): free local Tier 1 share at least 20 percentage points below the trailing share, with at least 5 requests
    - `LATENCY_SPIKE` (watch): latest average latency ≥ 2.0× the trailing mean, with at least 3 latency samples
    - Every check except `ERROR_RATE_SPIKE` needs at least one earlier active day.
  - `health` (`HEALTHY` / `WATCH` / `ALERT`) with `healthReason`, and up to 3 actionable `recommendations`.
  - `period`: the recent ⌊days/2⌋ days against the earlier ⌈days/2⌉ days, compared on per-day averages (cost, requests, local share, error rate).
- Renderers: `formatDigestMarkdown()` (names are Markdown/HTML-escaped; the trend table is newest first), `formatDigestJson()` and `formatDigestCsv()`. The CSV is RFC 4180 with a `summary` row, one `day` row per UTC day, one `anomaly` row per flag and one `recommendation` row per tip. Text cells go through `src/csv.mjs` formula neutralization (`=`, `+`, `-`, `@`, TAB, CR); numeric columns stay bare.
- CLI `agentrelay digest [--days 14] [--workspace <w>] [--json | --markdown | --csv] [--out file]`. An invalid value, a flag missing its value, an unknown flag, a stray argument or more than one output format exits with code 1.
- REST `GET /api/digest` (read-only, behind the password and the loopback Host check, `nosniff`, `no-store`). It accepts only `days` (2–90) and `workspace` (up to 128 printable characters). An out-of-range, malformed, repeated or unknown param returns `400`.
- **Daily Spend Digest & Anomalies dashboard card** (`src/ui/index.html`, `#v170DigestSection`, script `#v170DigestPanelScript`). It has lookback (7 / 14 / 30 / 90 days) and workspace pickers and a Refresh button, and shows a health badge, anomaly pills, a KPI strip (requests, actual spend, saved vs cloud, local share, error rate, daily spend trend), the top-3 recommendations and a newest-first daily trend table with the latest active day highlighted. Responses that arrive after a newer request are dropped, and a locked board (`401`) shows an unlock hint.

### Security
- The new controls use only `data-action="digest-refresh"` and `data-change-action` (`digest-days`, `digest-workspace`), handled with `addEventListener` in the nonce'd panel script. The card adds no `<form>` (still 12), no `style=` attributes and no `on*=` attributes. Every value from the API goes through `esc()` before `innerHTML`, or is set with `textContent`. Health classes, severity pills, anomaly codes and dates are checked against allow-lists or patterns, and the workspace is URL-encoded with `URLSearchParams`. The strict per-request CSP nonce, favicon, CSRF / Host / Origin checks, SSRF guards and webhook URL masking are unchanged.

### Tests
- Added `test/digest.test.mjs` (44 tests). It covers option and query validation, the empty ledger, exact per-day rollups and totals, UTC day bucketing, window edges, determinism, the single-day ledger, every anomaly trigger at its exact boundary plus the non-trigger cases just past each one (ratio, absolute delta, minimum counts, missing history), the active-day-only trailing baseline, health and recommendation ranking, multi-workspace isolation, period-over-period math, the hub source, the Markdown / JSON / formula-safe CSV renderers, the CLI (including exit code 1 on bad flags), the REST contract (bounds, repeated and unknown params, auth, DNS-rebinding Host check, read-only), the card's markup, CSP compliance, wiring and escaping in a `vm` sandbox, the served nonce, and a headless Chrome run with zero console errors, zero CSP violations, zero 404 responses, no executed XSS and no inline handlers in the live DOM.
- `test/compare.test.mjs`'s release check now accepts any version ≥ 1.6.0, matching the earlier release tests.

## [1.6.0] — 2026-12-26 — Multi-model cost & latency matrix, Model Cost & Latency Matrix card, `agentrelay compare`

### Added
- **Model cost & latency comparator** (`src/compare.mjs`). `buildCompareMatrix(hub, { days, workspace, sort })` reads raw ledger rows through the new read-only `hub.getLedgerCompareRows()`, which also returns the configured $/1M rates. A raw `node:sqlite` handle also works, including a database from before v1.6.0; it then uses observed rates only. The pure, deterministic `computeCompareMatrix()` groups rows by `(tier, provider, model)` and returns:
  - per row and in `totals`: `requests`, `successCount`, `successRatePct`, `errorCount`, `fallbackCount`, `totalInputTokens`, `totalOutputTokens`, `totalCostUsd`, `avgCostPerReqUsd`, `costPer1MTokensUsd`, `latencySamples`, `p50LatencyMs`, `p95LatencyMs` and `avgLatencyMs`. Percentiles use the nearest-rank method over requests that recorded a latency (`null` when there are none). Rows are summed in a canonical order, so the input order never changes the result.
  - `whatIf.scenarios`: replay every request on the primary cloud baseline (Σ logged cloud estimate), on each tier (configured $/1M rates; local Tier 1 = $0; observed blended rate when no rate is configured) and on each observed model (its blended $/1M rate, or its average $/request when it logged no tokens). Each scenario has `replayCostUsd`, `savingsUsd` (replay − actual) and `savingsPct` (savings ÷ max(replay, actual), always within ±100). `cheapestScenarioId` marks the cheapest.
  - `sort` (`cost` | `requests` | `p95` | `savings`, biggest first; ties go to more requests, then tier order, provider and model) and `workspaces` (every workspace in the window, for the dashboard picker)
- Renderers: `formatCompareMarkdown()` (Markdown and HTML characters in names are escaped), `formatCompareJson()` and `formatCompareCsv()`. The CSV is RFC 4180 with a `total` row, one `model` row per group and one `whatif` row per scenario, and every text cell goes through `src/csv.mjs` formula neutralization (`=`, `+`, `-`, `@`, TAB, CR and full-width forms).
- **Ledger fields** `model`, `latency_ms`, `status` (`ok` / `error`) and `fallback`, added as in-place SQLite migrations. `hub.logSavings()`, `POST /api/ledger` and the `relay_log_savings` MCP tool accept `model`, `latencyMs` (0–86,400,000), `status` (or `success: false`) and `fallback`; `model` defaults to the agent's `modelId`. Ledger entries now include these fields. `runRoutineCompletion()` (`agentrelay complete`) records the model, the measured latency and `fallback: true` when Tier 2 overflow served the call.
- CLI `agentrelay compare [--days 30] [--workspace <w>] [--sort cost|requests|p95|savings] [--json | --markdown | --csv] [--out file]`. An invalid flag, or more than one output format, exits with code 1 and prints the validation message.
- REST `GET /api/compare` (read-only, behind the password and the loopback Host check, `nosniff`, `no-store`). Only `days` (1–365), `workspace` (up to 128 printable characters) and `sort` (allow-list) are accepted. An out-of-range, malformed, repeated or unknown param returns `400`.
- **Model Cost & Latency Matrix dashboard card** (`src/ui/index.html`, `#v160CompareSection`, script `#v160ComparePanelScript`) with lookback, workspace and sort pickers, sortable column headers (`aria-pressed` / `aria-sort`), a Refresh button, a KPI strip, the matrix table and the what-if replay table. Responses that arrive after a newer request are dropped, and a locked board (`401`) shows an unlock hint.

### Security
- The new controls use only `data-action` (`compare-refresh`, `compare-sort`) and `data-change-action` (`compare-days`, `compare-workspace`, `compare-sort-select`), handled with `addEventListener` in the nonce'd panel script. The card adds no `<form>` (still 12) and there are still zero `on*=` attributes. Every value from the API goes through `esc()` before it reaches `innerHTML`, or is set with `textContent`; tier labels and sort keys come from allow-lists and the workspace is URL-encoded with `URLSearchParams`. The strict per-request CSP nonce, favicon, CSRF / Host / Origin checks, SSRF guards and webhook URL masking are unchanged.

### Tests
- Added `test/compare.test.mjs` (39 tests). It covers nearest-rank percentile math, the empty ledger, totals and per-row metrics, grouping, determinism, window and workspace filtering, every sort and its tie-breaks, the what-if replay math (baseline, configured and observed tier rates, model replay, bounded savings %), option and query validation, the new ledger fields, in-place migration of an old database, the hub and raw-DB sources, real latency capture in `runRoutineCompletion()`, the renderers (Markdown escaping, CSV formula neutralization), the CLI, the REST contract (bounds, repeated and unknown params, auth, DNS-rebinding Host check, read-only), the card markup, CSP compliance, wiring and escaping in a `vm` sandbox, the served nonce, and a headless Chrome run with zero console errors, zero CSP violations and zero 404 responses.

## [1.5.0] — 2026-12-26 — Quota pace & burn-rate forecaster, Quota Pace & Runway card, `agentrelay pace`

### Added
- **Quota pace & burn-rate forecaster** (`src/pace.mjs`). `buildPaceForecast(hub, { days, hours, windowHours, budgetUsd, workspace })` reads raw ledger rows through the new read-only `hub.getLedgerPaceRows()`. A raw `node:sqlite` handle also works. It hands the rows to the pure, deterministic `computePaceForecast()`, which returns:
  - `velocity`: `$/hr`, `tokens/hr`, `requests/hr`, the last-5h rate and an acceleration ratio. The forecast rate is the higher of the lookback and last-5h rates.
  - `projections`: spend, tokens and requests for `5h`, `24h`, `7d` and `30d`
  - `budget`: spend in the rolling window, projected window spend, remaining budget, `% of budget`, `runwayHours` (`runwayUnbounded` at $0/hr) and `projectedBreach`
  - `tierMix`: the local / overflow / cloud share of requests and of spend, plus tokens and the cloud baseline per tier
  - `savings`: the 100%-cloud baseline, actual spend, dollars saved, savings %, the multiplier (baseline ÷ actual, or `multiplierUnbounded` when actual is $0) and the dollars saved by Tier 1
  - `shiftScenarios`: +10% / +25% of requests moved from the paid tiers to free local Tier 1, priced at the blended paid cost per request. Each scenario has the new $/hr, window spend, runway, extra runway and 30-day savings.
  - `status`: `UNDER_PACE` (no traffic, or under 75% of budget), `ON_PACE`, `ACCELERATING` (ratio ≥ 1.5 with ≥ 3 recent requests) or `PROJECTED_BREACH` (projected or actual window spend over budget), plus a one-line `advice`
  - `workspaces`: every workspace in the lookback, for the dashboard picker, even when the forecast is filtered to one workspace
- Renderers: `formatPaceMarkdown()` (Markdown and HTML characters in workspace names are escaped), `formatPaceJson()`, and `formatPaceCsv()` (formula-safe `metric,value` rows built on `src/csv.mjs`).
- CLI `agentrelay pace [--days 7 | --hours N] [--window-hours 24] [--budget-usd N] [--workspace <w>] [--json | --markdown | --csv] [--out file]`. An invalid flag exits with code 1 and prints the validation message.
- REST `GET /api/pace` (read-only, behind the password and the loopback Host check, `nosniff`, `no-store`). Query params: `days` 1–90, `hours` 1–2160, `windowHours` 1–720, `budgetUsd` 0–1,000,000, `workspace` up to 128 printable characters. A param that is out of range, malformed or repeated returns `400`.
- **Quota Pace & Runway dashboard card** (`src/ui/index.html`, `#v150PaceSection`, script `#v150PacePanelScript`) with lookback, budget window, budget and workspace controls, a Refresh button, a KPI strip, a projections table and a shift-to-local scenarios table. Responses that arrive after a newer request are dropped, and a locked board (`401`) shows an unlock hint.

### Security
- The new controls use only `data-action` (`pace-refresh`) and `data-change-action` (`pace-lookback`, `pace-window`, `pace-budget`, `pace-workspace`), handled with `addEventListener` in the nonce'd panel script. The card adds no `<form>` (still 12) and there are still zero `on*=` attributes. Every value from the API goes through `esc()` before it reaches `innerHTML`, or is set with `textContent`. Option values are checked against allow-lists, the budget is checked against a regex, and the workspace is URL-encoded with `URLSearchParams`. The strict per-request CSP nonce, favicon, CSRF / Host / Origin checks, SSRF guards and webhook URL masking are unchanged.

### Tests
- Added `test/pace.test.mjs` (36 tests). It covers the forecaster math and edge cases, option bounds, the hub and raw-DB sources, truncation, the renderers (including Markdown escaping and CSV formula neutralization), the CLI, the REST contract (bounds, repeated params, auth, DNS-rebinding Host check, read-only), the card markup, CSP compliance, wiring and escaping in a `vm` sandbox, the served nonce, and a headless Chrome run with zero console errors, zero CSP violations and zero 404 responses.

## [1.4.0] — 2026-12-26 — Executive Savings Report dashboard card & one-click CSV export

### Added
- **Executive Savings Report card** (`src/ui/index.html`, `#v140ReportSection`, script `#v140ReportPanelScript`). It reads `GET /api/report?days=N` and renders:
  - a KPI strip: Total Routed (`summary.tasks`), Free Local Tier 1 % (`summary.tier1LocalPct`), Paid Overflow Spend (`summary.paidOverflowUsd`), Net Saved (`summary.netSavedUsd`), Cost Reduction % (`summary.costReductionPct`) and a Budget Health badge (`budget.status`; the pill class comes from an `ok` / `warning` / `exceeded` allow-list)
  - a per-workspace table (Workspace, Routed, Spend = `actualSpendUsd`, Net Saved), in the server's net-saved order. Every cell and attribute goes through `esc()`.
- A window selector (`7` / `30` / `90` days, default 30; any other value falls back to 30), a **Refresh** button and a **Download CSV** link. The link's `href` and `download` name are kept in sync with the window (`/api/report/export.csv?days=N`, `agentrelay-executive-report-Nd.csv`). Responses that arrive after a newer window was picked are dropped, and a locked board (`401`) shows an unlock hint instead of an error.

### Security
- The new controls use only `data-action` (`report-refresh`, `report-download-csv`) and `data-change-action` (`report-window`), handled by the new panel script. There is no new `<form>`, so the count of delegated forms stays at 12, and there are still zero `on*=` attributes. The strict per-request CSP nonce, favicon, CSRF / Host / Origin checks and webhook URL masking are unchanged.

### Tests
- Added `test/v140-report-dashboard.test.mjs`. It covers the card markup and KPI ids; zero inline handlers and the unchanged 12-form count; delegated wiring with no dead handlers; HTML escaping of hostile workspace names, such as `<img src=x onerror=alert(1)>`, and of budget values in a vm sandbox; switching between 7 / 30 / 90 days and the CSV `href` that follows the window; stale-response and 401 handling; the REST contract the card relies on; the served nonce; and a headless Chrome run that switches windows, refreshes and downloads the CSV with zero console errors, zero CSP violations and zero 404 responses.

## [1.3.0] — 2026-12-26 — Executive multi-workspace savings report & zero-404 favicon

### Added
- **Executive savings & routing report** (`src/report.mjs`). `buildExecutiveReport(hub, { days = 30 })` checks that `days` is an integer from 1 to 365 and reads ledger totals through the new read-only `hub.getLedgerRollup()`. A raw `node:sqlite` handle also works, but then the report covers only the ledger. The pure `computeExecutiveReport()` returns:
  - total tasks, plus Tier 1 / 2 / 3 counts and % (2 dp)
  - paid overflow USD, actual spend USD, estimated cloud baseline USD
  - net USD saved (baseline − actual) and cost reduction % (net / baseline)
  - budget health and the alert webhook, re-masked with `publicAlertWebhookView()`
  - per-workspace rows sorted by net USD saved (highest first), with ties broken by tasks, then name
- Renderers: `formatReportText()` (Markdown; pipes and Markdown characters in workspace names are escaped), `formatReportJson()` and `formatReportCsv()`. The CSV is RFC 4180 with CRLF line endings: a `total` row followed by one `workspace` row per workspace, and every text cell neutralized for formulas with `src/csv.mjs`.
- CLI `agentrelay report --format text|json|csv [--days 30] [--out file]`. Without `--format`, the legacy `report [--markdown | --json]` per-tier output is unchanged.
- MCP tool `get_executive_report` (`days` integer 1–365, `format` `json` | `text` | `csv`), with strict argument validation.
- REST `GET /api/report?days=30` and `GET /api/report/export.csv?days=30`. Both are read-only, sit behind the password and loopback Host checks, and send `X-Content-Type-Options: nosniff` and `Cache-Control: no-store`. The CSV is sent as `Content-Disposition: attachment; filename="agentrelay-executive-report-<days>d.csv"`. An invalid `days` returns `400`.
- `GET` / `HEAD /favicon.ico` serves a tiny static SVG (`image/svg+xml`, `X-Content-Type-Options: nosniff`, `Cache-Control: public, max-age=86400`), so browsers no longer log a 404. It needs no auth and holds no data, and it still goes through the loopback Host check and the default API CSP.

### Security
- The strict per-request CSP nonce, zero inline handlers, CSRF / Host / Origin checks and webhook URL masking are all unchanged. The report never contains the raw webhook URL.

### Tests
- `test/v120-dashboard-failover-alerts.test.mjs` no longer excludes the `/favicon.ico` 404. Its headless Chrome run now requires literally zero console errors.
- Added `test/v130-executive-report.test.mjs` (19 tests). It covers favicon headers, HEAD and Host checks; exact 3-tier and per-workspace math and sorting; day-window boundaries and validation; raw-DB input; webhook masking in every format; the text and CSV renderers (including formula neutralization); CLI `report --format text|json|csv` and legacy compatibility; MCP `get_executive_report` validation; `/api/report` and `/api/report/export.csv` headers, auth and Host checks; the CSP nonce and zero inline handlers; and a headless Chrome run that requires zero console, CSP or network errors, with no exclusions.

## [1.2.0] — 2026-12-26 — Dashboard failover self-test & budget alert webhook cards

### Added
- **Failover Chain Self-Test card** (`src/ui/index.html`, `#v120FailoverSection`): a Run self-test button calls `GET /api/failover/verify` and renders `passed / total`, a PASS / FAIL badge per scenario, expected vs. actual tier, and failed checks with expected / actual values. Every value goes through `esc()`.
- **Budget Alert Webhook card** (`#v120AlertWebhookSection`): reads `GET /api/alerts/webhook` and shows only the masked URL (`https://host/***`), the enabled toggle, the `warning` / `exceeded` events and the cooldown. Save / Clear call `POST /api/alerts/webhook` with `Content-Type: application/json`. A blank URL field keeps the saved URL; Clear sends `{ "url": "" }`. A typed URL is removed from the input as soon as the server accepts it.
- Both cards live in a self-contained `#v120FailoverAlertsPanelScript` block wired only through delegated `data-action` (`failover-verify-run`, `alert-webhook-refresh`, `alert-webhook-save`, `alert-webhook-clear`) and `data-change-action` (`alert-webhook-toggle`) listeners.

### Security
- No changes to the server. The strict per-request CSP nonce, zero inline handlers, CSRF / Host / Origin checks and URL masking are all preserved. The new cards add no `<form>`, no inline handlers, and no new script sources.

### Tests
- Added `test/v120-dashboard-failover-alerts.test.mjs`. It covers static markup, handler wiring, escaping (run in a `vm` sandbox with hostile scenario text), the served nonce and CSP, and a headless Chrome run. The Chrome run clicks Run self-test (7/7 PASS), saves a webhook, checks that the dashboard shows only `https://host/***`, clears it, and requires zero CSP violations and zero console errors.

## [1.1.0] — 2026-12-26 — Failover chain verifier & SSRF-safe budget alert webhooks

### Added
- **Multi-tier failover chain verifier** (`src/failover.mjs`): `verifyFailoverChain(scenarios?)` runs the 3-tier cascade offline and deterministically. Execution scenarios use the real `runRoutineCompletion()` (cold-start wake-up + ZDR guard) against an in-memory mock `fetch` on `.invalid` hosts; routing scenarios use the real router through `simulateRouting()`. No hub, no SQLite writes, no network. Built-in scenarios: Tier 1 healthy; Tier 1 cold-start HTTP 400 (one wake-up, one retry); Tier 1 down → Tier 2 with `provider.data_collection = "deny"`; Tier 2 monthly cap exceeded with `autoDowngradeToLocal` on (→ Tier 1) and off (→ Tier 3); Tier 2 down → Tier 3 hand-off; interactive coding → Tier 3. Returns `{ ok, passed, failed, total, scenarios[] }`.
  - CLI `agentrelay verify-failover [--json]` (exit 2 on failure; never opens the database), MCP tool `verify_failover_chain`, REST `GET /api/failover/verify` (behind auth when a password is set).
- **Budget alert webhooks** (`src/alerts.mjs`): optional webhook config (`enabled`, `url`, `events`, `cooldownMinutes`) stored in the SQLite `settings` table. Alerts fire on `warning` / `exceeded` after `POST /api/ledger`, `POST /api/budget` and the `relay_log_savings` MCP tool, with a per-event cooldown reserved before sending.
  - MCP tools `configure_alert_webhook` and `get_alert_status`; REST `GET` / `POST /api/alerts/webhook`; CLI `agentrelay alerts [status|set|clear]`.

### Security
- `validateAlertWebhookUrl()` requires `https://` (or `http://127.0.0.1` / `http://localhost` for local testing) and blocks `169.254.0.0/16` (including `169.254.169.254` in any encoding), `metadata.google.internal`, `100.100.100.200`, `fd00:ec2::254`, `0.0.0.0/8`, other loopback addresses, multicast / broadcast, `fe80::/10`, IPv4-mapped IPv6 forms of all of these, and embedded `user:pass@` credentials. Every resolved address is re-checked at send time (DNS rebinding). Requests use `redirect: 'error'` and `AbortSignal.timeout(5000)`.
- The webhook URL is a secret. API responses, the CLI, MCP results and the activity log only show `scheme://host/***`. Snapshots include only `alertWebhook.urlConfigured`, and a snapshot carrying `alertWebhook.url` is rejected on verify / restore. Error messages never contain the URL or raw fetch error text.

### Changed
- `handleMcpRequest()` returns a Promise for `verify_failover_chain`; the stdio loop awaits it. All other tools stay synchronous.
- Snapshots include an informational `config.alertWebhook` section only when a webhook is configured, so existing snapshots and tests are unchanged.

### Tests
- Added `test/v110-failover-alerts.test.mjs`.

## [1.0.2] — 2026-12-25 — Strict per-request CSP nonce

### Security
- Removed `'unsafe-inline'` from the dashboard `script-src`. Every `GET /` (and `/index.html`) creates a fresh nonce with `crypto.randomBytes(16).toString('base64')`. The CSP is now `script-src 'nonce-<nonce>' 'self' https://unpkg.com; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; …`. `style-src 'self' 'unsafe-inline'` is unchanged so inline CSS keeps working.
- At serve time, `nonce="<nonce>"` is added to every `<script>` opening tag (`injectScriptNonce()` in `src/server.mjs`). `src/ui/index.html` on disk is unchanged.
- The dashboard HTML is served with `Cache-Control: no-store`, so nonces are never cached or reused across requests.

### Tests
- Added `test/v102-strict-csp-nonce.test.mjs`. It checks nonce uniqueness and entropy, the CSP `script-src` (nonce present, no `'unsafe-inline'`), that every `<script>` tag has the matching nonce, and `no-store`. It also runs a headless Chrome smoke test over the DevTools protocol that requires zero `securitypolicyviolation` events and no console CSP errors. Without Chrome it falls back to an HTTP/DOM check.
- `test/v071-security.test.mjs` now expects a nonce-based `script-src` with no `'unsafe-inline'`.

## [1.0.1] — 2026-12-25 — Zero inline event handlers

### Security
- Removed **every** inline HTML event-handler attribute from the dashboard (`src/ui/index.html`): 88 `onclick` / `onchange` / `oninput` / `onsubmit` attributes. They are now `data-action`, `data-change-action`, `data-input-action` and `data-submit-action` attributes (plus `data-modal-id`, `data-target`, `data-preset`, `data-mode`, `data-step`, `data-status-el`).
- The main script's if/else click dispatcher is now a set of delegated lookup tables: `CLICK_ACTIONS`, `CHANGE_ACTIONS`, `INPUT_ACTIONS` and `SUBMIT_ACTIONS`. Actions that aren't in a table fall through to the self-contained budget / workspace / simulator panel listeners, as before.

### Changed
- No behaviour changes. Modals, form submits, Simple/Technical mode switching, copy buttons, setup wizard steps, sample-data loaders, usage presets and slider, settings import, and the `N` new-task shortcut all work exactly as in 1.0.0.
- `test/v100-release.test.mjs` now compares the snapshot `appVersion` with `APP_VERSION`, so later releases still pass it.

### Tests
- Added `test/v101-csp-handlers.test.mjs`. It checks that there are zero `on*=` attributes anywhere in `index.html`, that every `data-*-action` in the HTML has a handler, that every `<script>` block parses with `vm.Script`, and that the version bump is consistent.

## [1.0.0] — 2026-12-25 — Production milestone

### Added
- **Routing policy simulator**: `simulateRouting()` (`src/simulator.mjs`, `hub.simulateRouting()`). It is a dry run of the real `recommendTier()` decision for a task that doesn't exist yet (`workspace`, `taskType` bulk/review/coding/auto, `inputChars`, `estimatedOutputTokens`, `localHealthy`). It returns:
  - the tier (1 local / 2 OpenRouter overflow / 3 primary cloud) and the model
  - the ZDR `data_collection` decision
  - any workspace override that applies
  - the budget and auto-downgrade rule
  - estimated cost against the cloud baseline, plus savings
  - `rulesTriggered[]` and human-readable `reasons[]`

  It only reads data: no `sweepExpired`, ledger rows, settings, events or network calls.
- **Checksummed, secret-free config snapshots**: `src/snapshot.mjs`, with `schemaVersion: 1` and `appVersion`. A snapshot holds the ZDR policy, the cold-start policy, budget caps / threshold / auto-downgrade, routing rules, workspace policies, and local endpoints that pass `isAllowedLocalUrl()`.
  - The SHA-256 integrity digest covers the canonical JSON and is compared in constant time.
  - API keys, passwords, bearer tokens and URL credentials are stripped on export and rejected on verify / restore.
  - A tampered digest or a non-local (SSRF) endpoint is rejected before anything is written.
- CLI: `agentrelay simulate`, `agentrelay snapshot export|verify|restore`.
- MCP tools: `simulate_routing`, `verify_config_snapshot` (strict schemas, read-only).
- REST: `POST /api/route/simulate`, `GET /api/snapshot/export`, `POST /api/snapshot/verify`. They use the existing auth and the localhost Host / Origin / `Sec-Fetch-Site` / `Content-Type` CSRF guards.
- Dashboard **Routing simulator** card. It uses delegated `data-action` / `data-change-action` listeners only, and all output is HTML-escaped.
- `CHANGELOG.md`, and `test/v100-release.test.mjs` (the suite now has 100+ tests).

## [0.9.0] — 2026-12-25
### Added
- Per-workspace routing / budget policies: `preferLocal`, `requireZdr`, `monthlyCapUsd` and `notes`, stored in SQLite and applied by workspace-aware routing.
- The month-to-date workspace report, the MCP tools `get_workspace_report` / `configure_workspace_policy`, and `/api/workspaces/*`.
- `agentrelay doctor` and `GET /api/doctor`: read-only diagnostics covering the runtime, SQLite integrity, auth, ZDR, the SSRF guard self-test, budget and an optional local probe. Output is redacted when not logged in.
- Dashboard **Workspace spend & policy** card.

## [0.8.0] — 2026-12-25
### Added
- Budget guardrails: daily / monthly Tier 2 caps, the `alertThresholdPct` soft alert, and `autoDowngradeToLocal`. `getBudgetStatus()` reports `ok` / `warning` / `exceeded`.
- MCP tools `get_budget_status` / `configure_budget`.
- Formula-safe RFC 4180 CSV ledger export: `GET /api/ledger/export.csv`.
- Dashboard **Budget guardrails & CSV export** card.

## [0.7.1] — 2026-12-25 — Security hardening
### Security
- Removed stored XSS: every inline `onclick` / `onchange` interpolation was replaced with escaped `data-*` attributes and delegated listeners.
- Localhost CSRF and DNS-rebinding guards: Host allow-list, `Origin` / `Sec-Fetch-Site` checks, and `415` for simple-CORS Content-Types.
- Baseline security headers and CSP. Unauthenticated `/api/health` responses are redacted.
- SSRF guard for local AI URLs (`isAllowedLocalUrl`: loopback, RFC 1918 and `*.local` only).
- Removed the Git hook shell-injection risk.

## [0.7.0] — 2026-12-25
### Added
- MCP tools `get_savings_report`, `configure_zdr` and `configure_cold_start`, with strict argument validation.
- Dashboard **Privacy (ZDR), cold-start & savings** card.

## [0.6.0] — 2026-12-25
### Added
- OpenRouter Zero Data Retention guard: `provider.data_collection: "deny"` by default, with per-AI and per-request overrides.
- LM Studio HTTP 400 cold-start handling: at most one wake-up and one retry, then failover to ZDR-guarded overflow.
- Per-tier cost and savings analytics report (JSON / Markdown), and `agentrelay complete`.

## [0.5.0] — 2026-12-22
### Added
- 3-tier AI router: local → overflow → cloud, with budget-cap fallback.
- `savings_ledger` table.
- Secret-redacting config export / import with dry run.

## [0.4.0] — 2026-12-13
### Added
- 1-click **Run now (free)** on a local AI.
- Edit / Remove for AIs and tasks.
- Self-healing reset timers and desktop alerts.
- Animated README walkthrough.

## [0.3.0] — 2026-12-13
### Added
- Web-AI copy / paste workflow, 1-click MCP auto-connect, local AI port scanner, everyday templates, savings strip, desktop launcher.
- Plain-English Simple Home with a Setup AIs wizard and optional password auth.
- 3-round review cap with human escalation and `review.md` export.

## [0.2.0] — 2026-12-11
### Added
- Persistent agent inbox with `@mentions`.
- `agentrelay init` rule files.
- Git pre-commit scope guard.
- HTTP 429 auto-rebalance, local AI probe, Git-diff reviews, task dependencies (baton-passing).
- CI badges.

## [0.1.0] — 2026-12-10
### Added
- Initial release: agent check-in, scope locks with overlap prevention, handoffs and cross-agent peer review on a zero-dependency SQLite hub with an MCP server and dashboard.
