#!/usr/bin/env node
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { saveDesktopLauncher } from '../src/autoconnect.mjs';
import { DEFAULT_HOST, DEFAULT_PORT } from '../src/config.mjs';
import { checkStagedConflicts, installPreCommitHook, uninstallPreCommitHook } from '../src/hooks.mjs';
import { formatDoctorText, runDoctor } from '../src/doctor.mjs';
import { APP_VERSION, createHub } from '../src/hub.mjs';
import { initProjectRules } from '../src/init.mjs';
import { startMcpServer } from '../src/mcp.mjs';
import { DEFAULT_OVERFLOW_BASE_URL, runRoutineCompletion } from '../src/providers.mjs';
import { startServer } from '../src/server.mjs';
import { formatSimulationText, simulateRouting } from '../src/simulator.mjs';
import { configureAlertWebhook, getAlertStatus } from '../src/alerts.mjs';
import { alertsMeetFailOn, buildAlertCenter, formatAlertsCsv, formatAlertsJson, formatAlertsMarkdown, normalizeFailOn } from '../src/alert-center.mjs';
import {
  SLA_MAX_JSONL_BYTES,
  buildSlaReport,
  buildSlaReportFromJsonl,
  formatSlaJson,
  formatSlaMarkdown,
  formatSlaText,
} from '../src/sla.mjs';
import {
  buildBudgetForecast,
  formatForecastHtml,
  formatForecastJson,
  formatForecastMarkdown,
  formatForecastText,
} from '../src/forecast.mjs';
import {
  buildChaosSimulation,
  compareSimulationScenarios,
  computeChaosSimulation,
  computeScenarioComparison,
  formatChaosSimulationJson,
  formatChaosSimulationMarkdown,
  formatChaosSimulationText,
  normalizeSimulationOptions,
} from '../src/simulate.mjs';
import {
  buildPolicyAdvice,
  computePolicyAdvice,
  formatAdvisorHtml,
  formatAdvisorJson,
  formatAdvisorMarkdown,
  formatAdvisorText,
  normalizeAdvisorOptions,
} from '../src/advisor.mjs';
import {
  buildRoutingBenchmark,
  computeRoutingBenchmark,
  formatBenchHtml,
  formatBenchJson,
  formatBenchMarkdown,
  formatBenchText,
  normalizeBenchOptions,
} from '../src/bench.mjs';
import {
  buildSpendAnomalies,
  computeSpendAnomalies,
  formatAnomaliesHtml,
  formatAnomaliesJson,
  formatAnomaliesMarkdown,
  formatAnomaliesText,
  normalizeAnomaliesOptions,
} from '../src/anomalies.mjs';
import {
  buildHubWebhookPreview,
  formatWebhookPreviewJson,
  formatWebhookPreviewMarkdown,
  formatWebhookPreviewText,
} from '../src/webhook-preview.mjs';
import { formatFailoverReportText, verifyFailoverChain } from '../src/failover.mjs';
import { buildPostureAudit, formatAuditCsv, formatAuditJson, formatAuditMarkdown } from '../src/audit.mjs';
import { buildRoutingExplanation, formatExplainJson, formatExplainMarkdown } from '../src/explain.mjs';
import {
  buildExecutiveDigest,
  buildSpendDigest,
  computeExecutiveDigest,
  computeSpendDigest,
  formatDigestCsv,
  formatDigestHtml,
  formatDigestJson,
  formatDigestMarkdown,
  formatDigestText,
  formatDigestWebhookPayload,
  normalizeDigestOptions,
  normalizeExecDigestOptions,
} from '../src/digest.mjs';
import { buildCompareMatrix, formatCompareCsv, formatCompareJson, formatCompareMarkdown } from '../src/compare.mjs';
import { buildPaceForecast, formatPaceCsv, formatPaceJson, formatPaceMarkdown } from '../src/pace.mjs';
import { buildExecutiveReport, normalizeReportFormat, renderExecutiveReport } from '../src/report.mjs';
import { exportConfigSnapshot, restoreConfigSnapshot, verifyConfigSnapshot } from '../src/snapshot.mjs';
import { diffBundles, exportBundle, formatBundleJson, formatBundleMarkdown, formatDiffJson, formatDiffMarkdown, MAX_BUNDLE_BYTES, parseBundleText } from '../src/bundle.mjs';
import { buildHtmlReport } from '../src/report-html.mjs';
import {
  buildOtelExport,
  computeOtelExport,
  formatOtelHtml,
  formatOtelJson,
  formatOtelMarkdown,
  formatOtelNdjson,
  formatOtelText,
  normalizeOtelOptions,
} from '../src/otel.mjs';
import {
  buildPolicyCheck,
  computePolicyCheck,
  formatPolicyCheckHtml,
  formatPolicyCheckJson,
  formatPolicyCheckMarkdown,
  formatPolicyCheckText,
  isValidPolicyHost,
  normalizePolicyCheckOptions,
} from '../src/policy-check.mjs';
import {
  buildChargebackReport,
  computeChargeback,
  formatChargebackCsv,
  formatChargebackHtml,
  formatChargebackJson,
  formatChargebackMarkdown,
  formatChargebackText,
  normalizeChargebackOptions,
} from '../src/chargeback.mjs';
import {
  buildPricingShockReport,
  computePricingShock,
  formatShockCsv,
  formatShockHtml,
  formatShockJson,
  formatShockMarkdown,
  formatShockText,
  normalizeShockOptions,
} from '../src/pricing-shock.mjs';
import {
  buildCacheAuditReport,
  computeCacheAudit,
  formatCacheAuditCsv,
  formatCacheAuditHtml,
  formatCacheAuditJson,
  formatCacheAuditMarkdown,
  formatCacheAuditText,
  normalizeCacheAuditOptions,
} from '../src/cache-audit.mjs';
import {
  buildSloReport,
  computeSloScorecard,
  formatSloCsv,
  formatSloHtml,
  formatSloJson,
  formatSloMarkdown,
  formatSloText,
  normalizeSloOptions,
} from '../src/slo.mjs';
import {
  buildVendorRiskReport,
  computeVendorRiskAudit,
  formatVendorRiskCsv,
  formatVendorRiskHtml,
  formatVendorRiskJson,
  formatVendorRiskMarkdown,
  formatVendorRiskText,
  normalizeVendorRiskOptions,
} from '../src/vendor-risk.mjs';
import {
  buildExecBriefReport,
  computeExecBrief,
  formatExecBriefCsv,
  formatExecBriefHtml,
  formatExecBriefJson,
  formatExecBriefMarkdown,
  formatExecBriefText,
  normalizeExecBriefOptions,
} from '../src/exec-brief.mjs';
import { probeLocalProvider } from '../src/watchers.mjs';

const CLI_FILE_PATH = fileURLToPath(import.meta.url);

function openBrowserUrl(targetUrl) {
  try {
    let child;
    if (process.platform === 'win32') {
      child = spawn('cmd', ['/c', 'start', '', targetUrl], { detached: true, stdio: 'ignore', windowsHide: true });
    } else if (process.platform === 'darwin') {
      child = spawn('open', [targetUrl], { detached: true, stdio: 'ignore' });
    } else {
      child = spawn('xdg-open', [targetUrl], { detached: true, stdio: 'ignore' });
    }
    child.on('error', () => {});
    child.unref();
  } catch {
    // Headless environment or missing opener; ignore safely
  }
}

function resolveDbPathNoCreate(overridePath) {
  if (overridePath) {
    return overridePath === ':memory:' ? ':memory:' : path.resolve(overridePath);
  }
  if (process.env.AGENTRELAY_DB) {
    return process.env.AGENTRELAY_DB === ':memory:' ? ':memory:' : path.resolve(process.env.AGENTRELAY_DB);
  }
  return path.join(os.homedir(), '.agentrelay', 'relay.db');
}

// eslint-disable-next-line no-control-regex
const UNSAFE_PATH_CHARS_RE = /[\u0000-\u001f\u007f-\u009f\u00ad\u034f\u061c\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff]/;

function assertSafeTargetForAtomicWrite(targetPath) {
  let st;
  try {
    st = fs.lstatSync(targetPath);
  } catch (err) {
    if (err && err.code === 'ENOENT') return;
    throw new Error(`Unable to inspect output file (${err?.code || 'ERR'})`);
  }
  if (st.isSymbolicLink()) {
    throw new Error('Refusing to write to symlink');
  }
  if (!st.isFile()) {
    throw new Error('Refusing to write to non-regular file');
  }
  if (typeof st.nlink === 'number' && st.nlink > 1) {
    throw new Error('Refusing to write to hard-linked file');
  }
}

function writeFileSecureNoFollow(targetPath, content) {
  assertSafeTargetForAtomicWrite(targetPath);
  const dir = path.dirname(targetPath);
  const rand = crypto.randomBytes(12).toString('hex');
  const tmpPath = path.join(dir, `.agentrelay-tmp-${process.pid}-${rand}`);
  const openFlags =
    fs.constants.O_WRONLY |
    fs.constants.O_CREAT |
    fs.constants.O_EXCL |
    (fs.constants.O_NOFOLLOW || 0) |
    (fs.constants.O_NONBLOCK || 0);
  let fd = -1;
  let tmpCreated = false;
  try {
    try {
      fd = fs.openSync(tmpPath, openFlags, 0o600);
      tmpCreated = true;
    } catch (err) {
      if (err && err.code === 'ELOOP') {
        throw new Error('Refusing to write to symlink');
      }
      throw new Error(`Unable to open output file for writing (${err?.code || 'ERR'})`);
    }
    if (!fs.fstatSync(fd).isFile()) {
      throw new Error('Refusing to write to non-regular file');
    }
    fs.ftruncateSync(fd, 0);
    try {
      fs.fchmodSync(fd, 0o600);
    } catch {
      // Platforms/filesystems without fchmod support
    }
    const buf = Buffer.isBuffer(content) ? content : Buffer.from(String(content), 'utf8');
    let offset = 0;
    while (offset < buf.length) {
      const written = fs.writeSync(fd, buf, offset, buf.length - offset);
      if (written <= 0) throw new Error('Short write while writing output file');
      offset += written;
    }
    fs.closeSync(fd);
    fd = -1;
    assertSafeTargetForAtomicWrite(targetPath);
    fs.renameSync(tmpPath, targetPath);
    tmpCreated = false;
  } finally {
    if (fd >= 0) {
      try {
        fs.closeSync(fd);
      } catch {
        // Ignore close error on cleanup
      }
    }
    if (tmpCreated) {
      try {
        fs.unlinkSync(tmpPath);
      } catch {
        // Ignore cleanup error
      }
    }
  }
}

function assertNoSymlinkParent(resolvedPath, label) {
  let dir = path.dirname(resolvedPath);
  const existsLstat = (p) => {
    try {
      fs.lstatSync(p);
      return true;
    } catch {
      return false;
    }
  };
  while (dir && !existsLstat(dir)) {
    const next = path.dirname(dir);
    if (next === dir) break;
    dir = next;
  }
  if (!dir) return;

  const isAllowedOsPrefix = (candidateDir, resolvedRealDir) => {
    const allowedBases = [os.tmpdir(), '/tmp', '/var', process.cwd(), os.homedir()];
    for (const base of allowedBases) {
      if (!base) continue;
      const normBase = path.resolve(base);
      if (candidateDir === normBase || candidateDir.startsWith(normBase + path.sep)) {
        try {
          const realBase = fs.realpathSync(normBase);
          if (realBase !== normBase && resolvedRealDir === realBase + candidateDir.slice(normBase.length)) {
            return true;
          }
        } catch {
          // Ignore unresolvable base
        }
      }
    }
    return false;
  };

  let st;
  try {
    st = fs.lstatSync(dir);
  } catch {
    return;
  }
  let realDir;
  try {
    realDir = fs.realpathSync(dir);
  } catch {
    if (st.isSymbolicLink()) {
      throw new Error(`Refusing to follow symlinked parent directory for ${label}`);
    }
    return;
  }
  if (realDir === dir) return;
  if (isAllowedOsPrefix(dir, realDir)) return;
  throw new Error(`Refusing to follow symlinked parent directory for ${label}`);
}

function parseArgs(argv) {
  const first = argv[0];
  const hasExplicitCommand = first && !first.startsWith('-');
  const command = hasExplicitCommand ? first : 'serve';
  const rest = hasExplicitCommand ? argv.slice(1) : argv;
  const flags = Object.create(null);
  const duplicateFlags = new Set();
  const positional = [];

  const setFlag = (key, val) => {
    if (Object.hasOwn(flags, key)) duplicateFlags.add(key);
    flags[key] = val;
  };

  for (let i = 0; i < rest.length; i++) {
    const token = rest[i];
    if (token.startsWith('--')) {
      const eqIdx = token.indexOf('=');
      if (eqIdx !== -1) {
        setFlag(token.slice(2, eqIdx), token.slice(eqIdx + 1));
      } else {
        const key = token.slice(2);
        const next = rest[i + 1];
        if (next && !next.startsWith('--')) {
          setFlag(key, next);
          i++;
        } else {
          setFlag(key, true);
        }
      }
    } else if (token === '-h') {
      setFlag('h', true);
    } else {
      positional.push(token);
    }
  }
  return { command, flags, positional, duplicateFlags };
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
  agentrelay [serve] [--port 4310] [--host 127.0.0.1] [--password <secret>] [--db <path>] [--demo [everyday|coding]] [--no-open]
  agentrelay shortcut [--port 4310]
  agentrelay mcp [--db <path>]
  agentrelay init [--dir .] [--workspace <name>] [--targets all|agents,gemini,claude,cursor]
  agentrelay hook <install|uninstall|check> [--dir .] [--workspace <name>] [--agent <id>] [--force]
  agentrelay status [--workspace <name>] [--json] [--db <path>]
  agentrelay checkin --agent <id> [--name <n>] [--provider <p>] [--role <r>] [--task <t>] [--remaining <pct>] [--cost <free|low|medium|high>] [--tier <local|overflow|cloud>] [--input-rate <$/1M>] [--output-rate <$/1M>] [--caps a,b] [--workspace <w>]
  agentrelay usage --agent <id> (--remaining <pct> | --used <n> --limit <n> | --unit unlimited) [--resets <iso>] [--cost <free|low|medium|high>]
  agentrelay rate-limit --agent <id> [--retry-after 3600] [--resets <iso>] [--reason <text>] [--no-rebalance]
  agentrelay probe-local --url <http://...> [--agent <id>] [--provider lm-studio|ollama] [--workspace <w>] [--watch <sec>]
  agentrelay checkout --agent <id> [--note <text>]
  agentrelay claim --agent <id> --scope <path-or-glob> [--reason <text>] [--workspace <w>] [--force]
  agentrelay release (--id <claimId> | --agent <id> --scope <scope> | --agent <id> --all)
  agentrelay task-add --title <t> [--desc <d>] [--role <r>] [--caps a,b] [--scopes a,b] [--depends-on id1,id2] [--requires-approval] [--complexity <light|medium|heavy>] [--weight <pct>] [--priority <low|normal|high|urgent>] [--workspace <w>]
  agentrelay distribute [--workspace <w>] [--reserve <pct>]
  agentrelay rebalance [--from <agentId>] [--workspace <w>] [--reserve <pct>]
  agentrelay handoff --agent <id> --title <t> --summary <s> [--files a,b] [--git-dir <path>] [--task <taskId>] [--max-rounds 3] [--checks <c>] [--questions <q>] [--workspace <w>] [--keep-claims]
  agentrelay review --work <workId> --agent <reviewerId> --verdict <approved|changes_requested|comment> --notes <text> [--missing "item1;item2"] [--human]
  agentrelay review-export --work <workId> [--out review.md]
  agentrelay msg --from <agentId> [--to <agent|role:x|all>] [--subject <text>] --body <text> [--related <id>] [--workspace <w>]
  agentrelay inbox [--agent <id>] [--unread] [--workspace <w>]
  agentrelay ack --agent <id> [--ids msg_1,msg_2] [--workspace <w>]
  agentrelay demo [--db <path>]
  agentrelay export [--out file.json]                (settings backup; API keys/secrets always redacted)
  agentrelay import <file.json> [--dry-run] [--json] (validate & restore a settings backup)
  agentrelay savings [--days 30] [--workspace <w>] [--json | --markdown]
  agentrelay report --format text|json|csv [--days 30] [--out file]
                    (executive multi-workspace savings report; days 1-365; CSV is formula-safe)
  agentrelay report [--days 30] [--workspace <w>] [--markdown | --json] [--out file]   (legacy per-tier cost & savings)
  agentrelay pace [--days 7 | --hours N] [--window-hours 24] [--budget-usd N] [--workspace <w>] [--json | --markdown | --csv] [--out file]
                  (quota pace & burn-rate forecast: $/hr, projections, runway, tier mix, local-offload savings)
  agentrelay compare [--days 30] [--workspace <w>] [--sort cost|requests|p95|savings] [--json | --markdown | --csv] [--out file]
                     (model cost & latency matrix per tier/provider/model: p50/p95, success, $/1M, what-if replay savings)
  agentrelay digest [--days 14] [--workspace <w>] [--json | --markdown | --csv] [--out file]
                    (daily spend digest & anomaly detector: UTC daily rollup, HEALTHY/WATCH/ALERT, spikes, recommendations)
  agentrelay digest --period daily|weekly|monthly [--profile ledger|balanced|bulk-heavy|deep-review] [--workspace <w>] [--monthly-budget <usd>]
                    [--text | --json | --markdown | --webhook-json] [--html <path> | --out file] [--strict]
                    (v2.8.0 multi-workspace executive digest & quota-pacing rollup + airgapped dark-mode SVG HTML report; --strict exits 2 on ACTION_REQUIRED)
  agentrelay otel [--days 30] [--profile ledger|balanced|bulk-heavy|deep-review] [--workspace <w>] [--service-name <name>] [--max-spans 1..500]
                  [--text | --json | --ndjson | --markdown] [--html <path> | --out file] [--strict]
                  (v3.0.0 zero-dependency OpenTelemetry OTLP/JSON FinOps exporter + NDJSON & airgapped SVG HTML report; --strict exits 2 if 0 spans exported)
  agentrelay policy-check [--config <path> | --preset strict-finops|balanced-team|permissive-dev | --source db]
                          [--text | --json | --markdown] [--html <path> | --out file] [--strict] [--host <h>] [--db <path>]
                          (v3.1.0 Policy-as-Code FinOps compliance & CI gate validator: 8 rules, 0-100 score, airgapped SVG HTML report; --strict exits 2 on NON_COMPLIANT)
  agentrelay chargeback [--days 30] [--profile ledger|agency-multi-client|enterprise-depts|solo-founder] [--workspace <w>]
                        [--overhead-usd <usd>] [--allocation-basis spend|requests|tokens] [--markup-pct <0..100>]
                        [--text | --json | --csv | --markdown] [--html <path> | --out file] [--strict] [--db <path>]
                        (v3.2.0 Multi-Workspace AI FinOps chargeback & penny-reconciled cost allocation + formula-safe CSV & airgapped SVG HTML statement; --strict exits 2 if $0 billable or unreconciled)
  agentrelay shock [--days 30 | --window 30d] [--since <iso>] [--until <iso>] [--workspace <w>]
                   [--profile ledger|multi-provider|cloud-heavy|local-first] [--scenario all|flagship-hike-25|flagship-hike-50|outage-openai|outage-anthropic|outage-google|outage-openrouter|cache-degradation|local-offline-cloud|custom]
                   [--shock-provider <p>] [--shock-multiplier <0.1..10>] [--outage-provider <p>] [--monthly-budget <usd>]
                   [--format text|json|md|csv|html | --text | --json | --csv | --markdown] [--html <path> | --out file] [--strict] [--db <path>]
                   (v3.3.0 LLM Pricing-Shock & Provider-Outage Sensitivity Simulator + formula-safe CSV & airgapped SVG HTML report; --strict exits 2 on VULNERABLE)
  agentrelay audit [--days 7] [--host <h>] [--json | --markdown | --csv] [--out file] [--strict]
                   (security & routing policy posture audit: 10 checks, 0-100 score, A-F grade; read-only, no network;
                    --strict exits 2 on any FAIL; dashboard auth read from AGENTRELAY_PASSWORD)
  agentrelay explain [--task auto|routine|long_context|deep_review|interactive_coding|bulk|long|review|coding]
                     [--chars N] [--out-tokens N] [--workspace <w>] [--accuracy-sensitive] [--requires-tools]
                     [--simulated-spend <usd>] [--json | --markdown] [--out file]
                     (deterministic routing decision trace: triggers, tier/provider/model, fallback chain, cost, ZDR;
                      read-only, zero network / LLM calls)
  agentrelay bundle export [--out FILE] [--json | --markdown]
                    (secret-safe, deterministic policy bundle: schema 2.0 + SHA-256 checksum; JSON by default)
  agentrelay bundle diff <fileA> <fileB> [--json | --markdown] [--strict]
                    (structural diff + breaking / cost / security risk flags; --strict exits 2 on any security flag)
  agentrelay report-html [--days 30] [--workspace <w>] [--out file.html]
                    (airgapped, zero-JS, printable executive HTML report: savings, pace, compare, digest, audit; days 1-90)
  agentrelay zdr [status | on | off | clear] [--agent <id>] [--tiers overflow,cloud]     (OpenRouter Zero Data Retention guard)
  agentrelay cold-start [status | on | off | reset] [--endpoint /v1/responses] [--payload '{"input":"ping"}']
                        [--statuses 400] [--patterns "re1;re2"] [--empty-body true|false] [--timeout <ms>]
  agentrelay complete --prompt <text> [--local-url http://127.0.0.1:1234] [--local-model <m>]
                      [--overflow-model <m>] [--overflow-url ${DEFAULT_OVERFLOW_BASE_URL}] [--overflow-agent <id>]
                      [--zdr | --no-zdr] [--max-tokens 250] [--json]   (API key read from OPENROUTER_API_KEY)
  agentrelay checkin ... [--zdr true|false|clear]    (per-AI ZDR override)
  agentrelay doctor [--json] [--probe-local [--url http://127.0.0.1:1234]] [--host <h>] [--db <path>]
                    (read-only health & security diagnostics; exit code 2 on any failed check)
  agentrelay workspace [list | report | set | reset] [--workspace <w>] [--prefer-local true|false]
                    [--require-zdr true|false] [--cap <usd|none>] [--notes <text>] [--json]
  agentrelay simulate [--days 30] [--scenario local-down|local-cold-start|overflow-quota-hit|budget-cap-enforced|baseline]
                    [--all-scenarios] [--fallback-tier overflow|cloud] [--monthly-budget <usd>] [--sla-ms <ms>]
                    [--profile ledger|balanced|bulk-heavy|deep-review] [--workspace <w>] [--text | --json | --markdown] [--out file] [--strict]
                    (routing chaos & fallback resilience simulator: baseline vs simulated spend/latency/SLA, 5-scenario matrix; --strict exits 2 on EXPOSED)
  agentrelay simulate --type bulk|review|coding|long_context|auto [--workspace W] [--chars N] [--output-tokens N] [--title <text>] [--local-down] [--json]
                    (single-request dry-run routing explanation; writes nothing)
  agentrelay snapshot export [--out file.json]       (secret-free, SHA-256 checksummed config snapshot)
  agentrelay snapshot verify <file.json> [--json]    (digest, secrets & SSRF checks; exit 2 if invalid)
  agentrelay snapshot restore <file.json> [--dry-run] [--json]
  agentrelay verify-failover [--json]                (offline 3-tier failover check: no network, no DB; exit 2 on failure)
  agentrelay alerts [--days 14] [--workspace <w>] [--min-severity info|medium|high|critical] [--json | --markdown | --csv]
                    [--out file] [--fail-on high|critical]   (active alerts & incident runbooks; exit 2 on --fail-on match)
  agentrelay alerts --preview [--target generic|slack|discord] [--event warning|exceeded|alert_center|sla_breach]
                    [--url https://...] [--json | --markdown | --text] [--out file] [--strict]
                    (100% offline webhook payload preview & SSRF URL validator; zero outbound HTTP requests)
  agentrelay webhook-preview [--target generic|slack|discord] [--event warning|exceeded|alert_center|sla_breach]
                    [--url https://...] [--json | --markdown | --text] [--out file] [--strict]
                    (alias for alerts --preview; --strict exits 2 on any SSRF check failure)
  agentrelay sla [--days 14] [--workspace <w>] [--ledger file.jsonl] [--min-availability 99.0] [--max-p95-ms 2500]
                 [--max-error-rate 2.0] [--text | --json | --markdown] [--out file] [--strict]
                 (per-provider & per-tier SLA monitor: PASS/WARN/BREACH; --strict exits 2 on BREACH)
  agentrelay forecast [--days 30] [--workspace <w>] [--monthly-budget <usd>] [--offload-pct 0..100]
                      [--offload-target local|overflow] [--text | --json | --markdown] [--html <path>] [--out file] [--strict]
                      (budget burn & quota forecast simulator + airgapped dark-mode SVG HTML report; --strict exits 2 on OVER_BUDGET)
  agentrelay advise [--days 30] [--profile ledger|balanced|bulk-heavy|deep-review] [--workspace <w>] [--monthly-budget <usd>]
                    [--text | --json | --markdown] [--html <path> | --out file] [--strict]
                    (routing policy diff & cost/quota optimization advisor + airgapped dark-mode SVG HTML report; --strict exits 2 on UNDER_OPTIMIZED)
  agentrelay bench [--source golden|ledger] [--days 30] [--workspace <w>] [--local-max-chars <n>] [--overflow-min-chars <n>]
                   [--local-max-output-tokens <n>] [--text | --json | --markdown] [--html <path> | --out file] [--strict]
                   (routing policy accuracy benchmark & misroute-cost evaluator + airgapped dark-mode SVG HTML report; --strict exits 2 on FAIL)
  agentrelay anomalies [--days 30] [--profile ledger|clean|runaway-loop|tier-drift] [--workspace <w>] [--monthly-budget <usd>]
                       [--z-threshold <n>] [--text | --json | --markdown] [--html <path> | --out file] [--strict]
                       (spend spike & quota anomaly detector + circuit-breaker evaluator + airgapped dark-mode SVG HTML report; --strict exits 2 on OPEN)
  agentrelay cache-audit [--days 30 | --window 30d] [--since <iso>] [--until <iso>] [--workspace <w>]
                         [--profile ledger|multi-provider|cache-bleed|optimized] [--target-hit-rate 0..95]
                         [--format text|json|md|csv|html | --text|--json|--csv|--markdown] [--html <path> | --out <path>] [--strict] [--db <path>]
                         (prompt-cache efficiency & token-waste auditor + formula-safe CSV + airgapped SVG HTML report; --strict exits 2 on WASTEFUL)
  agentrelay slo [--days 30 | --window 30d] [--since <iso>] [--until <iso>] [--workspace <w>]
                 [--profile ledger|multi-provider|slo-breach|optimal] [--target-p95-ms 50..120000]
                 [--target-success-pct 50..99.99] [--target-cost-per-1k-cents 1..1000000]
                 [--format text|json|md|csv|html | --text|--json|--csv|--markdown] [--html <path> | --out <path>] [--strict] [--db <path>]
                 (AI FinOps SLO, error-budget & Latency-vs-Cost Pareto Frontier scorecard + formula-safe CSV + airgapped SVG HTML report; --strict exits 2 on BREACHED)
  agentrelay vendor-risk [--days 30 | --window 30d] [--since <iso>] [--until <iso>] [--workspace <w>]
                         [--profile ledger|multi-provider|single-vendor-lockin|balanced]
                         [--max-provider-share 10..100] [--max-hhi 1000..10000]
                         [--format text|json|md|csv|html | --text|--json|--csv|--markdown] [--html <path> | --out <path>] [--strict] [--db <path>]
                         (AI FinOps provider-concentration HHI & vendor lock-in risk auditor + formula-safe CSV + airgapped SVG HTML report; --strict exits 2 on CRITICAL_LOCKIN)
  agentrelay exec-brief [--days 30 | --window 30d] [--since <iso>] [--until <iso>] [--workspace <w>]
                        [--profile ledger|multi-provider|enterprise-risk|optimized] [--monthly-budget <usd>]
                        [--format text|json|md|csv|html | --text|--json|--csv|--markdown] [--html <path> | --out <path>] [--strict] [--db <path>]
                        (unified C-Suite AI FinOps Executive Board Pack synthesizing all 5 FinOps pillars + deduplicated savings + Top-5 action plan + airgapped SVG HTML report; --strict exits 2 on EXECUTIVE_ATTENTION)
  agentrelay alerts status [--json]                  (budget alert webhook status; URL is always masked)
  agentrelay alerts set [--url https://...] [--events warning,exceeded] [--cooldown 60] [--enable | --disable] [--json]
  agentrelay alerts clear                            (remove the webhook URL and disable alerts)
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
  const { command, flags, positional, duplicateFlags } = parseArgs(process.argv.slice(2));
  if (command === 'help' || flags.help || flags.h) {
    printHelp();
    return;
  }

  if (command === 'shortcut') {
    const port = flags.port !== undefined ? Number(flags.port) : DEFAULT_PORT;
    const saved = saveDesktopLauncher({ cliPath: CLI_FILE_PATH, port });
    console.log(`Created double-click launcher: ${saved.path}`);
    return;
  }

  if (command === 'init') {
    const targets = flags.targets ? splitList(String(flags.targets), ',') : ['all'];
    const result = initProjectRules({
      dir: typeof flags.dir === 'string' ? flags.dir : process.cwd(),
      workspace: typeof flags.workspace === 'string' ? flags.workspace : undefined,
      targets,
    });
    console.log(JSON.stringify(result, null, 2));
    return;
  }

  const dbPath = typeof flags.db === 'string' ? flags.db : undefined;

  // v1.1.0 — failover chain verifier: pure offline run, never opens the database
  if (command === 'verify-failover') {
    const report = await verifyFailoverChain();
    process.stdout.write(flags.json ? `${JSON.stringify(report, null, 2)}\n` : formatFailoverReportText(report));
    if (!report.ok) process.exitCode = 2;
    return;
  }

  // v0.9.0 — read-only diagnostics; opens the DB itself so a corrupt ledger is reported, not thrown
  if (command === 'doctor') {
    let doctorHub = null;
    let hubError = null;
    try {
      doctorHub = createHub({ dbPath });
    } catch (err) {
      hubError = err;
    }
    try {
      const report = await runDoctor({
        hub: doctorHub,
        hubError,
        appVersion: APP_VERSION,
        dbPath: doctorHub?.dbPath ?? dbPath,
        passwordEnabled: Boolean(typeof flags.password === 'string' ? flags.password : process.env.AGENTRELAY_PASSWORD),
        host: typeof flags.host === 'string' ? flags.host : DEFAULT_HOST,
        probeLocal: Boolean(flags['probe-local']),
        localUrl: typeof flags.url === 'string' ? flags.url : undefined,
      });
      process.stdout.write(flags.json ? `${JSON.stringify(report, null, 2)}\n` : formatDoctorText(report));
      if (!report.ok) process.exitCode = 2;
    } finally {
      doctorHub?.close();
    }
    return;
  }

  // v2.4.0 — Routing Policy Chaos & Fallback Simulator (with backwards-compatible v1.0.0 single-task mode).
  // Dispatched BEFORE createHub() so invalid flags, synthetic profiles, and read-only SQLite files
  // never create or write to a database file.
  if (command === 'simulate') {
    const legacyOnlyFlags = ['type', 'chars', 'output-tokens', 'title', 'local-down', 'local-healthy'];
    const isLegacyMode = legacyOnlyFlags.some((k) => flags[k] !== undefined);
    if (isLegacyMode) {
      const legacyValueFlags = ['type', 'chars', 'output-tokens', 'title', 'workspace', 'db'];
      const legacyBoolFlags = ['local-down', 'json'];
      const legacyAllowed = new Set([...legacyValueFlags, ...legacyBoolFlags, 'local-healthy']);
      const unknownLegacy = Object.keys(flags).filter((f) => !legacyAllowed.has(f));
      if (unknownLegacy.length) {
        throw new Error(`Unknown flag(s) for simulate: ${unknownLegacy.map((f) => `--${f}`).join(', ')}`);
      }
      if (positional.length) throw new Error(`Unexpected argument(s) for simulate: ${positional.join(' ')}`);
      for (const name of legacyValueFlags) {
        if (flags[name] === true) throw new Error(`--${name} must be given a value`);
      }
      for (const name of legacyBoolFlags) {
        if (flags[name] !== undefined && flags[name] !== true) throw new Error(`--${name} does not take a value`);
      }
      if (flags.db !== undefined && !String(flags.db).trim()) throw new Error('--db must be given a file path');
      const input = {};
      if (typeof flags.workspace === 'string') input.workspace = flags.workspace;
      if (typeof flags.type === 'string') input.taskType = flags.type;
      if (flags.chars !== undefined) input.inputChars = flags.chars === '' ? '' : Number(flags.chars);
      if (flags['output-tokens'] !== undefined) {
        input.estimatedOutputTokens = flags['output-tokens'] === '' ? '' : Number(flags['output-tokens']);
      }
      if (typeof flags.title === 'string') input.title = flags.title;
      if (flags['local-down']) input.localHealthy = false;
      else if (flags['local-healthy'] !== undefined) {
        input.localHealthy = flags['local-healthy'] === true ? true : String(flags['local-healthy']);
      }
      const candidateDbPath = resolveDbPathNoCreate(dbPath);
      let sim;
      if (candidateDbPath && candidateDbPath !== ':memory:' && fs.existsSync(candidateDbPath)) {
        const legacyHub = createHub({ dbPath: candidateDbPath });
        try {
          sim = legacyHub.simulateRouting(input);
        } finally {
          legacyHub.close();
        }
      } else {
        sim = simulateRouting({ scenario: input });
      }
      process.stdout.write(flags.json ? `${JSON.stringify(sim, null, 2)}\n` : formatSimulationText(sim));
      return;
    }

    const valueFlags = ['days', 'scenario', 'fallback-tier', 'monthly-budget', 'sla-ms', 'profile', 'workspace', 'out', 'db'];
    const boolFlags = ['all-scenarios', 'text', 'json', 'markdown', 'strict'];
    const allowed = new Set([...valueFlags, ...boolFlags]);
    const unknown = Object.keys(flags).filter((f) => !allowed.has(f));
    if (unknown.length) throw new Error(`Unknown flag(s) for simulate: ${unknown.map((f) => `--${f}`).join(', ')}`);
    if (positional.length) throw new Error(`Unexpected argument(s) for simulate: ${positional.join(' ')}`);
    for (const name of valueFlags) {
      if (flags[name] === true) throw new Error(`--${name} must be given a value`);
    }
    for (const name of boolFlags) {
      if (flags[name] !== undefined && flags[name] !== true) throw new Error(`--${name} does not take a value`);
    }
    const formats = ['text', 'json', 'markdown'].filter((f) => flags[f]);
    if (formats.length > 1) throw new Error('Choose only one of --text, --json or --markdown');
    if (flags.workspace !== undefined && !String(flags.workspace).trim()) throw new Error('--workspace must not be blank');
    if (flags.out !== undefined && !String(flags.out).trim()) throw new Error('--out must be given a file path');
    if (flags.db !== undefined && !String(flags.db).trim()) throw new Error('--db must be given a file path');

    const simOpts = {
      days: flags.days,
      scenario: flags.scenario,
      allScenarios: Boolean(flags['all-scenarios']),
      fallbackTier: flags['fallback-tier'],
      monthlyBudgetUsd: flags['monthly-budget'],
      slaMs: flags['sla-ms'],
      profile: flags.profile,
      workspace: flags.workspace,
      appVersion: APP_VERSION,
    };
    const normalizedOpts = normalizeSimulationOptions(simOpts);
    const candidateDbPath = resolveDbPathNoCreate(dbPath);
    const hasExistingDb = Boolean(candidateDbPath && candidateDbPath !== ':memory:' && fs.existsSync(candidateDbPath));
    let report;
    if (hasExistingDb) {
      report = flags['all-scenarios']
        ? compareSimulationScenarios(candidateDbPath, simOpts)
        : buildChaosSimulation(candidateDbPath, simOpts);
    } else if (normalizedOpts.profile !== 'ledger') {
      report = flags['all-scenarios']
        ? compareSimulationScenarios(null, simOpts)
        : buildChaosSimulation(null, simOpts);
    } else {
      report = flags['all-scenarios']
        ? computeScenarioComparison({ ...normalizedOpts, rows: [], appVersion: APP_VERSION })
        : computeChaosSimulation({ ...normalizedOpts, rows: [], appVersion: APP_VERSION });
    }
    const output = flags.json
      ? formatChaosSimulationJson(report)
      : flags.markdown
        ? formatChaosSimulationMarkdown(report)
        : formatChaosSimulationText(report);
    if (typeof flags.out === 'string' && flags.out.trim()) {
      const outPath = path.resolve(flags.out.trim());
      writeFileSecureNoFollow(outPath, output);
      const label = flags['all-scenarios'] ? `5 scenarios, worst ${report.worstScenario}` : report.scenario;
      console.log(`Wrote ${outPath} (Simulate ${report.grade}, ${label})`);
    } else {
      process.stdout.write(output);
    }
    if (flags.strict && report.grade === 'EXPOSED') process.exitCode = 2;
    return;
  }

  // v2.5.0 — Routing Policy Diff & Cost/Quota Recommendation Advisor.
  // Dispatched BEFORE createHub() so invalid flags, synthetic profiles, and read-only SQLite files
  // never create or write to a database file.
  if (command === 'advise') {
    const valueFlags = ['days', 'profile', 'workspace', 'monthly-budget', 'html', 'out', 'db'];
    const boolFlags = ['text', 'json', 'markdown', 'strict'];
    const allowed = new Set([...valueFlags, ...boolFlags]);
    const unknown = Object.keys(flags).filter((f) => !allowed.has(f));
    if (unknown.length) throw new Error(`Unknown flag(s) for advise: ${unknown.map((f) => `--${f}`).join(', ')}`);
    if (positional.length) throw new Error(`Unexpected argument(s) for advise: ${positional.join(' ')}`);
    for (const name of valueFlags) {
      if (flags[name] === true || (flags[name] !== undefined && !String(flags[name]).trim())) {
        throw new Error(`--${name} must be given a value`);
      }
    }
    for (const name of boolFlags) {
      if (flags[name] !== undefined && flags[name] !== true) throw new Error(`--${name} does not take a value`);
    }
    const formats = ['text', 'json', 'markdown'].filter((f) => flags[f]);
    if (formats.length > 1) throw new Error('Choose only one of --text, --json or --markdown');
    if (flags.html !== undefined && flags.out !== undefined) throw new Error('Specify either --html <path> or --out <path>, not both');

    const adviseOpts = {
      days: flags.days,
      profile: flags.profile,
      workspace: flags.workspace,
      monthlyBudgetUsd: flags['monthly-budget'],
      appVersion: APP_VERSION,
    };
    const normalizedOpts = normalizeAdvisorOptions(adviseOpts);
    const candidateDbPath = resolveDbPathNoCreate(dbPath);
    const hasExistingDb = Boolean(candidateDbPath && candidateDbPath !== ':memory:' && fs.existsSync(candidateDbPath));
    let report;
    if (hasExistingDb) {
      report = buildPolicyAdvice(candidateDbPath, adviseOpts);
    } else if (normalizedOpts.profile !== 'ledger') {
      report = buildPolicyAdvice(null, adviseOpts);
    } else {
      report = computePolicyAdvice({ ...normalizedOpts, rows: [], appVersion: APP_VERSION });
    }

    if (typeof flags.html === 'string' && flags.html.trim()) {
      const htmlPath = path.resolve(flags.html.trim());
      const htmlDoc = formatAdvisorHtml(report);
      writeFileSecureNoFollow(htmlPath, htmlDoc);
      if (formats.length === 0) {
        console.log(
          `Wrote ${htmlPath} (Advisor ${report.grade}, score ${report.healthScore}/100, save $${report.projected.monthlySavingsUsd.toFixed(4)}/mo, 0 external URLs)`
        );
      } else {
        const output = flags.json
          ? formatAdvisorJson(report)
          : flags.markdown
            ? formatAdvisorMarkdown(report)
            : formatAdvisorText(report);
        process.stdout.write(output);
      }
    } else {
      const output = flags.json
        ? formatAdvisorJson(report)
        : flags.markdown
          ? formatAdvisorMarkdown(report)
          : formatAdvisorText(report);
      if (typeof flags.out === 'string' && flags.out.trim()) {
        const outPath = path.resolve(flags.out.trim());
        writeFileSecureNoFollow(outPath, output);
        console.log(
          `Wrote ${outPath} (Advisor ${report.grade}, score ${report.healthScore}/100, save $${report.projected.monthlySavingsUsd.toFixed(4)}/mo)`
        );
      } else {
        process.stdout.write(output);
      }
    }
    if (flags.strict && report.grade === 'UNDER_OPTIMIZED') process.exitCode = 2;
    return;
  }

  // v2.6.0 — Routing Policy Benchmark & Misroute-Cost Evaluator.
  // Dispatched BEFORE createHub() so invalid flags, golden benchmark runs, and read-only SQLite files
  // never create or write to a database file.
  if (command === 'bench') {
    const valueFlags = [
      'source',
      'days',
      'workspace',
      'local-max-chars',
      'overflow-min-chars',
      'local-max-output-tokens',
      'html',
      'out',
      'db',
    ];
    const boolFlags = ['text', 'json', 'markdown', 'strict'];
    const allowed = new Set([...valueFlags, ...boolFlags]);
    const unknown = Object.keys(flags).filter((f) => !allowed.has(f));
    if (unknown.length) throw new Error(`Unknown flag(s) for bench: ${unknown.map((f) => `--${f}`).join(', ')}`);
    if (positional.length) throw new Error(`Unexpected argument(s) for bench: ${positional.join(' ')}`);
    for (const name of valueFlags) {
      if (flags[name] === true || (flags[name] !== undefined && !String(flags[name]).trim())) {
        throw new Error(`--${name} must be given a value`);
      }
    }
    for (const name of boolFlags) {
      if (flags[name] !== undefined && flags[name] !== true) throw new Error(`--${name} does not take a value`);
    }
    const formats = ['text', 'json', 'markdown'].filter((f) => flags[f]);
    if (formats.length > 1) throw new Error('Choose only one of --text, --json or --markdown');
    if (flags.html !== undefined && flags.out !== undefined) {
      throw new Error('Specify either --html <path> or --out <path>, not both');
    }

    const benchOpts = {
      source: flags.source,
      days: flags.days,
      workspace: flags.workspace,
      localMaxChars: flags['local-max-chars'],
      overflowMinChars: flags['overflow-min-chars'],
      localMaxOutputTokens: flags['local-max-output-tokens'],
      appVersion: APP_VERSION,
    };
    const normalizedOpts = normalizeBenchOptions(benchOpts);
    const candidateDbPath = resolveDbPathNoCreate(dbPath);
    const hasExistingDb = Boolean(candidateDbPath && candidateDbPath !== ':memory:' && fs.existsSync(candidateDbPath));
    let report;
    if (hasExistingDb) {
      report = buildRoutingBenchmark(candidateDbPath, benchOpts);
    } else if (normalizedOpts.source === 'golden') {
      report = buildRoutingBenchmark(null, benchOpts);
    } else {
      report = computeRoutingBenchmark({ ...normalizedOpts, rows: [], appVersion: APP_VERSION });
    }

    if (typeof flags.html === 'string' && flags.html.trim()) {
      const htmlPath = path.resolve(flags.html.trim());
      const htmlDoc = formatBenchHtml(report);
      writeFileSecureNoFollow(htmlPath, htmlDoc);
      if (formats.length === 0) {
        console.log(
          `Wrote ${htmlPath} (Bench ${report.grade}, accuracy ${report.summary.accuracyPct.toFixed(1)}%, leakage $${report.summary.misrouteCostLeakageUsd.toFixed(4)}, 0 external URLs)`
        );
      } else {
        const output = flags.json
          ? formatBenchJson(report)
          : flags.markdown
            ? formatBenchMarkdown(report)
            : formatBenchText(report);
        process.stdout.write(output);
      }
    } else {
      const output = flags.json
        ? formatBenchJson(report)
        : flags.markdown
          ? formatBenchMarkdown(report)
          : formatBenchText(report);
      if (typeof flags.out === 'string' && flags.out.trim()) {
        const outPath = path.resolve(flags.out.trim());
        writeFileSecureNoFollow(outPath, output);
        console.log(
          `Wrote ${outPath} (Bench ${report.grade}, accuracy ${report.summary.accuracyPct.toFixed(1)}%, leakage $${report.summary.misrouteCostLeakageUsd.toFixed(4)})`
        );
      } else {
        process.stdout.write(output);
      }
    }
    if (flags.strict && report.grade === 'FAIL') process.exitCode = 2;
    return;
  }

  // v2.7.0 — Spend Spike & Quota Anomaly Detector + Circuit-Breaker Evaluator.
  // Dispatched BEFORE createHub() so invalid flags, synthetic profiles, and read-only SQLite files
  // never create or write to a database file.
  if (command === 'anomalies') {
    const valueFlags = [
      'days',
      'profile',
      'workspace',
      'monthly-budget',
      'z-threshold',
      'html',
      'out',
      'db',
    ];
    const boolFlags = ['text', 'json', 'markdown', 'strict'];
    const allowed = new Set([...valueFlags, ...boolFlags]);
    const unknown = Object.keys(flags).filter((f) => !allowed.has(f));
    if (unknown.length) throw new Error(`Unknown flag(s) for anomalies: ${unknown.map((f) => `--${f}`).join(', ')}`);
    if (positional.length) throw new Error(`Unexpected argument(s) for anomalies: ${positional.join(' ')}`);
    for (const name of valueFlags) {
      if (flags[name] === true || (flags[name] !== undefined && !String(flags[name]).trim())) {
        throw new Error(`--${name} must be given a value`);
      }
    }
    for (const name of boolFlags) {
      if (flags[name] !== undefined && flags[name] !== true) throw new Error(`--${name} does not take a value`);
    }
    const formats = ['text', 'json', 'markdown'].filter((f) => flags[f]);
    if (formats.length > 1) throw new Error('Choose only one of --text, --json or --markdown');
    if (flags.html !== undefined && flags.out !== undefined) {
      throw new Error('Specify either --html <path> or --out <path>, not both');
    }

    const anomalyOpts = {
      days: flags.days,
      profile: flags.profile,
      workspace: flags.workspace,
      monthlyBudgetUsd: flags['monthly-budget'],
      zThreshold: flags['z-threshold'],
      appVersion: APP_VERSION,
    };
    const normalizedOpts = normalizeAnomaliesOptions(anomalyOpts);
    const candidateDbPath = resolveDbPathNoCreate(dbPath);
    const hasExistingDb = Boolean(candidateDbPath && candidateDbPath !== ':memory:' && fs.existsSync(candidateDbPath));
    let report;
    if (hasExistingDb) {
      report = buildSpendAnomalies(candidateDbPath, anomalyOpts);
    } else if (normalizedOpts.profile !== 'ledger') {
      report = buildSpendAnomalies(null, anomalyOpts);
    } else {
      report = computeSpendAnomalies({ ...normalizedOpts, rows: [], appVersion: APP_VERSION });
    }

    if (typeof flags.html === 'string' && flags.html.trim()) {
      const htmlPath = path.resolve(flags.html.trim());
      const htmlDoc = formatAnomaliesHtml(report);
      writeFileSecureNoFollow(htmlPath, htmlDoc);
      if (formats.length === 0) {
        console.log(
          `Wrote ${htmlPath} (Circuit ${report.circuitBreaker.status}, risk ${report.circuitBreaker.riskScore}/100, ${report.circuitBreaker.counts.total} anomalies, 0 external URLs)`
        );
      } else {
        const output = flags.json
          ? formatAnomaliesJson(report)
          : flags.markdown
            ? formatAnomaliesMarkdown(report)
            : formatAnomaliesText(report);
        process.stdout.write(output);
      }
    } else {
      const output = flags.json
        ? formatAnomaliesJson(report)
        : flags.markdown
          ? formatAnomaliesMarkdown(report)
          : formatAnomaliesText(report);
      if (typeof flags.out === 'string' && flags.out.trim()) {
        const outPath = path.resolve(flags.out.trim());
        writeFileSecureNoFollow(outPath, output);
        console.log(
          `Wrote ${outPath} (Circuit ${report.circuitBreaker.status}, risk ${report.circuitBreaker.riskScore}/100, ${report.circuitBreaker.counts.total} anomalies)`
        );
      } else {
        process.stdout.write(output);
      }
    }
    if (flags.strict && report.circuitBreaker.status === 'OPEN') process.exitCode = 2;
    return;
  }

  // v2.8.0 — Multi-Workspace Executive Digest & Quota-Pacing Rollup (and v1.7.0 daily spend digest).
  // Dispatched BEFORE createHub() so invalid flags, synthetic profiles, and read-only SQLite files
  // never create or write to a database file.
  if (command === 'digest') {
    const execTriggerFlags = ['period', 'profile', 'monthly-budget', 'text', 'webhook-json', 'html', 'strict'];
    const isExecMode = execTriggerFlags.some((f) => Object.hasOwn(flags, f));

    if (isExecMode) {
      const valueFlags = ['period', 'profile', 'workspace', 'monthly-budget', 'html', 'out', 'db'];
      const boolFlags = ['text', 'json', 'markdown', 'webhook-json', 'strict'];
      const allowed = new Set([...valueFlags, ...boolFlags]);
      const unknown = Object.keys(flags).filter((f) => !allowed.has(f));
      if (unknown.length) throw new Error(`Unknown flag(s) for digest: ${unknown.map((f) => `--${f}`).join(', ')}`);
      if (positional.length) throw new Error(`Unexpected argument(s) for digest: ${positional.join(' ')}`);
      for (const name of valueFlags) {
        if (flags[name] === true || (flags[name] !== undefined && !String(flags[name]).trim())) {
          throw new Error(`--${name} must be given a value`);
        }
      }
      for (const name of boolFlags) {
        if (flags[name] !== undefined && flags[name] !== true) throw new Error(`--${name} does not take a value`);
      }
      const formats = ['text', 'json', 'markdown', 'webhook-json'].filter((f) => flags[f]);
      if (formats.length > 1) throw new Error('Choose only one of --text, --json, --markdown or --webhook-json');
      if (flags.html !== undefined && flags.out !== undefined) {
        throw new Error('Specify either --html <path> or --out <path>, not both');
      }

      const execOpts = {
        period: flags.period,
        profile: flags.profile,
        workspace: flags.workspace,
        monthlyBudgetUsd: flags['monthly-budget'],
        appVersion: APP_VERSION,
      };
      const normalizedOpts = normalizeExecDigestOptions(execOpts);
      const candidateDbPath = resolveDbPathNoCreate(dbPath);
      const hasExistingDb = Boolean(candidateDbPath && candidateDbPath !== ':memory:' && fs.existsSync(candidateDbPath));
      let report;
      if (hasExistingDb) {
        report = buildExecutiveDigest(candidateDbPath, execOpts);
      } else if (normalizedOpts.profile !== 'ledger') {
        report = buildExecutiveDigest(null, execOpts);
      } else {
        report = computeExecutiveDigest({ ...normalizedOpts, rows: [], appVersion: APP_VERSION });
      }

      const renderStructured = () =>
        flags.json
          ? formatDigestJson(report)
          : flags.markdown
            ? formatDigestMarkdown(report)
            : flags['webhook-json']
              ? formatDigestWebhookPayload(report)
              : formatDigestText(report);

      if (typeof flags.html === 'string' && flags.html.trim()) {
        const htmlPath = path.resolve(flags.html.trim());
        const htmlDoc = formatDigestHtml(report);
        writeFileSecureNoFollow(htmlPath, htmlDoc);
        if (formats.length === 0) {
          console.log(
            `Wrote ${htmlPath} (Status ${report.executiveStatus}, ${report.period}, ${report.workspaces.length} workspaces, 0 external URLs)`
          );
        } else {
          process.stdout.write(renderStructured());
        }
      } else {
        const output = renderStructured();
        if (typeof flags.out === 'string' && flags.out.trim()) {
          const outPath = path.resolve(flags.out.trim());
          writeFileSecureNoFollow(outPath, output);
          console.log(`Wrote ${outPath} (Status ${report.executiveStatus}, ${report.period}, ${report.workspaces.length} workspaces)`);
        } else {
          process.stdout.write(output);
        }
      }
      if (flags.strict && report.executiveStatus === 'ACTION_REQUIRED') process.exitCode = 2;
      return;
    }

    // v1.7.0 — daily spend digest & anomaly detector (read-only); bad / unknown / conflicting flags exit 1 before DB creation
    const allowed = new Set(['days', 'workspace', 'json', 'markdown', 'csv', 'out', 'db']);
    const unknown = Object.keys(flags).filter((f) => !allowed.has(f));
    if (unknown.length) throw new Error(`Unknown flag(s) for digest: ${unknown.map((f) => `--${f}`).join(', ')}`);
    if (positional.length) throw new Error(`Unexpected argument(s) for digest: ${positional.join(' ')}`);
    for (const name of ['days', 'workspace', 'out', 'db']) {
      if (flags[name] === true || (flags[name] !== undefined && !String(flags[name]).trim())) {
        throw new Error(`--${name} must be given a value`);
      }
    }
    for (const name of ['json', 'markdown', 'csv']) {
      if (flags[name] !== undefined && flags[name] !== true) throw new Error(`--${name} does not take a value`);
    }
    const formats = ['json', 'csv', 'markdown'].filter((f) => flags[f]);
    if (formats.length > 1) throw new Error('Choose only one of --json, --markdown or --csv');
    const legacyOpts = normalizeDigestOptions({ days: flags.days, workspace: flags.workspace });
    const candidateDbPath = resolveDbPathNoCreate(dbPath);
    const hasExistingDb = Boolean(candidateDbPath && candidateDbPath !== ':memory:' && fs.existsSync(candidateDbPath));
    let digest;
    if (hasExistingDb) {
      digest = buildSpendDigest(candidateDbPath, legacyOpts);
    } else {
      digest = computeSpendDigest({ ...legacyOpts, rows: [] });
    }
    const output = flags.json ? formatDigestJson(digest) : flags.csv ? formatDigestCsv(digest) : formatDigestMarkdown(digest);
    if (typeof flags.out === 'string' && flags.out.trim()) {
      const outPath = path.resolve(flags.out.trim());
      writeFileSecureNoFollow(outPath, output);
      console.log(`Wrote ${outPath}`);
    } else {
      process.stdout.write(output);
    }
    return;
  }

  // v3.0.0 — Zero-Dependency OpenTelemetry OTLP/JSON GenAI FinOps Telemetry Exporter.
  // Dispatched BEFORE createHub() so invalid flags, synthetic profiles, and read-only SQLite files
  // never create or write to a database file.
  if (command === 'otel') {
    const valueFlags = ['days', 'profile', 'workspace', 'service-name', 'max-spans', 'html', 'out', 'db'];
    const boolFlags = ['text', 'json', 'ndjson', 'markdown', 'strict'];
    const allowed = new Set([...valueFlags, ...boolFlags]);
    const unknown = Object.keys(flags).filter((f) => !allowed.has(f));
    if (unknown.length) throw new Error(`Unknown flag(s) for otel: ${unknown.map((f) => `--${f}`).join(', ')}`);
    if (positional.length) throw new Error(`Unexpected argument(s) for otel: ${positional.join(' ')}`);
    for (const name of valueFlags) {
      if (flags[name] === true || (flags[name] !== undefined && !String(flags[name]).trim())) {
        throw new Error(`--${name} must be given a value`);
      }
    }
    for (const name of boolFlags) {
      if (flags[name] !== undefined && flags[name] !== true) throw new Error(`--${name} does not take a value`);
    }
    const formats = ['text', 'json', 'ndjson', 'markdown'].filter((f) => flags[f]);
    if (formats.length > 1) throw new Error('Choose only one of --text, --json, --ndjson or --markdown');
    if (flags.html !== undefined && flags.out !== undefined) {
      throw new Error('Specify either --html <path> or --out <path>, not both');
    }

    const otelOpts = {
      days: flags.days,
      profile: flags.profile,
      workspace: flags.workspace,
      serviceName: flags['service-name'],
      maxSpans: flags['max-spans'],
      appVersion: APP_VERSION,
    };
    const normalizedOpts = normalizeOtelOptions(otelOpts);
    const candidateDbPath = resolveDbPathNoCreate(dbPath);
    const hasExistingDb = Boolean(candidateDbPath && candidateDbPath !== ':memory:' && fs.existsSync(candidateDbPath));
    let report;
    if (normalizedOpts.profile !== 'ledger') {
      report = buildOtelExport(null, otelOpts);
    } else if (hasExistingDb) {
      report = buildOtelExport(candidateDbPath, otelOpts);
    } else {
      report = computeOtelExport({ ...normalizedOpts, rows: [], appVersion: APP_VERSION });
    }

    const renderStructured = () =>
      flags.json
        ? formatOtelJson(report)
        : flags.ndjson
          ? formatOtelNdjson(report)
          : flags.markdown
            ? formatOtelMarkdown(report)
            : formatOtelText(report);

    if (typeof flags.html === 'string' && flags.html.trim()) {
      const htmlPath = path.resolve(flags.html.trim());
      const htmlDoc = formatOtelHtml(report);
      writeFileSecureNoFollow(htmlPath, htmlDoc);
      if (formats.length === 0) {
        console.log(
          `Wrote ${htmlPath} (OTLP v${report.meta.otlpSchemaVersion}, ${report.meta.spansExported} spans, ${report.meta.metricsExported} metrics, 0 external URLs)`
        );
      } else {
        process.stdout.write(renderStructured());
      }
    } else {
      const output = renderStructured();
      if (typeof flags.out === 'string' && flags.out.trim()) {
        const outPath = path.resolve(flags.out.trim());
        writeFileSecureNoFollow(outPath, output);
        console.log(
          `Wrote ${outPath} (OTLP v${report.meta.otlpSchemaVersion}, ${report.meta.spansExported} spans, ${report.meta.metricsExported} metrics)`
        );
      } else {
        process.stdout.write(output);
      }
    }
    if (flags.strict && report.meta.spansExported === 0) process.exitCode = 2;
    return;
  }

  // v3.1.0 — Policy-as-Code FinOps Compliance & CI Gate Validator.
  // Dispatched BEFORE createHub() so invalid flags, presets, config files, and chmod 444 read-only SQLite
  // files never create or write to a database file.
  if (command === 'policy-check') {
    const valueFlags = ['config', 'preset', 'source', 'html', 'out', 'db', 'host'];
    const boolFlags = ['text', 'json', 'markdown', 'strict'];
    const allowed = new Set([...valueFlags, ...boolFlags]);
    const unknown = Object.keys(flags).filter((f) => !allowed.has(f));
    if (unknown.length) throw new Error(`Unknown flag(s) for policy-check: ${unknown.map((f) => `--${f}`).join(', ')}`);
    if (positional.length) throw new Error(`Unexpected argument(s) for policy-check: ${positional.join(' ')}`);
    for (const name of valueFlags) {
      if (flags[name] === true || (flags[name] !== undefined && !String(flags[name]).trim())) {
        throw new Error(`--${name} must be given a value`);
      }
    }
    for (const name of boolFlags) {
      if (flags[name] !== undefined && flags[name] !== true) throw new Error(`--${name} does not take a value`);
    }
    const formats = ['text', 'json', 'markdown'].filter((f) => flags[f]);
    if (formats.length > 1) throw new Error('Choose only one of --text, --json or --markdown');
    if (flags.html !== undefined && flags.out !== undefined) {
      throw new Error('Specify either --html <path> or --out <path>, not both');
    }

    const rawHostFlag = flags.host === undefined ? DEFAULT_HOST : String(flags.host);
    const hostOpt = rawHostFlag.trim();
    // eslint-disable-next-line no-control-regex
    if (!hostOpt || hostOpt.length > 253 || /[\s\u0000-\u001f\u007f/?#@]/.test(hostOpt) || !isValidPolicyHost(rawHostFlag)) {
      throw new Error('--host must be a host name or IP address (max 253 characters)');
    }
    const authEnabledOpt = Boolean(process.env.AGENTRELAY_PASSWORD && String(process.env.AGENTRELAY_PASSWORD).trim());
    const policyOpts = {
      source: flags.source,
      preset: flags.preset,
      configPath: flags.config,
      host: hostOpt,
      authEnabled: authEnabledOpt,
      appVersion: APP_VERSION,
    };
    const normalizedOpts = normalizePolicyCheckOptions(policyOpts, { allowConfig: true });
    const explicitDbFlag = typeof flags.db === 'string' && flags.db.trim().length > 0;
    const candidateDbPath = resolveDbPathNoCreate(dbPath);
    const hasExistingDb = Boolean(candidateDbPath && candidateDbPath !== ':memory:' && fs.existsSync(candidateDbPath));
    if (normalizedOpts.source === 'db' && explicitDbFlag && candidateDbPath !== ':memory:' && !hasExistingDb) {
      throw new Error(`Database file not found: ${candidateDbPath}`);
    }
    let report;
    if (normalizedOpts.source === 'preset' || normalizedOpts.source === 'config') {
      report = buildPolicyCheck(null, policyOpts);
    } else if (hasExistingDb) {
      report = buildPolicyCheck(candidateDbPath, policyOpts);
    } else {
      report = computePolicyCheck({
        source: 'db',
        host: hostOpt,
        authEnabled: authEnabledOpt,
        appVersion: APP_VERSION,
      });
    }

    const renderStructured = () =>
      flags.json
        ? formatPolicyCheckJson(report)
        : flags.markdown
          ? formatPolicyCheckMarkdown(report)
          : formatPolicyCheckText(report);

    if (typeof flags.html === 'string' && flags.html.trim()) {
      const htmlPath = path.resolve(flags.html.trim());
      const htmlDoc = formatPolicyCheckHtml(report);
      writeFileSecureNoFollow(htmlPath, htmlDoc);
      if (formats.length === 0) {
        console.log(
          `Wrote ${htmlPath} (${report.verdict}, score ${report.score}/100, ${report.summary.passed}/${report.summary.totalRules} pass, 0 external URLs)`
        );
      } else {
        process.stdout.write(renderStructured());
      }
    } else {
      const output = renderStructured();
      if (typeof flags.out === 'string' && flags.out.trim()) {
        const outPath = path.resolve(flags.out.trim());
        writeFileSecureNoFollow(outPath, output);
        console.log(
          `Wrote ${outPath} (${report.verdict}, score ${report.score}/100, ${report.summary.passed}/${report.summary.totalRules} pass)`
        );
      } else {
        process.stdout.write(output);
      }
    }
    if (flags.strict && report.verdict === 'NON_COMPLIANT') process.exitCode = 2;
    return;
  }

  // v3.2.0 — Multi-Workspace / Department AI Cost Attribution & FinOps Chargeback Engine.
  // Dispatched BEFORE createHub() so invalid flags, synthetic profiles, missing explicit --db, and
  // chmod 444 read-only SQLite files never create or write to a database file.
  if (command === 'chargeback') {
    const valueFlags = [
      'days',
      'profile',
      'workspace',
      'overhead-usd',
      'allocation-basis',
      'markup-pct',
      'html',
      'out',
      'db',
    ];
    const boolFlags = ['text', 'json', 'csv', 'markdown', 'strict'];
    const allowed = new Set([...valueFlags, ...boolFlags]);
    const unknown = Object.keys(flags).filter((f) => !allowed.has(f));
    if (unknown.length) throw new Error(`Unknown flag(s) for chargeback: ${unknown.map((f) => `--${f}`).join(', ')}`);
    if (positional.length) throw new Error(`Unexpected argument(s) for chargeback: ${positional.join(' ')}`);
    for (const name of valueFlags) {
      if (flags[name] === true || (flags[name] !== undefined && !String(flags[name]).trim())) {
        throw new Error(`--${name} must be given a value`);
      }
    }
    for (const name of boolFlags) {
      if (flags[name] !== undefined && flags[name] !== true) throw new Error(`--${name} does not take a value`);
    }
    const formats = ['text', 'json', 'csv', 'markdown'].filter((f) => flags[f]);
    if (formats.length > 1) throw new Error('Choose only one of --text, --json, --csv or --markdown');
    if (flags.html !== undefined && flags.out !== undefined) {
      throw new Error('Specify either --html <path> or --out <path>, not both');
    }

    const cbOpts = {
      days: flags.days,
      profile: flags.profile,
      workspace: flags.workspace,
      overheadUsd: flags['overhead-usd'],
      allocationBasis: flags['allocation-basis'],
      markupPct: flags['markup-pct'],
      appVersion: APP_VERSION,
    };
    const normalizedOpts = normalizeChargebackOptions(cbOpts);
    const explicitDbFlag = typeof flags.db === 'string' && flags.db.trim().length > 0;
    const candidateDbPath = resolveDbPathNoCreate(dbPath);
    const hasExistingDb = Boolean(candidateDbPath && candidateDbPath !== ':memory:' && fs.existsSync(candidateDbPath));
    if (normalizedOpts.profile === 'ledger' && explicitDbFlag && candidateDbPath !== ':memory:' && !hasExistingDb) {
      throw new Error(`Database file not found: ${candidateDbPath}`);
    }

    let report;
    if (normalizedOpts.profile !== 'ledger') {
      report = buildChargebackReport(null, cbOpts);
    } else if (hasExistingDb) {
      report = buildChargebackReport(candidateDbPath, cbOpts);
    } else {
      report = computeChargeback({ ...normalizedOpts, rows: [], appVersion: APP_VERSION });
    }

    const renderStructured = () =>
      flags.json
        ? formatChargebackJson(report)
        : flags.csv
          ? formatChargebackCsv(report)
          : flags.markdown
            ? formatChargebackMarkdown(report)
            : formatChargebackText(report);

    if (typeof flags.html === 'string' && flags.html.trim()) {
      const htmlPath = path.resolve(flags.html.trim());
      const htmlDoc = formatChargebackHtml(report);
      writeFileSecureNoFollow(htmlPath, htmlDoc);
      if (formats.length === 0) {
        console.log(
          `Wrote ${htmlPath} (${report.totals.totalCostCenters} cost centers, billable $${report.totals.billableUsd.toFixed(2)}, ${report.reconciliation.ok ? 'penny-reconciled' : 'unreconciled'}, 0 external URLs)`
        );
      } else {
        process.stdout.write(renderStructured());
      }
    } else {
      const output = renderStructured();
      if (typeof flags.out === 'string' && flags.out.trim()) {
        const outPath = path.resolve(flags.out.trim());
        writeFileSecureNoFollow(outPath, output);
        console.log(
          `Wrote ${outPath} (${report.totals.totalCostCenters} cost centers, billable $${report.totals.billableUsd.toFixed(2)}, ${report.reconciliation.ok ? 'penny-reconciled' : 'unreconciled'})`
        );
      } else {
        process.stdout.write(output);
      }
    }
    if (flags.strict && (report.totals.billableCents === 0 || !report.reconciliation.ok)) {
      process.exitCode = 2;
    }
    return;
  }

  // v3.3.0 — LLM Pricing-Shock & Provider-Outage Sensitivity Simulator.
  // Dispatched BEFORE createHub() so invalid flags, synthetic profiles, missing explicit --db, and
  // chmod 444 read-only SQLite files never create or write to a database file.
  if (command === 'shock') {
    const valueFlags = [
      'days',
      'window',
      'since',
      'until',
      'workspace',
      'profile',
      'scenario',
      'shock-provider',
      'shock-multiplier',
      'outage-provider',
      'monthly-budget',
      'format',
      'html',
      'out',
      'db',
    ];
    const boolFlags = ['text', 'json', 'csv', 'markdown', 'strict'];
    const allowed = new Set([...valueFlags, ...boolFlags]);
    const unknown = Object.keys(flags).filter((f) => !allowed.has(f));
    if (unknown.length) throw new Error(`Unknown flag(s) for shock: ${unknown.map((f) => `--${f}`).join(', ')}`);
    if (positional.length) throw new Error(`Unexpected argument(s) for shock: ${positional.join(' ')}`);
    for (const name of valueFlags) {
      if (flags[name] === true || (flags[name] !== undefined && !String(flags[name]).trim())) {
        throw new Error(`--${name} must be given a value`);
      }
    }
    for (const name of boolFlags) {
      if (flags[name] !== undefined && flags[name] !== true) throw new Error(`--${name} does not take a value`);
    }

    const shortFormats = ['text', 'json', 'csv', 'markdown'].filter((f) => flags[f]);
    if (shortFormats.length > 1) throw new Error('Choose only one of --text, --json, --csv or --markdown');
    if (flags.format !== undefined && shortFormats.length > 0) {
      throw new Error('Specify either --format <fmt> or one of --text/--json/--csv/--markdown, not both');
    }
    let resolvedFormat = shortFormats[0] || 'text';
    if (flags.format !== undefined) {
      const fNorm = String(flags.format).trim().toLowerCase();
      if (fNorm === 'md' || fNorm === 'markdown') resolvedFormat = 'markdown';
      else if (fNorm === 'text' || fNorm === 'json' || fNorm === 'csv' || fNorm === 'html') resolvedFormat = fNorm;
      else throw new Error('format must be one of: text, json, md, markdown, csv, html');
    }
    if (flags.html !== undefined && flags.out !== undefined) {
      throw new Error('Specify either --html <path> or --out <path>, not both');
    }

    const assertSafeOutputPath = (rawPath, flagName, { allowMemory = false } = {}) => {
      const s = String(rawPath || '').trim();
      if (allowMemory && s === ':memory:') return ':memory:';
      if (!s || UNSAFE_PATH_CHARS_RE.test(s)) {
        throw new Error(`--${flagName} must be a valid printable file path`);
      }
      if (/(?:^|[\\/])\.\.(?:[\\/]|$)/.test(s)) {
        throw new Error(`--${flagName} must not contain path traversal segments (..)`);
      }
      return path.resolve(s);
    };

    const htmlPath = flags.html !== undefined ? assertSafeOutputPath(flags.html, 'html') : null;
    const outPath = flags.out !== undefined ? assertSafeOutputPath(flags.out, 'out') : null;
    const validatedDbFlag =
      flags.db !== undefined ? assertSafeOutputPath(flags.db, 'db', { allowMemory: true }) : undefined;

    const shockOpts = {
      days: flags.days,
      window: flags.window,
      since: flags.since,
      until: flags.until,
      workspace: flags.workspace,
      profile: flags.profile,
      scenario: flags.scenario,
      shockProvider: flags['shock-provider'],
      shockMultiplier: flags['shock-multiplier'],
      outageProvider: flags['outage-provider'],
      monthlyBudgetUsd: flags['monthly-budget'],
      appVersion: APP_VERSION,
    };
    const normalizedOpts = normalizeShockOptions(shockOpts);
    const explicitDbFlag = validatedDbFlag !== undefined;
    const candidateDbPath = explicitDbFlag ? validatedDbFlag : resolveDbPathNoCreate(undefined);
    let hasExistingDb = false;
    if (normalizedOpts.profile === 'ledger' && candidateDbPath && candidateDbPath !== ':memory:') {
      const openFlags =
        fs.constants.O_RDONLY |
        (fs.constants.O_NOFOLLOW || 0) |
        (fs.constants.O_NONBLOCK || 0);
      let fd = -1;
      try {
        fd = fs.openSync(candidateDbPath, openFlags);
      } catch (err) {
        if (err && err.code === 'ENOENT') {
          if (explicitDbFlag) {
            throw new Error('Database file not found');
          }
        } else if (err && err.code === 'ELOOP') {
          throw new Error('Refusing to open symlink as database file');
        } else {
          throw new Error(`Unable to open database file (${err?.code || 'ERR'})`);
        }
      }
      if (fd >= 0) {
        try {
          if (!fs.fstatSync(fd).isFile()) {
            throw new Error('Refusing to open non-regular file as database');
          }
          hasExistingDb = true;
        } finally {
          fs.closeSync(fd);
        }
      }
    }

    let report;
    if (normalizedOpts.profile !== 'ledger') {
      report = buildPricingShockReport(null, shockOpts);
    } else if (hasExistingDb) {
      report = buildPricingShockReport(candidateDbPath, shockOpts);
    } else {
      report = computePricingShock({ ...shockOpts, rows: [], appVersion: APP_VERSION });
    }

    const renderFormat = (fmt) =>
      fmt === 'json'
        ? formatShockJson(report)
        : fmt === 'csv'
          ? formatShockCsv(report)
          : fmt === 'markdown'
            ? formatShockMarkdown(report)
            : fmt === 'html'
              ? formatShockHtml(report)
              : formatShockText(report);

    if (htmlPath) {
      const htmlDoc = formatShockHtml(report);
      writeFileSecureNoFollow(htmlPath, htmlDoc);
      if (shortFormats.length === 0 && flags.format === undefined) {
        const dUsd = report.summary.worstCaseMonthlyDeltaUsd;
        const dStr = `${dUsd < 0 ? '-' : '+'}$${Math.abs(dUsd).toFixed(2)}`;
        console.log(
          `Wrote ${htmlPath} (${report.summary.scenarioCount} scenario(s), grade ${report.summary.resilienceGrade}, risk ${report.summary.riskScore}/100, worst 30d delta ${dStr}, 0 external URLs)`
        );
      } else {
        process.stdout.write(renderFormat(resolvedFormat));
      }
    } else {
      const output = renderFormat(resolvedFormat);
      if (outPath) {
        writeFileSecureNoFollow(outPath, output);
        console.log(
          `Wrote ${outPath} (${report.summary.scenarioCount} scenario(s), grade ${report.summary.resilienceGrade}, risk ${report.summary.riskScore}/100)`
        );
      } else {
        process.stdout.write(output);
      }
    }
    if (flags.strict && report.summary.resilienceGrade === 'VULNERABLE') {
      process.exitCode = 2;
    }
    return;
  }

  // v3.4.0 — Deterministic Prompt-Cache Efficiency & Token-Waste Auditor.
  // Dispatched BEFORE createHub() so invalid flags, synthetic profiles, missing explicit --db, and
  // chmod 444 read-only SQLite files never create or write to a database file.
  if (command === 'cache-audit') {
    const valueFlags = [
      'days',
      'window',
      'since',
      'until',
      'workspace',
      'profile',
      'target-hit-rate',
      'format',
      'html',
      'out',
      'db',
    ];
    const boolFlags = ['text', 'json', 'csv', 'markdown', 'strict'];
    const allowed = new Set([...valueFlags, ...boolFlags]);
    const unknown = Object.keys(flags).filter((f) => !allowed.has(f));
    if (unknown.length) {
      throw new Error(
        `Unknown flag(s) for cache-audit (${unknown.length} unrecognized option(s); run "agentrelay --help" for usage)`
      );
    }
    if (positional.length) {
      throw new Error(
        `Unexpected positional argument(s) for cache-audit (${positional.length} argument(s); run "agentrelay --help" for usage)`
      );
    }
    if (duplicateFlags.size > 0) {
      const dupAllowed = [...duplicateFlags].filter((f) => allowed.has(f));
      if (dupAllowed.length > 0) {
        throw new Error(
          `Duplicate flag(s) for cache-audit: ${dupAllowed.map((f) => `--${f}`).join(', ')} may only be given once`
        );
      }
      throw new Error('Duplicate flag(s) are not allowed for cache-audit');
    }
    for (const name of valueFlags) {
      if (flags[name] === true || (flags[name] !== undefined && !String(flags[name]).trim())) {
        throw new Error(`--${name} must be given a value`);
      }
    }
    for (const name of boolFlags) {
      if (flags[name] !== undefined && flags[name] !== true) throw new Error(`--${name} does not take a value`);
    }

    const shortFormats = ['text', 'json', 'csv', 'markdown'].filter((f) => flags[f]);
    if (shortFormats.length > 1) throw new Error('Choose only one of --text, --json, --csv or --markdown');
    if (flags.format !== undefined && shortFormats.length > 0) {
      throw new Error('Specify either --format <fmt> or one of --text/--json/--csv/--markdown, not both');
    }
    let resolvedFormat = shortFormats[0] || 'text';
    if (flags.format !== undefined) {
      const fNorm = String(flags.format).trim().toLowerCase();
      if (fNorm === 'md' || fNorm === 'markdown') resolvedFormat = 'markdown';
      else if (fNorm === 'text' || fNorm === 'json' || fNorm === 'csv' || fNorm === 'html') resolvedFormat = fNorm;
      else throw new Error('format must be one of: text, json, md, markdown, csv, html');
    }
    if (flags.html !== undefined && flags.out !== undefined) {
      throw new Error('Specify either --html <path> or --out <path>, not both');
    }

    const assertSafeOutputPath = (rawPath, flagName, { allowMemory = false } = {}) => {
      const raw = String(rawPath ?? '');
      if (UNSAFE_PATH_CHARS_RE.test(raw)) {
        throw new Error(`--${flagName} must be a valid printable file path`);
      }
      const s = raw.trim();
      if (allowMemory && s === ':memory:') return ':memory:';
      if (!s) {
        throw new Error(`--${flagName} must be a valid printable file path`);
      }
      if (/(?:^|[\\/])\.\.(?:[\\/]|$)/.test(s)) {
        throw new Error(`--${flagName} must not contain path traversal segments (..)`);
      }
      const resolved = path.resolve(s);
      assertNoSymlinkParent(resolved, `--${flagName}`);
      return resolved;
    };

    const htmlPath = flags.html !== undefined ? assertSafeOutputPath(flags.html, 'html') : null;
    const outPath = flags.out !== undefined ? assertSafeOutputPath(flags.out, 'out') : null;
    const validatedDbFlag =
      flags.db !== undefined ? assertSafeOutputPath(flags.db, 'db', { allowMemory: true }) : undefined;

    const auditOpts = {
      days: flags.days,
      window: flags.window,
      since: flags.since,
      until: flags.until,
      workspace: flags.workspace,
      profile: flags.profile,
      targetHitRate: flags['target-hit-rate'],
      appVersion: APP_VERSION,
    };
    const normalizedOpts = normalizeCacheAuditOptions(auditOpts);
    const explicitDbFlag = validatedDbFlag !== undefined;
    const envDbRaw = process.env.AGENTRELAY_DB;
    const validatedEnvDb =
      !explicitDbFlag && normalizedOpts.profile === 'ledger' && envDbRaw !== undefined && String(envDbRaw) !== ''
        ? assertSafeOutputPath(envDbRaw, 'db', { allowMemory: true })
        : undefined;
    const candidateDbPath = explicitDbFlag
      ? validatedDbFlag
      : validatedEnvDb !== undefined
        ? validatedEnvDb
        : resolveDbPathNoCreate(undefined);
    let hasExistingDb = false;
    if (normalizedOpts.profile === 'ledger' && candidateDbPath && candidateDbPath !== ':memory:') {
      const openFlags =
        fs.constants.O_RDONLY |
        (fs.constants.O_NOFOLLOW || 0) |
        (fs.constants.O_NONBLOCK || 0);
      let fd = -1;
      try {
        fd = fs.openSync(candidateDbPath, openFlags);
      } catch (err) {
        if (err && err.code === 'ENOENT') {
          if (explicitDbFlag || validatedEnvDb !== undefined) {
            throw new Error('Database file not found');
          }
        } else if (err && err.code === 'ELOOP') {
          throw new Error('Refusing to open symlink as database file');
        } else {
          throw new Error(`Unable to open database file (${err?.code || 'ERR'})`);
        }
      }
      if (fd >= 0) {
        try {
          if (!fs.fstatSync(fd).isFile()) {
            throw new Error('Refusing to open non-regular file as database');
          }
          hasExistingDb = true;
        } finally {
          fs.closeSync(fd);
        }
      }
    }

    let report;
    if (normalizedOpts.profile !== 'ledger') {
      report = buildCacheAuditReport(null, auditOpts);
    } else if (hasExistingDb) {
      report = buildCacheAuditReport(candidateDbPath, auditOpts);
    } else {
      report = computeCacheAudit({ ...auditOpts, rows: [], appVersion: APP_VERSION });
    }

    const renderFormat = (fmt) =>
      fmt === 'json'
        ? formatCacheAuditJson(report)
        : fmt === 'csv'
          ? formatCacheAuditCsv(report)
          : fmt === 'markdown'
            ? formatCacheAuditMarkdown(report)
            : fmt === 'html'
              ? formatCacheAuditHtml(report)
              : formatCacheAuditText(report);

    if (htmlPath) {
      const htmlDoc = formatCacheAuditHtml(report);
      writeFileSecureNoFollow(htmlPath, htmlDoc);
      if (shortFormats.length === 0 && flags.format === undefined) {
        console.log(
          `Wrote ${htmlPath} (${report.summary.totalRequests} req(s), grade ${report.summary.grade}, score ${report.summary.efficiencyScore}/100, waste $${report.summary.recoverableWasteUsd.toFixed(2)}, 0 external URLs)`
        );
      } else {
        process.stdout.write(renderFormat(resolvedFormat));
      }
    } else {
      const output = renderFormat(resolvedFormat);
      if (outPath) {
        writeFileSecureNoFollow(outPath, output);
        console.log(
          `Wrote ${outPath} (${report.summary.totalRequests} req(s), grade ${report.summary.grade}, score ${report.summary.efficiencyScore}/100, waste $${report.summary.recoverableWasteUsd.toFixed(2)})`
        );
      } else {
        process.stdout.write(output);
      }
    }
    if (flags.strict && report.summary.grade === 'WASTEFUL') {
      process.exitCode = 2;
    }
    return;
  }

  // v3.5.0 — Deterministic AI FinOps SLO, Error-Budget & Latency-vs-Cost Pareto Frontier Scorecard.
  // Dispatched BEFORE createHub() so invalid flags, duplicate flags, synthetic profiles, missing
  // explicit --db, and chmod 444 read-only SQLite files never create or write to a database file.
  if (command === 'slo') {
    const valueFlags = [
      'days',
      'window',
      'since',
      'until',
      'workspace',
      'profile',
      'target-p95-ms',
      'target-success-pct',
      'target-cost-per-1k-cents',
      'format',
      'html',
      'out',
      'db',
    ];
    const boolFlags = ['text', 'json', 'csv', 'markdown', 'strict'];
    const allowed = new Set([...valueFlags, ...boolFlags]);
    const unknown = Object.keys(flags).filter((f) => !allowed.has(f));
    if (unknown.length) {
      throw new Error(
        `Unknown flag(s) for slo (${unknown.length} unrecognized option(s); run "agentrelay --help" for usage)`
      );
    }
    if (positional.length) {
      throw new Error(
        `Unexpected positional argument(s) for slo (${positional.length} argument(s); run "agentrelay --help" for usage)`
      );
    }
    if (duplicateFlags.size > 0) {
      const dupAllowed = [...duplicateFlags].filter((f) => allowed.has(f));
      if (dupAllowed.length > 0) {
        throw new Error(
          `Duplicate flag(s) for slo: ${dupAllowed.map((f) => `--${f}`).join(', ')} may only be given once`
        );
      }
      throw new Error('Duplicate flag(s) are not allowed for slo');
    }
    for (const name of valueFlags) {
      if (flags[name] === true || (flags[name] !== undefined && !String(flags[name]).trim())) {
        throw new Error(`--${name} must be given a value`);
      }
    }
    for (const name of boolFlags) {
      if (flags[name] !== undefined && flags[name] !== true) throw new Error(`--${name} does not take a value`);
    }

    const shortFormats = ['text', 'json', 'csv', 'markdown'].filter((f) => flags[f]);
    if (shortFormats.length > 1) throw new Error('Choose only one of --text, --json, --csv or --markdown');
    if (flags.format !== undefined && shortFormats.length > 0) {
      throw new Error('Specify either --format <fmt> or one of --text/--json/--csv/--markdown, not both');
    }
    let resolvedFormat = shortFormats[0] || 'text';
    if (flags.format !== undefined) {
      const fNorm = String(flags.format).trim().toLowerCase();
      if (fNorm === 'md' || fNorm === 'markdown') resolvedFormat = 'markdown';
      else if (fNorm === 'text' || fNorm === 'json' || fNorm === 'csv' || fNorm === 'html') resolvedFormat = fNorm;
      else throw new Error('format must be one of: text, json, md, markdown, csv, html');
    }
    if (flags.html !== undefined && flags.out !== undefined) {
      throw new Error('Specify either --html <path> or --out <path>, not both');
    }

    const assertSafeOutputPath = (rawPath, flagName, { allowMemory = false } = {}) => {
      const raw = String(rawPath ?? '');
      if (UNSAFE_PATH_CHARS_RE.test(raw)) {
        throw new Error(`--${flagName} must be a valid printable file path`);
      }
      const s = raw.trim();
      if (allowMemory && s === ':memory:') return ':memory:';
      if (!s) {
        throw new Error(`--${flagName} must be a valid printable file path`);
      }
      if (/(?:^|[\\/])\.\.(?:[\\/]|$)/.test(s)) {
        throw new Error(`--${flagName} must not contain path traversal segments (..)`);
      }
      const resolved = path.resolve(s);
      assertNoSymlinkParent(resolved, `--${flagName}`);
      return resolved;
    };

    const htmlPath = flags.html !== undefined ? assertSafeOutputPath(flags.html, 'html') : null;
    const outPath = flags.out !== undefined ? assertSafeOutputPath(flags.out, 'out') : null;
    const validatedDbFlag =
      flags.db !== undefined ? assertSafeOutputPath(flags.db, 'db', { allowMemory: true }) : undefined;

    const sloOpts = {
      days: flags.days,
      window: flags.window,
      since: flags.since,
      until: flags.until,
      workspace: flags.workspace,
      profile: flags.profile,
      targetP95Ms: flags['target-p95-ms'],
      targetSuccessPct: flags['target-success-pct'],
      targetCostPer1kCents: flags['target-cost-per-1k-cents'],
      appVersion: APP_VERSION,
    };
    const normalizedOpts = normalizeSloOptions(sloOpts);
    const explicitDbFlag = validatedDbFlag !== undefined;
    const envDbRaw = process.env.AGENTRELAY_DB;
    const validatedEnvDb =
      !explicitDbFlag && normalizedOpts.profile === 'ledger' && envDbRaw !== undefined && String(envDbRaw) !== ''
        ? assertSafeOutputPath(envDbRaw, 'db', { allowMemory: true })
        : undefined;
    const candidateDbPath = explicitDbFlag
      ? validatedDbFlag
      : validatedEnvDb !== undefined
        ? validatedEnvDb
        : resolveDbPathNoCreate(undefined);
    let hasExistingDb = false;
    if (normalizedOpts.profile === 'ledger' && candidateDbPath && candidateDbPath !== ':memory:') {
      const openFlags =
        fs.constants.O_RDONLY |
        (fs.constants.O_NOFOLLOW || 0) |
        (fs.constants.O_NONBLOCK || 0);
      let fd = -1;
      try {
        fd = fs.openSync(candidateDbPath, openFlags);
      } catch (err) {
        if (err && err.code === 'ENOENT') {
          if (explicitDbFlag || validatedEnvDb !== undefined) {
            throw new Error('Database file not found');
          }
        } else if (err && err.code === 'ELOOP') {
          throw new Error('Refusing to open symlink as database file');
        } else {
          throw new Error(`Unable to open database file (${err?.code || 'ERR'})`);
        }
      }
      if (fd >= 0) {
        try {
          if (!fs.fstatSync(fd).isFile()) {
            throw new Error('Refusing to open non-regular file as database');
          }
          hasExistingDb = true;
        } finally {
          fs.closeSync(fd);
        }
      }
    }

    let report;
    if (normalizedOpts.profile !== 'ledger') {
      report = buildSloReport(null, sloOpts);
    } else if (hasExistingDb) {
      report = buildSloReport(candidateDbPath, sloOpts);
    } else {
      report = computeSloScorecard({ ...sloOpts, rows: [], appVersion: APP_VERSION });
    }

    const renderFormat = (fmt) =>
      fmt === 'json'
        ? formatSloJson(report)
        : fmt === 'csv'
          ? formatSloCsv(report)
          : fmt === 'markdown'
            ? formatSloMarkdown(report)
            : fmt === 'html'
              ? formatSloHtml(report)
              : formatSloText(report);

    if (htmlPath) {
      const htmlDoc = formatSloHtml(report);
      writeFileSecureNoFollow(htmlPath, htmlDoc);
      if (shortFormats.length === 0 && flags.format === undefined) {
        console.log(
          `Wrote ${htmlPath} (${report.summary.totalRequests} req(s), status ${report.summary.status}, score ${report.summary.sloScore}/100, p95 ${Math.round(report.summary.p95LatencyMs)}ms, reclaimable $${report.summary.frontierReclaimableUsd.toFixed(2)}, 0 external URLs)`
        );
      } else {
        process.stdout.write(renderFormat(resolvedFormat));
      }
    } else {
      const output = renderFormat(resolvedFormat);
      if (outPath) {
        writeFileSecureNoFollow(outPath, output);
        console.log(
          `Wrote ${outPath} (${report.summary.totalRequests} req(s), status ${report.summary.status}, score ${report.summary.sloScore}/100, p95 ${Math.round(report.summary.p95LatencyMs)}ms, reclaimable $${report.summary.frontierReclaimableUsd.toFixed(2)})`
        );
      } else {
        process.stdout.write(output);
      }
    }
    if (flags.strict && report.summary.status === 'BREACHED') {
      process.exitCode = 2;
    }
    return;
  }

  // v3.6.0 — Deterministic AI FinOps Provider-Concentration (HHI) & Vendor Lock-In Risk Auditor.
  // Dispatched BEFORE createHub() so invalid flags, duplicate flags, synthetic profiles, missing
  // explicit --db, and chmod 444 read-only SQLite files never create or write to a database file.
  if (command === 'vendor-risk') {
    const valueFlags = [
      'days',
      'window',
      'since',
      'until',
      'workspace',
      'profile',
      'max-provider-share',
      'max-hhi',
      'format',
      'html',
      'out',
      'db',
    ];
    const boolFlags = ['text', 'json', 'csv', 'markdown', 'strict'];
    const allowed = new Set([...valueFlags, ...boolFlags]);
    const unknown = Object.keys(flags).filter((f) => !allowed.has(f));
    if (unknown.length) {
      throw new Error(
        `Unknown flag(s) for vendor-risk (${unknown.length} unrecognized option(s); run "agentrelay --help" for usage)`
      );
    }
    if (positional.length) {
      throw new Error(
        `Unexpected positional argument(s) for vendor-risk (${positional.length} argument(s); run "agentrelay --help" for usage)`
      );
    }
    if (duplicateFlags.size > 0) {
      const dupAllowed = [...duplicateFlags].filter((f) => allowed.has(f));
      if (dupAllowed.length > 0) {
        throw new Error(
          `Duplicate flag(s) for vendor-risk: ${dupAllowed.map((f) => `--${f}`).join(', ')} may only be given once`
        );
      }
      throw new Error('Duplicate flag(s) are not allowed for vendor-risk');
    }
    for (const name of valueFlags) {
      if (flags[name] === true || (flags[name] !== undefined && !String(flags[name]).trim())) {
        throw new Error(`--${name} must be given a value`);
      }
    }
    for (const name of boolFlags) {
      if (flags[name] !== undefined && flags[name] !== true) throw new Error(`--${name} does not take a value`);
    }

    const shortFormats = ['text', 'json', 'csv', 'markdown'].filter((f) => flags[f]);
    if (shortFormats.length > 1) throw new Error('Choose only one of --text, --json, --csv or --markdown');
    if (flags.format !== undefined && shortFormats.length > 0) {
      throw new Error('Specify either --format <fmt> or one of --text/--json/--csv/--markdown, not both');
    }
    let resolvedFormat = shortFormats[0] || 'text';
    if (flags.format !== undefined) {
      const fNorm = String(flags.format).trim().toLowerCase();
      if (fNorm === 'md' || fNorm === 'markdown') resolvedFormat = 'markdown';
      else if (fNorm === 'text' || fNorm === 'json' || fNorm === 'csv' || fNorm === 'html') resolvedFormat = fNorm;
      else throw new Error('format must be one of: text, json, md, markdown, csv, html');
    }
    if (flags.html !== undefined && flags.out !== undefined) {
      throw new Error('Specify either --html <path> or --out <path>, not both');
    }

    const assertSafeOutputPath = (rawPath, flagName, { allowMemory = false } = {}) => {
      const raw = String(rawPath ?? '');
      if (UNSAFE_PATH_CHARS_RE.test(raw)) {
        throw new Error(`--${flagName} must be a valid printable file path`);
      }
      const s = raw.trim();
      if (allowMemory && s === ':memory:') return ':memory:';
      if (!s) {
        throw new Error(`--${flagName} must be a valid printable file path`);
      }
      if (/(?:^|[\\/])\.\.(?:[\\/]|$)/.test(s)) {
        throw new Error(`--${flagName} must not contain path traversal segments (..)`);
      }
      const resolved = path.resolve(s);
      assertNoSymlinkParent(resolved, `--${flagName}`);
      return resolved;
    };

    const htmlPath = flags.html !== undefined ? assertSafeOutputPath(flags.html, 'html') : null;
    const outPath = flags.out !== undefined ? assertSafeOutputPath(flags.out, 'out') : null;
    const validatedDbFlag =
      flags.db !== undefined ? assertSafeOutputPath(flags.db, 'db', { allowMemory: true }) : undefined;

    const vrOpts = {
      days: flags.days,
      window: flags.window,
      since: flags.since,
      until: flags.until,
      workspace: flags.workspace,
      profile: flags.profile,
      maxProviderShare: flags['max-provider-share'],
      maxHhi: flags['max-hhi'],
      appVersion: APP_VERSION,
    };
    const normalizedOpts = normalizeVendorRiskOptions(vrOpts);
    const explicitDbFlag = validatedDbFlag !== undefined;
    const envDbRaw = process.env.AGENTRELAY_DB;
    const validatedEnvDb =
      !explicitDbFlag && normalizedOpts.profile === 'ledger' && envDbRaw !== undefined && String(envDbRaw) !== ''
        ? assertSafeOutputPath(envDbRaw, 'db', { allowMemory: true })
        : undefined;
    const candidateDbPath = explicitDbFlag
      ? validatedDbFlag
      : validatedEnvDb !== undefined
        ? validatedEnvDb
        : resolveDbPathNoCreate(undefined);
    let hasExistingDb = false;
    if (normalizedOpts.profile === 'ledger' && candidateDbPath && candidateDbPath !== ':memory:') {
      const openFlags =
        fs.constants.O_RDONLY |
        (fs.constants.O_NOFOLLOW || 0) |
        (fs.constants.O_NONBLOCK || 0);
      let fd = -1;
      try {
        fd = fs.openSync(candidateDbPath, openFlags);
      } catch (err) {
        if (err && err.code === 'ENOENT') {
          if (explicitDbFlag || validatedEnvDb !== undefined) {
            throw new Error('Database file not found');
          }
        } else if (err && err.code === 'ELOOP') {
          throw new Error('Refusing to open symlink as database file');
        } else {
          throw new Error(`Unable to open database file (${err?.code || 'ERR'})`);
        }
      }
      if (fd >= 0) {
        try {
          if (!fs.fstatSync(fd).isFile()) {
            throw new Error('Refusing to open non-regular file as database');
          }
          hasExistingDb = true;
        } finally {
          fs.closeSync(fd);
        }
      }
    }

    let report;
    if (normalizedOpts.profile !== 'ledger') {
      report = buildVendorRiskReport(null, vrOpts);
    } else if (hasExistingDb) {
      report = buildVendorRiskReport(candidateDbPath, vrOpts);
    } else {
      report = computeVendorRiskAudit({ ...vrOpts, rows: [], appVersion: APP_VERSION });
    }

    const renderFormat = (fmt) =>
      fmt === 'json'
        ? formatVendorRiskJson(report)
        : fmt === 'csv'
          ? formatVendorRiskCsv(report)
          : fmt === 'markdown'
            ? formatVendorRiskMarkdown(report)
            : fmt === 'html'
              ? formatVendorRiskHtml(report)
              : formatVendorRiskText(report);

    if (htmlPath) {
      const htmlDoc = formatVendorRiskHtml(report);
      writeFileSecureNoFollow(htmlPath, htmlDoc);
      if (shortFormats.length === 0 && flags.format === undefined) {
        console.log(
          `Wrote ${htmlPath} (${report.summary.totalRequests} req(s), grade ${report.summary.grade}, risk ${report.summary.lockInRiskScore}/100, spend HHI ${report.summary.providerSpendHhi}, top share ${report.summary.topProviderSharePct.toFixed(1)}%, 0 external URLs)`
        );
      } else {
        process.stdout.write(renderFormat(resolvedFormat));
      }
    } else {
      const output = renderFormat(resolvedFormat);
      if (outPath) {
        writeFileSecureNoFollow(outPath, output);
        console.log(
          `Wrote ${outPath} (${report.summary.totalRequests} req(s), grade ${report.summary.grade}, risk ${report.summary.lockInRiskScore}/100, spend HHI ${report.summary.providerSpendHhi}, top share ${report.summary.topProviderSharePct.toFixed(1)}%)`
        );
      } else {
        process.stdout.write(output);
      }
    }
    if (flags.strict && report.summary.grade === 'CRITICAL_LOCKIN') {
      process.exitCode = 2;
    }
    return;
  }

  // v3.7.0 — Unified C-Suite AI FinOps Executive Board Pack (synthesizes all 5 FinOps engines).
  // Dispatched BEFORE createHub() so invalid flags, duplicate flags, synthetic profiles, missing
  // explicit --db / AGENTRELAY_DB, corrupt DBs, and chmod 444 read-only SQLite files never create or write a DB.
  if (command === 'exec-brief') {
    const valueFlags = [
      'days',
      'window',
      'since',
      'until',
      'workspace',
      'profile',
      'monthly-budget',
      'format',
      'html',
      'out',
      'db',
    ];
    const boolFlags = ['text', 'json', 'csv', 'markdown', 'strict'];
    const allowed = new Set([...valueFlags, ...boolFlags]);
    const unknown = Object.keys(flags).filter((f) => !allowed.has(f));
    if (unknown.length) {
      throw new Error(
        `Unknown flag(s) for exec-brief (${unknown.length} unrecognized option(s); run "agentrelay --help" for usage)`
      );
    }
    if (positional.length) {
      throw new Error(
        `Unexpected positional argument(s) for exec-brief (${positional.length} argument(s); run "agentrelay --help" for usage)`
      );
    }
    if (duplicateFlags.size > 0) {
      const dupAllowed = [...duplicateFlags].filter((f) => allowed.has(f));
      if (dupAllowed.length > 0) {
        throw new Error(
          `Duplicate flag(s) for exec-brief: ${dupAllowed.map((f) => `--${f}`).join(', ')} may only be given once`
        );
      }
      throw new Error('Duplicate flag(s) are not allowed for exec-brief');
    }
    for (const name of valueFlags) {
      if (flags[name] === true || (flags[name] !== undefined && !String(flags[name]).trim())) {
        throw new Error(`--${name} must be given a value`);
      }
    }
    for (const name of boolFlags) {
      if (flags[name] !== undefined && flags[name] !== true) throw new Error(`--${name} does not take a value`);
    }

    const shortFormats = ['text', 'json', 'csv', 'markdown'].filter((f) => flags[f]);
    if (shortFormats.length > 1) throw new Error('Choose only one of --text, --json, --csv or --markdown');
    if (flags.format !== undefined && shortFormats.length > 0) {
      throw new Error('Specify either --format <fmt> or one of --text/--json/--csv/--markdown, not both');
    }
    let resolvedFormat = shortFormats[0] || 'text';
    if (flags.format !== undefined) {
      const fNorm = String(flags.format).trim().toLowerCase();
      if (fNorm === 'md' || fNorm === 'markdown') resolvedFormat = 'markdown';
      else if (fNorm === 'text' || fNorm === 'json' || fNorm === 'csv' || fNorm === 'html') resolvedFormat = fNorm;
      else throw new Error('format must be one of: text, json, md, markdown, csv, html');
    }
    if (flags.html !== undefined && flags.out !== undefined) {
      throw new Error('Specify either --html <path> or --out <path>, not both');
    }

    const assertSafeOutputPath = (rawPath, flagName, { allowMemory = false } = {}) => {
      const raw = String(rawPath ?? '');
      if (UNSAFE_PATH_CHARS_RE.test(raw)) {
        throw new Error(`--${flagName} must be a valid printable file path`);
      }
      const s = raw.trim();
      if (allowMemory && s === ':memory:') return ':memory:';
      if (!s) {
        throw new Error(`--${flagName} must be a valid printable file path`);
      }
      if (/(?:^|[\\/])\.\.(?:[\\/]|$)/.test(s)) {
        throw new Error(`--${flagName} must not contain path traversal segments (..)`);
      }
      const resolved = path.resolve(s);
      assertNoSymlinkParent(resolved, `--${flagName}`);
      return resolved;
    };

    const htmlPath = flags.html !== undefined ? assertSafeOutputPath(flags.html, 'html') : null;
    const outPath = flags.out !== undefined ? assertSafeOutputPath(flags.out, 'out') : null;
    const validatedDbFlag =
      flags.db !== undefined ? assertSafeOutputPath(flags.db, 'db', { allowMemory: true }) : undefined;

    const ebOpts = {
      days: flags.days,
      window: flags.window,
      since: flags.since,
      until: flags.until,
      workspace: flags.workspace,
      profile: flags.profile,
      monthlyBudgetUsd: flags['monthly-budget'],
      appVersion: APP_VERSION,
    };
    const normalizedOpts = normalizeExecBriefOptions(ebOpts);
    const explicitDbFlag = validatedDbFlag !== undefined;
    const envDbRaw = process.env.AGENTRELAY_DB;
    const validatedEnvDb =
      !explicitDbFlag && normalizedOpts.profile === 'ledger' && envDbRaw !== undefined && String(envDbRaw) !== ''
        ? assertSafeOutputPath(envDbRaw, 'db', { allowMemory: true })
        : undefined;
    const candidateDbPath = explicitDbFlag
      ? validatedDbFlag
      : validatedEnvDb !== undefined
        ? validatedEnvDb
        : resolveDbPathNoCreate(undefined);
    let hasExistingDb = false;
    if (normalizedOpts.profile === 'ledger' && candidateDbPath && candidateDbPath !== ':memory:') {
      const openFlags =
        fs.constants.O_RDONLY |
        (fs.constants.O_NOFOLLOW || 0) |
        (fs.constants.O_NONBLOCK || 0);
      let fd = -1;
      try {
        fd = fs.openSync(candidateDbPath, openFlags);
      } catch (err) {
        if (err && err.code === 'ENOENT') {
          if (explicitDbFlag || validatedEnvDb !== undefined) {
            throw new Error('Database file not found');
          }
        } else if (err && err.code === 'ELOOP') {
          throw new Error('Refusing to open symlink as database file');
        } else {
          throw new Error(`Unable to open database file (${err?.code || 'ERR'})`);
        }
      }
      if (fd >= 0) {
        try {
          if (!fs.fstatSync(fd).isFile()) {
            throw new Error('Refusing to open non-regular file as database');
          }
          hasExistingDb = true;
        } finally {
          fs.closeSync(fd);
        }
      }
    }

    let report;
    if (normalizedOpts.profile !== 'ledger') {
      report = buildExecBriefReport(null, ebOpts);
    } else if (hasExistingDb) {
      report = buildExecBriefReport(candidateDbPath, ebOpts);
    } else {
      report = computeExecBrief({ ...ebOpts, rows: [], appVersion: APP_VERSION });
    }

    const renderFormat = (fmt) =>
      fmt === 'json'
        ? formatExecBriefJson(report)
        : fmt === 'csv'
          ? formatExecBriefCsv(report)
          : fmt === 'markdown'
            ? formatExecBriefMarkdown(report)
            : fmt === 'html'
              ? formatExecBriefHtml(report)
              : formatExecBriefText(report);

    if (htmlPath) {
      const htmlDoc = formatExecBriefHtml(report);
      writeFileSecureNoFollow(htmlPath, htmlDoc);
      if (shortFormats.length === 0 && flags.format === undefined) {
        console.log(
          `Wrote ${htmlPath} (${report.summary.totalRequests} req(s), posture ${report.summary.executivePosture}, maturity ${report.summary.compositeMaturityScore}/100, monthly savings $${report.summary.deduplicatedMonthlyReclaimableUsd.toFixed(2)}/mo, 0 external URLs)`
        );
      } else {
        process.stdout.write(renderFormat(resolvedFormat));
      }
    } else {
      const output = renderFormat(resolvedFormat);
      if (outPath) {
        writeFileSecureNoFollow(outPath, output);
        console.log(
          `Wrote ${outPath} (${report.summary.totalRequests} req(s), posture ${report.summary.executivePosture}, maturity ${report.summary.compositeMaturityScore}/100, monthly savings $${report.summary.deduplicatedMonthlyReclaimableUsd.toFixed(2)}/mo)`
        );
      } else {
        process.stdout.write(output);
      }
    }
    if (flags.strict && report.summary.executivePosture === 'EXECUTIVE_ATTENTION') {
      process.exitCode = 2;
    }
    return;
  }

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
      const preset = typeof flags.demo === 'string' && flags.demo === 'everyday' ? 'everyday' : 'coding';
      hub.seedDemo({ preset });
    }
    const port = flags.port !== undefined ? Number(flags.port) : DEFAULT_PORT;
    const host = typeof flags.host === 'string' ? flags.host : DEFAULT_HOST;
    const password = typeof flags.password === 'string' ? flags.password : process.env.AGENTRELAY_PASSWORD || '';
    const isLocalHost = host === '127.0.0.1' || host === 'localhost' || host === '::1';

    if (!isLocalHost && !password) {
      console.error(
        `Warning: Binding to "${host}" exposes AgentRelay beyond localhost without a password. Set --password <secret> or AGENTRELAY_PASSWORD before hosting on a network.`
      );
    }

    const srv = await startServer({ hub, host, port, password });
    console.log(`AgentRelay dashboard & REST API listening at ${srv.url}`);
    console.log(`Auth: ${password ? 'password enabled' : 'localhost only (no password)'}`);
    console.log(`SQLite database: ${hub.dbPath}`);
    console.log('Press Ctrl+C to stop.');
    const shouldAutoOpen =
      isLocalHost &&
      !flags['no-open'] &&
      !process.env.AGENTRELAY_NO_OPEN &&
      !process.env.CI &&
      process.stdout.isTTY;
    if (shouldAutoOpen) {
      openBrowserUrl(srv.url);
    }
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
          tier: typeof flags.tier === 'string' ? flags.tier : undefined,
          inputCostPerM: flags['input-rate'] !== undefined ? Number(flags['input-rate']) : undefined,
          outputCostPerM: flags['output-rate'] !== undefined ? Number(flags['output-rate']) : undefined,
        });
        if (flags.zdr !== undefined || flags['no-zdr']) {
          const raw = flags['no-zdr'] ? false : flags.zdr === true ? true : String(flags.zdr);
          const value = raw === 'clear' || raw === 'default' ? null : raw;
          const { privacy } = hub.setAgentZdr({ agentId: result.agent.id, denyDataCollection: value });
          result.zdr = hub.resolveAgentZdr({ agentId: result.agent.id });
          result.privacy = privacy;
        }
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

      case 'hook': {
        const sub = positional[0] || 'check';
        const dir = typeof flags.dir === 'string' ? flags.dir : process.cwd();
        const ws = typeof flags.workspace === 'string' ? flags.workspace : undefined;
        if (sub === 'install') {
          const result = installPreCommitHook({ dir, workspace: ws, dbPath, force: Boolean(flags.force) });
          console.log(JSON.stringify(result, null, 2));
        } else if (sub === 'uninstall') {
          const result = uninstallPreCommitHook({ dir });
          console.log(JSON.stringify(result, null, 2));
        } else if (sub === 'check') {
          const result = checkStagedConflicts({
            hub,
            dir,
            workspace: ws,
            agentId: typeof flags.agent === 'string' ? flags.agent : undefined,
            files: flags.files ? splitList(String(flags.files), ',') : undefined,
          });
          console.log(result.message);
          if (!result.ok) process.exitCode = 2;
        } else {
          throw new Error(`Unknown hook subcommand "${sub}". Use install, uninstall, or check.`);
        }
        break;
      }

      case 'rate-limit': {
        const result = hub.reportRateLimit({
          agentId: flags.agent,
          resetsAt: typeof flags.resets === 'string' ? flags.resets : undefined,
          retryAfterSeconds: flags['retry-after'] !== undefined ? Number(flags['retry-after']) : undefined,
          reason: typeof flags.reason === 'string' ? flags.reason : undefined,
          workspace: typeof flags.workspace === 'string' ? flags.workspace : undefined,
          autoRebalance: flags['no-rebalance'] !== true,
        });
        console.log(JSON.stringify(result, null, 2));
        break;
      }

      case 'probe-local': {
        const runProbe = async () => {
          const res = await probeLocalProvider({
            hub,
            url: flags.url,
            agentId: typeof flags.agent === 'string' ? flags.agent : 'local-llm',
            name: typeof flags.name === 'string' ? flags.name : undefined,
            provider: typeof flags.provider === 'string' ? flags.provider : 'lm-studio',
            role: typeof flags.role === 'string' ? flags.role : 'docs',
            capabilities: flags.caps ? splitList(flags.caps, ',') : undefined,
            workspace: typeof flags.workspace === 'string' ? flags.workspace : undefined,
          });
          console.log(JSON.stringify(res, null, 2));
        };

        if (flags.watch) {
          const intervalSec = Math.max(5, Number(flags.watch) || 30);
          await runProbe();
          const timer = setInterval(() => {
            runProbe().catch((err) => console.error(`Probe error: ${err.message}`));
          }, intervalSec * 1000);
          await new Promise((resolve) => {
            process.on('SIGINT', () => {
              clearInterval(timer);
              resolve();
            });
          });
        } else {
          await runProbe();
        }
        break;
      }

      case 'task-add': {
        const result = hub.createTask({
          title: flags.title,
          description: flags.desc || '',
          requiredRole: flags.role || '',
          requiredCapabilities: splitList(flags.caps, ','),
          scopes: splitList(flags.scopes, ','),
          dependsOn: splitList(flags['depends-on'], ','),
          requiresApproval: Boolean(flags['requires-approval']),
          estimatedUsagePct: flags.weight !== undefined ? Number(flags.weight) : undefined,
          complexity: flags.complexity || 'medium',
          priority: flags.priority || 'normal',
          roundNumber: flags.round !== undefined ? Number(flags.round) : 1,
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
          gitDir: typeof flags['git-dir'] === 'string' ? flags['git-dir'] : undefined,
          taskId: typeof flags.task === 'string' ? flags.task : null,
          maxReviewRounds: flags['max-rounds'] !== undefined ? Number(flags['max-rounds']) : 3,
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
          humanOverride: Boolean(flags.human),
        });
        console.log(JSON.stringify(result, null, 2));
        break;
      }

      case 'review-export': {
        const report = hub.exportReviewMarkdown(flags.work);
        if (typeof flags.out === 'string' && flags.out.trim()) {
          const outPath = path.resolve(flags.out.trim());
          fs.writeFileSync(outPath, report.markdown, 'utf8');
          console.log(`Wrote ${outPath}`);
        } else {
          process.stdout.write(report.markdown);
        }
        break;
      }

      case 'msg': {
        const result = hub.postMessage({
          fromAgentId: flags.from || flags.agent || 'user',
          to: flags.to || 'all',
          subject: flags.subject || '',
          body: flags.body,
          relatedId: flags.related || null,
          workspace: flags.workspace,
        });
        console.log(JSON.stringify(result, null, 2));
        break;
      }

      case 'inbox': {
        const messages = hub.listMessages({
          workspace: typeof flags.workspace === 'string' ? flags.workspace : undefined,
          forAgentId: typeof flags.agent === 'string' ? flags.agent : undefined,
          unreadOnly: Boolean(flags.unread),
        });
        console.log(JSON.stringify({ messages }, null, 2));
        break;
      }

      case 'ack': {
        const result = hub.markMessagesRead({
          agentId: flags.agent,
          messageIds: splitList(flags.ids, ','),
          workspace: typeof flags.workspace === 'string' ? flags.workspace : undefined,
        });
        console.log(JSON.stringify(result, null, 2));
        break;
      }

      case 'demo': {
        const board = hub.seedDemo();
        printBoardText(board);
        break;
      }

      case 'export': {
        const snapshot = hub.exportConfig();
        const json = `${JSON.stringify(snapshot, null, 2)}\n`;
        if (typeof flags.out === 'string' && flags.out.trim()) {
          const outPath = path.resolve(flags.out.trim());
          fs.writeFileSync(outPath, json, { encoding: 'utf8', mode: 0o600 });
          console.log(
            `Wrote ${outPath} (${snapshot.agents.length} AI(s), budgets, routing rules; ${snapshot.redactedCount} secret value(s) redacted)`
          );
        } else {
          process.stdout.write(json);
        }
        break;
      }

      case 'import': {
        // Support both `import file.json --dry-run` and `import --dry-run file.json`
        const dryFlag = flags['dry-run'];
        const file = positional[0] || (typeof dryFlag === 'string' ? dryFlag : undefined) || (typeof flags.file === 'string' ? flags.file : undefined);
        const dryRun = dryFlag !== undefined && dryFlag !== 'false';
        if (!file) throw new Error('Usage: agentrelay import <file.json> [--dry-run]');
        const inPath = path.resolve(file);
        const raw = fs.readFileSync(inPath, 'utf8');
        const result = hub.importConfig(raw, { dryRun });
        if (flags.json) {
          console.log(JSON.stringify(result, null, 2));
        } else {
          const mode = result.dryRun ? 'Dry run' : result.applied ? 'Imported' : 'Import failed';
          console.log(`${mode}: ${inPath}`);
          if (result.plan) {
            console.log(`  AIs: ${result.plan.summary.create} new, ${result.plan.summary.update} updated`);
            for (const a of result.plan.agents) console.log(`    - ${a.action} ${a.id}${a.tier ? ` (tier: ${a.tier})` : ''}`);
            if (result.plan.budgets) console.log(`  Budget: $${result.plan.budgets.dailyCapUsd}/day, $${result.plan.budgets.monthlyCapUsd}/month`);
            if (result.plan.routingRules) console.log(`  Long-context threshold: ${result.plan.routingRules.longContextChars} chars`);
            if (result.plan.privacy) console.log(`  Zero Data Retention guard: ${result.plan.privacy.denyDataCollection ? 'on' : 'off'}`);
            if (result.plan.coldStart) console.log(`  Local cold-start wake-up: ${result.plan.coldStart.enabled ? `on (${result.plan.coldStart.wakeEndpoint})` : 'off'}`);
          }
          for (const w of result.warnings) console.log(`  ! ${w}`);
          for (const e of result.errors) console.error(`  x ${e}`);
          if (result.dryRun && result.ok) console.log('No changes written. Re-run without --dry-run to apply.');
        }
        if (!result.ok) process.exitCode = 2;
        break;
      }

      case 'savings': {
        const summary = hub.getSavingsSummary({
          days: flags.days !== undefined ? Number(flags.days) : 30,
          workspace: typeof flags.workspace === 'string' ? flags.workspace : undefined,
          limit: flags.limit !== undefined ? Number(flags.limit) : 10,
        });
        if (flags.json) {
          console.log(JSON.stringify(summary, null, 2));
          break;
        }
        if (flags.markdown) {
          process.stdout.write(hub.getTierReportMarkdown({ days: summary.days, workspace: typeof flags.workspace === 'string' ? flags.workspace : undefined }));
          break;
        }
        const usd = (n) => `$${Number(n || 0).toFixed(4)}`;
        console.log(`AgentRelay 3-Tier Savings (last ${summary.days} day(s), workspace: ${summary.workspace})`);
        console.log(`  Total runs: ${summary.totals.runs} | Spent: ${usd(summary.totals.actualCostUsd)} | Saved vs cloud: ${usd(summary.totals.savedUsd)}`);
        const labels = { local: 'Tier 1 Free local     ', overflow: 'Tier 2 Low-cost API   ', cloud: 'Tier 3 Primary cloud  ' };
        for (const tier of ['local', 'overflow', 'cloud']) {
          const b = summary.byTier[tier];
          console.log(`  ${labels[tier]} runs ${String(b.runs).padStart(4)} | spent ${usd(b.actualCostUsd)} | saved ${usd(b.savedUsd)}`);
        }
        const bs = summary.budget;
        console.log('');
        console.log(
          `Tier 2 budget: ${usd(bs.spentTodayUsd)} today${bs.dailyCapUsd ? ` of $${bs.dailyCapUsd}` : ' (no daily cap)'}, ${usd(bs.spentMonthUsd)} this month${bs.monthlyCapUsd ? ` of $${bs.monthlyCapUsd}` : ' (no monthly cap)'}`
        );
        console.log(`  ${bs.message}`);
        if (summary.recent.length) {
          console.log('\nRecent runs:');
          for (const r of summary.recent) {
            console.log(`  - ${r.createdAt.slice(0, 16).replace('T', ' ')} [${r.tier}] ${r.provider} (${r.taskType}) cost ${usd(r.actualCostUsd)} saved ${usd(r.savedUsd)}`);
          }
        }
        break;
      }

      case 'pace': {
        // v1.5.0 — quota pace & burn-rate forecaster (read-only); bad flags exit 1 with the validation message
        const flagValue = (name) => (flags[name] === true ? '' : flags[name]);
        const forecast = buildPaceForecast(hub, {
          days: flagValue('days'),
          hours: flagValue('hours'),
          windowHours: flagValue('window-hours') ?? flagValue('windowHours'),
          budgetUsd: flagValue('budget-usd') ?? flagValue('budgetUsd'),
          workspace: flagValue('workspace'),
        });
        const output = flags.json ? formatPaceJson(forecast) : flags.csv ? formatPaceCsv(forecast) : formatPaceMarkdown(forecast);
        if (typeof flags.out === 'string' && flags.out.trim()) {
          const outPath = path.resolve(flags.out.trim());
          fs.writeFileSync(outPath, output, 'utf8');
          console.log(`Wrote ${outPath}`);
        } else {
          process.stdout.write(output);
        }
        break;
      }

      case 'audit': {
        // v1.8.0 — security & routing policy posture audit (read-only, no network); bad / conflicting flags exit 1
        const allowed = new Set(['days', 'host', 'json', 'markdown', 'csv', 'out', 'strict', 'db']);
        const unknown = Object.keys(flags).filter((f) => !allowed.has(f));
        if (unknown.length) throw new Error(`Unknown flag(s) for audit: ${unknown.map((f) => `--${f}`).join(', ')}`);
        if (positional.length) throw new Error(`Unexpected argument(s) for audit: ${positional.join(' ')}`);
        for (const name of ['days', 'host', 'out']) {
          if (flags[name] === true) throw new Error(`--${name} must be given a value`);
        }
        for (const name of ['json', 'markdown', 'csv', 'strict']) {
          if (flags[name] !== undefined && flags[name] !== true) throw new Error(`--${name} does not take a value`);
        }
        const formats = ['json', 'csv', 'markdown'].filter((f) => flags[f]);
        if (formats.length > 1) throw new Error('Choose only one of --json, --markdown or --csv');
        const auditHost = flags.host === undefined ? DEFAULT_HOST : String(flags.host).trim();
        // eslint-disable-next-line no-control-regex
        if (!auditHost || auditHost.length > 253 || /[\s\u0000-\u001f\u007f/?#@]/.test(auditHost)) {
          throw new Error('--host must be a host name or IP address (max 253 characters)');
        }
        const audit = buildPostureAudit(hub, {
          days: flags.days,
          host: auditHost,
          passwordEnabled: Boolean(process.env.AGENTRELAY_PASSWORD),
          appVersion: APP_VERSION,
        });
        const output = flags.json ? formatAuditJson(audit) : flags.csv ? formatAuditCsv(audit) : formatAuditMarkdown(audit);
        if (typeof flags.out === 'string' && flags.out.trim()) {
          const outPath = path.resolve(flags.out.trim());
          fs.writeFileSync(outPath, output, 'utf8');
          console.log(`Wrote ${outPath} (grade ${audit.grade}, score ${audit.score}/100)`);
        } else {
          process.stdout.write(output);
        }
        if (flags.strict && audit.counts.fail > 0) process.exitCode = 2;
        break;
      }

      case 'explain': {
        // v1.9.0 — deterministic routing decision explainer (read-only, no network / LLM calls); bad / conflicting flags exit 1
        const valueFlags = ['task', 'chars', 'out-tokens', 'workspace', 'simulated-spend', 'out', 'db'];
        const boolFlags = ['accuracy-sensitive', 'requires-tools', 'json', 'markdown'];
        const allowed = new Set([...valueFlags, ...boolFlags]);
        const unknown = Object.keys(flags).filter((f) => !allowed.has(f));
        if (unknown.length) throw new Error(`Unknown flag(s) for explain: ${unknown.map((f) => `--${f}`).join(', ')}`);
        if (positional.length) throw new Error(`Unexpected argument(s) for explain: ${positional.join(' ')}`);
        for (const name of valueFlags) {
          if (flags[name] === true) throw new Error(`--${name} must be given a value`);
        }
        for (const name of boolFlags) {
          if (flags[name] !== undefined && flags[name] !== true) throw new Error(`--${name} does not take a value`);
        }
        if (flags.json && flags.markdown) throw new Error('Choose only one of --json or --markdown');
        if (flags.workspace !== undefined && !String(flags.workspace).trim()) throw new Error('--workspace must not be blank');
        const explanation = buildRoutingExplanation(
          hub,
          {
            taskType: flags.task,
            promptChars: flags.chars,
            expectedOutputTokens: flags['out-tokens'],
            workspace: flags.workspace,
            accuracySensitive: flags['accuracy-sensitive'] === true,
            requiresTools: flags['requires-tools'] === true,
            simulatedSpendUsd: flags['simulated-spend'],
          },
          { appVersion: APP_VERSION }
        );
        const output = flags.json ? formatExplainJson(explanation) : formatExplainMarkdown(explanation);
        if (typeof flags.out === 'string' && flags.out.trim()) {
          const outPath = path.resolve(flags.out.trim());
          fs.writeFileSync(outPath, output, 'utf8');
          console.log(`Wrote ${outPath} (Tier ${explanation.decision.tierNumber} · ${explanation.decision.model || 'n/a'})`);
        } else {
          process.stdout.write(output);
        }
        break;
      }

      case 'bundle': {
        // v2.0.0 — secret-safe policy bundle export / structural diff; bad flags or malformed JSON exit 1
        const sub = String(positional[0] || '').toLowerCase();
        const allowed = new Set(sub === 'diff' ? ['json', 'markdown', 'strict', 'db'] : ['out', 'json', 'markdown', 'db']);
        if (sub !== 'export' && sub !== 'diff') {
          throw new Error('Usage: agentrelay bundle export [--out FILE] [--json | --markdown] | agentrelay bundle diff <fileA> <fileB> [--json | --markdown] [--strict]');
        }
        const unknown = Object.keys(flags).filter((f) => !allowed.has(f));
        if (unknown.length) throw new Error(`Unknown flag(s) for bundle ${sub}: ${unknown.map((f) => `--${f}`).join(', ')}`);
        for (const name of ['json', 'markdown', 'strict']) {
          if (flags[name] !== undefined && flags[name] !== true) throw new Error(`--${name} does not take a value`);
        }
        if (flags.out === true || flags.db === true) throw new Error(`--${flags.out === true ? 'out' : 'db'} must be given a value`);
        if (flags.json && flags.markdown) throw new Error('Choose only one of --json or --markdown');
        if (sub === 'export') {
          if (positional.length > 1) throw new Error(`Unexpected argument(s) for bundle export: ${positional.slice(1).join(' ')}`);
          const bundle = exportBundle(hub, { appVersion: APP_VERSION });
          const output = flags.markdown ? formatBundleMarkdown(bundle) : formatBundleJson(bundle);
          if (typeof flags.out === 'string' && flags.out.trim()) {
            const outPath = path.resolve(flags.out.trim());
            fs.writeFileSync(outPath, output, 'utf8');
            console.log(`Wrote ${outPath} (sha256 ${bundle.checksum.value})`);
          } else {
            process.stdout.write(output);
          }
          break;
        }
        if (positional.length !== 3) throw new Error('Usage: agentrelay bundle diff <fileA> <fileB> [--json | --markdown] [--strict]');
        const readBundle = (file, label) => {
          const p = path.resolve(file);
          let stat;
          try {
            stat = fs.statSync(p);
          } catch {
            throw new Error(`${label} not found: ${file}`);
          }
          if (!stat.isFile()) throw new Error(`${label} is not a file: ${file}`);
          if (stat.size > MAX_BUNDLE_BYTES) throw new Error(`${label} is larger than ${MAX_BUNDLE_BYTES} bytes`);
          return parseBundleText(fs.readFileSync(p, 'utf8'), label);
        };
        const diff = diffBundles(readBundle(positional[1], 'fileA'), readBundle(positional[2], 'fileB'));
        process.stdout.write(flags.json ? formatDiffJson(diff) : formatDiffMarkdown(diff));
        if (flags.strict && diff.summary.securityRiskFlags > 0) process.exitCode = 2;
        break;
      }

      case 'report-html': {
        // v2.0.0 — airgapped self-contained executive HTML report (read-only, zero network, zero JS)
        const allowed = new Set(['days', 'workspace', 'out', 'host', 'db']);
        const unknown = Object.keys(flags).filter((f) => !allowed.has(f));
        if (unknown.length) throw new Error(`Unknown flag(s) for report-html: ${unknown.map((f) => `--${f}`).join(', ')}`);
        if (positional.length) throw new Error(`Unexpected argument(s) for report-html: ${positional.join(' ')}`);
        for (const name of allowed) {
          if (flags[name] === true) throw new Error(`--${name} must be given a value`);
        }
        if (flags.workspace !== undefined && !String(flags.workspace).trim()) throw new Error('--workspace must not be blank');
        const reportHost = flags.host === undefined ? DEFAULT_HOST : String(flags.host).trim();
        // eslint-disable-next-line no-control-regex
        if (!reportHost || reportHost.length > 253 || /[\s\u0000-\u001f\u007f/?#@]/.test(reportHost)) {
          throw new Error('--host must be a host name or IP address (max 253 characters)');
        }
        const htmlOut = buildHtmlReport(hub, {
          days: flags.days,
          workspace: flags.workspace,
          host: reportHost,
          passwordEnabled: Boolean(process.env.AGENTRELAY_PASSWORD),
          appVersion: APP_VERSION,
        });
        if (typeof flags.out === 'string' && flags.out.trim()) {
          const outPath = path.resolve(flags.out.trim());
          fs.writeFileSync(outPath, htmlOut, 'utf8');
          console.log(`Wrote ${outPath} (${Buffer.byteLength(htmlOut, 'utf8')} bytes, zero external resources)`);
        } else {
          process.stdout.write(htmlOut);
        }
        break;
      }

      case 'compare': {
        // v1.6.0 — model cost & latency matrix (read-only); bad flags exit 1 with the validation message
        const flagValue = (name) => (flags[name] === true ? '' : flags[name]);
        const formats = ['json', 'csv', 'markdown'].filter((f) => flags[f]);
        if (formats.length > 1) throw new Error('Choose only one of --json, --markdown or --csv');
        const matrix = buildCompareMatrix(hub, { days: flagValue('days'), workspace: flagValue('workspace'), sort: flagValue('sort') });
        const output = flags.json ? formatCompareJson(matrix) : flags.csv ? formatCompareCsv(matrix) : formatCompareMarkdown(matrix);
        if (typeof flags.out === 'string' && flags.out.trim()) {
          const outPath = path.resolve(flags.out.trim());
          fs.writeFileSync(outPath, output, 'utf8');
          console.log(`Wrote ${outPath}`);
        } else {
          process.stdout.write(output);
        }
        break;
      }

      case 'report': {
        // v1.3.0 — executive multi-workspace report when --format is given; legacy per-tier report otherwise
        if (flags.format !== undefined) {
          if (typeof flags.format !== 'string') throw new Error('Usage: agentrelay report --format text|json|csv [--days 30] [--out file]');
          const format = normalizeReportFormat(flags.format);
          const output = renderExecutiveReport(buildExecutiveReport(hub, { days: flags.days === true ? '' : flags.days }), format);
          if (typeof flags.out === 'string' && flags.out.trim()) {
            const outPath = path.resolve(flags.out.trim());
            fs.writeFileSync(outPath, output, 'utf8');
            console.log(`Wrote ${outPath}`);
          } else {
            process.stdout.write(output);
          }
          break;
        }
        const opts = {
          days: flags.days !== undefined ? Number(flags.days) : 30,
          workspace: typeof flags.workspace === 'string' ? flags.workspace : undefined,
        };
        const output = flags.json
          ? `${JSON.stringify(hub.getTierReport(opts), null, 2)}\n`
          : hub.getTierReportMarkdown(opts);
        if (typeof flags.out === 'string' && flags.out.trim()) {
          const outPath = path.resolve(flags.out.trim());
          fs.writeFileSync(outPath, output, 'utf8');
          console.log(`Wrote ${outPath}`);
        } else {
          process.stdout.write(output);
        }
        break;
      }

      case 'zdr': {
        const sub = String(positional[0] || 'status').toLowerCase();
        const agentId = typeof flags.agent === 'string' ? flags.agent : undefined;
        if (sub === 'on' || sub === 'off' || sub === 'clear') {
          const value = sub === 'clear' ? null : sub === 'on';
          if (agentId) {
            hub.setAgentZdr({ agentId, denyDataCollection: value });
          } else if (sub === 'clear') {
            throw new Error('zdr clear requires --agent <id> (removes that AI\'s override)');
          } else {
            hub.setPrivacyPolicy({ denyDataCollection: value });
          }
        } else if (sub !== 'status') {
          throw new Error(`Unknown zdr subcommand "${sub}". Use status, on, off, or clear.`);
        }
        if (typeof flags.tiers === 'string') {
          hub.setPrivacyPolicy({ zdrTiers: splitList(flags.tiers, ',') });
        }
        const privacy = hub.getPrivacyPolicy();
        const out = { privacy, ...(agentId ? { agent: { id: agentId, ...hub.resolveAgentZdr({ agentId }) } } : {}) };
        if (flags.json) {
          console.log(JSON.stringify(out, null, 2));
        } else {
          console.log(`Zero Data Retention guard: ${privacy.denyDataCollection ? 'ON' : 'OFF'} (provider.data_collection = "deny")`);
          console.log(`  ZDR-marked tiers: ${privacy.zdrTiers.join(', ') || '(none)'} + any OpenRouter profile`);
          const overrides = Object.entries(privacy.agentOverrides);
          console.log(`  Per-AI overrides: ${overrides.length ? overrides.map(([k, v]) => `${k}=${v ? 'deny' : 'allow'}`).join(', ') : '(none)'}`);
          if (out.agent) console.log(`  ${agentId}: ${out.agent.deny ? 'deny' : 'allow'} (source: ${out.agent.source})`);
        }
        break;
      }

      case 'cold-start': {
        const sub = String(positional[0] || 'status').toLowerCase();
        const patch = {};
        if (sub === 'on') patch.enabled = true;
        else if (sub === 'off') patch.enabled = false;
        else if (sub === 'reset') patch.reset = true;
        else if (sub !== 'status' && sub !== 'set') {
          throw new Error(`Unknown cold-start subcommand "${sub}". Use status, on, off, reset, or set.`);
        }
        if (typeof flags.endpoint === 'string') patch.wakeEndpoint = flags.endpoint;
        if (typeof flags.payload === 'string') {
          try {
            patch.wakePayload = JSON.parse(flags.payload);
          } catch {
            throw new Error('--payload must be valid JSON, e.g. \'{"input":"ping","max_output_tokens":1}\'');
          }
        }
        if (typeof flags.statuses === 'string') patch.statuses = splitList(flags.statuses, ',').map(Number);
        if (typeof flags.patterns === 'string') patch.patterns = splitList(flags.patterns, ';');
        if (flags['empty-body'] !== undefined) patch.matchEmptyBody = flags['empty-body'] === true ? true : String(flags['empty-body']);
        if (flags.timeout !== undefined) patch.wakeTimeoutMs = Number(flags.timeout);
        const coldStart = Object.keys(patch).length ? hub.setColdStartPolicy(patch).coldStart : hub.getColdStartPolicy();
        if (flags.json) {
          console.log(JSON.stringify({ coldStart }, null, 2));
        } else {
          console.log(`Local cold-start wake-up: ${coldStart.enabled ? 'ON' : 'OFF'} (max 1 wake-up + 1 retry per request)`);
          console.log(`  Triggers on HTTP ${coldStart.statuses.join('/')}${coldStart.matchEmptyBody ? ' with an empty body or' : ' matching'} ${coldStart.patterns.length} pattern(s)`);
          console.log(`  Wake-up: POST ${coldStart.wakeEndpoint} ${JSON.stringify(coldStart.wakePayload)} (timeout ${coldStart.wakeTimeoutMs} ms)`);
        }
        break;
      }

      case 'workspace':
      case 'workspaces': {
        const sub = String(positional[0] || 'report').toLowerCase();
        const ws = typeof flags.workspace === 'string' ? flags.workspace : positional[1];
        let out;
        if (sub === 'list') {
          out = { policies: hub.listWorkspacePolicies() };
        } else if (sub === 'report') {
          out = hub.getWorkspaceReport(ws);
        } else if (sub === 'set' || sub === 'reset') {
          if (!ws) throw new Error(`workspace ${sub} requires --workspace <name>`);
          const patch = { workspace: ws };
          if (sub === 'reset') patch.reset = true;
          if (flags['prefer-local'] !== undefined) patch.preferLocal = flags['prefer-local'] === true ? true : String(flags['prefer-local']);
          if (flags['require-zdr'] !== undefined) patch.requireZdr = flags['require-zdr'] === true ? true : String(flags['require-zdr']);
          if (flags.cap !== undefined) {
            patch.monthlyCapUsd = ['none', 'null', ''].includes(String(flags.cap).toLowerCase()) ? null : String(flags.cap);
          }
          if (typeof flags.notes === 'string') patch.notes = flags.notes;
          out = hub.setWorkspacePolicy(patch);
        } else {
          throw new Error(`Unknown workspace subcommand "${sub}". Use list, report, set, or reset.`);
        }
        if (flags.json || sub !== 'report') {
          console.log(JSON.stringify(out, null, 2));
        } else {
          console.log(`Workspace spend & policy — ${out.period.label} since ${out.period.start.slice(0, 10)}`);
          for (const w of out.workspaces) {
            const cap = w.monthlyCapUsd === null ? 'no cap' : `cap $${w.monthlyCapUsd.toFixed(2)} (${w.capStatus})`;
            console.log(
              `  ${w.workspace}: ${w.calls} call(s) | T1 ${w.tierSplitPct.local}% / T2 ${w.tierSplitPct.overflow}% / T3 ${w.tierSplitPct.cloud}% | overflow $${w.overflowSpendUsd.toFixed(4)} | saved $${w.estimatedSavingsUsd.toFixed(4)} | ${cap}${w.policy.preferLocal ? ' | prefers local' : ''}${w.policy.requireZdr ? '' : ' | ZDR not required'}`
            );
          }
          for (const a of out.alerts) console.log(`  ! ${a}`);
        }
        break;
      }

      // v2.2.0 — Provider SLA compliance monitor (read-only, zero network; SQLite hub or --ledger JSONL; --strict exits 2 on BREACH)
      case 'sla': {
        const valueFlags = ['days', 'workspace', 'ledger', 'min-availability', 'max-p95-ms', 'max-error-rate', 'out', 'db'];
        const boolFlags = ['text', 'json', 'markdown', 'strict'];
        const allowed = new Set([...valueFlags, ...boolFlags]);
        const unknown = Object.keys(flags).filter((f) => !allowed.has(f));
        if (unknown.length) throw new Error(`Unknown flag(s) for sla: ${unknown.map((f) => `--${f}`).join(', ')}`);
        if (positional.length) throw new Error(`Unexpected argument(s) for sla: ${positional.join(' ')}`);
        for (const name of valueFlags) {
          if (flags[name] === true) throw new Error(`--${name} must be given a value`);
        }
        for (const name of boolFlags) {
          if (flags[name] !== undefined && flags[name] !== true) throw new Error(`--${name} does not take a value`);
        }
        const formats = ['text', 'json', 'markdown'].filter((f) => flags[f]);
        if (formats.length > 1) throw new Error('Choose only one of --text, --json or --markdown');
        if (flags.workspace !== undefined && !String(flags.workspace).trim()) throw new Error('--workspace must not be blank');
        const slaOpts = {
          days: flags.days,
          workspace: flags.workspace,
          minAvailabilityPct: flags['min-availability'],
          maxP95Ms: flags['max-p95-ms'],
          maxErrorRatePct: flags['max-error-rate'],
          appVersion: APP_VERSION,
        };
        let report;
        if (typeof flags.ledger === 'string' && flags.ledger.trim()) {
          const ledgerPath = path.resolve(flags.ledger.trim());
          let stat;
          try {
            stat = fs.statSync(ledgerPath);
          } catch {
            throw new Error(`JSONL ledger not found: ${flags.ledger}`);
          }
          if (!stat.isFile()) throw new Error(`JSONL ledger is not a file: ${flags.ledger}`);
          if (stat.size > SLA_MAX_JSONL_BYTES) throw new Error(`JSONL ledger exceeds maximum size of ${SLA_MAX_JSONL_BYTES} bytes`);
          report = buildSlaReportFromJsonl(fs.readFileSync(ledgerPath, 'utf8'), slaOpts);
        } else {
          report = buildSlaReport(hub, slaOpts);
        }
        const output = flags.json ? formatSlaJson(report) : flags.markdown ? formatSlaMarkdown(report) : formatSlaText(report);
        if (typeof flags.out === 'string' && flags.out.trim()) {
          const outPath = path.resolve(flags.out.trim());
          fs.writeFileSync(outPath, output, 'utf8');
          console.log(`Wrote ${outPath} (SLA verdict ${report.verdict}, ${report.counts.total} provider route(s))`);
        } else {
          process.stdout.write(output);
        }
        if (flags.strict && report.verdict === 'BREACH') process.exitCode = 2;
        break;
      }

      // v2.3.0 — Budget burn & quota forecast simulator + airgapped SVG HTML executive report (--strict exits 2 on OVER_BUDGET)
      case 'forecast': {
        const valueFlags = ['days', 'workspace', 'monthly-budget', 'offload-pct', 'offload-target', 'html', 'out', 'db'];
        const boolFlags = ['text', 'json', 'markdown', 'strict'];
        const allowed = new Set([...valueFlags, ...boolFlags]);
        const unknown = Object.keys(flags).filter((f) => !allowed.has(f));
        if (unknown.length) throw new Error(`Unknown flag(s) for forecast: ${unknown.map((f) => `--${f}`).join(', ')}`);
        if (positional.length) throw new Error(`Unexpected argument(s) for forecast: ${positional.join(' ')}`);
        for (const name of valueFlags) {
          if (flags[name] === true) throw new Error(`--${name} must be given a value`);
        }
        for (const name of boolFlags) {
          if (flags[name] !== undefined && flags[name] !== true) throw new Error(`--${name} does not take a value`);
        }
        const formats = ['text', 'json', 'markdown'].filter((f) => flags[f]);
        if (formats.length > 1) throw new Error('Choose only one of --text, --json or --markdown');
        if (flags.workspace !== undefined && !String(flags.workspace).trim()) throw new Error('--workspace must not be blank');
        if (flags.html !== undefined && !String(flags.html).trim()) throw new Error('--html must be given a file path');
        if (flags.out !== undefined && !String(flags.out).trim()) throw new Error('--out must be given a file path');
        if (flags.html !== undefined && flags.out !== undefined) throw new Error('Specify either --html <path> or --out <path>, not both');

        const report = buildBudgetForecast(hub, {
          days: flags.days,
          workspace: flags.workspace,
          monthlyBudgetUsd: flags['monthly-budget'],
          offloadPct: flags['offload-pct'],
          offloadTarget: flags['offload-target'],
          appVersion: APP_VERSION,
        });

        if (typeof flags.html === 'string' && flags.html.trim()) {
          const htmlPath = path.resolve(flags.html.trim());
          const htmlDoc = formatForecastHtml(report);
          writeFileSecureNoFollow(htmlPath, htmlDoc);
          if (formats.length === 0) {
            console.log(`Wrote ${htmlPath} (Forecast ${report.status}, EOM $${report.budget.projectedMonthEndSpendUsd.toFixed(4)}, 0 external URLs)`);
          } else {
            const output = flags.json
              ? formatForecastJson(report)
              : flags.markdown
                ? formatForecastMarkdown(report)
                : formatForecastText(report);
            process.stdout.write(output);
          }
        } else {
          const output = flags.json
            ? formatForecastJson(report)
            : flags.markdown
              ? formatForecastMarkdown(report)
              : formatForecastText(report);
          if (typeof flags.out === 'string' && flags.out.trim()) {
            const outPath = path.resolve(flags.out.trim());
            writeFileSecureNoFollow(outPath, output);
            console.log(`Wrote ${outPath} (Forecast ${report.status}, EOM $${report.budget.projectedMonthEndSpendUsd.toFixed(4)})`);
          } else {
            process.stdout.write(output);
          }
        }
        if (flags.strict && report.status === 'OVER_BUDGET') process.exitCode = 2;
        break;
      }

      // v2.2.0 — Read-only offline webhook payload preview & SSRF URL validator (zero outbound HTTP / DNS)
      case 'webhook-preview': {
        const valueFlags = ['target', 'format', 'event', 'url', 'out', 'db'];
        const boolFlags = ['json', 'markdown', 'text', 'strict'];
        const allowed = new Set([...valueFlags, ...boolFlags]);
        const unknown = Object.keys(flags).filter((f) => !allowed.has(f));
        if (unknown.length) throw new Error(`Unknown flag(s) for webhook-preview: ${unknown.map((f) => `--${f}`).join(', ')}`);
        if (positional.length) throw new Error(`Unexpected argument(s) for webhook-preview: ${positional.join(' ')}`);
        for (const name of valueFlags) {
          if (flags[name] === true) throw new Error(`--${name} must be given a value`);
        }
        for (const name of boolFlags) {
          if (flags[name] !== undefined && flags[name] !== true) throw new Error(`--${name} does not take a value`);
        }
        if (flags.target !== undefined && flags.format !== undefined) {
          throw new Error('Specify only one of --target or --format');
        }
        const outFormats = ['json', 'markdown', 'text'].filter((f) => flags[f]);
        if (outFormats.length > 1) throw new Error('Choose only one of --json, --markdown or --text');
        const preview = buildHubWebhookPreview(hub, {
          target: flags.target !== undefined ? flags.target : flags.format,
          event: flags.event,
          url: flags.url,
          appVersion: APP_VERSION,
        });
        const output = flags.json
          ? formatWebhookPreviewJson(preview)
          : flags.markdown
            ? formatWebhookPreviewMarkdown(preview)
            : formatWebhookPreviewText(preview);
        if (typeof flags.out === 'string' && flags.out.trim()) {
          const outPath = path.resolve(flags.out.trim());
          fs.writeFileSync(outPath, output, 'utf8');
          console.log(`Wrote ${outPath} (${preview.target}/${preview.event}, SSRF ${preview.ssrf.status}, 0 network requests)`);
        } else {
          process.stdout.write(output);
        }
        if (flags.strict && ((preview.ssrf.configured && !preview.ssrf.safe) || !preview.payloadSecretFree)) {
          process.exitCode = 2;
        }
        break;
      }

      // v2.1.0 — active alerts & incident runbooks (bare `alerts`); v2.2.0 adds `--preview` / `preview`; v1.1.0 webhook subcommands stay as `alerts status|set|clear`
      case 'alerts': {
        const isPreviewFlag = flags.preview !== undefined;
        const isPreviewSub = positional.length > 0 && String(positional[0]).toLowerCase() === 'preview';
        if (isPreviewFlag || isPreviewSub) {
          if (flags.preview !== undefined && flags.preview !== true) {
            throw new Error('--preview does not take a value');
          }
          if (isPreviewSub && positional.length > 1) {
            throw new Error(`Unexpected argument(s) for alerts preview: ${positional.slice(1).join(' ')}`);
          }
          if (!isPreviewSub && positional.length > 0) {
            throw new Error(`Unexpected argument(s) for alerts --preview: ${positional.join(' ')}`);
          }
          const valueFlags = ['target', 'format', 'event', 'url', 'out', 'db'];
          const boolFlags = ['preview', 'json', 'markdown', 'text', 'strict'];
          const allowed = new Set([...valueFlags, ...boolFlags]);
          const unknown = Object.keys(flags).filter((f) => !allowed.has(f));
          if (unknown.length) throw new Error(`Unknown flag(s) for alerts preview: ${unknown.map((f) => `--${f}`).join(', ')}`);
          for (const name of valueFlags) {
            if (flags[name] === true) throw new Error(`--${name} must be given a value`);
          }
          for (const name of boolFlags) {
            if (flags[name] !== undefined && flags[name] !== true) throw new Error(`--${name} does not take a value`);
          }
          if (flags.target !== undefined && flags.format !== undefined) {
            throw new Error('Specify only one of --target or --format');
          }
          const outFormats = ['json', 'markdown', 'text'].filter((f) => flags[f]);
          if (outFormats.length > 1) throw new Error('Choose only one of --json, --markdown or --text');
          const preview = buildHubWebhookPreview(hub, {
            target: flags.target !== undefined ? flags.target : flags.format,
            event: flags.event,
            url: flags.url,
            appVersion: APP_VERSION,
          });
          const output = flags.json
            ? formatWebhookPreviewJson(preview)
            : flags.markdown
              ? formatWebhookPreviewMarkdown(preview)
              : formatWebhookPreviewText(preview);
          if (typeof flags.out === 'string' && flags.out.trim()) {
            const outPath = path.resolve(flags.out.trim());
            fs.writeFileSync(outPath, output, 'utf8');
            console.log(`Wrote ${outPath} (${preview.target}/${preview.event}, SSRF ${preview.ssrf.status}, 0 network requests)`);
          } else {
            process.stdout.write(output);
          }
          if (flags.strict && ((preview.ssrf.configured && !preview.ssrf.safe) || !preview.payloadSecretFree)) {
            process.exitCode = 2;
          }
          break;
        }
        if (!positional.length) {
          // read-only, no network; bad / unknown / conflicting flags exit 1; --fail-on exits 2 when matching alerts exist
          const allowed = new Set(['days', 'workspace', 'min-severity', 'json', 'markdown', 'csv', 'out', 'fail-on', 'host', 'db']);
          const unknown = Object.keys(flags).filter((f) => !allowed.has(f));
          if (unknown.length) throw new Error(`Unknown flag(s) for alerts: ${unknown.map((f) => `--${f}`).join(', ')}`);
          for (const name of ['days', 'workspace', 'min-severity', 'out', 'fail-on', 'host']) {
            if (flags[name] === true) throw new Error(`--${name} must be given a value`);
          }
          for (const name of ['json', 'markdown', 'csv']) {
            if (flags[name] !== undefined && flags[name] !== true) throw new Error(`--${name} does not take a value`);
          }
          const formats = ['json', 'csv', 'markdown'].filter((f) => flags[f]);
          if (formats.length > 1) throw new Error('Choose only one of --json, --markdown or --csv');
          const failOn = flags['fail-on'] === undefined ? null : normalizeFailOn(String(flags['fail-on']));
          const alertHost = flags.host === undefined ? DEFAULT_HOST : String(flags.host).trim();
          // eslint-disable-next-line no-control-regex
          if (!alertHost || alertHost.length > 253 || /[\s\u0000-\u001f\u007f/?#@]/.test(alertHost)) {
            throw new Error('--host must be a host name or IP address (max 253 characters)');
          }
          const center = buildAlertCenter(hub, {
            days: flags.days,
            workspace: flags.workspace,
            minSeverity: flags['min-severity'],
            host: alertHost,
            passwordEnabled: Boolean(process.env.AGENTRELAY_PASSWORD),
            appVersion: APP_VERSION,
          });
          const output = flags.json ? formatAlertsJson(center) : flags.csv ? formatAlertsCsv(center) : formatAlertsMarkdown(center);
          if (typeof flags.out === 'string' && flags.out.trim()) {
            const outPath = path.resolve(flags.out.trim());
            fs.writeFileSync(outPath, output, 'utf8');
            console.log(`Wrote ${outPath} (alert level ${center.alertLevel}, ${center.counts.total} alert(s))`);
          } else {
            process.stdout.write(output);
          }
          if (failOn && alertsMeetFailOn(center, failOn)) process.exitCode = 2;
          break;
        }
        const sub = String(positional[0]).toLowerCase();
        let out;
        if (sub === 'status') {
          out = getAlertStatus(hub);
        } else if (sub === 'clear') {
          out = configureAlertWebhook(hub, { url: '' });
        } else if (sub === 'set') {
          const patch = {};
          if (typeof flags.url === 'string') patch.url = flags.url;
          if (typeof flags.events === 'string') patch.events = splitList(flags.events, ',');
          if (flags.cooldown !== undefined) patch.cooldownMinutes = Number(flags.cooldown);
          if (flags.enable) patch.enabled = true;
          if (flags.disable) patch.enabled = false;
          if (!Object.keys(patch).length) throw new Error('Usage: agentrelay alerts set [--url https://...] [--events warning,exceeded] [--cooldown 60] [--enable | --disable]');
          out = configureAlertWebhook(hub, patch);
        } else {
          throw new Error('Usage: agentrelay alerts [--days N] [--min-severity <s>] [--fail-on high|critical] | agentrelay alerts <status|set|clear> [--json]');
        }
        if (flags.json) {
          console.log(JSON.stringify(out, null, 2));
        } else {
          const w = out.webhook;
          console.log(`Budget alert webhook: ${w.configured ? (w.enabled ? 'ON' : 'OFF') : 'not configured'}${w.url ? ` — ${w.url}` : ''}`);
          console.log(`  Events: ${w.events.join(', ')} | cooldown ${w.cooldownMinutes} min`);
          if (out.budgetStatus) console.log(`  Current budget status: ${out.budgetStatus}${out.wouldDispatch ? ' (an alert would be sent)' : ''}`);
          if (out.lastResult) console.log(`  Last delivery: ${out.lastResult.ok ? 'OK' : `failed (${out.lastResult.error || 'unknown'})`} at ${out.lastResult.at}`);
        }
        break;
      }

      // v1.0.0 — checksummed, secret-free config snapshots
      case 'snapshot': {
        const sub = String(positional[0] || '').toLowerCase();
        if (sub === 'export') {
          const snap = exportConfigSnapshot(hub);
          const json = `${JSON.stringify(snap, null, 2)}\n`;
          if (typeof flags.out === 'string' && flags.out.trim()) {
            const outPath = path.resolve(flags.out.trim());
            fs.writeFileSync(outPath, json, { encoding: 'utf8', mode: 0o600 });
            console.log(`Wrote ${outPath} (sha256 ${snap.integrity.digest}; ${snap.strippedSecrets} secret value(s) stripped)`);
            for (const w of snap.warnings) console.log(`  ! ${w}`);
          } else {
            process.stdout.write(json);
          }
          break;
        }
        if (sub === 'verify' || sub === 'restore') {
          const dryFlag = flags['dry-run'];
          const file = positional[1] || (typeof dryFlag === 'string' ? dryFlag : undefined) || (typeof flags.file === 'string' ? flags.file : undefined);
          if (!file) throw new Error(`Usage: agentrelay snapshot ${sub} <file.json>${sub === 'restore' ? ' [--dry-run]' : ''}`);
          const inPath = path.resolve(file);
          const raw = fs.readFileSync(inPath, 'utf8');
          const result =
            sub === 'verify'
              ? verifyConfigSnapshot(raw, { hub })
              : restoreConfigSnapshot(hub, raw, { dryRun: dryFlag !== undefined && dryFlag !== 'false' });
          if (flags.json) {
            console.log(JSON.stringify(result, null, 2));
          } else if (sub === 'verify') {
            console.log(`${result.ok ? 'VALID' : 'INVALID'}: ${inPath}`);
            if (result.digest) console.log(`  sha256 ${result.digest.match ? 'matches' : 'does NOT match'}: ${result.digest.actual || 'n/a'}`);
            if (result.summary) console.log(`  schemaVersion ${result.schemaVersion}, appVersion ${result.appVersion}, sections: ${result.summary.sections.join(', ')}`);
          } else {
            console.log(`${result.dryRun ? (result.ok ? 'Dry run OK' : 'Dry run failed') : result.applied ? 'Restored' : 'Restore failed'}: ${inPath}`);
            if (result.dryRun && result.ok) console.log('No changes written. Re-run without --dry-run to apply.');
          }
          if (!flags.json) {
            for (const w of result.warnings) console.log(`  ! ${w}`);
            for (const e of result.errors) console.error(`  x ${e}`);
          }
          if (!result.ok) process.exitCode = 2;
          break;
        }
        throw new Error('Usage: agentrelay snapshot <export|verify|restore> [file.json] [--out file] [--dry-run] [--json]');
      }

      case 'complete': {
        const prompt = typeof flags.prompt === 'string' ? flags.prompt : positional.join(' ');
        if (!prompt.trim()) throw new Error('Usage: agentrelay complete --prompt <text> [--local-url ...] [--overflow-model ...]');
        const localUrl =
          typeof flags['local-url'] === 'string'
            ? flags['local-url']
            : process.env.LMSTUDIO_HOST
              ? `http://${process.env.LMSTUDIO_HOST}:${process.env.LMSTUDIO_PORT || '1234'}`
              : 'http://127.0.0.1:1234';
        const zdrOverride = flags['no-zdr'] ? false : flags.zdr !== undefined ? (flags.zdr === true ? true : String(flags.zdr)) : undefined;
        const overflowModel = typeof flags['overflow-model'] === 'string' ? flags['overflow-model'] : '';
        const result = await runRoutineCompletion({
          hub,
          prompt,
          workspace: typeof flags.workspace === 'string' ? flags.workspace : undefined,
          maxTokens: flags['max-tokens'] !== undefined ? Number(flags['max-tokens']) : 250,
          local: flags['no-local'] ? null : { baseUrl: localUrl, model: typeof flags['local-model'] === 'string' ? flags['local-model'] : undefined },
          overflow: overflowModel
            ? {
                model: overflowModel,
                baseUrl: typeof flags['overflow-url'] === 'string' ? flags['overflow-url'] : DEFAULT_OVERFLOW_BASE_URL,
                apiKey: process.env.OPENROUTER_API_KEY || '',
                agentId: typeof flags['overflow-agent'] === 'string' ? flags['overflow-agent'] : undefined,
                denyDataCollection: zdrOverride,
              }
            : null,
        });
        if (flags.json) {
          const { ledgerEntry, ...rest } = result;
          console.log(JSON.stringify({ ...rest, ledgerId: ledgerEntry?.id ?? null }, null, 2));
        } else {
          console.error(
            `[${result.tier}${result.failover ? ` failover: ${result.failoverReason}` : ''}${result.zdr ? ', ZDR deny' : ''}${result.coldStart?.recovered ? ', cold-start recovered' : ''}]`
          );
          console.log(result.text);
        }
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
