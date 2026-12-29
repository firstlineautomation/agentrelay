/**
 * v1.8.0 — Security & routing policy posture audit (zero external dependencies, zero network calls).
 *
 * `buildPostureAudit(hub, opts)` gathers a read-only snapshot of the AgentRelay configuration (privacy / ZDR
 * policy, Tier 2 budget, workspace policies, registered AIs, the budget alert webhook) plus recent ledger
 * telemetry (`hub.getLedgerCompareRows()`), then hands it to the pure, deterministic `computePostureAudit()`.
 *
 * Ten-check rubric (fixed order, 10 points each: PASS = 10, WARN = 5, FAIL = 0 → 0–100 score):
 *    1. dashboard_auth             password set → PASS · open loopback → WARN · open on a non-loopback bind → FAIL
 *    2. host_protection            loopback bind (Host allow-list / DNS-rebinding guard active) → PASS ·
 *                                  non-loopback + password → WARN · non-loopback without a password → FAIL
 *    3. local_tier1                local Tier 1 traffic in the window, or an online local AI and no traffic yet → PASS ·
 *                                  a local AI registered but offline / unused → WARN · no local tier at all → FAIL
 *    4. zdr_privacy                global deny + overflow ZDR-marked + no "allow" overrides / relaxed workspaces → PASS ·
 *                                  guard on with exceptions → WARN · global guard off → FAIL
 *    5. budget_guardrails          daily + monthly caps > 0, daily ≤ monthly, alert 1–99 %, auto-downgrade ON → PASS ·
 *                                  at least one cap but a weaker policy → WARN · no caps at all → FAIL
 *    6. failover_redundancy        an online overflow (Tier 2) AI behind Tier 1 → PASS · only cloud / offline
 *                                  fallbacks → WARN · no fallback tier → FAIL
 *    7. webhook_ssrf               none, or an https public host → PASS · loopback http test hook or an internal-looking
 *                                  name → WARN · plaintext remote http, private / metadata IPs, credentials → FAIL
 *    8. workspace_policy_coverage  every active ledger workspace has an explicit policy → PASS · some → WARN · none → FAIL
 *    9. secret_hygiene             no API-key-shaped strings or credential URL params in policy notes, workspace
 *                                  names, AI metadata or webhook / endpoint URLs → PASS · any finding → FAIL
 *   10. error_resilience           window error rate < 5 % and fallback rate < 25 % → PASS · error rate ≥ 5 % or
 *                                  fallback rate ≥ 25 % or no telemetry → WARN · error rate ≥ 10 % → FAIL
 * Grade: A ≥ 90 · B ≥ 80 · C ≥ 70 · D ≥ 60 · F < 60. Overall status: FAIL if any check fails, else WARN if any
 * warns, else PASS.
 *
 * Secrets never leave this module: findings name only the location and the pattern family; every string in the
 * returned report is scrubbed again with the API-key / bearer-token patterns before it is returned.
 */
import net from 'node:net';
import { blockedAddressReason, expandIPv6, validateAlertWebhookUrl, maskWebhookUrl } from './alerts.mjs';
import { toCsv } from './csv.mjs';
import { redactSecretValues, sanitizeUrl } from './hub.mjs';

export const AUDIT_FORMAT = 'agentrelay-posture-audit';
export const AUDIT_MIN_DAYS = 1;
export const AUDIT_MAX_DAYS = 90;
export const AUDIT_DEFAULT_DAYS = 7;
export const AUDIT_MAX_ROWS = 250_000;
export const AUDIT_QUERY_PARAMS = Object.freeze(['days']);
export const AUDIT_STATUSES = Object.freeze(['PASS', 'WARN', 'FAIL']);
export const AUDIT_POINTS = Object.freeze({ PASS: 10, WARN: 5, FAIL: 0 });
export const AUDIT_GRADES = Object.freeze([
  ['A', 90],
  ['B', 80],
  ['C', 70],
  ['D', 60],
  ['F', 0],
]);
export const AUDIT_THRESHOLDS = Object.freeze({
  errorRateFailPct: 10,
  errorRateWarnPct: 5,
  fallbackRateWarnPct: 25,
});
export const AUDIT_CHECK_IDS = Object.freeze([
  'dashboard_auth',
  'host_protection',
  'local_tier1',
  'zdr_privacy',
  'budget_guardrails',
  'failover_redundancy',
  'webhook_ssrf',
  'workspace_policy_coverage',
  'secret_hygiene',
  'error_resilience',
]);

const DAY = 86400000;
const REDACTED = '[REDACTED]';
const MAX_LISTED = 10;

/** Secret pattern families (mirrors src/hub.mjs SECRET_VALUE_RE, plus AWS access keys). Order matters. */
const SECRET_PATTERNS = Object.freeze([
  ['openrouter-api-key', /(?<![A-Za-z0-9])sk-or-v1-[A-Za-z0-9]{8,}/],
  ['anthropic-api-key', /(?<![A-Za-z0-9])sk-ant-[A-Za-z0-9_-]{12,}/],
  ['openai-api-key', /(?<![A-Za-z0-9])sk-(?:proj-)?[A-Za-z0-9_-]{12,}/],
  ['stripe-api-key', /(?<![A-Za-z0-9])(?:sk|rk)_live_[A-Za-z0-9]{12,}/],
  ['github-token', /gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}/],
  ['gitlab-token', /glpat-[A-Za-z0-9_-]{12,}/],
  ['huggingface-token', /(?<![A-Za-z0-9_])hf_[A-Za-z0-9]{16,}/],
  ['slack-token', /xox[abp]-[A-Za-z0-9-]{10,}|xapp-[A-Za-z0-9-]{10,}/],
  ['google-api-key', /AIza[0-9A-Za-z_-]{20,}/],
  ['aws-access-key', /(?<![A-Za-z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Za-z0-9])/],
  ['bearer-token', /(?<![A-Za-z0-9])Bearer\s+[A-Za-z0-9._~+/=-]{8,}/i],
]);
const EXTRA_SECRET_RE = /(?<![A-Za-z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Za-z0-9])/g;

const round2 = (n) => Math.round((Number(n) || 0) * 100) / 100;
const pct = (part, whole) => (whole > 0 ? round2((part / whole) * 100) : 0);
const cmpStr = (a, b) => (a < b ? -1 : a > b ? 1 : 0);
const isObj = (v) => Boolean(v) && typeof v === 'object' && !Array.isArray(v);
const badRequest = (message) => Object.assign(new Error(message), { statusCode: 400 });
const isBlank = (v) => v === undefined || v === null || v === '' || v === true;
const plural = (n, one, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

/** Replace every API-key / bearer-token shaped substring with [REDACTED]. */
export function scrubSecrets(value) {
  return redactSecretValues(String(value ?? '')).replace(EXTRA_SECRET_RE, REDACTED);
}

function deepScrub(value) {
  if (typeof value === 'string') return scrubSecrets(value);
  if (Array.isArray(value)) return value.map(deepScrub);
  if (isObj(value)) return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, deepScrub(v)]));
  return value;
}

/** Pattern family of the first secret-shaped substring in `value`, or null. Never returns secret characters. */
export function detectSecretKind(value) {
  if (typeof value !== 'string' || !value) return null;
  for (const [kind, re] of SECRET_PATTERNS) if (re.test(value)) return kind;
  return null;
}

function parseDays(value) {
  if (isBlank(value)) return AUDIT_DEFAULT_DAYS;
  const n = typeof value === 'number' ? value : /^\s*-?\d+\s*$/.test(String(value)) ? Number(value) : NaN;
  if (!Number.isInteger(n) || n < AUDIT_MIN_DAYS || n > AUDIT_MAX_DAYS) {
    throw badRequest(`days must be a whole number between ${AUDIT_MIN_DAYS} and ${AUDIT_MAX_DAYS}`);
  }
  return n;
}

/** Validate audit options. Throws an Error with `statusCode: 400` on bad input. */
export function normalizeAuditOptions({ days } = {}) {
  return { days: parseDays(days) };
}

/** Validate a raw query string (URLSearchParams) for GET /api/audit: only `days`, at most once. */
export function parseAuditQuery(searchParams) {
  const raw = {};
  for (const name of new Set(searchParams.keys())) {
    if (!AUDIT_QUERY_PARAMS.includes(name)) throw badRequest(`unknown query parameter (allowed: ${AUDIT_QUERY_PARAMS.join(', ')})`);
    if (searchParams.getAll(name).length > 1) throw badRequest(`${name} may only be given once`);
    raw[name] = searchParams.get(name);
  }
  return normalizeAuditOptions(raw);
}

/* ------------------------------------------------------------------------- */
/* Helpers                                                                    */
/* ------------------------------------------------------------------------- */

export function isLoopbackHost(host) {
  const h = String(host ?? '').trim().toLowerCase();
  return h === '127.0.0.1' || h === 'localhost' || h === '::1' || h === '[::1]';
}

function isOnline(agent) {
  return String(agent?.status ?? '').toLowerCase() !== 'offline';
}

function tierOf(agent) {
  const t = String(agent?.tier ?? agent?.routingTier ?? '').toLowerCase();
  return t === 'local' || t === 'overflow' || t === 'cloud' ? t : 'cloud';
}

/** Private / internal address reason for an IP literal (no DNS), or null. */
export function privateAddressReason(host) {
  const h = String(host || '').replace(/^\[|\]$/g, '').toLowerCase();
  if (net.isIPv4(h)) {
    const [a, b] = h.split('.').map(Number);
    if (a === 10) return 'private 10.0.0.0/8';
    if (a === 172 && b >= 16 && b <= 31) return 'private 172.16.0.0/12';
    if (a === 192 && b === 168) return 'private 192.168.0.0/16';
    if (a === 100 && b >= 64 && b <= 127) return 'carrier-grade NAT 100.64.0.0/10';
    if (a === 198 && (b === 18 || b === 19)) return 'benchmarking 198.18.0.0/15';
    return null;
  }
  const bare = h.replace(/%.*$/, '');
  const parts = expandIPv6(bare);
  if (parts) {
    if ((parts[0] & 0xfe00) === 0xfc00) return 'IPv6 unique-local fc00::/7';
    if ((parts[0] & 0xffc0) === 0xfec0) return 'IPv6 site-local fec0::/10';
    const v4 = `${parts[6] >> 8}.${parts[6] & 255}.${parts[7] >> 8}.${parts[7] & 255}`;
    // NAT64 well-known prefix 64:ff9b::/96 (RFC 6052)
    if (parts[0] === 0x0064 && parts[1] === 0xff9b && parts.slice(2, 6).every((x) => x === 0)) {
      return privateAddressReason(v4) || blockedAddressReason(v4) || 'IPv6 NAT64 64:ff9b::/96';
    }
    // NAT64 local-use prefix 64:ff9b:1::/48 (RFC 8215)
    if (parts[0] === 0x0064 && parts[1] === 0xff9b && parts[2] === 0x0001) {
      return 'IPv6 local-use NAT64 64:ff9b:1::/48';
    }
    // IPv4-translated ::ffff:0:0/96 (RFC 2765)
    if (parts.slice(0, 4).every((x) => x === 0) && parts[4] === 0xffff && parts[5] === 0) {
      return privateAddressReason(v4) || blockedAddressReason(v4) || 'IPv4-translated ::ffff:0:0/96';
    }
    // IPv4-mapped ::ffff:0:0/96
    if (parts.slice(0, 5).every((x) => x === 0) && parts[5] === 0xffff) {
      return privateAddressReason(v4) || blockedAddressReason(v4);
    }
    // Deprecated IPv4-compatible ::/96 (excluding :: and ::1)
    if (parts.slice(0, 6).every((x) => x === 0) && !(parts[6] === 0 && parts[7] <= 1)) {
      return privateAddressReason(v4) || blockedAddressReason(v4) || 'IPv4-compatible ::/96';
    }
  }
  return null;
}

export const INTERNAL_SUFFIXES = ['.local', '.internal', '.lan', '.home.arpa', '.corp', '.intranet'];

function normalizeRows(rows, sinceMs, nowMs) {
  const out = [];
  for (const row of Array.isArray(rows) ? rows : []) {
    if (!row) continue;
    const ts = typeof row.createdAt === 'number' ? row.createdAt : Date.parse(row.createdAt);
    if (!Number.isFinite(ts) || ts > nowMs || ts < sinceMs) continue;
    out.push({
      workspace: String(row.workspace ?? 'default') || 'default',
      tier: ['local', 'overflow', 'cloud'].includes(row.tier) ? row.tier : 'cloud',
      error: String(row.status ?? 'ok').toLowerCase() === 'error',
      fallback: row.fallback === true || row.fallback === 1 || row.fallback === '1' || row.fallback === 'true',
    });
  }
  return out;
}

function makeCheck(number, id, title, status, detail, remediation, evidence = {}) {
  return {
    number,
    id,
    title,
    status,
    points: AUDIT_POINTS[status],
    maxPoints: AUDIT_POINTS.PASS,
    detail,
    remediation: status === 'PASS' ? 'No action needed.' : remediation,
    evidence,
  };
}

const listed = (names) => {
  const shown = names.slice(0, MAX_LISTED).map((n) => `"${n}"`).join(', ');
  return names.length > MAX_LISTED ? `${shown} and ${names.length - MAX_LISTED} more` : shown;
};

/* ------------------------------------------------------------------------- */
/* Checks                                                                     */
/* ------------------------------------------------------------------------- */

function checkDashboardAuth({ passwordEnabled, host }) {
  const loopback = isLoopbackHost(host);
  const status = passwordEnabled ? 'PASS' : loopback ? 'WARN' : 'FAIL';
  const detail = passwordEnabled
    ? 'Dashboard password / bearer token is set: every /api/* route requires authentication.'
    : loopback
      ? 'No dashboard password: the board is open to any local process and browser tab on this machine (loopback bind only).'
      : 'No dashboard password on a non-loopback bind: anyone who can reach this host can read and change the board.';
  return makeCheck(1, 'dashboard_auth', 'Dashboard authentication', status, detail,
    'Set AGENTRELAY_PASSWORD (or serve --password) so every /api/* route requires a bearer token or session cookie.',
    { passwordEnabled, loopbackBind: loopback });
}

function checkHostProtection({ passwordEnabled, host }) {
  const loopback = isLoopbackHost(host);
  const status = loopback ? 'PASS' : passwordEnabled ? 'WARN' : 'FAIL';
  const detail = loopback
    ? 'Bound to loopback: non-loopback Host headers are rejected with 403 (DNS-rebinding guard active).'
    : passwordEnabled
      ? 'Bound to a non-loopback address: the Host allow-list is off, so the dashboard password is the only barrier.'
      : 'Bound to a non-loopback address without a password: no Host allow-list and no authentication.';
  return makeCheck(2, 'host_protection', 'Host header / DNS-rebinding protection', status, detail,
    'Bind to 127.0.0.1 (the default) and reach the board through an SSH tunnel or a reverse proxy that enforces Host and TLS.',
    { loopbackBind: loopback, hostGuardActive: loopback });
}

function checkLocalTier({ agents, telemetry }) {
  const local = agents.filter((a) => tierOf(a) === 'local');
  const online = local.filter(isOnline);
  const { requests, localRequests } = telemetry;
  let status;
  let detail;
  if (localRequests > 0) {
    status = 'PASS';
    detail = `Free local Tier 1 served ${localRequests} of ${requests} request(s) (${pct(localRequests, requests).toFixed(2)}%) in the window; ${plural(local.length, 'local AI')} registered.`;
  } else if (online.length > 0 && requests === 0) {
    status = 'PASS';
    detail = `${plural(online.length, 'local Tier 1 AI')} online; no ledger traffic in the window yet.`;
  } else if (local.length > 0) {
    status = 'WARN';
    detail = online.length
      ? `${plural(online.length, 'local Tier 1 AI')} online, but none of the ${requests} request(s) in the window used it.`
      : `${plural(local.length, 'local Tier 1 AI')} registered but all offline; no local traffic in the window.`;
  } else {
    status = 'FAIL';
    detail = 'No free local Tier 1 AI is registered and no local traffic was logged: every request pays for Tier 2 / Tier 3.';
  }
  return makeCheck(3, 'local_tier1', 'Local Tier 1 offload', status, detail,
    'Register the local LM Studio / Ollama server (agentrelay probe-local --url http://127.0.0.1:1234) and route routine summaries, drafts and parsing to it first.',
    { localAgents: local.length, onlineLocalAgents: online.length, localRequests, requests });
}

function checkZdr({ privacy, workspacePolicies }) {
  const deny = privacy.denyDataCollection !== false;
  const tiers = Array.isArray(privacy.zdrTiers) ? privacy.zdrTiers.map(String) : [];
  const overflowMarked = tiers.includes('overflow');
  const allowOverrides = Object.entries(isObj(privacy.agentOverrides) ? privacy.agentOverrides : {})
    .filter(([, v]) => v === false)
    .map(([k]) => k)
    .sort(cmpStr);
  const relaxed = workspacePolicies.filter((p) => p.requireZdr === false).map((p) => String(p.workspace)).sort(cmpStr);
  let status;
  const parts = [];
  if (!deny) {
    status = 'FAIL';
    parts.push('Global ZDR guard is OFF: overflow requests may send provider.data_collection: "allow".');
  } else {
    status = overflowMarked && !allowOverrides.length && !relaxed.length ? 'PASS' : 'WARN';
    parts.push(`provider.data_collection: "deny" is ON for ${tiers.length ? tiers.join(', ') : 'no'} tier(s).`);
    if (!overflowMarked) parts.push('The overflow tier is not ZDR-marked.');
  }
  if (allowOverrides.length) parts.push(`${plural(allowOverrides.length, 'AI')} override${allowOverrides.length === 1 ? 's' : ''} to "allow".`);
  if (relaxed.length) parts.push(`${plural(relaxed.length, 'workspace')} do${relaxed.length === 1 ? 'es' : ''} not require ZDR: ${listed(relaxed)}.`);
  return makeCheck(4, 'zdr_privacy', 'Zero Data Retention on the overflow tier', status, parts.join(' '),
    'Run agentrelay zdr on --tiers overflow, clear per-AI "allow" overrides (agentrelay zdr clear --agent <id>) and set --require-zdr true on every workspace.',
    { denyDataCollection: deny, zdrTiers: tiers, allowOverrides: allowOverrides.length, workspacesNotRequiringZdr: relaxed.slice(0, MAX_LISTED) });
}

function checkBudget({ budget }) {
  const daily = Math.max(0, Number(budget.dailyCapUsd) || 0);
  const monthly = Math.max(0, Number(budget.monthlyCapUsd) || 0);
  const alert = Number(budget.alertThresholdPct);
  const downgrade = budget.autoDowngradeToLocal === true;
  const issues = [];
  if (!(daily > 0)) issues.push('no daily cap');
  if (!(monthly > 0)) issues.push('no monthly cap');
  if (daily > 0 && monthly > 0 && daily > monthly) issues.push('daily cap exceeds the monthly cap');
  if (!(alert >= 1 && alert <= 99)) issues.push('alert threshold is not between 1% and 99%');
  if (!downgrade) issues.push('auto-downgrade to local is OFF');
  const status = !(daily > 0) && !(monthly > 0) ? 'FAIL' : issues.length ? 'WARN' : 'PASS';
  const cap = (n) => (n > 0 ? `$${n.toFixed(2)}` : 'none');
  const detail = `Daily cap ${cap(daily)}, monthly cap ${cap(monthly)}, alert at ${Number.isFinite(alert) ? alert : 'n/a'}%, auto-downgrade ${downgrade ? 'ON' : 'OFF'}${issues.length ? ` — ${issues.join('; ')}.` : '.'}`;
  return makeCheck(5, 'budget_guardrails', 'Budget guardrails & auto-downgrade', status, detail,
    'Set non-zero Tier 2 caps with daily ≤ monthly, an alert threshold around 80%, and turn on autoDowngradeToLocal (PUT /api/budget or the dashboard budget card).',
    { dailyCapUsd: daily, monthlyCapUsd: monthly, alertThresholdPct: Number.isFinite(alert) ? alert : null, autoDowngradeToLocal: downgrade, issues });
}

function checkFailover({ agents }) {
  const overflow = agents.filter((a) => tierOf(a) === 'overflow');
  const cloud = agents.filter((a) => tierOf(a) === 'cloud');
  const onlineOverflow = overflow.filter(isOnline).length;
  const onlineCloud = cloud.filter(isOnline).length;
  let status;
  let detail;
  if (onlineOverflow > 0) {
    status = 'PASS';
    detail = `${plural(onlineOverflow, 'online overflow (Tier 2) AI')} and ${plural(onlineCloud, 'online cloud (Tier 3) AI')} can take over when Tier 1 is down.`;
  } else if (overflow.length + cloud.length > 0) {
    status = 'WARN';
    detail = onlineCloud > 0
      ? `Only primary cloud (Tier 3) fallback is online (${onlineCloud}): Tier 1 outages fall straight through to the most expensive tier.`
      : `${plural(overflow.length + cloud.length, 'fallback AI')} registered but all offline.`;
  } else {
    status = 'FAIL';
    detail = 'No fallback tier is registered: when the local Tier 1 server is down, routed work has nowhere to go.';
  }
  return makeCheck(6, 'failover_redundancy', 'Failover chain redundancy', status, detail,
    'Register a low-cost overflow AI (agentrelay checkin --agent openrouter --tier overflow) and confirm the chain with agentrelay verify-failover.',
    { overflowAgents: overflow.length, onlineOverflowAgents: onlineOverflow, cloudAgents: cloud.length, onlineCloudAgents: onlineCloud });
}

function checkWebhook({ alertWebhook }) {
  const url = typeof alertWebhook.url === 'string' ? alertWebhook.url.trim() : '';
  const enabled = alertWebhook.enabled === true;
  const evidence = { configured: Boolean(url), enabled, target: url ? maskWebhookUrl(url) : '' };
  const remediation = 'Use an https:// webhook on a public host (no private / link-local / metadata IPs, no embedded credentials): agentrelay alerts set --url https://hooks.example.com/... or agentrelay alerts clear.';
  if (!url) {
    return makeCheck(7, 'webhook_ssrf', 'Alert webhook SSRF / HTTPS posture', 'PASS', 'No alert webhook configured: no outbound webhook surface.', remediation, evidence);
  }
  const v = validateAlertWebhookUrl(url);
  if (!v.ok) {
    return makeCheck(7, 'webhook_ssrf', 'Alert webhook SSRF / HTTPS posture', 'FAIL', `${v.error}.`, remediation, evidence);
  }
  let parsed;
  try {
    parsed = new URL(v.url);
  } catch {
    return makeCheck(7, 'webhook_ssrf', 'Alert webhook SSRF / HTTPS posture', 'FAIL', 'Alert webhook URL is not a valid absolute URL.', remediation, evidence);
  }
  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  const priv = privateAddressReason(host);
  if (priv) {
    return makeCheck(7, 'webhook_ssrf', 'Alert webhook SSRF / HTTPS posture', 'FAIL', `Alert webhook targets an internal address (${priv}): SSRF risk.`, remediation, evidence);
  }
  if (parsed.protocol === 'http:') {
    return makeCheck(7, 'webhook_ssrf', 'Alert webhook SSRF / HTTPS posture', 'WARN', 'Alert webhook uses plaintext http:// on loopback (local testing only).', remediation, evidence);
  }
  if (INTERNAL_SUFFIXES.some((s) => host.endsWith(s)) || !host.includes('.')) {
    return makeCheck(7, 'webhook_ssrf', 'Alert webhook SSRF / HTTPS posture', 'WARN', 'Alert webhook host looks internal (single-label or .local / .internal / .lan name): confirm it is not an internal service.', remediation, evidence);
  }
  return makeCheck(7, 'webhook_ssrf', 'Alert webhook SSRF / HTTPS posture', 'PASS',
    `Alert webhook uses https:// on a public host (${evidence.target}); ${enabled ? 'enabled' : 'disabled'}.`, remediation, evidence);
}

function checkCoverage({ workspacePolicies, telemetry }) {
  const configured = new Set(workspacePolicies.map((p) => String(p.workspace)));
  const active = telemetry.workspaces;
  const uncovered = active.filter((w) => !configured.has(w));
  const covered = active.length - uncovered.length;
  let status;
  let detail;
  if (!active.length) {
    status = 'PASS';
    detail = `No active workspaces in the window; ${plural(configured.size, 'explicit workspace policy', 'explicit workspace policies')} stored.`;
  } else if (!uncovered.length) {
    status = 'PASS';
    detail = `All ${active.length} active workspace(s) have an explicit policy.`;
  } else {
    status = covered > 0 ? 'WARN' : 'FAIL';
    detail = `${covered} of ${active.length} active workspace(s) have an explicit policy; falling back to defaults: ${listed(uncovered)}.`;
  }
  return makeCheck(8, 'workspace_policy_coverage', 'Workspace policy coverage', status, detail,
    'Give every active workspace an explicit rule: agentrelay workspace set --workspace <w> --prefer-local true --require-zdr true --cap <usd>.',
    { activeWorkspaces: active.length, coveredWorkspaces: covered, uncoveredWorkspaces: uncovered.slice(0, MAX_LISTED) });
}

function checkSecrets({ workspacePolicies, agents, alertWebhook, telemetry }) {
  const findings = [];
  const seen = new Set();
  const add = (location, kind) => {
    const key = `${location}\u0000${kind}`;
    if (seen.has(key)) return;
    seen.add(key);
    findings.push({ location, kind, masked: REDACTED });
  };
  const scanText = (location, value) => {
    const kind = detectSecretKind(typeof value === 'string' ? value : '');
    if (kind) add(location, kind);
  };
  const scanUrl = (location, value) => {
    if (typeof value !== 'string' || !value.trim()) return;
    scanText(location, value);
    const counter = { count: 0 };
    sanitizeUrl(value, counter);
    if (counter.count > 0 && !detectSecretKind(value)) add(location, 'credential-in-url');
  };
  const label = (s) => scrubSecrets(String(s ?? ''));
  workspacePolicies.forEach((p) => {
    scanText(`workspace policy "${label(p.workspace)}" name`, p.workspace);
    scanText(`workspace policy "${label(p.workspace)}" notes`, p.notes);
  });
  telemetry.workspaces.forEach((w) => scanText(`ledger workspace "${label(w)}" name`, w));
  agents.forEach((a) => {
    const who = `AI "${label(a.id)}"`;
    scanText(`${who} id`, a.id);
    for (const field of ['name', 'role', 'currentTask', 'modelId', 'provider']) scanText(`${who} ${field}`, a[field]);
    (Array.isArray(a.capabilities) ? a.capabilities : []).forEach((c) => scanText(`${who} capabilities`, c));
    scanUrl(`${who} endpointUrl`, a.endpointUrl);
  });
  scanUrl('alert webhook URL', alertWebhook.url);
  findings.sort((x, y) => cmpStr(x.location, y.location) || cmpStr(x.kind, y.kind));
  const status = findings.length ? 'FAIL' : 'PASS';
  const detail = findings.length
    ? `${plural(findings.length, 'secret-shaped value')} found in config metadata (values masked): ${findings.slice(0, 5).map((f) => `${f.location} (${f.kind})`).join('; ')}${findings.length > 5 ? '; …' : ''}.`
    : `No API-key-shaped strings or credential URL parameters in ${plural(workspacePolicies.length, 'workspace policy', 'workspace policies')}, ${plural(agents.length, 'AI')} or the alert webhook.`;
  return makeCheck(9, 'secret_hygiene', 'Secret hygiene in config metadata', status, detail,
    'Rotate each leaked key now, then remove it from the listed field: keep keys only in environment variables (OPENROUTER_API_KEY, AGENTRELAY_PASSWORD).',
    { findings: findings.slice(0, 50), findingCount: findings.length });
}

function checkResilience({ telemetry, days }) {
  const T = AUDIT_THRESHOLDS;
  const { requests, errors, fallbacks, errorRatePct, fallbackRatePct } = telemetry;
  let status;
  let detail;
  if (!requests) {
    status = 'WARN';
    detail = `No ledger telemetry in the last ${plural(days, 'day')}: resilience cannot be verified.`;
  } else {
    status = errorRatePct >= T.errorRateFailPct ? 'FAIL' : errorRatePct >= T.errorRateWarnPct || fallbackRatePct >= T.fallbackRateWarnPct ? 'WARN' : 'PASS';
    detail = `${errors} error(s) and ${fallbacks} fallback(s) in ${requests} request(s) over the last ${plural(days, 'day')} (${errorRatePct.toFixed(2)}% errors, ${fallbackRatePct.toFixed(2)}% fallbacks).`;
  }
  return makeCheck(10, 'error_resilience', 'Recent error / fallback resilience', status, detail,
    'Investigate failing requests with agentrelay doctor --probe-local and agentrelay verify-failover; keep the local model loaded so fallbacks stay rare.',
    { requests, errors, fallbacks, errorRatePct, fallbackRatePct });
}

/* ------------------------------------------------------------------------- */
/* Core                                                                       */
/* ------------------------------------------------------------------------- */

export function gradeForScore(score) {
  for (const [grade, min] of AUDIT_GRADES) if (score >= min) return grade;
  return 'F';
}

/**
 * Pure, deterministic posture audit core. Inputs are plain data (no hub, no network):
 *   { nowMs, days, server: { passwordEnabled, host }, privacy, budget, agents, workspacePolicies,
 *     alertWebhook: { enabled, url }, rows: [{ workspace, tier, status, fallback, createdAt }], truncated, appVersion }
 */
export function computePostureAudit({
  nowMs = Date.now(),
  server = {},
  privacy = {},
  budget = {},
  agents = [],
  workspacePolicies = [],
  alertWebhook = {},
  rows = [],
  truncated = false,
  appVersion = '',
  ...options
} = {}) {
  const { days } = normalizeAuditOptions(options);
  const since = nowMs - days * DAY;
  const ctx = {
    days,
    passwordEnabled: Boolean(isObj(server) && server.passwordEnabled),
    host: String((isObj(server) && server.host) || '127.0.0.1'),
    privacy: isObj(privacy) ? privacy : {},
    budget: isObj(budget) ? budget : {},
    agents: (Array.isArray(agents) ? agents : []).filter(isObj),
    workspacePolicies: (Array.isArray(workspacePolicies) ? workspacePolicies : []).filter(isObj),
    alertWebhook: isObj(alertWebhook) ? alertWebhook : {},
  };
  const entries = normalizeRows(rows, since, nowMs);
  const requests = entries.length;
  const errors = entries.filter((e) => e.error).length;
  const fallbacks = entries.filter((e) => e.fallback).length;
  const localRequests = entries.filter((e) => e.tier === 'local').length;
  ctx.telemetry = {
    requests,
    localRequests,
    errors,
    fallbacks,
    errorRatePct: pct(errors, requests),
    fallbackRatePct: pct(fallbacks, requests),
    localSharePct: pct(localRequests, requests),
    workspaces: [...new Set(entries.map((e) => e.workspace))].sort(cmpStr),
  };

  const checks = [
    checkDashboardAuth(ctx),
    checkHostProtection(ctx),
    checkLocalTier(ctx),
    checkZdr(ctx),
    checkBudget(ctx),
    checkFailover(ctx),
    checkWebhook(ctx),
    checkCoverage(ctx),
    checkSecrets(ctx),
    checkResilience(ctx),
  ];
  const counts = { pass: 0, warn: 0, fail: 0 };
  for (const c of checks) counts[c.status.toLowerCase()] += 1;
  const score = checks.reduce((s, c) => s + c.points, 0);
  const grade = gradeForScore(score);
  const status = counts.fail ? 'FAIL' : counts.warn ? 'WARN' : 'PASS';

  return deepScrub({
    format: AUDIT_FORMAT,
    schemaVersion: 1,
    appVersion: String(appVersion || ''),
    generatedAt: new Date(nowMs).toISOString(),
    days,
    since: new Date(since).toISOString(),
    until: new Date(nowMs).toISOString(),
    truncated: Boolean(truncated),
    score,
    maxScore: checks.length * AUDIT_POINTS.PASS,
    grade,
    status,
    counts,
    summary: `Posture ${grade} (${score}/100): ${counts.pass} pass, ${counts.warn} warn, ${counts.fail} fail.`,
    thresholds: { ...AUDIT_THRESHOLDS },
    telemetry: ctx.telemetry,
    checks,
  });
}

/**
 * Build the posture audit from a live hub (read-only; never touches the network).
 * Options: { days } (validated; 400 on bad input), plus runtime context { passwordEnabled, host, appVersion }.
 */
export function buildPostureAudit(hub, { passwordEnabled = false, host = '127.0.0.1', appVersion = '', ...options } = {}) {
  const opts = normalizeAuditOptions(options);
  if (!hub || typeof hub.getLedgerCompareRows !== 'function') throw new Error('buildPostureAudit requires an AgentRelay hub');
  const data = hub.getLedgerCompareRows({ days: opts.days, limit: AUDIT_MAX_ROWS });
  const webhook = typeof hub.getAlertWebhookSettings === 'function' ? hub.getAlertWebhookSettings() : {};
  return computePostureAudit({
    ...opts,
    nowMs: data.nowMs,
    rows: data.rows,
    truncated: data.truncated,
    appVersion,
    server: { passwordEnabled: Boolean(passwordEnabled), host },
    privacy: hub.getPrivacyPolicy(),
    budget: hub.getBudget(),
    agents: hub.listAgents(),
    workspacePolicies: hub.listWorkspacePolicies(),
    // Raw URL stays inside this module: only maskWebhookUrl() output reaches the report.
    alertWebhook: { enabled: webhook.enabled === true, url: typeof webhook.url === 'string' ? webhook.url : '' },
  });
}

/* ------------------------------------------------------------------------- */
/* Renderers                                                                  */
/* ------------------------------------------------------------------------- */

/** Markdown cell / inline text: flatten whitespace, escape Markdown + HTML-significant characters. */
const md = (s) => String(s ?? '').replace(/[\r\n\t]+/g, ' ').replace(/([\\|`*_[\]<>])/g, '\\$1');

/** Markdown posture report. */
export function formatAuditMarkdown(audit) {
  const a = audit || computePostureAudit();
  const t = a.telemetry;
  const lines = [
    '# AgentRelay Security & Policy Posture Audit',
    '',
    `- **Grade:** ${a.grade} · **Score:** ${a.score}/${a.maxScore} · **Status:** ${a.status}`,
    `- **Checks:** ${a.counts.pass} PASS · ${a.counts.warn} WARN · ${a.counts.fail} FAIL`,
    `- **Telemetry window:** last ${a.days} day(s) (${String(a.since).slice(0, 10)} → ${String(a.until).slice(0, 10)}) · ${t.requests} request(s) · ${t.errorRatePct.toFixed(2)}% errors · ${t.fallbackRatePct.toFixed(2)}% fallbacks · ${t.localSharePct.toFixed(2)}% local`,
    '',
    '## Checks',
    '',
    '| # | Check | Status | Points | Detail |',
    '| ---: | --- | --- | ---: | --- |',
  ];
  for (const c of a.checks) lines.push(`| ${c.number} | ${md(c.title)} | ${c.status} | ${c.points}/${c.maxPoints} | ${md(c.detail)} |`);
  lines.push('', '## Remediation', '');
  const todo = a.checks.filter((c) => c.status !== 'PASS');
  if (!todo.length) lines.push('_All checks pass. No action needed._');
  for (const c of todo) lines.push(`- **${c.status} · ${md(c.title)}:** ${md(c.remediation)}`);
  lines.push('', '_Read-only audit: no network calls were made and secret values are never printed._');
  if (a.truncated) lines.push('', `_Only the newest ${AUDIT_MAX_ROWS} ledger rows were analysed._`);
  return `${lines.join('\n')}\n`;
}

/** Structured JSON rendering (pretty-printed, trailing newline). */
export function formatAuditJson(audit) {
  return `${JSON.stringify(audit, null, 2)}\n`;
}

export const AUDIT_CSV_COLUMNS = Object.freeze(['section', 'number', 'id', 'title', 'status', 'points', 'max_points', 'detail', 'remediation']);

/**
 * Formula-safe RFC 4180 CSV: one `summary` row then one `check` row per rubric check.
 * Text cells are neutralized by src/csv.mjs; numbers stay bare.
 */
export function formatAuditCsv(audit) {
  const a = audit || computePostureAudit();
  const rows = [
    ['summary', '', 'posture', `grade ${a.grade}`, a.status, a.score, a.maxScore, a.summary, `${a.counts.pass} pass / ${a.counts.warn} warn / ${a.counts.fail} fail`],
    ...a.checks.map((c) => ['check', c.number, c.id, c.title, c.status, c.points, c.maxPoints, c.detail, c.remediation]),
  ];
  return toCsv(AUDIT_CSV_COLUMNS, rows);
}
