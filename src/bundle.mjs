/**
 * v2.0.0 — Secret-safe policy bundle export & structural diff (zero external dependencies, zero network calls).
 *
 * `exportBundle(hub, { appVersion })` captures the routing *policy* of an AgentRelay hub as a deterministic, versioned
 * JSON document:
 *
 *   {
 *     format: 'agentrelay-policy-bundle', schemaVersion: '2.0', appVersion, secretFree: true, redactions,
 *     stats: { workspaceCount, tierCount, agentCount, webhookCount },
 *     payload: { privacy, budget, routingRules, coldStart, workspacePolicies, tiers, webhooks },
 *     checksum: { algorithm: 'sha256', value }      // SHA-256 over canonicalJson(payload)
 *   }
 *
 * Determinism: there is no timestamp anywhere in the bundle, object keys are sorted recursively and every list is
 * sorted by its natural key, so the same configuration always produces byte-identical output (and checksum).
 *
 * Secrets: the bundle is built from read-only getters and never contains
 *   - the dashboard password (it never reaches the hub) or provider API keys (environment only),
 *   - webhook URLs (only scheme + host + a host class: the path, query, user-info and fragment are dropped),
 *   - AI endpoint URLs (only scheme + host), workspace notes, AI names / tasks / capabilities,
 *   - any API-key / bearer-token shaped substring (redacted to [REDACTED]) or secret-named key (dropped).
 * A final scan asserts no secret material survived; if anything did, export throws instead of leaking it.
 *
 * `diffBundles(current, candidate)` produces a deterministic structural diff (`added`, `removed`, `changed` leaf
 * paths) plus an impact summary: `breakingChanges`, `costRiskFlags` (raised caps, disabled local Tier 1 offload, ...)
 * and `securityRiskFlags` (weakened ZDR, private / plaintext webhook hosts, tampered checksums, secret material).
 * Every value in the diff is scrubbed again, so a candidate that smuggles a key in never echoes it.
 */
import crypto from 'node:crypto';
import { INTERNAL_SUFFIXES, detectSecretKind, isLoopbackHost, privateAddressReason, scrubSecrets } from './audit.mjs';
import { isSecretKey, sanitizeUrl } from './hub.mjs';
import { canonicalJson, stripSecrets } from './snapshot.mjs';
import { TIER_LABELS } from './router.mjs';

export const BUNDLE_FORMAT = 'agentrelay-policy-bundle';
export const BUNDLE_DIFF_FORMAT = 'agentrelay-policy-bundle-diff';
export const BUNDLE_SCHEMA_VERSION = '2.0';
export const BUNDLE_CHECKSUM_ALGORITHM = 'sha256';
export const MAX_BUNDLE_BYTES = 1024 * 1024;
export const BUNDLE_QUERY_PARAMS = Object.freeze(['download']);
export const BUNDLE_PAYLOAD_KEYS = Object.freeze(['privacy', 'budget', 'routingRules', 'coldStart', 'workspacePolicies', 'tiers', 'webhooks']);
export const BUNDLE_TIERS = Object.freeze(['local', 'overflow', 'cloud']);
export const HOST_CLASSES = Object.freeze(['none', 'public', 'loopback', 'private', 'link-local', 'internal', 'invalid']);

const TIER_NUMBERS = Object.freeze({ local: 1, overflow: 2, cloud: 3 });
const TIER_ROLES = Object.freeze({
  local: 'Free local AI: routine summaries, drafts, parsing (tried first).',
  overflow: 'Low-cost overflow: large documents and deep reviews (ZDR guarded).',
  cloud: 'Primary cloud AI: interactive coding and tool-driven work.',
});
const KEY_FIELDS = Object.freeze(['workspace', 'tier', 'id', 'kind']);
const SAFE_SEGMENT_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;
const MAX_FLAGS = 500;
const MAX_CHANGES = 5000;

const isObj = (v) => Boolean(v) && typeof v === 'object' && !Array.isArray(v);
const cmpStr = (a, b) => (a < b ? -1 : a > b ? 1 : 0);
const num = (v) => (typeof v === 'number' && Number.isFinite(v) ? v : null);
const badInput = (message) => Object.assign(new Error(message), { statusCode: 400 });

/* ------------------------------------------------------------------------- */
/* Scrubbing helpers                                                          */
/* ------------------------------------------------------------------------- */

/** Recursively scrub string values AND object keys of API-key / bearer-token shaped substrings. */
function deepScrub(value, counter = { count: 0 }) {
  if (typeof value === 'string') {
    const out = scrubSecrets(value);
    if (out !== value) counter.count += 1;
    return out;
  }
  if (Array.isArray(value)) return value.map((v) => deepScrub(v, counter));
  if (isObj(value)) {
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      const key = scrubSecrets(k);
      if (key !== k) counter.count += 1;
      out[key] = deepScrub(v, counter);
    }
    return out;
  }
  return value;
}

/** Every path whose key or string value still looks like secret material (never returns the value itself). */
function secretMaterialPaths(value, path = '') {
  const found = new Set();
  const walk = (v, p) => {
    if (typeof v === 'string') {
      if (detectSecretKind(v)) found.add(p);
      else if (/^https?:\/\//i.test(v.trim())) {
        const counter = { count: 0 };
        sanitizeUrl(v, counter);
        if (counter.count) found.add(p);
      }
    } else if (Array.isArray(v)) {
      v.forEach((x, i) => walk(x, `${p}[${i}]`));
    } else if (isObj(v)) {
      const idKeyed = /(^|\.)agentOverrides$/.test(p);
      for (const [k, x] of Object.entries(v)) {
        const here = p ? `${p}.${k}` : k;
        const filled = x !== null && x !== undefined && x !== '' && x !== false;
        if (detectSecretKind(k) || (!idKeyed && filled && isSecretKey(k))) found.add(here);
        else walk(x, here);
      }
    }
  };
  walk(value, path);
  return [...found].map((p) => scrubSecrets(p)).sort(cmpStr);
}

/** Classify a host name / IP literal (no DNS). */
export function classifyHost(hostname) {
  const h = String(hostname ?? '').trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (!h) return 'none';
  if (isLoopbackHost(h) || /^127\./.test(h) || h === '0.0.0.0' || h === '::') return 'loopback';
  if (/^169\.254\./.test(h) || /^fe[89ab][0-9a-f]:/.test(h) || h === 'metadata' || h.startsWith('metadata.')) return 'link-local';
  if (privateAddressReason(h)) return 'private';
  if (INTERNAL_SUFFIXES.some((s) => h.endsWith(s)) || !h.includes('.')) return 'internal';
  return 'public';
}

/** scheme + host (+ host class) of a URL; path, query, user-info and fragment are dropped. */
function maskedEndpoint(raw) {
  const str = typeof raw === 'string' ? raw.trim() : '';
  if (!str) return { scheme: '', host: '', hostClass: 'none' };
  try {
    const u = new URL(str);
    return { scheme: u.protocol.replace(/:$/, ''), host: scrubSecrets(u.host), hostClass: classifyHost(u.hostname) };
  } catch {
    return { scheme: '', host: '', hostClass: 'invalid' };
  }
}

/* ------------------------------------------------------------------------- */
/* Export                                                                     */
/* ------------------------------------------------------------------------- */

/** SHA-256 hex over the canonical JSON of a bundle payload. */
export function computeBundleChecksum(payload) {
  return crypto.createHash(BUNDLE_CHECKSUM_ALGORITHM).update(canonicalJson(isObj(payload) ? payload : {}), 'utf8').digest('hex');
}

function tierOf(agent) {
  const t = String(agent?.tier ?? agent?.routingTier ?? '').toLowerCase();
  return BUNDLE_TIERS.includes(t) ? t : 'cloud';
}

/**
 * Pure bundle builder from plain configuration data:
 *   { privacy, budget, routingRules, coldStart, workspacePolicies, agents, alertWebhook: { enabled, url, events, cooldownMinutes } }
 */
export function buildBundle({
  privacy = {},
  budget = {},
  routingRules = {},
  coldStart = null,
  workspacePolicies = [],
  agents = [],
  alertWebhook = null,
  appVersion = '',
} = {}) {
  const counter = { count: 0 };
  const priv = isObj(privacy) ? privacy : {};
  const zdrTiers = [...new Set((Array.isArray(priv.zdrTiers) ? priv.zdrTiers : []).map(String))].sort(cmpStr);
  const overrides = isObj(priv.agentOverrides) ? priv.agentOverrides : {};

  const policies = (Array.isArray(workspacePolicies) ? workspacePolicies : [])
    .filter(isObj)
    .map((p) => ({
      workspace: String(p.workspace ?? ''),
      preferLocal: p.preferLocal === true,
      requireZdr: p.requireZdr !== false,
      monthlyCapUsd: num(p.monthlyCapUsd),
      // Free-text notes are deliberately never exported (they are the most likely place for a pasted key).
    }))
    .sort((a, b) => cmpStr(a.workspace, b.workspace));

  const agentList = (Array.isArray(agents) ? agents : []).filter(isObj);
  const tiers = BUNDLE_TIERS.map((tier) => ({
    tier,
    tierNumber: TIER_NUMBERS[tier],
    label: TIER_LABELS[tier],
    role: TIER_ROLES[tier],
    zdrMarked: zdrTiers.includes(tier),
    agents: agentList
      .filter((a) => tierOf(a) === tier)
      .map((a) => {
        const ep = maskedEndpoint(a.endpointUrl);
        return {
          id: String(a.id ?? ''),
          provider: String(a.provider ?? ''),
          modelId: String(a.modelId ?? ''),
          endpointScheme: ep.scheme,
          endpointHost: ep.host,
          endpointHostClass: ep.hostClass,
          inputCostPerM: num(a.inputCostPerM),
          outputCostPerM: num(a.outputCostPerM),
          zdrOverride: typeof overrides[a.id] === 'boolean' ? overrides[a.id] : null,
        };
      })
      .sort((x, y) => cmpStr(x.id, y.id)),
  }));

  const webhooks = [];
  if (isObj(alertWebhook) && typeof alertWebhook.url === 'string' && alertWebhook.url.trim()) {
    // Raw URL stays inside this function: only scheme + host + class reach the bundle.
    const ep = maskedEndpoint(alertWebhook.url);
    webhooks.push({
      kind: 'budget-alert',
      enabled: alertWebhook.enabled === true,
      events: [...new Set((Array.isArray(alertWebhook.events) ? alertWebhook.events : []).map(String))].sort(cmpStr),
      cooldownMinutes: num(alertWebhook.cooldownMinutes),
      scheme: ep.scheme,
      host: ep.host,
      hostClass: ep.hostClass,
    });
  }

  const rawPayload = {
    privacy: {
      denyDataCollection: priv.denyDataCollection !== false,
      zdrTiers,
      agentOverrides: Object.fromEntries(
        Object.entries(overrides).filter(([, v]) => typeof v === 'boolean').sort(([a], [b]) => cmpStr(a, b))
      ),
    },
    budget: isObj(budget) ? { ...budget } : {},
    routingRules: isObj(routingRules) ? { ...routingRules } : {},
    coldStart: isObj(coldStart) ? { ...coldStart } : null,
    workspacePolicies: policies,
    tiers,
    webhooks,
  };

  // Belt and braces: drop secret-named keys, strip credentialed URLs, redact token-shaped strings and keys.
  const stripped = stripSecrets(rawPayload, counter, 'config');
  const scrubbed = deepScrub(stripped, counter);
  const payload = JSON.parse(canonicalJson(scrubbed)); // sorted keys → byte-stable output
  const leaks = secretMaterialPaths(payload);
  if (leaks.length) throw new Error(`policy bundle export aborted: secret material remained at ${leaks.length} path(s)`);

  return {
    format: BUNDLE_FORMAT,
    schemaVersion: BUNDLE_SCHEMA_VERSION,
    appVersion: scrubSecrets(String(appVersion || '')),
    secretFree: true,
    redactions: counter.count,
    stats: {
      workspaceCount: payload.workspacePolicies.length,
      tierCount: payload.tiers.length,
      agentCount: payload.tiers.reduce((n, t) => n + t.agents.length, 0),
      webhookCount: payload.webhooks.length,
    },
    payload,
    checksum: { algorithm: BUNDLE_CHECKSUM_ALGORITHM, value: computeBundleChecksum(payload) },
  };
}

/** Export the live hub's policy bundle (read-only getters only; no network, no writes). */
export function exportBundle(hub, { appVersion = '' } = {}) {
  if (!hub || typeof hub.getPrivacyPolicy !== 'function' || typeof hub.listWorkspacePolicies !== 'function') {
    throw new Error('exportBundle requires an AgentRelay hub');
  }
  const webhook = typeof hub.getAlertWebhookSettings === 'function' ? hub.getAlertWebhookSettings() : null;
  return buildBundle({
    appVersion,
    privacy: hub.getPrivacyPolicy(),
    budget: hub.getBudget(),
    routingRules: hub.getRoutingRules(),
    coldStart: typeof hub.getColdStartPolicy === 'function' ? hub.getColdStartPolicy() : null,
    workspacePolicies: hub.listWorkspacePolicies(),
    agents: hub.listAgents(),
    alertWebhook: webhook,
  });
}

/** Validate a raw query string for GET /api/bundle: only `download` (0 | 1 | true | false), at most once. */
export function parseBundleQuery(searchParams) {
  let download = false;
  for (const name of new Set(searchParams.keys())) {
    if (!BUNDLE_QUERY_PARAMS.includes(name)) throw badInput(`unknown query parameter (allowed: ${BUNDLE_QUERY_PARAMS.join(', ')})`);
    if (searchParams.getAll(name).length > 1) throw badInput(`${name} may only be given once`);
    const v = searchParams.get(name);
    if (v === '1' || v === 'true') download = true;
    else if (v === '0' || v === 'false' || v === '') download = false;
    else throw badInput('download must be one of 0, 1, true, false');
  }
  return { download };
}

/* ------------------------------------------------------------------------- */
/* Parsing & verification                                                     */
/* ------------------------------------------------------------------------- */

/** Parse bundle JSON text (size-bounded). Throws a clear Error (never echoing content) on malformed input. */
export function parseBundleText(text, label = 'bundle') {
  const str = String(text ?? '');
  if (Buffer.byteLength(str, 'utf8') > MAX_BUNDLE_BYTES) throw badInput(`${label} is larger than ${MAX_BUNDLE_BYTES} bytes`);
  let parsed;
  try {
    parsed = JSON.parse(str);
  } catch {
    throw badInput(`${label} is not valid JSON`);
  }
  const v = validateBundleShape(parsed);
  if (!v.ok) throw badInput(`${label} is not an AgentRelay policy bundle: ${v.errors.join('; ')}`);
  return parsed;
}

/** Structural validation (format, schema major version, payload, checksum block). */
export function validateBundleShape(bundle) {
  const errors = [];
  if (!isObj(bundle)) return { ok: false, errors: ['expected a JSON object'] };
  if (bundle.format !== BUNDLE_FORMAT) errors.push(`format must be "${BUNDLE_FORMAT}"`);
  if (typeof bundle.schemaVersion !== 'string' || !/^2\.\d+$/.test(bundle.schemaVersion)) errors.push('schemaVersion must be "2.x"');
  if (!isObj(bundle.payload)) errors.push('payload must be an object');
  if (!isObj(bundle.checksum) || typeof bundle.checksum.value !== 'string' || !/^[0-9a-f]{64}$/.test(bundle.checksum.value)) {
    errors.push('checksum.value must be a 64-character SHA-256 hex digest');
  }
  return { ok: errors.length === 0, errors };
}

/** Recompute the checksum and look for secret material. */
export function verifyBundle(bundle) {
  const shape = validateBundleShape(bundle);
  if (!shape.ok) return { ok: false, checksumValid: false, secretPaths: [], errors: shape.errors };
  const expected = computeBundleChecksum(bundle.payload);
  const checksumValid = expected === bundle.checksum.value;
  const secretPaths = secretMaterialPaths(bundle.payload, 'payload');
  return { ok: checksumValid && !secretPaths.length, checksumValid, secretPaths, errors: [] };
}

/* ------------------------------------------------------------------------- */
/* Structural diff                                                            */
/* ------------------------------------------------------------------------- */

const seg = (k) => (SAFE_SEGMENT_RE.test(k) ? `.${k}` : `[${JSON.stringify(k)}]`);
const join = (path, k) => (path ? `${path}${seg(k)}` : SAFE_SEGMENT_RE.test(k) ? k : `[${JSON.stringify(k)}]`);

function keyFieldOf(arr) {
  if (!arr.length || !arr.every(isObj)) return null;
  return KEY_FIELDS.find((f) => arr.every((x) => typeof x[f] === 'string' || typeof x[f] === 'number')) || null;
}

/** Flatten to a Map of leaf path → primitive. Keyed arrays use their natural key; primitive arrays act as sets. */
export function flattenPolicy(value, path = '', out = new Map()) {
  if (Array.isArray(value)) {
    const kf = keyFieldOf(value);
    if (kf) {
      const seen = new Map();
      for (const item of value) {
        const base = String(item[kf]);
        const n = (seen.get(base) || 0) + 1;
        seen.set(base, n);
        flattenPolicy(item, `${path}[${JSON.stringify(n > 1 ? `${base}#${n}` : base)}]`, out);
      }
    } else if (value.every((v) => v === null || typeof v !== 'object')) {
      for (const v of value) out.set(`${path}[${JSON.stringify(v)}]`, true);
    } else {
      value.forEach((v, i) => flattenPolicy(v, `${path}[${i}]`, out));
    }
    return out;
  }
  if (isObj(value)) {
    for (const k of Object.keys(value).sort(cmpStr)) flattenPolicy(value[k], join(path, k), out);
    return out;
  }
  out.set(path, value === undefined ? null : value);
  return out;
}

const byKey = (arr, field) => new Map((Array.isArray(arr) ? arr : []).filter(isObj).map((x) => [String(x[field]), x]));
const capOf = (v) => (typeof v === 'number' && Number.isFinite(v) ? v : null);

function flag(list, code, path, message, from, to) {
  if (list.length >= MAX_FLAGS) return;
  list.push({ code, path, message, from: from === undefined ? null : from, to: to === undefined ? null : to });
}

function analyseImpact(cur, cand, meta) {
  const breaking = [];
  const cost = [];
  const security = [];
  const P = (b) => (isObj(b?.payload) ? b.payload : {});
  const a = P(cur);
  const b = P(cand);

  /* ---- breaking ---- */
  if (cur.schemaVersion !== cand.schemaVersion) {
    flag(breaking, 'schema_version_changed', 'schemaVersion', 'Bundle schema version changed.', cur.schemaVersion, cand.schemaVersion);
  }
  const wa = byKey(a.workspacePolicies, 'workspace');
  const wb = byKey(b.workspacePolicies, 'workspace');
  for (const ws of [...wa.keys()].sort(cmpStr)) {
    if (!wb.has(ws)) flag(breaking, 'workspace_policy_removed', `workspacePolicies[${JSON.stringify(ws)}]`, `Workspace policy "${ws}" is removed: it falls back to global defaults.`, true, null);
  }
  const ta = byKey(a.tiers, 'tier');
  const tb = byKey(b.tiers, 'tier');
  for (const t of BUNDLE_TIERS) {
    if (ta.has(t) && !tb.has(t)) flag(breaking, 'tier_removed', `tiers[${JSON.stringify(t)}]`, `Tier definition "${t}" is removed.`, true, null);
    const agA = byKey(ta.get(t)?.agents, 'id');
    const agB = byKey(tb.get(t)?.agents, 'id');
    for (const id of [...agA.keys()].sort(cmpStr)) {
      if (!agB.has(id)) flag(breaking, 'agent_removed', `tiers[${JSON.stringify(t)}].agents[${JSON.stringify(id)}]`, `AI "${id}" is removed from ${TIER_LABELS[t] || t}.`, true, null);
    }
  }
  const hooksA = byKey(a.webhooks, 'kind');
  const hooksB = byKey(b.webhooks, 'kind');
  for (const k of [...hooksA.keys()].sort(cmpStr)) {
    if (!hooksB.has(k)) flag(breaking, 'webhook_removed', `webhooks[${JSON.stringify(k)}]`, `Webhook "${k}" is removed: budget alerts stop.`, true, null);
  }
  const cptA = a.routingRules?.charsPerToken;
  const cptB = b.routingRules?.charsPerToken;
  if (cptA !== undefined && cptA !== cptB) {
    flag(breaking, 'chars_per_token_changed', 'routingRules.charsPerToken', 'Token estimation ratio changed: every cost estimate shifts.', cptA, cptB ?? null);
  }

  /* ---- cost ---- */
  for (const key of ['dailyCapUsd', 'monthlyCapUsd']) {
    const x = capOf(a.budget?.[key]);
    const y = capOf(b.budget?.[key]);
    if (x !== null && y !== null && y > x) flag(cost, 'budget_cap_raised', `budget.${key}`, `Tier 2 ${key === 'dailyCapUsd' ? 'daily' : 'monthly'} cap raised.`, x, y);
    else if (x !== null && x > 0 && (y === null || y <= 0)) flag(cost, 'budget_cap_removed', `budget.${key}`, `Tier 2 ${key === 'dailyCapUsd' ? 'daily' : 'monthly'} cap removed.`, x, y);
  }
  {
    const x = capOf(a.budget?.alertThresholdPct);
    const y = capOf(b.budget?.alertThresholdPct);
    if (x !== null && y !== null && y > x) flag(cost, 'alert_threshold_raised', 'budget.alertThresholdPct', 'Budget alert fires later (threshold raised).', x, y);
  }
  if (a.budget?.autoDowngradeToLocal === true && b.budget?.autoDowngradeToLocal !== true) {
    flag(cost, 'auto_downgrade_disabled', 'budget.autoDowngradeToLocal', 'Auto-downgrade to free local Tier 1 at the cap is disabled.', true, b.budget?.autoDowngradeToLocal ?? null);
  }
  {
    const x = capOf(a.routingRules?.longContextChars);
    const y = capOf(b.routingRules?.longContextChars);
    if (x !== null && y !== null && y < x) flag(cost, 'long_context_threshold_lowered', 'routingRules.longContextChars', 'More prompts leave free local Tier 1 for paid Tier 2 (long-context threshold lowered).', x, y);
  }
  for (const ws of [...wb.keys()].sort(cmpStr)) {
    const p = `workspacePolicies[${JSON.stringify(ws)}]`;
    const before = wa.get(ws);
    const after = wb.get(ws);
    if (!before) continue;
    const x = capOf(before.monthlyCapUsd);
    const y = capOf(after.monthlyCapUsd);
    if (x !== null && y === null) flag(cost, 'workspace_cap_removed', `${p}.monthlyCapUsd`, `Workspace "${ws}" monthly cap removed.`, x, null);
    else if (x !== null && y > x) flag(cost, 'workspace_cap_raised', `${p}.monthlyCapUsd`, `Workspace "${ws}" monthly cap raised.`, x, y);
    if (before.preferLocal === true && after.preferLocal !== true) {
      flag(cost, 'workspace_local_offload_disabled', `${p}.preferLocal`, `Workspace "${ws}" no longer prefers free local Tier 1.`, true, after.preferLocal ?? null);
    }
  }
  {
    const x = Array.isArray(ta.get('local')?.agents) ? ta.get('local').agents.length : 0;
    const y = Array.isArray(tb.get('local')?.agents) ? tb.get('local').agents.length : 0;
    if (x > 0 && y === 0) flag(cost, 'local_tier1_disabled', 'tiers["local"].agents', 'No free local Tier 1 AI remains: routine work pays for Tier 2 / Tier 3.', x, y);
  }

  /* ---- security ---- */
  if (a.privacy?.denyDataCollection !== false && b.privacy?.denyDataCollection === false) {
    flag(security, 'zdr_disabled', 'privacy.denyDataCollection', 'Global Zero Data Retention guard turned OFF (provider.data_collection may become "allow").', true, false);
  }
  {
    const za = new Set((Array.isArray(a.privacy?.zdrTiers) ? a.privacy.zdrTiers : []).map(String));
    const zb = new Set((Array.isArray(b.privacy?.zdrTiers) ? b.privacy.zdrTiers : []).map(String));
    for (const t of [...za].sort(cmpStr)) {
      if (!zb.has(t)) flag(security, 'zdr_tier_removed', `privacy.zdrTiers[${JSON.stringify(t)}]`, `Tier "${t}" is no longer ZDR-marked.`, true, null);
    }
  }
  {
    const oa = isObj(a.privacy?.agentOverrides) ? a.privacy.agentOverrides : {};
    const ob = isObj(b.privacy?.agentOverrides) ? b.privacy.agentOverrides : {};
    for (const id of Object.keys(ob).sort(cmpStr)) {
      if (ob[id] === false && oa[id] !== false) flag(security, 'zdr_agent_allow_override', `privacy.agentOverrides${seg(id)}`, `AI "${id}" overrides ZDR to "allow".`, oa[id] ?? null, false);
    }
  }
  for (const ws of [...wb.keys()].sort(cmpStr)) {
    const before = wa.get(ws);
    const after = wb.get(ws);
    if (after.requireZdr === false && (!before || before.requireZdr !== false)) {
      flag(security, 'workspace_zdr_relaxed', `workspacePolicies[${JSON.stringify(ws)}].requireZdr`,
        before ? `Workspace "${ws}" no longer requires ZDR.` : `New workspace "${ws}" does not require ZDR.`, before ? (before.requireZdr ?? true) : null, false);
    }
  }
  for (const k of [...hooksB.keys()].sort(cmpStr)) {
    const before = hooksA.get(k);
    const after = hooksB.get(k);
    const p = `webhooks[${JSON.stringify(k)}]`;
    const moved = !before || before.host !== after.host || before.hostClass !== after.hostClass || before.scheme !== after.scheme;
    if (!moved) continue;
    if (['private', 'loopback', 'link-local', 'internal', 'invalid'].includes(after.hostClass)) {
      flag(security, 'webhook_private_host', `${p}.host`, `Webhook "${k}" ${before ? 'now targets' : 'added on'} a ${after.hostClass} host (SSRF risk).`, before ? before.host : null, after.host ?? null);
    }
    if (after.scheme === 'http' && after.hostClass !== 'loopback') {
      flag(security, 'webhook_plaintext_http', `${p}.scheme`, `Webhook "${k}" uses plaintext http:// off-loopback.`, before ? before.scheme : null, 'http');
    }
  }
  {
    const agA = byKey(ta.get('local')?.agents, 'id');
    for (const ag of (Array.isArray(tb.get('local')?.agents) ? tb.get('local').agents : []).filter(isObj)) {
      const before = agA.get(String(ag.id));
      if (ag.endpointHostClass === 'public' && (!before || before.endpointHost !== ag.endpointHost)) {
        flag(security, 'local_endpoint_public_host', `tiers["local"].agents[${JSON.stringify(String(ag.id))}].endpointHost`,
          `"Local" AI "${ag.id}" points at a public host: routine prompts would leave the machine / LAN.`, before ? before.endpointHost : null, ag.endpointHost);
      }
    }
  }
  if (!meta.candidate.checksumValid) {
    flag(security, 'checksum_mismatch', 'checksum.value', 'Candidate bundle checksum does not match its payload (edited or tampered).', null, null);
  }
  if (!meta.current.checksumValid) {
    flag(security, 'current_checksum_mismatch', 'checksum.value', 'Current bundle checksum does not match its payload (edited or tampered).', null, null);
  }
  if (meta.candidate.secretPaths.length) {
    flag(security, 'secret_material', meta.candidate.secretPaths[0], `Candidate bundle carries secret-shaped material at ${meta.candidate.secretPaths.length} path(s) (values withheld).`, null, null);
  }
  return { breakingChanges: breaking, costRiskFlags: cost, securityRiskFlags: security };
}

/**
 * Deterministic structural diff of two policy bundles. Throws an Error (statusCode 400) when either input is not
 * a policy bundle. Values in the output are scrubbed; secret material in the candidate is reported by path only.
 */
export function diffBundles(currentBundle, candidateBundle) {
  for (const [label, b] of [['current bundle', currentBundle], ['candidate bundle', candidateBundle]]) {
    const v = validateBundleShape(b);
    if (!v.ok) throw badInput(`${label} is not an AgentRelay policy bundle: ${v.errors.join('; ')}`);
  }
  const vc = verifyBundle(currentBundle);
  const vn = verifyBundle(candidateBundle);
  const fa = flattenPolicy(currentBundle.payload);
  const fb = flattenPolicy(candidateBundle.payload);
  const added = [];
  const removed = [];
  const changed = [];
  for (const p of [...new Set([...fa.keys(), ...fb.keys()])].sort(cmpStr)) {
    const inA = fa.has(p);
    const inB = fb.has(p);
    if (inA && !inB) removed.push({ path: p, from: fa.get(p) });
    else if (!inA && inB) added.push({ path: p, to: fb.get(p) });
    else if (canonicalJson(fa.get(p)) !== canonicalJson(fb.get(p))) changed.push({ path: p, from: fa.get(p), to: fb.get(p) });
  }
  const impact = analyseImpact(currentBundle, candidateBundle, {
    current: vc,
    candidate: vn,
  });
  const truncated = added.length + removed.length + changed.length > MAX_CHANGES;
  const identical = !added.length && !removed.length && !changed.length && currentBundle.checksum.value === candidateBundle.checksum.value;
  const out = {
    format: BUNDLE_DIFF_FORMAT,
    schemaVersion: BUNDLE_SCHEMA_VERSION,
    current: { checksum: currentBundle.checksum.value, checksumValid: vc.checksumValid, schemaVersion: currentBundle.schemaVersion, appVersion: String(currentBundle.appVersion ?? '') },
    candidate: { checksum: candidateBundle.checksum.value, checksumValid: vn.checksumValid, schemaVersion: candidateBundle.schemaVersion, appVersion: String(candidateBundle.appVersion ?? ''), secretPathCount: vn.secretPaths.length },
    identical,
    truncated,
    summary: {
      added: added.length,
      removed: removed.length,
      changed: changed.length,
      breakingChanges: impact.breakingChanges.length,
      costRiskFlags: impact.costRiskFlags.length,
      securityRiskFlags: impact.securityRiskFlags.length,
      verdict: impact.securityRiskFlags.length ? 'SECURITY_RISK' : impact.breakingChanges.length || impact.costRiskFlags.length ? 'REVIEW' : identical ? 'IDENTICAL' : 'SAFE',
    },
    added: added.slice(0, MAX_CHANGES),
    removed: removed.slice(0, MAX_CHANGES),
    changed: changed.slice(0, MAX_CHANGES),
    ...impact,
  };
  // Secret-shaped strings anywhere in the candidate (values, keys, paths) are redacted before they can be echoed.
  return deepScrub(out);
}

/* ------------------------------------------------------------------------- */
/* Renderers                                                                  */
/* ------------------------------------------------------------------------- */

/** Markdown cell / inline text: flatten whitespace, escape Markdown + HTML-significant characters. */
const md = (s) => String(s ?? '').replace(/[\r\n\t]+/g, ' ').replace(/([\\|`*_[\]<>])/g, '\\$1');
const mdVal = (v) => {
  const s = v === null || v === undefined ? '–' : typeof v === 'string' ? v : JSON.stringify(v);
  return md(s.length > 160 ? `${s.slice(0, 157)}...` : s);
};
const money = (v) => (typeof v === 'number' && Number.isFinite(v) ? `$${v.toFixed(2)}` : 'none');

export function formatBundleJson(bundle) {
  return `${JSON.stringify(bundle, null, 2)}\n`;
}

export function formatBundleMarkdown(bundle) {
  const p = bundle.payload || {};
  const s = bundle.stats || {};
  const lines = [
    '# AgentRelay Policy Bundle',
    '',
    `- **Schema:** ${md(bundle.schemaVersion)} · **App:** v${md(bundle.appVersion)} · **Secret-free:** ${bundle.secretFree ? 'yes' : 'no'} (${Number(bundle.redactions) || 0} redaction(s))`,
    `- **SHA-256:** \`${String(bundle.checksum?.value || '').replace(/[^0-9a-f]/g, '')}\``,
    `- **Contents:** ${s.workspaceCount} workspace polic${s.workspaceCount === 1 ? 'y' : 'ies'} · ${s.tierCount} tiers · ${s.agentCount} AI(s) · ${s.webhookCount} webhook(s)`,
    '',
    '## Privacy / ZDR',
    '',
    `- Global guard: ${p.privacy?.denyDataCollection === false ? 'OFF' : 'ON (provider.data\\_collection: "deny")'}`,
    `- ZDR-marked tiers: ${(p.privacy?.zdrTiers || []).map(md).join(', ') || 'none'}`,
    `- Per-AI overrides: ${Object.entries(p.privacy?.agentOverrides || {}).map(([k, v]) => `${md(k)} → ${v ? 'deny' : 'allow'}`).join(', ') || 'none'}`,
    '',
    '## Budget guardrails',
    '',
    `- Daily cap ${money(p.budget?.dailyCapUsd)} · monthly cap ${money(p.budget?.monthlyCapUsd)} · alert at ${md(p.budget?.alertThresholdPct ?? 'n/a')}% · auto-downgrade ${p.budget?.autoDowngradeToLocal ? 'ON' : 'OFF'}`,
    '',
    '## Routing rules',
    '',
    ...Object.entries(p.routingRules || {}).map(([k, v]) => `- ${md(k)}: ${mdVal(v)}`),
    '',
    '## Tiers',
    '',
    '| Tier | Label | ZDR | AIs |',
    '| ---: | --- | --- | --- |',
    ...(p.tiers || []).map((t) => `| ${t.tierNumber} | ${md(t.label)} | ${t.zdrMarked ? 'yes' : 'no'} | ${(t.agents || []).map((a) => `${md(a.id)} (${md(a.provider || '–')}${a.modelId ? ` / ${md(a.modelId)}` : ''}${a.endpointHost ? ` @ ${md(a.endpointHost)}` : ''})`).join('; ') || '–'} |`),
    '',
    '## Workspace policies',
    '',
  ];
  if (!(p.workspacePolicies || []).length) lines.push('_No explicit workspace policies: global defaults apply._');
  else {
    lines.push('| Workspace | Prefer local | Require ZDR | Monthly cap |', '| --- | --- | --- | ---: |');
    for (const w of p.workspacePolicies) lines.push(`| ${md(w.workspace)} | ${w.preferLocal ? 'yes' : 'no'} | ${w.requireZdr ? 'yes' : 'no'} | ${money(w.monthlyCapUsd)} |`);
  }
  lines.push('', '## Webhooks', '');
  if (!(p.webhooks || []).length) lines.push('_No webhook configured._');
  for (const h of p.webhooks || []) {
    lines.push(`- ${md(h.kind)}: ${h.enabled ? 'enabled' : 'disabled'} · ${md(h.scheme)} host ${md(h.host)} (${md(h.hostClass)}) · events ${(h.events || []).map(md).join(', ')} · cooldown ${mdVal(h.cooldownMinutes)} min`);
  }
  lines.push('', '_Secret-safe: webhook / endpoint paths, queries and credentials, workspace notes, API keys and passwords are never exported._');
  return `${lines.join('\n')}\n`;
}

export function formatDiffJson(diff) {
  return `${JSON.stringify(diff, null, 2)}\n`;
}

export function formatDiffMarkdown(diff) {
  const s = diff.summary || {};
  const lines = [
    '# AgentRelay Policy Bundle Diff',
    '',
    `- **Verdict:** ${md(s.verdict)} · ${s.added} added · ${s.removed} removed · ${s.changed} changed`,
    `- **Impact:** ${s.breakingChanges} breaking · ${s.costRiskFlags} cost risk · ${s.securityRiskFlags} security risk`,
    `- **Current:** \`${md(diff.current?.checksum).slice(0, 64)}\` (${diff.current?.checksumValid ? 'checksum OK' : 'CHECKSUM MISMATCH'})`,
    `- **Candidate:** \`${md(diff.candidate?.checksum).slice(0, 64)}\` (${diff.candidate?.checksumValid ? 'checksum OK' : 'CHECKSUM MISMATCH'})`,
    '',
  ];
  for (const [title, list] of [['Security risk flags', diff.securityRiskFlags], ['Cost risk flags', diff.costRiskFlags], ['Breaking changes', diff.breakingChanges]]) {
    lines.push(`## ${title}`, '');
    if (!list?.length) lines.push('_None._');
    for (const f of list || []) lines.push(`- **${md(f.code)}** \`${md(f.path)}\` — ${md(f.message)}${f.from !== null || f.to !== null ? ` (${mdVal(f.from)} → ${mdVal(f.to)})` : ''}`);
    lines.push('');
  }
  lines.push('## Changes', '');
  const rows = [
    ...(diff.added || []).map((c) => ['added', c.path, null, c.to]),
    ...(diff.removed || []).map((c) => ['removed', c.path, c.from, null]),
    ...(diff.changed || []).map((c) => ['changed', c.path, c.from, c.to]),
  ].sort((x, y) => cmpStr(x[1], y[1]) || cmpStr(x[0], y[0]));
  if (!rows.length) lines.push('_No structural changes._');
  else {
    lines.push('| Change | Path | From | To |', '| --- | --- | --- | --- |');
    for (const [kind, p, from, to] of rows) lines.push(`| ${kind} | ${md(p)} | ${mdVal(from)} | ${mdVal(to)} |`);
  }
  if (diff.truncated) lines.push('', '_Change list truncated._');
  lines.push('', '_Read-only diff: no network calls; secret-shaped values are redacted._');
  return `${lines.join('\n')}\n`;
}
