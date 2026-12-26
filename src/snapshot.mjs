/**
 * v1.0.0 — Checksummed, secret-free AgentRelay configuration snapshots.
 *
 * A snapshot captures only NON-SECRET configuration: the ZDR privacy policy, the
 * local cold-start wake-up policy, Tier 2 budget caps / thresholds / auto-downgrade,
 * routing rules, per-workspace policies, and custom local AI endpoints (each one
 * validated through the SSRF guard `isAllowedLocalUrl()`).
 *
 * Integrity: `integrity.digest` is the SHA-256 (node:crypto) of the canonical JSON
 * (recursively sorted keys, no whitespace) of every other top-level field, so any
 * edit — including a re-ordered or added key — is detected on verify / restore.
 *
 * Secrets: API keys, passwords, bearer tokens and credential-bearing URLs are
 * stripped on export, and a snapshot that contains any is REJECTED on verify /
 * restore (it can never silently re-enter the database).
 *
 * Zero dependencies: node: built-ins and local modules only.
 */

import crypto from 'node:crypto';
import { APP_VERSION, containsSecretValue, isSecretKey, redactSecretValues, sanitizeUrl } from './hub.mjs';
import { DEFAULT_COLD_START_POLICY, DEFAULT_PRIVACY_POLICY, normalizeColdStartPolicy, normalizePrivacyPolicy } from './providers.mjs';
import { isAllowedLocalUrl } from './watchers.mjs';
import { ALERT_EVENTS } from './alerts.mjs';

export const SNAPSHOT_FORMAT = 'agentrelay-config-snapshot';
export const SNAPSHOT_SCHEMA_VERSION = 1;
export const SNAPSHOT_DIGEST_ALGORITHM = 'sha256';
export const MAX_SNAPSHOT_BYTES = 1024 * 1024;
const MAX_LOCAL_ENDPOINTS = 200;

const TOP_LEVEL_KEYS = new Set(['format', 'schemaVersion', 'appVersion', 'createdAt', 'secretFree', 'strippedSecrets', 'warnings', 'config', 'integrity']);
const CONFIG_KEYS = new Set(['privacy', 'coldStart', 'budget', 'routingRules', 'workspacePolicies', 'localEndpoints', 'alertWebhook']);
// v1.1.0 — the alert webhook URL is a secret: snapshots only carry these non-secret fields
const ALERT_WEBHOOK_KEYS = new Set(['enabled', 'events', 'cooldownMinutes', 'urlConfigured']);
const ENDPOINT_KEYS = new Set(['agentId', 'name', 'provider', 'workspace', 'url', 'modelId']);
// Map keys that hold AI ids (not field names) — their keys are checked for secret values only
const ID_KEYED_MAPS = new Set(['config.privacy.agentOverrides']);

function isPlainObject(v) {
  return Boolean(v) && typeof v === 'object' && !Array.isArray(v);
}

/** Deterministic JSON: object keys sorted recursively, arrays in order, no whitespace. */
export function canonicalJson(value) {
  if (value === null) return 'null';
  if (Array.isArray(value)) return `[${value.map((v) => canonicalJson(v === undefined ? null : v)).join(',')}]`;
  if (typeof value === 'object') {
    const keys = Object.keys(value)
      .filter((k) => value[k] !== undefined)
      .sort();
    return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(',')}}`;
  }
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) throw new Error('snapshot contains a non-finite number');
    return JSON.stringify(value);
  }
  if (typeof value === 'string' || typeof value === 'boolean') return JSON.stringify(value);
  throw new Error(`snapshot contains an unsupported ${typeof value} value`);
}

/** SHA-256 hex digest over the canonical JSON of the snapshot minus its `integrity` block. */
export function computeSnapshotDigest(snapshot) {
  const { integrity: _ignored, ...body } = isPlainObject(snapshot) ? snapshot : {};
  return crypto.createHash(SNAPSHOT_DIGEST_ALGORITHM).update(canonicalJson(body), 'utf8').digest('hex');
}

function urlHasCredentials(str) {
  try {
    const u = new URL(str);
    if (u.username || u.password) return true;
    for (const name of u.searchParams.keys()) {
      if (isSecretKey(name) || ['key', 'apikey', 'api_key', 'access_token', 'token', 'auth', 'secret', 'password'].includes(name.toLowerCase())) return true;
    }
  } catch {
    // not a URL
  }
  return false;
}

/**
 * Returns a deep copy with secret keys removed, secret-looking string values redacted
 * and credentials stripped from URLs. `counter.count` is incremented per removal.
 */
export function stripSecrets(value, counter = { count: 0 }, path = '') {
  if (Array.isArray(value)) return value.map((v, i) => stripSecrets(v, counter, `${path}[${i}]`));
  if (isPlainObject(value)) {
    const out = {};
    const idKeyed = ID_KEYED_MAPS.has(path);
    for (const [k, v] of Object.entries(value)) {
      if (idKeyed ? containsSecretValue(k) : isSecretKey(k) || containsSecretValue(k)) {
        counter.count++;
        continue;
      }
      out[k] = stripSecrets(v, counter, path ? `${path}.${k}` : k);
    }
    return out;
  }
  if (typeof value === 'string') {
    let str = value;
    if (/^https?:\/\//i.test(str.trim()) && urlHasCredentials(str.trim())) str = sanitizeUrl(str, counter);
    str = redactSecretValues(str, counter);
    return str;
  }
  return value;
}

/** Lists every path that still carries secret material (keys, token-shaped values, credentialed URLs). */
export function findSecretPaths(value, path = '') {
  const found = [];
  if (Array.isArray(value)) {
    value.forEach((v, i) => found.push(...findSecretPaths(v, `${path}[${i}]`)));
  } else if (isPlainObject(value)) {
    const idKeyed = ID_KEYED_MAPS.has(path);
    for (const [k, v] of Object.entries(value)) {
      const here = path ? `${path}.${k}` : k;
      if (idKeyed ? containsSecretValue(k) : isSecretKey(k) || containsSecretValue(k)) found.push(here);
      else found.push(...findSecretPaths(v, here));
    }
  } else if (typeof value === 'string') {
    if (containsSecretValue(value) || (/^https?:\/\//i.test(value.trim()) && urlHasCredentials(value.trim()))) found.push(path);
  }
  return found;
}

/**
 * Build a secret-free, checksummed snapshot of the hub's non-secret configuration.
 * Read-only: uses getters only.
 */
export function exportConfigSnapshot(hub, { now = () => Date.now() } = {}) {
  const counter = { count: 0 };
  const warnings = [];
  const localEndpoints = [];
  for (const a of hub.listAgents()) {
    if (a.tier !== 'local' || !a.endpointUrl) continue;
    const url = sanitizeUrl(a.endpointUrl, counter);
    if (!isAllowedLocalUrl(url)) {
      warnings.push(`Local endpoint for "${a.id}" was skipped: it is not a localhost or private LAN address (SSRF guard).`);
      continue;
    }
    localEndpoints.push({ agentId: a.id, name: a.name, provider: a.provider, workspace: a.workspace, url, modelId: a.modelId || '' });
  }
  if (localEndpoints.length > MAX_LOCAL_ENDPOINTS) {
    warnings.push(`Only the first ${MAX_LOCAL_ENDPOINTS} local endpoints were exported.`);
    localEndpoints.length = MAX_LOCAL_ENDPOINTS;
  }

  const config = stripSecrets(
    {
      privacy: hub.getPrivacyPolicy(),
      coldStart: hub.getColdStartPolicy(),
      budget: hub.getBudget(),
      routingRules: hub.getRoutingRules(),
      workspacePolicies: hub.listWorkspacePolicies().map(({ workspace, preferLocal, requireZdr, monthlyCapUsd, notes }) => ({
        workspace,
        preferLocal,
        requireZdr,
        monthlyCapUsd,
        notes,
      })),
      localEndpoints,
      // v1.1.0 — only when a webhook exists; the URL itself is NEVER exported (redacted to a flag)
      ...(() => {
        const w = typeof hub.getAlertWebhookSettings === 'function' ? hub.getAlertWebhookSettings() : null;
        if (!w || !w.url) return {};
        return { alertWebhook: { enabled: w.enabled === true, events: [...w.events], cooldownMinutes: w.cooldownMinutes, urlConfigured: true } };
      })(),
    },
    counter,
    'config'
  );
  if (counter.count) warnings.push(`${counter.count} secret value(s) were stripped from the snapshot.`);

  const snapshot = {
    format: SNAPSHOT_FORMAT,
    schemaVersion: SNAPSHOT_SCHEMA_VERSION,
    appVersion: APP_VERSION,
    createdAt: new Date(now()).toISOString(),
    secretFree: true,
    strippedSecrets: counter.count,
    warnings,
    config,
  };
  snapshot.integrity = { algorithm: SNAPSHOT_DIGEST_ALGORITHM, digest: computeSnapshotDigest(snapshot) };
  return snapshot;
}

/** Converts a verified snapshot into the hub.importConfig payload (local endpoints become Tier 1 agents). */
export function snapshotToImportPayload(snapshot) {
  const c = snapshot.config || {};
  const payload = { format: 'agentrelay-config' };
  if (c.budget !== undefined) payload.budgets = c.budget;
  if (c.routingRules !== undefined) payload.routingRules = c.routingRules;
  if (c.privacy !== undefined) payload.privacy = c.privacy;
  if (c.coldStart !== undefined) payload.coldStart = c.coldStart;
  if (c.workspacePolicies !== undefined) payload.workspacePolicies = c.workspacePolicies;
  if (Array.isArray(c.localEndpoints) && c.localEndpoints.length) {
    payload.agents = c.localEndpoints.map((e) => {
      const agent = { id: e.agentId, tier: 'local', costTier: 'free', quotaUnit: 'unlimited', endpointUrl: e.url };
      if (e.name) agent.name = e.name;
      if (e.provider) agent.provider = e.provider;
      if (e.workspace) agent.workspace = e.workspace;
      if (e.modelId) agent.modelId = e.modelId;
      return agent;
    });
  }
  return payload;
}

function parseSnapshotInput(input, errors) {
  if (typeof input === 'string') {
    if (Buffer.byteLength(input, 'utf8') > MAX_SNAPSHOT_BYTES) {
      errors.push(`Snapshot is larger than ${MAX_SNAPSHOT_BYTES} bytes`);
      return null;
    }
    try {
      return JSON.parse(input);
    } catch {
      errors.push('Snapshot is not valid JSON');
      return null;
    }
  }
  return input;
}

function validateStructure(snap, errors, warnings) {
  if (snap.format !== SNAPSHOT_FORMAT) errors.push(`format must be "${SNAPSHOT_FORMAT}"`);
  if (snap.schemaVersion !== SNAPSHOT_SCHEMA_VERSION) errors.push(`Unsupported schemaVersion ${JSON.stringify(snap.schemaVersion)} (expected ${SNAPSHOT_SCHEMA_VERSION})`);
  if (typeof snap.appVersion !== 'string' || !/^\d+\.\d+\.\d+([-.+][0-9A-Za-z.-]+)?$/.test(snap.appVersion)) errors.push('appVersion must be a semantic version string');
  else if (snap.appVersion !== APP_VERSION) warnings.push(`Snapshot was created by AgentRelay v${snap.appVersion} (this is v${APP_VERSION}).`);
  if (typeof snap.createdAt !== 'string' || !Number.isFinite(Date.parse(snap.createdAt))) errors.push('createdAt must be an ISO timestamp');
  for (const k of Object.keys(snap)) if (!TOP_LEVEL_KEYS.has(k)) errors.push(`Unknown top-level field "${k}"`);

  const integ = snap.integrity;
  if (!isPlainObject(integ)) errors.push('integrity block is missing');
  else {
    if (integ.algorithm !== SNAPSHOT_DIGEST_ALGORITHM) errors.push(`integrity.algorithm must be "${SNAPSHOT_DIGEST_ALGORITHM}"`);
    if (typeof integ.digest !== 'string' || !/^[0-9a-f]{64}$/.test(integ.digest)) errors.push('integrity.digest must be a 64-character lowercase hex SHA-256 digest');
  }

  const c = snap.config;
  if (!isPlainObject(c)) {
    errors.push('config must be an object');
    return;
  }
  for (const k of Object.keys(c)) if (!CONFIG_KEYS.has(k)) errors.push(`Unknown config field "config.${k}"`);
  if (c.privacy !== undefined) {
    try {
      normalizePrivacyPolicy(c.privacy, DEFAULT_PRIVACY_POLICY);
    } catch (err) {
      errors.push(`config.${err.message}`);
    }
  }
  if (c.coldStart !== undefined) {
    try {
      normalizeColdStartPolicy(c.coldStart, DEFAULT_COLD_START_POLICY);
    } catch (err) {
      errors.push(`config.${err.message}`);
    }
  }
  for (const key of ['budget', 'routingRules']) {
    if (c[key] !== undefined && !isPlainObject(c[key])) errors.push(`config.${key} must be an object`);
  }
  if (c.workspacePolicies !== undefined && !Array.isArray(c.workspacePolicies)) errors.push('config.workspacePolicies must be an array');
  if (c.alertWebhook !== undefined) {
    const w = c.alertWebhook;
    if (!isPlainObject(w)) errors.push('config.alertWebhook must be an object');
    else {
      for (const k of Object.keys(w)) {
        if (!ALERT_WEBHOOK_KEYS.has(k)) errors.push(`config.alertWebhook.${k.slice(0, 40)} is not allowed (webhook URLs are never stored in snapshots)`);
      }
      if (w.enabled !== undefined && typeof w.enabled !== 'boolean') errors.push('config.alertWebhook.enabled must be true or false');
      if (w.events !== undefined && (!Array.isArray(w.events) || !w.events.every((e) => ALERT_EVENTS.includes(e)))) {
        errors.push(`config.alertWebhook.events must only contain: ${ALERT_EVENTS.join(', ')}`);
      }
      if (w.cooldownMinutes !== undefined && !(Number.isInteger(w.cooldownMinutes) && w.cooldownMinutes >= 0 && w.cooldownMinutes <= 10080)) {
        errors.push('config.alertWebhook.cooldownMinutes must be a whole number between 0 and 10080');
      }
      warnings.push('config.alertWebhook is informational only: the webhook URL is never exported, so re-enter it after a restore.');
    }
  }
  if (c.localEndpoints !== undefined) {
    if (!Array.isArray(c.localEndpoints)) errors.push('config.localEndpoints must be an array');
    else {
      if (c.localEndpoints.length > MAX_LOCAL_ENDPOINTS) errors.push(`config.localEndpoints may hold at most ${MAX_LOCAL_ENDPOINTS} entries`);
      const seen = new Set();
      c.localEndpoints.forEach((e, i) => {
        const where = `config.localEndpoints[${i}]`;
        if (!isPlainObject(e)) {
          errors.push(`${where} must be an object`);
          return;
        }
        for (const k of Object.keys(e)) if (!ENDPOINT_KEYS.has(k)) errors.push(`${where}.${k} is not an allowed field`);
        if (typeof e.agentId !== 'string' || !e.agentId.trim() || e.agentId.length > 200) errors.push(`${where}.agentId is required (1-200 chars)`);
        else if (seen.has(e.agentId)) errors.push(`${where}.agentId "${e.agentId}" is duplicated`);
        else seen.add(e.agentId);
        if (typeof e.url !== 'string' || !isAllowedLocalUrl(e.url)) {
          errors.push(`${where}.url is rejected by the SSRF guard: local endpoints must be localhost or private LAN addresses`);
        }
      });
    }
  }
}

/**
 * Verify a snapshot: structure, schemaVersion, SHA-256 digest (timing-safe compare),
 * secret-free content, SSRF-safe local endpoints, and — when a hub is given — a
 * full dry-run validation through hub.importConfig (nothing is written).
 */
export function verifyConfigSnapshot(input, { hub = null } = {}) {
  const errors = [];
  const warnings = [];
  const snap = parseSnapshotInput(input, errors);
  const result = (extra = {}) => ({
    ok: errors.length === 0,
    valid: errors.length === 0,
    errors,
    warnings,
    ...extra,
  });
  if (errors.length) return result({ digest: null });
  if (!isPlainObject(snap)) {
    errors.push('Snapshot must be a JSON object');
    return result({ digest: null });
  }

  validateStructure(snap, errors, warnings);

  let actual = null;
  try {
    actual = computeSnapshotDigest(snap);
  } catch (err) {
    errors.push(err.message);
  }
  const expected = isPlainObject(snap.integrity) && typeof snap.integrity.digest === 'string' ? snap.integrity.digest : null;
  let match = false;
  if (actual && expected && expected.length === actual.length) {
    match = crypto.timingSafeEqual(Buffer.from(actual, 'utf8'), Buffer.from(expected, 'utf8'));
  }
  if (expected && actual && !match) errors.push('SHA-256 integrity digest mismatch: the snapshot was modified after export (tampered or corrupted)');

  const secretPaths = findSecretPaths(snap);
  for (const p of secretPaths) errors.push(`Secret material is not allowed in snapshots (found at ${p})`);

  let plan = null;
  if (hub && isPlainObject(snap.config) && errors.length === 0) {
    const dry = hub.importConfig(snapshotToImportPayload(snap), { dryRun: true });
    for (const e of dry.errors) errors.push(e);
    for (const w of dry.warnings) warnings.push(w);
    plan = dry.plan;
  }

  const c = isPlainObject(snap.config) ? snap.config : {};
  return result({
    digest: { algorithm: SNAPSHOT_DIGEST_ALGORITHM, expected, actual, match },
    schemaVersion: snap.schemaVersion ?? null,
    appVersion: snap.appVersion ?? null,
    createdAt: snap.createdAt ?? null,
    summary: {
      sections: Object.keys(c).filter((k) => CONFIG_KEYS.has(k)),
      workspacePolicies: Array.isArray(c.workspacePolicies) ? c.workspacePolicies.length : 0,
      localEndpoints: Array.isArray(c.localEndpoints) ? c.localEndpoints.length : 0,
      zdr: isPlainObject(c.privacy) ? c.privacy.denyDataCollection !== false : null,
      autoDowngradeToLocal: isPlainObject(c.budget) ? c.budget.autoDowngradeToLocal === true : null,
    },
    plan,
  });
}

/**
 * Verify, then restore a snapshot through hub.importConfig (atomic transaction).
 * Anything that fails verification — tampered digest, secrets, SSRF URLs, invalid
 * values — is rejected before a single row is written.
 */
export function restoreConfigSnapshot(hub, input, { dryRun = false } = {}) {
  const verification = verifyConfigSnapshot(input, { hub });
  if (!verification.ok) {
    return { ok: false, dryRun: Boolean(dryRun), applied: false, errors: verification.errors, warnings: verification.warnings, verification, plan: null };
  }
  const snap = typeof input === 'string' ? JSON.parse(input) : input;
  const imported = hub.importConfig(snapshotToImportPayload(snap), { dryRun: Boolean(dryRun) });
  return {
    ok: imported.ok,
    dryRun: Boolean(dryRun),
    applied: imported.applied,
    errors: imported.errors,
    warnings: [...new Set([...verification.warnings, ...imported.warnings])],
    verification,
    plan: imported.plan,
  };
}
