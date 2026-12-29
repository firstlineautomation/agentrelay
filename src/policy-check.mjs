/**
 * v3.1.0 — Policy-as-Code FinOps Compliance & CI Gate Validator.
 *
 * Pure, zero-dependency, 100% read-only compliance engine validating an AgentRelay JSON policy
 * file (`--config <path>`, capped <= 256 KB, opened safely with `O_NOFOLLOW`, rejecting prototype
 * pollution keys `__proto__` / `constructor` / `prototype` at any nesting depth), live read-only
 * SQLite settings (`--source db`, opened `{ readOnly: true }` + `PRAGMA query_only = ON`), or
 * built-in enterprise FinOps presets (`strict-finops`, `balanced-team`, `permissive-dev`) against
 * 8 Enterprise AI FinOps Compliance Rules:
 *
 *   1. LOCAL_TIER_ENABLED                 : Tier 1 local routing enabled & bounded (`localMaxOutputTokens <= 500`, `localMaxChars <= overflowMinChars`)
 *   2. OVERFLOW_THRESHOLD_VALID           : Tier 2 overflow threshold valid (`localMaxChars <= overflowMinChars <= 100_000`) & `denyDataCollection === true`
 *   3. MONTHLY_BUDGET_CAPPED              : explicit `monthlyCapUsd` configured in `[0.01, 1_000_000]`
 *   4. ZDR_PRIVACY_ENFORCED               : Zero Data Retention (`denyDataCollection: true`) & secret scrubbing enabled
 *   5. CLOUD_RESERVE_GUARDRAIL            : `cloudReservePct` within `[5, 50]`%
 *   6. LOOPBACK_BIND_SAFE                 : hub host bound strictly to loopback (`127.0.0.1` / `localhost` / `::1`) unless `authEnabled: true`
 *   7. NO_PLAINTEXT_SECRETS_IN_POLICY     : deep scan of every string value & key via `cleanSecretSafe()` confirming zero embedded API keys/tokens
 *   8. SLA_AND_ANOMALY_THRESHOLDS_BOUNDED : `slaMs` in `[500, 120_000]` and `zThreshold` in `[1.5, 10.0]`
 *
 * Outputs Compliance Score (0..100), Verdict (`COMPLIANT` / `WARNINGS` / `NON_COMPLIANT`),
 * per-rule PASS/WARN/FAIL breakdown with exact remediation hints, deterministic 16-hex SHA-256
 * `policyFingerprint` of the canonicalized sanitized policy, and 4 renderers:
 *   - `formatPolicyCheckText()`, `formatPolicyCheckJson()`, `formatPolicyCheckMarkdown()`
 *   - `formatPolicyCheckHtml()` — Standalone 100% airgapped dark-mode executive SVG HTML report
 *     with exact SHA-256 `<meta>` CSP, inline SVG 8-Rule Compliance Scorecard Bar (`#policyCheckSvg`),
 *     zero external URLs, zero JS, zero inline style/handlers, and `escPolicyHtml()`.
 *
 * Zero external dependencies. Zero outbound network calls.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { cleanSecretSafe, scrubUrlCredentials } from './anomalies.mjs';
import { detectSecretKind, isLoopbackHost } from './audit.mjs';
import { isSecretKey } from './hub.mjs';
import { DEFAULT_PRIVACY_POLICY } from './providers.mjs';
import { defangUrls, escHtml } from './report-html.mjs';
import { DEFAULT_BUDGET, DEFAULT_ROUTING_RULES } from './router.mjs';
import { canonicalJson } from './snapshot.mjs';

export const POLICY_CHECK_FORMAT = 'agentrelay-policy-check';
export const POLICY_CHECK_SCHEMA_VERSION = 1;
export const POLICY_CHECK_MAX_CONFIG_BYTES = 256 * 1024; // 256 KB hard cap
export const POLICY_CHECK_MAX_DEPTH = 32;
export const POLICY_CHECK_MAX_SCAN_NODES = 10_000;
export const POLICY_CHECK_MAX_SECRET_FINDINGS = 50;

export const POLICY_CHECK_SOURCES = Object.freeze(['db', 'preset', 'config']);
export const POLICY_CHECK_REST_SOURCES = Object.freeze(['db', 'preset']);
export const POLICY_CHECK_DEFAULT_SOURCE = 'db';
export const POLICY_CHECK_PRESETS = Object.freeze(['strict-finops', 'balanced-team', 'permissive-dev']);
export const POLICY_CHECK_DEFAULT_PRESET = 'balanced-team';
export const POLICY_CHECK_VERDICTS = Object.freeze(['COMPLIANT', 'WARNINGS', 'NON_COMPLIANT']);
export const POLICY_CHECK_RULE_STATUSES = Object.freeze(['PASS', 'WARN', 'FAIL']);
export const POLICY_CHECK_QUERY_PARAMS = Object.freeze(['source', 'preset']);

export const POLICY_CHECK_RULE_IDS = Object.freeze([
  'LOCAL_TIER_ENABLED',
  'OVERFLOW_THRESHOLD_VALID',
  'MONTHLY_BUDGET_CAPPED',
  'ZDR_PRIVACY_ENFORCED',
  'CLOUD_RESERVE_GUARDRAIL',
  'LOOPBACK_BIND_SAFE',
  'NO_PLAINTEXT_SECRETS_IN_POLICY',
  'SLA_AND_ANOMALY_THRESHOLDS_BOUNDED',
]);

export const POLICY_CHECK_BOUNDS = Object.freeze({
  localMaxOutputTokensMin: 1,
  localMaxOutputTokensWarn: 250,
  localMaxOutputTokensMax: 500,
  localMaxCharsMin: 1,
  overflowMinCharsMax: 100_000,
  overflowMinCharsWarn: 50_000,
  monthlyCapUsdMin: 0.01,
  monthlyCapUsdMax: 1_000_000,
  cloudReservePctMin: 5,
  cloudReservePctWarnLow: 10,
  cloudReservePctWarnHigh: 40,
  cloudReservePctMax: 50,
  slaMsMin: 500,
  slaMsWarn: 60_000,
  slaMsMax: 120_000,
  zThresholdMin: 1.5,
  zThresholdWarn: 6.0,
  zThresholdMax: 10.0,
});

const FORBIDDEN_PROTO_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const MAX_SAFE_DATE_MS = 8.64e15;
const MAX_LABEL_LEN = 128;
const MAX_HOST_LEN = 128;
const RULE_MAX_POINTS = 12.5; // 8 * 12.5 = 100
const RULE_WARN_POINTS = 6.25;

// eslint-disable-next-line no-control-regex
const ANSI_CSI_RE = /\u001b\[[0-?]*[ -/]*[@-~]/g;
// eslint-disable-next-line no-control-regex
const ANSI_C1_CSI_RE = /\u009b[0-?]*[ -/]*[@-~]/g;
// eslint-disable-next-line no-control-regex
const ANSI_OSC_RE = /\u001b\][^\u0007\u001b]*(?:\u0007|\u001b\\)/g;
// eslint-disable-next-line no-control-regex
const CONTROL_CHARS_GLOBAL_RE = /[\u0000-\u001f\u007f-\u009f\u2028\u2029]/g;

const badRequest = (message) => Object.assign(new Error(message), { statusCode: 400 });
const isBlank = (v) => v === undefined || v === null || v === '';
const isPlainObj = (v) => Boolean(v) && typeof v === 'object' && !Array.isArray(v);
const cmpStr = (a, b) => (a < b ? -1 : a > b ? 1 : 0);

const DECIMAL_NUM_RE = /^\s*-?\d+(?:\.\d+)?\s*$/;
// eslint-disable-next-line no-control-regex
const RAW_HOST_CTRL_RE = /[\u0000-\u001f\u007f-\u009f\u2028\u2029]/;
const HOST_BAD_DELIM_RE = /[\s/?#@]/;
const HOSTNAME_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$/i;
const MAX_RENDERED_RULES = 50;

const finiteOrNull = (v) => {
  if (typeof v === 'number') return Number.isFinite(v) ? v : null;
  if (typeof v === 'string' && DECIMAL_NUM_RE.test(v)) {
    const n = Number(v);
    return Number.isFinite(n) ? n : null;
  }
  return null;
};

/**
 * Strictly validates that `raw` is a bare hostname or IP literal (IPv4 / IPv6 / bracketed IPv6),
 * rejecting URLs, embedded credentials, ports, paths, spaces, and control/ANSI/NUL characters.
 */
export function isValidPolicyHost(raw) {
  if (typeof raw !== 'string') return false;
  if (RAW_HOST_CTRL_RE.test(raw)) return false;
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 253) return false;
  if (HOST_BAD_DELIM_RE.test(trimmed) || trimmed.includes('://')) return false;
  if (trimmed.startsWith('[') && trimmed.endsWith(']')) {
    return net.isIPv6(trimmed.slice(1, -1));
  }
  if (net.isIP(trimmed) !== 0) return true;
  if (trimmed.includes(':')) return false;
  return HOSTNAME_RE.test(trimmed);
}

const finiteNum = (v) => {
  const n = Number(v);
  return Number.isFinite(n) ? n : 0;
};

const round2 = (n) => {
  const v = finiteNum(n);
  const scaled = v * 100;
  return Number.isFinite(scaled) ? Math.round(scaled) / 100 : 0;
};

const round4 = (n) => {
  const v = finiteNum(n);
  const scaled = v * 1e4;
  return Number.isFinite(scaled) ? Math.round(scaled) / 1e4 : 0;
};

function stripAnsiAndCtrl(s) {
  return String(s ?? '')
    .replace(ANSI_OSC_RE, '')
    .replace(ANSI_CSI_RE, '')
    .replace(ANSI_C1_CSI_RE, '')
    .replace(CONTROL_CHARS_GLOBAL_RE, '');
}

/**
 * Re-scrubs after stripping control/delimiter characters so deletion can never assemble a secret.
 */
export function sanitizePolicyText(value, maxLen = MAX_LABEL_LEN, fallback = '') {
  const cleaned = scrubUrlCredentials(
    cleanSecretSafe(
      scrubUrlCredentials(cleanSecretSafe(String(value ?? '').trim()))
        .replace(/[\r\n\t]+/g, ' ')
        .trim()
    )
  )
    .slice(0, maxLen)
    .trim();
  return cleaned || fallback;
}

export const escPolicyHtml = (v) => escHtml(defangUrls(cleanSecretSafe(v)));

const policySafeText = (s) => cleanSecretSafe(s);
const policyMd = (s) =>
  cleanSecretSafe(s)
    .replace(/[\r\n\t]+/g, ' ')
    .replace(/([\\|`*_[\]<>])/g, '\\$1');
const policySafeCode = (s) => cleanSecretSafe(cleanSecretSafe(s).replace(/[\r\n\t`|]+/g, ''));

function resolveSafeNowMs(rawNow) {
  if (rawNow === null || rawNow === undefined || rawNow === '' || typeof rawNow === 'boolean') {
    return Date.now();
  }
  const n = Number(rawNow);
  return Number.isFinite(n) && n >= -MAX_SAFE_DATE_MS && n <= MAX_SAFE_DATE_MS ? n : Date.now();
}

/* ------------------------------------------------------------------------- */
/* Built-in Enterprise FinOps Policy Presets                                 */
/* ------------------------------------------------------------------------- */

const PRESET_MAP = Object.assign(Object.create(null), {
  'strict-finops': Object.freeze({
    name: 'strict-finops',
    localEnabled: true,
    localMaxOutputTokens: 250,
    localMaxChars: 8000,
    overflowMinChars: 15000,
    monthlyCapUsd: 25,
    dailyCapUsd: 2,
    autoDowngradeToLocal: true,
    denyDataCollection: true,
    secretScrubbingEnabled: true,
    cloudReservePct: 20,
    host: '127.0.0.1',
    authEnabled: true,
    slaMs: 10000,
    zThreshold: 3.0,
    notes: 'Strict enterprise FinOps & ZDR posture (hard budget downgrade, loopback + auth, 250-token local cap).',
  }),
  'balanced-team': Object.freeze({
    name: 'balanced-team',
    localEnabled: true,
    localMaxOutputTokens: 350,
    localMaxChars: 10000,
    overflowMinChars: 15000,
    monthlyCapUsd: 100,
    dailyCapUsd: 10,
    autoDowngradeToLocal: false,
    denyDataCollection: true,
    secretScrubbingEnabled: true,
    cloudReservePct: 15,
    host: '127.0.0.1',
    authEnabled: false,
    slaMs: 15000,
    zThreshold: 3.0,
    notes: 'Balanced team FinOps posture (ZDR enforced, loopback-bound, soft budget warnings).',
  }),
  'permissive-dev': Object.freeze({
    name: 'permissive-dev',
    localEnabled: false,
    localMaxOutputTokens: 2048,
    localMaxChars: 20000,
    overflowMinChars: 150000,
    monthlyCapUsd: 0,
    dailyCapUsd: 0,
    autoDowngradeToLocal: false,
    denyDataCollection: false,
    secretScrubbingEnabled: false,
    cloudReservePct: 0,
    host: '0.0.0.0',
    authEnabled: false,
    slaMs: 300000,
    zThreshold: 15.0,
    notes: 'Permissive developer posture with FinOps guardrails disabled (non-compliant for CI gates).',
  }),
});

export function getPolicyPreset(name = POLICY_CHECK_DEFAULT_PRESET) {
  const key = typeof name === 'string' ? name.trim().toLowerCase() : '';
  if (!Object.hasOwn(PRESET_MAP, key)) {
    throw badRequest(`preset must be one of: ${POLICY_CHECK_PRESETS.join(', ')}`);
  }
  return { ...PRESET_MAP[key] };
}

/* ------------------------------------------------------------------------- */
/* Prototype-Pollution-Safe JSON Parser & O_NOFOLLOW Bounded File Reader     */
/* ------------------------------------------------------------------------- */

/**
 * Recursively verifies an object contains zero forbidden prototype pollution keys
 * (`__proto__`, `constructor`, `prototype`) at any nesting depth and stays within depth/node bounds.
 */
export function assertNoPrototypePollution(value, depth = 0, counter = { nodes: 0 }) {
  if (depth > POLICY_CHECK_MAX_DEPTH) {
    throw badRequest(`policy config exceeds maximum nesting depth of ${POLICY_CHECK_MAX_DEPTH}`);
  }
  counter.nodes += 1;
  if (counter.nodes > POLICY_CHECK_MAX_SCAN_NODES) {
    throw badRequest(`policy config exceeds maximum node limit of ${POLICY_CHECK_MAX_SCAN_NODES}`);
  }
  if (value === null || value === undefined || typeof value !== 'object') return;
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i++) {
      assertNoPrototypePollution(value[i], depth + 1, counter);
    }
    return;
  }
  for (const key of Object.getOwnPropertyNames(value)) {
    if (FORBIDDEN_PROTO_KEYS.has(key)) {
      throw badRequest('policy config contains forbidden prototype key');
    }
    assertNoPrototypePollution(value[key], depth + 1, counter);
  }
}

/**
 * Parse a JSON policy text safely:
 * - Enforces UTF-8 byte cap <= 256 KB
 * - Rejects `__proto__`, `constructor`, `prototype` at any nesting depth (both in reviver and AST walk)
 * - Requires a top-level plain JSON object
 */
export function parsePolicyConfigText(text) {
  if (typeof text !== 'string') {
    throw badRequest('policy config must be a UTF-8 JSON string');
  }
  const byteLen = Buffer.byteLength(text, 'utf8');
  if (byteLen === 0 || !text.trim()) {
    throw badRequest('policy config must not be empty');
  }
  if (byteLen > POLICY_CHECK_MAX_CONFIG_BYTES) {
    throw badRequest(`policy config exceeds maximum size of ${POLICY_CHECK_MAX_CONFIG_BYTES} bytes (256 KB)`);
  }
  let parsed;
  try {
    parsed = JSON.parse(text, (key, val) => {
      if (FORBIDDEN_PROTO_KEYS.has(key)) {
        throw badRequest('policy config contains forbidden prototype key');
      }
      return val;
    });
  } catch (err) {
    if (err && err.statusCode === 400) throw err;
    throw badRequest('policy config is not valid JSON');
  }
  if (!isPlainObj(parsed)) {
    throw badRequest('policy config must be a JSON object');
  }
  assertNoPrototypePollution(parsed);
  return parsed;
}

/**
 * Load and parse a policy JSON file safely:
 * - Rejects symlinks via `O_NOFOLLOW`
 * - Rejects non-regular files (directories, FIFOs, sockets, devices)
 * - Enforces hard <= 256 KB cap both on fstat AND during bounded chunk reads (TOCTOU safe)
 */
export function loadPolicyConfigFile(filePath) {
  if (typeof filePath !== 'string' || !filePath.trim() || filePath.includes('\0')) {
    throw badRequest('config path must be a valid file path');
  }
  const resolved = path.resolve(filePath.trim());
  const openFlags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0) | (fs.constants.O_NONBLOCK || 0);
  let fd;
  try {
    fd = fs.openSync(resolved, openFlags);
  } catch (err) {
    if (err && (err.code === 'ELOOP' || err.code === 'EMLINK')) {
      throw badRequest('config path must not be a symbolic link');
    }
    if (err && err.code === 'ENOENT') {
      throw badRequest('config file not found');
    }
    throw badRequest(`cannot open config file (${err && err.code ? err.code : 'IO error'})`);
  }
  try {
    const stat = fs.fstatSync(fd);
    if (!stat.isFile()) {
      throw badRequest('config path must be a regular file');
    }
    if (stat.size > POLICY_CHECK_MAX_CONFIG_BYTES) {
      throw badRequest(`policy config exceeds maximum size of ${POLICY_CHECK_MAX_CONFIG_BYTES} bytes (256 KB)`);
    }
    const maxRead = POLICY_CHECK_MAX_CONFIG_BYTES + 1;
    const chunks = [];
    let total = 0;
    const buf = Buffer.allocUnsafe(Math.min(65_536, maxRead));
    while (total < maxRead) {
      const toRead = Math.min(buf.length, maxRead - total);
      const n = fs.readSync(fd, buf, 0, toRead, null);
      if (n <= 0) break;
      chunks.push(Buffer.from(buf.subarray(0, n)));
      total += n;
      if (total > POLICY_CHECK_MAX_CONFIG_BYTES) {
        throw badRequest(`policy config exceeds maximum size of ${POLICY_CHECK_MAX_CONFIG_BYTES} bytes (256 KB)`);
      }
    }
    const rawText = Buffer.concat(chunks, total).toString('utf8');
    const policy = parsePolicyConfigText(rawText);
    return {
      policy,
      configLabel: sanitizePolicyText(path.basename(resolved), MAX_LABEL_LEN, 'policy.json'),
      byteSize: total,
    };
  } finally {
    fs.closeSync(fd);
  }
}

/* ------------------------------------------------------------------------- */
/* Option Validation & Strict 2-Param Query Allowlist                        */
/* ------------------------------------------------------------------------- */

function parsePolicySource(val, allowConfig = true) {
  if (isBlank(val)) return POLICY_CHECK_DEFAULT_SOURCE;
  if (typeof val !== 'string') {
    const allowed = allowConfig ? POLICY_CHECK_SOURCES : POLICY_CHECK_REST_SOURCES;
    throw badRequest(`source must be one of: ${allowed.join(', ')}`);
  }
  const norm = val.trim().toLowerCase();
  const allowed = allowConfig ? POLICY_CHECK_SOURCES : POLICY_CHECK_REST_SOURCES;
  if (!allowed.includes(norm)) {
    throw badRequest(`source must be one of: ${allowed.join(', ')}`);
  }
  return norm;
}

function parsePolicyPreset(val) {
  if (isBlank(val)) return null;
  if (typeof val !== 'string') {
    throw badRequest(`preset must be one of: ${POLICY_CHECK_PRESETS.join(', ')}`);
  }
  const norm = val.trim().toLowerCase();
  if (!POLICY_CHECK_PRESETS.includes(norm)) {
    throw badRequest(`preset must be one of: ${POLICY_CHECK_PRESETS.join(', ')}`);
  }
  return norm;
}

/**
 * Validate & normalize options for policy-check (CLI / programmatic).
 */
export function normalizePolicyCheckOptions({ source, preset, configPath } = {}, { allowConfig = true } = {}) {
  const hasConfig = !isBlank(configPath);
  const hasPreset = !isBlank(preset);
  const hasSource = !isBlank(source);

  if (hasConfig && !allowConfig) {
    throw badRequest('config path is not allowed in this context');
  }
  if (hasConfig && hasPreset) {
    throw badRequest('Specify either --config or --preset, not both');
  }

  let resolvedSource;
  if (hasSource) {
    resolvedSource = parsePolicySource(source, allowConfig);
    if (hasConfig && resolvedSource !== 'config') {
      throw badRequest('Cannot combine --config with --source db or --source preset');
    }
    if (hasPreset && resolvedSource === 'db') {
      throw badRequest('preset cannot be combined with source=db');
    }
    if (resolvedSource === 'config' && !hasConfig) {
      throw badRequest('source=config requires --config <path>');
    }
  } else if (hasConfig) {
    resolvedSource = 'config';
  } else if (hasPreset) {
    resolvedSource = 'preset';
  } else {
    resolvedSource = POLICY_CHECK_DEFAULT_SOURCE;
  }

  const resolvedPreset =
    resolvedSource === 'preset' ? parsePolicyPreset(hasPreset ? preset : POLICY_CHECK_DEFAULT_PRESET) : null;

  return {
    source: resolvedSource,
    preset: resolvedPreset,
    configPath: hasConfig ? String(configPath).trim() : null,
  };
}

/**
 * Strict 2-param query allowlist for GET /api/policy-check:
 *   - `source` (`db` | `preset`)
 *   - `preset` (`strict-finops` | `balanced-team` | `permissive-dev`)
 * Rejects unknown, duplicate, prototype, blank, conflicting, or invalid values with 400 (zero reflection).
 */
export function parsePolicyCheckQuery(searchParams) {
  const raw = Object.create(null);
  for (const name of new Set(searchParams.keys())) {
    if (!POLICY_CHECK_QUERY_PARAMS.includes(name)) {
      throw badRequest(`unknown query parameter (allowed: ${POLICY_CHECK_QUERY_PARAMS.join(', ')})`);
    }
    if (searchParams.getAll(name).length > 1) {
      throw badRequest(`${name} may only be given once`);
    }
    const val = searchParams.get(name);
    if (val === null || !String(val).trim()) {
      throw badRequest(`${name} must not be blank`);
    }
    raw[name] = val;
  }
  return normalizePolicyCheckOptions(raw, { allowConfig: false });
}

/* ------------------------------------------------------------------------- */
/* Deep Secret Scanner (Rule #7 — Zero Secret Leakage)                       */
/* ------------------------------------------------------------------------- */

function detectSecretInRawString(raw) {
  if (typeof raw !== 'string' || !raw) return null;
  const stripped = stripAnsiAndCtrl(raw);
  const directKind = detectSecretKind(raw) || detectSecretKind(stripped);
  if (directKind) return directKind;

  // Check embedded credential-bearing URLs across all schemes (postgres://, redis://, mongodb+srv://, wss://, http(s)://, etc.)
  const urlCounter = { count: 0 };
  scrubUrlCredentials(stripped, urlCounter);
  if (urlCounter.count > 0) return 'credential-url';

  // Compare cleanSecretSafe(raw) against stripped (ANSI/control removed, no redaction):
  // If cleanSecretSafe altered any substring, a secret pattern was matched & redacted.
  const scrubbed = cleanSecretSafe(raw);
  if (scrubbed !== stripped) return 'embedded-secret';

  return null;
}

/**
 * Recursively scan every string value and object key in `rawInput` for embedded secrets.
 * Returns sanitized `{ totalDetected, findings, scanLimitExceeded }` — NEVER returns any raw secret characters.
 * Fails closed (`scanLimitExceeded: true` + recorded finding) if depth or node budget is exceeded.
 */
export function scanPolicyForSecrets(rawInput) {
  const findings = [];
  const seen = new Set();
  const counter = { nodes: 0 };
  let scanLimitExceeded = false;

  const record = (rawPath, kind) => {
    const safePath = sanitizePolicyText(rawPath || '$', MAX_LABEL_LEN, '$');
    const safeKind = sanitizePolicyText(kind || 'embedded-secret', 48, 'embedded-secret');
    const dedupKey = `${safePath}::${safeKind}`;
    if (seen.has(dedupKey)) return;
    seen.add(dedupKey);
    if (findings.length < POLICY_CHECK_MAX_SECRET_FINDINGS) {
      findings.push({ path: safePath, kind: safeKind });
    }
  };

  const walk = (node, loc, depth, inSecretField = false) => {
    if (depth > POLICY_CHECK_MAX_DEPTH) {
      scanLimitExceeded = true;
      record(loc || '$', 'scan-limit-exceeded');
      return;
    }
    counter.nodes += 1;
    if (counter.nodes > POLICY_CHECK_MAX_SCAN_NODES) {
      scanLimitExceeded = true;
      record(loc || '$', 'scan-limit-exceeded');
      return;
    }

    if (typeof node === 'string') {
      const kind = detectSecretInRawString(node);
      if (kind) {
        record(loc, kind);
      } else if (inSecretField && node.trim() && node.trim() !== '[REDACTED]') {
        record(loc, 'secret-field-value');
      }
      return;
    }
    if (!node || typeof node !== 'object') return;
    if (Array.isArray(node)) {
      for (let i = 0; i < node.length; i++) {
        if (scanLimitExceeded) return;
        walk(node[i], `${loc}[${i}]`, depth + 1, inSecretField);
      }
      return;
    }
    for (const k of Object.getOwnPropertyNames(node)) {
      if (scanLimitExceeded) return;
      if (FORBIDDEN_PROTO_KEYS.has(k)) continue;
      const val = node[k];
      const keySecretKind = detectSecretInRawString(k);
      const safeKeySegment = keySecretKind ? '[REDACTED_KEY]' : sanitizePolicyText(k, 64, '[key]');
      const nextLoc = loc ? `${loc}.${safeKeySegment}` : safeKeySegment;
      if (keySecretKind) {
        record(`${nextLoc} (key)`, keySecretKind);
      }
      // Flag explicit secret-named fields holding non-empty non-redacted strings (including nested arrays/objects)
      const isPrivacyOverrideMap = /(^|\.)privacy\.agentOverrides$/.test(loc);
      const childInSecretField = inSecretField || (!isPrivacyOverrideMap && isSecretKey(k));
      walk(val, nextLoc, depth + 1, childInSecretField);
    }
  };

  walk(rawInput, '', 0, false);
  findings.sort((a, b) => cmpStr(a.path, b.path) || cmpStr(a.kind, b.kind));
  return { totalDetected: seen.size, findings, scanLimitExceeded };
}

/* ------------------------------------------------------------------------- */
/* Policy Normalization (Flat + Nested AgentRelay Config / Bundle / DB)      */
/* ------------------------------------------------------------------------- */

function pickField(sources, keys) {
  for (const obj of sources) {
    if (!isPlainObj(obj)) continue;
    for (const k of keys) {
      if (Object.hasOwn(obj, k) && obj[k] !== undefined) {
        return obj[k];
      }
    }
  }
  return undefined;
}

function parseStrictBool(val, fallback) {
  if (val === undefined) return fallback;
  return typeof val === 'boolean' ? val : false;
}

function extractEffectivePolicy(rawInput, runtimeDefaults = {}) {
  const root = isPlainObj(rawInput) ? rawInput : {};
  const inner = isPlainObj(root.payload) ? root.payload : isPlainObj(root.config) ? root.config : root;

  const routing = isPlainObj(inner.routingRules)
    ? inner.routingRules
    : isPlainObj(inner.routing_rules)
      ? inner.routing_rules
      : isPlainObj(inner.routing)
        ? inner.routing
        : {};
  const budget = isPlainObj(inner.budget)
    ? inner.budget
    : isPlainObj(inner.budgets)
      ? inner.budgets
      : {};
  const privacy = isPlainObj(inner.privacy) ? inner.privacy : {};
  const server = isPlainObj(inner.server) ? inner.server : isPlainObj(inner.hub) ? inner.hub : {};
  const sla = isPlainObj(inner.sla) ? inner.sla : {};
  const anomalies = isPlainObj(inner.anomalies) ? inner.anomalies : {};

  // Always prefer canonical nested sections over top-level flat keys so flat decoys cannot shadow unsafe nested sections.
  const localEnabledRaw = pickField([routing, inner], ['localEnabled', 'localTierEnabled', 'enableLocal']);
  const localEnabled = parseStrictBool(localEnabledRaw, true);

  const localMaxOutRaw = pickField(
    [routing, inner],
    ['localMaxOutputTokens', 'local_max_output_tokens', 'maxLocalOutputTokens']
  );
  const localMaxOutputTokens =
    localMaxOutRaw === undefined ? 250 : finiteOrNull(localMaxOutRaw);

  const localMaxCharsRaw = pickField([routing, inner], ['localMaxChars', 'local_max_chars']);
  const localMaxChars = localMaxCharsRaw === undefined ? 8000 : finiteOrNull(localMaxCharsRaw);

  const overflowMinCharsRaw = pickField(
    [routing, inner],
    ['overflowMinChars', 'overflow_min_chars', 'longContextChars']
  );
  const overflowMinChars =
    overflowMinCharsRaw === undefined ? DEFAULT_ROUTING_RULES.longContextChars : finiteOrNull(overflowMinCharsRaw);

  const monthlyCapRaw = pickField([budget, inner], ['monthlyCapUsd', 'monthly_cap_usd', 'monthlyBudgetUsd']);
  const monthlyCapUsd = monthlyCapRaw === undefined ? null : finiteOrNull(monthlyCapRaw);

  const dailyCapRaw = pickField([budget, inner], ['dailyCapUsd', 'daily_cap_usd']);
  const dailyCapUsd = dailyCapRaw === undefined ? null : finiteOrNull(dailyCapRaw);

  const autoDowngradeRaw = pickField([budget, inner], ['autoDowngradeToLocal', 'auto_downgrade_to_local']);
  const autoDowngradeToLocal = parseStrictBool(autoDowngradeRaw, DEFAULT_BUDGET.autoDowngradeToLocal);

  const denyDataRaw = pickField([privacy, inner], ['denyDataCollection', 'deny_data_collection', 'zdrEnabled']);
  const denyDataCollection = parseStrictBool(denyDataRaw, true);

  const scrubRaw = pickField(
    [privacy, inner],
    ['secretScrubbingEnabled', 'secret_scrubbing_enabled', 'secretScrubbing']
  );
  const secretScrubbingEnabled = parseStrictBool(scrubRaw, true);

  let zdrExceptionsCount = 0;
  if (isPlainObj(privacy.agentOverrides)) {
    for (const k of Object.getOwnPropertyNames(privacy.agentOverrides)) {
      if (FORBIDDEN_PROTO_KEYS.has(k)) continue;
      if (privacy.agentOverrides[k] !== true) zdrExceptionsCount += 1;
    }
  }

  const zdrTiersRaw = pickField([privacy, inner], ['zdrTiers', 'zdr_tiers']);
  const zdrOverflowCovered =
    zdrTiersRaw === undefined
      ? true
      : Array.isArray(zdrTiersRaw) &&
        zdrTiersRaw
          .map((t) => (typeof t === 'string' ? t.trim().toLowerCase() : ''))
          .filter(Boolean)
          .includes('overflow');

  const cloudReserveRaw = pickField(
    [routing, budget, inner],
    ['cloudReservePct', 'cloud_reserve_pct', 'reservePct']
  );
  const cloudReservePct = cloudReserveRaw === undefined ? 20 : finiteOrNull(cloudReserveRaw);

  const hostRaw = pickField([server, inner], ['host', 'bindHost', 'bind_host']);
  const fallbackHost =
    typeof runtimeDefaults.host === 'string' && runtimeDefaults.host.trim() ? runtimeDefaults.host : '127.0.0.1';
  const rawHostCandidate = hostRaw === undefined ? fallbackHost : hostRaw;
  const hostValid = isValidPolicyHost(rawHostCandidate);
  const host = hostValid ? rawHostCandidate.trim().slice(0, MAX_HOST_LEN) : '';

  const authRaw = pickField([server, inner], ['authEnabled', 'auth_enabled', 'passwordEnabled']);
  const authEnabled = parseStrictBool(authRaw, Boolean(runtimeDefaults.authEnabled));

  const slaMsRaw = pickField([sla, routing, inner], ['slaMs', 'sla_ms', 'maxP95Ms']);
  const slaMs = slaMsRaw === undefined ? 15000 : finiteOrNull(slaMsRaw);

  const zThresholdRaw = pickField([anomalies, inner], ['zThreshold', 'z_threshold', 'anomalyZThreshold']);
  const zThreshold = zThresholdRaw === undefined ? 3.0 : finiteOrNull(zThresholdRaw);

  return {
    policy: {
      localEnabled,
      localMaxOutputTokens: localMaxOutputTokens === null ? null : round2(localMaxOutputTokens),
      localMaxChars: localMaxChars === null ? null : round2(localMaxChars),
      overflowMinChars: overflowMinChars === null ? null : round2(overflowMinChars),
      monthlyCapUsd: monthlyCapUsd === null ? null : round4(monthlyCapUsd),
      dailyCapUsd: dailyCapUsd === null ? null : round4(dailyCapUsd),
      autoDowngradeToLocal,
      denyDataCollection,
      secretScrubbingEnabled,
      zdrExceptionsCount,
      zdrOverflowCovered,
      cloudReservePct: cloudReservePct === null ? null : round2(cloudReservePct),
      host,
      authEnabled,
      slaMs: slaMs === null ? null : round2(slaMs),
      zThreshold: zThreshold === null ? null : round2(zThreshold),
    },
    meta: {
      hostValid,
    },
  };
}

/* ------------------------------------------------------------------------- */
/* 8 Enterprise AI FinOps Compliance Rules Evaluator                         */
/* ------------------------------------------------------------------------- */

function evaluateEightRules(policy, secretScan, meta = {}) {
  const B = POLICY_CHECK_BOUNDS;
  const rules = [];

  const pushRule = ({ id, index, title, category, status, message, remediation, observed }) => {
    const safeStatus = POLICY_CHECK_RULE_STATUSES.includes(status) ? status : 'FAIL';
    const points =
      safeStatus === 'PASS' ? RULE_MAX_POINTS : safeStatus === 'WARN' ? RULE_WARN_POINTS : 0;
    rules.push({
      id,
      index,
      title,
      category,
      status: safeStatus,
      points,
      maxPoints: RULE_MAX_POINTS,
      message: policySafeText(message),
      remediation: safeStatus === 'PASS' ? '' : policySafeText(remediation),
      observed,
    });
  };

  // Rule 1: LOCAL_TIER_ENABLED
  {
    const enabled = policy.localEnabled === true;
    const outTok = policy.localMaxOutputTokens;
    const maxChars = policy.localMaxChars;
    const ovChars = policy.overflowMinChars;
    const outOk = outTok !== null && outTok >= B.localMaxOutputTokensMin && outTok <= B.localMaxOutputTokensMax;
    const charsOk =
      maxChars !== null &&
      maxChars >= B.localMaxCharsMin &&
      (ovChars === null || ovChars <= 0 || maxChars <= ovChars);

    let status = 'PASS';
    let message = `Tier 1 local routing enabled (maxOutputTokens=${outTok}, localMaxChars=${maxChars}).`;
    if (!enabled || !outOk || !charsOk) {
      status = 'FAIL';
      const issues = [];
      if (!enabled) issues.push('local Tier 1 routing disabled');
      if (!outOk) issues.push(`localMaxOutputTokens=${outTok ?? 'unset'} outside [1, ${B.localMaxOutputTokensMax}]`);
      if (!charsOk) {
        issues.push(
          `localMaxChars=${maxChars ?? 'unset'} invalid or exceeds overflowMinChars=${ovChars ?? 'unset'}`
        );
      }
      message = `Local tier guardrail failed: ${issues.join('; ')}.`;
    } else if (outTok > B.localMaxOutputTokensWarn) {
      status = 'WARN';
      message = `Tier 1 local enabled, but localMaxOutputTokens=${outTok} exceeds recommended ${B.localMaxOutputTokensWarn}-token sweet spot (max ${B.localMaxOutputTokensMax}).`;
    }
    pushRule({
      id: 'LOCAL_TIER_ENABLED',
      index: 1,
      title: 'Tier 1 Local Routing Enabled & Bounded',
      category: 'routing',
      status,
      message,
      remediation: `Enable localEnabled: true, cap localMaxOutputTokens <= ${B.localMaxOutputTokensWarn} (hard ceiling ${B.localMaxOutputTokensMax}), and keep localMaxChars <= overflowMinChars.`,
      observed: { localEnabled: enabled, localMaxOutputTokens: outTok, localMaxChars: maxChars },
    });
  }

  // Rule 2: OVERFLOW_THRESHOLD_VALID
  {
    const ovChars = policy.overflowMinChars;
    const localChars = policy.localMaxChars;
    const zdr = policy.denyDataCollection === true;
    const rangeOk =
      ovChars !== null &&
      ovChars > 0 &&
      ovChars <= B.overflowMinCharsMax &&
      (localChars === null || localChars <= 0 || ovChars >= localChars);

    let status = 'PASS';
    let message = `Tier 2 overflow threshold valid (${ovChars} chars <= ${B.overflowMinCharsMax}) with ZDR denyDataCollection=true.`;
    if (!rangeOk || !zdr) {
      status = 'FAIL';
      const issues = [];
      if (!rangeOk) {
        issues.push(
          `overflowMinChars=${ovChars ?? 'unset'} must be >= localMaxChars (${localChars ?? 'unset'}) and <= ${B.overflowMinCharsMax}`
        );
      }
      if (!zdr) issues.push('denyDataCollection must be true for Tier 2 overflow');
      message = `Overflow threshold guardrail failed: ${issues.join('; ')}.`;
    } else if (ovChars > B.overflowMinCharsWarn) {
      status = 'WARN';
      message = `Tier 2 overflow threshold (${ovChars} chars) is high (> ${B.overflowMinCharsWarn}); large docs may spill to cloud.`;
    }
    pushRule({
      id: 'OVERFLOW_THRESHOLD_VALID',
      index: 2,
      title: 'Tier 2 Overflow Threshold & ZDR Guard',
      category: 'routing',
      status,
      message,
      remediation: `Keep overflowMinChars between localMaxChars and ${B.overflowMinCharsMax} (recommended 15,000) with denyDataCollection: true.`,
      observed: { overflowMinChars: ovChars, localMaxChars: localChars, denyDataCollection: zdr },
    });
  }

  // Rule 3: MONTHLY_BUDGET_CAPPED
  {
    const cap = policy.monthlyCapUsd;
    const daily = policy.dailyCapUsd;
    const capOk = cap !== null && cap >= B.monthlyCapUsdMin && cap <= B.monthlyCapUsdMax;
    const dailyNegative = daily !== null && daily < 0;
    const dailyConsistent = daily === null || daily === 0 || (cap !== null && daily > 0 && daily <= cap);

    let status = 'PASS';
    let message = `Explicit monthly budget cap configured ($${cap !== null ? cap.toFixed(2) : '0.00'}/mo) with autoDowngradeToLocal=true.`;
    if (!capOk || dailyNegative) {
      status = 'FAIL';
      const issues = [];
      if (!capOk) {
        issues.push(
          `monthlyCapUsd (${cap ?? 'unset'}) missing or out of bounds (required $${B.monthlyCapUsdMin.toFixed(2)}..$${B.monthlyCapUsdMax.toLocaleString('en-US')})`
        );
      }
      if (dailyNegative) {
        issues.push(`dailyCapUsd (${daily}) must not be negative`);
      }
      message = `Monthly budget cap guardrail failed: ${issues.join('; ')}.`;
    } else if (!dailyConsistent || !policy.autoDowngradeToLocal) {
      status = 'WARN';
      const notes = [];
      if (!policy.autoDowngradeToLocal) notes.push('autoDowngradeToLocal is off (soft warning only)');
      if (!dailyConsistent) notes.push(`dailyCapUsd ($${daily.toFixed(2)}) exceeds monthlyCapUsd ($${cap.toFixed(2)})`);
      message = `Monthly cap ($${cap.toFixed(2)}/mo) is set, but ${notes.join('; ')}.`;
    }
    pushRule({
      id: 'MONTHLY_BUDGET_CAPPED',
      index: 3,
      title: 'Explicit Monthly Budget Cap',
      category: 'finops',
      status,
      message,
      remediation: `Configure monthlyCapUsd in [$${B.monthlyCapUsdMin}, $${B.monthlyCapUsdMax}], keep 0 <= dailyCapUsd <= monthlyCapUsd, and enable autoDowngradeToLocal: true.`,
      observed: {
        monthlyCapUsd: cap,
        dailyCapUsd: daily,
        autoDowngradeToLocal: policy.autoDowngradeToLocal,
      },
    });
  }

  // Rule 4: ZDR_PRIVACY_ENFORCED
  {
    const zdr = policy.denyDataCollection === true;
    const scrub = policy.secretScrubbingEnabled === true;
    const overflowCovered = policy.zdrOverflowCovered === true;
    const exc = Math.max(0, Math.round(finiteNum(policy.zdrExceptionsCount)));

    let status = 'PASS';
    let message = 'Zero Data Retention (denyDataCollection: true) and secret scrubbing enforced with zero exceptions.';
    if (!zdr || !scrub || !overflowCovered) {
      status = 'FAIL';
      const issues = [];
      if (!zdr) issues.push('denyDataCollection is disabled');
      if (!scrub) issues.push('secretScrubbingEnabled is disabled');
      if (!overflowCovered) issues.push('zdrTiers must be non-empty and include "overflow"');
      message = `ZDR privacy guardrail failed: ${issues.join('; ')}.`;
    } else if (exc > 0) {
      status = 'WARN';
      message = `Global ZDR and scrubbing are enabled, but ${exc} per-agent ZDR allow-exception(s) exist.`;
    }
    pushRule({
      id: 'ZDR_PRIVACY_ENFORCED',
      index: 4,
      title: 'Zero Data Retention & Secret Scrubbing',
      category: 'privacy',
      status,
      message,
      remediation: 'Set denyDataCollection: true, include "overflow" in zdrTiers, keep secretScrubbingEnabled: true, and remove per-agent ZDR overrides.',
      observed: {
        denyDataCollection: zdr,
        secretScrubbingEnabled: scrub,
        zdrOverflowCovered: overflowCovered,
        zdrExceptionsCount: exc,
      },
    });
  }

  // Rule 5: CLOUD_RESERVE_GUARDRAIL
  {
    const reserve = policy.cloudReservePct;
    const inBounds = reserve !== null && reserve >= B.cloudReservePctMin && reserve <= B.cloudReservePctMax;

    let status = 'PASS';
    let message = `Cloud quota reserve guardrail healthy (${reserve}% within [${B.cloudReservePctMin}%, ${B.cloudReservePctMax}%]).`;
    if (!inBounds) {
      status = 'FAIL';
      message = `cloudReservePct=${reserve ?? 'unset'}% is outside required [${B.cloudReservePctMin}%, ${B.cloudReservePctMax}%] guardrail.`;
    } else if (reserve < B.cloudReservePctWarnLow || reserve > B.cloudReservePctWarnHigh) {
      status = 'WARN';
      message = `cloudReservePct=${reserve}% is within hard bounds [${B.cloudReservePctMin}%, ${B.cloudReservePctMax}%] but outside ideal [${B.cloudReservePctWarnLow}%, ${B.cloudReservePctWarnHigh}%] band.`;
    }
    pushRule({
      id: 'CLOUD_RESERVE_GUARDRAIL',
      index: 5,
      title: 'Cloud Quota Reserve Guardrail',
      category: 'finops',
      status,
      message,
      remediation: `Set cloudReservePct between ${B.cloudReservePctMin}% and ${B.cloudReservePctMax}% (recommended 15–25%) to prevent 100% cloud burn or fallback starvation.`,
      observed: { cloudReservePct: reserve },
    });
  }

  // Rule 6: LOOPBACK_BIND_SAFE
  {
    const host = policy.host || '';
    const hostValid = meta.hostValid !== false && Boolean(host) && isValidPolicyHost(host);
    const loopback = hostValid && isLoopbackHost(host);
    const auth = policy.authEnabled === true;

    let status = 'PASS';
    let message = `Hub host "${host}" is strictly loopback-bound${auth ? ' with dashboard auth enabled' : ''}.`;
    if (!hostValid) {
      status = 'FAIL';
      message = 'Invalid bind host: must be a bare hostname or IP address without URLs, credentials, or control characters.';
    } else if (!loopback && !auth) {
      status = 'FAIL';
      message = `Unsafe bind host "${host}" exposed beyond loopback without dashboard auth (authEnabled: false).`;
    } else if (!loopback && auth) {
      status = 'WARN';
      message = `Non-loopback host "${host}" is protected by authEnabled: true; prefer loopback (127.0.0.1) unless remote access is required.`;
    }
    pushRule({
      id: 'LOOPBACK_BIND_SAFE',
      index: 6,
      title: 'Loopback Bind & Auth Safety',
      category: 'security',
      status,
      message,
      remediation: 'Bind hub strictly to 127.0.0.1 / localhost / ::1, or enable authEnabled: true (--password / AGENTRELAY_PASSWORD).',
      observed: { host: hostValid ? host : 'invalid', hostValid, isLoopback: loopback, authEnabled: auth },
    });
  }

  // Rule 7: NO_PLAINTEXT_SECRETS_IN_POLICY
  {
    const count = secretScan.totalDetected;
    const scanLimitExceeded = Boolean(secretScan.scanLimitExceeded);
    const locations = secretScan.findings.slice(0, 5).map((f) => `${f.path} (${f.kind})`);

    let status = 'PASS';
    let message = 'Deep cleanSecretSafe scan verified zero embedded API keys, bearer tokens, or credential URLs.';
    if (scanLimitExceeded) {
      status = 'FAIL';
      message = `Secret scan limit exceeded (fail-closed; ${count} finding(s) recorded: ${locations.join(', ')}); reduce policy size/depth.`;
    } else if (count > 0) {
      status = 'FAIL';
      message = `Detected ${count} plaintext secret(s) in policy (${locations.join(', ')}${count > 5 ? ', ...' : ''}); values redacted.`;
    }
    pushRule({
      id: 'NO_PLAINTEXT_SECRETS_IN_POLICY',
      index: 7,
      title: 'Zero Plaintext Secrets in Policy',
      category: 'security',
      status,
      message,
      remediation: 'Remove all embedded API keys, bearer tokens, and URL credentials from policy files; pass secrets via environment variables only.',
      observed: {
        secretsDetected: count,
        scanLimitExceeded,
        findings: secretScan.findings.slice(0, 10),
      },
    });
  }

  // Rule 8: SLA_AND_ANOMALY_THRESHOLDS_BOUNDED
  {
    const slaMs = policy.slaMs;
    const z = policy.zThreshold;
    const slaOk = slaMs !== null && slaMs >= B.slaMsMin && slaMs <= B.slaMsMax;
    const zOk = z !== null && z >= B.zThresholdMin && z <= B.zThresholdMax;

    let status = 'PASS';
    let message = `SLA (${slaMs} ms) and anomaly robust-Z (${z}) thresholds are properly bounded.`;
    if (!slaOk || !zOk) {
      status = 'FAIL';
      const issues = [];
      if (!slaOk) issues.push(`slaMs=${slaMs ?? 'unset'} outside [${B.slaMsMin}, ${B.slaMsMax}]`);
      if (!zOk) issues.push(`zThreshold=${z ?? 'unset'} outside [${B.zThresholdMin}, ${B.zThresholdMax}]`);
      message = `SLA / anomaly threshold guardrail failed: ${issues.join('; ')}.`;
    } else if (slaMs > B.slaMsWarn || z > B.zThresholdWarn) {
      status = 'WARN';
      message = `Thresholds within hard limits, but slaMs=${slaMs} ms or zThreshold=${z} is relaxed (recommended <= ${B.slaMsWarn} ms, <= ${B.zThresholdWarn}).`;
    }
    pushRule({
      id: 'SLA_AND_ANOMALY_THRESHOLDS_BOUNDED',
      index: 8,
      title: 'SLA & Anomaly Thresholds Bounded',
      category: 'reliability',
      status,
      message,
      remediation: `Keep slaMs within [${B.slaMsMin}, ${B.slaMsMax}] ms (recommended 10,000–15,000 ms) and zThreshold within [${B.zThresholdMin}, ${B.zThresholdMax}] (recommended 3.0).`,
      observed: { slaMs, zThreshold: z },
    });
  }

  return rules;
}

/* ------------------------------------------------------------------------- */
/* Pure Deterministic Compliance Evaluator                                   */
/* ------------------------------------------------------------------------- */

/**
 * Pure Policy-as-Code compliance evaluator.
 * Evaluates either an explicit `policy` object (validated against prototype pollution)
 * or a built-in preset (`strict-finops` | `balanced-team` | `permissive-dev`).
 */
export function computePolicyCheck({
  policy = null,
  source = POLICY_CHECK_DEFAULT_SOURCE,
  preset = null,
  configLabel = null,
  host = '127.0.0.1',
  authEnabled = false,
  nowMs = Date.now(),
  appVersion = '',
} = {}) {
  const safeNow = resolveSafeNowMs(nowMs);
  const resolvedSource = POLICY_CHECK_SOURCES.includes(String(source)) ? String(source) : POLICY_CHECK_DEFAULT_SOURCE;
  const resolvedPreset =
    resolvedSource === 'preset'
      ? POLICY_CHECK_PRESETS.includes(String(preset))
        ? String(preset)
        : POLICY_CHECK_DEFAULT_PRESET
      : null;

  const rawPolicy =
    policy !== null && policy !== undefined
      ? policy
      : resolvedSource === 'preset'
        ? getPolicyPreset(resolvedPreset)
        : {
            budget: { ...DEFAULT_BUDGET },
            routingRules: { ...DEFAULT_ROUTING_RULES },
            privacy: { ...DEFAULT_PRIVACY_POLICY },
            host,
            authEnabled,
          };

  if (!isPlainObj(rawPolicy)) {
    throw badRequest('policy input must be a plain object');
  }
  assertNoPrototypePollution(rawPolicy);

  // Rule #7 deep secret scan runs over the ENTIRE raw input object BEFORE normalization
  const secretScan = scanPolicyForSecrets(rawPolicy);

  // Normalize into strictly sanitized effective policy snapshot
  const { policy: normalizedPolicy, meta: policyMeta } = extractEffectivePolicy(rawPolicy, { host, authEnabled });

  // Evaluate all 8 enterprise FinOps compliance rules
  const rules = evaluateEightRules(normalizedPolicy, secretScan, policyMeta);

  let passed = 0;
  let warned = 0;
  let failed = 0;
  let rawScore = 0;
  for (const r of rules) {
    if (r.status === 'PASS') passed += 1;
    else if (r.status === 'WARN') warned += 1;
    else failed += 1;
    rawScore += r.points;
  }

  const score = Math.max(0, Math.min(100, Math.round(rawScore)));
  const verdict = failed > 0 ? 'NON_COMPLIANT' : warned > 0 ? 'WARNINGS' : 'COMPLIANT';
  const passRatePct = round2((passed / rules.length) * 100);

  // Deterministic 16-hex SHA-256 fingerprint of the canonicalized sanitized policy
  const policyFingerprint = crypto
    .createHash('sha256')
    .update(canonicalJson(normalizedPolicy), 'utf8')
    .digest('hex')
    .slice(0, 16);

  const remediations = rules
    .filter((r) => r.status !== 'PASS' && r.remediation)
    .sort((a, b) => (a.status === 'FAIL' ? 0 : 1) - (b.status === 'FAIL' ? 0 : 1) || a.index - b.index)
    .map((r) => ({
      ruleId: r.id,
      status: r.status,
      remediation: r.remediation,
    }));

  const safeConfigLabel = configLabel ? sanitizePolicyText(configLabel, MAX_LABEL_LEN, 'policy.json') : null;
  const safeAppVersion = appVersion ? sanitizePolicyText(appVersion, 32, '') : '';

  return {
    format: POLICY_CHECK_FORMAT,
    schemaVersion: POLICY_CHECK_SCHEMA_VERSION,
    appVersion: safeAppVersion,
    generatedAt: new Date(safeNow).toISOString(),
    source: resolvedSource,
    preset: resolvedPreset,
    configLabel: safeConfigLabel,
    policyFingerprint,
    verdict,
    score,
    summary: {
      totalRules: rules.length,
      passed,
      warned,
      failed,
      passRatePct,
      secretsDetected: secretScan.totalDetected,
      zeroSecretLeaks: true,
      zeroOutboundNetwork: true,
      ciGatePass: verdict !== 'NON_COMPLIANT',
    },
    policy: normalizedPolicy,
    rules,
    remediations,
  };
}

/* ------------------------------------------------------------------------- */
/* Read-Only SQLite / Hub Policy Loader                                      */
/* ------------------------------------------------------------------------- */

function readJsonSettingSafe(db, key) {
  try {
    const row = db.prepare('SELECT value_json FROM settings WHERE key = ?').get(key);
    if (!row || typeof row.value_json !== 'string' || !row.value_json.trim()) return null;
    if (Buffer.byteLength(row.value_json, 'utf8') > POLICY_CHECK_MAX_CONFIG_BYTES) return null;
    const parsed = JSON.parse(row.value_json, (k, v) => {
      if (FORBIDDEN_PROTO_KEYS.has(k)) throw badRequest('forbidden prototype key in settings');
      return v;
    });
    return isPlainObj(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

function readPolicyFromSqlite(db, { host = '127.0.0.1', authEnabled = false } = {}) {
  let prevQueryOnly = 0;
  try {
    const row = db.prepare('PRAGMA query_only;').get();
    prevQueryOnly = Number(row && (row.query_only ?? Object.values(row)[0])) || 0;
  } catch {
    prevQueryOnly = 0;
  }
  db.exec('PRAGMA query_only = ON;');
  try {
    const budgetStored = readJsonSettingSafe(db, 'budget') || {};
    const rulesStored = readJsonSettingSafe(db, 'routing_rules') || {};
    const privacyStored = readJsonSettingSafe(db, 'privacy') || {};
    const policyExtra = readJsonSettingSafe(db, 'policy_check') || {};

    return {
      ...policyExtra,
      budget: { ...DEFAULT_BUDGET, ...budgetStored },
      routingRules: { ...DEFAULT_ROUTING_RULES, ...rulesStored },
      privacy: { ...DEFAULT_PRIVACY_POLICY, ...privacyStored },
      server: {
        ...(isPlainObj(policyExtra.server) ? policyExtra.server : {}),
        host:
          (isPlainObj(policyExtra.server) && policyExtra.server.host !== undefined ? policyExtra.server.host : undefined) ??
          policyExtra.host ??
          host,
        authEnabled:
          (isPlainObj(policyExtra.server) && policyExtra.server.authEnabled !== undefined
            ? policyExtra.server.authEnabled
            : undefined) ??
          policyExtra.authEnabled ??
          authEnabled,
      },
    };
  } finally {
    if (!prevQueryOnly) {
      try {
        db.exec('PRAGMA query_only = OFF;');
      } catch {
        // Ignore when DB was opened with { readOnly: true }
      }
    }
  }
}

/**
 * High-level builder accepting:
 *   - `source = 'preset'` (ignores DB/hub; evaluates built-in preset)
 *   - `source = 'config'` (loads `--config <path>` safely with O_NOFOLLOW & <= 256 KB cap)
 *   - `source = 'db'` (reads live policy from Hub, raw DatabaseSync, SQLite path opened `{ readOnly: true }`, or `null` fallback defaults)
 */
export function buildPolicyCheck(hubOrDbOrPath, options = {}, { now = () => Date.now() } = {}) {
  const opts = normalizePolicyCheckOptions(options, { allowConfig: true });
  const { host = '127.0.0.1', authEnabled = false, appVersion = '' } = options || {};
  const nowMs = resolveSafeNowMs(now());

  if (opts.source === 'preset') {
    return computePolicyCheck({
      source: 'preset',
      preset: opts.preset,
      nowMs,
      appVersion,
    });
  }

  if (opts.source === 'config') {
    const loaded = loadPolicyConfigFile(opts.configPath);
    return computePolicyCheck({
      policy: loaded.policy,
      source: 'config',
      configLabel: loaded.configLabel,
      host,
      authEnabled,
      nowMs,
      appVersion,
    });
  }

  // source === 'db'
  if (hubOrDbOrPath && typeof hubOrDbOrPath.getBudget === 'function') {
    const budget = hubOrDbOrPath.getBudget();
    const routingRules =
      typeof hubOrDbOrPath.getRoutingRules === 'function' ? hubOrDbOrPath.getRoutingRules() : { ...DEFAULT_ROUTING_RULES };
    const privacy =
      typeof hubOrDbOrPath.getPrivacyPolicy === 'function'
        ? hubOrDbOrPath.getPrivacyPolicy()
        : { ...DEFAULT_PRIVACY_POLICY };
    let policyExtra = {};
    if (typeof hubOrDbOrPath.getPolicyCheckSettings === 'function') {
      const extra = hubOrDbOrPath.getPolicyCheckSettings();
      if (isPlainObj(extra)) policyExtra = extra;
    } else if (
      typeof hubOrDbOrPath.dbPath === 'string' &&
      hubOrDbOrPath.dbPath &&
      hubOrDbOrPath.dbPath !== ':memory:' &&
      fs.existsSync(hubOrDbOrPath.dbPath)
    ) {
      const roDb = new DatabaseSync(hubOrDbOrPath.dbPath, { readOnly: true });
      try {
        policyExtra = readJsonSettingSafe(roDb, 'policy_check') || {};
      } finally {
        roDb.close();
      }
    }
    return computePolicyCheck({
      policy: {
        ...policyExtra,
        budget,
        routingRules,
        privacy,
        server: {
          ...(isPlainObj(policyExtra.server) ? policyExtra.server : {}),
          host:
            (isPlainObj(policyExtra.server) && policyExtra.server.host !== undefined ? policyExtra.server.host : undefined) ??
            policyExtra.host ??
            host,
          authEnabled:
            (isPlainObj(policyExtra.server) && policyExtra.server.authEnabled !== undefined
              ? policyExtra.server.authEnabled
              : undefined) ??
            policyExtra.authEnabled ??
            authEnabled,
        },
      },
      source: 'db',
      host,
      authEnabled,
      nowMs,
      appVersion,
    });
  }

  if (hubOrDbOrPath && typeof hubOrDbOrPath.prepare === 'function') {
    const policy = readPolicyFromSqlite(hubOrDbOrPath, { host, authEnabled });
    return computePolicyCheck({
      policy,
      source: 'db',
      host,
      authEnabled,
      nowMs,
      appVersion,
    });
  }

  if (typeof hubOrDbOrPath === 'string' && hubOrDbOrPath.trim()) {
    const db = new DatabaseSync(hubOrDbOrPath.trim(), { readOnly: true });
    try {
      const policy = readPolicyFromSqlite(db, { host, authEnabled });
      return computePolicyCheck({
        policy,
        source: 'db',
        host,
        authEnabled,
        nowMs,
        appVersion,
      });
    } finally {
      db.close();
    }
  }

  // No existing DB on disk — evaluate clean safe defaults without creating a DB
  return computePolicyCheck({
    source: 'db',
    host,
    authEnabled,
    nowMs,
    appVersion,
  });
}

/* ------------------------------------------------------------------------- */
/* Renderers: Text, JSON, Markdown, and Airgapped Dark-Mode SVG HTML Report  */
/* ------------------------------------------------------------------------- */

const ALLOWED_VERDICTS = Object.assign(Object.create(null), {
  COMPLIANT: 'COMPLIANT',
  WARNINGS: 'WARNINGS',
  NON_COMPLIANT: 'NON_COMPLIANT',
});

const ALLOWED_STATUSES = Object.assign(Object.create(null), {
  PASS: 'PASS',
  WARN: 'WARN',
  FAIL: 'FAIL',
});

const safeVerdict = (v) => {
  const k = String(v ?? '').toUpperCase();
  return Object.hasOwn(ALLOWED_VERDICTS, k) ? ALLOWED_VERDICTS[k] : 'NON_COMPLIANT';
};

const safeRuleStatus = (v) => {
  const k = String(v ?? '').toUpperCase();
  return Object.hasOwn(ALLOWED_STATUSES, k) ? ALLOWED_STATUSES[k] : 'FAIL';
};

const safeRulesList = (report) =>
  Array.isArray(report && report.rules)
    ? report.rules.filter((r) => r && typeof r === 'object' && !Array.isArray(r)).slice(0, MAX_RENDERED_RULES)
    : [];

const clampScore = (v) => Math.max(0, Math.min(100, Math.round(finiteNum(v))));
const safeRulePts = (rule) => {
  const rawMax = finiteNum(rule && rule.maxPoints);
  const maxPts = rawMax > 0 && rawMax <= 100 ? round2(rawMax) : RULE_MAX_POINTS;
  const rawPts = finiteNum(rule && rule.points);
  const pts = Math.max(0, Math.min(maxPts, round2(rawPts)));
  return { pts, maxPts };
};

export function formatPolicyCheckJson(report) {
  const r = report && typeof report === 'object' ? report : computePolicyCheck();
  return `${JSON.stringify(r, null, 2)}\n`;
}

export function formatPolicyCheckText(report) {
  const r = report && typeof report === 'object' ? report : computePolicyCheck();
  const s = r.summary && typeof r.summary === 'object' ? r.summary : {};
  const rules = safeRulesList(r);
  const verdict = safeVerdict(r.verdict);
  const score = clampScore(r.score);
  const srcDesc =
    r.source === 'preset'
      ? `preset:${policySafeText(r.preset || POLICY_CHECK_DEFAULT_PRESET)}`
      : r.source === 'config'
        ? `config:${policySafeText(r.configLabel || 'policy.json')}`
        : 'db';

  const lines = [
    `AgentRelay Policy-as-Code FinOps Gate [${verdict}] — Score ${score}/100`,
    `Source      : ${srcDesc} | Fingerprint: ${policySafeText(r.policyFingerprint || '0000000000000000')}`,
    `Summary     : ${Math.max(0, Math.round(finiteNum(s.passed)))}/${Math.max(0, Math.round(finiteNum(s.totalRules ?? rules.length)))} PASS | ${Math.max(0, Math.round(finiteNum(s.warned)))} WARN | ${Math.max(0, Math.round(finiteNum(s.failed)))} FAIL | Secrets: ${Math.max(0, Math.round(finiteNum(s.secretsDetected)))} | CI Gate: ${verdict !== 'NON_COMPLIANT' ? 'PASS' : 'BLOCKED'}`,
    '',
    '8-Rule Enterprise FinOps Compliance Breakdown:',
  ];

  if (!rules.length) {
    lines.push('  (no rules evaluated)');
  } else {
    for (let i = 0; i < rules.length; i++) {
      const rule = rules[i];
      const st = safeRuleStatus(rule.status);
      const id = policySafeText(rule.id || `RULE_${i + 1}`);
      const { pts, maxPts } = safeRulePts(rule);
      lines.push(`  ${i + 1}. [${st.padEnd(4)}] ${id} (${pts}/${maxPts}) — ${policySafeText(rule.message || '')}`);
      if (st !== 'PASS' && rule.remediation) {
        lines.push(`     Fix: ${policySafeText(rule.remediation)}`);
      }
    }
  }
  return `${lines.join('\n')}\n`;
}

export function formatPolicyCheckMarkdown(report) {
  const r = report && typeof report === 'object' ? report : computePolicyCheck();
  const s = r.summary && typeof r.summary === 'object' ? r.summary : {};
  const rules = safeRulesList(r);
  const verdict = safeVerdict(r.verdict);
  const score = clampScore(r.score);
  const srcDesc =
    r.source === 'preset'
      ? `preset:${policySafeCode(r.preset || POLICY_CHECK_DEFAULT_PRESET)}`
      : r.source === 'config'
        ? `config:${policySafeCode(r.configLabel || 'policy.json')}`
        : 'db';

  const lines = [
    '# AgentRelay Policy-as-Code FinOps Compliance Gate',
    '',
    `- **Verdict:** \`${verdict}\` · **Compliance Score:** **${score} / 100** · **CI Gate:** \`${verdict !== 'NON_COMPLIANT' ? 'PASS' : 'BLOCKED'}\``,
    `- **Source:** \`${srcDesc}\` · **Policy Fingerprint:** \`${policySafeCode(r.policyFingerprint || '0000000000000000')}\``,
    `- **Rule Totals:** ${Math.max(0, Math.round(finiteNum(s.passed)))} PASS · ${Math.max(0, Math.round(finiteNum(s.warned)))} WARN · ${Math.max(0, Math.round(finiteNum(s.failed)))} FAIL · Secrets Detected: ${Math.max(0, Math.round(finiteNum(s.secretsDetected)))}`,
    '',
    '## 8-Rule Enterprise FinOps Scorecard',
    '',
    '| # | Rule | Status | Score | Finding | Remediation |',
    '|---:|---|---|---:|---|---|',
  ];

  if (!rules.length) {
    lines.push('| - | _none_ | `FAIL` | 0/12.5 | No rules evaluated | — |');
  } else {
    for (let i = 0; i < rules.length; i++) {
      const rule = rules[i];
      const st = safeRuleStatus(rule.status);
      const id = policySafeCode(rule.id || `RULE_${i + 1}`);
      const { pts, maxPts } = safeRulePts(rule);
      const msg = policyMd(rule.message || '');
      const rem = st === 'PASS' ? '—' : policyMd(rule.remediation || '');
      lines.push(`| ${i + 1} | \`${id}\` | \`${st}\` | ${pts}/${maxPts} | ${msg} | ${rem} |`);
    }
  }
  lines.push('');
  return `${lines.join('\n')}\n`;
}

/* ------------------------------------------------------------------------- */
/* Standalone Airgapped Dark-Mode Executive SVG HTML Report                  */
/* ------------------------------------------------------------------------- */

export const POLICY_CHECK_HTML_CSS = `
:root {
  color-scheme: dark;
  --bg: #070b14;
  --surface: #0f172a;
  --surface-2: #162033;
  --ink: #f1f5f9;
  --muted: #94a3b8;
  --line: #23304a;
  --accent: #38bdf8;
  --green: #34d399;
  --green-soft: rgba(52, 211, 153, 0.16);
  --amber: #fbbf24;
  --amber-soft: rgba(251, 191, 36, 0.16);
  --rose: #f87171;
  --rose-soft: rgba(248, 113, 113, 0.16);
  --cyan: #38bdf8;
  --cyan-soft: rgba(56, 189, 248, 0.14);
  --font: system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
  --mono: ui-monospace, "SFMono-Regular", Menlo, Consolas, monospace;
}
* { box-sizing: border-box; }
body { margin: 0; background: var(--bg); color: var(--ink); font: 14px/1.55 var(--font); }
main { max-width: 1120px; margin: 0 auto; padding: 28px 24px 40px; }
header { display: flex; justify-content: space-between; align-items: flex-start; gap: 16px; flex-wrap: wrap; border-bottom: 2px solid var(--accent); padding-bottom: 14px; margin-bottom: 20px; }
h1 { margin: 0 0 4px; font-size: 24px; letter-spacing: -0.02em; }
h2 { margin: 0 0 10px; font-size: 16px; letter-spacing: 0.01em; color: var(--ink); }
.meta { margin: 0; color: var(--muted); font-size: 13px; }
.badges { display: flex; gap: 8px; flex-wrap: wrap; }
.badge { display: inline-block; padding: 3px 10px; border-radius: 999px; font: 800 11.5px/1.5 var(--mono); letter-spacing: 0.05em; border: 1px solid currentColor; }
.b-compliant, .b-pass { color: var(--green); background: var(--green-soft); }
.b-warnings, .b-warn { color: var(--amber); background: var(--amber-soft); }
.b-non-compliant, .b-fail { color: var(--rose); background: var(--rose-soft); }
.b-info { color: var(--cyan); background: var(--cyan-soft); }
section { background: var(--surface); border: 1px solid var(--line); border-radius: 10px; padding: 18px 20px; margin: 0 0 18px; break-inside: avoid; }
.kpis { display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 10px; margin-top: 10px; }
.kpi { background: var(--surface-2); border: 1px solid var(--line); border-radius: 8px; padding: 10px 12px; }
.kpi-label { color: var(--muted); font-size: 11px; text-transform: uppercase; letter-spacing: 0.06em; }
.kpi-value { font: 700 19px/1.3 var(--mono); margin-top: 2px; }
.kpi-note { color: var(--muted); font-size: 12px; margin-top: 2px; }
.chart-wrap { background: var(--surface-2); border: 1px solid var(--line); border-radius: 8px; padding: 14px; }
.chart-title { font-weight: 700; font-size: 13px; margin: 0 0 4px; }
.chart-sub { color: var(--muted); font-size: 12px; margin: 0 0 10px; }
svg.chart { width: 100%; max-width: 1040px; height: auto; display: block; }
.svg-grid { stroke: #23304a; stroke-width: 1; }
.svg-axis { stroke: #475569; stroke-width: 1.2; }
.svg-track { fill: #0f172a; stroke: #23304a; stroke-width: 1; }
.svg-label { fill: #cbd5e1; font-family: ui-monospace, "SFMono-Regular", Menlo, Consolas, monospace; font-size: 11px; }
.svg-val { fill: #f1f5f9; font-family: ui-monospace, "SFMono-Regular", Menlo, Consolas, monospace; font-size: 11px; font-weight: 700; }
.bar-pass { fill: #34d399; fill-opacity: 0.9; }
.bar-warn { fill: #fbbf24; fill-opacity: 0.9; }
.bar-fail { fill: #f87171; fill-opacity: 0.9; }
.legend { display: flex; gap: 14px; flex-wrap: wrap; margin-top: 8px; font-size: 12px; color: var(--muted); }
.leg-item { display: inline-flex; align-items: center; gap: 6px; }
.leg-swatch { display: inline-block; width: 10px; height: 10px; border-radius: 2px; }
.sw-pass { background: #34d399; }
.sw-warn { background: #fbbf24; }
.sw-fail { background: #f87171; }
table { width: 100%; border-collapse: collapse; margin-top: 10px; font-size: 13px; }
th, td { border-bottom: 1px solid var(--line); padding: 7px 8px; text-align: left; vertical-align: top; }
th { color: var(--muted); font-weight: 600; font-size: 12px; text-transform: uppercase; letter-spacing: 0.04em; }
td.num, th.num { text-align: right; font-family: var(--mono); white-space: nowrap; }
.mono { font-family: var(--mono); font-size: 12px; }
.sub { display: block; color: var(--muted); font-size: 12px; margin-top: 2px; }
footer { color: var(--muted); font-size: 12px; text-align: center; margin-top: 20px; }
@media print {
  :root { color-scheme: light; --bg: #ffffff; --surface: #ffffff; --surface-2: #f8fafc; --ink: #0f172a; --muted: #475569; --line: #cbd5e1; }
  body { font-size: 10.5pt; }
  main { max-width: none; padding: 0; }
}
`;

export const POLICY_CHECK_HTML_STYLE_HASH = `sha256-${crypto
  .createHash('sha256')
  .update(POLICY_CHECK_HTML_CSS, 'utf8')
  .digest('base64')}`;
export const POLICY_CHECK_HTML_CSP = `default-src 'none'; style-src '${POLICY_CHECK_HTML_STYLE_HASH}'; img-src 'none'; font-src 'none'; script-src 'none'; connect-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'`;

const VERDICT_CLASS_MAP = Object.assign(Object.create(null), {
  COMPLIANT: 'b-compliant',
  WARNINGS: 'b-warnings',
  NON_COMPLIANT: 'b-non-compliant',
});

const STATUS_CLASS_MAP = Object.assign(Object.create(null), {
  PASS: 'b-pass',
  WARN: 'b-warn',
  FAIL: 'b-fail',
});

const BAR_CLASS_MAP = Object.assign(Object.create(null), {
  PASS: 'bar-pass',
  WARN: 'bar-warn',
  FAIL: 'bar-fail',
});

const fmtSvgCoord = (n) => (Number.isFinite(n) ? n.toFixed(1) : '0.0');

function renderPolicyCheckSvg(report) {
  const rules = safeRulesList(report).slice(0, 8);
  const W = 960;
  const rowH = 30;
  const padL = 290;
  const padR = 96;
  const padT = 18;
  const padB = 18;
  const rowsCount = Math.max(1, rules.length);
  const H = padT + rowsCount * rowH + padB;
  const barAreaW = W - padL - padR;

  const elements = [];
  if (!rules.length) {
    elements.push(
      `<text class="svg-label" x="${fmtSvgCoord(W / 2)}" y="${fmtSvgCoord(H / 2)}" text-anchor="middle">No compliance rules evaluated</text>`
    );
  } else {
    rules.forEach((rule, idx) => {
      const st = safeRuleStatus(rule.status);
      const barCls = Object.hasOwn(BAR_CLASS_MAP, st) ? BAR_CLASS_MAP[st] : 'bar-fail';
      const { pts, maxPts } = safeRulePts(rule);
      const ratio = st === 'FAIL' ? 0.08 : Math.max(0.08, Math.min(1, pts / maxPts));
      const y = padT + idx * rowH;
      const barY = y + 5;
      const barH = 18;
      const fillW = barAreaW * ratio;
      const shortId = sanitizePolicyText(rule.id || `RULE_${idx + 1}`, 36, `RULE_${idx + 1}`);

      elements.push(
        `<text class="svg-label" x="${fmtSvgCoord(padL - 12)}" y="${fmtSvgCoord(y + 18)}" text-anchor="end">${escPolicyHtml(`${idx + 1}. ${shortId}`)}</text>` +
          `<rect class="svg-track" x="${fmtSvgCoord(padL)}" y="${fmtSvgCoord(barY)}" width="${fmtSvgCoord(barAreaW)}" height="${fmtSvgCoord(barH)}" rx="4"/>` +
          `<rect class="${barCls}" x="${fmtSvgCoord(padL)}" y="${fmtSvgCoord(barY)}" width="${fmtSvgCoord(fillW)}" height="${fmtSvgCoord(barH)}" rx="4"/>` +
          `<text class="svg-val" x="${fmtSvgCoord(padL + barAreaW + 10)}" y="${fmtSvgCoord(y + 18)}" text-anchor="start">${escPolicyHtml(`${st} ${round2(pts)}`)}</text>`
      );
    });
  }

  return `<svg class="chart" id="policyCheckSvg" viewBox="0 0 ${W} ${H}" role="img" aria-label="8-Rule Enterprise AI FinOps Compliance Scorecard Bar Chart">
${elements.join('\n')}
</svg>`;
}

/**
 * Standalone, 100% airgapped dark-mode executive SVG HTML report for Policy-as-Code FinOps Gate.
 * Zero <script>, zero on*=, zero inline style=, zero <form>, zero external URLs.
 */
export function formatPolicyCheckHtml(report) {
  const r = report && typeof report === 'object' ? report : computePolicyCheck();
  const s = r.summary && typeof r.summary === 'object' ? r.summary : {};
  const rules = safeRulesList(r);
  const verdict = safeVerdict(r.verdict);
  const verdictClass = Object.hasOwn(VERDICT_CLASS_MAP, verdict) ? VERDICT_CLASS_MAP[verdict] : 'b-non-compliant';
  const score = clampScore(r.score);
  const passed = Math.max(0, Math.round(finiteNum(s.passed)));
  const warned = Math.max(0, Math.round(finiteNum(s.warned)));
  const failed = Math.max(0, Math.round(finiteNum(s.failed)));
  const totalRules = Math.max(rules.length, Math.round(finiteNum(s.totalRules ?? rules.length)));
  const secretsDetected = Math.max(0, Math.round(finiteNum(s.secretsDetected)));
  const ciGatePass = verdict !== 'NON_COMPLIANT';
  const fp = sanitizePolicyText(r.policyFingerprint || '0000000000000000', 32, '0000000000000000');
  const safeGenAt = cleanSecretSafe(String(r.generatedAt || '').replace('T', ' ').replace(/\.\d+Z$/, ' UTC'));
  const srcDesc =
    r.source === 'preset'
      ? `preset:${sanitizePolicyText(r.preset || POLICY_CHECK_DEFAULT_PRESET, 32, POLICY_CHECK_DEFAULT_PRESET)}`
      : r.source === 'config'
        ? `config:${sanitizePolicyText(r.configLabel || 'policy.json', MAX_LABEL_LEN, 'policy.json')}`
        : 'db';

  const kpi = (label, value, note = '') =>
    `<div class="kpi"><div class="kpi-label">${escPolicyHtml(label)}</div><div class="kpi-value">${escPolicyHtml(value)}</div>${note ? `<div class="kpi-note">${escPolicyHtml(note)}</div>` : ''}</div>`;

  const ruleRowsHtml = rules.length
    ? rules
        .map((rule, idx) => {
          const st = safeRuleStatus(rule.status);
          const stClass = Object.hasOwn(STATUS_CLASS_MAP, st) ? STATUS_CLASS_MAP[st] : 'b-fail';
          const { pts, maxPts } = safeRulePts(rule);
          const rem = st === 'PASS' ? '' : String(rule.remediation || '');
          return (
            `<tr><td class="num">${escPolicyHtml(String(idx + 1))}</td>` +
            `<td class="mono">${escPolicyHtml(rule.id || `RULE_${idx + 1}`)}<span class="sub">${escPolicyHtml(rule.title || '')}</span></td>` +
            `<td><span class="badge ${stClass}">${escPolicyHtml(st)}</span></td>` +
            `<td class="num">${escPolicyHtml(`${pts} / ${maxPts}`)}</td>` +
            `<td>${escPolicyHtml(rule.message || '')}${rem ? `<span class="sub">Fix: ${escPolicyHtml(rem)}</span>` : ''}</td></tr>`
          );
        })
        .join('\n')
    : '<tr><td colspan="5">No compliance rules evaluated.</td></tr>';

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="${POLICY_CHECK_HTML_CSP}">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<meta name="color-scheme" content="dark">
<title>AgentRelay Policy-as-Code FinOps Compliance Gate · ${escPolicyHtml(verdict)}</title>
<style>${POLICY_CHECK_HTML_CSS}</style>
</head>
<body>
<main>
<header>
  <div>
    <h1>AgentRelay Policy-as-Code FinOps Compliance Gate</h1>
    <p class="meta">Source: ${escPolicyHtml(srcDesc)} · Fingerprint: ${escPolicyHtml(fp)} · Generated ${escPolicyHtml(safeGenAt)}${r.appVersion ? ` · AgentRelay v${escPolicyHtml(r.appVersion)}` : ''}</p>
  </div>
  <div class="badges">
    <span class="badge ${verdictClass}">${escPolicyHtml(verdict)} · ${escPolicyHtml(String(score))}/100</span>
    <span class="badge ${ciGatePass ? 'b-pass' : 'b-fail'}">CI GATE: ${ciGatePass ? 'PASS' : 'BLOCKED'}</span>
    <span class="badge b-info">AIRGAPPED · 0 NETWORK</span>
  </div>
</header>

<section id="summary">
  <h2>Compliance Gate Summary</h2>
  <p class="meta">Zero-dependency, read-only Policy-as-Code evaluation against 8 Enterprise AI FinOps Compliance Rules with deep cleanSecretSafe redaction.</p>
  <div class="kpis">
    ${kpi('Compliance Score', `${score} / 100`, verdict)}
    ${kpi('Rules Passed', `${passed} / ${totalRules}`, `${round2(totalRules > 0 ? (passed / totalRules) * 100 : 0)}% pass rate`)}
    ${kpi('Warnings', String(warned), warned > 0 ? 'Review recommended' : 'Zero warnings')}
    ${kpi('Failures', String(failed), failed > 0 ? 'Blocks --strict CI gate' : 'Zero failures')}
    ${kpi('Secret Scan', secretsDetected === 0 ? 'CLEAN' : `${secretsDetected} FOUND`, 'cleanSecretSafe deep scan')}
    ${kpi('Policy Fingerprint', fp, 'SHA-256 canonical sanitized')}
  </div>
</section>

<section id="scorecardChart">
  <h2>8-Rule Compliance Scorecard</h2>
  <div class="chart-wrap">
    <p class="chart-title">Enterprise AI FinOps Compliance Breakdown (12.5 pts per rule)</p>
    <p class="chart-sub">Green bars indicate PASS (12.5 pts), amber bars indicate WARN (6.25 pts), and rose bars indicate FAIL (0 pts).</p>
    ${renderPolicyCheckSvg(r)}
    <div class="legend">
      <span class="leg-item"><span class="leg-swatch sw-pass"></span>PASS (12.5 pts)</span>
      <span class="leg-item"><span class="leg-swatch sw-warn"></span>WARN (6.25 pts)</span>
      <span class="leg-item"><span class="leg-swatch sw-fail"></span>FAIL (0 pts)</span>
    </div>
  </div>
</section>

<section id="rulesTable">
  <h2>Rule-by-Rule Compliance Audit &amp; Remediation</h2>
  <table>
    <thead>
      <tr>
        <th scope="col" class="num">#</th>
        <th scope="col">Rule</th>
        <th scope="col">Status</th>
        <th scope="col" class="num">Score</th>
        <th scope="col">Finding &amp; Remediation</th>
      </tr>
    </thead>
    <tbody>
${ruleRowsHtml}
    </tbody>
  </table>
</section>

<footer>AgentRelay Policy-as-Code FinOps Compliance Report · 100% airgapped standalone HTML · zero JavaScript · zero external requests</footer>
</main>
</body>
</html>
`;
}

/** Convenience wrapper returning `{ report, html }`. */
export function buildPolicyCheckHtmlReport(source, options = {}, runtimeOpts = {}) {
  const report = buildPolicyCheck(source, options, runtimeOpts);
  return { report, html: formatPolicyCheckHtml(report) };
}
