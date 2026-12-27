/**
 * v0.6.0 — Provider request policies (zero external dependencies).
 *
 *  1. OpenRouter Zero Data Retention (ZDR) routing guard
 *     Adds `provider: { data_collection: "deny" }` to every overflow / cloud
 *     pay-per-token request on a ZDR-marked route (default: Tier 2 overflow and
 *     any OpenRouter profile), unless explicitly turned off in config.
 *
 *  2. Local LM Studio cold-start wake-up retry
 *     When a routine local completion returns HTTP 400 that looks like an
 *     unloaded model (or matches a configured pattern), fire exactly ONE
 *     lightweight wake-up request (default `POST /v1/responses`, which makes
 *     LM Studio JIT-load the model), then retry the original completion ONCE.
 *     Never more than one wake-up per request, so it can never loop.
 *
 *  3. `runRoutineCompletion` ties both together: local first (with the single
 *     wake-up retry), then fail over to the paid overflow provider with the
 *     ZDR guard applied.
 */

import { VALID_ROUTING_TIERS } from './router.mjs';

/* ------------------------------------------------------------------------- */
/* Shared helpers                                                             */
/* ------------------------------------------------------------------------- */

function isPlainObject(value) {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

function trimBaseUrl(raw) {
  return String(raw || '').trim().replace(/\/+$/, '');
}

export function stripThinkBlocks(text) {
  return String(text || '').replace(/<think>[\s\S]*?<\/think>/gi, '').trim();
}

/**
 * Normalizes a fetch Response (or a minimal test double exposing only
 * `json()` or only `text()`) into `{ ok, status, bodyText, data }`.
 * Reads the body exactly once.
 */
export async function readResponse(res) {
  const status = Number(res?.status) || 0;
  const ok = res?.ok !== undefined ? Boolean(res.ok) : status >= 200 && status < 300;
  let bodyText = '';
  let data = null;
  try {
    if (typeof res?.text === 'function') {
      bodyText = String((await res.text()) ?? '');
      if (bodyText) {
        try {
          data = JSON.parse(bodyText);
        } catch {
          data = null;
        }
      }
    } else if (typeof res?.json === 'function') {
      data = await res.json();
      bodyText = data === undefined || data === null ? '' : JSON.stringify(data);
    }
  } catch {
    // Unreadable body: keep status, treat body as empty
  }
  return { ok, status, bodyText, data };
}

function extractCompletionText(data) {
  const first = data?.choices?.[0];
  return stripThinkBlocks(first?.text ?? first?.message?.content ?? '');
}

/* ------------------------------------------------------------------------- */
/* 1. Zero Data Retention (ZDR) routing guard                                 */
/* ------------------------------------------------------------------------- */

export const DEFAULT_PRIVACY_POLICY = Object.freeze({
  // Safe default: ZDR-marked routes always send provider.data_collection = "deny"
  denyDataCollection: true,
  // Routing tiers that are ZDR-marked by default (OpenRouter profiles always are)
  zdrTiers: Object.freeze(['overflow']),
  // Per-AI overrides: { [agentId]: true | false }
  agentOverrides: Object.freeze({}),
});

export function isOpenRouterTarget(value) {
  return /openrouter/i.test(String(value || ''));
}

function parseBoolean(value, label) {
  if (typeof value === 'boolean') return value;
  if (value === 1 || value === 0) return Boolean(value);
  const s = String(value ?? '').trim().toLowerCase();
  if (['true', '1', 'yes', 'on', 'deny'].includes(s)) return true;
  if (['false', '0', 'no', 'off', 'allow'].includes(s)) return false;
  throw new Error(`${label} must be true or false`);
}

/**
 * Validates and merges a privacy policy patch over a base policy.
 * `agentOverrides` entries set to null/"clear" remove that override.
 */
export function normalizePrivacyPolicy(patch = {}, base = DEFAULT_PRIVACY_POLICY) {
  if (!isPlainObject(patch)) throw new Error('privacy must be an object');
  const next = {
    denyDataCollection: base.denyDataCollection !== false,
    zdrTiers: [...(Array.isArray(base.zdrTiers) ? base.zdrTiers : DEFAULT_PRIVACY_POLICY.zdrTiers)],
    agentOverrides: { ...(isPlainObject(base.agentOverrides) ? base.agentOverrides : {}) },
  };

  // Accept `zdr` as an alias for `denyDataCollection`
  const denyRaw = patch.denyDataCollection !== undefined ? patch.denyDataCollection : patch.zdr;
  if (denyRaw !== undefined) next.denyDataCollection = parseBoolean(denyRaw, 'privacy.denyDataCollection');

  if (patch.zdrTiers !== undefined) {
    if (!Array.isArray(patch.zdrTiers)) throw new Error('privacy.zdrTiers must be an array');
    const tiers = [...new Set(patch.zdrTiers.map((t) => String(t || '').trim().toLowerCase()).filter(Boolean))];
    for (const t of tiers) {
      if (!VALID_ROUTING_TIERS.has(t)) {
        throw new Error(`privacy.zdrTiers contains invalid tier "${t}" (expected ${[...VALID_ROUTING_TIERS].join(', ')})`);
      }
    }
    next.zdrTiers = tiers;
  }

  if (patch.agentOverrides !== undefined) {
    if (!isPlainObject(patch.agentOverrides)) throw new Error('privacy.agentOverrides must be an object');
    for (const [rawId, value] of Object.entries(patch.agentOverrides)) {
      const id = String(rawId || '').trim();
      if (!id || id.length > 200) throw new Error('privacy.agentOverrides keys must be 1-200 character AI ids');
      if (value === null || value === undefined || value === 'clear' || value === 'default') {
        delete next.agentOverrides[id];
      } else {
        next.agentOverrides[id] = parseBoolean(value, `privacy.agentOverrides.${id}`);
      }
    }
  }
  return next;
}

/**
 * Decide whether a request must carry `provider.data_collection = "deny"`.
 * Precedence: explicit per-request override → per-AI override → policy for
 * ZDR-marked routes (overflow tier / OpenRouter profiles) → not a ZDR route.
 */
export function resolveDenyDataCollection({ agent = null, policy = DEFAULT_PRIVACY_POLICY, override } = {}) {
  const p = normalizePrivacyPolicy({}, policy || DEFAULT_PRIVACY_POLICY);
  if (override !== undefined && override !== null && override !== '') {
    return { deny: parseBoolean(override, 'denyDataCollection'), source: 'request', zdrRoute: true };
  }
  const agentId = agent?.id ? String(agent.id) : '';
  if (agentId && Object.prototype.hasOwnProperty.call(p.agentOverrides, agentId)) {
    return { deny: p.agentOverrides[agentId], source: 'agent', zdrRoute: true };
  }
  const tier = String(agent?.tier || agent?.routingTier || '').toLowerCase();
  const zdrRoute =
    !agent ||
    p.zdrTiers.includes(tier) ||
    isOpenRouterTarget(agent?.provider) ||
    isOpenRouterTarget(agent?.endpointUrl) ||
    isOpenRouterTarget(agent?.baseUrl);
  if (zdrRoute) return { deny: p.denyDataCollection, source: 'policy', zdrRoute: true };
  return { deny: false, source: 'not-zdr-route', zdrRoute: false };
}

/**
 * Returns a copy of an OpenAI/OpenRouter-style payload with the ZDR guard applied.
 * When enforced, `provider.data_collection` is forced to "deny" (even if the
 * caller passed "allow") and other provider routing keys are preserved.
 */
export function applyZdrGuard(payload = {}, { denyDataCollection = true } = {}) {
  const out = { ...(isPlainObject(payload) ? payload : {}) };
  if (denyDataCollection) {
    out.provider = { ...(isPlainObject(out.provider) ? out.provider : {}), data_collection: 'deny' };
  }
  return out;
}

export function assertZdrPayload(payload) {
  if (payload?.provider?.data_collection !== 'deny') {
    throw new Error('ZDR guard: refusing to send overflow request without provider.data_collection = "deny"');
  }
  return true;
}

export const DEFAULT_OVERFLOW_BASE_URL = 'https://openrouter.ai/api/v1';

export function buildOverflowRequest({
  baseUrl = DEFAULT_OVERFLOW_BASE_URL,
  apiKey = '',
  model,
  prompt,
  messages,
  maxTokens,
  temperature,
  extra = {},
  denyDataCollection = true,
} = {}) {
  if (!model) throw new Error('overflow model is required');
  const base = trimBaseUrl(baseUrl) || DEFAULT_OVERFLOW_BASE_URL;
  const url = /\/chat\/completions$/i.test(base) ? base : `${base}/chat/completions`;
  const chatMessages =
    Array.isArray(messages) && messages.length ? messages : [{ role: 'user', content: String(prompt ?? '') }];
  const raw = {
    ...(isPlainObject(extra) ? extra : {}),
    model,
    messages: chatMessages,
    ...(maxTokens !== undefined ? { max_tokens: Number(maxTokens) } : {}),
    ...(temperature !== undefined ? { temperature: Number(temperature) } : {}),
  };
  const payload = applyZdrGuard(raw, { denyDataCollection });
  if (denyDataCollection) assertZdrPayload(payload);
  const headers = { 'Content-Type': 'application/json' };
  if (apiKey) headers.Authorization = `Bearer ${apiKey}`;
  return { url, payload, init: { method: 'POST', headers, body: JSON.stringify(payload) } };
}

export async function callOverflowProvider({ fetchImpl = globalThis.fetch, timeoutMs = 120000, ...requestOptions } = {}) {
  const { url, payload, init } = buildOverflowRequest(requestOptions);
  const res = await fetchImpl(url, {
    ...init,
    signal: AbortSignal.timeout(Math.max(1000, Number(timeoutMs) || 120000)),
  });
  const parsed = await readResponse(res);
  if (!parsed.ok) {
    const err = new Error(`Overflow provider returned HTTP ${parsed.status}`);
    err.status = parsed.status;
    throw err;
  }
  const usage = parsed.data?.usage || {};
  return {
    url,
    payload,
    zdr: payload?.provider?.data_collection === 'deny',
    text: extractCompletionText(parsed.data),
    data: parsed.data,
    usage: {
      inputTokens: Number(usage.prompt_tokens) || 0,
      outputTokens: Number(usage.completion_tokens) || 0,
      costUsd: Number.isFinite(Number(usage.cost)) ? Number(usage.cost) : null,
    },
  };
}

/* ------------------------------------------------------------------------- */
/* 2. Local LM Studio cold-start wake-up retry                                */
/* ------------------------------------------------------------------------- */

/** Hard limit: never more than ONE wake-up request per completion request. */
export const MAX_WAKE_ATTEMPTS = 1;

export const DEFAULT_COLD_START_POLICY = Object.freeze({
  enabled: true,
  statuses: Object.freeze([400]),
  patterns: Object.freeze([
    'no models? (are )?loaded',
    'model (is )?not loaded',
    'model[^\\n]{0,80}(unloaded|not (yet )?loaded|not found)',
    'failed to load( the)? model',
    'load (a|the) model',
  ]),
  // LM Studio sometimes answers an unloaded model with a bare 400 and no body
  matchEmptyBody: true,
  wakeEndpoint: '/v1/responses',
  wakePayload: Object.freeze({ input: 'ping', max_output_tokens: 1 }),
  wakeTimeoutMs: 90000,
});

const MAX_PATTERN_MESSAGE_CHARS = 4096;

/**
 * Static linear-time ReDoS guard for user-supplied regex patterns.
 * Rejects backreferences, lookarounds, nested/repeated quantifiers inside
 * quantified groups, alternations inside quantified groups, huge repetition
 * bounds, and excessive unbounded quantifiers.
 */
export function isSafeRegexPattern(src) {
  if (typeof src !== 'string' || !src || src.length > 200) return false;
  let inClass = false;
  let unboundedCount = 0;
  // Stack of open groups: { hasQuantifier: boolean, hasAlternation: boolean }
  const groupStack = [];

  const readQuantifier = (idx) => {
    const ch = src[idx];
    if (ch === '*') return { end: idx + 1, repeating: true, unbounded: true, valid: true };
    if (ch === '+') return { end: idx + 1, repeating: true, unbounded: true, valid: true };
    if (ch === '?') return { end: idx + 1, repeating: false, unbounded: false, valid: true };
    if (ch === '{') {
      const rest = src.slice(idx);
      const m = rest.match(/^\{(\d+)(?:,(\d*))?\}/);
      if (m) {
        const min = Number(m[1]);
        const hasComma = rest[m[1].length + 1] === ',';
        const max = !hasComma ? min : m[2] === '' ? Infinity : Number(m[2]);
        if (min > 100 || (Number.isFinite(max) && max > 100)) {
          return { end: idx + m[0].length, repeating: true, unbounded: true, valid: false };
        }
        return {
          end: idx + m[0].length,
          repeating: max > 1,
          unbounded: !Number.isFinite(max),
          valid: true,
        };
      }
    }
    return null;
  };

  for (let i = 0; i < src.length; i++) {
    const ch = src[i];
    if (ch === '\\') {
      const next = src[i + 1];
      if (!next) return false;
      // Reject backreferences (\1..\9, \k<name>) outside character classes
      if (!inClass && ((next >= '1' && next <= '9') || next === 'k')) return false;
      i++;
      continue;
    }
    if (inClass) {
      if (ch === ']') inClass = false;
      continue;
    }
    if (ch === '[') {
      inClass = true;
      continue;
    }
    if (ch === '(') {
      // Reject lookarounds (?=...), (?!...), (?<=...), (?<!...)
      if (src[i + 1] === '?') {
        const c2 = src[i + 2];
        if (c2 === '=' || c2 === '!') return false;
        if (c2 === '<' && (src[i + 3] === '=' || src[i + 3] === '!')) return false;
      }
      groupStack.push({ hasQuantifier: false, hasAlternation: false });
      continue;
    }
    if (ch === '|') {
      if (groupStack.length > 0) {
        groupStack[groupStack.length - 1].hasAlternation = true;
      }
      continue;
    }
    if (ch === ')') {
      const closed = groupStack.pop();
      if (!closed) return false;
      const q = readQuantifier(i + 1);
      if (q) {
        if (!q.valid) return false;
        if (q.repeating && (closed.hasQuantifier || closed.hasAlternation)) return false;
        if (q.unbounded) {
          unboundedCount++;
          if (unboundedCount > 2) return false;
        }
        if (groupStack.length > 0) {
          groupStack[groupStack.length - 1].hasQuantifier = true;
        }
        i = q.end - 1;
        // Skip optional lazy modifier '?'
        if (src[i + 1] === '?') i++;
      } else if (groupStack.length > 0) {
        if (closed.hasQuantifier) groupStack[groupStack.length - 1].hasQuantifier = true;
        if (closed.hasAlternation) groupStack[groupStack.length - 1].hasAlternation = true;
      }
      continue;
    }
    if (ch === '*' || ch === '+' || ch === '?' || ch === '{') {
      const q = readQuantifier(i);
      if (q) {
        if (!q.valid) return false;
        if (q.unbounded) {
          unboundedCount++;
          if (unboundedCount > 2) return false;
        }
        if (groupStack.length > 0) {
          groupStack[groupStack.length - 1].hasQuantifier = true;
        }
        i = q.end - 1;
        if (src[i + 1] === '?') i++;
      }
    }
  }
  return !inClass && groupStack.length === 0;
}

/**
 * Validates and merges a cold-start policy patch over a base policy.
 * The wake endpoint must be a path on the SAME local server (no scheme/host).
 */
export function normalizeColdStartPolicy(patch = {}, base = DEFAULT_COLD_START_POLICY) {
  if (patch === null || patch === undefined) patch = {};
  if (!isPlainObject(patch)) throw new Error('coldStart must be an object');
  const b = isPlainObject(base) ? base : DEFAULT_COLD_START_POLICY;
  const next = {
    enabled: b.enabled !== false,
    statuses: [...(Array.isArray(b.statuses) ? b.statuses : DEFAULT_COLD_START_POLICY.statuses)],
    patterns: [...(Array.isArray(b.patterns) ? b.patterns : DEFAULT_COLD_START_POLICY.patterns)],
    matchEmptyBody: b.matchEmptyBody !== false,
    wakeEndpoint: b.wakeEndpoint || DEFAULT_COLD_START_POLICY.wakeEndpoint,
    wakePayload: { ...(isPlainObject(b.wakePayload) ? b.wakePayload : DEFAULT_COLD_START_POLICY.wakePayload) },
    wakeTimeoutMs: Number(b.wakeTimeoutMs) || DEFAULT_COLD_START_POLICY.wakeTimeoutMs,
  };

  if (patch.enabled !== undefined) next.enabled = parseBoolean(patch.enabled, 'coldStart.enabled');
  if (patch.matchEmptyBody !== undefined) next.matchEmptyBody = parseBoolean(patch.matchEmptyBody, 'coldStart.matchEmptyBody');

  if (patch.statuses !== undefined) {
    if (!Array.isArray(patch.statuses) || !patch.statuses.length) throw new Error('coldStart.statuses must be a non-empty array');
    const statuses = [...new Set(patch.statuses.map(Number))];
    for (const s of statuses) {
      if (!Number.isInteger(s) || s < 400 || s > 599) throw new Error('coldStart.statuses must be HTTP error codes (400-599)');
    }
    next.statuses = statuses;
  }

  if (patch.patterns !== undefined) {
    if (!Array.isArray(patch.patterns) || patch.patterns.length > 20) {
      throw new Error('coldStart.patterns must be an array of up to 20 regular expressions');
    }
    const patterns = [];
    for (const raw of patch.patterns) {
      const src = String(raw ?? '').trim();
      if (!src) continue;
      if (src.length > 200) throw new Error('coldStart.patterns entries must be 200 characters or fewer');
      try {
        new RegExp(src, 'i');
      } catch {
        throw new Error(`coldStart.patterns contains an invalid regular expression: ${src}`);
      }
      if (!isSafeRegexPattern(src)) {
        throw new Error(`coldStart.patterns contains an unsafe regular expression (potential ReDoS): ${src}`);
      }
      patterns.push(src);
    }
    next.patterns = patterns;
  }

  if (patch.wakeEndpoint !== undefined) {
    const ep = String(patch.wakeEndpoint || '').trim();
    if (!ep.startsWith('/') || ep.startsWith('//') || /[\s\\]/.test(ep) || ep.includes('://') || ep.length > 200) {
      throw new Error('coldStart.wakeEndpoint must be a path on the local AI server, e.g. "/v1/responses"');
    }
    next.wakeEndpoint = ep;
  }

  if (patch.wakePayload !== undefined) {
    if (!isPlainObject(patch.wakePayload)) throw new Error('coldStart.wakePayload must be a JSON object');
    if (JSON.stringify(patch.wakePayload).length > 4096) throw new Error('coldStart.wakePayload must be under 4 KB');
    next.wakePayload = { ...patch.wakePayload };
  }

  if (patch.wakeTimeoutMs !== undefined) {
    const ms = Number(patch.wakeTimeoutMs);
    if (!Number.isFinite(ms) || ms < 1000 || ms > 600000) throw new Error('coldStart.wakeTimeoutMs must be between 1000 and 600000');
    next.wakeTimeoutMs = Math.floor(ms);
  }
  return next;
}

/**
 * True when a failed local completion looks like an unloaded / cold model.
 */
export function isColdStartResponse({ status, bodyText = '', data } = {}, policy = DEFAULT_COLD_START_POLICY) {
  const p = normalizeColdStartPolicy({}, policy);
  if (!p.enabled) return false;
  if (!p.statuses.includes(Number(status))) return false;
  const text = String(bodyText || '').trim();
  if (!text) return p.matchEmptyBody;
  if (!p.patterns.length) return true;
  let parsed = data;
  if (parsed === undefined || parsed === null) {
    try {
      parsed = JSON.parse(text);
    } catch {
      parsed = null;
    }
  }
  const message = [
    typeof parsed?.error === 'string' ? parsed.error : parsed?.error?.message,
    parsed?.message,
    text,
  ]
    .filter(Boolean)
    .join(' \n ')
    .slice(0, MAX_PATTERN_MESSAGE_CHARS);
  return p.patterns.some((src) => {
    if (!isSafeRegexPattern(src)) return false;
    try {
      return new RegExp(src, 'i').test(message);
    } catch {
      return false;
    }
  });
}

/**
 * Fires ONE lightweight wake-up request at the local server. Never throws.
 */
export async function wakeLocalModel({ baseUrl, model, policy = DEFAULT_COLD_START_POLICY, fetchImpl = globalThis.fetch } = {}) {
  const p = normalizeColdStartPolicy({}, policy);
  const base = trimBaseUrl(baseUrl);
  const url = `${base}${p.wakeEndpoint}`;
  try {
    const res = await fetchImpl(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ...(model ? { model } : {}), ...p.wakePayload }),
      redirect: 'error',
      signal: AbortSignal.timeout(p.wakeTimeoutMs),
    });
    const parsed = await readResponse(res);
    return { ok: parsed.ok, status: parsed.status, url, error: parsed.ok ? '' : `HTTP ${parsed.status}` };
  } catch (err) {
    return { ok: false, status: null, url, error: err?.message || 'wake-up request failed' };
  }
}

/**
 * Run `attempt()` (returns a fetch Response). If it fails with a cold-start
 * signature, call `wake()` exactly once and — only if the wake-up succeeded —
 * retry `attempt()` exactly once. Returns the normalized final response plus
 * a `coldStart` trace. Never wakes more than once, never retries more than once.
 */
export async function withColdStartRetry({ attempt, wake, policy = DEFAULT_COLD_START_POLICY } = {}) {
  if (typeof attempt !== 'function') throw new Error('attempt function is required');
  const p = normalizeColdStartPolicy({}, policy);
  const trace = {
    coldStartDetected: false,
    wakeAttempts: 0,
    wakeOk: null,
    wakeStatus: null,
    wakeError: '',
    retried: false,
    recovered: false,
    initialStatus: null,
  };

  const first = await readResponse(await attempt());
  trace.initialStatus = first.status;
  if (first.ok || !isColdStartResponse(first, p) || typeof wake !== 'function') {
    return { ...first, coldStart: trace };
  }

  trace.coldStartDetected = true;
  trace.wakeAttempts = MAX_WAKE_ATTEMPTS;
  let wakeResult;
  try {
    wakeResult = await wake();
  } catch (err) {
    wakeResult = { ok: false, status: null, error: err?.message || 'wake-up request failed' };
  }
  trace.wakeOk = Boolean(wakeResult?.ok);
  trace.wakeStatus = wakeResult?.status ?? null;
  trace.wakeError = trace.wakeOk ? '' : String(wakeResult?.error || (wakeResult?.status ? `HTTP ${wakeResult.status}` : 'wake-up failed'));
  if (!trace.wakeOk) {
    return { ...first, coldStart: trace };
  }

  trace.retried = true;
  const second = await readResponse(await attempt());
  trace.recovered = second.ok;
  return { ...second, coldStart: trace };
}

/* ------------------------------------------------------------------------- */
/* 3. Routine completion: local (with single wake-up) → ZDR overflow          */
/* ------------------------------------------------------------------------- */

/**
 * @param {object} opts
 * @param {string} opts.prompt
 * @param {{baseUrl:string, model?:string, agentId?:string}} [opts.local]
 * @param {{baseUrl?:string, apiKey?:string, model:string, agentId?:string, agent?:object, denyDataCollection?:boolean}} [opts.overflow]
 * @param {object} [opts.coldStartPolicy]
 * @param {object} [opts.privacyPolicy]
 * @param {object} [opts.hub]  When given, the run is recorded in the savings ledger.
 */
export async function runRoutineCompletion({
  prompt,
  local = null,
  overflow = null,
  coldStartPolicy,
  privacyPolicy,
  fetchImpl = globalThis.fetch,
  maxTokens = 250,
  temperature = 0.3,
  stop,
  timeoutMs = 30000,
  hub = null,
  workspace,
  taskType = 'routine',
} = {}) {
  if (typeof prompt !== 'string' || !prompt.trim()) throw new Error('prompt is required');
  const csPolicy = normalizeColdStartPolicy(
    {},
    coldStartPolicy || (typeof hub?.getColdStartPolicy === 'function' ? hub.getColdStartPolicy() : DEFAULT_COLD_START_POLICY)
  );
  const pvPolicy =
    privacyPolicy || (typeof hub?.getPrivacyPolicy === 'function' ? hub.getPrivacyPolicy() : DEFAULT_PRIVACY_POLICY);

  let coldStart = null;
  let localError = '';

  const record = (entry) => {
    if (!hub || typeof hub.logSavings !== 'function') return null;
    try {
      return hub.logSavings({ workspace, taskType, ...entry }).entry;
    } catch {
      return null;
    }
  };

  if (local?.baseUrl) {
    const base = trimBaseUrl(local.baseUrl);
    const body = JSON.stringify({
      ...(local.model ? { model: local.model } : {}),
      prompt,
      max_tokens: maxTokens,
      temperature,
      ...(stop ? { stop } : {}),
    });
    const localStarted = Date.now();
    try {
      const result = await withColdStartRetry({
        policy: csPolicy,
        attempt: () =>
          fetchImpl(`${base}/v1/completions`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body,
            redirect: 'error',
            signal: AbortSignal.timeout(Math.max(1000, Number(timeoutMs) || 30000)),
          }),
        wake: () => wakeLocalModel({ baseUrl: base, model: local.model, policy: csPolicy, fetchImpl }),
      });
      coldStart = result.coldStart;
      if (result.ok) {
        const text = extractCompletionText(result.data);
        if (text) {
          const ledgerEntry = record({
            tier: 'local',
            agentId: local.agentId,
            provider: local.agentId ? undefined : 'local',
            inputChars: prompt.length,
            outputChars: text.length,
            model: local.model || undefined,
            latencyMs: Date.now() - localStarted,
            notes: coldStart.recovered ? 'local cold-start recovered after 1 wake-up' : '',
          });
          return { ok: true, tier: 'local', text, failover: false, failoverReason: '', coldStart, zdr: null, ledgerEntry };
        }
        localError = 'local AI returned an empty response';
      } else {
        localError = `local AI returned HTTP ${result.status}${
          coldStart.coldStartDetected && !coldStart.wakeOk ? ` (wake-up failed: ${coldStart.wakeError})` : ''
        }`;
      }
    } catch (err) {
      localError = `local AI unreachable (${err?.message || 'error'})`;
    }
  } else {
    localError = 'no local AI configured';
  }

  // v0.9.0 — per-workspace policy: its own monthly cap blocks the paid call, and requireZdr forces "deny"
  const wsGuard =
    overflow?.model && typeof hub?.checkWorkspaceOverflow === 'function' ? hub.checkWorkspaceOverflow({ workspace }) : null;
  if (wsGuard && !wsGuard.allowed) {
    const err = new Error(`Routine completion failed: ${localError}, and Tier 2 overflow is blocked: ${wsGuard.reason}`);
    err.coldStart = coldStart;
    err.workspaceCapExceeded = true;
    throw err;
  }

  if (overflow?.model) {
    let decision = resolveDenyDataCollection({
      agent: overflow.agent || { id: overflow.agentId, tier: 'overflow', provider: overflow.provider || 'openrouter' },
      policy: pvPolicy,
      override: overflow.denyDataCollection,
    });
    // Only a stored (configured) workspace policy overrides the global ZDR setting
    if (wsGuard?.policy?.configured && wsGuard.policy.requireZdr && !decision.deny) {
      decision = { deny: true, source: 'workspace', zdrRoute: true };
    }
    const overflowStarted = Date.now();
    const res = await callOverflowProvider({
      fetchImpl,
      baseUrl: overflow.baseUrl,
      apiKey: overflow.apiKey,
      model: overflow.model,
      prompt,
      maxTokens: overflow.maxTokens ?? maxTokens,
      temperature,
      extra: overflow.extra,
      denyDataCollection: decision.deny,
      timeoutMs: overflow.timeoutMs,
    });
    const ledgerEntry = record({
      tier: 'overflow',
      agentId: overflow.agentId,
      provider: overflow.agentId ? undefined : overflow.provider || 'openrouter',
      ...(res.usage.inputTokens ? { inputTokensEst: res.usage.inputTokens } : { inputChars: prompt.length }),
      ...(res.usage.outputTokens ? { outputTokensEst: res.usage.outputTokens } : { outputChars: res.text.length }),
      ...(res.usage.costUsd !== null ? { actualCostUsd: res.usage.costUsd } : {}),
      model: overflow.model,
      latencyMs: Date.now() - overflowStarted,
      fallback: true,
      notes: `failover from local: ${localError}`.slice(0, 500),
    });
    return {
      ok: true,
      tier: 'overflow',
      text: res.text,
      failover: true,
      failoverReason: localError,
      coldStart,
      zdr: res.zdr,
      zdrSource: decision.source,
      usage: res.usage,
      ledgerEntry,
    };
  }

  const err = new Error(`Routine completion failed: ${localError}, and no overflow provider is configured`);
  err.coldStart = coldStart;
  throw err;
}
