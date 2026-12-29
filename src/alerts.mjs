/**
 * v1.1.0 — SSRF-safe budget alert webhooks.
 *
 * An optional webhook (Slack / Discord / n8n / any HTTPS endpoint) is notified when the
 * Tier 2 budget reaches `warning` (alert threshold) or `exceeded` (hard cap).
 *
 * Security model:
 *  - `validateAlertWebhookUrl()` only accepts `https://` URLs (plus `http://127.0.0.1` /
 *    `http://localhost` for local testing). It blocks cloud metadata endpoints
 *    (169.254.169.254, the whole 169.254.0.0/16 link-local range, metadata.google.internal,
 *    100.100.100.200, fd00:ec2::254), 0.0.0.0/8, other loopback addresses, multicast /
 *    broadcast, IPv6 link-local fe80::/10 (also inside IPv4-mapped IPv6), and any URL with
 *    embedded credentials (`user:pass@`).
 *  - At send time the host name is resolved and every address is re-checked (DNS rebinding).
 *  - Requests use `redirect: 'error'` and `AbortSignal.timeout(5000)`.
 *  - The stored URL is a secret (webhook paths and query strings usually carry tokens). It is
 *    never returned by the API (only `maskWebhookUrl()`), never put in snapshots, logs,
 *    `/api/health`, or error messages — errors never echo the URL or raw fetch error text.
 *
 * Zero dependencies: node: built-ins only.
 */

import dns from 'node:dns';
import net from 'node:net';

export const ALERT_EVENTS = Object.freeze(['warning', 'exceeded']);
export const ALERT_WEBHOOK_TIMEOUT_MS = 5000;
export const MAX_WEBHOOK_URL_LENGTH = 2048;
export const MAX_COOLDOWN_MINUTES = 10080; // 7 days
export const DEFAULT_ALERT_WEBHOOK = Object.freeze({
  enabled: false,
  url: '',
  events: Object.freeze(['warning', 'exceeded']),
  cooldownMinutes: 60,
});

const LOCAL_TEST_HOSTS = new Set(['127.0.0.1', 'localhost']);
const BLOCKED_HOSTNAMES = new Set([
  'metadata.google.internal',
  'metadata.goog',
  'metadata',
  'instance-data',
  'instance-data.ec2.internal',
]);
// eslint-disable-next-line no-control-regex
const CONTROL_OR_SPACE_RE = /[\x00-\x20\x7f-\x9f\u2028\u2029]/;

function isPlainObject(v) {
  return Boolean(v) && typeof v === 'object' && !Array.isArray(v);
}

/* ------------------------------------------------------------------------- */
/* Address classification                                                     */
/* ------------------------------------------------------------------------- */

function ipv4Octets(ip) {
  if (net.isIPv4(ip) !== true) return null;
  return ip.split('.').map(Number);
}

/** Expand an IPv6 address (no brackets, no zone) to 8 numeric hextets, or null. */
export function expandIPv6(ip) {
  if (!net.isIPv6(ip)) return null;
  let addr = ip.toLowerCase();
  // Trailing dotted IPv4 (e.g. ::ffff:169.254.169.254) → two hextets
  const dotted = addr.match(/^(.*:)(\d+\.\d+\.\d+\.\d+)$/);
  if (dotted) {
    const o = ipv4Octets(dotted[2]);
    if (!o) return null;
    addr = `${dotted[1]}${((o[0] << 8) | o[1]).toString(16)}:${((o[2] << 8) | o[3]).toString(16)}`;
  }
  const [head, tail] = addr.includes('::') ? addr.split('::') : [addr, null];
  const h = head ? head.split(':') : [];
  const t = tail ? tail.split(':') : [];
  const fill = tail === null ? 0 : 8 - h.length - t.length;
  if (fill < 0) return null;
  const parts = [...h, ...Array(fill).fill('0'), ...t].map((x) => parseInt(x || '0', 16));
  return parts.length === 8 && parts.every((n) => Number.isInteger(n) && n >= 0 && n <= 0xffff) ? parts : null;
}

function classifyIPv4(o) {
  const [a, b, c, d] = o;
  if (a === 0) return '0.0.0.0/8 (this network)';
  if (a === 169 && b === 254) return c === 169 && d === 254 ? 'cloud metadata endpoint' : 'link-local 169.254.0.0/16 (cloud metadata range)';
  if (a === 100 && b === 100 && c === 100 && d === 200) return 'cloud metadata endpoint';
  if (a === 127) return 'loopback';
  if (a >= 224 && a <= 239) return 'multicast';
  if (a === 255 && b === 255 && c === 255 && d === 255) return 'broadcast';
  if (a >= 240) return 'reserved';
  return null;
}

/**
 * Returns a short reason string when an IP address must never receive a webhook,
 * or null when it is allowed. `allowLoopback` only permits 127.0.0.1 / ::1 exactly.
 */
export function blockedAddressReason(ip, { allowLoopback = false } = {}) {
  const raw = String(ip || '').trim().replace(/^\[|\]$/g, '').replace(/%.*$/, '');
  const v4 = ipv4Octets(raw);
  if (v4) {
    if (allowLoopback && raw === '127.0.0.1') return null;
    return classifyIPv4(v4);
  }
  const h = expandIPv6(raw);
  if (!h) return null;
  if (h.every((x) => x === 0)) return 'unspecified address ::';
  if (h.slice(0, 7).every((x) => x === 0) && h[7] === 1) return allowLoopback ? null : 'loopback';
  if ((h[0] & 0xffc0) === 0xfe80) return 'IPv6 link-local fe80::/10';
  if ((h[0] & 0xffc0) === 0xfec0) return 'IPv6 site-local fec0::/10';
  if ((h[0] & 0xff00) === 0xff00) return 'multicast';
  if (h[0] === 0xfd00 && h[1] === 0x0ec2 && h.slice(2, 7).every((x) => x === 0) && h[7] === 0x254) return 'cloud metadata endpoint';
  const embeddedV4 = [h[6] >> 8, h[6] & 0xff, h[7] >> 8, h[7] & 0xff];
  // NAT64 well-known prefix 64:ff9b::/96 (RFC 6052)
  if (h[0] === 0x0064 && h[1] === 0xff9b && h.slice(2, 6).every((x) => x === 0)) {
    return classifyIPv4(embeddedV4) || 'IPv6 NAT64 64:ff9b::/96';
  }
  // NAT64 local-use prefix 64:ff9b:1::/48 (RFC 8215)
  if (h[0] === 0x0064 && h[1] === 0xff9b && h[2] === 0x0001) {
    return 'IPv6 local-use NAT64 64:ff9b:1::/48';
  }
  // IPv4-translated ::ffff:0:0/96 (RFC 2765)
  if (h.slice(0, 4).every((x) => x === 0) && h[4] === 0xffff && h[5] === 0) {
    return classifyIPv4(embeddedV4) || 'IPv4-translated ::ffff:0:0/96';
  }
  // IPv4-mapped (::ffff:a.b.c.d) → apply IPv4 rules
  if (h.slice(0, 5).every((x) => x === 0) && h[5] === 0xffff) {
    return classifyIPv4(embeddedV4);
  }
  // Deprecated IPv4-compatible (::a.b.c.d, excluding :: and ::1 handled above) → apply IPv4 rules & block
  if (h.slice(0, 6).every((x) => x === 0)) {
    return classifyIPv4(embeddedV4) || 'IPv4-compatible ::/96';
  }
  return null;
}

/* ------------------------------------------------------------------------- */
/* URL guard & masking                                                        */
/* ------------------------------------------------------------------------- */

/**
 * SSRF guard for budget alert webhook URLs. Never throws and never echoes the URL.
 * @returns {{ok: true, url: string, host: string} | {ok: false, error: string}}
 */
export function validateAlertWebhookUrl(rawUrl) {
  const fail = (error) => ({ ok: false, error: `Alert webhook URL rejected: ${error}` });
  if (typeof rawUrl !== 'string' || !rawUrl.trim()) return fail('a URL is required');
  const str = rawUrl.trim();
  if (str.length > MAX_WEBHOOK_URL_LENGTH) return fail(`must be ${MAX_WEBHOOK_URL_LENGTH} characters or fewer`);
  if (CONTROL_OR_SPACE_RE.test(str)) return fail('must not contain spaces or control characters');
  let u;
  try {
    u = new URL(str);
  } catch {
    return fail('not a valid absolute URL');
  }
  if (u.username || u.password || /^[a-z][a-z0-9+.-]*:\/\/[^/?#]*@/i.test(str)) {
    return fail('embedded credentials (a username or password before the host) are not allowed; put tokens in the path or use a signed webhook URL');
  }
  const hostname = u.hostname.toLowerCase().replace(/\.$/, '');
  const bareHost = hostname.replace(/^\[|\]$/g, '');
  const isLocalTest = LOCAL_TEST_HOSTS.has(bareHost);
  if (u.protocol === 'http:') {
    if (!isLocalTest) return fail('must use https:// (plain http:// is only allowed for http://127.0.0.1 or http://localhost local testing)');
  } else if (u.protocol !== 'https:') {
    return fail('only https:// URLs are allowed');
  }
  if (!bareHost) return fail('a host name is required');
  if (BLOCKED_HOSTNAMES.has(bareHost) || bareHost.endsWith('.metadata.google.internal')) return fail('cloud metadata hosts are blocked');
  if (bareHost.endsWith('.localhost') || (bareHost === 'localhost' && !isLocalTest)) return fail('loopback hosts are blocked');
  if (net.isIP(bareHost)) {
    const reason = blockedAddressReason(bareHost, { allowLoopback: isLocalTest });
    if (reason) return fail(`${reason} addresses are blocked`);
  }
  u.hash = '';
  return { ok: true, url: u.toString(), host: u.host };
}

/** Throwing variant of `validateAlertWebhookUrl()` (message never contains the URL). */
export function assertAlertWebhookUrl(rawUrl) {
  const v = validateAlertWebhookUrl(rawUrl);
  if (!v.ok) throw new Error(v.error);
  return v.url;
}

/** `https://hooks.example.com/***` — scheme + host only; path, query and fragment masked. */
export function maskWebhookUrl(rawUrl) {
  if (typeof rawUrl !== 'string' || !rawUrl.trim()) return '';
  try {
    const u = new URL(rawUrl.trim());
    const hasMore = (u.pathname && u.pathname !== '/') || u.search || u.hash;
    return `${u.protocol}//${u.host}/${hasMore ? '***' : ''}`;
  } catch {
    return '***';
  }
}

/* ------------------------------------------------------------------------- */
/* Config                                                                     */
/* ------------------------------------------------------------------------- */

function parseBool(value, label) {
  if (value === true || value === false) return value;
  if (value === 'true' || value === '1' || value === 1) return true;
  if (value === 'false' || value === '0' || value === 0) return false;
  throw new Error(`${label} must be true or false`);
}

/** Validates a config patch over the stored config. Throws (URL-free messages) on bad input. */
export function normalizeAlertWebhookConfig(patch = {}, base = DEFAULT_ALERT_WEBHOOK) {
  if (!isPlainObject(patch)) throw new Error('alert webhook config must be an object');
  const allowed = new Set(['enabled', 'url', 'events', 'cooldownMinutes']);
  const unknown = Object.keys(patch).filter((k) => !allowed.has(k));
  if (unknown.length) throw new Error(`unknown alert webhook field(s): ${unknown.map((k) => k.slice(0, 40)).join(', ')} (allowed: ${[...allowed].join(', ')})`);
  const b = isPlainObject(base) ? base : DEFAULT_ALERT_WEBHOOK;
  const next = {
    enabled: b.enabled === true,
    url: typeof b.url === 'string' ? b.url : '',
    events: Array.isArray(b.events) && b.events.length ? b.events.filter((e) => ALERT_EVENTS.includes(e)) : [...DEFAULT_ALERT_WEBHOOK.events],
    cooldownMinutes: Number.isInteger(b.cooldownMinutes) ? b.cooldownMinutes : DEFAULT_ALERT_WEBHOOK.cooldownMinutes,
  };
  if (patch.url !== undefined) {
    if (patch.url === null || patch.url === '') {
      next.url = '';
      next.enabled = false;
    } else {
      next.url = assertAlertWebhookUrl(patch.url);
    }
  }
  if (patch.events !== undefined) {
    if (!Array.isArray(patch.events) || !patch.events.length) throw new Error(`events must be a non-empty array of: ${ALERT_EVENTS.join(', ')}`);
    for (const e of patch.events) {
      if (!ALERT_EVENTS.includes(e)) throw new Error(`events must only contain: ${ALERT_EVENTS.join(', ')}`);
    }
    next.events = ALERT_EVENTS.filter((e) => patch.events.includes(e));
  }
  if (patch.cooldownMinutes !== undefined) {
    const n = Number(patch.cooldownMinutes);
    if (!Number.isInteger(n) || n < 0 || n > MAX_COOLDOWN_MINUTES) throw new Error(`cooldownMinutes must be a whole number between 0 and ${MAX_COOLDOWN_MINUTES}`);
    next.cooldownMinutes = n;
  }
  if (patch.enabled !== undefined) next.enabled = parseBool(patch.enabled, 'enabled');
  if (next.enabled && !next.url) throw new Error('a webhook URL is required before alerts can be enabled');
  // Re-check a stored URL too (e.g. rules tightened since it was saved)
  if (next.url && !validateAlertWebhookUrl(next.url).ok) {
    next.url = '';
    next.enabled = false;
  }
  return next;
}

/** Secret-free view of a webhook config (URL masked). Safe for API responses, snapshots and logs. */
export function publicAlertWebhookView(config = DEFAULT_ALERT_WEBHOOK) {
  const c = normalizeAlertWebhookConfig({}, config);
  return {
    configured: Boolean(c.url),
    enabled: c.enabled,
    url: maskWebhookUrl(c.url),
    urlRedacted: Boolean(c.url),
    events: [...c.events],
    cooldownMinutes: c.cooldownMinutes,
  };
}

/* ------------------------------------------------------------------------- */
/* Dispatcher                                                                 */
/* ------------------------------------------------------------------------- */

/** Minimal, secret-free alert payload. */
export function buildAlertPayload({ event, budget = {}, appVersion = '', at = new Date().toISOString() } = {}) {
  const num = (v) => (Number.isFinite(Number(v)) ? Number(v) : null);
  return {
    source: 'agentrelay',
    type: 'budget_alert',
    event,
    appVersion,
    sentAt: at,
    budget: {
      status: budget.status || event,
      spentTodayUsd: num(budget.spentTodayUsd),
      spentMonthUsd: num(budget.spentMonthUsd),
      dailyCapUsd: num(budget.dailyCapUsd),
      monthlyCapUsd: num(budget.monthlyCapUsd),
      alertThresholdPct: num(budget.alertThresholdPct),
      autoDowngradeToLocal: budget.autoDowngradeToLocal === true,
    },
    text: `AgentRelay budget ${event === 'exceeded' ? 'cap EXCEEDED' : 'warning'}: $${(num(budget.spentMonthUsd) ?? 0).toFixed(4)} spent this month${
      num(budget.monthlyCapUsd) ? ` of $${Number(budget.monthlyCapUsd).toFixed(2)}` : ''
    }.${budget.autoDowngradeToLocal ? ' Overflow work is auto-downgraded to free local Tier 1.' : ''}`,
  };
}

/** Maps a fetch failure to a fixed message. Raw error text (which may contain the host/URL) is never used. */
function describeSendError(err) {
  const name = String(err?.name || '');
  const causeCode = String(err?.cause?.code || '');
  if (name === 'TimeoutError' || name === 'AbortError') return `webhook request timed out after ${ALERT_WEBHOOK_TIMEOUT_MS / 1000}s`;
  if (/redirect/i.test(String(err?.message || '')) || /redirect/i.test(String(err?.cause?.message || ''))) return 'webhook redirect blocked (redirects are not followed)';
  if (causeCode === 'ENOTFOUND' || causeCode === 'EAI_AGAIN') return 'webhook host could not be resolved';
  if (causeCode === 'ECONNREFUSED') return 'webhook connection refused';
  if (/CERT|TLS|SSL/i.test(causeCode)) return 'webhook TLS certificate error';
  return 'webhook request failed (network error)';
}

async function resolveAndCheckHost(url, lookupImpl) {
  const u = new URL(url);
  const host = u.hostname.replace(/^\[|\]$/g, '');
  if (net.isIP(host) || LOCAL_TEST_HOSTS.has(host)) return null;
  let addresses;
  try {
    addresses = await lookupImpl(host, { all: true, verbatim: true });
  } catch {
    return 'webhook host could not be resolved';
  }
  const list = (Array.isArray(addresses) ? addresses : [addresses]).map((a) => (typeof a === 'string' ? a : a?.address)).filter(Boolean);
  if (!list.length) return 'webhook host could not be resolved';
  for (const addr of list) {
    const reason = blockedAddressReason(addr);
    if (reason) return `webhook host resolves to a blocked address (${reason})`;
  }
  return null;
}

/**
 * Send one budget alert. Never throws; never includes the webhook URL in its result.
 * @returns {Promise<{sent:boolean, skipped?:string, ok?:boolean, status?:number|null, error?:string, event:string}>}
 */
export async function sendAlertWebhook({
  config,
  event,
  budget = {},
  appVersion = '',
  fetchImpl = globalThis.fetch,
  lookupImpl = dns.promises.lookup,
  now = () => Date.now(),
} = {}) {
  const c = normalizeAlertWebhookConfig({}, config);
  if (!c.url) return { sent: false, skipped: 'not-configured', event };
  const guard = validateAlertWebhookUrl(c.url);
  if (!guard.ok) return { sent: false, ok: false, status: null, error: guard.error, event };
  const dnsProblem = await resolveAndCheckHost(guard.url, lookupImpl);
  if (dnsProblem) return { sent: false, ok: false, status: null, error: dnsProblem, event };
  const payload = buildAlertPayload({ event, budget, appVersion, at: new Date(now()).toISOString() });
  try {
    const res = await fetchImpl(guard.url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'User-Agent': `AgentRelay/${appVersion || 'dev'}` },
      body: JSON.stringify(payload),
      redirect: 'error',
      signal: AbortSignal.timeout(ALERT_WEBHOOK_TIMEOUT_MS),
    });
    try {
      await res.body?.cancel?.();
    } catch {
      // ignore
    }
    const status = Number(res?.status) || null;
    const ok = Boolean(res?.ok);
    return { sent: true, ok, status, error: ok ? '' : `webhook returned HTTP ${status}`, event };
  } catch (err) {
    return { sent: true, ok: false, status: null, error: describeSendError(err), event };
  }
}

/* ------------------------------------------------------------------------- */
/* Hub-level helpers (storage lives in the SQLite settings table via the hub) */
/* ------------------------------------------------------------------------- */

function readState(hub) {
  const s = typeof hub.getAlertWebhookState === 'function' ? hub.getAlertWebhookState() : {};
  return {
    lastAttemptAt: isPlainObject(s?.lastAttemptAt) ? { ...s.lastAttemptAt } : {},
    lastResult: isPlainObject(s?.lastResult) ? { ...s.lastResult } : null,
  };
}

/** Apply a config patch, persist it, and return the masked view. */
export function configureAlertWebhook(hub, patch = {}) {
  const current = hub.getAlertWebhookSettings();
  const next = normalizeAlertWebhookConfig(patch, current);
  hub.saveAlertWebhookSettings(next);
  return { ok: true, webhook: publicAlertWebhookView(next), changes: Object.keys(patch) };
}

function cooldownRemainingMs(state, event, cooldownMinutes, nowMs) {
  const last = Date.parse(state.lastAttemptAt[event] || '');
  if (!Number.isFinite(last)) return 0;
  return Math.max(0, last + cooldownMinutes * 60000 - nowMs);
}

/** Masked status for GET /api/alerts/webhook and the `get_alert_status` MCP tool. */
export function getAlertStatus(hub, { now = () => Date.now() } = {}) {
  const config = normalizeAlertWebhookConfig({}, hub.getAlertWebhookSettings());
  const state = readState(hub);
  const budget = hub.getBudgetStatus();
  const nowMs = now();
  const cooldowns = Object.fromEntries(ALERT_EVENTS.map((e) => [e, Math.ceil(cooldownRemainingMs(state, e, config.cooldownMinutes, nowMs) / 1000)]));
  const event = ALERT_EVENTS.includes(budget.status) ? budget.status : null;
  return {
    webhook: publicAlertWebhookView(config),
    budgetStatus: budget.status,
    pendingEvent: event,
    wouldDispatch: Boolean(config.enabled && config.url && event && config.events.includes(event) && cooldowns[event] === 0),
    cooldownRemainingSeconds: cooldowns,
    lastAttemptAt: state.lastAttemptAt,
    lastResult: state.lastResult,
  };
}

/**
 * Dispatch an alert for `event` (default: the current budget status) if enabled, subscribed,
 * and outside the cooldown. The cooldown slot is reserved BEFORE sending so concurrent callers
 * cannot double-send. Never throws.
 */
export async function dispatchBudgetAlert(hub, { event, force = false, appVersion = '', fetchImpl, lookupImpl, now = () => Date.now() } = {}) {
  let config;
  let budget;
  let state;
  try {
    config = normalizeAlertWebhookConfig({}, hub.getAlertWebhookSettings());
    budget = hub.getBudgetStatus();
    state = readState(hub);
  } catch {
    return { sent: false, skipped: 'unavailable' };
  }
  const ev = event || budget.status;
  if (!config.url) return { sent: false, skipped: 'not-configured', event: ev };
  if (!config.enabled) return { sent: false, skipped: 'disabled', event: ev };
  if (!ALERT_EVENTS.includes(ev)) return { sent: false, skipped: 'budget-ok', event: ev };
  if (!config.events.includes(ev)) return { sent: false, skipped: 'event-not-subscribed', event: ev };
  const nowMs = now();
  if (!force && cooldownRemainingMs(state, ev, config.cooldownMinutes, nowMs) > 0) return { sent: false, skipped: 'cooldown', event: ev };

  state.lastAttemptAt[ev] = new Date(nowMs).toISOString();
  try {
    hub.saveAlertWebhookState(state);
  } catch {
    return { sent: false, skipped: 'unavailable', event: ev };
  }
  const result = await sendAlertWebhook({
    config,
    event: ev,
    budget,
    appVersion,
    ...(fetchImpl ? { fetchImpl } : {}),
    ...(lookupImpl ? { lookupImpl } : {}),
    now,
  });
  try {
    state.lastResult = { event: ev, at: new Date(nowMs).toISOString(), sent: result.sent, ok: Boolean(result.ok), status: result.status ?? null, error: result.error || '' };
    hub.saveAlertWebhookState(state);
  } catch {
    // hub may have been closed while the request was in flight
  }
  return result;
}
