/**
 * v2.2.0 — Read-Only Offline Webhook Payload Preview & SSRF Validator
 * (zero external dependencies, zero outbound HTTP requests, zero DNS lookups).
 *
 * Lets operators render and validate exact Slack, Discord, and Generic JSON alert
 * payloads plus static SSRF URL safety checks 100% offline before wiring a live webhook.
 *
 * Security invariants:
 *  - ZERO outbound network calls (`fetch`, `http.request`, `dns.lookup` are never called).
 *  - Raw webhook URLs are NEVER echoed in outputs, errors, checks, or payloads; only
 *    `maskWebhookUrl()` (scheme + host) and `hostClass` are emitted.
 *  - All rendered payloads are scrubbed with `scrubSecrets()` and verified with
 *    `detectSecretKind()` so API keys / bearer tokens can never leak.
 */
import { buildAlertPayload, maskWebhookUrl, validateAlertWebhookUrl } from './alerts.mjs';
import { buildAlertCenter } from './alert-center.mjs';
import { detectSecretKind, privateAddressReason, scrubSecrets } from './audit.mjs';
import { classifyHost } from './bundle.mjs';
import { buildSlaReport } from './sla.mjs';

export const WEBHOOK_PREVIEW_FORMAT = 'agentrelay-webhook-preview';
export const WEBHOOK_TARGETS = Object.freeze(['generic', 'slack', 'discord']);
export const WEBHOOK_PREVIEW_EVENTS = Object.freeze(['warning', 'exceeded', 'alert_center', 'sla_breach']);
export const WEBHOOK_PREVIEW_QUERY_PARAMS = Object.freeze(['target', 'event']);

const SLACK_ALLOWED_HOSTS = new Set(['hooks.slack.com', 'hooks.slack-gov.com']);
const DISCORD_ALLOWED_HOSTS = new Set(['discord.com', 'discordapp.com', 'canary.discord.com', 'ptb.discord.com']);
const DISCORD_COLORS = Object.freeze({
  warning: 0xd97706, // amber
  exceeded: 0xdc2626, // red
  alert_center: 0xdc2626,
  sla_breach: 0xb91c1c,
  clear: 0x15803d,
});

const isObj = (v) => Boolean(v) && typeof v === 'object' && !Array.isArray(v);
const badRequest = (message) => Object.assign(new Error(message), { statusCode: 400 });
const isBlank = (v) => v === undefined || v === null || v === '' || v === true;

function deepScrub(value) {
  if (typeof value === 'string') return scrubSecrets(value);
  if (Array.isArray(value)) return value.map(deepScrub);
  if (isObj(value)) return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, deepScrub(v)]));
  return value;
}

/* ------------------------------------------------------------------------- */
/* Options & query validation                                                 */
/* ------------------------------------------------------------------------- */

export function normalizeWebhookPreviewOptions({ target, format, event, url } = {}) {
  const rawTarget = target !== undefined ? target : format;
  let normalizedTarget = 'generic';
  if (!isBlank(rawTarget)) {
    const t = String(rawTarget).trim().toLowerCase();
    if (!WEBHOOK_TARGETS.includes(t)) {
      throw badRequest(`target must be one of: ${WEBHOOK_TARGETS.join(', ')}`);
    }
    normalizedTarget = t;
  }

  let normalizedEvent = 'warning';
  if (!isBlank(event)) {
    const e = String(event).trim().toLowerCase();
    if (!WEBHOOK_PREVIEW_EVENTS.includes(e)) {
      throw badRequest(`event must be one of: ${WEBHOOK_PREVIEW_EVENTS.join(', ')}`);
    }
    normalizedEvent = e;
  }

  const normalizedUrl = url === undefined || url === null ? '' : String(url).trim();
  return { target: normalizedTarget, event: normalizedEvent, url: normalizedUrl };
}

/**
 * Validate query string for GET /api/alerts/preview.
 * Only `target` and `event` are permitted (never accepts secret URLs in GET query params).
 */
export function parseWebhookPreviewQuery(searchParams) {
  const raw = {};
  for (const name of new Set(searchParams.keys())) {
    if (!WEBHOOK_PREVIEW_QUERY_PARAMS.includes(name)) {
      throw badRequest(`unknown query parameter (allowed: ${WEBHOOK_PREVIEW_QUERY_PARAMS.join(', ')})`);
    }
    if (searchParams.getAll(name).length > 1) {
      throw badRequest(`${name} may only be given once`);
    }
    raw[name] = searchParams.get(name);
  }
  return normalizeWebhookPreviewOptions(raw);
}

/* ------------------------------------------------------------------------- */
/* Static offline SSRF validator (ZERO DNS, ZERO HTTP)                        */
/* ------------------------------------------------------------------------- */

/**
 * Validate a webhook URL 100% offline (no DNS, no HTTP).
 * Never echoes the raw URL or path/query tokens in any field or error message.
 */
export function validateWebhookUrlOffline(rawUrl, { target = 'generic' } = {}) {
  const str = typeof rawUrl === 'string' ? rawUrl.trim() : '';
  if (!str) {
    return {
      configured: false,
      safe: null,
      status: 'NOT_CONFIGURED',
      maskedUrl: '',
      scheme: '',
      host: '',
      hostClass: 'none',
      checks: [
        {
          id: 'url_configured',
          status: 'WARN',
          detail: 'No webhook URL supplied or configured; payload preview rendered in dry-run mode only.',
        },
      ],
      errors: [],
      warnings: ['No webhook URL configured.'],
    };
  }

  const checks = [];
  const errors = [];
  const warnings = [];
  const addCheck = (id, status, detail) => {
    checks.push({ id, status, detail: scrubSecrets(detail) });
    if (status === 'FAIL') errors.push(scrubSecrets(detail));
    else if (status === 'WARN') warnings.push(scrubSecrets(detail));
  };

  // Parse URL safely (never echo raw URL on failure)
  let parsed = null;
  let scheme = '';
  let host = '';
  let hostname = '';
  let hostClass = 'invalid';
  try {
    parsed = new URL(str);
    scheme = parsed.protocol.replace(/:$/, '').toLowerCase();
    host = scrubSecrets(parsed.host);
    hostname = parsed.hostname.toLowerCase().replace(/\.$/, '').replace(/^\[|\]$/g, '');
    hostClass = classifyHost(hostname);
  } catch {
    parsed = null;
  }

  const guard = validateAlertWebhookUrl(str);
  const maskedUrl = parsed ? scrubSecrets(maskWebhookUrl(str)) : '***';

  // 1. URL syntax & length
  if (!parsed || !guard.ok && /valid absolute URL|characters or fewer|control characters|a host name/.test(guard.error)) {
    addCheck('url_syntax', 'FAIL', guard.ok ? 'Invalid URL syntax.' : guard.error);
  } else {
    addCheck('url_syntax', 'PASS', 'Valid absolute URL within length and character limits.');
  }

  // 2. Embedded credentials
  const hasCreds = Boolean(
    (parsed && (parsed.username || parsed.password)) || /^[a-z][a-z0-9+.-]*:\/\/[^/?#]*@/i.test(str)
  );
  if (hasCreds) {
    addCheck('no_embedded_credentials', 'FAIL', 'Embedded credentials (user:pass@host) are blocked.');
  } else {
    addCheck('no_embedded_credentials', 'PASS', 'No embedded username or password in URL authority.');
  }

  // 3. Scheme check
  const isLoopbackTest = hostname === '127.0.0.1' || hostname === 'localhost';
  if (scheme === 'https') {
    addCheck('https_scheme', 'PASS', 'Uses HTTPS transport.');
  } else if (scheme === 'http' && isLoopbackTest) {
    addCheck('https_scheme', 'WARN', 'Plaintext HTTP on loopback is allowed only for local testing; use HTTPS in production.');
  } else if (parsed) {
    addCheck('https_scheme', 'FAIL', 'Only https:// URLs are allowed (plaintext remote http:// and non-HTTP schemes are blocked).');
  } else {
    addCheck('https_scheme', 'FAIL', 'URL scheme could not be verified.');
  }

  // 4. SSRF & private/internal host guard
  const privReason = hostname ? privateAddressReason(hostname) : null;
  if (!parsed) {
    addCheck('ssrf_host_guard', 'FAIL', 'Host could not be parsed for SSRF inspection.');
  } else if (!guard.ok) {
    addCheck('ssrf_host_guard', 'FAIL', guard.error);
  } else if (privReason) {
    addCheck('ssrf_host_guard', 'FAIL', `Alert webhook URL rejected: private/internal IP address (${privReason}) is blocked for SSRF safety.`);
  } else if (hostClass === 'link-local' || hostClass === 'private') {
    addCheck('ssrf_host_guard', 'FAIL', `Host classified as ${hostClass}; blocked for SSRF safety.`);
  } else if (hostClass === 'loopback') {
    addCheck('ssrf_host_guard', 'WARN', 'Host is loopback; safe for local testing only.');
  } else if (hostClass === 'internal') {
    addCheck('ssrf_host_guard', 'WARN', 'Host looks internal (.local / .internal / single-label); verify it is intended and not an internal SSRF target.');
  } else {
    addCheck('ssrf_host_guard', 'PASS', `Public host (${host}) passes static SSRF checks (DNS resolution is re-checked at live send time).`);
  }

  // 5. Target provider host match (advisory)
  if (parsed && target === 'slack') {
    if (SLACK_ALLOWED_HOSTS.has(hostname)) {
      addCheck('provider_match', 'PASS', `Host matches official Slack incoming webhook domain (${hostname}).`);
    } else {
      addCheck('provider_match', 'WARN', `Target is slack but host (${host}) is not hooks.slack.com; verify custom relay/proxy endpoint.`);
    }
  } else if (parsed && target === 'discord') {
    if (DISCORD_ALLOWED_HOSTS.has(hostname)) {
      addCheck('provider_match', 'PASS', `Host matches official Discord webhook domain (${hostname}).`);
    } else {
      addCheck('provider_match', 'WARN', `Target is discord but host (${host}) is not discord.com; verify custom relay/proxy endpoint.`);
    }
  } else if (parsed) {
    addCheck('provider_match', 'PASS', 'Generic JSON webhook target accepts any validated public HTTPS endpoint.');
  }

  const hasFail = checks.some((c) => c.status === 'FAIL');
  const hasWarn = checks.some((c) => c.status === 'WARN');
  return {
    configured: true,
    safe: !hasFail,
    status: hasFail ? 'FAIL' : hasWarn ? 'WARN' : 'PASS',
    maskedUrl,
    scheme,
    host,
    hostClass,
    checks,
    errors,
    warnings,
  };
}

/* ------------------------------------------------------------------------- */
/* Event context & payload builders                                           */
/* ------------------------------------------------------------------------- */

function buildEventContext({ event, budget, alertCenter, sla, appVersion, at }) {
  const num = (v, fallback = 0) => (Number.isFinite(Number(v)) ? Number(v) : fallback);

  if (event === 'warning' || event === 'exceeded') {
    const b = isObj(budget)
      ? budget
      : {
          status: event,
          spentTodayUsd: event === 'exceeded' ? 5.25 : 4.2,
          spentMonthUsd: event === 'exceeded' ? 52.5 : 42.0,
          dailyCapUsd: 5.0,
          monthlyCapUsd: 50.0,
          alertThresholdPct: 80,
          autoDowngradeToLocal: true,
        };
    const canonical = buildAlertPayload({ event, budget: b, appVersion, at });
    const title = event === 'exceeded' ? 'AgentRelay Budget Cap EXCEEDED' : 'AgentRelay Budget Warning';
    const fields = [
      { name: 'Event', value: event.toUpperCase() },
      { name: 'Spent Today', value: `$${num(canonical.budget.spentTodayUsd).toFixed(4)}` },
      { name: 'Spent Month', value: `$${num(canonical.budget.spentMonthUsd).toFixed(4)}` },
      {
        name: 'Monthly Cap',
        value: canonical.budget.monthlyCapUsd ? `$${num(canonical.budget.monthlyCapUsd).toFixed(2)}` : 'none',
      },
      {
        name: 'Auto-Downgrade',
        value: canonical.budget.autoDowngradeToLocal ? 'ON (Tier 1 local)' : 'OFF',
      },
    ];
    return {
      severity: event === 'exceeded' ? 'CRITICAL' : 'HIGH',
      color: DISCORD_COLORS[event],
      title,
      text: canonical.text,
      fields,
      genericPayload: canonical,
    };
  }

  if (event === 'alert_center') {
    const ac = isObj(alertCenter) ? alertCenter : null;
    const level = ac?.alertLevel || 'DEGRADED';
    const counts = ac?.counts || { CRITICAL: 0, HIGH: 1, MEDIUM: 0, INFO: 0, total: 1 };
    const topAlerts = (Array.isArray(ac?.alerts) && ac.alerts.length
      ? ac.alerts.slice(0, 3)
      : [
          {
            id: 'ERROR_RATE_SPIKE:sample',
            severity: 'HIGH',
            category: 'RELIABILITY',
            title: 'Sample error rate spike (preview)',
            runbookAction: 'Run agentrelay verify-failover and inspect provider health.',
          },
        ]
    ).map((a) => ({
      id: String(a.id || 'UNKNOWN'),
      severity: String(a.severity || 'INFO'),
      category: String(a.category || 'RELIABILITY'),
      title: String(a.title || ''),
      runbookAction: String(a.runbookAction || ''),
    }));
    const summary = ac?.summary || `${level}: ${counts.total || topAlerts.length} active alert(s).`;
    const title = `AgentRelay Alert Center — ${level}`;
    const fields = [
      { name: 'Alert Level', value: level },
      { name: 'Critical / High', value: `${counts.CRITICAL || 0} / ${counts.HIGH || 0}` },
      { name: 'Medium / Info', value: `${counts.MEDIUM || 0} / ${counts.INFO || 0}` },
      { name: 'Top Incident', value: topAlerts[0] ? `[${topAlerts[0].severity}] ${topAlerts[0].title}` : 'None' },
    ];
    return {
      severity: level === 'CRITICAL' ? 'CRITICAL' : level === 'CLEAR' ? 'INFO' : 'HIGH',
      color: level === 'CLEAR' ? DISCORD_COLORS.clear : DISCORD_COLORS.alert_center,
      title,
      text: `${title}: ${summary}`,
      fields,
      genericPayload: {
        source: 'agentrelay',
        type: 'alert_center',
        event: 'alert_center',
        alertLevel: level,
        appVersion,
        sentAt: at,
        counts,
        summary,
        topAlerts,
        text: `${title}: ${summary}`,
      },
    };
  }

  // sla_breach
  const s = isObj(sla) ? sla : null;
  const verdict = s?.verdict || 'BREACH';
  const counts = s?.counts || { pass: 1, warn: 0, breach: 1, total: 2 };
  const breaches = Array.isArray(s?.providers)
    ? s.providers
        .filter((p) => p.verdict === 'BREACH')
        .slice(0, 3)
        .map((p) => ({
          tier: p.tier,
          provider: p.provider,
          availabilityPct: p.availabilityPct,
          p95LatencyMs: p.p95LatencyMs,
          errorRatePct: p.errorRatePct,
          reasons: (p.breaches || []).map((b) => b.message),
        }))
    : [
        {
          tier: 'overflow',
          provider: 'openrouter',
          availabilityPct: 95.0,
          p95LatencyMs: 3200,
          errorRatePct: 5.0,
          reasons: ['Availability 95.00% is below target 99.00%'],
        },
      ];
  const summary =
    s?.summary || `BREACH: ${counts.breach} breach, ${counts.warn} warn, ${counts.pass} pass across ${counts.total} provider route(s).`;
  const title = `AgentRelay Provider SLA — ${verdict}`;
  const fields = [
    { name: 'SLA Verdict', value: verdict },
    { name: 'Pass / Warn / Breach', value: `${counts.pass || 0} / ${counts.warn || 0} / ${counts.breach || 0}` },
    {
      name: 'Availability',
      value: s?.totals?.availabilityPct != null ? `${Number(s.totals.availabilityPct).toFixed(2)}%` : '95.00%',
    },
    {
      name: 'p95 Latency',
      value: s?.totals?.p95LatencyMs != null ? `${Math.round(Number(s.totals.p95LatencyMs))} ms` : '3200 ms',
    },
  ];
  return {
    severity: verdict === 'BREACH' ? 'CRITICAL' : verdict === 'WARN' ? 'HIGH' : 'INFO',
    color: verdict === 'PASS' ? DISCORD_COLORS.clear : DISCORD_COLORS.sla_breach,
    title,
    text: `${title}: ${summary}`,
    fields,
    genericPayload: {
      source: 'agentrelay',
      type: 'sla_alert',
      event: 'sla_breach',
      verdict,
      appVersion,
      sentAt: at,
      counts,
      summary,
      breaches,
      text: `${title}: ${summary}`,
    },
  };
}

function renderTargetPayload(target, ctx, { appVersion, at }) {
  if (target === 'slack') {
    return {
      text: ctx.text,
      blocks: [
        {
          type: 'header',
          text: { type: 'plain_text', text: ctx.title.slice(0, 150), emoji: false },
        },
        {
          type: 'section',
          text: { type: 'mrkdwn', text: ctx.text.slice(0, 2900) },
        },
        {
          type: 'section',
          fields: ctx.fields.slice(0, 10).map((f) => ({
            type: 'mrkdwn',
            text: `*${f.name}*\n${f.value}`,
          })),
        },
        {
          type: 'context',
          elements: [
            {
              type: 'mrkdwn',
              text: `AgentRelay v${appVersion || 'dev'} · severity ${ctx.severity} · ${at}`,
            },
          ],
        },
      ],
    };
  }

  if (target === 'discord') {
    return {
      username: 'AgentRelay',
      content: ctx.text.slice(0, 1900),
      embeds: [
        {
          title: ctx.title.slice(0, 256),
          description: ctx.text.slice(0, 4000),
          color: ctx.color,
          fields: ctx.fields.slice(0, 25).map((f) => ({
            name: f.name.slice(0, 256),
            value: String(f.value).slice(0, 1024),
            inline: true,
          })),
          footer: { text: `AgentRelay v${appVersion || 'dev'} · ${ctx.severity}` },
          timestamp: at,
        },
      ],
    };
  }

  return ctx.genericPayload;
}

/**
 * Pure, deterministic, 100% offline webhook payload preview & SSRF check.
 */
export function buildWebhookPreview({
  target,
  format,
  event,
  url = '',
  budget = null,
  alertCenter = null,
  sla = null,
  appVersion = '',
  nowMs = Date.now(),
} = {}) {
  const opts = normalizeWebhookPreviewOptions({ target, format, event, url });
  const at = new Date(nowMs).toISOString();
  const ssrf = validateWebhookUrlOffline(opts.url, { target: opts.target });
  const ctx = buildEventContext({
    event: opts.event,
    budget,
    alertCenter,
    sla,
    appVersion: String(appVersion || ''),
    at,
  });
  const payload = deepScrub(renderTargetPayload(opts.target, ctx, { appVersion: String(appVersion || ''), at }));
  const serialized = JSON.stringify(payload);
  const payloadBytes = Buffer.byteLength(serialized, 'utf8');
  const secretKind = detectSecretKind(serialized);
  const payloadSecretFree = secretKind === null;

  return {
    format: WEBHOOK_PREVIEW_FORMAT,
    schemaVersion: 1,
    offlineOnly: true,
    networkRequestsSent: 0,
    appVersion: String(appVersion || ''),
    generatedAt: at,
    target: opts.target,
    event: opts.event,
    headers: {
      'Content-Type': 'application/json',
      'User-Agent': `AgentRelay/${appVersion || 'dev'}`,
    },
    ssrf,
    payloadBytes,
    payloadSecretFree,
    payload,
  };
}

/**
 * Build a read-only offline webhook preview from a live AgentRelay hub.
 * Never mutates hub state and never makes any outbound HTTP or DNS calls.
 */
export function buildHubWebhookPreview(hub, { target, format, event, url, appVersion = '', nowMs } = {}) {
  const opts = normalizeWebhookPreviewOptions({ target, format, event, url });
  const saved = typeof hub?.getAlertWebhookSettings === 'function' ? hub.getAlertWebhookSettings() : {};
  const effectiveUrl = opts.url || (typeof saved?.url === 'string' ? saved.url : '');
  const budget = typeof hub?.getBudgetStatus === 'function' ? hub.getBudgetStatus() : null;
  const alertCenter = opts.event === 'alert_center' && hub ? buildAlertCenter(hub, { appVersion }) : null;
  const sla = opts.event === 'sla_breach' && hub ? buildSlaReport(hub, { appVersion }) : null;
  return buildWebhookPreview({
    target: opts.target,
    event: opts.event,
    url: effectiveUrl,
    budget,
    alertCenter,
    sla,
    appVersion,
    nowMs: nowMs ?? Date.now(),
  });
}

/* ------------------------------------------------------------------------- */
/* Renderers                                                                  */
/* ------------------------------------------------------------------------- */

const escMd = (s) =>
  scrubSecrets(String(s ?? ''))
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/\|/g, '\\|')
    .replace(/`/g, '\\`')
    .replace(/[\r\n]+/g, ' ');

export function formatWebhookPreviewJson(preview) {
  return `${JSON.stringify(preview, null, 2)}\n`;
}

export function formatWebhookPreviewText(preview) {
  const lines = [
    `AgentRelay Webhook Preview (100% offline — 0 network requests sent)`,
    `Target: ${preview.target} | Event: ${preview.event} | Payload: ${preview.payloadBytes} bytes | Secret-free: ${preview.payloadSecretFree ? 'YES' : 'NO'}`,
    `URL: ${preview.ssrf.configured ? `${preview.ssrf.maskedUrl} (${preview.ssrf.hostClass})` : '(none configured)'} | SSRF Status: ${preview.ssrf.status}`,
    '',
    'SSRF & URL Validation Checks:',
  ];
  for (const c of preview.ssrf.checks) {
    lines.push(`  [${c.status}] ${c.id}: ${c.detail}`);
  }
  lines.push('');
  lines.push('Rendered JSON Payload:');
  lines.push(JSON.stringify(preview.payload, null, 2));
  return `${lines.join('\n')}\n`;
}

export function formatWebhookPreviewMarkdown(preview) {
  const lines = [
    `# Webhook Payload Preview — ${escMd(preview.target.toUpperCase())} (${escMd(preview.event)})`,
    '',
    `- **Mode:** Read-only offline preview (0 outbound HTTP requests, 0 DNS lookups)`,
    `- **Target URL:** ${preview.ssrf.configured ? `\`${escMd(preview.ssrf.maskedUrl)}\` (${escMd(preview.ssrf.hostClass)})` : '_not configured_'}`,
    `- **SSRF Verdict:** **${escMd(preview.ssrf.status)}**`,
    `- **Payload Size:** ${preview.payloadBytes} bytes · Secret-free: ${preview.payloadSecretFree ? 'YES' : 'NO'}`,
    '',
    '## SSRF & URL Safety Checks',
    '',
    '| Status | Check | Detail |',
    '| --- | --- | --- |',
  ];
  for (const c of preview.ssrf.checks) {
    lines.push(`| **${escMd(c.status)}** | \`${escMd(c.id)}\` | ${escMd(c.detail)} |`);
  }
  lines.push('');
  lines.push('## Rendered Payload');
  lines.push('');
  lines.push('```json');
  lines.push(JSON.stringify(preview.payload, null, 2));
  lines.push('```');
  return `${lines.join('\n')}\n`;
}
