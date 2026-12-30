import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  autoConnectTool,
  buildLauncherScript,
  inspectAutoConnectTargets,
  saveDesktopLauncher,
} from './autoconnect.mjs';
import { DEFAULT_HOST, DEFAULT_PORT } from './config.mjs';
import { redactDoctorReport, runDoctor } from './doctor.mjs';
import { configureAlertWebhook, dispatchBudgetAlert, getAlertStatus } from './alerts.mjs';
import { verifyFailoverChain } from './failover.mjs';
import { APP_VERSION } from './hub.mjs';
import { buildCompareMatrix, parseCompareQuery } from './compare.mjs';
import { buildPostureAudit, parseAuditQuery } from './audit.mjs';
import { buildRoutingExplanation, parseExplainQuery } from './explain.mjs';
import { exportBundle, formatBundleJson, parseBundleQuery } from './bundle.mjs';
import { buildExecutiveDigest, buildSpendDigest, parseDigestQuery, parseExecDigestQuery } from './digest.mjs';
import { buildOtelExport, parseOtelQuery } from './otel.mjs';
import { buildPolicyCheck, parsePolicyCheckQuery } from './policy-check.mjs';
import { buildChargebackReport, parseChargebackQuery } from './chargeback.mjs';
import { buildPricingShockReport, parseShockQuery } from './pricing-shock.mjs';
import { buildCacheAuditReport, parseCacheAuditQuery } from './cache-audit.mjs';
import { buildSloReport, parseSloQuery } from './slo.mjs';
import { buildVendorRiskReport, parseVendorRiskQuery } from './vendor-risk.mjs';
import { buildExecBriefReport, parseExecBriefQuery } from './exec-brief.mjs';
import { buildAlertCenter, parseAlertsQuery } from './alert-center.mjs';
import { buildSlaReport, parseSlaQuery } from './sla.mjs';
import { buildBudgetForecast, parseForecastQuery } from './forecast.mjs';
import { buildChaosSimulation, compareSimulationScenarios, parseSimulateQuery } from './simulate.mjs';
import { buildPolicyAdvice, parseAdvisorQuery } from './advisor.mjs';
import { buildRoutingBenchmark, parseBenchQuery } from './bench.mjs';
import { buildSpendAnomalies, parseAnomaliesQuery } from './anomalies.mjs';
import { buildHubWebhookPreview, parseWebhookPreviewQuery } from './webhook-preview.mjs';
import { buildPaceForecast } from './pace.mjs';
import { buildExecutiveReport, formatReportCsv } from './report.mjs';
import { exportConfigSnapshot, verifyConfigSnapshot } from './snapshot.mjs';
import { probeLocalProvider, runTaskOnLocalAi, scanLocalProviders } from './watchers.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DASHBOARD_PATH = path.join(__dirname, 'ui', 'index.html');
const GLANCE_PATH = path.join(__dirname, 'ui', 'simple.html');
const CLI_PATH = path.resolve(__dirname, '..', 'bin', 'agentrelay.mjs');
const MAX_BODY_BYTES = 1024 * 1024; // 1 MB
const SESSION_COOKIE_NAME = 'agentrelay_session';
const MUTATING_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);
const BASE_SECURITY_HEADERS = Object.freeze({
  'X-Frame-Options': 'DENY',
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
});
const API_CSP = "default-src 'none'; frame-ancestors 'none'";
/** v1.3.0 — tiny static SVG favicon (relay arrow on indigo) so browsers never log a /favicon.ico 404. */
export const FAVICON_SVG =
  '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32"><rect width="32" height="32" rx="7" fill="#4f46e5"/>' +
  '<path d="M8 16h13m-5-6 6 6-6 6" fill="none" stroke="#fff" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"/></svg>';
/**
 * Dashboard CSP with a strict per-request nonce: no 'unsafe-inline' in script-src.
 * v1.9.0 — zero-CDN / airgap: no third-party origin anywhere (no web fonts, no polyfill CDN). The dashboard uses
 * system UI + monospace font stacks, so it loads with zero outbound third-party requests.
 */
function buildHtmlCsp(nonce) {
  return [
    "default-src 'self'",
    `script-src 'nonce-${nonce}' 'self'`,
    "style-src 'self' 'unsafe-inline'",
    "font-src 'self'",
    "img-src 'self' data:",
    "connect-src 'self'",
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'self'",
    "frame-ancestors 'none'",
  ].join('; ');
}

/** Fresh 128-bit cryptographic nonce for each dashboard response. */
function createCspNonce() {
  return crypto.randomBytes(16).toString('base64');
}

/** Add nonce="..." to every <script> opening tag (the on-disk index.html stays nonce-free). */
export function injectScriptNonce(html, nonce) {
  return html.replace(/<script\b/gi, `<script nonce="${nonce}"`);
}

function isLoopbackHost(hostValue) {
  const h = String(hostValue || '').trim().toLowerCase();
  return h === '127.0.0.1' || h === 'localhost' || h === '::1' || h === '[::1]';
}

function isAllowedLoopbackHostHeader(hostHeader) {
  if (typeof hostHeader !== 'string') return false;
  const trimmed = hostHeader.trim().toLowerCase();
  const match = trimmed.match(/^(localhost|127\.0\.0\.1|\[::1\])(?::(\d{1,5}))?$/);
  if (!match) return false;
  if (match[2] !== undefined) {
    const portNum = Number(match[2]);
    if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) return false;
  }
  return true;
}

function isSameOriginHeader(originHeader, hostHeader) {
  const originStr = String(originHeader || '').trim();
  const expectedHost = String(hostHeader || '').trim().toLowerCase();
  if (!originStr || originStr === 'null' || !expectedHost) return false;
  try {
    const parsed = new URL(originStr);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return false;
    const normalizedExpected =
      parsed.protocol === 'http:'
        ? expectedHost.replace(/:80$/, '')
        : expectedHost.replace(/:443$/, '');
    return parsed.host.toLowerCase() === normalizedExpected;
  } catch {
    return false;
  }
}

function safeEqual(a, b) {
  const bufA = Buffer.from(String(a || ''), 'utf8');
  const bufB = Buffer.from(String(b || ''), 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function parseCookies(cookieHeader) {
  const out = Object.create(null);
  if (!cookieHeader) return out;
  for (const part of String(cookieHeader).split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const k = part.slice(0, idx).trim();
    const v = part.slice(idx + 1).trim();
    if (!k) continue;
    try {
      out[k] = decodeURIComponent(v);
    } catch {
      out[k] = v;
    }
  }
  return out;
}

function sendJson(res, statusCode, payload) {
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
  });
  res.end(body);
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    let total = 0;
    const chunks = [];
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > MAX_BODY_BYTES) {
        reject(Object.assign(new Error('Request body too large'), { statusCode: 413 }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8').trim();
      if (!raw) {
        resolve({});
        return;
      }
      try {
        resolve(JSON.parse(raw));
      } catch {
        reject(Object.assign(new Error('Invalid JSON request body'), { statusCode: 400 }));
      }
    });
    req.on('error', reject);
  });
}

function classifyErrorStatus(err) {
  if (err.statusCode) return err.statusCode;
  const msg = String(err.message || '');
  if (msg.includes('not found')) return 404;
  if (msg.includes('Self-review blocked') || msg.includes('Review loop capped')) return 409;
  return 400;
}

export async function startServer({
  hub,
  host = DEFAULT_HOST,
  port = DEFAULT_PORT,
  password = process.env.AGENTRELAY_PASSWORD || '',
  // v1.1.0 — injectable fetch / DNS lookup for budget alert webhooks (tests); false disables auto-dispatch
  alertFetchImpl,
  alertLookupImpl,
  alertDispatch = true,
} = {}) {
  const sseClients = new Set();

  /** Fire-and-forget budget alert check after spend / budget changes. Never throws, never logs the URL. */
  function triggerBudgetAlert() {
    if (!alertDispatch) return;
    dispatchBudgetAlert(hub, {
      appVersion: APP_VERSION,
      ...(alertFetchImpl ? { fetchImpl: alertFetchImpl } : {}),
      ...(alertLookupImpl ? { lookupImpl: alertLookupImpl } : {}),
    }).catch(() => {});
  }
  let lastBroadcastVersion = hub.getStateVersion();
  const boundToLoopback = isLoopbackHost(host);
  const authPassword = typeof password === 'string' && password.length > 0 ? password : '';
  const sessionSecret = crypto.randomBytes(32);
  const expectedToken = authPassword
    ? crypto.createHmac('sha256', sessionSecret).update(authPassword).digest('hex')
    : '';

  function isLocalRequest(req) {
    const addr = String(req.socket?.remoteAddress || '');
    return addr === '127.0.0.1' || addr === '::1' || addr === '::ffff:127.0.0.1';
  }

  function isAuthorized(req) {
    if (!authPassword) return true;
    const authHeader = String(req.headers.authorization || '');
    if (authHeader.startsWith('Bearer ')) {
      const candidate = authHeader.slice(7).trim();
      if (safeEqual(candidate, authPassword)) return true;
    }
    const cookies = parseCookies(req.headers.cookie);
    if (cookies[SESSION_COOKIE_NAME] && safeEqual(cookies[SESSION_COOKIE_NAME], expectedToken)) {
      return true;
    }
    return false;
  }

  function broadcastBoard() {
    lastBroadcastVersion = hub.getStateVersion();
    for (const client of sseClients) {
      try {
        const board = hub.getBoard({ workspace: client.workspace });
        client.res.write(`event: board\ndata: ${JSON.stringify(board)}\n\n`);
      } catch {
        sseClients.delete(client);
      }
    }
  }

  // Watch for writes coming from separate MCP / CLI processes AND run self-healing reset timers
  const pollTimer = setInterval(() => {
    try {
      const swept = hub.sweepExpired?.();
      if (sseClients.size === 0) return;
      const currentVersion = hub.getStateVersion();
      if (currentVersion !== lastBroadcastVersion || (swept?.recoveredAgents?.length || 0) > 0) {
        broadcastBoard();
      }
    } catch {
      // ignore transient poll error
    }
  }, 1500);
  pollTimer.unref?.();

  const server = http.createServer(async (req, res) => {
    try {
      for (const [k, v] of Object.entries(BASE_SECURITY_HEADERS)) {
        res.setHeader(k, v);
      }
      res.setHeader('Content-Security-Policy', API_CSP);

      // DNS rebinding protection: when bound to loopback, reject non-loopback Host headers
      if (boundToLoopback && !isAllowedLoopbackHostHeader(req.headers.host)) {
        sendJson(res, 403, { error: 'Forbidden: invalid Host header for loopback server' });
        return;
      }

      const url = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
      const pathname = url.pathname;
      const method = (req.method || 'GET').toUpperCase();

      // Localhost / browser CSRF defenses on mutating /api/* routes
      if (pathname.startsWith('/api/') && MUTATING_METHODS.has(method)) {
        const secFetchSite = String(req.headers['sec-fetch-site'] || '').trim().toLowerCase();
        if (secFetchSite && secFetchSite !== 'same-origin') {
          sendJson(res, 403, { error: 'Forbidden: cross-site request rejected' });
          return;
        }
        if (req.headers.origin !== undefined && !isSameOriginHeader(req.headers.origin, req.headers.host)) {
          sendJson(res, 403, { error: 'Forbidden: cross-origin request rejected' });
          return;
        }
        const rawContentType = String(req.headers['content-type'] || '').trim();
        const mediaType = rawContentType.split(';')[0].trim().toLowerCase();
        const contentLength = Number(req.headers['content-length'] || 0);
        const hasBody =
          (Number.isFinite(contentLength) && contentLength > 0) || Boolean(req.headers['transfer-encoding']);
        if (mediaType) {
          if (mediaType !== 'application/json') {
            sendJson(res, 415, { error: 'Unsupported Media Type: expected application/json' });
            return;
          }
        } else if (hasBody) {
          sendJson(res, 415, { error: 'Unsupported Media Type: Content-Type application/json is required' });
          return;
        }
      }

      // Dashboard HTML
      if (method === 'GET' && (pathname === '/' || pathname === '/index.html')) {
        const nonce = createCspNonce();
        const html = injectScriptNonce(fs.readFileSync(DASHBOARD_PATH, 'utf8'), nonce);
        res.writeHead(200, {
          ...BASE_SECURITY_HEADERS,
          'Content-Security-Policy': buildHtmlCsp(nonce),
          'Content-Type': 'text/html; charset=utf-8',
          'Cache-Control': 'no-store',
        });
        res.end(html);
        return;
      }

      // v1.3.0 — zero-404 favicon: static, public, cacheable, no user data
      if ((method === 'GET' || method === 'HEAD') && pathname === '/favicon.ico') {
        res.writeHead(200, {
          'Content-Type': 'image/svg+xml',
          'Content-Length': Buffer.byteLength(FAVICON_SVG),
          'Cache-Control': 'public, max-age=86400',
          'X-Content-Type-Options': 'nosniff',
        });
        res.end(method === 'HEAD' ? undefined : FAVICON_SVG);
        return;
      }

      // At-a-glance screen: plain-language status, helpers' leftover usage, and a to-do list
      if (method === 'GET' && (pathname === '/simple' || pathname === '/simple.html')) {
        const nonce = createCspNonce();
        const html = injectScriptNonce(fs.readFileSync(GLANCE_PATH, 'utf8'), nonce);
        res.writeHead(200, {
          ...BASE_SECURITY_HEADERS,
          'Content-Security-Policy': buildHtmlCsp(nonce),
          'Content-Type': 'text/html; charset=utf-8',
          'Cache-Control': 'no-store',
        });
        res.end(html);
        return;
      }

      // Health check (always public; indicates whether auth is enabled; strips filesystem paths when locked)
      if (method === 'GET' && pathname === '/api/health') {
        const authenticated = isAuthorized(req);
        const payload = {
          ok: true,
          service: 'agentrelay',
          authRequired: Boolean(authPassword),
          authenticated,
          version: hub.getStateVersion(),
        };
        if (!authPassword || authenticated) {
          payload.dbPath = hub.dbPath;
          payload.cliPath = CLI_PATH;
        }
        sendJson(res, 200, payload);
        return;
      }

      // v0.9.0 — read-only diagnostics. Like /api/health it is reachable while locked, but an
      // unauthenticated caller only gets check ids + statuses (no paths, amounts, names or endpoints).
      // Never probes the network from the HTTP API.
      if (method === 'GET' && pathname === '/api/doctor') {
        const authenticated = isAuthorized(req);
        const report = await runDoctor({
          hub,
          appVersion: APP_VERSION,
          passwordEnabled: Boolean(authPassword),
          host,
          probeLocal: false,
          redactPaths: !authenticated,
        });
        const payload = authenticated ? report : redactDoctorReport(report);
        sendJson(res, 200, { ...payload, authRequired: Boolean(authPassword), authenticated });
        return;
      }

      // Optional password login/logout when AGENTRELAY_PASSWORD / --password is set
      if (method === 'POST' && pathname === '/api/auth/login') {
        if (!authPassword) {
          sendJson(res, 200, { ok: true, authRequired: false });
          return;
        }
        const body = await readJsonBody(req);
        if (!safeEqual(body.password || '', authPassword)) {
          sendJson(res, 401, { error: 'Incorrect password' });
          return;
        }
        res.writeHead(200, {
          'Content-Type': 'application/json; charset=utf-8',
          'Cache-Control': 'no-store',
          'Set-Cookie': `${SESSION_COOKIE_NAME}=${encodeURIComponent(expectedToken)}; HttpOnly; SameSite=Strict; Path=/`,
        });
        res.end(JSON.stringify({ ok: true }));
        return;
      }

      if (method === 'POST' && pathname === '/api/auth/logout') {
        res.writeHead(200, {
          'Content-Type': 'application/json; charset=utf-8',
          'Set-Cookie': `${SESSION_COOKIE_NAME}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0`,
        });
        res.end(JSON.stringify({ ok: true }));
        return;
      }

      // Protect all remaining /api/* endpoints when a password is configured
      if (pathname.startsWith('/api/') && !isAuthorized(req)) {
        sendJson(res, 401, { error: 'Authentication required', authRequired: true });
        return;
      }

      // Live board snapshot
      if (method === 'GET' && pathname === '/api/board') {
        const workspace = url.searchParams.get('workspace') || undefined;
        const includeOffline = url.searchParams.get('includeOffline') !== 'false';
        sendJson(res, 200, hub.getBoard({ workspace, includeOffline }));
        return;
      }

      // SSE live event stream
      if (method === 'GET' && pathname === '/api/events') {
        const workspace = url.searchParams.get('workspace') || undefined;
        res.writeHead(200, {
          'Content-Type': 'text/event-stream; charset=utf-8',
          'Cache-Control': 'no-cache',
          Connection: 'keep-alive',
        });
        const client = { res, workspace };
        sseClients.add(client);

        const initial = hub.getBoard({ workspace });
        res.write(`event: board\ndata: ${JSON.stringify(initial)}\n\n`);

        const keepAlive = setInterval(() => {
          res.write(': keepalive\n\n');
        }, 20000);
        keepAlive.unref?.();

        req.on('close', () => {
          clearInterval(keepAlive);
          sseClients.delete(client);
        });
        return;
      }

      // Agent check-in
      if (method === 'POST' && pathname === '/api/agents/checkin') {
        const body = await readJsonBody(req);
        const result = hub.checkIn(body);
        broadcastBoard();
        sendJson(res, 200, result);
        return;
      }

      // Update or delete a single agent
      const agentDirectMatch = pathname.match(/^\/api\/agents\/([^/]+)$/);
      if (method === 'PATCH' && agentDirectMatch) {
        const body = await readJsonBody(req);
        const agentId = decodeURIComponent(agentDirectMatch[1]);
        const result = hub.updateAgent({ ...body, agentId });
        broadcastBoard();
        sendJson(res, 200, result);
        return;
      }
      if (method === 'DELETE' && agentDirectMatch) {
        const agentId = decodeURIComponent(agentDirectMatch[1]);
        const result = hub.deleteAgent({ agentId });
        broadcastBoard();
        sendJson(res, 200, result);
        return;
      }

      // Agent check-out
      const checkoutMatch = pathname.match(/^\/api\/agents\/([^/]+)\/checkout$/);
      if (method === 'POST' && checkoutMatch) {
        const body = await readJsonBody(req);
        const agentId = decodeURIComponent(checkoutMatch[1]);
        const result = hub.checkOut({ ...body, agentId });
        broadcastBoard();
        sendJson(res, 200, result);
        return;
      }

      // Agent usage / quota report
      const usageMatch = pathname.match(/^\/api\/agents\/([^/]+)\/usage$/);
      if (method === 'POST' && usageMatch) {
        const body = await readJsonBody(req);
        const agentId = decodeURIComponent(usageMatch[1]);
        const result = hub.reportUsage({ ...body, agentId });
        broadcastBoard();
        sendJson(res, 200, result);
        return;
      }

      // Agent HTTP 429 / rate-limit alert + instant auto-rebalance
      const rateLimitMatch = pathname.match(/^\/api\/agents\/([^/]+)\/rate-limit$/);
      if (method === 'POST' && rateLimitMatch) {
        const body = await readJsonBody(req);
        const agentId = decodeURIComponent(rateLimitMatch[1]);
        const result = hub.reportRateLimit({ ...body, agentId });
        broadcastBoard();
        sendJson(res, 200, result);
        return;
      }

      // Probe local model server (LM Studio / Ollama) and sync online/unlimited status
      if (method === 'POST' && pathname === '/api/watchers/probe-local') {
        const body = await readJsonBody(req);
        const result = await probeLocalProvider({ hub, ...body });
        broadcastBoard();
        sendJson(res, 200, result);
        return;
      }

      // Auto-scan common local AI ports (LM Studio 1234/1235, Ollama 11434, + optional custom URLs)
      if (method === 'POST' && pathname === '/api/watchers/scan-local') {
        const body = await readJsonBody(req);
        const result = await scanLocalProviders({
          hub,
          workspace: body.workspace || undefined,
          customUrls: Array.isArray(body.customUrls) ? body.customUrls : body.customUrl ? [body.customUrl] : [],
          timeoutMs: body.timeoutMs,
        });
        broadcastBoard();
        sendJson(res, 200, result);
        return;
      }

      // Inspect locally installed AI apps for 1-click auto-connect
      if (method === 'GET' && pathname === '/api/setup/targets') {
        sendJson(res, 200, {
          localOnly: true,
          canAutoConnect: isLocalRequest(req),
          targets: inspectAutoConnectTargets(),
        });
        return;
      }

      // 1-click safe auto-connect (localhost only; backs up existing config before writing)
      if (method === 'POST' && pathname === '/api/setup/connect') {
        if (!isLocalRequest(req)) {
          sendJson(res, 403, { error: 'Auto-connect is restricted to localhost requests for safety.' });
          return;
        }
        const body = await readJsonBody(req);
        const result = autoConnectTool({ toolId: body.toolId, cliPath: CLI_PATH });
        sendJson(res, 200, result);
        return;
      }

      // Download double-click OS launcher (.bat / .command / .sh)
      if (method === 'GET' && pathname === '/api/setup/launcher') {
        const currentAddr = server.address();
        const boundPort = typeof currentAddr === 'object' && currentAddr ? currentAddr.port : port;
        const script = buildLauncherScript({ cliPath: CLI_PATH, port: boundPort });
        res.writeHead(200, {
          'Content-Type': 'application/octet-stream',
          'Content-Disposition': `attachment; filename="${script.filename}"`,
          'Cache-Control': 'no-store',
        });
        res.end(script.content);
        return;
      }

      // Save double-click launcher straight to user's Desktop (localhost only)
      if (method === 'POST' && pathname === '/api/setup/shortcut') {
        if (!isLocalRequest(req)) {
          sendJson(res, 403, { error: 'Desktop shortcut creation is restricted to localhost requests.' });
          return;
        }
        const currentAddr = server.address();
        const boundPort = typeof currentAddr === 'object' && currentAddr ? currentAddr.port : port;
        const result = saveDesktopLauncher({ cliPath: CLI_PATH, port: boundPort });
        sendJson(res, 200, result);
        return;
      }

      // Export plain-English daily summary report (.md)
      if (method === 'GET' && pathname === '/api/summary.md') {
        const workspace = url.searchParams.get('workspace') || undefined;
        const report = hub.exportDailySummary({ workspace });
        res.writeHead(200, {
          'Content-Type': 'text/markdown; charset=utf-8',
          'Content-Disposition': `attachment; filename="${report.filename}"`,
          'Cache-Control': 'no-store',
        });
        res.end(report.markdown);
        return;
      }

      // List workflow tasks
      if (method === 'GET' && pathname === '/api/tasks') {
        const workspace = url.searchParams.get('workspace') || undefined;
        const status = url.searchParams.get('status') || undefined;
        const assignedAgentId = url.searchParams.get('assignedAgentId') || undefined;
        sendJson(res, 200, { tasks: hub.listTasks({ workspace, status, assignedAgentId }) });
        return;
      }

      // Queue a workflow task
      if (method === 'POST' && pathname === '/api/tasks') {
        const body = await readJsonBody(req);
        const result = hub.createTask(body);
        broadcastBoard();
        sendJson(res, 201, result);
        return;
      }

      // Distribute queued tasks across active agents by remaining quota
      if (method === 'POST' && pathname === '/api/tasks/distribute') {
        const body = await readJsonBody(req);
        const result = hub.distributeTasks(body);
        broadcastBoard();
        sendJson(res, 200, result);
        return;
      }

      // Rebalance tasks off low-quota agent(s)
      if (method === 'POST' && pathname === '/api/tasks/rebalance') {
        const body = await readJsonBody(req);
        const result = hub.rebalanceTasks(body);
        broadcastBoard();
        sendJson(res, 200, result);
        return;
      }

      // Run a task directly on a connected local AI (LM Studio / Ollama)
      const taskRunLocalMatch = pathname.match(/^\/api\/tasks\/([^/]+)\/run-local$/);
      if (method === 'POST' && taskRunLocalMatch) {
        const body = await readJsonBody(req);
        const taskId = decodeURIComponent(taskRunLocalMatch[1]);
        const result = await runTaskOnLocalAi({
          hub,
          taskId,
          agentId: body.agentId,
          submitForReview: body.submitForReview !== false,
          timeoutMs: body.timeoutMs,
        });
        broadcastBoard();
        sendJson(res, 200, result);
        return;
      }

      // Complete a task with pasted AI result (works with web ChatGPT/Claude/Gemini)
      const taskCompleteMatch = pathname.match(/^\/api\/tasks\/([^/]+)\/complete$/);
      if (method === 'POST' && taskCompleteMatch) {
        const body = await readJsonBody(req);
        const taskId = decodeURIComponent(taskCompleteMatch[1]);
        const result = hub.completeTaskWithResult({ ...body, taskId });
        broadcastBoard();
        sendJson(res, 200, result);
        return;
      }

      // Update or delete a task
      const taskMatch = pathname.match(/^\/api\/tasks\/([^/]+)$/);
      if (method === 'PATCH' && taskMatch) {
        const body = await readJsonBody(req);
        const taskId = decodeURIComponent(taskMatch[1]);
        const result = hub.updateTask({ ...body, taskId });
        broadcastBoard();
        sendJson(res, 200, result);
        return;
      }
      if (method === 'DELETE' && taskMatch) {
        const taskId = decodeURIComponent(taskMatch[1]);
        const result = hub.deleteTask({ taskId });
        broadcastBoard();
        sendJson(res, 200, result);
        return;
      }

      // Check conflicts (dry run)
      if (method === 'POST' && pathname === '/api/claims/check') {
        const body = await readJsonBody(req);
        const result = hub.checkConflicts(body);
        sendJson(res, 200, result);
        return;
      }

      // Claim scope
      if (method === 'POST' && pathname === '/api/claims') {
        const body = await readJsonBody(req);
        const result = hub.claimScope(body);
        broadcastBoard();
        sendJson(res, result.conflict ? 409 : 201, result);
        return;
      }

      // Release claim by ID
      const claimMatch = pathname.match(/^\/api\/claims\/([^/]+)$/);
      if (method === 'DELETE' && claimMatch) {
        const claimId = decodeURIComponent(claimMatch[1]);
        const result = hub.releaseScope({ claimId });
        broadcastBoard();
        sendJson(res, result.releasedCount ? 200 : 404, result);
        return;
      }

      // List work items
      if (method === 'GET' && pathname === '/api/work') {
        const workspace = url.searchParams.get('workspace') || undefined;
        const status = url.searchParams.get('status') || undefined;
        const excludeAgentId = url.searchParams.get('excludeAgentId') || undefined;
        sendJson(res, 200, { workItems: hub.listWork({ workspace, status, excludeAgentId }) });
        return;
      }

      // Submit work / handoff
      if (method === 'POST' && pathname === '/api/work') {
        const body = await readJsonBody(req);
        const result = hub.submitWork(body);
        broadcastBoard();
        sendJson(res, 201, result);
        return;
      }

      // Export round-by-round review.md Markdown report for a work item
      const reviewMdMatch = pathname.match(/^\/api\/work\/([^/]+)\/review\.md$/);
      if (method === 'GET' && reviewMdMatch) {
        const workItemId = decodeURIComponent(reviewMdMatch[1]);
        const report = hub.exportReviewMarkdown(workItemId);
        res.writeHead(200, {
          'Content-Type': 'text/markdown; charset=utf-8',
          'Content-Disposition': `inline; filename="${report.filename}"`,
          'Cache-Control': 'no-store',
        });
        res.end(report.markdown);
        return;
      }

      // Submit peer review for a work item
      const reviewMatch = pathname.match(/^\/api\/work\/([^/]+)\/reviews$/);
      if (method === 'POST' && reviewMatch) {
        const body = await readJsonBody(req);
        const workItemId = decodeURIComponent(reviewMatch[1]);
        const result = hub.submitReview({ ...body, workItemId });
        broadcastBoard();
        sendJson(res, 201, result);
        return;
      }

      // List persistent inbox messages
      if (method === 'GET' && pathname === '/api/messages') {
        const workspace = url.searchParams.get('workspace') || undefined;
        const forAgentId = url.searchParams.get('forAgentId') || undefined;
        const unreadOnly = url.searchParams.get('unreadOnly') === 'true';
        sendJson(res, 200, { messages: hub.listMessages({ workspace, forAgentId, unreadOnly }) });
        return;
      }

      // Post persistent inbox message / @mention
      if (method === 'POST' && pathname === '/api/messages') {
        const body = await readJsonBody(req);
        const result = hub.postMessage(body);
        broadcastBoard();
        sendJson(res, 201, result);
        return;
      }

      // Mark inbox messages as read
      if (method === 'POST' && pathname === '/api/messages/ack') {
        const body = await readJsonBody(req);
        const result = hub.markMessagesRead(body);
        broadcastBoard();
        sendJson(res, 200, result);
        return;
      }

      // v0.5.0 — 3-Tier savings & spend ledger (summary totals by tier + recent entries + budget status)
      if (method === 'GET' && pathname === '/api/ledger') {
        const days = url.searchParams.get('days') || undefined;
        const workspace = url.searchParams.get('workspace') || undefined;
        const limit = url.searchParams.get('limit') || undefined;
        sendJson(res, 200, hub.getSavingsSummary({ days, workspace, limit }));
        return;
      }

      // v0.6.0 — Per-tier cost & savings report (?format=json|markdown)
      if (method === 'GET' && pathname === '/api/ledger/report') {
        const days = url.searchParams.get('days') || undefined;
        const workspace = url.searchParams.get('workspace') || undefined;
        const format = String(url.searchParams.get('format') || 'json').toLowerCase();
        if (format === 'markdown' || format === 'md') {
          res.writeHead(200, { 'Content-Type': 'text/markdown; charset=utf-8', 'Cache-Control': 'no-store' });
          res.end(hub.getTierReportMarkdown({ days, workspace }));
        } else {
          sendJson(res, 200, hub.getTierReport({ days, workspace }));
        }
        return;
      }

      // v0.8.0 — Formula-safe RFC 4180 CSV export of the savings & spend ledger (auth-gated above)
      if (method === 'GET' && pathname === '/api/ledger/export.csv') {
        const days = url.searchParams.get('days') || undefined;
        const workspace = url.searchParams.get('workspace') || undefined;
        const csv = hub.exportLedgerCsv({ days, workspace });
        res.writeHead(200, {
          'Content-Type': 'text/csv; charset=utf-8',
          'Content-Disposition': 'attachment; filename="agentrelay-ledger.csv"',
          'X-Content-Type-Options': 'nosniff',
          'Cache-Control': 'no-store',
        });
        res.end(csv);
        return;
      }

      // v1.5.0 — Quota pace & burn-rate forecast (read-only JSON; auth-gated above; bounded query params → 400)
      if (method === 'GET' && pathname === '/api/pace') {
        const q = url.searchParams;
        const param = (name) => q.get(name) ?? undefined;
        let forecast;
        try {
          for (const name of ['days', 'hours', 'windowHours', 'budgetUsd', 'workspace']) {
            if (q.getAll(name).length > 1) throw new Error(`${name} may only be given once`);
          }
          forecast = buildPaceForecast(hub, {
            days: param('days'),
            hours: param('hours'),
            windowHours: param('windowHours'),
            budgetUsd: param('budgetUsd'),
            workspace: param('workspace'),
          });
        } catch (err) {
          sendJson(res, 400, { error: err.message });
          return;
        }
        res.setHeader('X-Content-Type-Options', 'nosniff');
        sendJson(res, 200, forecast); // sendJson adds Cache-Control: no-store
        return;
      }

      // v1.8.0 — Security & routing policy posture audit (read-only JSON; auth-gated above; strict query allowlist → 400).
      // Only a boolean "password set" reaches the audit: the password itself and the raw webhook URL never do.
      if (method === 'GET' && pathname === '/api/audit') {
        let audit;
        try {
          audit = buildPostureAudit(hub, { ...parseAuditQuery(url.searchParams), passwordEnabled: Boolean(authPassword), host, appVersion: APP_VERSION });
        } catch (err) {
          sendJson(res, 400, { error: err.statusCode === 400 ? err.message : 'invalid audit request' });
          return;
        }
        res.setHeader('X-Content-Type-Options', 'nosniff');
        sendJson(res, 200, audit); // sendJson adds Cache-Control: no-store
        return;
      }

      // v1.9.0 — Routing decision explainer (read-only JSON; auth-gated above; strict, bounded query allowlist → 400).
      // Zero network / LLM calls and zero writes: hub.getRoutingSnapshot() only SELECTs.
      if (method === 'GET' && pathname === '/api/explain') {
        let explanation;
        try {
          explanation = buildRoutingExplanation(hub, parseExplainQuery(url.searchParams), { appVersion: APP_VERSION });
        } catch (err) {
          sendJson(res, 400, { error: err.statusCode === 400 ? err.message : 'invalid explain request' });
          return;
        }
        res.setHeader('X-Content-Type-Options', 'nosniff');
        sendJson(res, 200, explanation); // sendJson adds Cache-Control: no-store
        return;
      }

      // v2.0.0 — Secret-safe policy bundle (read-only JSON; auth-gated above; strict query allowlist → 400).
      // Only scheme + host of webhook / endpoint URLs reach the bundle; notes, keys and passwords never do.
      if (method === 'GET' && pathname === '/api/bundle') {
        let query;
        let bundle;
        try {
          query = parseBundleQuery(url.searchParams);
          bundle = exportBundle(hub, { appVersion: APP_VERSION });
        } catch (err) {
          sendJson(res, 400, { error: err.statusCode === 400 ? err.message : 'invalid bundle request' });
          return;
        }
        const headers = {
          'Content-Type': 'application/json; charset=utf-8',
          'Cache-Control': 'no-store',
          'X-Content-Type-Options': 'nosniff',
          'X-Bundle-Checksum': `sha256=${bundle.checksum.value}`,
        };
        if (query.download) headers['Content-Disposition'] = `attachment; filename="agentrelay-policy-bundle-${bundle.checksum.value.slice(0, 12)}.json"`;
        res.writeHead(200, headers);
        res.end(formatBundleJson(bundle));
        return;
      }

      // v2.1.0 — Active alerts & incident runbooks (read-only JSON; auth-gated above; strict query allowlist → 400)
      if (method === 'GET' && pathname === '/api/alerts') {
        let center;
        try {
          center = buildAlertCenter(hub, { ...parseAlertsQuery(url.searchParams), passwordEnabled: Boolean(authPassword), host, appVersion: APP_VERSION });
        } catch (err) {
          sendJson(res, 400, { error: err.statusCode === 400 ? err.message : 'invalid alerts request' });
          return;
        }
        res.setHeader('X-Content-Type-Options', 'nosniff');
        sendJson(res, 200, center); // sendJson adds Cache-Control: no-store
        return;
      }

      // v2.2.0 — Read-only offline webhook payload preview & SSRF safety check (zero outbound HTTP / DNS)
      if (method === 'GET' && pathname === '/api/alerts/preview') {
        let preview;
        try {
          preview = buildHubWebhookPreview(hub, { ...parseWebhookPreviewQuery(url.searchParams), appVersion: APP_VERSION });
        } catch (err) {
          sendJson(res, 400, { error: err.statusCode === 400 ? err.message : 'invalid webhook preview request' });
          return;
        }
        res.setHeader('X-Content-Type-Options', 'nosniff');
        sendJson(res, 200, preview); // sendJson adds Cache-Control: no-store
        return;
      }

      // v2.2.0 — Provider SLA compliance monitor (read-only JSON; auth-gated above; strict query allowlist → 400)
      if (method === 'GET' && pathname === '/api/sla') {
        let report;
        try {
          report = buildSlaReport(hub, { ...parseSlaQuery(url.searchParams), appVersion: APP_VERSION });
        } catch (err) {
          sendJson(res, 400, { error: err.statusCode === 400 ? err.message : 'invalid sla request' });
          return;
        }
        res.setHeader('X-Content-Type-Options', 'nosniff');
        sendJson(res, 200, report); // sendJson adds Cache-Control: no-store
        return;
      }

      // v2.3.0 — Budget burn & quota forecast simulator (read-only JSON; auth-gated above; strict query allowlist → 400)
      if (method === 'GET' && pathname === '/api/forecast') {
        let report;
        try {
          report = buildBudgetForecast(hub, { ...parseForecastQuery(url.searchParams), appVersion: APP_VERSION });
        } catch (err) {
          sendJson(res, 400, { error: err.statusCode === 400 ? err.message : 'invalid forecast request' });
          return;
        }
        res.setHeader('X-Content-Type-Options', 'nosniff');
        sendJson(res, 200, report); // sendJson adds Cache-Control: no-store
        return;
      }

      // v2.4.0 — Routing policy chaos & fallback simulator (read-only JSON; auth-gated above; strict query allowlist → 400)
      if (method === 'GET' && pathname === '/api/simulate') {
        let report;
        try {
          const opts = parseSimulateQuery(url.searchParams);
          report = opts.allScenarios
            ? compareSimulationScenarios(hub, { ...opts, appVersion: APP_VERSION })
            : buildChaosSimulation(hub, { ...opts, appVersion: APP_VERSION });
        } catch (err) {
          sendJson(res, 400, { error: err.statusCode === 400 ? err.message : 'invalid simulate request' });
          return;
        }
        res.setHeader('X-Content-Type-Options', 'nosniff');
        sendJson(res, 200, report); // sendJson adds Cache-Control: no-store
        return;
      }

      // v2.5.0 — Routing policy diff & cost/quota recommendation advisor (read-only JSON; auth-gated above; strict query allowlist → 400)
      if (method === 'GET' && pathname === '/api/advise') {
        let report;
        try {
          const opts = parseAdvisorQuery(url.searchParams);
          report = buildPolicyAdvice(hub, { ...opts, appVersion: APP_VERSION });
        } catch (err) {
          if (err && err.statusCode === 400) {
            sendJson(res, 400, { error: err.message });
          } else {
            sendJson(res, 500, { error: 'internal advise error' });
          }
          return;
        }
        res.setHeader('X-Content-Type-Options', 'nosniff');
        sendJson(res, 200, report); // sendJson adds Cache-Control: no-store
        return;
      }

      // v2.6.0 — Routing policy benchmark & misroute-cost evaluator (read-only JSON; auth-gated above; strict query allowlist → 400)
      if (method === 'GET' && pathname === '/api/bench') {
        let report;
        try {
          const opts = parseBenchQuery(url.searchParams);
          report = buildRoutingBenchmark(hub, { ...opts, appVersion: APP_VERSION });
        } catch (err) {
          if (err && err.statusCode === 400) {
            sendJson(res, 400, { error: err.message });
          } else {
            sendJson(res, 500, { error: 'internal bench error' });
          }
          return;
        }
        res.setHeader('X-Content-Type-Options', 'nosniff');
        sendJson(res, 200, report); // sendJson adds Cache-Control: no-store
        return;
      }

      // v2.7.0 — Spend spike & quota anomaly detector + circuit-breaker evaluator (read-only JSON; auth-gated above; strict 5-param query allowlist → 400)
      if (method === 'GET' && pathname === '/api/anomalies') {
        let report;
        try {
          const opts = parseAnomaliesQuery(url.searchParams);
          report = buildSpendAnomalies(hub, { ...opts, appVersion: APP_VERSION });
        } catch (err) {
          if (err && err.statusCode === 400) {
            sendJson(res, 400, { error: err.message });
          } else {
            sendJson(res, 500, { error: 'internal anomalies error' });
          }
          return;
        }
        res.setHeader('X-Content-Type-Options', 'nosniff');
        sendJson(res, 200, report); // sendJson adds Cache-Control: no-store
        return;
      }

      // v2.8.0 Executive Multi-Workspace Digest & v1.7.0 Daily Spend Digest (read-only JSON; auth-gated above; strict query allowlist → 400; static 500)
      if (method === 'GET' && pathname === '/api/digest') {
        const isExecDigest =
          url.searchParams.has('period') ||
          url.searchParams.has('profile') ||
          url.searchParams.has('monthlyBudgetUsd');
        let digest;
        try {
          if (isExecDigest) {
            const opts = parseExecDigestQuery(url.searchParams);
            digest = buildExecutiveDigest(hub, { ...opts, appVersion: APP_VERSION });
          } else {
            digest = buildSpendDigest(hub, parseDigestQuery(url.searchParams));
          }
        } catch (err) {
          if (err && err.statusCode === 400) {
            sendJson(res, 400, { error: err.message });
          } else {
            sendJson(res, 500, { error: 'internal digest error' });
          }
          return;
        }
        res.setHeader('X-Content-Type-Options', 'nosniff');
        sendJson(res, 200, digest); // sendJson adds Cache-Control: no-store
        return;
      }

      // v3.0.0 — Zero-Dependency OpenTelemetry OTLP/JSON FinOps Export (read-only JSON; auth-gated above; strict 5-param allowlist → 400; static 500)
      if (method === 'GET' && pathname === '/api/otel') {
        let payload;
        try {
          const opts = parseOtelQuery(url.searchParams);
          payload = buildOtelExport(hub, { ...opts, appVersion: APP_VERSION });
        } catch (err) {
          if (err && err.statusCode === 400) {
            sendJson(res, 400, { error: err.message });
          } else {
            sendJson(res, 500, { error: 'internal otel error' });
          }
          return;
        }
        res.setHeader('X-Content-Type-Options', 'nosniff');
        sendJson(res, 200, payload); // sendJson adds Cache-Control: no-store
        return;
      }

      // v3.1.0 — Policy-as-Code FinOps Compliance & CI Gate Validator (read-only JSON; auth-gated above; strict 2-param allowlist → 400; static 500)
      if (method === 'GET' && pathname === '/api/policy-check') {
        let report;
        try {
          const opts = parsePolicyCheckQuery(url.searchParams);
          report = buildPolicyCheck(hub, {
            ...opts,
            host,
            authEnabled: Boolean(authPassword),
            appVersion: APP_VERSION,
          });
        } catch (err) {
          if (err && err.statusCode === 400) {
            sendJson(res, 400, { error: err.message });
          } else {
            sendJson(res, 500, { error: 'internal policy-check error' });
          }
          return;
        }
        res.setHeader('X-Content-Type-Options', 'nosniff');
        sendJson(res, 200, report); // sendJson adds Cache-Control: no-store
        return;
      }

      // v3.2.0 — Multi-Workspace AI FinOps Chargeback & Cost Attribution (read-only JSON; auth-gated above; strict 6-param allowlist → 400; static 500)
      if (method === 'GET' && pathname === '/api/chargeback') {
        let report;
        try {
          const opts = parseChargebackQuery(url.searchParams);
          report = buildChargebackReport(hub, { ...opts, appVersion: APP_VERSION });
        } catch (err) {
          if (err && err.statusCode === 400) {
            sendJson(res, 400, { error: err.message });
          } else {
            sendJson(res, 500, { error: 'internal chargeback error' });
          }
          return;
        }
        res.setHeader('X-Content-Type-Options', 'nosniff');
        sendJson(res, 200, report); // sendJson adds Cache-Control: no-store
        return;
      }

      // v3.3.0 — LLM Pricing-Shock & Provider-Outage Sensitivity Simulator (read-only JSON; auth-gated above; strict bounded allowlist → 400; static 500)
      if (method === 'GET' && pathname === '/api/shock') {
        let report;
        try {
          const opts = parseShockQuery(url.searchParams);
          report = buildPricingShockReport(hub, { ...opts, appVersion: APP_VERSION });
        } catch (err) {
          if (err && err.statusCode === 400) {
            sendJson(res, 400, { error: err.message });
          } else {
            sendJson(res, 500, { error: 'internal shock error' });
          }
          return;
        }
        res.setHeader('X-Content-Type-Options', 'nosniff');
        sendJson(res, 200, report); // sendJson adds Cache-Control: no-store
        return;
      }

      // v3.4.0 — Deterministic Prompt-Cache Efficiency & Token-Waste Auditor (read-only JSON; auth-gated above; strict bounded allowlist → 400; static 500)
      if (method === 'GET' && pathname === '/api/cache-audit') {
        let report;
        try {
          const opts = parseCacheAuditQuery(url.searchParams);
          report = buildCacheAuditReport(hub, { ...opts, appVersion: APP_VERSION });
        } catch (err) {
          if (err && err.statusCode === 400) {
            sendJson(res, 400, { error: err.message });
          } else {
            sendJson(res, 500, { error: 'internal cache-audit error' });
          }
          return;
        }
        res.setHeader('X-Content-Type-Options', 'nosniff');
        sendJson(res, 200, report); // sendJson adds Cache-Control: no-store
        return;
      }

      // v3.5.0 — Deterministic AI FinOps SLO, Error-Budget & Latency-vs-Cost Pareto Frontier Scorecard (read-only JSON; auth-gated above; strict bounded allowlist → 400; static 500)
      if (method === 'GET' && pathname === '/api/slo') {
        let report;
        try {
          const opts = parseSloQuery(url.searchParams);
          report = buildSloReport(hub, { ...opts, appVersion: APP_VERSION });
        } catch (err) {
          if (err && err.statusCode === 400) {
            sendJson(res, 400, { error: err.message });
          } else {
            sendJson(res, 500, { error: 'internal slo error' });
          }
          return;
        }
        res.setHeader('X-Content-Type-Options', 'nosniff');
        sendJson(res, 200, report); // sendJson adds Cache-Control: no-store
        return;
      }

      // v3.6.0 — Deterministic AI FinOps Provider-Concentration (HHI) & Vendor Lock-In Risk Auditor (read-only JSON; auth-gated above; strict bounded allowlist → 400; static 500)
      if (method === 'GET' && pathname === '/api/vendor-risk') {
        let report;
        try {
          const opts = parseVendorRiskQuery(url.searchParams);
          report = buildVendorRiskReport(hub, { ...opts, appVersion: APP_VERSION });
        } catch (err) {
          if (err && err.statusCode === 400) {
            sendJson(res, 400, { error: err.message });
          } else {
            sendJson(res, 500, { error: 'internal vendor-risk error' });
          }
          return;
        }
        res.setHeader('X-Content-Type-Options', 'nosniff');
        sendJson(res, 200, report); // sendJson adds Cache-Control: no-store
        return;
      }

      // v3.7.0 — Unified C-Suite AI FinOps Executive Board Pack (read-only JSON; auth-gated above; strict bounded allowlist → 400; static 500)
      if (method === 'GET' && pathname === '/api/exec-brief') {
        let report;
        try {
          const opts = parseExecBriefQuery(url.searchParams);
          report = buildExecBriefReport(hub, { ...opts, appVersion: APP_VERSION });
        } catch (err) {
          if (err && err.statusCode === 400) {
            sendJson(res, 400, { error: err.message });
          } else {
            sendJson(res, 500, { error: 'internal exec-brief error' });
          }
          return;
        }
        res.setHeader('X-Content-Type-Options', 'nosniff');
        sendJson(res, 200, report); // sendJson adds Cache-Control: no-store
        return;
      }

      // v1.6.0 — Model cost & latency matrix (read-only JSON; auth-gated above; strict query allowlist → 400)
      if (method === 'GET' && pathname === '/api/compare') {
        let matrix;
        try {
          matrix = buildCompareMatrix(hub, parseCompareQuery(url.searchParams));
        } catch (err) {
          sendJson(res, 400, { error: err.message });
          return;
        }
        res.setHeader('X-Content-Type-Options', 'nosniff');
        sendJson(res, 200, matrix); // sendJson adds Cache-Control: no-store
        return;
      }

      // v1.3.0 — Executive multi-workspace savings report (JSON) + formula-safe CSV (auth-gated above)
      if (method === 'GET' && (pathname === '/api/report' || pathname === '/api/report/export.csv')) {
        let report;
        try {
          report = buildExecutiveReport(hub, { days: url.searchParams.get('days') ?? undefined });
        } catch (err) {
          sendJson(res, 400, { error: err.message });
          return;
        }
        if (pathname === '/api/report') {
          res.setHeader('X-Content-Type-Options', 'nosniff');
          sendJson(res, 200, report);
          return;
        }
        res.writeHead(200, {
          'Content-Type': 'text/csv; charset=utf-8',
          'Content-Disposition': `attachment; filename="agentrelay-executive-report-${report.days}d.csv"`,
          'X-Content-Type-Options': 'nosniff',
          'Cache-Control': 'no-store',
        });
        res.end(formatReportCsv(report));
        return;
      }

      // v0.6.0 — Zero Data Retention guard + local cold-start wake-up policy
      if (method === 'GET' && pathname === '/api/privacy') {
        sendJson(res, 200, { privacy: hub.getPrivacyPolicy(), coldStart: hub.getColdStartPolicy() });
        return;
      }
      if (method === 'POST' && pathname === '/api/privacy') {
        const body = (await readJsonBody(req)) || {};
        try {
          if (body.privacy !== undefined) hub.setPrivacyPolicy(body.privacy);
          if (body.coldStart !== undefined) hub.setColdStartPolicy(body.coldStart);
        } catch (err) {
          sendJson(res, 400, { error: err.message });
          return;
        }
        broadcastBoard();
        sendJson(res, 200, { privacy: hub.getPrivacyPolicy(), coldStart: hub.getColdStartPolicy() });
        return;
      }

      // v0.5.0 — Log a routed run & compute savings vs. primary cloud
      if (method === 'POST' && pathname === '/api/ledger') {
        const body = await readJsonBody(req);
        const result = hub.logSavings(body);
        broadcastBoard();
        triggerBudgetAlert();
        sendJson(res, 201, result);
        return;
      }

      // v0.5.0 / v0.8.0 — Tier 2 budget guardrail: caps, $/1M rates, alert threshold %, autoDowngradeToLocal
      // (POST passes the global Host / Origin / Sec-Fetch-Site / Content-Type CSRF guards and auth above)
      if (method === 'GET' && pathname === '/api/budget') {
        sendJson(res, 200, { budget: hub.getBudgetStatus(), routingRules: hub.getRoutingRules() });
        return;
      }
      if (method === 'POST' && pathname === '/api/budget') {
        const body = await readJsonBody(req);
        const { routingRules, ...budgetPatch } = body || {};
        const budgetResult = hub.setBudget(budgetPatch);
        const rulesResult = routingRules ? hub.setRoutingRules(routingRules) : null;
        broadcastBoard();
        triggerBudgetAlert();
        sendJson(res, 200, {
          budget: budgetResult.status,
          routingRules: rulesResult ? rulesResult.routingRules : hub.getRoutingRules(),
          ignoredKeys: budgetResult.ignoredKeys,
        });
        return;
      }

      // v0.9.0 — per-workspace routing / budget policy overrides + month-to-date spend breakdown
      // (POST passes the global Host / Origin / Sec-Fetch-Site / Content-Type CSRF guards and auth above)
      if (method === 'GET' && pathname === '/api/workspaces/policies') {
        sendJson(res, 200, { policies: hub.listWorkspacePolicies(), report: hub.getWorkspaceReport() });
        return;
      }
      if (method === 'GET' && pathname === '/api/workspaces/report') {
        sendJson(res, 200, hub.getWorkspaceReport(url.searchParams.get('workspace') || undefined));
        return;
      }
      if (method === 'POST' && pathname === '/api/workspaces/policy') {
        const body = await readJsonBody(req);
        if (!body || typeof body !== 'object' || Array.isArray(body)) {
          sendJson(res, 400, { error: 'Request body must be a JSON object' });
          return;
        }
        let result;
        try {
          result = hub.setWorkspacePolicy(body);
        } catch (err) {
          sendJson(res, 400, { error: err.message });
          return;
        }
        broadcastBoard();
        sendJson(res, 200, result);
        return;
      }

      // v0.5.0 — 3-Tier routing recommendation (local -> overflow -> cloud)
      if (method === 'POST' && pathname === '/api/route/recommend') {
        const body = await readJsonBody(req);
        sendJson(res, 200, hub.recommendRoute(body));
        return;
      }

      // v1.0.0 — Routing Policy Simulator: pure dry run, never touches the DB or ledger
      if (method === 'POST' && pathname === '/api/route/simulate') {
        const body = await readJsonBody(req);
        if (!body || typeof body !== 'object' || Array.isArray(body)) {
          sendJson(res, 400, { error: 'simulation input must be a JSON object' });
          return;
        }
        sendJson(res, 200, hub.simulateRouting(body));
        return;
      }

      // v1.1.0 — Multi-tier failover chain verifier: offline mock run, zero network, zero DB writes
      if (method === 'GET' && pathname === '/api/failover/verify') {
        const report = await verifyFailoverChain();
        sendJson(res, 200, report);
        return;
      }

      // v1.1.0 — SSRF-safe budget alert webhook. GET never returns the stored URL path/query (masked).
      // (POST passes the global Host / Origin / Sec-Fetch-Site / Content-Type CSRF guards and auth above)
      if (method === 'GET' && pathname === '/api/alerts/webhook') {
        sendJson(res, 200, getAlertStatus(hub));
        return;
      }
      if (method === 'POST' && pathname === '/api/alerts/webhook') {
        const body = await readJsonBody(req);
        if (!body || typeof body !== 'object' || Array.isArray(body)) {
          sendJson(res, 400, { error: 'Request body must be a JSON object' });
          return;
        }
        let result;
        try {
          result = configureAlertWebhook(hub, body);
        } catch (err) {
          // Validation messages never contain the submitted URL
          sendJson(res, 400, { error: err.message });
          return;
        }
        sendJson(res, 200, { ...result, status: getAlertStatus(hub) });
        return;
      }

      // v1.0.0 — Checksummed, secret-free config snapshot (behind auth when a password is set)
      if (method === 'GET' && pathname === '/api/snapshot/export') {
        const snapshot = exportConfigSnapshot(hub);
        const headers = { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' };
        if (url.searchParams.get('download')) {
          const day = String(snapshot.createdAt || '').slice(0, 10) || 'snapshot';
          headers['Content-Disposition'] = `attachment; filename="agentrelay-snapshot-${day}.json"`;
        }
        res.writeHead(200, headers);
        res.end(JSON.stringify(snapshot, null, 2));
        return;
      }

      // v1.0.0 — Verify a snapshot (digest, secrets, SSRF, dry-run validation). Read-only.
      if (method === 'POST' && pathname === '/api/snapshot/verify') {
        const body = await readJsonBody(req);
        const snapshot = body && typeof body === 'object' && !Array.isArray(body) && body.snapshot !== undefined ? body.snapshot : body;
        const result = verifyConfigSnapshot(snapshot, { hub });
        sendJson(res, result.ok ? 200 : 400, result);
        return;
      }

      // v0.5.0 — Export non-secret config snapshot (API keys / secrets always redacted)
      if (method === 'GET' && pathname === '/api/export') {
        const snapshot = hub.exportConfig();
        const headers = { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' };
        if (url.searchParams.get('download')) {
          const day = String(snapshot.exportedAt || '').slice(0, 10) || 'backup';
          headers['Content-Disposition'] = `attachment; filename="agentrelay-settings-${day}.json"`;
        }
        res.writeHead(200, headers);
        res.end(JSON.stringify(snapshot, null, 2));
        return;
      }

      // v0.5.0 — Validate & restore a config snapshot (supports dryRun)
      if (method === 'POST' && pathname === '/api/import') {
        const body = await readJsonBody(req);
        const queryDry = url.searchParams.get('dryRun');
        let snapshot = body;
        let dryRun = queryDry === 'true' || queryDry === '1';
        if (body && typeof body === 'object' && body.snapshot !== undefined) {
          snapshot = body.snapshot;
          dryRun = dryRun || body.dryRun === true;
        } else if (body && typeof body === 'object' && 'dryRun' in body) {
          const { dryRun: bodyDry, ...rest } = body;
          snapshot = rest;
          dryRun = dryRun || bodyDry === true;
        }
        const result = hub.importConfig(snapshot, { dryRun });
        if (result.applied) broadcastBoard();
        sendJson(res, result.ok ? 200 : 400, result);
        return;
      }

      // Seed demo scenario (supports ?preset=everyday or ?preset=coding)
      if (method === 'POST' && pathname === '/api/demo') {
        const body = await readJsonBody(req);
        const preset = url.searchParams.get('preset') || body.preset || 'coding';
        const board = hub.seedDemo({ preset });
        broadcastBoard();
        sendJson(res, 200, { ok: true, preset, board });
        return;
      }

      // Clear demo workspaces without touching user workspaces
      if (method === 'POST' && pathname === '/api/demo/clear') {
        const board = hub.clearDemo();
        broadcastBoard();
        sendJson(res, 200, { ok: true, board });
        return;
      }

      sendJson(res, 404, { error: `Route not found: ${method} ${pathname}` });
    } catch (err) {
      sendJson(res, classifyErrorStatus(err), { error: err.message || 'Internal server error' });
    }
  });

  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, host, () => {
      server.off('error', reject);
      resolve();
    });
  });

  const addr = server.address();
  const actualPort = typeof addr === 'object' && addr ? addr.port : port;
  const baseUrl = `http://${host}:${actualPort}`;

  return {
    server,
    host,
    port: actualPort,
    url: baseUrl,
    close: () =>
      new Promise((resolve) => {
        clearInterval(pollTimer);
        for (const client of sseClients) {
          try {
            client.res.end();
          } catch {
            // ignore
          }
        }
        sseClients.clear();
        server.close(() => resolve());
      }),
  };
}
