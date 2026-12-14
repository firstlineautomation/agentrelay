import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { DEFAULT_HOST, DEFAULT_PORT } from './config.mjs';
import { probeLocalProvider } from './watchers.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DASHBOARD_PATH = path.join(__dirname, 'ui', 'index.html');
const CLI_PATH = path.resolve(__dirname, '..', 'bin', 'agentrelay.mjs');
const MAX_BODY_BYTES = 1024 * 1024; // 1 MB
const SESSION_COOKIE_NAME = 'agentrelay_session';

function safeEqual(a, b) {
  const bufA = Buffer.from(String(a || ''), 'utf8');
  const bufB = Buffer.from(String(b || ''), 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function parseCookies(cookieHeader) {
  const out = {};
  if (!cookieHeader) return out;
  for (const part of String(cookieHeader).split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const k = part.slice(0, idx).trim();
    const v = part.slice(idx + 1).trim();
    if (k) out[k] = decodeURIComponent(v);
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
} = {}) {
  const sseClients = new Set();
  let lastBroadcastVersion = hub.getStateVersion();
  const authPassword = typeof password === 'string' && password.length > 0 ? password : '';
  const sessionSecret = crypto.randomBytes(32);
  const expectedToken = authPassword
    ? crypto.createHmac('sha256', sessionSecret).update(authPassword).digest('hex')
    : '';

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

  // Watch for writes coming from separate MCP / CLI processes sharing the SQLite DB
  const pollTimer = setInterval(() => {
    if (sseClients.size === 0) return;
    try {
      const currentVersion = hub.getStateVersion();
      if (currentVersion !== lastBroadcastVersion) {
        broadcastBoard();
      }
    } catch {
      // ignore transient poll error
    }
  }, 1200);
  pollTimer.unref?.();

  const server = http.createServer(async (req, res) => {
    try {
      const url = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
      const pathname = url.pathname;
      const method = req.method || 'GET';

      // Dashboard HTML
      if (method === 'GET' && (pathname === '/' || pathname === '/index.html')) {
        const html = fs.readFileSync(DASHBOARD_PATH, 'utf8');
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
        res.end(html);
        return;
      }

      // Health check (always public; indicates whether auth is enabled)
      if (method === 'GET' && pathname === '/api/health') {
        sendJson(res, 200, {
          ok: true,
          service: 'agentrelay',
          dbPath: hub.dbPath,
          cliPath: CLI_PATH,
          authRequired: Boolean(authPassword),
          authenticated: isAuthorized(req),
          version: hub.getStateVersion(),
        });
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

      // Update a task's status or assignment
      const taskMatch = pathname.match(/^\/api\/tasks\/([^/]+)$/);
      if (method === 'PATCH' && taskMatch) {
        const body = await readJsonBody(req);
        const taskId = decodeURIComponent(taskMatch[1]);
        const result = hub.updateTask({ ...body, taskId });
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

      // Seed demo scenario
      if (method === 'POST' && pathname === '/api/demo') {
        const board = hub.seedDemo();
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
