/**
 * v0.9.0 — `agentrelay doctor`: read-only health & security diagnostics.
 *
 * Pure Node.js built-ins only. Never touches the network unless `probeLocal`
 * is explicitly requested, and then only through the SSRF-guarded
 * `probeLocalProvider()` (localhost / private LAN addresses only).
 */

import { isAllowedLocalUrl, probeLocalProvider } from './watchers.mjs';

export const REQUIRED_NODE_VERSION = '22.13.0';
const REDACTED = '[REDACTED]';
const STATUS_RANK = { pass: 0, skip: 0, warn: 1, fail: 2 };

function parseVersion(v) {
  return String(v || '')
    .replace(/^v/, '')
    .split('.')
    .map((n) => Number.parseInt(n, 10) || 0);
}

export function isNodeVersionSupported(current = process.versions.node, required = REQUIRED_NODE_VERSION) {
  const a = parseVersion(current);
  const b = parseVersion(required);
  for (let i = 0; i < 3; i++) {
    if ((a[i] || 0) > (b[i] || 0)) return true;
    if ((a[i] || 0) < (b[i] || 0)) return false;
  }
  return true;
}

function isLoopbackHost(host) {
  const h = String(host || '').trim().toLowerCase();
  return h === '127.0.0.1' || h === 'localhost' || h === '::1' || h === '[::1]';
}

/** Self-test that the SSRF local-URL guard is active and behaves as expected. */
export function selfTestSsrfGuard(isAllowed = isAllowedLocalUrl) {
  const mustAllow = ['http://127.0.0.1:1234', 'http://localhost:11434', 'http://192.168.1.10:1235'];
  const mustBlock = [
    'http://169.254.169.254/latest/meta-data',
    'http://evil.example.com',
    'file:///etc/passwd',
    'http://[::ffff:127.0.0.1]:1234',
    'http://0.0.0.0:1234',
  ];
  const failures = [];
  for (const u of mustAllow) if (!isAllowed(u)) failures.push(`should allow ${u}`);
  for (const u of mustBlock) if (isAllowed(u)) failures.push(`should block ${u}`);
  return { active: failures.length === 0, failures, checked: mustAllow.length + mustBlock.length };
}

function check(id, label, status, detail, data = undefined) {
  return { id, label, status, detail, ...(data !== undefined ? { data } : {}) };
}

function safely(id, label, fn) {
  try {
    return fn();
  } catch (err) {
    return check(id, label, 'fail', `Check failed: ${err?.message || err}`);
  }
}

function pickLocalProbeTarget({ hub, localUrl }) {
  if (typeof localUrl === 'string' && localUrl.trim()) return { url: localUrl.trim(), agentId: 'local-llm', source: 'flag' };
  try {
    const agent = hub.listAgents().find((a) => a.tier === 'local' && a.endpointUrl);
    if (agent) return { url: agent.endpointUrl, agentId: agent.id, provider: agent.provider, workspace: agent.workspace, source: 'agent' };
  } catch {
    // fall through to environment defaults
  }
  if (process.env.LMSTUDIO_HOST) {
    return { url: `http://${process.env.LMSTUDIO_HOST}:${process.env.LMSTUDIO_PORT || '1234'}`, agentId: 'local-llm', source: 'env' };
  }
  return { url: 'http://127.0.0.1:1234', agentId: 'local-llm', source: 'default' };
}

/**
 * Run all diagnostics.
 * @param {object} opts
 * @param {object|null} opts.hub          Hub instance (null if the database could not be opened)
 * @param {Error|null}  [opts.hubError]   Why the hub could not be opened
 * @param {string}      [opts.dbPath]     Database path (for display; redacted when `redactPaths`)
 * @param {boolean}     [opts.passwordEnabled]  Dashboard password configured
 * @param {string}      [opts.host]       Dashboard bind host
 * @param {boolean}     [opts.probeLocal] Probe the local Tier 1 provider (OFF by default — no network)
 * @param {string}      [opts.localUrl]   Explicit local provider URL for the probe
 * @param {boolean}     [opts.redactPaths] Replace filesystem paths with [REDACTED]
 * @param {Function}    [opts.fetchImpl]  Injected fetch (tests)
 */
export async function runDoctor({
  hub = null,
  hubError = null,
  appVersion = '',
  dbPath,
  passwordEnabled = false,
  host = '127.0.0.1',
  probeLocal = false,
  localUrl,
  redactPaths = false,
  fetchImpl = globalThis.fetch,
  now = () => Date.now(),
} = {}) {
  const checks = [];
  const shownDbPath = redactPaths ? REDACTED : dbPath ?? hub?.dbPath ?? '';

  // 1. Node runtime
  const nodeOk = isNodeVersionSupported();
  checks.push(
    check(
      'node_runtime',
      'Node.js runtime',
      nodeOk ? 'pass' : 'fail',
      `Node ${process.versions.node} (requires >= ${REQUIRED_NODE_VERSION}, built-in node:sqlite)`,
      { node: process.versions.node, required: REQUIRED_NODE_VERSION, platform: process.platform }
    )
  );

  // 2. SQLite ledger integrity
  if (!hub) {
    checks.push(
      check('sqlite_integrity', 'SQLite ledger integrity', 'fail', `Could not open the database: ${hubError?.message || 'unknown error'}`, {
        dbPath: shownDbPath,
      })
    );
  } else {
    checks.push(
      safely('sqlite_integrity', 'SQLite ledger integrity', () => {
        const res = hub.checkDatabaseIntegrity();
        return check(
          'sqlite_integrity',
          'SQLite ledger integrity',
          res.ok ? 'pass' : 'fail',
          res.ok
            ? `PRAGMA integrity_check: ok (${res.counts.ledgerRows} ledger row(s), ${res.counts.workspacePolicies} workspace polic${res.counts.workspacePolicies === 1 ? 'y' : 'ies'})`
            : `PRAGMA integrity_check reported problems: ${res.result.slice(0, 3).join('; ')}`,
          { dbPath: shownDbPath, integrity: res.result, journalMode: res.journalMode, counts: res.counts }
        );
      })
    );
  }

  // 3. Dashboard auth posture
  const loopback = isLoopbackHost(host);
  checks.push(
    check(
      'dashboard_auth',
      'Dashboard access',
      passwordEnabled ? 'pass' : loopback ? 'pass' : 'fail',
      passwordEnabled
        ? 'Password enabled (AGENTRELAY_PASSWORD / --password); all /api/* routes require auth'
        : loopback
          ? 'Localhost only (no password): bound to loopback with Host / Origin / Sec-Fetch-Site CSRF guards'
          : `Bound to "${host}" without a password: anyone on the network can reach the dashboard. Set --password or AGENTRELAY_PASSWORD.`,
      { passwordEnabled: Boolean(passwordEnabled), host: String(host), localOnly: loopback && !passwordEnabled }
    )
  );

  // 4. ZDR posture
  if (hub) {
    checks.push(
      safely('zdr', 'Zero Data Retention (OpenRouter)', () => {
        const privacy = hub.getPrivacyPolicy();
        const allowOverrides = Object.entries(privacy.agentOverrides || {})
          .filter(([, v]) => v === false)
          .map(([k]) => k);
        const relaxedWorkspaces = hub
          .listWorkspacePolicies()
          .filter((p) => p.requireZdr === false)
          .map((p) => p.workspace);
        const status = privacy.denyDataCollection && !allowOverrides.length && !relaxedWorkspaces.length ? 'pass' : 'warn';
        const parts = [
          privacy.denyDataCollection
            ? 'provider.data_collection: "deny" is ON for ZDR routes'
            : 'Global ZDR guard is OFF: paid Tier 2 calls may allow provider data collection',
        ];
        if (allowOverrides.length) parts.push(`${allowOverrides.length} AI(s) override to "allow"`);
        if (relaxedWorkspaces.length) parts.push(`${relaxedWorkspaces.length} workspace(s) do not require ZDR`);
        return check('zdr', 'Zero Data Retention (OpenRouter)', status, parts.join('; '), {
          denyDataCollection: privacy.denyDataCollection,
          zdrTiers: privacy.zdrTiers,
          allowOverrides,
          workspacesNotRequiringZdr: relaxedWorkspaces,
        });
      })
    );
  }

  // 5. SSRF local-URL guard
  checks.push(
    safely('ssrf_guard', 'SSRF local-URL validation', () => {
      const self = selfTestSsrfGuard();
      const unsafeEndpoints = [];
      if (hub) {
        for (const a of hub.listAgents()) {
          if (a.tier === 'local' && a.endpointUrl && !isAllowedLocalUrl(a.endpointUrl)) unsafeEndpoints.push(a.id);
        }
      }
      const status = !self.active ? 'fail' : unsafeEndpoints.length ? 'warn' : 'pass';
      const detail = !self.active
        ? `Guard self-test failed: ${self.failures.join('; ')}`
        : unsafeEndpoints.length
          ? `Guard active, but ${unsafeEndpoints.length} local AI endpoint(s) are not localhost / private LAN and will be refused: ${unsafeEndpoints.join(', ')}`
          : `Guard active: only localhost / RFC 1918 / *.local URLs are probed (${self.checked} self-test cases, redirects refused)`;
      return check('ssrf_guard', 'SSRF local-URL validation', status, detail, { active: self.active, failures: self.failures, unsafeEndpoints });
    })
  );

  // 6. Budget status
  if (hub) {
    checks.push(
      safely('budget', 'Tier 2 budget', () => {
        const b = hub.getBudgetStatus();
        const ws = hub.getWorkspaceReport();
        const status = b.status === 'ok' && !ws.workspacesOverCap.length ? 'pass' : 'warn';
        const cap = (n) => (Number(n) > 0 ? `$${Number(n).toFixed(2)}` : 'no cap');
        let detail = `${b.status.toUpperCase()}: $${b.spentTodayUsd.toFixed(4)} today (${cap(b.dailyCapUsd)}), $${b.spentMonthUsd.toFixed(4)} this month (${cap(b.monthlyCapUsd)})`;
        if (b.overflowPaused) detail += `; overflow paused → ${b.fallbackTier}`;
        if (ws.workspacesOverCap.length) detail += `; workspace cap reached: ${ws.workspacesOverCap.join(', ')}`;
        return check('budget', 'Tier 2 budget', status, detail, {
          status: b.status,
          spentTodayUsd: b.spentTodayUsd,
          spentMonthUsd: b.spentMonthUsd,
          dailyCapUsd: b.dailyCapUsd,
          monthlyCapUsd: b.monthlyCapUsd,
          alertThresholdPct: b.alertThresholdPct,
          autoDowngradeToLocal: b.autoDowngradeToLocal,
          overflowPaused: b.overflowPaused,
          alerts: b.alerts,
          workspaceAlerts: ws.alerts,
          workspacesOverCap: ws.workspacesOverCap,
        });
      })
    );
  }

  // 7. Optional local Tier 1 probe (OFF by default — tests never hit the network)
  if (!probeLocal) {
    checks.push(check('local_probe', 'Local Tier 1 provider', 'skip', 'Not probed (pass --probe-local to check the local AI server)'));
  } else if (!hub) {
    checks.push(check('local_probe', 'Local Tier 1 provider', 'skip', 'Skipped: database unavailable'));
  } else {
    const target = pickLocalProbeTarget({ hub, localUrl });
    try {
      const res = await probeLocalProvider({
        hub,
        url: target.url,
        agentId: target.agentId,
        provider: target.provider || 'lm-studio',
        workspace: target.workspace || 'default',
        fetchImpl,
      });
      checks.push(
        check(
          'local_probe',
          'Local Tier 1 provider',
          res.online ? 'pass' : 'warn',
          res.online
            ? `Online at ${target.url} (${res.models.length} model(s)${res.models.length ? `: ${res.models.slice(0, 3).join(', ')}` : ''})`
            : `Unreachable at ${target.url}: ${res.error || 'no response'}`,
          { url: target.url, source: target.source, online: Boolean(res.online), models: res.models || [] }
        )
      );
    } catch (err) {
      // SSRF guard refusals and bad URLs land here
      checks.push(check('local_probe', 'Local Tier 1 provider', 'fail', err.message, { url: target.url, source: target.source, online: false }));
    }
  }

  const worst = checks.reduce((acc, c) => (STATUS_RANK[c.status] > STATUS_RANK[acc] ? c.status : acc), 'pass');
  const status = worst === 'fail' ? 'fail' : worst === 'warn' ? 'warn' : 'ok';
  return {
    ok: status !== 'fail',
    status,
    version: appVersion,
    generatedAt: new Date(now()).toISOString(),
    redacted: Boolean(redactPaths),
    summary: {
      pass: checks.filter((c) => c.status === 'pass').length,
      warn: checks.filter((c) => c.status === 'warn').length,
      fail: checks.filter((c) => c.status === 'fail').length,
      skip: checks.filter((c) => c.status === 'skip').length,
    },
    checks,
  };
}

/** Minimal public view: check ids / labels / statuses only — no paths, amounts, names or endpoints. */
export function redactDoctorReport(report) {
  return {
    ok: report.ok,
    status: report.status,
    version: report.version,
    generatedAt: report.generatedAt,
    redacted: true,
    summary: report.summary,
    checks: report.checks.map(({ id, label, status }) => ({ id, label, status })),
  };
}

export function formatDoctorText(report) {
  const tag = { pass: 'PASS', warn: 'WARN', fail: 'FAIL', skip: 'SKIP' };
  const lines = [`AgentRelay doctor${report.version ? ` v${report.version}` : ''} — overall: ${report.status.toUpperCase()}`];
  for (const c of report.checks) lines.push(`  [${tag[c.status] || c.status}] ${c.label}: ${c.detail}`);
  const s = report.summary;
  lines.push(`${s.pass} passed, ${s.warn} warning(s), ${s.fail} failed, ${s.skip} skipped`);
  return `${lines.join('\n')}\n`;
}
