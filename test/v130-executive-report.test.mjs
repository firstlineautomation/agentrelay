import assert from 'node:assert/strict';
import { execFileSync, spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { configureAlertWebhook } from '../src/alerts.mjs';
import { openDatabase } from '../src/db.mjs';
import { APP_VERSION, createHub } from '../src/hub.mjs';
import { handleMcpRequest, MCP_TOOLS } from '../src/mcp.mjs';
import {
  buildExecutiveReport,
  computeExecutiveReport,
  EXECUTIVE_REPORT_FORMAT,
  formatReportCsv,
  formatReportText,
  normalizeReportDays,
  REPORT_CSV_COLUMNS,
} from '../src/report.mjs';
import { FAVICON_SVG, startServer } from '../src/server.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const CLI_PATH = path.join(ROOT, 'bin', 'agentrelay.mjs');

const EVIL_WS = '=HYPERLINK("http://evil.example/x","click")';
const SECRET_PATH = '/services/T0V130SECRET/B0V130/xoxV130Path';
const SECRET_QUERY = 'token=v130-s3cret-q';
const WEBHOOK_URL = `https://hooks.example.com${SECRET_PATH}?${SECRET_QUERY}`;
const DAY = 86400000;
const NOW = Date.parse('2026-12-20T12:00:00.000Z');

/**
 * Seed a known ledger. Expected (30-day window):
 *   beta:  1 local (cloud 1.00)                                   -> net 1.00, 100%
 *   alpha: 2 local (cloud .10 each), 1 overflow (.02 / .20), 1 cloud (.30 / .30)
 *          -> tasks 4, 50 / 25 / 25 %, paid .02, actual .32, baseline .70, net .38, 54.29%
 *   EVIL:  1 cloud (.50 / .50)                                    -> net 0, 0%
 *   plus one alpha local row 40 days ago (cloud 5.00) outside the 30-day window.
 */
function seedLedger(hub, clock) {
  clock.t = NOW - 40 * DAY;
  hub.logSavings({ workspace: 'alpha', tier: 'local', provider: 'lm-studio', actualCostUsd: 0, estimatedCloudCostUsd: 5 });
  clock.t = NOW - 2 * DAY;
  hub.logSavings({ workspace: 'alpha', tier: 'local', provider: 'lm-studio', actualCostUsd: 0, estimatedCloudCostUsd: 0.1 });
  hub.logSavings({ workspace: 'alpha', tier: 'local', provider: 'lm-studio', actualCostUsd: 0, estimatedCloudCostUsd: 0.1 });
  hub.logSavings({ workspace: 'alpha', tier: 'overflow', provider: 'openrouter', actualCostUsd: 0.02, estimatedCloudCostUsd: 0.2 });
  hub.logSavings({ workspace: 'alpha', tier: 'cloud', provider: 'claude', actualCostUsd: 0.3, estimatedCloudCostUsd: 0.3 });
  hub.logSavings({ workspace: 'beta', tier: 'local', provider: 'ollama', actualCostUsd: 0, estimatedCloudCostUsd: 1 });
  hub.logSavings({ workspace: EVIL_WS, tier: 'cloud', provider: 'claude', actualCostUsd: 0.5, estimatedCloudCostUsd: 0.5 });
  clock.t = NOW;
}

function makeHub(dbPath = ':memory:') {
  const clock = { t: NOW };
  const hub = createHub({ dbPath, now: () => clock.t });
  return { hub, clock };
}

async function withServer(opts, fn) {
  const { hub, clock } = makeHub();
  seedLedger(hub, clock);
  const srv = await startServer({ hub, host: '127.0.0.1', port: 0, alertDispatch: false, ...opts });
  try {
    return await fn(srv, hub);
  } finally {
    await srv.close();
    hub.close();
  }
}

function rawRequest(srv, { method = 'GET', path: reqPath, host }) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port: srv.port, method, path: reqPath, headers: { Host: host } }, (res) => {
      let body = '';
      res.on('data', (c) => (body += c));
      res.on('end', () => resolve({ status: res.statusCode, body }));
    });
    req.on('error', reject);
    req.end();
  });
}

function parseCsv(text) {
  const rows = [];
  let row = [];
  let cell = '';
  let quoted = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (quoted) {
      if (ch === '"' && text[i + 1] === '"') { cell += '"'; i++; } else if (ch === '"') quoted = false; else cell += ch;
    } else if (ch === '"') quoted = true;
    else if (ch === ',') { row.push(cell); cell = ''; }
    else if (ch === '\r' && text[i + 1] === '\n') { row.push(cell); rows.push(row); row = []; cell = ''; i++; }
    else cell += ch;
  }
  return rows;
}

function mcpCall(hub, name, args) {
  const res = handleMcpRequest(hub, { jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: args } });
  return { isError: res.result.isError, text: res.result.content[0].text };
}

/* ------------------------------------------------------------------------- */
/* 1. Zero-404 favicon                                                        */
/* ------------------------------------------------------------------------- */

test('v1.3.0 favicon: GET /favicon.ico serves a tiny SVG with nosniff + 1-day public cache; HEAD has no body', async () => {
  await withServer({}, async (srv) => {
    const res = await fetch(`${srv.url}/favicon.ico`);
    assert.equal(res.status, 200);
    assert.equal(res.headers.get('content-type'), 'image/svg+xml');
    assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(res.headers.get('cache-control'), 'public, max-age=86400');
    const body = await res.text();
    assert.equal(body, FAVICON_SVG);
    assert.match(body, /^<svg xmlns="http:\/\/www\.w3\.org\/2000\/svg"/);
    assert.doesNotMatch(body, /<script|\son[a-z]+=|javascript:/i, 'static, script-free SVG');
    assert.ok(Buffer.byteLength(body) < 1024, 'tiny');
    const head = await fetch(`${srv.url}/favicon.ico`, { method: 'HEAD' });
    assert.equal(head.status, 200);
    assert.equal(await head.text(), '');
  });
});

test('v1.3.0 favicon: public behind a password (no data), but still behind the loopback Host check', async () => {
  await withServer({ password: 'pw-v130' }, async (srv) => {
    assert.equal((await fetch(`${srv.url}/favicon.ico`)).status, 200);
    assert.equal((await fetch(`${srv.url}/api/report`)).status, 401);
    const rebound = await rawRequest(srv, { path: '/favicon.ico', host: 'evil.example:80' });
    assert.equal(rebound.status, 403);
  });
});

/* ------------------------------------------------------------------------- */
/* 2. Report math                                                             */
/* ------------------------------------------------------------------------- */

test('v1.3.0 report: computeExecutiveReport is pure and deterministic with exact 3-tier math', () => {
  const rows = [
    { workspace: 'a', tier: 'local', runs: 3, actualCostUsd: 0, estimatedCloudCostUsd: 0.3 },
    { workspace: 'a', tier: 'overflow', runs: 1, actualCostUsd: 0.05, estimatedCloudCostUsd: 0.25 },
    { workspace: 'b', tier: 'cloud', runs: 2, actualCostUsd: 0.4, estimatedCloudCostUsd: 0.4 },
  ];
  const input = { rows, days: 7, since: 'S', generatedAt: 'G' };
  const r1 = computeExecutiveReport(input);
  const r2 = computeExecutiveReport(structuredClone(input));
  assert.deepEqual(r1, r2);
  assert.equal(r1.format, EXECUTIVE_REPORT_FORMAT);
  assert.deepEqual(r1.summary, {
    tasks: 6, tier1LocalTasks: 3, tier2OverflowTasks: 1, tier3CloudTasks: 2,
    tier1LocalPct: 50, tier2OverflowPct: 16.67, tier3CloudPct: 33.33,
    paidOverflowUsd: 0.05, actualSpendUsd: 0.45, baselineCloudUsd: 0.95, netSavedUsd: 0.5, costReductionPct: 52.63,
    workspaceCount: 2,
  });
  assert.deepEqual(r1.workspaces.map((w) => [w.workspace, w.netSavedUsd]), [['a', 0.5], ['b', 0]]);
  const empty = computeExecutiveReport({ rows: [] });
  assert.equal(empty.summary.tasks, 0);
  assert.equal(empty.summary.tier1LocalPct, 0);
  assert.equal(empty.summary.costReductionPct, 0);
  assert.deepEqual(empty.workspaces, []);
});

test('v1.3.0 report: buildExecutiveReport(hub) exact window totals across all 3 tiers', () => {
  const { hub, clock } = makeHub();
  try {
    seedLedger(hub, clock);
    const r = buildExecutiveReport(hub, { days: 30 });
    assert.equal(r.days, 30);
    assert.equal(r.since, new Date(NOW - 30 * DAY).toISOString());
    assert.equal(r.generatedAt, new Date(NOW).toISOString());
    const s = r.summary;
    assert.equal(s.tasks, 6);
    assert.deepEqual([s.tier1LocalTasks, s.tier2OverflowTasks, s.tier3CloudTasks], [3, 1, 2]);
    assert.deepEqual([s.tier1LocalPct, s.tier2OverflowPct, s.tier3CloudPct], [50, 16.67, 33.33]);
    assert.equal(s.paidOverflowUsd, 0.02);
    assert.equal(s.actualSpendUsd, 0.82);
    assert.equal(s.baselineCloudUsd, 2.2);
    assert.equal(s.netSavedUsd, 1.38);
    assert.equal(s.costReductionPct, 62.73);
    assert.equal(s.workspaceCount, 3);
    assert.equal(r.budget.status, 'ok');
    assert.equal(r.alertWebhook.configured, false);
  } finally {
    hub.close();
  }
});

test('v1.3.0 report: per-workspace breakdown sorted by net USD saved descending with exact per-workspace math', () => {
  const { hub, clock } = makeHub();
  try {
    seedLedger(hub, clock);
    const { workspaces } = buildExecutiveReport(hub, { days: 30 });
    assert.deepEqual(workspaces.map((w) => w.workspace), ['beta', 'alpha', EVIL_WS]);
    const [beta, alpha, evil] = workspaces;
    assert.deepEqual(
      { tasks: beta.tasks, t1: beta.tier1LocalPct, net: beta.netSavedUsd, pct: beta.costReductionPct },
      { tasks: 1, t1: 100, net: 1, pct: 100 }
    );
    assert.deepEqual(
      [alpha.tasks, alpha.tier1LocalPct, alpha.tier2OverflowPct, alpha.tier3CloudPct, alpha.paidOverflowUsd, alpha.actualSpendUsd, alpha.baselineCloudUsd, alpha.netSavedUsd, alpha.costReductionPct],
      [4, 50, 25, 25, 0.02, 0.32, 0.7, 0.38, 54.29]
    );
    assert.deepEqual([evil.tasks, evil.tier3CloudPct, evil.netSavedUsd, evil.costReductionPct], [1, 100, 0, 0]);
  } finally {
    hub.close();
  }
});

test('v1.3.0 report: the window honours days (old rows excluded at 30, included at 60) and days is validated 1..365', () => {
  const { hub, clock } = makeHub();
  try {
    seedLedger(hub, clock);
    const r60 = buildExecutiveReport(hub, { days: 60 });
    assert.equal(r60.summary.tasks, 7);
    assert.equal(r60.workspaces[0].workspace, 'alpha', 'alpha now leads with the extra $5 baseline');
    assert.equal(r60.workspaces[0].netSavedUsd, 5.38);
    assert.equal(buildExecutiveReport(hub).days, 30, 'default 30');
    for (const bad of [0, 366, -1, 1.5, 'abc', '12x', NaN, true]) {
      assert.throws(() => buildExecutiveReport(hub, { days: bad }), /days must be a whole number between 1 and 365/, String(bad));
    }
    assert.equal(normalizeReportDays('7'), 7);
    assert.equal(normalizeReportDays(1), 1);
    assert.equal(normalizeReportDays(365), 365);
    assert.equal(normalizeReportDays(undefined), 30);
  } finally {
    hub.close();
  }
});

test('v1.3.0 report: works on a raw SQLite database handle too (ledger-only)', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v130-db-'));
  const dbPath = path.join(dir, 'relay.db');
  try {
    const { hub, clock } = makeHub(dbPath);
    seedLedger(hub, clock);
    hub.close();
    const { db } = openDatabase(dbPath);
    try {
      const r = buildExecutiveReport(db, { days: 30, now: () => NOW });
      assert.equal(r.summary.tasks, 6);
      assert.equal(r.summary.netSavedUsd, 1.38);
      assert.equal(r.budget.status, 'unknown');
      assert.equal(r.alertWebhook.configured, false);
    } finally {
      db.close();
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('v1.3.0 report: the active alert webhook is masked in JSON, text and CSV renderings', () => {
  const { hub, clock } = makeHub();
  try {
    seedLedger(hub, clock);
    configureAlertWebhook(hub, { url: WEBHOOK_URL, enabled: true, events: ['warning', 'exceeded'] });
    const r = buildExecutiveReport(hub, { days: 30 });
    assert.deepEqual(r.alertWebhook, { configured: true, enabled: true, url: 'https://hooks.example.com/***', events: ['warning', 'exceeded'] });
    for (const out of [JSON.stringify(r), formatReportText(r), formatReportCsv(r)]) {
      assert.ok(!out.includes('T0V130SECRET') && !out.includes('v130-s3cret-q'), 'secret never rendered');
    }
    assert.match(formatReportText(r), /\*\*Alert webhook:\*\* enabled → https:\/\/hooks\.example\.com\/\*\*\* \(warning, exceeded\)/);
  } finally {
    hub.close();
  }
});

/* ------------------------------------------------------------------------- */
/* 3. Renderers                                                               */
/* ------------------------------------------------------------------------- */

test('v1.3.0 text renderer: crisp Markdown executive summary with tier mix, savings and a sorted workspace table', () => {
  const { hub, clock } = makeHub();
  try {
    seedLedger(hub, clock);
    const md = formatReportText(buildExecutiveReport(hub, { days: 30 }));
    assert.match(md, /^# AgentRelay Executive Savings Report\n/);
    assert.match(md, /\*\*Window:\*\* last 30 day\(s\) \(since 2026-11-20\)/);
    assert.match(md, /\*\*Tasks routed:\*\* 6 across 3 workspace\(s\)/);
    assert.match(md, /Tier 1 free local 50\.00% · Tier 2 low-cost overflow 16\.67% · Tier 3 cloud 33\.33%/);
    assert.match(md, /\*\*Paid overflow spend:\*\* \$0\.0200/);
    assert.match(md, /\*\*Estimated cloud baseline:\*\* \$2\.2000/);
    assert.match(md, /\*\*Net saved:\*\* \$1\.3800 \(62\.73% cost reduction\)/);
    assert.match(md, /\*\*Budget health:\*\* OK/);
    assert.match(md, /\*\*Alert webhook:\*\* not configured/);
    const tableRows = md.split('\n').filter((l) => /^\| (?!Workspace|---)/.test(l));
    assert.equal(tableRows.length, 3);
    assert.match(tableRows[0], /^\| beta \| 1 \| 100\.00% /);
    assert.match(tableRows[1], /^\| alpha \| 4 \| 50\.00% \| 25\.00% \| 25\.00% \| \$0\.0200 \| \$0\.7000 \| \$0\.3800 \| 54\.29% \|$/);
    assert.ok(tableRows[2].startsWith('| =HYPERLINK("http://evil.example/x","click") | 1 |'), tableRows[2]);
    assert.equal(tableRows[2].split(/(?<!\\)\|/).length, 11, 'pipes inside workspace names cannot break the table');
  } finally {
    hub.close();
  }
});

test('v1.3.0 CSV renderer: RFC 4180 + CRLF, total row first, workspaces sorted, formula injection neutralized', () => {
  const { hub, clock } = makeHub();
  try {
    seedLedger(hub, clock);
    const csv = formatReportCsv(buildExecutiveReport(hub, { days: 30 }));
    assert.ok(csv.endsWith('\r\n'));
    assert.ok(!/[^\r]\n/.test(csv), 'every record ends with CRLF');
    const rows = parseCsv(csv);
    assert.deepEqual(rows[0], REPORT_CSV_COLUMNS.map(([c]) => c));
    assert.deepEqual(rows[1], ['total', 'all', '6', '3', '50', '1', '16.67', '2', '33.33', '0.02', '0.82', '2.2', '1.38', '62.73']);
    assert.deepEqual(rows.slice(2).map((r) => [r[0], r[1], r[12]]), [
      ['workspace', 'beta', '1'],
      ['workspace', 'alpha', '0.38'],
      ['workspace', `'${EVIL_WS}`, '0'],
    ]);
    assert.ok(csv.includes(`"'=HYPERLINK(""http://evil.example/x"",""click"")"`), 'quoted, doubled quotes, apostrophe-prefixed');
    assert.ok(!/(^|,)=/m.test(csv), 'no cell starts with a bare formula trigger');
  } finally {
    hub.close();
  }
});

/* ------------------------------------------------------------------------- */
/* 4. CLI                                                                     */
/* ------------------------------------------------------------------------- */

test('v1.3.0 CLI: agentrelay report --format text|json|csv [--days] [--out]; legacy report flags unchanged', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v130-cli-'));
  const dbPath = path.join(dir, 'relay.db');
  const run = (args) => execFileSync(process.execPath, [CLI_PATH, ...args, '--db', dbPath], {
    encoding: 'utf8', env: { ...process.env, AGENTRELAY_NO_OPEN: '1' }, stdio: ['ignore', 'pipe', 'pipe'],
  });
  try {
    // Seed with real "now" so the CLI's own clock sees the rows inside the window.
    const seed = createHub({ dbPath });
    try {
      seed.logSavings({ workspace: 'alpha', tier: 'local', actualCostUsd: 0, estimatedCloudCostUsd: 0.4 });
      seed.logSavings({ workspace: 'beta', tier: 'overflow', actualCostUsd: 0.1, estimatedCloudCostUsd: 0.2 });
      seed.logSavings({ workspace: EVIL_WS, tier: 'cloud', actualCostUsd: 0.3, estimatedCloudCostUsd: 0.3 });
    } finally {
      seed.close();
    }
    const text = run(['report', '--format', 'text', '--days', '7']);
    assert.match(text, /# AgentRelay Executive Savings Report/);
    assert.match(text, /last 7 day\(s\)/);
    assert.match(text, /\*\*Net saved:\*\* \$0\.5000 \(55\.56% cost reduction\)/);

    const json = JSON.parse(run(['report', '--format', 'json']));
    assert.equal(json.format, EXECUTIVE_REPORT_FORMAT);
    assert.equal(json.days, 30);
    assert.equal(json.summary.tasks, 3);
    assert.equal(json.summary.paidOverflowUsd, 0.1);
    assert.deepEqual(json.workspaces.map((w) => w.workspace), ['alpha', 'beta', EVIL_WS]);

    const csv = run(['report', '--format', 'csv', '--days', '30']);
    const rows = parseCsv(csv);
    assert.equal(rows[0][0], 'scope');
    assert.equal(rows[1][2], '3');
    assert.equal(rows[4][1], `'${EVIL_WS}`);

    const outFile = path.join(dir, 'exec.csv');
    assert.match(run(['report', '--format=csv', '--out', outFile]), /Wrote/);
    assert.equal(fs.readFileSync(outFile, 'utf8'), csv);

    for (const bad of [['--days', '0'], ['--days', '366'], ['--format', 'xml']]) {
      const r = spawnSync(process.execPath, [CLI_PATH, 'report', '--format', 'json', ...bad, '--db', dbPath], { encoding: 'utf8' });
      assert.equal(r.status, 1, bad.join(' '));
      assert.match(r.stderr, /days must be a whole number between 1 and 365|format must be one of: text, json, csv/);
    }

    // Legacy per-tier report keeps its v0.6.0 contract when --format is not given
    assert.equal(JSON.parse(run(['report', '--json'])).format, 'agentrelay-tier-report');
    assert.match(run(['report', '--markdown']), /# AgentRelay Per-Tier Cost & Savings Report/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

/* ------------------------------------------------------------------------- */
/* 5. MCP                                                                     */
/* ------------------------------------------------------------------------- */

test('v1.3.0 MCP: get_executive_report is listed with a strict 1..365 days schema and returns the JSON report', () => {
  const tool = MCP_TOOLS.find((t) => t.name === 'get_executive_report');
  assert.ok(tool);
  assert.deepEqual(tool.inputSchema.properties.days, { type: 'integer', minimum: 1, maximum: 365, description: 'Window in days (1-365, default 30).' });
  assert.equal(tool.inputSchema.additionalProperties, false);
  const { hub, clock } = makeHub();
  try {
    seedLedger(hub, clock);
    const list = handleMcpRequest(hub, { jsonrpc: '2.0', id: 1, method: 'tools/list' });
    assert.ok(list.result.tools.some((t) => t.name === 'get_executive_report'));
    const res = mcpCall(hub, 'get_executive_report', { days: 30 });
    assert.equal(res.isError, false);
    const report = JSON.parse(res.text);
    assert.equal(report.summary.netSavedUsd, 1.38);
    assert.deepEqual(report.workspaces.map((w) => w.workspace), ['beta', 'alpha', EVIL_WS]);
    assert.equal(JSON.parse(mcpCall(hub, 'get_executive_report', {}).text).days, 30);
    assert.match(mcpCall(hub, 'get_executive_report', { format: 'text' }).text, /# AgentRelay Executive Savings Report/);
    assert.match(mcpCall(hub, 'get_executive_report', { format: 'csv', days: 60 }).text, /^"scope","workspace",/);
  } finally {
    hub.close();
  }
});

test('v1.3.0 MCP: get_executive_report rejects days outside 1..365, non-integers, strings and unknown args', () => {
  const { hub } = makeHub();
  try {
    for (const [args, re] of [
      [{ days: 0 }, /days must be >= 1/],
      [{ days: 366 }, /days must be <= 365/],
      [{ days: 1.5 }, /days must be of type integer/],
      [{ days: '30' }, /days must be of type integer/],
      [{ format: 'xml' }, /format must be one of/],
      [{ workspace: 'x' }, /unknown argument/],
    ]) {
      const res = mcpCall(hub, 'get_executive_report', args);
      assert.equal(res.isError, true, JSON.stringify(args));
      assert.match(res.text, re);
    }
    assert.equal(mcpCall(hub, 'get_executive_report', { days: 1 }).isError, false);
    assert.equal(mcpCall(hub, 'get_executive_report', { days: 365 }).isError, false);
  } finally {
    hub.close();
  }
});

/* ------------------------------------------------------------------------- */
/* 6. REST                                                                    */
/* ------------------------------------------------------------------------- */

test('v1.3.0 REST: GET /api/report returns the exact JSON report with nosniff; bad days -> 400', async () => {
  await withServer({}, async (srv) => {
    const res = await fetch(`${srv.url}/api/report?days=30`);
    assert.equal(res.status, 200);
    assert.equal(res.headers.get('content-type'), 'application/json; charset=utf-8');
    assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(res.headers.get('cache-control'), 'no-store');
    const r = await res.json();
    assert.equal(r.format, EXECUTIVE_REPORT_FORMAT);
    assert.equal(r.summary.tasks, 6);
    assert.equal(r.summary.costReductionPct, 62.73);
    assert.deepEqual(r.workspaces.map((w) => w.workspace), ['beta', 'alpha', EVIL_WS]);
    assert.equal((await (await fetch(`${srv.url}/api/report`)).json()).days, 30, 'default 30');
    assert.equal((await (await fetch(`${srv.url}/api/report?days=60`)).json()).summary.tasks, 7);
    for (const bad of ['0', '366', '1.5', 'abc', '-3']) {
      const b = await fetch(`${srv.url}/api/report?days=${bad}`);
      assert.equal(b.status, 400, bad);
      assert.match((await b.json()).error, /days must be a whole number between 1 and 365/);
      const c = await fetch(`${srv.url}/api/report/export.csv?days=${bad}`);
      assert.equal(c.status, 400, `csv ${bad}`);
    }
  });
});

test('v1.3.0 REST: GET /api/report/export.csv is a nosniff attachment with formula-neutralized cells', async () => {
  await withServer({}, async (srv, hub) => {
    configureAlertWebhook(hub, { url: WEBHOOK_URL, enabled: true });
    const res = await fetch(`${srv.url}/api/report/export.csv?days=30`);
    assert.equal(res.status, 200);
    assert.equal(res.headers.get('content-type'), 'text/csv; charset=utf-8');
    assert.equal(res.headers.get('content-disposition'), 'attachment; filename="agentrelay-executive-report-30d.csv"');
    assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(res.headers.get('cache-control'), 'no-store');
    const csv = await res.text();
    assert.equal(csv, formatReportCsv(buildExecutiveReport(hub, { days: 30 })));
    assert.ok(csv.includes(`"'=HYPERLINK(`));
    assert.ok(!/(^|,)"?[=+\-@]/m.test(csv.replace(/,-?\d/g, ',0')), 'no text cell begins with a formula trigger');
    const json = await (await fetch(`${srv.url}/api/report`)).text();
    assert.ok(!json.includes('T0V130SECRET') && !json.includes('v130-s3cret-q'));
    assert.match(json, /"url": ?"https:\/\/hooks\.example\.com\/\*\*\*"/);
  });
});

test('v1.3.0 REST: both report routes require auth when a password is set and enforce the loopback Host check', async () => {
  await withServer({ password: 'pw-v130' }, async (srv) => {
    for (const p of ['/api/report', '/api/report/export.csv?days=30']) {
      const locked = await fetch(`${srv.url}${p}`);
      assert.equal(locked.status, 401, p);
      assert.equal((await locked.json()).authRequired, true);
      assert.equal((await fetch(`${srv.url}${p}`, { headers: { Authorization: 'Bearer wrong' } })).status, 401);
      const ok = await fetch(`${srv.url}${p}`, { headers: { Authorization: 'Bearer pw-v130' } });
      assert.equal(ok.status, 200, p);
      assert.equal(ok.headers.get('x-content-type-options'), 'nosniff');
      const rebound = await rawRequest(srv, { path: p, host: 'attacker.example' });
      assert.equal(rebound.status, 403, `${p} DNS-rebinding Host rejected`);
    }
    // Report routes are read-only: POST is a 404, never a write
    const post = await fetch(`${srv.url}/api/report`, {
      method: 'POST', headers: { Authorization: 'Bearer pw-v130', 'Content-Type': 'application/json', Origin: srv.url }, body: '{}',
    });
    assert.equal(post.status, 404);
  });
});

/* ------------------------------------------------------------------------- */
/* 7. v1.0.x / v1.2.0 hardening preserved                                     */
/* ------------------------------------------------------------------------- */

test('v1.3.0 security: strict per-request CSP nonce, zero inline handlers, API CSP on new routes', async () => {
  await withServer({}, async (srv) => {
    const a = await fetch(`${srv.url}/`);
    const b = await fetch(`${srv.url}/`);
    const cspA = a.headers.get('content-security-policy');
    const cspB = b.headers.get('content-security-policy');
    const nonceA = cspA.match(/'nonce-([^']+)'/)[1];
    assert.notEqual(nonceA, cspB.match(/'nonce-([^']+)'/)[1], 'fresh nonce per request');
    assert.ok(!/script-src[^;]*'unsafe-inline'/.test(cspA));
    assert.match(cspA, /object-src 'none'/);
    const body = await a.text();
    const scripts = body.match(/<script\b[^>]*>/gi);
    assert.ok(scripts.length > 0);
    for (const tag of scripts) assert.ok(tag.includes(`nonce="${nonceA}"`), tag);
    assert.deepEqual(body.match(/\son[a-z]+\s*=/gi) || [], []);
    assert.doesNotMatch(body, /javascript:/i);
    for (const p of ['/api/report', '/api/report/export.csv', '/favicon.ico']) {
      const r = await fetch(`${srv.url}${p}`);
      assert.equal(r.headers.get('content-security-policy'), "default-src 'none'; frame-ancestors 'none'", p);
      assert.equal(r.headers.get('x-frame-options'), 'DENY', p);
    }
  });
});

/* ------------------------------------------------------------------------- */
/* 8. Headless Chrome: literally zero network / console errors                */
/* ------------------------------------------------------------------------- */

function findChrome() {
  const candidates = [process.env.CHROME_PATH, 'google-chrome', 'google-chrome-stable', 'chromium', 'chromium-browser',
    '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome'].filter(Boolean);
  for (const c of candidates) {
    try {
      if (spawnSync(c, ['--version'], { encoding: 'utf8', timeout: 10_000 }).status === 0) return c;
    } catch { /* not found */ }
  }
  return null;
}

async function waitFor(fn, timeoutMs, label) {
  const start = Date.now();
  for (;;) {
    const v = await fn();
    if (v) return v;
    if (Date.now() - start > timeoutMs) throw new Error(`timed out waiting for ${label}`);
    await new Promise((r) => setTimeout(r, 100));
  }
}

test('v1.3.0 headless Chrome: dashboard + favicon load with zero console, CSP or network errors (no exclusions)', { timeout: 90_000 }, async (t) => {
  const chromePath = findChrome();
  if (!chromePath) {
    t.skip('Chrome not found (set CHROME_PATH); HTTP favicon checks above still cover the route');
    return;
  }
  await withServer({}, async (srv) => {
    const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentrelay-v130-chrome-'));
    const proc = spawn(chromePath, [
      '--headless=new', '--disable-gpu', '--no-first-run', '--no-default-browser-check', '--disable-extensions',
      '--remote-debugging-port=0', `--user-data-dir=${userDataDir}`, ...(process.getuid?.() === 0 ? ['--no-sandbox'] : []), 'about:blank',
    ], { stdio: 'ignore' });
    let ws;
    try {
      const portFile = path.join(userDataDir, 'DevToolsActivePort');
      const port = await waitFor(() => {
        try { return fs.readFileSync(portFile, 'utf8').split('\n')[0].trim() || null; } catch { return null; }
      }, 20_000, 'DevToolsActivePort');
      const page = (await (await fetch(`http://127.0.0.1:${port}/json/list`)).json()).find((p) => p.type === 'page');
      ws = new WebSocket(page.webSocketDebuggerUrl);
      await new Promise((resolve, reject) => { ws.onopen = resolve; ws.onerror = reject; });
      let nextId = 1;
      const pending = new Map();
      const errors = [];
      const responses = [];
      let loaded = false;
      ws.onmessage = (ev) => {
        const msg = JSON.parse(ev.data);
        if (msg.id && pending.has(msg.id)) { pending.get(msg.id)(msg); pending.delete(msg.id); return; }
        if (msg.method === 'Page.loadEventFired') loaded = true;
        if (msg.method === 'Network.responseReceived') {
          responses.push({ url: msg.params.response.url, status: msg.params.response.status });
          if (msg.params.response.status >= 400) errors.push(`network ${msg.params.response.status}: ${msg.params.response.url}`);
        }
        if (msg.method === 'Network.loadingFailed' && !msg.params.canceled) errors.push(`network failed: ${msg.params.errorText} (${msg.params.type})`);
        if (msg.method === 'Log.entryAdded' && (msg.params.entry.level === 'error' || /Content Security Policy/i.test(msg.params.entry.text))) {
          errors.push(`log: ${msg.params.entry.text} ${msg.params.entry.url || ''}`);
        }
        if (msg.method === 'Runtime.consoleAPICalled' && (msg.params.type === 'error' || msg.params.type === 'assert')) {
          errors.push(`console.${msg.params.type}: ${msg.params.args.map((a) => a.value ?? a.description).join(' ')}`);
        }
        if (msg.method === 'Runtime.exceptionThrown') errors.push(`exception: ${JSON.stringify(msg.params.exceptionDetails)}`);
      };
      const send = (method, params = {}) => new Promise((resolve) => {
        const id = nextId++;
        pending.set(id, resolve);
        ws.send(JSON.stringify({ id, method, params }));
      });
      await send('Page.enable');
      await send('Log.enable');
      await send('Runtime.enable');
      await send('Network.enable');
      await send('Page.addScriptToEvaluateOnNewDocument', {
        source: `window.__cspViolations = [];
          document.addEventListener('securitypolicyviolation', (e) => window.__cspViolations.push(e.violatedDirective + ' ' + (e.blockedURI || 'inline')));`,
      });
      await send('Page.navigate', { url: `${srv.url}/` });
      await waitFor(() => loaded, 20_000, 'page load');
      const evaluate = async (expr) => {
        const r = await send('Runtime.evaluate', { expression: `(async () => JSON.stringify(await (${expr})))()`, awaitPromise: true, returnByValue: true });
        if (r.result.exceptionDetails) throw new Error(`evaluate failed: ${JSON.stringify(r.result.exceptionDetails)}`);
        return r.result.result.value === undefined ? undefined : JSON.parse(r.result.result.value);
      };
      // Fetch the favicon from the page itself (Chrome's own favicon request is not guaranteed in headless mode)
      const fav = await evaluate(`fetch('/favicon.ico').then(async (r) => ({ status: r.status, type: r.headers.get('content-type'), svg: (await r.text()).startsWith('<svg') }))`);
      assert.deepEqual(fav, { status: 200, type: 'image/svg+xml', svg: true });
      await new Promise((r) => setTimeout(r, 1000));
      assert.ok(responses.some((r) => r.url === `${srv.url}/favicon.ico` && r.status === 200), 'favicon served 200 in-browser');
      assert.ok(!responses.some((r) => r.status === 404), `no 404s: ${JSON.stringify(responses)}`);
      assert.deepEqual(await evaluate('window.__cspViolations'), [], 'zero securitypolicyviolation events');
      assert.deepEqual(errors, [], 'zero console / network errors / exceptions');
      assert.equal(await evaluate(`[...document.scripts].every((s) => s.nonce && s.nonce.length > 0)`), true);
    } finally {
      try { ws?.close(); } catch { /* ignore */ }
      proc.kill('SIGKILL');
      await new Promise((r) => setTimeout(r, 200));
      fs.rmSync(userDataDir, { recursive: true, force: true });
    }
  });
});

/* ------------------------------------------------------------------------- */
/* 9. Version bump                                                            */
/* ------------------------------------------------------------------------- */

test('v1.3.0 version bump: package.json, APP_VERSION, MCP, README, CHANGELOG; zero runtime dependencies', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  const [major, minor] = pkg.version.split('.').map(Number);
  assert.ok(major > 1 || (major === 1 && minor >= 3), `version ${pkg.version} is at least 1.3.0`);
  assert.equal(APP_VERSION, pkg.version);
  assert.deepEqual(pkg.dependencies ?? {}, {});
  assert.deepEqual(pkg.devDependencies ?? {}, {});
  const hub = createHub({ dbPath: ':memory:' });
  try {
    const init = handleMcpRequest(hub, { jsonrpc: '2.0', id: 1, method: 'initialize', params: {} });
    assert.equal(init.result.serverInfo.version, pkg.version);
  } finally {
    hub.close();
  }
  const src = fs.readFileSync(path.join(ROOT, 'src', 'report.mjs'), 'utf8');
  for (const m of src.matchAll(/from '([^']+)'/g)) assert.ok(m[1].startsWith('./') || m[1].startsWith('node:'), `built-in / local import only: ${m[1]}`);
  const readme = fs.readFileSync(path.join(ROOT, 'README.md'), 'utf8');
  assert.match(readme, /## What's new in v1\.3\.0/);
  assert.match(readme, /## What's new in v1\.2\.0/);
  const changelog = fs.readFileSync(path.join(ROOT, 'CHANGELOG.md'), 'utf8');
  assert.match(changelog, /## \[1\.3\.0\]/);
  assert.ok(changelog.indexOf('[1.3.0]') < changelog.indexOf('[1.2.0]'));
});
