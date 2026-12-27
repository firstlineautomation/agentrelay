import { DatabaseSync } from 'node:sqlite';
import { resolveDbPath } from './config.mjs';

const SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS agents (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  provider TEXT NOT NULL DEFAULT 'custom',
  role TEXT NOT NULL DEFAULT 'general',
  status TEXT NOT NULL DEFAULT 'active',
  current_task TEXT NOT NULL DEFAULT '',
  workspace TEXT NOT NULL DEFAULT 'default',
  checked_in_at TEXT NOT NULL,
  last_seen_at TEXT NOT NULL,
  ttl_seconds INTEGER NOT NULL DEFAULT 1800,
  quota_remaining_pct REAL,
  quota_used REAL,
  quota_limit REAL,
  quota_unit TEXT NOT NULL DEFAULT 'percent',
  quota_resets_at TEXT,
  cost_tier TEXT NOT NULL DEFAULT 'medium',
  capabilities_json TEXT NOT NULL DEFAULT '[]',
  endpoint_url TEXT NOT NULL DEFAULT '',
  model_id TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS claims (
  id TEXT PRIMARY KEY,
  agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
  workspace TEXT NOT NULL DEFAULT 'default',
  scope TEXT NOT NULL,
  reason TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  released_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_claims_workspace_status
  ON claims(workspace, status);

CREATE INDEX IF NOT EXISTS idx_claims_agent_status
  ON claims(agent_id, status);

CREATE TABLE IF NOT EXISTS tasks (
  id TEXT PRIMARY KEY,
  workspace TEXT NOT NULL DEFAULT 'default',
  title TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  required_role TEXT NOT NULL DEFAULT '',
  required_capabilities_json TEXT NOT NULL DEFAULT '[]',
  scopes_json TEXT NOT NULL DEFAULT '[]',
  estimated_usage_pct REAL NOT NULL DEFAULT 10,
  complexity TEXT NOT NULL DEFAULT 'medium',
  priority TEXT NOT NULL DEFAULT 'normal',
  status TEXT NOT NULL DEFAULT 'queued',
  assigned_agent_id TEXT REFERENCES agents(id) ON DELETE SET NULL,
  assignment_reason TEXT NOT NULL DEFAULT '',
  depends_on_json TEXT NOT NULL DEFAULT '[]',
  requires_approval INTEGER NOT NULL DEFAULT 0,
  round_number INTEGER NOT NULL DEFAULT 1,
  recommended_effort TEXT NOT NULL DEFAULT 'medium',
  created_by TEXT NOT NULL DEFAULT 'user',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_tasks_workspace_status
  ON tasks(workspace, status);

CREATE TABLE IF NOT EXISTS work_items (
  id TEXT PRIMARY KEY,
  agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
  workspace TEXT NOT NULL DEFAULT 'default',
  title TEXT NOT NULL,
  summary TEXT NOT NULL,
  files_json TEXT NOT NULL DEFAULT '[]',
  checks_run TEXT NOT NULL DEFAULT '',
  open_questions TEXT NOT NULL DEFAULT '',
  git_branch TEXT NOT NULL DEFAULT '',
  git_commit TEXT NOT NULL DEFAULT '',
  git_diff_stat TEXT NOT NULL DEFAULT '',
  git_diff_patch TEXT NOT NULL DEFAULT '',
  task_id TEXT,
  needs_review INTEGER NOT NULL DEFAULT 1,
  max_review_rounds INTEGER NOT NULL DEFAULT 3,
  review_round INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'pending_review',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_work_workspace_status
  ON work_items(workspace, status);

CREATE TABLE IF NOT EXISTS reviews (
  id TEXT PRIMARY KEY,
  work_item_id TEXT NOT NULL REFERENCES work_items(id) ON DELETE CASCADE,
  reviewer_agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
  verdict TEXT NOT NULL,
  notes TEXT NOT NULL,
  missing_items_json TEXT NOT NULL DEFAULT '[]',
  checks_json TEXT NOT NULL DEFAULT '[]',
  round_number INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_reviews_work_item
  ON reviews(work_item_id, created_at);

CREATE TABLE IF NOT EXISTS messages (
  id TEXT PRIMARY KEY,
  workspace TEXT NOT NULL DEFAULT 'default',
  from_agent_id TEXT NOT NULL,
  to_target TEXT NOT NULL DEFAULT 'all',
  subject TEXT NOT NULL DEFAULT '',
  body TEXT NOT NULL,
  mentions_json TEXT NOT NULL DEFAULT '[]',
  related_id TEXT,
  read_by_json TEXT NOT NULL DEFAULT '[]',
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_messages_workspace_created
  ON messages(workspace, created_at DESC);

CREATE TABLE IF NOT EXISTS activity_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  event_type TEXT NOT NULL,
  agent_id TEXT NOT NULL,
  workspace TEXT NOT NULL DEFAULT 'default',
  summary TEXT NOT NULL,
  metadata_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_activity_created
  ON activity_log(id DESC);

CREATE TABLE IF NOT EXISTS savings_ledger (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  workspace TEXT NOT NULL DEFAULT 'default',
  agent_id TEXT NOT NULL DEFAULT '',
  provider TEXT NOT NULL DEFAULT '',
  tier TEXT NOT NULL,
  task_type TEXT NOT NULL DEFAULT 'routine',
  input_tokens_est INTEGER NOT NULL DEFAULT 0,
  output_tokens_est INTEGER NOT NULL DEFAULT 0,
  actual_cost_usd REAL NOT NULL DEFAULT 0,
  estimated_cloud_cost_usd REAL NOT NULL DEFAULT 0,
  saved_usd REAL NOT NULL DEFAULT 0,
  notes TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_savings_created
  ON savings_ledger(created_at DESC);

CREATE INDEX IF NOT EXISTS idx_savings_tier_created
  ON savings_ledger(tier, created_at);

CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY,
  value_json TEXT NOT NULL DEFAULT '{}',
  updated_at TEXT NOT NULL
);

-- v0.9.0 — optional per-workspace routing / budget policy overrides
CREATE TABLE IF NOT EXISTS workspace_policies (
  workspace TEXT PRIMARY KEY,
  prefer_local INTEGER NOT NULL DEFAULT 0,
  require_zdr INTEGER NOT NULL DEFAULT 1,
  monthly_cap_usd REAL,
  notes TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_savings_workspace_created
  ON savings_ledger(workspace, created_at);
`;

const TABLE_MIGRATIONS = {
  agents: [
    ['quota_remaining_pct', 'REAL'],
    ['quota_used', 'REAL'],
    ['quota_limit', 'REAL'],
    ['quota_unit', "TEXT NOT NULL DEFAULT 'percent'"],
    ['quota_resets_at', 'TEXT'],
    ['cost_tier', "TEXT NOT NULL DEFAULT 'medium'"],
    ['capabilities_json', "TEXT NOT NULL DEFAULT '[]'"],
    ['endpoint_url', "TEXT NOT NULL DEFAULT ''"],
    ['model_id', "TEXT NOT NULL DEFAULT ''"],
    ['routing_tier', "TEXT NOT NULL DEFAULT ''"],
    ['input_cost_per_m', 'REAL'],
    ['output_cost_per_m', 'REAL'],
  ],
  tasks: [
    ['depends_on_json', "TEXT NOT NULL DEFAULT '[]'"],
    ['requires_approval', 'INTEGER NOT NULL DEFAULT 0'],
    ['round_number', 'INTEGER NOT NULL DEFAULT 1'],
    ['recommended_effort', "TEXT NOT NULL DEFAULT 'medium'"],
  ],
  work_items: [
    ['git_branch', "TEXT NOT NULL DEFAULT ''"],
    ['git_commit', "TEXT NOT NULL DEFAULT ''"],
    ['git_diff_stat', "TEXT NOT NULL DEFAULT ''"],
    ['git_diff_patch', "TEXT NOT NULL DEFAULT ''"],
    ['task_id', 'TEXT'],
    ['max_review_rounds', 'INTEGER NOT NULL DEFAULT 3'],
    ['review_round', 'INTEGER NOT NULL DEFAULT 0'],
  ],
  // v1.6.0 — per-request model, latency, outcome and fallback flag for the cost & latency comparator
  savings_ledger: [
    ['model', "TEXT NOT NULL DEFAULT ''"],
    ['latency_ms', 'REAL'],
    ['status', "TEXT NOT NULL DEFAULT 'ok'"],
    ['fallback', 'INTEGER NOT NULL DEFAULT 0'],
  ],
  reviews: [
    ['checks_json', "TEXT NOT NULL DEFAULT '[]'"],
    ['round_number', 'INTEGER NOT NULL DEFAULT 1'],
  ],
};

function runMigrations(db) {
  for (const [table, columns] of Object.entries(TABLE_MIGRATIONS)) {
    const existing = new Set(db.prepare(`PRAGMA table_info(${table})`).all().map((col) => col.name));
    for (const [name, definition] of columns) {
      if (!existing.has(name)) {
        db.exec(`ALTER TABLE ${table} ADD COLUMN ${name} ${definition}`);
      }
    }
  }
}

export function openDatabase(overridePath) {
  const dbPath = resolveDbPath(overridePath);
  const db = new DatabaseSync(dbPath);

  if (dbPath !== ':memory:') {
    db.exec('PRAGMA journal_mode = WAL;');
  }
  db.exec('PRAGMA busy_timeout = 5000;');
  db.exec('PRAGMA foreign_keys = ON;');
  db.exec(SCHEMA_SQL);
  runMigrations(db);

  return { db, dbPath };
}
