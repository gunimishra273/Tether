-- Tether SQLite schema. FROZEN after WP0.
CREATE TABLE IF NOT EXISTS sessions (
  id TEXT PRIMARY KEY,
  task TEXT NOT NULL,
  repo_path TEXT NOT NULL,
  workspace TEXT,
  base_commit TEXT,
  status TEXT NOT NULL,
  canary_seed TEXT,
  enforce INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL,
  owner TEXT
);

CREATE TABLE IF NOT EXISTS contracts (
  session_id TEXT NOT NULL,
  version INTEGER NOT NULL,
  status TEXT NOT NULL,
  approved_by TEXT,
  json TEXT NOT NULL,
  hash TEXT NOT NULL,
  PRIMARY KEY (session_id, version)
);

CREATE TABLE IF NOT EXISTS approvals (
  id TEXT PRIMARY KEY,
  session_id TEXT NOT NULL,
  kind TEXT NOT NULL,
  action_hash TEXT,
  permission_json TEXT,
  reason TEXT NOT NULL,
  rule_id TEXT,
  status TEXT NOT NULL,
  trust_state TEXT NOT NULL,
  context_json TEXT NOT NULL DEFAULT '[]',
  expires_at TEXT NOT NULL,
  created_at TEXT NOT NULL,
  resolved_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_approvals_session ON approvals(session_id);

CREATE TABLE IF NOT EXISTS audit_log (
  session_id TEXT NOT NULL,
  seq INTEGER NOT NULL,
  ts TEXT NOT NULL,
  type TEXT NOT NULL,
  data_json TEXT NOT NULL,
  prev_hash TEXT NOT NULL,
  hash TEXT NOT NULL,
  PRIMARY KEY (session_id, seq)
);

CREATE TRIGGER IF NOT EXISTS audit_log_no_update BEFORE UPDATE ON audit_log
BEGIN SELECT RAISE(ABORT, 'append-only'); END;

CREATE TRIGGER IF NOT EXISTS audit_log_no_delete BEFORE DELETE ON audit_log
BEGIN SELECT RAISE(ABORT, 'append-only'); END;

CREATE TABLE IF NOT EXISTS receipts (
  session_id TEXT PRIMARY KEY,
  json TEXT NOT NULL,
  created_at TEXT NOT NULL
);

-- Durable trace lines (used by the P1 trace-persistence work, decision D8). Unused in P0.
CREATE TABLE IF NOT EXISTS untrusted_lines (
  session_id TEXT NOT NULL,
  label TEXT NOT NULL,
  line_no INTEGER NOT NULL,
  text TEXT NOT NULL,
  PRIMARY KEY (session_id, label, line_no)
);
