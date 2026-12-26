ALTER TABLE edge_requests ADD COLUMN network_group TEXT NOT NULL DEFAULT '';

CREATE TABLE IF NOT EXISTS enforcement_state (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  organization_id TEXT NOT NULL,
  mode TEXT NOT NULL DEFAULT 'monitor',
  plan TEXT NOT NULL DEFAULT 'trial',
  updated_at TEXT NOT NULL
);

INSERT OR IGNORE INTO enforcement_state(id, organization_id, mode, plan, updated_at)
VALUES (1, 'org_' || lower(hex(randomblob(16))), 'monitor', 'trial',
        strftime('%Y-%m-%dT%H:%M:%fZ', 'now'));

CREATE TABLE IF NOT EXISTS response_actions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  enabled INTEGER NOT NULL DEFAULT 1,
  trigger_type TEXT NOT NULL,
  score_threshold INTEGER NOT NULL DEFAULT 80,
  block_actor INTEGER NOT NULL DEFAULT 0,
  block_ip INTEGER NOT NULL DEFAULT 0,
  webhook_url TEXT NOT NULL DEFAULT '',
  webhook_secret TEXT NOT NULL DEFAULT '',
  email_recipient TEXT NOT NULL DEFAULT '',
  created_by INTEGER,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_response_actions_trigger
  ON response_actions(trigger_type, enabled);

CREATE TABLE IF NOT EXISTS waf_integrations (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  provider TEXT NOT NULL,
  name TEXT NOT NULL,
  target TEXT NOT NULL DEFAULT '',
  region TEXT NOT NULL DEFAULT '',
  scope TEXT NOT NULL DEFAULT 'REGIONAL',
  zone_id TEXT NOT NULL DEFAULT '',
  account_id TEXT NOT NULL DEFAULT '',
  action TEXT NOT NULL DEFAULT 'block',
  ip_block_duration_hours INTEGER NOT NULL DEFAULT 24,
  bot_management INTEGER NOT NULL DEFAULT 0,
  test_status TEXT NOT NULL DEFAULT 'untested',
  last_tested_at TEXT NOT NULL DEFAULT '',
  last_test_detail TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS waf_ip_blocks (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  integration_id INTEGER NOT NULL,
  address TEXT NOT NULL,
  reason TEXT NOT NULL DEFAULT '',
  expires_at TEXT NOT NULL,
  created_by INTEGER,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_waf_ip_blocks_integration
  ON waf_ip_blocks(integration_id, expires_at);

CREATE TABLE IF NOT EXISTS waf_fingerprint_rules (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  integration_id INTEGER NOT NULL,
  actor_id TEXT NOT NULL,
  actor_handle TEXT NOT NULL DEFAULT '',
  ja4 TEXT NOT NULL DEFAULT '',
  network_group TEXT NOT NULL DEFAULT '',
  signature TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'would_enforce',
  reason TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE(integration_id, actor_id)
);

CREATE INDEX IF NOT EXISTS idx_waf_fingerprint_rules_status
  ON waf_fingerprint_rules(status, integration_id);

CREATE TABLE IF NOT EXISTS response_action_runs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  action_id INTEGER NOT NULL,
  action_name TEXT NOT NULL DEFAULT '',
  trigger_type TEXT NOT NULL DEFAULT '',
  run_type TEXT NOT NULL DEFAULT 'detection',
  event TEXT NOT NULL DEFAULT 'detection',
  target_id TEXT NOT NULL DEFAULT '',
  detection_source TEXT NOT NULL DEFAULT '',
  detection_id INTEGER,
  actor_id TEXT NOT NULL DEFAULT '',
  actor_handle TEXT NOT NULL DEFAULT '',
  ip TEXT NOT NULL DEFAULT '',
  ja4 TEXT NOT NULL DEFAULT '',
  unified_score INTEGER NOT NULL DEFAULT 0,
  action_type TEXT NOT NULL DEFAULT '',
  outcome TEXT NOT NULL DEFAULT '',
  detail TEXT NOT NULL DEFAULT '',
  payload TEXT NOT NULL DEFAULT '',
  delivery_id TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_response_action_runs_created
  ON response_action_runs(created_at DESC);

CREATE INDEX IF NOT EXISTS idx_response_action_runs_action
  ON response_action_runs(action_id, created_at DESC);

CREATE TABLE IF NOT EXISTS response_action_checkpoints (
  name TEXT PRIMARY KEY,
  last_id INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS response_action_actor_fires (
  action_id INTEGER NOT NULL,
  actor_id TEXT NOT NULL,
  fired_at TEXT NOT NULL,
  PRIMARY KEY(action_id, actor_id)
);

CREATE TABLE IF NOT EXISTS email_outbox (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  recipient TEXT NOT NULL,
  subject TEXT NOT NULL,
  body TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'recorded',
  action_id INTEGER,
  actor_id TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS enforcement_audit (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  admin_id INTEGER,
  kind TEXT NOT NULL,
  summary TEXT NOT NULL,
  target_type TEXT NOT NULL DEFAULT '',
  target_id TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT '',
  policy_snapshot TEXT NOT NULL DEFAULT '',
  restorable INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_enforcement_audit_created
  ON enforcement_audit(created_at DESC);

CREATE INDEX IF NOT EXISTS idx_enforcement_audit_kind
  ON enforcement_audit(kind, created_at DESC);

CREATE TABLE IF NOT EXISTS enforcement_routes (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  pattern TEXT NOT NULL UNIQUE,
  min_trust TEXT NOT NULL DEFAULT 'any_valid_token',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS machine_tokens (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  token_prefix TEXT NOT NULL,
  token_hash TEXT NOT NULL UNIQUE,
  created_by INTEGER,
  last_used_at TEXT NOT NULL DEFAULT '',
  revoked_at TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL
);
