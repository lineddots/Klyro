CREATE TABLE IF NOT EXISTS edge_requests (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ip_hash TEXT NOT NULL DEFAULT '',
  method TEXT NOT NULL DEFAULT 'GET',
  page_path TEXT NOT NULL DEFAULT '/',
  user_agent TEXT NOT NULL DEFAULT '',
  agent TEXT NOT NULL DEFAULT '',
  flags TEXT NOT NULL DEFAULT '[]',
  score INTEGER NOT NULL DEFAULT 0,
  verdict TEXT NOT NULL DEFAULT '',
  rdns_host TEXT NOT NULL DEFAULT '',
  action TEXT NOT NULL DEFAULT 'allow',
  mode TEXT NOT NULL DEFAULT 'monitor',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_edge_requests_created
  ON edge_requests(created_at DESC);

CREATE INDEX IF NOT EXISTS idx_edge_requests_verdict
  ON edge_requests(verdict);

CREATE INDEX IF NOT EXISTS idx_edge_requests_action
  ON edge_requests(action);

CREATE TABLE IF NOT EXISTS edge_verifications (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  request_id INTEGER NOT NULL,
  ip TEXT NOT NULL,
  agent TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_edge_verifications_request
  ON edge_verifications(request_id);

CREATE TABLE IF NOT EXISTS edge_config (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  enabled INTEGER NOT NULL DEFAULT 1,
  mode TEXT NOT NULL DEFAULT 'monitor',
  sample_rate INTEGER NOT NULL DEFAULT 100,
  protected_paths TEXT NOT NULL DEFAULT '[]',
  excluded_prefixes TEXT NOT NULL DEFAULT '[]',
  disabled_flags TEXT NOT NULL DEFAULT '[]',
  updated_at TEXT NOT NULL
);

INSERT OR IGNORE INTO edge_config(id, enabled, mode, sample_rate, protected_paths,
  excluded_prefixes, disabled_flags, updated_at)
VALUES (1, 1, 'monitor', 100, '[]',
  '["/assets/","/bot-detection.js","/favicon.ico","/static/","/_next/","/_nuxt/","/build/","/dist/","/wp-content/","/wp-includes/"]',
  '[]', strftime('%Y-%m-%dT%H:%M:%fZ', 'now'));

CREATE TABLE IF NOT EXISTS edge_clearances (
  token_hash TEXT PRIMARY KEY,
  session_id TEXT NOT NULL,
  user_agent_hash TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_edge_clearances_expires
  ON edge_clearances(expires_at);
