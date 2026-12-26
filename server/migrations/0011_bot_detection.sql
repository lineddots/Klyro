CREATE TABLE IF NOT EXISTS bot_heartbeats (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  session_id TEXT NOT NULL UNIQUE,
  page_path TEXT NOT NULL DEFAULT '/',
  referrer_origin TEXT NOT NULL DEFAULT '',
  landing_path TEXT NOT NULL DEFAULT '',
  ai_platform TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_bot_heartbeats_created
  ON bot_heartbeats(created_at DESC);

CREATE TABLE IF NOT EXISTS bot_detections (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  session_id TEXT NOT NULL,
  page_path TEXT NOT NULL DEFAULT '/',
  phase TEXT NOT NULL DEFAULT 'initial',
  score INTEGER NOT NULL DEFAULT 0,
  flags TEXT NOT NULL DEFAULT '[]',
  signals TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE(session_id, page_path)
);

CREATE INDEX IF NOT EXISTS idx_bot_detections_updated
  ON bot_detections(updated_at DESC);
