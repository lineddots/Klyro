CREATE TABLE IF NOT EXISTS crash_reports (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER,
  client_version TEXT NOT NULL DEFAULT '',
  source TEXT NOT NULL DEFAULT 'error',
  log_text TEXT NOT NULL,
  created_at TEXT NOT NULL,
  FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_crash_reports_created
  ON crash_reports(created_at DESC);
