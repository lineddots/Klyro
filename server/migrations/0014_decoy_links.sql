CREATE TABLE IF NOT EXISTS decoy_domains (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  domain TEXT NOT NULL UNIQUE,
  record_type TEXT NOT NULL DEFAULT 'CNAME',
  verification_token TEXT NOT NULL,
  verified INTEGER NOT NULL DEFAULT 0,
  verified_at TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS properties (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS api_keys (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  key_prefix TEXT NOT NULL,
  key_hash TEXT NOT NULL UNIQUE,
  scopes TEXT NOT NULL DEFAULT '[]',
  property_id INTEGER,
  expires_at TEXT NOT NULL DEFAULT '',
  revoked_at TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS decoys (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  short_code TEXT NOT NULL UNIQUE,
  decoy_type TEXT NOT NULL DEFAULT 'link',
  hosting TEXT NOT NULL DEFAULT 'shared',
  custom_domain_id INTEGER,
  custom_domain TEXT NOT NULL DEFAULT '',
  page_path TEXT NOT NULL DEFAULT '/',
  trigger_action TEXT NOT NULL DEFAULT 'log',
  redirect_url TEXT NOT NULL DEFAULT '',
  poison_content TEXT NOT NULL DEFAULT '',
  description TEXT NOT NULL DEFAULT '',
  click_limit INTEGER,
  expires_at TEXT NOT NULL DEFAULT '',
  paused INTEGER NOT NULL DEFAULT 0,
  property_id INTEGER,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_decoys_short_code
  ON decoys(short_code);

CREATE INDEX IF NOT EXISTS idx_decoys_custom_host
  ON decoys(custom_domain, page_path);

CREATE TABLE IF NOT EXISTS decoy_detections (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  decoy_id INTEGER,
  decoy_name TEXT NOT NULL DEFAULT '',
  kind TEXT NOT NULL DEFAULT 'access',
  arrival TEXT NOT NULL DEFAULT '',
  delivery_id TEXT NOT NULL DEFAULT '',
  ip_hash TEXT NOT NULL DEFAULT '',
  user_agent TEXT NOT NULL DEFAULT '',
  method TEXT NOT NULL DEFAULT '',
  path TEXT NOT NULL DEFAULT '',
  host TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_decoy_detections_decoy
  ON decoy_detections(decoy_id, created_at);

CREATE TABLE IF NOT EXISTS decoy_delivery_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  decoy_id INTEGER NOT NULL,
  property_id INTEGER NOT NULL,
  event_id TEXT NOT NULL,
  delivery_id TEXT NOT NULL,
  reporter_id TEXT NOT NULL DEFAULT '',
  coverage TEXT NOT NULL DEFAULT '[]',
  occurred_at TEXT NOT NULL,
  bucket_day TEXT NOT NULL,
  received_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_decoy_delivery_events_dedupe
  ON decoy_delivery_events(decoy_id, event_id, received_at);

CREATE INDEX IF NOT EXISTS idx_decoy_delivery_events_delivery
  ON decoy_delivery_events(decoy_id, delivery_id, received_at);

CREATE INDEX IF NOT EXISTS idx_decoy_delivery_events_received
  ON decoy_delivery_events(received_at);

CREATE TABLE IF NOT EXISTS decoy_delivery_buckets (
  decoy_id INTEGER NOT NULL,
  property_id INTEGER NOT NULL,
  bucket_day TEXT NOT NULL,
  receipts INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY(decoy_id, bucket_day)
);

CREATE TABLE IF NOT EXISTS decoy_producer_checkpoints (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  property_id INTEGER NOT NULL,
  checkpoint_id TEXT NOT NULL,
  reporter_id TEXT NOT NULL DEFAULT '',
  offered INTEGER NOT NULL DEFAULT 0,
  dropped_overflow INTEGER NOT NULL DEFAULT 0,
  dropped_stale INTEGER NOT NULL DEFAULT 0,
  failed_flushes INTEGER NOT NULL DEFAULT 0,
  received_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_decoy_producer_checkpoints_dedupe
  ON decoy_producer_checkpoints(property_id, checkpoint_id, received_at);

CREATE INDEX IF NOT EXISTS idx_decoy_producer_checkpoints_received
  ON decoy_producer_checkpoints(received_at);

CREATE TABLE IF NOT EXISTS decoy_rejection_tallies (
  property_id INTEGER NOT NULL,
  day TEXT NOT NULL,
  kind TEXT NOT NULL,
  count INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY(property_id, day, kind)
);
