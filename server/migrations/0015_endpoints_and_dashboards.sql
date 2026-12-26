ALTER TABLE decoys ADD COLUMN allowed_methods TEXT NOT NULL DEFAULT '[]';
ALTER TABLE decoys ADD COLUMN capture_body INTEGER NOT NULL DEFAULT 0;
ALTER TABLE decoys ADD COLUMN expected_content_type TEXT NOT NULL DEFAULT '';

ALTER TABLE decoy_detections ADD COLUMN property_id INTEGER;
ALTER TABLE decoy_detections ADD COLUMN source TEXT NOT NULL DEFAULT 'decoy_link';
ALTER TABLE decoy_detections ADD COLUMN request_body TEXT NOT NULL DEFAULT '';
ALTER TABLE decoy_detections ADD COLUMN attack_signatures TEXT NOT NULL DEFAULT '[]';
ALTER TABLE decoy_detections ADD COLUMN request_body_size INTEGER NOT NULL DEFAULT 0;
ALTER TABLE decoy_detections ADD COLUMN content_type TEXT NOT NULL DEFAULT '';
ALTER TABLE decoy_detections ADD COLUMN has_auth_header INTEGER NOT NULL DEFAULT 0;
ALTER TABLE decoy_detections ADD COLUMN attack_signature_score INTEGER NOT NULL DEFAULT 0;
ALTER TABLE decoy_detections ADD COLUMN unified_score INTEGER NOT NULL DEFAULT 0;
ALTER TABLE decoy_detections ADD COLUMN threat_category TEXT NOT NULL DEFAULT '';
ALTER TABLE decoy_detections ADD COLUMN mitre TEXT NOT NULL DEFAULT '';
ALTER TABLE decoy_detections ADD COLUMN metadata TEXT NOT NULL DEFAULT '';

ALTER TABLE api_keys ADD COLUMN last_used_at TEXT NOT NULL DEFAULT '';

CREATE INDEX IF NOT EXISTS idx_decoy_detections_property
  ON decoy_detections(property_id, id);

CREATE INDEX IF NOT EXISTS idx_decoy_detections_source
  ON decoy_detections(source, id);
