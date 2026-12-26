ALTER TABLE edge_requests ADD COLUMN ai_scraper_name TEXT NOT NULL DEFAULT '';
ALTER TABLE edge_requests ADD COLUMN ai_scraper_operator TEXT NOT NULL DEFAULT '';
ALTER TABLE edge_requests ADD COLUMN ai_scraper_category TEXT NOT NULL DEFAULT '';
ALTER TABLE edge_requests ADD COLUMN ai_scraper_score INTEGER NOT NULL DEFAULT 0;
ALTER TABLE edge_requests ADD COLUMN ai_scraper_confidence REAL NOT NULL DEFAULT 0;
ALTER TABLE edge_requests ADD COLUMN referrer_origin TEXT NOT NULL DEFAULT '';
ALTER TABLE edge_requests ADD COLUMN landing_path TEXT NOT NULL DEFAULT '';
ALTER TABLE edge_requests ADD COLUMN llm_platform TEXT NOT NULL DEFAULT '';
ALTER TABLE edge_requests ADD COLUMN llm_category TEXT NOT NULL DEFAULT '';
ALTER TABLE edge_requests ADD COLUMN llm_referral_signal TEXT NOT NULL DEFAULT '';

ALTER TABLE bot_detections ADD COLUMN source TEXT NOT NULL DEFAULT 'bot_scanner';
ALTER TABLE bot_detections ADD COLUMN agent TEXT NOT NULL DEFAULT '';
ALTER TABLE bot_detections ADD COLUMN automation TEXT NOT NULL DEFAULT '';
ALTER TABLE bot_detections ADD COLUMN automation_reason TEXT NOT NULL DEFAULT '';
ALTER TABLE bot_detections ADD COLUMN flags_score INTEGER NOT NULL DEFAULT 0;
ALTER TABLE bot_detections ADD COLUMN form_score INTEGER NOT NULL DEFAULT 0;
ALTER TABLE bot_detections ADD COLUMN ai_scraper_name TEXT NOT NULL DEFAULT '';
ALTER TABLE bot_detections ADD COLUMN ai_scraper_operator TEXT NOT NULL DEFAULT '';
ALTER TABLE bot_detections ADD COLUMN ai_scraper_category TEXT NOT NULL DEFAULT '';
ALTER TABLE bot_detections ADD COLUMN ai_scraper_score INTEGER NOT NULL DEFAULT 0;
ALTER TABLE bot_detections ADD COLUMN ai_scraper_confidence REAL NOT NULL DEFAULT 0;
ALTER TABLE bot_detections ADD COLUMN is_llm_referral INTEGER NOT NULL DEFAULT 0;
ALTER TABLE bot_detections ADD COLUMN llm_platform TEXT NOT NULL DEFAULT '';
ALTER TABLE bot_detections ADD COLUMN llm_category TEXT NOT NULL DEFAULT '';
ALTER TABLE bot_detections ADD COLUMN llm_referral_signal TEXT NOT NULL DEFAULT '';
ALTER TABLE bot_detections ADD COLUMN referrer_origin TEXT NOT NULL DEFAULT '';
ALTER TABLE bot_detections ADD COLUMN landing_path TEXT NOT NULL DEFAULT '';
ALTER TABLE bot_detections ADD COLUMN threat_level TEXT NOT NULL DEFAULT '';

ALTER TABLE bot_heartbeats ADD COLUMN ai_category TEXT NOT NULL DEFAULT '';
ALTER TABLE bot_heartbeats ADD COLUMN referral_signal TEXT NOT NULL DEFAULT '';
ALTER TABLE bot_heartbeats ADD COLUMN landing_page TEXT NOT NULL DEFAULT '';
ALTER TABLE bot_heartbeats ADD COLUMN likely_platform TEXT NOT NULL DEFAULT '';

CREATE INDEX IF NOT EXISTS idx_edge_requests_ai_scraper
  ON edge_requests(ai_scraper_name, created_at);
CREATE INDEX IF NOT EXISTS idx_bot_heartbeats_platform
  ON bot_heartbeats(ai_platform, created_at);
CREATE INDEX IF NOT EXISTS idx_bot_detections_agent
  ON bot_detections(agent, updated_at);
