#!/bin/bash
set -e
psql "$DATABASE_URL" <<'SQL'
ALTER TABLE nat_sessions
  ADD COLUMN IF NOT EXISTS isp_router_id INTEGER;
CREATE INDEX IF NOT EXISTS idx_nat_sessions_isp_metered_start
  ON nat_sessions (isp_router_id, session_start DESC)
  WHERE bytes_sent IS NOT NULL OR bytes_received IS NOT NULL;

UPDATE nat_sessions
   SET isp_router_id = (SELECT id FROM isp_routers WHERE nat_logger_type != 'none' ORDER BY id LIMIT 1)
 WHERE isp_router_id IS NULL
   AND (bytes_sent IS NOT NULL OR bytes_received IS NOT NULL)
   AND (SELECT count(*) FROM isp_routers WHERE nat_logger_type != 'none') = 1;

ALTER TABLE data_usage_hourly
  ADD COLUMN IF NOT EXISTS isp_router_id INTEGER NOT NULL DEFAULT 0;
ALTER TABLE data_usage_hourly DROP CONSTRAINT IF EXISTS data_usage_hourly_pkey;
ALTER TABLE data_usage_hourly
  ADD PRIMARY KEY (bucket_hour, isp_router_id, user_id, user_email);
CREATE INDEX IF NOT EXISTS idx_data_usage_hourly_isp_bucket
  ON data_usage_hourly (isp_router_id, bucket_hour DESC);

ALTER TABLE isp_routers
  ADD COLUMN IF NOT EXISTS is_multi_sim BOOLEAN NOT NULL DEFAULT FALSE,
  ADD COLUMN IF NOT EXISTS modem_model VARCHAR(50),
  ADD COLUMN IF NOT EXISTS sim_count INTEGER NOT NULL DEFAULT 2,
  ADD COLUMN IF NOT EXISTS active_sim INTEGER NOT NULL DEFAULT 1,
  ADD COLUMN IF NOT EXISTS sim1_apn VARCHAR(100),
  ADD COLUMN IF NOT EXISTS sim2_apn VARCHAR(100),
  ADD COLUMN IF NOT EXISTS sim1_label VARCHAR(100),
  ADD COLUMN IF NOT EXISTS sim2_label VARCHAR(100),
  ADD COLUMN IF NOT EXISTS sim_slots_json TEXT,
  ADD COLUMN IF NOT EXISTS sim_switch_mode VARCHAR(20) NOT NULL DEFAULT 'manual',
  ADD COLUMN IF NOT EXISTS sim_switch_day INTEGER,
  ADD COLUMN IF NOT EXISTS sim_switch_time VARCHAR(5),
  ADD COLUMN IF NOT EXISTS sim_quota_gb DOUBLE PRECISION,
  ADD COLUMN IF NOT EXISTS sim_quota_metric VARCHAR(10) NOT NULL DEFAULT 'total',
  ADD COLUMN IF NOT EXISTS sim_quota_window VARCHAR(20) NOT NULL DEFAULT 'rolling_30d',
  ADD COLUMN IF NOT EXISTS sim_billing_day INTEGER NOT NULL DEFAULT 1,
  ADD COLUMN IF NOT EXISTS sim_last_switched_at TIMESTAMP;
SQL
echo "14a9b27 up migration complete."
