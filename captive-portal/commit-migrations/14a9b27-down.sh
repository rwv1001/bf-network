#!/bin/bash
set -e
psql "$DATABASE_URL" <<'SQL'
DROP INDEX IF EXISTS idx_nat_sessions_isp_metered_start;
ALTER TABLE nat_sessions DROP COLUMN IF EXISTS isp_router_id;

DROP INDEX IF EXISTS idx_data_usage_hourly_isp_bucket;
TRUNCATE TABLE data_usage_hourly;
ALTER TABLE data_usage_hourly DROP CONSTRAINT IF EXISTS data_usage_hourly_pkey;
ALTER TABLE data_usage_hourly DROP COLUMN IF EXISTS isp_router_id;
ALTER TABLE data_usage_hourly
  ADD PRIMARY KEY (bucket_hour, user_id, user_email);

ALTER TABLE isp_routers
  DROP COLUMN IF EXISTS is_multi_sim,
  DROP COLUMN IF EXISTS modem_model,
  DROP COLUMN IF EXISTS sim_count,
  DROP COLUMN IF EXISTS active_sim,
  DROP COLUMN IF EXISTS sim1_apn,
  DROP COLUMN IF EXISTS sim2_apn,
  DROP COLUMN IF EXISTS sim1_label,
  DROP COLUMN IF EXISTS sim2_label,
  DROP COLUMN IF EXISTS sim_slots_json,
  DROP COLUMN IF EXISTS sim_switch_mode,
  DROP COLUMN IF EXISTS sim_switch_day,
  DROP COLUMN IF EXISTS sim_switch_time,
  DROP COLUMN IF EXISTS sim_quota_gb,
  DROP COLUMN IF EXISTS sim_quota_metric,
  DROP COLUMN IF EXISTS sim_quota_window,
  DROP COLUMN IF EXISTS sim_billing_day,
  DROP COLUMN IF EXISTS sim_last_switched_at;
SQL
echo "14a9b27 down migration complete."
