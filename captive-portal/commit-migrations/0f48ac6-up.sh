#!/bin/bash
set -e
psql "$DATABASE_URL" <<'SQL'
CREATE TABLE IF NOT EXISTS data_usage_hourly (
  bucket_hour TIMESTAMP NOT NULL,
  user_id INTEGER NOT NULL DEFAULT 0,
  user_email VARCHAR(255) NOT NULL DEFAULT '',
  user_name VARCHAR(255) NOT NULL DEFAULT '',
  upload_bytes BIGINT NOT NULL DEFAULT 0,
  download_bytes BIGINT NOT NULL DEFAULT 0,
  sessions BIGINT NOT NULL DEFAULT 0,
  PRIMARY KEY (bucket_hour, user_id, user_email)
);
CREATE INDEX IF NOT EXISTS idx_data_usage_hourly_bucket
  ON data_usage_hourly (bucket_hour DESC);
SQL
echo "0f48ac6 up migration complete."
