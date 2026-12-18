#!/bin/bash
set -e
psql "$DATABASE_URL" <<'SQL'
DROP TABLE IF EXISTS data_usage_hourly;
SQL
echo "0f48ac6 down migration complete."
