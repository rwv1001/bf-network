#!/bin/bash
set -e
psql "$DATABASE_URL" <<'SQL'
DROP INDEX IF EXISTS idx_nat_sessions_metered_start;
ALTER TABLE nat_sessions
  DROP COLUMN IF EXISTS bytes_sent,
  DROP COLUMN IF EXISTS bytes_received;
SQL
echo "102ad6f down migration complete."
