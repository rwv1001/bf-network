#!/bin/bash
set -e
psql "$DATABASE_URL" <<'SQL'
ALTER TABLE nat_sessions
  ADD COLUMN IF NOT EXISTS bytes_sent BIGINT,
  ADD COLUMN IF NOT EXISTS bytes_received BIGINT;
CREATE INDEX IF NOT EXISTS idx_nat_sessions_metered_start
  ON nat_sessions (session_start DESC)
  WHERE bytes_sent IS NOT NULL OR bytes_received IS NOT NULL;
SQL
echo "102ad6f up migration complete."
