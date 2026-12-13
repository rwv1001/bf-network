#!/bin/bash
# Migration: Add switch_ports.last_seen_up column and backfill currently-UP ports.
set -e

psql "$DATABASE_URL" <<'SQL'
SET lock_timeout = '15s';

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1
          FROM information_schema.columns
         WHERE table_schema = 'public'
           AND table_name = 'switch_ports'
           AND column_name = 'last_seen_up'
    ) THEN
        ALTER TABLE switch_ports ADD COLUMN last_seen_up TIMESTAMP;
    END IF;
END $$;

UPDATE switch_ports
   SET last_seen_up = COALESCE(last_discovered, NOW())
 WHERE UPPER(link_status) = 'UP'
   AND last_seen_up IS NULL;
SQL

echo "Migration complete: switch_ports.last_seen_up added and backfilled."
