#!/bin/bash
# Rollback: Remove switch_ports.last_seen_up column.
set -e

psql "$DATABASE_URL" <<'SQL'
SET lock_timeout = '15s';

ALTER TABLE switch_ports DROP COLUMN IF EXISTS last_seen_up;
SQL

echo "Rollback complete: switch_ports.last_seen_up removed."
