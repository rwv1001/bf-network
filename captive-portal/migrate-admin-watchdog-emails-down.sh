#!/bin/bash
# Rollback: Remove receive_watchdog_emails from admins.
set -e

psql "$DATABASE_URL" <<'SQL'
SET lock_timeout = '15s';

ALTER TABLE admins
    DROP COLUMN IF EXISTS receive_watchdog_emails;
SQL

echo "Rollback complete: admins.receive_watchdog_emails column removed."
