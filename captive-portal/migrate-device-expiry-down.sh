#!/bin/bash
# Rollback: Remove user_vlan_expiries table and devices.expiry_date column.
set -e

psql "$DATABASE_URL" <<'SQL'
SET lock_timeout = '15s';

DROP TABLE IF EXISTS user_vlan_expiries;
ALTER TABLE devices DROP COLUMN IF EXISTS expiry_date;
SQL

echo "Rollback complete: user_vlan_expiries and devices.expiry_date removed."
