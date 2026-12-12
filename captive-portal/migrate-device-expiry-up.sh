#!/bin/bash
# Migration: Add devices.expiry_date column and user_vlan_expiries table
# for per-device and per-user+VLAN expiry scopes.
set -e

psql "$DATABASE_URL" <<'SQL'
SET lock_timeout = '15s';

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1
          FROM information_schema.columns
         WHERE table_schema = 'public'
           AND table_name = 'devices'
           AND column_name = 'expiry_date'
    ) THEN
        ALTER TABLE devices ADD COLUMN expiry_date DATE;
    END IF;
END $$;

CREATE TABLE IF NOT EXISTS user_vlan_expiries (
    id SERIAL PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    vlan_id INTEGER NOT NULL,
    expiry_date DATE NOT NULL,
    updated_at TIMESTAMP DEFAULT NOW(),
    CONSTRAINT uq_user_vlan_expiries_user_vlan UNIQUE (user_id, vlan_id)
);

CREATE INDEX IF NOT EXISTS ix_user_vlan_expiries_user_id ON user_vlan_expiries(user_id);
CREATE INDEX IF NOT EXISTS ix_user_vlan_expiries_vlan_id ON user_vlan_expiries(vlan_id);
SQL

echo "Migration complete: devices.expiry_date and user_vlan_expiries added."
