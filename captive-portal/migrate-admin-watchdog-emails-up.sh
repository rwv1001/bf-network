#!/bin/bash
# Migration: Add receive_watchdog_emails to admins and ensure at least one
# existing admin is enabled to receive watchdog alert emails.
set -e

psql "$DATABASE_URL" -v admin_email="${ADMIN_EMAIL:-}" <<'SQL'
SET lock_timeout = '15s';

SELECT set_config('bf.admin_email', :'admin_email', false);

DO $$
DECLARE
    enabled_count INTEGER;
    default_email TEXT := LOWER(TRIM(COALESCE(current_setting('bf.admin_email', true), '')));
BEGIN
    IF NOT EXISTS (
        SELECT 1
          FROM information_schema.columns
         WHERE table_schema = 'public'
           AND table_name = 'admins'
           AND column_name = 'receive_watchdog_emails'
    ) THEN
        ALTER TABLE admins
            ADD COLUMN receive_watchdog_emails BOOLEAN NOT NULL DEFAULT FALSE;
    END IF;

    SELECT COUNT(*) INTO enabled_count
      FROM admins
     WHERE receive_watchdog_emails = TRUE;

    IF enabled_count = 0 THEN
        IF default_email <> '' THEN
            UPDATE admins
               SET receive_watchdog_emails = TRUE
             WHERE LOWER(TRIM(COALESCE(email, ''))) = default_email;
            GET DIAGNOSTICS enabled_count = ROW_COUNT;
        END IF;

        IF enabled_count = 0 THEN
            UPDATE admins
               SET receive_watchdog_emails = TRUE
             WHERE can_manage_admins = TRUE
               AND TRIM(COALESCE(email, '')) <> '';
            GET DIAGNOSTICS enabled_count = ROW_COUNT;
        END IF;

        IF enabled_count = 0 THEN
            UPDATE admins
               SET receive_watchdog_emails = TRUE
             WHERE id = (
                 SELECT id FROM admins
                  ORDER BY can_manage_admins DESC, id ASC
                  LIMIT 1
             );
        END IF;
    END IF;
END $$;
SQL

echo "Migration complete: admins.receive_watchdog_emails column added."
