#!/bin/bash
set -e

# Close ownership rows left open by registrations that stopped at the password
# step: an owner but no assigned VLAN, and no request waiting for an admin.
# Idempotent: a second run matches nothing.
psql "$DATABASE_URL" -c "
UPDATE device_ownership o
   SET end_datetime = (now() AT TIME ZONE 'utc')
  FROM devices d
 WHERE d.mac_address = o.mac_address
   AND o.end_datetime IS NULL
   AND d.assigned_vlan IS NULL
   AND d.registration_status = 'pending'
   AND NOT EXISTS (
        SELECT 1 FROM registration_requests r
         WHERE r.mac_address = o.mac_address AND r.status = 'pending');
"
