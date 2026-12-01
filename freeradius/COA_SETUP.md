# Wired devices: MAC authentication and Change-of-Authorization

How a wired device is placed on a VLAN and moved to another. For the rest of
the system see [SYSTEM_OVERVIEW.md](../SYSTEM_OVERVIEW.md). Container
configuration is in [README_ENV.md](README_ENV.md).

## Who talks to whom

```
Device plugs in
  switch  --Access-Request (MAC auth)-->  FreeRADIUS  --SQL-->  portal database (devices)
  switch  <--Access-Accept: VLAN [+ Filter-Id]--  FreeRADIUS

Device is registered, reassigned or unregistered
  portal  --CoA-Request / Disconnect-Request, UDP 3799-->  the switch the device is on
  portal  --SSH: bounce the port-->                        the same switch
  switch  --Access-Request-->  FreeRADIUS  (new VLAN from the updated devices row)
```

FreeRADIUS only answers authentication requests. The Change-of-Authorization
goes from the portal **directly to the switch**, not through FreeRADIUS.

## Which VLAN a MAC gets

There is no table of MAC-to-VLAN pairs to maintain. On each MAC
authentication, [raddb/sites-enabled/default](raddb/sites-enabled/default)
looks the calling station up in the portal's `devices` table:

```sql
SELECT COALESCE(wired_target_vlan, assigned_vlan, current_vlan)
FROM devices
WHERE (registration_status = 'registered'
       OR (registration_status = 'wrong_vlan'
           AND (wired_target_vlan IS NOT NULL OR assigned_vlan IS NOT NULL)))
  AND NOT stale
  AND mac_address = <calling station, any separator, any case>
```

| Lookup result | Reply |
|---|---|
| A VLAN | `Tunnel-Private-Group-Id = <vlan>` |
| Nothing (unknown, pending, blocked, unregistered or soft-deleted device) | `Tunnel-Private-Group-Id = 250` and `Filter-Id = 3002` |

`Filter-Id = 3002` makes the switch bind ACL 3002 to that device on its port
for the session. The ACL lets the device reach DHCP, DNS and the portal, and
nothing else, including other devices on the same VLAN. It is maintained by
`scripts/hp5130-acl-baseline.sh`, which rewrites its rules in place and never
deletes it: deleting an ACL that is bound to a session silently removes the
filtering. A registered device gets no `Filter-Id`.

The VLAN number 250 and the ACL number 3002 are hard-coded in the site file,
so `WIRED_VLAN` must stay at its default of 250, and `WIRED_PORT_ACL` (read by
the baseline script) at its default of 3002.

## Moving a device

The portal changes the `devices` row first, then tells the switch
(`captive-portal/app/radius_coa.py`):

| Portal action | Message | Attributes |
|---|---|---|
| Register, approve, assign, adopt, reassign or change VLAN of a wired device | CoA-Request | `Calling-Station-Id` (`AA-BB-CC-DD-EE-FF`), `NAS-IP-Address`, `Tunnel-Type = VLAN`, `Tunnel-Medium-Type = IEEE-802`, `Tunnel-Private-Group-Id = <vlan>` |
| Unregister from the e-mail link | CoA-Request with the wired-unregistered VLAN | as above |
| Delete, unregister or disconnect a wired device | Disconnect-Request | `Calling-Station-Id`, `NAS-IP-Address` |

- The destination is the switch recorded for the MAC in `mac_port_cache`. That
  table is filled by `scripts/hp5130-port-lookup.sh`, which the Kea hook runs
  in the background for each DHCP packet when `SWITCH_PORT_LOOKUP_ENABLED=1`.
  If there is no entry, no CoA is sent and an error is logged.
- The shared secret is `RADIUS_SECRET`. The switch must list the portal as a
  dynamic-authorization client (`radius dynamic-author server`, `client ip
  <PORTAL_IP>`); the installer configures this.
- The portal waits `RADIUS_COA_TIMEOUT` seconds (default 5) for the reply.

After a VLAN change the portal also bounces the device's switch port
(`scripts/hp5130-replug.sh`) so that the device re-authenticates and asks for
a new address. This happens only when `SWITCH_REPLUG_ENABLED` is true, and
only on ports allowed by `SWITCH_REPLUG_ALLOWED_PREFIXES` and not matched by
`SWITCH_REPLUG_DENY_PATTERN`. For a device behind an access-point port the
script cycles PoE, or shuts and re-opens the port on switches without PoE.

While a registered device is still on the wired-unregistered VLAN, Kea ignores
its DHCPDISCOVERs there, so it does not pick up an unregistered address
before the port has moved.

## The `coa` virtual server

`raddb/sites-enabled/coa` makes FreeRADIUS listen on UDP 3799 and proxy CoA
requests to the first switch. It is still loaded, but the portal does not use
it.

## Checking

```bash
docker logs freeradius --tail 100                      # runs in debug mode: each request and reply
docker logs captive-portal-web 2>&1 | grep -i 'CoA\|Disconnect'
docker exec captive-portal-db psql -U portal_user -d captive_portal \
  -c "SELECT * FROM mac_port_cache WHERE mac_address = 'aa:bb:cc:dd:ee:ff'"
```

| Symptom | Check |
|---|---|
| Registered device stays on VLAN 250 | Its `devices` row: `registration_status`, `assigned_vlan`, `wired_target_vlan`, `stale`. Then the FreeRADIUS log for its MAC: which VLAN was returned? |
| "No switch_host in mac_port_cache" in the portal log | The port lookup has not found the device yet; unplug and replug it, or wait for its next DHCP packet |
| CoA sent but no CoA-ACK | Secret mismatch, or the switch does not list the portal as a dynamic-author client |
| Port is not bounced | `SWITCH_REPLUG_ENABLED`, and whether the port name is allowed |
