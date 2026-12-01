# Operations quick reference

Day-to-day commands for a site server. Run `docker compose` from the
repository root; there is one compose file for the whole stack. Example
addresses use `192.168.99.4` for `PORTAL_IP`, `192.168.99.5` for
`HIJACK_DNS_IP` and `192.168.99.2` for a switch.

## Services

```bash
docker compose ps                         # everything and its health
docker compose up -d                      # start or reconcile the stack
docker compose logs -f web                # follow one service
docker compose restart freeradius         # bounce one service
docker compose build web && docker compose up -d web    # rebuild after an image change
curl -s http://127.0.0.1:8081/health      # portal health: database and background threads
```

Container names: `kea`, `captive-portal-web`, `captive-portal-db`,
`captive-portal-redis`, `freeradius`, `pihole`, `dnsmasq-hijack`,
`preauth-relay`, `nat-parser`, `dns-parser`, `portal-tunnel`, `mdns-reflector`,
`syslog-ng`, `watchdog`, `bf-backup`. The NPM containers are named by compose.

The portal's Python code is bind-mounted into the web container, so a code
change needs `docker compose restart web`, not a rebuild. Restarting `web`
re-pushes the switch ACL baseline, every current per-device block and the
access-point port settings.

`kea/config/dhcp4.json` is generated each time the `kea` container starts. Do
not edit it; change `.env`, the admin VLAN page, or
`scripts/generate-kea-config.py`, then `docker compose restart kea`.

## What a device is doing

```bash
# What the DHCP hook decided
docker logs kea --tail 300 | grep 'DNS Hijack Hook' | grep -i 'aa:bb:cc:dd:ee:ff'

# Current Kea leases (address, MAC, …, subnet id = VLAN)
grep -i 'aa:bb:cc:dd:ee:ff' kea/leases/kea-leases4.csv

# Portal database
docker exec -it captive-portal-db psql -U portal_user -d captive_portal
```

Useful queries:

```sql
-- One device
SELECT mac_address, registration_status, internet_accessible, internet_blocked,
       assigned_vlan, current_vlan, ownership_validated, connection_type, stale
FROM devices WHERE mac_address = 'aa:bb:cc:dd:ee:ff';

-- Its owner history (end_datetime NULL = current owner)
SELECT o.start_datetime, o.end_datetime, u.email
FROM device_ownership o LEFT JOIN users u ON u.id = o.user_id
WHERE o.mac_address = 'aa:bb:cc:dd:ee:ff' ORDER BY o.start_datetime DESC;

-- Its leases, as the portal recorded them
SELECT ip_address, vlan_id, lease_start, lease_expiry, from_blocked_pool, dns_hijacked
FROM ip_leases WHERE mac_address = 'aa:bb:cc:dd:ee:ff' ORDER BY lease_start DESC;

-- Its Kea reservation (class BLOCKED = admin-blocked)
SELECT dhcp4_subnet_id, ipv4_address, dhcp4_client_classes, user_context
FROM hosts WHERE dhcp_identifier = decode('aabbccddeeff', 'hex');

-- Which switch port it was last seen on
SELECT * FROM mac_port_cache WHERE mac_address = 'aa:bb:cc:dd:ee:ff';

-- Requests waiting for an administrator
SELECT id, email, mac_address, requested_vlan, submitted_at
FROM registration_requests WHERE status = 'pending' ORDER BY submitted_at;

-- Unregistered devices holding a lease
SELECT * FROM unregistered_leases ORDER BY expires_at;
```

## Enforcement state

```bash
# Addresses with a DNS hijack rule
sudo iptables -t nat -S PREROUTING | grep -- '--to-destination 192.168.99.5:53'

# Addresses with a per-device switch deny rule
docker exec captive-portal-db psql -U portal_user -d captive_portal \
  -c 'SELECT * FROM acl_rule_allocations ORDER BY rule_num'

# The switch ACL worker
tail -f shared/acl-queue/hp5130-acl-192_168_99_2.log
cat shared/acl-queue/hp5130-acl-192_168_99_2.queue     # requests not yet applied
```

To re-push the ACL baseline and all per-device blocks without restarting the
web container, use the button on the admin ISP routers page.

## DNS

```bash
dig @192.168.99.4 example.com +short          # normal resolver (Pi-hole)
dig @192.168.99.5 captive.apple.com +short    # captive resolver: returns the portal
docker logs dnsmasq-hijack --tail 50
```

## Switches

SSH with the switch key (`SWITCH_USER`, `SWITCH_KEY_PATH`). Older ciphers must
be allowed:

```bash
ssh -o HostKeyAlgorithms=+ssh-rsa -o PubkeyAcceptedAlgorithms=+ssh-rsa <user>@192.168.99.2
```

```
display interface brief
display current-configuration interface GigabitEthernet1/0/7
display mac-address | include aabb-ccdd-eeff
display acl 3952
display packet-filter interface Vlan-interface2
display power
display fan
display environment
```

Port roles are managed on the admin switch-ports page. **Refresh ports** reads
each port's configuration from the switch and updates the page to match.

## Wired devices

```bash
docker logs freeradius --tail 100                 # MAC authentication requests and replies
docker logs captive-portal-web 2>&1 | grep -i coa # Change-of-Authorization sent to a switch
```

An unknown wired device is placed on the wired-unregistered VLAN. After it is
registered the portal sends a CoA and bounces its port; if it stays on the
unregistered VLAN, unplug it and plug it back in.

## Multi-site sync

```sql
-- Events not yet accepted by bf-central
SELECT id, event_type, attempts, created_at, last_attempt_at
FROM central_outbound_events WHERE status = 'pending' ORDER BY created_at;
```

```bash
docker logs captive-portal-web 2>&1 | grep -i central | tail -30
```

## Backups, updates, installation

| Task | Where |
|---|---|
| Run or download a backup | Admin **Backups** page, or [docs/RECOVERY.md](docs/RECOVERY.md) |
| Restore a server, switch, bf-central or the VPS | [docs/RECOVERY.md](docs/RECOVERY.md) |
| Update to a newer commit, or roll back | Admin **Firmware** page; migrations are described in [captive-portal/commit-migrations/README.md](captive-portal/commit-migrations/README.md) |
| Install a site, add a switch, start a new site | `sudo ./installer/installer.sh --help` |
| Alerts | [watchdog/README.md](watchdog/README.md) |

## If something is wrong

| Symptom | First checks |
|---|---|
| Nobody gets an address | `docker logs kea --tail 100`; are the VLAN interfaces up (`ip -br addr`)? Kea waits for them at start |
| New devices get no sign-in window | [DNS_HIJACK_IMPLEMENTATION.md](DNS_HIJACK_IMPLEMENTATION.md#troubleshooting) |
| Registered device has no internet | Its `devices` row: is it on its `assigned_vlan`? Is there still a hijack rule or an `acl_rule_allocations` row for its address? Is the ACL worker log showing SSH failures? |
| Blocked device still has internet | Has it renewed yet? Check for the per-device rule, then the Kea reservation's `BLOCKED` class |
| Wired device stuck on the unregistered VLAN | FreeRADIUS log for its MAC; `mac_port_cache` row (CoA needs to know its switch); replug |
| Approval e-mails not arriving | `docker logs captive-portal-web 2>&1 \| grep -i graph`; see [captive-portal/MICROSOFT_GRAPH_SETUP.md](captive-portal/MICROSOFT_GRAPH_SETUP.md) |
| Admin page shows a wrong port role | **Refresh ports** on the switch-ports page |
