# System overview

How the bf-network site stack works, as built. Addresses in examples use
`192.168` for `NETWORK_WORD`, `99` for the management VLAN and `250` for the
wired-unregistered VLAN; the real values come from `.env`.

For the code layout and data model see [CODEBASE.md](CODEBASE.md). For the
original design intent, and where the implementation differs from it, see
[SYSTEM_SPEC.md](SYSTEM_SPEC.md).

## 1. What the system does

Every device that joins the network gets an IP address, but only a device that
is registered to a user, on the VLAN it was assigned to, and not blocked, gets
internet access. Everything else is held in a captive state where it can reach
the portal and nothing else.

Two mechanisms hold a device captive, and they are always applied and removed
as a pair:

1. **DNS hijack on the server.** An iptables DNAT rule sends the device's DNS
   queries to a second resolver that points the operating system's
   captive-portal probes at the portal.
2. **ACL block on the switch.** A deny rule for the device's IP address in the
   ISP uplink ACLs stops its traffic leaving the site.

A device keeps the same IP address through registration: it is leased an
address from the normal pool straight away, and that one address is blocked
until the device is registered, then unblocked.

## 2. Components

All services run from the single top-level [docker-compose.yml](docker-compose.yml),
with host networking unless noted.

| Service (container) | Role |
|---|---|
| `kea` (`kea`) | Kea DHCPv4 with the custom hook `dhcp_dns_hijack.so`. Leases are in a memfile; host reservations are in PostgreSQL. `dhcp4.json` is generated at container start by `scripts/generate-kea-config.py`. |
| `web` (`captive-portal-web`) | Flask app: captive portal, user pages, admin area. Privileged, because it runs the iptables and switch scripts itself. Listens on `127.0.0.1:${PORTAL_FORWARD_PORT}` (default 8081) behind NPM. |
| `db` (`captive-portal-db`) | PostgreSQL 15, bound to 127.0.0.1. Holds the portal tables and Kea's `hosts` table. |
| `redis` (`captive-portal-redis`) | Redis, bound to 127.0.0.1. |
| `freeradius` (`freeradius`) | MAC authentication for wired ports. Looks up the VLAN in the portal's `devices` table. |
| `pihole` (`pihole`) | The normal DNS resolver for clients, on `PORTAL_IP`. |
| `dnsmasq-hijack` (`dnsmasq-hijack`) | The captive DNS resolver, on `HIJACK_DNS_IP`. |
| `preauth-relay` (`preauth-relay`) | HTTPS SNI relay on `HIJACK_DNS_IP:443` that lets a captive device reach Microsoft sign-in hosts only. Used for domain-password sign-in. |
| `npm`, `npm-setup` | Nginx Proxy Manager (reverse proxy, TLS) and its one-shot configurator. |
| `tunnel` (`portal-tunnel`) | Reverse SSH tunnel to the VPS so the portal is reachable from outside. Disabled with `ORACLE_VPS_ENABLED=false`. |
| `rsyslog` (`syslog-ng`) | Syslog receiver on 514/udp and 514/tcp. Bridge network. |
| `nat-parser`, `dns-parser` | Turn router NAT logs and Pi-hole DNS logs into `nat_sessions`, `dns_lookups`, `dns_resolutions` and `pihole_blocked_queries`. |
| `mdns` (`mdns-reflector`) | Relays mDNS and other device-discovery traffic between pairs of VLANs that are set as visible to each other. |
| `watchdog` (`watchdog`) | Monitors containers, portal health, disk, memory, bf-central, syslog and switch hardware; e-mails the admin. See [watchdog/README.md](watchdog/README.md). |
| `backup` (`bf-backup`) | Nightly encrypted backup bundles. See [docs/RECOVERY.md](docs/RECOVERY.md). |

Outside this stack: one or more HP 5130 switches (routing, ACLs, policy-based
routing, MAC authentication), the UniFi access points and controller, the ISP
routers, and optionally **bf-central**, a separate project that synchronises
registrations and blocks between sites.

## 3. Network layout

- The server has one VLAN sub-interface per VLAN (`${WAN_IFACE}.<vlan>`). Kea
  listens on each of them. The Kea subnet id equals the VLAN id.
- The switches route between VLANs. Each user VLAN's default gateway is the
  SVI of the switch that hosts that VLAN's ISP router.
- Each ISP router has its own uplink VLAN (starting at VLAN 2). A user VLAN is
  sent to its ISP router by policy-based routing, with an NQA track so that the
  route is dropped when the router's gateway stops answering.
- `PORTAL_IP` is the server's management-VLAN address: the portal, Pi-hole DNS
  and RADIUS. `HIJACK_DNS_IP` is a second address on the same interface, added
  by `scripts/setup-ip-alias.sh`, for the captive resolver and the pre-auth
  relay.

| VLAN | Purpose | DHCP pools | DNS handed out |
|---|---|---|---|
| User VLANs (`VALID_VLANS`) | Wi-Fi SSIDs and registered wired devices | Main pool and blocked pool | `PORTAL_IP` (Pi-hole) |
| Wired-unregistered (`WIRED_VLAN`, default 250) | Where an unknown or blocked wired device is placed | One pool, `.1`–`.254` | `HIJACK_DNS_IP` |
| Management (`MANAGEMENT_VLAN`, default 99) | Switches, access points, the server | One pool, `.1`–`.254` | `PORTAL_IP` |
| ISP uplink VLANs (2, 3, …) | One per ISP router | Not served by Kea | — |

On every VLAN, host addresses `.1`–`.5` and each switch's last octet are
reserved for infrastructure by placeholder reservations, so Kea never leases
them.

## 4. DHCP pools

Each user VLAN has two pools, selected by Kea client class:

| Pool | Client class | Range for a /24 | Who gets it |
|---|---|---|---|
| Main | `NOT_BLOCKED` | `.1`–`.215` | Every device that is not admin-blocked: unregistered, pending and registered alike |
| Blocked | `BLOCKED` | `.216`–`.254` | Devices an administrator has blocked |

The blocked pool is the last `40 × 2^(24 − prefix)` addresses of the subnet,
less the broadcast address, so a /23 has a 79-address blocked pool. Subnet
sizes are set per VLAN on the admin VLAN page and stored in
`kea/config/vlan-prefix-map.txt`; the pool ranges are recomputed from that
file whenever the Kea config is regenerated.

A device is in the `BLOCKED` class when its Kea host reservation carries
`client-classes: ["BLOCKED"]`. The portal writes that reservation when an
administrator blocks the device.

Lease times come from `KEA_VALID_LIFETIME`, `KEA_RENEW_TIMER` and
`KEA_REBIND_TIMER`. The installer asks for a lease lifetime and writes all
three to `.env` (renew at half the lifetime, rebind at four fifths); without
them `docker-compose.yml` defaults to 3600, 600 and 1200 seconds.

## 5. What the Kea hook does

The hook is in [kea-hooks/dynamic_subnet/dns_hijack_hook.cc](kea-hooks/dynamic_subnet/dns_hijack_hook.cc).
It acts when a lease is actually committed (the DHCPREQUEST), never on the
offer, so no rules are left behind for addresses that were offered and not
taken.

On a new lease or a renewal it looks for a Kea host reservation for the MAC —
first in the lease's subnet, then global, then in any user VLAN — and decides:

| Device state | How the hook recognises it | Action on the leased IP |
|---|---|---|
| Unregistered | No reservation, and the portal does not have the device as registered | DNS hijack on, ACL block on, row added to `unregistered_leases` |
| Registered, on its assigned VLAN | Reservation with `registered: true`, and `devices.assigned_vlan` equals the lease's VLAN | DNS hijack off, ACL block off |
| Registered, on another VLAN | Reservation found, but `devices.assigned_vlan` differs from the lease's VLAN | DNS hijack on, ACL block on |
| Admin-blocked | Reservation has class `BLOCKED` (or `blocked: true`) | Leased from the blocked pool; DNS hijack on. No per-address ACL rule is needed, because the whole blocked pool is denied by a range rule |
| Registered in the portal but missing from Kea | No reservation, but `devices.assigned_vlan` is set and the device is not blocked | The hook re-inserts the reservation into `hosts`, then treats the device as registered |

Other behaviour:

- **Wrong-pool renewals.** If a blocked device renews a main-pool address, or
  an unblocked device renews a blocked-pool address, the hook deletes the
  lease and answers DHCPNAK, so the client starts again and gets an address
  from the right pool.
- **Registered wired device on the unregistered VLAN.** A DHCPDISCOVER on
  `WIRED_VLAN` from a MAC that is registered elsewhere is dropped, so the
  device waits until the switch has moved its port to the assigned VLAN.
- **Lease expiry.** The per-address DNS hijack and ACL block are removed, so
  the next device to get the address starts clean.
- **Protected addresses.** The hook never adds per-address rules for the
  wired-unregistered VLAN or the blocked pools (both are covered by permanent
  range rules), nor for the portal, hijack resolver, management gateway and
  switch addresses.
- **Portal database.** After each event the hook runs
  `scripts/kea-lease-event.sh` in the background, which upserts the `devices`
  row (first seen, current VLAN) and the `ip_leases` row, and sets
  `registration_status` to `wrong_vlan` or back to `registered` as the device
  moves.
- **Switch port lookup.** With `SWITCH_PORT_LOOKUP_ENABLED=1` each packet also
  triggers a background lookup of the MAC's switch port, cached in
  `mac_port_cache`.

## 6. Enforcement

### DNS hijack

`scripts/dns-hijack.sh hijack <ip>` adds two iptables rules (UDP and TCP) in
`nat/PREROUTING` that DNAT every port-53 query from that address, whichever
resolver it was sent to, to `HIJACK_DNS_IP`. `unhijack` removes them, checks
that none remain, and clears the address's DNS conntrack entries.

The captive resolver is selective. It answers the operating systems'
captive-portal probe hostnames and the portal's own hostname with `PORTAL_IP`,
and forwards everything else to Pi-hole. It does not return the portal for
every name; ordinary sites resolve correctly and are stopped by the switch ACL
instead. Details in [DNS_HIJACK_IMPLEMENTATION.md](DNS_HIJACK_IMPLEMENTATION.md).

Blocked pools and the whole wired-unregistered subnet are hijacked by
permanent range rules, re-created at start-up.

### Switch ACLs

`scripts/hp5130-acl-baseline.sh` builds the standing ACL and routing
configuration on each switch from `scripts/scriptdata/hp5130-policy.json`,
which the portal writes from its database:

- one **uplink ACL** per ISP router (numbers 3951–3957), applied outbound on
  that router's uplink VLAN interface. It denies user subnets that are not
  routed through that ISP, denies every blocked pool, and, for VLANs that do
  not have "allow DoH" set, denies outbound DNS (so that DNS has to go through
  Pi-hole) and the known DNS-over-HTTPS and DNS-over-TLS resolvers in
  `DOH_DOT_IPS`;
- one **isolation ACL** per VLAN, applied outbound on the VLAN interface, that
  denies traffic from VLANs not listed as visible to it;
- policy-based routing and NQA tracking for each ISP router;
- for the wired-unregistered VLAN: ACL 3000 inbound and 3999 outbound on its
  VLAN interface, and ACL 3002 for RADIUS to bind to individual ports.

`scripts/hp5130-acl.sh block|unblock <ip>` manages the per-device rules:

- a block is written as a deny rule in **every** uplink ACL, so it holds
  whichever ISP the traffic leaves by;
- rule numbers 10000–19999 are allocated per address in the
  `acl_rule_allocations` table and reused when freed; blocked-pool range rules
  start at 20000;
- requests are queued in `shared/acl-queue/` and applied by one worker per
  switch in batched SSH sessions, so a block or unblock reaches the switch a
  few seconds after it is requested;
- a block is sent to the switch that hosts the VLAN's ISP router; an unblock
  is sent to every switch.

The script does not save the switch configuration after each change. A
baseline push rebuilds the uplink ACLs from scratch, so it is always followed
by a re-push of every current per-device block; both happen each time the web
container starts and after ISP router or VLAN changes.

### When access is reported as granted

`devices.internet_accessible` is set when the portal has asked for the hijack
and block to be removed. Because the switch change is queued, the status
endpoint that the registration page polls reports `accessible` only once the
active lease shows `dns_hijacked = false` and no `acl_rule_allocations` row
remains for the address.

## 7. Wi-Fi registration

1. The device joins an SSID and is leased a main-pool address. The hook
   hijacks its DNS and blocks its address.
2. The operating system's captive-portal probe resolves to the portal, and the
   registration page opens. The portal identifies the device by looking up the
   request's source IP in the Kea leases.
3. The user gives an e-mail address, name, phone number and device type. The
   portal creates or updates the user, records the device, and opens an
   ownership row.
4. One function, `decide_registration_outcome()`, decides what happens, and
   also drives the "What happens next?" text shown before the form is
   submitted:

   | Situation | Outcome |
   |---|---|
   | User is blocked | The device is blocked |
   | VLAN is allowed for the user, no password needed | Registered at once. An e-mail asks the user to accept; if they do not accept within `WIFI_CONFIRM_TIMEOUT_SEC` (20 minutes by default) the device is unregistered |
   | VLAN is allowed, and the VLAN requires a password | The user proves ownership with a password, then the device is registered at once with no accept step |
   | VLAN is not allowed for the user | A request goes to the administrators by e-mail. If the VLAN requires a password, the password step comes first |

   A VLAN is allowed for a user when it is in the e-mail domain's policy or
   the user's own allow list, and not in the user's deny list.
5. On registration the portal sets `assigned_vlan`, adds the Kea reservation,
   removes the hijack and the block from the address the device already has,
   and deletes the Kea lease so that the next renewal is processed as a new
   lease.

The password step accepts the user's network password. For e-mail domains
listed in `DOMAIN_AUTH_PROVIDERS` it also accepts the user's Microsoft 365
password for that domain, optionally with a device-code MFA step
(`DOMAIN_AUTH_REQUIRE_MFA`). A user with no network password is e-mailed a
link to set one.

If a registered device later joins a different SSID, it is held captive and
shown which network it is assigned to. It can ask to move to the network it is
now on, which runs the same decision again.

## 8. Wired registration

1. The switch port authenticates the MAC against FreeRADIUS. For a MAC that is
   registered (or assigned and waiting to move), RADIUS returns its VLAN. For
   any other MAC it returns the wired-unregistered VLAN and `Filter-Id 3002`,
   which makes the switch bind the pre-auth ACL to that device on its port.
2. On the unregistered VLAN the device gets the captive resolver as its DNS
   server and can reach only the portal.
3. The user registers as for Wi-Fi, and also chooses a VLAN from those marked
   as available to wired devices.
4. The portal adds the Kea reservation, sends a RADIUS Change-of-Authorization
   to the switch the device is on, and, when `SWITCH_REPLUG_ENABLED` is true
   (the installer's default), bounces the port so the device re-authenticates
   and picks up an address on its new VLAN.

Details in [freeradius/COA_SETUP.md](freeradius/COA_SETUP.md).

## 9. Blocking and unblocking

An administrator can block a device or a user. Blocking a user blocks every
device the user currently owns. Unblocking a user does not unblock the
devices; each is unblocked separately.

Blocking takes effect at once on the address the device has now, and the
device is moved to the blocked pool the next time it asks for a lease.
[BLOCKED_POOL_IMPLEMENTATION.md](BLOCKED_POOL_IMPLEMENTATION.md) has the full
sequence.

## 10. Background work in the web container

| Job | Interval | What it does |
|---|---|---|
| IP lease sweeper | `IP_LEASE_SWEEP_INTERVAL`, 20 s | For each expired `ip_leases` row, removes the hijack and block and deletes the row; clears `internet_accessible` for devices with no active lease |
| Confirmation sweeper | `WIFI_CONFIRM_SWEEP_INTERVAL_SEC`, 30 s | Unregisters devices whose accept deadline has passed |
| Central outbound worker | `CENTRAL_POLL_INTERVAL_SEC`, 10 s | Sends queued events to bf-central |
| AP ingress ACL reconciler | `AP_INGRESS_ACL_INTERVAL`, 15 s | Optional, off by default. Maintains an extra inbound ACL on access-point ports |
| At start-up | once | Switch port discovery (if not done in the last 24 hours), ACL baseline plus re-push of all per-device blocks, blocked-pool hijack rules, host firewall, prefix map, re-push of access-point port settings |

`/health` reports the database and whether the sweeper and central threads
are still running.

## 11. Multi-site synchronisation

Optional; enabled when `CENTRAL_API_URL`, `CENTRAL_API_KEY` and
`CENTRAL_SITE_ID` are set.

- **Site to central.** Registrations, blocks, unblocks, unregistrations,
  reassignments, VLAN changes and user changes are written to
  `central_outbound_events` and sent to `POST /api/v1/event`. Unsent events
  are retried every poll interval until central accepts them.
- **Central to site.** bf-central pushes changes to the site's
  `POST /api/v1/push` endpoint, authenticated with `CENTRAL_PUSH_SECRET`. The
  site applies them through the same block, unblock and unregister code as
  local actions.
- **Start-up.** A site pulls every user and device flagged for all-site
  synchronisation from `GET /api/v1/bootstrap`.
- **At registration.** The portal looks the e-mail address up at central to
  pre-fill the user's details and pick up their network password. If central
  answers a registration with "this device is blocked", the block is applied
  locally.

A user is replicated to every site when the user or the user's e-mail domain
policy has "sync to all sites" set, or the domain is in
`DOMAIN_AUTH_PROVIDERS`. Devices are replicated ahead of time; a site does not
query central when an unknown device asks for a lease.

## 12. Administration

The admin area (`/admin`) has individually permissioned sections: users and
devices, VLAN configuration, traffic logs, switch ports, switch health, ISP
routers, firmware and backups, Pi-hole, and admin accounts. Admin accounts use
a password plus TOTP. See [captive-portal/README.md](captive-portal/README.md).

## 13. Installation, backup and recovery

Sites are installed and extended with `installer/installer.sh`, which
configures the switches over a serial cable and then the server. It is
resumable and keeps its answers in an encrypted state file. The same script
has the disaster-recovery modes and can prepare a new site from an existing
one. See [docs/RECOVERY.md](docs/RECOVERY.md) and `installer/installer.sh --help`.
