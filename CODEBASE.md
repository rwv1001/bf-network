# Codebase overview

The code layout, data model and business rules of the site stack, as
implemented. For the running services and network design see
[SYSTEM_OVERVIEW.md](SYSTEM_OVERVIEW.md). The original specification, and a
list of where this implementation differs from it, is in
[SYSTEM_SPEC.md](SYSTEM_SPEC.md); the "Table n" numbers below refer to that
specification.

## 1. Purpose

The system decides whether each device on the network gets full internet
access, portal-only (captive) access, or blocked access. It supports:

- registration of devices by their users, and assignment by administrators;
- per-e-mail-domain and per-user VLAN policies;
- adoption of unregistered devices by users;
- administrator approval of requests;
- Wi-Fi and wired onboarding;
- blocking and unblocking of users and devices;
- ownership validation by e-mail confirmation or by password;
- synchronisation between sites through bf-central.

The portal database is the source of truth for a device's state. Enforcement
is carried out by the Kea DHCP hook, iptables DNS-hijack rules on the server,
ACLs on the HP 5130 switches, and RADIUS MAC authentication for wired ports.

## 2. Where things are

Paths are under `captive-portal/app/` unless they start with another
directory.

| Area | Location |
|---|---|
| Application factory, `/health`, `/api/v1/push`, thread start-up | `app.py` |
| Public and user routes | `blueprints/portal.py` |
| Admin routes | `blueprints/admin/` — `dashboard.py`, `users.py`, `devices.py`, `unregistered.py`, `approvals.py`, `vlans.py`, `switch_ports.py`, `switch_health.py`, `isp_routers.py`, `traffic.py`, `pihole.py`, `firmware.py`, `backups.py`, `manage_admins.py` |
| Registration decision | `core/registration_outcome.py` |
| DNS hijack, switch ACL, block and unblock, port replug | `core/network.py` |
| Ownership, leases, device state, unregistration | `core/device_utils.py` |
| VLAN policy for users and domains | `core/user_utils.py` |
| VLAN metadata, pool arithmetic, Kea config regeneration | `core/vlan_utils.py` |
| Finding a request's MAC address; Wi-Fi or wired | `core/mac_utils.py` |
| Switch SSH helper | `core/switch.py` |
| Switch policy file for the ACL baseline | `core/hp5130_policy.py` |
| Background sweepers and start-up tasks | `core/sweepers.py` |
| Optional access-point ingress ACL | `core/ap_ingress_acl.py` |
| Admin login, permissions, MFA enforcement | `core/auth.py`, `blueprints/admin/manage_admins.py` |
| Kea control-socket client | `kea_integration.py` |
| RADIUS CoA and Disconnect | `radius_coa.py` |
| bf-central client | `central_client.py` |
| Microsoft Entra sign-in for owned domains | `domain_auth.py` |
| E-mail (Microsoft Graph) | `email_service.py` |
| Models | `models.py` |
| Kea DHCP hook | `kea-hooks/dynamic_subnet/dns_hijack_hook.cc` |
| Kea config generator | `scripts/generate-kea-config.py` |
| Scripts the hook and the portal run | `scripts/dns-hijack.sh`, `scripts/hp5130-acl.sh`, `scripts/hp5130-acl-baseline.sh`, `scripts/kea-lease-event.sh`, `scripts/unregistered-lease.sh`, `scripts/hp5130-port-lookup.sh`, `scripts/hp5130-replug.sh` |
| RADIUS policy | `freeradius/raddb/sites-enabled/default` |

`app.py` is a factory only; business logic belongs in `core/` or a blueprint.
Background threads create their own application context inside their loops.

## 3. Data model

One PostgreSQL database holds the portal tables and Kea's own tables.

| Table | Spec | Purpose |
|---|---|---|
| `domain_policies` | 1, 4 | Per e-mail domain: VLANs allowed without approval (`allowed_vlans`), VLANs adoptable without approval (`adoptable_vlans`), `sync_to_all_sites` |
| `users` | 2, 5, 8 | One row per user. Identity, network password hash, start and expiry dates, `blocked`, and the per-user policy overrides (`allowed_vlans_override`, `allowed_vlans_deny`, `adoptable_vlans_override`, `adoptable_vlans_deny`), `require_approval_every_device`, `sync_to_all_sites` |
| `devices` | 6 | One row per MAC address ever seen. Access state, assigned and current VLAN, device type (`device_name`), validation state, tokens for the e-mail links, last switch port |
| `ip_leases` | 7 | One row per (MAC, IP). Lease start and expiry, VLAN, `from_blocked_pool`, `dns_hijacked` |
| `device_ownership` | 9 | Ownership history. The current owner is the row with `end_datetime IS NULL`. The owner is a user or an admin |
| `vlan_mappings` | 10 | Per VLAN: name, SSID, `wired_enabled`, `require_password`, ISP router, `visible_vlans`, `allow_doh`. Subnet sizes are in `settings` (`vlan_prefix_<status>`) |
| `isp_routers` | 11 | Per ISP router: name, subnet, uplink VLAN, gateway, switch host and port, NAT logger type |
| *(none)* | 12 | There is no RADIUS table. FreeRADIUS reads `devices` directly |
| `registration_requests` | — | Requests awaiting an administrator, and their outcome |
| `unregistered_leases` | — | Current lease of each unregistered device; maintained by the Kea hook |
| `acl_rule_allocations` | — | Switch rule number allocated to each blocked address |
| `switch_ports`, `mac_port_cache` | — | Port roles per switch; last switch and port seen for each MAC |
| `admins` | — | Admin accounts, permission flags, TOTP secret |
| `settings` | — | Key/value settings |
| `central_outbound_events` | — | Events queued for bf-central |
| `nat_sessions`, `dns_lookups`, `dns_resolutions`, `pihole_blocked_queries` | — | Traffic logs |
| `hosts` | — | Kea's host reservations (Kea schema). The registered and blocked markers that the DHCP hook reads live here |

```mermaid
erDiagram
    users ||--o{ device_ownership : owns
    admins ||--o{ device_ownership : owns
    devices ||--o{ device_ownership : "ownership history"
    devices ||--o{ ip_leases : "has leases"
    devices ||--o{ registration_requests : "requested for"
    devices ||--o| hosts : "Kea reservation"
    isp_routers ||--o{ vlan_mappings : serves
    domain_policies ||..o{ users : "by e-mail domain"

    devices {
        string mac_address UK
        boolean internet_accessible
        boolean internet_blocked
        int assigned_vlan
        int current_vlan
        boolean ownership_validated
        string registration_status
        string device_name
        string connection_type
        int wired_target_vlan
        datetime first_seen
        boolean stale
    }
    ip_leases {
        string ip_address
        string mac_address
        int vlan_id
        datetime lease_start
        datetime lease_expiry
        boolean from_blocked_pool
        boolean dns_hijacked
    }
    device_ownership {
        string mac_address FK
        int user_id FK
        int admin_id FK
        datetime start_datetime
        datetime end_datetime
    }
    users {
        int id PK
        string email UK
        string network_password_hash
        boolean blocked
        date begin_date
        date expiry_date
    }
    vlan_mappings {
        int vlan_id UK
        string status UK
        string ssid
        boolean wired_enabled
        boolean require_password
        int isp_router_id FK
    }
```

## 4. Device state

### Fields on `devices`

| Field | Meaning |
|---|---|
| `internet_accessible = true` | The portal has released the device: removal of the DNS hijack and of the switch block has been requested for its current address |
| `internet_accessible = false` | The device is known not to have access: wrong VLAN, refused, or unblocked but not yet eligible |
| `internet_accessible = null` | No decision, or no active lease. The device is captive |
| `internet_blocked = true` | Blocked by an administrator (or by a rejected request). Gets a blocked-pool address at its next lease |
| `assigned_vlan` | The VLAN on which the device is allowed access. Set on registration, approval, assignment or adoption; cleared on unregistration |
| `current_vlan` | The VLAN of the device's most recent lease; written by the Kea hook on every lease event |
| `ownership_validated` | The owner has proved the device is theirs: by clicking **Accept** in the confirmation e-mail, by passing the password step, or because an administrator assigned it |
| `wired_target_vlan` | For a wired device waiting to move: the VLAN RADIUS should give it |
| `stale` | Soft-deleted: set when an administrator deletes the device, the owner unregisters it from the e-mail link or abandons it, or bf-central unregisters it. Ignored by RADIUS; cleared when the device is registered again |

`registration_status` is derived from these by `sync_registration_status()` and
exists for display and for RADIUS:

| Status | Condition |
|---|---|
| `blocked` | `internet_blocked` is true |
| `registered` | `internet_accessible` is true and `assigned_vlan` is set |
| `wrong_vlan` | `internet_accessible` is false and `assigned_vlan` is set |
| `pending` | Anything else |

The Kea lease-event script also moves a device between `registered` and
`wrong_vlan` when it sees a lease on a VLAN other than, or again equal to,
the assigned one.

### When a device has access

A device has full access when all of these hold:

- it has a current owner and an `assigned_vlan`;
- it is not blocked, and nor is its address in a blocked pool;
- it is on its assigned VLAN;
- its Kea reservation exists (the portal adds it only after any required
  password step or approval);
- the DNS hijack rule and the switch deny rule for its address are gone.

The portal sets `internet_accessible = true` when it asks for the last of
these. The switch change is queued, so the pages do not report success until
`_access_enforcement_cleared()` finds the lease's `dns_hijacked` false and no
`acl_rule_allocations` row for the address.

The DNS hijack and the switch block are always added and removed together.

## 5. VLAN policy

There are two permissions, resolved the same way: *access* (may the user
register a device on this VLAN without approval) and *adoption* (may the user
adopt an unregistered device on this VLAN without approval).

```
effective = (domain policy VLANs ∪ user override VLANs) − user deny VLANs
```

`core/user_utils.py: effective_vlan_sets()`. A user entry therefore wins over
the domain policy in both directions. Two further per-user settings can force
approval when a registered device asks to change network:
`require_approval_every_device`, and
`network_password_approval_mode = 'admin_required'` on a password-protected
VLAN.

## 6. DHCP

Pools and the hook's decisions are described in
[SYSTEM_OVERVIEW.md](SYSTEM_OVERVIEW.md#4-dhcp-pools). In outline:

```mermaid
flowchart TD
    A[DHCPREQUEST: lease committed or renewed] --> B{Kea reservation for this MAC?}
    B -->|No| C{Portal has it registered and not blocked?}
    C -->|Yes| D[Re-insert the reservation into hosts]
    D --> F
    C -->|No| E[Unregistered: hijack DNS, block address, record in unregistered_leases]
    B -->|Yes| G{Reservation has class BLOCKED?}
    G -->|Yes| H{Address in blocked pool?}
    H -->|No, on renewal| N[Delete lease, DHCPNAK]
    H -->|Yes| I[Hijack DNS; range rules already deny the pool]
    G -->|No| J{Address in blocked pool?}
    J -->|Yes, on renewal| N
    J -->|No| F{On assigned VLAN?}
    F -->|Yes| K[Remove hijack and block]
    F -->|No| L[Hijack DNS, block address]
    E --> M[kea-lease-event.sh updates devices and ip_leases]
    I --> M
    K --> M
    L --> M
```

The hook reads Kea reservations (`hosts`) for the registered and blocked
markers, and the portal's `devices` table for `assigned_vlan`. The portal
writes the reservations through the Kea control socket:
`register_mac()` on registration, `set_block_status()` on block and unblock,
`delete_all_reservations_for_mac()` on unregistration.

Rules are applied only when a lease is really committed, not when an address
is merely offered.

## 7. Registration through the portal

`blueprints/portal.py: register()`.

1. Identify the device from the request's source address.
2. Create or update the `users` row (existing names and phone number are
   replaced only by non-empty values) and the `devices` row.
3. Call `decide_registration_outcome()` with the selected VLAN (the VLAN the
   device is on for Wi-Fi, the chosen VLAN for wired), the user's effective
   allowed VLANs, whether the VLAN requires a password, and whether ownership
   is already validated (which only counts if this user is already the owner).
4. **Password step**, if required: the network password, or for an owned
   e-mail domain the domain password (optionally with device-code MFA).
   Success sets `ownership_validated = true`. A user with no network password
   is e-mailed a link to set one, and the page waits. Until this step passes
   nothing is recorded in `device_ownership`: the device stays unregistered,
   and only the browser session remembers which user it was for and what was
   entered. If the page is reopened in that browser the form is filled in
   again, so the password prompt, its "forgot password" link and a "send the
   link again" link still work; in any other browser the form starts empty.
5. Take ownership: if the device has a different current owner, close that
   ownership, then open an ownership row for this user. A new owner starts
   with `ownership_validated` cleared unless the password step has just set
   it.
6. **Approval**, if required: a `registration_requests` row is created (any
   earlier pending request for the device is marked superseded) and the
   administrators are e-mailed a link to it. `assigned_vlan` stays null.
7. **Otherwise** register now: set `assigned_vlan`; add the Kea reservation;
   for Wi-Fi delete the Kea lease, for wired send a CoA and bounce the port;
   remove the hijack and the block from the device's address; set
   `internet_accessible = true`; e-mail the user; queue the registration for
   bf-central.
8. If ownership is not validated at that point, the e-mail carries **Accept**
   and **Reject** links and a deadline (`WIFI_CONFIRM_TIMEOUT_SEC`). Accepting
   sets `ownership_validated`; rejecting, or missing the deadline, unregisters
   the device. Until it is accepted the device has internet access but does
   not sign its owner in: the status page shows no link to the home page.

The read-only `/register/preview-outcome` endpoint calls the same decision
function, so the text shown before submission cannot drift from what happens.

## 8. Wired devices

`freeradius/raddb/sites-enabled/default`. On MAC authentication RADIUS runs:

```sql
SELECT COALESCE(wired_target_vlan, assigned_vlan, current_vlan)
FROM devices
WHERE (registration_status = 'registered'
       OR (registration_status = 'wrong_vlan'
           AND (wired_target_vlan IS NOT NULL OR assigned_vlan IS NOT NULL)))
  AND NOT stale AND mac_address = <calling station>
```

- A result is returned as the port's VLAN.
- No result: the port is put on the wired-unregistered VLAN with
  `Filter-Id = 3002`, the per-port pre-auth ACL.

To move a device the portal updates the `devices` row, sends a
Change-of-Authorization straight to the switch the device is on
(`mac_port_cache.switch_host`, UDP 3799), and, if `SWITCH_REPLUG_ENABLED` is
true, bounces the port with `scripts/hp5130-replug.sh` so that it
re-authenticates. See
[freeradius/COA_SETUP.md](freeradius/COA_SETUP.md).

A device on the management VLAN (for example plugged into an access-point
port) is treated as wired.

## 9. What the portal shows

`/api/device-status` drives the registration page:

| Status returned | Meaning |
|---|---|
| `no_mac` | The request did not come from a leased address |
| `unregistered` | No device row or no current owner: show the form |
| `blocked` | `internet_blocked` is true |
| `need_password` / `mfa_pending` | The VLAN requires a password and ownership is not validated (also for a device with no owner yet whose registration this browser left at the password step); or a Microsoft sign-in is in progress |
| `pending_approval` | `assigned_vlan` is null: waiting for an administrator |
| `wrong_vlan` | Assigned to another VLAN; the response names its SSID |
| `accessible` | Released, and enforcement confirmed cleared |
| `pending` | Released or being released, enforcement not yet confirmed cleared |
| `access_refused` | `internet_accessible` is false |
| `blocked_pool` | Unblocked, but still holding a blocked-pool address: reconnect |

If the device is eligible and its lease is still marked hijacked, this
endpoint itself removes the hijack and the block and sets
`internet_accessible`.

User sign-in (`/login`) and the home and adoption pages are available only
from an address Kea has leased.

## 10. Blocking and unblocking

`core/network.py: apply_device_block()` and `apply_device_unblock()`; full
sequence in [BLOCKED_POOL_IMPLEMENTATION.md](BLOCKED_POOL_IMPLEMENTATION.md).

- Block: set `internet_blocked`; put class `BLOCKED` and a reserved
  blocked-pool address on the Kea reservation; delete the lease; hijack and
  block the current address; notify bf-central.
- Unblock: adopt the current VLAN as the assigned VLAN; clear
  `internet_blocked`; remove the `BLOCKED` class; release the address if the
  device is eligible and not in the blocked pool, otherwise mark it
  `internet_accessible = false`.
- Blocking a user blocks each device they own. Unblocking a user does not
  unblock devices. A device cannot be unblocked while its owner is blocked.
- Rejecting a registration request sets `internet_blocked` on the device.

## 11. Admin dashboard

`blueprints/admin/dashboard.py` and the files beside it.

- **Pending requests.** Approve (choosing the VLAN) or reject (with a reason).
- **Unregistered devices.** Devices with no current owner. **Assign** gives a
  device to a user or an admin on a chosen VLAN and marks ownership validated.
  If the device is on that VLAN with a usable lease it is released at once;
  otherwise it is marked `wrong_vlan`, and a wired device gets a CoA and a port
  bounce.
- **Users.** Add, edit, import from and export to CSV, block, unblock,
  delete. Each user's effective access and adoption VLANs are shown with the
  source of each (domain policy, user override, user deny).
- **Registered devices.** Block, unblock, reassign (owner, VLAN, name), change
  VLAN for wired devices, delete (unregister), disconnect.
- **Fixed IPs.** Reserve an address for a registered device.
- **Domain policies.** Allowed and adoptable VLANs per e-mail domain.

Tables are filtered, sorted and paged by fetching fragments.

## 12. Reassign, unregister, abandon

| Action | Code | Effect |
|---|---|---|
| Reassign | `admin/devices.py: reassign_device` | Close the ownership row, open one for the new owner; optionally change VLAN (Kea reservation, and CoA plus port bounce for wired) and name; notify bf-central |
| Unregister (**Reject** link, missed accept deadline) | `core/device_utils.py: unregister_device` | If the device holds a main-pool address, hijack and block it for the rest of the lease; delete all Kea reservations and the lease; Disconnect for wired; close ownership; clear `assigned_vlan`, `internet_accessible`, `internet_blocked`, `ownership_validated`, device type and tokens; notify bf-central |
| Unregister (admin **Delete**) | `admin/devices.py: delete_device` | The same steps, applied when the device currently has access; also clears `current_vlan` and marks the device `stale` |
| Unregister (link in the e-mail) | `portal.py: unregister` | The same steps, removing the Kea reservation for the device's VLAN; marks the device `stale`; a wired device is sent a CoA to the unregistered VLAN |
| Abandon (user home page) | `portal.py: user_home` | Hijack and block the address; clear the fields above; reset `first_seen` to now; mark `stale`; close ownership; remove the Kea reservation; notify bf-central |

The `devices` row is always kept.

## 13. User home page and adoption

Signed-in users (network password, or automatically from a device whose
ownership is validated) can edit their name and phone number, see and abandon
their devices, and adopt unregistered devices. Changing the network password
is offered only to a user who signed in with it.

`portal.py: _portal_session_user()` decides who the user is for the home and
adoption pages. An open ownership row is not enough: a device registered
without a password, whose owner has not yet clicked **Accept**, is sent to
`/login` for the password. Only a password sign-in is kept in the session;
identity taken from the device is checked again on every request, so it ends
when the device is unregistered or changes owner. A blocked or expired user is
not signed in from their device.

- A device on a VLAN in the user's effective adoption set can be adopted at
  once: ownership opened and validated, Kea reservation added, address
  released, and for a wired device a CoA to the chosen VLAN.
- A device on another VLAN can be requested; that creates a
  `registration_requests` row and e-mails the administrators.
- Users with `require_approval_every_device` always go through approval.

## 14. Subnet and VLAN changes

`admin/vlans.py`. Saving the VLAN page validates VLAN ids and subnet overlaps,
writes `scripts/scriptdata/hp5130-policy.json`, and starts a background job
that pushes the switch ACL baseline, re-applies every per-device block,
refreshes the Pi trunk ports and the mDNS reflector, and — when a prefix
changed — regenerates the Kea config, resets the server's interface masks,
refreshes the blocked-pool hijack rules and restarts Kea.

## 15. Background jobs

`core/sweepers.py`.

- **Lease sweeper** (20 s): for each expired `ip_leases` row, remove the
  hijack and the switch rule and delete the row; set `internet_accessible`
  to null for unblocked devices with no active lease.
- **Confirmation sweeper** (30 s): unregister devices whose accept deadline
  has passed.
- **Start-up**: switch port discovery, ACL baseline and re-push of blocks,
  blocked-pool hijack rules, host firewall, prefix map, access-point port
  settings.

## 16. Multi-site synchronisation

`central_client.py`. Enabled by `CENTRAL_API_URL`, `CENTRAL_API_KEY` and
`CENTRAL_SITE_ID`.

```mermaid
sequenceDiagram
    participant A as Site A
    participant C as bf-central
    participant B as Site B

    A->>A: Device registered
    A->>C: POST /api/v1/event device_registered (queued, retried)
    C-->>A: Accepted, with current block state
    C->>B: POST /api/v1/push import_user_device (user flagged for all sites)
    B->>B: Create user, device, ownership, Kea reservation

    A->>A: Admin blocks device
    A->>C: POST /api/v1/event device_blocked
    C->>B: POST /api/v1/push block_device
    B->>B: apply_device_block (no echo back to central)
```

- Outbound events: `device_registered`, `device_blocked`, `device_unblocked`,
  `device_unregistered`, `device_reassigned`, `device_vlan_changed`,
  `user_blocked`, `user_unblocked`, `user_updated`. They are stored in
  `central_outbound_events` and sent by a worker every
  `CENTRAL_POLL_INTERVAL_SEC`; a registration is also sent immediately.
  Events stay pending until central accepts them. Sent events are pruned
  after 48 hours. Turning on "sync to all sites" for a user re-sends the user
  and each device they own here.
- Inbound pushes (`/api/v1/push`, authenticated by `CENTRAL_PUSH_SECRET`):
  `block_device`, `unblock_device`, `block_user`, `unblock_user`,
  `import_user_device`, `import_user`, `update_user`, `update_device_vlan`,
  `reassign_device`, `unregister_device`.
- On start-up a site pulls users and devices flagged for all sites from
  `/api/v1/bootstrap`.
- bf-central does not store `ownership_validated`. An imported device is
  marked validated, except one registered at this site that is still waiting
  for its owner's **Accept**: that stays unvalidated until the owner accepts
  it here.
- During registration the portal looks the e-mail address up at
  `/api/v1/user/<email>` to pre-fill details and pick up the network password
  hash.
- A user is replicated to every site if `users.sync_to_all_sites` is set, the
  domain policy has `sync_to_all_sites`, or the domain is in
  `DOMAIN_AUTH_PROVIDERS`.

The DHCP hook does not consult bf-central. `scripts/central_import.py` and
`central_client.lookup_device_at_central()` remain from an earlier design in
which it did, and are not called.

## 17. Principles

- The portal database is the source of truth for device state; the switch is
  the source of truth for switch port roles.
- The DNS hijack and the switch block are applied and removed as a pair.
- A device keeps its address through registration.
- Blocking is immediate on the current address and permanent through the
  blocked pool.
- Ownership history is appended to, never overwritten.
- User policy overrides domain policy.
- Expired leases are cleaned up so that old rules never affect the next
  holder of an address.
- Messages to bf-central are queued and retried until accepted.
