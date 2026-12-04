# Captive portal application

The Flask application behind the captive portal, the user pages and the admin
area. It is the `web` service in the top-level
[docker-compose.yml](../docker-compose.yml) (container `captive-portal-web`).
For how it fits with DHCP, DNS and the switches see
[SYSTEM_OVERVIEW.md](../SYSTEM_OVERVIEW.md); for the data model and rules see
[CODEBASE.md](../CODEBASE.md).

## Layout

| Path | Contents |
|---|---|
| `app/app.py` | Application factory: configuration, blueprints, `/health`, `/api/v1/push`, start-up of background threads |
| `app/blueprints/portal.py` | Public and user-facing routes |
| `app/blueprints/admin/` | Admin area, one blueprint per section, all under `/admin` |
| `app/core/` | Shared logic: `network.py` (DNS hijack, switch ACL, block/unblock), `device_utils.py`, `registration_outcome.py`, `vlan_utils.py`, `user_utils.py`, `mac_utils.py`, `switch.py`, `sweepers.py`, `hp5130_policy.py`, `ap_ingress_acl.py`, `auth.py` |
| `app/models.py` | SQLAlchemy models |
| `app/kea_integration.py` | Kea control-socket client: reservations, leases |
| `app/radius_coa.py` | RADIUS Change-of-Authorization and Disconnect to the switches |
| `app/central_client.py` | bf-central synchronisation |
| `app/domain_auth.py` | Password and device-code sign-in against Microsoft Entra for owned e-mail domains |
| `app/email_service.py` | E-mail through Microsoft Graph |
| `app/templates/`, `app/static/` | Pages and assets |
| `init-db.sql` | Schema for a new database |
| `commit-migrations/` | Per-commit migration manifests; see its [README](commit-migrations/README.md) |
| `nat-parser/`, `dns-parser/` | Traffic log parsers (separate services) |

`app/` is bind-mounted into the container, so a code change takes effect after
`docker compose restart web`.

## Public and user pages

| Route | Purpose |
|---|---|
| `/`, `/portal` | Entry point. Shows the blocked page for a blocked device, otherwise goes to `/register`. A request from an address with no lease goes to `/login` |
| `/generate_204`, `/hotspot-detect.html`, `/ncsi.txt`, `/connecttest.txt`, `/success.txt`, … | Operating-system captive-portal probes; all redirect to `/register` |
| `/.well-known/captive-portal` | RFC 8908 captive-portal API |
| `/register` | Registration form, and the status page for a registered device |
| `/register/preview-outcome` | Returns the "What happens next?" text for the details entered so far |
| `/api/device-status`, `/api/registration-status`, `/api/block-status` | Polled by the pages to follow a device's progress |
| `/pending-approval`, `/request-rejected`, `/registered`, `/status` | Result pages |
| `/wrong-vlan`, `/wrong-vlan/request-change` | Shown to a registered device on a network other than its assigned one; lets the owner ask to move to this network |
| `/blocked`, `/api/request-unblock` | Blocked page, and its button that e-mails the administrators |
| `/confirm/<token>`, `/reject/<token>` | Accept or reject a device from the confirmation e-mail |
| `/unregister/<token>` | Unregister a device from the link in the e-mail |
| `/set-network-password/<token>`, `/forgot-network-password` | Set or reset the user's network password |
| `/login`, `/logout` | User sign-in with e-mail and network password |
| `/user_home` | Edit profile, change password, list and abandon own devices, request adoption |
| `/adopt`, `/adopt/change-vlan` | Adopt an unregistered device; move an owned wired device to another VLAN |

The device is identified from the request's source address, looked up in the
Kea lease file, the Kea control socket, then the `ip_leases` table. A MAC
address supplied by the browser is accepted only by the read-only status
polls, never for a decision.

`/login`, `/user_home` and the adoption pages work **only from the site
network**: the request must come from an address that Kea has leased. A device
whose ownership has been validated is signed in as its owner automatically.
A device registered without a password does not count until its owner has
clicked **Accept** in the confirmation e-mail; until then it is asked for the
network password like any other device.

### Registration

The form asks for e-mail, name, phone number and device type; a wired device
on the unregistered VLAN also chooses a VLAN from those marked "wired". What
happens next is decided by `core/registration_outcome.py`:

| Outcome | When | Result |
|---|---|---|
| `auto_confirm` | VLAN allowed for the user, no password needed | Registered now. The confirmation e-mail has an **Accept** link; if it is not used within `WIFI_CONFIRM_TIMEOUT_SEC` the device is unregistered |
| `auto_trusted` | As above, and this owner has already validated this device | Registered now, nothing to accept |
| `password_auto` | VLAN allowed, and the VLAN requires a password | Password step, then registered now, nothing to accept |
| `admin_approval` | VLAN not allowed for the user | Request e-mailed to the administrators |
| `password_admin` | VLAN not allowed, and it requires a password | Password step, then the request goes to the administrators |
| `blocked` | The user is blocked | The device is blocked |

A VLAN is *allowed* for a user if it is in the e-mail domain's policy or the
user's allow list, and not in the user's deny list. When an already-registered
device asks to move networks, the user's "require approval for every device"
flag and password-approval mode can also force administrator approval.

The password step accepts the user's network password. If the user's e-mail
domain is listed in `DOMAIN_AUTH_PROVIDERS`, it also accepts the Microsoft 365
password for that address; with `DOMAIN_AUTH_REQUIRE_MFA=true` an account that
needs MFA completes a device-code sign-in instead. A user who has no network
password is e-mailed a link to set one.

### Adoption

From the home page a user can adopt an unregistered device on a VLAN their
adoption policy allows; devices on other VLANs can be requested, which e-mails
the administrators. A wired device waiting on the unregistered VLAN is adopted
onto a wired VLAN the user may adopt on. Users flagged "require approval for
every device" always go through approval.

## Admin area

`/admin/login` takes a username and password, then a TOTP code. An admin who
has not set up TOTP is sent to set it up before anything else, and one flagged
"must change password" is sent to change it. There is an e-mailed
password-reset link.

The first admin account is created at start-up, when the `admins` table is
empty, from `PORTAL_ADMIN_USER` (default `admin`) and `PORTAL_ADMIN_PASSWORD`,
with every permission.

| Permission | Section | What it does |
|---|---|---|
| `can_manage_users` | Dashboard (`/admin`) | Pending requests, unregistered devices, users, registered devices, fixed-IP reservations, e-mail domain policies, active-lease counts. Add, edit, import, export, block and delete users; assign, reassign and approve devices |
| `can_manage_vlans` | VLAN configuration | Name, SSID, wired availability, password requirement, subnet size, ISP router, visible VLANs and DoH permission per VLAN. Saving pushes switch and Kea changes in the background |
| `can_manage_switch_ports` | Switch ports, Switch health | Port roles per switch (refreshed from the switch's own configuration); power, fan and temperature readings |
| `can_manage_isp_routers` | ISP routers | Routers, their uplink VLAN, switch port and NAT logger type; pushes ACL, routing and NQA configuration |
| `can_view_traffic` | Traffic | Searchable DNS and NAT logs |
| `can_manage_pihole` | Pi-hole | Blocking on/off, allow and deny lists, blocked queries |
| `can_manage_firmware` | Firmware, Backups | Update to a newer commit or roll back, with pre-flight checks and migrations; list, run and download backups |
| `can_manage_admins` | Admin accounts | Create, edit and delete admins, reset passwords and MFA |

Blocking, unblocking, deleting, disconnecting and changing the VLAN of a
single device require an admin login but no specific permission.

Dashboard tables are sorted, searched and paged without reloading the page,
and each admin can hide sections they do not use.

What the main actions do:

| Action | Effect |
|---|---|
| Assign an unregistered device | Sets owner and VLAN, marks ownership validated, adds the Kea reservation. On its assigned VLAN the device is released at once; otherwise it is marked `wrong_vlan`, and a wired device is sent a CoA and its port bounced |
| Approve a request | As assign, for the VLAN chosen on the approval page (defaults to the one requested) |
| Reject a request | Requires a reason, which the user is shown. Marks the device blocked |
| Block / unblock a device | See [BLOCKED_POOL_IMPLEMENTATION.md](../BLOCKED_POOL_IMPLEMENTATION.md) |
| Block a user | Blocks the user and every device they own |
| Unblock a user | Clears the user's block only; devices are unblocked one by one |
| Reassign a device | Closes the current ownership row and opens a new one; can also change VLAN and name |
| Delete (unregister) a device | Re-applies the captive state to its address, deletes its Kea reservations, closes ownership |
| Edit a user | Name, phone, start and expiry dates, notes, network password, per-user VLAN allow and deny lists for access and for adoption, "require approval for every device", "sync to all sites" |
| Fixed IP | Reserves an address in Kea for a registered device |

A user's start and expiry dates are recorded and shown. They are not checked
by the DHCP hook or by registration, so an expired user's registered devices
keep their access; an expired user is only refused automatic sign-in to the
home page from their own device.

## E-mail

All mail is sent through Microsoft Graph (`GRAPH_TENANT_ID`,
`GRAPH_CLIENT_ID`, `GRAPH_CLIENT_SECRET`, `GRAPH_FROM_EMAIL`); there is no
SMTP path. Sending is asynchronous with retries (`EMAIL_ASYNC`,
`EMAIL_MAX_RETRIES`). Set-up is in
[MICROSOFT_GRAPH_SETUP.md](MICROSOFT_GRAPH_SETUP.md).

Messages: registration confirmation (with accept, reject and unregister
links), approval outcome, wrong-network notice, set and reset network
password, blocked-device notice, and, to administrators, approval requests,
unblock requests, and admin password set-up and reset.

## Configuration

Everything comes from `.env` at the repository root through the `web`
service's `environment:` block in `docker-compose.yml`, which is the full list.
The main groups:

| Group | Variables |
|---|---|
| Required | `SECRET_KEY`, `DB_PASSWORD`, `PORTAL_URL`, `PORTAL_IP`, `HIJACK_DNS_IP`, `NETWORK_WORD`, `VLAN_PREFIX_MAP`, `SWITCH_HOSTS`, `RADIUS_SECRET`, `RADIUS_SERVER`, `PORTAL_ADMIN_PASSWORD` |
| Network | `VALID_VLANS`, `MANAGEMENT_VLAN`, `WIRED_VLAN`, `ISP_VLANS`, `EXTERNAL_VLANS`, `VLAN_DEFAULTS`, `WAN_IFACE` |
| Switch access | `SWITCH_USER`, `SWITCH_KEY_PATH`, `SWITCH_SSH_PORT`, `SWITCH_SSH_KNOWN_HOSTS`, `SWITCH_SSH_HOSTKEY_POLICY`, `SWITCH_POE`, `SWITCH_REPLUG_ENABLED` (port bounce after a wired VLAN change; false unless set) |
| E-mail | `GRAPH_*`, `ADMIN_EMAIL` |
| Registration | `WIFI_CONFIRM_TIMEOUT_SEC` (1200), `WIFI_CONFIRM_SWEEP_INTERVAL_SEC` (30), `DOMAIN_AUTH_PROVIDERS`, `DOMAIN_AUTH_REQUIRE_MFA` |
| Multi-site | `CENTRAL_API_URL`, `CENTRAL_API_KEY`, `CENTRAL_SITE_ID`, `CENTRAL_PUSH_SECRET`, `CENTRAL_POLL_INTERVAL_SEC` (10), `CENTRAL_REQUEST_TIMEOUT_SEC` (8) |
| Optional enforcement | `AP_INGRESS_ACL_ENABLED` (0), `AP_INGRESS_ACL_DRY_RUN` (1), `PI_FW_ENABLED` |
| Display | `TIMEZONE`, `INSTITUTION_URL`, `INSTITUTION_BUTTON_TEXT`, `USAGE_POLICY_TEXT` |

## Running and checking

```bash
docker compose logs -f web
docker compose restart web
curl -s http://127.0.0.1:8081/health
python3 -m unittest discover -s tests        # from the repository root
```

`/health` returns the database state and whether the lease sweeper, the
confirmation sweeper and the central worker are still running; the watchdog
polls it.
