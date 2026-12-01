# bf-network

Network access control for a site: every device gets an address, but only a
device that is registered to a user, on the network it was assigned to, and
not blocked, gets internet access. Runs on one server per site (Docker
Compose) alongside HP 5130 switches and UniFi access points, with optional
synchronisation between sites through bf-central.

## How it works, in short

**Wi-Fi**

```
Device joins an SSID
  -> Kea leases it a normal address and, because it is not registered,
     hijacks its DNS and blocks its address on the switch
  -> the device's captive-portal check lands on the registration page
  -> the user registers (some networks also need a password or an
     administrator's approval)
  -> the hijack and the block are removed from the address it already has
  -> internet access, with no new lease and no change of address
```

**Wired**

```
Device is plugged in
  -> the switch asks FreeRADIUS; an unknown device is put on the
     wired-unregistered VLAN, where only the portal is reachable
  -> the user registers and chooses a network
  -> the portal sends a RADIUS CoA to the switch and bounces the port
  -> the device re-authenticates onto its assigned VLAN
```

**Blocking.** An administrator can block a device or a user. The block takes
effect at once on the device's current address, and from its next lease the
device is given an address from a separate blocked pool that is permanently
denied.

## Documentation

| Document | What it covers |
|---|---|
| [SYSTEM_OVERVIEW.md](SYSTEM_OVERVIEW.md) | Architecture: services, network layout, DHCP pools, the Kea hook, enforcement, registration flows, background jobs, multi-site sync |
| [CODEBASE.md](CODEBASE.md) | Code layout, data model, state rules and business logic, with pointers into the code |
| [BLOCKED_POOL_IMPLEMENTATION.md](BLOCKED_POOL_IMPLEMENTATION.md) | IP pools, per-device blocks, switch ACLs, block and unblock in detail |
| [BLOCK_QUICK_REFERENCE.md](BLOCK_QUICK_REFERENCE.md) | One-page summary of device states and ACL rule numbers |
| [DNS_HIJACK_IMPLEMENTATION.md](DNS_HIJACK_IMPLEMENTATION.md) | The two DNS resolvers, hijack rules, the pre-auth relay |
| [QUICK_REFERENCE.md](QUICK_REFERENCE.md) | Day-to-day commands and first checks when something is wrong |
| [captive-portal/README.md](captive-portal/README.md) | The portal application: user pages, admin area, permissions, configuration |
| [freeradius/COA_SETUP.md](freeradius/COA_SETUP.md) | Wired MAC authentication and Change-of-Authorization |
| [freeradius/README_ENV.md](freeradius/README_ENV.md) | How the FreeRADIUS container is configured from `.env` |
| [captive-portal/MICROSOFT_GRAPH_SETUP.md](captive-portal/MICROSOFT_GRAPH_SETUP.md) | Setting up e-mail through Microsoft Graph |
| [captive-portal/NAT_LOGGING_README.md](captive-portal/NAT_LOGGING_README.md) | NAT session logging from the ISP routers |
| [captive-portal/commit-migrations/README.md](captive-portal/commit-migrations/README.md) | Per-commit migration manifests used by the admin Firmware page |
| [watchdog/README.md](watchdog/README.md) | Monitoring and alert e-mails |
| [docs/RECOVERY.md](docs/RECOVERY.md) | Backups, disaster recovery, and starting a new site from an existing one |
| [npm/RESTORE.md](npm/RESTORE.md) | Nginx Proxy Manager data that is not in git |
| [SECURITY_CHECKLIST.md](SECURITY_CHECKLIST.md) | What must never be committed, and what to rotate if it is |
| [SYSTEM_SPEC.md](SYSTEM_SPEC.md) | The original specification, with a list of where the implementation differs |
| [PROJECT_CONTEXT.md](PROJECT_CONTEXT.md) | Short orientation notes for working on the code |

Documents for earlier designs (three- and four-pool DHCP, range-based switch
ACLs, the first stand-alone portal and its manual deployment) are in
[docs/archived/](docs/archived/). They do not describe the current system.

## Repository layout

| Path | Contents |
|---|---|
| `docker-compose.yml` | The whole site stack |
| `captive-portal/app/` | Flask application: `blueprints/` (routes), `core/` (logic), `models.py`, `templates/` |
| `captive-portal/commit-migrations/` | Migration manifests and scripts |
| `captive-portal/nat-parser/`, `captive-portal/dns-parser/` | Traffic log parsers |
| `kea/`, `kea-hooks/dynamic_subnet/` | Kea image and the DHCP hook source |
| `scripts/` | Kea config generator, DNS hijack, switch ACL and port scripts, router NAT loggers |
| `freeradius/` | FreeRADIUS configuration templates |
| `dnsmasq/` | Captive DNS resolver |
| `watchdog/`, `backup/`, `mdns/` | Monitoring, backups, mDNS reflector |
| `installer/` | Site installer and recovery tool |
| `tests/` | Unit tests (`python3 -m unittest discover -s tests`) |

## Installing and running

A site is installed with `installer/installer.sh`, which configures the
switches over a serial cable and then the server, and can be stopped and
resumed. Run `sudo ./installer/installer.sh --help` for its options, including
adding a switch, disaster recovery, and preparing a new site from an existing
one.

All configuration is in `.env` at the repository root, which the installer
writes. It is not in git; see [SECURITY_CHECKLIST.md](SECURITY_CHECKLIST.md).

Once installed:

```bash
docker compose up -d
docker compose ps
```

Common commands are in [QUICK_REFERENCE.md](QUICK_REFERENCE.md).
