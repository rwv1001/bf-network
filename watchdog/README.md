# bf-network Watchdog Daemon

Docker service that monitors sibling containers, the captive-portal health
endpoint, host disk and memory, the link to bf-central, incoming syslog and
the HP 5130 switches, then emails the admin via Microsoft Graph when anything
goes wrong or recovers.

It starts and restarts automatically with the rest of the stack.  It talks to
Docker via the Engine Unix-socket API — no `docker` CLI binary is needed inside
the container.

> **Note on Docker-daemon crashes**: if Docker itself dies, this container dies
> with it.  In practice this is very rare.  The script also works as a bare
> systemd service for extra resilience — when `/var/run/docker.sock` exists it
> uses the socket API, otherwise it falls back to `docker inspect` subprocess.

---

## What it monitors

| Check | How |
|---|---|
| Docker containers | Docker Engine socket API — alerts on non-running status or unexpected restarts |
| Captive-portal health | `GET /health` — alerts on HTTP error or `status=unhealthy` (includes thread death) |
| Disk usage (host) | `shutil.disk_usage('/hostfs')` via host `/` mount — alert when ≥ threshold |
| Memory usage | `/proc/meminfo` — alert when used ≥ threshold |
| Peer Pi (optional) | `GET peer_health_url` or ping — alerts if unreachable for N consecutive checks |
| bf-central (optional) | `GET ${CENTRAL_API_URL}/health` — alerts after N consecutive failures. Skipped if `CENTRAL_API_URL` is not set |
| Syslog freshness | Alerts if `remote-syslog.log` has not been written for `WATCHDOG_SYSLOG_STALE_SEC`, which usually means a router's NAT logger has stopped |
| Switch reachability | TCP connect to port 22 of each switch — alerts after N consecutive failures |
| Switch hardware | SSH `display power`, `display fan`, `display environment` on each switch — alerts on PSU or fan faults and over-temperature. Skipped if no switch hosts or SSH key |

**Containers monitored by default:**
`captive-portal-db`, `captive-portal-redis`, `captive-portal-web`, `nat-parser`,
`dns-parser`, `portal-tunnel`, `freeradius`, `pihole`, `dnsmasq-hijack`,
`syslog-ng`, `kea`

---

## Deployment

The watchdog is already wired into `docker-compose.yml`.  It starts
automatically with the rest of the stack:

```bash
docker compose up -d              # whole stack — watchdog included
docker compose logs -f watchdog   # watch logs
```

To rebuild after code changes:

```bash
docker compose build watchdog && docker compose up -d watchdog
```

---

## Configuration

Add any of the following to `.env` to override defaults:

| Variable | Default | Description |
|---|---|---|
| `WATCHDOG_INTERVAL_SEC` | `60` | Seconds between each full check cycle |
| `WATCHDOG_HEALTH_URL` | `http://127.0.0.1:${PORTAL_FORWARD_PORT}/health` (port 8081 by default) | Captive-portal health endpoint |
| `WATCHDOG_HEALTH_ENABLED` | `true` | Set to `false` to skip the health check |
| `WATCHDOG_HEALTH_TIMEOUT_SEC` | `10` | HTTP timeout for health requests |
| `WATCHDOG_HEALTH_FAIL_THRESHOLD` | `3` | Consecutive failures before sending alert |
| `WATCHDOG_DISK_THRESHOLD_PCT` | `85` | Alert when disk used ≥ this % |
| `WATCHDOG_DISK_RECOVER_PCT` | `80` | Recover when disk used ≤ this % |
| `WATCHDOG_MEM_THRESHOLD_PCT` | `90` | Alert when memory used ≥ this % |
| `WATCHDOG_MEM_RECOVER_PCT` | `85` | Recover when memory used ≤ this % |
| `WATCHDOG_CONTAINERS` | (all 11 above) | Comma-separated list of containers to watch |
| `WATCHDOG_SITE_NAME` | derived from `PORTAL_URL` | Label used in email subjects |
| `WATCHDOG_CENTRAL_FAIL_THRESHOLD` | `3` | Consecutive bf-central failures before alerting |
| `WATCHDOG_CENTRAL_TIMEOUT_SEC` | `10` | HTTP timeout for the bf-central check |
| `WATCHDOG_SYSLOG_STALE_SEC` | `14400` | Seconds without new syslog lines before alerting (default 4 hours; overridable in `.env`) |
| `SWITCH_RPS_HOSTS` | empty | Space-separated switch IPs that have a redundant power supply fitted; passed to the watchdog as `WATCHDOG_SWITCH_RPS_HOSTS` |

The switch checks use `SWITCH_HOSTS`, `SWITCH_USER` and `SWITCH_KEY_PATH` from
`.env`. Which switches have a redundant power supply can also be set on the
admin **Switch health** page, which writes `watchdog/switch_rps.json`; that
file takes precedence over `SWITCH_RPS_HOSTS`. An absent or faulty second PSU
is reported only for switches marked as having one.

### Peer node monitoring (Phase 2)

```ini
# .env additions
WATCHDOG_PEER_HOST=192.168.99.x                        # IP/hostname of peer Pi
WATCHDOG_PEER_HEALTH_URL=http://192.168.99.x:8080/health  # optional health URL
WATCHDOG_PEER_SSH_USER=admin
WATCHDOG_PEER_FAIL_THRESHOLD=3
WATCHDOG_PEER_REBOOT_ENABLED=false   # set true to SSH-reboot the peer
```

The SSH key used is `SWITCH_KEY_PATH` (default `/keys/id_rsa`); the host's
`.ssh` directory is mounted at `/keys`.

---

## Alert debouncing

- **Containers:** one email on failure, one on recovery; tracks restart count
- **Health / Peer / bf-central / Switch reachability:** emails only after N consecutive failures
- **Switch hardware:** one email per switch when a fault appears, one when it clears
- **Disk / Memory:** emails on threshold crossing; won't re-alert until recovered
- **State** persisted to `watchdog/state.json` — survives watchdog restarts

---

## /health endpoint

The portal's `/health` returns the database state and thread liveness:

```json
{
  "status": "healthy",
  "db": "ok",
  "threads": {
    "wifi-confirm-sweep": "ok",
    "ip-lease-sweep": "ok",
    "central-outbound": "ok"
  }
}
```

Returns HTTP 500 if the database check fails or a tracked thread has stopped
reporting. A thread shown as `unknown` has not reported yet (for example
`central-outbound` on a site with no bf-central) and does not count as a
failure.
