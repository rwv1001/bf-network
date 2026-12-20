#!/usr/bin/env python3
"""
bf-network Watchdog Daemon
==========================
Monitors Docker containers, the captive-portal health endpoint, disk and
memory on the local node (and optionally a peer Pi), then emails the admin
via Microsoft Graph API when things go wrong or recover.

Deployment: Docker container (see docker-compose.yml watchdog service).  The
container mounts /var/run/docker.sock (read-only) and inspects sibling
containers via the Docker Engine Unix-socket API — no docker CLI needed.
For host disk usage the host root is mounted at /hostfs (read-only).

Config is provided via docker-compose environment variables.  As a fallback
(e.g. bare-metal / systemd install) it also reads the project .env file;
set BF_ENV_FILE to override the path.
"""

import http.client
import json
import logging
import os
import shutil
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [watchdog] %(levelname)s %(message)s',
    datefmt='%Y-%m-%dT%H:%M:%S',
    handlers=[
        logging.StreamHandler(sys.stdout),
    ],
)
log = logging.getLogger('watchdog')

# ---------------------------------------------------------------------------
# Config
# ---------------------------------------------------------------------------

# Default .env path: one directory up from this script (i.e. bf-network/.env)
_DEFAULT_ENV = Path(__file__).resolve().parent.parent / '.env'


def _load_env(path: Path) -> dict:
    """Parse a simple KEY=value .env file.  Ignores comments and blanks."""
    env = {}
    if not path.exists():
        # In Docker, env_file: .env injects variables directly into os.environ
        # so /.env is intentionally absent. Only warn if BF_ENV_FILE was set
        # explicitly or no config env vars are present at all.
        if os.environ.get('BF_ENV_FILE') or not any(
            os.environ.get(k) for k in ('ADMIN_EMAIL', 'GRAPH_TENANT_ID', 'PORTAL_URL')
        ):
            log.warning('No .env file found at %s', path)
        else:
            log.debug('No .env file at %s (using environment variables)', path)
        return env
    with path.open() as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith('#'):
                continue
            if '=' not in line:
                continue
            key, _, val = line.partition('=')
            env[key.strip()] = val.strip()
    return env


def _cfg(env: dict, key: str, default: str = '') -> str:
    # CLI env overrides .env file
    return os.environ.get(key) or env.get(key) or default


def load_config() -> dict:
    env_path = Path(os.environ.get('BF_ENV_FILE', str(_DEFAULT_ENV)))
    env = _load_env(env_path)
    portal_port = _cfg(env, 'PORTAL_FORWARD_PORT', '8081')

    cfg = {
        # Graph / email
        'graph_tenant_id':    _cfg(env, 'GRAPH_TENANT_ID'),
        'graph_client_id':    _cfg(env, 'GRAPH_CLIENT_ID'),
        'graph_client_secret': _cfg(env, 'GRAPH_CLIENT_SECRET'),
        'graph_from_email':   _cfg(env, 'GRAPH_FROM_EMAIL'),
        'admin_email':        _cfg(env, 'ADMIN_EMAIL'),

        # Site identity (used in email subjects)
        'site_name':          _cfg(env, 'WATCHDOG_SITE_NAME',
                                   _cfg(env, 'PORTAL_URL', 'bf-network').split('/')[-1]),

        # Health endpoint
        'health_url':         _cfg(env, 'WATCHDOG_HEALTH_URL', f'http://127.0.0.1:{portal_port}/health'),
        'health_enabled':     _cfg(env, 'WATCHDOG_HEALTH_ENABLED', 'true').lower() != 'false',
        'health_timeout':     int(_cfg(env, 'WATCHDOG_HEALTH_TIMEOUT_SEC', '10')),
        'health_fail_threshold': int(_cfg(env, 'WATCHDOG_HEALTH_FAIL_THRESHOLD', '3')),

        # Polling
        'interval':           int(_cfg(env, 'WATCHDOG_INTERVAL_SEC', '60')),
        'startup_grace_sec':  int(_cfg(env, 'WATCHDOG_STARTUP_GRACE_SEC', '60')),

        # Thresholds
        'disk_threshold_pct': int(_cfg(env, 'WATCHDOG_DISK_THRESHOLD_PCT', '85')),
        'disk_recover_pct':   int(_cfg(env, 'WATCHDOG_DISK_RECOVER_PCT', '80')),
        'mem_threshold_pct':  int(_cfg(env, 'WATCHDOG_MEM_THRESHOLD_PCT', '90')),
        'mem_recover_pct':    int(_cfg(env, 'WATCHDOG_MEM_RECOVER_PCT', '85')),

        # Containers to monitor (comma-separated, or default list)
        'containers':         _parse_containers(_cfg(env, 'WATCHDOG_CONTAINERS')),

        # Peer node (optional)
        'peer_host':          _cfg(env, 'WATCHDOG_PEER_HOST'),
        'peer_health_url':    _cfg(env, 'WATCHDOG_PEER_HEALTH_URL'),
        'peer_ssh_user':      _cfg(env, 'WATCHDOG_PEER_SSH_USER', 'admin'),
        'peer_ssh_key':       _cfg(env, 'WATCHDOG_PEER_SSH_KEY', '/home/admin/.ssh/id_rsa'),
        'peer_fail_threshold': int(_cfg(env, 'WATCHDOG_PEER_FAIL_THRESHOLD', '3')),
        'peer_reboot':        _cfg(env, 'WATCHDOG_PEER_REBOOT_ENABLED', 'false').lower() == 'true',

        # Host filesystem root for disk-usage check.
        # When running in Docker, mount /:/hostfs:ro and set this to /hostfs.
        # Default '/' works for bare-metal / systemd installs.
        'disk_path':          _cfg(env, 'WATCHDOG_DISK_PATH', '/'),

        # Docker socket path (override for non-standard setups)
        'docker_socket':      _cfg(env, 'DOCKER_SOCKET', '/var/run/docker.sock'),

        # State file
        'state_file':         Path(_cfg(env, 'WATCHDOG_STATE_FILE',
                                        str(Path(__file__).parent / 'state.json'))),

        # Central API connectivity check (optional — skipped if URL not set)
        'central_url':        _cfg(env, 'CENTRAL_API_URL'),
        'central_fail_threshold': int(_cfg(env, 'WATCHDOG_CENTRAL_FAIL_THRESHOLD', '3')),
        'central_timeout':    int(_cfg(env, 'WATCHDOG_CENTRAL_TIMEOUT_SEC', '10')),

        # Syslog staleness check — alert if remote-syslog.log hasn't grown for this many seconds
        'syslog_log_path':    _cfg(env, 'WATCHDOG_SYSLOG_LOG_PATH', '/logs/remote-syslog.log'),
        'syslog_stale_sec':   int(_cfg(env, 'WATCHDOG_SYSLOG_STALE_SEC', '14400')),

        # HP5130 switch hardware health (optional — leave WATCHDOG_SWITCH_HOSTS blank to disable)
        'switch_hosts':          _cfg(env, 'WATCHDOG_SWITCH_HOSTS',
                                      _cfg(env, 'SWITCH_HOSTS', '')),
        'switch_user':           _cfg(env, 'WATCHDOG_SWITCH_USER',
                                      _cfg(env, 'SWITCH_USER', 'admin')),
        'switch_ssh_port':       int(_cfg(env, 'WATCHDOG_SWITCH_SSH_PORT',
                                          _cfg(env, 'SWITCH_SSH_PORT', '22'))),
        'switch_key_path':       _cfg(env, 'WATCHDOG_SWITCH_KEY_PATH', '/keys/id_rsa'),
        # Space-separated list of switch IPs that have an RPS fitted.
        # Only switches in this list will trigger an alert for Absent/Fault PSU.
        # Switches NOT in this list will still alert if ALL PSUs are unhealthy.
        'switch_rps_hosts':      _cfg(env, 'WATCHDOG_SWITCH_RPS_HOSTS', ''),
        # Path to the JSON file written by the portal when the RPS checkbox is toggled.
        # Takes precedence over WATCHDOG_SWITCH_RPS_HOSTS when the file exists.
        'switch_rps_file':       _cfg(env, 'WATCHDOG_SWITCH_RPS_FILE', '/data/switch_rps.json'),
        # Path to the JSON file written by Manage Admins listing watchdog email recipients.
        # Falls back to ADMIN_EMAIL when missing or empty.
        'recipients_file':       _cfg(env, 'WATCHDOG_RECIPIENTS_FILE', '/data/watchdog_recipients.json'),
    }
    return cfg


_DEFAULT_CONTAINERS = [
    'captive-portal-db',
    'captive-portal-redis',
    'captive-portal-web',
    'nat-parser',
    'dns-parser',
    'portal-tunnel',
    'freeradius',
    'pihole',
    'dnsmasq-hijack',
    'syslog-ng',
    'kea',
]


def _parse_containers(val: str) -> list:
    if val:
        return [c.strip() for c in val.split(',') if c.strip()]
    return list(_DEFAULT_CONTAINERS)


# ---------------------------------------------------------------------------
# Email via Microsoft Graph (pure stdlib + urllib, no msal dependency)
# ---------------------------------------------------------------------------

_graph_token_cache: dict = {'token': None, 'expires': 0}


def _get_graph_token(cfg: dict) -> str | None:
    now = time.time()
    if _graph_token_cache['token'] and _graph_token_cache['expires'] > now + 60:
        return _graph_token_cache['token']

    tid = cfg['graph_tenant_id']
    cid = cfg['graph_client_id']
    secret = cfg['graph_client_secret']
    if not all([tid, cid, secret]):
        log.warning('Graph API credentials not configured — emails disabled')
        return None

    url = f'https://login.microsoftonline.com/{tid}/oauth2/v2.0/token'
    data = urllib.parse.urlencode({
        'client_id': cid,
        'client_secret': secret,
        'scope': 'https://graph.microsoft.com/.default',
        'grant_type': 'client_credentials',
    }).encode()

    try:
        req = urllib.request.Request(url, data=data, method='POST')
        req.add_header('Content-Type', 'application/x-www-form-urlencoded')
        with urllib.request.urlopen(req, timeout=15) as resp:
            body = json.loads(resp.read())
        token = body.get('access_token')
        expires_in = int(body.get('expires_in', 3600))
        _graph_token_cache['token'] = token
        _graph_token_cache['expires'] = now + expires_in
        return token
    except Exception as exc:
        log.error('Failed to obtain Graph token: %s', exc)
        return None


def _resolve_recipients(cfg: dict) -> list:
    """Return deduplicated list of watchdog alert email addresses.

    Reads the portal-managed recipients JSON file when present and non-empty;
    otherwise falls back to cfg['admin_email'].
    """
    recipients = []
    seen = set()
    rec_file = cfg.get('recipients_file', '')
    if rec_file:
        try:
            with open(rec_file, 'r', encoding='utf-8') as fh:
                data = json.load(fh)
            raw_list = data.get('emails', []) if isinstance(data, dict) else data
            if isinstance(raw_list, list):
                for item in raw_list:
                    addr = str(item or '').strip()
                    if addr and addr.lower() not in seen:
                        seen.add(addr.lower())
                        recipients.append(addr)
        except FileNotFoundError:
            pass
        except Exception as exc:
            log.warning('Failed to read watchdog recipients file %s: %s', rec_file, exc)

    if not recipients:
        fallback = (cfg.get('admin_email') or '').strip()
        if fallback:
            for part in fallback.split(','):
                addr = part.strip()
                if addr and addr.lower() not in seen:
                    seen.add(addr.lower())
                    recipients.append(addr)

    return recipients


def send_email(cfg: dict, subject: str, html_body: str) -> bool:
    from_email = cfg['graph_from_email']
    recipients = _resolve_recipients(cfg)
    if not from_email or not recipients:
        log.warning('Email not configured (GRAPH_FROM_EMAIL or watchdog recipients missing)')
        return False

    token = _get_graph_token(cfg)
    if not token:
        return False

    payload = {
        'message': {
            'subject': subject,
            'body': {'contentType': 'HTML', 'content': html_body},
            'toRecipients': [{'emailAddress': {'address': addr}} for addr in recipients],
        },
        'saveToSentItems': 'true',
    }

    url = f'https://graph.microsoft.com/v1.0/users/{from_email}/sendMail'
    data = json.dumps(payload).encode()
    req = urllib.request.Request(url, data=data, method='POST')
    req.add_header('Authorization', f'Bearer {token}')
    req.add_header('Content-Type', 'application/json')

    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            if resp.status == 202:
                log.info('Email sent: %s → %s', subject, ', '.join(recipients))
                return True
            log.error('Graph sendMail returned %s', resp.status)
            return False
    except urllib.error.HTTPError as exc:
        body = exc.read().decode(errors='replace')
        log.error('Graph sendMail HTTP %s: %s', exc.code, body)
        # Token may have expired — clear cache so next call refreshes
        _graph_token_cache['token'] = None
        return False
    except Exception as exc:
        log.error('Graph sendMail failed: %s', exc)
        return False


def _hint(*lines: str) -> str:
    """Return an HTML suggestion block to append to an alert message."""
    inner = '<br>'.join(f'&nbsp;&nbsp;{l}' for l in lines)
    return f'<br><small style="color:#555">&#8627; {inner}</small>'


def _parse_switch_temps(env_output: str) -> list:
    """Parse 'display environment' output from an HP5130 switch.

    Returns a list of (sensor_label: str, temp_val: int, warn_val: int) tuples.

    Handles two common HP5130 firmware output formats:

    Format A — slot column on every data line:
        Slot  Sensor          Temperature  Lower-limit  Warning  Alarm  Shutdown
        1     hotspot 1            56           0          98      108    NA
        1     Board                35           0          85       95    NA

    Format B — slot on a header line, sensor-name-only data lines:
        Slot 1:
         Sensor          Temperature  Lower-limit  Warning  Alarm  Shutdown
         hotspot 1            56           0          98      108    NA

    Also tolerates firmware variants that use column names like
    Current-Temp, Upper-Warning, etc., and degree-symbol suffixes (56°C).
    """
    import re as _re

    lines = env_output.splitlines()

    # --- Locate the column-header line ---
    header_idx = temp_col = warn_col = -1
    for i, line in enumerate(lines):
        ll = line.lower()
        # Must contain a temperature-related AND a warning/limit-related keyword
        has_temp = any(k in ll for k in ('temperature', 'current-temp', '-temp', 'temp'))
        has_warn = any(k in ll for k in ('warning', 'warn', 'upper-limit', 'alarm'))
        if has_temp and has_warn:
            # Find character position of the temperature column
            for kw in ('temperature', 'current-temp', 'temp'):
                idx = ll.find(kw)
                if idx >= 0:
                    temp_col = idx
                    break
            # Find character position of the warning column
            # Choose the FIRST warning-related keyword that appears AFTER temp_col
            for kw in ('upper-warning', 'warning', 'warn'):
                idx = ll.find(kw)
                if idx > temp_col:
                    warn_col = idx
                    break
            if temp_col >= 0 and warn_col >= 0:
                header_idx = i
                break

    results = []

    if header_idx >= 0:
        current_slot = ''
        for line in lines[header_idx + 1:]:
            stripped = line.strip()
            if not stripped or stripped.startswith('-'):
                continue
            # Detect a "Slot N:" line (Format B slot-header)
            slot_m = _re.match(r'[Ss]lot\s+(\d+)\s*:', stripped)
            if slot_m:
                current_slot = slot_m.group(1)
                continue
            # Skip lines that look like sub-headers (contain alphabetic column names)
            # A data line must have a numeric value extractable at temp_col
            try:
                t_raw = line[temp_col:temp_col + 15].split()[0]
                w_raw = line[warn_col:warn_col + 15].split()[0]
                # Strip non-numeric characters (°C suffix, etc.)
                temp_val = int(_re.sub(r'[^\d-]', '', t_raw))
                warn_val = int(_re.sub(r'[^\d-]', '', w_raw))
            except (ValueError, IndexError):
                continue
            # Extract sensor name from everything left of temp_col
            sensor_part = line[:temp_col].strip()
            # If it starts with a slot digit (Format A), strip it
            sensor_part = _re.sub(r'^\d+\s+', '', sensor_part).strip()
            if not sensor_part:
                sensor_part = f'slot {current_slot}' if current_slot else 'sensor'
            elif current_slot:
                sensor_part = f'slot {current_slot} {sensor_part}'
            results.append((sensor_part, temp_val, warn_val))
    else:
        # Last-resort: keyword detection — signal WARNING for anything that looks alarming
        for line in lines:
            ll = line.lower()
            if any(k in ll for k in ('abnormal', 'critical', 'overtemperature')):
                # Return a sentinel that will always trigger the warning path
                results.append((line.strip(), 9999, 0))

    return results


def _switch_stats_html(cfg: dict) -> str:
    """Return an HTML block with current fan, PSU, and temperature status for
    every switch in SWITCH_HOSTS.  Returns '' if SSH key is absent or no
    hosts are configured.  Intended to be appended to every alert email so
    the admin always has the switch health snapshot in context.
    """
    import re as _re

    hosts_raw = cfg.get('switch_hosts', '')
    if not hosts_raw:
        return ''
    hosts = [h.strip() for h in hosts_raw.split() if h.strip()]
    if not hosts:
        return ''

    key = cfg.get('switch_key_path', '')
    if not key or not os.path.exists(key):
        return ''

    rps_hosts = set(cfg.get('switch_rps_hosts', '').split())
    rps_file = cfg.get('switch_rps_file', '')
    if rps_file:
        try:
            with open(rps_file) as _f:
                rps_json = json.loads(_f.read())
            rps_hosts = {h for h, v in rps_json.items() if v}
        except FileNotFoundError:
            pass
        except Exception:
            pass

    switch_blocks: list[str] = []

    for host in hosts:
        rows: list[str] = []

        # --- Power ---
        power_out = _ssh_switch(host, 'display power', cfg, timeout=15)
        if power_out:
            psu_data_lines = [
                l.strip() for l in power_out.splitlines()
                if _re.match(r'\d+\s+(Normal|Fault|Absent)', l.strip(), _re.IGNORECASE)
            ]
            any_normal = any('normal' in l.lower() for l in psu_data_lines)
            for line in psu_data_lines:
                low = line.lower()
                if 'absent' in low and host not in rps_hosts and any_normal:
                    # empty RPS bay on a switch without RPS — skip silently
                    continue
                if 'normal' in low:
                    colour = '#2a7a2a'
                    label = 'Normal'
                elif 'fault' in low:
                    colour = '#b00'
                    label = 'FAULT'
                elif 'absent' in low:
                    colour = '#b00' if (host in rps_hosts or not any_normal) else '#888'
                    label = 'Absent'
                else:
                    colour = '#555'
                    label = line
                # Extract slot number from start of line
                slot_m = _re.match(r'(\d+)', line)
                slot = slot_m.group(1) if slot_m else '?'
                rows.append(
                    f'<tr><td style="padding:1px 6px;color:#555">PSU {slot}</td>'
                    f'<td style="padding:1px 6px;color:{colour};font-weight:bold">{label}</td></tr>'
                )

        # --- Fans ---
        # HP5130 format spans two lines:
        #   Fan 1:
        #   State    : Normal
        fan_out = _ssh_switch(host, 'display fan', cfg, timeout=15)
        if fan_out:
            current_fan_id: str | None = None
            for line in fan_out.splitlines():
                low = line.lower()
                fan_hdr = _re.match(r'\s*fan\s+(\d+)', line, _re.IGNORECASE)
                if fan_hdr:
                    current_fan_id = fan_hdr.group(1)
                    continue
                state_m = _re.match(r'\s*state\s*:\s*(\S+)', line, _re.IGNORECASE)
                if state_m and current_fan_id is not None:
                    state_word = state_m.group(1).lower()
                    if state_word in ('normal', 'running'):
                        colour, label = '#2a7a2a', 'Normal'
                    elif state_word == 'fault':
                        colour, label = '#b00', 'FAULT'
                    elif state_word == 'absent':
                        colour, label = '#888', 'Absent'
                    else:
                        colour, label = '#555', state_m.group(1)
                    rows.append(
                        f'<tr><td style="padding:1px 6px;color:#555">Fan {current_fan_id}</td>'
                        f'<td style="padding:1px 6px;color:{colour};font-weight:bold">{label}</td></tr>'
                    )
                    current_fan_id = None

        # --- Temperature ---
        env_out = _ssh_switch(host, 'display environment', cfg, timeout=15)
        if env_out:
            for sensor, temp_val, warn_val in _parse_switch_temps(env_out):
                if temp_val >= warn_val:
                    colour = '#b00'
                    status = f'{temp_val}°C — <strong>WARNING</strong> (threshold {warn_val}°C)'
                else:
                    colour = '#2a7a2a'
                    status = f'{temp_val}°C (warn {warn_val}°C) — Normal'
                rows.append(
                    f'<tr><td style="padding:1px 6px;color:#555">Temp: {sensor}</td>'
                    f'<td style="padding:1px 6px;color:{colour}">{status}</td></tr>'
                )

        if power_out is None and fan_out is None and env_out is None:
            switch_blocks.append(
                f'<li><strong>{host}</strong>: unreachable via SSH — no hardware data available</li>'
            )
            continue

        if not rows:
            switch_blocks.append(f'<li><strong>{host}</strong>: no sensor data returned</li>')
            continue

        table = (
            f'<strong>{host}</strong>'
            f'<table style="font-size:0.88em;border-collapse:collapse;margin:2px 0 6px 8px">'
            + ''.join(rows)
            + '</table>'
        )
        switch_blocks.append(f'<li style="margin-bottom:4px">{table}</li>')

    if not switch_blocks:
        return ''

    return (
        '<hr style="margin-top:12px">'
        '<p style="color:#555;font-size:0.9em;margin-bottom:4px">'
        '<strong>HP5130 switch hardware at time of alert:</strong></p>'
        '<ul style="font-size:0.9em;margin-top:0;list-style:none;padding-left:0">'
        + ''.join(switch_blocks)
        + '</ul>'
    )


def _system_stats_html(cfg: dict) -> str:
    """HTML block with current memory, disk, and switch hardware — included in every alert."""
    lines = []

    # Memory (reads /proc/meminfo — works on host-networked containers)
    mem = _read_meminfo()
    if mem:
        total = mem.get('MemTotal', 0)
        available = mem.get('MemAvailable', 0)
        if total:
            used_pct = (total - available) * 100 // total
            used_mb = (total - available) // 1024
            total_mb = total // 1024
            bar = '&#9608;' * (used_pct // 10) + '&#9617;' * (10 - used_pct // 10)
            lines.append(f'Memory: <strong>{used_pct}%</strong> used '
                         f'({used_mb} MB / {total_mb} MB) {bar}')

    # Disk (uses WATCHDOG_DISK_PATH — /hostfs in Docker, / bare-metal)
    disk_path = cfg.get('disk_path', '/')
    try:
        usage = shutil.disk_usage(disk_path)
        used_pct = usage.used * 100 // usage.total
        free_gb = usage.free / (1024 ** 3)
        total_gb = usage.total / (1024 ** 3)
        bar = '&#9608;' * (used_pct // 10) + '&#9617;' * (10 - used_pct // 10)
        lines.append(f'Disk: <strong>{used_pct}%</strong> used '
                     f'({total_gb - free_gb:.1f} GB / {total_gb:.1f} GB, '
                     f'{free_gb:.1f} GB free) {bar}')
    except Exception:
        pass

    if not lines:
        stats_block = ''
    else:
        items = ''.join(f'<li>{l}</li>' for l in lines)
        stats_block = (
            '<hr style="margin-top:16px">'
            '<p style="color:#555;font-size:0.9em;margin-bottom:4px">'
            '<strong>System stats at time of alert:</strong></p>'
            f'<ul style="font-size:0.9em;margin-top:0">{items}</ul>'
            '<p style="color:#888;font-size:0.82em">'
            'High memory? Run on Pi: <code>free -h &amp;&amp; ps aux --sort=-%mem | head -15</code><br>'
            'High disk? Run on Pi: <code>df -h /</code> &nbsp;&middot;&nbsp; '
            '<code>docker system prune -f</code> &nbsp;&middot;&nbsp; '
            '<code>du -sh /var/lib/docker/* 2&gt;/dev/null | sort -h</code>'
            '</p>'
        )

    switch_block = _switch_stats_html(cfg)
    return stats_block + switch_block


def _alert_email(cfg: dict, subject: str, lines: list[str]) -> None:
    site = cfg['site_name']
    full_subject = f'[{site}] {subject}'
    ts = datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')
    stats_html = _system_stats_html(cfg)
    html = (
        '<html><body>'
        f'<p><strong>{ts}</strong></p>'
        '<ul>' + ''.join(f'<li style="margin-bottom:6px">{l}</li>' for l in lines) + '</ul>'
        + stats_html +
        '<hr><p style="color:#888;font-size:0.85em">bf-network watchdog</p>'
        '</body></html>'
    )
    send_email(cfg, full_subject, html)


# ---------------------------------------------------------------------------
# State persistence
# ---------------------------------------------------------------------------

def _load_state(path: Path) -> dict:
    try:
        return json.loads(path.read_text())
    except Exception:
        return {}


def _save_state(path: Path, state: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix('.tmp')
    tmp.write_text(json.dumps(state, indent=2))
    tmp.replace(path)


def _container_state(state: dict, name: str) -> dict:
    return state.setdefault('containers', {}).setdefault(name, {
        'restart_count': 0,
        'alerting': False,
    })


def _check_state(state: dict, key: str) -> dict:
    return state.setdefault(key, {'alerting': False, 'consecutive_failures': 0})


# ---------------------------------------------------------------------------
# Docker container checks
# ---------------------------------------------------------------------------

class _UnixHTTPConnection(http.client.HTTPConnection):
    """HTTPConnection that connects to a Unix domain socket."""
    def __init__(self, socket_path: str) -> None:
        super().__init__('localhost')
        self._socket_path = socket_path

    def connect(self) -> None:
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.connect(self._socket_path)


def inspect_container(name: str, docker_socket: str) -> dict | None:
    """
    Return container State (status, restart_count, exit_code) or None if the
    container does not exist.

    Prefers the Docker Engine Unix-socket API (works inside Docker without a
    docker CLI binary).  Falls back to `docker inspect` subprocess when the
    socket is not available (bare-metal / dev environments).
    """
    if os.path.exists(docker_socket):
        return _inspect_via_socket(name, docker_socket)
    return _inspect_via_subprocess(name)


def _inspect_via_socket(name: str, socket_path: str) -> dict | None:
    try:
        conn = _UnixHTTPConnection(socket_path)
        conn.request('GET', f'/containers/{urllib.parse.quote(name, safe="")}/json')
        resp = conn.getresponse()
        if resp.status == 404:
            return None
        body = json.loads(resp.read())
        return {
            'status': body['State']['Status'],
            'restart_count': body['RestartCount'],
            'exit_code': body['State']['ExitCode'],
        }
    except Exception as exc:
        log.warning('Docker socket inspect %s failed: %s', name, exc)
        return None


def _inspect_via_subprocess(name: str) -> dict | None:
    fmt = '{{.State.Status}}|{{.RestartCount}}|{{.State.ExitCode}}'
    try:
        result = subprocess.run(
            ['docker', 'inspect', '--format', fmt, name],
            capture_output=True, text=True, timeout=10,
        )
        if result.returncode != 0:
            return None
        parts = result.stdout.strip().split('|')
        if len(parts) != 3:
            return None
        return {
            'status': parts[0],
            'restart_count': int(parts[1]),
            'exit_code': int(parts[2]),
        }
    except Exception as exc:
        log.warning('docker inspect subprocess %s failed: %s', name, exc)
        return None


def check_containers(cfg: dict, state: dict) -> list[str]:
    """Check all configured containers. Returns list of alert messages."""
    alerts = []
    docker_socket = cfg['docker_socket']
    for name in cfg['containers']:
        info = inspect_container(name, docker_socket)
        cs = _container_state(state, name)

        if info is None:
            # Container not found at all
            if not cs.get('alerting'):
                cs['alerting'] = True
                msg = (
                    f'Container <strong>{name}</strong> not found '
                    f'(may not exist yet or Docker is down)'
                    + _hint(f'Check Docker is running: <code>docker ps</code>',
                            f'Start the stack: <code>docker compose up -d</code>')
                )
                log.warning('Container %s not found', name)
                alerts.append(msg)
            continue

        status = info['status']
        restart_count = info['restart_count']
        prev_restart = cs.get('restart_count', restart_count)

        # Alert if container is not running
        if status != 'running':
            if not cs.get('alerting'):
                cs['alerting'] = True
                msg = (
                    f'Container <strong>{name}</strong> is <strong>{status}</strong> '
                    f'(exit code {info["exit_code"]})'
                    + _hint(
                        f'View logs: <code>docker logs {name} --tail 50</code>',
                        f'Restart: <code>docker compose up -d</code>',
                    )
                )
                log.warning('Container %s is %s (exit %s)', name, status, info['exit_code'])
                alerts.append(msg)
        else:
            # Running — check for unexpected restarts since last poll
            if restart_count > prev_restart:
                restarts = restart_count - prev_restart
                msg = (
                    f'Container <strong>{name}</strong> restarted '
                    f'{"once" if restarts == 1 else f"{restarts} times"} '
                    f'(total restarts: {restart_count})'
                    + _hint(
                        f'View recent logs: <code>docker logs {name} --tail 50</code>',
                        'Repeated restarts may indicate a crash loop — check for errors in the logs',
                    )
                )
                log.warning('Container %s restarted (%d times)', name, restarts)
                alerts.append(msg)
                # Keep alerting=True so we don't send a "recovered" email for restarts
                cs['alerting'] = True
            elif cs.get('alerting'):
                # Container was down but is now running and hasn't restarted again
                cs['alerting'] = False
                msg = f'Container <strong>{name}</strong> has recovered (now running)'
                log.info(msg)
                alerts.append(f'RECOVERED: {msg}')

        cs['restart_count'] = restart_count

    return alerts


# ---------------------------------------------------------------------------
# Health endpoint check
# ---------------------------------------------------------------------------

def check_health(cfg: dict, state: dict) -> list[str]:
    """Poll the captive-portal /health endpoint."""
    if not cfg.get('health_enabled', True):
        return []
    url = cfg['health_url']
    timeout = cfg['health_timeout']
    threshold = cfg['health_fail_threshold']
    hs = _check_state(state, 'health')
    hs['last_dns_lookup_age_sec'] = None
    alerts = []

    ok = False
    detail = ''
    suggestion_lines = []
    try:
        req = urllib.request.Request(url)
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = json.loads(resp.read())
            dns_age = body.get('last_dns_lookup_age_sec')
            if isinstance(dns_age, (int, float)) and not isinstance(dns_age, bool):
                hs['last_dns_lookup_age_sec'] = float(dns_age)
            ok = (resp.status == 200 and body.get('status') == 'healthy')
            if not ok:
                # Server responded but reports unhealthy — extract specifics
                parts = []
                db_s = body.get('db', '')
                if db_s and db_s != 'ok':
                    parts.append(f'database error: {db_s}')
                    suggestion_lines = [
                        'Check DB container: <code>docker logs captive-portal-db --tail 50</code>',
                        'Restart DB if needed: <code>docker compose up -d db</code>',
                    ]
                threads = body.get('threads', {})
                dead = [t for t, s in threads.items() if s == 'dead']
                if dead:
                    parts.append(f'dead background thread(s): {", ".join(dead)}')
                    suggestion_lines = [
                        'Restart the captive portal: <code>docker compose up -d web</code>',
                        'Check for errors: <code>docker logs captive-portal-web --tail 100</code>',
                        'If it recurs the thread is crash-looping — check logs carefully',
                    ]
                detail = '; '.join(parts) or 'status reported unhealthy'
    except urllib.error.HTTPError as exc:
        # Server is reachable and returned HTTP 500 — try to parse the health body
        try:
            body = json.loads(exc.read())
            parts = []
            db_s = body.get('db', '')
            if db_s and db_s != 'ok':
                parts.append(f'database error: {db_s}')
                suggestion_lines = [
                    'Check DB container: <code>docker logs captive-portal-db --tail 50</code>',
                    'Restart DB if needed: <code>docker compose up -d db</code>',
                ]
            threads = body.get('threads', {})
            dead = [t for t, s in threads.items() if s == 'dead']
            if dead:
                parts.append(f'dead background thread(s): {", ".join(dead)}')
                suggestion_lines = [
                    'Restart the captive portal: <code>docker compose up -d web</code>',
                    'Check for errors: <code>docker logs captive-portal-web --tail 100</code>',
                    'If it recurs the thread is crash-looping — check logs carefully',
                ]
            detail = '; '.join(parts) or f'HTTP {exc.code}'
        except Exception:
            detail = f'HTTP {exc.code} ({exc.reason})'
            suggestion_lines = [
                'Check container logs: <code>docker logs captive-portal-web --tail 100</code>',
                'Restart if needed: <code>docker compose up -d web</code>',
            ]
    except urllib.error.URLError as exc:
        # Genuine connection failure — server not reachable at all
        detail = f'captive portal unreachable ({exc.reason})'
        suggestion_lines = [
            'Check it is running: <code>docker ps | grep web</code>',
            'Restart: <code>docker compose up -d web</code>',
            'View startup errors: <code>docker logs captive-portal-web --tail 100</code>',
        ]
    except Exception as exc:
        detail = str(exc)
        suggestion_lines = ['Restart captive portal: <code>docker compose up -d web</code>']

    if not ok:
        hs['consecutive_failures'] = hs.get('consecutive_failures', 0) + 1
        cf = hs['consecutive_failures']
        log.warning('Health check failed (%d/%d): %s', cf, threshold, detail)
        if cf >= threshold and not hs.get('alerting'):
            hs['alerting'] = True
            msg = (
                f'Captive portal health check failed {cf} times in a row: <strong>{detail}</strong>'
                + (_hint(*suggestion_lines) if suggestion_lines else '')
            )
            alerts.append(msg)
    else:
        if hs.get('alerting'):
            hs['alerting'] = False
            hs['consecutive_failures'] = 0
            msg = 'Health endpoint has recovered'
            log.info(msg)
            alerts.append(f'RECOVERED: {msg}')
        else:
            hs['consecutive_failures'] = 0

    return alerts


# ---------------------------------------------------------------------------
# Disk check
# ---------------------------------------------------------------------------

def check_disk(cfg: dict, state: dict) -> list[str]:
    ds = _check_state(state, 'disk')
    alerts = []
    disk_path = cfg.get('disk_path', '/')
    try:
        usage = shutil.disk_usage(disk_path)
        used_pct = usage.used * 100 // usage.total
        threshold = cfg['disk_threshold_pct']
        recover = cfg['disk_recover_pct']
        free_gb = usage.free / (1024 ** 3)

        if used_pct >= threshold:
            if not ds.get('alerting'):
                ds['alerting'] = True
                msg = (
                    f'Disk usage is <strong>{used_pct}%</strong> '
                    f'(only {free_gb:.1f} GB free) — threshold {threshold}%'
                    + _hint(
                        'Check usage: <code>df -h /</code>',
                        'Find large directories: <code>du -sh /var/lib/docker/* 2&gt;/dev/null | sort -h</code>',
                        'Reclaim Docker space: <code>docker system prune -f</code>',
                        'Check logs directory: <code>du -sh ~/bf-network/*/logs</code>',
                    )
                )
                log.warning('Disk usage %d%% (free %.1f GB)', used_pct, free_gb)
                alerts.append(msg)
        elif ds.get('alerting') and used_pct <= recover:
            ds['alerting'] = False
            msg = f'Disk usage recovered to {used_pct}% ({free_gb:.1f} GB free)'
            log.info(msg)
            alerts.append(f'RECOVERED: {msg}')
    except Exception as exc:
        log.warning('Disk check failed: %s', exc)
    return alerts


# ---------------------------------------------------------------------------
# Memory check
# ---------------------------------------------------------------------------

def _read_meminfo() -> dict:
    info = {}
    try:
        with open('/proc/meminfo') as fh:
            for line in fh:
                parts = line.split()
                if len(parts) >= 2:
                    info[parts[0].rstrip(':')] = int(parts[1])  # kB
    except Exception:
        pass
    return info


def check_memory(cfg: dict, state: dict) -> list[str]:
    ms = _check_state(state, 'memory')
    alerts = []
    mem = _read_meminfo()
    if not mem:
        return alerts

    total = mem.get('MemTotal', 0)
    available = mem.get('MemAvailable', 0)
    if total == 0:
        return alerts

    used_pct = (total - available) * 100 // total
    threshold = cfg['mem_threshold_pct']
    recover = cfg['mem_recover_pct']
    avail_mb = available // 1024

    if used_pct >= threshold:
        if not ms.get('alerting'):
            ms['alerting'] = True
            msg = (
                f'Memory usage is <strong>{used_pct}%</strong> '
                f'(only {avail_mb} MB available) — threshold {threshold}%'
                + _hint(
                    'Identify top consumers: <code>ps aux --sort=-%mem | head -15</code>',
                    'Check overall usage: <code>free -h</code>',
                    'Restart all containers: <code>docker compose restart</code>',
                    'If persistent after restart, a process may have a memory leak',
                )
            )
            log.warning('Memory usage %d%% (%d MB available)', used_pct, avail_mb)
            alerts.append(msg)
    elif ms.get('alerting') and used_pct <= recover:
        ms['alerting'] = False
        msg = f'Memory usage recovered to {used_pct}% ({avail_mb} MB available)'
        log.info(msg)
        alerts.append(f'RECOVERED: {msg}')

    return alerts


# ---------------------------------------------------------------------------
# Peer node check (optional)
# ---------------------------------------------------------------------------

def check_peer(cfg: dict, state: dict) -> list[str]:
    peer_host = cfg['peer_host']
    peer_url = cfg['peer_health_url']
    if not peer_host and not peer_url:
        return []

    threshold = cfg['peer_fail_threshold']
    ps = _check_state(state, 'peer')
    alerts = []

    ok = False
    detail = ''

    # Try the health URL if configured, otherwise just ping
    if peer_url:
        try:
            req = urllib.request.Request(peer_url)
            with urllib.request.urlopen(req, timeout=10) as resp:
                body = json.loads(resp.read())
                ok = (resp.status == 200 and body.get('status') == 'healthy')
                if not ok:
                    detail = f'status={body.get("status", "unknown")}'
        except Exception as exc:
            detail = str(exc)
    elif peer_host:
        result = subprocess.run(
            ['ping', '-c', '2', '-W', '3', peer_host],
            capture_output=True, timeout=10,
        )
        ok = (result.returncode == 0)
        if not ok:
            detail = 'no ping response'

    if not ok:
        ps['consecutive_failures'] = ps.get('consecutive_failures', 0) + 1
        cf = ps['consecutive_failures']
        log.warning('Peer check failed (%d/%d): %s', cf, threshold, detail)
        if cf >= threshold and not ps.get('alerting'):
            ps['alerting'] = True
            host_label = peer_url or peer_host
            alerts.append(
                f'Peer node <strong>{host_label}</strong> is unreachable '
                f'after {cf} checks: {detail}'
            )
            # Optionally reboot the peer via SSH
            if cfg['peer_reboot'] and cfg['peer_host']:
                _try_peer_reboot(cfg)
    else:
        if ps.get('alerting'):
            ps['alerting'] = False
            ps['consecutive_failures'] = 0
            host_label = peer_url or peer_host
            alerts.append(f'RECOVERED: Peer node <strong>{host_label}</strong> is reachable again')
        else:
            ps['consecutive_failures'] = 0

    return alerts


def _try_peer_reboot(cfg: dict) -> None:
    host = cfg['peer_host']
    user = cfg['peer_ssh_user']
    key = cfg['peer_ssh_key']
    log.warning('Attempting SSH reboot of peer %s@%s', user, host)
    try:
        subprocess.run(
            ['ssh', '-i', key,
             '-o', f"StrictHostKeyChecking={os.getenv('SWITCH_SSH_HOSTKEY_POLICY', 'accept-new')}",
             '-o', f"UserKnownHostsFile={os.getenv('SWITCH_SSH_KNOWN_HOSTS', '/dev/null')}",
             '-o', 'ConnectTimeout=10', f'{user}@{host}',
             'sudo reboot'],
            capture_output=True, timeout=20,
        )
        log.info('SSH reboot command sent to %s', host)
    except Exception as exc:
        log.error('SSH reboot of %s failed: %s', host, exc)


# ---------------------------------------------------------------------------
# Central API connectivity check
# ---------------------------------------------------------------------------

def check_central(cfg: dict, state: dict) -> list[str]:
    """Check that the local Pi can reach bf-central's /health endpoint."""
    base_url = cfg['central_url'].rstrip('/')
    if not base_url:
        return []

    timeout = cfg['central_timeout']
    threshold = cfg['central_fail_threshold']
    cs = _check_state(state, 'central')
    alerts = []

    ok = False
    detail = ''
    url = f'{base_url}/health'
    try:
        req = urllib.request.Request(url)
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = json.loads(resp.read())
            ok = (resp.status == 200 and body.get('status') == 'ok')
            if not ok:
                detail = f'unexpected response: {body}'
    except urllib.error.HTTPError as exc:
        detail = f'HTTP {exc.code} ({exc.reason})'
    except urllib.error.URLError as exc:
        detail = f'unreachable ({exc.reason})'
    except Exception as exc:
        detail = str(exc)

    if not ok:
        cs['consecutive_failures'] = cs.get('consecutive_failures', 0) + 1
        cf = cs['consecutive_failures']
        log.warning('Central check failed (%d/%d): %s', cf, threshold, detail)
        if cf >= threshold and not cs.get('alerting'):
            cs['alerting'] = True
            alerts.append(
                f'Cannot reach bf-central (<code>{base_url}</code>) '
                f'after {cf} consecutive checks: <strong>{detail}</strong>'
                + _hint(
                    'Check internet/tunnel: <code>curl -s ' + base_url + '/health</code>',
                    'Check the SSH tunnel container: <code>docker logs portal-tunnel --tail 50</code>',
                    'Central sync events are queuing up locally and will replay once restored',
                )
            )
    else:
        if cs.get('alerting'):
            cs['alerting'] = False
            cs['consecutive_failures'] = 0
            alerts.append(f'RECOVERED: Connection to bf-central (<code>{base_url}</code>) restored')
        else:
            cs['consecutive_failures'] = 0

    return alerts


# ---------------------------------------------------------------------------
# Syslog staleness check
# ---------------------------------------------------------------------------

def check_syslog_stale(cfg: dict, state: dict) -> list[str]:
    """Alert if the remote syslog file hasn't been written to recently while DNS is active.

    This catches the case where the NAT logger on the UDM has stopped
    sending data (e.g. wrong SYSLOG_SERVER IP, process died, UDM reboot)
    without requiring the nat-parser container itself to be down.
    When DNS lookups have also ceased for at least ``stale_sec`` (idle network),
    the alert is suppressed to avoid false positives.
    """
    log_path = cfg['syslog_log_path']
    stale_sec = cfg['syslog_stale_sec']
    if not log_path:
        return []

    ss = _check_state(state, 'syslog_stale')
    dns_age = state.get('health', {}).get('last_dns_lookup_age_sec')
    alerts = []

    try:
        mtime = os.path.getmtime(log_path)
        age = time.time() - mtime
        if age > stale_sec:
            dns_active = (
                isinstance(dns_age, (int, float))
                and not isinstance(dns_age, bool)
                and dns_age < stale_sec
            )
            if not dns_active:
                log.info(
                    'Syslog stale (%ds) but DNS lookups are also quiet (dns_age=%s) — suppressing alert',
                    int(age),
                    f'{int(dns_age)}s' if isinstance(dns_age, (int, float)) else 'unknown',
                )
            elif not ss.get('alerting'):
                ss['alerting'] = True
                minutes = int(age // 60)
                dns_minutes = int(dns_age // 60)
                dns_ago = f'{dns_minutes} minute(s) ago' if dns_minutes > 0 else 'less than a minute ago'
                alerts.append(
                    f'Remote syslog file <code>{log_path}</code> has not been updated '
                    f'for <strong>{minutes} minutes</strong> while DNS lookups are still being recorded '
                    f'(last DNS lookup {dns_ago}) — '
                    f'the NAT logger on the UDM may have stopped.'
                    + _hint(
                        'Check NAT logger: <code>ssh root@192.168.1.1 pgrep -af nat_logger</code>',
                        'Reinstall: <code>docker restart nat-parser</code> (auto-reinstalls if down)',
                    )
                )
                log.warning(
                    'Syslog stale: %s not updated for %ds (last DNS lookup %ds ago)',
                    log_path, int(age), int(dns_age),
                )
        else:
            if ss.get('alerting'):
                ss['alerting'] = False
                alerts.append(
                    f'RECOVERED: Remote syslog file <code>{log_path}</code> is receiving data again'
                )
            ss['consecutive_failures'] = 0
    except FileNotFoundError:
        if not ss.get('alerting'):
            ss['alerting'] = True
            alerts.append(
                f'Remote syslog file <code>{log_path}</code> not found — '
                f'syslog-ng may not be running or the volume is not mounted.'
                + _hint('Check: <code>docker logs syslog-ng</code>')
            )
            log.warning('Syslog file not found: %s', log_path)
    except Exception as exc:
        log.warning('Syslog stale check failed: %s', exc)

    return alerts


# ---------------------------------------------------------------------------
# HP5130 switch reachability check
# ---------------------------------------------------------------------------

def check_switch_reachability(cfg: dict, state: dict) -> list[str]:
    """Alert when a switch becomes unreachable (TCP port 22) and recover when it comes back.

    Uses a plain TCP connect so it works even if the SSH key is absent.
    The fail threshold mirrors WATCHDOG_PEER_FAIL_THRESHOLD so brief blips
    (e.g. spanning-tree reconvergence) don't generate spurious alerts.
    """
    hosts_raw = cfg.get('switch_hosts', '')
    if not hosts_raw:
        return []
    hosts = [h.strip() for h in hosts_raw.split() if h.strip()]
    if not hosts:
        return []

    ssh_port = cfg.get('switch_ssh_port', 22)
    fail_threshold = int(cfg.get('switch_fail_threshold',
                                  cfg.get('peer_fail_threshold', 3)))
    alerts: list[str] = []

    for host in hosts:
        ss = _check_state(state, f'switch_reachable_{host}')
        reachable = False
        try:
            with socket.create_connection((host, ssh_port), timeout=5):
                reachable = True
        except OSError:
            pass

        if not reachable:
            ss['consecutive_failures'] = ss.get('consecutive_failures', 0) + 1
            if ss['consecutive_failures'] >= fail_threshold and not ss.get('alerting'):
                ss['alerting'] = True
                alerts.append(
                    f'Switch <strong>{host}</strong> is <strong>unreachable</strong> '
                    f'(TCP port {ssh_port} not responding) — '
                    f'check the ethernet cable and power.'
                    + _hint(
                        f'Ping: <code>ping -c 4 {host}</code>',
                        f'SSH:  <code>ssh -i /keys/id_rsa {cfg.get("switch_user", "admin")}@{host}</code>',
                    )
                )
                log.warning('Switch unreachable: %s (consecutive failures: %d)',
                            host, ss['consecutive_failures'])
        else:
            if ss.get('alerting'):
                ss['alerting'] = False
                alerts.append(
                    f'RECOVERED: Switch <strong>{host}</strong> is reachable again'
                )
                log.info('Switch reachability recovered: %s', host)
            ss['consecutive_failures'] = 0

    return alerts


# ---------------------------------------------------------------------------
# HP5130 switch hardware health checks
# ---------------------------------------------------------------------------

def _ssh_switch(host: str, command: str, cfg: dict, timeout: int = 30) -> str | None:
    """Run a single show command on an HP5130 via SSH.

    Uses the same RSA legacy negotiation options as the captive-portal helper
    so that old switch host-keys work.  Returns stdout or None on failure.
    """
    user = cfg.get('switch_user', 'admin')
    port = str(cfg.get('switch_ssh_port', 22))
    key  = cfg.get('switch_key_path', '')
    if not key:
        return None
    ssh_args = [
        'ssh', '-tt',
        '-i', key,
        '-p', port,
        '-o', 'HostKeyAlgorithms=+ssh-rsa',
        '-o', 'PubkeyAcceptedAlgorithms=+ssh-rsa',
        # Pin the switch host key in the shared known_hosts (see compose).
        '-o', f"StrictHostKeyChecking={os.getenv('SWITCH_SSH_HOSTKEY_POLICY', 'accept-new')}",
        '-o', f"UserKnownHostsFile={os.getenv('SWITCH_SSH_KNOWN_HOSTS', '/dev/null')}",
        '-o', 'ConnectTimeout=10',
        '-o', 'ServerAliveInterval=5',
        '-o', 'ServerAliveCountMax=3',
        f'{user}@{host}',
    ]
    try:
        result = subprocess.run(
            ssh_args,
            input=f'{command}\nquit\n',
            capture_output=True, text=True,
            timeout=timeout,
        )
        return result.stdout if result.stdout.strip() else None
    except Exception as exc:
        log.warning('Switch SSH %s failed: %s', host, exc)
        return None


def check_switch_health(cfg: dict, state: dict) -> list[str]:
    """Alert on HP5130 PSU faults, fan faults, and overtemperature readings.

    Checks each switch in WATCHDOG_SWITCH_HOSTS by running:
        display power, display fan, display environment

    Alerts once per host; sends a recovery message when the issue clears.
    Skipped entirely when WATCHDOG_SWITCH_HOSTS is empty or the SSH key is absent.
    """
    import re as _re

    hosts_raw = cfg.get('switch_hosts', '')
    if not hosts_raw:
        return []
    hosts = [h.strip() for h in hosts_raw.split() if h.strip()]
    if not hosts:
        return []

    key = cfg.get('switch_key_path', '')
    if not key or not os.path.exists(key):
        log.debug('Switch key %s not found — skipping switch health check', key)
        return []

    rps_hosts = set(cfg.get('switch_rps_hosts', '').split())
    # Prefer the JSON file written by the portal checkbox (overrides env var)
    rps_file = cfg.get('switch_rps_file', '')
    if rps_file:
        try:
            with open(rps_file) as f:
                rps_json = json.loads(f.read())
            rps_hosts = {h for h, v in rps_json.items() if v}
        except FileNotFoundError:
            pass  # file not created yet — fall back to env var
        except Exception as exc:
            log.warning('Failed to read RPS settings file %s: %s', rps_file, exc)
    alerts: list[str] = []

    for host in hosts:
        ss = _check_state(state, f'switch_health_{host}')
        problems: list[str] = []

        # Power supply
        power_out = _ssh_switch(host, 'display power', cfg)
        fan_out   = _ssh_switch(host, 'display fan', cfg)
        env_out   = _ssh_switch(host, 'display environment', cfg)

        # If every SSH command returned None the switch is simply unreachable —
        # don't treat the absence of data as a health recovery.
        if power_out is None and fan_out is None and env_out is None:
            log.debug('Switch %s returned no SSH output — skipping health state change', host)
            continue

        if power_out:
            # Determine whether any PSU is reporting Normal.
            # If so, a Fault/Absent on another slot is the empty RPS bay —
            # only alert on it when the host is in rps_hosts.
            # If ALL PSUs are unhealthy, alert regardless (primary power failure).
            psu_data_lines = [
                l.strip() for l in power_out.splitlines()
                if _re.match(r'\d+\s+(Normal|Fault|Absent)', l.strip(), _re.IGNORECASE)
            ]
            any_normal = any('normal' in l.lower() for l in psu_data_lines)
            for line in power_out.splitlines():
                low = line.lower()
                if ('fault' in low or 'absent' in low) and any(c.isdigit() for c in line):
                    if host not in rps_hosts and any_normal:
                        # Primary PSU is fine — this is just the empty RPS slot
                        continue
                    problems.append(f'PSU: {line.strip()}')

        # Fans — multi-line format: "Fan N:" then "State    : <word>"
        if fan_out:
            _cur_fan: str | None = None
            for line in fan_out.splitlines():
                fan_hdr = _re.match(r'\s*fan\s+(\d+)', line, _re.IGNORECASE)
                if fan_hdr:
                    _cur_fan = fan_hdr.group(1)
                    continue
                state_m = _re.match(r'\s*state\s*:\s*(\S+)', line, _re.IGNORECASE)
                if state_m and _cur_fan is not None:
                    if state_m.group(1).lower() == 'fault':
                        problems.append(f'Fan {_cur_fan}: FAULT')
                    _cur_fan = None

        # Temperature / environment
        if env_out:
            for sensor, temp_val, warn_val in _parse_switch_temps(env_out):
                if temp_val >= warn_val:
                    problems.append(
                        f'Temperature at/above Warning threshold: '
                        f'{temp_val}\u00b0C \u2265 Warning {warn_val}\u00b0C \u2014 {sensor}'
                    )

        if problems:
            if not ss.get('alerting'):
                ss['alerting'] = True
                problem_html = '<br>'.join(f'&nbsp;&nbsp;• {p}' for p in problems)
                alerts.append(
                    f'Switch <strong>{host}</strong> hardware alert:<br>{problem_html}'
                    + _hint(
                        f'View details: Admin portal → Switch Health',
                        f'Check power:  SSH to switch → <code>display power</code>',
                        f'Check fans:   SSH to switch → <code>display fan</code>',
                        f'Check temp:   SSH to switch → <code>display environment</code>',
                    )
                )
                log.warning('Switch health alert for %s: %s', host, problems)
        else:
            if ss.get('alerting'):
                ss['alerting'] = False
                alerts.append(
                    f'RECOVERED: Switch <strong>{host}</strong> — hardware health normal'
                )
                log.info('Switch health recovered for %s', host)

    return alerts

def _categorise(alerts: list[str]) -> tuple[list[str], list[str]]:
    problems = [a for a in alerts if not a.startswith('RECOVERED:')]
    recoveries = [a.removeprefix('RECOVERED: ') for a in alerts if a.startswith('RECOVERED:')]
    return problems, recoveries


def run_once(cfg: dict, state: dict) -> None:
    all_alerts: list[str] = []
    all_alerts += check_containers(cfg, state)
    all_alerts += check_health(cfg, state)
    all_alerts += check_disk(cfg, state)
    all_alerts += check_memory(cfg, state)
    all_alerts += check_peer(cfg, state)
    all_alerts += check_central(cfg, state)
    all_alerts += check_syslog_stale(cfg, state)
    all_alerts += check_switch_reachability(cfg, state)
    all_alerts += check_switch_health(cfg, state)

    problems, recoveries = _categorise(all_alerts)

    if problems:
        _alert_email(cfg, f'ALERT — {len(problems)} issue(s) detected', problems)

    if recoveries:
        _alert_email(cfg, f'RECOVERED — {len(recoveries)} issue(s) resolved', recoveries)


def main() -> None:
    cfg = load_config()
    state_path = cfg['state_file']

    log.info('bf-network watchdog starting (interval=%ds site=%s)',
             cfg['interval'], cfg['site_name'])
    log.info('Monitoring %d containers: %s', len(cfg['containers']),
             ', '.join(cfg['containers']))
    log.info('Health URL: %s', cfg['health_url'])
    if cfg['peer_host'] or cfg['peer_health_url']:
        log.info('Peer monitoring: %s', cfg['peer_health_url'] or cfg['peer_host'])
    else:
        log.info('Peer monitoring: disabled')
    if cfg['central_url']:
        log.info('Central connectivity check: %s/health', cfg['central_url'].rstrip('/'))
    else:
        log.info('Central connectivity check: disabled (CENTRAL_API_URL not set)')
    if not cfg['admin_email']:
        log.warning('ADMIN_EMAIL not set — email alerts disabled')

    state = _load_state(state_path)

    grace_sec = max(0, int(cfg.get('startup_grace_sec', 0)))
    if grace_sec > 0:
        log.info('Waiting %ds startup grace period before first check…', grace_sec)
        time.sleep(grace_sec)

    while True:
        try:
            run_once(cfg, state)
        except Exception as exc:
            log.exception('Unexpected error in watchdog loop: %s', exc)
        try:
            _save_state(state_path, state)
        except Exception as exc:
            log.error('Failed to save state: %s', exc)
        time.sleep(cfg['interval'])


if __name__ == '__main__':
    main()
