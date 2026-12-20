"""
Background sweeper threads.

- WiFi confirmation expiry sweeper
- IP lease expiry sweeper (removes DNS hijacks / ACL blocks for expired leases)
- Heartbeat helpers (shared across gunicorn workers via a file)
- Startup hooks called from create_app()
"""

import json
import logging
import os
import subprocess
import threading
import time

logger = logging.getLogger(__name__)

_HEARTBEAT_FILE = os.getenv('WATCHDOG_HEARTBEAT_FILE', '/tmp/bf-thread-heartbeats.json')
_HEARTBEAT_LOCK = threading.Lock()


# ---------------------------------------------------------------------------
# Heartbeat helpers
# ---------------------------------------------------------------------------

def heartbeat(thread_name: str) -> None:
    """Write a fresh timestamp for this thread to the shared heartbeat file."""
    try:
        with _HEARTBEAT_LOCK:
            try:
                beats = json.loads(open(_HEARTBEAT_FILE).read())
            except Exception:
                beats = {}
            beats[thread_name] = time.time()
            tmp = _HEARTBEAT_FILE + '.tmp'
            with open(tmp, 'w') as f:
                f.write(json.dumps(beats))
            os.replace(tmp, _HEARTBEAT_FILE)
    except Exception:
        pass


def check_heartbeats(max_stale_sec: int) -> dict:
    """
    Return {thread_name: 'ok'|'dead'|'unknown'} for monitored threads.
    'unknown' means the heartbeat file hasn't been written yet.
    """
    monitored = ['wifi-confirm-sweep', 'ip-lease-sweep', 'central-outbound']
    if not (os.getenv('CENTRAL_API_URL', '').strip() and os.getenv('CENTRAL_API_KEY', '').strip()):
        monitored.remove('central-outbound')

    try:
        beats = json.loads(open(_HEARTBEAT_FILE).read())
    except Exception:
        return {name: 'unknown' for name in monitored}

    now = time.time()
    result = {}
    for name in monitored:
        if name not in beats:
            result[name] = 'unknown'
        elif now - beats[name] > max_stale_sec:
            result[name] = 'dead'
        else:
            result[name] = 'ok'
    return result


# ---------------------------------------------------------------------------
# WiFi confirmation sweeper
# ---------------------------------------------------------------------------

def _sweep_expired_wifi_confirmations(app) -> None:
    """Background thread: unregister devices whose WiFi confirmation has expired."""
    from core.portal_utils import wifi_confirm_sweep_interval_sec

    def _env_truthy(name, default=False):
        raw = os.getenv(name)
        if raw is None:
            return default
        return raw.strip().lower() in {'1', 'true', 'yes', 'on'}

    if not _env_truthy('WIFI_CONFIRM_SWEEP_ENABLED', True):
        return

    interval = wifi_confirm_sweep_interval_sec()
    while True:
        try:
            with app.app_context():
                # db must be imported inside the app context so Flask-SQLAlchemy
                # can resolve the correct app binding for this thread.
                from extensions import db
                from datetime import datetime
                from models import Device
                from core.device_utils import unregister_device

                try:
                    now = datetime.utcnow()
                    expired = Device.query.filter(
                        Device.registration_status == 'registered',
                        Device.confirmation_deadline.isnot(None),
                        Device.confirmation_confirmed_at.is_(None),
                        Device.confirmation_deadline <= now,
                    ).all()
                    for device in expired:
                        logger.info(
                            "WiFi confirmation expired for %s; unregistering device",
                            device.mac_address,
                        )
                        unregister_device(device)
                finally:
                    db.session.remove()
        except Exception as exc:
            logger.warning("WiFi confirmation sweep failed: %s", exc)
        heartbeat('wifi-confirm-sweep')
        time.sleep(interval)


def start_wifi_confirmation_sweeper(app) -> None:
    def _env_truthy(name, default=False):
        raw = os.getenv(name)
        if raw is None:
            return default
        return raw.strip().lower() in {'1', 'true', 'yes', 'on'}

    if not _env_truthy('WIFI_CONFIRM_SWEEP_ENABLED', True):
        return
    thread = threading.Thread(
        target=_sweep_expired_wifi_confirmations,
        args=(app,),
        daemon=True,
        name='wifi-confirm-sweep',
    )
    thread.start()


# ---------------------------------------------------------------------------
# IP lease expiry sweeper
# ---------------------------------------------------------------------------

def _sweep_expired_ip_leases(app) -> None:
    """
    Background thread: clean up DNS hijacks / ACL blocks for expired IPLease rows.
    Also sets internet_accessible=null for MACs with no active leases.
    """
    interval = int(os.getenv('IP_LEASE_SWEEP_INTERVAL', '20'))
    while True:
        try:
            with app.app_context():
                # db must be imported inside the app context so Flask-SQLAlchemy
                # can resolve the correct app binding for this thread.
                from extensions import db
                from datetime import datetime
                from models import IPLease, Device
                from core.network import manage_dns_hijack, manage_switch_acl

                try:
                    now = datetime.utcnow()
                    expired = IPLease.query.filter(IPLease.lease_expiry <= now).all()
                    changed = False
                    for lease in expired:
                        try:
                            if lease.dns_hijacked:
                                manage_dns_hijack('unhijack', lease.ip_address)
                            if lease.vlan_id and not lease.from_blocked_pool:
                                manage_switch_acl('unblock', lease.ip_address, lease.vlan_id)
                            logger.info(
                                "Lease sweep: cleaned up %s (VLAN %s) — lease expired at %s",
                                lease.ip_address, lease.vlan_id, lease.lease_expiry,
                            )
                            changed = True
                        except Exception as exc:
                            logger.warning("Lease sweep cleanup failed for %s: %s",
                                           lease.ip_address, exc)
                    if changed:
                        expired_ids = [l.id for l in expired]
                        IPLease.query.filter(IPLease.id.in_(expired_ids)).delete(
                            synchronize_session=False
                        )
                        db.session.commit()

                    # Set internet_accessible=null for MACs with no active leases
                    try:
                        now2 = datetime.utcnow()
                        active_mac_ids = {
                            row[0]
                            for row in db.session.query(IPLease.mac_address).filter(
                                IPLease.lease_expiry > now2
                            ).all()
                        }
                        stale = Device.query.filter(
                            Device.internet_accessible.isnot(None),
                            Device.internet_blocked.isnot(True),
                        ).all()
                        changed_count = 0
                        for dev in stale:
                            if dev.mac_address not in active_mac_ids:
                                dev.internet_accessible = None
                                changed_count += 1
                        if changed_count:
                            db.session.commit()
                            logger.debug(
                                "Lease sweep: cleared internet_accessible for %d MAC(s) "
                                "with no active lease",
                                changed_count,
                            )
                    except Exception as exc:
                        logger.warning("Lease sweep: internet_accessible cleanup failed: %s", exc)

                finally:
                    db.session.remove()

        except Exception as exc:
            logger.warning("IP lease sweep failed: %s", exc)
        heartbeat('ip-lease-sweep')
        time.sleep(interval)


def start_ip_lease_sweeper(app) -> None:
    thread = threading.Thread(
        target=_sweep_expired_ip_leases,
        args=(app,),
        daemon=True,
        name='ip-lease-sweep',
    )
    thread.start()


# ---------------------------------------------------------------------------
# Startup hooks (called from create_app)
# ---------------------------------------------------------------------------

def startup_switch_discovery(app) -> None:
    """Trigger switch port discovery in a background thread shortly after startup."""

    def _run():
        time.sleep(5 + (os.getpid() % 4))

        lock_acquired = False

        # Phase 1: acquire the advisory lock and check whether discovery is needed.
        try:
            with app.app_context():
                from extensions import db
                from datetime import datetime, timedelta
                from sqlalchemy import text

                try:
                    lock_acquired = db.session.execute(
                        text("SELECT pg_try_advisory_lock(99001)")
                    ).scalar()

                    if not lock_acquired:
                        logger.info("Switch discovery lock held by another worker, skipping")
                        return

                    cutoff = datetime.utcnow() - timedelta(hours=24)
                    fresh = db.session.execute(
                        text(
                            "SELECT 1 FROM switch_ports "
                            "WHERE last_discovered > :cutoff LIMIT 1"
                        ),
                        {"cutoff": cutoff},
                    ).fetchone()

                    if fresh:
                        logger.info("Switch port discovery skipped – data is already fresh")
                        db.session.execute(text("SELECT pg_advisory_unlock(99001)"))
                        db.session.commit()
                        lock_acquired = False
                        return

                finally:
                    db.session.remove()

        except Exception as exc:
            logger.warning("Switch discovery startup: could not acquire/check lock: %s", exc)
            return

        # Phase 2: do the actual discovery inside an app context.
        try:
            logger.info("Background switch port discovery starting…")

            with app.app_context():
                from blueprints.admin.switch_ports import refresh_switch_ports

                results = refresh_switch_ports()

                for host, result in results.items():
                    logger.info("Switch discovery %s: %s", host, result)

        except Exception as exc:
            logger.warning("Background switch port discovery error: %s", exc)

        # Phase 3: release the advisory lock if this thread acquired it.
        finally:
            if lock_acquired:
                try:
                    with app.app_context():
                        from extensions import db
                        from sqlalchemy import text

                        try:
                            db.session.execute(text("SELECT pg_advisory_unlock(99001)"))
                            db.session.commit()
                        finally:
                            db.session.remove()

                except Exception:
                    pass

    threading.Thread(target=_run, daemon=True).start()


def start_switch_link_status_sweeper(app) -> None:
    """Periodically poll switch link UP/DOWN statuses (display interface brief only).

    Uses a gentle default interval (5 minutes) and a DB advisory lock inside
    refresh_switch_link_statuses so only one Gunicorn worker queries the
    switches per interval. Set SWITCH_LINK_POLL_INTERVAL_SEC=0 to disable.
    """
    try:
        interval = int(os.getenv('SWITCH_LINK_POLL_INTERVAL_SEC', '300'))
    except ValueError:
        interval = 300
    if interval <= 0:
        return

    def _run():
        # Stagger past startup_switch_discovery and across Gunicorn workers.
        time.sleep(30 + (os.getpid() % 15))
        while True:
            try:
                with app.app_context():
                    from extensions import db
                    from blueprints.admin.switch_ports import refresh_switch_link_statuses
                    try:
                        refresh_switch_link_statuses(min_age_sec=max(interval - 15, 30))
                    finally:
                        db.session.remove()
            except Exception as exc:
                logger.warning("Background switch link-status poll error: %s", exc)
            time.sleep(interval)

    threading.Thread(
        target=_run,
        daemon=True,
        name='switch-link-status-sweep',
    ).start()


def startup_refresh_ap_poe(app) -> None:
    """On web container start, re-push AP ports only when their PoE/port config changed.

    Uses a DB advisory lock so only one Gunicorn worker runs the check, and
    per-port command fingerprints so ordinary restarts do not SSH to switches.
    """
    def _run():
        time.sleep(15 + (os.getpid() % 4))  # after discovery
        lock_acquired = False
        try:
            with app.app_context():
                from extensions import db
                from sqlalchemy import text
                try:
                    lock_acquired = db.session.execute(
                        text("SELECT pg_try_advisory_lock(99004)")
                    ).scalar()
                finally:
                    db.session.remove()
            if not lock_acquired:
                logger.info("Startup AP PoE lock held by another worker, skipping")
                return

            with app.app_context():
                from blueprints.admin.switch_ports import refresh_ap_poe
                logger.info("Startup: checking AP PoE fingerprints against SWITCH_POE")
                refresh_ap_poe(force=False)
        except Exception as exc:
            logger.warning("Startup AP PoE refresh failed: %s", exc)
        finally:
            if lock_acquired:
                try:
                    with app.app_context():
                        from extensions import db
                        from sqlalchemy import text
                        db.session.execute(text("SELECT pg_advisory_unlock(99004)"))
                        db.session.commit()
                        db.session.remove()
                except Exception:
                    pass

    threading.Thread(target=_run, daemon=True).start()


def startup_network_enforcement_baseline(app) -> None:
    """Push ACL/PBR baseline + re-apply all per-device blocks on startup.

    This ensures that after a restart (or new Gunicorn worker), both the
    structural ACLs (from hp5130-acl-baseline.sh) *and* all the per-IP
    block rules are present.
    """

    def _run():
        time.sleep(10 + (os.getpid() % 4))

        # --- Advisory lock so only one worker does the startup push ---
        try:
            lock_acquired = False
            with app.app_context():
                from extensions import db
                from sqlalchemy import text
                try:
                    lock_acquired = db.session.execute(
                        text("SELECT pg_try_advisory_lock(99002)")
                    ).scalar()
                finally:
                    db.session.remove()

            if not lock_acquired:
                logger.info("ACL baseline lock held by another worker, skipping")
                return
        except Exception as exc:
            logger.warning("ACL baseline startup: could not acquire lock: %s", exc)
            return

        try:
            logger.info("Startup ACL baseline push starting…")

            with app.app_context():
                from core.network import reset_acl_baseline, reapply_all_ip_blocks

                # 1. Push structural ACL/PBR baseline only if policy/script changed
                ok = reset_acl_baseline(force=False)
                if not ok:
                    logger.warning("Startup ACL baseline push failed")

                # 2. Re-apply all per-device blocks (critical — baseline wipes them)
                try:
                    pushed, failed = reapply_all_ip_blocks()
                    if failed > 0:
                        logger.warning(
                            "Startup re-apply of per-device blocks: %d pushed, %d failed",
                            pushed, failed
                        )
                    else:
                        logger.info("Startup re-apply of per-device blocks completed (%d pushed)", pushed)
                except Exception as exc:
                    logger.exception("Failed to re-apply per-device blocks on startup: %s", exc)

            logger.info("Startup ACL baseline + per-device blocks push finished")

        except Exception as exc:
            logger.warning("Startup ACL baseline push error: %s", exc)

        finally:
            # Release advisory lock
            try:
                with app.app_context():
                    from extensions import db
                    from sqlalchemy import text
                    db.session.execute(text("SELECT pg_advisory_unlock(99002)"))
                    db.session.commit()
                    db.session.remove()
            except Exception:
                pass

    threading.Thread(target=_run, daemon=True).start()


def startup_write_prefix_map(app) -> None:
    """Write vlan-prefix-map.txt from the DB on startup."""

    def _run():
        with app.app_context():
            from extensions import db
            from sqlalchemy import text
            try:
                lock_acquired = db.session.execute(
                    text("SELECT pg_try_advisory_lock(99003)")
                ).scalar()
                if not lock_acquired:
                    db.session.remove()
                    return
                from core.vlan_utils import get_vlan_prefix_by_id
                prefix_by_id = get_vlan_prefix_by_id()
                if not prefix_by_id:
                    db.session.execute(text("SELECT pg_advisory_unlock(99003)"))
                    db.session.commit()
                    db.session.remove()
                    return
                config_path = os.getenv('KEA_CONFIG_PATH', '/kea/config/dhcp4.json')
                prefix_map_path = os.path.join(
                    os.path.dirname(config_path), 'vlan-prefix-map.txt'
                )
                prefix_map_str = ','.join(
                    f"{vid}:{pfx}" for vid, pfx in sorted(prefix_by_id.items())
                )
                with open(prefix_map_path, 'w', encoding='utf-8') as f:
                    f.write(prefix_map_str + '\n')
                logger.info("Wrote vlan-prefix-map.txt: %s", prefix_map_str)
            except Exception as exc:
                logger.warning("Could not write vlan-prefix-map.txt: %s", exc)
            finally:
                try:
                    db.session.execute(text("SELECT pg_advisory_unlock(99003)"))
                    db.session.commit()
                    db.session.remove()
                except Exception:
                    pass

    threading.Thread(target=_run, daemon=True).start()


def startup_dns_hijack_blocked_pools(app) -> None:
    """Ensure DNS hijacking for blocked pools is active after startup."""

    def _run():
        time.sleep(12)
        try:
            script_path = os.getenv('DNS_SCRIPT', '/scripts/dns-hijack.sh')
            if not os.path.isfile(script_path):
                logger.error("DNS hijack script not found: %s", script_path)
                return

            result = subprocess.run(
                [script_path, "refresh-blocked-pools"],   # ← changed
                capture_output=True, text=True, timeout=30
            )

            if result.returncode == 0:
                if result.stdout.strip():
                    logger.info("DNS hijack startup output:\n%s", result.stdout.strip())
                logger.info("Startup DNS hijack for blocked pools applied successfully")
            else:
                logger.warning(
                    "Startup DNS hijack failed (exit=%s)\nSTDOUT:\n%s\nSTDERR:\n%s",
                    result.returncode,
                    result.stdout.strip() or '<empty>',
                    result.stderr.strip() or '<empty>'
                )
        except Exception as exc:
            logger.warning("Failed to apply startup blocked-pool DNS hijack: %s", exc)   

    threading.Thread(target=_run, daemon=True).start()    


def startup_host_firewall(app) -> None:
    """Re-apply the Pi host firewall (user-VLAN allow-list) on every start.

    Like the DNS-hijack rules, iptables state is not persistent, so the
    privileged web container re-derives it from the current .env each time
    the stack comes up. Idempotent; PI_FW_ENABLED=false removes the rules.
    """

    def _run():
        time.sleep(8)
        script_path = os.getenv('PI_FW_SCRIPT', '/scripts/pi-host-firewall.sh')
        if not os.path.isfile(script_path):
            logger.warning("Host firewall script not found: %s", script_path)
            return
        enabled = os.getenv('PI_FW_ENABLED', 'true').strip().lower() not in {'0', 'false', 'no', 'off'}
        action = 'apply' if enabled else 'remove'
        env = dict(os.environ)
        repo_dir = os.getenv('GIT_REPO_DIR', '').strip()
        if repo_dir:
            env.setdefault('ENV_FILE', os.path.join(repo_dir, '.env'))
        try:
            result = subprocess.run(
                ['bash', script_path, action],
                capture_output=True, text=True, timeout=60, env=env,
            )
        except Exception as exc:
            logger.warning("Host firewall %s failed to run: %s", action, exc)
            return
        if result.returncode == 0:
            logger.info("Host firewall %s ok:\n%s", action,
                        (result.stderr.strip() or result.stdout.strip() or '<no output>'))
        else:
            logger.warning("Host firewall %s failed (exit=%s)\nSTDOUT:\n%s\nSTDERR:\n%s",
                           action, result.returncode,
                           result.stdout.strip() or '<empty>', result.stderr.strip() or '<empty>')

    threading.Thread(target=_run, daemon=True).start()


# ---------------------------------------------------------------------------
# VLAN subnet lease capacity monitor
# ---------------------------------------------------------------------------

def _available_leases_for_vlan(vlan_id: int, prefix: int, wired_vlan: int, mgmt_vlan: int) -> int:
    """Return usable DHCP pool capacity for a VLAN at the given prefix."""
    from core.vlan_utils import pool_bounds_for_prefix
    if int(vlan_id) in (int(wired_vlan), int(mgmt_vlan)):
        return max(0, (2 ** (32 - int(prefix))) - 2)
    reg_start, reg_end, _, _ = pool_bounds_for_prefix(int(prefix))
    return max(0, reg_end - reg_start + 1)


def _evaluate_vlan_capacity(
    observations: list,
    state: dict,
    now_ts: float,
    high_pct: float = 90.0,
    low_pct: float = 80.0,
    high_cooldown_sec: float = 86400.0,
    low_window_sec: float = 30 * 86400.0,
    min_prefix: int = 21,
    max_prefix: int = 24,
) -> tuple:
    """
    Evaluate per-VLAN lease utilization against high/low thresholds and update
    persistent observation state.

    Returns (high_alerts, low_alerts, updated_state).
    """
    updated_state = dict(state or {})
    high_alerts = []
    low_alerts = []
    window_days = max(1, int(round(low_window_sec / 86400.0)))

    for obs in observations:
        key = str(obs['vlan_id'])
        prefix = int(obs['prefix'])
        active = int(obs['active_leases'])
        avail = int(obs['available_leases'])

        entry = dict(updated_state.get(key) or {})
        if entry.get('prefix') != prefix or entry.get('window_start') is None:
            entry = {
                'prefix': prefix,
                'window_start': now_ts,
                'peak_leases': active,
                'last_high_alert_at': None,
            }
        else:
            entry['peak_leases'] = max(int(entry.get('peak_leases') or 0), active)

        # High-utilization alert (> high_pct of current available leases, unless at max size)
        if avail > 0 and prefix > min_prefix:
            pct = (active / avail) * 100.0
            if pct > high_pct:
                last_high = entry.get('last_high_alert_at')
                if last_high is None or (now_ts - float(last_high)) >= high_cooldown_sec:
                    high_alerts.append({
                        'vlan_id': obs['vlan_id'],
                        'status': obs.get('status', ''),
                        'display_name': obs.get('display_name', ''),
                        'prefix': prefix,
                        'suggested_prefix': prefix - 1,
                        'active_leases': active,
                        'available_leases': avail,
                        'utilization_pct': round(pct, 1),
                        'threshold_pct': high_pct,
                    })
                    entry['last_high_alert_at'] = now_ts

        # Low-utilization monthly review (peak never exceeded low_pct of next smaller subnet)
        elapsed = now_ts - float(entry['window_start'])
        if elapsed >= low_window_sec:
            next_avail = int(obs.get('next_smaller_available') or 0)
            if prefix < max_prefix and next_avail > 0:
                peak = int(entry['peak_leases'])
                smaller_pct = (peak / next_avail) * 100.0
                current_pct = (peak / avail) * 100.0 if avail > 0 else 0.0
                if smaller_pct <= low_pct:
                    low_alerts.append({
                        'vlan_id': obs['vlan_id'],
                        'status': obs.get('status', ''),
                        'display_name': obs.get('display_name', ''),
                        'prefix': prefix,
                        'suggested_prefix': prefix + 1,
                        'peak_leases': peak,
                        'available_leases': avail,
                        'next_smaller_available': next_avail,
                        'current_peak_pct': round(current_pct, 1),
                        'smaller_peak_pct': round(smaller_pct, 1),
                        'window_days': window_days,
                        'threshold_pct': low_pct,
                        'next_smaller_valid_range': obs.get('next_smaller_valid_range', ''),
                        'conflicting_fixed_ips': obs.get('conflicting_fixed_ips') or [],
                    })
            # Roll window forward for the next month
            entry['window_start'] = now_ts
            entry['peak_leases'] = active

        updated_state[key] = entry

    return high_alerts, low_alerts, updated_state


def _sweep_vlan_subnet_capacity(app) -> None:
    """Background thread: monitor per-VLAN DHCP lease utilization and email VLAN admins."""
    interval = int(os.getenv('VLAN_CAPACITY_SWEEP_INTERVAL', '300'))
    high_pct = float(os.getenv('VLAN_CAPACITY_HIGH_PCT', '90'))
    low_pct = float(os.getenv('VLAN_CAPACITY_LOW_PCT', '80'))
    high_cooldown_sec = float(os.getenv('VLAN_CAPACITY_HIGH_COOLDOWN_HOURS', '24')) * 3600.0
    low_window_sec = float(os.getenv('VLAN_CAPACITY_LOW_WINDOW_DAYS', '30')) * 86400.0

    # Stagger initial start so startup hooks finish first
    time.sleep(30 + (os.getpid() % 10))

    while True:
        try:
            with app.app_context():
                import ipaddress
                from datetime import datetime
                from sqlalchemy import text
                from extensions import db
                from models import Device, IPLease, Setting
                from core.vlan_utils import (
                    POOL_PREFIX_CHOICES, POOL_PREFIX_STATUSES,
                    get_management_vlan_id, get_vlan_entries,
                    get_vlan_prefix_map, get_wired_vlan_id,
                    is_blocked_pool_ip, pool_bounds_for_prefix,
                )
                from blueprints.admin.vlans import _valid_fixed_ip_range
                from kea_integration import get_kea_client
                from email_service import (
                    notify_vlan_admins_subnet_decrease,
                    notify_vlan_admins_subnet_increase,
                )

                try:
                    # Transaction-scoped advisory lock prevents duplicate emails across Gunicorn workers
                    lock_ok = db.session.execute(
                        text("SELECT pg_try_advisory_xact_lock(99042)")
                    ).scalar()
                    if not lock_ok:
                        continue

                    wired_vlan = get_wired_vlan_id()
                    mgmt_vlan = get_management_vlan_id()
                    min_prefix = min(POOL_PREFIX_CHOICES)
                    max_prefix = max(POOL_PREFIX_CHOICES)
                    prefix_map = get_vlan_prefix_map()
                    entries = get_vlan_entries()

                    kea = None
                    try:
                        kea_socket = os.getenv('KEA_CONTROL_SOCKET', '/kea/sockets/kea4-ctrl-socket')
                        kea = get_kea_client(control_socket=kea_socket)
                    except Exception:
                        pass

                    fixed_devices = (
                        Device.query
                        .filter(Device.fixed_ip.isnot(None), Device.fixed_ip != '')
                        .all()
                    )

                    now_dt = datetime.utcnow()
                    now_ts = time.time()
                    observations = []

                    for entry in entries:
                        if not entry.vlan_id or entry.status not in POOL_PREFIX_STATUSES:
                            continue
                        if int(entry.vlan_id) == mgmt_vlan:
                            continue

                        vid = int(entry.vlan_id)
                        prefix = int(prefix_map.get(entry.status, 24) or 24)
                        avail = _available_leases_for_vlan(vid, prefix, wired_vlan, mgmt_vlan)

                        # Prefer live Kea lease count; fall back to DB IPLease table
                        active_count = None
                        if kea:
                            try:
                                leases = kea.get_leases_for_subnet(vid)
                                count = 0
                                for lease in leases:
                                    if lease.get('state', 0) != 0:
                                        continue
                                    ip_str = (lease.get('ip-address') or '').strip()
                                    if not ip_str:
                                        continue
                                    if vid != wired_vlan and is_blocked_pool_ip(ip_str):
                                        continue
                                    count += 1
                                active_count = count
                            except Exception:
                                active_count = None

                        if active_count is None:
                            q = IPLease.query.filter(
                                IPLease.vlan_id == vid,
                                IPLease.lease_expiry > now_dt,
                            )
                            if vid != wired_vlan:
                                q = q.filter(IPLease.from_blocked_pool == False)  # noqa: E712
                            active_count = q.count()

                        next_avail = 0
                        next_range = ''
                        conflicting_fixed = []
                        if prefix < max_prefix:
                            next_pfx = prefix + 1
                            next_avail = _available_leases_for_vlan(vid, next_pfx, wired_vlan, mgmt_vlan)
                            try:
                                next_net, v_start, v_end = _valid_fixed_ip_range(
                                    vid, next_pfx, wired_vlan=wired_vlan, mgmt_vlan=mgmt_vlan
                                )
                                next_range = f"{v_start} - {v_end}"
                                cur_net = ipaddress.IPv4Network(
                                    f"{os.getenv('NETWORK_WORD', '192.168')}.{vid}.0/{prefix}",
                                    strict=False,
                                )
                                for dev in fixed_devices:
                                    ip_raw = (dev.fixed_ip or '').strip()
                                    try:
                                        ip_obj = ipaddress.IPv4Address(ip_raw)
                                    except ValueError:
                                        continue
                                    dev_vlan = dev.assigned_vlan or dev.current_vlan
                                    if dev_vlan != vid and ip_obj not in cur_net:
                                        continue
                                    if ip_obj not in next_net or not (v_start <= ip_obj <= v_end):
                                        label = f"{dev.mac_address}, {dev.device_name}" if dev.device_name else dev.mac_address
                                        conflicting_fixed.append(f"{ip_raw} ({label})")
                            except Exception:
                                pass

                        observations.append({
                            'vlan_id': vid,
                            'status': entry.status,
                            'display_name': entry.display_name or entry.status.title(),
                            'prefix': prefix,
                            'active_leases': active_count,
                            'available_leases': avail,
                            'next_smaller_available': next_avail,
                            'next_smaller_valid_range': next_range,
                            'conflicting_fixed_ips': conflicting_fixed,
                        })

                    raw_state = Setting.get_value('vlan_capacity_monitor_state', '{}')
                    try:
                        prev_state = json.loads(raw_state) if raw_state else {}
                    except Exception:
                        prev_state = {}

                    high_alerts, low_alerts, updated_state = _evaluate_vlan_capacity(
                        observations=observations,
                        state=prev_state,
                        now_ts=now_ts,
                        high_pct=high_pct,
                        low_pct=low_pct,
                        high_cooldown_sec=high_cooldown_sec,
                        low_window_sec=low_window_sec,
                        min_prefix=min_prefix,
                        max_prefix=max_prefix,
                    )

                    Setting.set_value('vlan_capacity_monitor_state', json.dumps(updated_state))
                    db.session.commit()

                    for alert in high_alerts:
                        try:
                            sent = notify_vlan_admins_subnet_increase(alert)
                            logger.info(
                                "VLAN %s high-capacity alert sent to %d admin(s) (%d/%d = %.1f%%)",
                                alert['vlan_id'], sent, alert['active_leases'],
                                alert['available_leases'], alert['utilization_pct'],
                            )
                        except Exception as exc:
                            logger.warning("Failed to send VLAN %s high-capacity email: %s", alert['vlan_id'], exc)

                    for alert in low_alerts:
                        try:
                            sent = notify_vlan_admins_subnet_decrease(alert)
                            logger.info(
                                "VLAN %s low-capacity review sent to %d admin(s) (peak %d)",
                                alert['vlan_id'], sent, alert['peak_leases'],
                            )
                        except Exception as exc:
                            logger.warning("Failed to send VLAN %s low-capacity email: %s", alert['vlan_id'], exc)
                finally:
                    db.session.remove()
        except Exception as exc:
            logger.warning("VLAN capacity sweep failed: %s", exc)

        heartbeat('vlan-capacity-sweep')
        time.sleep(interval)


def start_vlan_capacity_sweeper(app) -> None:
    enabled = os.getenv('VLAN_CAPACITY_SWEEP_ENABLED', 'true').strip().lower()
    if enabled in {'0', 'false', 'no', 'off'}:
        return
    threading.Thread(
        target=_sweep_vlan_subnet_capacity,
        args=(app,),
        daemon=True,
        name='vlan-capacity-sweep',
    ).start()


# ---------------------------------------------------------------------------
# Device / User / User-VLAN access expiry sweeper
# ---------------------------------------------------------------------------

def _find_expired_devices(
    devices: list,
    ownership_by_mac: dict,
    users_by_id: dict,
    vlan_expiries: dict,
    today,
) -> list:
    """Return list of (device, reason) pairs whose access expiry has passed.

    Expiry dates are inclusive (valid through expiry_date; revoked on expiry_date + 1).
    Checks all three expiry scopes:
      1. Device.expiry_date (per-device)
      2. User.expiry_date (all devices of user)
      3. UserVlanExpiry[(user_id, vlan_id)] (all devices of user on that VLAN)
    """
    expired = []
    for dev in devices:
        if getattr(dev, 'stale', False):
            continue
        is_registered = (
            getattr(dev, 'registration_status', None) == 'registered'
            or bool(getattr(dev, 'ownership_validated', False))
        )
        if not is_registered:
            continue

        dev_exp = getattr(dev, 'expiry_date', None)
        if dev_exp is not None and dev_exp < today:
            expired.append((dev, f'device expiry {dev_exp}'))
            continue

        owner = ownership_by_mac.get(getattr(dev, 'mac_address', None))
        user_id = getattr(owner, 'user_id', None) if owner else None
        user = users_by_id.get(user_id) if user_id is not None else None
        if user is None:
            continue

        user_exp = getattr(user, 'expiry_date', None)
        if user_exp is not None and user_exp < today:
            expired.append((dev, f'user expiry {user_exp}'))
            continue

        vlan_id = getattr(dev, 'assigned_vlan', None) or getattr(dev, 'current_vlan', None)
        if vlan_id is not None:
            uv_exp = vlan_expiries.get((user_id, int(vlan_id)))
            if uv_exp is not None and uv_exp < today:
                expired.append((dev, f'user+VLAN {vlan_id} expiry {uv_exp}'))

    return expired


def _sweep_expired_device_access(app) -> None:
    """Background thread: unregister devices whose user, device, or user+VLAN expiry has passed."""
    interval = int(os.getenv('DEVICE_EXPIRY_SWEEP_INTERVAL', '300'))
    time.sleep(25 + (os.getpid() % 10))

    while True:
        try:
            with app.app_context():
                from datetime import datetime, timezone
                from zoneinfo import ZoneInfo
                from sqlalchemy import text
                from extensions import db
                from models import Device, DeviceOwnership, User, UserVlanExpiry
                from core.device_utils import unregister_device

                try:
                    lock_ok = db.session.execute(
                        text("SELECT pg_try_advisory_xact_lock(99043)")
                    ).scalar()
                    if not lock_ok:
                        continue

                    tz_name = os.getenv('TIMEZONE', 'Europe/London').strip() or 'Europe/London'
                    try:
                        tz = ZoneInfo(tz_name)
                    except Exception:
                        tz = ZoneInfo('Europe/London')
                    today = datetime.now(timezone.utc).astimezone(tz).date()

                    devices = Device.query.filter(
                        Device.stale == False,  # noqa: E712
                    ).all()
                    ownerships = DeviceOwnership.query.filter(
                        DeviceOwnership.end_datetime.is_(None)
                    ).all()
                    ownership_by_mac = {o.mac_address: o for o in ownerships}
                    user_ids = {o.user_id for o in ownerships if o.user_id is not None}
                    users_by_id = (
                        {u.id: u for u in User.query.filter(User.id.in_(user_ids)).all()}
                        if user_ids else {}
                    )
                    vlan_expiries = {
                        (uve.user_id, int(uve.vlan_id)): uve.expiry_date
                        for uve in UserVlanExpiry.query.all()
                    }

                    expired = _find_expired_devices(
                        devices, ownership_by_mac, users_by_id, vlan_expiries, today
                    )
                    for dev, reason in expired:
                        try:
                            logger.info(
                                "Access expired for device %s (%s) — unregistering so user must re-register",
                                dev.mac_address, reason,
                            )
                            unregister_device(dev)
                        except Exception as exc:
                            db.session.rollback()
                            logger.warning(
                                "Failed to unregister expired device %s: %s",
                                dev.mac_address, exc,
                            )
                finally:
                    db.session.remove()
        except Exception as exc:
            logger.warning("Device expiry sweep failed: %s", exc)

        heartbeat('device-expiry-sweep')
        time.sleep(interval)


def start_device_expiry_sweeper(app) -> None:
    enabled = os.getenv('DEVICE_EXPIRY_SWEEP_ENABLED', 'true').strip().lower()
    if enabled in {'0', 'false', 'no', 'off'}:
        return
    threading.Thread(
        target=_sweep_expired_device_access,
        args=(app,),
        daemon=True,
        name='device-expiry-sweep',
    ).start()


# ---------------------------------------------------------------------------
# Rolling 30-day data usage threshold sweeper
# ---------------------------------------------------------------------------

def _should_send_data_usage_alert(
    enabled: bool,
    threshold_gb: float,
    total_gb: float,
    last_alert_ts: float,
    cooldown_hours: float,
    now_ts: float,
) -> bool:
    """Pure decision helper for whether a monthly data usage alert should fire."""
    if not enabled or threshold_gb <= 0:
        return False
    if total_gb < threshold_gb:
        return False
    cooldown_sec = max(3600.0, cooldown_hours * 3600.0)
    if last_alert_ts and (now_ts - last_alert_ts) < cooldown_sec:
        return False
    return True


def _sweep_data_usage_threshold(app) -> None:
    """Background thread: email traffic admins when 30-day usage exceeds configured GB threshold."""
    interval = int(os.getenv('DATA_USAGE_SWEEP_INTERVAL', '900'))
    time.sleep(45 + (os.getpid() % 10))

    while True:
        try:
            with app.app_context():
                from sqlalchemy import text
                from extensions import db
                from models import Setting
                from blueprints.admin.traffic import (
                    format_bytes,
                    get_data_usage_alert_config,
                    query_data_usage_summary,
                    refresh_data_usage_hourly,
                )
                from email_service import notify_traffic_admins_data_usage_threshold

                try:
                    lock_ok = db.session.execute(
                        text("SELECT pg_try_advisory_xact_lock(99043)")
                    ).scalar()
                    if not lock_ok:
                        continue

                    try:
                        refresh_data_usage_hourly(hours_back=3)
                    except Exception as exc:
                        db.session.rollback()
                        logger.warning("Hourly data usage rollup failed: %s", exc)

                    cfg = get_data_usage_alert_config()
                    if cfg['enabled'] and cfg['threshold_gb'] > 0:
                        summary = query_data_usage_summary(days=30, top_limit=5)
                        now_ts = time.time()
                        if _should_send_data_usage_alert(
                            enabled=cfg['enabled'],
                            threshold_gb=cfg['threshold_gb'],
                            total_gb=summary['total_gb'],
                            last_alert_ts=cfg['last_alert_ts'],
                            cooldown_hours=cfg['cooldown_hours'],
                            now_ts=now_ts,
                        ):
                            alert_payload = {
                                'total_gb': summary['total_gb'],
                                'threshold_gb': cfg['threshold_gb'],
                                'upload_str': format_bytes(summary['total_upload']),
                                'download_str': format_bytes(summary['total_download']),
                                'total_str': format_bytes(summary['total_bytes']),
                                'top_users': [
                                    {
                                        'name': u['name'],
                                        'email': u['email'],
                                        'upload_str': format_bytes(u['upload_bytes']),
                                        'download_str': format_bytes(u['download_bytes']),
                                        'total_str': format_bytes(u['total_bytes']),
                                    }
                                    for u in summary['top_users'][:5]
                                ],
                            }
                            sent = notify_traffic_admins_data_usage_threshold(alert_payload)
                            if sent > 0:
                                row = Setting.query.filter_by(key='data_usage_last_alert_ts').first()
                                if row is None:
                                    db.session.add(Setting(key='data_usage_last_alert_ts', value=str(int(now_ts))))
                                else:
                                    row.value = str(int(now_ts))
                                db.session.commit()
                                logger.info(
                                    "Sent data usage threshold alert to %d admin(s): %.2f GB >= %.2f GB",
                                    sent, summary['total_gb'], cfg['threshold_gb'],
                                )
                    db.session.commit()
                finally:
                    db.session.remove()
        except Exception as exc:
            logger.warning("Data usage threshold sweep failed: %s", exc)

        heartbeat('data-usage-sweep')
        time.sleep(interval)


def start_data_usage_sweeper(app) -> None:
    enabled = os.getenv('DATA_USAGE_SWEEP_ENABLED', 'true').strip().lower()
    if enabled in {'0', 'false', 'no', 'off'}:
        return
    threading.Thread(
        target=_sweep_data_usage_threshold,
        args=(app,),
        daemon=True,
        name='data-usage-sweep',
    ).start()


# ---------------------------------------------------------------------------
# Multi-SIM 5G router automatic SIM-switching sweeper
# ---------------------------------------------------------------------------

def _sweep_multi_sim_routers(app) -> None:
    """Background thread: evaluate SIM expiry/data alerts and automatic SIM-switch policies."""
    interval = int(os.getenv('MULTI_SIM_SWEEP_INTERVAL', '300'))
    time.sleep(60 + (os.getpid() % 10))

    while True:
        try:
            with app.app_context():
                import json as _json
                from datetime import datetime as _dt, timezone as _tz
                from zoneinfo import ZoneInfo
                from sqlalchemy import text
                from extensions import db
                from models import ISPRouter, Setting
                from core.router_5g import (
                    BYTES_PER_GB,
                    accumulate_active_sim_usage,
                    compute_quota_window_start,
                    compute_slot_active_period_start,
                    evaluate_sim_alerts,
                    get_sim_slots,
                    is_sim_expired,
                    next_sim_slot,
                    should_auto_switch_sim,
                    switch_5g_router_sim,
                )
                from blueprints.admin.traffic import query_isp_router_usage_bytes
                from email_service import notify_watchdog_admins_sim_alert

                try:
                    lock_ok = db.session.execute(
                        text("SELECT pg_try_advisory_xact_lock(99044)")
                    ).scalar()
                    if not lock_ok:
                        continue

                    routers = ISPRouter.query.filter(
                        ISPRouter.is_multi_sim == True,  # noqa: E712
                    ).all()
                    now_utc = _dt.utcnow()
                    tz_name = os.getenv('TIMEZONE', 'Europe/London').strip() or 'Europe/London'
                    try:
                        tz = ZoneInfo(tz_name)
                    except Exception:
                        tz = ZoneInfo('Europe/London')
                    today = _dt.now(_tz.utc).astimezone(tz).date()

                    state_row = Setting.query.get('multi_sim_alert_state')
                    alert_state = {}
                    if state_row and state_row.value:
                        try:
                            parsed = _json.loads(state_row.value)
                            if isinstance(parsed, dict):
                                alert_state = parsed
                        except (ValueError, TypeError):
                            alert_state = {}
                    state_changed = False

                    for r in routers:
                        slots = get_sim_slots(r)
                        active_slot = next((s for s in slots if s['slot'] == r.active_sim), None)
                        metric = r.sim_quota_metric or 'total'

                        # Current unsaved usage segment for the active SIM (for per-SIM data limits)
                        seg_start = compute_slot_active_period_start(
                            now_utc,
                            last_switched_at=r.sim_last_switched_at,
                            usage_reset_at=active_slot.get('usage_reset_at') if active_slot else None,
                            created_at=getattr(r, 'created_at', None),
                        )
                        seg_u = query_isp_router_usage_bytes(r.id, seg_start)
                        seg_bytes = (
                            seg_u['download_bytes'] if metric == 'download'
                            else seg_u['upload_bytes'] if metric == 'upload'
                            else seg_u['total_bytes']
                        )
                        seg_gb = seg_bytes / BYTES_PER_GB

                        # 1. Evaluate per-SIM expiry & per-SIM data limit alerts (all multi-SIM routers)
                        alerts, new_state = evaluate_sim_alerts(
                            router_id=r.id,
                            router_name=r.name,
                            slots=slots,
                            active_sim=r.active_sim,
                            current_period_gb=seg_gb,
                            today=today,
                            alert_state=alert_state,
                        )
                        if new_state != alert_state:
                            alert_state = new_state
                            state_changed = True
                        for alert in alerts:
                            try:
                                sent = notify_watchdog_admins_sim_alert(alert)
                                logger.info(
                                    "Sent SIM %s alert for %s SIM %d to %d watchdog admin(s)",
                                    alert['kind'], r.name, alert['slot'], sent,
                                )
                            except Exception as exc:
                                logger.warning(
                                    "Failed to send SIM %s alert for %s SIM %d: %s",
                                    alert['kind'], r.name, alert['slot'], exc,
                                )

                        # 2. Automatic SIM switching (only when switch mode is enabled)
                        if r.sim_switch_mode not in ('periodic', 'quota', 'both'):
                            continue

                        used_gb = 0.0
                        if r.sim_switch_mode in ('quota', 'both') and r.sim_quota_gb:
                            since_dt = compute_quota_window_start(
                                now_utc,
                                window_mode=r.sim_quota_window or 'rolling_30d',
                                billing_day=r.sim_billing_day or 1,
                                last_switched_at=r.sim_last_switched_at,
                            )
                            u = query_isp_router_usage_bytes(r.id, since_dt)
                            metric_bytes = (
                                u['download_bytes'] if metric == 'download'
                                else u['upload_bytes'] if metric == 'upload'
                                else u['total_bytes']
                            )
                            used_gb = metric_bytes / BYTES_PER_GB

                        active_expired = bool(active_slot and is_sim_expired(active_slot, today=today))
                        do_switch, reason = should_auto_switch_sim(
                            is_multi_sim=True,
                            switch_mode=r.sim_switch_mode,
                            now_utc=now_utc,
                            last_switched_at=r.sim_last_switched_at,
                            switch_day=r.sim_switch_day,
                            switch_time=r.sim_switch_time,
                            quota_gb=r.sim_quota_gb,
                            used_gb=used_gb,
                            active_slot_expired=active_expired,
                        )
                        if not do_switch:
                            continue

                        target = next_sim_slot(r.active_sim, r.sim_count, slots, today=today)
                        if target is None or target == r.active_sim:
                            logger.warning(
                                "Multi-SIM auto-switch skipped for %s (%s): no other non-empty, unexpired SIM available",
                                r.name, reason,
                            )
                            continue

                        logger.info(
                            "Multi-SIM auto-switch triggered for %s (%s): SIM %d -> SIM %d (%s)",
                            r.name, r.gateway_ip, r.active_sim, target, reason,
                        )
                        res = switch_5g_router_sim(r, target)
                        if res.get('ok'):
                            updated_slots = accumulate_active_sim_usage(slots, r.active_sim, seg_gb)
                            r.sim_slots_json = _json.dumps(updated_slots)
                            r.active_sim = int(res.get('active_sim') or target)
                            if res.get('model') and res['model'] != 'unknown':
                                r.modem_model = res['model']
                            r.sim_last_switched_at = now_utc
                            db.session.commit()
                            logger.info(
                                "Multi-SIM auto-switch succeeded for %s: active_sim=%d operator=%s",
                                r.name, r.active_sim, res.get('operator'),
                            )
                        else:
                            logger.warning(
                                "Multi-SIM auto-switch failed for %s: %s",
                                r.name, res.get('error'),
                            )

                    if state_changed:
                        if state_row is None:
                            state_row = Setting(key='multi_sim_alert_state', value=_json.dumps(alert_state))
                            db.session.add(state_row)
                        else:
                            state_row.value = _json.dumps(alert_state)
                    db.session.commit()
                finally:
                    db.session.remove()
        except Exception as exc:
            logger.warning("Multi-SIM router sweep failed: %s", exc)

        heartbeat('multi-sim-sweep')
        time.sleep(interval)


def start_multi_sim_sweeper(app) -> None:
    enabled = os.getenv('MULTI_SIM_SWEEP_ENABLED', 'true').strip().lower()
    if enabled in {'0', 'false', 'no', 'off'}:
        return
    threading.Thread(
        target=_sweep_multi_sim_routers,
        args=(app,),
        daemon=True,
        name='multi-sim-sweep',
    ).start()