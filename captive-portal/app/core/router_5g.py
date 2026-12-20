"""
Multi-SIM 5G Router control & automatic SIM-switching logic.

Controls Ubuntu / Raspberry Pi OS 5G routers equipped with Quectel RM520N-GL
or RM502Q-AE modules on a Waveshare USB 3.2 Gen1 Dual-SIM 5G Dongle board
via SSH using the shared router key (/keys/tel_key).
"""

import json
import logging
import os
import subprocess
from datetime import datetime, timedelta
from typing import Optional, Tuple

logger = logging.getLogger(__name__)

ROUTER_SSH_KEY = os.getenv('ROUTER_SSH_KEY', '/keys/tel_key')
BYTES_PER_GB = 1024 ** 3


def compute_billing_cycle_start(now_utc: datetime, billing_day: int) -> datetime:
    """Return the naive-UTC start datetime (00:00) of the current monthly billing cycle."""
    day = max(1, min(28, int(billing_day or 1)))
    if now_utc.day >= day:
        return datetime(now_utc.year, now_utc.month, day, 0, 0, 0)
    # Previous month
    if now_utc.month == 1:
        return datetime(now_utc.year - 1, 12, day, 0, 0, 0)
    return datetime(now_utc.year, now_utc.month - 1, day, 0, 0, 0)


def compute_quota_window_start(
    now_utc: datetime,
    window_mode: str = 'rolling_30d',
    billing_day: int = 1,
    last_switched_at: Optional[datetime] = None,
) -> datetime:
    """Return the start datetime for evaluating the active SIM's quota."""
    if window_mode == 'billing_cycle':
        base = compute_billing_cycle_start(now_utc, billing_day)
    else:
        base = now_utc - timedelta(days=30)
    # If we already switched SIMs inside this window, only count usage since the switch
    # so we don't immediately ping-pong back to the previous SIM.
    if last_switched_at and last_switched_at > base:
        return last_switched_at
    return base


def should_auto_switch_sim(
    *,
    is_multi_sim: bool,
    switch_mode: str,
    now_utc: datetime,
    last_switched_at: Optional[datetime],
    switch_day: Optional[int] = None,
    switch_time: Optional[str] = None,
    quota_gb: Optional[float] = None,
    used_gb: float = 0.0,
    min_cooldown_hours: float = 1.0,
) -> Tuple[bool, str]:
    """Pure decision helper: return (should_switch, reason_string)."""
    if not is_multi_sim or switch_mode not in ('periodic', 'quota', 'both'):
        return False, ''

    if last_switched_at and (now_utc - last_switched_at).total_seconds() < min_cooldown_hours * 3600.0:
        return False, ''

    # 1. Periodic monthly switch (day 1..28 at HH:MM UTC)
    if switch_mode in ('periodic', 'both') and switch_day:
        try:
            day = max(1, min(28, int(switch_day)))
            hh, mm = (switch_time or '03:00').split(':', 1)
            sched_dt = datetime(now_utc.year, now_utc.month, day, int(hh), int(mm), 0)
            if now_utc >= sched_dt:
                if last_switched_at is None or last_switched_at < sched_dt:
                    return True, f"periodic schedule (day {day} {int(hh):02d}:{int(mm):02d} UTC)"
        except (ValueError, TypeError):
            pass

    # 2. Quota-based switch
    if switch_mode in ('quota', 'both') and quota_gb and float(quota_gb) > 0:
        if float(used_gb) >= float(quota_gb):
            return True, f"quota exceeded ({used_gb:.2f} GB >= {float(quota_gb):g} GB)"

    return False, ''


def get_sim_slots(router) -> list:
    """Return normalized list of SIM slot dicts for slots 1..sim_count.

    Each entry: {'slot': int, 'board': int, 'board_slot': int, 'label': str, 'apn': str, 'enabled': bool}
    """
    sim_count = max(2, int(getattr(router, 'sim_count', 2) or 2))
    raw_json = getattr(router, 'sim_slots_json', None)
    by_slot = {}
    if raw_json:
        try:
            parsed = json.loads(raw_json)
            if isinstance(parsed, list):
                for item in parsed:
                    if isinstance(item, dict) and str(item.get('slot', '')).isdigit():
                        s = int(item['slot'])
                        by_slot[s] = item
        except (ValueError, TypeError):
            pass

    slots = []
    for s in range(1, sim_count + 1):
        saved = by_slot.get(s, {})
        board = (s - 1) // 2 + 1
        board_slot = (s - 1) % 2 + 1
        default_label = (
            (getattr(router, 'sim1_label', None) or '') if s == 1
            else (getattr(router, 'sim2_label', None) or '') if s == 2
            else ''
        )
        default_apn = (
            (getattr(router, 'sim1_apn', None) or '') if s == 1
            else (getattr(router, 'sim2_apn', None) or '') if s == 2
            else ''
        )
        label = (saved.get('label') if 'label' in saved else default_label) or f'Board {board} – SIM {board_slot}'
        apn = (saved.get('apn') if 'apn' in saved else default_apn) or ''
        enabled = bool(saved.get('enabled', True))
        slots.append({
            'slot': s,
            'board': board,
            'board_slot': board_slot,
            'label': label.strip(),
            'apn': apn.strip(),
            'enabled': enabled,
        })
    return slots


def next_sim_slot(active_sim: int, sim_count: int = 2, slots: Optional[list] = None) -> int:
    """Return the next enabled SIM slot (1-based cycling across 1..sim_count)."""
    count = max(2, int(sim_count or 2))
    cur = int(active_sim or 1)
    if slots:
        enabled_set = {int(s['slot']) for s in slots if s.get('enabled', True)}
        for step in range(1, count + 1):
            cand = ((cur - 1 + step) % count) + 1
            if cand in enabled_set:
                return cand
    return (cur % count) + 1


def _run_5g_router_cmd(gateway_ip: str, remote_cmd: str, timeout: int = 35) -> dict:
    """SSH to an Ubuntu/Pi OS 5G router and parse JSON output from /usr/local/bin/bf-5g-sim."""
    key_path = os.getenv('ROUTER_SSH_KEY', ROUTER_SSH_KEY)
    if not os.path.exists(key_path):
        return {'ok': False, 'error': f'Router SSH key not found at {key_path}'}
    try:
        res = subprocess.run(
            [
                'ssh', '-i', key_path,
                '-o', 'StrictHostKeyChecking=no',
                '-o', 'ConnectTimeout=8',
                '-o', 'BatchMode=yes',
                f'root@{gateway_ip}',
                remote_cmd,
            ],
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return {'ok': False, 'error': f'SSH to {gateway_ip} timed out after {timeout}s'}
    except Exception as exc:
        return {'ok': False, 'error': str(exc)}

    out = (res.stdout or '').strip()
    err = (res.stderr or '').strip()
    if out:
        # Parse last JSON line if any warnings preceded it
        for line in reversed(out.splitlines()):
            line = line.strip()
            if line.startswith('{') and line.endswith('}'):
                try:
                    return json.loads(line)
                except ValueError:
                    pass
    if res.returncode != 0:
        return {'ok': False, 'error': err or out or f'exit code {res.returncode}'}
    return {'ok': True, 'raw': out}


def get_5g_router_status(router) -> dict:
    """Query live modem status (model, active SIM, operator, signal, WWAN IP) from a 5G router."""
    if not router or not router.gateway_ip:
        return {'ok': False, 'error': 'Router has no gateway IP'}
    return _run_5g_router_cmd(router.gateway_ip.strip(), '/usr/local/bin/bf-5g-sim status', timeout=20)


def switch_5g_router_sim(router, target_sim: int) -> dict:
    """Switch the 5G router to global SIM slot target_sim (1..sim_count) with its configured APN."""
    if not router or not router.gateway_ip:
        return {'ok': False, 'error': 'Router has no gateway IP'}
    sim_count = max(2, int(getattr(router, 'sim_count', 2) or 2))
    slot = int(target_sim)
    if slot < 1 or slot > sim_count:
        return {'ok': False, 'error': f'Invalid SIM slot {target_sim} (valid: 1..{sim_count})'}
    slots = {s['slot']: s for s in get_sim_slots(router)}
    apn = (slots.get(slot, {}).get('apn') or '')
    apn_clean = apn.strip().replace("'", "").replace('"', '').replace(';', '')
    cmd = f"/usr/local/bin/bf-5g-sim switch {slot} '{apn_clean}'"
    return _run_5g_router_cmd(router.gateway_ip.strip(), cmd, timeout=45)
