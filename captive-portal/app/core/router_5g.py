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
from datetime import date, datetime, timedelta
from typing import Optional, Tuple

logger = logging.getLogger(__name__)

ROUTER_SSH_KEY = os.getenv('ROUTER_SSH_KEY', '/keys/tel_key')
BYTES_PER_GB = 1024 ** 3

SIM_STATUS_VALUES = ('empty', 'no_expiry', 'expires')
SIM_EXPIRY_WARN_DAYS = (14, 7, 1, 0)
SIM_DATA_WARN_PCTS = (80, 95, 100)


def default_sim_location(board: int, board_slot: int) -> str:
    """Return a clear default physical location description for a Waveshare Dual-SIM slot."""
    return f"Waveshare #{board} – SIM{board_slot} slot (silkscreen SIM{board_slot} / UIM{board_slot})"


def parse_sim_expiry_date(raw) -> Optional[date]:
    """Parse a YYYY-MM-DD expiry date string (or date/datetime) into a date object."""
    if not raw:
        return None
    if isinstance(raw, datetime):
        return raw.date()
    if isinstance(raw, date):
        return raw
    try:
        return datetime.strptime(str(raw).strip()[:10], '%Y-%m-%d').date()
    except (ValueError, TypeError):
        return None


def parse_iso_utc(raw) -> Optional[datetime]:
    """Parse an ISO-8601 UTC timestamp string into a naive UTC datetime."""
    if not raw:
        return None
    if isinstance(raw, datetime):
        return raw.replace(tzinfo=None)
    try:
        s = str(raw).strip().rstrip('Z')
        return datetime.fromisoformat(s).replace(tzinfo=None)
    except (ValueError, TypeError):
        return None


def is_sim_expired(slot: dict, today: Optional[date] = None) -> bool:
    """Return True if the slot has an expiry date that has already passed."""
    if slot.get('sim_status') != 'expires':
        return False
    exp = parse_sim_expiry_date(slot.get('expiry_date'))
    if exp is None:
        return False
    ref_day = today or datetime.utcnow().date()
    return exp < ref_day


def is_sim_slot_eligible_for_auto_switch(slot: dict, today: Optional[date] = None) -> bool:
    """Return True if a slot can be selected by automatic SIM switching."""
    if not slot.get('enabled', True):
        return False
    if slot.get('sim_status') == 'empty':
        return False
    if is_sim_expired(slot, today=today):
        return False
    return True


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
    active_slot_expired: bool = False,
) -> Tuple[bool, str]:
    """Pure decision helper: return (should_switch, reason_string)."""
    if not is_multi_sim or switch_mode not in ('periodic', 'quota', 'both'):
        return False, ''

    if last_switched_at and (now_utc - last_switched_at).total_seconds() < min_cooldown_hours * 3600.0:
        return False, ''

    # 0. Active SIM has expired — move off it immediately
    if active_slot_expired:
        return True, "active SIM expired"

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

    Each entry:
      {
        'slot': int,
        'board': int,
        'board_slot': int,
        'label': str,
        'apn': str,
        'location': str,
        'sim_status': 'empty' | 'no_expiry' | 'expires',
        'expiry_date': Optional[str],   # 'YYYY-MM-DD' when sim_status == 'expires'
        'data_limit_gb': Optional[float],
        'data_used_gb': float,          # accumulated GB from prior active periods
        'usage_reset_at': Optional[str],
        'enabled': bool,
      }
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
        location = (saved.get('location') or '').strip() or default_sim_location(board, board_slot)

        raw_status = (saved.get('sim_status') or '').strip()
        exp_date_obj = parse_sim_expiry_date(saved.get('expiry_date'))
        if raw_status in SIM_STATUS_VALUES:
            sim_status = raw_status
        elif exp_date_obj is not None:
            sim_status = 'expires'
        else:
            sim_status = 'no_expiry'

        expiry_date = exp_date_obj.isoformat() if (sim_status == 'expires' and exp_date_obj is not None) else None
        if sim_status == 'expires' and expiry_date is None:
            sim_status = 'no_expiry'

        data_limit_gb = None
        if sim_status != 'empty' and saved.get('data_limit_gb') not in (None, ''):
            try:
                lim = float(saved['data_limit_gb'])
                if lim > 0:
                    data_limit_gb = lim
            except (ValueError, TypeError):
                pass

        data_used_gb = 0.0
        if saved.get('data_used_gb') not in (None, ''):
            try:
                data_used_gb = max(0.0, float(saved['data_used_gb']))
            except (ValueError, TypeError):
                pass

        usage_reset_at = (saved.get('usage_reset_at') or '').strip() or None
        enabled = False if sim_status == 'empty' else bool(saved.get('enabled', True))

        slots.append({
            'slot': s,
            'board': board,
            'board_slot': board_slot,
            'label': label.strip(),
            'apn': apn.strip(),
            'location': location,
            'sim_status': sim_status,
            'expiry_date': expiry_date,
            'data_limit_gb': data_limit_gb,
            'data_used_gb': data_used_gb,
            'usage_reset_at': usage_reset_at,
            'enabled': enabled,
        })
    return slots


def next_sim_slot(
    active_sim: int,
    sim_count: int = 2,
    slots: Optional[list] = None,
    today: Optional[date] = None,
) -> Optional[int]:
    """Return the next eligible SIM slot (1-based cycling across 1..sim_count).

    Skips disabled, empty, and expired slots when ``slots`` is provided.
    Returns None if ``slots`` is provided and no slot is eligible.
    """
    count = max(2, int(sim_count or 2))
    cur = int(active_sim or 1)
    if slots is not None:
        eligible_set = {
            int(s['slot'])
            for s in slots
            if is_sim_slot_eligible_for_auto_switch(s, today=today)
        }
        for step in range(1, count + 1):
            cand = ((cur - 1 + step) % count) + 1
            if cand in eligible_set:
                return cand
        return None
    return (cur % count) + 1


def compute_slot_active_period_start(
    now_utc: datetime,
    last_switched_at: Optional[datetime],
    usage_reset_at: Optional[str] = None,
    created_at: Optional[datetime] = None,
) -> datetime:
    """Return the naive-UTC start timestamp for the active SIM's current unsaved usage segment."""
    candidates = [dt for dt in (last_switched_at, parse_iso_utc(usage_reset_at)) if dt is not None]
    if candidates:
        return max(candidates)
    if created_at is not None:
        return created_at.replace(tzinfo=None)
    return now_utc - timedelta(days=30)


def slot_effective_used_gb(slot: dict, active_sim: int, current_period_gb: float = 0.0) -> float:
    """Return total accumulated GB for a slot, including the current active segment if active."""
    base = max(0.0, float(slot.get('data_used_gb') or 0.0))
    if int(slot.get('slot', 0)) == int(active_sim or 0):
        base += max(0.0, float(current_period_gb or 0.0))
    return base


def accumulate_active_sim_usage(slots: list, active_sim: int, delta_gb: float) -> list:
    """Add ``delta_gb`` to the outgoing active SIM's ``data_used_gb`` and return updated slots."""
    add = max(0.0, float(delta_gb or 0.0))
    updated = []
    for s in slots:
        copy = dict(s)
        if int(copy.get('slot', 0)) == int(active_sim or 0) and copy.get('sim_status') != 'empty':
            copy['data_used_gb'] = round(max(0.0, float(copy.get('data_used_gb') or 0.0)) + add, 4)
        updated.append(copy)
    return updated


def evaluate_sim_alerts(
    *,
    router_id: int,
    router_name: str,
    slots: list,
    active_sim: int,
    current_period_gb: float,
    today: date,
    alert_state: Optional[dict] = None,
) -> Tuple[list, dict]:
    """Pure alert evaluator for per-SIM expiry dates and per-SIM data limits.

    Returns ``(alerts_to_send, updated_alert_state)`` where each alert is a dict
    ready for ``notify_watchdog_admins_sim_alert(alert)``.
    Deduplication keys include the slot's expiry date / data limit / usage_reset_at
    so replacing a SIM or updating its expiry/limit automatically re-arms alerts.
    """
    state = dict(alert_state or {})
    alerts = []

    for sl in slots:
        if sl.get('sim_status') == 'empty':
            continue

        slot_num = int(sl['slot'])
        board = int(sl.get('board') or ((slot_num - 1) // 2 + 1))
        board_slot = int(sl.get('board_slot') or ((slot_num - 1) % 2 + 1))
        label = sl.get('label') or f'Board {board} – SIM {board_slot}'
        location = sl.get('location') or default_sim_location(board, board_slot)
        is_active = (slot_num == int(active_sim or 0))

        # 1. Expiry alerts (evaluated for both active and standby SIMs)
        if sl.get('sim_status') == 'expires' and sl.get('expiry_date'):
            exp = parse_sim_expiry_date(sl['expiry_date'])
            if exp is not None:
                days_left = (exp - today).days
                stage = None
                if days_left < 0:
                    stage = 'expired'
                elif days_left == 0:
                    stage = '0d'
                elif days_left == 1:
                    stage = '1d'
                elif days_left <= 7:
                    stage = '7d'
                elif days_left <= 14:
                    stage = '14d'

                if stage is not None:
                    dedup_key = f"r{router_id}:s{slot_num}:exp:{exp.isoformat()}:{stage}"
                    if not state.get(dedup_key):
                        state[dedup_key] = today.isoformat()
                        alerts.append({
                            'kind': 'expiry',
                            'severity': 'critical' if stage in ('expired', '0d', '1d') else 'warning',
                            'router_id': router_id,
                            'router_name': router_name,
                            'slot': slot_num,
                            'board': board,
                            'board_slot': board_slot,
                            'label': label,
                            'location': location,
                            'is_active': is_active,
                            'expiry_date': exp.isoformat(),
                            'days_left': days_left,
                            'stage': stage,
                        })

        # 2. Per-SIM data limit alerts
        limit_gb = sl.get('data_limit_gb')
        if limit_gb is not None and float(limit_gb) > 0:
            limit_f = float(limit_gb)
            used_gb = slot_effective_used_gb(sl, active_sim, current_period_gb)
            pct = (used_gb / limit_f) * 100.0
            crossed = None
            for thr in sorted(SIM_DATA_WARN_PCTS, reverse=True):
                if pct >= thr:
                    crossed = thr
                    break
            if crossed is not None:
                reset_tag = sl.get('usage_reset_at') or ''
                dedup_key = f"r{router_id}:s{slot_num}:data:{limit_f:g}:{reset_tag}:{crossed}"
                if not state.get(dedup_key):
                    state[dedup_key] = today.isoformat()
                    alerts.append({
                        'kind': 'data_limit',
                        'severity': 'critical' if crossed >= 95 else 'warning',
                        'router_id': router_id,
                        'router_name': router_name,
                        'slot': slot_num,
                        'board': board,
                        'board_slot': board_slot,
                        'label': label,
                        'location': location,
                        'is_active': is_active,
                        'used_gb': round(used_gb, 2),
                        'limit_gb': limit_f,
                        'pct': round(pct, 1),
                        'threshold': crossed,
                    })

    return alerts, state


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
