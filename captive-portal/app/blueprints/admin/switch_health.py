"""
Admin — Switch Health Monitoring (spec section 12 / CODEBASE section 9).

Routes:
  GET  /admin/switch-health          switch health page
  GET  /admin/switch-health/data     AJAX: run health commands on all switches
  GET  /admin/switch-health/rps      return saved RPS settings
  POST /admin/switch-health/rps      save RPS connected flag for a switch
"""

import json
import logging
import os
import re
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from zoneinfo import ZoneInfo

from flask import Blueprint, jsonify, render_template, request
from flask_login import login_required

from extensions import db
from models import Setting
from core.auth import permission_required
from core.switch import get_switch_hosts, run_switch_command

logger = logging.getLogger(__name__)

switch_health_bp = Blueprint('switch_health', __name__)

_SWITCH_RPS_FILE = '/watchdog-data/switch_rps.json'
_SWITCH_HEALTH_CACHE_KEY = 'switch_health_cache'

_SECTION_CMD_MAP = {
    'power': 'power',
    'fan': 'fan',
    'environment': 'environment',
}
_SUMMARY_CMDS = ('device', 'cpu-usage', 'memory', 'version')
_SECTION_HEADER_RE = re.compile(
    r'^(?:[^\n]*?[>\]])?\s*display\s+(power|fan|environment|device|cpu-usage|memory|version)\s*$',
    re.IGNORECASE | re.MULTILINE,
)


def _format_health_timestamp(iso_str):
    """Format an ISO-8601 UTC timestamp in the configured display TIMEZONE."""
    if not iso_str:
        return None
    try:
        dt = datetime.fromisoformat(iso_str)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        tz_name = os.getenv('TIMEZONE', 'Europe/London').strip() or 'Europe/London'
        try:
            tz = ZoneInfo(tz_name)
        except Exception:
            tz = ZoneInfo('Europe/London')
        return dt.astimezone(tz).strftime('%d %b %Y %H:%M:%S %Z')
    except Exception:
        return iso_str


def _parse_combined_health_output(raw: str) -> dict:
    """Split a single-session Comware SSH output into power/fan/environment/diagnostic sections."""
    sections = {'power': None, 'fan': None, 'environment': None, 'diagnostic': None}
    if not raw:
        return sections

    text = raw.replace('\r\n', '\n').replace('\r', '\n')
    matches = list(_SECTION_HEADER_RE.finditer(text))
    if not matches:
        return sections

    summary_parts = []
    for idx, match in enumerate(matches):
        cmd_key = match.group(1).lower()
        start = match.end()
        end = matches[idx + 1].start() if idx + 1 < len(matches) else len(text)
        body = text[start:end]
        # Strip trailing Comware prompt / quit line
        body = re.sub(r'\n?<[^>\n]+>\s*(?:quit\s*)?$', '', body, flags=re.IGNORECASE)
        body = body.strip()
        if not body:
            continue
        if cmd_key in _SECTION_CMD_MAP:
            sections[_SECTION_CMD_MAP[cmd_key]] = body
        elif cmd_key in _SUMMARY_CMDS:
            summary_parts.append(f'=== display {cmd_key} ===\n{body}')

    if summary_parts:
        sections['diagnostic'] = '\n\n'.join(summary_parts)

    return sections


def _load_switch_health_cache():
    """Load the last cached switch health snapshot from Setting."""
    try:
        raw = Setting.get_value(_SWITCH_HEALTH_CACHE_KEY)
        if not raw:
            return None
        payload = json.loads(raw)
        switches = payload.get('switches')
        fetched_at = payload.get('fetched_at')
        if not isinstance(switches, dict) or not switches:
            return None
        return {
            'cached': True,
            'fetched_at': fetched_at,
            'fetched_at_display': _format_health_timestamp(fetched_at),
            'timestamp': _format_health_timestamp(fetched_at) or fetched_at,
            'switches': switches,
            'errors': {},
        }
    except Exception as exc:
        logger.warning("Failed to load switch health cache: %s", exc)
        return None


def _save_switch_health_cache(switches: dict, fetched_at_iso: str) -> None:
    """Persist the latest switch health snapshot in Setting."""
    try:
        serialized = json.dumps({'fetched_at': fetched_at_iso, 'switches': switches})
        setting = Setting.query.get(_SWITCH_HEALTH_CACHE_KEY)
        if setting is None:
            setting = Setting(key=_SWITCH_HEALTH_CACHE_KEY, value=serialized)
            db.session.add(setting)
        else:
            setting.value = serialized
        db.session.commit()
    except Exception as exc:
        logger.warning("Failed to save switch health cache: %s", exc)
        db.session.rollback()


def _load_rps_settings() -> dict:
    try:
        with open(_SWITCH_RPS_FILE) as f:
            return json.load(f)
    except Exception:
        return {}


def _save_rps_settings(data: dict) -> None:
    tmp = _SWITCH_RPS_FILE + '.tmp'
    with open(tmp, 'w') as f:
        json.dump(data, f)
    os.replace(tmp, _SWITCH_RPS_FILE)


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------

@switch_health_bp.route('/switch-health')
@login_required
@permission_required('manage_switch_ports')
def switch_health():
    switch_hosts = get_switch_hosts()
    return render_template(
        'admin_switch_health.html',
        switch_hosts=switch_hosts,
        cached_health=_load_switch_health_cache(),
    )


@switch_health_bp.route('/switch-health/data')
@login_required
@permission_required('manage_switch_ports')
def switch_health_data():
    """AJAX: run hardware health commands on all HP5130 switches in one SSH session per switch."""
    if request.args.get('cached', '').strip().lower() in ('1', 'true', 'yes'):
        cached = _load_switch_health_cache()
        if cached:
            return jsonify(cached)
        return jsonify({
            'cached': True,
            'fetched_at': None,
            'fetched_at_display': None,
            'timestamp': '',
            'switches': {},
            'errors': {},
        })

    try:
        switch_hosts = get_switch_hosts()
        previous = _load_switch_health_cache() or {}
        prev_switches = previous.get('switches') or {}

        # Single SSH session per switch with fast summary commands (~1-2s total)
        # instead of `display diagnostic-information` (which dumps megabytes and
        # takes 30-60s+ on busy switches).
        combined_cmd = (
            'display power\n'
            'display fan\n'
            'display environment\n'
            'display device\n'
            'display cpu-usage\n'
            'display memory\n'
            'display version'
        )
        ssh_timeout = int(os.getenv('SWITCH_HEALTH_SSH_TIMEOUT', '30'))

        def _fetch_switch(host):
            out = run_switch_command(
                host,
                combined_cmd,
                extra_input='',
                disable_paging=True,
                timeout=ssh_timeout,
            )
            if not out:
                return host, None
            parsed = _parse_combined_health_output(out)
            if not any(parsed.values()):
                return host, None
            return host, parsed

        live_results = {}
        if switch_hosts:
            with ThreadPoolExecutor(max_workers=max(1, min(len(switch_hosts), 6))) as pool:
                futures = [pool.submit(_fetch_switch, h) for h in switch_hosts]
                for fut in as_completed(futures):
                    h, parsed = fut.result()
                    live_results[h] = parsed

        fetched_at = datetime.now(timezone.utc).isoformat()
        results = {}
        cache_to_save = dict(prev_switches)
        errors = {}
        any_success = False

        for host in switch_hosts:
            parsed = live_results.get(host)
            if parsed is not None:
                results[host] = parsed
                cache_to_save[host] = parsed
                any_success = True
            else:
                errors[host] = 'Failed to retrieve live health data from this switch.'
                if host in prev_switches:
                    results[host] = prev_switches[host]
                else:
                    results[host] = None

        if any_success:
            _save_switch_health_cache(cache_to_save, fetched_at)

        display_ts = _format_health_timestamp(fetched_at)
        return jsonify({
            'cached': False,
            'fetched_at': fetched_at,
            'fetched_at_display': display_ts,
            'timestamp': display_ts,
            'switches': results,
            'errors': errors,
        })
    except Exception as exc:
        logger.exception("switch_health_data error")
        return jsonify({'error': str(exc), 'switches': {}, 'timestamp': ''}), 500


@switch_health_bp.route('/switch-health/rps', methods=['GET'])
@login_required
@permission_required('manage_switch_ports')
def rps_get():
    return jsonify(_load_rps_settings())


@switch_health_bp.route('/switch-health/rps', methods=['POST'])
@login_required
@permission_required('manage_switch_ports')
def rps_set():
    from flask import request
    data = request.get_json(silent=True) or {}
    host = (data.get('host') or '').strip()
    rps  = bool(data.get('rps'))
    if not host:
        return jsonify({'ok': False, 'error': 'missing host'}), 400
    settings = _load_rps_settings()
    settings[host] = rps
    try:
        _save_rps_settings(settings)
    except Exception as exc:
        return jsonify({'ok': False, 'error': str(exc)}), 500
    return jsonify({'ok': True})
