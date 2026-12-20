"""
Admin — Traffic Viewer (spec section 12 / CODEBASE section 10).

Routes:
  GET /admin/traffic    DNS lookup traffic enriched with user and NAT port data
"""

import json
import logging
import os

from datetime import datetime, timedelta

from flask import Blueprint, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required

from extensions import db
from models import Admin, Setting
from core.auth import permission_required

logger = logging.getLogger(__name__)

traffic_bp = Blueprint('traffic', __name__)


def _pi_self_ips(_cache={}):
    """This host's IPs (web runs host-network, so these are the Pi's own addresses)."""
    import time as _time
    now = _time.time()
    if _cache.get('ts', 0) + 300 > now:
        return _cache['ips']
    import socket as _socket, fcntl as _fcntl, struct as _struct
    ips = {'127.0.0.1', '::1'}
    try:
        with _socket.socket(_socket.AF_INET, _socket.SOCK_DGRAM) as s:
            for _idx, ifname in _socket.if_nameindex():
                try:
                    ips.add(_socket.inet_ntoa(_fcntl.ioctl(
                        s.fileno(), 0x8915,  # SIOCGIFADDR
                        _struct.pack('256s', ifname.encode()[:15]))[20:24]))
                except OSError:
                    continue
    except Exception:
        pass
    for env in ('PORTAL_IP', 'HIJACK_DNS_IP'):
        val = os.getenv(env, '').strip()
        if val:
            ips.add(val)
    _cache.update(ts=now, ips=ips)
    return ips


def _infra_ips(_cache={}):
    """Router/switch/infrastructure addresses, derived from env and the ISP router table."""
    import time as _time
    now = _time.time()
    if _cache.get('ts', 0) + 300 > now:
        return _cache['ips']
    ips = set()
    for env in ('MGMT_GATEWAY', 'UNREGISTERED_GW', 'UDM_HOST', 'TEL_HOST'):
        val = os.getenv(env, '').strip()
        if val:
            ips.add(val)
    ips.update(h for h in os.getenv('SWITCH_HOSTS', '').split() if h)
    octets = [int(b) for b in os.getenv('SWITCH_HOSTS_BYTES', '').split(',') if b.strip().isdigit()]
    if not octets:
        # fall back to the last octet of each switch management IP
        for host in os.getenv('SWITCH_HOSTS', '').split():
            tail = host.rsplit('.', 1)[-1]
            if tail.isdigit():
                octets.append(int(tail))
    net_word = os.getenv('NETWORK_WORD', '192.168').strip()
    try:
        import ipaddress
        from models import ISPRouter, VlanMapping
        for vm in VlanMapping.query.all():
            if vm.vlan_id:
                for octet in octets:
                    ips.add(f'{net_word}.{vm.vlan_id}.{octet}')
        for router in ISPRouter.query.all():
            if router.gateway_ip:
                ips.add(router.gateway_ip.strip())
            if router.switch_host:
                ips.add(router.switch_host.strip())
            if router.subnet:
                net = ipaddress.ip_network(router.subnet, strict=False)
                for octet in octets:
                    ips.add(str(net.network_address + octet))
    except Exception as exc:
        logger.debug('infra IP derivation from DB failed: %s', exc)
    _cache.update(ts=now, ips=ips)
    return ips

ALL_COLUMNS = [
    ('lookup_id',        'ID'),
    ('lookup_timestamp', 'Time'),
    ('client_ip',        'Client IP'),
    ('lan_src_port',     'LAN Port'),
    ('domain_name',      'Domain'),
    ('domain_ip',        'Domain IP'),
    ('src_mac',          'MAC Address'),
    ('user_email',       'User Email'),
    ('user_first_name',  'First Name'),
    ('user_last_name',   'Last Name'),
    ('wan_src_port',     'WAN Port'),
    ('dst_port',         'Dest Port'),
    ('traffic_source', 'Source'),
]

_DEFAULT_COLUMNS = [
    'lookup_timestamp', 'client_ip', 'domain_name', 'domain_ip',
    'user_email', 'user_first_name', 'dst_port',
]


def _parse_date(s: str):
    for fmt in ('%Y-%m-%d %H:%M:%S', '%Y-%m-%d %H:%M', '%Y-%m-%d'):
        try:
            return datetime.strptime(s.strip(), fmt)
        except ValueError:
            continue
    return None


@traffic_bp.route('/traffic')
@login_required
@permission_required('view_traffic')
def traffic():
    """Independent, server-side paged DNS and NAT traffic tables.

    Filters travel in the URL rather than silently being restored from saved
    settings. A page with no filter parameters always starts unfiltered.
    Sorting/paging works on each table separately, for both JS and plain GETs.
    """
    from sqlalchemy import text

    valid_cols = {col for col, _ in ALL_COLUMNS}
    settings = {}
    if current_user.traffic_viewer_settings:
        try:
            data = json.loads(current_user.traffic_viewer_settings)
            if isinstance(data, dict):
                settings = data
        except (TypeError, ValueError):
            pass

    if request.args.get('reset') == '1':
        # Older versions persisted search filters in Admin.traffic_viewer_settings.
        # A plain link to /traffic would load these again. Explicitly remove them.
        try:
            admin = Admin.query.get(int(current_user.id))
            if admin:
                data = json.loads(admin.traffic_viewer_settings or '{}')
                if not isinstance(data, dict):
                    data = {}
                data.pop('filters', None)
                data.pop('sort_col', None)
                data.pop('sort_order', None)
                data.pop('dns_sort', None)
                data.pop('dns_order', None)
                data.pop('nat_sort', None)
                data.pop('nat_order', None)
                admin.traffic_viewer_settings = json.dumps(data)
                db.session.commit()
        except Exception:
            db.session.rollback()
            logger.exception('Unable to clear saved traffic filters')
            # Still display unfiltered results; do not allow stale filters back.
        return redirect(url_for('admin.traffic.traffic'))

    # Keep column and row-count preferences but never implicitly reapply an old
    # search. Values in the query string are the only active filters.
    raw_columns = request.args.getlist('columns') if 'columns' in request.args else settings.get('columns', _DEFAULT_COLUMNS)
    if not isinstance(raw_columns, (list, tuple)):
        raw_columns = _DEFAULT_COLUMNS
    selected_columns = [col for col in raw_columns if col in valid_cols]
    if not selected_columns:
        selected_columns = list(_DEFAULT_COLUMNS)

    raw_page_size = request.args.get('per_page', type=int)
    if raw_page_size is None:
        raw_page_size = settings.get('per_page', 50)
    try:
        per_page = min(max(int(raw_page_size), 10), 500)
    except (TypeError, ValueError):
        per_page = 50

    filters = {}
    for name, _ in ALL_COLUMNS:
        val = request.args.get('filter_' + name, '').strip()[:200]
        if val:
            filters[name] = val

    def sort_state(kind):
        col = request.args.get(kind + '_sort', 'lookup_timestamp')
        direction = request.args.get(kind + '_order', 'desc').lower()
        if col not in valid_cols:
            col = 'lookup_timestamp'
        if direction not in ('asc', 'desc'):
            direction = 'desc'
        page = request.args.get(kind + '_page', 1, type=int)
        page = min(max(page or 1, 1), 100000)
        return {'sort': col, 'order': direction, 'page': page}

    dns_state = sort_state('dns')
    nat_state = sort_state('nat')

    # Save layout only upon explicit form submission; never save active filters.
    # This also avoids DB writes during the 60-second AJAX auto-refresh.
    if request.args.get('save') == '1':
        try:
            admin = Admin.query.get(int(current_user.id))
            if admin:
                data = json.loads(admin.traffic_viewer_settings or '{}')
                if not isinstance(data, dict):
                    data = {}
                data.update(columns=selected_columns, per_page=per_page)
                data.pop('filters', None)
                admin.traffic_viewer_settings = json.dumps(data)
                db.session.commit()
        except Exception:
            db.session.rollback()
            logger.exception('Unable to save traffic viewer layout')

    self_ips = sorted(_pi_self_ips() | _infra_ips())
    # A cheap probe avoids COUNT(*) over unbounded log tables on every refresh.
    has_dns = db.session.execute(text('SELECT EXISTS(SELECT 1 FROM dns_lookups LIMIT 1)')).scalar()
    has_nat = db.session.execute(text('SELECT EXISTS(SELECT 1 FROM nat_sessions LIMIT 1)')).scalar()
    using_dns_fallback = not (has_dns or has_nat)

    dns_base = '''
        SELECT l.id AS lookup_id,
               l.lookup_timestamp AS lookup_timestamp,
               host(l.client_ip::inet) AS client_ip,
               l.client_port AS lan_src_port,
               l.domain_name AS domain_name,
               host(l.resolved_ip::inet) AS domain_ip,
               NULL::text AS src_mac,
               NULL::integer AS wan_src_port,
               NULL::integer AS dst_port,
               'dns'::text AS traffic_source
        FROM dns_lookups l
    '''
    nat_base = '''
        SELECT n.id AS lookup_id,
               n.session_start AS lookup_timestamp,
               host(n.src_ip) AS client_ip,
               n.src_port AS lan_src_port,
               NULL::text AS domain_name,
               host(n.dst_ip) AS domain_ip,
               n.src_mac::text AS src_mac,
               n.wan_src_port AS wan_src_port,
               n.dst_port AS dst_port,
               'nat'::text AS traffic_source
        FROM nat_sessions n
    '''

    fallback_base = '''
        SELECT p.session_id AS lookup_id,
               p.session_start AS lookup_timestamp,
               p.src_ip::text AS client_ip,
               NULL::integer AS lan_src_port,
               p.domain_name AS domain_name,
               NULL::text AS domain_ip,
               p.src_mac::text AS src_mac,
               NULL::integer AS wan_src_port,
               p.dst_port AS dst_port,
               'pihole'::text AS traffic_source,
               p.user_email, p.user_first_name, p.user_last_name
        FROM pihole_blocked_enriched p
    '''
    # Only columns that exist in the initial (pre-ownership-join) row can be
    # searched/sorted before pagination. This matters for large traffic tables.
    raw_cols = set(valid_cols) - {'user_email', 'user_first_name', 'user_last_name'}
    base_cols = {'dns': raw_cols - {'src_mac'},
                 'nat': raw_cols - {'domain_name'}, 'pihole': raw_cols}

    def filter_sql(alias, active, params):
        clauses = []
        for index, (name, value) in enumerate(active.items()):
            key = 'search_' + str(index)
            col = f'{alias}.{name}'  # name comes from the fixed ALL_COLUMNS whitelist
            if name == 'lookup_timestamp':
                lower = value.lower()
                if ' to ' in lower:
                    parts = lower.split(' to ', 1)
                    start, end = _parse_date(parts[0]), _parse_date(parts[1])
                    if start and end:
                        clauses += [f'{col} >= :{key}_start', f'{col} < :{key}_end']
                        params[key + '_start'] = start
                        params[key + '_end'] = end + timedelta(days=1)
                    else:
                        clauses.append('FALSE')
                elif value.startswith(('>', '<')):
                    date = _parse_date(value[1:])
                    if date:
                        clauses.append(f'{col} {value[0]} :{key}')
                        params[key] = date
                    else:
                        clauses.append('FALSE')
                else:
                    date = _parse_date(value)
                    if date:
                        clauses += [f'{col} >= :{key}_start', f'{col} < :{key}_end']
                        params[key + '_start'] = date
                        params[key + '_end'] = date + timedelta(days=1)
                    else:
                        clauses.append('FALSE')
            else:
                params[key] = value if '%' in value else '%' + value + '%'
                clauses.append(f'CAST({col} AS text) ILIKE :{key}')
        return clauses

    def order_sql(alias, state):
        col = state['sort']
        direction = state['order'].upper()
        # Timestamp + ID provide stable ties when paginating.
        sort_value = f'({alias}.{col})::inet' if col in ('client_ip', 'domain_ip') else f'{alias}.{col}'
        return (f'{sort_value} {direction} NULLS LAST, '
                f'{alias}.lookup_timestamp DESC NULLS LAST, '
                f'{alias}.lookup_id DESC')

    enrichment_joins = '''
        LEFT JOIN LATERAL (
            SELECT lease.mac_address FROM ip_leases lease
            WHERE b.traffic_source = 'dns'
              AND lease.ip_address = b.client_ip
              AND lease.lease_start <= b.lookup_timestamp
              AND lease.lease_expiry > b.lookup_timestamp
            ORDER BY lease.lease_start DESC LIMIT 1
        ) lse ON TRUE
        LEFT JOIN LATERAL (
            SELECT own.user_id FROM device_ownership own
            WHERE own.mac_address = COALESCE(b.src_mac, lse.mac_address::text)
              AND own.start_datetime <= b.lookup_timestamp
              AND (own.end_datetime IS NULL OR own.end_datetime > b.lookup_timestamp)
            ORDER BY own.start_datetime DESC LIMIT 1
        ) own ON TRUE
        LEFT JOIN users u ON u.id = own.user_id
        -- Domain resolution is performed after paging in the usual request
        -- path: this lateral probe runs only for the displayed NAT rows.
        LEFT JOIN LATERAL (
            SELECT r.domain_name FROM dns_resolutions r
            WHERE b.traffic_source = 'nat'
              AND r.resolved_ip = b.domain_ip::inet
              AND r.last_seen >= b.lookup_timestamp - INTERVAL '12 hours'
              AND r.last_seen <= b.lookup_timestamp + INTERVAL '12 hours'
            ORDER BY ABS(EXTRACT(EPOCH FROM (r.last_seen - b.lookup_timestamp)))
            LIMIT 1
        ) natdns ON TRUE
    '''
    enriched_select = '''
        SELECT b.lookup_id, b.lookup_timestamp, b.client_ip, b.lan_src_port,
               COALESCE(b.domain_name, natdns.domain_name) AS domain_name, b.domain_ip,
               COALESCE(b.src_mac, lse.mac_address::text)::text AS src_mac,
               u.email AS user_email, u.first_name AS user_first_name,
               u.last_name AS user_last_name,
               b.wan_src_port, b.dst_port, b.traffic_source
        FROM {base} b
        {joins}
    '''

    def fetch_table(kind, state):
        source = 'pihole' if kind == 'dns' and using_dns_fallback else kind
        if kind == 'nat' and using_dns_fallback:
            return {'rows': [], 'has_next': False, 'error': None, **state}
        base = {'dns': dns_base, 'nat': nat_base, 'pihole': fallback_base}[source]
        params = {'limit': per_page + 1, 'offset': (state['page'] - 1) * per_page}
        can_prepage = set(filters).issubset(base_cols[source]) and state['sort'] in base_cols[source]
        try:
            if source == 'pihole':
                # Fallback view already contains user fields (there are no
                # native DNS/NAT records yet).
                predicate = filter_sql('b', filters, params)
                if self_ips:
                    params['self_ips'] = self_ips
                    predicate.append('b.client_ip <> ALL(:self_ips)')
                sql = f'''
                    SELECT * FROM ({base}) b
                    WHERE {' AND '.join(predicate) if predicate else 'TRUE'}
                    ORDER BY {order_sql('b', state)}
                    LIMIT :limit OFFSET :offset
                '''
            elif can_prepage:
                predicate = filter_sql('b', filters, params)
                if self_ips:
                    params['self_ips'] = self_ips
                    predicate.append('b.client_ip <> ALL(:self_ips)')
                sql = f'''
                    WITH page AS MATERIALIZED (
                        SELECT * FROM ({base}) b
                        WHERE {' AND '.join(predicate) if predicate else 'TRUE'}
                        ORDER BY {order_sql('b', state)}
                        LIMIT :limit OFFSET :offset
                    )
                    SELECT * FROM (
                        {enriched_select.format(base='page', joins=enrichment_joins)}
                    ) e
                    ORDER BY {order_sql('e', state)}
                '''
            else:
                # User/MAC enrichment filters and sorts must run before LIMIT.
                # These are slower than the common indexed timestamp path.
                predicate = filter_sql('e', filters, params)
                if self_ips:
                    params['self_ips'] = self_ips
                    predicate.append('e.client_ip <> ALL(:self_ips)')
                enriched = enriched_select.format(base=f'({base})', joins=enrichment_joins)
                sql = f'''
                    SELECT * FROM ({enriched}) e
                    WHERE {' AND '.join(predicate) if predicate else 'TRUE'}
                    ORDER BY {order_sql('e', state)}
                    LIMIT :limit OFFSET :offset
                '''
            # Bound slow user-enrichment sorts instead of holding a web worker
            # indefinitely on a large DNS/NAT history.
            db.session.execute(text("SET LOCAL statement_timeout = '8s'"))
            result = db.session.execute(text(sql), params)
            rows = [dict(row._mapping) for row in result]
            has_next = len(rows) > per_page
            return {'rows': rows[:per_page], 'has_next': has_next,
                    'error': None, **state}
        except Exception as exc:
            db.session.rollback()
            logger.exception('Traffic viewer %s query failed', kind)
            return {'rows': [], 'has_next': False,
                    'error': 'Unable to load this table. Please try again or narrow your filters.',
                    **state}

    dns = fetch_table('dns', dns_state)
    nat = fetch_table('nat', nat_state)
    logger.info('Traffic viewer: filters=%s dns=%d nat=%d, pages=%d/%d',
                filters, len(dns['rows']), len(nat['rows']),
                dns['page'], nat['page'])

    # All links include explicit current filters; no stale saved state can be
    # reintroduced by a header click, refresh, pagination, or a page reload.
    link_args = {'per_page': per_page, 'columns': selected_columns}
    for name, value in filters.items():
        link_args['filter_' + name] = value
    for kind, state in (('dns', dns), ('nat', nat)):
        link_args[kind + '_page'] = state['page']
        link_args[kind + '_sort'] = state['sort']
        link_args[kind + '_order'] = state['order']

    def link_for(kind, *, col=None, page=None):
        args = dict(link_args)
        if col is not None:
            args[kind + '_sort'] = col
            args[kind + '_order'] = (
                ('asc' if args[kind + '_order'] == 'desc' else 'desc')
                if args[kind + '_sort'] == col else 'desc'
            )
            args[kind + '_page'] = 1
        if page is not None:
            args[kind + '_page'] = page
        return url_for('admin.traffic.traffic', **args)

    return render_template(
        'admin_traffic.html', all_columns=ALL_COLUMNS,
        selected_columns=selected_columns, filters=filters,
        per_page=per_page, using_dns_fallback=using_dns_fallback,
        dns=dns, nat=nat, link_for=link_for,
    )


# ---------------------------------------------------------------------------
# Data Usage (upload / download, highest users, monthly threshold alerts)
# ---------------------------------------------------------------------------

BYTES_PER_GB = 1024 ** 3


def format_bytes(num_bytes) -> str:
    """Format a byte count into a human-readable string (B, KB, MB, GB, TB)."""
    try:
        val = float(num_bytes or 0)
    except (TypeError, ValueError):
        return '0 B'
    if val < 0:
        val = 0.0
    units = ('B', 'KB', 'MB', 'GB', 'TB', 'PB')
    idx = 0
    while val >= 1024.0 and idx < len(units) - 1:
        val /= 1024.0
        idx += 1
    if idx == 0:
        return f'{int(val)} B'
    return f'{val:.2f} {units[idx]}'


def _get_setting_value(key: str, default: str = '') -> str:
    row = Setting.query.filter_by(key=key).first()
    if row is None or row.value is None:
        return default
    return str(row.value)


def _set_setting_value(key: str, value: str) -> None:
    row = Setting.query.filter_by(key=key).first()
    if row is None:
        db.session.add(Setting(key=key, value=str(value)))
    else:
        row.value = str(value)


def get_data_usage_alert_config() -> dict:
    """Load monthly data usage threshold alert configuration from settings."""
    enabled = _get_setting_value('data_usage_alert_enabled', 'false').strip().lower() in ('1', 'true', 'yes', 'on')
    try:
        threshold_gb = float(_get_setting_value('data_usage_threshold_gb', '0') or 0)
    except ValueError:
        threshold_gb = 0.0
    try:
        cooldown_hours = float(_get_setting_value('data_usage_alert_cooldown_hours', '24') or 24)
    except ValueError:
        cooldown_hours = 24.0
    last_alert_ts_raw = _get_setting_value('data_usage_last_alert_ts', '')
    last_alert_dt = None
    try:
        if last_alert_ts_raw:
            last_alert_dt = datetime.utcfromtimestamp(float(last_alert_ts_raw))
    except (ValueError, OSError):
        last_alert_dt = None
    return {
        'enabled': enabled,
        'threshold_gb': max(0.0, threshold_gb),
        'cooldown_hours': max(1.0, cooldown_hours),
        'last_alert_ts': float(last_alert_ts_raw) if last_alert_ts_raw else 0.0,
        'last_alert_dt': last_alert_dt,
    }


def query_isp_router_usage_bytes(isp_router_id: int, since_dt: datetime) -> dict:
    """Return {'upload_bytes', 'download_bytes', 'total_bytes'} for one ISP router since since_dt."""
    from sqlalchemy import text

    excluded = sorted(_pi_self_ips() | _infra_ips())
    row = db.session.execute(
        text("""
            SELECT
                COALESCE(SUM(COALESCE(bytes_sent, 0)), 0)::bigint AS upload_bytes,
                COALESCE(SUM(COALESCE(bytes_received, 0)), 0)::bigint AS download_bytes
            FROM nat_sessions
            WHERE isp_router_id = :isp_id
              AND session_start >= :since_dt
              AND (bytes_sent IS NOT NULL OR bytes_received IS NOT NULL)
              AND NOT (host(src_ip) = ANY(:excluded))
        """),
        {'isp_id': int(isp_router_id), 'since_dt': since_dt, 'excluded': excluded},
    ).mappings().first()
    up = int(row['upload_bytes'] or 0) if row else 0
    down = int(row['download_bytes'] or 0) if row else 0
    return {'upload_bytes': up, 'download_bytes': down, 'total_bytes': up + down}


def query_data_usage_summary(days: int = 30, top_limit: int = 25, isp_router_id=None) -> dict:
    """Aggregate upload/download bytes, daily totals, top users, and top devices.

    Filters to metered rows (indexed via idx_nat_sessions_metered_start) and
    aggregates by device BEFORE joining to ip_leases/device_ownership/users so
    even 1M+ sessions complete in milliseconds.
    """
    from sqlalchemy import text

    cutoff = datetime.utcnow() - timedelta(days=days)
    excluded = sorted(_pi_self_ips() | _infra_ips())
    params = {'cutoff': cutoff, 'excluded': excluded}
    isp_clause = ""
    if isp_router_id is not None:
        isp_clause = "AND isp_router_id = :isp_id"
        params['isp_id'] = int(isp_router_id)

    # 1. Daily totals (also gives overall upload, download, metered count, and earliest metered timestamp)
    daily_rows = db.session.execute(
        text(f"""
            SELECT
                DATE_TRUNC('day', session_start)::date AS day,
                COALESCE(SUM(COALESCE(bytes_sent, 0)), 0)::bigint AS upload_bytes,
                COALESCE(SUM(COALESCE(bytes_received, 0)), 0)::bigint AS download_bytes,
                COUNT(*)::bigint AS sessions,
                MIN(session_start) AS first_seen
            FROM nat_sessions
            WHERE session_start >= :cutoff
              AND (bytes_sent IS NOT NULL OR bytes_received IS NOT NULL)
              {isp_clause}
              AND NOT (host(src_ip) = ANY(:excluded))
            GROUP BY 1
            ORDER BY 1 DESC
        """),
        params,
    ).mappings().all()

    total_upload = 0
    total_download = 0
    metered_sessions = 0
    first_metered_at = None
    daily = []
    max_daily_bytes = 0
    for r in daily_rows:
        up = int(r['upload_bytes'] or 0)
        down = int(r['download_bytes'] or 0)
        sess = int(r['sessions'] or 0)
        tot = up + down
        total_upload += up
        total_download += down
        metered_sessions += sess
        if r['first_seen'] and (first_metered_at is None or r['first_seen'] < first_metered_at):
            first_metered_at = r['first_seen']
        if tot > max_daily_bytes:
            max_daily_bytes = tot
        daily.append({
            'day': r['day'],
            'upload_bytes': up,
            'download_bytes': down,
            'total_bytes': tot,
            'sessions': sess,
        })
    for item in daily:
        item['pct_of_max'] = (item['total_bytes'] / max_daily_bytes * 100.0) if max_daily_bytes > 0 else 0.0
    total_bytes = total_upload + total_download

    # 2. Aggregate per device first, then enrich the small set of devices with owner info
    device_rows = db.session.execute(
        text(f"""
            WITH dev_agg AS (
                SELECT
                    COALESCE(src_mac, host(src_ip)) AS device_key,
                    MAX(src_mac) AS mac_address,
                    MAX(host(src_ip)) AS last_ip,
                    COUNT(*)::bigint AS sessions,
                    COALESCE(SUM(COALESCE(bytes_sent, 0)), 0)::bigint AS upload_bytes,
                    COALESCE(SUM(COALESCE(bytes_received, 0)), 0)::bigint AS download_bytes,
                    COALESCE(SUM(COALESCE(bytes_sent, 0) + COALESCE(bytes_received, 0)), 0)::bigint AS total_bytes
                FROM nat_sessions
                WHERE session_start >= :cutoff
                  AND (bytes_sent IS NOT NULL OR bytes_received IS NOT NULL)
                  {isp_clause}
                  AND NOT (host(src_ip) = ANY(:excluded))
                GROUP BY COALESCE(src_mac, host(src_ip))
            ),
            resolved AS (
                SELECT
                    da.*,
                    COALESCE(da.mac_address, il.mac_address) AS resolved_mac
                FROM dev_agg da
                LEFT JOIN LATERAL (
                    SELECT mac_address
                    FROM ip_leases
                    WHERE ip_address = da.last_ip
                    ORDER BY lease_start DESC
                    LIMIT 1
                ) il ON da.mac_address IS NULL
            )
            SELECT
                r.resolved_mac AS mac_address,
                r.last_ip,
                r.sessions,
                r.upload_bytes,
                r.download_bytes,
                r.total_bytes,
                d.device_name,
                COALESCE(u.id, 0) AS user_id,
                COALESCE(u.email, 'Unattributed') AS owner_email,
                COALESCE(u.first_name, '') AS first_name,
                COALESCE(u.last_name, '') AS last_name
            FROM resolved r
            LEFT JOIN devices d ON d.mac_address = r.resolved_mac
            LEFT JOIN LATERAL (
                SELECT user_id
                FROM device_ownership
                WHERE mac_address = r.resolved_mac
                ORDER BY (end_datetime IS NULL) DESC, start_datetime DESC
                LIMIT 1
            ) do_cur ON r.resolved_mac IS NOT NULL
            LEFT JOIN users u ON u.id = do_cur.user_id
            ORDER BY r.total_bytes DESC, r.sessions DESC
        """),
        params,
    ).mappings().all()

    active_devices = len(device_rows)
    top_devices = []
    users_agg = {}

    for r in device_rows:
        up = int(r['upload_bytes'] or 0)
        down = int(r['download_bytes'] or 0)
        tot = int(r['total_bytes'] or 0)
        sess = int(r['sessions'] or 0)
        owner_name = f"{r['first_name'] or ''} {r['last_name'] or ''}".strip()
        uid = int(r['user_id'] or 0)
        email = r['owner_email'] or 'Unattributed'

        if len(top_devices) < top_limit:
            top_devices.append({
                'mac_address': r['mac_address'] or '—',
                'last_ip': r['last_ip'] or '—',
                'device_name': r['device_name'] or '—',
                'owner': owner_name or (email if uid else 'Unattributed'),
                'owner_email': email if uid else '',
                'sessions': sess,
                'upload_bytes': up,
                'download_bytes': down,
                'total_bytes': tot,
                'share_pct': (tot / total_bytes * 100.0) if total_bytes > 0 else 0.0,
            })

        ukey = (uid, email)
        uentry = users_agg.get(ukey)
        if uentry is None:
            users_agg[ukey] = {
                'user_id': uid,
                'email': email,
                'name': owner_name or (email if uid else 'Unattributed'),
                'device_count': 1,
                'sessions': sess,
                'upload_bytes': up,
                'download_bytes': down,
                'total_bytes': tot,
            }
        else:
            uentry['device_count'] += 1
            uentry['sessions'] += sess
            uentry['upload_bytes'] += up
            uentry['download_bytes'] += down
            uentry['total_bytes'] += tot

    top_users = sorted(
        users_agg.values(),
        key=lambda u: (u['total_bytes'], u['sessions']),
        reverse=True,
    )[:top_limit]
    for u in top_users:
        u['share_pct'] = (u['total_bytes'] / total_bytes * 100.0) if total_bytes > 0 else 0.0

    return {
        'days': days,
        'total_upload': total_upload,
        'total_download': total_download,
        'total_bytes': total_bytes,
        'total_gb': total_bytes / BYTES_PER_GB,
        'total_sessions': metered_sessions,
        'metered_sessions': metered_sessions,
        'active_devices': active_devices,
        'first_metered_at': first_metered_at,
        'daily': daily,
        'top_users': top_users,
        'top_devices': top_devices,
    }


DATA_USAGE_GRANULARITIES = {
    'hourly':  {'label': 'Hourly (24h)',  'trunc': 'hour',  'hours': 24},
    'daily':   {'label': 'Daily (30d)',   'trunc': 'day',   'days': 30},
    'weekly':  {'label': 'Weekly (12w)',  'trunc': 'week',  'weeks': 12},
    'monthly': {'label': 'Monthly (12m)', 'trunc': 'month', 'months': 12},
    'yearly':  {'label': 'Yearly (5y)',   'trunc': 'year',  'years': 5},
}

_USER_SERIES_COLORS = [
    '#2563eb',  # blue
    '#10b981',  # emerald
    '#8b5cf6',  # violet
    '#ec4899',  # pink
    '#06b6d4',  # cyan
    '#14b8a6',  # teal
    '#6366f1',  # indigo
]
_OTHER_USERS_COLOR = '#94a3b8'   # slate
_UNTRACKED_COLOR = '#f59e0b'     # amber (VLAN 3 / bypass / unattributed)


def _bucket_sequence(granularity: str, now_utc: datetime):
    """Return ordered list of naive-UTC bucket start datetimes for the granularity."""
    if granularity == 'hourly':
        end = now_utc.replace(minute=0, second=0, microsecond=0)
        return [end - timedelta(hours=i) for i in range(23, -1, -1)]
    if granularity == 'daily':
        end = now_utc.replace(hour=0, minute=0, second=0, microsecond=0)
        return [end - timedelta(days=i) for i in range(29, -1, -1)]
    if granularity == 'weekly':
        # PostgreSQL DATE_TRUNC('week', ...) starts on Monday
        monday = (now_utc - timedelta(days=now_utc.weekday())).replace(
            hour=0, minute=0, second=0, microsecond=0
        )
        return [monday - timedelta(weeks=i) for i in range(11, -1, -1)]
    if granularity == 'monthly':
        y, m = now_utc.year, now_utc.month
        buckets = []
        for i in range(11, -1, -1):
            total_m = (y * 12 + (m - 1)) - i
            buckets.append(datetime(total_m // 12, (total_m % 12) + 1, 1))
        return buckets
    if granularity == 'yearly':
        return [datetime(now_utc.year - i, 1, 1) for i in range(4, -1, -1)]
    return _bucket_sequence('daily', now_utc)


def _format_bucket_label(dt: datetime, granularity: str):
    """Return (short_axis_label, full_tooltip_label) for a time bucket."""
    if granularity == 'hourly':
        return dt.strftime('%H:%M'), dt.strftime('%Y-%m-%d %H:00 UTC')
    if granularity == 'daily':
        return dt.strftime('%b %d'), dt.strftime('%Y-%m-%d (UTC)')
    if granularity == 'weekly':
        end = dt + timedelta(days=6)
        return dt.strftime('%b %d'), f"Week of {dt.strftime('%Y-%m-%d')} – {end.strftime('%Y-%m-%d')}"
    if granularity == 'monthly':
        return dt.strftime('%b %y'), dt.strftime('%B %Y')
    return dt.strftime('%Y'), dt.strftime('%Y')


def build_stacked_usage_chart(rows, granularity: str, now_utc: datetime, max_named_users: int = 7) -> dict:
    """Pure builder converting aggregated (bucket, user_id, email, name, up, down) rows
    into a contiguous stacked bar chart payload broken down by top users + untracked traffic."""
    if granularity not in DATA_USAGE_GRANULARITIES:
        granularity = 'daily'
    buckets_dt = _bucket_sequence(granularity, now_utc)
    bucket_index = {dt: i for i, dt in enumerate(buckets_dt)}

    # Sum totals per tracked user across the window to pick top named users
    tracked_totals = {}
    tracked_meta = {}
    for r in rows:
        uid = int(r['user_id'] or 0)
        if uid <= 0:
            continue
        email = r['user_email'] or ''
        name = (r['user_name'] or '').strip() or email or f'User {uid}'
        ukey = f'u:{uid}'
        tot = int(r['upload_bytes'] or 0) + int(r['download_bytes'] or 0)
        tracked_totals[ukey] = tracked_totals.get(ukey, 0) + tot
        if ukey not in tracked_meta:
            tracked_meta[ukey] = {'key': ukey, 'label': name, 'email': email}

    top_keys = [
        k for k, _ in sorted(tracked_totals.items(), key=lambda kv: kv[1], reverse=True)[:max_named_users]
    ]
    top_set = set(top_keys)

    series_totals = {}
    bucket_maps = [{} for _ in buckets_dt]

    has_other = False
    has_untracked = False

    for r in rows:
        dt = r['bucket']
        if isinstance(dt, datetime):
            dt = dt.replace(tzinfo=None)
        idx = bucket_index.get(dt)
        if idx is None:
            continue
        uid = int(r['user_id'] or 0)
        up = int(r['upload_bytes'] or 0)
        down = int(r['download_bytes'] or 0)
        tot = up + down
        if tot <= 0:
            continue

        if uid <= 0:
            skey = 'untracked'
            has_untracked = True
        else:
            ukey = f'u:{uid}'
            if ukey in top_set:
                skey = ukey
            else:
                skey = 'other'
                has_other = True

        seg = bucket_maps[idx].get(skey)
        if seg is None:
            bucket_maps[idx][skey] = {'up': up, 'down': down, 'total': tot}
        else:
            seg['up'] += up
            seg['down'] += down
            seg['total'] += tot

        st = series_totals.get(skey)
        if st is None:
            series_totals[skey] = {'up': up, 'down': down, 'total': tot}
        else:
            st['up'] += up
            st['down'] += down
            st['total'] += tot

    series = []
    for i, ukey in enumerate(top_keys):
        st = series_totals.get(ukey, {'up': 0, 'down': 0, 'total': 0})
        if st['total'] <= 0:
            continue
        meta = tracked_meta[ukey]
        series.append({
            'key': ukey,
            'label': meta['label'],
            'email': meta['email'],
            'color': _USER_SERIES_COLORS[i % len(_USER_SERIES_COLORS)],
            'upload_bytes': st['up'],
            'download_bytes': st['down'],
            'total_bytes': st['total'],
        })
    if has_other:
        st = series_totals.get('other', {'up': 0, 'down': 0, 'total': 0})
        series.append({
            'key': 'other',
            'label': 'Other Tracked Users',
            'email': '',
            'color': _OTHER_USERS_COLOR,
            'upload_bytes': st['up'],
            'download_bytes': st['down'],
            'total_bytes': st['total'],
        })
    if has_untracked:
        st = series_totals.get('untracked', {'up': 0, 'down': 0, 'total': 0})
        series.append({
            'key': 'untracked',
            'label': 'Untracked / Bypass (VLAN 3, etc.)',
            'email': '',
            'color': _UNTRACKED_COLOR,
            'upload_bytes': st['up'],
            'download_bytes': st['down'],
            'total_bytes': st['total'],
        })

    buckets = []
    for dt, segs in zip(buckets_dt, bucket_maps):
        short_lbl, full_lbl = _format_bucket_label(dt, granularity)
        t_up = sum(v['up'] for v in segs.values())
        t_down = sum(v['down'] for v in segs.values())
        buckets.append({
            'label': short_lbl,
            'full_label': full_lbl,
            'segments': segs,
            'total_up': t_up,
            'total_down': t_down,
            'total': t_up + t_down,
        })

    return {
        'granularity': granularity,
        'granularity_label': DATA_USAGE_GRANULARITIES[granularity]['label'],
        'series': series,
        'buckets': buckets,
    }


def refresh_data_usage_hourly(hours_back=3) -> None:
    """Roll up metered nat_sessions into data_usage_hourly for fast historical charts.

    hours_back=None backfills all metered nat_sessions currently in the table.
    """
    from sqlalchemy import text

    excluded = sorted(_pi_self_ips() | _infra_ips())
    if hours_back is None:
        where_time = ""
        delete_sql = "DELETE FROM data_usage_hourly WHERE bucket_hour >= (SELECT MIN(DATE_TRUNC('hour', session_start)) FROM nat_sessions WHERE bytes_sent IS NOT NULL OR bytes_received IS NOT NULL)"
        params = {'excluded': excluded}
    else:
        cutoff = (datetime.utcnow() - timedelta(hours=int(hours_back))).replace(minute=0, second=0, microsecond=0)
        where_time = "AND session_start >= :cutoff"
        delete_sql = "DELETE FROM data_usage_hourly WHERE bucket_hour >= :cutoff"
        params = {'cutoff': cutoff, 'excluded': excluded}

    db.session.execute(text(delete_sql), params)
    db.session.execute(
        text(f"""
            WITH dev_hour AS (
                SELECT
                    DATE_TRUNC('hour', session_start) AS bucket_hour,
                    COALESCE(isp_router_id, 0) AS isp_router_id,
                    COALESCE(src_mac, host(src_ip)) AS device_key,
                    MAX(src_mac) AS mac_address,
                    MAX(host(src_ip)) AS last_ip,
                    COUNT(*)::bigint AS sessions,
                    COALESCE(SUM(COALESCE(bytes_sent, 0)), 0)::bigint AS upload_bytes,
                    COALESCE(SUM(COALESCE(bytes_received, 0)), 0)::bigint AS download_bytes
                FROM nat_sessions
                WHERE (bytes_sent IS NOT NULL OR bytes_received IS NOT NULL)
                  {where_time}
                  AND NOT (host(src_ip) = ANY(:excluded))
                GROUP BY 1, 2, 3
            ),
            resolved AS (
                SELECT
                    dh.*,
                    COALESCE(dh.mac_address, il.mac_address) AS resolved_mac
                FROM dev_hour dh
                LEFT JOIN LATERAL (
                    SELECT mac_address
                    FROM ip_leases
                    WHERE ip_address = dh.last_ip
                    ORDER BY lease_start DESC
                    LIMIT 1
                ) il ON dh.mac_address IS NULL
            ),
            with_user AS (
                SELECT
                    r.bucket_hour,
                    r.isp_router_id,
                    COALESCE(u.id, 0) AS user_id,
                    COALESCE(u.email, '') AS user_email,
                    TRIM(CONCAT(COALESCE(u.first_name, ''), ' ', COALESCE(u.last_name, ''))) AS user_name,
                    r.upload_bytes,
                    r.download_bytes,
                    r.sessions
                FROM resolved r
                LEFT JOIN LATERAL (
                    SELECT user_id
                    FROM device_ownership
                    WHERE mac_address = r.resolved_mac
                    ORDER BY (end_datetime IS NULL) DESC, start_datetime DESC
                    LIMIT 1
                ) do_cur ON r.resolved_mac IS NOT NULL
                LEFT JOIN users u ON u.id = do_cur.user_id
            )
            INSERT INTO data_usage_hourly
                (bucket_hour, isp_router_id, user_id, user_email, user_name, upload_bytes, download_bytes, sessions)
            SELECT
                bucket_hour,
                isp_router_id,
                user_id,
                user_email,
                MAX(user_name) AS user_name,
                SUM(upload_bytes)::bigint,
                SUM(download_bytes)::bigint,
                SUM(sessions)::bigint
            FROM with_user
            GROUP BY bucket_hour, isp_router_id, user_id, user_email
            ON CONFLICT (bucket_hour, isp_router_id, user_id, user_email) DO UPDATE SET
                user_name = EXCLUDED.user_name,
                upload_bytes = EXCLUDED.upload_bytes,
                download_bytes = EXCLUDED.download_bytes,
                sessions = EXCLUDED.sessions
        """),
        params,
    )
    db.session.commit()


def query_data_usage_chart(granularity: str = 'daily', max_named_users: int = 7, isp_router_id=None) -> dict:
    """Refresh recent hourly rollups and build stacked bar chart data for granularity."""
    from sqlalchemy import text

    if granularity not in DATA_USAGE_GRANULARITIES:
        granularity = 'daily'

    has_any = db.session.execute(text("SELECT 1 FROM data_usage_hourly LIMIT 1")).first()
    try:
        refresh_data_usage_hourly(hours_back=None if has_any is None else 3)
    except Exception as exc:
        db.session.rollback()
        logger.warning("data_usage_hourly refresh failed: %s", exc)

    now_utc = datetime.utcnow()
    buckets_dt = _bucket_sequence(granularity, now_utc)
    start_dt = buckets_dt[0]
    trunc = DATA_USAGE_GRANULARITIES[granularity]['trunc']

    qparams = {'start_dt': start_dt}
    isp_clause = ""
    if isp_router_id is not None:
        isp_clause = "AND isp_router_id = :isp_id"
        qparams['isp_id'] = int(isp_router_id)

    rows = db.session.execute(
        text(f"""
            SELECT
                DATE_TRUNC('{trunc}', bucket_hour) AS bucket,
                user_id,
                user_email,
                MAX(user_name) AS user_name,
                COALESCE(SUM(upload_bytes), 0)::bigint AS upload_bytes,
                COALESCE(SUM(download_bytes), 0)::bigint AS download_bytes
            FROM data_usage_hourly
            WHERE bucket_hour >= :start_dt
              {isp_clause}
            GROUP BY 1, 2, 3
            ORDER BY 1 ASC
        """),
        qparams,
    ).mappings().all()

    return build_stacked_usage_chart(rows, granularity, now_utc, max_named_users=max_named_users)


@traffic_bp.route('/data-usage', methods=['GET', 'POST'])
@login_required
@permission_required('view_traffic')
def data_usage():
    """Monthly upload/download data usage, highest users, stacked charts, and threshold alerts."""
    from models import ISPRouter

    granularity = (request.args.get('granularity') or 'daily').strip().lower()
    if granularity not in DATA_USAGE_GRANULARITIES:
        granularity = 'daily'

    raw_isp = (request.args.get('isp_id') or '').strip()
    selected_isp_id = int(raw_isp) if raw_isp.isdigit() else None

    if request.method == 'POST':
        enabled = bool(request.form.get('alert_enabled'))
        raw_threshold = (request.form.get('threshold_gb') or '').strip()
        raw_cooldown = (request.form.get('cooldown_hours') or '24').strip()
        try:
            threshold_gb = float(raw_threshold) if raw_threshold else 0.0
            if threshold_gb < 0:
                raise ValueError('Threshold must be non-negative')
        except ValueError:
            flash('Please enter a valid non-negative number for the monthly threshold (GB).', 'error')
            return redirect(url_for('admin.traffic.data_usage', granularity=granularity, isp_id=selected_isp_id))
        try:
            cooldown_hours = float(raw_cooldown) if raw_cooldown else 24.0
            if cooldown_hours < 1:
                raise ValueError('Cooldown must be at least 1 hour')
        except ValueError:
            flash('Alert cooldown must be at least 1 hour.', 'error')
            return redirect(url_for('admin.traffic.data_usage', granularity=granularity, isp_id=selected_isp_id))

        _set_setting_value('data_usage_alert_enabled', 'true' if enabled else 'false')
        _set_setting_value('data_usage_threshold_gb', f'{threshold_gb:g}')
        _set_setting_value('data_usage_alert_cooldown_hours', f'{cooldown_hours:g}')
        if request.form.get('reset_cooldown'):
            _set_setting_value('data_usage_last_alert_ts', '')
        db.session.commit()
        flash('Data usage alert settings saved.', 'success')
        return redirect(url_for(
            'admin.traffic.data_usage',
            days=request.args.get('days', 30),
            granularity=granularity,
            isp_id=selected_isp_id,
        ))

    try:
        days = int(request.args.get('days', 30))
    except ValueError:
        days = 30
    if days not in (7, 30, 90):
        days = 30

    isp_routers = ISPRouter.query.order_by(ISPRouter.id).all()
    if selected_isp_id is not None and not any(r.id == selected_isp_id for r in isp_routers):
        selected_isp_id = None

    summary = query_data_usage_summary(days=days, top_limit=25, isp_router_id=selected_isp_id)
    # Threshold is always evaluated against rolling 30-day usage (scoped to selected ISP if filtered)
    monthly_summary = (
        summary if days == 30
        else query_data_usage_summary(days=30, top_limit=5, isp_router_id=selected_isp_id)
    )
    alert_cfg = get_data_usage_alert_config()
    chart_data = query_data_usage_chart(
        granularity=granularity, max_named_users=7, isp_router_id=selected_isp_id
    )

    threshold_pct = None
    if alert_cfg['threshold_gb'] > 0:
        threshold_pct = (monthly_summary['total_gb'] / alert_cfg['threshold_gb']) * 100.0

    return render_template(
        'admin_data_usage.html',
        summary=summary,
        monthly_summary=monthly_summary,
        alert_cfg=alert_cfg,
        threshold_pct=threshold_pct,
        chart_data=chart_data,
        granularities=DATA_USAGE_GRANULARITIES,
        granularity=granularity,
        isp_routers=isp_routers,
        selected_isp_id=selected_isp_id,
        format_bytes=format_bytes,
    )
