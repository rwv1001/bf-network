"""
Captive Portal Application — slim application factory.

All routes live in blueprints:
  blueprints/portal.py          — public captive-portal / user-facing routes
  blueprints/admin/__init__.py  — admin blueprint (registers all sub-blueprints)

Shared helpers live in core/:
  core/auth.py          core/device_utils.py  core/mac_utils.py
  core/network.py       core/pihole_client.py core/portal_utils.py
  core/sweepers.py      core/switch.py        core/user_utils.py
  core/vlan_utils.py
"""

from datetime import datetime,timedelta
import hmac as _hmac
import json
import logging
import os
import threading
import time

from flask import Flask, jsonify, redirect, render_template, request, url_for
from flask_login import current_user
from sqlalchemy import text
from werkzeug.security import generate_password_hash

from extensions import csrf, db, login_manager, socketio

from blueprints.admin.switch_terminal import SwitchTerminalNamespace
from models import (
    Admin, CentralOutboundEvent, Device, DeviceOwnership, IPLease,
    RegistrationRequest, UnregisteredLease, User, VlanMapping,
)
from security import init_security, limiter
from werkzeug.middleware.proxy_fix import ProxyFix

log_level_name = os.getenv("LOG_LEVEL", "INFO").upper()
log_level = getattr(logging, log_level_name, logging.INFO)

logging.basicConfig(
    level=log_level,
    format="%(asctime)s %(levelname)s:%(name)s:%(message)s",
    force=True          # Important - resets any previous logging config
)
logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Application factory
# ---------------------------------------------------------------------------

def create_app():
    app = Flask(__name__)


    # ── Core config ───────────────────────────────────────────────────────────
    # Fail closed: a predictable fallback key would let anyone forge session
    # cookies (admin login, CSRF tokens). docker-compose already requires it.
    secret_key = os.getenv('SECRET_KEY', '').strip()
    if not secret_key or secret_key == 'dev-secret-key-change-in-production':
        raise RuntimeError('SECRET_KEY must be set to a strong random value')
    app.config['SECRET_KEY'] = secret_key
    app.config['SQLALCHEMY_DATABASE_URI'] = os.getenv(
        'DATABASE_URL',
        'postgresql://portal_user:password@db:5432/captive_portal',
    )
    app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
    app.config['SQLALCHEMY_ENGINE_OPTIONS'] = {
        'pool_pre_ping':      True,
        'pool_recycle':       300,
        'pool_reset_on_return': 'rollback',
    }
    # CSRF is enforced on every POST/PUT/PATCH/DELETE. Routes that are hit by
    # OS captive-portal probes or by machine clients with their own secret
    # are explicitly exempted below with csrf.exempt().
    # - TIME_LIMIT None: token lives as long as the session (admin pages are
    #   often left open for hours; the 1h default produced spurious failures).
    # - SSL_STRICT False: captive mini-browsers frequently omit Referer; the
    #   token + SameSite=Lax cookie is the real protection.
    app.config['WTF_CSRF_TIME_LIMIT'] = None
    app.config['WTF_CSRF_SSL_STRICT'] = False

    app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
    app.config['SESSION_COOKIE_SECURE'] = True   # Set to True in production (HTTPS)
    app.config['SESSION_COOKIE_HTTPONLY'] = True
    app.config['PERMANENT_SESSION_LIFETIME'] = 3600 * 8

    # Flask-Login "Personal device" remember cookie (30 days; cleared on logout)
    app.config['REMEMBER_COOKIE_DURATION'] = timedelta(days=30)
    app.config['REMEMBER_COOKIE_SECURE'] = True
    app.config['REMEMBER_COOKIE_HTTPONLY'] = True
    app.config['REMEMBER_COOKIE_SAMESITE'] = 'Lax'

    app.wsgi_app = ProxyFix(app.wsgi_app, x_proto=1, x_host=1)

    # ── Extensions ────────────────────────────────────────────────────────────
    db.init_app(app)
    csrf.init_app(app)
    login_manager.init_app(app)
    login_manager.login_view = 'admin.manage_admins.login'
    socketio.init_app(app)
    socketio.on_namespace(SwitchTerminalNamespace("/switch-terminal"))

    # ── Seed VLANs from .env on first run (only if table is empty) ────────────
    with app.app_context():
        from models import VlanMapping
        if VlanMapping.query.count() == 0:
            from core.vlan_utils import seed_vlan_mappings
            seed_vlan_mappings()

        from models import Admin
        # Idempotently add receive_watchdog_emails on upgrades and ensure at
        # least one existing admin receives watchdog messages.
        try:
            db.session.execute(text(
                "ALTER TABLE admins ADD COLUMN IF NOT EXISTS "
                "receive_watchdog_emails BOOLEAN NOT NULL DEFAULT FALSE"
            ))
            db.session.execute(text(
                "ALTER TABLE devices ADD COLUMN IF NOT EXISTS expiry_date DATE"
            ))
            db.session.execute(text(
                "ALTER TABLE switch_ports ADD COLUMN IF NOT EXISTS last_seen_up TIMESTAMP"
            ))
            db.session.execute(text(
                "UPDATE switch_ports "
                "SET last_seen_up = COALESCE(last_discovered, NOW()) "
                "WHERE UPPER(link_status) = 'UP' AND last_seen_up IS NULL"
            ))
            db.session.execute(text(
                "CREATE TABLE IF NOT EXISTS user_vlan_expiries ("
                "id SERIAL PRIMARY KEY, "
                "user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, "
                "vlan_id INTEGER NOT NULL, "
                "expiry_date DATE NOT NULL, "
                "updated_at TIMESTAMP DEFAULT NOW(), "
                "CONSTRAINT uq_user_vlan_expiries_user_vlan UNIQUE (user_id, vlan_id))"
            ))
            db.session.commit()
        except Exception as exc:
            db.session.rollback()
            logger.warning("Could not ensure startup schema columns/tables: %s", exc)

        if Admin.query.count() == 0:
            username = os.environ.get("PORTAL_ADMIN_USER", "admin")
            password = os.environ.get("PORTAL_ADMIN_PASSWORD")
            if password:
                admin = Admin(
                    username=username,
                    email=os.environ.get("ADMIN_EMAIL"),
                    can_manage_admins=True,
                    can_manage_users=True,
                    can_manage_vlans=True,
                    can_view_traffic=True,
                    can_manage_switch_ports=True,
                    can_manage_isp_routers=True,
                    can_manage_firmware=True,
                    can_manage_pihole=True,
                    receive_watchdog_emails=True,
                )
                admin.set_password(password)
                db.session.add(admin)
                db.session.commit()
        elif Admin.query.filter_by(receive_watchdog_emails=True).count() == 0:
            default_email = (os.environ.get("ADMIN_EMAIL") or "").strip().lower()
            candidates = []
            if default_email:
                candidates = Admin.query.filter(
                    db.func.lower(Admin.email) == default_email
                ).all()
            if not candidates:
                candidates = Admin.query.filter(
                    Admin.can_manage_admins == True,
                    Admin.email != None,
                    Admin.email != '',
                ).order_by(Admin.id.asc()).all()
            if not candidates:
                first_admin = Admin.query.order_by(
                    Admin.can_manage_admins.desc(), Admin.id.asc()
                ).first()
                if first_admin:
                    candidates = [first_admin]
            for candidate in candidates:
                candidate.receive_watchdog_emails = True
            if candidates:
                db.session.commit()

        try:
            from blueprints.admin.manage_admins import sync_watchdog_recipients
            sync_watchdog_recipients()
        except Exception as exc:
            logger.warning("Could not sync watchdog recipients on startup: %s", exc)

    # ── Context processors ────────────────────────────────────────────────────
    @app.context_processor
    def inject_globals():
        return {
            'institution_url':        os.getenv('INSTITUTION_URL', '').strip(),
            'institution_button_text': os.getenv('INSTITUTION_BUTTON_TEXT', '').strip(),
            'usage_policy_text':      os.getenv('USAGE_POLICY_TEXT', '').strip(),
            'portal_url':             os.getenv('PORTAL_URL', '').strip(),
            'portal_poll_url':        os.getenv('PORTAL_POLL_URL', '').strip(),
        }

    # ── Jinja filters ─────────────────────────────────────────────────────────
    from datetime import datetime, timezone
    from zoneinfo import ZoneInfo

    def _get_display_tz():
        name = os.getenv('TIMEZONE', 'Europe/London').strip() or 'Europe/London'
        try:
            return ZoneInfo(name)
        except Exception:
            logger.warning("Invalid TIMEZONE=%r, falling back to Europe/London", name)
            return ZoneInfo('Europe/London')

    @app.template_filter('localtime')
    def localtime_filter(dt):
        """Format a naive UTC datetime in the configured TIMEZONE (DST-aware)."""
        if not dt:
            return '-'
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(_get_display_tz()).strftime('%Y-%m-%d %H:%M')

    # ── Before-request: MFA / forced-password-change enforcement ─────────────
    from core.auth import enforce_mfa_setup
    app.before_request(enforce_mfa_setup)

    # ── Register blueprints ───────────────────────────────────────────────────
    from blueprints.portal import portal_bp
    from blueprints.admin import admin_bp

    app.register_blueprint(portal_bp)
    app.register_blueprint(admin_bp)

    # CSRF exemptions: captive-portal detection probes POST without a session
    # (Windows NCSI, Android, etc.), and the blocked-page helper is called
    # cross-origin from hijacked pages. None of these mutate account state.
    from blueprints.portal import (
        api_request_unblock, blocked_page, index as portal_index,
        windows_captive_portal_detection,
    )
    for _view in (portal_index, blocked_page, windows_captive_portal_detection,
                  api_request_unblock):
        csrf.exempt(_view)

    # ── Central sync client ───────────────────────────────────────────────────
    # NOTE: do NOT wrap this in app.app_context(). init_central_client only
    # stores references and spawns a daemon thread. The thread creates its own
    # fresh app context each iteration via `with _app.app_context():`. If we
    # push a context here and it is popped when the `with` block exits, the
    # spawned thread is left holding a reference to a dead context, which causes
    # the "SQLAlchemy instance not registered" error on every subsequent loop.
    import central_client
    central_client.init_central_client(app, db, CentralOutboundEvent)

    # ── Central inbound push endpoint ─────────────────────────────────────────
    @app.route('/api/v1/push', methods=['POST'])
    @csrf.exempt
    @limiter.exempt
    def central_inbound_push():
        push_secret = os.getenv('CENTRAL_PUSH_SECRET', '').strip()
        if not push_secret:
            return jsonify({'error': 'Push not configured on this site'}), 503
        provided = request.headers.get('X-Push-Secret', '')
        if not _hmac.compare_digest(push_secret, provided):
            return jsonify({'error': 'Forbidden'}), 403
        body = request.get_json(silent=True) or {}
        event_type = body.get('event_type', '').strip()
        data = body.get('data') or {}
        if not event_type:
            return jsonify({'error': 'event_type required'}), 400
        try:
            central_client._apply_inbound(event_type, data)
        except Exception as exc:
            logger.exception('central push apply error event=%s: %s', event_type, exc)
            try:
                db.session.rollback()
            except Exception:
                pass
            return jsonify({'error': 'internal error'}), 500
        return jsonify({'status': 'ok'})

    # ── Health endpoint ───────────────────────────────────────────────────────
    @app.route('/health')
    @limiter.exempt
    def health():
        db_ok = True
        db_error = None
        try:
            db.session.execute(text('SELECT 1'))
        except Exception as exc:
            logger.error('Health check DB failed: %s', exc)
            db_ok = False
            db_error = str(exc)

        from core.sweepers import check_heartbeats
        max_stale = max(
            int(os.getenv('IP_LEASE_SWEEP_INTERVAL', '20')),
            int(os.getenv('WIFI_CONFIRM_SWEEP_INTERVAL_SEC', '30')),
            int(os.getenv('CENTRAL_POLL_INTERVAL_SEC', '10')),
        ) * 3
        threads = check_heartbeats(max_stale)
        threads_ok = all(v in ('ok', 'unknown') for v in threads.values())
        overall_ok = db_ok and threads_ok

        last_dns_lookup_age_sec = None
        if db_ok:
            try:
                max_dns_ts = db.session.execute(
                    text('SELECT MAX(lookup_timestamp) FROM dns_lookups')
                ).scalar()
                if max_dns_ts is not None:
                    last_dns_lookup_age_sec = max(
                        0, int((datetime.now() - max_dns_ts).total_seconds())
                    )
            except Exception as exc:
                logger.warning('Health check dns_lookups query failed: %s', exc)

        payload = {
            'status': 'healthy' if overall_ok else 'unhealthy',
            'db':     'ok' if db_ok else f'error: {db_error}',
            'threads': threads,
            'last_dns_lookup_age_sec': last_dns_lookup_age_sec,
        }
        return jsonify(payload), 200 if overall_ok else 500

    # ── Error handlers ────────────────────────────────────────────────────────
    from flask_wtf.csrf import CSRFError

    @app.errorhandler(CSRFError)
    def csrf_error(e):
        logger.warning('CSRF failure on %s %s from %s: %s',
                       request.method, request.path, request.remote_addr, e.description)
        wants_json = (
            request.headers.get('X-Requested-With') == 'XMLHttpRequest'
            or request.is_json
            or request.path.startswith('/api/')
        )
        if wants_json:
            return jsonify({'status': 'error',
                            'message': 'Security token missing or expired. Please reload the page and try again.'}), 400
        return render_template(
            'error.html', code=400,
            message='Your session security token was missing or has expired. '
                    'Please go back, reload the page and try again.',
        ), 400

    @app.errorhandler(404)
    def not_found(e):
        return render_template('error.html', code=404, message='Page not found.'), 404

    @app.errorhandler(500)
    def internal_error(e):
        logger.error('500 error: %s', e)
        return render_template(
            'error.html', code=500,
            message=(
                'Something went wrong on the server. '
                'If the system is updating it will be back shortly.'
            ),
        ), 500

    @app.errorhandler(Exception)
    def unhandled_exception(e):
        from werkzeug.exceptions import HTTPException
        if isinstance(e, HTTPException):
            return e
        logger.exception('Unhandled exception: %s', e)
        return render_template(
            'error.html', code=500,
            message=(
                'An unexpected error occurred. '
                'If the system is updating it will be back shortly.'
            ),
        ), 500

    # ── Background threads ────────────────────────────────────────────────────
    from core.sweepers import (
        start_data_usage_sweeper,
        start_device_expiry_sweeper,
        start_ip_lease_sweeper,
        start_multi_sim_sweeper,
        start_switch_link_status_sweeper,
        start_vlan_capacity_sweeper,
        start_wifi_confirmation_sweeper,
        startup_network_enforcement_baseline,
        startup_switch_discovery,
        startup_refresh_ap_poe,
        startup_write_prefix_map,
        startup_dns_hijack_blocked_pools,
        startup_host_firewall,
    )
    start_wifi_confirmation_sweeper(app)
    start_ip_lease_sweeper(app)
    start_vlan_capacity_sweeper(app)
    start_device_expiry_sweeper(app)
    start_data_usage_sweeper(app)
    start_multi_sim_sweeper(app)
    from core.ap_ingress_acl import start_ap_ingress_acl_reconciler
    start_ap_ingress_acl_reconciler(app)
    startup_switch_discovery(app)
    start_switch_link_status_sweeper(app)
    startup_refresh_ap_poe(app)
    startup_write_prefix_map(app)
    startup_dns_hijack_blocked_pools(app)
    startup_host_firewall(app)

    # Run the potentially slow ACL baseline push in a background thread
    # so it doesn't block Gunicorn master/worker creation under --preload
    threading.Thread(target=startup_network_enforcement_baseline, args=(app,), daemon=True).start()

    init_security(app)

    return app


# ---------------------------------------------------------------------------
# Legacy env-var admin migration (runs once at first login — kept here so
# the login blueprint can call it without importing app.py)
# ---------------------------------------------------------------------------

def ensure_legacy_admin(username: str, password: str) -> Admin:
    """
    Create an Admin row from legacy ADMIN_USERNAME / ADMIN_PASSWORD_HASH env vars
    if one does not already exist.  Returns the Admin row.
    """
    admin = Admin.query.filter_by(username=username).first()
    if not admin:
        admin = Admin(username=username)
        admin.set_password(password)
        for perm in (
            'can_manage_users', 'can_manage_vlans', 'can_view_traffic',
            'can_manage_admins', 'can_manage_switch_ports', 'can_manage_isp_routers',
            'can_manage_firmware', 'can_manage_pihole', 'receive_watchdog_emails',
        ):
            setattr(admin, perm, True)
        db.session.add(admin)
        db.session.commit()
        logger.info("Migrated legacy admin '%s' to database", username)
    return admin


# ---------------------------------------------------------------------------
# WSGI entry point
# ---------------------------------------------------------------------------

app = create_app()
PORTAL_FORWARD_PORT = os.getenv('PORTAL_FORWARD_PORT', '8080').strip()

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=int(PORTAL_FORWARD_PORT), debug=True)
#test comment for firmware update test
