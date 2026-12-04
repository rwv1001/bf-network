"""
Public captive-portal routes (spec sections 1–5 and 8).

Covers:
  /                           root redirect (spec 4a/4b)
  /register                   device registration form + status page
  /verify                     email verification
  /status                     registration status
  /blocked                    blocked device page
  /login                      user login (spec 4a)
  /user_home                  user home page (spec 5)
  /set-network-password/<t>   user sets their own network password via token
  /forgot-network-password
  /pending-approval
  /request-rejected
  /wrong-vlan
  /registered
  /unregister/<token>         spec 8 — user rejects device via email link
  /confirm/<token>            WiFi ownership confirmation
  /reject/<token>             WiFi ownership rejection
  /adopt                      device adoption (spec 5b)
  /adopt/change-vlan
  /api/device-status          polling endpoint
  /api/registration-status
  /api/block-status
  /api/request-unblock
  /.well-known/captive-portal
  /generate_204  /gen_204  /access-check  /hotspot-detect.html
  /library/test/success.html  /ncsi.txt  /connecttest.txt  /redirect  /portal
"""

import json
import logging
import os
import re
import secrets
import time
from datetime import datetime, timedelta
from urllib.parse import urlparse

from flask import (
    Blueprint, flash, jsonify, redirect, render_template,
    request, session, url_for,
)

from extensions import db
from models import (
    Device, DeviceOwnership, IPLease, RegistrationRequest,
    UnregisteredLease, User, VlanMapping,
)
from core.device_utils import (
    close_ownership, clear_unregistered_lease, get_active_iplease,
    get_active_ownership, get_lease_expiry_for_mac, normalize_device_status,
    open_ownership, set_internet_accessible, set_internet_blocked,
    should_have_internet, sync_registration_status, upsert_iplease,
    unregister_device,
)
from core.mac_utils import (
    current_user_from_device, detect_connection_type, get_client_ip,
    get_client_mac, get_ip_for_mac, load_adoptable_leases,
)
from core.network import (
    apply_device_unblock, manage_dns_hijack, manage_switch_acl,
)
from core.portal_utils import (
    build_portal_url, build_confirm_url, build_reject_url,
    build_set_password_url, build_unregister_url, enforce_wifi_confirmation,
    get_portal_base_url, portal_host_mismatch, set_wifi_confirmation,
    wifi_confirm_timeout_payload, wifi_confirm_timeout_text,
)
from core.user_utils import (
    default_vlan_for_user, email_domain, get_effective_vlans_for_user,
    load_domain_policy_map,
)
from core.registration_outcome import (
    ADMIN_APPROVAL, AUTO_CONFIRM, AUTO_TRUSTED, PASSWORD_ADMIN, PASSWORD_AUTO,
    decide_registration_outcome, registration_outcome_items,
)
from core.vlan_utils import (
    get_ssid_for_vlan, get_vlan_map, get_wired_assignable_entries,
    get_wired_assignable_vlan_ids, get_wired_unregistered_vlan_id,
    is_blocked_pool_ip, label_for_vlan, vlan_requires_password,
)
from email_service import (
    send_admin_notification, send_admin_unblock_request,
    send_network_password_reset_email, send_network_password_set_email,
    send_vlan_mismatch_notification, send_wifi_registration_confirmation,
)
import central_client
from kea_integration import get_kea_client
from radius_coa import send_coa_change

from security import limiter

logger = logging.getLogger(__name__)

portal_bp = Blueprint('portal', __name__)


@portal_bp.context_processor
def _wifi_confirm_timeout_ctx():
    """Every portal template can show the live confirmation window, never a hardcoded 2."""
    return wifi_confirm_timeout_payload()


KEA_SOCKET = os.getenv('KEA_CONTROL_SOCKET', '/kea/sockets/kea4-ctrl-socket')

from ipaddress import ip_address as parse_ip

def _is_proxy_or_loopback_ip(value):
    try:
        ip = parse_ip(value)
        return ip.is_loopback or str(ip) == '127.0.0.1'
    except Exception:
        return True


def _effective_device_ip(mac_address, request_ip):
    if request_ip and not _is_proxy_or_loopback_ip(request_ip):
        return request_ip

    lease = get_active_iplease(mac_address)
    if lease and lease.ip_address:
        return lease.ip_address

    lease_ip = get_ip_for_mac(mac_address)
    if lease_ip:
        return lease_ip

    return request_ip


def _hydrate_user_from_central(email, user=None):
    # On-demand central lookups are retired: sync_to_all_sites replication and
    # the bootstrap import deliver users/devices proactively, so blocking page
    # loads on a central round-trip (seconds when central is slow/down) only
    # added latency. Non-synced users simply register locally.
    email = (email or '').strip().lower()
    if not email:
        return user, None
    if user is None:
        user = User.query.filter_by(email=email).first()
    return user, None

from ipaddress import ip_address as parse_ip, ip_network as parse_net

def _site_networks():
    nets = []
    extra = (os.getenv('SITE_NETWORKS') or '').strip()
    if extra:
        for part in extra.split(','):
            part = part.strip()
            if part:
                try:
                    nets.append(parse_net(part, strict=False))
                except ValueError:
                    logger.warning("Ignoring invalid SITE_NETWORKS entry: %s", part)
    word = (os.getenv('NETWORK_WORD') or '').strip()
    if word.count('.') == 1:
        nets.append(parse_net(f"{word}.0.0/16", strict=False))
    elif word.count('.') == 2:
        nets.append(parse_net(f"{word}.0/24", strict=False))
    # Do not fall back to every RFC1918 range. That treats Docker bridges,
    # home LANs and reverse-proxy hops as "on site" and is what allowed
    # remote access to /user_home. Operators must set SITE_NETWORKS or
    # NETWORK_WORD (or rely on VLAN detection below).
    return nets


def _parse_ip_safe(value):
    try:
        return parse_ip((value or '').strip())
    except Exception:
        return None


def _normalize_mac(mac):
    if not mac:
        return ''
    text = str(mac).strip().lower().replace('-', ':').replace('.', ':')
    if ':' not in text and len(text) == 12:
        text = ':'.join(text[i:i + 2] for i in range(0, 12, 2))
    return text


def _ips_equal(left, right):
    a = _parse_ip_safe(left)
    b = _parse_ip_safe(right)
    return a is not None and a == b


def _proxy_observed_ips():
    """Addresses the reverse proxy actually saw — not browser-supplied XFF."""
    seen = set()
    ordered = []

    def _add(value):
        addr = _parse_ip_safe(value)
        if addr is None:
            return
        key = str(addr)
        if key in seen:
            return
        seen.add(key)
        ordered.append(key)

    _add(request.headers.get('X-Real-IP'))
    _add(request.remote_addr)
    xff = (request.headers.get('X-Forwarded-For') or '').strip()
    if xff:
        hops = [p.strip() for p in xff.split(',') if p.strip()]
        if hops:
            # Last hop is appended by our proxy. Do not trust the left-most
            # value; a remote client can put a 10.6.x.x address there.
            _add(hops[-1])
    return ordered


def _request_ips_for_lease_match():
    """IPs we will accept as 'this request' when matching a Kea lease.

    Prefer get_client_ip() (the rest of the portal uses it) and the
    proxy-observed address. Ignore a client-supplied left-most XFF hop
    so a remote caller cannot fake 10.6.11.7.
    """
    seen = set()
    ordered = []

    def _add(value):
        if _is_proxy_or_loopback_ip(value):
            return
        addr = _parse_ip_safe(value)
        if addr is None:
            return
        key = str(addr)
        if key in seen:
            return
        seen.add(key)
        ordered.append(key)

    try:
        _add(get_client_ip())
    except Exception:
        pass
    for ip in _proxy_observed_ips():
        _add(ip)
    return ordered


def _mac_from_lease_ip(ip):
    """Resolve MAC from a proxy-observed client IP via portal lease tables."""
    if not ip or _is_proxy_or_loopback_ip(ip):
        return ''
    try:
        row = IPLease.query.filter_by(ip_address=str(ip)).first()
        if row and getattr(row, 'mac_address', None):
            return _normalize_mac(row.mac_address)
    except Exception as exc:
        logger.debug("IPLease MAC lookup failed for %s: %s", ip, exc)
    try:
        row = UnregisteredLease.query.filter_by(ip_address=str(ip)).first()
        if row and getattr(row, 'mac_address', None):
            return _normalize_mac(row.mac_address)
    except Exception as exc:
        logger.debug("UnregisteredLease MAC lookup failed for %s: %s", ip, exc)
    return ''


def _calling_mac():
    try:
        mac = _normalize_mac(get_client_mac())
    except Exception as exc:
        logger.debug("get_client_mac failed: %s", exc)
        mac = ''
    if mac:
        return mac
    for ip in _request_ips_for_lease_match():
        mac = _mac_from_lease_ip(ip)
        if mac:
            return mac
    return ''


def _portal_session_user():
    """User who signed in with their password, else the validated owner of the calling device.

    The session carries only a password sign-in. Identity taken from the
    device is looked up again on every request: it ends when the device is
    unregistered or changes owner, and a cookie issued to a device whose
    ownership was never validated is worth nothing.
    """
    portal_user_id = session.get('portal_user_id')
    if portal_user_id and session.get('portal_auth') == 'local_password':
        user = User.query.get(portal_user_id)
        if user:
            return user
    try:
        user, _device = current_user_from_device()
    except Exception:
        user = None
    session.pop('portal_auth', None)
    if user:
        session['portal_user_id'] = user.id
    else:
        session.pop('portal_user_id', None)
    return user


def _kea_lease_ips_for_mac(mac):
    """IPs Kea currently associates with this MAC (plus DB lease fallback)."""
    found = []

    def _remember(value):
        addr = _parse_ip_safe(value)
        if addr is None:
            return
        text = str(addr)
        if text not in found:
            found.append(text)

    kea = _get_kea()
    if kea:
        try:
            _remember(kea.get_lease_ip_for_mac(mac))
        except TypeError:
            try:
                _remember(kea.get_lease_ip_for_mac(mac=mac))
            except Exception as exc:
                logger.debug("Kea get_lease_ip_for_mac failed for %s: %s", mac, exc)
        except Exception as exc:
            logger.debug("Kea get_lease_ip_for_mac failed for %s: %s", mac, exc)
        extra = getattr(kea, 'get_leases_for_mac', None) or getattr(kea, 'leases_for_mac', None)
        if callable(extra):
            try:
                leases = extra(mac) or []
                if isinstance(leases, dict):
                    leases = [leases]
                for lease in leases:
                    if isinstance(lease, dict):
                        _remember(lease.get('ip_address') or lease.get('ip-address') or lease.get('ip'))
                    else:
                        _remember(getattr(lease, 'ip_address', None) or lease)
            except Exception as exc:
                logger.debug("Kea extra lease lookup failed for %s: %s", mac, exc)

    try:
        db_lease = get_active_iplease(mac)
        if db_lease is not None:
            _remember(getattr(db_lease, 'ip_address', None))
    except Exception as exc:
        logger.debug("DB lease lookup failed for %s: %s", mac, exc)

    try:
        _remember(get_ip_for_mac(mac))
    except Exception as exc:
        logger.debug("get_ip_for_mac failed for %s: %s", mac, exc)

    return found


def client_is_on_site():
    """Device-management pages require a live Kea (or portal) lease.

    The calling device must present a MAC we can see on the wire, and one
    of the request IPs the proxy observed must be the same IP Kea has
    issued to that MAC. Being 'in 10.6.0.0/16' is not enough — a spoofed
    private address would pass that check without a matching lease.
    """
    request_ips = _request_ips_for_lease_match()
    mac = _calling_mac()

    if mac:
        lease_ips = _kea_lease_ips_for_mac(mac)
        for req_ip in request_ips:
            for lease_ip in lease_ips:
                if _ips_equal(req_ip, lease_ip):
                    logger.debug("On-site Kea lease match mac=%s ip=%s path=%s", mac, lease_ip, request.path)
                    return True
        if lease_ips:
            logger.info(
                "Off-site access denied (mac=%s lease_ips=%s request_ips=%s path=%s)",
                mac, lease_ips, request_ips, request.path,
            )
        else:
            logger.info(
                "Off-site: mac=%s has no Kea/portal lease; ips=%s path=%s",
                mac, request_ips, request.path,
            )
    else:
        logger.info("Off-site: no client MAC; ips=%s path=%s", request_ips, request.path)

    # The TCP peer is on a live leased address. That is enough to prove the
    # caller is on the LAN even when get_client_mac() missed (loopback
    # X-Real-IP, ARP lag). Do not use left-most XFF here — request_ips
    # already dropped loopback and untrusted hops.
    for req_ip in request_ips:
        if _mac_from_lease_ip(req_ip):
            logger.debug("On-site lease-IP match ip=%s path=%s", req_ip, request.path)
            return True

    return False

# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _get_kea():
    try:
        return get_kea_client(control_socket=KEA_SOCKET)
    except Exception:
        return None


def _should_hijack_vlan(_vlan_id):
    return True


def _replug_switch_port_for_mac(mac_address):
    try:
        from core.network import replug_switch_port_for_mac
        return replug_switch_port_for_mac(mac_address)
    except Exception as exc:
        logger.warning("replug_switch_port_for_mac failed for %s: %s", mac_address, exc)
        return False


_DEVICE_TYPE_MAX_LEN = 50


def _normalize_device_type_text(value):
    return re.sub(r'\s+', ' ', (value or '').strip())[:_DEVICE_TYPE_MAX_LEN]


def _resolve_submitted_device_type(form=None):
    """Return (stored_device_type, error_message) from a registration-style form."""
    src = form if form is not None else request.form
    raw = (src.get('device_type') or '').strip()
    other = _normalize_device_type_text(src.get('device_type_other'))
    if raw.lower() == 'other':
        if not other:
            return '', 'Please specify the device type when selecting Other.'
        return other, None
    if not raw:
        return '', 'Please select a device type.'
    return _normalize_device_type_text(raw), None


def _wired_vlan_from_request(mac_address):
    """Wired VLAN chosen on the form, else the device's stored wired target (or None)."""
    wired_vlan_id = None
    raw = (request.form.get('wired_vlan_id') or '').strip()
    try:
        wired_vlan_id = int(raw)
    except ValueError:
        pass
    if not wired_vlan_id:
        dev = Device.query.filter_by(mac_address=mac_address).first()
        if dev and dev.wired_target_vlan:
            wired_vlan_id = dev.wired_target_vlan
    return wired_vlan_id


def _build_prefill_from_request():
    src = request.form if request.method == 'POST' else request.args
    return {
        'email':             (src.get('email') or '').strip(),
        'first_name':        (src.get('first_name') or '').strip(),
        'last_name':         (src.get('last_name') or '').strip(),
        'phone_number':      (src.get('phone_number') or '').strip(),
        'device_type':       (src.get('device_type') or '').strip(),
        'device_type_other': (src.get('device_type_other') or '').strip(),
    }


# ---------------------------------------------------------------------------
# Captive-portal OS detection endpoints
# ---------------------------------------------------------------------------

@portal_bp.route('/generate_204')
@portal_bp.route('/gen_204')
@limiter.exempt
def android_captive_portal_detection():
    return redirect(build_portal_url(url_for('portal.register'))), 302


@portal_bp.route('/access-check')
@limiter.exempt
def access_check():
    mac_address = get_client_mac()
    if not mac_address:
        return ('', 409)
    device = Device.query.filter_by(mac_address=mac_address).first()
    ownership = get_active_ownership(mac_address) if device else None
    if device and ownership and device.registration_status == 'registered':
        return ('', 204)
    return ('', 409)


@portal_bp.route('/hotspot-detect.html')
@limiter.exempt
def ios_captive_portal_detection():
    return redirect(build_portal_url(url_for('portal.register'))), 302


@portal_bp.route('/library/test/success.html')
@limiter.exempt
def ios_captive_success():
    return redirect(build_portal_url(url_for('portal.register'))), 302


@portal_bp.route('/success.txt')
@portal_bp.route('/canonical.html')
@limiter.exempt
def firefox_captive_portal_detection():
    return redirect(build_portal_url(url_for('portal.register'))), 302


@portal_bp.route('/check_network_status.txt')
@portal_bp.route('/nm-check.txt')
@limiter.exempt
def gnome_captive_portal_detection():
    return redirect(build_portal_url(url_for('portal.register'))), 302


@portal_bp.route('/mobile/status.php')
@portal_bp.route('/generate204')
@limiter.exempt
def misc_captive_portal_detection():
    return redirect(build_portal_url(url_for('portal.register'))), 302


@portal_bp.route('/ncsi.txt')
@portal_bp.route('/connecttest.txt')
@portal_bp.route('/redirect', methods=['GET', 'POST', 'OPTIONS'])
@limiter.exempt
def windows_captive_portal_detection():
    if request.method == 'OPTIONS':
        resp = portal_bp.make_response('')
        resp.headers['Access-Control-Allow-Origin'] = '*'
        resp.headers['Access-Control-Allow-Methods'] = 'GET, POST, OPTIONS'
        resp.headers['Access-Control-Allow-Headers'] = 'Content-Type, X-Requested-With'
        return resp, 200
    return redirect(build_portal_url(url_for('portal.register'))), 302


@portal_bp.route('/.well-known/captive-portal')
@limiter.exempt
def rfc8908_captive_portal():
    """RFC 8908 JSON endpoint, advertised by DHCP option 114.

    This reflects provisioning completion, not an external HTTPS probe.
    Fail closed on unknown devices, stale leases or DB errors.
    """
    # BF_CAPPORT_DNS_V1
    portal_url = build_portal_url(url_for('portal.register'))
    captive = True
    try:
        # Operating systems do not send a MAC parameter. get_client_mac() must
        # determine it from the on-site source IP and Kea/portal lease records.
        mac_address = get_client_mac()
        if mac_address:
            device = Device.query.filter_by(mac_address=mac_address).first()
            ownership = get_active_ownership(mac_address) if device else None
            if (device and ownership and not device.internet_blocked
                    and device.internet_accessible is True
                    and _access_enforcement_cleared(mac_address)):
                captive = False
    except Exception as exc:
        logger.warning('CAPPORT status check failed (fail closed): %s', exc)
    resp = jsonify({'captive': captive, 'user-portal-url': portal_url})
    resp.headers['Content-Type'] = 'application/captive+json'
    resp.headers['Cache-Control'] = 'no-store'
    return resp
# ---------------------------------------------------------------------------
# Root / portal entry point
# ---------------------------------------------------------------------------

@portal_bp.route('/portal')
@portal_bp.route('/', methods=['GET', 'POST', 'OPTIONS'])
@limiter.exempt
def index():
    if request.method == 'OPTIONS':
        resp = portal_bp.make_response('')
        resp.headers['Access-Control-Allow-Origin'] = '*'
        resp.headers['Access-Control-Allow-Methods'] = 'GET, POST, OPTIONS'
        resp.headers['Access-Control-Allow-Headers'] = 'Content-Type, X-Requested-With'
        return resp, 200

    mac_address = get_client_mac()
    if not mac_address:
        return redirect(build_portal_url(url_for('portal.user_login')))

    device = Device.query.filter_by(mac_address=mac_address).first()
    if device and device.internet_blocked:
        return render_template(
            'blocked.html',
            ip_address=get_client_ip(),
            mac_address=mac_address,
            admin_email=os.getenv('ADMIN_EMAIL', 'admin@example.com'),
        )
    return redirect(build_portal_url(url_for('portal.register')))


# ---------------------------------------------------------------------------
# Blocked page + unblock request API
# ---------------------------------------------------------------------------

@portal_bp.route('/blocked', methods=['GET', 'POST', 'OPTIONS'])
def blocked_page():
    if request.method == 'OPTIONS':
        resp = portal_bp.make_response('')
        resp.headers['Access-Control-Allow-Origin'] = '*'
        resp.headers['Access-Control-Allow-Methods'] = 'GET, POST, OPTIONS'
        resp.headers['Access-Control-Allow-Headers'] = 'Content-Type, X-Requested-With'
        return resp, 200
    if request.method == 'GET' and portal_host_mismatch():
        return redirect(build_portal_url(url_for('portal.blocked_page')))
    return render_template(
        'blocked.html',
        ip_address=get_client_ip(),
        mac_address=get_client_mac(),
        admin_email=os.getenv('ADMIN_EMAIL', 'admin@example.com'),
    )


@portal_bp.route('/api/request-unblock', methods=['POST', 'OPTIONS'])
@limiter.exempt
def api_request_unblock():
    if request.method == 'OPTIONS':
        resp = portal_bp.make_response('')
        resp.headers['Access-Control-Allow-Origin'] = '*'
        resp.headers['Access-Control-Allow-Methods'] = 'POST, OPTIONS'
        resp.headers['Access-Control-Allow-Headers'] = 'Content-Type, X-Requested-With'
        return resp, 200
    mac_address = get_client_mac()
    ip_address = get_client_ip()
    device = Device.query.filter_by(mac_address=mac_address).first() if mac_address else None
    user = device.user if device else None
    try:
        send_admin_unblock_request(
            mac_address or 'Unknown',
            ip_address or 'Unknown',
            user_name=f"{user.first_name} {user.last_name}".strip() if user else None,
            user_email=user.email if user else None,
        )
    except Exception as exc:
        logger.warning("Failed to send unblock request email: %s", exc)
    resp = jsonify({'status': 'ok', 'message': 'Your request has been sent to the administrator.'})
    resp.headers['Access-Control-Allow-Origin'] = '*'
    return resp


# ---------------------------------------------------------------------------
# API polling endpoints
# ---------------------------------------------------------------------------

def _access_enforcement_cleared(mac_address: str) -> bool:
    """Only confirm access after the active lease's DNS and switch rules clear.

    The allocation row is removed by the ACL worker after the switch confirms
    its change. A missing lease or failed DB query is *not* proof of access.
    """
    lease = get_active_iplease(mac_address)
    if lease is None or not lease.ip_address or lease.dns_hijacked:
        return False
    try:
        from sqlalchemy import text as _sql_text
        row = db.session.execute(
            _sql_text("SELECT 1 FROM acl_rule_allocations WHERE ip_address = :ip LIMIT 1"),
            {'ip': lease.ip_address},
        ).first()
        return row is None
    except Exception as exc:
        logger.warning("Access enforcement check failed (fail closed): %s", exc)
        return False


def _user_home_url(device):
    """Link to the home page, offered only to a device that will be let in (see _portal_session_user)."""
    if not device.ownership_validated:
        return None
    return build_portal_url(url_for('portal.user_home'))


@portal_bp.route('/api/device-status')
@limiter.exempt
def api_device_status():
    logger.debug("=== /api/device-status called ===")

    # Read-only poll: the register page passes ?mac= so polling survives the
    # VLAN move. The hint is only honoured when the IP lookup finds nothing.
    mac_address = get_client_mac(allow_client_hint=True)
    request_ip = get_client_ip()
    ip_address = _effective_device_ip(mac_address, request_ip) if mac_address else request_ip

    logger.debug(f"Detected MAC: {mac_address}, IP: {ip_address}")

    if not mac_address:
        logger.warning("/api/device-status: No MAC address detected")
        return jsonify({'status': 'no_mac'}), 200

    device = Device.query.filter_by(mac_address=mac_address).first()
    ownership = get_active_ownership(mac_address) if device else None
    # No owner yet: answer for a registration this browser left at its password step
    status_user = None
    if device:
        status_user = device.user if ownership else _inflight_registration_user(mac_address)

    logger.debug(f"Device found: {bool(device)}, Ownership found: {bool(ownership)}")

    if not device or not (ownership or status_user):
        logger.debug(f"/api/device-status: Device or ownership missing for MAC {mac_address}")
        return jsonify({'status': 'unregistered'}), 200

    lease = get_active_iplease(mac_address)
    logger.debug(f"Active lease found: {bool(lease)}")

    if device.internet_blocked:
        logger.debug(f"Device {mac_address} is internet_blocked=True")
        return jsonify({'status': 'blocked'})

    _, detected_vlan, detected_ssid = detect_connection_type(ip_address)
    selected_vlan = device.assigned_vlan or detected_vlan
    password_required = vlan_requires_password(selected_vlan) if selected_vlan else False

    logger.debug(f"detected_vlan={detected_vlan}, assigned_vlan={device.assigned_vlan}, "
                 f"selected_vlan={selected_vlan}, password_required={password_required}")

    if password_required and not device.ownership_validated:
        if session.get('domain_mfa_handle') or session.get('domain_mfa_ok') or session.get('domain_mfa_email'):
            logger.debug(f"Device {mac_address} waiting on domain MFA; suppressing password prompt")
            return jsonify({
                'status': 'mfa_pending',
                'message': 'Waiting for Microsoft sign-in to finish.',
                'selected_vlan': selected_vlan,
            })
        if status_user and not status_user.has_network_password:
            _hydrate_user_from_central(status_user.email, status_user)
        logger.debug(f"Device {mac_address} requires password")
        return jsonify({
            'status': 'need_password',
            'has_password': status_user.has_network_password if status_user else False,
            'selected_vlan': selected_vlan,
        })

    if not ownership:
        return jsonify({'status': 'unregistered'}), 200

    assigned_vlan = device.assigned_vlan

    if assigned_vlan is None:
        logger.debug(f"Device {mac_address} has no assigned_vlan → pending_approval")
        return jsonify({'status': 'pending_approval', 'selected_vlan': selected_vlan})

    if assigned_vlan != detected_vlan:
        logger.info(f"VLAN MISMATCH for {mac_address}: assigned={assigned_vlan}, detected={detected_vlan}")
        return jsonify({
            'status': 'wrong_vlan',
            'assigned_vlan': assigned_vlan,
            'assigned_ssid': get_ssid_for_vlan(assigned_vlan),
            'detected_vlan': detected_vlan,
            'connection_type': device.connection_type,   # helpful for frontend
        })

    if device.internet_accessible is True:
        # internet_accessible is set as soon as provisioning is requested;
        # it does not by itself mean the asynchronous switch ACL has cleared.
        verified = _access_enforcement_cleared(mac_address)
        logger.debug("Device %s access flag is true; enforcement cleared=%s", mac_address, verified)
        resp_data = {
            'status': 'accessible' if verified else 'pending',
            'access_verified': verified,
            'user_home_url': _user_home_url(device) if verified else None,
            'ownership_validated': bool(device.ownership_validated),
        }
        if not device.ownership_validated:
            resp_data.update(wifi_confirm_timeout_payload())
        return jsonify(resp_data)

    if device.internet_accessible is False:
        logger.debug(f"Device {mac_address} has access_refused")
        return jsonify({
            'status': 'access_refused',
            'notes': getattr(device, 'admin_notes', None),
        })

    # internet_accessible is None — still provisioning
    from_blocked_pool = lease.from_blocked_pool if lease else False
    logger.debug(f"Provisioning in progress. from_blocked_pool={from_blocked_pool}")

    if from_blocked_pool:
        return jsonify({'status': 'blocked_pool', 'assigned_vlan': assigned_vlan})

    # Try to unhijack if conditions are met
    if lease and lease.dns_hijacked and not from_blocked_pool:
        if should_have_internet(device):
            ip_addr = lease.ip_address
            if ip_addr:
                logger.info(f"Unhijacking device {mac_address} on IP {ip_addr}")
                if _should_hijack_vlan(assigned_vlan):
                    manage_dns_hijack('unhijack', ip_addr)
                manage_switch_acl('unblock', ip_addr, assigned_vlan)
            lease.dns_hijacked = False
            db.session.commit()
            set_internet_accessible(device, True, commit=True)

            if not device.ownership_validated and device.user:
                _u = device.user
                _unreg = build_unregister_url(device.unregister_token)
                _curl, _rurl, _ctimeout = set_wifi_confirmation(device)
                send_wifi_registration_confirmation(
                    _u.email, _u.first_name or 'there',
                    get_ssid_for_vlan(assigned_vlan) or 'Network',
                    device.mac_address, _unreg,
                    confirm_url=_curl, reject_url=_rurl,
                    confirm_timeout_sec=_ctimeout,
                    registration_details={},
                )

            verified = _access_enforcement_cleared(mac_address)
            resp_data = {
                'status': 'accessible' if verified else 'pending',
                'access_verified': verified,
                'user_home_url': _user_home_url(device) if verified else None,
                'ownership_validated': bool(device.ownership_validated),
            }
            if not device.ownership_validated:
                resp_data.update(wifi_confirm_timeout_payload())
            return jsonify(resp_data)

    logger.debug(f"Device {mac_address} is still in 'pending' state")
    return jsonify({'status': 'pending'})


@portal_bp.route('/api/registration-status', methods=['GET', 'OPTIONS'])
@limiter.exempt
def registration_status():
    origin = request.headers.get('Origin', '')
    allowed_origins = [
        'http://www.msftconnecttest.com', 'http://connectivitycheck.gstatic.com',
        'http://captive.apple.com', 'http://detectportal.firefox.com',
        'http://msftconnecttest.com',
    ]
    acao_value = origin if origin in allowed_origins else '*'

    if request.method == 'OPTIONS':
        resp = portal_bp.make_response('')
        resp.headers['Access-Control-Allow-Origin'] = acao_value
        resp.headers['Access-Control-Allow-Methods'] = 'GET, OPTIONS'
        resp.headers['Access-Control-Allow-Headers'] = 'Content-Type'
        resp.headers['Vary'] = 'Origin'
        return resp, 200

    # trusted_mac comes from the proxy-observed IP; the hinted MAC is only
    # used to *report* status, never to change enforcement for this IP.
    trusted_mac = get_client_mac()
    mac_address = trusted_mac or get_client_mac(allow_client_hint=True)
    if not mac_address:
        resp = jsonify({'status': 'unknown', 'message': 'Could not detect MAC address'})
        resp.headers['Access-Control-Allow-Origin'] = '*'
        return resp

    device = Device.query.filter_by(mac_address=mac_address).first()
    device = normalize_device_status(device)
    device = enforce_wifi_confirmation(device)

    ownership = get_active_ownership(mac_address) if device else None
    # No owner yet: answer for a registration this browser left at its password step
    status_user = None
    if device:
        status_user = device.user if ownership else _inflight_registration_user(mac_address)

    if device and not (ownership or status_user):
        if device.internet_blocked:
            payload = {'status': 'blocked', 'message': 'Your device has been blocked.'}
            if device.user and device.user.blocked:
                payload['reason'] = 'The administrator has blocked you from connecting any devices.'
            else:
                rej = RegistrationRequest.query.filter_by(
                    mac_address=mac_address, status='rejected'
                ).order_by(RegistrationRequest.submitted_at.desc()).first()
                if rej and rej.notes:
                    payload['reason'] = rej.notes
            resp = jsonify(payload)
            resp.headers['Access-Control-Allow-Origin'] = '*'
            return resp
        recent = RegistrationRequest.query.filter_by(
            mac_address=mac_address
        ).order_by(RegistrationRequest.submitted_at.desc()).first()
        if recent and recent.status == 'rejected':
            payload = {'status': 'rejected', 'message': 'Your registration request was rejected.'}
            if recent.notes:
                payload['reason'] = recent.notes
            resp = jsonify(payload)
            resp.headers['Access-Control-Allow-Origin'] = '*'
            return resp
        resp = jsonify({'status': 'unregistered', 'message': 'Not registered'})
        resp.headers['Access-Control-Allow-Origin'] = '*'
        return resp

    if device:
        request_ip = get_client_ip()
        current_ip = _effective_device_ip(mac_address, request_ip)
        _, current_vlan, detected_ssid = detect_connection_type(current_ip)
        current_ssid = get_ssid_for_vlan(current_vlan) or detected_ssid
        expected_ssid = get_ssid_for_vlan(device.current_vlan) or device.ssid
        # Compare with the ASSIGNED VLAN. current_vlan is rewritten on every
        # lease, so comparing against it hid a device sitting on the wrong SSID.
        expected_vlan = device.assigned_vlan or device.current_vlan
        network_mismatch = bool(
            current_vlan and expected_vlan and current_vlan != expected_vlan
        )

        _sel_vlan = device.assigned_vlan or current_vlan
        _pw_req = vlan_requires_password(_sel_vlan) if _sel_vlan else False
        # Domain (email) sign-in, including the Microsoft device-code step,
        # is still in this browser session. Do not ask for a BF-Network
        # password while that finishes — the page polls this endpoint and
        # would flash the wrong prompt before admin review.
        if session.get('domain_mfa_handle') or session.get('domain_mfa_ok') or session.get('domain_mfa_email'):
            resp = jsonify({
                'status': 'mfa_pending',
                'message': 'Waiting for Microsoft sign-in to finish.',
            })
            resp.headers['Access-Control-Allow-Origin'] = '*'
            return resp
        if _pw_req and not device.ownership_validated:
            if status_user and not status_user.has_network_password:
                _hydrate_user_from_central(status_user.email, status_user)
            _has_pwd = status_user.has_network_password if status_user else False
            from domain_auth import get_provider_for_email
            _email = status_user.email if status_user else ''
            _provider = get_provider_for_email(_email) if _email else None
            _auth = {
                'domain_auth_available': bool(_provider),
                'domain': _provider['domain'] if _provider else '',
                'has_bf_password': bool(_has_pwd),
            }
            if not _has_pwd:
                pw_resp = jsonify({
                    'status': 'pending_password',
                    'message': 'A network password is required. An email has been sent to set it.',
                    'auth_options': _auth,
                })
            else:
                pw_resp = jsonify({
                    'status': 'enter_password',
                    'message': 'Please enter your network password to continue.',
                    'auth_options': _auth,
                })
            pw_resp.headers['Access-Control-Allow-Origin'] = '*'
            return pw_resp

        if not ownership:
            resp = jsonify({'status': 'unregistered', 'message': 'Not registered'})
            resp.headers['Access-Control-Allow-Origin'] = '*'
            return resp

        if (device.registration_status == 'registered' and not network_mismatch
                and current_ip and trusted_mac):
            if not is_blocked_pool_ip(current_ip):
                # Only touch enforcement while it is still pending. Once the
                # device is marked accessible and the ACL row is gone, further
                # polls must not re-enqueue unblock (the switch has nothing to do).
                # Do not enqueue unblock again on every status request while
                # the worker is still applying an already-queued change.
                still_pending = device.internet_accessible is not True
                if still_pending:
                    if _should_hijack_vlan(current_vlan):
                        manage_dns_hijack('unhijack', current_ip)
                    if current_vlan:
                        manage_switch_acl('unblock', current_ip, current_vlan)
                clear_unregistered_lease(device.mac_address)

        payload = {
            'status': device.registration_status,
            'message': f'Device is {device.registration_status}',
            'current_ip': current_ip,
            'current_vlan': current_vlan,
            'current_ssid': current_ssid,
            'expected_vlan': device.assigned_vlan or device.current_vlan,
            'expected_ssid': get_ssid_for_vlan(device.assigned_vlan) or expected_ssid,
            'network_mismatch': network_mismatch,
        }
        if device.registration_status == 'registered' and not device.ownership_validated:
            payload['needs_ownership_confirmation'] = True
            payload.update(wifi_confirm_timeout_payload())
        if device.registration_status == 'blocked':
            if device.user and device.user.blocked:
                payload['reason'] = 'The administrator has blocked you from connecting any devices.'
            else:
                blk_req = RegistrationRequest.query.filter_by(
                    mac_address=mac_address, status='rejected'
                ).order_by(RegistrationRequest.submitted_at.desc()).first()
                if blk_req and blk_req.notes:
                    payload['reason'] = blk_req.notes
        resp = jsonify(payload)
        resp.headers['Access-Control-Allow-Origin'] = '*'
        return resp

    reg_request = RegistrationRequest.query.filter_by(
        mac_address=mac_address
    ).order_by(RegistrationRequest.submitted_at.desc()).first()
    if reg_request:
        payload = {
            'status': reg_request.status,
            'message': f'Registration request is {reg_request.status}',
        }
        if reg_request.status == 'rejected' and reg_request.notes:
            payload['reason'] = reg_request.notes
        if reg_request.status == 'pending_password':
            pwd_user = User.query.filter_by(email=reg_request.email).first()
            if pwd_user and not pwd_user.has_network_password:
                _hydrate_user_from_central(pwd_user.email, pwd_user)
            if pwd_user and pwd_user.has_network_password:
                payload['status'] = 'enter_password'
                payload['message'] = 'Your administrator has set a network password. Please enter it.'
        resp = jsonify(payload)
        resp.headers['Access-Control-Allow-Origin'] = '*'
        return resp

    resp = jsonify({'status': 'unregistered', 'message': 'Not registered'})
    resp.headers['Access-Control-Allow-Origin'] = '*'
    return resp


@portal_bp.route('/api/block-status')
@limiter.exempt
def api_block_status():
    mac_address = get_client_mac(allow_client_hint=True)
    if not mac_address:
        return jsonify({'blocked': True, 'message': 'Could not detect MAC address'})
    device = Device.query.filter_by(mac_address=mac_address).first()
    if device and device.registration_status == 'blocked':
        return jsonify({'blocked': True, 'message': 'Device is blocked'})
    return jsonify({'blocked': False, 'message': 'Device is not blocked'})


# Reassignment is an explicit, short-lived browser flow, not a VLAN override
# supplied by an untrusted form or query parameter. The detected network is
# rechecked on every request and the normal registration policy still applies.
def _is_registered_device_on_wrong_wifi(device, connection_type, detected_vlan, reassignment):
    """Return true when a registered device must use the explicit SSID-change page."""
    if reassignment or connection_type != 'wifi' or not device or not detected_vlan:
        return False
    assigned_vlan = getattr(device, 'assigned_vlan', None)
    try:
        return bool(
            getattr(device, 'registration_status', None) == 'registered'
            and assigned_vlan is not None
            and int(assigned_vlan) != int(detected_vlan)
        )
    except (TypeError, ValueError, OverflowError):
        return False


def _pending_request_for_vlan(mac_address, vlan_id):
    """Return only a pending request for this device and this exact destination VLAN."""
    if not mac_address or not vlan_id:
        return None
    try:
        vlan_id = int(vlan_id)
    except (TypeError, ValueError, OverflowError):
        return None
    return (
        RegistrationRequest.query
        .filter_by(mac_address=mac_address, requested_vlan=vlan_id, status='pending')
        .order_by(RegistrationRequest.submitted_at.desc())
        .first()
    )


def _reassignment_intent(mac_address, detected_vlan):
    intent = session.get('portal_reassignment')
    if not isinstance(intent, dict):
        return None
    try:
        valid = (
            mac_address and detected_vlan
            and intent.get('mac') == mac_address
            and int(intent.get('vlan')) == int(detected_vlan)
            and time.time() < float(intent.get('expires'))
        )
    except (TypeError, ValueError, OverflowError):
        valid = False
    if not valid:
        session.pop('portal_reassignment', None)
        return None
    return intent


# A registration waiting at its password step has no ownership row yet (the
# device is not this user's until the password is proved). The browser that
# started it is remembered here so the status polls can still prompt for the
# right user's password and notice when a new one has been set.
_INFLIGHT_REGISTRATION_KEY = 'portal_registration'
_INFLIGHT_FORM_FIELDS = ('email', 'first_name', 'last_name', 'phone_number', 'device_type')


def _inflight_registration(mac_address):
    intent = session.get(_INFLIGHT_REGISTRATION_KEY)
    if not isinstance(intent, dict) or not mac_address or intent.get('mac') != mac_address:
        return None
    return intent


def _inflight_registration_user(mac_address):
    email = (_inflight_registration(mac_address) or {}).get('email')
    return User.query.filter_by(email=email).first() if email else None


# ---------------------------------------------------------------------------
# Registration (spec 4b)
# ---------------------------------------------------------------------------

@portal_bp.route('/register', methods=['GET', 'POST', 'OPTIONS'])
# Captive-portal OS detectors can open /register dozens of times in seconds.
# Limit only active POST submissions; ordinary page views must stay reachable.
@limiter.limit("30 per minute", methods=["POST"], override_defaults=True)
def register():
    if request.method == 'GET' and portal_host_mismatch():
        qs = request.query_string.decode('utf-8', errors='ignore')
        target = build_portal_url(url_for('portal.register'))
        if qs:
            target = f"{target}?{qs}"
        return redirect(target)

    if request.method == 'OPTIONS':
        resp = portal_bp.make_response('')
        resp.headers['Access-Control-Allow-Origin'] = '*'
        resp.headers['Access-Control-Allow-Methods'] = 'GET, POST, OPTIONS'
        resp.headers['Access-Control-Allow-Headers'] = 'Content-Type, X-Requested-With'
        return resp, 200

    mac_address = get_client_mac()
    ip_address = get_client_ip()
    is_ajax = request.headers.get('X-Requested-With') == 'XMLHttpRequest'

    if not mac_address and request.method == 'GET':
        return render_template(
            'error.html',
            code='Remote Access Not Supported',
            message=(
                'This registration page can only be used when your device is '
                'connected to the local network.'
            ),
        ), 200

    connection_type, detected_vlan, ssid = detect_connection_type(ip_address)
    wired_unregistered_vlan = get_wired_unregistered_vlan_id()
    is_wired_unregistered = (
        connection_type == 'wired' and detected_vlan == wired_unregistered_vlan
    )
    wired_vlan_options = [
        {'vlan_id': e.vlan_id, 'label': label_for_vlan(e.vlan_id, get_vlan_map())}
        for e in get_wired_assignable_entries()
    ]

    reassignment = _reassignment_intent(mac_address, detected_vlan)

    # ── GET: show form or status page ────────────────────────────────────────
    if request.method == 'GET' and mac_address:
        device = Device.query.filter_by(mac_address=mac_address).first()
        ownership = get_active_ownership(mac_address) if device else None
        # No central fallback here: synced devices are replicated to this site
        # ahead of time (import_user_device / bootstrap); unknown MAC = new device.

        if device and ownership:
            device = normalize_device_status(device)
            if device.internet_blocked:
                return render_template(
                    'blocked.html',
                    ip_address=ip_address,
                    mac_address=mac_address,
                    admin_email=os.getenv('ADMIN_EMAIL', 'admin@example.com'),
                )
            # Only fully-registered devices get re-granted access here. A bare
            # ownership row (e.g. left open by a device deletion, or a pending
            # re-registration) must NOT unblock an unapproved device.
            if device.registration_status == 'registered' and not reassignment:
                if _is_registered_device_on_wrong_wifi(
                    device, connection_type, detected_vlan, reassignment
                ):
                    return redirect(url_for('portal.wrong_vlan_page'))
                # Rendering /register must be side-effect-free. The registration
                # POST and the provisioning worker already queue unblock; the
                # old GET handler caused repeated SSH jobs for simple refreshes.
                _user_pf = device.user
                prefill_data = {
                    'email':        _user_pf.email or '' if _user_pf else '',
                    'first_name':   _user_pf.first_name or '' if _user_pf else '',
                    'last_name':    _user_pf.last_name or '' if _user_pf else '',
                    'phone_number': _user_pf.phone_number or '' if _user_pf else '',
                    'device_type':  device.device_name or '',
                } if _user_pf else {}
                return render_template(
                    'register.html',
                    show_status=True,
                    device=device,
                    prefill=prefill_data,
                    detected_mac=mac_address,
                    detected_ip=ip_address,
                    wired_vlan_required=False,
                    wired_vlan_options=wired_vlan_options,
                    detected_vlan=detected_vlan,
                    user_home_url=_user_home_url(device),
                )
            # Pending / unvalidated device: fall through to the normal
            # registration form so authentication and approval must complete.

    prefill = _build_prefill_from_request()
    if request.method == 'GET' and not reassignment:
        # Page reopened at the password step. The password prompt and its
        # "forgot password" link submit this form while it is hidden, so it
        # has to hold what was entered before.
        _resumed = _inflight_registration(mac_address) or {}
        for _field in _INFLIGHT_FORM_FIELDS:
            prefill[_field] = prefill.get(_field) or _resumed.get(_field) or ''
    if reassignment and request.method == 'GET':
        _ownership = get_active_ownership(mac_address)
        _owner = User.query.get(_ownership.user_id) if _ownership else None
        if not _owner:
            session.pop('portal_reassignment', None)
            return redirect(url_for('portal.wrong_vlan_page'))
        prefill.update({
            'email': _owner.email or '',
            'first_name': _owner.first_name or '',
            'last_name': _owner.last_name or '',
            'phone_number': _owner.phone_number or '',
        })
        _device = Device.query.filter_by(mac_address=mac_address).first()
        if _device:
            prefill['device_type'] = _device.device_name or ''

    # ── POST: process registration ────────────────────────────────────────────
    if request.method == 'POST':
        if not mac_address:
            if is_ajax:
                return jsonify({'status': 'error', 'message': 'Unable to determine your MAC address.'}), 400
            flash('Unable to determine your device MAC address.', 'error')
            return redirect(url_for('portal.register'))

        # Step 1 email check (two-step form)
        if (request.form.get('registration_step') or '').strip() == '1':
            email_check = (request.form.get('email') or '').strip().lower()
            if not email_check or '@' not in email_check:
                return jsonify({'status': 'error', 'message': 'A valid email address is required.'}), 400
            if reassignment:
                _ownership = get_active_ownership(mac_address)
                _owner = User.query.get(_ownership.user_id) if _ownership else None
                if not _owner or email_check != (_owner.email or '').lower():
                    return jsonify({'status': 'error',
                                    'message': 'Use the current registered owner email to change networks.'}), 400
            existing_user = User.query.filter_by(email=email_check).first()
            if existing_user:
                return jsonify({
                    'status': 'user_found',
                    'prefill': {
                        'first_name':   existing_user.first_name or '',
                        'last_name':    existing_user.last_name or '',
                        'phone_number': existing_user.phone_number or '',
                    },
                })
            _, central_user = _hydrate_user_from_central(email_check)
            if central_user:
                return jsonify({
                    'status': 'user_found',
                    'prefill': {
                        'first_name':   central_user.get('first_name') or '',
                        'last_name':    central_user.get('last_name') or '',
                        'phone_number': central_user.get('phone_number') or '',
                    },
                })
            return jsonify({'status': 'need_details'})

        if (request.form.get('registration_step') or '').strip() == 'mfa_poll':
            from domain_auth import poll_pending_device_login
            poll_email = (request.form.get('email') or '').strip().lower()
            # Duplicate pollers (captive mini-browser + normal browser) race on
            # the single-use device code; once one has redeemed it, report
            # success to the others instead of Microsoft's invalid_grant.
            if poll_email and session.get('domain_mfa_ok') == poll_email:
                return jsonify({'status': 'ok'})
            handle = (session.get('domain_mfa_handle') or '').strip()
            if not poll_email or not handle or session.get('domain_mfa_email') != poll_email:
                return jsonify({'status': 'error', 'message': 'Sign-in is no longer valid. Please try again.'})
            status, err = poll_pending_device_login(poll_email, handle)
            if status == 'ok':
                session['domain_mfa_ok'] = poll_email
                session.pop('domain_mfa_handle', None)
                return jsonify({'status': 'ok'})
            if status == 'pending':
                return jsonify({'status': 'pending', 'interval': 5})
            session.pop('domain_mfa_handle', None)
            session.pop('domain_mfa_email', None)
            session.pop('domain_mfa_ui', None)
            session.pop('domain_mfa_form', None)
            return jsonify({'status': 'error', 'message': err or 'Sign-in failed. Please try again.'})

        # Full registration. A registered device on a DIFFERENT WiFi VLAN
        # cannot silently re-register: it must start the explicit switch flow.
        _registered_device = Device.query.filter_by(mac_address=mac_address).first()
        if (not reassignment and connection_type == 'wifi' and detected_vlan
                and _registered_device and _registered_device.assigned_vlan
                and int(_registered_device.assigned_vlan) != int(detected_vlan)
                and get_active_ownership(mac_address)):
            msg = 'To use this WiFi network, choose Stay on this network and register again.'
            if is_ajax:
                return jsonify({'status': 'error', 'message': msg}), 409
            flash(msg, 'error')
            return redirect(url_for('portal.wrong_vlan_page'))

        email        = (request.form.get('email')        or '').strip().lower()
        first_name   = (request.form.get('first_name')   or '').strip()
        last_name    = (request.form.get('last_name')    or '').strip()
        phone_number = (request.form.get('phone_number') or '').strip()
        device_type, device_type_error = _resolve_submitted_device_type()
        password_input = (request.form.get('network_password') or '').strip()

        if reassignment:
            _existing = Device.query.filter_by(mac_address=mac_address).first()
            _ownership = get_active_ownership(mac_address)
            _owner = User.query.get(_ownership.user_id) if _ownership else None
            if (not _existing or not _owner or not _existing.assigned_vlan
                    or _existing.internet_blocked or _owner.blocked
                    or email != (_owner.email or '').lower()
                    or not detected_vlan or detected_vlan == _existing.assigned_vlan
                    or detected_vlan not in get_vlan_map().values()
                    or detected_vlan == get_wired_unregistered_vlan_id()):
                msg = 'Network change is no longer valid. Please return to the network selection page.'
                if is_ajax:
                    return jsonify({'status': 'error', 'message': msg}), 400
                flash(msg, 'error')
                session.pop('portal_reassignment', None)
                return redirect(url_for('portal.wrong_vlan_page'))

        wired_vlan_id = None
        if is_wired_unregistered:
            wired_vlan_id = _wired_vlan_from_request(mac_address)
            if not wired_vlan_id or wired_vlan_id not in get_wired_assignable_vlan_ids():
                msg = 'Please select a valid wired VLAN.'
                if is_ajax:
                    return jsonify({'status': 'error', 'message': msg}), 400
                flash(msg, 'error')
                return render_template(
                    'register.html', prefill=prefill,
                    detected_mac=mac_address, detected_ip=ip_address,
                    wired_vlan_required=True, wired_vlan_options=wired_vlan_options,
                )

        if not email or '@' not in email:
            msg = 'A valid email address is required.'
            if is_ajax:
                return jsonify({'status': 'error', 'message': msg}), 400
            flash(msg, 'error')
            return render_template(
                'register.html', prefill=prefill,
                detected_mac=mac_address, detected_ip=ip_address,
                wired_vlan_required=is_wired_unregistered,
                wired_vlan_options=wired_vlan_options,
            )

        if device_type_error:
            msg = device_type_error
            if is_ajax:
                return jsonify({'status': 'error', 'message': msg}), 400
            flash(msg, 'error')
            return render_template(
                'register.html', prefill=prefill,
                detected_mac=mac_address, detected_ip=ip_address,
                wired_vlan_required=is_wired_unregistered,
                wired_vlan_options=wired_vlan_options,
            )

        selected_vlan = wired_vlan_id if is_wired_unregistered else detected_vlan
        _, central_user = _hydrate_user_from_central(email)

        # Profile snapshot for unregister rollback
        existing_user_before = User.query.filter_by(email=email).first()
        profile_snapshot = None
        if existing_user_before:
            profile_snapshot = json.dumps({
                'previous': {
                    'first_name':   existing_user_before.first_name or '',
                    'last_name':    existing_user_before.last_name or '',
                    'phone_number': existing_user_before.phone_number or '',
                },
                'new': {
                    'first_name':   first_name,
                    'last_name':    last_name,
                    'phone_number': phone_number,
                },
            })

        # Upsert User (spec Table 8)
        user = User.query.filter_by(email=email).first()
        if user:
            user.first_name   = first_name or user.first_name
            user.last_name    = last_name or user.last_name
            user.phone_number = phone_number or user.phone_number
            db.session.commit()
        else:
            network_password_hash = central_user.get('network_password_hash') if central_user else None
            user = User(
                email=email, first_name=first_name, last_name=last_name,
                phone_number=phone_number, begin_date=datetime.utcnow().date(),
                network_password_hash=network_password_hash,
                network_password_approval_mode='first_use' if network_password_hash else None,
                created_by='registration',
            )
            db.session.add(user)
            db.session.flush()

        # Upsert Device (spec Table 6)
        device = Device.query.filter_by(mac_address=mac_address).first()
        if not device:
            device = Device(mac_address=mac_address, first_seen=datetime.utcnow())
            db.session.add(device)

        network_mismatch = bool(
            not reassignment and connection_type == 'wifi' and detected_vlan
            and device.current_vlan and detected_vlan != device.current_vlan
        )

        device.device_name      = device_type or device.device_name
        device.connection_type  = connection_type
        device.ssid             = ssid
        device.is_wired         = connection_type == 'wired'
        device.current_vlan     = detected_vlan
        device.profile_snapshot = profile_snapshot
        if not device.unregister_token:
            device.unregister_token = secrets.token_urlsafe(32)
        if is_wired_unregistered:
            device.wired_target_vlan = wired_vlan_id
        db.session.commit()

        # DeviceOwnership (spec Table 9) is opened by _take_ownership() below,
        # only after the password step: until then anyone can type any email
        # address, and an ownership row signs the device in as that user.
        active_ownership = get_active_ownership(mac_address)
        same_owner = bool(active_ownership and active_ownership.user_id == user.id)

        # One decision for blocked / password / approval / confirmation. The same
        # function drives the read-only /register/preview-outcome endpoint, so the
        # "What happens next?" box cannot drift from what happens here.
        domain_policy_map = load_domain_policy_map()
        effective_allowed, _ = get_effective_vlans_for_user(user, domain_policy_map)
        decision = decide_registration_outcome(
            selected_vlan=selected_vlan,
            effective_allowed=effective_allowed,
            vlan_requires_password=bool(selected_vlan and vlan_requires_password(selected_vlan)),
            # Validation carries over only for the same owner
            ownership_validated=bool(same_owner and device.ownership_validated),
            reassignment=bool(reassignment),
            user_blocked=bool(user.blocked),
            require_approval_every_device=bool(user.require_approval_every_device),
            password_approval_mode=user.network_password_approval_mode,
        )

        def _take_ownership():
            if same_owner:
                return
            if active_ownership:
                close_ownership(mac_address, commit=False)
            # A fresh registration must not inherit validation from a prior
            # owner/life; a password proved in this request still counts.
            if not decision.password_required:
                device.ownership_validated = None
            device.confirmation_token = None
            device.confirmation_confirmed_at = None
            device.confirmation_deadline = None
            open_ownership(mac_address, user.id, commit=True)

        # Blocked-user check
        if decision.blocked:
            _take_ownership()
            device.assigned_vlan = selected_vlan or detected_vlan
            set_internet_blocked(device, True, commit=True)
            _msg = 'The administrator has blocked you from connecting any devices to the internet.'
            if is_ajax:
                return jsonify({'status': 'blocked', 'message': _msg}), 403
            return redirect(url_for('portal.request_rejected', reason=_msg))

        # Password-required VLAN handling (spec 4b.ii.1)
        if decision.password_required:
            session[_INFLIGHT_REGISTRATION_KEY] = {
                'mac': mac_address, 'email': email,
                'first_name': first_name, 'last_name': last_name,
                'phone_number': phone_number, 'device_type': device_type,
            }
            from domain_auth import get_provider_for_email, start_device_login, verify_domain_credentials
            provider = get_provider_for_email(email)
            auth_method = (request.form.get('auth_method') or '').strip().lower()
            auth_options = {
                'domain_auth_available': bool(provider),
                'domain': provider['domain'] if provider else '',
                'has_bf_password': user.has_network_password,
            }

            def _send_set_password_email():
                # An unused link from an earlier attempt may have expired
                _expires = user.network_password_set_token_expires
                if (not user.network_password_set_token
                        or not _expires or _expires <= datetime.utcnow()):
                    user.network_password_set_token = secrets.token_urlsafe(32)
                    user.network_password_set_token_expires = (
                        datetime.utcnow() + timedelta(hours=24)
                    )
                    db.session.commit()
                set_password_url = build_set_password_url(user.network_password_set_token)
                from email_service import send_network_password_set_email
                send_network_password_set_email(
                    email, first_name or 'there', set_password_url,
                    network_name=ssid or 'Wired Network',
                )

            if provider and auth_method == 'domain_mfa':
                if session.get('domain_mfa_ok') != email:
                    if is_ajax:
                        return jsonify({
                            'status': 'error',
                            'message': 'Microsoft sign-in has not finished. Please complete the extra check.',
                            'auth_options': auth_options,
                        }), 400
                    flash('Microsoft sign-in has not finished.', 'error')
                    return redirect(url_for('portal.register'))
                session.pop('domain_mfa_ok', None)
                session.pop('domain_mfa_handle', None)
                session.pop('domain_mfa_email', None)
                session.pop('domain_mfa_ui', None)
                session.pop('domain_mfa_form', None)
                device.ownership_validated = True
                db.session.commit()

            elif provider and auth_method == 'domain':
                # Verify against the owned domain's identity provider (same
                # password the user uses to read their email).
                if not password_input:
                    if is_ajax:
                        return jsonify({
                            'status': 'need_password',
                            'message': 'Please enter your email password.',
                            'auth_options': auth_options,
                        })
                    return render_template(
                        'register.html', show_password_form=True, prefill=prefill,
                        detected_mac=mac_address, detected_ip=ip_address,
                        wired_vlan_required=is_wired_unregistered,
                        wired_vlan_options=wired_vlan_options,
                    )
                ok, err = verify_domain_credentials(email, password_input)
                # Microsoft refused a token because more proof is required.
                # That means the password itself was not wrong. Unless
                # DOMAIN_AUTH_REQUIRE_MFA is set, accept it and continue to
                # admin approval — do not send the captive browser to
                # login.microsoft.com.
                _mfa_needed = bool(err) and 'multi-factor authentication' in err.lower()
                _require_mfa = os.getenv('DOMAIN_AUTH_REQUIRE_MFA', 'false').strip().lower() in {
                    '1', 'true', 'yes', 'on',
                }
                if _mfa_needed and not _require_mfa:
                    logger.info(
                        "Domain password accepted without device-code MFA for %s (%s)",
                        email, err,
                    )
                    ok, err = True, None
                if not ok and _mfa_needed and _require_mfa:
                    from domain_auth import store_pending_device_login
                    started, start_err = start_device_login(email)
                    if not started:
                        msg = start_err or 'Could not start Microsoft sign-in.'
                        if is_ajax:
                            return jsonify({'status': 'error', 'message': msg, 'auth_options': auth_options}), 400
                        flash(msg, 'error')
                        return redirect(url_for('portal.register'))
                    session['domain_mfa_email'] = email
                    session['domain_mfa_handle'] = store_pending_device_login(
                        email, started['device_code'], started.get('expires_in') or 900
                    )
                    session.pop('domain_mfa_ok', None)
                    # Resume data: captive mini-browsers REPLACE this page with
                    # Microsoft's (no tabs on phones), killing the poller.
                    # GET /register uses this to restore the prompt and resume.
                    session['domain_mfa_ui'] = {
                        'status': 'mfa_required',
                        'email': email,
                        'user_code': started['user_code'],
                        'verification_uri': started['verification_uri'],
                        'interval': started['interval'],
                        'message': started['message'],
                    }
                    session['domain_mfa_form'] = {
                        'first_name': first_name, 'last_name': last_name,
                        'phone_number': phone_number, 'device_type': device_type,
                    }
                    if is_ajax:
                        return jsonify({
                            'status': 'mfa_required',
                            'email': email,
                            'user_code': started['user_code'],
                            'verification_uri': started['verification_uri'],
                            'interval': started['interval'],
                            'message': started['message'],
                        })
                    flash('This account needs an extra Microsoft check. Please try again from the registration page.', 'error')
                    return redirect(url_for('portal.register'))
                if not ok:
                    msg = err or f"Incorrect {provider['domain']} password."
                    if is_ajax:
                        return jsonify({'status': 'error', 'message': msg,
                                        'auth_options': auth_options}), 400
                    flash(msg, 'error')
                    return render_template(
                        'register.html', show_password_form=True, prefill=prefill,
                        detected_mac=mac_address, detected_ip=ip_address,
                        wired_vlan_required=is_wired_unregistered,
                        wired_vlan_options=wired_vlan_options,
                    )
                device.ownership_validated = True
                db.session.commit()

            elif auth_method == 'bfnetwork_setup' or (not user.has_network_password and not provider):
                # No BF-Network password set — email a link to create one.
                _send_set_password_email()
                if is_ajax:
                    return jsonify({
                        'status': 'pending_password',
                        'message': 'A network password is required. Please check your email.',
                        'auth_options': auth_options,
                    })
                return redirect(url_for('portal.pending_approval'))

            elif not password_input:
                if is_ajax:
                    return jsonify({
                        'status': 'need_password',
                        'message': 'Please enter your network password.',
                        'auth_options': auth_options,
                    })
                return render_template(
                    'register.html', show_password_form=True, prefill=prefill,
                    detected_mac=mac_address, detected_ip=ip_address,
                    wired_vlan_required=is_wired_unregistered,
                    wired_vlan_options=wired_vlan_options,
                )

            elif not user.has_network_password:
                # Password supplied for BF-Network auth but none is set yet.
                _send_set_password_email()
                if is_ajax:
                    return jsonify({
                        'status': 'pending_password',
                        'message': 'You have not set a BF-Network password yet. Please check your email for a link to set one.',
                        'auth_options': auth_options,
                    })
                return redirect(url_for('portal.pending_approval'))

            elif not user.check_network_password(password_input):
                msg = 'Incorrect BF-Network password.'
                if is_ajax:
                    return jsonify({'status': 'error', 'message': msg,
                                    'auth_options': auth_options}), 400
                flash(msg, 'error')
                return render_template(
                    'register.html', show_password_form=True, prefill=prefill,
                    detected_mac=mac_address, detected_ip=ip_address,
                    wired_vlan_required=is_wired_unregistered,
                    wired_vlan_options=wired_vlan_options,
                )

            else:
                device.ownership_validated = True
                db.session.commit()

        # Every unfinished password step returned above.
        session.pop(_INFLIGHT_REGISTRATION_KEY, None)
        _take_ownership()

        # Approval check (spec steps 4/5): decided above by decide_registration_outcome()
        needs_approval = decision.needs_approval

        if needs_approval:
            RegistrationRequest.query.filter(
                RegistrationRequest.mac_address == mac_address,
                RegistrationRequest.status == 'pending',
            ).update(
                {'status': 'superseded', 'processed_at': datetime.utcnow(),
                 'processed_by': 'superseded-by-new-submission'},
                synchronize_session=False,
            )
            reg_request = RegistrationRequest(
                mac_address=mac_address, ip_address=ip_address,
                email=email, first_name=first_name, last_name=last_name,
                phone_number=phone_number, device_type=device_type,
                requested_vlan=selected_vlan, status='pending',
                approval_token=secrets.token_urlsafe(32),
            )
            db.session.add(reg_request)
            db.session.commit()

            portal_url = os.getenv('PORTAL_URL')
            if portal_url:
                parsed = urlparse(portal_url)
                approval_url = (
                    f"{parsed.scheme}://{parsed.netloc}"
                    f"{url_for('admin.approvals.approve_request', token=reg_request.approval_token)}"
                )
            else:
                approval_url = url_for(
                    'admin.approvals.approve_request',
                    token=reg_request.approval_token, _external=True,
                )
            admin_notifications_queued = send_admin_notification(
                reg_request, approval_url, selected_vlan, ssid or 'Wired Network'
            )
            if admin_notifications_queued:
                logger.info(
                    "Registration request %s saved; queued %s admin notification(s) "
                    "for reassignment=%s, VLAN=%s, SSID=%s",
                    reg_request.id, admin_notifications_queued, bool(reassignment),
                    selected_vlan, ssid or 'Wired Network',
                )
            else:
                # The request is committed, but no email was accepted for
                # delivery (for example, no eligible admin or Graph sender
                # configuration). Do not imply that an email was sent.
                logger.error(
                    "Registration request %s saved but NO admin notification "
                    "was queued; check Admin.can_manage_users/Admin.email, "
                    "ADMIN_EMAIL and GRAPH_FROM_EMAIL",
                    reg_request.id,
                )
                flash(
                    "Your request was saved, but the administrator notification "
                    "could not be queued. Please contact the network administrator.",
                    "warning",
                )
            if reassignment:
                session.pop('portal_reassignment', None)

            if is_ajax:
                return jsonify({
                    'status': 'pending',
                    'message': 'Registration request submitted. Waiting for admin approval.',
                    'prefill': {
                        'email': email, 'first_name': first_name,
                        'last_name': last_name, 'phone_number': phone_number,
                        'device_type': device_type,
                    },
                })
            return redirect(url_for('portal.pending_approval'))

        # Auto-approve (spec step 5)
        device.assigned_vlan = selected_vlan
        device.current_vlan  = selected_vlan if not is_wired_unregistered else detected_vlan
        db.session.commit()

        kea = _get_kea()
        if connection_type == 'wifi':
            if kea:
                kea.register_mac(
                    mac=mac_address, vlan=selected_vlan,
                    hostname=f"{(first_name or 'device').lower()}-{(last_name or '').lower()}",
                    ip_address=None,
                )
                if ip_address and not network_mismatch:
                    kea.force_lease_renewal(mac_address, ip_address)
        else:
            if kea:
                kea.register_mac(
                    mac=mac_address, vlan=selected_vlan,
                    hostname=f"{(first_name or 'device').lower()}-{(last_name or '').lower()}",
                    ip_address=None,
                )
            send_coa_change(mac_address, selected_vlan)
            _replug_switch_port_for_mac(mac_address)

        if ip_address and not network_mismatch and not is_blocked_pool_ip(ip_address):
            if _should_hijack_vlan(selected_vlan or detected_vlan):
                manage_dns_hijack('unhijack', ip_address)
            if detected_vlan:
                manage_switch_acl('unblock', ip_address, detected_vlan)
            lease = get_active_iplease(mac_address)
            if lease:
                lease.dns_hijacked = False
                db.session.commit()
            set_internet_accessible(device, True, commit=True)
        else:
            set_internet_accessible(device, None, commit=True)

        clear_unregistered_lease(mac_address)

        if reassignment:
            RegistrationRequest.query.filter(
                RegistrationRequest.mac_address == mac_address,
                RegistrationRequest.status.in_(['pending', 'pending_password']),
            ).update(
                {'status': 'superseded', 'processed_at': datetime.utcnow(),
                 'processed_by': 'superseded-by-auto-reassignment'},
                synchronize_session=False,
            )
        else:
            RegistrationRequest.query.filter(
                RegistrationRequest.mac_address == mac_address,
                RegistrationRequest.status.in_(['pending', 'pending_password']),
            ).update(
                {'status': 'approved', 'processed_at': datetime.utcnow(),
                 'processed_by': 'auto-approved'},
                synchronize_session=False,
            )
        db.session.commit()

        unregister_url = build_unregister_url(device.unregister_token)
        if bool(device.ownership_validated) == decision.needs_confirmation:
            logger.warning(
                "Registration outcome drift for %s: decision.needs_confirmation=%s "
                "but device.ownership_validated=%s",
                mac_address, decision.needs_confirmation, device.ownership_validated,
            )
        if not device.ownership_validated:
            confirm_url, reject_url, confirm_timeout_sec = set_wifi_confirmation(device)
        else:
            confirm_url = reject_url = confirm_timeout_sec = None

        ssid_display = ssid or 'Wired Network'
        send_wifi_registration_confirmation(
            user.email, user.first_name or first_name or 'there',
            ssid_display, mac_address, unregister_url,
            confirm_url=confirm_url, reject_url=reject_url,
            confirm_timeout_sec=confirm_timeout_sec,
            registration_details={
                'email':        user.email,
                'first_name':   user.first_name or first_name,
                'last_name':    user.last_name or last_name,
                'phone_number': user.phone_number or phone_number,
                'device_type':  device_type,
                'ip_address':   ip_address,
                'ssid':         ssid_display,
            },
        )

        central_client.queue_device_registered(device, user)
        if reassignment:
            session.pop('portal_reassignment', None)

        if is_ajax:
            _needs_confirm = not bool(device.ownership_validated)
            _resp = {
                'status': 'registered',
                'message': 'Device registered successfully.',
                'current_vlan':   detected_vlan,
                'current_ssid':   ssid,
                'expected_vlan':  selected_vlan,
                'expected_ssid':  get_ssid_for_vlan(selected_vlan),
                'network_mismatch': network_mismatch,
                'needs_ownership_confirmation': _needs_confirm,
            }
            if _needs_confirm:
                _resp.update(wifi_confirm_timeout_payload())
            return jsonify(_resp)
        return redirect(url_for('portal.registered_success'))

    # GET — show registration form. If a Microsoft device-code sign-in is
    # still pending in this session, restore the prompt and resume polling —
    # phones' captive browsers replace this page with Microsoft's sign-in page.
    resume_mfa = None
    _require_mfa = os.getenv('DOMAIN_AUTH_REQUIRE_MFA', 'false').strip().lower() in {
        '1', 'true', 'yes', 'on',
    }
    if request.method == 'GET' and _require_mfa:
        try:
            from domain_auth import has_pending_device_login
            _handle = (session.get('domain_mfa_handle') or '').strip()
            _ui = session.get('domain_mfa_ui')
            if _handle and _ui and has_pending_device_login(_handle):
                resume_mfa = _ui
                _stash = session.get('domain_mfa_form') or {}
                prefill = {**prefill, **{k: v for k, v in _stash.items() if v}}
                if _ui.get('email'):
                    prefill['email'] = _ui['email']
        except Exception:
            resume_mfa = None
    return render_template(
        'register.html',
        prefill=prefill,
        resume_mfa=resume_mfa,
        domain_auth_require_mfa=_require_mfa,
        detected_mac=mac_address,
        detected_ip=ip_address,
        wired_vlan_required=is_wired_unregistered,
        wired_vlan_options=wired_vlan_options,
        reassign_mode=bool(reassignment),
        detected_ssid=ssid,
    )






# ---------------------------------------------------------------------------
# Registration outcome preview ("What happens next?" box)
# ---------------------------------------------------------------------------

def _preview_response(code, items=None):
    resp = jsonify({'outcome': code, 'items': items or []})
    resp.headers['Cache-Control'] = 'no-store'
    return resp


@portal_bp.route('/register/preview-outcome', methods=['POST'])
# CSRF-protected like every other POST (the form's csrf_token is sent). Read-only:
# it never writes to the database, sends email or contacts a switch/Kea.
# override_defaults keeps typing-driven previews out of the shared hourly bucket.
@limiter.limit("30 per minute", override_defaults=True)
def preview_registration_outcome():
    """
    Describe what /register will do for the entered email on this device's network.

    Input: email, wired_vlan_id (wired only). Everything else (MAC, network,
    reassignment, existing device) is resolved server-side exactly as register()
    does it. Output: {outcome, items}; only the outcome and its text are returned.
    The user list is never sent to the browser. Anything that cannot be described
    precisely (blocked user, no network, bad input) returns outcome "unknown" and
    no items, which the page renders as its generic text.
    """
    mac_address = get_client_mac()
    ip_address = get_client_ip()
    email = (request.form.get('email') or '').strip().lower()
    if not mac_address or '@' not in email or not email_domain(email):
        return _preview_response('unknown')

    connection_type, detected_vlan, ssid = detect_connection_type(ip_address)
    is_wired_unregistered = (
        connection_type == 'wired' and detected_vlan == get_wired_unregistered_vlan_id()
    )
    reassignment = _reassignment_intent(mac_address, detected_vlan)

    user = User.query.filter_by(email=email).first()
    device = Device.query.filter_by(mac_address=mac_address).first()
    ownership = get_active_ownership(mac_address) if device else None

    if reassignment:
        owner = User.query.get(ownership.user_id) if ownership and ownership.user_id else None
        if not owner or email != (owner.email or '').lower():
            return _preview_response('unknown')

    if is_wired_unregistered:
        selected_vlan = _wired_vlan_from_request(mac_address)
        if not selected_vlan or selected_vlan not in get_wired_assignable_vlan_ids():
            return _preview_response('unknown')
    else:
        selected_vlan = detected_vlan

    # A user who does not exist yet is evaluated with domain policy only; the
    # transient stub is never added to the session.
    subject = user or User(email=email)
    effective_allowed, _ = get_effective_vlans_for_user(subject, load_domain_policy_map())
    # Mirrors register(): ownership validation carries over only for the same owner.
    validated = bool(
        device and device.ownership_validated and ownership and user
        and ownership.user_id == user.id
    )
    decision = decide_registration_outcome(
        selected_vlan=selected_vlan,
        effective_allowed=effective_allowed,
        vlan_requires_password=bool(selected_vlan and vlan_requires_password(selected_vlan)),
        ownership_validated=validated,
        reassignment=bool(reassignment),
        user_blocked=bool(user and user.blocked),
        require_approval_every_device=bool(user and user.require_approval_every_device),
        password_approval_mode=user.network_password_approval_mode if user else None,
    )
    if decision.code not in {AUTO_CONFIRM, AUTO_TRUSTED, PASSWORD_AUTO,
                             ADMIN_APPROVAL, PASSWORD_ADMIN}:
        # blocked / no network: do not reveal account state, show generic text
        return _preview_response('unknown')

    from domain_auth import get_provider_for_email
    provider = get_provider_for_email(email)
    network = ssid if connection_type == 'wifi' and ssid else label_for_vlan(selected_vlan, get_vlan_map())
    items = registration_outcome_items(
        decision.code,
        network=network,
        timeout_text=wifi_confirm_timeout_text(),
        email_domain=provider['domain'] if provider else None,
        domain_password=bool(provider),
    )
    return _preview_response(decision.code, items)


@portal_bp.route('/status')
def status():
    mac_address = get_client_mac()
    if not mac_address:
        return render_template('status.html', device=None)
    device = Device.query.filter_by(mac_address=mac_address).first()
    device = normalize_device_status(device)
    access_label = None
    if device:
        vlan_map = get_vlan_map()
        access_label = label_for_vlan(device.current_vlan, vlan_map) or 'Guest'
    return render_template('status.html', device=device, access_label=access_label)


@portal_bp.route('/pending-approval')
def pending_approval():
    mac_address = get_client_mac()
    ip_address = get_client_ip()
    prefill = _build_prefill_from_request()
    if mac_address:
        reg_request = RegistrationRequest.query.filter_by(
            mac_address=mac_address, status='pending'
        ).order_by(RegistrationRequest.submitted_at.desc()).first()
        if reg_request:
            prefill = {
                'email':        reg_request.email or '',
                'first_name':   reg_request.first_name or '',
                'last_name':    reg_request.last_name or '',
                'phone_number': reg_request.phone_number or '',
                'device_type':  reg_request.device_type or '',
            }
    wants_ajax = (
        request.headers.get('X-Requested-With') == 'XMLHttpRequest'
        or request.args.get('ajax') == '1'
    )
    if wants_ajax:
        html = render_template(
            'partials/pending_approval_content.html',
            prefill=prefill, mac_address=mac_address, ip_address=ip_address,
        )
        return jsonify({
            'header': 'Request Submitted',
            'subheader': 'Please wait for an administrator to approve your request.',
            'html': html,
        })
    return render_template(
        'pending_approval.html',
        prefill=prefill, mac_address=mac_address, ip_address=ip_address,
    )


@portal_bp.route('/request-rejected')
def request_rejected():
    mac_address = get_client_mac()
    ip_address = get_client_ip()
    reason = request.args.get('reason', '').strip()
    prefill = _build_prefill_from_request()
    return render_template(
        'request_rejected.html',
        reason=reason, prefill=prefill,
        mac_address=mac_address, ip_address=ip_address,
    )


@portal_bp.route('/wrong-vlan')
def wrong_vlan_page():
    # Keep the explicit reassignment flow on the canonical portal host so the
    # signed session cookie set by the POST action is sent to /register.
    if portal_host_mismatch():
        return redirect(build_portal_url(url_for('portal.wrong_vlan_page')))

    mac_address = get_client_mac()
    device = Device.query.filter_by(mac_address=mac_address).first() if mac_address else None

    assigned_vlan = (
        (device.assigned_vlan if device else None)
        or request.args.get('assigned_vlan')
        or None
    )

    assigned_ssid = request.args.get('assigned_ssid')
    if not assigned_ssid and assigned_vlan:
        try:
            assigned_ssid = get_ssid_for_vlan(int(assigned_vlan))
        except (TypeError, ValueError):
            assigned_ssid = None

    connection_type, detected_vlan, _ = detect_connection_type(get_client_ip())
    detected_ssid = get_ssid_for_vlan(detected_vlan) if detected_vlan else None

    # Offer "request access here instead" only for a real, owned, registered
    # device on a selectable VLAN that is not already the subject of a request.
    pending_change = None
    can_request_change = False
    if device and detected_vlan and device.assigned_vlan and detected_vlan != device.assigned_vlan:
        pending_change = _pending_request_for_vlan(device.mac_address, detected_vlan)
        can_request_change = (
            connection_type == 'wifi'
            and pending_change is None
            and get_active_ownership(device.mac_address) is not None
            and detected_vlan in get_vlan_map().values()
            and detected_vlan != get_wired_unregistered_vlan_id()
        )

    return render_template(
        'wrong_vlan.html',
        mac_address=mac_address,
        assigned_vlan=assigned_vlan,
        assigned_ssid=assigned_ssid,
        detected_vlan=detected_vlan,
        detected_ssid=detected_ssid,
        can_request_change=can_request_change,
        pending_change=pending_change,
    )


@portal_bp.route('/wrong-vlan/request-change', methods=['POST'])
@limiter.limit("5 per minute")
def wrong_vlan_request_change():
    """Start registration on this SSID, or resend an existing request's email.

    A new reassignment is kept in the signed session and the destination VLAN
    is rechecked by /register. An existing pending request is not duplicated;
    this explicit action only retries its administrator notification.
    """
    if portal_host_mismatch():
        return redirect(build_portal_url(url_for('portal.wrong_vlan_page')))

    mac_address = get_client_mac()
    device = Device.query.filter_by(mac_address=mac_address).first() if mac_address else None
    ownership = get_active_ownership(mac_address) if device else None
    user = User.query.get(ownership.user_id) if ownership else None
    if (not device or not device.assigned_vlan or not ownership or not user
            or user.blocked or device.internet_blocked):
        flash('This device cannot change networks through this page.', 'error')
        return redirect(url_for('portal.wrong_vlan_page'))

    connection_type, detected_vlan, _ = detect_connection_type(get_client_ip())
    if (connection_type != 'wifi' or not detected_vlan
            or detected_vlan == device.assigned_vlan
            or detected_vlan not in get_vlan_map().values()
            or detected_vlan == get_wired_unregistered_vlan_id()):
        flash('Please connect to the WiFi network you want to register on.', 'error')
        return redirect(url_for('portal.wrong_vlan_page'))

    pending_target_request = _pending_request_for_vlan(mac_address, detected_vlan)
    if pending_target_request:
        # A previous attempt may have saved the approval request but failed to
        # queue its email. Let the user explicitly resend the notification
        # without creating duplicate pending rows or changing VLAN assignment.
        portal_url = os.getenv('PORTAL_URL')
        if portal_url:
            parsed = urlparse(portal_url)
            approval_url = (
                f"{parsed.scheme}://{parsed.netloc}"
                f"{url_for('admin.approvals.approve_request', token=pending_target_request.approval_token)}"
            )
        else:
            approval_url = url_for(
                'admin.approvals.approve_request',
                token=pending_target_request.approval_token, _external=True,
            )
        try:
            queued = send_admin_notification(
                pending_target_request, approval_url, detected_vlan,
                get_ssid_for_vlan(detected_vlan) or 'WiFi Network',
            )
        except Exception:
            logger.exception(
                "Unable to resend admin notification for pending request %s",
                getattr(pending_target_request, 'id', 'unknown'),
            )
            queued = 0
        if queued:
            logger.info(
                "Re-sent %s admin notification(s) for existing registration request %s",
                queued, getattr(pending_target_request, 'id', 'unknown'),
            )
            flash('The administrator notification has been queued again. Your existing request remains pending.', 'success')
        else:
            logger.error(
                "Could not queue admin notification for existing request %s; check Graph sender and admin recipients",
                getattr(pending_target_request, 'id', 'unknown'),
            )
            flash('Your request is still pending, but the administrator email could not be queued. Please contact the network administrator.', 'warning')
        return redirect(url_for('portal.wrong_vlan_page'))

    session['portal_reassignment'] = {
        'mac': mac_address, 'vlan': int(detected_vlan),
        'expires': time.time() + 600,
    }
    return redirect(url_for('portal.register'))


@portal_bp.route('/registered')
def registered_success():
    mac_address = get_client_mac()
    ip_address = get_client_ip()
    device = None
    if mac_address:
        device = Device.query.filter_by(mac_address=mac_address).first()
        device = normalize_device_status(device)
    if device and device.registration_status == 'registered':
        return render_template(
            'registered.html',
            device=device, ip_address=ip_address, mac_address=mac_address,
        )
    reg_request = None
    if mac_address:
        reg_request = (
            RegistrationRequest.query.filter_by(mac_address=mac_address)
            .order_by(RegistrationRequest.submitted_at.desc()).first()
        )
    if reg_request:
        if reg_request.status == 'pending':
            return redirect(url_for(
                'portal.pending_approval',
                email=reg_request.email,
                first_name=reg_request.first_name,
                last_name=reg_request.last_name,
                phone_number=reg_request.phone_number or '',
                device_type=reg_request.device_type or '',
            ))
        if reg_request.status == 'rejected':
            return redirect(url_for('portal.request_rejected', reason=reg_request.notes or ''))
    return redirect(url_for('portal.register'))


# ---------------------------------------------------------------------------
# Unregister / confirm / reject device (spec 8)
# ---------------------------------------------------------------------------

@portal_bp.route('/unregister/<token>', methods=['GET', 'POST'])
def unregister(token):
    if not token:
        flash('Invalid unregister link', 'error')
        return redirect(url_for('portal.index'))

    device = Device.query.filter_by(unregister_token=token).first()
    if not device:
        return render_template('unregister_confirmation.html', success=False)

    if request.method == 'GET':
        return render_template('unregister_confirmation.html', confirm=True, token=token)

    if request.form.get('js') != '1':
        return render_template('unregister_confirmation.html', confirm=True, token=token)

    mac_address     = device.mac_address
    connection_type = device.connection_type
    vlan_id         = device.current_vlan
    user            = device.user

    # === Get current active IP (best effort) ===
    lease = get_active_iplease(mac_address)
    current_ip = lease.ip_address if lease else device.ip_address

    if not current_ip:
        kea = _get_kea()
        if kea:
            try:
                current_ip = kea.get_lease_ip_for_mac(mac_address)
            except Exception:
                pass

    will_block  = bool(current_ip and not is_blocked_pool_ip(current_ip))
    will_hijack = bool(current_ip and _should_hijack_vlan(vlan_id))

    # Apply ACL block + DNS hijack
    if will_block:
        if vlan_id:
            manage_switch_acl('block', current_ip, vlan_id)
        if will_hijack:
            manage_dns_hijack('hijack', current_ip)

        if lease:
            lease.dns_hijacked = True
            db.session.add(lease)

    # === Kea cleanup ===
    kea = _get_kea()

    if kea:
        try:
            # 1. Unregister the MAC (affects lease assignment)
            if vlan_id:
                kea.unregister_mac(mac=mac_address, vlan=vlan_id)
            
        except Exception as exc:
            logger.warning("Kea cleanup failed during unregistration of %s: %s",
                           mac_address, exc)

    if connection_type == 'wired':
        import os
        # Read directly from docker-compose.yml (WIRED_VLAN=250)
        unregistered_vlan = int(os.getenv('WIRED_VLAN', 250))
        send_coa_change(mac_address, unregistered_vlan)

    # === Portal-side cleanup ===
    close_ownership(mac_address, commit=False)

    device.device_name               = None
    device.assigned_vlan             = None
    device.internet_accessible       = None
    device.internet_blocked          = None
    device.ownership_validated       = None
    device.unregister_token          = None
    device.profile_snapshot          = None
    device.confirmation_token        = None
    device.confirmation_confirmed_at = None
    device.confirmation_deadline     = None
    device.stale                     = True

    sync_registration_status(device)
    central_client.queue_device_unregistered(mac_address)
    db.session.commit()

    logger.info(
        "Unregister: mac=%s ip=%s vlan=%s → block=%s hijack=%s (reservation deleted)",
        mac_address, current_ip, vlan_id, will_block, will_hijack
    )

    return render_template('unregister_confirmation.html', success=True)


@portal_bp.route('/confirm/<token>')
def confirm_device(token):
    if not token:
        flash('Invalid confirmation link', 'error')
        return redirect(url_for('portal.index'))
    device = Device.query.filter_by(confirmation_token=token).first()
    if not device:
        flash('Invalid or expired confirmation link', 'error')
        return redirect(url_for('portal.index'))
    if device.registration_status not in ('registered', 'blocked') or not get_active_ownership(device.mac_address):
        flash('This device is unregistered.', 'error')
        return render_template('status.html', device=device, unregistered=True)
    device.confirmation_confirmed_at = datetime.utcnow()
    device.confirmation_deadline     = None
    device.ownership_validated       = True
    db.session.commit()
    if device.registration_status == 'blocked':
        apply_device_unblock(device, flash_messages=False)
    flash('Device confirmed. Access restored.', 'success')
    return render_template('status.html', device=device)


@portal_bp.route('/reject/<token>')
def reject_device(token):
    if not token:
        flash('Invalid rejection link', 'error')
        return redirect(url_for('portal.index'))
    device = Device.query.filter_by(confirmation_token=token).first()
    if not device:
        flash('Invalid or expired link', 'error')
        return redirect(url_for('portal.index'))
    if device.registration_status not in ('registered', 'blocked') or not get_active_ownership(device.mac_address):
        flash('This device is already unregistered.', 'info')
        return render_template('status.html', device=device, unregistered=True)
    unregister_device(device)
    logger.info("Device %s unregistered via reject link", device.mac_address)
    flash('Device access has been revoked.', 'success')
    return render_template('status.html', device=device)


# ---------------------------------------------------------------------------
# User login and home page (spec 4a, 5)
# ---------------------------------------------------------------------------

@portal_bp.route('/login', methods=['GET', 'POST'])
@limiter.limit("5 per minute")
def user_login():
    if not client_is_on_site():
        session.pop('portal_user_id', None)
        session.pop('portal_auth', None)
        if request.method == 'POST':
            flash('Sign-in is only available on the Blackfriars network.', 'error')
        return render_template('user_login.html', off_site=True)

    if request.method == 'POST':
        email    = (request.form.get('email')    or '').strip().lower()
        password = (request.form.get('password') or '').strip()
        user = User.query.filter_by(email=email).first()
        if user and user.check_network_password(password):
            session['portal_user_id'] = user.id
            session['portal_auth'] = 'local_password'
            return redirect(url_for('portal.user_home'))
        flash('Invalid email or password.', 'error')
        return render_template('user_login.html', prefill_email=email)

    user, _device = current_user_from_device()
    if user:
        session['portal_user_id'] = user.id
        session.pop('portal_auth', None)
        return redirect(url_for('portal.user_home'))
    mac_address = get_client_mac()
    _dev = Device.query.filter_by(mac_address=mac_address).first() if mac_address else None
    return render_template(
        'user_login.html',
        ownership_unconfirmed=bool(
            _dev and _dev.registration_status == 'registered'
            and not _dev.ownership_validated and get_active_ownership(mac_address)
        ),
    )

@portal_bp.route('/logout')
def logout():
    session.pop('portal_user_id', None)
    session.pop('portal_auth', None)
    flash('You have been logged out.', 'info')
    return redirect(url_for('portal.index'))

@portal_bp.route('/user_home', methods=['GET', 'POST'])
def user_home():
    if not client_is_on_site():
        session.pop('portal_user_id', None)
        session.pop('portal_auth', None)
        flash('Device management is only available on the Blackfriars network.', 'error')
        return redirect(url_for('portal.user_login'))
    user = _portal_session_user()
    if not user:
        return redirect(url_for('portal.user_login'))

    vlan_map = get_vlan_map()
    domain_policy_map = load_domain_policy_map()

    owned_ownerships = DeviceOwnership.query.filter_by(
        user_id=user.id, end_datetime=None
    ).all()
    owned_macs = [o.mac_address for o in owned_ownerships]
    owned_devices = (
        Device.query.filter(Device.mac_address.in_(owned_macs)).all()
        if owned_macs else []
    )

    owned_device_rows = []
    for dev in owned_devices:
        lease = get_active_iplease(dev.mac_address)
        owned_device_rows.append({
            'device':       dev,
            'ip_address':   lease.ip_address if lease else dev.ip_address,
            'lease_expiry': lease.lease_expiry if lease else None,
            'vlan_label':   label_for_vlan(dev.assigned_vlan or dev.current_vlan, vlan_map),
        })

    effective_allowed, effective_adoptable = get_effective_vlans_for_user(user, domain_policy_map)
    try:
        wired_unregistered_vlan = get_wired_unregistered_vlan_id()
        wired_unregistered_vlan = int(wired_unregistered_vlan) if wired_unregistered_vlan is not None else None
    except (TypeError, ValueError):
        wired_unregistered_vlan = get_wired_unregistered_vlan_id()
    # Include the wired unregistered VLAN. Devices waiting there (e.g.
    # 10.x.250.y on VLAN 250) are the ones a user adopts *onto* an
    # allowed VLAN such as 99. Excluding 250 hid every wired candidate
    # from the user home page.
    all_interaction_vlan_ids = set(effective_allowed | effective_adoptable)
    if wired_unregistered_vlan:
        try:
            wired_targets = set(get_wired_assignable_vlan_ids() or [])
        except Exception:
            wired_targets = set()
        if (
            wired_unregistered_vlan in all_interaction_vlan_ids
            or (wired_targets & all_interaction_vlan_ids)
        ):
            all_interaction_vlan_ids.add(wired_unregistered_vlan)
    adoptable_leases = (
        load_adoptable_leases(all_interaction_vlan_ids)
        if all_interaction_vlan_ids else []
    )

    unregistered_rows = []
    for entry in adoptable_leases:
        mac = entry.get('mac_address')
        if not mac:
            continue
        if get_active_ownership(mac):
            continue
        try:
            vlan_id = int(entry.get('vlan_id'))
        except (TypeError, ValueError):
            vlan_id = entry.get('vlan_id')
        # A device on the wired unregistered VLAN can be adopted directly
        # when the user may adopt onto at least one wired-assignable VLAN.
        can_adopt_direct = vlan_id in effective_adoptable
        if (
            not can_adopt_direct
            and wired_unregistered_vlan
            and vlan_id == wired_unregistered_vlan
        ):
            try:
                wired_targets = set(get_wired_assignable_vlan_ids() or [])
            except Exception:
                wired_targets = set()
            can_adopt_direct = bool(wired_targets & effective_adoptable)
        unregistered_rows.append({
            'mac_address':    mac,
            'show_mac':       can_adopt_direct or vlan_id in effective_adoptable,
            'ip_address':     entry.get('ip_address'),
            'vlan_id':        vlan_id,
            'vlan_label':     label_for_vlan(vlan_id, vlan_map),
            'first_seen':     entry.get('first_seen'),
            'last_seen':      entry.get('last_seen'),
            'needs_approval': not can_adopt_direct,
        })

    # Most recently first-seen devices first
    unregistered_rows.sort(
        key=lambda r: r['first_seen'] or datetime.min,
        reverse=True,
    )

    if request.method == 'POST':
        action = request.form.get('action', '')

        if action == 'update_profile':
            user.first_name   = (request.form.get('first_name')   or '').strip() or user.first_name
            user.last_name    = (request.form.get('last_name')    or '').strip() or user.last_name
            user.phone_number = (request.form.get('phone_number') or '').strip() or user.phone_number
            db.session.commit()
            central_client.queue_user_updated(user)
            flash('Profile updated.', 'success')

        elif action == 'change_password':
            if session.get('portal_auth') != 'local_password' or not user.has_network_password:
                flash('Password changes are only available after signing in with your network password.', 'error')
                return redirect(url_for('portal.user_home'))
            current_pw = (request.form.get('current_password') or '').strip()
            new_pw     = (request.form.get('new_password')     or '').strip()
            if not user.check_network_password(current_pw):
                flash('Current password is incorrect.', 'error')
            elif len(new_pw) < 8:
                flash('New password must be at least 8 characters.', 'error')
            else:
                user.set_network_password(new_pw)
                db.session.commit()
                central_client.queue_user_updated(user)
                flash('Password changed.', 'success')

        elif action == 'abandon':
            mac_to_abandon = (request.form.get('mac_address') or '').strip().lower()
            if mac_to_abandon in owned_macs:
                dev_to_abandon = Device.query.filter_by(mac_address=mac_to_abandon).first()
                if dev_to_abandon:
                    lease = get_active_iplease(mac_to_abandon)
                    if lease and not lease.from_blocked_pool:
                        if _should_hijack_vlan(dev_to_abandon.current_vlan):
                            manage_dns_hijack('hijack', lease.ip_address)
                            lease.dns_hijacked = True
                        if dev_to_abandon.current_vlan:
                            manage_switch_acl('block', lease.ip_address, dev_to_abandon.current_vlan)
                    abandon_vlan = dev_to_abandon.current_vlan
                    dev_to_abandon.assigned_vlan      = None
                    dev_to_abandon.current_vlan       = None
                    dev_to_abandon.ownership_validated = None
                    dev_to_abandon.device_name        = None
                    dev_to_abandon.first_seen         = datetime.utcnow()
                    dev_to_abandon.stale              = True
                    dev_to_abandon.unregister_token   = None
                    set_internet_accessible(dev_to_abandon, None, commit=False)
                    set_internet_blocked(dev_to_abandon, None, commit=False)
                    central_client.queue_device_unregistered(mac_to_abandon)
                    db.session.commit()
                close_ownership(mac_to_abandon, commit=True)
                kea = _get_kea()
                if kea and dev_to_abandon:
                    if abandon_vlan:
                        kea.unregister_mac(mac_to_abandon, abandon_vlan)
                    else:
                        from core.vlan_utils import parse_valid_vlan_ids
                        for vid in parse_valid_vlan_ids():
                            kea.unregister_mac(mac_to_abandon, vid)
                flash(f'Device {mac_to_abandon} abandoned.', 'success')

        elif action == 'adopt_request':
            mac_to_adopt = (request.form.get('mac_address') or '').strip().lower()
            vlan_raw     = (request.form.get('vlan_id')     or '').strip()
            try:
                adopt_vlan_id = int(vlan_raw)
            except ValueError:
                flash('Invalid VLAN for adoption request.', 'error')
                return redirect(url_for('portal.user_home'))
            _eff_allowed, _eff_adoptable = get_effective_vlans_for_user(
                user, domain_policy_map
            )
            on_unreg = (
                wired_unregistered_vlan
                and adopt_vlan_id == wired_unregistered_vlan
            )
            if adopt_vlan_id not in _eff_allowed and not on_unreg:
                flash('You do not have permission to request adoption for that network.', 'error')
                return redirect(url_for('portal.user_home'))
            if adopt_vlan_id in _eff_adoptable or on_unreg:
                flash('Use the form on this page to register the device.', 'info')
                return redirect(url_for('portal.user_home'))
            _adopt_lease = UnregisteredLease.query.filter_by(mac_address=mac_to_adopt).first()
            _adopt_ip = _adopt_lease.ip_address if _adopt_lease else None
            pending = RegistrationRequest(
                mac_address=mac_to_adopt, ip_address=_adopt_ip,
                email=user.email, first_name=user.first_name or '',
                last_name=user.last_name or '', phone_number=user.phone_number or '',
                device_type='adopted-device', status='pending',
                requested_vlan=adopt_vlan_id,
                approval_token=secrets.token_urlsafe(32),
            )
            db.session.add(pending)
            db.session.commit()
            _portal_url = os.getenv('PORTAL_URL')
            if _portal_url:
                parsed = urlparse(_portal_url)
                _approval_url = (
                    f"{parsed.scheme}://{parsed.netloc}"
                    f"{url_for('admin.approvals.approve_request', token=pending.approval_token)}"
                )
            else:
                _approval_url = url_for(
                    'admin.approvals.approve_request',
                    token=pending.approval_token, _external=True,
                )
            send_admin_notification(
                pending, _approval_url, adopt_vlan_id, get_ssid_for_vlan(adopt_vlan_id)
            )
            flash('Your adoption request has been sent to the administrator for approval.', 'info')

        elif action == 'adopt_device':
            return adopt_device()

        return redirect(url_for('portal.user_home'))

    destination_vlans = set(effective_adoptable or []) | set(effective_allowed or [])
    try:
        destination_vlans |= set(get_wired_assignable_vlan_ids() or [])
    except Exception:
        pass
    if wired_unregistered_vlan is not None:
        destination_vlans.discard(wired_unregistered_vlan)
    destination_vlans &= (set(effective_adoptable or []) | set(effective_allowed or []))
    if wired_unregistered_vlan is not None:
        destination_vlans.discard(wired_unregistered_vlan)
    target_vlan_ids = sorted(destination_vlans)
    target_vlan_options = [
        {'vlan_id': v, 'label': label_for_vlan(v, vlan_map)}
        for v in target_vlan_ids
    ]
    for row in unregistered_rows:
        row['target_vlan_options'] = target_vlan_options
        row['requires_target_vlan'] = True

    return render_template(
        'user_home.html',
        user=user,
        owned_devices=owned_device_rows,
        unregistered_devices=unregistered_rows,
        target_vlan_options=target_vlan_options,
        wired_unregistered_vlan=wired_unregistered_vlan,
        can_change_local_password=(
            session.get('portal_auth') == 'local_password' and user.has_network_password
        ),
    )


# ---------------------------------------------------------------------------
# Network password management
# ---------------------------------------------------------------------------

@portal_bp.route('/set-network-password/<token>', methods=['GET', 'POST'])
@limiter.limit("3 per minute")
def set_network_password(token):
    user = User.query.filter_by(network_password_set_token=token).first()
    if not user:
        return render_template('set_network_password.html', error='invalid')
    if (
        not user.network_password_set_token_expires
        or datetime.utcnow() > user.network_password_set_token_expires
    ):
        return render_template('set_network_password.html', error='expired')
    if request.method == 'POST':
        password = (request.form.get('password') or '').strip()
        confirm  = (request.form.get('confirm_password') or '').strip()
        if not password or len(password) < 8:
            return render_template(
                'set_network_password.html', token=token, user=user,
                form_error='Password must be at least 8 characters.',
            )
        if password != confirm:
            return render_template(
                'set_network_password.html', token=token, user=user,
                form_error='Passwords do not match.',
            )
        user.set_network_password(password)
        user.network_password_set_token         = None
        user.network_password_set_token_expires = None
        user.network_password_approval_mode     = None
        db.session.commit()
        central_client.queue_user_updated(user)
        return render_template('set_network_password.html', success=True, user=user)
    return render_template('set_network_password.html', token=token, user=user)


@portal_bp.route('/forgot-network-password', methods=['POST'])
@limiter.limit("3 per minute")
def forgot_network_password():
    email    = (request.form.get('email') or '').strip().lower()
    is_ajax  = request.headers.get('X-Requested-With') == 'XMLHttpRequest'
    success_response = {
        'status':  'ok',
        'message': 'If that email address has a network account, a reset link has been sent.',
    }
    if not email:
        if is_ajax:
            return jsonify({'status': 'error', 'message': 'Please enter your email address.'})
        flash('Please enter your email address.', 'error')
        return redirect(url_for('portal.register'))

    user = User.query.filter_by(email=email).first()
    if user:
        user.network_password_set_token = secrets.token_urlsafe(32)
        user.network_password_set_token_expires = datetime.utcnow() + timedelta(hours=24)
        db.session.commit()
        set_password_url = build_set_password_url(user.network_password_set_token)
        try:
            if user.has_network_password:
                send_network_password_reset_email(
                    user.email, user.first_name or 'there', set_password_url
                )
            else:
                send_network_password_set_email(
                    user.email, user.first_name or 'there', set_password_url,
                    network_name='Portal',
                )
        except Exception as exc:
            logger.warning('forgot-network-password email failed for %s: %s', email, exc)

        mac_address = get_client_mac()
        ip_address  = get_client_ip()
        if mac_address and ip_address:
            existing_req = RegistrationRequest.query.filter_by(
                mac_address=mac_address, status='pending_password'
            ).first()
            if not existing_req:
                _, detected_vlan, _ = detect_connection_type(ip_address)
                pwd_req = RegistrationRequest(
                    mac_address=mac_address, ip_address=ip_address,
                    email=user.email, first_name=user.first_name or '',
                    last_name=user.last_name or '', phone_number=user.phone_number or '',
                    device_type='unknown', requested_vlan=detected_vlan,
                    status='pending_password', approval_token=secrets.token_urlsafe(32),
                )
                db.session.add(pwd_req)
                db.session.commit()

    if is_ajax:
        return jsonify(success_response)
    flash(success_response['message'], 'info')
    return redirect(url_for('portal.register'))


# ---------------------------------------------------------------------------
# Device adoption (spec 5b)
# ---------------------------------------------------------------------------

@portal_bp.route('/adopt')
def adopt_devices():
    if not client_is_on_site():
        flash('Device management is only available on the Blackfriars network.', 'error')
        return redirect(url_for('portal.user_home') if session.get('portal_user_id') else url_for('portal.user_login'))
    user = _portal_session_user()
    device = None
    try:
        _session_user, device = current_user_from_device()
        if not user:
            user = _session_user
    except Exception:
        device = None
    if not user:
        return render_template(
            'adopt_devices.html', user=None, devices=[], registered_devices=[],
            target_vlan_options=[], wired_unregistered_vlan=get_wired_unregistered_vlan_id(),
            error='registered_device',
        )
    if user.require_approval_every_device:
        return render_template(
            'adopt_devices.html', user=user, devices=[], registered_devices=[],
            target_vlan_options=[], wired_unregistered_vlan=get_wired_unregistered_vlan_id(),
            error='approval_required',
        )

    vlan_map = get_vlan_map()
    wired_unregistered_vlan = get_wired_unregistered_vlan_id()
    _, effective_adoptable = get_effective_vlans_for_user(user)
    allowed_vlans = set(effective_adoptable)
    if wired_unregistered_vlan:
        try:
            wired_targets = set(get_wired_assignable_vlan_ids() or [])
        except Exception:
            wired_targets = set()
        if wired_targets & allowed_vlans:
            allowed_vlans.add(wired_unregistered_vlan)
    target_vlan_ids = [v for v in allowed_vlans if v != wired_unregistered_vlan]
    target_vlan_options = [
        {'vlan_id': v, 'label': label_for_vlan(v, vlan_map)}
        for v in sorted(target_vlan_ids)
    ]
    if not allowed_vlans:
        return render_template(
            'adopt_devices.html', user=user, devices=[], registered_devices=[],
            target_vlan_options=[], wired_unregistered_vlan=wired_unregistered_vlan,
            error='no_permissions',
        )

    candidates = load_adoptable_leases(allowed_vlans)
    focus_mac = (request.args.get('mac') or '').strip().lower()

    owned_macs = [
        o.mac_address for o in
        DeviceOwnership.query.filter_by(user_id=user.id, end_datetime=None).all()
    ]
    registered_devices = (
        Device.query.filter(
            Device.mac_address.in_(owned_macs),
            Device.registration_status == 'registered',
        ).order_by(Device.device_name.asc(), Device.mac_address.asc()).all()
        if owned_macs else []
    )

    registered_device_rows = [{
        'device_name':    d.device_name,
        'mac_address':    d.mac_address,
        'ip_address':     d.ip_address,
        'vlan_id':        d.current_vlan,
        'vlan_label':     label_for_vlan(d.current_vlan, vlan_map),
        'connection_type': d.connection_type,
        'device_id':      d.id,
    } for d in registered_devices]

    if not candidates:
        # device is None for a password sign-in from a device that is not the user's own
        current_ssid = (
            (device.ssid or get_ssid_for_vlan(device.current_vlan)) if device else None
        ) or 'current network'
        adoptable_ssids = [get_ssid_for_vlan(v) or f"VLAN {v}" for v in allowed_vlans]
        return render_template(
            'adopt_devices.html', user=user, devices=[],
            registered_devices=registered_device_rows,
            target_vlan_options=target_vlan_options,
            wired_unregistered_vlan=wired_unregistered_vlan,
            error='no_devices', current_ssid=current_ssid,
            adoptable_ssids=', '.join(adoptable_ssids) if adoptable_ssids else 'your adoptable networks',
        )

    def _format_age_delta(delta):
        if not delta:
            return ''
        total_seconds = int(delta.total_seconds())
        if total_seconds < 0:
            total_seconds = 0
        days  = total_seconds // 86400
        hours = (total_seconds % 86400) // 3600
        return f"{days}d {hours}h" if days else f"{hours}h"

    adoptable_devices = []
    for entry in candidates:
        existing = Device.query.filter_by(
            mac_address=entry['mac_address'], registration_status='registered'
        ).first()
        if existing:
            continue
        first_seen = entry['first_seen']
        age = _format_age_delta(datetime.utcnow() - first_seen) if first_seen else ''
        if entry.get('ip_address') and entry.get('vlan_id'):
            manage_switch_acl('block', entry['ip_address'], entry['vlan_id'])
        adoptable_devices.append({
            'mac_address':          entry['mac_address'],
            'ip_address':           entry['ip_address'],
            'vlan_id':              entry['vlan_id'],
            'vlan_label':           label_for_vlan(entry['vlan_id'], vlan_map),
            'first_seen':           first_seen,
            'last_seen':            entry['last_seen'],
            'age':                  age,
            'requires_target_vlan': entry['vlan_id'] == wired_unregistered_vlan,
            'target_vlan_options':  target_vlan_options,
            'highlighted':          bool(focus_mac and entry['mac_address'] == focus_mac),
        })

    if focus_mac:
        adoptable_devices.sort(key=lambda d: not d.get('highlighted'))

    return render_template(
        'adopt_devices.html', user=user, devices=adoptable_devices,
        registered_devices=registered_device_rows,
        target_vlan_options=target_vlan_options,
        wired_unregistered_vlan=wired_unregistered_vlan,
        error=None,
    )


@portal_bp.route('/adopt', methods=['POST'])
def adopt_device():
    if not client_is_on_site():
        flash('Device management is only available on the Blackfriars network.', 'error')
        return redirect(url_for('portal.user_home') if session.get('portal_user_id') else url_for('portal.user_login'))
    user = _portal_session_user()
    if not user:
        flash('Please sign in to adopt devices.', 'error')
        return redirect(url_for('portal.user_login'))

    mac_address      = (request.form.get('mac_address')      or '').strip().lower()
    vlan_id_raw      = (request.form.get('vlan_id')          or '').strip()
    target_vlan_raw  = (request.form.get('target_vlan')      or '').strip()
    device_type_raw  = (request.form.get('device_type')      or '').strip()
    device_type_other = (request.form.get('device_type_other') or '').strip()
    fixed_ip_requested = (
        (request.form.get('fixed_ip') or '').strip().lower() in {'1', 'true', 'yes', 'on'}
    )

    try:
        vlan_id = int(vlan_id_raw)
    except ValueError:
        vlan_id = None
    try:
        target_vlan = int(target_vlan_raw) if target_vlan_raw else None
    except ValueError:
        target_vlan = None

    device_label = ''
    if device_type_raw:
        if device_type_raw.lower() == 'other':
            if not device_type_other:
                flash('Please describe the device type when selecting Other.', 'error')
                return redirect(url_for('portal.user_home'))
            device_label = device_type_other
        else:
            device_label = device_type_raw
    device_label = _normalize_device_type_text(device_label)

    if not mac_address or not vlan_id:
        flash('Missing device details for adoption.', 'error')
        return redirect(url_for('portal.user_home'))

    _, effective_adoptable = get_effective_vlans_for_user(user)
    wired_unregistered_vlan = get_wired_unregistered_vlan_id()
    on_unregistered_pool = (
        wired_unregistered_vlan and vlan_id == wired_unregistered_vlan
    )
    if on_unregistered_pool:
        if not target_vlan:
            flash('Please select a VLAN for the wired device.', 'error')
            return redirect(url_for('portal.user_home'))
        if target_vlan not in effective_adoptable:
            flash('You do not have permission to assign that VLAN.', 'error')
            return redirect(url_for('portal.user_home'))
    elif vlan_id not in effective_adoptable:
        flash('You do not have permission to adopt devices on that VLAN.', 'error')
        return redirect(url_for('portal.user_home'))
    else:
        target_vlan = vlan_id

    if user.require_approval_every_device:
        pending_request = RegistrationRequest(
            mac_address=mac_address, ip_address=None,
            email=user.email, first_name=user.first_name or '',
            last_name=user.last_name or '', phone_number=user.phone_number or '',
            device_type=device_label or 'adopted-device',
            status='pending', approval_token=secrets.token_urlsafe(32),
        )
        db.session.add(pending_request)
        db.session.commit()
        _portal_url = os.getenv('PORTAL_URL')
        if _portal_url:
            parsed = urlparse(_portal_url)
            _approval_url = (
                f"{parsed.scheme}://{parsed.netloc}"
                f"{url_for('admin.approvals.approve_request', token=pending_request.approval_token)}"
            )
        else:
            _approval_url = url_for(
                'admin.approvals.approve_request',
                token=pending_request.approval_token, _external=True,
            )
        send_admin_notification(
            pending_request, _approval_url, vlan_id, get_ssid_for_vlan(vlan_id)
        )
        flash('Adoption request submitted for approval.', 'info')
        return redirect(url_for('portal.user_home'))

    lease = UnregisteredLease.query.filter_by(mac_address=mac_address).first()
    ip_address = lease.ip_address if lease else None
    existing = Device.query.filter_by(mac_address=mac_address).first()
    if not ip_address and existing and existing.ip_address:
        ip_address = existing.ip_address

    reserved_ip = ip_address
    if fixed_ip_requested and not ip_address:
        kea = _get_kea()
        if kea:
            try:
                reserved_ip = (
                    kea.get_lease_ip_for_mac(mac_address, subnet_id=vlan_id)
                    or kea.get_lease_ip_for_mac(mac_address)
                )
            except Exception as exc:
                logger.warning("Failed to lookup lease IP for %s: %s", mac_address, exc)

    if existing and existing.registration_status == 'registered' and existing.user_id != user.id:
        flash('That device is already adopted by another user.', 'error')
        return redirect(url_for('portal.user_home'))

    if fixed_ip_requested and reserved_ip:
        ip_address = reserved_ip

    if existing:
        existing.current_vlan      = target_vlan
        existing.connection_type   = 'wired' if vlan_id == wired_unregistered_vlan else 'wifi'
        existing.ssid              = get_ssid_for_vlan(target_vlan)
        existing.is_wired          = vlan_id == wired_unregistered_vlan
        existing.wired_target_vlan = target_vlan if vlan_id == wired_unregistered_vlan else None
        existing.assigned_vlan     = target_vlan
        existing.ownership_validated = True
        if device_label:
            existing.device_name = device_label
        existing.unregister_token = existing.unregister_token or secrets.token_urlsafe(32)
        db.session.flush()
        adopted_device = existing
    else:
        adopted_device = Device(
            mac_address=mac_address,
            device_name=device_label or 'adopted-device',
            current_vlan=target_vlan,
            connection_type='wired' if vlan_id == wired_unregistered_vlan else 'wifi',
            ssid=get_ssid_for_vlan(target_vlan),
            is_wired=vlan_id == wired_unregistered_vlan,
            wired_target_vlan=target_vlan if vlan_id == wired_unregistered_vlan else None,
            assigned_vlan=target_vlan,
            ownership_validated=True,
            unregister_token=secrets.token_urlsafe(32),
        )
        db.session.add(adopted_device)
        db.session.flush()

    close_ownership(mac_address, commit=False)
    open_ownership(mac_address, user.id, commit=False)
    db.session.commit()

    if ip_address:
        manage_switch_acl('unblock', ip_address, vlan_id)
        manage_dns_hijack('unhijack', ip_address)

    kea = _get_kea()
    if kea:
        try:
            kea.register_mac(
                mac=mac_address, vlan=target_vlan,
                hostname=device_label or 'device',
                ip_address=reserved_ip if fixed_ip_requested else None,
            )
            kea.set_block_status(
                mac_address, target_vlan, False,
                keep_ip=fixed_ip_requested,
                fixed_ip=reserved_ip if fixed_ip_requested else None,
            )
        except Exception as exc:
            logger.warning("Failed to clear Kea block for %s: %s", mac_address, exc)

    if vlan_id == wired_unregistered_vlan:
        send_coa_change(mac_address, target_vlan)

    set_internet_accessible(adopted_device, True)
    clear_unregistered_lease(mac_address)

    unregister_url = build_unregister_url(adopted_device.unregister_token)
    confirm_url = reject_url = confirm_timeout_sec = None
    if not adopted_device.ownership_validated:
        confirm_url, reject_url, confirm_timeout_sec = set_wifi_confirmation(adopted_device)

    ssid_display = (
        "Wired Network" if vlan_id == wired_unregistered_vlan
        else (adopted_device.ssid or get_ssid_for_vlan(target_vlan) or "WiFi Network")
    )
    send_wifi_registration_confirmation(
        user.email, user.first_name or "there", ssid_display, mac_address, unregister_url,
        confirm_url=confirm_url, reject_url=reject_url, confirm_timeout_sec=confirm_timeout_sec,
        registration_details={
            "email":        user.email,
            "first_name":   user.first_name,
            "last_name":    user.last_name,
            "phone_number": user.phone_number,
            "device_type":  adopted_device.device_name,
            "ip_address":   ip_address,
            "ssid":         ssid_display,
        },
    )

    flash(f'Device {mac_address} adopted successfully.', 'success')
    return redirect(url_for('portal.user_home'))


@portal_bp.route('/adopt/change-vlan', methods=['POST'])
def adopt_change_vlan():
    if not client_is_on_site():
        flash('Device management is only available on the Blackfriars network.', 'error')
        return redirect(url_for('portal.user_home') if session.get('portal_user_id') else url_for('portal.user_login'))
    user = _portal_session_user()
    if not user:
        flash('Please sign in to manage VLANs.', 'error')
        return redirect(url_for('portal.user_login'))

    device_id_raw = (request.form.get('device_id') or '').strip()
    target_raw    = (request.form.get('target_vlan') or '').strip()
    try:
        device_id = int(device_id_raw)
    except ValueError:
        device_id = None
    try:
        target_vlan = int(target_raw)
    except ValueError:
        target_vlan = None

    if not device_id or not target_vlan:
        flash('Device and target VLAN are required.', 'error')
        return redirect(url_for('portal.adopt_devices'))

    device = Device.query.get(device_id)
    if device and not DeviceOwnership.query.filter_by(
            mac_address=device.mac_address, user_id=user.id, end_datetime=None).first():
        device = None
    if not device:
        flash('Device not found.', 'error')
        return redirect(url_for('portal.adopt_devices'))

    if device.connection_type != 'wired':
        flash('Only wired devices can be moved to a different VLAN.', 'error')
        return redirect(url_for('portal.adopt_devices'))

    _, effective_adoptable = get_effective_vlans_for_user(user)
    wired_unregistered_vlan = get_wired_unregistered_vlan_id()
    if target_vlan == wired_unregistered_vlan or target_vlan not in effective_adoptable:
        flash('You do not have permission to assign that VLAN.', 'error')
        return redirect(url_for('portal.adopt_devices'))

    device.current_vlan      = target_vlan
    device.is_wired          = True
    device.wired_target_vlan = target_vlan
    db.session.commit()

    send_coa_change(device.mac_address, target_vlan)
    kea = _get_kea()
    if kea:
        try:
            kea.register_mac(
                mac=device.mac_address, vlan=target_vlan,
                hostname=device.device_name or 'device', ip_address=None,
            )
        except Exception as exc:
            logger.warning("Kea registration failed for %s: %s", device.mac_address, exc)

    flash(f'Device {device.mac_address} moved to VLAN {target_vlan}.', 'success')
    return redirect(url_for('portal.adopt_devices'))