"""
Admin — VLAN Configuration (spec section 12 / CODEBASE section 2).

Routes:
  GET/POST /admin/vlan-config              VLAN configuration page
  GET      /api/admin/kea-config           return current dhcp4.json as text
  GET      /api/admin/vlan-push-status     poll background push job status
  POST     /api/admin/push-acl-baseline    trigger ACL baseline push
  GET      /api/admin/switch-current-config  return 'display current-configuration' output from all switches
"""

import ipaddress
import json
import logging
import os
import secrets
import subprocess
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from zoneinfo import ZoneInfo

from flask import Blueprint, flash, jsonify, redirect, render_template, request, session, url_for
from flask_login import login_required
from sqlalchemy import or_, text

from extensions import db
from core.switch import get_switch_hosts
from models import Device, IPLease, ISPRouter, Setting, VlanMapping
from core.auth import permission_required
from core.network import (
    manage_dns_hijack, reset_acl_baseline, reset_acl_queue_files,
    reset_dns_hijack_rules, reset_pi_network_masks,
)
from core.vlan_utils import (
    FIXED_VLAN_STATUSES, POOL_PREFIX_CHOICES, POOL_PREFIX_STATUSES,
    WIRED_UNREGISTERED_STATUS, get_management_vlan_id, get_vlan_entries, get_vlan_map,
    get_vlan_prefix_map, get_wired_vlan_id, parse_valid_vlan_ids, parse_visible_vlans,
    pool_bounds_for_prefix, update_kea_config, restart_kea_container,
)
from core.hp5130_policy import write_hp5130_policy_file

logger = logging.getLogger(__name__)

vlans_bp = Blueprint('vlans', __name__)


def _find_mapping_by_status(status):
    """Return the canonical mapping for status, ignoring historical case drift."""
    return (
        VlanMapping.query
        .filter(db.func.lower(VlanMapping.status) == status)
        .order_by(VlanMapping.id)
        .first()
    )


def _prune_duplicate_vlan_mappings(mapping, status, vlan_id):
    """Remove stale rows that would duplicate this canonical status or VLAN ID."""
    if not mapping:
        return
    duplicates = (
        VlanMapping.query
        .filter(
            VlanMapping.id != mapping.id,
            or_(
                db.func.lower(VlanMapping.status) == status,
                VlanMapping.vlan_id == vlan_id,
            ),
        )
        .all()
    )
    for duplicate in duplicates:
        logger.warning(
            "Removing duplicate VLAN mapping id=%s status=%s vlan_id=%s in favour of id=%s status=%s vlan_id=%s",
            duplicate.id,
            duplicate.status,
            duplicate.vlan_id,
            mapping.id,
            status,
            vlan_id,
        )
        db.session.delete(duplicate)


def _pihole_redis():
    """Return a Redis client for job-status sharing across gunicorn workers."""
    try:
        import redis as _redis_module
        url = os.getenv('REDIS_URL', 'redis://127.0.0.1:6379/0')
        return _redis_module.from_url(url, decode_responses=True)
    except Exception:
        return None


def _get_vlan_prefix_by_id() -> dict:
    """Return {vlan_id: prefix} for all known VLANs."""
    vlan_map = get_vlan_map()
    prefix_map = get_vlan_prefix_map()
    prefix_by_id = {}
    for status, vlan_id in vlan_map.items():
        if status in prefix_map:
            prefix_by_id[vlan_id] = prefix_map[status]
        else:
            prefix_by_id[vlan_id] = 24
    return prefix_by_id


def _parse_external_vlan_subnets() -> list:
    """
    Parse EXTERNAL_VLAN_SUBNETS env: '40:192.168.40.0/24,50:10.20.0.0/23'
    Returns list of (vlan_id, IPv4Network).
    """
    raw = os.getenv('EXTERNAL_VLAN_SUBNETS', '') or ''
    out = []
    for entry in raw.split(','):
        entry = entry.strip()
        if not entry or ':' not in entry:
            continue
        vlan_str, cidr = entry.split(':', 1)
        try:
            vlan_id = int(vlan_str.strip())
            net = ipaddress.ip_network(cidr.strip(), strict=False)
        except (ValueError, TypeError):
            continue
        out.append((vlan_id, net))
    return out


def _validate_vlan_prefix_alignment(vlan_id: int, prefix: int, network_word: str = None):
    """Return an error message if vlan_id is not aligned to the prefix boundary."""
    if network_word is None:
        network_word = os.getenv('NETWORK_WORD', '192.168')
    block = 2 ** (24 - prefix)
    if vlan_id % block != 0:
        lo = (vlan_id // block) * block
        hi = lo + block
        suggestion = f"{lo} or {hi}" if hi <= 255 else str(lo)
        return (
            f"VLAN {vlan_id} cannot use /{prefix}: VLAN ID must be a multiple of "
            f"{block} (e.g. {suggestion}) so the subnet stays aligned at "
            f"{network_word}.{vlan_id}.0/{prefix}."
        )
    if vlan_id + block - 1 > 255:
        return (
            f"VLAN {vlan_id} cannot use /{prefix}: subnet exceeds the third-octet "
            f"limit (255)."
        )
    return None


def _valid_fixed_ip_range(vlan_id: int, prefix: int, network_word: str = None,
                          wired_vlan: int = None, mgmt_vlan: int = None):
    """Return (network, valid_start_ip, valid_end_ip) for fixed IP reservations."""
    if network_word is None:
        network_word = os.getenv('NETWORK_WORD', '192.168')
    if wired_vlan is None:
        wired_vlan = get_wired_vlan_id()
    if mgmt_vlan is None:
        mgmt_vlan = get_management_vlan_id()
    network = ipaddress.IPv4Network(f"{network_word}.{int(vlan_id)}.0/{int(prefix)}", strict=False)
    if int(vlan_id) in (int(wired_vlan), int(mgmt_vlan)):
        start_offset = 1
        end_offset = (2 ** (32 - int(prefix))) - 2
    else:
        start_offset, end_offset, _, _ = pool_bounds_for_prefix(int(prefix))
    base = int(network.network_address)
    return (
        network,
        ipaddress.IPv4Address(base + start_offset),
        ipaddress.IPv4Address(base + end_offset),
    )


def _find_out_of_range_fixed_ips(
    devices,
    vlan_map: dict,
    old_prefix_by_status: dict,
    new_prefix_by_status: dict,
    network_word: str = None,
    wired_vlan: int = None,
    mgmt_vlan: int = None,
) -> list:
    """
    Check whether any Device.fixed_ip would fall outside the new valid
    (non-blocked) range after a subnet prefix change.

    Returns a list of human-readable error strings specifying the affected
    devices and the valid IP range they must be reassigned to.
    """
    if network_word is None:
        network_word = os.getenv('NETWORK_WORD', '192.168')
    if wired_vlan is None:
        wired_vlan = get_wired_vlan_id()
    if mgmt_vlan is None:
        mgmt_vlan = get_management_vlan_id()

    errors = []
    for status, vlan_id in vlan_map.items():
        if not vlan_id:
            continue
        old_prefix = int(old_prefix_by_status.get(status, 24) or 24)
        new_prefix = int(new_prefix_by_status.get(status, 24) or 24)
        if new_prefix == old_prefix:
            continue

        try:
            old_net = ipaddress.IPv4Network(
                f"{network_word}.{int(vlan_id)}.0/{old_prefix}", strict=False
            )
            new_net, valid_start, valid_end = _valid_fixed_ip_range(
                vlan_id, new_prefix, network_word=network_word,
                wired_vlan=wired_vlan, mgmt_vlan=mgmt_vlan,
            )
        except ValueError:
            continue

        conflicts = []
        for dev in devices:
            ip_raw = (getattr(dev, 'fixed_ip', None) or '').strip()
            if not ip_raw:
                continue
            try:
                ip_obj = ipaddress.IPv4Address(ip_raw)
            except ValueError:
                continue

            dev_vlan = getattr(dev, 'assigned_vlan', None) or getattr(dev, 'current_vlan', None)
            belongs = (dev_vlan == vlan_id) or (ip_obj in old_net)
            if not belongs:
                continue

            if ip_obj not in new_net:
                reason = "outside new subnet"
            elif ip_obj in (new_net.network_address, new_net.broadcast_address):
                reason = "network/broadcast address"
            elif not (valid_start <= ip_obj <= valid_end):
                reason = "inside new blocked pool"
            else:
                continue

            mac = getattr(dev, 'mac_address', '') or 'unknown MAC'
            name = (getattr(dev, 'device_name', None) or '').strip()
            label = f"{mac}, {name}" if name else mac
            conflicts.append(f"{ip_raw} ({label} — {reason})")

        if conflicts:
            errors.append(
                f"Cannot resize VLAN {vlan_id} ({status}) to {new_net}: "
                f"{len(conflicts)} fixed IP reservation(s) would become invalid: "
                f"{'; '.join(conflicts)}. "
                f"Reassign them to the valid range {valid_start} - {valid_end} "
                f"before downsizing the subnet."
            )
    return errors


def _collect_internal_networks(prefix_by_status: dict) -> list:
    """
    Build (label, IPv4Network) list for Kea-managed pools:
    NETWORK_WORD.{vlan_id}.0/{prefix}
    """
    network_word = os.getenv('NETWORK_WORD', '192.168')
    vlan_map = get_vlan_map()
    nets = []
    seen_vids = set()
    for status, vlan_id in vlan_map.items():
        prefix = int(prefix_by_status.get(status, 24) or 24)
        if prefix not in (24, 23, 22, 21):
            prefix = 24
        try:
            vid = int(vlan_id)
            nets.append((
                f"VLAN {vid} ({status})",
                ipaddress.ip_network(f'{network_word}.{vid}.0/{prefix}', strict=False),
            ))
            seen_vids.add(vid)
        except ValueError:
            continue
    # Management / wired defaults if not already represented in vlan_map
    for env_key, default_vid, label in (
        ('MANAGEMENT_VLAN', 99, 'management'),
        ('WIRED_VLAN', 250, WIRED_UNREGISTERED_STATUS),
    ):
        try:
            vid = int(os.getenv(env_key, str(default_vid)))
        except ValueError:
            continue
        if vid in seen_vids:
            continue
        try:
            prefix = int(prefix_by_status.get(label, 24) or 24)
            if prefix not in (24, 23, 22, 21):
                prefix = 24
            nets.append((
                f"VLAN {vid} ({label})",
                ipaddress.ip_network(f'{network_word}.{vid}.0/{prefix}', strict=False),
            ))
            seen_vids.add(vid)
        except ValueError:
            continue
    return nets


def _find_subnet_overlaps(networks: list) -> list:
    """
    Return list of overlapping subnet descriptions.

    Accepts either (label, IPv4Network) tuples or bare IPv4Network objects.
    Two distinct owners resolving to the exact same network ARE treated as an
    overlap (only identical owner+network duplicates are skipped).
    """
    normalized = []
    for item in networks:
        if isinstance(item, tuple) and len(item) == 2:
            normalized.append((str(item[0]), item[1]))
        else:
            normalized.append((str(item), item))

    overlaps = []
    for i, (label_a, net_a) in enumerate(normalized):
        for label_b, net_b in normalized[i + 1:]:
            if label_a == label_b and net_a == net_b:
                continue
            if net_a.overlaps(net_b):
                desc_a = f"{label_a} ({net_a})" if label_a != str(net_a) else str(net_a)
                desc_b = f"{label_b} ({net_b})" if label_b != str(net_b) else str(net_b)
                overlaps.append((desc_a, desc_b))
    return overlaps


def _proposed_networks_for_overlap_check(prefix_by_status: dict) -> list:
    """
    Collect every subnet that must not overlap after a VLAN / prefix save:
      - Kea-managed internal pools (NETWORK_WORD.{vlan}.0/{prefix})
      - management + wired subnets
      - external upstream-DHCP subnets from EXTERNAL_VLAN_SUBNETS
      - ISP router subnets from the DB (when available)
    """
    nets = list(_collect_internal_networks(prefix_by_status))
    for vid, ext_net in _parse_external_vlan_subnets():
        nets.append((f"External VLAN {vid}", ext_net))
    try:
        for router in ISPRouter.query.all():
            subnet = getattr(router, 'subnet', None)
            if not subnet:
                continue
            try:
                rname = getattr(router, 'name', None) or f"id={getattr(router, 'id', '?')}"
                nets.append((
                    f"ISP router {rname}",
                    ipaddress.ip_network(str(subnet).strip(), strict=False),
                ))
            except ValueError:
                continue
    except Exception:
        pass
    return nets


def _cleanup_invalid_leases_for_prefix_changes(changed_prefix_specs: list) -> dict:
    """
    Purge Kea leases, DB ip_leases, stale Device.ip_address values, DNS hijack
    rules, and acl_rule_allocations for IPs invalidated by a subnet prefix change
    (either outside the new subnet or flipped between registered and blocked pools).

    changed_prefix_specs: list of (vlan_id, old_prefix, new_prefix)
    """
    from kea_integration import get_kea_client

    summary = {'kea_deleted': 0, 'db_deleted': 0}
    if not changed_prefix_specs:
        return summary

    network_word = os.getenv('NETWORK_WORD', '192.168')
    wired_vlan = get_wired_vlan_id()
    mgmt_vlan = get_management_vlan_id()

    kea = None
    try:
        kea_socket = os.getenv('KEA_CONTROL_SOCKET', '/kea/sockets/kea4-ctrl-socket')
        kea = get_kea_client(control_socket=kea_socket)
    except Exception as exc:
        logger.warning("Lease cleanup: Kea control socket unavailable: %s", exc)

    for vlan_id, old_prefix, new_prefix in changed_prefix_specs:
        try:
            new_net = ipaddress.IPv4Network(
                f"{network_word}.{int(vlan_id)}.0/{int(new_prefix)}", strict=False
            )
        except ValueError:
            continue

        is_special = int(vlan_id) in (int(wired_vlan), int(mgmt_vlan))
        if not is_special:
            old_reg_s, old_reg_e, old_blk_s, old_blk_e = pool_bounds_for_prefix(int(old_prefix))
            new_reg_s, new_reg_e, new_blk_s, new_blk_e = pool_bounds_for_prefix(int(new_prefix))
            old_net = ipaddress.IPv4Network(
                f"{network_word}.{int(vlan_id)}.0/{int(old_prefix)}", strict=False
            )
        else:
            old_net = None

        def _ip_invalid_for_lease(ip_str: str, from_blocked=None) -> bool:
            try:
                ip_obj = ipaddress.IPv4Address(ip_str)
            except ValueError:
                return True
            if ip_obj not in new_net:
                return True
            if ip_obj in (new_net.network_address, new_net.broadcast_address):
                return True
            if not is_special:
                new_off = int(ip_obj) - int(new_net.network_address)
                in_new_blocked = (new_blk_s <= new_off <= new_blk_e)
                if from_blocked is not None:
                    return bool(from_blocked) != in_new_blocked
                if old_net is not None and ip_obj in old_net:
                    old_off = int(ip_obj) - int(old_net.network_address)
                    in_old_blocked = (old_blk_s <= old_off <= old_blk_e)
                    return in_old_blocked != in_new_blocked
            return False

        # 1. Purge invalid leases from Kea memfile before Kea restarts
        if kea:
            for klease in kea.get_leases_for_subnet(int(vlan_id)):
                ip_str = (klease.get('ip-address') or '').strip()
                if not ip_str:
                    continue
                if _ip_invalid_for_lease(ip_str, from_blocked=None):
                    if kea.delete_lease(ip_str):
                        summary['kea_deleted'] += 1

        # 2. Purge stale DB ip_leases, clear Device.ip_address, and remove stale ACL/hijack state
        stale_ips = set()
        for lease in IPLease.query.filter(IPLease.vlan_id == int(vlan_id)).all():
            ip_str = (lease.ip_address or '').strip()
            if not ip_str:
                continue
            if _ip_invalid_for_lease(ip_str, from_blocked=bool(lease.from_blocked_pool)):
                stale_ips.add(ip_str)
                if lease.dns_hijacked:
                    try:
                        manage_dns_hijack('unhijack', ip_str)
                    except Exception as exc:
                        logger.warning("Lease cleanup: unhijack failed for %s: %s", ip_str, exc)
                db.session.delete(lease)
                summary['db_deleted'] += 1

        for ip_str in stale_ips:
            Device.query.filter(Device.ip_address == ip_str).update(
                {'ip_address': None}, synchronize_session=False
            )
            try:
                db.session.execute(
                    text("DELETE FROM acl_rule_allocations WHERE ip_address = :ip"),
                    {'ip': ip_str},
                )
            except Exception as exc:
                logger.warning("Lease cleanup: acl_rule_allocations cleanup failed for %s: %s", ip_str, exc)

        if stale_ips:
            try:
                db.session.commit()
            except Exception as exc:
                db.session.rollback()
                logger.warning("Lease cleanup: DB commit failed for VLAN %s: %s", vlan_id, exc)

    logger.info("Prefix change lease cleanup: %s", summary)
    return summary


# ---------------------------------------------------------------------------
# VLAN configuration page
# ---------------------------------------------------------------------------

@vlans_bp.route('/vlan-config', methods=['GET', 'POST'])
@login_required
@permission_required('manage_vlans')
def vlan_config():
    """VLAN configuration page — edit VLAN mappings, pool prefixes, ISP router assignments."""
    if request.method == 'POST':
        valid_vlan_ids = set(parse_valid_vlan_ids())
        statuses          = request.form.getlist('vlan_status')
        names             = request.form.getlist('vlan_name')
        vlan_ids          = request.form.getlist('vlan_id')
        ssids             = request.form.getlist('vlan_ssid')
        # checkbox values carry the row's key; lowercase to match the canonical status
        wired_statuses    = {s.strip().lower() for s in request.form.getlist('vlan_wired')}
        password_statuses = {s.strip().lower() for s in request.form.getlist('vlan_require_password')}
        remove_statuses   = {s.strip().lower() for s in request.form.getlist('vlan_remove')}
        isp_router_ids    = request.form.getlist('vlan_isp_router')
        visible_vlans_list = request.form.getlist('vlan_visible_vlans')
        allow_doh_statuses = {s.strip().lower() for s in request.form.getlist('vlan_allow_doh')}
        warnings = []
        errors = []
        seen_statuses = set()
        seen_vlan_ids = set()
        pbr_changes = []
        visibility_changed = False
        doh_changed = False

        for index, status_raw in enumerate(statuses):
            status = (status_raw or '').strip().lower()
            if not status:
                continue
            if status in seen_statuses:
                warnings.append(f"Duplicate VLAN key skipped: {status}")
                continue
            seen_statuses.add(status)

            if status == WIRED_UNREGISTERED_STATUS:
                continue

            if status in remove_statuses:
                mapping = _find_mapping_by_status(status)
                if mapping:
                    db.session.delete(mapping)
                continue

            vlan_id_raw = vlan_ids[index] if index < len(vlan_ids) else ''
            try:
                vlan_id = int(vlan_id_raw)
            except (TypeError, ValueError):
                warnings.append(f"Invalid VLAN ID for {status}: {vlan_id_raw}")
                continue

            if valid_vlan_ids and vlan_id not in valid_vlan_ids and vlan_id != get_management_vlan_id():
                warnings.append(f"VLAN {vlan_id} not in VALID_VLANS; skipped {status}.")
                continue

            if vlan_id in seen_vlan_ids:
                errors.append(f"Duplicate VLAN ID {vlan_id} used by {status}.")
                continue
            seen_vlan_ids.add(vlan_id)

            display_name = (names[index] if index < len(names) else '').strip()
            if not display_name:
                display_name = status.title()

            ssid = (ssids[index] if index < len(ssids) else '').strip() or None
            wired_enabled    = status in wired_statuses
            require_password = status in password_statuses

            isp_router_id_raw = isp_router_ids[index] if index < len(isp_router_ids) else ''
            new_isp_router_id = (
                int(isp_router_id_raw) if isp_router_id_raw.strip().isdigit() else None
            )

            mapping = _find_mapping_by_status(status)
            if mapping:
                _prune_duplicate_vlan_mappings(mapping, status, vlan_id)
                old_isp_router = mapping.isp_router
                new_isp_router = (
                    ISPRouter.query.get(new_isp_router_id) if new_isp_router_id else None
                )
                if (mapping.isp_router_id or None) != (new_isp_router_id or None):
                    pbr_changes.append((
                        vlan_id,
                        old_isp_router.pbr_name if old_isp_router else None,
                        new_isp_router.pbr_name if new_isp_router else None,
                    ))
                mapping.status        = status
                mapping.vlan_id       = vlan_id
                mapping.display_name  = display_name
                mapping.ssid          = ssid
                mapping.wired_enabled = wired_enabled
                mapping.require_password = require_password
                mapping.isp_router_id = new_isp_router_id
                new_vv = parse_visible_vlans(visible_vlans_list, index)
                if (mapping.visible_vlans or '') != new_vv:
                    visibility_changed = True
                mapping.visible_vlans = new_vv or None
                allow_doh = status in allow_doh_statuses
                if bool(getattr(mapping, "allow_doh", False)) != allow_doh:
                    doh_changed = True
                mapping.allow_doh = allow_doh
            else:
                new_vv = parse_visible_vlans(visible_vlans_list, index)
                if new_vv:
                    visibility_changed = True
                allow_doh = status in allow_doh_statuses
                if allow_doh:
                    doh_changed = True
                mapping = VlanMapping(
                    status=status,
                    vlan_id=vlan_id,
                    display_name=display_name,
                    ssid=ssid,
                    wired_enabled=wired_enabled,
                    require_password=require_password,
                    isp_router_id=new_isp_router_id,
                    visible_vlans=new_vv or None,
                    allow_doh=allow_doh,
                )
                db.session.add(mapping)

        # Pool prefix settings
        old_prefix_by_status = {}
        prefix_by_status = {}
        prefix_changed = False
        changed_statuses = []
        for status in POOL_PREFIX_STATUSES:
            previous_raw = Setting.get_value(f'vlan_prefix_{status}', '24')
            try:
                previous_prefix = int(previous_raw)
            except (TypeError, ValueError):
                previous_prefix = 24
            if previous_prefix not in POOL_PREFIX_CHOICES:
                previous_prefix = 24
            old_prefix_by_status[status] = previous_prefix
            raw = request.form.get(f'prefix_{status}', '24')
            try:
                prefix = int(raw)
            except (TypeError, ValueError):
                prefix = 24
            if prefix not in POOL_PREFIX_CHOICES:
                prefix = 24
            if prefix != previous_prefix:
                prefix_changed = True
                changed_statuses.append(status)
            Setting.set_value(f'vlan_prefix_{status}', str(prefix))
            prefix_by_status[status] = prefix

        # Flush pending VlanMapping changes so validation queries see the proposed state
        db.session.flush()
        proposed_vlan_map = get_vlan_map()

        # Reject unaligned (vlan_id, prefix) combinations that would silently shift
        # the subnet base address and mismatch DHCP routers vs switch SVI IPs.
        for status, vlan_id in proposed_vlan_map.items():
            prefix = int(prefix_by_status.get(status, 24) or 24)
            if prefix != 24:
                align_err = _validate_vlan_prefix_alignment(int(vlan_id), prefix)
                if align_err:
                    errors.append(align_err)

        # Reject downsizing / resizing if any device has a fixed IP reservation
        # that would fall outside the new valid (non-blocked) range.
        if prefix_changed:
            try:
                fixed_devices = (
                    Device.query
                    .filter(Device.fixed_ip.isnot(None), Device.fixed_ip != '')
                    .all()
                )
                errors.extend(_find_out_of_range_fixed_ips(
                    fixed_devices,
                    proposed_vlan_map,
                    old_prefix_by_status,
                    prefix_by_status,
                ))
            except Exception as exc:
                logger.exception('Fixed IP range check failed')
                errors.append(f'Fixed IP range check failed: {exc}')

        # Reject saves that would make any managed subnet overlap another
        # (internal pools vs each other, vs external upstream-DHCP VLANs, vs ISP subnets).
        try:
            for net_a, net_b in _find_subnet_overlaps(
                _proposed_networks_for_overlap_check(prefix_by_status)
            ):
                errors.append(f'Subnet overlap: {net_a} overlaps {net_b}')
        except Exception as exc:
            logger.exception('Subnet overlap check failed')
            errors.append(f'Subnet overlap check failed: {exc}')

        if errors:
            db.session.rollback()
            for message in errors:
                flash(message, 'error')
            return redirect(url_for('admin.vlans.vlan_config'))

        db.session.commit()


        _hp5130_policy_error = None
        try:
            _hp5130_policy_path = write_hp5130_policy_file()
            logger.info("HP5130 policy JSON updated: %s", _hp5130_policy_path)
        except Exception as exc:
            _hp5130_policy_error = str(exc)
            logger.exception("Failed to update HP5130 policy JSON after VLAN save")
            flash(
                f'VLAN configuration saved, but HP5130 policy JSON could not be written: {exc}',
                'warning',
            )

        # Capture data needed by background worker before request context ends
        _pbr_changes        = list(pbr_changes)
        _prefix_changed     = prefix_changed
        _visibility_changed = visibility_changed
        _doh_changed        = doh_changed
        _changed_statuses   = list(changed_statuses)
        _hp5130_policy_write_error = _hp5130_policy_error
        _vlan_map           = get_vlan_map()
        _mdns_configured    = any(
            bool((entry.visible_vlans or '').strip())
            for entry in VlanMapping.query.all()
        )
        # Include ALL mapped VLANs so vlan-prefix-map.txt never drops VLANs not
        # listed in POOL_PREFIX_STATUSES.
        _vlan_prefix_by_id    = {}
        _changed_vlan_ids     = []
        _changed_prefix_specs = []
        for _status, _vid in _vlan_map.items():
            if not _vid:
                continue
            _new_pfx = int(prefix_by_status.get(_status, 24) or 24)
            _old_pfx = int(old_prefix_by_status.get(_status, 24) or 24)
            _vlan_prefix_by_id[_vid] = _new_pfx
            if _status in _changed_statuses:
                _changed_vlan_ids.append(_vid)
                _changed_prefix_specs.append((_vid, _old_pfx, _new_pfx))

        _push_job_id = secrets.token_hex(16)
        session['vlan_push_job_id'] = _push_job_id

        def _background_vlan_push():
            from app import app as _app
            from core.vlan_utils import sync_mdns_reflector
            _errors = []
            rdb = _pihole_redis()

            try:
                if rdb:
                    try:
                        rdb.set(
                            f'vlan_push_job:{_push_job_id}',
                            json.dumps({'state': 'running'}),
                            ex=300,
                        )
                    except Exception:
                        pass

                with _app.app_context():

                    try:
                        if _hp5130_policy_write_error:
                            _errors.append(f'HP5130 policy JSON: {_hp5130_policy_write_error}')

                        # 1. Write new Kea config BEFORE baseline push so
                        #    hp5130-acl-baseline.sh reads the updated BLOCKED pools.
                        try:
                            update_kea_config(_vlan_prefix_by_id)
                        except Exception as exc:
                            logger.warning("BG Kea config write failed: %s", exc)
                            _errors.append(f'Kea config: {exc}')

                        # 2. Purge leases invalidated by subnet prefix changes
                        #    before re-applying IP blocks or restarting Kea.
                        if _changed_prefix_specs:
                            try:
                                _cleanup_invalid_leases_for_prefix_changes(_changed_prefix_specs)
                            except Exception as exc:
                                logger.warning("BG lease cleanup failed: %s", exc)
                                _errors.append(f'Lease cleanup: {exc}')

                        # 3. Run full ACL + PBR + NQA baseline when anything relevant changed
                        if _pbr_changes or _prefix_changed or _visibility_changed or _doh_changed:
                            ok = reset_acl_baseline()
                            if not ok:
                                _errors.append('ACL/PBR/NQA baseline push failed')
                        if _visibility_changed or _prefix_changed or _mdns_configured:
                            try:
                                sync_mdns_reflector()
                            except Exception as exc:
                                logger.exception("Failed to sync mDNS reflector: %s", exc)
                                _errors.append(f'mDNS reflector sync failed: {exc}')
                        if _visibility_changed or _prefix_changed:
                            try:
                                from blueprints.admin.switch_ports import refresh_pi_trunk_vlans
                                refresh_pi_trunk_vlans()
                            except Exception as exc:
                                logger.exception("Failed to refresh Pi trunk VLANs: %s", exc)
                                _errors.append(f'Pi trunk VLAN refresh failed: {exc}')

                        # 4. Re-apply per-device blocks AFTER the baseline
                        #    (this is critical — baseline would have wiped them)
                        try:
                            from core.network import reapply_all_ip_blocks
                            pushed, failed = reapply_all_ip_blocks()
                            if failed > 0:
                                logger.warning("Re-applied IP blocks after baseline: %d pushed, %d failed", pushed, failed)
                                _errors.append(f'IP block re-apply had {failed} failures')
                        except Exception as exc:
                            logger.exception("Failed to re-apply IP blocks in background: %s", exc)
                            _errors.append(f'IP block re-apply failed: {exc}')

                        # 5. Interface masks + blocked-pool DNS hijack (only on prefix change)
                        if _prefix_changed:
                            if not reset_pi_network_masks(_changed_vlan_ids):
                                _errors.append('Pi network mask update failed')
                            try:
                                script_path = os.getenv('DNS_SCRIPT', '/scripts/dns-hijack.sh')
                                if os.path.isfile(script_path):
                                    result = subprocess.run(
                                        [script_path, "refresh-blocked-pools"],
                                        capture_output=True, text=True, timeout=30
                                    )

                                    if result.returncode == 0:
                                        if result.stdout.strip():
                                            logger.info("DNS hijack refresh output:\n%s", result.stdout.strip())
                                        logger.info("Blocked-pool DNS hijack rules refreshed after prefix change")
                                    else:
                                        logger.warning(
                                            "Failed to refresh blocked-pool DNS hijack (exit=%s)\nSTDOUT:\n%s\nSTDERR:\n%s",
                                            result.returncode,
                                            result.stdout.strip() or '<empty>',
                                            result.stderr.strip() or '<empty>'
                                        )
                                else:
                                    logger.warning("DNS hijack script not found: %s", script_path)
                            except Exception as exc:
                                logger.warning("Error refreshing blocked-pool DNS hijack: %s", exc)

                        # 6. Restart Kea
                        try:
                            restart_kea_container()
                        except Exception as exc:
                            logger.warning("BG Kea restart failed: %s", exc)
                            _errors.append(f'Kea restart: {exc}')

                    except Exception as exc:
                        logger.error("BG VLAN push raised: %s", exc)
                        _errors.append(str(exc))

            except Exception as exc:
                logger.error("BG VLAN push raised: %s", exc)
                _errors.append(str(exc))

            finally:
                if rdb:
                    try:
                        rdb.set(
                            f'vlan_push_job:{_push_job_id}',
                            json.dumps({
                                'state': 'done',
                                'ok': not _errors,
                                'errors': _errors,
                            }),
                            ex=120,
                        )
                    except Exception:
                        pass

        threading.Thread(target=_background_vlan_push, daemon=True).start()

        flash(
            'VLAN configuration saved. Switch and Kea updates are being applied in the background.',
            'success',
        )
        for message in warnings:
            flash(message, 'warning')
        logger.info("Admin updated VLAN configuration (background push started)")
        return redirect(url_for('admin.vlans.vlan_config'))

    # GET
    vlan_map     = get_vlan_map()
    prefix_map   = get_vlan_prefix_map()
    mgmt_vlan_id = get_management_vlan_id()
    # Keep the management VLAN on this page so its ISP router can be changed.
    # wired_unregistered stays off the form; it is not an ISP-routed user VLAN.
    vlan_entries = [
        e for e in get_vlan_entries()
        if e.status != WIRED_UNREGISTERED_STATUS
    ]
    if not any(e.vlan_id == mgmt_vlan_id for e in vlan_entries):
        from types import SimpleNamespace
        vlan_entries.append(SimpleNamespace(
            status='management',
            vlan_id=mgmt_vlan_id,
            display_name='Management',
            ssid=None,
            wired_enabled=False,
            require_password=False,
            allow_doh=False,
            isp_router_id=None,
            visible_vlans='',
        ))
        vlan_entries.sort(key=lambda e: e.vlan_id or 0)
    valid_vlan_ids = parse_valid_vlan_ids()
    isp_routers  = ISPRouter.query.order_by(ISPRouter.id).all()

    kea_config_json = None
    kea_config_path = os.getenv('KEA_CONFIG_PATH', '/kea/config/dhcp4.json')
    try:
        with open(kea_config_path, 'r', encoding='utf-8') as _f:
            kea_config_json = _f.read()
    except OSError:
        pass

    return render_template(
        'admin_vlan_config.html',
        vlan_map=vlan_map,
        vlan_entries=vlan_entries,
        valid_vlan_ids=valid_vlan_ids,
        fixed_statuses=FIXED_VLAN_STATUSES,
        prefix_map=prefix_map,
        prefix_choices=POOL_PREFIX_CHOICES,
        prefix_statuses=POOL_PREFIX_STATUSES,
        isp_routers=isp_routers,
        kea_config_json=kea_config_json,
        vlan_push_job_id=session.get('vlan_push_job_id'),
        switch_hosts=get_switch_hosts(),
        cached_switch_config=_load_switch_config_cache(),
    )


# ---------------------------------------------------------------------------
# Kea config API
# ---------------------------------------------------------------------------

@vlans_bp.route('/api/admin/kea-config')
@login_required
@permission_required('manage_vlans')
def kea_config_api():
    """Return the current Kea dhcp4.json content as plain text."""
    kea_config_path = os.getenv('KEA_CONFIG_PATH', '/kea/config/dhcp4.json')
    try:
        with open(kea_config_path, 'r', encoding='utf-8') as _f:
            return _f.read(), 200, {'Content-Type': 'text/plain; charset=utf-8'}
    except OSError:
        return '', 404, {'Content-Type': 'text/plain'}


# ---------------------------------------------------------------------------
# VLAN push status polling
# ---------------------------------------------------------------------------

@vlans_bp.route('/api/admin/vlan-push-status')
@login_required
def vlan_push_status():
    """Return the status of the most recent background VLAN push job."""
    job_id = session.get('vlan_push_job_id')
    if not job_id:
        return jsonify({'state': 'none'})
    rdb = _pihole_redis()
    if not rdb:
        return jsonify({'state': 'error'})
    try:
        raw = rdb.get(f'vlan_push_job:{job_id}')
        if not raw:
            session.pop('vlan_push_job_id', None)
            return jsonify({'state': 'expired'})
        data = json.loads(raw)
        if data.get('state') == 'done':
            session.pop('vlan_push_job_id', None)
        return jsonify(data)
    except Exception:
        return jsonify({'state': 'error'})





# ---------------------------------------------------------------------------
# Switch current configuration API (with persistent DB cache)
# ---------------------------------------------------------------------------

_SWITCH_CONFIG_CACHE_KEY = 'switch_current_config_cache'


def _format_config_timestamp(iso_str: str | None) -> str | None:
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


def _load_switch_config_cache() -> dict | None:
    """Load the last cached 'display current-configuration' snapshot from Setting."""
    try:
        raw = Setting.get_value(_SWITCH_CONFIG_CACHE_KEY)
        if not raw:
            return None
        payload = json.loads(raw)
        configs = payload.get('configs')
        fetched_at = payload.get('fetched_at')
        if not isinstance(configs, dict) or not configs:
            return None
        hosts = get_switch_hosts()
        if hosts:
            ordered = {h: configs[h] for h in hosts if h in configs}
            for h, cfg in configs.items():
                if h not in ordered:
                    ordered[h] = cfg
            configs = ordered
        return {
            'cached': True,
            'fetched_at': fetched_at,
            'fetched_at_display': _format_config_timestamp(fetched_at),
            'configs': configs,
            'errors': {},
        }
    except Exception as exc:
        logger.warning("Failed to load switch config cache: %s", exc)
        return None


def _save_switch_config_cache(configs: dict, fetched_at_iso: str) -> None:
    """Persist the latest switch configuration snapshot in Setting."""
    try:
        serialized = json.dumps({'fetched_at': fetched_at_iso, 'configs': configs})
        setting = Setting.query.get(_SWITCH_CONFIG_CACHE_KEY)
        if setting is None:
            setting = Setting(key=_SWITCH_CONFIG_CACHE_KEY, value=serialized)
            db.session.add(setting)
        else:
            setting.value = serialized
        db.session.commit()
    except Exception as exc:
        logger.warning("Failed to save switch config cache: %s", exc)
        db.session.rollback()


@vlans_bp.route('/api/admin/switch-current-config')
@login_required
@permission_required('manage_vlans')
def switch_current_config():
    """Return 'display current-configuration' from all HP5130 switches.

    Supports ``?cached=1`` to return the cached snapshot immediately; otherwise
    queries all switches in parallel, updates the persistent cache, and returns
    the fresh output with its capture timestamp.
    """
    from core.switch import run_switch_command

    if request.args.get('cached', '').strip().lower() in ('1', 'true', 'yes'):
        cached = _load_switch_config_cache()
        if cached:
            return jsonify(cached)
        return jsonify({
            'cached': True,
            'fetched_at': None,
            'fetched_at_display': None,
            'configs': {},
            'errors': {},
        })

    hosts = get_switch_hosts()
    previous = _load_switch_config_cache() or {}
    prev_configs = previous.get('configs') or {}

    def _fetch_one(host):
        return host, run_switch_command(host, 'display current-configuration', disable_paging=True)

    live_outputs = {}
    if hosts:
        with ThreadPoolExecutor(max_workers=max(1, min(len(hosts), 4))) as pool:
            for host, output in pool.map(_fetch_one, hosts):
                live_outputs[host] = output

    fetched_at = datetime.now(timezone.utc).isoformat()
    results = {}
    cache_to_save = dict(prev_configs)
    errors = {}
    any_success = False

    for host in hosts:
        output = live_outputs.get(host)
        if output is not None:
            results[host] = output
            cache_to_save[host] = output
            any_success = True
        else:
            errors[host] = 'Failed to retrieve configuration from this switch.'
            results[host] = prev_configs.get(host) or '# Failed to retrieve configuration from this switch.'

    if any_success:
        _save_switch_config_cache(cache_to_save, fetched_at)

    return jsonify({
        'cached': False,
        'fetched_at': fetched_at,
        'fetched_at_display': _format_config_timestamp(fetched_at),
        'configs': results,
        'errors': errors,
    })