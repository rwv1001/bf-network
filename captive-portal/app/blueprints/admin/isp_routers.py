"""
Admin — ISP Router Management (spec section 12 / CODEBASE section 7).

Routes:
  GET/POST /admin/isp-routers                          ISP router management page
  POST     /admin/push-pbr-nqa                         push PBR/NQA to all switches
  POST     /admin/push-vlan-interfaces                 push VLAN interface config
  POST     /admin/reapply-acl-blocks                   reapply ACL baseline + IP blocks
  POST     /admin/push-all-switch-config               start background full push
  GET      /admin/push-all-switch-config/status/<id>   poll job status
"""

import ipaddress
import json
import logging
import os
import threading

from concurrent.futures import ThreadPoolExecutor, as_completed

from flask import Blueprint, flash, jsonify, redirect, render_template, request, url_for
from flask_login import login_required
from sqlalchemy import text

from extensions import db
from models import ISPRouter, VlanMapping, Setting
from core.auth import permission_required
from core.network import reset_acl_baseline, reapply_all_ip_blocks
from core.hp5130_policy import write_hp5130_policy_file
from core.switch import (
    COMMON_PORT_UNDO_COMMANDS,
    expand_switch_iface_name, get_switch_hosts, get_switch_host_for_isp_router,
    run_switch_command, switch_host_for_port,
)

logger = logging.getLogger(__name__)

isp_routers_bp = Blueprint('isp_routers', __name__)


def _net_word() -> str:
    return os.getenv('NETWORK_WORD', '192.168')

def _subnet_from_gateway(gateway_ip: str, prefix: int) -> str:
    addr = ipaddress.IPv4Address(gateway_ip.strip())
    net = ipaddress.IPv4Network((int(addr), prefix), strict=False)
    return str(net)


def _parse_gateway_and_prefix(form, default_gw=None, default_prefix=24):
    raw_gw = (form.get('gateway_ip') or '').strip() or (default_gw or '')
    raw_pfx = (form.get('prefix_len') or '').strip()
    try:
        prefix = int(raw_pfx) if raw_pfx else int(default_prefix)
    except (TypeError, ValueError):
        prefix = 24
    if prefix < 8 or prefix > 30:
        raise ValueError('Prefix length must be between 8 and 30.')
    if not raw_gw:
        raise ValueError('Gateway IP is required.')
    try:
        ipaddress.IPv4Address(raw_gw)
    except ipaddress.AddressValueError as exc:
        raise ValueError(f'Invalid gateway IP: {raw_gw}') from exc
    subnet = _subnet_from_gateway(raw_gw, prefix)
    return raw_gw, prefix, subnet


def _prefix_from_subnet(subnet: str) -> int:
    try:
        return ipaddress.IPv4Network(subnet, strict=False).prefixlen
    except Exception:
        return 24


def _write_hp5130_policy_or_warn(context: str) -> bool:
    """Refresh /scripts/scriptdata/hp5130-policy.json after DB-backed config changes."""
    try:
        policy_path = write_hp5130_policy_file()
        logger.info("HP5130 policy JSON updated after %s: %s", context, policy_path)
        return True
    except Exception as exc:
        logger.exception("Failed to update HP5130 policy JSON after %s", context)
        flash(f'HP5130 policy JSON could not be written after {context}: {exc}', 'warning')
        return False


# ---------------------------------------------------------------------------
# Push-job helpers (shared temp-file approach for multi-worker gunicorn)
# ---------------------------------------------------------------------------

def _push_job_path(job_id: str):
    import re as _re
    if not _re.fullmatch(r'[0-9a-f]{32}', job_id):
        return None
    return f'/tmp/push-all-{job_id}.json'


def _push_job_write(job_id: str, data: dict) -> None:
    path = _push_job_path(job_id)
    if path:
        try:
            with open(path, 'w') as fh:
                json.dump(data, fh)
        except Exception:
            pass


def _push_job_read(job_id: str):
    path = _push_job_path(job_id)
    if not path:
        return None
    try:
        with open(path) as fh:
            return json.load(fh)
    except Exception:
        return None


# ---------------------------------------------------------------------------
# Switch config builders
# ---------------------------------------------------------------------------


def _pbr_local_acl_lines() -> list:
    """ACL 3001: traffic that must use normal routing, not PBR.

    Covers internal-to-internal, internal-to-ISP-LAN, and ISP-LAN-to-internal.
    A host on 192.168.1.0/24 reaching 10.7.99.31 arrives on a PBR VLAN with a
    source outside 10.7.0.0/16; without the reverse rules, PBR sends it back
    to the ISP gateway and it loops.
    """
    net = f"{_net_word()}.0.0 0.0.255.255"
    lines = [
        'undo acl advanced 3001',
        'acl advanced 3001',
        ' description PBR-local-traffic-normal-routing',
        f' rule 10 permit ip source {net} destination {net}',
    ]
    rule = 20
    isp_subnets = []
    for router in ISPRouter.query.order_by(ISPRouter.id).all():
        try:
            network = ipaddress.ip_network(router.subnet, strict=False)
        except (TypeError, ValueError):
            continue
        isp_subnets.append(f"{network.network_address} {network.hostmask}")
    for subnet in isp_subnets:
        lines.append(f' rule {rule} permit ip source {net} destination {subnet}')
        rule += 10
    for subnet in isp_subnets:
        lines.append(f' rule {rule} permit ip source {subnet} destination {net}')
        rule += 10
    lines.append('quit')
    return lines


def _build_isp_router_switch_config(router: ISPRouter, switch_host: str) -> str:
    last_octet = int(switch_host.split('.')[-1])
    net = ipaddress.IPv4Network(router.subnet, strict=False)
    host_ip = str(ipaddress.IPv4Address(int(net.network_address) + last_octet))
    if ipaddress.IPv4Address(host_ip) >= net.broadcast_address:
        host_ip = str(ipaddress.IPv4Address(int(net.network_address) + 2))
    netmask = str(net.netmask)
    pbr_name   = router.pbr_name
    nqa_name   = pbr_name.lower().replace('-', '').replace(' ', '_')
    track_id   = router.id
    name_upper = router.name.upper().replace(' ', '_')

    assigned_vlans = [
        m.vlan_id for m in
        VlanMapping.query.filter_by(isp_router_id=router.id).all()
    ]

    # ISP VLANs must be transparent to hosts on the ISP LAN (static IPs
    # included), so ARP detection is never enabled on them. 'undo' also
    # cleans up switches configured before this change. DHCP snooping stays
    # enabled: hybrid wired ports can MAC-VLAN a device into an ISP VLAN and
    # their IP source guard needs the bindings. ISP access ports and trunks
    # are DHCP-snooping trusted, so this does not filter them.
    lines = [
        'system-view',
        f'vlan {router.vlan_id}',
        f' description UPLINK-TO-{name_upper}',
        ' undo arp detection enable',
        'quit',
        f'dhcp snooping enable vlan {router.vlan_id}',
        f'vlan {router.vlan_id}',
        ' dhcp snooping binding record',
        'quit',
        f'interface Vlan-interface{router.vlan_id}',
        f' description UPLINK-TO-{name_upper}',
        f' ip address {host_ip} {netmask}',
        'quit',
        *_pbr_local_acl_lines(),
        *[cmd for vlan_id in assigned_vlans for cmd in (
            f'interface Vlan-interface{vlan_id}',
            ' undo ip policy-based-route',
            'quit',
        )],
        f'undo policy-based-route {pbr_name}',
        f'undo track {track_id}',
        f'undo nqa schedule admin {nqa_name}',
        f'undo nqa entry admin {nqa_name}',
        f'nqa entry admin {nqa_name}',
        ' type icmp-echo',
        f' destination ip {router.gateway_ip}',
        ' frequency 5',
        ' reaction 1 checked-element probe-fail threshold-type consecutive 3 action-type trigger-only',
        'quit',
        f'nqa schedule admin {nqa_name} start-time now lifetime forever',
        f'track {track_id} nqa entry admin {nqa_name} reaction 1',
        f'policy-based-route {pbr_name} deny node 5',
        ' if-match acl 3001',
        'quit',
        f'policy-based-route {pbr_name} permit node 10',
        f' apply next-hop {router.gateway_ip} track {track_id}',
        'quit',
        *[cmd for vlan_id in assigned_vlans for cmd in (
            f'interface Vlan-interface{vlan_id}',
            f' ip policy-based-route {pbr_name}',
            'quit',
        )],
        'quit',
        'save force',
    ]
    return '\n'.join(lines)


def _build_isp_router_port_config(port_name: str, router: ISPRouter) -> str:
    expanded   = expand_switch_iface_name(port_name)
    name_upper = router.name.upper().replace(' ', '_')
    external_vlans_raw = os.getenv('EXTERNAL_VLANS', '')
    external_vlans_list = ' '.join(v for v in external_vlans_raw.split(',') if v.strip())

    lines = [
        'system-view',
        f'interface {expanded}',
    ] + COMMON_PORT_UNDO_COMMANDS + [
        f'interface {expanded}',
        f' description TRUNK-TO-{name_upper}',
        ' port link-type trunk',
        ' port trunk permit vlan 1',
        f' port trunk permit vlan {router.vlan_id}',
        f' port trunk pvid vlan {router.vlan_id}',
    ]
    if external_vlans_list:
        lines.append(f' port trunk permit vlan {external_vlans_list}')
    lines += [
        ' dhcp snooping trust',
        ' arp detection trust',
        'quit',
        'quit',
        'save force',
    ]
    return '\n'.join(lines)


def _build_isp_router_block_acl(acl_number: int, router: ISPRouter,
                                  excluded_subnets: list) -> str:
    lines = ['system-view', f'acl advanced {acl_number}']
    for rule_num in range(50, 100):
        lines.append(f' undo rule {rule_num}')
    for i, (network, wildcard) in enumerate(excluded_subnets):
        lines.append(f' rule {50 + i} deny ip source {network} {wildcard}')
    lines.extend(['quit', 'quit', 'save force'])
    return '\n'.join(lines)


def _build_remove_isp_router_full(router: ISPRouter) -> str:
    return '\n'.join([
        'system-view',
        f'undo policy-based-route {router.pbr_name}',
        f'undo interface Vlan-interface{router.vlan_id}',
        f'undo vlan {router.vlan_id}',
        f'undo dhcp snooping enable vlan {router.vlan_id}',
        'quit',
        'save force',
    ])


def _build_remove_isp_router_vlan(vlan_id: int) -> str:
    return '\n'.join([
        'system-view',
        f'undo interface Vlan-interface{vlan_id}',
        f'undo vlan {vlan_id}',
        f'undo dhcp snooping enable vlan {vlan_id}',
        'quit',
        'save force',
    ])


def _build_remove_isp_router_pbr(pbr_name: str) -> str:
    return '\n'.join([
        'system-view',
        f'undo policy-based-route {pbr_name}',
        'quit',
        'save force',
    ])


def _build_pbr_undo_next_hop(pbr_name: str, old_gateway_ip: str) -> str:
    return '\n'.join([
        'system-view',
        f'policy-based-route {pbr_name} permit node 10',
        f' undo apply next-hop {old_gateway_ip}',
        'quit',
        'quit',
        'save force',
    ])


def _build_vlan_pbr_assign(vlan_id: int, pbr_name: str) -> str:
    return '\n'.join([
        'system-view',
        f'interface Vlan-interface{vlan_id}',
        ' undo ip policy-based-route',
        f' ip policy-based-route {pbr_name}',
        'quit',
        'quit',
        'save force',
    ])


def _build_vlan_pbr_remove(vlan_id: int, pbr_name: str) -> str:
    return '\n'.join([
        'system-view',
        f'interface Vlan-interface{vlan_id}',
        f' undo ip policy-based-route {pbr_name}',
        'quit',
        'quit',
        'save force',
    ])


def _build_reset_port_config(port_name: str) -> str:
    expanded = expand_switch_iface_name(port_name)
    return '\n'.join([
        'system-view',
        f'interface {expanded}',
        ] + COMMON_PORT_UNDO_COMMANDS + [
        # The undo block ends in system view. Without this the second quit
        # logs out, dropping 'save force' and any commands combined after it.
        f'interface {expanded}',
        'quit',
        'quit',
        'save force',
    ])


def _build_isl_trunk_add_vlan(isl_port: str, vlan_id: int) -> str:
    return '\n'.join([
        'system-view',
        f'interface {isl_port}',
        f' port trunk permit vlan {vlan_id}',
        'quit',
        'quit',
        'save force',
    ])


def _build_isl_trunk_remove_vlan(isl_port: str, vlan_id: int) -> str:
    return '\n'.join([
        'system-view',
        f'interface {isl_port}',
        f' undo port trunk permit vlan {vlan_id}',
        'quit',
        'quit',
        'save force',
    ])


# ---------------------------------------------------------------------------
# Internal action helpers
# ---------------------------------------------------------------------------

def _combine_switch_cmds(*cfgs: str) -> str:
    """Combine multiple HP5130 command blocks into one SSH session with a single save."""
    parts = []
    for cfg in cfgs:
        lines = cfg.rstrip().splitlines()
        while lines and lines[-1].strip() in ('save force', ''):
            lines.pop()
        if lines:
            parts.append('\n'.join(lines))
    return '\n'.join(parts) + '\nsave force'


def _parse_port_value(raw: str) -> tuple:
    """Parse 'host|port' form value; falls back to switch_host_for_port for plain port names."""
    if raw and '|' in raw:
        host, _, port = raw.partition('|')
        return host.strip(), port.strip()
    return switch_host_for_port(raw), raw


def _port_role(host: str, port: str) -> str:
    row = db.session.execute(
        text("SELECT port_role FROM switch_ports WHERE switch_host=:h AND port_name=:p"),
        {'h': host, 'p': port},
    ).fetchone()
    return (row[0] if row else '') or ''


def _mark_uplink(host: str, port: str, router_name: str) -> None:
    db.session.execute(text("""
        UPDATE switch_ports
        SET port_role = 'uplink_udm',
            port_description = :desc,
            last_updated = NOW()
        WHERE switch_host = :host AND port_name = :port
    """), {
        'host': host,
        'port': port,
        'desc': f'UPLINK-TO-{router_name.upper()}',
    })


def _clear_uplink(host: str, port: str) -> None:
    """Unclassify the previous ISP port, whatever role it currently has."""
    if not host or not port:
        return
    db.session.execute(text("""
        UPDATE switch_ports
        SET port_role = 'unknown', last_updated = NOW()
        WHERE switch_host = :host AND port_name = :port
    """), {'host': host, 'port': port})



def push_pbr_nqa_to_switches() -> bool:
    """
    Push full ISP router PBR + NQA tracking config for all routers to all switches.
    Also applies egress block ACLs on each ISP uplink SVI.
    Returns True if all switches succeeded.
    """
    switch_hosts = get_switch_hosts()
    if not switch_hosts:
        logger.warning("push_pbr_nqa_to_switches: no SWITCH_HOSTS configured")
        return True

    routers = ISPRouter.query.all()
    if not routers:
        return True

    # Build router_id → [(network_addr, wildcard), ...] for all assigned VLANs
    router_subnets = {}
    for vlan in VlanMapping.query.filter(VlanMapping.isp_router_id.isnot(None)).all():
        prefix_raw = Setting.get_value(f'vlan_prefix_{vlan.status}', '24')
        try:
            prefix = int(prefix_raw)
        except (TypeError, ValueError):
            prefix = 24
        try:
            net = ipaddress.IPv4Network(
                f'{_net_word()}.{vlan.vlan_id}.0/{prefix}', strict=False)
            network_addr = str(net.network_address)
            wildcard     = str(ipaddress.IPv4Address(int(net.hostmask)))
        except ValueError:
            continue
        router_subnets.setdefault(vlan.isp_router_id, []).append((network_addr, wildcard))

    tasks = []
    for router in routers:
        for host in switch_hosts:
            cfg = _build_isp_router_switch_config(router, host)
            tasks.append((f'{host}/{router.pbr_name}', host, cfg))

        excluded = []
        for other_router in routers:
            if other_router.id != router.id:
                excluded.extend(router_subnets.get(other_router.id, []))
        acl_number = 3950 + router.id
        block_cfg  = _build_isp_router_block_acl(acl_number, router, excluded)
        for host in switch_hosts:
            tasks.append((f'{host}/{router.pbr_name}/block-acl', host, block_cfg))

    failed = []
    with ThreadPoolExecutor(max_workers=len(tasks) or 1) as executor:
        future_to_label = {
            executor.submit(run_switch_command, host, cfg): label
            for label, host, cfg in tasks
        }
        for future in as_completed(future_to_label):
            label = future_to_label[future]
            try:
                result = future.result()
            except Exception as exc:
                result = None
                logger.warning("push_pbr_nqa_to_switches: exception for %s: %s", label, exc)
            if result is None:
                failed.append(label)

    return len(failed) == 0


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------

@isp_routers_bp.route('/isp-routers', methods=['GET', 'POST'])
@login_required
@permission_required('manage_isp_routers')
def admin_isp_routers():
    if request.method == 'POST':
        action = request.form.get('action', '').strip()

        if action == 'add':
            name          = request.form.get('name', '').strip()
            vlan_id_raw   = request.form.get('vlan_id', '').strip()
            switch_port   = request.form.get('switch_port', '').strip() or None
            switch_host_f, switch_port = _parse_port_value(switch_port) if switch_port else ('', None)
            if not name or not vlan_id_raw:
                flash('Name and VLAN ID are required.', 'error')
                return redirect(url_for('admin.isp_routers.admin_isp_routers'))
            try:
                vlan_id = int(vlan_id_raw)
            except ValueError:
                flash('VLAN ID must be an integer.', 'error')
                return redirect(url_for('admin.isp_routers.admin_isp_routers'))
            try:
                gateway_ip, prefix_len, subnet = _parse_gateway_and_prefix(request.form)
            except ValueError as exc:
                flash(str(exc), 'error')
                return redirect(url_for('admin.isp_routers.admin_isp_routers'))
            if ISPRouter.query.filter_by(name=name).first():
                flash(f'A router named "{name}" already exists.', 'error')
                return redirect(url_for('admin.isp_routers.admin_isp_routers'))
            if switch_port and not switch_host_f:
                flash('Choose the switch as well as the port. The same port name exists on more than one switch.', 'error')
                return redirect(url_for('admin.isp_routers.admin_isp_routers'))
            if switch_port and switch_host_f and _port_role(switch_host_f, switch_port) == 'inter_switch':
                flash(f'{switch_host_f} {switch_port} is an inter-switch link. Choose another port.', 'error')
                return redirect(url_for('admin.isp_routers.admin_isp_routers'))
            nat_logger_type = request.form.get('nat_logger_type', 'none').strip()
            if nat_logger_type not in ('none', 'udm', 'openwrt', 'opnsense', 'linux_5g'):
                nat_logger_type = 'none'
            is_multi_sim = bool(request.form.get('is_multi_sim')) or (nat_logger_type == 'linux_5g')
            router = ISPRouter(
                name=name, subnet=subnet, vlan_id=vlan_id,
                gateway_ip=gateway_ip,
                switch_port=switch_port, switch_host=switch_host_f,
                dhcp_snooping_trust=True, nat_logger_type=nat_logger_type,
                is_multi_sim=is_multi_sim,
            )
            db.session.add(router)
            db.session.commit()
            policy_ok = _write_hp5130_policy_or_warn('adding ISP router')

            host_cmds = {}
            for host in get_switch_hosts():
                host_cmds.setdefault(host, []).append(_build_isp_router_switch_config(router, host))

            active_hosts = set(get_switch_hosts())
            isl_rows = db.session.execute(text(
                "SELECT switch_host, port_name FROM switch_ports WHERE port_role = 'inter_switch'"
            )).fetchall()
            for isl_host, isl_port in isl_rows:
                if isl_host not in active_hosts:
                    continue
                host_cmds.setdefault(isl_host, []).append(
                    _build_isl_trunk_add_vlan(expand_switch_iface_name(isl_port), router.vlan_id)
                )

            if switch_port and switch_host_f:
                _mark_uplink(switch_host_f, switch_port, router.name)
                db.session.commit()
                host_cmds.setdefault(switch_host_f, []).append(
                    _build_isp_router_port_config(switch_port, router)
                )

            failed_hosts = []
            for host, cfgs in host_cmds.items():
                if run_switch_command(host, _combine_switch_cmds(*cfgs)) is None:
                    failed_hosts.append(host)
            if failed_hosts:
                flash(f'Switch config push failed for: {", ".join(failed_hosts)}', 'warning')

            if policy_ok:
                def _bg_add():
                    from app import app as _app
                    with _app.app_context():
                        try:
                            reset_acl_baseline()
                            reapply_all_ip_blocks()
                        except Exception:
                            logger.exception("Background ACL push failed after adding ISP router")
                threading.Thread(target=_bg_add, daemon=True).start()
            else:
                flash('ACL baseline was not pushed because the HP5130 policy JSON is stale.', 'warning')
            net = ipaddress.IPv4Network(router.subnet, strict=False)
            switch_hosts = get_switch_hosts()
            last = int((switch_hosts[0] if switch_hosts else '0.0.0.2').split('.')[-1])
            switch_svi = str(ipaddress.IPv4Address(int(net.network_address) + last))
            net = ipaddress.IPv4Network(router.subnet, strict=False)
            switch_hosts = get_switch_hosts()
            last = int((switch_hosts[0] if switch_hosts else '0.0.0.2').split('.')[-1])
            switch_svi = str(ipaddress.IPv4Address(int(net.network_address) + last))
            flash(
                f'ISP router "{name}" added. '
                f'⚠ Set the router LAN IP to {router.gateway_ip} and add a '
                f'static route: Target {_net_word()}.0.0 / Mask 255.255.0.0 / '
                f'Gateway {switch_svi} on the router.',
                'success',
            )
            return redirect(url_for('admin.isp_routers.admin_isp_routers'))

        elif action == 'update':
            router = ISPRouter.query.get_or_404(request.form.get('router_id'))
            old_port        = router.switch_port
            old_switch_host = router.switch_host
            old_vlan_id     = router.vlan_id
            old_pbr_name    = router.pbr_name
            old_gateway_ip = router.gateway_ip
            router.name = request.form.get('name', router.name).strip()


            if router.vlan_id != 1:
                try:
                    new_vlan_id = int(request.form.get('vlan_id', router.vlan_id))
                    if 2 <= new_vlan_id <= 7:
                        router.vlan_id = new_vlan_id
                except (ValueError, TypeError):
                    pass
            try:
                gateway_ip, prefix_len, subnet = _parse_gateway_and_prefix(
                    request.form,
                    default_gw=router.gateway_ip,
                    default_prefix=_prefix_from_subnet(router.subnet),
                )
            except ValueError as exc:
                flash(str(exc), 'error')
                return redirect(url_for('admin.isp_routers.admin_isp_routers'))
            router.gateway_ip = gateway_ip
            router.subnet = subnet
            new_port_raw       = request.form.get('switch_port', '').strip() or None
            new_switch_host_f, new_port = _parse_port_value(new_port_raw) if new_port_raw else ('', None)
            router.switch_port = new_port
            router.switch_host = new_switch_host_f
            router.dhcp_snooping_trust = True
            new_nat = request.form.get('nat_logger_type', router.nat_logger_type).strip()
            if new_nat in ('none', 'udm', 'openwrt', 'opnsense', 'linux_5g'):
                router.nat_logger_type = new_nat
            if 'is_multi_sim_present' in request.form:
                router.is_multi_sim = bool(request.form.get('is_multi_sim'))
            elif router.nat_logger_type == 'linux_5g':
                router.is_multi_sim = True
            vlan_changed = old_vlan_id != router.vlan_id
            host_changed = (old_switch_host or '') != (new_switch_host_f or '')
            # Same port name on a different switch is still a move. GE1/0/47 on
            # 10.7.99.31 and GE1/0/47 on 10.7.99.32 are different ports.
            port_changed = old_port != new_port or host_changed
            new_host     = get_switch_host_for_isp_router(router)

            if new_port and not new_host:
                db.session.rollback()
                flash('Choose the switch as well as the port. The same port name exists on more than one switch.', 'error')
                return redirect(url_for('admin.isp_routers.admin_isp_routers'))
            if new_port and new_host and _port_role(new_host, new_port) == 'inter_switch' and port_changed:
                db.session.rollback()
                flash(f'{new_host} {new_port} is an inter-switch link. Choose another port.', 'error')
                return redirect(url_for('admin.isp_routers.admin_isp_routers'))

            # DB: update switch_ports port roles before sending switch commands
            if old_port and port_changed:
                _old_host = old_switch_host or ''
                _clear_uplink(_old_host, old_port)
            if new_port and new_host:
                _mark_uplink(new_host, new_port, router.name)
            db.session.commit()

            policy_ok = _write_hp5130_policy_or_warn('updating ISP router')

            # Collect commands per host, then send one SSH session per host
            host_cmds = {}

            if old_pbr_name != router.pbr_name:
                for host in get_switch_hosts():
                    host_cmds.setdefault(host, []).append(_build_remove_isp_router_pbr(old_pbr_name))

            if vlan_changed:
                old_gw = router.gateway_ip
                for host in get_switch_hosts():
                    host_cmds.setdefault(host, []).append(_build_pbr_undo_next_hop(router.pbr_name, old_gateway_ip))
                    host_cmds.setdefault(host, []).append(_build_remove_isp_router_vlan(old_vlan_id))

            if old_port and port_changed:
                _old_host = old_switch_host or (get_switch_hosts()[0] if get_switch_hosts() else '')
                if _old_host:
                    host_cmds.setdefault(_old_host, []).append(_build_reset_port_config(old_port))

            for host in get_switch_hosts():
                host_cmds.setdefault(host, []).append(_build_isp_router_switch_config(router, host))

            if new_port and new_host:
                if vlan_changed and not port_changed:
                    host_cmds.setdefault(new_host, []).append(_build_reset_port_config(new_port))
                host_cmds.setdefault(new_host, []).append(_build_isp_router_port_config(new_port, router))

            active_hosts = set(get_switch_hosts())
            isl_rows = db.session.execute(text(
                "SELECT switch_host, port_name FROM switch_ports WHERE port_role = 'inter_switch'"
            )).fetchall()
            for isl_host, isl_port in isl_rows:
                if isl_host not in active_hosts:
                    continue
                expanded = expand_switch_iface_name(isl_port)
                if vlan_changed:
                    host_cmds.setdefault(isl_host, []).append(_build_isl_trunk_remove_vlan(expanded, old_vlan_id))
                host_cmds.setdefault(isl_host, []).append(_build_isl_trunk_add_vlan(expanded, router.vlan_id))

            failed_hosts = []
            for host, cfgs in host_cmds.items():
                if run_switch_command(host, _combine_switch_cmds(*cfgs)) is None:
                    failed_hosts.append(host)
            if failed_hosts:
                flash(f'Switch config push failed for: {", ".join(failed_hosts)}', 'warning')

            if policy_ok:
                def _bg_update():
                    from app import app as _app
                    with _app.app_context():
                        try:
                            reset_acl_baseline()
                            reapply_all_ip_blocks()
                        except Exception:
                            logger.exception("Background ACL push failed after updating ISP router")
                threading.Thread(target=_bg_update, daemon=True).start()
                flash(f'ISP router "{router.name}" updated. Switch and ACL updates are being applied in the background.', 'success')
            else:
                flash(f'ISP router "{router.name}" updated. ACL baseline skipped — HP5130 policy JSON could not be written.', 'warning')
            return redirect(url_for('admin.isp_routers.admin_isp_routers'))

        elif action == 'delete':
            router = ISPRouter.query.get_or_404(request.form.get('router_id'))
            vlan_to_remove = router.vlan_id

            host_cmds = {}

            if router.switch_port:
                port_host = router.switch_host or (get_switch_hosts()[0] if get_switch_hosts() else '')
                if port_host:
                    _clear_uplink(port_host, router.switch_port)
                    host_cmds.setdefault(port_host, []).append(_build_reset_port_config(router.switch_port))

            for host in get_switch_hosts():
                host_cmds.setdefault(host, []).append(_build_remove_isp_router_full(router))

            active_hosts = set(get_switch_hosts())
            isl_rows = db.session.execute(text(
                "SELECT switch_host, port_name FROM switch_ports WHERE port_role = 'inter_switch'"
            )).fetchall()
            for isl_host, isl_port in isl_rows:
                if isl_host not in active_hosts:
                    continue
                host_cmds.setdefault(isl_host, []).append(
                    _build_isl_trunk_remove_vlan(expand_switch_iface_name(isl_port), vlan_to_remove)
                )

            deleted_name = router.name
            db.session.delete(router)
            db.session.commit()

            failed_hosts = []
            for host, cfgs in host_cmds.items():
                if run_switch_command(host, _combine_switch_cmds(*cfgs)) is None:
                    failed_hosts.append(host)
            if failed_hosts:
                flash(f'Switch config push failed for: {", ".join(failed_hosts)}', 'warning')

            _write_hp5130_policy_or_warn('deleting ISP router')
            flash(f'ISP router "{deleted_name}" deleted.', 'success')
            return redirect(url_for('admin.isp_routers.admin_isp_routers'))

        elif action == 'update_sim_policy':
            import json as _json
            from core.router_5g import (
                SIM_STATUS_VALUES,
                default_sim_location,
                get_sim_slots,
                parse_sim_expiry_date,
            )

            router = ISPRouter.query.get_or_404(request.form.get('router_id'))
            mode = request.form.get('sim_switch_mode', 'manual').strip()
            if mode not in ('manual', 'periodic', 'quota', 'both'):
                mode = 'manual'
            router.sim_switch_mode = mode
            router.modem_model = (request.form.get('modem_model') or '').strip() or router.modem_model

            raw_count = (request.form.get('sim_count') or '').strip()
            if raw_count.isdigit():
                router.sim_count = max(2, min(16, int(raw_count)))

            existing_by_slot = {sl['slot']: sl for sl in get_sim_slots(router)}

            # Save per-SIM slot labels, APNs, physical locations, status/expiry, data limits & auto-switch flags
            slots_out = []
            for s in range(1, router.sim_count + 1):
                prev = existing_by_slot.get(s, {})
                board = (s - 1) // 2 + 1
                board_slot = (s - 1) % 2 + 1
                lbl = (request.form.get(f'slot_{s}_label') or '').strip()
                apn = (request.form.get(f'slot_{s}_apn') or '').strip()
                loc = (request.form.get(f'slot_{s}_location') or '').strip() or default_sim_location(board, board_slot)

                sim_status = (request.form.get(f'slot_{s}_status') or prev.get('sim_status') or 'no_expiry').strip()
                if sim_status not in SIM_STATUS_VALUES:
                    sim_status = 'no_expiry'

                raw_exp = (request.form.get(f'slot_{s}_expiry_date') or '').strip()
                expiry_date = None
                if sim_status == 'expires':
                    parsed_exp = parse_sim_expiry_date(raw_exp)
                    if parsed_exp is None:
                        flash(f'SIM {s}: please provide a valid expiry date (YYYY-MM-DD) when status is "Expires on date".', 'error')
                        return redirect(url_for('admin.isp_routers.admin_isp_routers'))
                    expiry_date = parsed_exp.isoformat()

                raw_limit = (request.form.get(f'slot_{s}_data_limit_gb') or '').strip()
                data_limit_gb = None
                if sim_status != 'empty' and raw_limit:
                    try:
                        lim = float(raw_limit)
                        if lim <= 0:
                            raise ValueError()
                        data_limit_gb = lim
                    except ValueError:
                        flash(f'SIM {s}: data limit (GB) must be a positive number.', 'error')
                        return redirect(url_for('admin.isp_routers.admin_isp_routers'))

                data_used_gb = 0.0 if sim_status == 'empty' else float(prev.get('data_used_gb') or 0.0)
                usage_reset_at = None if sim_status == 'empty' else prev.get('usage_reset_at')
                enabled = False if sim_status == 'empty' else (
                    bool(request.form.get(f'slot_{s}_enabled')) if f'slot_{s}_present' in request.form else True
                )
                slots_out.append({
                    'slot': s,
                    'label': lbl or f'Board {board} – SIM {board_slot}',
                    'apn': apn,
                    'location': loc,
                    'sim_status': sim_status,
                    'expiry_date': expiry_date,
                    'data_limit_gb': data_limit_gb,
                    'data_used_gb': data_used_gb,
                    'usage_reset_at': usage_reset_at,
                    'enabled': enabled,
                })
            router.sim_slots_json = _json.dumps(slots_out)
            # Keep legacy sim1/sim2 columns in sync for convenience
            if len(slots_out) >= 1:
                router.sim1_label = slots_out[0]['label'] or None
                router.sim1_apn = slots_out[0]['apn'] or None
            if len(slots_out) >= 2:
                router.sim2_label = slots_out[1]['label'] or None
                router.sim2_apn = slots_out[1]['apn'] or None

            raw_day = (request.form.get('sim_switch_day') or '').strip()
            if raw_day.isdigit():
                router.sim_switch_day = max(1, min(28, int(raw_day)))
            elif not raw_day:
                router.sim_switch_day = None

            raw_time = (request.form.get('sim_switch_time') or '').strip()
            if raw_time and len(raw_time) == 5 and raw_time[2] == ':':
                router.sim_switch_time = raw_time
            elif not raw_time:
                router.sim_switch_time = '03:00'

            raw_quota = (request.form.get('sim_quota_gb') or '').strip()
            try:
                q = float(raw_quota) if raw_quota else None
                router.sim_quota_gb = q if (q is not None and q > 0) else None
            except ValueError:
                flash('Quota (GB) must be a positive number.', 'error')
                return redirect(url_for('admin.isp_routers.admin_isp_routers'))

            metric = request.form.get('sim_quota_metric', 'total').strip()
            router.sim_quota_metric = metric if metric in ('total', 'download', 'upload') else 'total'

            window = request.form.get('sim_quota_window', 'rolling_30d').strip()
            router.sim_quota_window = window if window in ('rolling_30d', 'billing_cycle') else 'rolling_30d'

            raw_bday = (request.form.get('sim_billing_day') or '1').strip()
            router.sim_billing_day = max(1, min(28, int(raw_bday))) if raw_bday.isdigit() else 1

            db.session.commit()
            flash(f'Multi-SIM switching policy saved for "{router.name}" ({router.sim_count} SIM slots).', 'success')
            return redirect(url_for('admin.isp_routers.admin_isp_routers'))

        elif action == 'reset_sim_slot':
            import json as _json
            from datetime import datetime as _dt
            from core.router_5g import get_sim_slots

            router = ISPRouter.query.get_or_404(request.form.get('router_id'))
            try:
                slot_num = int(request.form.get('slot', 0))
            except ValueError:
                slot_num = 0
            slots = get_sim_slots(router)
            found = False
            now_iso = _dt.utcnow().isoformat()
            for sl in slots:
                if sl['slot'] == slot_num:
                    sl['data_used_gb'] = 0.0
                    sl['usage_reset_at'] = now_iso
                    found = True
                    break
            if found:
                router.sim_slots_json = _json.dumps(slots)
                db.session.commit()
                flash(f'Reset data usage counter for "{router.name}" SIM {slot_num}.', 'success')
            else:
                flash(f'Invalid SIM slot {slot_num}.', 'error')
            return redirect(url_for('admin.isp_routers.admin_isp_routers'))

        elif action == 'switch_sim':
            import json as _json
            from datetime import datetime as _dt
            from core.router_5g import (
                BYTES_PER_GB,
                accumulate_active_sim_usage,
                compute_slot_active_period_start,
                get_sim_slots,
                switch_5g_router_sim,
            )
            from blueprints.admin.traffic import query_isp_router_usage_bytes

            router = ISPRouter.query.get_or_404(request.form.get('router_id'))
            try:
                target_sim = int(request.form.get('target_sim', 1))
            except ValueError:
                target_sim = 1
            res = switch_5g_router_sim(router, target_sim)
            if res.get('ok'):
                now_utc = _dt.utcnow()
                slots = get_sim_slots(router)
                prev_active = router.active_sim
                if int(res.get('active_sim') or target_sim) != prev_active:
                    active_slot = next((s for s in slots if s['slot'] == prev_active), None)
                    seg_start = compute_slot_active_period_start(
                        now_utc,
                        last_switched_at=router.sim_last_switched_at,
                        usage_reset_at=active_slot.get('usage_reset_at') if active_slot else None,
                        created_at=getattr(router, 'created_at', None),
                    )
                    seg_u = query_isp_router_usage_bytes(router.id, seg_start)
                    metric = router.sim_quota_metric or 'total'
                    seg_bytes = (
                        seg_u['download_bytes'] if metric == 'download'
                        else seg_u['upload_bytes'] if metric == 'upload'
                        else seg_u['total_bytes']
                    )
                    slots = accumulate_active_sim_usage(slots, prev_active, seg_bytes / BYTES_PER_GB)
                    router.sim_slots_json = _json.dumps(slots)
                router.active_sim = int(res.get('active_sim') or target_sim)
                if res.get('sim_count') and int(res['sim_count']) >= 2:
                    router.sim_count = int(res['sim_count'])
                if res.get('model') and res['model'] != 'unknown':
                    router.modem_model = res['model']
                router.sim_last_switched_at = now_utc
                db.session.commit()
                oper = res.get('operator') or 'connecting…'
                flash(
                    f'Switched "{router.name}" to SIM {router.active_sim} '
                    f'(modem={router.modem_model or "5G"}, operator={oper}, IP={res.get("wwan_ip") or "pending"}).',
                    'success',
                )
            else:
                flash(f'Failed to switch SIM on "{router.name}": {res.get("error")}', 'error')
            return redirect(url_for('admin.isp_routers.admin_isp_routers'))

        elif action == 'check_sim_status':
            from core.router_5g import get_5g_router_status

            router = ISPRouter.query.get_or_404(request.form.get('router_id'))
            res = get_5g_router_status(router)
            if res.get('ok'):
                if res.get('sim_count') and int(res['sim_count']) >= 2:
                    router.sim_count = int(res['sim_count'])
                if res.get('active_sim') and 1 <= int(res['active_sim']) <= router.sim_count:
                    router.active_sim = int(res['active_sim'])
                if res.get('model') and res['model'] != 'unknown':
                    router.modem_model = res['model']
                db.session.commit()
                flash(
                    f'"{router.name}" status: Boards={res.get("modem_count", 1)}, '
                    f'SIM Slots={router.sim_count}, Model={res.get("model") or "unknown"}, '
                    f'Active SIM={router.active_sim}, Operator={res.get("operator") or "—"}, '
                    f'Signal(CSQ)={res.get("signal_csq") or "—"}, WWAN IP={res.get("wwan_ip") or "—"}.',
                    'success',
                )
            else:
                flash(f'Status check failed for "{router.name}": {res.get("error")}', 'warning')
            return redirect(url_for('admin.isp_routers.admin_isp_routers'))

    routers = ISPRouter.query.order_by(ISPRouter.id).all()
    used_vlan_ids = {r.vlan_id for r in routers}
    switch_hosts  = get_switch_hosts()

    # Compute current-period usage and SIM slot list per multi-SIM router for display
    from datetime import datetime as _dt, timezone as _tz
    from zoneinfo import ZoneInfo
    from core.router_5g import (
        BYTES_PER_GB,
        compute_quota_window_start,
        compute_slot_active_period_start,
        get_sim_slots,
        is_sim_expired,
        parse_sim_expiry_date,
        slot_effective_used_gb,
    )
    from blueprints.admin.traffic import query_isp_router_usage_bytes, format_bytes

    multi_sim_usage = {}
    multi_sim_slots = {}
    now_utc = _dt.utcnow()
    tz_name = os.getenv('TIMEZONE', 'Europe/London').strip() or 'Europe/London'
    try:
        today_local = _dt.now(_tz.utc).astimezone(ZoneInfo(tz_name)).date()
    except Exception:
        today_local = now_utc.date()

    for r in routers:
        if not r.is_multi_sim:
            continue
        slots = get_sim_slots(r)
        metric = r.sim_quota_metric or 'total'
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

        active_slot = next((s for s in slots if s['slot'] == r.active_sim), None)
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

        for sl in slots:
            sl['effective_used_gb'] = slot_effective_used_gb(sl, r.active_sim, seg_gb)
            sl['is_expired'] = is_sim_expired(sl, today=today_local)
            exp_obj = parse_sim_expiry_date(sl.get('expiry_date')) if sl.get('sim_status') == 'expires' else None
            sl['days_left'] = (exp_obj - today_local).days if exp_obj is not None else None

        multi_sim_slots[r.id] = slots
        multi_sim_usage[r.id] = {
            'since_dt': since_dt,
            'upload_str': format_bytes(u['upload_bytes']),
            'download_str': format_bytes(u['download_bytes']),
            'total_str': format_bytes(u['total_bytes']),
            'metric_gb': metric_bytes / BYTES_PER_GB,
            'metric_str': format_bytes(metric_bytes),
        }

    switch_ports_by_host = []
    for host in switch_hosts:
        rows = db.session.execute(
            text("""
                SELECT switch_host, port_name FROM switch_ports
                WHERE switch_host = :host
                ORDER BY
                    (CASE WHEN port_name LIKE 'XGE%' THEN 1 ELSE 0 END),
                    split_part(port_name, '/', 1),
                    CAST(NULLIF(split_part(port_name, '/', 2), '') AS INTEGER),
                    CAST(NULLIF(split_part(port_name, '/', 3), '') AS INTEGER)
            """),
            {'host': host},
        ).fetchall()
        for r in rows:
            switch_ports_by_host.append((r[0], r[1]))

    primary_host      = switch_hosts[0] if switch_hosts else ''
    switch_ports_list = [p for h, p in switch_ports_by_host if h == primary_host]

    return render_template(
        'admin_isp_routers.html',
        routers=routers,
        multi_sim_routers=[r for r in routers if r.is_multi_sim],
        multi_sim_usage=multi_sim_usage,
        multi_sim_slots=multi_sim_slots,
        switch_ports=switch_ports_list,
        switch_ports_by_host=switch_ports_by_host,
        switch_hosts=switch_hosts,
        used_vlan_ids=used_vlan_ids,
        network_word=_net_word(),
    )


@isp_routers_bp.route('/push-pbr-nqa', methods=['POST'])
@login_required
@permission_required('manage_isp_routers')
def push_pbr_nqa():
    _write_hp5130_policy_or_warn('manual PBR/NQA push')
    ok = push_pbr_nqa_to_switches()
    if ok:
        flash('PBR/NQA config pushed to all switches successfully.', 'success')
    else:
        flash('PBR/NQA push failed for one or more switches — check logs.', 'warning')
    return redirect(url_for('admin.isp_routers.admin_isp_routers'))





@isp_routers_bp.route('/reapply-acl-blocks', methods=['POST'])
@login_required
@permission_required('manage_isp_routers')
def reapply_acl_blocks():
    policy_ok = _write_hp5130_policy_or_warn('manual ACL baseline push')
    baseline_ok = reset_acl_baseline() if policy_ok else False
    pushed, failed = reapply_all_ip_blocks()
    if baseline_ok and failed == 0:
        flash(f'ACL baseline pushed and {pushed} IP block(s) re-applied to all switches.', 'success')
    elif not baseline_ok:
        flash(f'ACL baseline push failed. {pushed} block(s) re-applied ({failed} failed).', 'warning')
    else:
        flash(f'ACL baseline pushed. {pushed} block(s) re-applied but {failed} failed.', 'warning')
    return redirect(url_for('admin.isp_routers.admin_isp_routers'))


@isp_routers_bp.route('/push-all-switch-config', methods=['POST'])
@login_required
@permission_required('manage_isp_routers')
def push_all_switch_config():
    import secrets as _secrets
    job_id = _secrets.token_hex(16)

    _push_job_write(job_id, {'status': 'running', 'message': 'Starting…'})

    def _run():
        from app import app as _app
        with _app.app_context():
            try:
                _push_job_write(job_id, {'status': 'running', 'message': 'Running full ACL/PBR/NQA baseline…'})
                baseline_ok = reset_acl_baseline()

                _push_job_write(job_id, {'status': 'running', 'message': 'Re-applying per-device IP blocks…'})
                pushed, failed = reapply_all_ip_blocks()

                if baseline_ok:
                    _push_job_write(job_id, {
                        'status': 'done',
                        'ok': True,
                        'message': (
                            f'Full switch config pushed successfully. '
                            f'ACL/PBR/NQA baseline ✓  IP blocks: {pushed} re-applied.'
                        ),
                    })
                else:
                    _push_job_write(job_id, {
                        'status': 'done',
                        'ok': False,
                        'message': (
                            f'ACL/PBR/NQA baseline failed. '
                            f'IP blocks: {pushed} pushed, {failed} failed. Check logs.'
                        ),
                    })

            except Exception as exc:
                logger.exception("push_all_switch_config failed")
                _push_job_write(job_id, {
                    'status': 'done',
                    'ok': False,
                    'message': f'Push failed with exception: {exc}',
                })

    threading.Thread(target=_run, daemon=True).start()
    return jsonify({'job_id': job_id})

@isp_routers_bp.route('/push-all-switch-config/status/<job_id>', methods=['GET'])
@login_required
@permission_required('manage_isp_routers')
def push_all_switch_config_status(job_id):
    job = _push_job_read(job_id)
    if not job:
        return jsonify({'status': 'running', 'message': 'Starting…'})
    return jsonify({
        'status':  job['status'],
        'ok':      job.get('ok'),
        'message': job.get('message', ''),
    })