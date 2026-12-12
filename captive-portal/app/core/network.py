"""
Network enforcement helpers.

Covers:
- DNS hijack management (iptables)
- HP5130 ACL block/unblock
- ACL baseline reset
- Inter-VLAN isolation ACL push
- Orphan hijack rule cleanup
- apply_device_block() / apply_device_unblock()
- reapply_all_ip_blocks()
- replug_switch_port_for_mac()
- clear_mac_auth_sessions(), reset_user_ports()
- reset_pi_network_masks()
- reset_acl_queue_files()
"""

import hashlib
import ipaddress
import logging
import os
import re
import shlex
import shutil
import subprocess
from concurrent.futures import ThreadPoolExecutor, as_completed

import json
from datetime import datetime

from extensions import db

logger = logging.getLogger(__name__)


def _net_word() -> str:
    return os.getenv('NETWORK_WORD', '192.168')


def _get_iptables_base_cmd() -> list:
    if os.geteuid() == 0:
        return ["iptables"]
    if shutil.which("sudo"):
        return ["sudo", "iptables"]
    return ["iptables"]


def _make_script_env(switch_host: str = None) -> dict:
    """
    Build an environment dict for subprocess calls to shell scripts that
    require SWITCH_HOSTS.

    If switch_host is given, that single host is used.  Otherwise the full
    derived list (from SWITCH_HOSTS_BYTES / MANAGEMENT_VLAN / NETWORK_WORD,
    with legacy SWITCH_HOSTS fallback) is used as a space-separated string.
    """
    from core.vlan_utils import get_switch_hosts_str
    env = os.environ.copy()
    if switch_host:
        env['SWITCH_HOSTS'] = switch_host
    else:
        derived = get_switch_hosts_str()
        if derived:
            env['SWITCH_HOSTS'] = derived
    if not env.get('SWITCH_KEY_PATH'):
        env['SWITCH_KEY_PATH'] = '/keys/id_rsa'
    return env


# ---------------------------------------------------------------------------
# DNS hijack
# ---------------------------------------------------------------------------

def _sync_lease_hijack_flag(ip_address: str, hijacked: bool) -> None:
    """Keep ip_leases.dns_hijacked aligned with the actual iptables state."""
    try:
        from models import IPLease
        updated = IPLease.query.filter(
            IPLease.ip_address == ip_address,
            IPLease.dns_hijacked != hijacked,
        ).update({'dns_hijacked': hijacked}, synchronize_session=False)
        if updated:
            db.session.commit()
    except Exception as exc:
        db.session.rollback()
        logger.warning("Failed to sync dns_hijacked=%s for %s: %s", hijacked, ip_address, exc)


def manage_dns_hijack(action: str, ip_address: str) -> bool:
    """
    Manage DNS hijacking for a device IP.
    action: 'hijack' to enable DNS redirect, 'unhijack' to remove it.
    """
    # Wired-unregistered VLAN is covered by a subnet-wide ACL deny rule — never add per-IP hijacks.
    try:
        from core.vlan_utils import get_wired_vlan_id, vlan_from_ip_any
        resolved_vlan = vlan_from_ip_any(ip_address)
        if resolved_vlan is None:
            resolved_vlan = int(ip_address.split('.')[2])
        if resolved_vlan == get_wired_vlan_id():
            logger.debug("manage_dns_hijack: skip %s for %s — wired unregistered VLAN uses subnet-wide block",
                         action, ip_address)
            return True
    except Exception:
        pass
    script_path = '/scripts/dns-hijack.sh'
    try:
        result = subprocess.run(
            [script_path, action, ip_address],
            capture_output=True, text=True, timeout=15,
        )
        if result.returncode == 0:
            logger.info("DNS %s successful for %s: %s", action, ip_address, result.stdout.strip())
            _sync_lease_hijack_flag(ip_address, hijacked=(action == 'hijack'))
            return True
        logger.error("DNS %s failed for %s: %s", action, ip_address, result.stderr.strip())
        return False
    except subprocess.TimeoutExpired:
        logger.error("DNS %s timed out for %s", action, ip_address)
        return False
    except Exception as exc:
        logger.error("DNS %s error for %s: %s", action, ip_address, exc)
        return False


def reset_dns_hijack_rules() -> bool:
    """Remove all per-IP hijack rules and restore blocked pool ranges."""
    base_cmd = _get_iptables_base_cmd()
    result = subprocess.run(
        base_cmd + ["-t", "nat", "-S", "PREROUTING"],
        capture_output=True, text=True, timeout=15,
    )
    if result.returncode != 0:
        logger.error("Failed to read iptables rules: %s", result.stderr.strip())
        return False

    hijack_dns_ip = os.environ.get('HIJACK_DNS_IP', '')
    portal_ip = os.environ.get('PORTAL_IP', '')
    PORTAL_FORWARD_PORT = os.getenv('PORTAL_FORWARD_PORT', '8080').strip()

    for line in result.stdout.splitlines():
        line = line.strip()
        if not line.startswith("-A PREROUTING"):
            continue
        if "DNAT" not in line:
            continue
        if (
            f"--to-destination {hijack_dns_ip}:53" not in line
            and f"--to-destination {portal_ip}:{PORTAL_FORWARD_PORT}" not in line
        ):
            continue
        delete_parts = shlex.split(line)
        delete_parts[0] = "-D"
        delete_cmd = base_cmd + ["-t", "nat"] + delete_parts
        subprocess.run(delete_cmd, capture_output=True, text=True, timeout=15)

    script_path = '/scripts/dns-hijack.sh'
    subprocess.run([script_path, "hijack-blocked-pools"],
                   capture_output=True, text=True, timeout=15)
    return True


# ---------------------------------------------------------------------------
# HP5130 ACL management
# ---------------------------------------------------------------------------

def manage_switch_acl(action: str, ip_address: str, vlan_id) -> bool:
    """
    Manage HP5130 ACL rules for blocking/unblocking specific IPs.

    block:   targets only the ISP router's switch + its uplink_acl for the VLAN.
    unblock: targets ALL switches and ALL router uplink ACLs defined in the policy.
    """
    from core.switch import get_switch_hosts, get_switch_host_for_vlan, run_switch_command
    import json
    import os

    if not vlan_id and ip_address:
        from core.vlan_utils import vlan_from_ip_any
        vlan_id = vlan_from_ip_any(ip_address)
        if not vlan_id:
            try:
                vlan_id = int(ip_address.split('.')[2])
            except (IndexError, ValueError):
                vlan_id = None

    if not vlan_id:
        logger.error("manage_switch_acl: Unable to determine VLAN ID for %s", ip_address)
        return False

    # Wired-unregistered VLAN is covered by a subnet-wide ACL deny rule — never add per-IP rules.
    from core.vlan_utils import get_wired_vlan_id
    if vlan_id == get_wired_vlan_id():
        logger.debug("manage_switch_acl: skip %s for %s — wired unregistered VLAN %s uses subnet-wide block",
                     action, ip_address, vlan_id)
        return True

    # Load policy
    policy_path = os.getenv('HP5130_POLICY_PATH', '/scripts/scriptdata/hp5130-policy.json')
    try:
        with open(policy_path, "r", encoding="utf-8") as f:
            policy = json.load(f)
    except Exception as exc:
        logger.error("manage_switch_acl: Failed to load HP5130 policy: %s", exc)
        return False

    routers = policy.get("routers", [])
    vlans = policy.get("vlans", [])

    logger.debug("manage_switch_acl: action=%s ip=%s vlan_id=%s | %d routers, %d vlans in policy",
                 action, ip_address, vlan_id, len(routers), len(vlans))

    # ------------------------------------------------------------------
    # Build vlan_id -> uplink_acl mapping using the correct lookup path
    # ------------------------------------------------------------------
    vlan_to_acl = {}

    for v in vlans:
        try:
            v_vlan_id = int(v.get("vlan_id"))
        except (TypeError, ValueError):
            continue

        # Get isp_router_id with fallback
        isp_router_id = v.get("isp_router_id")
        if isp_router_id is None:
            isp_router_id = v.get("resolved_isp_router_id") or 1

        try:
            isp_router_id = int(isp_router_id)
        except (TypeError, ValueError):
            continue

        # Find the router by id and get its uplink_acl
        for r in routers:
            try:
                if int(r.get("id")) == isp_router_id:
                    acl = int(r.get("uplink_acl"))
                    vlan_to_acl[v_vlan_id] = acl
                    break
            except (TypeError, ValueError):
                continue

    logger.debug("manage_switch_acl: vlan_to_acl mapping = %s", vlan_to_acl)

    if action == 'block':
        acl_num = vlan_to_acl.get(vlan_id)
        if not acl_num:
            logger.error(
                "manage_switch_acl: No uplink_acl found for vlan_id=%s in policy. "
                "vlan_to_acl=%s. Cannot block %s",
                vlan_id, vlan_to_acl, ip_address
            )
            return False
        target_acls = [acl_num]

    else:  # unblock — clean up from every router ACL in the policy
        all_router_acls = {
            int(r.get("uplink_acl"))
            for r in routers
            if r.get("uplink_acl") is not None
        }
        if not all_router_acls:
            logger.error("manage_switch_acl: No router uplink ACLs found in policy")
            return False
        target_acls = sorted(all_router_acls)

    # Get switches
    all_switch_hosts = get_switch_hosts()
    if not all_switch_hosts:
        logger.error("manage_switch_acl: no switch hosts configured")
        return False

    if action == 'block':
        isp_switch = get_switch_host_for_vlan(vlan_id)
        switch_hosts = [isp_switch] if isp_switch else all_switch_hosts
    else:
        switch_hosts = all_switch_hosts

    # Rule numbers belong to hp5130-acl.sh and acl_rule_allocations. Do not
    # invent vlan*150+host here: that is how rule 1657 was left behind while
    # the allocation table tracked rule 10000. The script also resolves the
    # uplink ACL itself, so call it once per switch, not once per ACL.
    acl_script = os.getenv('ACL_QUEUE_SCRIPT', '/scripts/hp5130-acl.sh')
    use_acl_script = os.getenv('USE_ACL_QUEUE', '1') != '0'
    if not (use_acl_script and os.path.isfile(acl_script)):
        logger.error(
            "manage_switch_acl: %s missing; refusing formula-rule SSH fallback for %s",
            acl_script, ip_address,
        )
        return False

    all_ok = True
    for switch_host in switch_hosts:
        try:
            env = _make_script_env(switch_host)
            result = subprocess.run(
                [acl_script, action, ip_address],
                capture_output=True, text=True, timeout=20, env=env,
            )
        except Exception as exc:
            logger.warning("ACL queue script error for %s on %s: %s",
                           ip_address, switch_host, exc)
            all_ok = False
            continue
        if result.returncode != 0:
            logger.warning("ACL queue script failed for %s on %s: %s",
                           ip_address, switch_host,
                           (result.stderr or result.stdout).strip())
            all_ok = False
            continue
        logger.info("ACL %s queued for %s on %s (acls=%s) via queue script",
                    action, ip_address, switch_host, target_acls)
    return all_ok

def parse_switch_isp_routers(config_text: str) -> dict:
    """
    Parse 'display current-configuration' output and extract
    currently configured ISP routers / PBRs / NQAs.
    """
    pbr_names = set()
    nqa_names = set()
    uplink_vlans = {}  # vlan_id -> router_name

    # Find uplink VLANs
    for match in re.finditer(
        r'vlan\s+(\d+)\s*\n\s*description\s+UPLINK-TO-([A-Z0-9_-]+)', 
        config_text, 
        re.IGNORECASE | re.MULTILINE
    ):
        vlan_id = int(match.group(1))
        name = match.group(2).upper().replace('-', '_')
        uplink_vlans[vlan_id] = name

    # Find PBRs
    for match in re.finditer(r'policy-based-route\s+(PBR-[A-Z0-9_-]+)', config_text, re.IGNORECASE):
        pbr_names.add(match.group(1).upper())

    # Find NQA entries
    for match in re.finditer(r'nqa entry admin\s+([a-z0-9_-]+)', config_text, re.IGNORECASE):
        nqa_names.add(match.group(1).lower())

    # Extract existing rule IDs in ACL 3001 so baseline can update it in place
    # and only remove genuinely stale rules (avoiding `undo acl advanced 3001`).
    acl_3001_rules = []
    acl_match = re.search(
        r'^acl\s+(?:advanced|number)\s+3001\b.*?(?=^#|\Z)',
        config_text,
        re.IGNORECASE | re.MULTILINE | re.DOTALL,
    )
    if acl_match:
        for rmatch in re.finditer(r'^\s*rule\s+(\d+)\b', acl_match.group(0), re.MULTILINE):
            rid = int(rmatch.group(1))
            if rid not in acl_3001_rules:
                acl_3001_rules.append(rid)

    return {
        "pbr_names": sorted(list(pbr_names)),
        "nqa_names": sorted(list(nqa_names)),
        "uplink_vlans": uplink_vlans,
        "acl_3001_rules": sorted(acl_3001_rules),
        "timestamp": datetime.utcnow().isoformat() + "Z"
    }


def _compute_acl_baseline_fingerprint(
    policy_path: str,
    script_path: str,
    kea_path: str = None,
) -> str:
    """Return a deterministic SHA-256 fingerprint of all inputs to hp5130-acl-baseline.sh."""
    h = hashlib.sha256()

    try:
        with open(policy_path, "r", encoding="utf-8") as fh:
            policy = json.load(fh)
        policy_copy = dict(policy)
        policy_copy.pop("generated_at", None)
        h.update(json.dumps(policy_copy, sort_keys=True).encode("utf-8"))
    except Exception:
        h.update(b"missing-policy")

    kea_path = kea_path or os.getenv("KEA_CONFIG_PATH", "/kea/config/dhcp4.json")
    try:
        with open(kea_path, "r", encoding="utf-8") as fh:
            kea_data = json.load(fh)
        subnets = [
            {
                "id": s.get("id"),
                "subnet": s.get("subnet"),
                "pools": s.get("pools"),
            }
            for s in kea_data.get("Dhcp4", {}).get("subnet4", [])
        ]
        h.update(json.dumps(subnets, sort_keys=True).encode("utf-8"))
    except Exception:
        h.update(b"missing-kea")

    try:
        with open(script_path, "rb") as fh:
            h.update(fh.read())
    except Exception:
        h.update(b"missing-script")

    env_keys = (
        "PORTAL_IP", "HIJACK_DNS_IP", "ORACLE_VPS_HOST", "DOH_DOT_IPS",
        "WIRED_VLAN", "MANAGEMENT_VLAN", "PORTAL_FORWARD_PORT",
        "UNIFI_FORWARD_PORT", "NETWORK_WORD",
        "WIRED_INBOUND_ACL", "WIRED_OUTBOUND_ACL", "WIRED_PORT_ACL",
        "ROUTER_UPLINK_ACL_MIN", "ROUTER_UPLINK_ACL_MAX",
    )
    env_snapshot = {k: os.getenv(k, "") for k in env_keys}
    h.update(json.dumps(env_snapshot, sort_keys=True).encode("utf-8"))
    return h.hexdigest()


def reset_acl_baseline(force: bool = True) -> bool:
    """
    Re-apply HP5130 ACL/PBR baseline on configured switches in parallel.

    When force=False (used on container startup), switches whose stored
    baseline fingerprint already matches the current policy/Kea/script inputs
    are skipped so restarting `web` causes zero network disruption.
    """
    from core.switch import get_switch_hosts, run_switch_command
    from core.hp5130_policy import write_hp5130_policy_file
    from models import Setting

    script_path = os.getenv(
        'ACL_BASELINE_SCRIPT',
        '/scripts/hp5130-acl-baseline.sh',
    )
    policy_path = os.getenv(
        'HP5130_POLICY_PATH',
        '/scripts/scriptdata/hp5130-policy.json',
    )
    current_config_path = os.getenv(
        'HP5130_CURRENT_CONFIG_PATH',
        '/scripts/scriptdata/hp5130-current-config.json'
    )
    if not os.path.isfile(script_path):
        logger.error("ACL baseline script not found: %s", script_path)
        return False

    switch_hosts = get_switch_hosts()
    if not switch_hosts:
        logger.error("reset_acl_baseline: no switch hosts configured")
        return False

    # ------------------------------------------------------------------
    # Step 1: Refresh HP5130 policy JSON from database & check fingerprint
    # ------------------------------------------------------------------
    try:
        write_hp5130_policy_file(policy_path)
        logger.info("HP5130 policy JSON refreshed: %s", policy_path)
    except Exception as exc:
        logger.exception(
            "Failed to write HP5130 policy JSON at %s: %s",
            policy_path,
            exc,
        )
        try:
            db.session.rollback()
        except Exception:
            pass
        return False

    if not os.path.isfile(policy_path):
        logger.error("HP5130 policy JSON not found: %s", policy_path)
        return False

    fingerprint = _compute_acl_baseline_fingerprint(policy_path, script_path)
    stored_fps = {}
    try:
        raw_fps = Setting.get_value('acl_baseline_fingerprints', '{}')
        if raw_fps:
            parsed = json.loads(raw_fps)
            if isinstance(parsed, dict):
                stored_fps = parsed
    except Exception:
        stored_fps = {}

    if force:
        target_hosts = list(switch_hosts)
    else:
        target_hosts = [h for h in switch_hosts if stored_fps.get(h) != fingerprint]
        if not target_hosts:
            logger.info(
                "ACL baseline unchanged for all %d switch(es) (%s) — skipping push",
                len(switch_hosts), fingerprint[:12],
            )
            return True
        logger.info(
            "ACL baseline changed (%s) — pushing to %d/%d switch(es): %s",
            fingerprint[:12], len(target_hosts), len(switch_hosts), ', '.join(target_hosts),
        )

    # ------------------------------------------------------------------
    # Step 2: Fetch and parse current switch configurations in parallel
    # ------------------------------------------------------------------
    def _fetch_one(host):
        try:
            output = run_switch_command(host, "display current-configuration", disable_paging=True)
            if output:
                return host, parse_switch_isp_routers(output)
            logger.warning("Failed to get current-configuration from %s", host)
        except Exception as exc:
            logger.warning("Error fetching config from %s: %s", host, exc)
        return host, None

    switch_state = {}
    with ThreadPoolExecutor(max_workers=max(1, len(target_hosts))) as pool:
        for host, state in pool.map(_fetch_one, target_hosts):
            if state is not None:
                switch_state[host] = state

    # Write current switch state so the shell script can use it for cleanup
    try:
        os.makedirs(os.path.dirname(current_config_path), exist_ok=True)
        with open(current_config_path, "w", encoding="utf-8") as f:
            json.dump(switch_state, f, indent=2)
        logger.info("Current switch state written to %s", current_config_path)
    except Exception as exc:
        logger.exception("Failed to write current switch state to %s: %s", current_config_path, exc)
        return False

    # ------------------------------------------------------------------
    # Step 3: Run baseline script on target switches in parallel
    # ------------------------------------------------------------------
    timeout = int(os.getenv('ACL_BASELINE_TIMEOUT', '180'))

    def _push_one(host):
        env = _make_script_env(host)
        env['ACL_BASELINE_SCRIPT'] = script_path
        env['HP5130_POLICY_PATH'] = policy_path
        env['HP5130_CURRENT_CONFIG_PATH'] = current_config_path
        env['POLICY_JSON'] = policy_path

        try:
            result = subprocess.run(
                [script_path],
                capture_output=True,
                text=True,
                timeout=timeout,
                env=env,
            )
        except subprocess.TimeoutExpired as exc:
            logger.error(
                "ACL baseline timed out for %s after %ss. stdout=%s stderr=%s",
                host,
                exc.timeout,
                (exc.stdout or '').strip() or '<empty>',
                (exc.stderr or '').strip() or '<empty>',
            )
            return host, False
        except Exception as exc:
            logger.exception("ACL baseline failed to launch for %s: %s", host, exc)
            return host, False

        if result.returncode != 0:
            logger.error(
                "ACL baseline failed for %s (exit=%s). stderr=%s stdout=%s",
                host,
                result.returncode,
                (result.stderr or '').strip() or '<empty>',
                (result.stdout or '').strip() or '<empty>',
            )
            return host, False

        logger.info(
            "ACL/PBR baseline pushed to %s using policy %s",
            host,
            policy_path,
        )
        if result.stdout:
            logger.debug("Switch stdout from %s:\n%s", host, result.stdout.strip())
        if result.stderr:
            logger.debug("Switch stderr from %s:\n%s", host, result.stderr.strip())
        return host, True

    all_ok = True
    succeeded_hosts = []
    with ThreadPoolExecutor(max_workers=max(1, len(target_hosts))) as pool:
        futures = [pool.submit(_push_one, host) for host in target_hosts]
        for fut in as_completed(futures):
            host, ok = fut.result()
            if ok:
                succeeded_hosts.append(host)
            else:
                all_ok = False

    if succeeded_hosts:
        for host in succeeded_hosts:
            stored_fps[host] = fingerprint
        try:
            Setting.set_value('acl_baseline_fingerprints', json.dumps(stored_fps))
            db.session.commit()
        except Exception as exc:
            db.session.rollback()
            logger.warning("Failed to persist acl_baseline_fingerprints: %s", exc)

    return all_ok


def _push_vlan_isolation_acls(switch_host: str) -> bool:
    """Insert per-VLAN inter-VLAN deny rules into each VLAN's walled-garden ACL."""
    from core.switch import run_switch_command
    from core.vlan_utils import (
        WIRED_UNREGISTERED_STATUS, get_vlan_prefix_map, pool_bounds_for_prefix,
    )
    from models import VlanMapping

    try:
        vlans = VlanMapping.query.filter(
            VlanMapping.status != WIRED_UNREGISTERED_STATUS
        ).all()
    except Exception as exc:
        logger.warning('_push_vlan_isolation_acls: DB query failed: %s', exc)
        return True

    if not vlans:
        return True

    prefix_by_status = get_vlan_prefix_map()
    prefix_by_id = {}
    for v in vlans:
        try:
            prefix_by_id[v.vlan_id] = int(prefix_by_status.get(v.status, 24))
        except (TypeError, ValueError):
            prefix_by_id[v.vlan_id] = 24

    all_vlan_ids = set(prefix_by_id.keys())
    net_word = _net_word()

    lines = ['system-view']
    has_rules = False

    for v in sorted(vlans, key=lambda x: x.vlan_id):
        visible_ids = set()
        if v.visible_vlans:
            for part in v.visible_vlans.split(','):
                part = part.strip()
                if part.isdigit():
                    visible_ids.add(int(part))

        denied_vids = sorted(all_vlan_ids - visible_ids - {v.vlan_id})
        if not denied_vids:
            continue

        acl_num = 3000 + v.vlan_id * 10
        outbound_acl_num = acl_num + 1

        denied_nets = []
        for dvid in denied_vids:
            pfx = prefix_by_id.get(dvid, 24)
            try:
                net = ipaddress.ip_network(f'{net_word}.{dvid}.0/{pfx}', strict=False)
                denied_nets.append((net.network_address, net.hostmask))
            except ValueError:
                continue

        if not denied_nets:
            continue

        lines.append(f'acl advanced {acl_num}')
        rule_num = 25000
        for net_addr, hostmask in denied_nets:
            lines.append(f'rule {rule_num} deny ip destination {net_addr} {hostmask}')
            rule_num += 10
        lines.append('quit')

        lines.append(f'undo acl advanced {outbound_acl_num}')
        lines.append(f'acl advanced {outbound_acl_num}')
        lines.append(f'description "VLAN{v.vlan_id} Outbound Isolation"')
        rule_num = 25000
        for net_addr, hostmask in denied_nets:
            lines.append(f'rule {rule_num} deny ip source {net_addr} {hostmask}')
            rule_num += 10
        lines.append('rule 30000 permit ip')
        lines.append('quit')

        lines.append(f'interface Vlan-interface{v.vlan_id}')
        lines.append(f'packet-filter {outbound_acl_num} outbound')
        lines.append('quit')

        has_rules = True

    if not has_rules:
        return True

    lines.append('quit')
    lines.append('save force')
    command = '\n'.join(lines)

    out = run_switch_command(switch_host, command, timeout=300)
    if out is None:
        logger.warning('_push_vlan_isolation_acls: SSH command failed for %s', switch_host)
        return False
    logger.info('_push_vlan_isolation_acls: inter-VLAN deny rules pushed to %s', switch_host)
    return True


# ---------------------------------------------------------------------------
# Orphan hijack cleanup
# ---------------------------------------------------------------------------

def cleanup_orphan_hijack_rules() -> int:
    """Remove DNS/portal DNAT rules for IPs not assigned to any active device."""
    from models import IPLease, UnregisteredLease
    from core.vlan_utils import is_blocked_pool_ip

    hijack_dns_ip = os.environ.get('HIJACK_DNS_IP', '')
    portal_ip = os.environ.get('PORTAL_IP', '')

    try:
        now = datetime.utcnow()
        active_ips = {
            lease.ip_address
            for lease in IPLease.query.filter(
                IPLease.ip_address.isnot(None),
                IPLease.lease_expiry > now,
            ).all()
            if lease.ip_address
        }
        active_unregistered_ips = {
            lease.ip_address
            for lease in UnregisteredLease.query.filter(
                UnregisteredLease.ip_address.isnot(None)
            ).all()
            if lease.ip_address and (not lease.expires_at or lease.expires_at >= now)
        }
        active_ips |= active_unregistered_ips
    except Exception as exc:
        logger.error("Failed to load device IPs for cleanup: %s", exc)
        return 0

    base_cmd = _get_iptables_base_cmd()
    result = subprocess.run(
        base_cmd + ["-t", "nat", "-S", "PREROUTING"],
        capture_output=True, text=True, timeout=15,
    )
    if result.returncode != 0:
        logger.error("Failed to read iptables rules: %s", result.stderr.strip())
        return 0

    removed = 0
    for line in result.stdout.splitlines():
        line = line.strip()
        if not line.startswith("-A PREROUTING"):
            continue
        if "DNAT" not in line:
            continue
        if (
            f"--to-destination {hijack_dns_ip}:53" not in line
            and f"--to-destination {portal_ip}:8080" not in line
        ):
            continue

        match = re.search(r"-s (\d+\.\d+\.\d+\.\d+)/32", line)
        if not match:
            continue

        ip_address = match.group(1)
        if ip_address in active_ips:
            continue
        if is_blocked_pool_ip(ip_address):
            continue

        delete_parts = shlex.split(line)
        delete_parts[0] = "-D"
        delete_cmd = base_cmd + ["-t", "nat"] + delete_parts
        delete_result = subprocess.run(
            delete_cmd, capture_output=True, text=True, timeout=15,
        )
        if delete_result.returncode == 0:
            removed += 1
            logger.info("Removed orphan DNAT rule for %s", ip_address)
        else:
            logger.warning("Failed to remove orphan DNAT rule for %s: %s",
                           ip_address, delete_result.stderr.strip())

    return removed


# ---------------------------------------------------------------------------
# Device block / unblock (spec B / C)
# ---------------------------------------------------------------------------

def apply_device_block(device, flash_messages: bool = False,
                       notify_central: bool = True) -> None:
    """
    Block a device per spec B/C:
    - set internet_blocked=True, internet_accessible=null
    - apply DNS hijack and ACL block to the device's current IP
    - ask Kea to flag the MAC for the blocked pool
    """
    from core.device_utils import (
        set_internet_blocked, clear_unregistered_lease, get_active_iplease,
    )
    from core.vlan_utils import is_blocked_pool_ip
    from kea_integration import get_kea_client
    import central_client

    set_internet_blocked(device, True, commit=False)
    db.session.commit()
    clear_unregistered_lease(device.mac_address)

    kea_socket = os.getenv('KEA_CONTROL_SOCKET', '/kea/sockets/kea4-ctrl-socket')
    kea = None
    try:
        kea = get_kea_client(control_socket=kea_socket)
    except Exception:
        pass

    block_ip = device.ip_address
    if kea and device.current_vlan:
        if not block_ip:
            block_ip = kea.get_lease_ip_for_mac(
                device.mac_address, subnet_id=device.current_vlan
            )
        kea.set_block_status(device.mac_address, device.current_vlan, True,
                             blocked_ip=block_ip)
        if block_ip:
            kea.force_lease_renewal(device.mac_address, block_ip)

    if block_ip and device.current_vlan:
        acl_success = True
        if not is_blocked_pool_ip(block_ip):
            manage_dns_hijack('hijack', block_ip)
            acl_success = manage_switch_acl('block', block_ip, device.current_vlan)
            lease = get_active_iplease(device.mac_address)
            if lease:
                lease.dns_hijacked = True
                db.session.commit()
        if flash_messages:
            from flask import flash
            if acl_success:
                flash(f'Device {device.mac_address} blocked. Internet access denied.', 'success')
            else:
                flash(f'Device {device.mac_address} marked as blocked, but ACL update failed.',
                      'warning')
        logger.info("Blocked device %s at %s (acl_success=%s)",
                    device.mac_address, block_ip, acl_success)
    else:
        if flash_messages:
            from flask import flash
            flash(f'Device {device.mac_address} marked as blocked (no active IP found).', 'warning')
        logger.warning("Block: no IP/VLAN for device %s", device.mac_address)

    cleanup_orphan_hijack_rules()
    if notify_central:
        central_client.queue_device_blocked(device)


def apply_device_unblock(device, flash_messages: bool = False,
                         notify_central: bool = True) -> None:
    """
    Unblock a device per spec B/C:
    - clear internet_blocked
    - remove DNS hijack and ACL block if conditions are met
    - set internet_accessible=True if eligible
    """
    from core.device_utils import (
        set_internet_blocked, set_internet_accessible, clear_unregistered_lease,
        get_active_iplease, should_have_internet, get_active_ownership,
    )
    from core.vlan_utils import is_blocked_pool_ip
    from kea_integration import get_kea_client
    import central_client
    from models import RegistrationRequest

    # Accept the device on its current VLAN
    if device.current_vlan and get_active_ownership(device.mac_address):
        if not device.assigned_vlan or device.assigned_vlan != device.current_vlan:
            device.assigned_vlan = device.current_vlan

    set_internet_blocked(device, None, commit=False)
    db.session.commit()
    clear_unregistered_lease(device.mac_address)

    kea_socket = os.getenv('KEA_CONTROL_SOCKET', '/kea/sockets/kea4-ctrl-socket')
    kea = None
    try:
        kea = get_kea_client(control_socket=kea_socket)
    except Exception:
        pass

    blocked_ip = None
    if kea and device.current_vlan:
        blocked_ip = kea.get_blocked_ip_from_reservation(device.mac_address, device.current_vlan)
        kea.set_block_status(device.mac_address, device.current_vlan, False)

    lease = get_active_iplease(device.mac_address)
    ip_in_blocked_pool = (
        is_blocked_pool_ip(device.ip_address) or
        (lease and lease.from_blocked_pool)
    )

    if should_have_internet(device) and not ip_in_blocked_pool:
        acl_success = True
        if device.ip_address and device.current_vlan:
            manage_dns_hijack('unhijack', device.ip_address)
            acl_success = manage_switch_acl('unblock', device.ip_address, device.current_vlan)
            if blocked_ip and blocked_ip != device.ip_address:
                manage_switch_acl('unblock', blocked_ip, device.current_vlan)
                manage_dns_hijack('unhijack', blocked_ip)
            if lease:
                lease.dns_hijacked = False
                db.session.commit()
        set_internet_accessible(device, True, commit=True)
        if flash_messages:
            from flask import flash
            if acl_success:
                flash(f'Device {device.mac_address} unblocked. Internet access restored.',
                      'success')
            else:
                flash(f'Device {device.mac_address} unblocked, but ACL removal failed.',
                      'warning')
        logger.info("Unblocked device %s at %s", device.mac_address, device.ip_address)
    else:
        if blocked_ip and device.current_vlan:
            manage_dns_hijack('unhijack', blocked_ip)
            manage_switch_acl('unblock', blocked_ip, device.current_vlan)
        if (device.ip_address and device.current_vlan
                and not is_blocked_pool_ip(device.ip_address)
                and device.ip_address != blocked_ip):
            manage_dns_hijack('unhijack', device.ip_address)
            manage_switch_acl('unblock', device.ip_address, device.current_vlan)
        set_internet_accessible(device, False if device.assigned_vlan else None, commit=True)
        if flash_messages:
            from flask import flash
            if ip_in_blocked_pool:
                flash(
                    f'Device {device.mac_address} unblocked. '
                    'It is in the blocked pool — disconnect and reconnect to regain access.',
                    'info',
                )
            else:
                flash(
                    f'Device {device.mac_address} unblocked, but it is on the wrong VLAN '
                    f'or still needs password validation.',
                    'info',
                )
        logger.info("Unblocked device %s: conditions not yet met for internet access",
                    device.mac_address)

    RegistrationRequest.query.filter_by(
        mac_address=device.mac_address, status='rejected'
    ).update(
        {'status': 'superseded', 'processed_at': datetime.utcnow(),
         'processed_by': 'superseded-by-admin-unblock'},
        synchronize_session=False,
    )
    db.session.commit()
    cleanup_orphan_hijack_rules()


# ---------------------------------------------------------------------------
# Reapply all IP blocks
# ---------------------------------------------------------------------------

def reapply_all_ip_blocks() -> tuple:
    """
    Re-push every current per-device IP block to all switches.
    Returns (pushed_count, failed_count).
    """
    from models import IPLease, Device
    # Ensure the session is clean in case a prior call left it in a failed state.
    try:
        db.session.rollback()
    except Exception:
        pass
    now = datetime.utcnow()
    pushed = 0
    failed = 0

    # Get WIRED_VLAN from environment (default 250)
    wired_vlan = int(os.getenv('WIRED_VLAN', 250))
    mgmt_vlan = int(os.getenv('MANAGEMENT_VLAN', 99))

    leases = IPLease.query.filter(
        IPLease.lease_expiry > now,
        IPLease.from_blocked_pool == False,  # noqa: E712
    ).all()

    for lease in leases:
        device = Device.query.filter_by(mac_address=lease.mac_address).first()
        if not device:
            continue
        if device.internet_accessible is True:
            continue
        vlan_id = lease.vlan_id or device.current_vlan
        if not vlan_id or not lease.ip_address:
            continue
        if vlan_id == wired_vlan:
            continue
        if vlan_id == mgmt_vlan and lease.ip_address in {
            os.getenv('PORTAL_IP', ''),
            os.getenv('HIJACK_DNS_IP', ''),
            os.getenv('MGMT_GATEWAY', ''),
        }:
            continue
        ok = manage_switch_acl('block', lease.ip_address, vlan_id)
        if ok:
            pushed += 1
        else:
            failed += 1
            logger.warning("reapply_all_ip_blocks: failed to block %s on VLAN %s",
                           lease.ip_address, vlan_id)

    logger.info("reapply_all_ip_blocks: pushed=%d failed=%d", pushed, failed)
    return pushed, failed


# ---------------------------------------------------------------------------
# Switch port replug
# ---------------------------------------------------------------------------

def replug_switch_port_for_mac(mac_address: str) -> bool:
    """Bounce the switch port for a MAC address to force re-authentication."""
    import time
    from core.switch import (
        find_switch_port_for_mac, persist_switch_port,
        switch_port_allowed, run_switch_command, expand_switch_iface_name,
    )

    def _env_truthy(name, default=False):
        raw = os.getenv(name)
        if raw is None:
            return default
        return raw.strip().lower() in {'1', 'true', 'yes', 'on'}

    if not _env_truthy('SWITCH_REPLUG_ENABLED', False):
        logger.info("Switch replug disabled; skipping for %s", mac_address)
        return False

    replug_script = os.getenv('SWITCH_REPLUG_SCRIPT', '/scripts/hp5130-replug.sh')
    if os.path.isfile(replug_script):
        try:
            delay = os.getenv('SWITCH_REPLUG_DELAY_SEC', '3')
            env = _make_script_env()
            result = subprocess.run(
                [replug_script, mac_address, delay],
                capture_output=True, text=True, timeout=30, env=env,
            )
            if result.returncode == 0:
                logger.info("Replug script succeeded for %s", mac_address)
                return True
            logger.warning("Replug script failed for %s: %s",
                           mac_address, (result.stderr or result.stdout).strip())
        except Exception as exc:
            logger.warning("Replug script error for %s: %s", mac_address, exc)

    result = find_switch_port_for_mac(mac_address)
    if not result:
        logger.warning("Unable to locate switch port for %s", mac_address)
        return False
    switch_host, port = result
    if not switch_port_allowed(port):
        logger.warning("Switch replug blocked for port %s", port)
        return False

    persist_switch_port(mac_address, port, switch_host)

    delay_raw = os.getenv('SWITCH_REPLUG_DELAY_SEC', '3')
    try:
        delay_sec = max(1, int(delay_raw))
    except ValueError:
        delay_sec = 3

    expanded = expand_switch_iface_name(port)
    cmds_down = f"system-view\ninterface {expanded}\nshutdown\nquit\nquit"
    cmds_up   = f"system-view\ninterface {expanded}\nundo shutdown\nquit\nquit"

    run_switch_command(switch_host, cmds_down)
    time.sleep(delay_sec)
    run_switch_command(switch_host, cmds_up)
    logger.info("Replug complete for %s on port %s", mac_address, port)
    return True


# ---------------------------------------------------------------------------
# MAC auth / port reset / VLAN interface / Pi network helpers
# ---------------------------------------------------------------------------

def clear_mac_auth_sessions() -> bool:
    script_path = os.getenv('CLEAR_MAC_AUTH_SCRIPT', '/scripts/hp5130-clear-mac-auth.sh')
    if not os.path.isfile(script_path):
        logger.warning("MAC auth clear script not found: %s", script_path)
        return False
    env = _make_script_env()
    result = subprocess.run([script_path], capture_output=True, text=True, timeout=60, env=env)
    if result.returncode != 0:
        logger.error("MAC auth clear failed (exit=%s). stderr=%s stdout=%s",
                     result.returncode,
                     (result.stderr or '').strip() or '<empty>',
                     (result.stdout or '').strip() or '<empty>')
        return False
    return True


def reset_user_ports() -> bool:
    script_path = os.getenv('RESET_USER_PORTS_SCRIPT', '/scripts/hp5130-reset-user-ports.sh')
    if not os.path.isfile(script_path):
        logger.warning("Reset user ports script not found: %s", script_path)
        return False
    env = _make_script_env()
    result = subprocess.run([script_path], capture_output=True, text=True, timeout=120, env=env)
    if result.returncode != 0:
        logger.error("Reset user ports failed (exit=%s). stderr=%s stdout=%s",
                     result.returncode,
                     (result.stderr or '').strip() or '<empty>',
                     (result.stdout or '').strip() or '<empty>')
        return False
    return True





def reset_pi_network_masks(vlan_ids: list) -> bool:
    vlan_ids = [str(v) for v in vlan_ids if v]
    if not vlan_ids:
        return True
    script_path = os.getenv('PI_NETWORK_SCRIPT', '/scripts/pi-network-update.sh')
    if not os.path.isfile(script_path):
        logger.error("Pi network script not found: %s", script_path)
        return False
    env = os.environ.copy()
    env["VLAN_LIST"] = " ".join(vlan_ids)
    if env.get("PI_NETWORK_DIR"):
        env["NETWORK_DIR"] = env["PI_NETWORK_DIR"]
    env.setdefault("WAN_IFACE", os.getenv("WAN_IFACE", "eth0"))
    env.setdefault("KEA_CONFIG_PATH", "/kea/config/dhcp4.json")
    result = subprocess.run([script_path], capture_output=True, text=True, timeout=120, env=env)
    if result.returncode != 0:
        logger.error("Pi network update failed (exit=%s). stderr=%s stdout=%s",
                     result.returncode,
                     (result.stderr or '').strip() or '<empty>',
                     (result.stdout or '').strip() or '<empty>')
        return False
    return True




def reset_acl_queue_files() -> None:
    queue_base = os.getenv('ACL_QUEUE_DIR') or (
        '/acl-queue' if os.path.isdir('/acl-queue') else '/shared/acl-queue'
    )
    try:
        if os.path.isdir(queue_base):
            for name in os.listdir(queue_base):
                path = os.path.join(queue_base, name)
                is_dedup = name.startswith('.dedup-')
                is_acl_file = (
                    name.startswith('hp5130-acl') and
                    (name.endswith('.queue') or name.endswith('.pid') or name.endswith('.lock'))
                )
                is_acl_lock_dir = (
                    name.startswith('hp5130-acl') and
                    name.endswith('.lock') and
                    os.path.isdir(path)
                )
                if is_dedup or is_acl_file or is_acl_lock_dir:
                    if os.path.isdir(path):
                        shutil.rmtree(path, ignore_errors=True)
                    else:
                        try:
                            os.remove(path)
                            logger.info("ACL queue file cleared: %s", path)
                        except FileNotFoundError:
                            pass
    except Exception as exc:
        logger.warning("Failed to clear ACL queue files: %s", exc)
