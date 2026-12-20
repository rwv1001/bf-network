#!/usr/bin/env python3
"""
NAT Log Parser Service (Containerized)
Parses remote-syslog.log for NAT-Logger entries and stores sessions in PostgreSQL.
Tracks conntrack NEW/UPDATE/DESTROY events; legacy logs use a 60-second gap.
Monitors log freshness and attempts to reinstall UDM logger if stale.
"""

import os
import re
import time
import csv
import logging
import psycopg2
import subprocess
from datetime import datetime, timedelta, timezone
from typing import Optional, Tuple, Dict
from pathlib import Path

# Configuration from environment
LOG_FILE = os.getenv("LOG_FILE", "/logs/remote-syslog.log")
DB_URL = os.getenv("DATABASE_URL", "postgresql://portal_user:change_this_password@127.0.0.1:5432/captive_portal")
KEA_LEASES_FILE = os.getenv("KEA_LEASES_FILE", "/kea/leases/kea-leases4.csv")
POSITION_FILE = os.getenv("POSITION_FILE", "/state/nat-parser.pos")

UDM_SSH_KEY = os.getenv("UDM_SSH_KEY", "/config/udm_key")
UDM_INSTALL_SCRIPT = os.getenv("UDM_INSTALL_SCRIPT", "/scripts/udm-nat-logger-persist.sh")
ROUTER_SSH_KEY = os.getenv("ROUTER_SSH_KEY", os.getenv("TEL_SSH_KEY", "/config/tel_key"))  # Shared key for all non-UDM routers
ROUTER_INSTALL_SCRIPT = os.getenv("ROUTER_INSTALL_SCRIPT", "/scripts/tel-nat-logger-install.sh")
OPNSENSE_INSTALL_SCRIPT = os.getenv("OPNSENSE_INSTALL_SCRIPT", "/scripts/opnsense-nat-logger-install.sh")
LINUX_5G_INSTALL_SCRIPT = os.getenv("LINUX_5G_INSTALL_SCRIPT", "/scripts/ubuntu-5g-nat-logger-install.sh")
PORTAL_IP = os.getenv("PORTAL_IP", "")
USER_VLAN_MIN = os.getenv("USER_VLAN_MIN", "")
USER_VLAN_MAX = os.getenv("USER_VLAN_MAX", "")
ROUTER_CHECK_INTERVAL_SECONDS = int(os.getenv("ROUTER_CHECK_INTERVAL_SECONDS", os.getenv("TEL_CHECK_INTERVAL_SECONDS", "300")))  # 5 min

SESSION_GAP_SECONDS = int(os.getenv("SESSION_GAP_SECONDS", "60"))
STALE_LOG_THRESHOLD_SECONDS = int(os.getenv("STALE_LOG_THRESHOLD_SECONDS", "3600"))
CHECK_INTERVAL_SECONDS = int(os.getenv("CHECK_INTERVAL_SECONDS", "5"))
REINSTALL_COOLDOWN_SECONDS = int(os.getenv("REINSTALL_COOLDOWN_SECONDS", "300"))
RETENTION_DAYS = int(os.getenv("RETENTION_DAYS", "90"))


def local_ips(_cache={}):
    """IPs of this host (host-network container = the Pi itself), cached 5 min."""
    now = time.time()
    if _cache.get("ts", 0) + 300 > now:
        return _cache["ips"]
    import socket as _socket, fcntl as _fcntl, struct as _struct
    ips = {"127.0.0.1", "::1", "0.0.0.0"}
    try:
        with _socket.socket(_socket.AF_INET, _socket.SOCK_DGRAM) as s:
            for _idx, ifname in _socket.if_nameindex():
                try:
                    ips.add(_socket.inet_ntoa(_fcntl.ioctl(
                        s.fileno(), 0x8915,  # SIOCGIFADDR
                        _struct.pack("256s", ifname.encode()[:15]))[20:24]))
                except OSError:
                    continue
    except Exception:
        pass
    for env in ("PORTAL_IP", "HIJACK_DNS_IP"):
        val = os.getenv(env, "").strip()
        if val:
            ips.add(val)
    _cache.update(ts=now, ips=ips)
    return ips
FLUSH_INTERVAL_SECONDS = int(os.getenv("FLUSH_INTERVAL_SECONDS", "15"))

# Logging setup
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger('nat-parser')


class NATParser:
    def __init__(self):
        self.db_conn = None
        self.last_position = None  # None = not yet initialised; will seek to EOF on first open
        self.last_log_timestamp = None
        self.last_reinstall_attempt = None
        self.last_cleanup = None
        self.last_device_ip_sync = None
        self.last_flush = None
        self.active_sessions = {}  # (src_ip, src_port, dst_ip, dst_port) -> session_data
        self.seen_ips = set()  # Track IPs we've seen to trigger updates
        self.cached_routers: list = []       # rows from isp_routers with nat_logger_type != 'none'
        self.router_ip_to_id: Dict[str, int] = {}
        self.last_router_sync: Optional[datetime] = None
        self.router_last_check: Dict[int, datetime] = {}      # router_id -> last check time
        self.router_last_reinstall: Dict[int, datetime] = {}  # router_id -> last reinstall time
        
    def connect_db(self):
        """Connect to PostgreSQL database"""
        try:
            self.db_conn = psycopg2.connect(DB_URL)
            logger.info(f"Connected to database")
            return True
        except Exception as e:
            logger.error(f"Database connection failed: {e}")
            return False
    
    def parse_nat_line(self, line: str) -> Optional[Tuple]:
        """Read legacy and v2 NAT-Logger messages; return event and kernel counters.

        Time is the embedded RFC5424 microsecond timestamp when available,
        otherwise the syslog wrapper timestamp. PostgreSQL timestamps are UTC naive.
        """
        if 'NAT-Logger' not in line or 'SNAT:' not in line:
            return None
        high_res = re.search(r'\b(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d+(?:Z|[+-]\d{2}:\d{2})?)', line)
        coarse = re.match(r'^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:Z|[+-]\d{2}:\d{2})?)', line)
        match = high_res or coarse
        if not match:
            return None
        try:
            timestamp = datetime.fromisoformat(match.group(1).replace('Z', '+00:00'))
            if timestamp.tzinfo:
                timestamp = timestamp.astimezone(timezone.utc).replace(tzinfo=None)
        except ValueError:
            return None
        snat = re.search(r'local_src=([0-9.]+):(\d+)\s+dst=([0-9.]+):(\d+)', line)
        if not snat:
            return None
        src_ip, src_port, dst_ip, dst_port = snat.groups()
        port_match = re.search(r'\bwan_src_port=(\d+)\b', line)
        event_match = re.search(r'\bevent=(NEW|UPDATE|DESTROY)\b', line)
        packets_match = re.search(r'\bpackets=(\d+)\b', line)
        bsent_match = re.search(r'\bbytes_sent=(\d+)\b', line)
        brecv_match = re.search(r'\bbytes_recv=(\d+)\b', line)
        wan_src_port = int(port_match.group(1)) if port_match else None
        if wan_src_port is not None and not 1 <= wan_src_port <= 65535:
            wan_src_port = None
        # INT in the existing schema; do not silently truncate huge counters.
        packets = int(packets_match.group(1)) if packets_match else None
        if packets is not None and packets > 2147483647:
            packets = None
        bytes_sent = int(bsent_match.group(1)) if bsent_match else None
        bytes_recv = int(brecv_match.group(1)) if brecv_match else None
        if bytes_sent is not None and bytes_sent > 9223372036854775807:
            bytes_sent = None
        if bytes_recv is not None and bytes_recv > 9223372036854775807:
            bytes_recv = None
        # Syslog-ng writes "<ISO-ts> <router_ip> ..." at the start of every line
        router_ip = None
        parts = line.split(None, 2)
        if len(parts) >= 2 and re.match(r'^\d{1,3}(?:\.\d{1,3}){3}$', parts[1]):
            router_ip = parts[1]
        return (timestamp, src_ip, int(src_port), dst_ip, int(dst_port),
                wan_src_port, event_match.group(1) if event_match else 'LEGACY',
                packets, bytes_sent, bytes_recv, router_ip)

    def process_nat_entry(self, timestamp, src_ip, src_port, dst_ip, dst_port,
                          wan_src_port=None, event_type='LEGACY', actual_packets=None,
                          bytes_sent=None, bytes_recv=None, router_ip=None):
        """Use conntrack packet/byte counters, not the number of received syslog lines."""
        isp_router_id = self.router_ip_to_id.get(router_ip) if router_ip else None
        key = (src_ip, src_port, dst_ip, dst_port)
        session = self.active_sessions.get(key)
        if session:
            gap = (timestamp - session['last_seen']).total_seconds()
            # Conntrack v2 flows can be idle for hours between NEW and DESTROY.
            # Never split those flows on the legacy 60-second event-gap rule.
            if gap > SESSION_GAP_SECONDS and not session.get('conntrack_v2') and event_type == 'LEGACY':
                self._close_session(key, session)
                session = self.active_sessions.get(key)
        if session is None:
            self._start_new_session(key, timestamp, wan_src_port,
                                    event_type, actual_packets,
                                    bytes_sent, bytes_recv, isp_router_id)
            session = self.active_sessions[key]
        else:
            session['start'] = min(session['start'], timestamp)
            session['last_seen'] = max(session['last_seen'], timestamp)
            session['event_count'] += 1
            if wan_src_port is not None:
                session['wan_src_port'] = wan_src_port
            if isp_router_id is not None and session.get('isp_router_id') is None:
                session['isp_router_id'] = isp_router_id
            if actual_packets is not None:
                if session['packet_count'] is None:
                    session['packet_count'] = actual_packets
                else:
                    session['packet_count'] = max(session['packet_count'], actual_packets)
            if bytes_sent is not None:
                if session['bytes_sent'] is None:
                    session['bytes_sent'] = bytes_sent
                else:
                    session['bytes_sent'] = max(session['bytes_sent'], bytes_sent)
            if bytes_recv is not None:
                if session['bytes_received'] is None:
                    session['bytes_received'] = bytes_recv
                else:
                    session['bytes_received'] = max(session['bytes_received'], bytes_recv)
            session['start_event_seen'] |= event_type == 'NEW'
            session['end_event_seen'] |= event_type == 'DESTROY'
            session['conntrack_v2'] |= event_type != 'LEGACY'
        if event_type == 'DESTROY':
            # The teardown timestamp is the observed end, not a stale timeout.
            self._close_session(key, session)

    def _start_new_session(self, session_key, timestamp,
                           wan_src_port=None, event_type='LEGACY', actual_packets=None,
                           bytes_sent=None, bytes_recv=None, isp_router_id=None):
        src_ip, src_port, dst_ip, dst_port = session_key
        self.active_sessions[session_key] = {
            'src_ip': src_ip, 'src_port': src_port,
            'dst_ip': dst_ip, 'dst_port': dst_port,
            'start': timestamp, 'last_seen': timestamp,
            'wan_src_port': wan_src_port,
            'event_count': 1,
            'packet_count': actual_packets,  # None if no kernel counters
            'bytes_sent': bytes_sent,
            'bytes_received': bytes_recv,
            'isp_router_id': isp_router_id,
            'start_event_seen': event_type == 'NEW',
            'end_event_seen': event_type == 'DESTROY',
            'conntrack_v2': event_type != 'LEGACY',
        }
        self.seen_ips.add(src_ip)

    def _get_port_info_by_ips(self, src_ips):
        """Batch-lookup port info for a set of src IPs.
        Uses Kea leases (timestamped IP->MAC) then mac_port_cache (MAC->port+host)
        so the data reflects what was true when the session was active, not
        the current device state (which may have changed).
        Returns dict of {ip_str: {'src_mac': ..., 'switch_iface': ..., 'switch_host': ...}}.
        """
        if not src_ips:
            return {}

        # Step 1: IP -> MAC via Kea leases file (timestamped)
        ip_to_mac = self._parse_kea_leases(list(src_ips))
        if not ip_to_mac:
            return {}

        # Step 2: MAC -> {switch_iface, switch_host} via mac_port_cache
        macs = [record['mac_address'] for record in ip_to_mac.values()]
        mac_to_port = {}
        try:
            with self.db_conn.cursor() as cur:
                cur.execute(
                    "SELECT mac_address, switch_iface, switch_host "
                    "FROM mac_port_cache WHERE mac_address = ANY(%s)",
                    (macs,)
                )
                for row in cur.fetchall():
                    mac_to_port[row[0]] = {'switch_iface': row[1], 'switch_host': row[2]}
            self.db_conn.commit()
        except Exception as e:
            logger.debug(f"mac_port_cache lookup failed: {e}")
            try:
                self.db_conn.rollback()
            except Exception:
                pass

        # Step 3: Combine into IP-keyed result
        result = {}
        for ip, data in ip_to_mac.items():
            mac = data['mac_address']
            port = mac_to_port.get(mac, {})
            result[ip] = {
                'src_mac':     mac,
                'switch_iface': port.get('switch_iface'),
                'switch_host':  port.get('switch_host'),
            }
        return result

    def _close_session(self, session_key, session):
        """Upsert a completed/expired session with a real translated port if known."""
        if session['src_ip'] in local_ips():
            self.active_sessions.pop(session_key, None)
            return
        try:
            port_map = self._get_port_info_by_ips({session['src_ip']})
            port_info = port_map.get(session['src_ip'], {})
            src_mac = port_info.get('src_mac')
            switch_iface = port_info.get('switch_iface')
            switch_host = port_info.get('switch_host')
            with self.db_conn.cursor() as cur:
                cur.execute("""
                    INSERT INTO nat_sessions
                        (src_ip, src_port, dst_ip, dst_port, session_start,
                         session_end, packet_count, bytes_sent, bytes_received,
                         event_count, wan_src_port,
                         start_event_seen, end_event_seen,
                         src_mac, switch_iface, switch_host, isp_router_id)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    ON CONFLICT (src_ip, src_port, dst_ip, dst_port, session_start)
                    DO UPDATE SET
                        session_end = GREATEST(nat_sessions.session_end, EXCLUDED.session_end),
                        packet_count = GREATEST(nat_sessions.packet_count, EXCLUDED.packet_count),
                        bytes_sent = GREATEST(nat_sessions.bytes_sent, EXCLUDED.bytes_sent),
                        bytes_received = GREATEST(nat_sessions.bytes_received, EXCLUDED.bytes_received),
                        event_count = GREATEST(nat_sessions.event_count, EXCLUDED.event_count),
                        wan_src_port = COALESCE(EXCLUDED.wan_src_port, nat_sessions.wan_src_port),
                        start_event_seen = nat_sessions.start_event_seen OR EXCLUDED.start_event_seen,
                        end_event_seen = nat_sessions.end_event_seen OR EXCLUDED.end_event_seen,
                        src_mac = COALESCE(nat_sessions.src_mac, EXCLUDED.src_mac),
                        switch_iface = COALESCE(nat_sessions.switch_iface, EXCLUDED.switch_iface),
                        switch_host = COALESCE(nat_sessions.switch_host, EXCLUDED.switch_host),
                        isp_router_id = COALESCE(nat_sessions.isp_router_id, EXCLUDED.isp_router_id)
                """, (
                    session['src_ip'], session['src_port'],
                    session['dst_ip'], session['dst_port'],
                    session['start'], session['last_seen'],
                    session['packet_count'], session['bytes_sent'],
                    session['bytes_received'], session['event_count'],
                    session['wan_src_port'], session['start_event_seen'],
                    session['end_event_seen'], src_mac, switch_iface, switch_host,
                    session.get('isp_router_id'),
                ))
            self.db_conn.commit()
            duration = (session['last_seen'] - session['start']).total_seconds()
            complete = session['start_event_seen'] and session['end_event_seen']
            logger.info(
                'Closed session %s:%s -> %s:%s (observed: %.3fs, complete=%s, '
                'kernel_packets=%s, events=%s, wan_port=%s)',
                session['src_ip'], session['src_port'], session['dst_ip'],
                session['dst_port'], duration, complete,
                session['packet_count'], session['event_count'], session['wan_src_port'])
            self.active_sessions.pop(session_key, None)
        except Exception as exc:
            logger.error('Failed to close session: %s', exc)
            try:
                self.db_conn.rollback()
            except Exception:
                pass

    def update_device_ips(self):
        """
        Update device IPs based on Kea leases for recently seen IPs.
        This ensures the devices table stays in sync with DHCP assignments.
        """
        logger.debug(f"update_device_ips called, seen_ips count: {len(self.seen_ips)}")
        
        if not self.seen_ips:
            return
        
        # Only run this check every 30 seconds to avoid excessive queries
        if self.last_device_ip_sync:
            time_since_sync = (datetime.now() - self.last_device_ip_sync).total_seconds()
            if time_since_sync < 30:
                logger.debug(f"Skipping device IP sync, last sync was {time_since_sync:.1f}s ago")
                return
        
        self.last_device_ip_sync = datetime.now()
        logger.info(f"Starting device IP sync for {len(self.seen_ips)} IPs")
        
        ips_to_check = list(self.seen_ips)
        self.seen_ips.clear()  # Clear the set after processing
        
        if not ips_to_check:
            return
        
        try:
            # Read Kea leases CSV file to get IP -> MAC mappings
            ip_to_mac = self._parse_kea_leases(ips_to_check)
            
            logger.info(f"Parsed Kea leases, found {len(ip_to_mac)} IP->MAC mappings")
            
            if not ip_to_mac:
                logger.info(f"No matching leases found for {len(ips_to_check)} IPs")
                return
            
            # Update devices table with new IPs
            updated_count = 0
            with self.db_conn.cursor() as cur:
                for ip, data in ip_to_mac.items():
                    mac = data['mac_address']
                    expire = data['expire']                    # ← Get expire from parsed data

                    cur.execute("""
                        UPDATE ip_leases
                        SET ip_address = %s,
                            lease_expiry = to_timestamp(%s)
                        WHERE mac_address = %s
                        AND from_blocked_pool = false
                        AND EXISTS (
                            SELECT 1 
                            FROM devices d 
                            WHERE d.mac_address = ip_leases.mac_address 
                                AND d.registration_status = 'registered'
                        )
                    """, (ip, expire, mac))

                    if cur.rowcount > 0:
                        updated_count += 1
                        logger.info(f"Updated IP lease: {mac} -> {ip}")

                self.db_conn.commit()
                if updated_count > 0:
                    logger.info(f"Device IP sync complete: updated {updated_count} leases")
                else:
                    logger.info(f"Checked {len(ips_to_check)} IPs, no updates needed")
                    
        except Exception as e:
            logger.error(f"Failed to update device IPs: {e}")
            try:
                self.db_conn.rollback()
            except:
                pass
    
    def _parse_kea_leases(self, ip_list: list) -> Dict[str, dict]:
        """
        Parse Kea leases CSV file and return data for given IPs.
        Returns: {ip_address: {'mac_address': str, 'expire': int}}
        """
        ip_set = set(ip_list)
        result = {}

        try:
            if not os.path.exists(KEA_LEASES_FILE):
                logger.warning(f"Kea leases file not found: {KEA_LEASES_FILE}")
                return {}

            current_time = int(time.time())

            with open(KEA_LEASES_FILE, 'r') as f:
                reader = csv.DictReader(f)

                for row in reader:
                    try:
                        ip_address = row.get('address', '')
                        hwaddr = row.get('hwaddr', '')
                        expire = int(row.get('expire', 0))
                        state = int(row.get('state', 1))

                        if state != 0 or expire < current_time:
                            continue

                        if ip_address in ip_set and hwaddr:
                            result[ip_address] = {
                                'mac_address': hwaddr.lower(),
                                'expire': expire
                            }
                    except (ValueError, KeyError) as e:
                        logger.debug(f"Skipping malformed lease entry: {e}")
                        continue

            logger.debug(f"Found {len(result)} active IP->MAC mappings from Kea leases")
            return result

        except Exception as e:
            logger.error(f"Failed to parse Kea leases file: {e}")
            return {}
    
    def flush_active_sessions(self):
        """Persist active sessions without ending them. Works on the session table only."""
        if not self.active_sessions:
            return
        now = datetime.now()
        if self.last_flush and (now - self.last_flush).total_seconds() < FLUSH_INTERVAL_SECONDS:
            return
        self.last_flush = now
        try:
            port_map = self._get_port_info_by_ips({s['src_ip'] for s in self.active_sessions.values()})
            with self.db_conn.cursor() as cur:
                for session in self.active_sessions.values():
                    if session['src_ip'] in local_ips():
                        continue
                    port_info = port_map.get(session['src_ip'], {})
                    cur.execute("""
                        INSERT INTO nat_sessions
                            (src_ip, src_port, dst_ip, dst_port, session_start,
                             session_end, packet_count, bytes_sent, bytes_received,
                             event_count, wan_src_port,
                             start_event_seen, end_event_seen,
                             src_mac, switch_iface, switch_host, isp_router_id)
                        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                        ON CONFLICT (src_ip, src_port, dst_ip, dst_port, session_start)
                        DO UPDATE SET
                            session_end = GREATEST(nat_sessions.session_end, EXCLUDED.session_end),
                            packet_count = GREATEST(nat_sessions.packet_count, EXCLUDED.packet_count),
                            bytes_sent = GREATEST(nat_sessions.bytes_sent, EXCLUDED.bytes_sent),
                            bytes_received = GREATEST(nat_sessions.bytes_received, EXCLUDED.bytes_received),
                            event_count = GREATEST(nat_sessions.event_count, EXCLUDED.event_count),
                            wan_src_port = COALESCE(EXCLUDED.wan_src_port, nat_sessions.wan_src_port),
                            start_event_seen = nat_sessions.start_event_seen OR EXCLUDED.start_event_seen,
                            end_event_seen = nat_sessions.end_event_seen OR EXCLUDED.end_event_seen,
                            src_mac = COALESCE(nat_sessions.src_mac, EXCLUDED.src_mac),
                            switch_iface = COALESCE(nat_sessions.switch_iface, EXCLUDED.switch_iface),
                            switch_host = COALESCE(nat_sessions.switch_host, EXCLUDED.switch_host),
                            isp_router_id = COALESCE(nat_sessions.isp_router_id, EXCLUDED.isp_router_id)
                    """, (
                        session['src_ip'], session['src_port'],
                        session['dst_ip'], session['dst_port'],
                        session['start'], session['last_seen'],
                        session['packet_count'], session['bytes_sent'],
                        session['bytes_received'], session['event_count'],
                        session['wan_src_port'], session['start_event_seen'],
                        session['end_event_seen'],
                        port_info.get('src_mac'), port_info.get('switch_iface'),
                        port_info.get('switch_host'),
                        session.get('isp_router_id'),
                    ))
            self.db_conn.commit()
            logger.debug('Flushed %d active sessions', len(self.active_sessions))
        except Exception as exc:
            logger.error('Error flushing active sessions: %s', exc)
            try:
                self.db_conn.rollback()
            except Exception:
                pass

    def close_stale_sessions(self):
        """Close legacy sessions after idle gap; retain v2 conntrack flows to DESTROY.

        An idle, still-open conntrack connection must not be treated as a
        0-second session. v2 flows have a 24-hour safety fallback if DESTROY
        was missed (e.g. router reboot/log loss); those are marked incomplete.
        """
        current_time = datetime.now()
        stale_keys = []
        for key, session in self.active_sessions.items():
            idle_seconds = (current_time - session['last_seen']).total_seconds()
            threshold = 86400 if session.get('conntrack_v2') else SESSION_GAP_SECONDS * 2
            if idle_seconds > threshold:
                stale_keys.append(key)
        for key in stale_keys:
            self._close_session(key, self.active_sessions[key])

    def _load_position(self):
        """Load last file position from disk, or default to end-of-file."""
        if os.path.exists(POSITION_FILE):
            try:
                with open(POSITION_FILE, 'r') as f:
                    pos = int(f.read().strip())
                logger.info(f"Resuming from saved position {pos}")
                return pos
            except Exception as e:
                logger.warning(f"Could not read position file: {e}")
        # No saved position – start from current end of file so we don't replay history
        try:
            pos = os.path.getsize(LOG_FILE)
            logger.info(f"No saved position; starting from end of log file (byte {pos})")
            return pos
        except Exception:
            return 0

    def _save_position(self, pos):
        """Persist current file position to disk."""
        try:
            os.makedirs(os.path.dirname(POSITION_FILE), exist_ok=True)
            with open(POSITION_FILE, 'w') as f:
                f.write(str(pos))
        except Exception as e:
            logger.warning(f"Could not save position file: {e}")

    def process_log_file(self):
        """Process new entries from log file"""
        try:
            if not os.path.exists(LOG_FILE):
                logger.warning(f"Log file not found: {LOG_FILE}")
                return

            file_size = os.path.getsize(LOG_FILE)

            # Initialise position on first call
            if self.last_position is None:
                self.last_position = self._load_position()

            # Handle log rotation (file got smaller)
            if file_size < self.last_position:
                logger.info("Log file rotated, resetting position")
                self.last_position = 0
            
            with open(LOG_FILE, 'r') as f:
                f.seek(self.last_position)
                
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    
                    result = self.parse_nat_line(line)
                    if result:
                        self.process_nat_entry(*result)
                        self.last_log_timestamp = datetime.now()

                self.last_position = f.tell()
                self._save_position(self.last_position)
        
        except Exception as e:
            logger.error(f"Error processing log file: {e}")
    
    def load_routers(self):
        """Load ISP routers from the database (gateway_ip -> id map and enabled loggers)."""
        try:
            with self.db_conn.cursor() as cur:
                cur.execute("""
                    SELECT id, name, nat_logger_type, subnet, gateway_ip
                    FROM isp_routers
                    ORDER BY id
                """)
                rows = cur.fetchall()
            self.db_conn.commit()
            routers = []
            ip_map = {}
            for row in rows:
                router_id, name, logger_type, subnet, gateway_ip = row
                if gateway_ip:
                    ip_map[gateway_ip.strip()] = router_id
                if logger_type == 'none':
                    continue
                if not gateway_ip:
                    logger.warning(
                        "ISP router id=%s name=%r has empty gateway_ip; skipping",
                        router_id, name,
                    )
                    continue
                routers.append({
                    'id': router_id,
                    'name': name,
                    'nat_logger_type': logger_type,
                    'subnet': subnet,
                    'gateway_ip': gateway_ip,
                })
            self.cached_routers = routers
            self.router_ip_to_id = ip_map
            self.last_router_sync = datetime.now()
            logger.info(
                "Loaded %s NAT logger router(s): %s",
                len(routers),
                [r['name'] for r in routers],
            )
        except Exception as e:
            logger.error("Failed to load routers from DB: %s", e)
            try:
                self.db_conn.rollback()
            except Exception:
                pass

    def check_all_routers(self):
        """Check all configured ISP routers and reinstall loggers as needed."""
        # Reload router list from DB every 10 minutes so new routers are picked up
        if (self.last_router_sync is None or
                (datetime.now() - self.last_router_sync).total_seconds() > 600):
            self.load_routers()

        for router in self.cached_routers:
            rid = router['id']
            last_check = self.router_last_check.get(rid)
            if last_check and (datetime.now() - last_check).total_seconds() < ROUTER_CHECK_INTERVAL_SECONDS:
                continue
            if router['nat_logger_type'] == 'udm':
                self._check_udm_router(router)
            elif router['nat_logger_type'] == 'openwrt':
                self._check_openwrt_router(router)
            elif router['nat_logger_type'] == 'opnsense':
                self._check_opnsense_router(router)
            elif router['nat_logger_type'] == 'linux_5g':
                self._check_linux_5g_router(router)
            self.router_last_check[rid] = datetime.now()

    def _nat_logs_silent(self) -> bool:
        """True when no parsed NAT-Logger line has arrived within the stale window.

        A running nat_logger.sh is not evidence of working logging: the process
        can be stuck, pointed at the wrong host, or filtered out before the file
        is created. Missing the log file leaves last_log_timestamp unset, which
        must count as silent rather than as "not yet checked".
        """
        if self.last_log_timestamp is None:
            return True
        silent = (datetime.now() - self.last_log_timestamp).total_seconds()
        return silent > STALE_LOG_THRESHOLD_SECONDS

    def _check_udm_router(self, router: dict):
        """Reinstall unless the logger process is up and NAT lines are arriving."""
        host = router['gateway_ip']
        name = router['name']
        if not os.path.exists(UDM_SSH_KEY):
            logger.warning(f"UDM SSH key not found: {UDM_SSH_KEY} - skipping {name} check")
            return
        try:
            logger.info(f"Checking NAT logger on {name} ({host})...")
            result = subprocess.run([
                "ssh", "-i", UDM_SSH_KEY,
                "-o", "StrictHostKeyChecking=no",
                "-o", "ConnectTimeout=10",
                f"root@{host}", "pgrep -f nat_logger.sh"
            ], capture_output=True, timeout=10)
            running = result.returncode == 0 and bool(result.stdout.strip())
            if running and not self._nat_logs_silent():
                pids = result.stdout.decode().strip().split('\n')
                logger.info(f"NAT logger running on {name} (PIDs: {', '.join(pids)})")
                return
            if running:
                logger.warning(
                    "NAT logger process is up on %s but no NAT-Logger lines are arriving; reinstalling",
                    name,
                )
            else:
                logger.warning(f"NAT logger NOT running on {name} - attempting reinstall...")
            self._reinstall_udm_router(router)
        except subprocess.TimeoutExpired:
            logger.error(f"{name} connection timed out")
        except Exception as e:
            logger.error(f"Failed to check {name} logger status: {e}")

    def _extra_ranges_env(self) -> str:
        """Build comma-separated min-max IP ranges for ISP router LAN subnets (e.g. VLAN 3 bypass)."""
        import ipaddress
        ranges = []
        seen = set()
        try:
            with self.db_conn.cursor() as cur:
                cur.execute("SELECT subnet FROM isp_routers WHERE subnet IS NOT NULL AND subnet != '' ORDER BY id")
                subnets = [row[0] for row in cur.fetchall()]
            self.db_conn.commit()
        except Exception:
            try:
                self.db_conn.rollback()
            except Exception:
                pass
            subnets = [r.get('subnet') for r in self.cached_routers if r.get('subnet')]
        for raw in subnets:
            try:
                net = ipaddress.ip_network(raw.strip(), strict=False)
                if net.version != 4:
                    continue
                pair = f"{net.network_address}-{net.broadcast_address}"
                if pair not in seen:
                    seen.add(pair)
                    ranges.append(pair)
            except ValueError:
                continue
        return ",".join(ranges)

    def _reinstall_udm_router(self, router: dict):
        """Reinstall NAT logger on a UDM router."""
        rid = router['id']
        host = router['gateway_ip']
        name = router['name']
        last = self.router_last_reinstall.get(rid)
        if last and (datetime.now() - last).total_seconds() < REINSTALL_COOLDOWN_SECONDS:
            remaining = REINSTALL_COOLDOWN_SECONDS - (datetime.now() - last).total_seconds()
            logger.info(f"{name} reinstall cooldown active ({remaining:.0f}s remaining)")
            return
        self.router_last_reinstall[rid] = datetime.now()
        if not os.path.exists(UDM_SSH_KEY) or not os.path.exists(UDM_INSTALL_SCRIPT):
            logger.warning(f"Missing SSH key or install script for {name}")
            return
        try:
            logger.info(f"Copying install script to {name} ({host})...")
            result = subprocess.run([
                "scp", "-i", UDM_SSH_KEY,
                "-o", "StrictHostKeyChecking=no", "-o", "ConnectTimeout=10",
                UDM_INSTALL_SCRIPT, f"root@{host}:/tmp/udm-nat-logger-persist.sh"
            ], capture_output=True, timeout=30)
            if result.returncode != 0:
                logger.error(f"SCP to {name} failed: {result.stderr.decode()}")
                return
            extra_ranges = self._extra_ranges_env()
            env_prefix = (f"PORTAL_IP='{PORTAL_IP}' "
                          f"USER_VLAN_MIN='{USER_VLAN_MIN}' "
                          f"USER_VLAN_MAX='{USER_VLAN_MAX}' "
                          f"EXTRA_RANGES='{extra_ranges}'")
            result = subprocess.run([
                "ssh", "-i", UDM_SSH_KEY,
                "-o", "StrictHostKeyChecking=no", "-o", "ConnectTimeout=10",
                f"root@{host}",
                f"{env_prefix} bash /tmp/udm-nat-logger-persist.sh"
            ], capture_output=True, timeout=60)
            if result.returncode == 0:
                logger.info(f"Successfully reinstalled NAT logger on {name}")
                logger.debug(result.stdout.decode())
            else:
                logger.error(f"{name} install script failed: {result.stderr.decode()}")
        except subprocess.TimeoutExpired:
            logger.error(f"{name} connection timed out during reinstall")
        except Exception as e:
            logger.error(f"{name} reinstall failed: {e}")

    def _check_openwrt_router(self, router: dict):
        """Check if NAT logger is running on an OpenWRT router, reinstall if not."""
        host = router['gateway_ip']
        name = router['name']
        if not os.path.exists(ROUTER_SSH_KEY):
            logger.warning(f"Router SSH key not found: {ROUTER_SSH_KEY} - skipping {name} check")
            return
        try:
            logger.info(f"Checking NAT logger on {name} ({host})...")
            result = subprocess.run([
                "ssh", "-i", ROUTER_SSH_KEY,
                "-o", "StrictHostKeyChecking=no",
                "-o", "ConnectTimeout=10",
                f"root@{host}", "pgrep -f nat_logger.sh"
            ], capture_output=True, timeout=10)
            if result.returncode == 0:
                pids = result.stdout.decode().strip().split('\n')
                logger.info(f"NAT logger running on {name} (PIDs: {', '.join(pids)})")
            else:
                logger.warning(f"NAT logger NOT running on {name} - attempting reinstall...")
                self._reinstall_openwrt_router(router)
        except subprocess.TimeoutExpired:
            logger.error(f"{name} connection timed out")
        except Exception as e:
            logger.error(f"Failed to check {name} logger status: {e}")

    def _reinstall_openwrt_router(self, router: dict):
        """Reinstall NAT logger on an OpenWRT router."""
        rid = router['id']
        host = router['gateway_ip']
        name = router['name']
        last = self.router_last_reinstall.get(rid)
        if last and (datetime.now() - last).total_seconds() < REINSTALL_COOLDOWN_SECONDS:
            remaining = REINSTALL_COOLDOWN_SECONDS - (datetime.now() - last).total_seconds()
            logger.info(f"{name} reinstall cooldown active ({remaining:.0f}s remaining)")
            return
        self.router_last_reinstall[rid] = datetime.now()
        if not os.path.exists(ROUTER_SSH_KEY) or not os.path.exists(ROUTER_INSTALL_SCRIPT):
            logger.warning(f"Missing SSH key or install script for {name}")
            return
        try:
            logger.info(f"Copying install script to {name} ({host})...")
            result = subprocess.run([
                "scp", "-i", ROUTER_SSH_KEY,
                "-o", "StrictHostKeyChecking=no", "-o", "ConnectTimeout=10",
                ROUTER_INSTALL_SCRIPT, f"root@{host}:/tmp/tel-nat-logger-install.sh"
            ], capture_output=True, timeout=30)
            if result.returncode != 0:
                logger.error(f"SCP to {name} failed: {result.stderr.decode()}")
                return
            extra_ranges = self._extra_ranges_env()
            env_prefix = (f"PORTAL_IP='{PORTAL_IP}' "
                          f"USER_VLAN_MIN='{USER_VLAN_MIN}' "
                          f"USER_VLAN_MAX='{USER_VLAN_MAX}' "
                          f"EXTRA_RANGES='{extra_ranges}'")
            result = subprocess.run([
                "ssh", "-i", ROUTER_SSH_KEY,
                "-o", "StrictHostKeyChecking=no", "-o", "ConnectTimeout=10",
                f"root@{host}",
                f"{env_prefix} sh /tmp/tel-nat-logger-install.sh"
            ], capture_output=True, timeout=60)
            if result.returncode == 0:
                logger.info(f"Successfully reinstalled NAT logger on {name}")
                logger.debug(result.stdout.decode())
            else:
                logger.error(f"{name} install script failed: {result.stderr.decode()}")
        except subprocess.TimeoutExpired:
            logger.error(f"{name} connection timed out during reinstall")
        except Exception as e:
            logger.error(f"{name} reinstall failed: {e}")
    
    def _check_opnsense_router(self, router: dict):
        host = router['gateway_ip']
        name = router['name']
        if not os.path.exists(ROUTER_SSH_KEY):
            logger.warning("Router SSH key not found: %s - skipping %s", ROUTER_SSH_KEY, name)
            return
        try:
            logger.info("Checking NAT logger on %s (%s)...", name, host)
            result = subprocess.run([
                "ssh", "-i", ROUTER_SSH_KEY,
                "-o", "StrictHostKeyChecking=no",
                "-o", "ConnectTimeout=10",
                f"root@{host}", "pgrep -f nat_logger.sh",
            ], capture_output=True, timeout=10)
            if result.returncode == 0 and bool(result.stdout.strip()):
                pids = result.stdout.decode().strip().split('\n')
                logger.info("NAT logger running on %s (PIDs: %s)", name, ", ".join(pids))
            else:
                logger.warning("NAT logger NOT running on %s - attempting reinstall...", name)
                self._reinstall_opnsense_router(router)
        except subprocess.TimeoutExpired:
            logger.error("%s connection timed out", name)
        except Exception as e:
            logger.error("Failed to check %s logger status: %s", name, e)

    def _reinstall_opnsense_router(self, router: dict):
        rid = router['id']
        host = router['gateway_ip']
        name = router['name']
        last = self.router_last_reinstall.get(rid)
        if last and (datetime.now() - last).total_seconds() < REINSTALL_COOLDOWN_SECONDS:
            remaining = REINSTALL_COOLDOWN_SECONDS - (datetime.now() - last).total_seconds()
            logger.info("%s reinstall cooldown active (%.0fs remaining)", name, remaining)
            return
        self.router_last_reinstall[rid] = datetime.now()
        if not os.path.exists(ROUTER_SSH_KEY) or not os.path.exists(OPNSENSE_INSTALL_SCRIPT):
            logger.warning("Missing SSH key or OPNsense install script for %s", name)
            return
        try:
            logger.info("Copying install script to %s (%s)...", name, host)
            result = subprocess.run([
                "scp", "-i", ROUTER_SSH_KEY,
                "-o", "StrictHostKeyChecking=no", "-o", "ConnectTimeout=10",
                OPNSENSE_INSTALL_SCRIPT, f"root@{host}:/tmp/opnsense-nat-logger-install.sh",
            ], capture_output=True, timeout=30)
            if result.returncode != 0:
                logger.error("SCP to %s failed: %s", name, result.stderr.decode())
                return
            extra_ranges = self._extra_ranges_env()
            env_prefix = (
                f"PORTAL_IP='{PORTAL_IP}' "
                f"USER_VLAN_MIN='{USER_VLAN_MIN}' "
                f"USER_VLAN_MAX='{USER_VLAN_MAX}' "
                f"EXTRA_RANGES='{extra_ranges}'"
            )
            # OPNsense root uses opnsense-shell/csh, which rejects VAR=val cmd syntax.
            result = subprocess.run([
                "ssh", "-i", ROUTER_SSH_KEY,
                "-o", "StrictHostKeyChecking=no", "-o", "ConnectTimeout=10",
                f"root@{host}",
                f"env {env_prefix} /bin/sh /tmp/opnsense-nat-logger-install.sh",
            ], capture_output=True, timeout=60)
            if result.returncode == 0:
                logger.info("Successfully reinstalled NAT logger on %s", name)
                logger.debug(result.stdout.decode())
            else:
                logger.error("%s install script failed: %s", name, result.stderr.decode())
        except subprocess.TimeoutExpired:
            logger.error("%s connection timed out during reinstall", name)
        except Exception as e:
            logger.error("%s reinstall failed: %s", name, e)

    def _check_linux_5g_router(self, router: dict):
        host = router['gateway_ip']
        name = router['name']
        if not os.path.exists(ROUTER_SSH_KEY):
            logger.warning("Router SSH key not found: %s - skipping %s", ROUTER_SSH_KEY, name)
            return
        try:
            logger.info("Checking NAT logger on %s (%s)...", name, host)
            result = subprocess.run([
                "ssh", "-i", ROUTER_SSH_KEY,
                "-o", "StrictHostKeyChecking=no",
                "-o", "ConnectTimeout=10",
                f"root@{host}", "systemctl is-active --quiet bf-nat-logger.service",
            ], capture_output=True, timeout=10)
            if result.returncode == 0:
                logger.info("bf-nat-logger.service active on %s", name)
            else:
                logger.warning("bf-nat-logger.service NOT active on %s - attempting reinstall...", name)
                self._reinstall_linux_5g_router(router)
        except subprocess.TimeoutExpired:
            logger.error("%s connection timed out", name)
        except Exception as e:
            logger.error("Failed to check %s logger status: %s", name, e)

    def _reinstall_linux_5g_router(self, router: dict):
        rid = router['id']
        host = router['gateway_ip']
        name = router['name']
        last = self.router_last_reinstall.get(rid)
        if last and (datetime.now() - last).total_seconds() < REINSTALL_COOLDOWN_SECONDS:
            remaining = REINSTALL_COOLDOWN_SECONDS - (datetime.now() - last).total_seconds()
            logger.info("%s reinstall cooldown active (%.0fs remaining)", name, remaining)
            return
        self.router_last_reinstall[rid] = datetime.now()
        if not os.path.exists(ROUTER_SSH_KEY) or not os.path.exists(LINUX_5G_INSTALL_SCRIPT):
            logger.warning("Missing SSH key or Linux 5G install script for %s", name)
            return
        try:
            logger.info("Copying Linux 5G NAT logger script to %s (%s)...", name, host)
            result = subprocess.run([
                "scp", "-i", ROUTER_SSH_KEY,
                "-o", "StrictHostKeyChecking=no", "-o", "ConnectTimeout=10",
                LINUX_5G_INSTALL_SCRIPT, f"root@{host}:/tmp/ubuntu-5g-nat-logger-install.sh",
            ], capture_output=True, timeout=30)
            if result.returncode != 0:
                logger.error("SCP to %s failed: %s", name, result.stderr.decode())
                return
            extra_ranges = self._extra_ranges_env()
            env_prefix = (
                f"PORTAL_IP='{PORTAL_IP}' "
                f"USER_VLAN_MIN='{USER_VLAN_MIN}' "
                f"USER_VLAN_MAX='{USER_VLAN_MAX}' "
                f"EXTRA_RANGES='{extra_ranges}'"
            )
            result = subprocess.run([
                "ssh", "-i", ROUTER_SSH_KEY,
                "-o", "StrictHostKeyChecking=no", "-o", "ConnectTimeout=10",
                f"root@{host}",
                f"{env_prefix} bash /tmp/ubuntu-5g-nat-logger-install.sh",
            ], capture_output=True, timeout=60)
            if result.returncode == 0:
                logger.info("Successfully reinstalled NAT logger on %s", name)
            else:
                logger.error("%s install script failed: %s", name, result.stderr.decode())
        except subprocess.TimeoutExpired:
            logger.error("%s connection timed out during reinstall", name)
        except Exception as e:
            logger.error("%s reinstall failed: %s", name, e)

    def check_log_freshness(self):
        """Check if logs are stale and attempt reinstall if needed."""
        if not self._nat_logs_silent():
            return
        if self.last_reinstall_attempt:
            time_since_reinstall = (datetime.now() - self.last_reinstall_attempt).total_seconds()
            if time_since_reinstall < REINSTALL_COOLDOWN_SECONDS:
                return
        if self.last_log_timestamp is None:
            logger.warning("No NAT-Logger lines received yet")
        else:
            time_since_last_log = (datetime.now() - self.last_log_timestamp).total_seconds()
            logger.warning(f"No NAT logs for {time_since_last_log/60:.1f} minutes")
        self.attempt_udm_reinstall()
    
    def attempt_udm_reinstall(self):
        """Stale-log triggered reinstall: find the UDM router from cache and reinstall."""
        logger.info("Attempting to reinstall NAT logger on UDM (stale log trigger)...")
        self.last_reinstall_attempt = datetime.now()
        udm_routers = [r for r in self.cached_routers if r['nat_logger_type'] == 'udm']
        if not udm_routers:
            self.load_routers()
            udm_routers = [r for r in self.cached_routers if r['nat_logger_type'] == 'udm']
        if not udm_routers:
            logger.warning("No UDM router found in DB - cannot reinstall")
            return
        for router in udm_routers:
            self._reinstall_udm_router(router)
    
    def cleanup_old_sessions(self):
        """Delete NAT sessions older than RETENTION_DAYS"""
        # Only run cleanup once per day
        if self.last_cleanup:
            time_since_cleanup = (datetime.now() - self.last_cleanup).total_seconds()
            if time_since_cleanup < 86400:  # 24 hours
                return
        
        try:
            cutoff_date = datetime.now() - timedelta(days=RETENTION_DAYS)
            
            with self.db_conn.cursor() as cur:
                cur.execute("""
                    DELETE FROM nat_sessions 
                    WHERE session_end < %s
                """, (cutoff_date,))
                
                deleted_count = cur.rowcount
            
            self.db_conn.commit()
            
            if deleted_count > 0:
                logger.info(f"Cleaned up {deleted_count} NAT sessions older than {RETENTION_DAYS} days")
            else:
                logger.debug(f"No NAT sessions older than {RETENTION_DAYS} days to clean up")
            
            self.last_cleanup = datetime.now()
            
        except Exception as e:
            logger.error(f"Failed to cleanup old sessions: {e}")
            try:
                self.db_conn.rollback()
            except:
                pass
    
    def check_udm_logger_running(self):
        """Backwards-compatible: delegate to check_all_routers for UDM routers."""
        udm_routers = [r for r in self.cached_routers if r['nat_logger_type'] == 'udm']
        for router in udm_routers:
            self._check_udm_router(router)
            self.router_last_check[router['id']] = datetime.now()
    
    def run(self):
        """Main loop"""
        logger.info("NAT Parser Service starting...")
        
        # Wait for database to be ready
        max_retries = 30
        retry_count = 0
        while retry_count < max_retries:
            if self.connect_db():
                break
            retry_count += 1
            logger.info(f"Waiting for database... ({retry_count}/{max_retries})")
            time.sleep(2)
        
        if not self.db_conn:
            logger.error("Failed to connect to database after retries, exiting")
            return
        
        logger.info(f"Monitoring log file: {LOG_FILE}")
        logger.info(f"Session gap threshold: {SESSION_GAP_SECONDS}s")
        logger.info(f"Stale log threshold: {STALE_LOG_THRESHOLD_SECONDS}s")
        logger.info(f"NAT retention: {RETENTION_DAYS} days")

        # Load router list from DB and check all loggers at startup
        self.load_routers()
        self.check_all_routers()
        
        try:
            while True:
                # Process new log entries
                self.process_log_file()

                # Flush active sessions to DB so Traffic Viewer shows them live
                self.flush_active_sessions()

                # Update device IPs based on recently seen traffic
                self.update_device_ips()
                
                # Close stale sessions
                self.close_stale_sessions()
                
                # Check log freshness (triggers UDM reinstall if stale)
                self.check_log_freshness()

                # Periodically check all routers are still running
                self.check_all_routers()
                
                # Cleanup old sessions (runs once per day)
                self.cleanup_old_sessions()
                
                # Sleep before next check
                time.sleep(CHECK_INTERVAL_SECONDS)
        
        except KeyboardInterrupt:
            logger.info("Shutting down...")
        finally:
            # Close any remaining active sessions
            logger.info(f"Closing {len(self.active_sessions)} active sessions...")
            for key, session in list(self.active_sessions.items()):
                self._close_session(key, self.active_sessions[key])
            
            if self.db_conn:
                self.db_conn.close()
            logger.info("NAT Parser Service stopped")


if __name__ == "__main__":
    parser = NATParser()
    parser.run()
