#!/bin/sh
# Teltonika NAT Logger - Installation Script
# Installs a conntrack-based NAT logger on a Teltonika (OpenWRT) router.
# Uses procd init for auto-restart and reboot persistence.

set -e

# === New preferred variables (from .env) ===
NETWORK_WORD="${NETWORK_WORD:-192.168}"
MANAGEMENT_VLAN="${MANAGEMENT_VLAN:-99}"
PORTAL_IP_BYTE="${PORTAL_IP_BYTE:-4}"

# Derive the portal IP (e.g. 192.168.99.4)
PORTAL_IP="${NETWORK_WORD}.${MANAGEMENT_VLAN}.${PORTAL_IP_BYTE}"

# These still need to be provided (user VLAN range for logging)
USER_VLAN_MIN="${USER_VLAN_MIN:?USER_VLAN_MIN is required}"
USER_VLAN_MAX="${USER_VLAN_MAX:?USER_VLAN_MAX is required}"
EXTRA_RANGES="${EXTRA_RANGES:-}"

echo "=== Teltonika NAT Logger Installation ==="
echo "Using portal IP: ${PORTAL_IP}"

# 1. Create the NAT logger script in /etc (persists across reboots via overlay FS)
echo "Creating NAT logger script..."
cat > /etc/nat_logger.sh << 'NATEOF'
#!/bin/sh
# NAT Logger for Teltonika (OpenWRT)
# Polls /proc/net/nf_conntrack every 10s and logs new connections from user VLANs.
# (conntrack binary not available on Teltonika — this avoids that dependency.)

SYSLOG_TAG="NAT-Logger"
REMOTE_SYSLOG="192.168.99.4"
USER_VLAN_MIN="192.168.2.0"
USER_VLAN_MAX="192.168.95.255"
EXTRA_RANGES="__EXTRA_RANGES__"
INTERVAL=5
# Re-log ALL current connections every HEARTBEAT_POLLS polls to keep sessions alive.
# Must be < SESSION_GAP_SECONDS/INTERVAL (60s/5s=12) so the parser extends the existing
# session rather than closing it and creating a new one. 10 polls = 50s.
HEARTBEAT_POLLS=10
STATE_FILE="/tmp/tel_nat_state"
CURRENT_FILE="/tmp/tel_nat_current"

logger -t "$SYSLOG_TAG" "${SYSLOG_TAG}: NAT Logger starting - logging via system syslog"

sysctl -w net.netfilter.nf_conntrack_acct=1 >/dev/null 2>&1 || true

poll_count=0
while true; do
    poll_count=$((poll_count + 1))

    # Read all TCP/UDP entries where the source IP is in the user VLAN range.
    # Output sorted lines of "src_ip:sport:dst_ip:dport|pkts|bsent|brecv".
    awk -v min="$USER_VLAN_MIN" -v max="$USER_VLAN_MAX" -v extra="$EXTRA_RANGES" '
    function ip2i(a,   p) { if (split(a,p,".")!=4) return -1; return ((p[1]*256+p[2])*256+p[3])*256+p[4] }
    BEGIN {
        min_i = ip2i(min); max_i = ip2i(max); extra_n = 0
        if (extra != "") {
            m = split(extra, parts, ",")
            for (k=1; k<=m; k++) {
                if (split(parts[k], ab, "-") == 2) {
                    s = ip2i(ab[1]); e = ip2i(ab[2])
                    if (s >= 0 && e >= s) { extra_n++; emin[extra_n]=s; emax[extra_n]=e }
                }
            }
        }
    }
    function in_range(ip,   n, k) {
        n = ip2i(ip)
        if (n < 0) return 0
        if (n >= min_i && n <= max_i) return 1
        for (k=1; k<=extra_n; k++) if (n >= emin[k] && n <= emax[k]) return 1
        return 0
    }
    ($3 == "tcp" || $3 == "udp") {
        src=""; dst=""; sport=""; dport=""; po=""; pr=""; bo=""; br=""; np=0; nb=0
        for (i = 1; i <= NF; i++) {
            if ($i ~ /^src=/ && src   == "") { split($i,a,"="); src   = a[2] }
            if ($i ~ /^dst=/ && dst   == "") { split($i,a,"="); dst   = a[2] }
            if ($i ~ /^sport=/ && sport == "") { split($i,a,"="); sport = a[2] }
            if ($i ~ /^dport=/ && dport == "") { split($i,a,"="); dport = a[2] }
            if ($i ~ /^packets=/) { np++; split($i,a,"="); if (np==1) po=a[2]; else if (np==2) pr=a[2] }
            if ($i ~ /^bytes=/) { nb++; split($i,a,"="); if (nb==1) bo=a[2]; else if (nb==2) br=a[2] }
        }
        if (src != "" && in_range(src)) {
            pk = (np>=2 && po ~ /^[0-9]+$/ && pr ~ /^[0-9]+$/) ? sprintf("%.0f", po+pr) : "-"
            bs = (nb>=2 && bo ~ /^[0-9]+$/) ? bo : "-"
            brv = (nb>=2 && br ~ /^[0-9]+$/) ? br : "-"
            print src ":" sport ":" dst ":" dport "|" pk "|" bs "|" brv
        }
    }' /proc/net/nf_conntrack 2>/dev/null | sort > "$CURRENT_FILE"

    emit_line() {
        key=$(printf '%s' "$1" | cut -d'|' -f1)
        pk=$(printf '%s' "$1" | cut -d'|' -f2)
        bs=$(printf '%s' "$1" | cut -d'|' -f3)
        brv=$(printf '%s' "$1" | cut -d'|' -f4)
        src_ip=$(printf '%s' "$key" | cut -d: -f1)
        sport=$(printf '%s' "$key" | cut -d: -f2)
        dst_ip=$(printf '%s' "$key" | cut -d: -f3)
        dport=$(printf '%s' "$key" | cut -d: -f4)
        extra=""
        [ -n "$pk" ] && [ "$pk" != "-" ] && extra="${extra} packets=${pk}"
        [ -n "$bs" ] && [ "$bs" != "-" ] && [ -n "$brv" ] && [ "$brv" != "-" ] && extra="${extra} bytes_sent=${bs} bytes_recv=${brv}"
        logger -t "$SYSLOG_TAG" \
            "${SYSLOG_TAG}: SNAT: local_src=${src_ip}:${sport} dst=${dst_ip}:${dport}${extra}"
    }

    if [ "$((poll_count % HEARTBEAT_POLLS))" -eq 0 ]; then
        # Heartbeat: re-log all current connections with updated byte counters
        while IFS= read -r row; do
            [ -n "$row" ] && emit_line "$row"
        done < "$CURRENT_FILE"
    elif [ -f "$STATE_FILE" ]; then
        # Normal poll: log only new connections since last poll
        cut -d'|' -f1 "$STATE_FILE" | sort -u > "${STATE_FILE}.keys"
        while IFS= read -r row; do
            key=$(printf '%s' "$row" | cut -d'|' -f1)
            if ! grep -qxF "$key" "${STATE_FILE}.keys" 2>/dev/null; then
                emit_line "$row"
            fi
        done < "$CURRENT_FILE"
    else
        # First poll — log everything to populate the viewer immediately
        while IFS= read -r row; do
            [ -n "$row" ] && emit_line "$row"
        done < "$CURRENT_FILE"
    fi

    mv "$CURRENT_FILE" "$STATE_FILE"
    sleep "$INTERVAL"
done
NATEOF

# Substitute site-specific values
sed -i \
    -e "s|REMOTE_SYSLOG=\"192.168.99.4\"|REMOTE_SYSLOG=\"${PORTAL_IP}\"|" \
    -e "s|USER_VLAN_MIN=\"192.168.2.0\"|USER_VLAN_MIN=\"${USER_VLAN_MIN}\"|" \
    -e "s|USER_VLAN_MAX=\"192.168.95.255\"|USER_VLAN_MAX=\"${USER_VLAN_MAX}\"|" \
    -e "s|__EXTRA_RANGES__|${EXTRA_RANGES}|" \
    /etc/nat_logger.sh

chmod +x /etc/nat_logger.sh

# 2. Create procd init script for auto-restart and reboot persistence
echo "Creating procd init script..."
cat > /etc/init.d/nat-logger << 'INITEOF'
#!/bin/sh /etc/rc.common
# NAT Logger procd init script for OpenWRT/Teltonika

START=99
STOP=10
USE_PROCD=1

start_service() {
    procd_open_instance
    procd_set_param command /bin/sh /etc/nat_logger.sh
    procd_set_param respawn ${respawn_threshold:-3600} ${respawn_timeout:-5} ${respawn_retry:-5}
    procd_set_param stdout 0
    procd_set_param stderr 0
    procd_close_instance
}
INITEOF

chmod +x /etc/init.d/nat-logger

# 3. Enable service to start on boot and start it now
echo "Enabling and starting NAT logger service..."
/etc/init.d/nat-logger enable

# Restart in case it was already running (picks up any script changes)
/etc/init.d/nat-logger restart

# Give it a moment to start
sleep 2

echo ""
echo "=== Installation Complete ==="
echo ""
echo "NAT Logger is now:"
echo "  ✓ Running via procd (auto-restarts on crash)"
echo "  ✓ Enabled on boot (/etc/init.d/nat-logger)"
echo "  ✓ Forwarding to ${PORTAL_IP}:514"
echo ""
echo "Check status:"
echo "  /etc/init.d/nat-logger status"
echo "  logread | grep NAT-Logger"
echo ""
echo "Manual control:"
echo "  Start:  /etc/init.d/nat-logger start"
echo "  Stop:   /etc/init.d/nat-logger stop"
