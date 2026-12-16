#!/bin/sh
# OPNsense NAT logger — persist across reboot via rc.syshook
# Emits the same NAT-Logger lines as the UDM script so nat-parser needs no new regex.
set -e

PORTAL_IP="${PORTAL_IP:?PORTAL_IP required}"
USER_VLAN_MIN="${USER_VLAN_MIN:?USER_VLAN_MIN is required}"
USER_VLAN_MAX="${USER_VLAN_MAX:?USER_VLAN_MAX is required}"

echo "=== OPNsense NAT Logger Installation ==="

mkdir -p /root /usr/local/etc/rc.syshook.d/start

cat > /root/nat_logger.sh << 'NATEOF'
#!/bin/sh
# Poll pf state table; log new user-VLAN SNAT mappings to the Pi.
SYSLOG_TAG="NAT-Logger"
REMOTE_SYSLOG="__PORTAL_IP__"
USER_VLAN_MIN="__USER_VLAN_MIN__"
USER_VLAN_MAX="__USER_VLAN_MAX__"
STATE_FILE="/tmp/opnsense_nat_state"
PIDFILE="/var/run/nat_logger.pid"

echo $$ > "$PIDFILE"
touch "$STATE_FILE"

logger -t "$SYSLOG_TAG" "NAT Logger starting - logging to $REMOTE_SYSLOG"

send_log() {
    msg="$1"
    # Include SYSLOG_TAG in the message body so syslog-ng's "$ISODATE $HOST $MSG"
    # template preserves "NAT-Logger" for nat-parser.
    # FreeBSD logger: -h = remote host. Fall back to UDP 514.
    if logger -t "$SYSLOG_TAG" -h "$REMOTE_SYSLOG" "${SYSLOG_TAG}: ${msg}" 2>/dev/null; then
        return 0
    fi
    printf '<14>%s %s: %s: %s\n' "$(date '+%b %e %H:%M:%S')" "$SYSLOG_TAG" "$SYSLOG_TAG" "$msg" \
        | nc -u -w1 "$REMOTE_SYSLOG" 514 2>/dev/null || true
}

send_log "NAT Logger starting"

# FreeBSD/OPNsense pfctl -s state outbound NAT lines look like:
#   all tcp 192.168.68.102:46624 (10.7.11.7:49535) -> 52.98.145.98:443  ESTABLISHED:ESTABLISHED
# (WAN addr:port first, local client addr:port in parentheses.)
# Also handles reversed parens and non-NAT "local:port -> dst:port" lines.
parse_and_log() {
    pfctl -s state 2>/dev/null | awk -v min="$USER_VLAN_MIN" -v max="$USER_VLAN_MAX" '
        function ip2i(a, p) {
            if (split(a, p, ".") != 4) return -1
            return ((p[1]*256 + p[2])*256 + p[3])*256 + p[4]
        }
        function in_range(ip, n) {
            n = ip2i(ip)
            return (n >= min_i && n <= max_i)
        }
        BEGIN {
            min_i = ip2i(min)
            max_i = ip2i(max)
        }
        {
            proto_ok = 0
            arrow = 0
            for (i = 1; i <= NF; i++) {
                if ($i == "tcp" || $i == "udp") proto_ok = 1
                if ($i == "->") { arrow = i; break }
            }
            if (!proto_ok || arrow < 3 || arrow >= NF) next

            dst_tok = $(arrow + 1)
            if (dst_tok !~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+:[0-9]+$/) next
            split(dst_tok, d, ":")
            dst = d[1]; dport = d[2]

            src = ""; sport = ""; wan_port = ""
            prev = $(arrow - 1)
            if (prev ~ /^\([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+:[0-9]+\)$/) {
                gsub(/^\(|\)$/, "", prev)
                split(prev, p, ":")
                p_ip = p[1]; p_port = p[2]
                bare = (arrow >= 4) ? $(arrow - 2) : ""
                if (bare ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+:[0-9]+$/) {
                    split(bare, b, ":")
                    b_ip = b[1]; b_port = b[2]
                    if (in_range(p_ip)) {
                        src = p_ip; sport = p_port; wan_port = b_port
                    } else if (in_range(b_ip)) {
                        src = b_ip; sport = b_port; wan_port = p_port
                    }
                } else if (in_range(p_ip)) {
                    src = p_ip; sport = p_port
                }
            } else if (prev ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+:[0-9]+$/) {
                split(prev, b, ":")
                if (in_range(b[1])) {
                    src = b[1]; sport = b[2]
                }
            }

            if (src != "" && sport != "" && dst != "" && dport != "")
                print src, sport, dst, dport, (wan_port != "" ? wan_port : "-")
        }
    ' | while read -r src_ip sport dst_ip dport wan_port; do
        [ -n "$src_ip" ] || continue
        conn_id="${src_ip}:${sport}:${dst_ip}:${dport}"
        if grep -q "^${conn_id}$" "$STATE_FILE" 2>/dev/null; then
            continue
        fi
        echo "$conn_id" >> "$STATE_FILE"
        if [ -n "$wan_port" ] && [ "$wan_port" != "-" ]; then
            send_log "SNAT: local_src=${src_ip}:${sport} dst=${dst_ip}:${dport} wan_src_port=${wan_port}"
        else
            send_log "SNAT: local_src=${src_ip}:${sport} dst=${dst_ip}:${dport}"
        fi
    done

    if [ -f "$STATE_FILE" ]; then
        lines=$(wc -l < "$STATE_FILE")
        if [ "$lines" -gt 10000 ]; then
            tail -5000 "$STATE_FILE" > "${STATE_FILE}.tmp"
            mv "${STATE_FILE}.tmp" "$STATE_FILE"
        fi
    fi
}

send_log "NAT Logger running"
while true; do
    parse_and_log
    sleep 2
done
NATEOF

sed -i.bak \
    -e "s|__PORTAL_IP__|${PORTAL_IP}|g" \
    -e "s|__USER_VLAN_MIN__|${USER_VLAN_MIN}|g" \
    -e "s|__USER_VLAN_MAX__|${USER_VLAN_MAX}|g" \
    /root/nat_logger.sh
rm -f /root/nat_logger.sh.bak
chmod 755 /root/nat_logger.sh

cat > /usr/local/etc/rc.syshook.d/start/99-natlogger << 'BOOTEOF'
#!/bin/sh
SCRIPT="/root/nat_logger.sh"
PIDFILE="/var/run/nat_logger.pid"
if [ -f "$PIDFILE" ]; then
    old=$(cat "$PIDFILE")
    kill "$old" 2>/dev/null || true
    rm -f "$PIDFILE"
fi
pkill -f "/root/nat_logger.sh" 2>/dev/null || true
sleep 1
daemon -p "$PIDFILE" "$SCRIPT"
BOOTEOF
chmod 755 /usr/local/etc/rc.syshook.d/start/99-natlogger

/usr/local/etc/rc.syshook.d/start/99-natlogger

echo "=== Installation complete ==="
echo "  script:  /root/nat_logger.sh"
echo "  boot:    /usr/local/etc/rc.syshook.d/start/99-natlogger"
echo "  target:  ${PORTAL_IP}:514"
echo "  status:  pgrep -fl nat_logger"