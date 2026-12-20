#!/bin/bash
# Ubuntu / Raspberry Pi OS 5G Router NAT Logger - Persistent Installation Script
# Uses systemd + conntrack -E -o extended to emit SNAT tuples with upload/download
# byte counters to the bf-network syslog server.
set -e

PORTAL_IP="${PORTAL_IP:?PORTAL_IP required}"
USER_VLAN_MIN="${USER_VLAN_MIN:?USER_VLAN_MIN is required}"
USER_VLAN_MAX="${USER_VLAN_MAX:?USER_VLAN_MAX is required}"
EXTRA_RANGES="${EXTRA_RANGES:-}"

echo "=== Ubuntu/Pi OS 5G Router NAT Logger Installation ==="

if ! command -v conntrack >/dev/null 2>&1; then
    echo "Installing conntrack..."
    apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq conntrack
fi

cat > /usr/local/bin/bf-nat-logger.sh << 'NATEOF'
#!/bin/sh
SYSLOG_TAG="NAT-Logger"
REMOTE_SYSLOG="__PORTAL_IP__"
USER_VLAN_MIN="__USER_VLAN_MIN__"
USER_VLAN_MAX="__USER_VLAN_MAX__"
EXTRA_RANGES="__EXTRA_RANGES__"

logger -t "$SYSLOG_TAG" "NAT Logger starting - logging to $REMOTE_SYSLOG"
logger -t "$SYSLOG_TAG" -n "$REMOTE_SYSLOG" -P 514 "NAT Logger starting" 2>/dev/null || true

sysctl -w net.netfilter.nf_conntrack_acct=1 >/dev/null 2>&1 || true

conntrack -E -o extended 2>/dev/null |
awk -v min="$USER_VLAN_MIN" -v max="$USER_VLAN_MAX" -v extra="$EXTRA_RANGES" '
function ip2n(ip, a, k) {
    if (split(ip,a,".") != 4) return -1
    for (k=1;k<=4;k++) if (a[k] !~ /^[0-9]+$/ || a[k] < 0 || a[k] > 255) return -1
    return ((a[1]*256+a[2])*256+a[3])*256+a[4]
}
BEGIN {
    min_n = ip2n(min)
    max_n = ip2n(max)
    extra_n = 0
    if (extra != "") {
        m = split(extra, parts, ",")
        for (k=1; k<=m; k++) {
            if (split(parts[k], ab, "-") == 2) {
                s = ip2n(ab[1]); e = ip2n(ab[2])
                if (s >= 0 && e >= s) {
                    extra_n++
                    emin[extra_n] = s
                    emax[extra_n] = e
                }
            }
        }
    }
}
function within_user_vlan(ip, num, k) {
    num=ip2n(ip)
    if (num < 0) return 0
    if (num >= min_n && num <= max_n) return 1
    for (k=1; k<=extra_n; k++) {
        if (num >= emin[k] && num <= emax[k]) return 1
    }
    return 0
}
{
    event=""
    if ($0 ~ /\[NEW\]/) event="NEW"
    else if ($0 ~ /\[UPDATE\]/) event="UPDATE"
    else if ($0 ~ /\[DESTROY\]/) event="DESTROY"
    if (event=="") next
    proto_ok=0
    for (i=1;i<=NF;i++) if ($i=="tcp" || $i=="udp") proto_ok=1
    if (!proto_ok) next

    ns=nd=nsp=ndp=np=nb=0
    os=od=osp=odp=rs=rd=rsp=rdp=""
    po=pr=bo=br=""
    for (i=1;i<=NF;i++) {
        split($i,kv,"=")
        if (kv[1]=="src") { ns++; if (ns==1) os=kv[2]; else if (ns==2) rs=kv[2] }
        if (kv[1]=="dst") { nd++; if (nd==1) od=kv[2]; else if (nd==2) rd=kv[2] }
        if (kv[1]=="sport") { nsp++; if (nsp==1) osp=kv[2]; else if (nsp==2) rsp=kv[2] }
        if (kv[1]=="dport") { ndp++; if (ndp==1) odp=kv[2]; else if (ndp==2) rdp=kv[2] }
        if (kv[1]=="packets") { np++; if (np==1) po=kv[2]; else if (np==2) pr=kv[2] }
        if (kv[1]=="bytes") { nb++; if (nb==1) bo=kv[2]; else if (nb==2) br=kv[2] }
    }
    if (ns<2 || nd<2 || nsp<2 || ndp<2 || !within_user_vlan(os)) next
    if ((rd==os && rdp==osp) || rs!=od || rd=="" || rdp=="" || rdp !~ /^[0-9]+$/) next
    if (osp !~ /^[0-9]+$/ || odp !~ /^[0-9]+$/ || rdp<1 || rdp>65535) next
    msg="SNAT: local_src=" os ":" osp " dst=" od ":" odp \
        " wan_src_port=" rdp " wan_src_ip=" rd " event=" event
    if (np>=2 && po ~ /^[0-9]+$/ && pr ~ /^[0-9]+$/)
        msg=msg " packets=" sprintf("%.0f",po+pr)
    if (nb>=2 && bo ~ /^[0-9]+$/ && br ~ /^[0-9]+$/)
        msg=msg " bytes_sent=" bo " bytes_recv=" br
    print msg
    fflush()
}' | while IFS= read -r payload; do
    logger -t "$SYSLOG_TAG" -n "$REMOTE_SYSLOG" -P 514 "$payload" 2>/dev/null || true
done
NATEOF

sed -i \
    -e "s|__PORTAL_IP__|${PORTAL_IP}|g" \
    -e "s|__USER_VLAN_MIN__|${USER_VLAN_MIN}|g" \
    -e "s|__USER_VLAN_MAX__|${USER_VLAN_MAX}|g" \
    -e "s|__EXTRA_RANGES__|${EXTRA_RANGES}|g" \
    /usr/local/bin/bf-nat-logger.sh
chmod 755 /usr/local/bin/bf-nat-logger.sh

cat > /etc/systemd/system/bf-nat-logger.service << 'SVCEOF'
[Unit]
Description=bf-network NAT Logger (conntrack to syslog)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/bf-nat-logger.sh
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
SVCEOF

systemctl daemon-reload
systemctl enable --now bf-nat-logger.service
systemctl restart bf-nat-logger.service
echo "=== Ubuntu/Pi OS 5G NAT Logger Installation complete ==="
