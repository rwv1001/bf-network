#!/bin/bash
# installer/lib/router5g.sh — Set up an Ubuntu / Raspberry Pi OS Multi-SIM 5G Router
# (Quectel RM520N-GL or RM502Q-AE on Waveshare USB 3.2 Gen1 Dual-SIM 5G Dongle)
#
# Invoked from installer.sh via:
#   sudo ./installer.sh --setup-5g-router [ROUTER_IP]
#   or interactive menu option 8.

ROUTER5G_TARGET_IP="${ROUTER5G_TARGET_IP:-}"

_r5g_ssh() {
    local key="$1" target="$2"; shift 2
    ssh -i "$key" \
        -o StrictHostKeyChecking=accept-new \
        -o ConnectTimeout=10 \
        "$target" "$@"
}

_r5g_scp() {
    local key="$1" src="$2" dst="$3"
    scp -i "$key" \
        -o StrictHostKeyChecking=accept-new \
        -o ConnectTimeout=10 \
        "$src" "$dst"
}

router5g_main() {
    echo
    echo "============================================================================"
    echo " Multi-SIM 5G Router Setup (Ubuntu / Raspberry Pi OS + Quectel 5G)"
    echo "============================================================================"
    echo
    echo "This wizard configures an Ubuntu or Raspberry Pi OS machine with a"
    echo "Quectel RM520N-GL or RM502Q-AE module in a Waveshare USB 3.2 Dual-SIM"
    echo "5G dongle board as a bf-network ISP router (NAT, static routes, byte-"
    echo "accurate conntrack NAT logger, and portal-controlled dual-SIM switching)."
    echo

    # Resolve repo root (parent of installer/)
    local repo_root
    repo_root="$(cd "$SCRIPT_DIR/.." && pwd)"
    local sim_script="$repo_root/scripts/ubuntu-5g-sim-control.sh"
    local rf_script="$repo_root/scripts/ubuntu-5g-rf-switch.py"
    local nat_script="$repo_root/scripts/ubuntu-5g-nat-logger-install.sh"
    [ -f "$sim_script" ] || die "Missing $sim_script"
    [ -f "$rf_script" ] || die "Missing $rf_script"
    [ -f "$nat_script" ] || die "Missing $nat_script"

    # ---- 1. Target 5G router connection & SSH key setup ---------------------
    local r_ip="$ROUTER5G_TARGET_IP"
    if [ -z "$r_ip" ]; then
        read -r -p "Current IP of the Ubuntu / Pi OS 5G router (on this subnet): " r_ip
    fi
    [ -n "$r_ip" ] || die "Target router IP is required."

    local r_user
    read -r -p "SSH username on the 5G router [ubuntu]: " r_user
    r_user="${r_user:-ubuntu}"

    # Determine where the bf-network site server is (local or remote SSH)
    local site_mode="local"
    local site_ssh_target="" site_ssh_key="" site_repo_dir="$repo_root"
    if ! docker ps --format '{{.Names}}' 2>/dev/null | grep -qx 'captive-portal-db'; then
        site_mode="remote"
        echo
        echo "No local captive-portal-db container detected on this machine."
        read -r -p "SSH target for the bf-network site server (e.g. rwv1001@10.7.99.4): " site_ssh_target
        [ -n "$site_ssh_target" ] || die "Site server SSH target is required."
        read -r -p "Path to SSH private key for site server [~/.ssh/id_ed25519]: " site_ssh_key
        site_ssh_key="${site_ssh_key:-$HOME/.ssh/id_ed25519}"
        read -r -p "bf-network repo path on site server [~/bf-network]: " site_repo_dir
        site_repo_dir="${site_repo_dir:-~/bf-network}"
    fi

    _site_exec() {
        if [ "$site_mode" = "local" ]; then
            bash -lc "$1"
        else
            _r5g_ssh "$site_ssh_key" "$site_ssh_target" "$1"
        fi
    }

    # Ensure shared router SSH key (tel_key) exists on the site server
    local site_user_home
    site_user_home="$(_site_exec 'echo "$HOME"')"
    local tel_key_path="${site_user_home}/.ssh/tel_key"
    local tel_pub_path="${tel_key_path}.pub"

    echo
    echo "Checking shared router SSH key (${tel_key_path}) on site server..."
    _site_exec "mkdir -p ~/.ssh && chmod 700 ~/.ssh && [ -f '${tel_key_path}' ] || ssh-keygen -t ed25519 -N '' -f '${tel_key_path}' -C 'bf-network-router'"
    local tel_pub_content
    tel_pub_content="$(_site_exec "cat '${tel_pub_path}'")"
    [ -n "$tel_pub_content" ] || die "Could not read ${tel_pub_path} from site server."

    # Also ensure installer machine has a key to talk to the 5G router
    local local_key="$HOME/.ssh/bf_5g_setup_ed25519"
    if [ ! -f "$local_key" ]; then
        mkdir -p "$HOME/.ssh" && chmod 700 "$HOME/.ssh"
        ssh-keygen -t ed25519 -N "" -f "$local_key" -C "bf-5g-installer" >/dev/null
    fi
    local local_pub_content
    local_pub_content="$(cat "${local_key}.pub")"

    echo
    echo "Installing SSH public keys onto ${r_user}@${r_ip} (and root@${r_ip})..."
    echo "You may be prompted for ${r_user}'s SSH/sudo password on ${r_ip} once."
    ssh -o StrictHostKeyChecking=accept-new -o ConnectTimeout=10 "${r_user}@${r_ip}" bash -s <<KEYEOF
set -e
mkdir -p ~/.ssh && chmod 700 ~/.ssh
grep -qxF '${local_pub_content}' ~/.ssh/authorized_keys 2>/dev/null || echo '${local_pub_content}' >> ~/.ssh/authorized_keys
chmod 600 ~/.ssh/authorized_keys
sudo mkdir -p /root/.ssh && sudo chmod 700 /root/.ssh
sudo sh -c "grep -qxF '${local_pub_content}' /root/.ssh/authorized_keys 2>/dev/null || echo '${local_pub_content}' >> /root/.ssh/authorized_keys"
sudo sh -c "grep -qxF '${tel_pub_content}' /root/.ssh/authorized_keys 2>/dev/null || echo '${tel_pub_content}' >> /root/.ssh/authorized_keys"
sudo chmod 600 /root/.ssh/authorized_keys
KEYEOF

    # Verify passwordless root SSH works
    _r5g_ssh "$local_key" "root@${r_ip}" "echo 'Root SSH key auth verified OK'" || die "Root SSH key verification failed."

    # ---- 2. Detect Quectel 5G module on target router -----------------------
    echo
    echo "Installing required packages and detecting Quectel 5G module on ${r_ip}..."
    _r5g_ssh "$local_key" "root@${r_ip}" \
        "DEBIAN_FRONTEND=noninteractive apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq modemmanager libqmi-utils nftables conntrack socat jq usbutils"
    _r5g_scp "$local_key" "$sim_script" "root@${r_ip}:/usr/local/bin/bf-5g-sim"
    _r5g_ssh "$local_key" "root@${r_ip}" "chmod 755 /usr/local/bin/bf-5g-sim"

    local detect_json detected_model detected_sim_count detected_modem_count
    detect_json="$(_r5g_ssh "$local_key" "root@${r_ip}" "/usr/local/bin/bf-5g-sim detect" || echo '{}')"
    detected_model="$(printf '%s' "$detect_json" | sed -n 's/.*"model":"\([^"]*\)".*/\1/p')"
    detected_modem_count="$(printf '%s' "$detect_json" | sed -n 's/.*"modem_count":\([0-9]*\).*/\1/p')"
    detected_sim_count="$(printf '%s' "$detect_json" | sed -n 's/.*"sim_count":\([0-9]*\).*/\1/p')"
    detected_model="${detected_model:-unknown}"
    detected_modem_count="${detected_modem_count:-0}"
    detected_sim_count="${detected_sim_count:-2}"
    echo "Modem detection result: ${detect_json}"
    if [ "$detected_model" = "unknown" ] || [ -z "$detected_model" ]; then
        echo "WARNING: No Quectel RM520N-GL / RM502Q-AE USB modem detected right now."
        echo "         Make sure each Waveshare 5G dongle has external 5V DC power connected."
        read -r -p "Continue setup anyway? [y/N]: " _cont
        case "${_cont,,}" in y|yes) ;; *) exit 1 ;; esac
        read -r -p "Modem model label [RM520N-GL]: " detected_model
        detected_model="${detected_model:-RM520N-GL}"
        read -r -p "How many Waveshare 5G dongles will be plugged into this router? [1]: " detected_modem_count
        detected_modem_count="${detected_modem_count:-1}"
        detected_sim_count=$(( detected_modem_count * 2 ))
    else
        echo "Detected ${detected_modem_count} Waveshare board(s): ${detected_model} (${detected_sim_count} SIM slots)"
    fi

    # ---- 2a. Physical Waveshare module labelling & SIM slot guide -----------
    echo
    echo "============================================================================"
    echo " WAVESHARE MODULE LABELLING & SIM SLOT GUIDE"
    echo "============================================================================"
    if [ "$detected_modem_count" -gt 1 ]; then
        echo "You have ${detected_modem_count} Waveshare Dual-SIM 5G modules connected."
        echo "IMPORTANT: Clearly label each Waveshare enclosure with a physical sticker"
        echo "           numbered 1, 2, ... (${detected_modem_count}) matching its Board number below,"
        echo "           and label its USB port/cable too. Boards are ordered by USB bus"
        echo "           path, so keep each module on the same USB port."
        echo "           (Tip: if unsure which physical box is Board 1 vs Board 2, unplug"
        echo "            one briefly and run 'bf-5g-sim detect' on the router to confirm.)"
    else
        echo "Clearly label this Waveshare module '1' on its enclosure (especially if you"
        echo "may add additional Waveshare modules later)."
    fi
    echo
    echo "Each Waveshare Dual-SIM 5G Dongle board has two nano-SIM slots silkscreen-"
    echo "marked 'SIM1' (UIM1) and 'SIM2' (UIM2) on the PCB/enclosure edge:"
    local _b_i _s1 _s2
    for _b_i in $(seq 1 "$detected_modem_count"); do
        _s1=$(( (_b_i - 1) * 2 + 1 ))
        _s2=$(( (_b_i - 1) * 2 + 2 ))
        echo "  Waveshare #${_b_i}:"
        echo "    - Portal SIM ${_s1} -> Waveshare #${_b_i} – SIM1 slot (silkscreen SIM1 / UIM1)"
        echo "    - Portal SIM ${_s2} -> Waveshare #${_b_i} – SIM2 slot (silkscreen SIM2 / UIM2)"
    done
    echo
    echo "These location descriptions are pre-filled in the Admin Portal (ISP Routers)"
    echo "and included in SIM expiry / data-limit alert emails so you always know"
    echo "exactly which Waveshare module and SIM slot to replace."
    echo "============================================================================"

    # ---- 2b. External aerial & RF switch hardware calculation + wiring ------
    local use_ext_aerial="" aerial_cables="2" rf_switches_needed="0" rf_switch_enabled="0"
    echo
    read -r -p "Will an external aerial (e.g. Poynting XPOL-1-5G-PLUS) be used? [y/N]: " use_ext_aerial
    case "${use_ext_aerial,,}" in
        y|yes)
            read -r -p "How many coax cables does the external aerial have? (2 for 2x2 MIMO Poynting, 4 for 4x4 MIMO) [2]: " aerial_cables
            aerial_cables="${aerial_cables:-2}"
            if [ "$detected_modem_count" -le 1 ]; then
                echo
                echo "Only ${detected_modem_count} Waveshare dongle detected — NO RF switches are needed."
                echo "Connect the ${aerial_cables} aerial SMA cable(s) directly to ANT0 and ANT2/ANT3 on the"
                echo "Waveshare board (leave the included stubby antennas on the remaining ports)."
            else
                rf_switches_needed="$aerial_cables"
                rf_switch_enabled="1"
                echo
                echo "============================================================================"
                echo " EXTERNAL AERIAL RF SWITCHING HARDWARE & WIRING GUIDE"
                echo "============================================================================"
                echo "You have ${detected_modem_count} Waveshare 5G dongles sharing 1 external aerial (${aerial_cables} cables)."
                echo
                echo "Hardware required:"
                echo "  - ${rf_switches_needed} x QM-SW-45T 0.1-6GHz SP4T RF Switch Module (rated >= +27 dBm)"
                echo "  - 1 x CJMCU FT232H USB-to-GPIO Adapter Module (no flashing needed)"
                echo "  - Female-to-female Dupont jumper wires (to tie VCC, GND, A, B across switches)"
                echo "  - $(( rf_switches_needed * detected_modem_count )) x short SMA male-to-male coax jumpers"
                echo
                echo "RF Coax Wiring:"
                local _sw_i
                for _sw_i in $(seq 1 "$rf_switches_needed"); do
                    local _ant_hint="ANT0 (Main/TX)"
                    [ "$_sw_i" -eq 2 ] && _ant_hint="ANT2 or ANT3 (Secondary MIMO)"
                    [ "$_sw_i" -eq 3 ] && _ant_hint="ANT1"
                    [ "$_sw_i" -eq 4 ] && _ant_hint="ANT3"
                    echo "  Switch ${_sw_i}: Port C  <-- Aerial Cable ${_sw_i}"
                    echo "            RF1..RF${detected_modem_count} --> ${_ant_hint} on Waveshare Boards 1..${detected_modem_count}"
                done
                echo "  (Keep the included indoor stubby antennas on any unused SMA ports of each board.)"
                echo
                echo "FT232H USB Control Wiring (tie pins in parallel to ALL ${rf_switches_needed} RF switches):"
                echo "  FT232H 3V3 (or 5V per switch VCC spec) --> VCC on all ${rf_switches_needed} switches"
                echo "  FT232H GND                             --> GND on all ${rf_switches_needed} switches"
                echo "  FT232H AD0 (D0)                        --> A   on all ${rf_switches_needed} switches"
                echo "  FT232H AD1 (D1)                        --> B   on all ${rf_switches_needed} switches"
                echo
                echo "Truth table: Board 1 (RF1)=00, Board 2 (RF2)=10(A=1,B=0), Board 3 (RF3)=01, Board 4 (RF4)=11"
                echo "Safety: bf-5g-sim automatically sets ALL modems to AT+CFUN=4 (radio OFF) BEFORE"
                echo "        switching the RF path, and only re-enables the active board's radio afterward."
                echo "============================================================================"
                echo
                echo "Installing pyftdi, udev rule, and /usr/local/bin/bf-5g-rf-switch on ${r_ip}..."
                _r5g_ssh "$local_key" "root@${r_ip}" \
                    "DEBIAN_FRONTEND=noninteractive apt-get install -y -qq python3-pip python3-usb && pip3 install --break-system-packages -q pyftdi 2>/dev/null || pip3 install -q pyftdi"
                _r5g_scp "$local_key" "$rf_script" "root@${r_ip}:/usr/local/bin/bf-5g-rf-switch"
                _r5g_ssh "$local_key" "root@${r_ip}" bash -s <<'RFEOF'
set -e
chmod 755 /usr/local/bin/bf-5g-rf-switch
cat > /etc/udev/rules.d/99-bf-ft232h.rules <<'UDEV'
SUBSYSTEM=="usb", ATTR{idVendor}=="0403", ATTR{idProduct}=="6014", MODE="0666"
UDEV
udevadm control --reload-rules 2>/dev/null || true
cat > /etc/systemd/system/bf-5g-rf-boot.service <<'SVC'
[Unit]
Description=bf-network Restore SP4T RF Switch Path Before ModemManager
Before=ModemManager.service
After=local-fs.target

[Service]
Type=oneshot
ExecStart=/bin/sh -c 'b=$(cat /var/lib/bf-5g-rf-board 2>/dev/null || echo 1); /usr/local/bin/bf-5g-rf-switch set "$b" || true'

[Install]
WantedBy=multi-user.target
SVC
systemctl daemon-reload
systemctl enable bf-5g-rf-boot.service
RFEOF
                local rf_det
                rf_det="$(_r5g_ssh "$local_key" "root@${r_ip}" "/usr/local/bin/bf-5g-rf-switch detect" || echo '{}')"
                echo "FT232H detection result: ${rf_det}"
            fi
            ;;
    esac

    # ---- 3. Gather VLAN, Subnet, WAN, and SIM settings ----------------------
    echo
    # Read existing ISP routers & site network settings from site DB/.env
    local existing_isps
    existing_isps="$(_site_exec "docker exec captive-portal-db psql -U portal_user -d captive_portal -tAc \"SELECT id || '|' || name || '|' || vlan_id || '|' || subnet || '|' || COALESCE(gateway_ip,'') FROM isp_routers ORDER BY id\"" 2>/dev/null || true)"
    if [ -n "$existing_isps" ]; then
        echo "Existing ISP routers on site server:"
        printf '%s\n' "$existing_isps" | awk -F'|' '{printf "  id=%-2s  %-14s  VLAN %-3s  %-18s  gw=%s\n", $1, $2, $3, $4, $5}'
        echo
    fi

    local router_name vlan_id lan_gw lan_prefix lan_subnet wan_note sim1_label sim1_apn sim2_label sim2_apn
    read -r -p "Name for this 5G router (e.g. 5G-Backup or FiveG): " router_name
    [ -n "$router_name" ] || die "Router name is required."

    read -r -p "ISP VLAN ID (2..7): " vlan_id
    [[ "$vlan_id" =~ ^[2-7]$ ]] || die "VLAN ID must be an integer between 2 and 7."

    # Check if VLAN ID is already used by an existing ISP router (replacement mode)
    local replacing_id="" replacing_name="" replacing_subnet="" replacing_gw=""
    while IFS='|' read -r _eid _ename _evlan _esub _egw; do
        [ -n "$_eid" ] || continue
        if [ "$_evlan" = "$vlan_id" ]; then
            replacing_id="$_eid"
            replacing_name="$_ename"
            replacing_subnet="$_esub"
            replacing_gw="$_egw"
            break
        fi
    done <<< "$existing_isps"

    local is_replacement=0
    if [ -n "$replacing_id" ]; then
        is_replacement=1
        echo
        echo "============================================================================"
        echo " SAFE REPLACEMENT MODE: VLAN ${vlan_id} is currently used by '${replacing_name}'"
        echo "   Existing subnet: ${replacing_subnet}   Existing gateway: ${replacing_gw}"
        echo "============================================================================"
        echo "To avoid killing your active internet connection:"
        echo "  - Existing HP 5130 VLAN ${vlan_id}, SVI, PBR, and ACLs will NOT be torn down."
        echo "  - The 5G router will be fully configured (NAT, routes, SIM control, logger)"
        echo "    so it is ready to plug into the VLAN ${vlan_id} uplink port when you swap cables."
        echo
        read -r -p "Proceed in safe replacement mode for VLAN ${vlan_id}? [y/N]: " _rep_ok
        case "${_rep_ok,,}" in y|yes) ;; *) exit 1 ;; esac
    fi

    local default_gw="${replacing_gw:-192.168.${vlan_id}.1}"
    read -r -p "5G router LAN gateway IP on VLAN ${vlan_id} [${default_gw}]: " lan_gw
    lan_gw="${lan_gw:-$default_gw}"

    local default_pfx="24"
    if [[ "$replacing_subnet" == */* ]]; then
        default_pfx="${replacing_subnet#*/}"
    fi
    read -r -p "LAN subnet prefix length [${default_pfx}]: " lan_prefix
    lan_prefix="${lan_prefix:-$default_pfx}"

    lan_subnet="$(python3 -c "import ipaddress; print(ipaddress.IPv4Network('${lan_gw}/${lan_prefix}', strict=False))")"
    echo "Computed LAN subnet: ${lan_subnet}"

    read -r -p "WAN subnet / note (optional; leave blank for carrier DHCP/QMI): " wan_note
    read -r -p "SIM 1 label (e.g. EE) [SIM 1]: " sim1_label
    sim1_label="${sim1_label:-SIM 1}"
    read -r -p "SIM 1 APN (leave blank for auto): " sim1_apn
    read -r -p "SIM 2 label (e.g. Three) [SIM 2]: " sim2_label
    sim2_label="${sim2_label:-SIM 2}"
    read -r -p "SIM 2 APN (leave blank for auto): " sim2_apn

    # Read NETWORK_WORD, PORTAL_IP, USER_VLAN_MIN/MAX, primary switch last octet from site .env
    local site_env
    site_env="$(_site_exec "cd ${site_repo_dir} && grep -E '^(NETWORK_WORD|PORTAL_IP|USER_VLAN_MIN|USER_VLAN_MAX|SWITCH_HOSTS)=' .env 2>/dev/null || true")"
    local net_word portal_ip uv_min uv_max sw_hosts primary_sw_octet
    net_word="$(printf '%s\n' "$site_env" | awk -F= '$1=="NETWORK_WORD"{print $2; exit}' | tr -d '\"'\''')"
    portal_ip="$(printf '%s\n' "$site_env" | awk -F= '$1=="PORTAL_IP"{print $2; exit}' | tr -d '\"'\''')"
    uv_min="$(printf '%s\n' "$site_env" | awk -F= '$1=="USER_VLAN_MIN"{print $2; exit}' | tr -d '\"'\''')"
    uv_max="$(printf '%s\n' "$site_env" | awk -F= '$1=="USER_VLAN_MAX"{print $2; exit}' | tr -d '\"'\''')"
    sw_hosts="$(printf '%s\n' "$site_env" | awk -F= '$1=="SWITCH_HOSTS"{print $2; exit}' | tr -d '\"'\''')"
    net_word="${net_word:-10.7}"
    portal_ip="${portal_ip:-${net_word}.99.4}"
    uv_min="${uv_min:-${net_word}.2.0}"
    uv_max="${uv_max:-${net_word}.95.255}"
    primary_sw_octet="$(printf '%s' "$sw_hosts" | awk '{print $1}' | awk -F. '{print $4}')"
    primary_sw_octet="${primary_sw_octet:-31}"

    local switch_svi
    switch_svi="$(python3 -c "import ipaddress; n=ipaddress.IPv4Network('${lan_subnet}', strict=False); print(ipaddress.IPv4Address(int(n.network_address) + ${primary_sw_octet}))")"
    echo "HP 5130 gateway SVI on VLAN ${vlan_id}: ${switch_svi} (static route target: ${net_word}.0.0/16)"

    # ---- 4. Configure routing, NAT, static routes & NAT logger on 5G router -
    local lan_iface
    lan_iface="$(_r5g_ssh "$local_key" "root@${r_ip}" "ip -o -4 route show to default | awk '{print \$5; exit}'")"
    lan_iface="${lan_iface:-eth0}"
    read -r -p "LAN Ethernet interface on 5G router [${lan_iface}]: " _if_in
    lan_iface="${_if_in:-$lan_iface}"

    echo
    echo "Configuring IP forwarding, nftables NAT/MSS clamping, static routes, and SIM config on ${r_ip}..."
    _r5g_ssh "$local_key" "root@${r_ip}" bash -s <<CFGEOF
set -e
cat > /etc/bf-5g-router.conf <<'EOF'
MODEM_MODEL="${detected_model}"
LAN_IFACE="${lan_iface}"
LAN_GW="${lan_gw}"
LAN_PREFIX="${lan_prefix}"
SWITCH_SVI="${switch_svi}"
SITE_NET="${net_word}.0.0/16"
SIM1_APN="${sim1_apn}"
SIM2_APN="${sim2_apn}"
RF_SWITCH_ENABLED="${rf_switch_enabled}"
RF_SWITCH_COUNT="${rf_switches_needed}"
EOF

cat > /etc/sysctl.d/99-bf-5g-router.conf <<'EOF'
net.ipv4.ip_forward = 1
net.netfilter.nf_conntrack_acct = 1
EOF
sysctl --system >/dev/null 2>&1 || true

cat > /etc/nftables.conf <<'EOF'
#!/usr/sbin/nft -f
flush ruleset

table inet bf_5g_nat {
    chain forward {
        type filter hook forward priority 0; policy accept;
        tcp flags syn tcp option maxseg size set rt mtu
    }
    chain postrouting {
        type nat hook postrouting priority srcnat; policy accept;
        oifname != "${lan_iface}" masquerade
    }
}
EOF
systemctl enable --now nftables
nft -f /etc/nftables.conf

cat > /usr/local/bin/bf-5g-wan-up.sh <<'EOF'
#!/bin/sh
. /etc/bf-5g-router.conf
ip route replace "\${SITE_NET}" via "\${SWITCH_SVI}" dev "\${LAN_IFACE}" 2>/dev/null || true
nft -f /etc/nftables.conf 2>/dev/null || true
EOF
chmod 755 /usr/local/bin/bf-5g-wan-up.sh

# Stage static route & LAN address via systemd-networkd (applied on reboot / cable swap
# when replacing an active gateway IP, or immediately if non-conflicting).
mkdir -p /etc/systemd/network
cat > /etc/systemd/network/10-bf-lan.network <<EOF
[Match]
Name=${lan_iface}

[Network]
Address=${lan_gw}/${lan_prefix}

[Route]
Destination=${net_word}.0.0/16
Gateway=${switch_svi}
EOF

if [ "${r_ip}" != "${lan_gw}" ] && [ "${is_replacement}" = "0" ]; then
    ip addr replace "${lan_gw}/${lan_prefix}" dev "${lan_iface}" 2>/dev/null || true
fi
ip route replace "${net_word}.0.0/16" via "${switch_svi}" dev "${lan_iface}" 2>/dev/null || true
CFGEOF

    # Install byte-accurate conntrack NAT logger
    local extra_ranges
    extra_ranges="$(_site_exec "docker exec captive-portal-db psql -U portal_user -d captive_portal -tAc \"SELECT string_agg(subnet, ',') FROM isp_routers WHERE subnet IS NOT NULL\"" 2>/dev/null || true)"
    extra_ranges="$(python3 -c "
import ipaddress
raw = '${extra_ranges},${lan_subnet}'
out, seen = [], set()
for s in raw.split(','):
    s = s.strip()
    if not s: continue
    try:
        n = ipaddress.IPv4Network(s, strict=False)
        p = f'{n.network_address}-{n.broadcast_address}'
        if p not in seen:
            seen.add(p); out.append(p)
    except ValueError:
        pass
print(','.join(out))
")"
    _r5g_scp "$local_key" "$nat_script" "root@${r_ip}:/tmp/ubuntu-5g-nat-logger-install.sh"
    _r5g_ssh "$local_key" "root@${r_ip}" \
        "PORTAL_IP='${portal_ip}' USER_VLAN_MIN='${uv_min}' USER_VLAN_MAX='${uv_max}' EXTRA_RANGES='${extra_ranges}' bash /tmp/ubuntu-5g-nat-logger-install.sh"

    # ---- 5. Register / update isp_routers on site server & switches ---------
    echo
    echo "Updating isp_routers table on the site server..."
    if [ "$is_replacement" = "1" ]; then
        _site_exec "docker exec captive-portal-db psql -U portal_user -d captive_portal -v ON_ERROR_STOP=1 -c \"
            UPDATE isp_routers
               SET name = '${router_name}',
                   subnet = '${lan_subnet}',
                   gateway_ip = '${lan_gw}',
                   nat_logger_type = 'linux_5g',
                   is_multi_sim = TRUE,
                   sim_count = ${detected_sim_count},
                   modem_model = '${detected_model}',
                   sim1_label = '${sim1_label}',
                   sim2_label = '${sim2_label}',
                   sim1_apn = NULLIF('${sim1_apn}', ''),
                   sim2_apn = NULLIF('${sim2_apn}', '')
             WHERE id = ${replacing_id};
        \""
        echo "Updated existing ISP router id=${replacing_id} (VLAN ${vlan_id}) without disrupting switch VLAN/PBR."
    else
        _site_exec "docker exec captive-portal-db psql -U portal_user -d captive_portal -v ON_ERROR_STOP=1 -c \"
            INSERT INTO isp_routers
                (name, subnet, vlan_id, gateway_ip, dhcp_snooping_trust, nat_logger_type,
                 is_multi_sim, sim_count, modem_model, sim1_label, sim2_label, sim1_apn, sim2_apn)
            VALUES
                ('${router_name}', '${lan_subnet}', ${vlan_id}, '${lan_gw}', TRUE, 'linux_5g',
                 TRUE, ${detected_sim_count}, '${detected_model}', '${sim1_label}', '${sim2_label}',
                 NULLIF('${sim1_apn}', ''), NULLIF('${sim2_apn}', ''))
            ON CONFLICT (name) DO UPDATE SET
                subnet = EXCLUDED.subnet,
                vlan_id = EXCLUDED.vlan_id,
                gateway_ip = EXCLUDED.gateway_ip,
                nat_logger_type = 'linux_5g',
                is_multi_sim = TRUE,
                sim_count = EXCLUDED.sim_count,
                modem_model = EXCLUDED.modem_model,
                sim1_label = EXCLUDED.sim1_label,
                sim2_label = EXCLUDED.sim2_label,
                sim1_apn = EXCLUDED.sim1_apn,
                sim2_apn = EXCLUDED.sim2_apn;
        \""
        echo "Registered new Multi-SIM 5G router '${router_name}' (VLAN ${vlan_id}) in isp_routers."
        echo "Pushing VLAN ${vlan_id} SVI / PBR / ACL baseline to HP 5130 switches..."
        _site_exec "docker exec captive-portal-web python3 -c \"
from app import app
from models import ISPRouter
from core.switch import get_switch_hosts, run_switch_command
from blueprints.admin.isp_routers import (
    _build_isp_router_switch_config, _build_isl_trunk_add_vlan,
    _combine_switch_cmds, _write_hp5130_policy_or_warn,
)
from core.switch import expand_switch_iface_name
from extensions import db
from sqlalchemy import text
with app.app_context():
    r = ISPRouter.query.filter_by(name='${router_name}').first()
    if r:
        _write_hp5130_policy_or_warn('5G router setup')
        hosts = get_switch_hosts()
        active = set(hosts)
        host_cmds = {h: [_build_isp_router_switch_config(r, h)] for h in hosts}
        for isl_host, isl_port in db.session.execute(text(\\\"SELECT switch_host, port_name FROM switch_ports WHERE port_role = 'inter_switch'\\\")).fetchall():
            if isl_host in active:
                host_cmds.setdefault(isl_host, []).append(_build_isl_trunk_add_vlan(expand_switch_iface_name(isl_port), r.vlan_id))
        for h, cfgs in host_cmds.items():
            run_switch_command(h, _combine_switch_cmds(*cfgs))
        print('Switch config pushed for VLAN', r.vlan_id)
\"" || echo "WARNING: Automatic switch push failed; open Admin -> ISP Routers and click Push All Switch Config."
    fi

    echo
    echo "============================================================================"
    echo " Multi-SIM 5G Router Setup Complete"
    echo "============================================================================"
    echo "  Router name:    ${router_name}"
    echo "  Modem model:    ${detected_model}"
    echo "  ISP VLAN / Net: VLAN ${vlan_id} (${lan_subnet}, gateway ${lan_gw})"
    echo "  HP 5130 SVI:    ${switch_svi} (static route ${net_word}.0.0/16)"
    if [ "$is_replacement" = "1" ]; then
        echo
        echo "  NEXT STEP (Safe Cutover):"
        echo "    1. Disconnect the old VLAN ${vlan_id} ISP router."
        echo "    2. Plug this 5G router's ${lan_iface} into the VLAN ${vlan_id} HP 5130 port and reboot it"
        echo "       (systemd-networkd will bring up ${lan_gw}/${lan_prefix} automatically)."
    else
        echo
        echo "  NEXT STEP:"
        echo "    1. Assign the HP 5130 uplink port for '${router_name}' in Admin -> ISP Routers."
        echo "    2. Configure periodic or quota-based SIM switching under Multi-SIM 5G Router Control."
    fi
}
