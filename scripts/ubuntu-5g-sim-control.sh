#!/bin/bash
# bf-5g-sim — Multi-Board, Multi-SIM 5G Modem Control for Quectel RM520N-GL & RM502Q-AE
# on one or more Waveshare USB 3.2 Gen1 Dual-SIM 5G Dongle Expansion Boards
# (Ubuntu / Raspberry Pi OS).
#
# Modems are enumerated stably by USB bus path (/sys/bus/usb/devices/*) so
# multiple Waveshare boards on the same Pi/PC keep deterministic slot ordering:
#   Board 1 -> Global SIMs 1 (UIM1), 2 (UIM2)
#   Board 2 -> Global SIMs 3 (UIM1), 4 (UIM2)
#   Board K -> Global SIMs (2K-1) (UIM1), (2K) (UIM2)
#
# Subcommands:
#   detect                   List all detected Quectel 5G boards (JSON)
#   status                   Query active global SIM & per-board modem status (JSON)
#   switch <slot> [apn]      Switch to global SIM slot 1..N and set default route
set -euo pipefail

CONFIG_FILE="/etc/bf-5g-router.conf"
STATE_FILE="/var/lib/bf-5g-active-sim"
[ -f "$CONFIG_FILE" ] && . "$CONFIG_FILE"

json_escape() {
    printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g' | tr -d '\r\n'
}

send_at_raw() {
    local dev="$1"
    local cmd="$2"
    stty -F "$dev" 115200 raw -echo -echoe -echok -onlcr 2>/dev/null || true
    if command -v socat >/dev/null 2>&1; then
        printf '%s\r\n' "$cmd" | timeout 3 socat -t 1 - "$dev",raw,echo=0,b115200 2>/dev/null || true
    else
        (
            exec 3<>"$dev"
            printf '%s\r\n' "$cmd" >&3
            timeout 2 cat <&3 || true
            exec 3>&-
        ) 2>/dev/null || true
    fi
}

# Enumerate all Quectel (VID 2c7c) USB devices stably sorted by USB bus path.
# Outputs lines: "<usb_path>|<pid>|<usb_model>"
list_quectel_usb_devices() {
    local d vid pid model
    for d in /sys/bus/usb/devices/*; do
        [ -f "$d/idVendor" ] && [ -f "$d/idProduct" ] || continue
        vid="$(tr 'A-F' 'a-f' < "$d/idVendor" 2>/dev/null || true)"
        [ "$vid" = "2c7c" ] || continue
        pid="$(tr 'A-F' 'a-f' < "$d/idProduct" 2>/dev/null || true)"
        case "$pid" in
            0801) model="RM520N-GL" ;;
            0800) model="RM502Q-AE" ;;
            *)    model="Quectel-5G(${pid})" ;;
        esac
        printf '%s|%s|%s\n' "$(basename "$d")" "$pid" "$model"
    done | sort -V
}

# Find the AT command ttyUSB port belonging to a specific USB device path.
# On Quectel RM520N-GL / RM502Q-AE, USB interface :1.2 is typically AT, :1.3 is secondary AT.
find_at_port_for_usb() {
    local usb_path="$1"
    local iface tty dev
    for iface in "${usb_path}:1.2" "${usb_path}:1.3" "${usb_path}:1.1" "${usb_path}:1.0"; do
        for tty in /sys/bus/usb/devices/"${iface}"/ttyUSB*; do
            [ -d "$tty" ] || continue
            dev="/dev/$(basename "$tty")"
            [ -e "$dev" ] || continue
            if send_at_raw "$dev" "AT" 2>/dev/null | grep -q "OK"; then
                echo "$dev"
                return 0
            fi
        done
    done
    echo ""
    return 1
}

# Find the WWAN network interface (wwan0, wwan1, ...) belonging to a specific USB device path.
find_wwan_for_usb() {
    local usb_path="$1"
    local netdir
    for netdir in /sys/bus/usb/devices/"${usb_path}":*/net/*; do
        [ -d "$netdir" ] || continue
        basename "$netdir"
        return 0
    done
    echo ""
    return 1
}

query_at_model() {
    local dev="$1"
    send_at_raw "$dev" "AT+CGMM" | grep -E 'RM5[0-9]{2}[A-Z0-9-]+' | head -n 1 | tr -d '\r ' || true
}

query_at_imei() {
    local dev="$1"
    send_at_raw "$dev" "AT+GSN" | grep -E '^[0-9]{14,16}' | head -n 1 | tr -d '\r ' || true
}

query_active_uim() {
    local dev="$1"
    local slot
    slot="$(send_at_raw "$dev" "AT+QUIMSLOT?" | sed -n 's/.*+QUIMSLOT:[[:space:]]*\([12]\).*/\1/p' | head -n 1)"
    echo "${slot:-1}"
}

query_operator() {
    local dev="$1"
    send_at_raw "$dev" "AT+COPS?" | sed -n 's/.*+COPS:[^"]*"\([^"]*\)".*/\1/p' | head -n 1 || true
}

query_signal() {
    local dev="$1"
    send_at_raw "$dev" "AT+CSQ" | sed -n 's/.*+CSQ:[[:space:]]*\([0-9,]*\).*/\1/p' | head -n 1 || true
}

get_wwan_ip() {
    local iface="$1"
    [ -n "$iface" ] || return 0
    ip -4 -o addr show dev "$iface" 2>/dev/null | awk '{print $4}' | head -n 1 || true
}

emit_inventory_json() {
    local mode="$1"  # detect | status
    local idx=0
    local modems_json=""
    local models_csv=""
    local primary_model="unknown"
    local primary_oper="" primary_sig="" primary_ip="" primary_if="" primary_at=""
    local saved_active="1"
    [ -f "$STATE_FILE" ] && saved_active="$(tr -dc '0-9' < "$STATE_FILE" || echo 1)"
    [ -n "$saved_active" ] || saved_active="1"

    while IFS='|' read -r usb_path pid usb_model; do
        [ -n "$usb_path" ] || continue
        idx=$((idx + 1))
        local at_port wwan_if at_model model imei uim oper sig wwan_ip
        at_port="$(find_at_port_for_usb "$usb_path" || true)"
        wwan_if="$(find_wwan_for_usb "$usb_path" || true)"
        at_model=""; imei=""; uim="1"; oper=""; sig=""
        if [ -n "$at_port" ]; then
            at_model="$(query_at_model "$at_port" || true)"
            if [ "$mode" = "status" ]; then
                imei="$(query_at_imei "$at_port" || true)"
                uim="$(query_active_uim "$at_port" || echo 1)"
                oper="$(query_operator "$at_port" || true)"
                sig="$(query_signal "$at_port" || true)"
            fi
        fi
        wwan_ip="$(get_wwan_ip "$wwan_if" || true)"
        model="${at_model:-$usb_model}"

        local slot_a=$(( (idx - 1) * 2 + 1 ))
        local slot_b=$(( (idx - 1) * 2 + 2 ))
        local entry
        entry=$(printf '{"board":%d,"usb_path":"%s","model":"%s","imei":"%s","at_port":"%s","wwan_iface":"%s","wwan_ip":"%s","active_uim":%s,"global_slots":[%d,%d],"operator":"%s","signal_csq":"%s"}' \
            "$idx" \
            "$(json_escape "$usb_path")" \
            "$(json_escape "$model")" \
            "$(json_escape "$imei")" \
            "$(json_escape "$at_port")" \
            "$(json_escape "$wwan_if")" \
            "$(json_escape "$wwan_ip")" \
            "${uim:-1}" \
            "$slot_a" "$slot_b" \
            "$(json_escape "$oper")" \
            "$(json_escape "$sig")")
        modems_json="${modems_json:+${modems_json},}${entry}"
        models_csv="${models_csv:+${models_csv}, }${model}"

        # Track the board that owns the currently active global SIM
        local active_board=$(( (saved_active - 1) / 2 + 1 ))
        if [ "$idx" -eq "$active_board" ] || [ "$idx" -eq 1 ]; then
            primary_model="$model"
            primary_oper="$oper"
            primary_sig="$sig"
            primary_ip="$wwan_ip"
            primary_if="$wwan_if"
            primary_at="$at_port"
        fi
    done < <(list_quectel_usb_devices)

    local sim_count=$(( idx > 0 ? idx * 2 : 2 ))
    if [ "$saved_active" -lt 1 ] || [ "$saved_active" -gt "$sim_count" ]; then
        saved_active="1"
    fi
    local summary_model="${models_csv:-$primary_model}"
    printf '{"ok":true,"model":"%s","modem_count":%d,"sim_count":%d,"active_sim":%d,"operator":"%s","signal_csq":"%s","wwan_iface":"%s","wwan_ip":"%s","at_port":"%s","modems":[%s]}\n' \
        "$(json_escape "$summary_model")" \
        "$idx" \
        "$sim_count" \
        "$saved_active" \
        "$(json_escape "$primary_oper")" \
        "$(json_escape "$primary_sig")" \
        "$(json_escape "$primary_if")" \
        "$(json_escape "$primary_ip")" \
        "$(json_escape "$primary_at")" \
        "$modems_json"
}

cmd_detect() {
    emit_inventory_json "detect"
}

cmd_status() {
    emit_inventory_json "status"
}

cmd_switch() {
    local target_global="${1:-}"
    local apn="${2:-}"
    if ! [[ "$target_global" =~ ^[0-9]+$ ]] || [ "$target_global" -lt 1 ]; then
        echo '{"ok":false,"error":"target_sim must be a positive integer (1..N)"}'
        exit 2
    fi

    local boards=()
    while IFS= read -r line; do
        [ -n "$line" ] && boards+=("$line")
    done < <(list_quectel_usb_devices)

    local modem_count="${#boards[@]}"
    if [ "$modem_count" -eq 0 ]; then
        echo '{"ok":false,"error":"No Quectel 5G USB modems detected"}'
        exit 1
    fi

    local max_slots=$(( modem_count * 2 ))
    if [ "$target_global" -gt "$max_slots" ]; then
        printf '{"ok":false,"error":"Requested SIM %d exceeds %d available slots across %d board(s)"}\n' \
            "$target_global" "$max_slots" "$modem_count"
        exit 2
    fi

    local target_board_idx=$(( (target_global - 1) / 2 ))   # 0-based
    local target_uim=$(( (target_global - 1) % 2 + 1 ))     # 1 or 2

    if [ -z "$apn" ]; then
        local apn_var="SIM${target_global}_APN"
        apn="${!apn_var:-}"
    fi

    local mm_was_active=0
    if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet ModemManager 2>/dev/null; then
        mm_was_active=1
        systemctl stop ModemManager 2>/dev/null || true
        sleep 1
    fi

    # Put ALL boards (including target!) into radio-off (AT+CFUN=4) BEFORE switching
    # any external RF switch so zero RF power is ever transmitted into an open/switching port.
    local i=0 target_at="" target_wwan=""
    for entry in "${boards[@]}"; do
        local usb_path="${entry%%|*}"
        local at_port wwan_if
        at_port="$(find_at_port_for_usb "$usb_path" || true)"
        wwan_if="$(find_wwan_for_usb "$usb_path" || true)"
        if [ -n "$at_port" ]; then
            send_at_raw "$at_port" "AT+CFUN=4" >/dev/null || true
        fi
        if [ "$i" -eq "$target_board_idx" ]; then
            target_at="$at_port"
            target_wwan="$wwan_if"
        else
            if [ -n "$wwan_if" ]; then
                ip link set dev "$wwan_if" down 2>/dev/null || true
            fi
        fi
        i=$((i + 1))
    done
    sleep 1

    if [ -z "$target_at" ]; then
        [ "$mm_was_active" = "1" ] && systemctl start ModemManager 2>/dev/null || true
        printf '{"ok":false,"error":"No AT serial port found for Board %d"}\n' "$((target_board_idx + 1))"
        exit 1
    fi

    # Safely switch external SP4T RF switch(es) via CJMCU FT232H while ALL radios are off
    if [ "${RF_SWITCH_ENABLED:-0}" = "1" ] && [ -x /usr/local/bin/bf-5g-rf-switch ]; then
        local target_board_num=$((target_board_idx + 1))
        local rf_out
        if ! rf_out="$(/usr/local/bin/bf-5g-rf-switch set "$target_board_num" 2>&1)"; then
            [ "$mm_was_active" = "1" ] && systemctl start ModemManager 2>/dev/null || true
            printf '{"ok":false,"error":"RF switch failed while radios off (leaving radios OFF for safety): %s"}\n' "$(json_escape "$rf_out")"
            exit 1
        fi
        sleep 1
    fi

    # Switch physical SIM slot on target Waveshare board, set APN, then re-enable ONLY target radio
    send_at_raw "$target_at" "AT+QUIMSLOT=${target_uim}" >/dev/null
    sleep 2
    if [ -n "$apn" ]; then
        send_at_raw "$target_at" "AT+CGDCONT=1,\"IP\",\"${apn}\"" >/dev/null
    fi
    send_at_raw "$target_at" "AT+CFUN=1" >/dev/null
    sleep 6

    if [ "$mm_was_active" = "1" ]; then
        systemctl start ModemManager 2>/dev/null || true
        sleep 4
        if command -v mmcli >/dev/null 2>&1; then
            # Find the ModemManager index matching target_wwan (or fallback to first online modem)
            local mm_idx=""
            for mid in $(mmcli -L 2>/dev/null | sed -n 's|.*/Modem/\([0-9]\+\).*|\1|p'); do
                if [ -n "$target_wwan" ] && mmcli -m "$mid" 2>/dev/null | grep -q "$target_wwan"; then
                    mm_idx="$mid"
                    break
                fi
                [ -z "$mm_idx" ] && mm_idx="$mid"
            done
            if [ -n "$mm_idx" ]; then
                if [ -n "$apn" ]; then
                    mmcli -m "$mm_idx" --simple-connect="apn=${apn}" >/dev/null 2>&1 || true
                else
                    mmcli -m "$mm_idx" --simple-connect="" >/dev/null 2>&1 || true
                fi
            fi
        fi
    fi

    if [ -n "$target_wwan" ]; then
        ip link set dev "$target_wwan" up 2>/dev/null || true
        ip route replace default dev "$target_wwan" 2>/dev/null || true
    fi

    mkdir -p "$(dirname "$STATE_FILE")"
    printf '%s\n' "$target_global" > "$STATE_FILE"

    if [ -x /usr/local/bin/bf-5g-wan-up.sh ]; then
        /usr/local/bin/bf-5g-wan-up.sh >/dev/null 2>&1 || true
    fi

    cmd_status
}

case "${1:-status}" in
    detect) cmd_detect ;;
    status) cmd_status ;;
    switch) shift; cmd_switch "$@" ;;
    *)
        echo "Usage: $0 {detect|status|switch <global_slot> [apn]}" >&2
        exit 2
        ;;
esac
