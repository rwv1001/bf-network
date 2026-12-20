#!/bin/bash
set -euo pipefail

# =============================================================================
# HP 5130 + Raspberry Pi bf-network Initial Setup Wizard
# =============================================================================
# This script configures HP 5130 switches and then installs/configures the
# bf-network Pi server over the Pi's WiFi SSH address.
#
# Assumptions intentionally baked in:
#   - The Pi already has Raspberry Pi OS installed and SSH enabled over WiFi.
#   - User VLANs are the VLAN_LIST entered below; management and wired VLANs are
#     separate prompts and are not re-asked in the Pi section.
#   - User VLAN prefixes are /24.
#   - The first configured switch is the gateway switch for user/wired/mgmt VLANs.
#   - The Pi uses systemd-networkd files under /etc/systemd/network.
#   - wlan0 is left enabled for recovery/admin access.
#   - Docker/Docker Compose may be installed on the Pi.
#   - The bf-network repository is replaced at the chosen path.
#   - ISP uplink VLANs start at VLAN 2 (install Wi-Fi / first router = VLAN 2,
#     next ISP = VLAN 3, …). VLAN 1 is unused native so UniFi Default/untagged
#     is not an ISP LAN.
# =============================================================================

# Locate the directory that contains installer.sh, then find lib/ relative to it.
# Works even if the script is invoked via a symlink or from a different cwd.
_SCRIPT_PATH="${BASH_SOURCE[0]}"
while [ -L "$_SCRIPT_PATH" ]; do
    _LINK_DIR="$(cd "$(dirname "$_SCRIPT_PATH")" && pwd)"
    _SCRIPT_PATH="$(readlink "$_SCRIPT_PATH")"
    [[ "$_SCRIPT_PATH" != /* ]] && _SCRIPT_PATH="$_LINK_DIR/$_SCRIPT_PATH"
done
SCRIPT_DIR="$(cd "$(dirname "$_SCRIPT_PATH")" && pwd)"

# If we are already inside lib/, step up one level.
if [ "$(basename "$SCRIPT_DIR")" = "lib" ] && [ -f "$SCRIPT_DIR/../installer.sh" ]; then
    SCRIPT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
fi

EXPECT_SCRIPT="$SCRIPT_DIR/test-switch-temp.exp"

# Shared pieces: bf-central install/restore, the disaster-recovery modes,
# --new-site, and --setup-5g-router.
for _lib in central recovery newsite router5g; do
    if [ ! -f "$SCRIPT_DIR/lib/$_lib.sh" ]; then
        echo "ERROR: $SCRIPT_DIR/lib/$_lib.sh is missing." >&2
        echo "Make sure you have the full installer/ directory (installer.sh + lib/)." >&2
        echo "Current SCRIPT_DIR=$SCRIPT_DIR" >&2
        exit 1
    fi
    # shellcheck disable=SC1090
    . "$SCRIPT_DIR/lib/$_lib.sh"
done
unset _lib
BF_REPO_URL="https://github.com/rwv1001/bf-network.git"
BF_REPO_BRANCH="main"
KEA_LFC_FIX_REV="2026-08-21-v4"
PI_TRUNK_NATIVE_VLAN="${PI_TRUNK_NATIVE_VLAN:-1028}"
# Port registry on the tunnel VPS: one <main domain>.ports file per site
# listing the reverse-tunnel ports it owns (https=, ssh=, unifi=). Ports in
# another site's file are never offered, even while that site's tunnel is down
# and nothing is listening on them.
VPS_PORT_REGISTRY_DIR="/etc/bf-network/vps-ports.d"
# First ISP (the LAN you SSH over during install, often 192.168.1.0/24) uses
# VLAN 2. Further ISPs are 3, 4, … Override with ISP_VLAN_BASE if needed.
ISP_VLAN_BASE="${ISP_VLAN_BASE:-2}"

# 0-based ISP index → 802.1Q VLAN ID (ISP 0 → 2, ISP 1 → 3, …)
isp_vlan_id() {
    echo $((${1:?} + ISP_VLAN_BASE))
}

last_isp_vlan_id() {
    local n="${NUM_ISPS:-0}"
    if [ "$n" -lt 1 ]; then
        echo "$((ISP_VLAN_BASE - 1))"
        return 0
    fi
    echo $((ISP_VLAN_BASE + n - 1))
}

# Comware permit list covering unused VLAN 1 plus ISP uplinks 2..last
isp_trunk_vlan_span() {
    echo "1 to $(last_isp_vlan_id)"
}

# Encrypted, resumable installer state. Override with --state-file PATH.
STATE_FILE="${BF_INSTALL_STATE_FILE:-/var/lib/bf-network-installer/state.gpg}"
RESET_STATE=0
FORGET_ANSWER_KEY=""
FORGET_ADD_SWITCH=0
FORGET_STEP_KEY=""
FORGET_ALL_STEPS=0
FORGET_SECRET_KEY=""
FORGET_ALL_SECRETS=0
SHOW_STATE_ONLY=0
ADD_SWITCH=0
FINISH_ADD_SWITCH=0
STATE_READY=0
STATE_PASSPHRASE=""
STATE_FORMAT_EXPECTED="bf-network-installer-state-v1"
DISPLAY_ANSWERS=0
DISPLAY_ANSWERS_CONFIG=""
CONFIG_NAME=""


declare -A SAVED_ANSWERS=()
declare -A COMPLETED_STEPS=()
declare -A GENERATED_SECRETS=()

# =============================================================================
# Basic helpers
# =============================================================================

die() {
    echo "ERROR: $*" >&2
    exit 1
}

info() {
    echo
    echo "=== $* ==="
}

parse_args() {
    while [ "$#" -gt 0 ]; do
        case "$1" in
            --add-switch)
                ADD_SWITCH=1
                shift
                ;;
            --finish-add-switch)
                FINISH_ADD_SWITCH=1
                shift
                ;;
            --state-file)
                [ "$#" -ge 2 ] || die "--state-file requires a path."
                STATE_FILE="$2"
                shift 2
                ;;
            --reset-state)
                RESET_STATE=1
                shift
                ;;
            --forget-answer)
                [ "$#" -ge 2 ] || die "--forget-answer requires an answer key."
                FORGET_ANSWER_KEY="$2"
                shift 2
                ;;
            --forget-add-switch)
                FORGET_ADD_SWITCH=1
                shift
                ;;
            --forget-step)
                [ "$#" -ge 2 ] || die "--forget-step requires a completed-step key."
                FORGET_STEP_KEY="$2"
                shift 2
                ;;
            --forget-steps)
                FORGET_ALL_STEPS=1
                shift
                ;;
            --forget-secret)
                [ "$#" -ge 2 ] || die "--forget-secret requires a secret name (e.g. DB_PASSWORD)."
                FORGET_SECRET_KEY="$2"
                shift 2
                ;;
            --forget-secrets)
                FORGET_ALL_SECRETS=1
                shift
                ;;    
            --show-progress)
                SHOW_STATE_ONLY=1
                shift
                ;;
            --config|--save-config)
                [ "$#" -ge 2 ] || die "$1 requires a config name."
                CONFIG_NAME="$2"
                shift 2
                ;;
            --display-answers)
                DISPLAY_ANSWERS=1
                if [ "$#" -ge 2 ] && [[ "$2" != -* ]]; then
                    DISPLAY_ANSWERS_CONFIG="$2"
                    shift 2
                else
                    shift
                fi
                ;;    
            --init-recovery-key)
                RECOVERY_MODE="init-key"
                shift
                ;;
            --inspect-backup)
                [ "$#" -ge 2 ] || die "--inspect-backup requires a bundle file."
                RECOVERY_MODE="inspect"; RECOVERY_BUNDLE="$2"
                shift 2
                ;;
            --extract-to)
                [ "$#" -ge 2 ] || die "--extract-to requires a directory."
                RECOVERY_EXTRACT_TO="$2"
                shift 2
                ;;
            --recovery-key)
                [ "$#" -ge 2 ] || die "--recovery-key requires the path of bf-recovery-private.asc."
                RECOVERY_KEY_FILE="$2"
                shift 2
                ;;
            --restore-site)
                [ "$#" -ge 2 ] || die "--restore-site requires a site bundle file."
                RECOVERY_MODE="restore-site"; RECOVERY_BUNDLE="$2"
                shift 2
                ;;
            --restore-central)
                [ "$#" -ge 2 ] || die "--restore-central requires a central bundle file."
                RECOVERY_MODE="restore-central"; RECOVERY_BUNDLE="$2"
                shift 2
                ;;
            --retarget-vps)
                [ "$#" -ge 2 ] || die "--retarget-vps requires the new VPS address."
                RECOVERY_MODE="retarget-vps"; RETARGET_VPS_HOST="$2"
                shift 2
                ;;
            --clone-switch)
                [ "$#" -ge 2 ] || die "--clone-switch requires the switch name (e.g. Lei-01)."
                RECOVERY_MODE="clone-switch"; CLONE_SWITCH_NAME="$2"
                shift 2
                ;;
            --from-backup)
                [ "$#" -ge 2 ] || die "--from-backup requires a site bundle file."
                RECOVERY_BUNDLE="$2"
                shift 2
                ;;
            --switch-config)
                [ "$#" -ge 2 ] || die "--switch-config requires a saved .cfg file."
                CLONE_SWITCH_CFG="$2"
                shift 2
                ;;
            --uplink-port)
                [ "$#" -ge 2 ] || die "--uplink-port requires an interface name (e.g. GigabitEthernet1/0/1)."
                CLONE_UPLINK_PORT="$2"
                shift 2
                ;;
            --wipe-switch)
                CLONE_WIPE=1
                shift
                ;;
            --new-site)
                [ "$#" -ge 2 ] || die "--new-site requires the new site's short code (e.g. oxf)."
                RECOVERY_MODE="new-site"; NEWSITE_CODE="$2"
                shift 2
                ;;
            --setup-5g-router)
                RECOVERY_MODE="setup-5g-router"
                if [ "$#" -ge 2 ] && [[ "$2" != -* ]]; then
                    ROUTER5G_TARGET_IP="$2"
                    shift 2
                else
                    shift
                fi
                ;;
            --dry-run)
                NEWSITE_DRY_RUN=1
                shift
                ;;
            -h|--help)
                cat <<'EOF'
Usage: sudo ./installer.sh [options]

With no recovery option this is the normal, resumable site install.

DISASTER RECOVERY  (read docs/RECOVERY.md first; every mode explains what it
will and will not do and asks for a typed confirmation before changing anything)

  --init-recovery-key     ONCE for the whole organisation: create the key pair
                          that protects all backups. Prints the BACKUP_PUBLIC_KEY
                          line for each server's .env. Changes no server.
  --inspect-backup FILE   Open a backup bundle and show what is in it. Changes
                          nothing. Add --extract-to DIR to keep a PLAINTEXT copy.
  --restore-site FILE     Rebuild a dead SITE SERVER on replacement hardware from
                          a site bundle. WIPES the machine it is pointed at.
                          Does not touch switches, bf-central or the VPS.
                          Use the site's --config NAME.
  --restore-central FILE  Build bf-central on a NEW server from a central bundle.
                          Refuses if ~/bf-central already exists there. Touches
                          no site. You repoint DNS afterwards.
  --retarget-vps HOST     The tunnel VPS died: configure a new VPS at HOST for
                          THIS site and point the site's tunnels at it. Run once
                          per site (with its --config NAME). You repoint DNS.
  --clone-switch NAME     A switch died: load its saved configuration onto a
                          replacement over the serial cable. Needs either
                            --from-backup FILE   (a site bundle), or
                            --switch-config FILE (a 5130-startup-NAME.cfg).
                          Optional: --uplink-port IFACE, --wipe-switch (factory
                          reset the replacement first).
  --recovery-key FILE     Where bf-recovery-private.asc is, if not in
                          ~/bf-recovery-key/.

NEW SITE FROM AN EXISTING SITE  (docs/RECOVERY.md section 10)

  --new-site CODE         Prepare a NEW site (e.g. oxf) from an existing site's
                          saved answers: rewrites the domain, UniFi name,
                          switch names (Lon-01 -> Oxf-01), bf-central site id
                          and e-mail names; allocates NEW VPS tunnel ports
                          checked as free on the VPS and against every known
                          site (never 22022/9443/9446); drops server, location,
                          key and secret answers. Writes only a new installer
                          state (state-CODE.gpg); then run --config CODE.
                          Source: --config NAME (this machine's state for the
                          existing site) or --from-backup FILE (a site bundle
                          that contains installer state). Changes nothing on
                          the existing site.
  --dry-run               With --new-site: check and show the plan, write nothing.

NORMAL INSTALL OPTIONS
  --add-switch            Configure an extra 5130 over serial, then offer a safe
                           Pi-based ACL/PBR integration step after the trunk is connected.
  --finish-add-switch     Resume Pi-based integration without touching serial/port config.
                           Use the same --config NAME/site state as --add-switch.
                           Reuses the last add-switch details, or prompts for an
                           already-configured switch if --forget-add-switch cleared them.
  --state-file PATH       Use a different encrypted state file.
  --reset-state           Delete the saved state and start from scratch.
  --forget-answer KEY     Forget one cached prompt answer, then continue.
  --forget-add-switch      Forget cached --add-switch answers (name, IP, ports,
                          password). Site config is kept. With --add-switch,
                          prompts for the next serial install; with
                          --finish-add-switch, prompts for an existing switch.
  --forget-step KEY       Forget one completed checkpoint, then exit.
  --forget-steps          Forget all completed checkpoints (keep answers/secrets), then exit.
  --forget-secret NAME    Forget one generated secret (e.g. DB_PASSWORD), then exit.
  --forget-secrets        Forget all generated secrets, then exit.
  --show-progress         Decrypt the state, display checkpoints, and exit.
  --config                Specifies a name for a set of entered values
  --display-answers NAME  Displays previously entered answers for values for config NAME, or the values in the default config if NAME not given     
  -h, --help              Show this help.

The default state file is /var/lib/bf-network-installer/state.gpg.
EOF
                exit 0
                ;;
            *)
                die "Unknown option: $1"
                ;;
        esac
    done
}

answer_exists() {
    local key="$1"
    [[ -v "SAVED_ANSWERS[$key]" ]]
}

save_answer() {
    local key="$1"
    local value="$2"
    SAVED_ANSWERS["$key"]="$value"
    unset 'COMPLETED_STEPS[pi_env_file]'
    state_save
}

invalidate_answer() {
    local key="$1"
    unset 'SAVED_ANSWERS[$key]'
    state_save
}

step_done() {
    local key="$1"
    [[ "${COMPLETED_STEPS[$key]:-}" == "done" ]]
}

complete_step() {
    local key="$1"
    COMPLETED_STEPS["$key"]="done"
    state_save
    echo "Checkpoint saved: $key"
}

ensure_generated_secret() {
    local var_name="$1"
    if [[ -v "GENERATED_SECRETS[$var_name]" ]]; then
        printf -v "$var_name" '%s' "${GENERATED_SECRETS[$var_name]}"
        return 0
    fi

    local value
    value="$(generate_secret)"
    GENERATED_SECRETS["$var_name"]="$value"
    printf -v "$var_name" '%s' "$value"
    state_save
}

state_plain_tmp() {
    local base="/dev/shm"
    [ -d "$base" ] && [ -w "$base" ] || base="$(dirname "$STATE_FILE")"
    mktemp "$base/bf-network-installer-state.XXXXXX"
}

state_save() {
    [ "$STATE_READY" -eq 1 ] || return 0

    local plain_tmp encrypted_tmp
    plain_tmp="$(state_plain_tmp)"
    encrypted_tmp="${STATE_FILE}.tmp.$$"
    chmod 600 "$plain_tmp"

    {
        printf 'STATE_FORMAT=%q\n' "$STATE_FORMAT_EXPECTED"
        declare -p SAVED_ANSWERS COMPLETED_STEPS GENERATED_SECRETS \
            | sed 's/^declare /declare -g /'
    } > "$plain_tmp"

    if ! printf '%s' "$STATE_PASSPHRASE" | \
        GNUPGHOME="$STATE_GNUPGHOME" gpg --batch --yes --quiet \
            --pinentry-mode loopback --passphrase-fd 0 \
            --symmetric --cipher-algo AES256 \
            --s2k-mode 3 --s2k-digest-algo SHA512 \
            --output "$encrypted_tmp" "$plain_tmp"; then
        rm -f "$plain_tmp" "$encrypted_tmp"
        die "Failed to encrypt installer state."
    fi

    chmod 600 "$encrypted_tmp"
    mv -f "$encrypted_tmp" "$STATE_FILE"
    shred -u "$plain_tmp" 2>/dev/null || rm -f "$plain_tmp"
}

state_load() {
    local plain_tmp
    plain_tmp="$(state_plain_tmp)"
    chmod 600 "$plain_tmp"

    if ! printf '%s' "$STATE_PASSPHRASE" | \
        GNUPGHOME="$STATE_GNUPGHOME" gpg --batch --yes --quiet \
            --pinentry-mode loopback --passphrase-fd 0 \
            --decrypt "$STATE_FILE" > "$plain_tmp"; then
        rm -f "$plain_tmp"
        return 1
    fi

    # The encrypted file is integrity protected by GnuPG and stored in a
    # root-only directory. It contains only declare statements produced here.
    # shellcheck disable=SC1090
    source "$plain_tmp"
    shred -u "$plain_tmp" 2>/dev/null || rm -f "$plain_tmp"

    [ "${STATE_FORMAT:-}" = "$STATE_FORMAT_EXPECTED" ] || \
        die "Unsupported or corrupt installer state format."
}

prompt_state_passphrase_new() {
    if [ -n "${BF_INSTALL_STATE_PASSPHRASE:-}" ]; then
        STATE_PASSPHRASE="$BF_INSTALL_STATE_PASSPHRASE"
        return 0
    fi

    local first second
    while true; do
        read -r -s -p "Create a passphrase for the encrypted installer state: " first
        echo
        read -r -s -p "Confirm the installer-state passphrase: " second
        echo
        if [ "$first" != "$second" ]; then
            echo "Passphrases did not match."
            continue
        fi
        if [ "${#first}" -lt 4 ]; then
            echo "Use at least 4 characters."
            continue
        fi
        STATE_PASSPHRASE="$first"
        return 0
    done
}

prompt_state_passphrase_existing() {
    if [ -n "${BF_INSTALL_STATE_PASSPHRASE:-}" ]; then
        STATE_PASSPHRASE="$BF_INSTALL_STATE_PASSPHRASE"
        return 0
    fi

    read -r -s -p "Installer-state passphrase: " STATE_PASSPHRASE
    echo
}

state_progress() {
    echo
    echo "Encrypted state file: $STATE_FILE"
    echo "Saved prompt answers: ${#SAVED_ANSWERS[@]}"
    echo "Saved generated secrets: ${#GENERATED_SECRETS[@]}"
    echo "Completed checkpoints:"
    if [ "${#COMPLETED_STEPS[@]}" -eq 0 ]; then
        echo "  (none)"
    else
        local key
        while IFS= read -r key; do
            echo "  - $key"
        done < <(printf '%s\n' "${!COMPLETED_STEPS[@]}" | sort)
    fi
    echo
}

state_init() {
    if [ -n "$CONFIG_NAME" ]; then
        # sanitize: only safe filename chars
        safe="$(printf '%s' "$CONFIG_NAME" | tr -cd '[:alnum:]._-')"
        [ -n "$safe" ] || die "Invalid config name: $CONFIG_NAME"
        STATE_FILE="$(dirname "$STATE_FILE")/state-${safe}.gpg"
        echo "Using config state file: $STATE_FILE"
    fi
    local state_dir
    state_dir="$(dirname "$STATE_FILE")"
    mkdir -p "$state_dir"
    chmod 700 "$state_dir"

    [ ! -L "$STATE_FILE" ] || die "Refusing to use a symlink as the state file: $STATE_FILE"

    STATE_GNUPGHOME="$state_dir/gnupg"
    mkdir -p "$STATE_GNUPGHOME"
    chmod 700 "$STATE_GNUPGHOME"

    exec 9>"$state_dir/installer.lock"
    flock -n 9 || die "Another installer process is already using $STATE_FILE."

    if [ "$RESET_STATE" -eq 1 ]; then
        rm -f "$STATE_FILE"
        echo "Removed saved installer state: $STATE_FILE"
    fi

    if [ -f "$STATE_FILE" ]; then
        local attempt
        for attempt in 1 2 3; do
            prompt_state_passphrase_existing
            if state_load; then
                echo "Loaded encrypted installer state."
                STATE_READY=1
                break
            fi
            STATE_PASSPHRASE=""
            echo "Could not decrypt the state file (attempt $attempt of 3)."
        done
        [ "$STATE_READY" -eq 1 ] || die "Unable to decrypt $STATE_FILE."
    else
        prompt_state_passphrase_new
        STATE_READY=1
        state_save
        echo "Created encrypted installer state: $STATE_FILE"
    fi

    if [ -n "$FORGET_ANSWER_KEY" ]; then
        if answer_exists "$FORGET_ANSWER_KEY"; then
            unset 'SAVED_ANSWERS[$FORGET_ANSWER_KEY]'
            state_save
            echo "Forgot saved answer: $FORGET_ANSWER_KEY"
        else
            echo "No saved answer exists for key: $FORGET_ANSWER_KEY"
        fi

        state_progress
        exit 0
    fi

    if [ "$FORGET_ADD_SWITCH" -eq 1 ]; then
        local forgotten=0 key
        local -a add_switch_keys=()
        for key in "${!SAVED_ANSWERS[@]}"; do
            case "$key" in
                add_switch_*) add_switch_keys+=("$key") ;;
            esac
        done
        for key in "${add_switch_keys[@]}"; do
            unset "SAVED_ANSWERS[$key]"
            echo "Forgot saved answer: $key"
            forgotten=$((forgotten + 1))
        done
        if [ "$forgotten" -eq 0 ]; then
            echo "No saved --add-switch answers to forget."
        else
            state_save
            echo "Forgot $forgotten --add-switch answer(s). Site config was kept."
        fi
        # Finishing an ALREADY configured switch must not require the serial
        # installer. The finish stage will ask for a new target IP/name.
        if [ "$ADD_SWITCH" -ne 1 ] && [ "$FINISH_ADD_SWITCH" -ne 1 ]; then
            state_progress
            exit 0
        fi
        if [ "$FINISH_ADD_SWITCH" -eq 1 ]; then
            echo "Continuing into --finish-add-switch: enter the existing switch details."
        else
            echo "Continuing into --add-switch for the next switch."
        fi
    fi
    
    if [ -n "$FORGET_STEP_KEY" ]; then
        if [[ "${COMPLETED_STEPS[$FORGET_STEP_KEY]:-}" == "done" ]]; then
            unset 'COMPLETED_STEPS[$FORGET_STEP_KEY]'
            state_save
            echo "Forgot completed checkpoint: $FORGET_STEP_KEY"
        else
            echo "No completed checkpoint exists for key: $FORGET_STEP_KEY"
        fi

        state_progress
        exit 0
    fi

    if [ "$FORGET_ALL_STEPS" -eq 1 ]; then
        COMPLETED_STEPS=()
        state_save
        echo "Forgot all completed checkpoints (answers and generated secrets kept)."
        state_progress
        exit 0
    fi
    
    if [ "$FORGET_ALL_SECRETS" -eq 1 ]; then
        GENERATED_SECRETS=()
        state_save
        echo "Forgot all generated secrets."
        state_progress
        exit 0
    fi

    if [ -n "$FORGET_SECRET_KEY" ]; then
        if [[ -v "GENERATED_SECRETS[$FORGET_SECRET_KEY]" ]]; then
            unset "GENERATED_SECRETS[$FORGET_SECRET_KEY]"
            state_save
            echo "Forgot generated secret: $FORGET_SECRET_KEY"
        else
            echo "No generated secret exists for key: $FORGET_SECRET_KEY"
        fi
        state_progress
        exit 0
    fi
    if [ "$DISPLAY_ANSWERS" -eq 1 ]; then
        if [ -n "$DISPLAY_ANSWERS_CONFIG" ]; then
            safe="$(printf '%s' "$DISPLAY_ANSWERS_CONFIG" | tr -cd '[:alnum:]._-')"
            STATE_FILE="$(dirname "$STATE_FILE")/state-${safe}.gpg"
            # Reload this specific file
            STATE_READY=0
            SAVED_ANSWERS=()
            COMPLETED_STEPS=()
            GENERATED_SECRETS=()
            if [ ! -f "$STATE_FILE" ]; then
                die "No state file: $STATE_FILE"
            fi
            prompt_state_passphrase_existing
            state_load || die "Could not decrypt $STATE_FILE"
            STATE_READY=1
        fi
        display_saved_answers
        state_progress   # optional: also show checkpoints
        exit 0
    fi

    state_progress

    if [ "$SHOW_STATE_ONLY" -eq 1 ]; then
        exit 0
    fi
}

display_saved_answers() {
    echo
    echo "State file: $STATE_FILE"
    echo "Saved answers (${#SAVED_ANSWERS[@]}):"
    if [ "${#SAVED_ANSWERS[@]}" -eq 0 ]; then
        echo "  (none)"
    else
        local key
        while IFS= read -r key; do
            # Optional: redact obvious secrets
            case "${key,,}" in
                *seacret*|*aapi_key*|*taoken*)
                    printf '  %s=%s\n' "$key" "(redacted)"
                    ;;
                *)
                    printf '  %s=%s\n' "$key" "${SAVED_ANSWERS[$key]}"
                    ;;
            esac
        done < <(printf '%s\n' "${!SAVED_ANSWERS[@]}" | sort)
    fi
    echo
    echo "Generated secrets (${#GENERATED_SECRETS[@]}):"
    if [ "${#GENERATED_SECRETS[@]}" -eq 0 ]; then
        echo "  (none)"
    else
        local key
        while IFS= read -r key; do
            printf '  %s=(set, %d chars)\n' "$key" "${#GENERATED_SECRETS[$key]}"
        done < <(printf '%s\n' "${!GENERATED_SECRETS[@]}" | sort)
    fi
    echo
}

state_save_on_exit() {
    local rc=$?
    trap - EXIT
    # Decrypted backup material (recovery modes) must not outlive the run.
    recovery_cleanup || true
    if [ "$STATE_READY" -eq 1 ]; then
        state_save || true
    fi
    exit "$rc"
}

prompt_timezone() {
    local key="timezone"
    if answer_exists "$key"; then
        TIMEZONE="${SAVED_ANSWERS[$key]}"
        echo "Using saved timezone: $TIMEZONE"
        return 0
    fi

    # Common IANA timezones, grouped roughly by region for easier scanning.
    local -a zones=(
        "Europe/London"        "Europe/Dublin"       "Europe/Paris"         "Europe/Berlin"
        "Europe/Amsterdam"     "Europe/Brussels"     "Europe/Madrid"        "Europe/Rome"
        "Europe/Zurich"        "Europe/Vienna"       "Europe/Stockholm"     "Europe/Oslo"
        "Europe/Copenhagen"    "Europe/Helsinki"     "Europe/Warsaw"        "Europe/Prague"
        "Europe/Budapest"      "Europe/Athens"       "Europe/Lisbon"        "Europe/Moscow"
        "America/New_York"     "America/Chicago"     "America/Denver"       "America/Los_Angeles"
        "America/Toronto"      "America/Vancouver"   "America/Mexico_City"  "America/Sao_Paulo"
        "America/Buenos_Aires" "America/Santiago"    "America/Bogota"       "America/Lima"
        "Asia/Tokyo"           "Asia/Shanghai"       "Asia/Hong_Kong"       "Asia/Singapore"
        "Asia/Seoul"           "Asia/Taipei"         "Asia/Bangkok"         "Asia/Jakarta"
        "Asia/Kolkata"         "Asia/Dubai"          "Asia/Riyadh"          "Asia/Jerusalem"
        "Australia/Sydney"     "Australia/Melbourne" "Australia/Brisbane"   "Australia/Perth"
        "Australia/Adelaide"   "Pacific/Auckland"    "Pacific/Honolulu"     "Africa/Johannesburg"
        "Africa/Cairo"         "Africa/Lagos"        "UTC"                  "Etc/UTC"
    )

    echo
    echo "Select the timezone for dashboard and user-facing times (DST-aware)."
    echo "Enter the number of your choice:"
    echo

    local cols=4
    local i=0
    local count=${#zones[@]}
    while [ $i -lt $count ]; do
        local line=""
        local c
        for ((c=0; c<cols && i<count; c++)); do
            printf -v line "%s  %2d) %-22s" "$line" "$((i+1))" "${zones[$i]}"
            i=$((i+1))
        done
        echo "$line"
    done
    echo

    local choice=""
    while true; do
        read -r -p "Timezone number [1]: " choice
        choice="${choice:-1}"
        if [[ "$choice" =~ ^[0-9]+$ ]] && [ "$choice" -ge 1 ] && [ "$choice" -le "$count" ]; then
            TIMEZONE="${zones[$((choice-1))]}"
            break
        fi
        echo "Please enter a number between 1 and $count."
    done

    echo "Selected timezone: $TIMEZONE"
    save_answer "$key" "$TIMEZONE"
}

prompt_default() {
    local var_name="$1"
    local prompt="$2"
    local default_value="$3"
    local key="${4:-$var_name}"
    local answer=""

    if answer_exists "$key"; then
        printf -v "$var_name" '%s' "${SAVED_ANSWERS[$key]}"
        echo "Using saved answer for: $prompt"
        return 0
    fi

    read -r -p "$prompt [$default_value]: " answer
    if [ -z "$answer" ]; then
        answer="$default_value"
    fi
    printf -v "$var_name" '%s' "$answer"
    save_answer "$key" "$answer"
}

prompt_required() {
    local var_name="$1"
    local prompt="$2"
    local key="${3:-$var_name}"
    local answer=""

    if answer_exists "$key"; then
        printf -v "$var_name" '%s' "${SAVED_ANSWERS[$key]}"
        echo "Using saved answer for: $prompt"
        return 0
    fi

    while true; do
        read -r -p "$prompt: " answer
        if [ -n "$answer" ]; then
            printf -v "$var_name" '%s' "$answer"
            save_answer "$key" "$answer"
            return 0
        fi
        echo "Please enter a value."
    done
}

prompt_secret_required() {
    local var_name="$1"
    local prompt="$2"
    local key="${3:-$var_name}"
    local answer=""

    if answer_exists "$key"; then
        printf -v "$var_name" '%s' "${SAVED_ANSWERS[$key]}"
        echo "Using saved secret for: $prompt"
        return 0
    fi

    while true; do
        read -r -s -p "$prompt: " answer
        echo
        if [ -n "$answer" ]; then
            printf -v "$var_name" '%s' "$answer"
            save_answer "$key" "$answer"
            return 0
        fi
        echo "Please enter a value."
    done
}

prompt_secret_optional() {
    local var_name="$1"
    local prompt="$2"
    local key="${3:-$var_name}"
    local answer=""

    if answer_exists "$key"; then
        printf -v "$var_name" '%s' "${SAVED_ANSWERS[$key]}"
        echo "Using saved secret for: $prompt"
        return 0
    fi

    read -r -s -p "$prompt: " answer
    echo
    printf -v "$var_name" '%s' "$answer"
    save_answer "$key" "$answer"
}

prompt_line() {
    local var_name="$1"
    local prompt="$2"
    local key="${3:-$var_name}"
    local answer=""

    if answer_exists "$key"; then
        printf -v "$var_name" '%s' "${SAVED_ANSWERS[$key]}"
        echo "Using saved answer for: $prompt"
        return 0
    fi

    read -r -p "$prompt" answer
    printf -v "$var_name" '%s' "$answer"
    save_answer "$key" "$answer"
}

prompt_ack() {
    local key="$1"
    local prompt="$2"

    if answer_exists "$key"; then
        echo "Using saved acknowledgement: $prompt"
        return 0
    fi

    read -r -p "$prompt"
    save_answer "$key" "acknowledged"
}

is_yes() {
    case "${1:-}" in
        y|Y|yes|YES|Yes|true|TRUE|1) return 0 ;;
        *) return 1 ;;
    esac
}

last_octet() {
    echo "$1" | awk -F. '{print $4}'
}

first_three_octets() {
    echo "$1" | cut -d'/' -f1 | cut -d'.' -f1-3
}

join_by_comma() {
    local IFS=,
    echo "$*"
}

join_by_space() {
    local IFS=' '
    echo "$*"
}

csv_append() {
    local existing="$1"
    local item="$2"
    if [ -z "$existing" ]; then
        echo "$item"
    else
        echo "$existing,$item"
    fi
}

shell_quote() {
    # Bash's %q produces a shell-safe representation, including embedded
    # quotes/newlines. The old sed-based quoting dropped the backslashes from
    # embedded single quotes and could make remote bash -lc commands invalid.
    printf '%q' "$1"
}

remote_quote() {
    shell_quote "$1"
}

generate_secret() {
    # URL- and sed-safe: no +, /, =, or whitespace
    openssl rand -base64 48 | tr -d '\n+/=' | head -c 48
}

env_escape() {
    printf '%s' "$1" | sed "s/'/'\"'\"'/g"
}

write_env_line() {
    local key="$1"
    local value="$2"
    printf "%s='%s'\n" "$key" "$(env_escape "$value")"
}

# CIDR helpers for external / internal subnet overlap checks
prefix_to_netmask() {
    local prefix="$1"
    python3 -c "import ipaddress,sys; print(ipaddress.IPv4Network('0.0.0.0/%s'%sys.argv[1]).netmask)" "$prefix"
}

ip_in_cidr() {
    local ip="$1"
    local cidr="$2"
    python3 -c "
import ipaddress,sys
sys.exit(0 if ipaddress.ip_address(sys.argv[1]) in ipaddress.ip_network(sys.argv[2], strict=False) else 1)
" "$ip" "$cidr"
}

cidrs_overlap() {
    local a="$1"
    local b="$2"
    python3 -c "
import ipaddress,sys
na=ipaddress.ip_network(sys.argv[1], strict=False)
nb=ipaddress.ip_network(sys.argv[2], strict=False)
sys.exit(0 if na.overlaps(nb) else 1)
" "$a" "$b"
}

cidr_conflicts_with_any() {
    local candidate="$1"
    shift
    local other
    for other in "$@"; do
        [ -n "$other" ] || continue
        if cidrs_overlap "$candidate" "$other"; then
            echo "$other"
            return 0
        fi
    done
    return 1
}

# =============================================================================
# Local dependency installation
# =============================================================================

install_apt_package_for_command() {
    local command_name="$1"
    local package_name="$2"

    if ! command -v "$command_name" >/dev/null 2>&1; then
        echo "$command_name is not installed. Installing $package_name now..."
        apt-get update -qq
        apt-get install -y "$package_name"
        command -v "$command_name" >/dev/null 2>&1 || die "Failed to install $command_name. Please install package $package_name manually."
        echo "$command_name installed successfully."
    fi
}

install_ipcalc() {
    install_apt_package_for_command ipcalc ipcalc
}

install_expect() {
    install_apt_package_for_command expect expect
}

install_xxd() {
    install_apt_package_for_command xxd xxd
}

install_openssl() {
    install_apt_package_for_command openssl openssl
}

install_sshpass() {
    install_apt_package_for_command sshpass sshpass
}

install_gpg() {
    install_apt_package_for_command gpg gnupg
}

# =============================================================================
# Switch serial detection and interface helpers
# =============================================================================

probe_serial_port() {
    # One process holds the port open. Separate cat/printf opens drop DTR on
    # close and lose an already-displayed <Cam-03> prompt.
    python3 - "$1" <<'PY'
import os, select, sys, termios, time
port = sys.argv[1]
fd = os.open(port, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
attrs = termios.tcgetattr(fd)
attrs[0] = 0
attrs[1] = 0
attrs[2] = termios.CS8 | termios.CREAD | termios.CLOCAL
attrs[3] = 0
attrs[4] = attrs[5] = termios.B9600
termios.tcsetattr(fd, termios.TCSANOW, attrs)
buf = b""
end = time.time() + 1.5
while time.time() < end:
    r, _, _ = select.select([fd], [], [], 0.2)
    if r:
        try:
            buf += os.read(fd, 4096)
        except BlockingIOError:
            pass
os.write(fd, b"\r\r")
end = time.time() + 4
while time.time() < end:
    r, _, _ = select.select([fd], [], [], 0.3)
    if r:
        try:
            buf += os.read(fd, 4096)
        except BlockingIOError:
            pass
os.close(fd)
sys.stdout.buffer.write(buf)
PY
}

detect_switch_serial_port() {
    echo "Scanning for HP 5130 switches on serial ports..."

    local -a present_ports=()
    local -a detected_ports=()

    for port in /dev/ttyUSB{0..7}; do
        [ -e "$port" ] || continue
        present_ports+=("$port")
    done

    if [ "${#present_ports[@]}" -eq 0 ]; then
        echo "No /dev/ttyUSB serial ports found."
        return 1
    fi

    for port in "${present_ports[@]}"; do
        echo "Testing $port ..."
        local attempt response
        for attempt in 1 2 3 4; do
            if [ "$attempt" -gt 1 ]; then
                echo "  Retrying $port (attempt $attempt/4)..."
                sleep 2
            fi
            response="$(probe_serial_port "$port" 2>/dev/null || true)"
            if echo "$response" | grep -qiE 'Press|ENTER|Line|aux|Automatic|configuration|CTRL_C|CTRL_D|Login|Password|User|Access|Verification|Comware|H3C|<[A-Za-z0-9_.-]+>|\[[A-Za-z0-9_.-]+\]'; then
                echo "  ? HP switch detected on $port"
                DETECTED_PORT="$port"
                detected_ports+=("$port")
                break
            fi
        done
    done

    # One console cable and a quiet already-logged-in switch: use it.
    # test-switch-temp.exp accepts <Cam-03> as already logged in.
    if [ "${#detected_ports[@]}" -eq 0 ] && [ "${#present_ports[@]}" -eq 1 ]; then
        echo "  No banner seen, but only ${present_ports[0]} is present. Using it."
        DETECTED_PORT="${present_ports[0]}"
        detected_ports+=("$DETECTED_PORT")
    fi

    if [ "${#detected_ports[@]}" -eq 0 ]; then
        echo "No HP switch detected on any serial port."
        return 1
    fi

    if [ "${#detected_ports[@]}" -eq 1 ]; then
        DETECTED_PORT="${detected_ports[0]}"
        echo "Using only detected port: $DETECTED_PORT"
        return 0
    fi

    echo
    echo "Multiple serial ports detected:"
    for i in "${!detected_ports[@]}"; do
        echo "  $((i+1))) ${detected_ports[$i]}"
    done

    while true; do
        read -r -p "Select port number [1-${#detected_ports[@]}]: " choice
        if [[ "$choice" =~ ^[0-9]+$ ]] && [ "$choice" -ge 1 ] && [ "$choice" -le "${#detected_ports[@]}" ]; then
            DETECTED_PORT="${detected_ports[$((choice-1))]}"
            echo "Selected: $DETECTED_PORT"
            return 0
        fi
        echo "Invalid selection."
    done
}

get_interface() {
    local port="$1"
    local max_1g_port="$2"

    if [ "$port" -le "$max_1g_port" ]; then
        echo "GE1/0/$port"
    else
        echo "XGE1/0/$port"
    fi
}

# VLAN and trunk stanzas shared by the full install and --add-switch.
# SSH, the public key and sysname stay in test-switch-temp.exp.

build_managed_vlan_stanza() {
    local vlan="$1" name="$2" desc="${3:-}"
    printf 'vlan %s\n' "$vlan"
    [ -n "$name" ] && printf 'name %s\n' "$name"
    [ -n "$desc" ] && printf 'description %s\n' "$desc"
    printf '%s\n' "dhcp snooping binding record" "arp detection enable" "#"
}

# ISP uplink VLANs must be transparent to hosts on the ISP LAN: a host can
# DHCP from the ISP router or use a manually configured IP. ARP detection is
# per VLAN and drops ARP from any host without a DHCP snooping binding, so it
# is never enabled here ('undo' also cleans up an older config). DHCP
# snooping stays on (binding record) because hybrid wired ports can MAC-VLAN
# a device into an ISP VLAN and their IP source guard needs the bindings.
build_isp_vlan_stanza() {
    local vlan="$1" name="$2" desc="${3:-}"
    printf 'vlan %s\n' "$vlan"
    [ -n "$name" ] && printf 'name %s\n' "$name"
    [ -n "$desc" ] && printf 'description %s\n' "$desc"
    printf '%s\n' "dhcp snooping binding record" "undo arp detection enable" "#"
}

build_interswitch_interface() {
    local iface="$1" permit="$2"
    cat <<EOF

interface $iface
description Inter-switch link
port link-type trunk
port trunk permit vlan $permit
port trunk pvid vlan 2
arp detection trust
dhcp snooping trust
#
EOF
}

# Comware public-key-code body (hex, 64 chars/line) from an OpenSSH .pub file.
# Uses -m pkcs8 so both ECDSA and RSA OpenSSH public keys convert cleanly to
# ASN.1 SubjectPublicKeyInfo DER hex accepted by `public-key-code begin`.
comware_public_key_body() {
    local pubfile="$1"
    local pem raw
    pem="$(ssh-keygen -f "$pubfile" -e -m pkcs8)"
    raw="$(printf '%s\n' "$pem" | openssl pkey -pubin -inform PEM -outform DER 2>/dev/null | xxd -p -c 256 | tr -d '\n' | tr '[:lower:]' '[:upper:]')"
    [ -n "$raw" ] || return 1
    printf '%s\n' "$raw" | fold -w 64
}

# local-user, public-key peer, ssh user bind, and vty lines for the switch SSH user.
build_switch_ssh_user_config() {
    local user="$1" key_body="$2"
    [ -n "$user" ] && [ -n "$key_body" ] || return 0
    cat <<EOF
local-user ${user} class manage
service-type ssh
authorization-attribute user-role network-admin
authorization-attribute user-role network-operator
#
public-key peer ${user}_KEY
public-key-code begin
${key_body}
public-key-code end
peer-public-key end
#
ssh server enable
ssh user ${user} service-type stelnet authentication-type publickey assign publickey ${user}_KEY
#
line vty 0 4
authentication-mode scheme
user-role network-admin
user-role network-operator
protocol inbound ssh
idle-timeout 15 0
#
line vty 5 63
authentication-mode scheme
user-role network-admin
user-role network-operator
#
EOF
}

# Member switch: SVIs, inter-switch trunk, snooping, RADIUS, NTP, SSH user.
# No default route, no Kea port, no ISP uplink.
compose_member_switch_config() {
    local mgmt_ip="$1" isl_iface="$2" permit="$3"
    local last radius portal secret
    last="$(last_octet "$mgmt_ip")"
    radius="${SAVED_ANSWERS[RADIUS_SERVER]:-${RADIUS_SERVER:-}}"
    portal="${SAVED_ANSWERS[PORTAL_IP]:-${PORTAL_IP:-}}"
    # The original installer uses ensure_generated_secret RADIUS_SECRET;
    # it lives in GENERATED_SECRETS, not SAVED_ANSWERS.  Never invent a new
    # site secret while adding a switch or silently omit RADIUS.
    secret="${GENERATED_SECRETS[RADIUS_SECRET]:-${SAVED_ANSWERS[add_switch_radius_secret]:-${RADIUS_SECRET:-}}}"

    [ -n "$secret" ] || die "Missing existing site RADIUS secret. Use the original --config state or enter the exact existing secret; do not generate a new one."

    VLAN_CONFIG="vlan 1
name unused_native
description UNUSED-NATIVE-UNTAGGED
#
"
    local vlan
    local -a user_vlans=()
    read -r -a user_vlans <<< "$ADD_SW_USER_VLANS"
    for vlan in "${user_vlans[@]}"; do
        VLAN_CONFIG+=$(build_managed_vlan_stanza "$vlan" "${SAVED_ANSWERS[vlan_${vlan}_name]:-}")
        VLAN_CONFIG+=$'\n'
    done
    VLAN_CONFIG+=$(build_managed_vlan_stanza "$ADD_SW_MGMT_VLAN" "management")
    VLAN_CONFIG+=$'\n'
    VLAN_CONFIG+=$(build_managed_vlan_stanza "$ADD_SW_WIRED_VLAN" "wired_unregistered")
    VLAN_CONFIG+=$'\n'
    for vlan in $ADD_SW_ISP_VLANS; do
        local isp_idx=$((vlan - ${SAVED_ANSWERS[isp_vlan_base]:-${ISP_VLAN_BASE:-2}}))
        local isp_name="${SAVED_ANSWERS[isp_${isp_idx}_name]:-ISP}"
        VLAN_CONFIG+=$(build_isp_vlan_stanza "$vlan" "$isp_name" "UPLINK-TO-${isp_name}")
        VLAN_CONFIG+=$'\n'
    done

    for ((ext_index=0; ext_index<${SAVED_ANSWERS[num_external_vlans]:-0}; ext_index++)); do
        local ext_id="${SAVED_ANSWERS[external_vlan_${ext_index}_id]:-}"
        [ -n "$ext_id" ] || die "Missing external VLAN #$ext_index in site state"
        VLAN_CONFIG+=$(build_managed_vlan_stanza "$ext_id" "external_${ext_id}")
        VLAN_CONFIG+=$'\n'
    done

    VLAN_IFACE_CONFIG="
interface Vlan-interface1
description UNUSED-NATIVE-UNTAGGED
undo ip address
undo packet-filter
#
interface Vlan-interface$ADD_SW_MGMT_VLAN
description GW_VLAN$ADD_SW_MGMT_VLAN
ip address $mgmt_ip 255.255.255.0
#
interface Vlan-interface$ADD_SW_WIRED_VLAN
description GW_VLAN$ADD_SW_WIRED_VLAN
ip address ${net_base}.${ADD_SW_WIRED_VLAN}.${last} 255.255.255.0
#
"
    for vlan in "${user_vlans[@]}"; do
        VLAN_IFACE_CONFIG+="
interface Vlan-interface$vlan
description GW_VLAN$vlan
ip address ${net_base}.${vlan}.${last} 255.255.255.0
#
"
    done

    # ISP uplink SVIs use the site network portions, not the 10.7 VLAN id.
    # VLAN 2 + isp_0_network_portion=192.168.3 -> 192.168.3.<last>
    local isp_base="${SAVED_ANSWERS[isp_vlan_base]:-${ISP_VLAN_BASE:-2}}"
    for vlan in $ADD_SW_ISP_VLANS; do
        local isp_idx=$((vlan - isp_base))
        local portion="${SAVED_ANSWERS[isp_${isp_idx}_network_portion]:-}"
        if [ -z "$portion" ]; then
            echo
            echo "No network portion is saved for ISP VLAN $vlan (isp_${isp_idx}_network_portion)."
            echo "This is the first three octets of the ISP LAN (for example 192.168.1 for 192.168.1.0/24)."
            local portion_key="isp_${isp_idx}_network_portion"
            local entered=""
            while true; do
                # prompt_required writes into the named variable in its own scope;
                # re-read from SAVED_ANSWERS so the caller's local is updated.
                prompt_required entered \
                    "Network portion (first 3 octets) for ISP VLAN $vlan" \
                    "$portion_key"
                entered="${SAVED_ANSWERS[$portion_key]:-}"
                if [[ "$entered" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
                    portion="$entered"
                    break
                fi
                echo "Enter exactly three octets, for example 192.168.1"
                invalidate_answer "$portion_key"
                entered=""
            done
            echo "Saved network portion for ISP VLAN $vlan: $portion"
        fi
        local isp_name="${SAVED_ANSWERS[isp_${isp_idx}_name]:-ISP}"
        VLAN_IFACE_CONFIG+="
interface Vlan-interface$vlan
description UPLINK-TO-${isp_name}
ip address ${portion}.${last} 255.255.255.0
#
"
    done

    INTERSWITCH_CONFIG="$(build_interswitch_interface "$isl_iface" "$permit")"

    # --add-switch does not set the globals. Resolve from saved answers,
    # then fall back to deriving the portal address from the management base.
    if [ -z "$portal" ]; then
        portal="${SAVED_ANSWERS[PORTAL_IP]:-}"
    fi
    if [ -z "$portal" ]; then
        local base vlan byte
        base="$(echo "$mgmt_ip" | awk -F. '{print $1"."$2}')"
        vlan="${ADD_SW_MGMT_VLAN:-${SAVED_ANSWERS[MANAGEMENT_VLAN]:-99}}"
        byte="${SAVED_ANSWERS[PORTAL_IP_BYTE]:-4}"
        portal="${base}.${vlan}.${byte}"
    fi
    if [ -z "$radius" ]; then
        radius="${SAVED_ANSWERS[RADIUS_SERVER]:-${portal}}"
    fi
    if [ -z "$secret" ]; then
        secret="${SAVED_ANSWERS[RADIUS_SECRET]:-}"
    fi

    RADIUS_CONFIG=""
    if [ -n "$radius" ] && [ -n "$secret" ]; then
        RADIUS_CONFIG="
radius scheme rad1
primary authentication ${radius}
primary accounting ${radius}
key authentication simple ${secret}
key accounting simple ${secret}
user-name-format without-domain
nas-ip $mgmt_ip
#
radius dynamic-author server
client ip ${radius} key simple ${secret}
#
domain macauth
authentication lan-access radius-scheme rad1
authorization lan-access radius-scheme rad1
accounting lan-access radius-scheme rad1
#
mac-authentication
mac-authentication domain macauth
#
"
    else
        die "Cannot provision a switch without the site's existing RADIUS configuration."
    fi

    NTP_CONFIG=""
    if [ -n "$portal" ]; then
        NTP_CONFIG="
ntp-service enable
ntp-service source Vlan-interface${ADD_SW_MGMT_VLAN}
ntp-service unicast-server ${portal}
ntp-service unicast-server 162.159.200.1
#
"
    fi

    SSH_USER_CONFIG="$(build_switch_ssh_user_config "$ADD_SW_USER" "${PUBLIC_KEY:-}")"
    DYNAMIC_CONFIG="
clock timezone GMT add 00:00:00
clock summer-time BST 01:00:00 March last Sunday 02:00:00 October last Sunday 01:00:00
#
stp global enable
stp bpdu-protection
dhcp snooping enable
dhcp snooping enable vlan $permit
${RADIUS_CONFIG}
${VLAN_IFACE_CONFIG}
${INTERSWITCH_CONFIG}
${NTP_CONFIG}
${SSH_USER_CONFIG}
scheduler job backup-config
 command 1 save force
 command 2 tftp ${portal} put flash:/startup.cfg 5130-startup-${ADD_SW_NAME}.cfg
quit
scheduler schedule nightly-backup
 user-role network-operator
 user-role network-admin
 job backup-config
 time repeating at 03:15
#
"
}

# Finish a previously serial-configured member switch.  This stage is
# deliberately separate and resumable: it never re-runs the console installer.
# Run only after setting up the existing-end trunk and physically connecting it.
finish_add_switch_on_pi() {
    info "Complete add-switch: ACL/PBR baseline and Pi site registration"
    local sw_ip="${SAVED_ANSWERS[add_switch_mgmt_ip]:-}"
    local sw_name="${SAVED_ANSWERS[add_switch_name]:-}"
    local sw_ge="${SAVED_ANSWERS[add_switch_max_1g]:-48}"
    local recovered_target=0
    if [ -z "$sw_ip" ] || [ -z "$sw_name" ]; then
        echo "No pending add-switch name/IP is saved in this installer state."
        echo "This commonly happens after --forget-add-switch."
        echo "You can finish an ALREADY SERIAL-CONFIGURED switch without repeating serial setup."
        echo "Do not enter the IP of a different switch; the baseline changes live ACL/PBR rules."
        # Re-ask any missing values. prompt_required persists the selected
        # target in encrypted state so an interrupted finish is resumable.
        prompt_required sw_name "Sysname of the EXISTING switch to finish" "add_switch_name"
        prompt_required sw_ip "Existing switch management IPv4 address (for example 10.7.99.32)" "add_switch_mgmt_ip"
        prompt_default sw_ge "Highest 1Gbps physical port number on this switch" "$sw_ge" "add_switch_max_1g"
        recovered_target=1
    fi
    python3 - "$sw_ip" "$sw_name" "$sw_ge" <<'PYVALIDATE'
import ipaddress,re,sys
addr=ipaddress.IPv4Address(sys.argv[1])
assert not (addr.is_multicast or addr.is_unspecified or addr.is_loopback or addr.is_link_local), 'Invalid switch management address'
assert re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,63}',sys.argv[2]), 'Invalid switch sysname'
assert re.fullmatch(r'[0-9]+',sys.argv[3]) and 1 <= int(sys.argv[3]) <= 52, 'Invalid GE port maximum'
PYVALIDATE

    local pi_default="${SAVED_ANSWERS[pi_wifi_ip_after_cutover]:-${SAVED_ANSWERS[PI_WIFI_IP]:-}}"
    local pi_user_default="${SAVED_ANSWERS[PI_USER]:-admin}"
    local pi_key_default="${SAVED_ANSWERS[pi_key_path]:-}"
    local pi_repo_default="${SAVED_ANSWERS[PI_REPO_DIR]:-/home/${pi_user_default}/bf-network}"
    if [ -n "$pi_default" ]; then
        prompt_default FINISH_PI_IP "Reachable Pi SSH address" "$pi_default" "add_switch_pi_ip"
    else
        prompt_required FINISH_PI_IP "Reachable Pi SSH address" "add_switch_pi_ip"
    fi
    # If already saved from an interrupted finish, use the saved value.
    # Otherwise use the original site's address without changing site-wide state.
    prompt_default FINISH_PI_USER "Pi SSH username" "$pi_user_default" "add_switch_pi_user"
    # Re-ask if the saved path is missing (wrong machine, moved key, typo).
    while true; do
        if [ -n "$pi_key_default" ] && [ ! -f "$pi_key_default" ]; then
            echo "Saved Pi SSH key not found: $pi_key_default"
            invalidate_answer "add_switch_pi_key"
            pi_key_default=""
        fi
        prompt_default FINISH_PI_KEY "Pi SSH private key" "$pi_key_default" "add_switch_pi_key"
        FINISH_PI_KEY="${SAVED_ANSWERS[add_switch_pi_key]:-$FINISH_PI_KEY}"
        if [ -f "$FINISH_PI_KEY" ]; then
            break
        fi
        echo "Pi SSH key missing: $FINISH_PI_KEY"
        echo "Enter the full path to an existing private key."
        invalidate_answer "add_switch_pi_key"
        pi_key_default=""
    done
    prompt_default FINISH_PI_REPO "Pi bf-network repository path" "$pi_repo_default" "add_switch_pi_repo"
    local octet
    octet="$(last_octet "$sw_ip")"
    echo "Pi: $FINISH_PI_USER@$FINISH_PI_IP (repo $FINISH_PI_REPO)"
    echo "Switch: $sw_name / $sw_ip / GE max $sw_ge"
    echo "The switch must already be connected to the existing switch on its trunk."
    local confirm
    if [ "$recovered_target" -eq 1 ]; then
        echo "RECOVERED TARGET: $sw_name ($sw_ip)"
        read -r -p "Type the switch management IP ($sw_ip) to authorise changes to THIS switch, or press Enter to cancel: " confirm
        [ "$confirm" = "$sw_ip" ] || { echo 'Cancelled. No changes made to the Pi.'; return 0; }
    else
        read -r -p "Apply the existing site's ACL/PBR policy, then update Pi .env and restart Kea/web? [y/N] " confirm
        is_yes "$confirm" || { echo 'No changes made to the Pi.'; return 0; }
    fi

    # The file existing is not enough: a wrong key (or wrong user) is
    # Permission denied, not a missing file. Re-prompt instead of dying.
    while true; do
        echo "Testing SSH to ${FINISH_PI_USER}@${FINISH_PI_IP} with ${FINISH_PI_KEY} ..."
        ssh_err="$(mktemp)"
        if ssh -i "$FINISH_PI_KEY" -o BatchMode=yes -o IdentitiesOnly=yes \
            -o StrictHostKeyChecking=accept-new -o ConnectTimeout=15 \
            "${FINISH_PI_USER}@${FINISH_PI_IP}" 'echo pi_ssh_ok' </dev/null 2>"$ssh_err"; then
            rm -f "$ssh_err"
            echo "Pi SSH authenticated."
            break
        fi
        echo
        echo "SSH to ${FINISH_PI_USER}@${FINISH_PI_IP} failed."
        if grep -qi 'Permission denied' "$ssh_err"; then
            echo "The private key was rejected (Permission denied)."
            echo "Wrong key for this user, or the public key is not in authorized_keys."
        else
            cat "$ssh_err" >&2
        fi
        rm -f "$ssh_err"
        echo
        local retry
        read -r -p "Re-enter the Pi SSH user and private key? [Y/n] " retry
        if ! is_yes "${retry:-y}"; then
            echo "Cancelled. No changes made to the Pi."
            return 0
        fi
        invalidate_answer "add_switch_pi_user"
        invalidate_answer "add_switch_pi_key"
        prompt_required FINISH_PI_USER "Pi SSH username" "add_switch_pi_user"
        while true; do
            prompt_required FINISH_PI_KEY "Pi SSH private key" "add_switch_pi_key"
            FINISH_PI_KEY="${SAVED_ANSWERS[add_switch_pi_key]:-$FINISH_PI_KEY}"
            if [ -f "$FINISH_PI_KEY" ]; then
                break
            fi
            echo "Pi SSH key missing: $FINISH_PI_KEY"
            echo "Enter the full path to an existing private key."
            invalidate_answer "add_switch_pi_key"
        done
        echo "Pi: $FINISH_PI_USER@$FINISH_PI_IP (repo $FINISH_PI_REPO)"
    done

    # All arguments are shell-quoted as a single SSH remote command.
    # Never interpolate a user's .env file with shell source/eval.
    local repair answer_repair
    read -r -p "Is this an EXISTING switch missing RADIUS/macauth or inter-switch native VLAN? Repair both now? [y/N] " answer_repair
    repair=0
    is_yes "$answer_repair" && repair=1
    if [ "$repair" -eq 1 ]; then
        # --forget-add-switch deliberately clears the ISL port. Never guess
        # a physical interface when issuing PVID changes to a live switch.
        local isl_port="${SAVED_ANSWERS[add_switch_isl_port]:-}"
        if [ -z "$isl_port" ]; then
            prompt_required isl_port "Inter-switch trunk port NUMBER on $sw_name (e.g. 45)" "add_switch_isl_port"
        fi
        case "$isl_port" in
            ''|*[!0-9]*) die "Inter-switch port must be a number (1-52)" ;;
        esac
        [ "$isl_port" -ge 1 ] && [ "$isl_port" -le 52 ] || die "Inter-switch port must be between 1 and 52"
        local port_confirmation
        read -r -p "Confirm ISL port $isl_port on $sw_name ($sw_ip) for native VLAN 2 repair [y/N]: " port_confirmation
        is_yes "$port_confirmation" || { echo 'Cancelled. No changes made to the Pi.'; return 0; }
    fi

    local q_repo q_ip q_octet q_ge q_repair q_isl q_poe remote_cmd
    q_repo="$(shell_quote "$FINISH_PI_REPO")"
    q_ip="$(shell_quote "$sw_ip")"
    q_octet="$(shell_quote "$octet")"
    q_ge="$(shell_quote "$sw_ge")"
    q_repair="$(shell_quote "$repair")"
    q_isl="$(shell_quote "${SAVED_ANSWERS[add_switch_isl_port]:-}")"
    q_poe="$(shell_quote "${ADD_SW_POE:-yes}")"
    remote_cmd="sudo -n bash -s -- $q_repo $q_ip $q_octet $q_ge $q_repair $q_isl $q_poe"
    set +e
    remote_log="$(mktemp)"
    ssh -i "$FINISH_PI_KEY" -o BatchMode=yes -o IdentitiesOnly=yes \
        -o StrictHostKeyChecking=accept-new -o ConnectTimeout=15 \
        "${FINISH_PI_USER}@${FINISH_PI_IP}" "$remote_cmd" <<'REMOTE_ADD_SWITCH' | tee "$remote_log"
set -euo pipefail
repo="$1"; sw_ip="$2"; octet="$3"; max_ge="$4"; repair="$5"; isl_num="$6"; new_poe="${7:-yes}"
umask 077
cd "$repo"
test -f .env || { echo 'Pi site .env is missing' >&2; exit 1; }
test -f scripts/hp5130-acl-baseline.sh || { echo 'ACL baseline script missing on Pi; deploy updated repository first' >&2; exit 1; }
# Baseline's old version silently succeeded after SSH failures and could copy
# Cam-01's SVI addresses to a member. Require the matching safe baseline.
grep -q 'Cannot derive a unique switch IP' scripts/hp5130-acl-baseline.sh || {
  echo 'Deploy the matching patched hp5130-acl-baseline.sh on the Pi first' >&2; exit 1;
}
# Do not recreate containers before the baseline: the switch remains outside
# SWITCH_HOSTS until it has its required ACL/PBR protections.
docker compose ps --status running kea | grep -q kea || { echo 'Kea is not running' >&2; exit 1; }
# A wiped/re-added switch generates a new SSH host key. The containers pin
# switch keys in shared/ssh-known-hosts; drop any stale entry for this IP so
# the baseline push below is not refused as a host-key mismatch.
if [ -f shared/ssh-known-hosts/known_hosts ]; then
    ssh-keygen -R "$sw_ip" -f shared/ssh-known-hosts/known_hosts >/dev/null 2>&1 || true
    rm -f shared/ssh-known-hosts/known_hosts.old
    # ssh-keygen rewrites the file under this script's umask 077; the web
    # container (PORTAL_GID) must still be able to read and append to it.
    chgrp "$(stat -c %g shared/ssh-known-hosts)" shared/ssh-known-hosts/known_hosts 2>/dev/null || true
    chmod 664 shared/ssh-known-hosts/known_hosts 2>/dev/null || true
fi
docker compose exec -T kea python3 -c '
import json
p="/scripts/scriptdata/hp5130-policy.json"
a=json.load(open(p))
assert a.get("routers") and a.get("vlans"), "Empty router/VLAN policy; configure site ISP/VLAN policy first"
print("Policy ready: %d routers, %d VLANs" % (len(a["routers"]), len(a["vlans"])))
' </dev/null
# Older serial installers skipped the RADIUS settings and used PVID 1 on
# inter-switch links. Only repair if explicitly requested: never overwrite a
# port or RADIUS configuration on an already-working switch by default.
if [ "$repair" = 1 ]; then
    echo "Repairing existing switch RADIUS/macauth and inter-switch PVID..."
    case "$isl_num" in ''|*[!0-9]*) echo 'Missing/invalid ISL port number' >&2; exit 1;; esac
    [ "$isl_num" -gt 0 ] && [ "$isl_num" -le 52 ] || { echo 'ISL port outside 1..52' >&2; exit 1; }
    if [ "$isl_num" -le "$max_ge" ]; then
        isl_if="GigabitEthernet1/0/$isl_num"
    else
        isl_if="Ten-GigabitEthernet1/0/$isl_num"
    fi
    repair_file="$(mktemp)"; repair_reply="$(mktemp)"
    trap 'rm -f "$repair_file" "$repair_reply"' EXIT
    python3 - .env "$sw_ip" "$isl_if" > "$repair_file" <<'PYRADIUS'
from pathlib import Path
import re,shlex,sys,ipaddress
ipaddress.ip_address(sys.argv[2])
settings={}
for line in Path(sys.argv[1]).read_text().splitlines():
    m=re.match(r'^\s*(RADIUS_SECRET|RADIUS_SERVER)\s*=\s*(.*?)\s*$',line)
    if m:
        tok=shlex.split(m.group(2),comments=True)
        if len(tok)!=1: raise SystemExit('Missing or invalid '+m.group(1))
        settings[m.group(1)]=tok[0]
secret=settings.get('RADIUS_SECRET','')
server=settings.get('RADIUS_SERVER','')
if not re.fullmatch(r'[A-Za-z0-9_.~+-]+',secret):
    raise SystemExit('Unsupported characters in RADIUS_SECRET; configure manually')
ipaddress.IPv4Address(server)
print('system-view')
print('radius scheme rad1')
print('primary authentication '+server)
print('primary accounting '+server)
print('key authentication simple '+secret)
print('key accounting simple '+secret)
print('user-name-format without-domain')
print('nas-ip '+sys.argv[2])
print('quit')
print('radius dynamic-author server')
print('client ip '+server+' key simple '+secret)
print('quit')
print('domain macauth')
print('authentication lan-access radius-scheme rad1')
print('authorization lan-access radius-scheme rad1')
print('accounting lan-access radius-scheme rad1')
print('quit')
print('mac-authentication')
print('mac-authentication domain macauth')
print('interface '+sys.argv[3])
print('port trunk pvid vlan 2')
print('quit')
print('save force')
print('quit')
print('quit')
PYRADIUS
    # Neither the input commands (RADIUS key) nor echoed SSH output are printed.
    if ! docker compose exec -T -e "SWITCH_HOSTS=$sw_ip" kea sh -c '
       exec ssh -tt -i "$SWITCH_KEY_PATH" -p "${SWITCH_SSH_PORT:-22}" \
          -o HostKeyAlgorithms=+ssh-rsa -o PubkeyAcceptedAlgorithms=+ssh-rsa \
          -o StrictHostKeyChecking=accept-new -o ConnectTimeout=10 \
          "${SWITCH_USER}@${SWITCH_HOSTS}"
    ' < "$repair_file" > "$repair_reply" 2>&1; then
        echo 'RADIUS/ISL repair SSH failed. Commands not printed because they contain a secret.' >&2
        exit 1
    fi
    if grep -Eiq 'Invalid|Error|Incomplete|Unrecognized|Ambiguous' "$repair_reply"; then
        echo 'RADIUS/ISL repair reported a Comware command error. Check on switch console.' >&2
        exit 1
    fi
    rm -f "$repair_file" "$repair_reply"
    trap - EXIT
    echo 'RADIUS/macauth and ISL PVID repair sent successfully.'
fi

echo "Applying current site ACL/PBR policy to $sw_ip before adding it to SWITCH_HOSTS..."
# ./scripts is bind-mounted at /scripts (see docker-compose.yml), so the file is already in the container.
# kea-custom is Alpine and has no bash: a #!/bin/bash shebang makes exec report
# "no such file or directory" even though the script is present. Invoke sh directly.
docker compose exec -T -e "SWITCH_HOSTS=$sw_ip" kea sh /scripts/hp5130-acl-baseline.sh </dev/null

# Persist switches atomically, preserving site .env ownership and comments.
# A dated backup is made before changing anything.  No source/eval of .env.
python3 - .env "$sw_ip" "$octet" "$max_ge" "$new_poe" <<'PYENV'
from pathlib import Path
import datetime, os, re, shlex, stat, sys, tempfile
p=Path(sys.argv[1]); sw_ip=sys.argv[2]; octet=sys.argv[3]; max_ge=int(sys.argv[4]); new_poe=sys.argv[5]
orig=p.read_text(); lines=orig.splitlines(keepends=True)
vals={}
for line in lines:
    m=re.match(r'^\s*(SWITCH_HOSTS|SWITCH_HOSTS_BYTES|WATCHDOG_SWITCH_HOSTS|SWITCH_GE_MAX|SWITCH_POE)\s*=\s*(.*?)\s*$',line)
    if m:
        s=m.group(2).strip()
        try:
            parts=shlex.split(s, comments=True)
            vals[m.group(1)]=' '.join(parts)
        except ValueError as exc:
            raise SystemExit('Malformed .env value for '+m.group(1)+': '+str(exc))
if not vals.get('SWITCH_HOSTS'):
    raise SystemExit('No existing SWITCH_HOSTS in .env; refusing to invent site topology')
def unique(items):
    return list(dict.fromkeys(items))
new_hosts=unique(vals['SWITCH_HOSTS'].split()+[sw_ip])
was_new = sw_ip not in vals['SWITCH_HOSTS'].split()
...
old_octets=[s.strip() for s in vals.get('SWITCH_HOSTS_BYTES','').split(',') if s.strip()]
if not old_octets:
    old_octets=[x.rsplit('.',1)[-1] for x in vals['SWITCH_HOSTS'].split()]
new_octets=unique(old_octets+[octet])
watch=unique(vals.get('WATCHDOG_SWITCH_HOSTS',vals['SWITCH_HOSTS']).split()+[sw_ip])
# SWITCH_POE: expand a single value to a list of the same length as current hosts, then append the new one.
current_poe_raw = (vals.get('SWITCH_POE') or 'yes').strip().lower()
poe_parts = [x.strip() for x in current_poe_raw.split(',') if x.strip()]
n_old = len(vals['SWITCH_HOSTS'].split())
if len(poe_parts) == 1:
    poe_parts = [poe_parts[0]] * n_old
elif len(poe_parts) != n_old:
    # mismatched length – pad or trim to current host count using the last value
    while len(poe_parts) < n_old:
        poe_parts.append(poe_parts[-1] if poe_parts else 'yes')
    poe_parts = poe_parts[:n_old]
new_poe_norm = 'yes' if new_poe.lower() in ('y','yes','true','1') else 'no'
if was_new:
    poe_parts.append(new_poe_norm)
new_poe_value = ','.join(poe_parts)
updates={'SWITCH_HOSTS':' '.join(new_hosts),'SWITCH_HOSTS_BYTES':','.join(new_octets),
         'WATCHDOG_SWITCH_HOSTS':' '.join(watch),
         'SWITCH_GE_MAX':str(max(max_ge,int(vals.get('SWITCH_GE_MAX') or 48))),
         'SWITCH_POE': new_poe_value}
for k,v in updates.items():
    if not re.fullmatch(r'[0-9A-Za-z_,. ]+',v):
        raise SystemExit('Unsafe environment value: '+k)
seen=set(); out=[]
for line in lines:
    m=re.match(r'^(\s*)(SWITCH_HOSTS|SWITCH_HOSTS_BYTES|WATCHDOG_SWITCH_HOSTS|SWITCH_GE_MAX|SWITCH_POE)\s*=.*$',line)
    if m:
        k=m.group(2)
        if k in seen:
            raise SystemExit('Duplicate key '+k+' in .env; refusing ambiguous change')
        seen.add(k)
        out.append(m.group(1)+k+"='"+updates[k]+"'\n")
    else: out.append(line)
for k,v in updates.items():
    if k not in seen: out.append(k+"='"+v+"'\n")
new=''.join(out)
if new==orig:
    print('Site .env already contains switch; no changes needed')
else:
    stamp=datetime.datetime.now().strftime('%Y%m%d-%H%M%S')
    backup=p.with_name(p.name+'.before-add-switch-'+stamp)
    backup.write_text(orig); os.chmod(backup,stat.S_IMODE(p.stat().st_mode)); os.chown(backup,p.stat().st_uid,p.stat().st_gid)
    fd,name=tempfile.mkstemp(prefix='.env.add-switch-',dir=p.parent)
    try:
        with os.fdopen(fd,'w') as f:
            f.write(new); f.flush(); os.fsync(f.fileno())
        os.chmod(name,stat.S_IMODE(p.stat().st_mode))
        os.chown(name,p.stat().st_uid,p.stat().st_gid)
        os.replace(name,p)
    finally:
        if os.path.exists(name): os.unlink(name)
    print('Updated site .env. Backup:',backup)
print('SWITCH_HOSTS:', updates['SWITCH_HOSTS'])
print('SWITCH_HOSTS_BYTES:', updates['SWITCH_HOSTS_BYTES'])
print('SWITCH_POE:', updates['SWITCH_POE'])
PYENV

echo 'Restarting Kea, web, watchdog and FreeRADIUS to load the new switch list...'
# FreeRADIUS clients.conf is generated only at container start from SWITCH_HOSTS.
# Without a restart the new switch stays an "unknown client".
# compose often recreates the containers and then never returns, which freezes
# the installer after the switch work is already done. Bound it, then accept
# success if the four containers are actually running.
set +e
timeout 180 docker compose up -d --no-deps --force-recreate kea web watchdog freeradius </dev/null
compose_rc=$?
set -e
if [ "$compose_rc" -ne 0 ]; then
    echo "docker compose up did not return cleanly (exit $compose_rc); checking container state..."
    running="$(docker compose ps --status running --format '{{.Service}}' kea web watchdog freeradius 2>/dev/null || true)"
    missing=""
    for svc in kea web watchdog freeradius; do
        printf '%s\n' "$running" | grep -qx "$svc" || missing="$missing $svc"
    done
    if [ -n "$missing" ]; then
        echo "ERROR: still not running:$missing" >&2
        docker compose ps kea web watchdog freeradius >&2 || true
        exit 1
    fi
    echo "kea, web, watchdog and freeradius are running; continuing."
fi
echo "DONE: $sw_ip added to site switch list and ACL/PBR baseline applied."
REMOTE_ADD_SWITCH
    ssh_rc=${PIPESTATUS[0]}
    set -e
    if [ "$ssh_rc" -ne 0 ] || ! grep -q '^DONE:' "$remote_log"; then
        echo "ERROR: Pi-side add-switch did not complete (ssh exit $ssh_rc)." >&2
        echo "A successful run must print a DONE: line after the baseline and .env update." >&2
        echo "Remote output saved at: $remote_log" >&2
        exit 1
    fi
    rm -f "$remote_log"
    echo "Next: refresh Switch Ports in the admin UI and assign roles."
    echo "Do not attach clients to ports with stale/unreviewed configurations."
}

add_switch_to_existing_network() {
    info "Add one HP 5130 to an existing network"
    if [ -n "$CONFIG_NAME" ]; then
        echo "Using saved answers from config: $CONFIG_NAME"
    else
        echo "No --config given. Defaults are the built-in ones, not a previous install."
    fi
    echo "This only configures the new switch over serial."
    echo "Plug its console cable in. Do not connect the inter-switch cable until the end."
    echo

    local default_key="${SAVED_ANSWERS[switch_key_path]:-$REAL_HOME/.ssh/id_ecdsa_hp5130}"
    local default_user="${SAVED_ANSWERS[NEW_USERNAME]:-robert}"
    local default_mgmt="${SAVED_ANSWERS[MANAGEMENT_VLAN]:-99}"
    local default_wired="${SAVED_ANSWERS[WIRED_VLAN]:-250}"
    local default_vlans="${SAVED_ANSWERS[vlan_input]:-11 21 31 41 51}"

    prompt_required ADD_SW_NAME "Sysname for the new switch" "add_switch_name"
    prompt_required ADD_SW_IP "Management IP on the management VLAN (for example 10.7.99.32)" "add_switch_mgmt_ip"
    prompt_secret_required ADD_SW_PASSWORD "Current console/admin password on the new switch" "add_switch_password"
    prompt_default ADD_SW_USER "Existing SSH username to install" "$default_user" "NEW_USERNAME"
    prompt_default ADD_SW_KEY "Path to the existing HP5130 private key" "$default_key" "switch_key_path"
    prompt_default ADD_SW_MGMT_VLAN "Management VLAN" "$default_mgmt" "MANAGEMENT_VLAN"
    prompt_default ADD_SW_WIRED_VLAN "Wired unregistered VLAN" "$default_wired" "WIRED_VLAN"
    prompt_default ADD_SW_USER_VLANS "User VLAN IDs already in use (space separated)" "$default_vlans" "vlan_input"
    # Reuse the site-wide encrypted RADIUS secret. If this is a state from a
    # different machine, request the EXISTING secret explicitly.
    if [ -z "${GENERATED_SECRETS[RADIUS_SECRET]:-${SAVED_ANSWERS[add_switch_radius_secret]:-}}" ]; then
        echo "The original site's RADIUS_SECRET is not present in this encrypted installer state."
        echo "Enter the existing secret from the Pi .env (DO NOT generate a new one)."
        prompt_secret_required ADD_SW_RADIUS_SECRET "Existing site's RADIUS shared secret" "add_switch_radius_secret"
    fi
    # ISP uplink VLANs are site-wide. Once the site config has them, every
    # additional switch uses the same list. Do not store this as an
    # add_switch_* answer: --forget-add-switch would ask again.
    local isp_base="${SAVED_ANSWERS[isp_vlan_base]:-${ISP_VLAN_BASE:-2}}"
    local n_isps="${SAVED_ANSWERS[num_isps]:-}"
    if [ -z "$n_isps" ]; then
        n_isps=0
        while answer_exists "isp_${n_isps}_network_portion"; do
            n_isps=$((n_isps + 1))
        done
    fi
    if [ "$n_isps" -gt 0 ]; then
        ADD_SW_ISP_VLANS=""
        local i
        for ((i=0; i<n_isps; i++)); do
            ADD_SW_ISP_VLANS+="$((isp_base + i)) "
        done
        ADD_SW_ISP_VLANS="${ADD_SW_ISP_VLANS% }"
        echo "ISP uplink VLANs from site config: $ADD_SW_ISP_VLANS"
    else
        prompt_default ADD_SW_ISP_VLANS "ISP uplink VLAN IDs to carry on the trunk (space separated)" "2 3" "add_switch_isp_vlans"
    fi
    prompt_default ADD_SW_MAX_1G "Highest 1Gbps port number on this switch" "48" "add_switch_max_1g"
    prompt_default ADD_SW_POE "Does this new switch support PoE? (yes/no)" "yes" "add_switch_poe"
    # normalise the single answer to yes/no
    case "$(printf '%s' "$ADD_SW_POE" | tr '[:upper:]' '[:lower:]')" in
        y|yes|true|1) ADD_SW_POE=yes ;;
        *) ADD_SW_POE=no ;;
    esac
    save_answer "add_switch_poe" "$ADD_SW_POE"
    prompt_required ADD_SW_ISL "Inter-switch port number on the NEW switch" "add_switch_isl_port"
    prompt_default ADD_SW_EXISTING_ISL "Inter-switch port on the EXISTING switch (for the manual step, e.g. GE1/0/46)" "GE1/0/46" "add_switch_existing_isl"

    [ -f "$ADD_SW_KEY" ] && [ -f "${ADD_SW_KEY}.pub" ] || die "Existing switch key not found at $ADD_SW_KEY (.pub required)."
    [[ "$ADD_SW_IP" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "Management IP must be a dotted quad."
    [[ "$ADD_SW_ISL" =~ ^[0-9]+$ ]] || die "Inter-switch port must be a port number."

    local octet permit isl_iface
    octet="$(last_octet "$ADD_SW_IP")"
    net_base="$(echo "$ADD_SW_IP" | awk -F. '{print $1"."$2}')"
    permit="$ADD_SW_ISP_VLANS $ADD_SW_USER_VLANS $ADD_SW_MGMT_VLAN $ADD_SW_WIRED_VLAN"
    # Extra user-defined VLANs must be permitted on both ends of the trunk.
    # Their SVI addresses are site-specific and require a separate port/VLAN
    # management step; we do not silently invent addresses in other subnets.
    local ext_count="${SAVED_ANSWERS[num_external_vlans]:-0}"
    local ext_index ext_id
    if [[ "$ext_count" =~ ^[0-9]+$ ]]; then
        for ((ext_index=0; ext_index<ext_count; ext_index++)); do
            ext_id="${SAVED_ANSWERS[external_vlan_${ext_index}_id]:-}"
            [ -n "$ext_id" ] || die "External VLAN #$ext_index missing in saved site config"
            permit+=" $ext_id"
        done
    fi
    isl_iface="$(get_interface "$ADD_SW_ISL" "$ADD_SW_MAX_1G")"
    PUBLIC_KEY="$(comware_public_key_body "${ADD_SW_KEY}.pub")" \
        || die "Failed to convert ${ADD_SW_KEY}.pub to HP 5130 format."
    compose_member_switch_config "$ADD_SW_IP" "$isl_iface" "$permit"
    if [ "${SAVED_ANSWERS[num_external_vlans]:-0}" -gt 0 ]; then
        echo "WARNING: site external VLANs were added to the trunk, but their new"
        echo "switch SVI IPs require explicit configuration in the ports/VLAN UI."
    fi

    info "Serial configure $ADD_SW_NAME ($ADD_SW_IP)"
    echo "Connect the USB serial cable to the NEW switch only."
    prompt_ack "add_switch_serial_ready" "Press Enter when the console cable is connected..."

    if ! detect_switch_serial_port; then
        die "Could not find the new switch on a serial port."
    fi
    free_serial_port "$DETECTED_PORT"

    # Always wipe. A reused 5130 keeps old VLANs, SVIs, portal rules and
    # trunks; layering the new config on top leaves that residue. Expect
    # already implements restore factory-default + reboot when given -wipe.
    # -np restores the same console password after the empty factory login.
    echo
    echo "Wiping $ADD_SW_NAME to factory defaults before applying the new config."
    echo "This erases everything on the switch and takes 2–4 minutes for the reboot."
    echo

    # No -ip: expect would address Vlan-interface 1. Management SVI is in the
    # shared member config. SSH user, key and ssh server enable stay in expect.
    local cmd=("$EXPECT_SCRIPT" -wipe -port "$DETECTED_PORT" -cp "$ADD_SW_PASSWORD" -np "$ADD_SW_PASSWORD" -user "$ADD_SW_USER" -pubkey "$PUBLIC_KEY" -name "$ADD_SW_NAME" -vlan-config "$VLAN_CONFIG" -dynamic-config "$DYNAMIC_CONFIG" -debug)
    echo "Calling Expect for $ADD_SW_IP on $DETECTED_PORT (password redacted)."
    "${cmd[@]}"

    cat <<EOF

============================================================================
New switch $ADD_SW_NAME is configured. Do this before plugging the trunk in.
============================================================================

1. On the EXISTING switch, permit the same VLANs on ${ADD_SW_EXISTING_ISL}.
   This is the same stanza build_interswitch_interface() writes on the new switch:

   system-view
   interface ${ADD_SW_EXISTING_ISL}
    description Inter-switch link
    port link-type trunk
    port trunk permit vlan ${permit}
    port trunk pvid vlan 2
    arp detection trust
    dhcp snooping trust
   quit
   quit
   save force

2. Plug ${isl_iface} on ${ADD_SW_NAME} into ${ADD_SW_EXISTING_ISL}.

3. The next integration step can update the Pi .env and apply the ACL/PBR
   baseline, using the currently deployed policy. If that step is deferred,
   do these manually BEFORE putting any clients on the new switch.

   On the Pi, edit the site .env. SWITCH_HOSTS_BYTES is what the portal uses
   (last octet on ${net_base}.${ADD_SW_MGMT_VLAN}.x). Append ${octet}.
   If this switch has more 1G ports than the current SWITCH_GE_MAX, raise it
   (and keep SWITCH_XGE_MAX small — Ten-Gig ports are few).

   SWITCH_HOSTS_BYTES=<existing>,${octet}
   SWITCH_HOSTS=<existing> ${ADD_SW_IP}
   WATCHDOG_SWITCH_HOSTS=<existing> ${ADD_SW_IP}
   SWITCH_GE_MAX=<highest 1G port across all switches>
   SWITCH_XGE_MAX=4

   cd /home/admin/bf-network
   # freeradius must be recreated so entrypoint.sh regenerates clients.conf
   # from the updated SWITCH_HOSTS; otherwise the new switch is "unknown client".
   docker compose up -d kea web freeradius --force-recreate --no-deps

4. If doing manual integration, you MUST also run the ACL/PBR baseline on
   ${ADD_SW_IP} (see the provided README). This is NOT part of the serial phase.
   An unbaselined switch must not be used for clients.

5. In the admin UI, refresh switch ports. ${isl_iface} should show as
   inter_switch. Leave the other ports unknown until you assign roles.

SSH check, from a host that can reach the management VLAN:

  ssh -i ${ADD_SW_KEY} \\
    -o HostKeyAlgorithms=+ssh-rsa \\
    -o PubkeyAcceptedAlgorithms=+ssh-rsa \\
    ${ADD_SW_USER}@${ADD_SW_IP}

EOF
    echo "IMPORTANT: This switch is NOT complete until the ACL/PBR baseline"
    echo "has been applied from the Pi and verified."
    local answer
    read -r -p "After configuring the existing trunk and CONNECTING the switches, run Pi-based integration now? [y/N] " answer
    if is_yes "$answer"; then
        finish_add_switch_on_pi
    else
        echo "Finish later with: sudo ./installer.sh --finish-add-switch${CONFIG_NAME:+ --config $CONFIG_NAME}"
    fi
}

validate_private_base() {
    local local_base="$1"

    if ! [[ "$local_base" =~ ^[0-9]+\.[0-9]+$ ]]; then
        return 1
    fi

    local first_octet second_octet
    IFS='.' read -r first_octet second_octet <<< "$local_base"

    if [ "$first_octet" -eq 10 ] && [ "$second_octet" -ge 0 ] && [ "$second_octet" -le 255 ]; then
        return 0
    fi

    if [ "$first_octet" -eq 172 ] && [ "$second_octet" -ge 16 ] && [ "$second_octet" -le 31 ]; then
        return 0
    fi

    if [ "$first_octet" -eq 192 ] && [ "$second_octet" -eq 168 ]; then
        return 0
    fi

    return 1
}

# =============================================================================
# Pi SSH helpers
# =============================================================================

# Reused IPs (old Pi → this PC) leave a stale host key. accept-new does not
# replace an existing known_hosts line; drop it first.
ssh_drop_stale_host_key() {
    local host="$1"
    local kh
    for kh in \
        "${REAL_HOME:-$HOME}/.ssh/known_hosts" \
        /root/.ssh/known_hosts \
        "${HOME}/.ssh/known_hosts"
    do
        [ -f "$kh" ] || continue
        ssh-keygen -f "$kh" -R "$host" >/dev/null 2>&1 || true
        ssh-keygen -f "$kh" -R "[${host}]:22" >/dev/null 2>&1 || true
    done
}

# Probe (or reuse) SSH to a host with the Pi key. Recycled IPs get a new host key.
ssh_pi_host() {
    local host="$1"
    shift
    ssh_drop_stale_host_key "$host"
    ssh -i "$PI_KEY_PATH" \
        -o BatchMode=yes \
        -o IdentitiesOnly=yes \
        -o ConnectTimeout=8 \
        -o StrictHostKeyChecking=accept-new \
        -o UserKnownHostsFile="${REAL_HOME:-$HOME}/.ssh/known_hosts" \
        "${PI_USER}@${host}" "$@"
}

pi_ssh_raw() {
    ssh -i "$PI_KEY_PATH" \
        -o BatchMode=yes \
        -o IdentitiesOnly=yes \
        -o StrictHostKeyChecking=accept-new \
        -o UserKnownHostsFile="$REAL_HOME/.ssh/known_hosts" \
        "$PI_USER@$PI_WIFI_IP" "$@"
}

pi_ssh() {
    local cmd="$1"
    pi_ssh_raw "bash -lc $(remote_quote "$cmd")"
}

pi_sudo() {
    local cmd="$1"
    pi_ssh_raw "sudo -n bash -lc $(remote_quote "$cmd")"
}

pi_scp_to() {
    local src="$1" dest="$2"
    scp -i "$PI_KEY_PATH" \
        -o StrictHostKeyChecking=accept-new \
        -o UserKnownHostsFile="$REAL_HOME/.ssh/known_hosts" \
        "$src" "$PI_USER@$PI_WIFI_IP:$dest"
}

oracle_vps_ssh_raw() {
    ssh -i "$ORACLE_KEY_PATH" \
        -o BatchMode=yes \
        -o StrictHostKeyChecking=accept-new \
        -o UserKnownHostsFile="$REAL_HOME/.ssh/known_hosts" \
        "${ORACLE_VPS_USER}@${ORACLE_VPS_HOST}" "$@"
}

oracle_vps_sudo() {
    oracle_vps_ssh_raw sudo -n bash -lc "$(remote_quote "$1")"
}

oracle_vps_scp_to() {
    local src="$1"
    local dest="$2"
    scp -i "$ORACLE_KEY_PATH" \
        -o StrictHostKeyChecking=accept-new \
        -o UserKnownHostsFile="$REAL_HOME/.ssh/known_hosts" \
        "$src" "${ORACLE_VPS_USER}@${ORACLE_VPS_HOST}:$dest"
}

# Registry file name of a site on the VPS (see VPS_PORT_REGISTRY_DIR).
vps_registry_name() {
    printf '%s.ports' "$(printf '%s' "${1,,}" | tr -cd 'a-z0-9.-')"
}

oracle_vps_used_ports() {
    oracle_vps_ssh_raw bash -s -- "$VPS_PORT_REGISTRY_DIR" "$(vps_registry_name "${MAIN_DOMAIN:-}")" <<'EOF'
set -uo pipefail
reg_dir="${1:-}"
own="${2:-}"
{
  # Full config (needs root)
  sudo nginx -T 2>/dev/null \
    | sed -n 's/.*proxy_pass[[:space:]]\+https\?:\/\/127\.0\.0\.1:\([0-9][0-9]*\).*/\1/p'

  # Fallback: site files (no need for nginx -T)
  grep -RhoE 'proxy_pass[[:space:]]+https?://127\.0\.0\.1:[0-9]+' \
    /etc/nginx/sites-enabled /etc/nginx/sites-available 2>/dev/null \
    | sed -n 's/.*:\([0-9][0-9]*\).*/\1/p'

  # Listening sockets (sshd reverse tunnels, etc.)
  ss -ltnH 2>/dev/null | awk '
    $4 ~ /(^127\.0\.0\.1:|^\[::1\]:|^0\.0\.0\.0:|^\[::\]:)/ {
      sub(/^.*:/, "", $4)
      print $4
    }'

  # Ports recorded by OTHER sites in the port registry. They stay taken while
  # that site's tunnel is down and nothing is listening on them.
  if [ -n "$reg_dir" ] && [ -d "$reg_dir" ]; then
    for f in "$reg_dir"/*.ports; do
      [ -f "$f" ] || continue
      [ -n "$own" ] && [ "$(basename "$f")" = "$own" ] && continue
      sed -n 's/^\(https\|unifi\|ssh\)=\([0-9][0-9]*\)[[:space:]]*$/\2/p' "$f"
    done
  fi
} | grep -E '^[0-9]+$' | sort -n -u
EOF
}

# Ports recorded in the registry by sites other than this one (MAIN_DOMAIN).
oracle_vps_other_site_ports() {
    oracle_vps_ssh_raw bash -s -- "$VPS_PORT_REGISTRY_DIR" "$(vps_registry_name "${MAIN_DOMAIN:-}")" <<'EOF'
set -uo pipefail
reg_dir="${1:-}"
own="${2:-}"
[ -d "$reg_dir" ] || exit 0
for f in "$reg_dir"/*.ports; do
  [ -f "$f" ] || continue
  [ -n "$own" ] && [ "$(basename "$f")" = "$own" ] && continue
  sed -n 's/^\(https\|unifi\|ssh\)=\([0-9][0-9]*\)[[:space:]]*$/\2/p' "$f"
done | sort -n -u
EOF
}

# Record (create or update) THIS site's own registry file on the VPS with the
# tunnel ports it uses. Never touches another site's file. Not fatal.
oracle_vps_registry_record() {
    [ -n "${MAIN_DOMAIN:-}" ] && [ -n "${ORACLE_VPS_HOST:-}" ] || return 0
    local name content b64 https ssh_port="" unifi=""
    name="$(vps_registry_name "$MAIN_DOMAIN")"
    https="${ORACLE_VPS_HTTPS_PORT:-${SAVED_ANSWERS[oracle_vps_https_port]:-}}"
    if is_yes "${INSTALL_SSH_TUNNEL:-${SAVED_ANSWERS[install_ssh_tunnel]:-n}}"; then
        ssh_port="${ORACLE_VPS_SSH_TUNNEL_PORT:-${SAVED_ANSWERS[oracle_vps_ssh_tunnel_port]:-}}"
    fi
    if is_yes "${INSTALL_UNIFI_CONTROLLER:-${SAVED_ANSWERS[install_unifi_controller]:-n}}"; then
        unifi="${ORACLE_VPS_UNIFI_HTTPS_PORT:-${SAVED_ANSWERS[oracle_vps_unifi_https_port]:-}}"
    fi
    content="$(
        printf '# bf-network VPS tunnel-port registry: one file per site, written by installer.sh.\n'
        printf '# Other sites never take these ports. Do not reuse them while this site exists.\n'
        printf 'domain=%s\nsite=%s\n' "$MAIN_DOMAIN" "${CENTRAL_SITE_ID:-${SAVED_ANSWERS[central_site_id]:-}}"
        [ -z "$https" ] || printf 'https=%s\n' "$https"
        [ -z "$ssh_port" ] || printf 'ssh=%s\n' "$ssh_port"
        [ -z "$unifi" ] || printf 'unifi=%s\n' "$unifi"
        printf 'status=installed\nupdated_utc=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    )"
    b64="$(printf '%s\n' "$content" | base64 -w0)"
    if oracle_vps_sudo "set -euo pipefail
d=$(shell_quote "$VPS_PORT_REGISTRY_DIR")
mkdir -p \"\$d\"; chmod 755 \"\$d\"
tmp=\"\$(mktemp \"\$d/.new.XXXXXX\")\"
printf '%s' $(shell_quote "$b64") | base64 -d > \"\$tmp\"
chmod 644 \"\$tmp\"
mv -f \"\$tmp\" \"\$d\"/$(shell_quote "$name")" >/dev/null 2>&1; then
        echo "Recorded this site's VPS tunnel ports in ${VPS_PORT_REGISTRY_DIR}/${name}."
    else
        echo "NOTE: could not record this site's ports in the VPS port registry (not fatal)."
    fi
    return 0
}

# Choose /home/$PI_USER/.ssh/<name> that does not already exist.
# Sets: ORACLE_KEY_DEST_NAME  (e.g. oracle_rsa or oracle_rsa_v02)
#       ORACLE_VPS_SSH_KEY_PATH  (/keys/<name>)
pick_oracle_key_dest_on_pi() {
    local base="oracle_rsa"
    local name="$base"
    local n=2

    while pi_ssh "test -e \$HOME/.ssh/$(remote_quote "$name")"; do
        printf -v name '%s_v%02d' "$base" "$n"
        n=$((n + 1))
        [ "$n" -le 99 ] || die "Too many existing Oracle keys on the target host."
    done

    ORACLE_KEY_DEST_NAME="$name"
    ORACLE_VPS_SSH_KEY_PATH="/keys/${name}"
    save_answer "oracle_key_dest_name" "$ORACLE_KEY_DEST_NAME"
}

install_oracle_key_on_pi() {
    local dest_name="${1:?}"
    local dest="/home/${PI_USER}/.ssh/${dest_name}"

    [ -f "$ORACLE_KEY_PATH" ] || die "Oracle private key missing: $ORACLE_KEY_PATH"

    pi_sudo "mkdir -p /home/${PI_USER}/.ssh && chmod 700 /home/${PI_USER}/.ssh && chown ${PI_USER}:${PI_USER} /home/${PI_USER}/.ssh"

    pi_scp_to "$ORACLE_KEY_PATH" "/tmp/${dest_name}"
    pi_sudo "mv /tmp/${dest_name} ${dest} && chmod 600 ${dest} && chown ${PI_USER}:${PI_USER} ${dest}"

    # Always install a public key that matches this private key
    local pub_tmp
    pub_tmp="$(mktemp)"
    if [ -f "${ORACLE_KEY_PATH}.pub" ]; then
        cp "${ORACLE_KEY_PATH}.pub" "$pub_tmp"
    else
        ssh-keygen -y -f "$ORACLE_KEY_PATH" > "$pub_tmp"
    fi
    pi_scp_to "$pub_tmp" "/tmp/${dest_name}.pub"
    rm -f "$pub_tmp"
    pi_sudo "mv /tmp/${dest_name}.pub ${dest}.pub && chmod 644 ${dest}.pub && chown ${PI_USER}:${PI_USER} ${dest}.pub"

    echo "Installed target host key: ${dest}"
    echo "ORACLE_VPS_SSH_KEY_PATH=${ORACLE_VPS_SSH_KEY_PATH}"
    echo
    echo "============================================================"
    echo "  Install this public key on the Oracle VPS"
    echo "============================================================"
    echo
    echo "On the VPS (as ${ORACLE_VPS_USER}), run:"
    echo
    echo "  mkdir -p ~/.ssh && chmod 700 ~/.ssh"
    echo "  echo '$(cat "${dest}.pub" 2>/dev/null || cat "${ORACLE_KEY_PATH}.pub")' >> ~/.ssh/authorized_keys"
    echo "  chmod 600 ~/.ssh/authorized_keys"
    echo
    echo "============================================================"
}

oracle_update_oracle_vps_nginx() {
    local domain="$1"
    local mode="$2"    # bootstrap | https
    local port="$3"
    local cert_primary="${4:-$domain}"   # files under /etc/letsencrypt/live/<this>/

    oracle_vps_ssh_raw python3 - "$domain" "$mode" "$port" "$cert_primary" <<'PY'
import pathlib, re, sys

domain = sys.argv[1]
mode = sys.argv[2]
port = sys.argv[3]
cert_primary = sys.argv[4]

site_file = pathlib.Path("/etc/nginx/sites-available/bf-network")
out = pathlib.Path("/tmp/bf-network-updated.conf")
text = site_file.read_text() if site_file.exists() else ""

def shared_block(domains):
    return (
        "# BEGIN bf-network installer shared-http-redirect\n"
        "server {\n"
        "    listen 80;\n"
        f"    server_name {' '.join(domains)};\n"
        "    return 301 https://$host$request_uri;\n"
        "}\n"
        "# END bf-network installer shared-http-redirect\n"
    )

def bootstrap_block(domain):
    return (
        f"# BEGIN bf-network installer {domain}\n"
        "server {\n"
        "    listen 80;\n"
        f"    server_name {domain};\n"
        "\n"
        "    location /.well-known/acme-challenge/ {\n"
        "        root /var/www/html;\n"
        "    }\n"
        "\n"
        "    location / {\n"
        "        return 200 'bf-network certificate bootstrap in progress\\n';\n"
        "        add_header Content-Type text/plain;\n"
        "    }\n"
        "}\n"
        f"# END bf-network installer {domain}\n"
    )

def https_block(domain, port, cert_primary):
    return (
        f"# BEGIN bf-network installer {domain}\n"
        "server {\n"
        "    listen 443 ssl;\n"
        f"    server_name {domain};\n"
        f"    ssl_certificate     /etc/letsencrypt/live/{cert_primary}/fullchain.pem;\n"
        f"    ssl_certificate_key /etc/letsencrypt/live/{cert_primary}/privkey.pem;\n"
        "\n"
        "    location / {\n"
        f"        proxy_pass https://127.0.0.1:{port};\n"
        "        proxy_ssl_verify off;\n"
        "        proxy_ssl_server_name on;\n"
        "        proxy_ssl_name $host;\n"
        "        proxy_http_version 1.1;\n"
        "        proxy_set_header Host $host;\n"
        "        proxy_set_header X-Real-IP $remote_addr;\n"
        "        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n"
        "        proxy_set_header X-Forwarded-Proto $scheme;\n"
        "        proxy_set_header Upgrade $http_upgrade;\n"
        "        proxy_set_header Connection \"upgrade\";\n"
        "        proxy_read_timeout 86400;\n"
        "        proxy_buffering off;\n"
        "    }\n"
        "}\n"
        f"# END bf-network installer {domain}\n"
    )

shared_pat = re.compile(
    r'(?ms)^# BEGIN bf-network installer shared-http-redirect\n.*?^# END bf-network installer shared-http-redirect\n?'
)
domain_pat = re.compile(
    r'(?ms)^# BEGIN bf-network installer ' + re.escape(domain) + r'\n.*?^# END bf-network installer ' + re.escape(domain) + r'\n?'
)

# Remove only this domain’s managed block.
text = domain_pat.sub("", text).strip()

if mode == "bootstrap":
    # First run: add a temporary bootstrap block for certbot, but do not touch
    # the shared redirect block yet.
    text = (text + "\n\n" if text else "") + bootstrap_block(domain)
else:
    # Update or create the shared redirect block to include all domains.
    m = shared_pat.search(text)
    if m:
        block = m.group(0)
        sn = re.search(r"server_name\s+([^;]+);", block)
        domains = sn.group(1).split() if sn else []
        if domain not in domains:
            domains.append(domain)
        text = shared_pat.sub(shared_block(domains), text).strip()
    else:
        text = (text + "\n\n" if text else "") + shared_block([domain])

    # Add the HTTPS reverse-proxy block for this domain.
    text = (text + "\n\n" if text else "") + https_block(domain, port, cert_primary)

out.write_text(text.rstrip() + "\n")
PY

    oracle_vps_sudo "
        install -m 644 /tmp/bf-network-updated.conf /etc/nginx/sites-available/bf-network &&
        ln -sf /etc/nginx/sites-available/bf-network /etc/nginx/sites-enabled/bf-network &&
        nginx -t &&
        systemctl reload nginx &&
        rm -f /tmp/bf-network-updated.conf
    "    
}


configure_oracle_vps() {
    info "Configuring Oracle VPS"

    oracle_vps_ssh_raw "echo Oracle VPS SSH OK" >/dev/null
    oracle_vps_sudo "true" >/dev/null 2>&1 || die "Oracle VPS sudo must work without a password."

    local q_domain used_ports cert_exists
    q_domain="$(shell_quote "$MAIN_DOMAIN")"
    used_ports="$(oracle_vps_used_ports || true)"

    if printf '%s\n' "$used_ports" | grep -qx "$ORACLE_VPS_HTTPS_PORT"; then
        echo
        echo "Port ${ORACLE_VPS_HTTPS_PORT} is already in use on the Oracle VPS."
        echo "Ports currently unavailable:"
        printf '%s\n' "$used_ports"
        echo

        invalidate_answer "oracle_vps_https_port"
        while true; do
            read -r -p "Choose a different local HTTPS tunnel port on VPS [9443]: " ORACLE_VPS_HTTPS_PORT
            ORACLE_VPS_HTTPS_PORT="${ORACLE_VPS_HTTPS_PORT:-9443}"

            if ! [[ "$ORACLE_VPS_HTTPS_PORT" =~ ^[0-9]+$ ]]; then
                echo "Please enter a valid numeric port."
                continue
            fi

            if printf '%s\n' "$used_ports" | grep -qx "$ORACLE_VPS_HTTPS_PORT"; then
                echo "That port is still unavailable."
                continue
            fi

            save_answer "oracle_vps_https_port" "$ORACLE_VPS_HTTPS_PORT"
            break
        done
    fi

    oracle_vps_sudo "export DEBIAN_FRONTEND=noninteractive; apt-get update -qq"
    oracle_vps_sudo "export DEBIAN_FRONTEND=noninteractive; apt-get install -y nginx certbot python3-certbot-nginx iptables-persistent"

    cert_exists=0
    if oracle_vps_sudo "test -s /etc/letsencrypt/live/$q_domain/fullchain.pem"; then
        cert_exists=1
    fi

    tmp_config="$(mktemp)"
    if [ "$cert_exists" -eq 0 ]; then
        oracle_update_oracle_vps_nginx "$MAIN_DOMAIN" "bootstrap" "$ORACLE_VPS_HTTPS_PORT" "$MAIN_DOMAIN"
        oracle_vps_sudo "certbot certonly --nginx -d $(shell_quote "$MAIN_DOMAIN") --non-interactive --agree-tos -m $(shell_quote "$ADMIN_EMAIL") --keep-until-expiring"
    fi

    oracle_update_oracle_vps_nginx "$MAIN_DOMAIN" "https" "$ORACLE_VPS_HTTPS_PORT" "$MAIN_DOMAIN"

    oracle_vps_sudo "
        iptables -C INPUT -i lo -j ACCEPT >/dev/null 2>&1 || iptables -I INPUT 1 -i lo -j ACCEPT
        netfilter-persistent save >/dev/null 2>&1 || true
    "

}


free_serial_port() {
    local port="$1"
    local pids raw_fuser raw_lsof p

    echo "DEBUG free_serial_port: port='$port'"

    if [ -z "$port" ]; then
        echo "DEBUG free_serial_port: empty port — nothing to do"
        return 0
    fi
    if [ ! -e "$port" ]; then
        echo "DEBUG free_serial_port: $port does not exist"
        return 0
    fi

    echo "DEBUG free_serial_port: ls -l $(ls -l "$port" 2>&1)"

    raw_fuser="$(fuser -v "$port" 2>&1 || true)"
    echo "DEBUG free_serial_port: fuser -v raw:"
    echo "$raw_fuser" | sed 's/^/  | /'

    raw_lsof="$(lsof "$port" 2>&1 || true)"
    echo "DEBUG free_serial_port: lsof raw:"
    echo "$raw_lsof" | sed 's/^/  | /'

    pids="$(fuser "$port" 2>/dev/null | tr -s '[:space:]' '\n' | grep -E '^[0-9]+$' | sort -u || true)"
    if [ -z "$pids" ]; then
        pids="$(lsof -t "$port" 2>/dev/null | sort -u || true)"
    fi

    echo "DEBUG free_serial_port: parsed PIDs: [${pids:-none}]"

    if [ -z "$pids" ]; then
        echo "Serial port $port is free."
        return 0
    fi

    for p in $pids; do
        echo "DEBUG free_serial_port: PID $p -> $(ps -o pid=,user=,args= -p "$p" 2>/dev/null || echo '(gone)')"
    done

    echo "Serial port $port is in use by PID(s): $pids — sending SIGTERM..."
    # shellcheck disable=SC2086
    kill $pids 2>/dev/null || true
    sleep 1

    pids="$(fuser "$port" 2>/dev/null | tr -s '[:space:]' '\n' | grep -E '^[0-9]+$' | sort -u || true)"
    if [ -z "$pids" ]; then
        pids="$(lsof -t "$port" 2>/dev/null | sort -u || true)"
    fi
    echo "DEBUG free_serial_port: PIDs after SIGTERM: [${pids:-none}]"

    if [ -n "$pids" ]; then
        echo "Still busy; sending SIGKILL to: $pids"
        # shellcheck disable=SC2086
        kill -9 $pids 2>/dev/null || true
        sleep 0.5
    fi

    pids="$(fuser "$port" 2>/dev/null | tr -s '[:space:]' '\n' | grep -E '^[0-9]+$' | sort -u || true)"
    if [ -z "$pids" ]; then
        pids="$(lsof -t "$port" 2>/dev/null | sort -u || true)"
    fi
    echo "DEBUG free_serial_port: PIDs after SIGKILL: [${pids:-none}]"

    if [ -n "$pids" ]; then
        for p in $pids; do
            echo "DEBUG free_serial_port: STILL HELD by PID $p -> $(ps -o pid=,user=,args= -p "$p" 2>/dev/null || echo '(gone)')"
        done
        die "Could not free serial port $port (still in use)."
    fi

    echo "Serial port $port is now free."
}

# default_port, answer_key, prompt_text
pick_free_vps_tunnel_port() {
    local default_port="$1"
    local answer_key="$2"
    local prompt_text="$3"
    local used_ports candidate

    used_ports="$(oracle_vps_used_ports || true)"
    echo "VPS ports already in use (nginx proxy_pass + listeners):"
    if [ -n "$used_ports" ]; then
        printf '%s\n' "$used_ports" | sed 's/^/  /'
    else
        echo "  (none detected)"
    fi

    local reuse_busy="${4:-}"

    if answer_exists "$answer_key"; then
        candidate="${SAVED_ANSWERS[$answer_key]}"
        if [[ "$candidate" =~ ^[0-9]+$ ]]; then
            if ! printf '%s\n' "$used_ports" | grep -qx "$candidate"; then
                REPLY_PORT="$candidate"
                echo "Using saved free tunnel port: $candidate ($answer_key)"
                return 0
            fi
            # The admin SSH reverse tunnel *is* supposed to listen on this
            # port. Treat "already in use" as the existing tunnel, not a clash,
            # unless the VPS port registry says another site owns it.
            if [ "$reuse_busy" = "reuse" ] && \
               ! { oracle_vps_other_site_ports || true; } | grep -qx "$candidate"; then
                REPLY_PORT="$candidate"
                echo "Keeping saved tunnel port $candidate ($answer_key); it is already listening (existing reverse tunnel)."
                return 0
            fi
        fi
        echo "Saved port $candidate is no longer free; choosing again."
        invalidate_answer "$answer_key"
    fi

    while true; do
        read -r -p "${prompt_text} [${default_port}]: " candidate
        candidate="${candidate:-$default_port}"
        if ! [[ "$candidate" =~ ^[0-9]+$ ]] || [ "$candidate" -lt 1024 ] || [ "$candidate" -gt 65535 ]; then
            echo "Enter a TCP port number between 1024 and 65535."
            continue
        fi
        if printf '%s\n' "$used_ports" | grep -qx "$candidate"; then
            echo "Port $candidate is already in use on the VPS."
            continue
        fi
        save_answer "$answer_key" "$candidate"
        REPLY_PORT="$candidate"
        return 0
    done
}

# =============================================================================
# Admin SSH reverse tunnel (Pi sshd via Oracle VPS localhost)
# =============================================================================

configure_oracle_vps_admin_sshd() {
    info "Oracle VPS sshd settings for reverse tunnels"

    if ! is_yes "${INSTALL_SSH_TUNNEL:-n}"; then
        echo "Skipping VPS sshd changes (admin SSH tunnel not requested)."
        return 0
    fi

    if step_done "oracle_vps_admin_sshd"; then
        echo "Skipping completed step: Oracle VPS sshd admin-tunnel settings"
        return 0
    fi

    oracle_vps_ssh_raw "echo Oracle VPS SSH OK" >/dev/null
    oracle_vps_sudo "true" >/dev/null 2>&1 || \
        die "Oracle VPS sudo must work without a password."

    # Comment any existing copies of these directives so a later line in
    # sshd_config cannot override the drop-in. Then write a dedicated file.
    oracle_vps_sudo '
        set -euo pipefail
        export DEBIAN_FRONTEND=noninteractive
        apt-get update -qq
        apt-get install -y openssh-server

        mkdir -p /etc/ssh/sshd_config.d
        if ! grep -qE "^[Ii]nclude[[:space:]]+/etc/ssh/sshd_config.d/\*.conf" /etc/ssh/sshd_config; then
            sed -i "1i Include /etc/ssh/sshd_config.d/*.conf" /etc/ssh/sshd_config
        fi

        for f in /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf; do
            [ -f "$f" ] || continue
            [ "$(basename "$f")" = "99-bf-network-tunnels.conf" ] && continue
            sed -i -E "s/^[[:space:]]*(AllowTcpForwarding|GatewayPorts|ClientAliveInterval|ClientAliveCountMax)[[:space:]].*/# &/" "$f"
        done

        cat > /etc/ssh/sshd_config.d/99-bf-network-tunnels.conf <<EOF
# Written by bf-network installer. Reverse tunnels bind to loopback only.
# Nginx on this VPS still reaches 127.0.0.1:9443 / 9446. Normal SSH on :22
# is unchanged.
AllowTcpForwarding yes
GatewayPorts no
ClientAliveInterval 30
ClientAliveCountMax 3
EOF
        chmod 644 /etc/ssh/sshd_config.d/99-bf-network-tunnels.conf
        sshd -t
        if systemctl reload ssh 2>/dev/null; then
            true
        elif systemctl reload sshd 2>/dev/null; then
            true
        else
            service ssh reload
        fi
    '

    echo "VPS sshd: AllowTcpForwarding yes, GatewayPorts no (reverse forwards on 127.0.0.1 only)."
    echo "Existing portal/UniFi nginx proxies to localhost are unaffected. SSH to the VPS on port 22 is unaffected."
    complete_step "oracle_vps_admin_sshd"
}

install_pi_ssh_reverse_tunnel() {
    info "Pi admin SSH reverse tunnel"

    INSTALL_SSH_TUNNEL="${INSTALL_SSH_TUNNEL:-${SAVED_ANSWERS[install_ssh_tunnel]:-n}}"
    ORACLE_VPS_SSH_TUNNEL_PORT="${ORACLE_VPS_SSH_TUNNEL_PORT:-${SAVED_ANSWERS[oracle_vps_ssh_tunnel_port]:-22022}}"
    ORACLE_KEY_DEST_NAME="${ORACLE_KEY_DEST_NAME:-${SAVED_ANSWERS[oracle_key_dest_name]:-oracle_rsa}}"

    if ! is_yes "$INSTALL_SSH_TUNNEL"; then
        echo "Skipping admin SSH reverse tunnel."
        return 0
    fi

    if step_done "pi_ssh_reverse_tunnel"; then
        echo "Skipping completed step: Pi SSH reverse tunnel"
        print_ssh_tunnel_usage
        return 0
    fi

    [ -n "${ORACLE_VPS_HOST:-}" ] || die "ORACLE_VPS_HOST is not set."
    [ -n "${ORACLE_VPS_USER:-}" ] || die "ORACLE_VPS_USER is not set."
    [ -n "${PI_USER:-}" ] || die "PI_USER is not set."

    local key_path="/home/${PI_USER}/.ssh/${ORACLE_KEY_DEST_NAME}"
    pi_ssh "test -f $(remote_quote "$key_path")" || \
        die "Oracle VPS private key missing on the Pi: $key_path
Re-run after --forget-step pi_oracle_key so the installer copies the key."

    echo "Installing autossh and systemd unit on the Pi..."
    echo "  VPS:        ${ORACLE_VPS_USER}@${ORACLE_VPS_HOST}"
    echo "  VPS listen: 127.0.0.1:${ORACLE_VPS_SSH_TUNNEL_PORT}"
    echo "  Pi dest:    127.0.0.1:22"
    echo "  Key:        $key_path"

    pi_sudo "export DEBIAN_FRONTEND=noninteractive; apt-get update -qq; apt-get install -y autossh openssh-client"

    local unit_tmp
    unit_tmp="$(mktemp)"
    cat > "$unit_tmp" <<EOF
[Unit]
Description=bf-network admin SSH reverse tunnel to Oracle VPS
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=${PI_USER}
Environment=AUTOSSH_GATETIME=0
Environment=AUTOSSH_PORT=0
ExecStart=/usr/bin/autossh -M 0 -N \\
  -o ServerAliveInterval=30 \\
  -o ServerAliveCountMax=3 \\
  -o ExitOnForwardFailure=yes \\
  -o StrictHostKeyChecking=accept-new \\
  -o UserKnownHostsFile=/home/${PI_USER}/.ssh/known_hosts \\
  -i ${key_path} \\
  -R 127.0.0.1:${ORACLE_VPS_SSH_TUNNEL_PORT}:127.0.0.1:22 \\
  ${ORACLE_VPS_USER}@${ORACLE_VPS_HOST}
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
EOF

    pi_scp_to "$unit_tmp" "/tmp/pi-ssh-via-vps.service"
    rm -f "$unit_tmp"
    pi_sudo "mv /tmp/pi-ssh-via-vps.service /etc/systemd/system/pi-ssh-via-vps.service && chmod 644 /etc/systemd/system/pi-ssh-via-vps.service && systemctl daemon-reload && systemctl enable --now pi-ssh-via-vps.service"

    echo "Waiting for the reverse forward to appear on the VPS..."
    local i ready=0
    for i in $(seq 1 15); do
        if oracle_vps_ssh_raw "ss -ltn | grep -qE '127\\.0\\.0\\.1:${ORACLE_VPS_SSH_TUNNEL_PORT}[[:space:]]'"; then
            ready=1
            break
        fi
        sleep 2
    done

    if [ "$ready" -eq 1 ]; then
        echo "VPS is listening on 127.0.0.1:${ORACLE_VPS_SSH_TUNNEL_PORT}."
    else
        echo "WARNING: 127.0.0.1:${ORACLE_VPS_SSH_TUNNEL_PORT} is not listening yet."
        echo "On the Pi check: sudo systemctl status pi-ssh-via-vps.service"
        echo "                 journalctl -u pi-ssh-via-vps.service -e"
    fi

    complete_step "pi_ssh_reverse_tunnel"
    print_ssh_tunnel_usage
}

print_ssh_tunnel_usage() {
    local port="${ORACLE_VPS_SSH_TUNNEL_PORT:-${SAVED_ANSWERS[oracle_vps_ssh_tunnel_port]:-22022}}"
    local platform="${SSH_CLIENT_PLATFORM:-${SAVED_ANSWERS[ssh_client_platform]:-all}}"
    local win_user="${WINDOWS_SSH_USER:-${SAVED_ANSWERS[windows_ssh_user]:-YourWindowsUser}}"
    local mac_user="${MAC_SSH_USER:-${SAVED_ANSWERS[mac_ssh_user]:-YourMacUser}}"
    local want_putty="${WANT_PUTTY_INSTRUCTIONS:-${SAVED_ANSWERS[want_putty_instructions]:-y}}"
    local site_id="${SSH_TUNNEL_SITE_ID:-${SAVED_ANSWERS[ssh_tunnel_site_id]:-site}}"
    local pi_host="${site_id}_pi"
    local win_ssh="C:/Users/${win_user}/.ssh"
    local win_ssh_ps="C:\\Users\\${win_user}\\.ssh"
    local mac_ssh="/Users/${mac_user}/.ssh"
    local installer_ip
    installer_ip="$(hostname -I 2>/dev/null | awk '{print $1}')"
    installer_ip="${installer_ip:-INSTALLER_IP}"

    [ -n "${ORACLE_VPS_HOST:-}" ] || return 0
    is_yes "${INSTALL_SSH_TUNNEL:-${SAVED_ANSWERS[install_ssh_tunnel]:-n}}" || return 0

    platform="${platform,,}"

    cat <<EOF

============================================================================
Admin SSH to the Pi via the VPS
============================================================================
The Pi is not on the public internet. You SSH to the VPS, then to
127.0.0.1:${port}, which the Pi has reverse-forwarded to its own port 22.

Do not open TCP ${port} on the VPS firewall. Only VPS port 22 needs to
be reachable from your laptop.

Client SSH Host alias for this site Pi:  ${pi_host}
(oracle-vps stays shared across sites. These snippets append; they do not
replace an existing ~/.ssh/config.)

Two private keys are required (never the .pub files):

  VPS hop:  ${ORACLE_KEY_PATH}
  Pi hop:   ${PI_KEY_PATH}

This installer machine (copy the keys from here):
  host: ${installer_ip}
  user: ${REAL_USER:-$(whoami)}

Redo tunnel:  sudo ./installer.sh --forget-step pi_ssh_reverse_tunnel
Redo sshd:    sudo ./installer.sh --forget-step oracle_vps_admin_sshd

----------------------------------------------------------------------------
Stale host key for 127.0.0.1:${port}
----------------------------------------------------------------------------
Every site tunnel looks like [127.0.0.1]:${port} to your laptop. If you
replace the Pi/PC, or reuse the port, SSH will say:

  WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!
  Host key for [127.0.0.1]:${port} has changed
  Offending ED25519 key in .../known_hosts

That is expected. Remove the old line, then connect again.

Linux / macOS / installer machine:
  ssh-keygen -R "[127.0.0.1]:${port}"

Windows PowerShell:
  ssh-keygen -R "[127.0.0.1]:${port}"

PuTTY: if it warns that the host key changed, click Yes after a rebuild
of this site. To clear stored keys: load the ${pi_host} session and
accept the new key, or remove
  HKEY_CURRENT_USER\\Software\\SimonTatham\\PuTTY\\SshHostKeys
entries for 127.0.0.1:${port}.

Do this once after replacing the Pi/PC, then:
  ssh-keygen -R "[127.0.0.1]:${port}"
  ssh ${pi_host}
EOF

    cat <<EOF

----------------------------------------------------------------------------
From this installer machine (Linux / Pi)
----------------------------------------------------------------------------
ssh -i ${PI_KEY_PATH} \\
    -o IdentitiesOnly=yes \\
    -o ProxyJump=${ORACLE_VPS_USER}@${ORACLE_VPS_HOST} \\
    -p ${port} \\
    ${PI_USER}@127.0.0.1

~/.ssh/config on this machine:

Host oracle-vps
    HostName ${ORACLE_VPS_HOST}
    User ${ORACLE_VPS_USER}
    IdentityFile ${ORACLE_KEY_PATH}
    IdentitiesOnly yes

Host ${pi_host}
    HostName 127.0.0.1
    Port ${port}
    User ${PI_USER}
    IdentityFile ${PI_KEY_PATH}
    IdentitiesOnly yes
    ProxyJump oracle-vps

Then:  ssh ${pi_host}
EOF

    if [[ "$platform" == "linux" || "$platform" == "all" ]]; then
        cat <<EOF

----------------------------------------------------------------------------
Another Linux laptop
----------------------------------------------------------------------------
# Copy the two private keys from the installer machine, then:
mkdir -p ~/.ssh
chmod 700 ~/.ssh
scp ${REAL_USER:-user}@${installer_ip}:${ORACLE_KEY_PATH} ~/.ssh/oracle_vps
scp ${REAL_USER:-user}@${installer_ip}:${PI_KEY_PATH} ~/.ssh/${pi_host}
chmod 600 ~/.ssh/oracle_vps ~/.ssh/${pi_host}

# Appends. Does not replace other Host entries.
cat >> ~/.ssh/config <<'LINUXCFG'
Host oracle-vps
    HostName ${ORACLE_VPS_HOST}
    User ${ORACLE_VPS_USER}
    IdentityFile ~/.ssh/oracle_vps
    IdentitiesOnly yes

Host ${pi_host}
    HostName 127.0.0.1
    Port ${port}
    User ${PI_USER}
    IdentityFile ~/.ssh/${pi_host}
    IdentitiesOnly yes
    ProxyJump oracle-vps
LINUXCFG

chmod 600 ~/.ssh/config
ssh ${pi_host}
EOF
    fi

    if [[ "$platform" == "mac" || "$platform" == "all" ]]; then
        cat <<EOF

----------------------------------------------------------------------------
macOS (user ${mac_user})
----------------------------------------------------------------------------
# In Terminal on the Mac, copy the keys from the installer machine:
mkdir -p ${mac_ssh}
chmod 700 ${mac_ssh}
scp ${REAL_USER:-user}@${installer_ip}:${ORACLE_KEY_PATH} ${mac_ssh}/oracle_vps
scp ${REAL_USER:-user}@${installer_ip}:${PI_KEY_PATH} ${mac_ssh}/${pi_host}
chmod 600 ${mac_ssh}/oracle_vps ${mac_ssh}/${pi_host}

# Appends. Does not replace other Host entries.
cat >> ${mac_ssh}/config <<'MACCFG'
Host oracle-vps
    HostName ${ORACLE_VPS_HOST}
    User ${ORACLE_VPS_USER}
    IdentityFile ${mac_ssh}/oracle_vps
    IdentitiesOnly yes

Host ${pi_host}
    HostName 127.0.0.1
    Port ${port}
    User ${PI_USER}
    IdentityFile ${mac_ssh}/${pi_host}
    IdentitiesOnly yes
    ProxyJump oracle-vps
MACCFG
chmod 600 ${mac_ssh}/config
ssh ${pi_host}
EOF
    fi

    if [[ "$platform" == "windows" || "$platform" == "all" ]]; then
        cat <<EOF

----------------------------------------------------------------------------
Windows OpenSSH (PowerShell) — user ${win_user}
----------------------------------------------------------------------------
Use Windows OpenSSH (built into Windows 10/11). Do not open the key files
in Notepad — it can save them as UTF-16 and ssh-keygen will say
"is not a key file".

1) Copy the two private keys onto this PC (from PowerShell).
   Binary scp is safest. An existing oracle_vps is often read-only after
   icacls, so scp then says: open local "...oracle_vps": Permission denied.

   VPS key (shared as oracle_vps):

   If C:\\Users\\${win_user}\\.ssh\\oracle_vps is NOT present:
scp ${REAL_USER:-user}@${installer_ip}:${ORACLE_KEY_PATH} ${win_ssh_ps}\\oracle_vps

   If it IS present and you want to replace it, paste this first:
\$dst = "\$env:USERPROFILE\\.ssh\\oracle_vps"
if (Test-Path \$dst) {
    attrib -R \$dst
    icacls \$dst /grant "\${env:USERNAME}:(F)"
    Remove-Item -LiteralPath \$dst -Force
}
scp ${REAL_USER:-user}@${installer_ip}:${ORACLE_KEY_PATH} \$dst

   If it is present and you want to keep it, skip the VPS scp.

   Pi key for this site (${pi_host}):

   If C:\\Users\\${win_user}\\.ssh\\${pi_host} is NOT present:
scp ${REAL_USER:-user}@${installer_ip}:${PI_KEY_PATH} ${win_ssh_ps}\\${pi_host}

   If it IS present and you want to replace it:
\$dst = "\$env:USERPROFILE\\.ssh\\${pi_host}"
if (Test-Path \$dst) {
    attrib -R \$dst
    icacls \$dst /grant "\${env:USERNAME}:(F)"
    Remove-Item -LiteralPath \$dst -Force
}
scp ${REAL_USER:-user}@${installer_ip}:${PI_KEY_PATH} \$dst

   If it is present and you want to keep it, skip the Pi scp.

2) Paste this whole block into PowerShell. It creates .ssh, APPENDS the
   ${pi_host} block if it is not already present (other Host entries are
   left alone), and fixes key ACLs.

\$sshDir = "${win_ssh_ps}"
New-Item -ItemType Directory -Force -Path \$sshDir | Out-Null
\$cfgPath = "\$sshDir\\config"
\$vpsBlock = @"

Host oracle-vps
    HostName ${ORACLE_VPS_HOST}
    User ${ORACLE_VPS_USER}
    IdentityFile ${win_ssh}/oracle_vps
    IdentitiesOnly yes
"@
\$piBlock = @"

Host ${pi_host}
    HostName 127.0.0.1
    Port ${port}
    User ${PI_USER}
    IdentityFile ${win_ssh}/${pi_host}
    IdentitiesOnly yes
    ProxyJump oracle-vps
"@
if (Test-Path \$cfgPath) {
    \$existing = Get-Content \$cfgPath -Raw
} else {
    \$existing = ""
}
if (\$existing -notmatch "(?m)^Host oracle-vps(\s|$)") {
    Add-Content -Path \$cfgPath -Value \$vpsBlock -Encoding ascii
    Write-Host "Appended Host oracle-vps to \$cfgPath"
}
\$existing = ""
if (Test-Path \$cfgPath) { \$existing = Get-Content \$cfgPath -Raw }
if (\$existing -notmatch "(?m)^Host ${pi_host}(\s|$)") {
    Add-Content -Path \$cfgPath -Value \$piBlock -Encoding ascii
    Write-Host "Appended Host ${pi_host} to \$cfgPath"
} else {
    Write-Host "Host ${pi_host} already present in \$cfgPath — left unchanged"
}
icacls "\$sshDir\\oracle_vps" /inheritance:r | Out-Null
icacls "\$sshDir\\oracle_vps" /grant "\${env:USERNAME}:(R)" | Out-Null
icacls "\$sshDir\\${pi_host}" /inheritance:r | Out-Null
icacls "\$sshDir\\${pi_host}" /grant "\${env:USERNAME}:(R)" | Out-Null
ssh-keygen -l -f "\$sshDir\\oracle_vps"
ssh-keygen -l -f "\$sshDir\\${pi_host}"

3) If ssh-keygen says "is not a key file", the key was saved as UTF-16.
   Convert it, then retry ssh-keygen:

\$src = "${win_ssh_ps}\\oracle_vps"
\$text = Get-Content \$src -Raw
\$text = \$text -replace [char]13, ''
\$utf8 = New-Object System.Text.UTF8Encoding \$false
[System.IO.File]::WriteAllText(\$src, \$text.Trim() + [char]10, \$utf8)

   Repeat for ${pi_host} if needed.

4) If ssh ${pi_host} says REMOTE HOST IDENTIFICATION HAS CHANGED
   (common after replacing the Pi/PC; the tunnel is always 127.0.0.1:${port}):

ssh-keygen -R "[127.0.0.1]:${port}"

5) Test the VPS hop first, then the Pi:

ssh oracle-vps
ssh ${pi_host}

Each key must start with -----BEGIN OPENSSH PRIVATE KEY-----
or -----BEGIN RSA PRIVATE KEY-----  (not a .pub line, not a .ppk).
EOF
    fi

    if [[ "$platform" == "windows" || "$platform" == "all" ]] && is_yes "$want_putty"; then
        cat <<EOF

----------------------------------------------------------------------------
PuTTY on Windows — user ${win_user}
----------------------------------------------------------------------------
Yes: PuTTY cannot use the OpenSSH private key files directly. You must
convert each key to a .ppk with PuTTYgen. You need two .ppk files:
  ${win_ssh_ps}\\oracle_vps.ppk     (VPS hop, shared)
  ${win_ssh_ps}\\${pi_host}.ppk     (Pi key for this site)

A) Convert the keys (do this twice, once per key)
   1. Start PuTTYgen (Start menu → PuTTYgen).
   2. Conversions → Import key.
   3. Choose ${win_ssh_ps}\\oracle_vps   (no extension; the OpenSSH file).
   4. Click "Save private key".
      If it warns about no passphrase, click Yes (or set one).
   5. Save as ${win_ssh_ps}\\oracle_vps.ppk
   6. Repeat steps 2–5 for ${win_ssh_ps}\\${pi_host}
      and save as ${win_ssh_ps}\\${pi_host}.ppk
   Do not click "Generate". That would create a new unrelated key.

B) One-command login with plink + putty (copy into PowerShell)
   Adjust the PuTTY install path if yours is different.

\$putty = "C:\\Program Files\\PuTTY\\putty.exe"
\$plink = "C:\\Program Files\\PuTTY\\plink.exe"
\$oraclePpk = "${win_ssh_ps}\\oracle_vps.ppk"
\$piPpk = "${win_ssh_ps}\\${pi_host}.ppk"
\$proxy = '& "' + \$plink + '" -i "' + \$oraclePpk + '" -nc 127.0.0.1:${port} ${ORACLE_VPS_USER}@${ORACLE_VPS_HOST}'
& \$putty -i \$piPpk -P ${port} -proxycmd \$proxy ${PI_USER}@127.0.0.1

C) Saved PuTTY sessions (GUI)
   Session 1 — jump host (save as "oracle-vps"):
     Host Name: ${ORACLE_VPS_HOST}
     Port: 22
     Connection → Data → Auto-login username: ${ORACLE_VPS_USER}
     Connection → SSH → Auth → Credentials → Private key file:
       ${win_ssh_ps}\\oracle_vps.ppk
     Session → Save as: oracle-vps

   Session 2 — Pi for this site (save as ${pi_host}):
     Host Name: 127.0.0.1
     Port: ${port}
     Connection → Data → Auto-login username: ${PI_USER}
     Connection → SSH → Auth → Credentials → Private key file:
       ${win_ssh_ps}\\${pi_host}.ppk
     Connection → Proxy
       Proxy type: Local
       Telnet command, or local proxy command:
         "C:\\Program Files\\PuTTY\\plink.exe" -i "${win_ssh_ps}\\oracle_vps.ppk" -nc %host:%port ${ORACLE_VPS_USER}@${ORACLE_VPS_HOST}
     Session → Save as: ${pi_host}

   Then open session "${pi_host}".

D) First-time host-key prompts
   Accept the VPS host key, then the Pi host key. The Pi key may already
   be known as a LAN address (for example 192.168.1.57 or 10.6.99.4).
   That is expected: 127.0.0.1:${port} is the same machine.
EOF
    fi
}

# =============================================================================
# Pi value derivation and .env generation
# =============================================================================

derive_pi_server_values() {
    VALID_VLANS="$(join_by_comma "${VLAN_LIST[@]}")"
    VLAN_PREFIX_MAP=""
    VLAN_DEFAULTS=""
    VLAN_POOL_STATUSES=""

    for idx in "${!VLAN_LIST[@]}"; do
        local vlan="${VLAN_LIST[$idx]}"
        local name="${VLAN_NAMES[$idx]}"
        VLAN_PREFIX_MAP="$(csv_append "$VLAN_PREFIX_MAP" "${vlan}:24")"
        VLAN_DEFAULTS="$(csv_append "$VLAN_DEFAULTS" "${vlan}:${name}")"
        VLAN_POOL_STATUSES="$(csv_append "$VLAN_POOL_STATUSES" "$name")"
    done

    VLAN_DEFAULTS="$(csv_append "$VLAN_DEFAULTS" "${MANAGEMENT_VLAN}:management")"
    VLAN_DEFAULTS="$(csv_append "$VLAN_DEFAULTS" "${WIRED_VLAN}:wired_unregistered")"

    SWITCH_HOSTS_BYTES=""
    SWITCH_HOSTS=""
    for ip in "${IPS[@]}"; do
        local octet
        octet="$(last_octet "$ip")"
        SWITCH_HOSTS_BYTES="$(csv_append "$SWITCH_HOSTS_BYTES" "$octet")"
        if [ -z "$SWITCH_HOSTS" ]; then
            SWITCH_HOSTS="${LOCAL_BASE}.${MANAGEMENT_VLAN}.${octet}"
        else
            SWITCH_HOSTS="${SWITCH_HOSTS} ${LOCAL_BASE}.${MANAGEMENT_VLAN}.${octet}"
        fi
    done

    FIRST_SWITCH_OCTET="$(last_octet "${IPS[0]}")"
    NETWORK_WORD="$LOCAL_BASE"
    PORTAL_IP="${LOCAL_BASE}.${MANAGEMENT_VLAN}.${PORTAL_IP_BYTE}"
    HIJACK_DNS_IP="${LOCAL_BASE}.${MANAGEMENT_VLAN}.${HIJACK_DNS_IP_BYTE}"
    RADIUS_SERVER="$PORTAL_IP"
    
    UNREGISTERED_GW_BYTE="$FIRST_SWITCH_OCTET"
    UNREGISTERED_GW="${LOCAL_BASE}.${WIRED_VLAN}.${UNREGISTERED_GW_BYTE}"
    MGMT_GATEWAY="${LOCAL_BASE}.${MANAGEMENT_VLAN}.${FIRST_SWITCH_OCTET}"

    KEA_RENEW_TIMER=$((KEA_LEASE_LIFETIME / 2))
    KEA_REBIND_TIMER=$((KEA_LEASE_LIFETIME * 4 / 5))

    # Generated only once, then recovered from the encrypted state file.
    ensure_generated_secret DB_PASSWORD
    ensure_generated_secret SECRET_KEY
    ensure_generated_secret RADIUS_SECRET
    ensure_generated_secret PIHOLE_WEBPASSWORD

    SWITCH_KEY_BASENAME="$(basename "$KEY_PATH")"
    DOCKER_SWITCH_KEY_PATH="/keys/$SWITCH_KEY_BASENAME"

    DEFAULT_ISP_ROUTER_NAME="${ISP_NAMES[0]:-UDM}"
    DEFAULT_ISP_ROUTER_SUBNET="${ISP_NETWORK_PORTION[0]:-$(first_three_octets "$HOST_IP")}.0/24"
    UDM_HOST="${ISP_NETWORK_PORTION[0]:-$(first_three_octets "$HOST_IP")}.1"

    # EXTERNAL_VLANS_CSV / EXTERNAL_VLAN_SUBNETS_CSV set during prompt section
    EXTERNAL_VLANS="${EXTERNAL_VLANS_CSV:-}"
    # Uplink VLAN for ISP i is (i+ISP_VLAN_BASE): ISP 0 → VLAN 2, ISP 1 → VLAN 3, …
    ISP_VLANS=""
    for i in $(printf '%s\n' "${!ISP_NAMES[@]}" | sort -n); do
        ISP_VLANS="$(csv_append "$ISP_VLANS" "$(isp_vlan_id "$i")")"
    done
    EXTERNAL_VLAN_SUBNETS="${EXTERNAL_VLAN_SUBNETS_CSV:-}"
}
sync_dns01_certificate_to_repo() {
    local q_store q_repo
    q_store="$(shell_quote "$CERT_STORE_DIR")"
    q_repo="$(shell_quote "$CERT_REPO_DIR")"

    pi_sudo "mkdir -p $q_repo"
    pi_sudo "cp -f $q_store/fullchain.pem $q_repo/fullchain.pem"
    pi_sudo "cp -f $q_store/privkey.pem $q_repo/privkey.pem"
    pi_sudo "chmod 644 $q_repo/fullchain.pem"
    pi_sudo "chmod 600 $q_repo/privkey.pem"
}

setup_dns01_certificate() {
    info "Issuing real Let's Encrypt certificate via DNS-01 (bunny.net)"

    local q_cert_dir  q_email q_domain_args=""
    CERT_DIR="$CERT_STORE_DIR"
    q_cert_dir="$(shell_quote "$CERT_DIR")"    
    q_email="$(shell_quote "$ADMIN_EMAIL")"

    # Domains: primary first, then optional UniFi (and any future SANs)
    local -a domains=("$MAIN_DOMAIN")
    if is_yes "${INSTALL_UNIFI_CONTROLLER:-y}" && [ -n "${UNIFI_FQDN:-}" ]; then
        domains+=("$UNIFI_FQDN")
    fi

    local d
    for d in "${domains[@]}"; do
        q_domain_args="$q_domain_args -d $(shell_quote "$d")"
    done

    # Install acme.sh if needed
    pi_sudo "if [ ! -f /root/.acme.sh/acme.sh ]; then
        curl https://get.acme.sh | sh -s email=$q_email
    fi"
    info "1. Installed acme.sh for DNS-01 certificate issuance."
    pi_sudo "/root/.acme.sh/acme.sh --set-default-ca --server letsencrypt"
    # Create certificate directory
    pi_sudo "mkdir -p $q_cert_dir && chmod 755 $q_cert_dir"
    info "2. Created certificate directory: $CERT_DIR"
    # Store the Bunny API key in a root-only file (never in .env)
    pi_sudo "umask 077
             printf \"%s\" $(shell_quote "$BUNNY_API_KEY") > /root/.bunny_api_key
             chmod 600 /root/.bunny_api_key"

    # Issue the certificate using the secure key file
    info "3. Issuing certificate via DNS-01"

    local q_reloadcmd
    q_reloadcmd="$(shell_quote "$PI_REPO_DIR/scripts/acme-renew-deploy.sh $MAIN_DOMAIN $ORACLE_VPS_HOST $ORACLE_VPS_USER /home/$PI_USER/.ssh/oracle_rsa")"
    pi_sudo "chmod 755 $(shell_quote "$PI_REPO_DIR/scripts/acme-renew-deploy.sh")
             export BUNNY_API_KEY=\$(cat /root/.bunny_api_key)
             /root/.acme.sh/acme.sh --issue --dns dns_bunny --server letsencrypt $q_domain_args --force --debug 2 --log /tmp/acme-bunny.log || { cat /tmp/acme-bunny.log; exit 1; }
             /root/.acme.sh/acme.sh --install-cert -d $(shell_quote "$MAIN_DOMAIN") --key-file $q_cert_dir/privkey.pem --fullchain-file $q_cert_dir/fullchain.pem --reloadcmd $q_reloadcmd"
    info "4. Issued and installed the certificate with an automatic NPM deployment hook."
    info "5. Check /tmp/acme-bunny.log if certificate issuance fails."
    
    # Permissions on the certificate files
    pi_sudo "chmod 640 $q_cert_dir/privkey.pem"
    pi_sudo "chmod 644 $q_cert_dir/fullchain.pem"
    pi_sudo "chown -R $PI_USER:$PI_USER $q_cert_dir || true"

    info "6. Set permissions on certificate files and ownership to $PI_USER."
    pi_sudo "/root/.acme.sh/acme.sh --install-cronjob"
    info "7. Installed acme.sh cron job for automatic renewal."
    pi_sudo "crontab -l | grep -q 'acme.sh --cron' || { echo 'ERROR: acme.sh renewal cron job not found' >&2; exit 1; }"

    info "8. Certificate issued for $MAIN_DOMAIN"

    echo "Certificate issued for $MAIN_DOMAIN"
    echo "  Full chain : $CERT_DIR/fullchain.pem"
    echo "  Private key: $CERT_DIR/privkey.pem"
}

# Install DNS-01 material onto VPS under a stable path used by all installer domains
install_vps_tls_from_pi_store() {
    local live_dir="/etc/letsencrypt/live/${MAIN_DOMAIN}"
    local q_live
    q_live="$(shell_quote "$live_dir")"

    local tmp_fc tmp_key
    tmp_fc="$(mktemp)"
    tmp_key="$(mktemp)"
    # Pull from Pi store (files already on Pi after setup_dns01)
    pi_ssh "cat $(shell_quote "$CERT_STORE_DIR/fullchain.pem")" > "$tmp_fc"
    pi_ssh "cat $(shell_quote "$CERT_STORE_DIR/privkey.pem")" > "$tmp_key"

    oracle_vps_scp_to "$tmp_fc" /tmp/bf-fullchain.pem
    oracle_vps_scp_to "$tmp_key" /tmp/bf-privkey.pem
    rm -f "$tmp_fc" "$tmp_key"

    oracle_vps_sudo "
      mkdir -p $q_live
      install -m 644 /tmp/bf-fullchain.pem $q_live/fullchain.pem
      install -m 600 /tmp/bf-privkey.pem $q_live/privkey.pem
      rm -f /tmp/bf-fullchain.pem /tmp/bf-privkey.pem
    "
}
dns_cert_files_ok() {
    pi_ssh "test -s $(shell_quote "$CERT_STORE_DIR/fullchain.pem") && test -s $(shell_quote "$CERT_STORE_DIR/privkey.pem")"
}

ensure_dns01_certificate_ready() {
    if step_done "pi_dns_certificate" && ! dns_cert_files_ok; then
        echo "DNS-01 certificate checkpoint was set, but files are missing. Regenerating."
        unset 'COMPLETED_STEPS[pi_dns_certificate]'
        state_save
    fi

    if step_done "pi_dns_certificate" && dns_cert_files_ok; then
        if is_yes "${INSTALL_UNIFI_CONTROLLER:-y}" && [ -n "${UNIFI_FQDN:-}" ]; then
            if ! pi_ssh "openssl x509 -in $(shell_quote "$CERT_STORE_DIR/fullchain.pem") -noout -text" \
                | grep -q "$UNIFI_FQDN"; then
                echo "Existing cert missing SAN $UNIFI_FQDN — re-issuing."
                unset 'COMPLETED_STEPS[pi_dns_certificate]'
                state_save
            fi
        fi
    fi

    if ! step_done "pi_dns_certificate"; then
        setup_dns01_certificate
        sync_dns01_certificate_to_repo
        complete_step "pi_dns_certificate"
        unset 'COMPLETED_STEPS[pi_npm_certificate_attach]'
        state_save
    else
        sync_dns01_certificate_to_repo
    fi
}

setup_pi_tftp_server() {
    info "Installing TFTP server for switch config backups"

    pi_sudo "DEBIAN_FRONTEND=noninteractive apt-get update -qq"
    pi_sudo "DEBIAN_FRONTEND=noninteractive apt-get install -y tftpd-hpa"

    local conf
    conf="$(mktemp)"
    cat > "$conf" <<'EOF'
TFTP_USERNAME="tftp"
TFTP_DIRECTORY="/var/lib/tftpboot/switch-backups"
TFTP_ADDRESS="0.0.0.0:69"
TFTP_OPTIONS="--secure --create"
EOF

    pi_scp_to "$conf" /tmp/tftpd-hpa.default
    rm -f "$conf"

    pi_sudo "mkdir -p /var/lib/tftpboot/switch-backups"
    pi_sudo "chown tftp:tftp /var/lib/tftpboot/switch-backups"
    pi_sudo "chmod 755 /var/lib/tftpboot/switch-backups"
    pi_sudo "mv /tmp/tftpd-hpa.default /etc/default/tftpd-hpa"
    pi_sudo "chown root:root /etc/default/tftpd-hpa"
    pi_sudo "chmod 644 /etc/default/tftpd-hpa"
    pi_sudo "systemctl enable tftpd-hpa"
    pi_sudo "systemctl restart tftpd-hpa"

    if [ -n "${PI_REPO_DIR:-}" ]; then
        local q_repo
        q_repo="$(shell_quote "$PI_REPO_DIR")"
        pi_sudo "ln -sfn /var/lib/tftpboot/switch-backups $q_repo/tftp-inbox"
    fi
}

setup_pi_chrony() {
    info "Installing chrony (NTP) for switches and LAN"

    pi_sudo "DEBIAN_FRONTEND=noninteractive apt-get update -qq"
    pi_sudo "DEBIAN_FRONTEND=noninteractive apt-get install -y chrony"

    local remote_sh
    remote_sh="$(mktemp)"

    # Always rewrite the bf-network block so a previous partial run is corrected.
    cat > "$remote_sh" <<EOF
set -e
CONF=/etc/chrony/chrony.conf
tmp="\$(mktemp)"
# Drop any earlier bf-network block, then append a fresh one.
awk '
  /^# bf-network chrony/ { skip=1; next }
  skip && /^# / { skip=0 }
  skip && /^allow / { next }
  skip && /^local stratum / { next }
  skip && /^bindaddress / { next }
  { print }
' "\$CONF" > "\$tmp"
cat >> "\$tmp" <<'BLOCK'
# bf-network chrony
allow ${NETWORK_WORD}.0.0/16
local stratum 10
bindaddress 0.0.0.0
BLOCK
mv "\$tmp" "\$CONF"
systemctl enable chrony
systemctl restart chrony
sleep 1
chronyc tracking || true
chronyc clients || true
EOF

    pi_scp_to "$remote_sh" /tmp/bf-setup-chrony.sh
    rm -f "$remote_sh"
    pi_sudo "bash /tmp/bf-setup-chrony.sh"
    pi_sudo "rm -f /tmp/bf-setup-chrony.sh"
}

# The Pi host firewall (scripts/pi-host-firewall.sh) is applied by the
# captive-portal-web container at every start-up from the PI_FW_* .env keys,
# the same way the DNS-hijack iptables rules are; no systemd unit is needed.

write_pi_env_file() {
    ENV_TMP="$(mktemp)"

    {
        write_env_line DB_HOST "127.0.0.1"
        write_env_line DB_PORT "5432"
        write_env_line DB_USER "portal_user"
        write_env_line DB_PASSWORD "$DB_PASSWORD"
        write_env_line DB_NAME "captive_portal"

        write_env_line DEEPSEEK_API_KEY ""
        write_env_line ANTHROPIC_API_KEY ""
        write_env_line SECRET_KEY "$SECRET_KEY"
        write_env_line TIMEZONE "${TIMEZONE:-Europe/London}"

        write_env_line GRAPH_TENANT_ID "$GRAPH_TENANT_ID"
        write_env_line GRAPH_CLIENT_ID "$GRAPH_CLIENT_ID"
        write_env_line GRAPH_CLIENT_SECRET "$GRAPH_CLIENT_SECRET"
        write_env_line GRAPH_FROM_EMAIL "$GRAPH_FROM_EMAIL"
        write_env_line ADMIN_EMAIL "$ADMIN_EMAIL"
        write_env_line DOMAIN_AUTH_PROVIDERS "${DOMAIN_AUTH_PROVIDERS:-}"
        # Pre-auth Microsoft sign-in relay (TLS SNI walled garden). 'auto'
        # enables it only when DOMAIN_AUTH_PROVIDERS is set; 1/0 force on/off.
        write_env_line PREAUTH_HTTPS_RELAY_ENABLED "${SAVED_ANSWERS[PREAUTH_HTTPS_RELAY_ENABLED]:-${PREAUTH_HTTPS_RELAY_ENABLED:-auto}}"
        write_env_line PREAUTH_PROXY_PORT "${SAVED_ANSWERS[PREAUTH_PROXY_PORT]:-${PREAUTH_PROXY_PORT:-8443}}"
        write_env_line PREAUTH_ALLOWED_SNI "${SAVED_ANSWERS[PREAUTH_ALLOWED_SNI]:-${PREAUTH_ALLOWED_SNI:-}}"

        write_env_line RADIUS_SECRET "$RADIUS_SECRET"
        write_env_line RADIUS_SERVER "$RADIUS_SERVER"
        

        write_env_line PORTAL_URL "$PORTAL_URL"
        # BF_CAPPORT_DNS_V1: RFC 8910 DHCP option 114, same HTTPS origin as portal.
        # Do not include /register here: option 114 points to the JSON API.
        write_env_line CAPPORT_API_URL "${PORTAL_URL%/}/.well-known/captive-portal"
        write_env_line PORTAL_POLL_URL "$PORTAL_POLL_URL"

        write_env_line WAN_IFACE "$WAN_IFACE"

        write_env_line NPM_ADMIN_EMAIL "$NPM_ADMIN_EMAIL"
        write_env_line NPM_ADMIN_PASSWORD "$NPM_ADMIN_PASSWORD"
        # NPM's built-in HTTP-01 cannot work in the Oracle VPS reverse-tunnel design,
        # because the public domain terminates at the VPS. The installer issues the
        # certificate separately with acme.sh/Bunny DNS-01, then reruns npm-setup
        # to import that certificate into NPM as a custom certificate.
        write_env_line NPM_SETUP_SKIP_SSL "true"
        write_env_line NPM_SETUP_FORCE_SSL "true"
        # NPM uses its patched image; HTTP/2 remains off by default.
        write_env_line NPM_HTTP2_SUPPORT "false"
        write_env_line NPM_CUSTOM_CERT_FULLCHAIN "/etc/letsencrypt/live/${MAIN_DOMAIN}/fullchain.pem"
        write_env_line NPM_CUSTOM_CERT_KEY "/etc/letsencrypt/live/${MAIN_DOMAIN}/privkey.pem"
        write_env_line PIHOLE_WEBPASSWORD "$PIHOLE_WEBPASSWORD"

        write_env_line PORTAL_FORWARD_HOST "127.0.0.1"
        write_env_line PORTAL_FORWARD_PORT "8081"
        UNIFI_FORWARD_PORT=8080
        write_env_line UNIFI_FORWARD_PORT "$UNIFI_FORWARD_PORT"
        # Captive-portal detection probe domains, by OS:
        #   Apple (iOS/macOS):   captive.apple.com, www.apple.com
        #   Android:             connectivitycheck.gstatic.com, connectivitycheck.android.com,
        #                        clients3.google.com, clients1.google.com, play.googleapis.com
        #   ChromeOS:            www.gstatic.com, www.google.com (via generate_204), alt gstatic hosts
        #   Windows (NCSI):      msftconnecttest.com, www.msftconnecttest.com, ipv6.msftconnecttest.com, msftncsi.com, www.msftncsi.com
        #   Firefox:             detectportal.firefox.com
        #   GNOME/Linux:         nmcheck.gnome.org, network-test.debian.org, connectivity-check.ubuntu.com
        #   Samsung/Xiaomi:      connect.rom.miui.com
        write_env_line CAPTIVE_CHECK_HOSTS "captive.apple.com,www.apple.com,connectivitycheck.gstatic.com,connectivitycheck.android.com,www.gstatic.com,clients3.google.com,clients1.google.com,clients4.google.com,play.googleapis.com,www.google.com,msftconnecttest.com,www.msftconnecttest.com,ipv6.msftconnecttest.com,msftncsi.com,www.msftncsi.com,detectportal.firefox.com,nmcheck.gnome.org,network-test.debian.org,connectivity-check.ubuntu.com,connect.rom.miui.com"
        write_env_line CAPTIVE_PORTAL_IPS "$PORTAL_IP"

        write_env_line ORACLE_VPS_HOST "$ORACLE_VPS_HOST"
        write_env_line ORACLE_VPS_USER "$ORACLE_VPS_USER"
        write_env_line ORACLE_VPS_ENABLED "true"
        write_env_line ORACLE_VPS_HTTPS_PORT "$ORACLE_VPS_HTTPS_PORT"
        write_env_line ORACLE_VPS_SSH_KEY_PATH "$ORACLE_VPS_SSH_KEY_PATH"

        write_env_line SWITCH_HOSTS "$SWITCH_HOSTS"
        write_env_line WIRED_VLAN "$WIRED_VLAN"
        write_env_line SWITCH_HOSTS_BYTES "$SWITCH_HOSTS_BYTES"
        # Highest 1G port the installer was told about. Discovery uses this
        # for GE probes; Ten-Gig probes use the much smaller SWITCH_XGE_MAX.
        _ge_max=48
        if [ "${#MAX_1GBS_PORT[@]}" -gt 0 ]; then
            for _v in "${MAX_1GBS_PORT[@]}"; do
                [ "$_v" -gt "$_ge_max" ] 2>/dev/null && _ge_max="$_v"
            done
        elif [ -n "${ADD_SW_MAX_1G:-}" ]; then
            _ge_max="$ADD_SW_MAX_1G"
        fi
        write_env_line SWITCH_GE_MAX "$_ge_max"
        write_env_line SWITCH_XGE_MAX "${SWITCH_XGE_MAX:-4}"
        write_env_line UNREGISTERED_GW_BYTE "$UNREGISTERED_GW_BYTE"
        write_env_line UNREGISTERED_GW "$UNREGISTERED_GW"
        write_env_line MANAGEMENT_VLAN "$MANAGEMENT_VLAN"
        write_env_line PORTAL_IP_BYTE "$PORTAL_IP_BYTE"
        write_env_line HIJACK_DNS_IP_BYTE "$HIJACK_DNS_IP_BYTE"

        write_env_line PI_DEFAULT_ROUTE_SOURCE "${PI_DEFAULT_ROUTE_SOURCE:-wifi}"
        write_env_line PI_DEFAULT_ROUTE_DEV "${PI_DEFAULT_ROUTE_DEV:-}"
        write_env_line PI_DEFAULT_ROUTE_GW "${PI_DEFAULT_ROUTE_GW:-}"
        write_env_line PI_ENABLE_ISP_MDNS "${PI_ENABLE_ISP_MDNS:-n}"

        write_env_line PORTAL_UID "1000"
        write_env_line PORTAL_GID "1000"
        write_env_line GIT_REPO_DIR "$PI_REPO_DIR"
        write_env_line PORTAL_IP "$PORTAL_IP"
        write_env_line HIJACK_DNS_IP "$HIJACK_DNS_IP"
        write_env_line ACL_DEDUP_WINDOW "15"

        write_env_line KEA_CONTROL_SOCKET "/kea/sockets/kea4-ctrl-socket"
        write_env_line KEA_VALID_LIFETIME "$KEA_LEASE_LIFETIME"
        write_env_line KEA_RENEW_TIMER "$KEA_RENEW_TIMER"
        write_env_line KEA_REBIND_TIMER "$KEA_REBIND_TIMER"

        write_env_line EMAIL_VERIFICATION_REQUIRED "$EMAIL_VERIFICATION_REQUIRED"
        write_env_line EMAIL_ASYNC "${SAVED_ANSWERS[EMAIL_ASYNC]:-${EMAIL_ASYNC:-1}}"
        write_env_line EMAIL_MAX_RETRIES "${SAVED_ANSWERS[EMAIL_MAX_RETRIES]:-${EMAIL_MAX_RETRIES:-3}}"
        write_env_line VERIFICATION_TIMEOUT_MINUTES "$VERIFICATION_TIMEOUT_MINUTES"
        write_env_line WIFI_CONFIRM_TIMEOUT_SEC "$WIFI_CONFIRM_TIMEOUT_SEC"
        write_env_line WIFI_CONFIRM_SWEEP_ENABLED "true"
        write_env_line WIFI_CONFIRM_SWEEP_INTERVAL_SEC "30"
        write_env_line VLAN_CAPACITY_SWEEP_ENABLED "${SAVED_ANSWERS[VLAN_CAPACITY_SWEEP_ENABLED]:-${VLAN_CAPACITY_SWEEP_ENABLED:-true}}"
        write_env_line VLAN_CAPACITY_SWEEP_INTERVAL "${SAVED_ANSWERS[VLAN_CAPACITY_SWEEP_INTERVAL]:-${VLAN_CAPACITY_SWEEP_INTERVAL:-300}}"
        write_env_line VLAN_CAPACITY_HIGH_PCT "${SAVED_ANSWERS[VLAN_CAPACITY_HIGH_PCT]:-${VLAN_CAPACITY_HIGH_PCT:-90}}"
        write_env_line VLAN_CAPACITY_LOW_PCT "${SAVED_ANSWERS[VLAN_CAPACITY_LOW_PCT]:-${VLAN_CAPACITY_LOW_PCT:-80}}"
        write_env_line VLAN_CAPACITY_HIGH_COOLDOWN_HOURS "${SAVED_ANSWERS[VLAN_CAPACITY_HIGH_COOLDOWN_HOURS]:-${VLAN_CAPACITY_HIGH_COOLDOWN_HOURS:-24}}"
        write_env_line VLAN_CAPACITY_LOW_WINDOW_DAYS "${SAVED_ANSWERS[VLAN_CAPACITY_LOW_WINDOW_DAYS]:-${VLAN_CAPACITY_LOW_WINDOW_DAYS:-30}}"

        write_env_line HP5130_POLICY_PATH "/scripts/scriptdata/hp5130-policy.json"
        write_env_line HP5130_CURRENT_CONFIG_PATH "/scripts/scriptdata/hp5130-current-config.json"
        write_env_line ACL_BASELINE_SCRIPT "/scripts/hp5130-acl-baseline.sh"
        write_env_line DNS_SCRIPT "/scripts/dns-hijack.sh"

        write_env_line NAT_RETENTION_DAYS "$NAT_RETENTION_DAYS"
        write_env_line DNS_DEDUP_THRESHOLD_HOURS "12"
        write_env_line DNS_RETENTION_DAYS "$DNS_RETENTION_DAYS"
        write_env_line PIHOLE_POLL_INTERVAL_SECONDS "${SAVED_ANSWERS[PIHOLE_POLL_INTERVAL_SECONDS]:-${PIHOLE_POLL_INTERVAL_SECONDS:-30}}"
        write_env_line DISCOVERY_BCAST_PORTS "${SAVED_ANSWERS[DISCOVERY_BCAST_PORTS]:-${DISCOVERY_BCAST_PORTS:-161,427,3289,10004,22222}}"
        write_env_line DOCKER_LOG_MAX_SIZE "${DOCKER_LOG_MAX_SIZE:-10m}"
        write_env_line DOCKER_LOG_MAX_FILE "${DOCKER_LOG_MAX_FILE:-3}"

        write_env_line VALID_VLANS "$VALID_VLANS"
        write_env_line VLAN_DEFAULTS "$VLAN_DEFAULTS"
        write_env_line VLAN_POOL_STATUSES "$VLAN_POOL_STATUSES"
        write_env_line NETWORK_WORD "$NETWORK_WORD"
        write_env_line VLAN_PREFIX_MAP "$VLAN_PREFIX_MAP"
        write_env_line EXTERNAL_VLANS "${EXTERNAL_VLANS:-}"
        write_env_line EXTERNAL_VLAN_SUBNETS "${EXTERNAL_VLAN_SUBNETS:-}"
        write_env_line ISP_VLANS "${ISP_VLANS:-}"

        write_env_line SWITCH_PASS ""
        write_env_line USER_DEVICE_INTERFACES ""
        write_env_line SWITCH_USER "$NEW_USERNAME"
        write_env_line SWITCH_NETCONF_PORT "830"
        write_env_line SWITCH_KEY_PATH "$DOCKER_SWITCH_KEY_PATH"
        # Switch SSH host-key pinning. Keys are recorded on first contact in the
        # shared known_hosts volume and must match afterwards. "accept-new" is
        # the pinning mode; "no" restores the old unverified behaviour.
        write_env_line SWITCH_SSH_KNOWN_HOSTS "/ssh-known-hosts/known_hosts"
        write_env_line SWITCH_SSH_HOSTKEY_POLICY "accept-new"
        # Gunicorn bind address inside the web container. Must stay 127.0.0.1 so
        # LAN clients cannot bypass NPM and forge X-Real-IP.
        write_env_line PORTAL_BIND_ADDR "127.0.0.1"
        # BlastRADIUS (CVE-2024-3596): HP5130 MAC-auth requests carry no
        # Message-Authenticator, so "false" is required until HPE firmware adds it.
        write_env_line SWITCH_RADIUS_REQUIRE_MA "false"
        # Per-port ingress ACL on AP uplink ports (core/ap_ingress_acl.py):
        # denies unregistered/blocked client IPs at the physical port so they
        # cannot reach other hosts on the same VLAN. Off by default; enable
        # with DRY_RUN=1 first and read `docker compose logs web | grep "AP ingress"`.
        write_env_line AP_INGRESS_ACL_ENABLED "${SAVED_ANSWERS[AP_INGRESS_ACL_ENABLED]:-${AP_INGRESS_ACL_ENABLED:-0}}"
        write_env_line AP_INGRESS_ACL_DRY_RUN "${SAVED_ANSWERS[AP_INGRESS_ACL_DRY_RUN]:-${AP_INGRESS_ACL_DRY_RUN:-1}}"
        write_env_line AP_INGRESS_ACL_NUMBER "${SAVED_ANSWERS[AP_INGRESS_ACL_NUMBER]:-${AP_INGRESS_ACL_NUMBER:-3988}}"
        write_env_line AP_INGRESS_ACL_INTERVAL "${SAVED_ANSWERS[AP_INGRESS_ACL_INTERVAL]:-${AP_INGRESS_ACL_INTERVAL:-15}}"
        write_env_line AP_INGRESS_ACL_MAX_IPS "${SAVED_ANSWERS[AP_INGRESS_ACL_MAX_IPS]:-${AP_INGRESS_ACL_MAX_IPS:-250}}"
        write_env_line AP_INGRESS_ACL_KEA_CSV "/kea/leases/kea-leases4.csv"
        # Pi host firewall (scripts/pi-host-firewall.sh). Admin SSH to the Pi
        # is expected via the management VLAN, Wi-Fi/ISP LAN or the VPS tunnel.
        write_env_line PI_FW_ENABLED "${SAVED_ANSWERS[PI_FW_ENABLED]:-${PI_FW_ENABLED:-true}}"
        write_env_line PI_FW_ALLOW_SSH_FROM_USER_VLANS "${SAVED_ANSWERS[PI_FW_ALLOW_SSH_FROM_USER_VLANS]:-${PI_FW_ALLOW_SSH_FROM_USER_VLANS:-0}}"
        write_env_line PI_FW_EXTRA_TCP_PORTS ""
        write_env_line PI_FW_EXTRA_UDP_PORTS ""
        write_env_line SWITCH_PORT_LOOKUP_ENABLED "1"
        write_env_line TEST_ENV "$TEST_ENV"

        write_env_line INSTITUTION_URL "$INSTITUTION_URL"
        write_env_line INSTITUTION_BUTTON_TEXT "$INSTITUTION_BUTTON_TEXT"
        write_env_line USAGE_POLICY_TEXT "By connecting to this network, you agree to abide by the moral teaching of the Catholic Church in your internet usage. You also agree that a record will be made of the websites you visit while using this network. This recorded data will only be consulted if the English Province of the Order of the Preachers is notified that this network has been used for illegal activity. Unauthorized activities may result in loss of access and legal consequences."

        write_env_line SWITCH_REPLUG_ENABLED "$SWITCH_REPLUG_ENABLED"
        write_env_line SWITCH_REPLUG_DELAY_SEC "$SWITCH_REPLUG_DELAY_SEC"
        write_env_line SWITCH_POE "$SWITCH_POE"
        write_env_line SWITCH_REPLUG_ALLOWED_PREFIXES "GigabitEthernet,GE"
        write_env_line SWITCH_REPLUG_DENY_PATTERN ""
        write_env_line SWITCH_REPLUG_SCRIPT "/scripts/hp5130-replug.sh"

        write_env_line DEFAULT_ISP_ROUTER_NAME "$DEFAULT_ISP_ROUTER_NAME"
        write_env_line DEFAULT_ISP_ROUTER_SUBNET "$DEFAULT_ISP_ROUTER_SUBNET"
        write_env_line DEFAULT_ISP_ROUTER_VLAN "1"
        write_env_line DEFAULT_ISP_ROUTER_PORT ""
        write_env_line DEFAULT_ISP_ROUTER_DHCP_TRUST "true"

        write_env_line FIRMWARE_TEST_ENABLED "false"
        write_env_line UDM_HOST "$UDM_HOST"
        write_env_line UDM_WAN ""
        write_env_line MGMT_GATEWAY "$MGMT_GATEWAY"
        write_env_line USER_VLAN_MIN "${LOCAL_BASE}.2.0"
        write_env_line USER_VLAN_MAX "${LOCAL_BASE}.95.255"
        write_env_line TEL_HOST "${LOCAL_BASE}.2.1"
        write_env_line TEL_SSH_USER "root"


        write_env_line ENABLE_DB_BACKUPS "$ENABLE_DB_BACKUPS"
        write_env_line BACKUP_RETENTION_DAYS "$BACKUP_RETENTION_DAYS"
        # Encrypted disaster-recovery bundles (backup container, docs/RECOVERY.md)
        write_env_line BACKUP_PUBLIC_KEY "${BACKUP_PUBLIC_KEY:-}"
        write_env_line BACKUP_ENABLED "${SAVED_ANSWERS[BACKUP_ENABLED]:-${BACKUP_ENABLED:-1}}"
        write_env_line BACKUP_TIME "${SAVED_ANSWERS[BACKUP_TIME]:-${BACKUP_TIME:-02:40}}"
        write_env_line BACKUP_KEEP_LOCAL "${SAVED_ANSWERS[BACKUP_KEEP_LOCAL]:-${BACKUP_KEEP_LOCAL:-14}}"
        write_env_line BACKUP_KEEP_PEER "${SAVED_ANSWERS[BACKUP_KEEP_PEER]:-${BACKUP_KEEP_PEER:-2}}"
        write_env_line BACKUP_REPLICATE "${SAVED_ANSWERS[BACKUP_REPLICATE]:-${BACKUP_REPLICATE:-1}}"
        write_env_line PORTAL_ADMIN_USER "$PORTAL_ADMIN_USER"
        write_env_line PORTAL_ADMIN_PASSWORD "$PORTAL_ADMIN_PASSWORD"
        
        write_env_line CENTRAL_API_URL "$(normalize_central_api_url "${CENTRAL_API_URL:-}")"
        write_env_line CENTRAL_API_KEY "${CENTRAL_API_KEY:-}"
        write_env_line CENTRAL_SITE_ID "${CENTRAL_SITE_ID:-}"
        write_env_line CENTRAL_PUSH_SECRET "${CENTRAL_PUSH_SECRET:-}"
    } > "$ENV_TMP"
}

# =============================================================================
# Pi networkd and repo configuration
# =============================================================================

install_nic_watchdog() {
    info "Installing NIC TX-hang watchdog on $WAN_IFACE (Realtek quirks applied automatically)"
    pi_sudo "IFACE=$WAN_IFACE PING_VLAN=$MANAGEMENT_VLAN TARGETS='$SWITCH_HOSTS' bash $PI_REPO_DIR/scripts/nic-watchdog/install.sh"
}

configure_pi_networkd() {
    info "Preparing $WAN_IFACE as VLAN parent (no VLAN NICs until end of install)"

    : "${WAN_IFACE:?WAN_IFACE is not set}"

    # Trunk parent must never have IPv4. NM treats a DHCP address on the NIC
    # as "wired is up" and drops Wi-Fi — that is the installer SSH path.
    # Do not create ${WAN_IFACE}.${MANAGEMENT_VLAN} here: a management
    # default route / DNS on that iface breaks apt mid-install.
    echo "Keeping installer SSH on Wi-Fi; ${WAN_IFACE} is VLAN-parent only (no IPv4)."
    echo "VLAN NICs including ${WAN_IFACE}.${MANAGEMENT_VLAN} are created at the end."
    pi_sudo "ip -4 addr flush dev ${WAN_IFACE} 2>/dev/null || true"
    if pi_ssh "command -v nmcli >/dev/null 2>&1"; then
        pi_sudo "nmcli device set ${WAN_IFACE} managed no 2>/dev/null || true"
        pi_sudo "nmcli device disconnect ${WAN_IFACE} 2>/dev/null || true"
        pi_sudo "nmcli radio wifi on 2>/dev/null || true"
    fi

    pi_sudo "modprobe 8021q || true"
    pi_sudo "mkdir -p /etc/modules-load.d"
    pi_sudo "grep -qxF 8021q /etc/modules-load.d/bf-vlan.conf 2>/dev/null || echo 8021q > /etc/modules-load.d/bf-vlan.conf"

    local tmpdir
    tmpdir="$(mktemp -d)"

    # Parent unit only — no VLAN= children yet.
    {
        echo "[Match]"
        echo "Name=$WAN_IFACE"
        echo
        echo "[Network]"
        echo "DHCP=no"
        echo "LinkLocalAddressing=no"
        echo "ConfigureWithoutCarrier=yes"
    } > "$tmpdir/00-bf-uplink.network"

    cat > "$tmpdir/99-unmanaged-uplink.conf" <<EOF
[keyfile]
unmanaged-devices=interface-name:${WAN_IFACE};interface-name:${WAN_IFACE}.*
EOF

    pi_sudo "mkdir -p /etc/systemd/network /etc/NetworkManager/conf.d"
    # drop both old eth0-named units and previous generic names
    pi_sudo "rm -f /etc/systemd/network/10-eth0.network \
        /etc/systemd/network/10-uplink.network \
        /etc/systemd/network/00-bf-uplink.network \
        /etc/systemd/network/11-eth0.*.netdev \
        /etc/systemd/network/11-vlan-*.netdev \
        /etc/systemd/network/21-eth0.*.network \
        /etc/systemd/network/21-vlan-*.network \
        /etc/systemd/network/45-macvlan-dns.netdev \
        /etc/systemd/network/55-macvlan-dns.network \
        /etc/NetworkManager/conf.d/99-unmanaged-eth0.conf \
        /etc/NetworkManager/conf.d/99-unmanaged-uplink.conf"

    for file in "$tmpdir"/*; do
        local base
        base="$(basename "$file")"
        echo "Copying $base to server..."
        pi_scp_to "$file" "/tmp/$base"
        case "$base" in
            99-unmanaged-uplink.conf)
                pi_sudo "mv /tmp/$base /etc/NetworkManager/conf.d/$base"
                ;;
            *)
                pi_sudo "mv /tmp/$base /etc/systemd/network/$base"
                ;;
        esac
    done

    pi_sudo "find /etc/systemd/network -type f -exec chown root:root {} +"
    pi_sudo "find /etc/systemd/network -type f -exec chmod 644 {} +"

    case "${TARGET_HOST_KIND,,}" in
        ubuntu|intel|pc)
            info "Ubuntu: VLANs on $WAN_IFACE only; do not restart Wi-Fi"
            pi_sudo "systemctl disable --now systemd-networkd-wait-online.service || true"

            # Stop netplan DHCP/default-route on the trunk NIC only.
            # Do not set a global renderer and do not move other netplan files.
            pi_sudo "mkdir -p /etc/netplan /etc/netplan/backup-bf-network
                rm -f /etc/netplan/99-bf-network-disable.yaml
                cat > /etc/netplan/60-bf-uplink-no-default.yaml <<EOF
# bf-network: ${WAN_IFACE} is a VLAN parent only; Wi-Fi stays on existing netplan
network:
  version: 2
  ethernets:
    ${WAN_IFACE}:
      dhcp4: false
      dhcp6: false
      optional: true
EOF
                chmod 600 /etc/netplan/60-bf-uplink-no-default.yaml
                netplan generate || true"

            if pi_ssh "systemctl list-unit-files NetworkManager.service 2>/dev/null | grep -q NetworkManager.service"; then
                pi_sudo "nmcli device set ${WAN_IFACE} managed no 2>/dev/null || true"
                pi_sudo "nmcli device disconnect ${WAN_IFACE} 2>/dev/null || true"
            fi

            pi_sudo "systemctl enable systemd-networkd"
            pi_sudo "systemctl start systemd-networkd"
            pi_sudo "networkctl reload"
            pi_sudo "networkctl reconfigure ${WAN_IFACE}"
            ;;
            *)
            info "Pi: hand eth0 to networkd; leave Wi-Fi (wlan0) alone"
            # dhcpcd: stop managing the trunk only. Do not restart dhcpcd —
            # that drops wlan0 when dhcpcd still owns Wi-Fi.
            pi_sudo "if [ -f /etc/dhcpcd.conf ] && ! grep -q \"denyinterfaces ${WAN_IFACE}\" /etc/dhcpcd.conf; then
                printf \"\\n# bf-network: ${WAN_IFACE} is managed by systemd-networkd\\n\" >> /etc/dhcpcd.conf
                printf \"denyinterfaces ${WAN_IFACE} ${WAN_IFACE}.*\\n\" >> /etc/dhcpcd.conf
            fi"
            pi_sudo "dhcpcd -k ${WAN_IFACE} 2>/dev/null || true"

            pi_sudo "systemctl disable --now systemd-networkd-wait-online.service || true"

            # Netplan: only disable DHCP on the trunk NIC. Do not move other
            # yaml files and do not set a global renderer (that kills NM Wi-Fi).
            pi_sudo "mkdir -p /etc/netplan
                rm -f /etc/netplan/99-bf-network-disable.yaml
                cat > /etc/netplan/60-bf-uplink-no-default.yaml <<EOF
# bf-network: ${WAN_IFACE} is a VLAN parent only; Wi-Fi stays as-is
network:
  version: 2
  ethernets:
    ${WAN_IFACE}:
      dhcp4: false
      dhcp6: false
      optional: true
EOF
                chmod 600 /etc/netplan/60-bf-uplink-no-default.yaml
                netplan generate || true"

            if pi_ssh "systemctl list-unit-files NetworkManager.service 2>/dev/null | grep -q NetworkManager.service"; then
                pi_sudo "nmcli device set ${WAN_IFACE} managed no 2>/dev/null || true"
                pi_sudo "nmcli device disconnect ${WAN_IFACE} 2>/dev/null || true"
            fi

            pi_sudo "systemctl enable systemd-networkd"
            pi_sudo "systemctl start systemd-networkd"
            pi_sudo "networkctl reload"
            pi_sudo "networkctl reconfigure ${WAN_IFACE}"
            ;;
    esac

    if [ "${PI_DEFAULT_ROUTE_SOURCE,,}" != "wifi" ]; then
        case "${TARGET_HOST_KIND,,}" in
        pi|raspi|raspberry)
            pi_sudo "bash -s" <<REMOTE
set -e
f=/etc/dhcpcd.conf
grep -q 'bf-network wifi metric' "\$f" 2>/dev/null && exit 0
cat >> "\$f" <<EOF

# bf-network wifi metric
interface ${PI_WIFI_IFACE:-wlan0}
metric ${PI_WIFI_ROUTE_METRIC:-600}
EOF
REMOTE
            ;;
        esac
    fi

    pi_sudo "ip link show ${WAN_IFACE} || true"
    pi_sudo "networkctl status ${WAN_IFACE} || true"

    # Drop leftover VLAN NICs from an earlier run so they cannot steal
    # routes/DNS mid-install. Do not tear down management if SSH is already
    # using that address.
    if [ "$PI_WIFI_IP" != "$PORTAL_IP" ]; then
        pi_sudo "for n in \$(ls /sys/class/net 2>/dev/null | grep '^${WAN_IFACE}\\.' || true); do ip link delete \"\$n\" 2>/dev/null || true; done"
    else
        echo "SSH is ${PORTAL_IP}; leaving ${WAN_IFACE}.${MANAGEMENT_VLAN} in place."
    fi

    rm -rf "$tmpdir"

    if ! pi_ssh "echo still_connected"; then
        die "Lost SSH to $PI_WIFI_IP after networkd change. Use the console; do not re-run until Wi-Fi is back."
    fi

    # networkd DNS= on eth0.99 is ignored without systemd-resolved.
    # NM owns /etc/resolv.conf and leaves it empty → dig/docker use [::1]:53.
    info "Pin host resolv.conf to public DNS (Pi itself, not clients)"
    pi_sudo "chattr -i /etc/resolv.conf 2>/dev/null || true"
    pi_sudo "rm -f /etc/resolv.conf"
    pi_sudo "printf 'nameserver 8.8.8.8\\nnameserver 1.1.1.1\\n' > /etc/resolv.conf"
    pi_sudo "chattr +i /etc/resolv.conf"
    pi_sudo "mkdir -p /etc/docker"
    # scp a real file instead of printf-escaping through pi_sudo: the old
    # approach wrote literal backslashes, leaving invalid JSON that would stop
    # dockerd on its next restart.
    local daemon_json daemon_sh
    daemon_json="$(mktemp)"
    daemon_sh="$(mktemp)"
    cat > "$daemon_json" <<EOF
{
  "dns": ["8.8.8.8", "1.1.1.1"],
  "log-driver": "json-file",
  "log-opts": {
    "max-size": "${DOCKER_LOG_MAX_SIZE:-10m}",
    "max-file": "${DOCKER_LOG_MAX_FILE:-3}"
  }
}
EOF
    cat > "$daemon_sh" <<'EOF'
set -e
if python3 -c 'import json; json.load(open("/etc/docker/daemon.json"))' 2>/dev/null; then
  rm -f /tmp/bf-docker-daemon.json
  echo "daemon.json valid; keeping existing file"
else
  mv /tmp/bf-docker-daemon.json /etc/docker/daemon.json
  chmod 644 /etc/docker/daemon.json
  echo "daemon.json installed"
fi
EOF
    pi_scp_to "$daemon_json" /tmp/bf-docker-daemon.json
    pi_scp_to "$daemon_sh" /tmp/bf-docker-daemon.sh
    rm -f "$daemon_json" "$daemon_sh"
    pi_sudo "bash /tmp/bf-docker-daemon.sh && rm -f /tmp/bf-docker-daemon.sh"
    pi_sudo "systemctl reload docker 2>/dev/null || systemctl restart docker 2>/dev/null || true"
}

# Create VLAN NICs (management first, then user/wired/ISP). Called at the
# very end so mid-install apt/DNS stays on Wi-Fi.
apply_pi_vlan_interfaces() {
    : "${WAN_IFACE:?WAN_IFACE is not set}"
    : "${MANAGEMENT_VLAN:?MANAGEMENT_VLAN is not set}"

    if step_done "pi_vlan_ifaces"; then
        echo "Skipping completed step: VLAN interfaces on ${WAN_IFACE}"
        return 0
    fi

    info "Creating VLAN interfaces on ${WAN_IFACE} (end of install)"

    local tmpdir vlan i vid addr is_isp_vlan
    local -a all_pi_vlans=("$MANAGEMENT_VLAN" "${VLAN_LIST[@]}" "$WIRED_VLAN")
    for i in $(printf '%s\n' "${!ISP_NAMES[@]}" | sort -n); do
        all_pi_vlans+=("$(isp_vlan_id "$i")")
    done
    # VLAN 1 is unused native / UniFi Default. Never create ${WAN_IFACE}.1.
    local -a _filtered=()
    for vlan in "${all_pi_vlans[@]}"; do
        [ "$vlan" = "1" ] && continue
        _filtered+=("$vlan")
    done
    all_pi_vlans=("${_filtered[@]}")

    tmpdir="$(mktemp -d)"

    {
        echo "[Match]"
        echo "Name=$WAN_IFACE"
        echo
        echo "[Network]"
        echo "DHCP=no"
        echo "LinkLocalAddressing=no"
        echo "ConfigureWithoutCarrier=yes"
        for vlan in "${all_pi_vlans[@]}"; do
            echo "VLAN=${WAN_IFACE}.${vlan}"
        done
    } > "$tmpdir/00-bf-uplink.network"

    for vlan in "${all_pi_vlans[@]}"; do
        cat > "$tmpdir/11-vlan-${vlan}.netdev" <<EOF
[NetDev]
Name=${WAN_IFACE}.${vlan}
Kind=vlan

[VLAN]
Id=$vlan
EOF
        addr="${LOCAL_BASE}.${vlan}.${PORTAL_IP_BYTE}/24"
        is_isp_vlan=0
        for i in $(printf '%s\n' "${!ISP_NAMES[@]}" | sort -n); do
            if [ "$vlan" = "$(isp_vlan_id "$i")" ]; then
                is_isp_vlan=1
                break
            fi
        done

        if [ "$is_isp_vlan" -eq 1 ]; then
            cat > "$tmpdir/21-vlan-${vlan}.network" <<EOF
[Match]
Name=${WAN_IFACE}.${vlan}

[Network]
# Address deferred until finalize_pi_isp_mdns_interfaces
ConfigureWithoutCarrier=yes
EOF
        else
            cat > "$tmpdir/21-vlan-${vlan}.network" <<EOF
[Match]
Name=${WAN_IFACE}.${vlan}

[Network]
Address=${addr}
ConfigureWithoutCarrier=yes
EOF
        fi

        if [ "$vlan" = "$MANAGEMENT_VLAN" ]; then
            # Address + DNS only. Gateway is added by
            # apply_pi_mgmt_default_route at the very end of install.
            cat >> "$tmpdir/21-vlan-${vlan}.network" <<EOF
MACVLAN=macvlan-dns
DNS=8.8.8.8
DNS=1.1.1.1
EOF
        fi
    done

    cat > "$tmpdir/45-macvlan-dns.netdev" <<EOF
[NetDev]
Name=macvlan-dns
Kind=macvlan

[MACVLAN]
Mode=bridge
EOF

    cat > "$tmpdir/55-macvlan-dns.network" <<EOF
[Match]
Name=macvlan-dns

[Network]
Address=${HIJACK_DNS_IP}/32
LinkLocalAddressing=no
EOF

    for file in "$tmpdir"/*; do
        local base
        base="$(basename "$file")"
        echo "Copying $base to server..."
        pi_scp_to "$file" "/tmp/$base"
        pi_sudo "mv /tmp/$base /etc/systemd/network/$base"
    done
    rm -rf "$tmpdir"

    pi_sudo "find /etc/systemd/network -type f -exec chown root:root {} +"
    pi_sudo "find /etc/systemd/network -type f -exec chmod 644 {} +"
    pi_sudo "networkctl reload || true"
    pi_sudo "networkctl reconfigure ${WAN_IFACE} || true"
    for vlan in "${all_pi_vlans[@]}"; do
        pi_sudo "networkctl reconfigure ${WAN_IFACE}.${vlan} || true"
        pi_sudo "ip addr show ${WAN_IFACE}.${vlan} || true"
    done

    if ! pi_ssh "ip link show ${WAN_IFACE}.${MANAGEMENT_VLAN} >/dev/null 2>&1"; then
        die "Did not create ${WAN_IFACE}.${MANAGEMENT_VLAN}."
    fi
    complete_step "pi_vlan_ifaces"
}

# Last networkd change: default via the first switch on VLAN 99.
# Doing this earlier steals the host default from Wi-Fi and breaks apt.
apply_pi_mgmt_default_route() {
    : "${WAN_IFACE:?WAN_IFACE is not set}"
    : "${MANAGEMENT_VLAN:?MANAGEMENT_VLAN is not set}"

    if step_done "pi_mgmt_default_route"; then
        echo "Skipping completed step: management default route"
        return 0
    fi

    if [ "${PI_DEFAULT_ROUTE_SOURCE,,}" = "wifi" ] || [ -z "${PI_DEFAULT_ROUTE_GW:-}" ]; then
        echo "Pi default stays on Wi-Fi; not adding Gateway= on ${WAN_IFACE}.${MANAGEMENT_VLAN}."
        complete_step "pi_mgmt_default_route"
        return 0
    fi

    info "Adding Gateway=${PI_DEFAULT_ROUTE_GW} on ${WAN_IFACE}.${MANAGEMENT_VLAN}"

    local unit="/etc/systemd/network/21-vlan-${MANAGEMENT_VLAN}.network"
    if ! pi_ssh "test -f $unit"; then
        echo "No $unit yet; skipping management default route."
        complete_step "pi_mgmt_default_route"
        return 0
    fi

    local tmp
    tmp="$(mktemp)"
    cat > "$tmp" <<EOF
#!/bin/bash
set -euo pipefail
f='$unit'
if grep -q '^Gateway=' "\$f"; then
    echo "Gateway already present in \$f"
    exit 0
fi
printf '\n[Route]\nGateway=${PI_DEFAULT_ROUTE_GW}\nMetric=${PI_DEFAULT_ROUTE_METRIC:-100}\n' >> "\$f"
networkctl reload || true
networkctl reconfigure ${WAN_IFACE}.${MANAGEMENT_VLAN} || true
ip route show default || true
EOF
    pi_scp_to "$tmp" "/tmp/bf-add-mgmt-gw.sh"
    rm -f "$tmp"
    pi_sudo "bash /tmp/bf-add-mgmt-gw.sh && rm -f /tmp/bf-add-mgmt-gw.sh"
    complete_step "pi_mgmt_default_route"
}

detect_target_docker_arch() {
    local machine
    machine="$(pi_ssh "uname -m" | tr -d '\r\n')"
    case "$machine" in
        x86_64|amd64) echo "amd64" ;;
        aarch64|arm64) echo "arm64" ;;
        *)
            case "${TARGET_HOST_KIND,,}" in
                ubuntu|intel|pc) echo "amd64" ;;
                *) echo "arm64" ;;
            esac
            ;;
    esac
}

# Cloned docker-compose.yml pins FreeRADIUS to arm64v8. That cannot run on
# Intel/AMD Ubuntu (exec /entrypoint.sh: exec format error).
patch_freeradius_image_for_target() {
    local arch q_repo tmp_patch image platform
    arch="$(detect_target_docker_arch)"
    q_repo="$(shell_quote "$PI_REPO_DIR")"

    if [ "$arch" = "amd64" ]; then
        image="freeradius/freeradius-dev:v3.2.x"
        platform="linux/amd64"
    else
        image="freeradius/freeradius-dev:arm64v8-v3.2.x"
        platform="linux/arm64"
    fi

    info "Setting FreeRADIUS image for ${arch}: ${image} (${platform})"

    tmp_patch="$(mktemp)"
    cat > "$tmp_patch" <<'PYEOF'
#!/usr/bin/env python3
import re
import sys
from pathlib import Path

image, platform = sys.argv[1], sys.argv[2]
path = Path("docker-compose.yml")
text = path.read_text()

new_text, n = re.subn(
    r"(?m)^([ \t]+)image:\s*freeradius/[^\n]+\n(?:[ \t]+platform:[^\n]+\n)?",
    rf"\1image: {image}\n\1platform: {platform}\n",
    text,
    count=1,
)
if n != 1:
    raise SystemExit(f"freeradius image line not found or patched {n} times")

if new_text != text:
    path.write_text(new_text)
    print(f"CHANGED {image} {platform}")
else:
    print(f"UNCHANGED {image} {platform}")
PYEOF

    pi_scp_to "$tmp_patch" "/tmp/bf-patch-freeradius-arch.py"
    rm -f "$tmp_patch"
    pi_sudo "cd $q_repo && python3 /tmp/bf-patch-freeradius-arch.py \
        $(shell_quote "$image") $(shell_quote "$platform") && \
        rm -f /tmp/bf-patch-freeradius-arch.py" \
        || die "Failed to set the FreeRADIUS image for ${arch}."
}

install_switch_terminal_static_assets() {
    info "Installing switch-terminal static assets (xterm + socket.io client)"

    local q_repo static_root
    q_repo="$(shell_quote "$PI_REPO_DIR")"
    static_root="$PI_REPO_DIR/captive-portal/app/static/vendor"

    pi_sudo "mkdir -p \
        $(shell_quote "$static_root/xterm") \
        $(shell_quote "$static_root/socket.io")"

    # Pin versions so installs are reproducible
    pi_sudo "curl -fsSL -o $(shell_quote "$static_root/xterm/xterm.js") \
        https://cdn.jsdelivr.net/npm/@xterm/xterm@5.5.0/lib/xterm.js"
    pi_sudo "curl -fsSL -o $(shell_quote "$static_root/xterm/xterm.css") \
        https://cdn.jsdelivr.net/npm/@xterm/xterm@5.5.0/css/xterm.css"
    pi_sudo "curl -fsSL -o $(shell_quote "$static_root/xterm/xterm-addon-fit.js") \
        https://cdn.jsdelivr.net/npm/@xterm/addon-fit@0.10.0/lib/addon-fit.js"
    pi_sudo "curl -fsSL -o $(shell_quote "$static_root/socket.io/socket.io.min.js") \
        https://cdn.jsdelivr.net/npm/socket.io-client@4.7.5/dist/socket.io.min.js"

    pi_sudo "chown -R $(shell_quote "$PI_USER"):$(shell_quote "$PI_USER") $(shell_quote "$PI_REPO_DIR/captive-portal/app/static/vendor")"
    echo "Switch-terminal vendor assets installed under static/vendor/"
}

patch_repo_for_install() {
    info "Patching bf-network repository for this target host user and generated values"

    local q_repo
    q_repo="$(shell_quote "$PI_REPO_DIR")"

    info "1"

    pi_sudo "set -x; cd $q_repo && if [ -f docker-compose.yml ]; then sed -i -E 's#[^[:space:]]+(/[.]ssh:/(keys|config):ro)#/home/${PI_USER}\1#g' docker-compose.yml; else echo 'Skipping compose key-mount patch; docker-compose.yml missing'; fi"
    info "2"
    pi_sudo "set -x; cd $q_repo && if [ -f docker-compose.yml ]; then sed -i \"s|SWITCH_KEY_PATH: /keys/id_rsa|SWITCH_KEY_PATH: \\\${SWITCH_KEY_PATH:-/keys/id_rsa}|g\" docker-compose.yml; fi"
    info "3"
    pi_sudo "set -x; cd $q_repo && if [ -f docker-compose.yml ]; then sed -i \"s|WATCHDOG_SWITCH_KEY_PATH: /keys/id_rsa|WATCHDOG_SWITCH_KEY_PATH: \\\${SWITCH_KEY_PATH:-/keys/id_rsa}|g\" docker-compose.yml; fi"
    info "4"
    pi_sudo "set -x; cd $q_repo && if [ -f docker-compose.yml ]; then sed -i \"s|WATCHDOG_PEER_SSH_KEY: /keys/id_rsa|WATCHDOG_PEER_SSH_KEY: \\\${SWITCH_KEY_PATH:-/keys/id_rsa}|g\" docker-compose.yml; fi"
    info "5"

    # Portal services (uid 1000) write to these bind-mounted dirs; docker would
    # otherwise create missing host dirs as root:root and writes would fail.
    pi_sudo "cd $q_repo && mkdir -p captive-portal/data/nat-parser scripts/scriptdata shared/restart-queue && chown 1000:1000 captive-portal/data/nat-parser scripts/scriptdata shared/restart-queue || echo 'Skipping portal writable data dirs'"

    # peers.json in the repository carries the previous site's VLAN interfaces;
    # start empty so the reflector stays idle until the first VLAN-config save.
    # Older trees (and some pinned SHAs) have no mdns/ directory — do not abort.
    pi_sudo "cd $q_repo && if [ -d mdns ]; then
        printf '{}\n' > mdns/peers.json && chown $PI_USER:$PI_USER mdns/peers.json
      elif [ -f docker-compose.yml ] && grep -qE '(^|[[:space:]\"'\''=])mdns/' docker-compose.yml; then
        mkdir -p mdns && printf '{}\n' > mdns/peers.json && chown $PI_USER:$PI_USER mdns/peers.json
      else
        echo 'Skipping mdns/peers.json — this repository tree has no mdns directory'
      fi"

    # The tunnel entrypoint in the repository defaults to /keys/oracle_rsa and fixed reverse ports.
    # This installer intentionally uses the same mounted key path as switch automation and the
    # remote HTTPS tunnel port entered above.

    # Patch the reverse-tunnel entrypoint so the Pi opens the selected VPS
    # local HTTPS port, instead of any repository default such as 9443. Do this
    # with a copied Python script rather than nested sed inside pi_sudo; the
    # latter is too fragile because pi_sudo already wraps the command in bash -lc.
    local tmp_tunnel_patch
    tmp_tunnel_patch="$(mktemp)"
    cat > "$tmp_tunnel_patch" <<'PYEOF'
#!/usr/bin/env python3
import re
import sys
from pathlib import Path

repo_dir, key_path, port = sys.argv[1:4]
path = Path(repo_dir) / "captive-portal" / "tunnel-entrypoint.sh"

if not path.exists():
    print(f"tunnel patch: {path} does not exist; skipping")
    raise SystemExit(0)

text = path.read_text()
text = text.replace("/keys/oracle_rsa", key_path)
text = text.replace("127.0.0.1:9443:localhost:443", f"127.0.0.1:{port}:localhost:443")
text = text.replace("-R 9443:localhost:443", f"-R {port}:localhost:443")
text = re.sub(r"(?<![0-9])9443:localhost:443", f"{port}:localhost:443", text)
path.write_text(text)
print(f"tunnel patch: updated {path} for reverse HTTPS port {port}")
PYEOF
    pi_scp_to "$tmp_tunnel_patch" "/tmp/bf-patch-tunnel.py"
    rm -f "$tmp_tunnel_patch"
    pi_sudo "python3 /tmp/bf-patch-tunnel.py $q_repo $(shell_quote "$ORACLE_VPS_SSH_KEY_PATH") $(shell_quote "$ORACLE_VPS_HTTPS_PORT") && rm -f /tmp/bf-patch-tunnel.py"

    # Make NPM fully automatic and allow npm-setup to read the DNS-01 certificate
    # issued under ./npm/letsencrypt. Copy a small patcher to the Pi instead of
    # embedding Python inside the remote sudo shell command.
    local tmp_compose_patch
    tmp_compose_patch="$(mktemp)"
    cat > "$tmp_compose_patch" <<'PYEOF'
#!/usr/bin/env python3
from pathlib import Path

path = Path('docker-compose.yml')
text = path.read_text()

npm_marker = '  npm:\n    image: jc21/nginx-proxy-manager:latest\n'
import re

# Do not pass INITIAL_ADMIN_* — current NPM :latest crashes:
#   ReferenceError: email is not defined  (setup.js)
text = re.sub(
    r'\n[ \t]+INITIAL_ADMIN_EMAIL:.*',
    '',
    text,
)
text = re.sub(
    r'\n[ \t]+INITIAL_ADMIN_PASSWORD:.*',
    '',
    text,
)

setup_volume = '      - ./npm/setup.py:/setup.py:ro\n'
if setup_volume in text and '      - ./npm/letsencrypt:/etc/letsencrypt:ro\n' not in text:
    text = text.replace(
        setup_volume,
        setup_volume + '      - ./npm/letsencrypt:/etc/letsencrypt:ro\n',
        1,
    )

path.write_text(text)
print('compose patch: updated docker-compose.yml for automatic NPM setup')
PYEOF
    pi_scp_to "$tmp_compose_patch" "/tmp/bf-patch-compose.py"
    rm -f "$tmp_compose_patch"
    pi_sudo "cd $q_repo && python3 /tmp/bf-patch-compose.py && rm -f /tmp/bf-patch-compose.py"

    # Make Kea lease timers configurable from .env if the generator still has the older constants.
    pi_sudo "cd $q_repo && if [ -f scripts/generate-kea-config.py ]; then
        cat > /tmp/fix-kea.sed << 'SEOF'
s/\"renew-timer\": 300,/\"renew-timer\": int(os.environ.get(\"KEA_RENEW_TIMER\", \"300\")),/
s/\"rebind-timer\": 480,/\"rebind-timer\": int(os.environ.get(\"KEA_REBIND_TIMER\", \"480\")),/
s/\"valid-lifetime\": 600,/\"valid-lifetime\": int(os.environ.get(\"KEA_VALID_LIFETIME\", \"600\")),/
SEOF
        sed -i -f /tmp/fix-kea.sed scripts/generate-kea-config.py
        rm -f /tmp/fix-kea.sed
      else
        echo 'Skipping Kea timer patch; scripts/generate-kea-config.py not in this tree'
      fi"
    patch_freeradius_image_for_target
    unset 'COMPLETED_STEPS[pi_compose_up]'


}

ensure_kea_lfc_path() {
    # Keep the Kea cleanup command independent of the binary's absolute path.
    # Older installer versions replaced /usr/sbin/kea-lfc with a nested
    # "sh -c" wrapper containing $LFC. Because the whole Kea service already
    # runs inside a single-quoted sh -c command, that nested wrapper can break
    # the shell program and make the container restart continuously. Rewrite
    # the complete cleanup stanza to one canonical, Compose-safe form instead.
    local q_repo tmp_lfc_patch changed
    q_repo="$(shell_quote "$PI_REPO_DIR")"

    info "Normalizing Kea lease cleanup command"
    echo "Kea LFC repair revision: $KEA_LFC_FIX_REV"

    tmp_lfc_patch="$(mktemp)"
    cat > "$tmp_lfc_patch" <<'PYEOF'
#!/usr/bin/env python3
import re
from pathlib import Path

path = Path("docker-compose.yml")
text = path.read_text()

# Match the whole cleanup stanza, not just the executable token. This repairs
# both the original hard-coded path and the broken nested sh -c/$LFC wrapper
# produced by older installer revisions.
pattern = re.compile(
    r'(?ms)^(?P<i>[ \t]*)echo "\$\(date -Iseconds\) kea-lfc: running lease file cleanup" >&2\n'
    r'(?P<body>.*?)'
    r'^(?P<s>[ \t]*)sleep \$\{LFC_INTERVAL:-300\}\n'
)

m = pattern.search(text)
if not m:
    raise SystemExit(
        "kea-lfc patch: could not locate the lease cleanup stanza in docker-compose.yml"
    )

i = m.group("i")
s = m.group("s")
replacement = (
    f'{i}echo "$(date -Iseconds) kea-lfc: running lease file cleanup" >&2\n'
    f'{i}if command -v kea-lfc >/dev/null 2>&1; then\n'
    f'{i}  kea-lfc -4 \\\n'
    f'{i}    -c /kea/config/dhcp4.json \\\n'
    f'{i}    -p /usr/local/var/run/kea/kea-lfc.pid \\\n'
    f'{i}    -x /kea/leases/kea-leases4.csv.1 \\\n'
    f'{i}    -i /kea/leases/kea-leases4.csv.2 \\\n'
    f'{i}    -o /kea/leases/kea-leases4.csv.3 \\\n'
    f'{i}    -f /kea/leases/kea-leases4.csv.4 || true\n'
    f'{i}else\n'
    f'{i}  echo "$(date -Iseconds) kea-lfc: binary not found in PATH; skipping cleanup" >&2\n'
    f'{i}fi\n'
    f'{s}fi\n'
    f'{s}sleep ${{LFC_INTERVAL:-300}}\n'
)

new_text = text[:m.start()] + replacement + text[m.end():]

# Validate the normalized text here, inside Python, rather than sending grep
# expressions containing nested quotes through ssh -> sudo -> bash -lc.
bad_markers = (
    "/usr/sbin/kea-lfc",
    'LFC="$$(command -v kea-lfc',
    "$$LFC",
)
for marker in bad_markers:
    if marker in new_text:
        raise SystemExit(f"kea-lfc patch: stale broken marker remains: {marker}")

required_markers = (
    "if command -v kea-lfc >/dev/null 2>&1; then",
    "kea-lfc -4 \\",
    "-p /usr/local/var/run/kea/kea-lfc.pid \\",
    "binary not found in PATH; skipping cleanup",
)
for marker in required_markers:
    if marker not in new_text:
        raise SystemExit(f"kea-lfc patch: required normalized marker missing: {marker}")

changed = new_text != text
if changed:
    path.write_text(new_text)
    print("CHANGED")
else:
    print("UNCHANGED")
PYEOF

    pi_scp_to "$tmp_lfc_patch" "/tmp/bf-normalize-kea-lfc.py"
    rm -f "$tmp_lfc_patch"

    changed="$(pi_sudo "cd $q_repo && python3 /tmp/bf-normalize-kea-lfc.py; rc=\$?; rm -f /tmp/bf-normalize-kea-lfc.py; exit \$rc")" \
        || die "Failed to normalize the Kea lease cleanup command."

    if printf '%s\n' "$changed" | grep -q '^CHANGED$'; then
        echo "Kea lease cleanup command repaired."
        unset 'COMPLETED_STEPS[pi_compose_up]'
        state_save
    else
        echo "Kea lease cleanup command already normalized."
    fi

    # The normalizer validates the exact stale/required markers itself. Keeping
    # that validation in Python avoids nested quote handling through SSH.

    # Parse the final Compose file now, before starting/restarting Kea. This
    # catches quoting/YAML mistakes in the repaired entrypoint immediately.
    pi_sudo "cd $q_repo && if docker compose version >/dev/null 2>&1; then \
        docker compose config >/dev/null; \
      else \
        docker-compose config >/dev/null; \
      fi" || die "docker-compose.yml is invalid after the Kea LFC repair."
}

install_fixed_npm_setup_py() {
    info "Using repository npm/setup.py"

    local q_repo
    q_repo="$(shell_quote "$PI_REPO_DIR")"

    
    pi_sudo "cd $q_repo && test -f npm/setup.py" \
        || die "Repository npm/setup.py not found; clone the repo first."
    
    # Optional sanity check and permissions.
    pi_sudo "cd $q_repo && python3 -m py_compile npm/setup.py"
    
    pi_sudo "cd $q_repo && chmod 755 npm/setup.py && chown $PI_USER:$PI_USER npm/setup.py"
    
    pi_sudo "cd $q_repo && docker compose run --rm npm-setup"
    
    pi_sudo "cd $q_repo && docker compose restart npm"
    
}

wipe_pi_docker_data() {
    local q_repo
    q_repo="$(shell_quote "$PI_REPO_DIR")"

    info "Wiping bf-network Docker containers and volumes on the target host (clean DB)"

    # Stop and remove containers, networks, and named volumes declared in compose
    pi_sudo "cd $q_repo && if docker compose version >/dev/null 2>&1; then
        docker compose down --remove-orphans -v || true
      else
        docker-compose down --remove-orphans -v || true
      fi"

    # Project-named volumes sometimes remain; remove any that still match the project
    pi_sudo "cd $q_repo && project=\$(basename \"$PI_REPO_DIR\" | tr '[:upper:]' '[:lower:]' | tr -cd 'a-z0-9_-')
      docker volume ls -q | while read -r vol; do
        case \"\$vol\" in
          \${project}_*|bf-network_*|*captive*|*postgres*|*pihole*)
            echo \"Removing volume: \$vol\"
            docker volume rm -f \"\$vol\" 2>/dev/null || true
            ;;
        esac
      done"

    # Bind-mounted state that can reintroduce old data (adjust paths if your compose differs)
    pi_sudo "cd $q_repo && rm -rf \
        kea/leases/* \
        kea/sockets/* \
        captive-portal/redis-data/* \
        npm/data/* \
        pihole/etc-pihole/* \
        pihole/etc-dnsmasq.d/* \
        2>/dev/null || true"

    echo "Docker volumes and local bind-mount data cleared."
}


seed_isp_routers() {
    local q_repo="$1"

    info "Seeding isp_routers and VLAN → ISP mappings"

    local i
    for i in "${!ISP_NAMES[@]}"; do
        if [ -z "${ISP_SWITCH_HOST[$i]:-}" ] && answer_exists "isp_${i}_switch_host"; then
            ISP_SWITCH_HOST[$i]="${SAVED_ANSWERS[isp_${i}_switch_host]}"
        fi
        if [ -z "${ISP_SWITCH_PORT[$i]:-}" ] && answer_exists "isp_${i}_switch_port"; then
            ISP_SWITCH_PORT[$i]="${SAVED_ANSWERS[isp_${i}_switch_port]}"
        fi
    done

    declare -A VLAN_ISP_INDEX=()
    local vlan ans idx
    for vlan in "${VLAN_LIST[@]}"; do
        ans="${SAVED_ANSWERS[vlan_${vlan}_isp]:-}"
        if ! [[ "$ans" =~ ^[0-9]+$ ]] || [ "$ans" -lt 1 ] || [ "$ans" -gt "${#ISP_NAMES[@]}" ]; then
            die "Missing/invalid ISP choice for VLAN $vlan (expected key vlan_${vlan}_isp)"
        fi
        VLAN_ISP_INDEX[$vlan]=$((ans - 1))
    done

        local sql name subnet vlan_id switch_host switch_port gateway_ip isp_name display
    sql="$(mktemp)"

    echo
    echo "========== seed_isp_routers DEBUG =========="
    echo "VLAN_LIST=${VLAN_LIST[*]}"
    echo "ISP_NAMES:"
    for i in "${!ISP_NAMES[@]}"; do
        echo "  [$i] name='${ISP_NAMES[$i]}' net='${ISP_NETWORK_PORTION[$i]:-}' gw='${ISP_GW[$i]:-}'"
    done
    echo "VLAN → ISP index:"
    for vlan in "${VLAN_LIST[@]}"; do
        echo "  vlan $vlan  ans='${SAVED_ANSWERS[vlan_${vlan}_isp]:-}'  idx='${VLAN_ISP_INDEX[$vlan]}'  isp='${ISP_NAMES[${VLAN_ISP_INDEX[$vlan]}]}'"
    done
    echo "==========================================="

    {
        echo "BEGIN;"
        echo "SELECT 'before' AS stage, id, name, vlan_id FROM isp_routers;"
        echo "SELECT 'before' AS stage, id, status, vlan_id, display_name, isp_router_id FROM vlan_mappings ORDER BY vlan_id;"

        for i in "${!ISP_NAMES[@]}"; do
            name="${ISP_NAMES[$i]}"
            subnet="${ISP_NETWORK_PORTION[$i]}.0/24"
            vlan_id="$(isp_vlan_id "$i")"
            switch_host="${ISP_SWITCH_HOST[$i]:-}"
            switch_port="${ISP_SWITCH_PORT[$i]:-}"
            gateway_ip="${ISP_GW[$i]:-}"

            printf "INSERT INTO isp_routers (
  name, subnet, vlan_id, gateway_ip, switch_port, switch_host,
  dhcp_snooping_trust, nat_logger_type, created_at
) VALUES (
  %s, %s, %s, %s, %s, %s,
  TRUE, 'none', NOW()
)
ON CONFLICT (name) DO UPDATE SET
  subnet      = EXCLUDED.subnet,
  vlan_id     = EXCLUDED.vlan_id,
  gateway_ip  = EXCLUDED.gateway_ip,
  switch_port = EXCLUDED.switch_port,
  switch_host = EXCLUDED.switch_host;\n" \
                "$(sql_quote "$name")" \
                "$(sql_quote "$subnet")" \
                "$vlan_id" \
                "$(sql_quote "$gateway_ip")" \
                "$(sql_quote_or_null "$switch_port")" \
                "$(sql_quote_or_null "$switch_host")"
        done

        echo "SELECT 'after_isp_insert' AS stage, id, name, vlan_id FROM isp_routers;"

        for vlan in "${VLAN_LIST[@]}"; do
            idx="${VLAN_ISP_INDEX[$vlan]}"
            isp_name="${ISP_NAMES[$idx]}"
            display="${SAVED_ANSWERS[vlan_${vlan}_name]:-VLAN${vlan}}"
            # status is a canonical lowercase key; mixed case here caused duplicate rows on VLAN-config saves
            status="${display,,}"
            ssid="${SAVED_ANSWERS[vlan_${vlan}_ssid]:-}"

            echo "-- vlan $vlan → isp '$isp_name' (index $idx)"

            printf "INSERT INTO vlan_mappings (
  status, vlan_id, display_name, ssid, wired_enabled, require_password, isp_router_id
)
SELECT %s, %s, %s, %s, TRUE, TRUE,
       (SELECT id FROM isp_routers WHERE name = %s)
WHERE NOT EXISTS (SELECT 1 FROM vlan_mappings WHERE vlan_id = %s);\n" \
                "$(sql_quote "$status")" \
                "$vlan" \
                "$(sql_quote "$display")" \
                "$(sql_quote_or_null "$ssid")" \
                "$(sql_quote "$isp_name")" \
                "$vlan"

            printf "UPDATE vlan_mappings
SET status = %s,
    display_name = %s,
    ssid = %s,
    isp_router_id = (SELECT id FROM isp_routers WHERE name = %s)
WHERE vlan_id = %s;\n" \
                "$(sql_quote "$status")" \
                "$(sql_quote "$display")" \
                "$(sql_quote_or_null "$ssid")" \
                "$(sql_quote "$isp_name")" \
                "$vlan"

            printf "SELECT 'vlan_%s' AS stage, id, vlan_id, status, isp_router_id,
       (SELECT id FROM isp_routers WHERE name = %s) AS looked_up_isp_id
FROM vlan_mappings WHERE vlan_id = %s;\n" \
                "$vlan" \
                "$(sql_quote "$isp_name")" \
                "$vlan"
        done

        echo "SELECT 'after' AS stage, id, status, vlan_id, display_name, isp_router_id FROM vlan_mappings ORDER BY vlan_id;"
        echo "COMMIT;"
    } > "$sql"

    echo
    echo "========== GENERATED SQL ($sql) =========="
    cat -n "$sql"
    echo "=========================================="

    pi_sudo "cd $q_repo && for i in \$(seq 1 30); do
      docker compose exec -T db pg_isready -U portal_user -d captive_portal >/dev/null 2>&1 && exit 0
      sleep 2
    done; exit 1"

    pi_scp_to "$sql" /tmp/seed_isp_routers.sql
    pi_sudo "cd $q_repo && \
      docker cp /tmp/seed_isp_routers.sql captive-portal-db:/tmp/seed_isp_routers.sql && \
      docker compose exec -T db \
        psql -U portal_user -d captive_portal -v ON_ERROR_STOP=1 -e -f /tmp/seed_isp_routers.sql && \
      docker compose exec -T db rm -f /tmp/seed_isp_routers.sql && \
      rm -f /tmp/seed_isp_routers.sql"

    echo
    echo "========== TABLES AFTER SEED =========="
    echo "See SELECT 'after' output above (dump skipped to avoid ssh quoting)."
    echo "======================================="

    local nulls
    nulls="$(pi_ssh "cd $q_repo && docker compose exec -T db psql -U portal_user -d captive_portal -tAc \
      \"SELECT count(*) FROM vlan_mappings WHERE vlan_id IN ($(IFS=,; echo "${VLAN_LIST[*]}")) AND isp_router_id IS NULL\"")"
    nulls="$(echo "$nulls" | tr -d '[:space:]')"
    echo "DEBUG seed_isp_routers: null isp_router_id count on user VLANs = '${nulls}'"
    if [ "${nulls:-1}" != "0" ]; then
        die "seed_isp_routers: ${nulls} vlan_mappings row(s) still have NULL isp_router_id"
    fi

    rm -f "$sql"
}

sql_quote() {
    # single-quote for SQL literals
    printf "'%s'" "$(printf '%s' "$1" | sed "s/'/''/g")"
}

sql_quote_or_null() {
    if [ -z "${1:-}" ]; then
        printf 'NULL'
    else
        sql_quote "$1"
    fi
}

configure_pi_backups() {
    if ! is_yes "$ENABLE_DB_BACKUPS"; then
        return 0
    fi

    info "Installing simple PostgreSQL backup cron job on target host"

    local tmpdir
    tmpdir="$(mktemp -d)"
    cat > "$tmpdir/bf-network-db-backup.sh" <<'EOF'
#!/bin/bash
set -euo pipefail
# These dumps are not encrypted and hold password hashes: root only.
umask 077
REPO_DIR="${BF_NETWORK_REPO_DIR:-/home/admin/bf-network}"
RETENTION_DAYS="${BACKUP_RETENTION_DAYS:-30}"
ENV_FILE="$REPO_DIR/.env"
BACKUP_DIR="$REPO_DIR/backups/postgres"
[ -f "$ENV_FILE" ] || exit 0
set -a
# shellcheck disable=SC1090
. "$ENV_FILE"
set +a
mkdir -p "$BACKUP_DIR"
STAMP="$(date +%Y%m%d-%H%M%S)"
if docker ps --format '{{.Names}}' | grep -qx 'captive-portal-db'; then
    docker exec captive-portal-db pg_dump -U "${DB_USER:-portal_user}" "${DB_NAME:-captive_portal}" | gzip > "$BACKUP_DIR/db-$STAMP.sql.gz"
    find "$BACKUP_DIR" -type f -name 'db-*.sql.gz' -mtime +"$RETENTION_DAYS" -delete
fi
EOF

    pi_scp_to "$tmpdir/bf-network-db-backup.sh" "/tmp/bf-network-db-backup.sh"
    pi_sudo "mv /tmp/bf-network-db-backup.sh /usr/local/sbin/bf-network-db-backup && chmod 755 /usr/local/sbin/bf-network-db-backup"
    pi_sudo "printf 'BF_NETWORK_REPO_DIR=%s\nBACKUP_RETENTION_DAYS=%s\n' $(shell_quote "$PI_REPO_DIR") $(shell_quote "$BACKUP_RETENTION_DAYS") > /etc/bf-network-backup.env"
    pi_sudo "cat > /etc/cron.d/bf-network-db-backup <<'EOF'
SHELL=/bin/bash
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
0 3 * * * root set -a; . /etc/bf-network-backup.env; set +a; /usr/local/sbin/bf-network-db-backup >/var/log/bf-network-db-backup.log 2>&1
EOF"
}

# ---------------------------------------------------------------------------
# Kea PostgreSQL schema (must match the Kea version in kea/Dockerfile)
# ---------------------------------------------------------------------------
reset_kea_schema() {
    local q_repo
    q_repo="$(shell_quote "$PI_REPO_DIR")"
    unset 'COMPLETED_STEPS[seed_isp_routers]'

    info "Stopping services that may hold DB connections"
    pi_sudo "cd $q_repo && docker compose stop npm web kea redis freeradius dns-parser dnsmasq-hijack nat-parser pihole tunnel rsyslog watchdog npm-setup || true"

    info "Ensuring db is up for schema reset"
    pi_sudo "cd $q_repo && docker compose up -d db"

    info "Terminating any remaining captive_portal sessions"
    pi_sudo "cd $q_repo && docker compose exec -T db psql -U portal_user -d captive_portal -v ON_ERROR_STOP=1 -c \"SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = current_database() AND pid <> pg_backend_pid();\""

    info "Dropping and recreating public schema"
    pi_sudo "cd $q_repo && docker compose exec -T db psql -U portal_user -d captive_portal -v ON_ERROR_STOP=1 -c \"DROP SCHEMA IF EXISTS public CASCADE; CREATE SCHEMA public; GRANT ALL ON SCHEMA public TO portal_user;\""
}
apply_portal_schema() {
    local q_repo sql_rel
    q_repo="$(shell_quote "$PI_REPO_DIR")"

    info "Ensuring portal PostgreSQL schema is present"

    sql_rel="$(pi_ssh "cd $q_repo && for f in \
        init-db.sql \
        web/init-db.sql \
        captive-portal/init-db.sql \
        app/init-db.sql \
        db/init-db.sql; do
            [ -f \"\$f\" ] && { printf '%s' \"\$f\"; break; }
        done")"

    if [ -z "$sql_rel" ]; then
        die "Could not find a portal init-db.sql file in the repository."
    fi

    info "Applying portal schema from $sql_rel"

    pi_sudo "cd $q_repo && docker cp $sql_rel captive-portal-db:/tmp/init-db.sql"

    if ! pi_sudo "cd $q_repo && docker compose exec -T db psql -U portal_user -d captive_portal -v ON_ERROR_STOP=1 -f /tmp/init-db.sql"; then
        pi_sudo "cd $q_repo && docker compose exec -T db rm -f /tmp/init-db.sql"
        die "Portal schema apply failed."
    fi

    pi_sudo "cd $q_repo && docker compose exec -T db rm -f /tmp/init-db.sql"
    echo "Portal schema applied successfully."
}

apply_kea_schema() {
    local q_repo="$1"
    local expected_version="29.0"

    info "Ensuring Kea PostgreSQL schema is present"

    # Wait for the database (failure here is fatal on purpose)
    pi_sudo "cd $q_repo && for i in \$(seq 1 30); do
        docker compose exec -T db pg_isready -U portal_user -d captive_portal >/dev/null 2>&1 && exit 0
        sleep 2
    done
    echo 'Database not ready' >&2
    exit 1" || die "Database not ready for Kea schema check"

    

    # ------------------------------------------------------------------
    # Safe probes – SQL lives on the Pi host, piped into the container
    # ------------------------------------------------------------------
    local tmp_sql

    # 1. Does schema_version exist?
    tmp_sql="$(mktemp)"
    cat > "$tmp_sql" <<'SQL'
SELECT EXISTS (
    SELECT 1 FROM information_schema.tables
    WHERE table_schema = 'public' AND table_name = 'schema_version'
);
SQL

    pi_scp_to "$tmp_sql" /tmp/check_schema_exists.sql
    rm -f "$tmp_sql"

    local table_exists
    table_exists=$(
        pi_ssh "cd $q_repo && cat /tmp/check_schema_exists.sql | \
            docker compose exec -T db \
            psql -U portal_user -d captive_portal -tA" \
            2>/dev/null | tr -d '[:space:]' || true
    )
    pi_ssh "rm -f /tmp/check_schema_exists.sql" 2>/dev/null || true

    # 2. Read the version (only if the table exists)
    local found=""
    if [ "$table_exists" = "t" ]; then
        tmp_sql="$(mktemp)"
        cat > "$tmp_sql" <<'SQL'
SELECT version || '.' || COALESCE(minor, 0) FROM schema_version LIMIT 1;
SQL
        pi_scp_to "$tmp_sql" /tmp/check_schema_version.sql
        rm -f "$tmp_sql"

        found=$(
            pi_ssh "cd $q_repo && cat /tmp/check_schema_version.sql | \
                docker compose exec -T db \
                psql -U portal_user -d captive_portal -tA" \
                2>/dev/null | tr -d '[:space:]' || true
        )
        pi_ssh "rm -f /tmp/check_schema_version.sql" 2>/dev/null || true
        
    fi

    echo "Kea schema_version table exists: ${table_exists:-no}"
    echo "Kea schema version found: '${found:-<empty>}' (expected $expected_version)"

    if [ "$found" = "$expected_version" ]; then
        echo "Kea schema already at $expected_version — skipping."
        return 0
    fi

    if [ -n "$found" ]; then
        echo "Kea schema version is '$found' (expected $expected_version) — recreating."
    else
        echo "Kea schema missing or incomplete — creating."
    fi

    # Kea must not be using the database while the schema is being recreated
    pi_sudo "cd $q_repo && docker compose stop kea >/dev/null 2>&1 || true"

    reset_kea_schema
    apply_portal_schema

    pi_sudo "cd $q_repo && docker cp kea/dhcpdb_create.pgsql captive-portal-db:/tmp/dhcpdb_create.pgsql"

    if ! pi_sudo "cd $q_repo && docker compose exec -T db \
            psql -U portal_user -d captive_portal -v ON_ERROR_STOP=1 \
            -f /tmp/dhcpdb_create.pgsql"; then
        pi_sudo "cd $q_repo && docker compose exec -T db rm -f /tmp/dhcpdb_create.pgsql" || true
        die "Kea schema apply failed (psql returned an error)."
    fi

    pi_sudo "cd $q_repo && docker compose exec -T db rm -f /tmp/dhcpdb_create.pgsql" || true
    echo "Kea schema applied successfully."
}

normalize_unifi_system_properties() {
    # Prefer explicit path; fall back if caller left unifi_dir in the environment
    local dir="${1:-${unifi_dir:-/home/${PI_USER}/unifi}}"
    local q_dir q_user
    q_dir="$(shell_quote "$dir")"
    q_user="$(shell_quote "$PI_USER")"

    # pi_sudo already runs: sudo bash -lc '<this string>'
    pi_sudo "for f in $q_dir/data/system.properties $q_dir/data/data/system.properties; do
  [ -f \"\$f\" ] || continue
  sed -i -e '/^unifi\\.http\\.port=/d' -e '/^unifi\\.https\\.port=/d' \"\$f\"
done
chown -R $q_user:$q_user $q_dir
[ -d $q_dir/data ] && chmod -R u+rwX $q_dir/data"
}

install_unifi_controller() {
    if ! is_yes "${INSTALL_UNIFI_CONTROLLER:-y}"; then
        echo "Skipping UniFi controller (INSTALL_UNIFI_CONTROLLER is not yes)."
        return 0
    fi

    # Ensure FQDN / port are set (prompts already ran earlier)
    UNIFI_FORWARD_PORT="${UNIFI_FORWARD_PORT:-8080}"
    UNIFI_FQDN="${UNIFI_FQDN:-${UNIFI_SUBDOMAIN}.${MAIN_DOMAIN}}"
    ORACLE_VPS_UNIFI_HTTPS_PORT="${ORACLE_VPS_UNIFI_HTTPS_PORT:-9446}"

    local unifi_dir="/home/${PI_USER}/unifi"
    local q_unifi q_user
    q_unifi="$(shell_quote "$unifi_dir")"
    q_user="$(shell_quote "$PI_USER")"

    info "Clean UniFi install under $unifi_dir (existing controller data will be removed)"

    # Stop anything already running under this compose project
    pi_sudo "if [ -f $q_unifi/docker-compose.yml ]; then cd $q_unifi && (docker compose down --remove-orphans 2>/dev/null || docker-compose down --remove-orphans 2>/dev/null || true); fi"
    pi_sudo "docker rm -f unifi unifi-tunnel 2>/dev/null || true"
    pi_sudo "rm -rf $q_unifi/data"
    pi_sudo "mkdir -p $q_unifi/data && chown -R $q_user:$q_user $q_unifi && chmod 755 $q_unifi $q_unifi/data"

    info "Installing UniFi controller under $unifi_dir"

    # --- Pi: directory + compose (8081 inform, 8444 UI; avoids portal :8080) ---
    pi_sudo "mkdir -p $q_unifi/data && chown -R $q_user:$q_user $q_unifi"

    

    local tmp_compose
    tmp_compose="$(mktemp)"
    cat > "$tmp_compose" <<EOF
services:
  unifi:
    image: jacobalberty/unifi:latest
    container_name: unifi
    restart: unless-stopped
    logging:
      driver: json-file
      options:
        max-size: ${DOCKER_LOG_MAX_SIZE:-10m}
        max-file: "${DOCKER_LOG_MAX_FILE:-3}"
    volumes:
      - ./data:/unifi
    environment:
      TZ: Europe/London
      LOTSOFDEVICES: "true"
    ports:
      - "${UNIFI_FORWARD_PORT}:8080"
      - "8444:8443"
      - "3478:3478/udp"
      - "10001:10001/udp"
      - "8843:8843"
      - "8880:8880"
      - "6789:6789"

  unifi-tunnel:
    image: alpine:latest
    container_name: unifi-tunnel
    restart: unless-stopped
    logging:
      driver: json-file
      options:
        max-size: ${DOCKER_LOG_MAX_SIZE:-10m}
        max-file: "${DOCKER_LOG_MAX_FILE:-3}"
    network_mode: host
    depends_on:
      - unifi
    environment:
      ORACLE_VPS_HOST: ${ORACLE_VPS_HOST}
      ORACLE_VPS_USER: ${ORACLE_VPS_USER:-ubuntu}
      ORACLE_VPS_UNIFI_HTTPS_PORT: ${ORACLE_VPS_UNIFI_HTTPS_PORT:-9446}
      ORACLE_VPS_SSH_KEY_PATH: ${ORACLE_VPS_SSH_KEY_PATH:-/keys/oracle_rsa}
    volumes:
      - /home/${PI_USER}/.ssh:/keys:ro
      - ./unifi-tunnel-entrypoint.sh:/tunnel-entrypoint.sh:ro
      - /etc/localtime:/etc/localtime:ro
    entrypoint: ["/tunnel-entrypoint.sh"]
EOF
    # Fix SSH key mount user path for this install
    sed -i "s|/home/admin/.ssh|/home/${PI_USER}/.ssh|" "$tmp_compose"

    pi_scp_to "$tmp_compose" "/tmp/unifi-docker-compose.yml"
    rm -f "$tmp_compose"
    pi_sudo "mv /tmp/unifi-docker-compose.yml $q_unifi/docker-compose.yml && chown $q_user:$q_user $q_unifi/docker-compose.yml"

    # --- Pi: tunnel entrypoint (second reverse port → UniFi UI :8444) ---
    local tmp_tun
    tmp_tun="$(mktemp)"
    cat > "$tmp_tun" <<'EOF'
#!/bin/sh
set -e
apk add --no-cache openssh-client autossh >/dev/null
exec autossh -M 0 -N \
  -o ServerAliveInterval=30 \
  -o ServerAliveCountMax=3 \
  -o ExitOnForwardFailure=yes \
  -o StrictHostKeyChecking=no \
  -o UserKnownHostsFile=/dev/null \
  -i "${ORACLE_VPS_SSH_KEY_PATH:-/keys/oracle_rsa}" \
  -R "127.0.0.1:${ORACLE_VPS_UNIFI_HTTPS_PORT}:127.0.0.1:8444" \
  "${ORACLE_VPS_USER:-ubuntu}@${ORACLE_VPS_HOST}"
EOF
    pi_scp_to "$tmp_tun" "/tmp/unifi-tunnel-entrypoint.sh"
    rm -f "$tmp_tun"
    pi_sudo "mv /tmp/unifi-tunnel-entrypoint.sh $q_unifi/unifi-tunnel-entrypoint.sh && chmod 755 $q_unifi/unifi-tunnel-entrypoint.sh && chown $q_user:$q_user $q_unifi/unifi-tunnel-entrypoint.sh"

    # --- Pi: .env for compose ---
    pi_sudo "cat > $q_unifi/.env <<EOF
ORACLE_VPS_HOST=${ORACLE_VPS_HOST}
ORACLE_VPS_USER=${ORACLE_VPS_USER}
ORACLE_VPS_UNIFI_HTTPS_PORT=${ORACLE_VPS_UNIFI_HTTPS_PORT}
ORACLE_VPS_SSH_KEY_PATH=/keys/oracle_rsa
EOF
chown $q_user:$q_user $q_unifi/.env"

    # Copy oracle key into Pi user .ssh if missing (same key portal tunnel uses)
    pi_sudo "mkdir -p /home/${PI_USER}/.ssh && chmod 700 /home/${PI_USER}/.ssh"
    if [ -f "$ORACLE_KEY_PATH" ]; then
        pi_scp_to "$ORACLE_KEY_PATH" "/tmp/oracle_rsa"
        pi_sudo "mv /tmp/oracle_rsa /home/${PI_USER}/.ssh/oracle_rsa && chmod 600 /home/${PI_USER}/.ssh/oracle_rsa && chown ${PI_USER}:${PI_USER} /home/${PI_USER}/.ssh/oracle_rsa"
    fi

    install_vps_tls_from_pi_store

    # Reload nginx with SSL server block
    oracle_update_oracle_vps_nginx "$UNIFI_FQDN" "https" "$ORACLE_VPS_UNIFI_HTTPS_PORT" "$MAIN_DOMAIN"


    normalize_unifi_system_properties "$unifi_dir"
    # --- Pi: start UniFi + tunnel ---
    pi_sudo "cd $q_unifi && if docker compose version >/dev/null 2>&1; then docker compose up -d; else docker-compose up -d; fi"

    
    info "Waiting for UniFi HTTPS on :8444"
    if ! pi_sudo 'for i in $(seq 1 24); do code=$(curl -sk -o /dev/null -w "%{http_code}" https://127.0.0.1:8444/ 2>/dev/null || echo 000); if [ "$code" = "200" ] || [ "$code" = "302" ]; then echo "UniFi UI ready (HTTP $code)"; exit 0; fi; echo "  try $i: $code"; sleep 5; done; exit 1'; then
        echo "UniFi not answering on :8444 — stripping host ports and restarting..."
        normalize_unifi_system_properties "$unifi_dir"
        pi_sudo "cd $q_unifi && docker compose restart unifi"
        pi_sudo 'for i in $(seq 1 24); do code=$(curl -sk -o /dev/null -w "%{http_code}" https://127.0.0.1:8444/ 2>/dev/null || echo 000); if [ "$code" = "200" ] || [ "$code" = "302" ]; then echo "UniFi UI ready after repair (HTTP $code)"; exit 0; fi; sleep 5; done; echo "WARNING: UniFi still not ready on :8444" >&2; exit 0'
    fi
    local unifi_dir="/home/${PI_USER}/unifi"
    local q_unifi system_ip
    q_unifi="$(shell_quote "$unifi_dir")"
    system_ip="${PORTAL_IP}"   # e.g. 10.6.99.4 — same as management / inform target

    info "Setting UniFi system_ip=${system_ip} (device inform host override)"

    

    local unifi_dir="/home/${PI_USER}/unifi"
    local q_unifi
    q_unifi="$(shell_quote "$unifi_dir")"

    # Container may own data/data — fix ownership first
    pi_sudo "mkdir -p $q_unifi/data $q_unifi/data/data"
    pi_sudo "chown -R $PI_USER:$PI_USER $q_unifi/data || true"

    # Strip any old system_ip, then append (both property files UniFi may use)
    pi_sudo "touch $q_unifi/data/system.properties"
    pi_sudo "sed -i '/^system_ip=/d' $q_unifi/data/system.properties"
    pi_sudo "printf 'system_ip=%s' $(shell_quote "$PORTAL_IP") >> $q_unifi/data/system.properties"

    pi_sudo "touch $q_unifi/data/data/system.properties"
    pi_sudo "sed -i '/^system_ip=/d' $q_unifi/data/data/system.properties"
    pi_sudo "printf 'system_ip=%s' $(shell_quote "$PORTAL_IP") >> $q_unifi/data/data/system.properties"

    pi_sudo "chown -R $PI_USER:$PI_USER $q_unifi/data"

    pi_sudo "cd $q_unifi && if docker compose version >/dev/null 2>&1; then docker compose restart unifi; else docker-compose restart unifi; fi"

    # Optional: brief wait so inform is ready again
    pi_sudo 'for i in $(seq 1 12); do
        code=$(curl -sk -o /dev/null -w "%{http_code}" https://127.0.0.1:8444/ 2>/dev/null || echo 000)
        if [ "$code" = "200" ] || [ "$code" = "302" ]; then echo "UniFi UI ready after system_ip (HTTP $code)"; exit 0; fi
        sleep 5
    done; echo "WARNING: UniFi UI not ready after system_ip restart" >&2; exit 0'

    echo "  Device inform (LAN): http://${PORTAL_IP}:${UNIFI_FORWARD_PORT:-8080}/inform"
    

    echo
    echo "UniFi controller installed."
    echo "  UI (public):  https://${UNIFI_FQDN}"
    echo "  UI (local):   https://${PI_WIFI_IP}:8444"
    echo "  Device inform (LAN): http://${PORTAL_IP}:8081/inform"
    echo "  (use set-inform on APs; do not rely on browsing /inform)"
}

# Pi-hole v6 reads local A records from dns.hosts (written to
# /etc/pihole/hosts/custom.list). The v5 file /etc/pihole/custom.list is ignored.
apply_pihole_split_horizon_dns() {
    if step_done "pi_pihole_local_dns"; then
        echo "Skipping completed step: Pi-hole split-horizon DNS for ${MAIN_DOMAIN}"
        return 0
    fi

    [ -n "${PORTAL_IP:-}" ] || die "PORTAL_IP is not set; cannot configure Pi-hole local DNS."
    [ -n "${MAIN_DOMAIN:-}" ] || die "MAIN_DOMAIN is not set; cannot configure Pi-hole local DNS."

    info "Pi-hole v6 local DNS: ${MAIN_DOMAIN} -> ${PORTAL_IP}"

    local q_repo
    q_repo="$(shell_quote "$PI_REPO_DIR")"

    # Write both the Pi-hole v6 hosts file and the legacy v5 custom.list.
    pi_sudo "mkdir -p $q_repo/pihole/etc-pihole/hosts
        printf '%s %s\n' $(shell_quote "${PORTAL_IP}") $(shell_quote "${MAIN_DOMAIN}") > $q_repo/pihole/etc-pihole/hosts/captive-portal.list
        touch $q_repo/pihole/etc-pihole/custom.list
        grep -Fqx $(shell_quote "${PORTAL_IP} ${MAIN_DOMAIN}") $q_repo/pihole/etc-pihole/custom.list 2>/dev/null \
            || echo $(shell_quote "${PORTAL_IP} ${MAIN_DOMAIN}") >> $q_repo/pihole/etc-pihole/custom.list"

    pi_sudo "i=0
while [ \$i -lt 30 ]; do
  if docker inspect -f '{{.State.Running}}' pihole 2>/dev/null | grep -qx true; then
    break
  fi
  echo 'waiting for pihole container...'
  i=\$((i + 1))
  sleep 2
done
docker inspect -f '{{.State.Running}}' pihole | grep -qx true" \
        || die "Pi-hole container is not running; cannot set dns.hosts."

    local current new_json
    current="$(pi_ssh "docker exec pihole pihole-FTL --config dns.hosts" | tr -d '\r')"
    new_json="$(
        CURRENT_HOSTS="$current" \
        RECORD_IP="$PORTAL_IP" \
        RECORD_NAME="$MAIN_DOMAIN" \
        python3 - <<'PY'
import json, os
raw = (os.environ.get("CURRENT_HOSTS") or "").strip()
ip = os.environ["RECORD_IP"].strip()
name = os.environ["RECORD_NAME"].strip()
wanted = f"{ip} {name}"
hosts = []
if raw.startswith("["):
    try:
        parsed = json.loads(raw)
        if isinstance(parsed, list):
            hosts = [str(x) for x in parsed]
        elif parsed:
            hosts = [str(parsed)]
    except Exception:
        hosts = []
elif raw and raw not in {"[]", "null"}:
    hosts = [raw.strip().strip('"')]
cleaned = []
for entry in hosts:
    parts = str(entry).split()
    names = parts[1:]
    if name in names:
        continue
    cleaned.append(str(entry))
cleaned.append(wanted)
print(json.dumps(cleaned))
PY
    )"

    pi_sudo "docker exec pihole pihole-FTL --config dns.hosts $(shell_quote "$new_json")"
    pi_sudo "docker exec pihole pihole restartdns || docker exec pihole killall -HUP pihole-FTL || true"

    echo "Set Pi-hole dns.hosts to: $new_json"
    echo "Verify with: docker exec pihole cat /etc/pihole/hosts/custom.list"
    echo "LAN lookup should return ${PORTAL_IP} for ${MAIN_DOMAIN}."

    complete_step "pi_pihole_local_dns"
}

install_pi_server() {
    info "Installing bf-network on target host server"

    local q_repo q_user
    q_repo="$(shell_quote "$PI_REPO_DIR")"
    q_user="$(shell_quote "$PI_USER")"


    if ! step_done "pi_ssh_check"; then
        echo "Testing SSH access to target host at $PI_WIFI_IP..."
        pi_ssh "echo target host SSH OK"
        pi_ssh "ip link show ${WAN_IFACE} >/dev/null || { echo ${WAN_IFACE} not found on target host; exit 1; }"
        complete_step "pi_ssh_check"
    else
        echo "Skipping completed step: target host SSH check"
    fi

    if ! step_done "pi_docker"; then
        echo "Checking Docker status on the Raspberry target host..."
        if pi_sudo "command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1" >/dev/null 2>&1; then
            echo "Docker and Docker Compose are already installed and working on the target host."
            pi_sudo "docker --version"
            pi_sudo "docker compose version"
        else
            echo "Docker or Docker Compose not working on the target host. Installing..."
            pi_sudo "apt-get update -qq"
            pi_sudo "apt-get remove -y docker.io docker-compose || true"
            pi_sudo "curl -fsSL https://get.docker.com -o /tmp/get-docker.sh"
            pi_sudo "sh /tmp/get-docker.sh"
            pi_sudo "systemctl enable docker"
            pi_sudo "systemctl start docker"
            pi_sudo "usermod -aG docker $(shell_quote "$PI_USER") || true"
            echo "Docker installation completed."
        fi
        complete_step "pi_docker"
    else
        echo "Skipping completed step: Docker installation"
    fi

    # Clone before issuing the certificate because the certificate directory is
    # inside the repository tree. The original order deleted the certificate
    # when rm -rf was later used before git clone.


    if ! step_done "pi_repo_clone"; then
        
        info "Cloning bf-network repository on the target host"
        BF_REPO_REF="${BF_REPO_REF:-${SAVED_ANSWERS[bf_repo_ref]:-$BF_REPO_BRANCH}}"
        echo "Repository: $BF_REPO_URL"
        echo "Ref:        $BF_REPO_REF"
        pi_sudo "cd $q_repo && docker compose down --remove-orphans 2>/dev/null || true"
        pi_sudo "rm -rf $q_repo"
        # Clone then checkout so a commit SHA works, not only a branch name.
        pi_sudo "git clone $(shell_quote "$BF_REPO_URL") $q_repo"
        if ! pi_sudo "git -C $q_repo checkout $(shell_quote "$BF_REPO_REF")"; then
            die "Could not check out git ref '$BF_REPO_REF' from $BF_REPO_URL.
Use a branch (e.g. main), a tag, or a commit SHA that exists on that remote.
Redo with:  sudo ./installer.sh --forget-answer bf_repo_ref
            sudo ./installer.sh --forget-step pi_repo_clone"
        fi
        pi_sudo "git -C $q_repo rev-parse --short=12 HEAD && git -C $q_repo log -1 --oneline"
        pi_sudo "chown -R $q_user:$q_user $q_repo"
        save_answer "bf_repo_ref_applied" "$BF_REPO_REF"
        complete_step "pi_repo_clone"
        unset 'COMPLETED_STEPS[pi_repo_patch]'
        unset 'COMPLETED_STEPS[pi_env_file]'    
        unset 'COMPLETED_STEPS[pi_compose_up]'
        state_save
    else
        echo "Skipping completed step: repository clone"
        echo "Deployed ref: ${SAVED_ANSWERS[bf_repo_ref_applied]:-${BF_REPO_REF:-$BF_REPO_BRANCH}}"
    fi

    if ! step_done "pi_terminal_assets"; then
        install_switch_terminal_static_assets
        complete_step "pi_terminal_assets"
    else
        echo "Skipping completed step: switch-terminal static assets"
    fi

    
    pi_sudo "mkdir -p $q_repo/freeradius/raddb/mods-config/files
        # Make sure it is a file, not a directory
        if [ -d $q_repo/freeradius/raddb/mods-config/files/authorize ]; then
            rm -rf $q_repo/freeradius/raddb/mods-config/files/authorize
        fi
        printf \"%s\n\" \"# Authorize file – users are provided by the SQL module\" \
            > $q_repo/freeradius/raddb/mods-config/files/authorize
        chmod 644 $q_repo/freeradius/raddb/mods-config/files/authorize"

 

    
    # Build vlan-prefix-map.txt (all subnets /24)
    info "Creating vlan-prefix-map.txt"
    map_entries=()
    for vlan in "${VLAN_LIST[@]}" "$MANAGEMENT_VLAN" "$WIRED_VLAN"; do
        # skip empty just in case
        [ -n "$vlan" ] || continue
        map_entries+=("${vlan}:24")
    done

    # Join with commas (no trailing comma)
    VLAN_PREFIX_MAP_CONTENT=$(IFS=,; echo "${map_entries[*]}")
    pi_sudo "mkdir -p $q_repo/kea/config
    printf \"%s\n\" $(shell_quote "$VLAN_PREFIX_MAP_CONTENT") > $q_repo/kea/config/vlan-prefix-map.txt
    chmod 644 $q_repo/kea/config/vlan-prefix-map.txt"       
    

    if ! step_done "pi_oracle_key"; then
        info "Installing Oracle VPS private key on the target host"
        pick_oracle_key_dest_on_pi
        install_oracle_key_on_pi "$ORACLE_KEY_DEST_NAME"
        unset 'COMPLETED_STEPS[pi_env_file]'
        complete_step "pi_oracle_key"
    else
        echo "Skipping completed step: Oracle VPS key copy"
        ORACLE_KEY_DEST_NAME="${SAVED_ANSWERS[oracle_key_dest_name]:-oracle_rsa}"
        ORACLE_VPS_SSH_KEY_PATH="/keys/${ORACLE_KEY_DEST_NAME}"
    fi

    collect_pi_default_route_answers
    collect_pi_mdns_isp_answers


    if ! step_done "pi_env_file"; then
        info "Writing target host .env file"
        write_pi_env_file
        if [ -n "$RESTORE_SITE_DIR" ]; then
            restore_merge_env "$ENV_TMP"
        fi
        pi_scp_to "$ENV_TMP" "/tmp/bf-network.env"
        pi_sudo "mv /tmp/bf-network.env $q_repo/.env && chmod 600 $q_repo/.env && chown $q_user:$q_user $q_repo/.env"
        rm -f "$ENV_TMP"
        unset 'COMPLETED_STEPS[pi_compose_up]'
        complete_step "pi_env_file"
    else
        echo "Skipping completed step: target host .env file"
    fi



    if ! step_done "pi_switch_key"; then
        info "Installing HP 5130 SSH key on the target host"
        pi_sudo "mkdir -p /home/$PI_USER/.ssh"
        pi_scp_to "$KEY_PATH" "/tmp/$SWITCH_KEY_BASENAME"
        pi_scp_to "$KEY_PATH.pub" "/tmp/$SWITCH_KEY_BASENAME.pub"
        pi_sudo "mv /tmp/$SWITCH_KEY_BASENAME /home/$PI_USER/.ssh/$SWITCH_KEY_BASENAME && mv /tmp/$SWITCH_KEY_BASENAME.pub /home/$PI_USER/.ssh/$SWITCH_KEY_BASENAME.pub && chown -R $q_user:$q_user /home/$PI_USER/.ssh && chmod 700 /home/$PI_USER/.ssh && chmod 600 /home/$PI_USER/.ssh/$SWITCH_KEY_BASENAME"
        complete_step "pi_switch_key"
    else
        echo "Skipping completed step: HP 5130 SSH key copy"
    fi



    if ! step_done "pi_repo_patch"; then
        patch_repo_for_install
        unset 'COMPLETED_STEPS[pi_compose_up]'
        complete_step "pi_repo_patch"
    else
        echo "Skipping completed step: repository patch"
    fi

    # Always check this separately from pi_repo_patch. Existing saved installer
    # state may mark the broader repository patch complete even though the
    # cloned compose file still contains the obsolete /usr/sbin path.
    ensure_kea_lfc_path
    patch_freeradius_image_for_target
    # Always refresh npm/setup.py during development because it is small,
    # idempotent, and fixes both first-run admin setup and DNS-01 cert import.

    
    if [ "${SAVED_ANSWERS[pi_networkd_scope]:-}" != "vlans_at_end" ]; then
        echo "VLAN NICs are now created only at the end of install; re-running networkd prep."
        unset 'COMPLETED_STEPS[pi_networkd]'
        unset 'COMPLETED_STEPS[pi_vlan_ifaces]'
        save_answer "pi_networkd_scope" "vlans_at_end"
    fi

    if ! step_done "pi_networkd"; then
        configure_pi_networkd
        unset 'COMPLETED_STEPS[pi_compose_up]'
        complete_step "pi_networkd"
    else
        echo "Skipping completed step: target host network configuration"
    fi

   # if ! step_done "pi_nic_watchdog"; then
    #    install_nic_watchdog
     #   complete_step "pi_nic_watchdog"
   # else
    #    echo "Skipping completed step: NIC watchdog setup"
    # fi

    # Always re-apply: switches depend on the Pi answering NTP, and a prior
    # run may have completed the checkpoint before the allow rule was correct.
    setup_pi_chrony
    complete_step "setup_pi_chrony"

    if ! step_done "setup_pi_tftp_server"; then
        setup_pi_tftp_server        
        complete_step "setup_pi_tftp_server"
    else
        echo "TFTP already marked configured; re-applying so the backup directory stays the one the switches use."
        setup_pi_tftp_server
    fi

    


    if ! step_done "pi_backups"; then
        configure_pi_backups
        complete_step "pi_backups"
    else
        echo "Skipping completed step: database backup setup"
    fi


    if ! step_done "pi_db_wipe"; then
        wipe_pi_docker_data
        unset 'COMPLETED_STEPS[seed_isp_routers]'
        complete_step "pi_db_wipe"
    else
        echo "Skipping completed step: target host Docker DB wipe"
    fi

    # --restore-site: put the backed-up NPM / Pi-hole / key / policy files back
    # now that the wipe above has cleared the data directories.
    if [ -n "$RESTORE_SITE_DIR" ]; then
        if ! step_done "pi_restore_files"; then
            restore_site_push_files
            unset 'COMPLETED_STEPS[pi_compose_up]'
            complete_step "pi_restore_files"
        else
            echo "Skipping completed step: backed-up files already copied"
        fi
    fi

   
    
    if ! step_done "pi_compose_up"; then
        info "Starting PostgreSQL for bf-network"
        pi_sudo "cd $q_repo && if docker compose version >/dev/null 2>&1; then docker compose up -d --build db; else docker-compose up -d --build db; fi"

        info "Waiting for database to be ready"
        pi_sudo "cd $q_repo && for attempt in \$(seq 1 60); do
            if docker compose exec -T db pg_isready -U portal_user -d captive_portal >/dev/null 2>&1; then
                exit 0
            fi
            sleep 2
        done
        docker compose exec -T db pg_isready -U portal_user -d captive_portal"

        apply_kea_schema "$q_repo"

        # --restore-site: load the backed-up database before anything that
        # reads it is started.
        if [ -n "$RESTORE_SITE_DIR" ]; then
            restore_site_database "$q_repo"
        fi

        info "Building and verifying Kea image"
        pi_sudo "cd $q_repo && if docker compose version >/dev/null 2>&1; then docker compose build kea; else docker-compose build kea; fi"
        kea_lfc_binary="$(pi_sudo "cd $q_repo && if docker compose version >/dev/null 2>&1; then docker compose run --rm --no-deps --entrypoint sh kea -c 'command -v kea-lfc'; else docker-compose run --rm --no-deps --entrypoint sh kea -c 'command -v kea-lfc'; fi" 2>/dev/null | tail -n 1)"
        [ -n "$kea_lfc_binary" ] || die "Kea image does not provide kea-lfc in PATH. Check kea/Dockerfile before starting the stack."
        echo "Verified kea-lfc binary in image: $kea_lfc_binary"

        info "Starting full bf-network Docker stack"
        pi_sudo "cd $q_repo && if docker compose version >/dev/null 2>&1; then docker compose up -d --build; else docker-compose up -d --build; fi"

        info "Verifying Kea container is running"
        pi_sudo "cd $q_repo && for attempt in \$(seq 1 15); do
            if docker inspect -f '{{.State.Running}}' kea 2>/dev/null | grep -qx true; then
                exit 0
            fi
            sleep 1
        done
        docker compose logs --tail=80 kea >&2
        exit 1" \
            || die "Kea container did not stay running after startup."


        complete_step "pi_compose_up"
        state_save
    else
        echo "Skipping completed step: Docker Compose startup"
    fi

    if step_done "seed_isp_routers"; then
        nulls="$(pi_ssh "cd $q_repo && docker compose exec -T db psql -U portal_user -d captive_portal -tAc \
          \"SELECT count(*) FROM vlan_mappings WHERE vlan_id IN ($(IFS=,; echo "${VLAN_LIST[*]}")) AND isp_router_id IS NULL\"")"
        nulls="$(echo "$nulls" | tr -d '[:space:]')"
        echo "DEBUG: existing seed checkpoint; NULL isp_router_id count=${nulls:-?}"
        if [ "${nulls:-1}" != "0" ]; then
            echo "vlan_mappings missing isp_router_id — re-running seed now"
            unset 'COMPLETED_STEPS[seed_isp_routers]'
            state_save
        fi
    fi

    if ! step_done "seed_isp_routers"; then
        seed_isp_routers "$q_repo"
        complete_step "seed_isp_routers"
    else
        echo "Skipping completed step: seed_isp_routers"
    fi

    if ! step_done "nat_logger_setup"; then
        setup_nat_logger_keys "$q_repo"
        complete_step "nat_logger_setup"
    fi

    if ! step_done "pi_npm_setup_script"; then
        install_fixed_npm_setup_py
        complete_step "pi_npm_setup_script"
    fi

    

    ensure_dns01_certificate_ready

    # After acme.sh/Bunny writes npm/letsencrypt/live/<domain>, rerun npm-setup.
    # The first npm-setup run during docker compose up creates the admin/proxy
    # host. This second run imports the DNS-01 certificate into NPM and attaches
    # it to the proxy host so local NPM port 443 has the expected SNI certificate.
    
    if ! step_done "pi_npm_certificate_attach"; then
        info "Importing DNS-01 certificate into NPM and attaching it to the proxy host"
        pi_sudo "cd $q_repo && docker compose run --rm npm-setup && docker compose restart npm"
        complete_step "pi_npm_certificate_attach"
    fi

    # Always re-run: idempotent, and re-running the installer is the supported
    # way to deploy the relay onto an existing site.
    deploy_preauth_relay

    if ! step_done "pi_unifi_controller"; then
        install_unifi_controller
        complete_step "pi_unifi_controller"
    else
        echo "Skipping completed step: UniFi controller"
    fi

    install_pi_ssh_reverse_tunnel

    unset 'COMPLETED_STEPS[validate_pi_server]'
    state_save

    validate_pi_server
    
}

validate_pi_server() {
    info "Validating target host server"

    pi_ssh "ip addr show ${WAN_IFACE} || true"
    for vlan in "${VLAN_LIST[@]}" "$MANAGEMENT_VLAN" "$WIRED_VLAN"; do
        pi_ssh "ip addr show ${WAN_IFACE}.$vlan || true"
    done
    pi_ssh "ip addr show macvlan-dns || true"

    local q_repo
    q_repo="$(shell_quote "$PI_REPO_DIR")"
    pi_sudo "cd $q_repo && if docker compose version >/dev/null 2>&1; then docker compose config >/tmp/bf-compose-check.txt; else docker-compose config >/tmp/bf-compose-check.txt; fi && echo 'docker compose config OK'"
    pi_sudo "cd $q_repo && if docker compose version >/dev/null 2>&1; then docker compose ps; else docker-compose ps; fi"
    pi_sudo "docker logs kea --tail 50 || true"
    pi_ssh "test -f $(shell_quote "$PI_REPO_DIR/kea/config/dhcp4.json") && echo 'Kea config generated OK' || echo 'Kea config not generated yet'"

    echo
    echo "target host server summary:"
    echo "  Portal IP:       $PORTAL_IP"
    echo "  Hijack DNS IP:   $HIJACK_DNS_IP"
    echo "  Wired gateway:   $UNREGISTERED_GW"
    echo "  Switch hosts:    $SWITCH_HOSTS"
    echo "  target host repo:         $PI_REPO_DIR"
}

# =============================================================================
# Start main flow
# =============================================================================

echo "=========================================="
echo "   HP 5130 + target host Server Initial Setup Wizard"
echo "=========================================="
echo

parse_args "$@"

if [ "$EUID" -ne 0 ]; then
    echo "Requesting administrator privileges..."
    exec sudo "$0" "$@"
fi

umask 077
echo "Running with root privileges..."
echo

# GnuPG is needed before any other prompts so prior answers can be restored.
install_gpg

# Interactive menu when the user just runs ./installer.sh with no recovery flags.
if [ -z "$RECOVERY_MODE" ]; then
    echo
    echo "============================================================================"
    echo " bf-network installer"
    echo "============================================================================"
    echo
    echo "What would you like to do?"
    echo
    echo "  1) New site install (normal first-time setup)"
    echo "  2) Clone a switch from a backup (replacement HP 5130)"
    echo "  3) Restore a site server from a backup"
    echo "  4) Inspect a backup bundle (see what is inside)"
    echo "  5) Create a new recovery key (once per organisation)"
    echo "  6) Retarget the tunnel VPS"
    echo "  7) Create a NEW site based on an existing site (e.g. London -> Oxford)"
    echo "  8) Set up a Multi-SIM 5G router (Ubuntu / Pi OS + Quectel RM520N-GL / RM502Q-AE)"
    echo "  q) Quit"
    echo
    read -r -p "Choice [1]: " choice
    choice="${choice:-1}"
    case "$choice" in
        1|"") ;;
        2)
            RECOVERY_MODE="clone-switch"
            read -r -p "Path to the site backup bundle (.tar.gz.gpg): " RECOVERY_BUNDLE
            [ -f "$RECOVERY_BUNDLE" ] || die "Backup file not found: $RECOVERY_BUNDLE"
            # Peek inside to list switch names without fully extracting yet
            echo "Opening backup to list switches (you will be asked for the recovery key passphrase)..."
            # Temporary open just to list; the real open happens in recovery_clone_switch
            # For simplicity we let recovery_clone_switch do the open, but we need the name first.
            # Ask for the name; the function will validate it.
            read -r -p "Switch name to clone (as it appears in the backup, e.g. Lei-01): " CLONE_SWITCH_NAME
            [ -n "$CLONE_SWITCH_NAME" ] || die "Switch name is required."
            read -r -p "Wipe the replacement switch to factory defaults first? [y/N]: " wipe
            case "${wipe,,}" in y|yes) CLONE_WIPE=1 ;; esac
            ;;
        3)
            RECOVERY_MODE="restore-site"
            read -r -p "Path to the site backup bundle (.tar.gz.gpg): " RECOVERY_BUNDLE
            [ -f "$RECOVERY_BUNDLE" ] || die "Backup file not found: $RECOVERY_BUNDLE"
            ;;
        4)
            RECOVERY_MODE="inspect"
            read -r -p "Path to the backup bundle: " RECOVERY_BUNDLE
            [ -f "$RECOVERY_BUNDLE" ] || die "Backup file not found: $RECOVERY_BUNDLE"
            ;;
        5) RECOVERY_MODE="init-key" ;;
        6)
            RECOVERY_MODE="retarget-vps"
            read -r -p "Hostname or IP of the new VPS: " RETARGET_VPS_HOST
            [ -n "$RETARGET_VPS_HOST" ] || die "VPS host is required."
            ;;
        7)
            RECOVERY_MODE="new-site"
            read -r -p "Short code for the NEW site (e.g. oxf): " NEWSITE_CODE
            [ -n "$NEWSITE_CODE" ] || die "A site code is required."
            if [ -z "$CONFIG_NAME" ]; then
                read -r -p "Source: installer config name of the EXISTING site (as used with --config; Enter for a backup bundle or the default state): " CONFIG_NAME
            fi
            if [ -z "$CONFIG_NAME" ]; then
                read -r -p "Path to a site backup bundle to use as the source (Enter to use the default installer state): " RECOVERY_BUNDLE
                [ -z "$RECOVERY_BUNDLE" ] || [ -f "$RECOVERY_BUNDLE" ] || die "Backup file not found: $RECOVERY_BUNDLE"
            fi
            read -r -p "Dry run only (show the plan, write nothing)? [y/N]: " _dry
            case "${_dry,,}" in y|yes) NEWSITE_DRY_RUN=1 ;; esac
            ;;
        8)
            RECOVERY_MODE="setup-5g-router"
            ;;
        q|Q) echo "Bye."; exit 0 ;;
        *) die "Invalid choice." ;;
    esac
fi

if [ "$NEWSITE_DRY_RUN" -eq 1 ] && [ "$RECOVERY_MODE" != "new-site" ]; then
    die "--dry-run is only supported together with --new-site."
fi

# Recovery modes that need no installer state (see lib/recovery.sh, lib/central.sh,
# lib/newsite.sh).
case "$RECOVERY_MODE" in
    init-key)        recovery_init_key; exit 0 ;;
    inspect)         recovery_inspect; exit 0 ;;
    restore-central) restore_central_from_bundle; exit 0 ;;
    clone-switch)    recovery_clone_switch; exit 0 ;;
    new-site)        newsite_main; exit 0 ;;
    setup-5g-router) router5g_main; exit 0 ;;
esac

state_init
trap state_save_on_exit EXIT

# Recovery modes that drive the normal install flow below.
case "$RECOVERY_MODE" in
    restore-site) restore_site_prepare ;;
    retarget-vps) retarget_vps_prepare ;;
esac

install_ipcalc
install_expect
install_xxd
install_openssl
install_sshpass

if [ ! -f "$EXPECT_SCRIPT" ]; then
    die "Could not find expect script at $EXPECT_SCRIPT. Put test-switch-temp.exp beside this script."
fi
chmod +x "$EXPECT_SCRIPT"

# Determine the real user for SSH key storage and known_hosts.
if [ -n "${SUDO_USER:-}" ]; then
    REAL_USER="$SUDO_USER"
else
    REAL_USER="$(logname 2>/dev/null || whoami)"
fi
REAL_HOME="$(eval echo "~$REAL_USER")"

if [ "$FINISH_ADD_SWITCH" -eq 1 ]; then
    finish_add_switch_on_pi
    exit 0
fi
if [ "$ADD_SWITCH" -eq 1 ]; then
    add_switch_to_existing_network
    exit 0
fi

# =============================================================================
# Auto-detect current subnet
# =============================================================================

info "Detecting your current network"

MAIN_INTERFACE="$(ip route | awk '/^default/ {print $5; exit}')"
[ -n "$MAIN_INTERFACE" ] || die "Could not detect default network interface."

HOST_IP="$(ip -o -f inet addr show "$MAIN_INTERFACE" | awk '{print $4; exit}')"
[ -n "$HOST_IP" ] || die "Could not detect your IP address on $MAIN_INTERFACE."

NETWORK_ADDRESS="$(ipcalc "$HOST_IP" | awk '/Network:/ {print $2; exit}')"
CURRENT_SUBNET="$HOST_IP"

echo
echo "We've detected that you are connected to the subnet: $NETWORK_ADDRESS"
echo "Interface: $MAIN_INTERFACE"
echo

# =============================================================================
# Phase 1: Physical connection
# =============================================================================

info "Phase 1: Physical Connection"
echo "1. Connect the HP 5130 switch to the $NETWORK_ADDRESS network."
echo "2. Make sure it has power."
prompt_ack "physical_connection" "Press Enter when the switch is physically connected and powered on..."

# =============================================================================
# Phase 2: Management IPs
# =============================================================================
IPS=()

echo
info "Phase 2: Choose Upstream IP for the Switch"
prompt_required NUM_SWITCHES "How many HP5130 switches would you like to set up"

if ! [[ "$NUM_SWITCHES" =~ ^[0-9]+$ ]] || [ "$NUM_SWITCHES" -lt 1 ]; then
    die "Number of switches must be a positive integer."
fi

if ! step_done "chosen_upstream_ip"; then




    prompt_line scan_network "Would you like to scan the network for used IPs? (y/n): " "scan_network"

    if is_yes "$scan_network"; then
        if ! command -v nmap >/dev/null 2>&1; then
            echo "nmap is not installed (recommended for finding free IPs)."
            prompt_line install_nmap "Would you like to install nmap now? (y/n): " "install_nmap"
            if is_yes "$install_nmap"; then
                apt-get update -qq
                apt-get install -y nmap
            else
                echo "Skipping network scan. You will need to choose IPs manually."
            fi
        fi

        if command -v nmap >/dev/null 2>&1; then
            echo "Scanning the network for used IPs..."
            NETWORK="$(first_three_octets "$CURRENT_SUBNET").0/24"
            USED_IPS="$(nmap -sn "$NETWORK" 2>/dev/null | grep "Nmap scan report for" | awk '{print $NF}' | tr -d '()' || true)"

            echo "Currently used IPs on the network:"
            echo "$USED_IPS" | sort -t . -k 4 -n || true
            echo
            echo "Suggested free IPs (avoiding .1, .254, and used ones):"
            for candidate_octet in {10..50}; do
                IP="$(first_three_octets "$CURRENT_SUBNET").$candidate_octet"
                if ! echo "$USED_IPS" | grep -qx "$IP"; then
                    echo "  $IP"
                fi
            done
        fi
    fi
    complete_step "chosen_upstream_ip"
fi



declare -a NUMBER_OF_PORTS
declare -a MAX_1GBS_PORT

for ((i=1; i<=NUM_SWITCHES; i++)); do
    idx=$((i - 1))

    prompt_required ip "Enter the management IP for switch #$i" "switch_${idx}_management_ip"
    IPS+=("$ip")

    prompt_default num_ports "Enter the number of ports for switch #$i" "52" "switch_${idx}_number_of_ports"
    NUMBER_OF_PORTS[$idx]="$num_ports"

    prompt_default max_1gbs_port "What is the maximum 1Gbps port for switch #$i" "48" "switch_${idx}_max_1g_port"
    MAX_1GBS_PORT[$idx]="$max_1gbs_port"
done

echo
for ((i=1; i<=NUM_SWITCHES; i++)); do
    idx=$((i - 1))
    echo "Switch #$i: ${IPS[$idx]} (Ports: ${NUMBER_OF_PORTS[$idx]}, Max 1Gbps Port: ${MAX_1GBS_PORT[$idx]})"
done

# =============================================================================
# VLAN setup
# =============================================================================

info "VLAN Setup"

default_vlans="10 20 30"
if ! answer_exists "vlan_input"; then
    unset 'COMPLETED_STEPS[build_vlan_prefix_map]'    
    unset 'COMPLETED_STEPS[pi_env_file]'
    unset 'COMPLETED_STEPS[pi_networkd]'
    for j in "${!IPS[@]}"; do
        unset "COMPLETED_STEPS[switch_${j}_configured]"     
    done
    state_save
fi

prompt_line vlan_input "Enter user VLAN IDs (space separated) [$default_vlans]: " "vlan_input"

if [ -z "$vlan_input" ]; then
    vlan_input="$default_vlans"
fi

read -r -a VLAN_LIST <<< "$vlan_input"

[ "${#VLAN_LIST[@]}" -gt 0 ] || die "At least one user VLAN is required."

original_input="${VLAN_LIST[*]}"
mapfile -t VLAN_LIST < <(printf "%s\n" "${VLAN_LIST[@]}" | sort -n -u)
sorted_input="${VLAN_LIST[*]}"

if [ "$original_input" != "$sorted_input" ]; then
    echo "Note: VLANs were automatically sorted and deduplicated: $sorted_input"
fi

for vlan in "${VLAN_LIST[@]}"; do
    if ! [[ "$vlan" =~ ^[0-9]+$ ]] || [ "$vlan" -lt 1 ] || [ "$vlan" -gt 254 ]; then
        die "User VLAN $vlan is invalid for this installer. Use VLAN IDs 1-254 because VLAN ID is used as the third IP octet."
    fi
done

for ((i=0; i<${#VLAN_LIST[@]}-1; i++)); do
    current="${VLAN_LIST[$i]}"
    next="${VLAN_LIST[$((i + 1))]}"
    
    if [ "$current" -ge "$next" ]; then
        die "VLAN IDs must be strictly increasing after sorting."    
    fi

    if [ "$current" -gt 90 ] || [ "$next" -gt 90 ]; then
        die "Error: All VLANs must be 90 or less."
    fi
    diff=$((next - current))
    if [ "$diff" -lt 8 ]; then
        die "Error: VLANs must be at least 8 apart. $current and $next are too close."        
    fi
done

declare -A VLAN_NAMES
declare -A VLAN_SSIDS
for idx in "${!VLAN_LIST[@]}"; do
    vlan="${VLAN_LIST[$idx]}"
    prompt_required name "Enter name/status for VLAN $vlan" "vlan_${vlan}_name"
    VLAN_NAMES[$idx]="$name"

    # Default SSID suggestion from the friendly name (spaces → nothing or hyphens)
    default_ssid="$(printf '%s' "$name" | tr ' ' '-')"
    prompt_default ssid \
        "SSID for VLAN $vlan ($name) — leave empty if no Wi-Fi SSID" \
        "$default_ssid" \
        "vlan_${vlan}_ssid"
    # Allow blank SSID if this VLAN is wired-only
    VLAN_SSIDS[$idx]="$ssid"
done

while true; do
    prompt_line LOCAL_BASE "Enter local network base (e.g. 10.5, 172.20 or 192.168): " "local_base"
    if validate_private_base "$LOCAL_BASE"; then
        break
    fi
    echo "Error: $LOCAL_BASE is not in a valid private range."
    echo "Allowed ranges: 10.0-10.255, 172.16-172.31, or 192.168"
    invalidate_answer "local_base"
done

echo "Using local network base: $LOCAL_BASE"

prompt_default MANAGEMENT_VLAN "Enter Management VLAN ID" "99"
prompt_default WIRED_VLAN "Enter Wired Guest / unregistered VLAN ID" "250"

for vlan in "${VLAN_LIST[@]}"; do
    if [ "$vlan" = "$MANAGEMENT_VLAN" ] || [ "$vlan" = "$WIRED_VLAN" ]; then
        die "VLAN_LIST should contain user VLANs only. $vlan is already used as management or wired VLAN."
    fi
done

# =============================================================================
# ISP VLANs
# =============================================================================

while true; do
    prev_num_isps="${SAVED_ANSWERS[num_isps]:-}"

    prompt_line NUM_ISPS "How many ISPs are there? (1-4): " "num_isps"
    if [[ "$NUM_ISPS" =~ ^[1-4]$ ]]; then
        # Entering or changing multi-ISP: force the firmware warning again
        if [ "$NUM_ISPS" -gt 1 ] && [ "${prev_num_isps:-1}" -eq 1 ]; then
            if [ -z "$prev_num_isps" ] || [ "$prev_num_isps" != "$NUM_ISPS" ]; then
                unset 'SAVED_ANSWERS[multi_isp_firmware_ack]'
                state_save
            fi
        fi
        break
    fi
    echo "Please enter a number between 1 and 4."
    invalidate_answer "num_isps"
done

# Re-push switch / Pi ISP-VLAN config if this host still has the old
# "ISP 0 = VLAN 1" numbering saved from an earlier installer.
if [ "${SAVED_ANSWERS[isp_vlan_numbering]:-}" != "first_isp_vlan_${ISP_VLAN_BASE}" ]; then
    echo
    echo "ISP uplink VLANs now start at VLAN ${ISP_VLAN_BASE}:"
    echo "  first ISP / install Wi-Fi LAN → VLAN ${ISP_VLAN_BASE}"
    if [ "$NUM_ISPS" -gt 1 ]; then
        echo "  further ISPs → VLAN $((ISP_VLAN_BASE + 1)) … $(last_isp_vlan_id)"
    fi
    echo "VLAN 1 is reserved as unused native (UniFi Default / untagged sink)."
    echo "Switch serial config and Pi ISP-VLAN steps will be applied again."
    for _sw in "${!IPS[@]}"; do
        unset "COMPLETED_STEPS[switch_${_sw}_configured]"
    done
    unset 'COMPLETED_STEPS[pi_networkd]'
    unset 'COMPLETED_STEPS[pi_env_file]'
    unset 'COMPLETED_STEPS[pi_isp_mdns_ifaces]'
    save_answer "isp_vlan_numbering" "first_isp_vlan_${ISP_VLAN_BASE}"
    save_answer "isp_vlan_base" "$ISP_VLAN_BASE"
fi

# User / mgmt / wired VLANs must not collide with reserved VLAN 1 or ISP uplinks.
RESERVED_VLAN_IDS="1"
for ((_r=0; _r<NUM_ISPS; _r++)); do
    RESERVED_VLAN_IDS="$RESERVED_VLAN_IDS $(isp_vlan_id "$_r")"
done
for _u in "${VLAN_LIST[@]}" "$MANAGEMENT_VLAN" "$WIRED_VLAN"; do
    for _r in $RESERVED_VLAN_IDS; do
        if [ "$_u" = "$_r" ]; then
            die "VLAN $_u is reserved (VLAN 1 = unused native; ISP uplinks start at VLAN ${ISP_VLAN_BASE}). Pick different user / management / wired VLAN IDs."
        fi
    done
done

declare -A ISP_NAMES
declare -A ISP_NETWORK_PORTION

ISP_VLAN_CONFIG=""

normalize_isp_network_portion() {
    local value="$1"
    value="$(printf '%s' "$value" | tr -d '[:space:]')"
    value="$(first_three_octets "$value")"
    if ! [[ "$value" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
        return 1
    fi
    printf '%s' "$value"
}

for ((v=1; v<=NUM_ISPS; v++)); do
    isp_idx=$((v - 1))
    isp_vid="$(isp_vlan_id "$isp_idx")"
    prompt_required isp_name "Enter name for ISP #$v (uplink VLAN $isp_vid, router/ISP name)" "isp_${isp_idx}_name"
    ISP_NAMES[$isp_idx]="$isp_name"

    if [ "$v" -eq 1 ]; then
        if answer_exists "isp_0_network_portion"; then
            CURRENT_THREE_OCTETS="${SAVED_ANSWERS[isp_0_network_portion]}"
        else
            CURRENT_THREE_OCTETS="$(first_three_octets "$CURRENT_SUBNET")"            
        fi
        CURRENT_THREE_OCTETS="$(normalize_isp_network_portion "$CURRENT_THREE_OCTETS")" \
            || die "Could not derive a 3-octet ISP network portion from: ${SAVED_ANSWERS[isp_0_network_portion]:-$CURRENT_SUBNET}"
        save_answer "isp_0_network_portion" "$CURRENT_THREE_OCTETS"
        echo "For ISP #$v ($isp_name) on VLAN $isp_vid, using network portion: $CURRENT_THREE_OCTETS"
        ISP_NETWORK_PORTION[$isp_idx]="$CURRENT_THREE_OCTETS"
    else
        portion_key="isp_${isp_idx}_network_portion"
        while true; do
            prompt_required isp_network_portion \
                "Enter ISP VLAN network portion for VLAN $isp_vid (e.g. 10.5.2 or 192.168.2)" \
                "$portion_key"
            if normalized="$(normalize_isp_network_portion "$isp_network_portion")"; then
                isp_network_portion="$normalized"
                save_answer "$portion_key" "$isp_network_portion"
                break
            fi
            echo "Please enter at least three octets, e.g. 192.168.3 or 192.168.3.254."
            invalidate_answer "$portion_key"
        done
        ISP_NETWORK_PORTION[$isp_idx]="$isp_network_portion"
    fi

    # No ARP detection on ISP VLANs (see build_isp_vlan_stanza).
    ISP_VLAN_CONFIG+="
$(build_isp_vlan_stanza "$isp_vid" "$isp_name" "UPLINK-TO-$isp_name")
"
done

# VLAN 1 stays present as unused native (no SVI). Comware already has VLAN 1.
ISP_VLAN_CONFIG="
vlan 1
name unused_native
description UNUSED-NATIVE-UNTAGGED
#
${ISP_VLAN_CONFIG}"

# Build VLAN config blocks. User VLANs + management + wired.
VLAN_CONFIG=""
for idx in "${!VLAN_LIST[@]}"; do
    vlan="${VLAN_LIST[$idx]}"
    name="${VLAN_NAMES[$idx]}"
    VLAN_CONFIG+="$(build_managed_vlan_stanza "$vlan" "$name")"
    VLAN_CONFIG+=$'\n'
done

VLAN_CONFIG+="
vlan $MANAGEMENT_VLAN
name management
dhcp snooping binding record
arp detection enable
#
vlan $WIRED_VLAN
name wired_unregistered
dhcp snooping binding record
arp detection enable
#
"

# ISP_NAMES[i], ISP_NETWORK_PORTION[i], uplink VLAN = i+ISP_VLAN_BASE (ISP 0 → 2)

declare -A VLAN_ISP_INDEX=()   # vlan_id -> index into ISP_NAMES

info "VLAN → ISP routing"
echo "=== VLAN→ISP routing (single-ISP auto-assign build 2026-11-07) ==="
isp_count="${#ISP_NAMES[@]}"
echo "ISP count: $isp_count (NUM_ISPS=${NUM_ISPS:-unset})"
# Auto-assign whenever there is only one ISP, regardless of how NUM_ISPS was set.
if [ "$isp_count" -le 1 ] || [ "${NUM_ISPS:-1}" -eq 1 ]; then
    echo "Only one ISP configured (${ISP_NAMES[0]:-ISP}). Assigning all user VLANs to it (no prompt)."
    for vlan in "${VLAN_LIST[@]}"; do
        VLAN_ISP_INDEX[$vlan]=0
        save_answer "vlan_${vlan}_isp" "1"
        echo "  VLAN $vlan → ISP 1 (${ISP_NAMES[0]:-ISP})"
    done
else
    for vlan in "${VLAN_LIST[@]}"; do
        echo
        echo "User VLAN $vlan — which ISP should carry this VLAN’s traffic?"
        for i in $(printf '%s\n' "${!ISP_NAMES[@]}" | sort -n); do
            echo "  $((i + 1))) ${ISP_NAMES[$i]}  (uplink VLAN $(isp_vlan_id "$i"), net ${ISP_NETWORK_PORTION[$i]}.0/24)"
        done
        while true; do
            prompt_line ans "Enter ISP number [1-${#ISP_NAMES[@]}]: " "vlan_${vlan}_isp"
            if [[ "$ans" =~ ^[0-9]+$ ]] && [ "$ans" -ge 1 ] && [ "$ans" -le "${#ISP_NAMES[@]}" ]; then
                VLAN_ISP_INDEX[$vlan]=$((ans - 1))
                break
            fi
            echo "Invalid choice."
            invalidate_answer "vlan_${vlan}_isp"
        done
    done
fi

declare -a ISP_GW=()
for i in $(printf '%s\n' "${!ISP_NAMES[@]}" | sort -n); do
    default_gw="${ISP_NETWORK_PORTION[$i]}.1"
    prompt_default gw \
        "Gateway IP for ISP ${ISP_NAMES[$i]} (subnet ${ISP_NETWORK_PORTION[$i]}.0/24)" \
        "$default_gw" \
        "isp_${i}_gateway"
    ISP_GW[$i]="$gw"
done

# =============================================================================
# Pi addresses on ISP uplink VLANs (mDNS / printer LAN)
# =============================================================================

suggest_free_ips_on_subnet() {
    local three="$1"
    local do_scan="$2"
    local network="${three}.0/24"
    local used=""
    local candidate_octet ip skip

    if is_yes "$do_scan" && command -v nmap >/dev/null 2>&1; then
        echo
        echo "Scanning ${network} for used addresses..."
        used="$(nmap -sn "$network" 2>/dev/null | grep "Nmap scan report for" | awk '{print $NF}' | tr -d '()' || true)"
        if [ -n "$used" ]; then
            echo "Used IPs on ${network}:"
            echo "$used" | sort -t . -k 4 -n
        else
            echo "nmap returned no live hosts (this machine may not reach ${network})."
        fi
    elif is_yes "$do_scan"; then
        echo "nmap is not installed; suggesting unused last octets without a live scan."
    fi

    echo "Suggested free IPs on ${three}.0/24 (skipping .1, .254, switch IPs, ISP gateway):"
    for candidate_octet in 4 5 6 7 8 9 10 11 12 13 14 15 20 24 30 40; do
        ip="${three}.${candidate_octet}"
        skip=0
        [ -n "$used" ] && echo "$used" | grep -qx "$ip" && skip=1
        [ "$ip" = "${three}.1" ] && skip=1
        [ "$ip" = "${three}.254" ] && skip=1
        for gw in "${ISP_GW[@]}"; do
            [ "$ip" = "$gw" ] && skip=1
        done
        for sw in "${IPS[@]}"; do
            [ "$(last_octet "$sw")" = "$candidate_octet" ] && skip=1
        done
        [ "$skip" -eq 0 ] && echo "  $ip"
    done
}

declare -A ISP_PI_IP=()

info "Pi static IPs on ISP VLANs (needed for Bonjour/mDNS to printers on those LANs)"

echo
echo "The Pi must sit on each ISP VLAN that may host a printer."
echo "Pick an address that is NOT the ISP gateway, a switch SVI, or in the"
echo "router DHCP pool — then reserve it on that router."

need_isp_pi_scan=0
for i in $(printf '%s\n' "${!ISP_NAMES[@]}" | sort -n); do
    if ! answer_exists "isp_${i}_pi_ip"; then
        need_isp_pi_scan=1
        break
    fi
done

scan_isp_pi="n"
if [ "$need_isp_pi_scan" -eq 1 ]; then
    prompt_line scan_isp_pi \
        "Would you like to scan each ISP subnet for used IPs? (y/n): " \
        "scan_isp_pi_ips"

    if is_yes "$scan_isp_pi"; then
        if ! command -v nmap >/dev/null 2>&1; then
            echo "nmap is not installed (recommended for finding free IPs)."
            prompt_line install_nmap_isp \
                "Would you like to install nmap now? (y/n): " \
                "install_nmap_isp_pi"
            if is_yes "$install_nmap_isp"; then
                apt-get update -qq
                apt-get install -y nmap
            else
                echo "Skipping live scan. You will choose IPs from suggested last octets."
            fi
        fi
    fi
else
    echo "Saved Pi IPs exist for every ISP VLAN; skipping subnet scans."
fi

for i in $(printf '%s\n' "${!ISP_NAMES[@]}" | sort -n); do
    vid="$(isp_vlan_id "$i")"
    three="${ISP_NETWORK_PORTION[$i]}"
    default_ip="${three}.${PORTAL_IP_BYTE:-4}"

    if answer_exists "isp_${i}_pi_ip"; then
        isp_pi_ip="${SAVED_ANSWERS[isp_${i}_pi_ip]}"
        echo "Using saved Pi IP on ISP ${ISP_NAMES[$i]} (VLAN ${vid}): ${isp_pi_ip}"
        ISP_PI_IP[$i]="$isp_pi_ip"
        continue
    fi

    suggest_free_ips_on_subnet "$three" "$scan_isp_pi"

    while true; do
        prompt_default isp_pi_ip \
            "Static IP for the Pi on ISP ${ISP_NAMES[$i]} (VLAN ${vid}, net ${three}.0/24)" \
            "$default_ip" \
            "isp_${i}_pi_ip"
        if [[ "$isp_pi_ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] \
           && [ "$(first_three_octets "$isp_pi_ip")" = "$three" ]; then
            if [ "$isp_pi_ip" = "${ISP_GW[$i]}" ]; then
                echo "That is the ISP gateway. Choose another address."
                invalidate_answer "isp_${i}_pi_ip"
                continue
            fi
            ISP_PI_IP[$i]="$isp_pi_ip"
            break
        fi
        echo "Enter an IPv4 address in ${three}.0/24."
        invalidate_answer "isp_${i}_pi_ip"
    done

    cat <<EOF

Reserve this address in the DHCP server on ${ISP_NAMES[$i]} (VLAN ${vid}):
  Host:  pi-mdns-vlan${vid}
  IP:    ${ISP_PI_IP[$i]}

If you skip the reservation, that router may later give the same IP to a
phone or the printer.

EOF
    prompt_ack "isp_${i}_dhcp_reserved" \
        "Press Enter after you have reserved ${ISP_PI_IP[$i]} on ${ISP_NAMES[$i]}, or to continue and do it later: "
done

collect_pi_default_route_answers() {
    info "Pi host default internet route"

    echo
    echo "This is the Pi's own default route (apt, portal, outbound APIs)."
    echo "It does NOT change guest VLAN internet — that stays on the 5130 PBR."
    echo
    echo "  wifi        — keep using the Wi-Fi SSH NIC (current behaviour, best for recovery)"
    echo "  management  — default via the first switch SVI on VLAN ${MANAGEMENT_VLAN}"
    
    echo

   prompt_default PI_DEFAULT_ROUTE_SOURCE \
        "Pi default internet source (wifi / management)" \
        "wifi" \
        "pi_default_route_source"

    case "${PI_DEFAULT_ROUTE_SOURCE,,}" in
        wifi|management) ;;
        *)
            echo "Invalid source; using wifi."
            PI_DEFAULT_ROUTE_SOURCE="wifi"
            save_answer "pi_default_route_source" "wifi"
            ;;
    esac

    PI_DEFAULT_ROUTE_DEV=""
    PI_DEFAULT_ROUTE_GW=""
    PI_DEFAULT_ROUTE_METRIC="100"
    PI_WIFI_ROUTE_METRIC="600"

    case "${PI_DEFAULT_ROUTE_SOURCE,,}" in
        wifi)
            PI_DEFAULT_ROUTE_DEV="${PI_WIFI_IFACE:-wlan0}"
            PI_DEFAULT_ROUTE_GW=""
            echo "Pi default will stay on Wi-Fi (${PI_DEFAULT_ROUTE_DEV})."
            ;;
        management)
            PI_DEFAULT_ROUTE_DEV="${WAN_IFACE}.${MANAGEMENT_VLAN}"
            PI_DEFAULT_ROUTE_GW="${MGMT_GATEWAY:-${LOCAL_BASE}.${MANAGEMENT_VLAN}.${FIRST_SWITCH_OCTET}}"
            prompt_default PI_DEFAULT_ROUTE_GW \
                "Gateway for Pi default route on ${PI_DEFAULT_ROUTE_DEV}" \
                "$PI_DEFAULT_ROUTE_GW" \
                "pi_default_route_gw_management"
            echo "Pi default will be via ${PI_DEFAULT_ROUTE_GW} dev ${PI_DEFAULT_ROUTE_DEV}."
            echo "Which ISP that actually uses depends on PBR for VLAN ${MANAGEMENT_VLAN}."
            ;;        
    esac

    if [ "${SAVED_ANSWERS[pi_default_route_dev]:-}" != "$PI_DEFAULT_ROUTE_DEV" ] || [ "${SAVED_ANSWERS[pi_default_route_gw]:-}" != "${PI_DEFAULT_ROUTE_GW:-}" ]; then
        unset 'COMPLETED_STEPS[pi_networkd]'
    fi
    save_answer "pi_default_route_dev" "$PI_DEFAULT_ROUTE_DEV"
    save_answer "pi_default_route_gw" "${PI_DEFAULT_ROUTE_GW:-}"
}

collect_pi_mdns_isp_answers() {
    info "mDNS / printing on ISP LAN (VLAN ${ISP_VLAN_BASE}..$(last_isp_vlan_id))"

    echo
    echo "Devices on an ISP router LAN (e.g. EE-Deco 192.168.1.0/24) can reach"
    echo "printers on a user VLAN only if the Pi reflects mDNS on that ISP VLAN."
    echo "That requires a Pi IP on ${WAN_IFACE:-eth0}.N and VLAN N on the Pi trunk."
    echo
    echo "  n — leave ISP VLAN NICs unaddressed. First-ISP Bonjour then depends on"
    echo "      Wi-Fi (wlan0). Fine for install; printing dies if Wi-Fi dies."
    echo "  y — at the END of install, add the reserved ISP Pi IPs. If the Pi"
    echo "      default route is 'management', Wi-Fi IPv4 is then disabled and"
    echo "      you SSH to the management address instead."
    echo

    prompt_default PI_ENABLE_ISP_MDNS \
        "Enable Pi IPs on ISP VLANs for Ethernet mDNS/printing? (y/n)" \
        "n" \
        "pi_enable_isp_mdns"
}

finalize_pi_isp_mdns_interfaces() {
    : "${WAN_IFACE:?WAN_IFACE is not set}"
    : "${PI_USER:?PI_USER is not set}"

    if step_done "pi_isp_mdns_ifaces"; then
        echo "Skipping completed step: ISP VLAN addresses / mDNS cutover"
        return 0
    fi

    info "ISP VLAN addresses and mDNS cutover"

    if ! is_yes "${PI_ENABLE_ISP_MDNS:-n}"; then
        echo "Leaving ${WAN_IFACE}.$(isp_vlan_id 0)..$(last_isp_vlan_id) without IPv4."
        echo "If you need Deco-LAN <-> VLAN printing, keep Wi-Fi associated;"
        echo "Bonjour on 192.168.1.0/24 will use wlan0 and needs a stable AP."
        complete_step "pi_isp_mdns_ifaces"
        return 0
    fi

    if [ "${PI_DEFAULT_ROUTE_SOURCE,,}" = "wifi" ]; then
        cat <<EOF
Pi internet is Wi-Fi. Not adding IPs on ${WAN_IFACE}.$(isp_vlan_id 0)..$(last_isp_vlan_id).

Those addresses are the same subnet as wlan0 and would black-hole SSH
and break Bonjour. First-ISP printing will use wlan0; that AP must stay up.

Later, to move printing onto Ethernet:
  1. SSH to ${LOCAL_BASE}.${MANAGEMENT_VLAN}.${PORTAL_IP_BYTE}
  2. Permit ISP VLANs on the Pi trunk (already in new switch configs)
  3. Add Address=${ISP_PI_IP[0]:-<reserved>}/24 on ${WAN_IFACE}.$(isp_vlan_id 0)
  4. Disable IPv4 on the Wi-Fi connection
EOF
        complete_step "pi_isp_mdns_ifaces"
        return 0
    fi

    local mgmt_ip
    mgmt_ip="${LOCAL_BASE}.${MANAGEMENT_VLAN}.${PORTAL_IP_BYTE}"

    cat <<EOF

About to put reserved IPs on ISP VLAN interfaces (${WAN_IFACE}.$(isp_vlan_id 0) .. .$(last_isp_vlan_id)).
That is the same subnet as site Wi-Fi. SSH to ${PI_WIFI_IP} will drop.

After this step, SSH with the same key to the management address:
  ssh -i ${PI_KEY_PATH} ${PI_USER}@${mgmt_ip}

Checking that management path works before touching Wi-Fi...
EOF

    if ! pi_ssh "ip addr show ${WAN_IFACE}.${MANAGEMENT_VLAN} | grep -q ${mgmt_ip}"; then
        die "Management address ${mgmt_ip} is not on ${WAN_IFACE}.${MANAGEMENT_VLAN}. Refusing cutover."
    fi
    if ! pi_ssh "ping -c 2 -W 2 ${PI_DEFAULT_ROUTE_GW} >/dev/null"; then
        die "Cannot ping management gateway ${PI_DEFAULT_ROUTE_GW}. Refusing cutover. Use the console."
    fi

    echo "Probing SSH to ${mgmt_ip} from this installer host..."
    if ! ssh_pi_host "$mgmt_ip" "echo management_ssh_ok" >/dev/null 2>&1; then
        cat <<EOF
Cannot SSH to ${PI_USER}@${mgmt_ip} from this installer host
(typical when the installer laptop is only on Wi-Fi 192.168.1.0/24).

Not putting IPs on ISP VLAN NICs — that would drop SSH to ${PI_WIFI_IP}.
Leaving Wi-Fi as the 192.168.1.0/24 path.

Later, from a host that can reach VLAN ${MANAGEMENT_VLAN}:
  ssh -i ${PI_KEY_PATH} ${PI_USER}@${mgmt_ip}
  sudo ./installer.sh --forget-step pi_isp_mdns_ifaces
  sudo ./installer.sh
EOF
        complete_step "pi_isp_mdns_ifaces"
        return 0
    fi

    echo "Management SSH works. Switching installer SSH target to ${mgmt_ip}."
    PI_WIFI_IP="$mgmt_ip"

    local i vid tmp_net
    for i in $(printf '%s\n' "${!ISP_NAMES[@]}" | sort -n); do
        vid="$(isp_vlan_id "$i")"
        if [ -z "${ISP_PI_IP[$i]:-}" ]; then
            echo "Skipping VLAN ${vid}: no reserved ISP_PI_IP."
            continue
        fi
        echo "Addressing ${WAN_IFACE}.${vid} as ${ISP_PI_IP[$i]}/24"
        tmp_net="$(mktemp)"
        cat > "$tmp_net" <<EOF
[Match]
Name=${WAN_IFACE}.${vid}

[Network]
Address=${ISP_PI_IP[$i]}/24
ConfigureWithoutCarrier=yes
EOF
        pi_scp_to "$tmp_net" "/tmp/21-vlan-${vid}.network"
        rm -f "$tmp_net"
        pi_sudo "mv /tmp/21-vlan-${vid}.network /etc/systemd/network/21-vlan-${vid}.network"
        pi_sudo "chown root:root /etc/systemd/network/21-vlan-${vid}.network"
        pi_sudo "chmod 644 /etc/systemd/network/21-vlan-${vid}.network"
        pi_sudo "networkctl reload || true"
        pi_sudo "networkctl reconfigure ${WAN_IFACE}.${vid} || true"
        pi_sudo "ip addr show ${WAN_IFACE}.${vid} || true"
    done

    echo "Disabling IPv4 on Wi-Fi so the ISP LAN is only on ${WAN_IFACE}.$(isp_vlan_id 0)."
    echo "Installer SSH from here on is ${PI_USER}@${mgmt_ip} (not Wi-Fi)."
    tmp_net="$(mktemp)"
    cat > "$tmp_net" <<'REMOTE'
#!/bin/bash
IFACE="${PI_WIFI_IFACE:-wlan0}"
command -v nmcli >/dev/null 2>&1 || exit 0
nmcli -t -f NAME,DEVICE con show --active | awk -F: -v iface="$IFACE" '$2==iface {print $1}' | while read -r con; do
    [ -n "$con" ] || continue
    nmcli con modify "$con" ipv4.method disabled || true
    # Do not nmcli con up — that races DHCP and can take Wi-Fi DOWN.
done
ip -4 addr flush dev "$IFACE" 2>/dev/null || true
REMOTE
    sed -i "s/\${PI_WIFI_IFACE:-wlan0}/${PI_WIFI_IFACE:-wlan0}/" "$tmp_net"
    pi_scp_to "$tmp_net" "/tmp/bf-disable-wlan-ipv4.sh"
    rm -f "$tmp_net"
    pi_sudo "bash /tmp/bf-disable-wlan-ipv4.sh && rm -f /tmp/bf-disable-wlan-ipv4.sh" || true

    echo
    if ssh_pi_host "$mgmt_ip" "echo still_ok" >/dev/null 2>&1; then
        echo "Cutover complete. SSH still works on the management address."
    else
        echo "Wi-Fi IPv4 is off and the installer session may have dropped."
        echo "That is expected. The VLAN addresses are already on the server."
        echo "This is not a failed install."
    fi
    echo
    echo "Admin SSH to this site from now on:"
    echo "  ssh -i ${PI_KEY_PATH} ${PI_USER}@${mgmt_ip}"
    echo
    echo "If a stale host key appears on your laptop:"
    echo "  ssh-keygen -R ${mgmt_ip}"
    echo
    save_answer "pi_wifi_ip_after_cutover" "$mgmt_ip"
    complete_step "pi_isp_mdns_ifaces"
}

declare -a ISP_SWITCH_HOST=()
declare -a ISP_SWITCH_PORT=()

# =============================================================================
# External VLANs (upstream DHCP — L2 transit + switch SVIs only)
# =============================================================================

info "External VLANs (managed by an upstream DHCP server)"

EXTERNAL_VLAN_LIST=()
declare -A EXTERNAL_VLAN_CIDR=()    # vlan_id -> e.g. 192.168.40.0/24
declare -A EXTERNAL_VLAN_PREFIX=()  # vlan_id -> prefix length
declare -A EXTERNAL_VLAN_IP=()      # "${vlan}_${switch_idx}" -> switch SVI IP

# Baseline CIDRs that external subnets must not overlap
KNOWN_CIDRS=()
for vlan in "${VLAN_LIST[@]}" "$MANAGEMENT_VLAN" "$WIRED_VLAN"; do
    KNOWN_CIDRS+=("${LOCAL_BASE}.${vlan}.0/24")
done
for ((v=0; v<NUM_ISPS; v++)); do
    KNOWN_CIDRS+=("${ISP_NETWORK_PORTION[$v]}.0/24")
done

if ! answer_exists "num_external_vlans"; then
    for j in "${!IPS[@]}"; do
        unset "COMPLETED_STEPS[switch_${j}_configured]"
    done
    unset 'COMPLETED_STEPS[pi_env_file]'
    state_save
fi

while true; do
    prompt_line NUM_EXTERNAL_VLANS \
        "How many external VLANs (upstream DHCP)? [0]: " \
        "num_external_vlans"
    if [ -z "$NUM_EXTERNAL_VLANS" ]; then
        NUM_EXTERNAL_VLANS=0
    fi
    if [[ "$NUM_EXTERNAL_VLANS" =~ ^[0-9]+$ ]]; then
        break
    fi
    echo "Please enter a non-negative integer."
    invalidate_answer "num_external_vlans"
done

for ((e=0; e<NUM_EXTERNAL_VLANS; e++)); do
    while true; do
        prompt_line ext_vlan \
            "External VLAN #$((e + 1)) — VLAN ID (2-4094): " \
            "external_vlan_${e}_id"
        if ! [[ "$ext_vlan" =~ ^[0-9]+$ ]] || [ "$ext_vlan" -lt 2 ] || [ "$ext_vlan" -gt 4094 ]; then
            echo "Invalid VLAN ID."
            invalidate_answer "external_vlan_${e}_id"
            continue
        fi
        # Must not collide with user / mgmt / wired / ISP uplink VLANs
        conflict=0
        for vlan in "${VLAN_LIST[@]}" "$MANAGEMENT_VLAN" "$WIRED_VLAN"; do
            if [ "$ext_vlan" = "$vlan" ]; then
                echo "VLAN $ext_vlan is already used as an internal VLAN."
                conflict=1
                break
            fi
        done
        if [ "$conflict" -eq 0 ]; then
            for ((v=0; v<NUM_ISPS; v++)); do
                if [ "$ext_vlan" = "$(isp_vlan_id "$v")" ] || [ "$ext_vlan" = "1" ]; then
                    echo "VLAN $ext_vlan is already used as unused native (1) or an ISP uplink VLAN."
                    conflict=1
                    break
                fi
            done
        fi
        if [ "$conflict" -eq 0 ]; then
            for prev in "${EXTERNAL_VLAN_LIST[@]}"; do
                if [ "$ext_vlan" = "$prev" ]; then
                    echo "VLAN $ext_vlan was already entered as an external VLAN."
                    conflict=1
                    break
                fi
            done
        fi
        if [ "$conflict" -eq 1 ]; then
            invalidate_answer "external_vlan_${e}_id"
            continue
        fi
        break
    done

    while true; do
        prompt_line ext_net \
            "External VLAN $ext_vlan — network address (e.g. 192.168.40.0): " \
            "external_vlan_${e}_network"
        if ! [[ "$ext_net" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
            echo "Enter a dotted IPv4 network address (host bits should be 0)."
            invalidate_answer "external_vlan_${e}_network"
            continue
        fi
        break
    done

    while true; do
        prompt_default ext_prefix \
            "External VLAN $ext_vlan — subnet prefix size" \
            "24" \
            "external_vlan_${e}_prefix"
        if ! [[ "$ext_prefix" =~ ^[0-9]+$ ]] || [ "$ext_prefix" -lt 8 ] || [ "$ext_prefix" -gt 30 ]; then
            echo "Prefix must be an integer from 8 to 30."
            invalidate_answer "external_vlan_${e}_prefix"
            continue
        fi
        if ! python3 -c "
import ipaddress,sys
try:
    ipaddress.ip_network(sys.argv[1]+'/'+sys.argv[2], strict=True)
except Exception as e:
    print(e)
    raise SystemExit(1)
" "$ext_net" "$ext_prefix" 2>/dev/null; then
            echo "Invalid network/prefix combination (host bits set or bad prefix)."
            invalidate_answer "external_vlan_${e}_network"
            invalidate_answer "external_vlan_${e}_prefix"
            continue
        fi
        ext_cidr="${ext_net}/${ext_prefix}"
        if conflict_with="$(cidr_conflicts_with_any "$ext_cidr" "${KNOWN_CIDRS[@]}")"; then
            echo "Subnet $ext_cidr overlaps existing subnet $conflict_with."
            invalidate_answer "external_vlan_${e}_network"
            invalidate_answer "external_vlan_${e}_prefix"
            continue
        fi
        break
    done

    EXTERNAL_VLAN_LIST+=("$ext_vlan")
    EXTERNAL_VLAN_CIDR[$ext_vlan]="$ext_cidr"
    EXTERNAL_VLAN_PREFIX[$ext_vlan]="$ext_prefix"
    KNOWN_CIDRS+=("$ext_cidr")

    three="$(echo "$ext_net" | cut -d. -f1-3)"
    for j in "${!IPS[@]}"; do
        last="$(last_octet "${IPS[$j]}")"
        default_ip="${three}.${last}"
        while true; do
            prompt_default sw_ip \
                "Switch #$((j + 1)) (${IPS[$j]}) IP on external VLAN $ext_vlan" \
                "$default_ip" \
                "external_vlan_${e}_switch_${j}_ip"
            if ! [[ "$sw_ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
                echo "Invalid IPv4 address."
                invalidate_answer "external_vlan_${e}_switch_${j}_ip"
                continue
            fi
            if ! ip_in_cidr "$sw_ip" "$ext_cidr"; then
                echo "$sw_ip is not inside $ext_cidr."
                invalidate_answer "external_vlan_${e}_switch_${j}_ip"
                continue
            fi
            EXTERNAL_VLAN_IP["${ext_vlan}_${j}"]="$sw_ip"
            break
        done
    done
done

EXTERNAL_VLANS_CSV="$(join_by_comma "${EXTERNAL_VLAN_LIST[@]}")"
EXTERNAL_VLAN_SUBNETS_CSV=""
for ext_vlan in "${EXTERNAL_VLAN_LIST[@]}"; do
    EXTERNAL_VLAN_SUBNETS_CSV="$(csv_append "$EXTERNAL_VLAN_SUBNETS_CSV" "${ext_vlan}:${EXTERNAL_VLAN_CIDR[$ext_vlan]}")"
done
echo "External VLANs: ${EXTERNAL_VLANS_CSV:-none}"
echo "External subnets: ${EXTERNAL_VLAN_SUBNETS_CSV:-none}"

# Append external VLAN definitions to the switch VLAN config block
for ext_vlan in "${EXTERNAL_VLAN_LIST[@]}"; do
    VLAN_CONFIG+="
vlan $ext_vlan
name external_${ext_vlan}
description EXTERNAL-DHCP-VLAN-${ext_vlan}
dhcp snooping binding record
#
"
done

# =============================================================================
# NAT logger SSH key setup (runs as a named step during the deploy phase)
# =============================================================================
deploy_preauth_relay() {
    # Deploy/refresh the pre-auth Microsoft sign-in relay (TLS SNI walled
    # garden). Idempotent: safe to run on every installer pass. With
    # PREAUTH_HTTPS_RELAY_ENABLED=auto the container self-disables (sleeps)
    # when DOMAIN_AUTH_PROVIDERS is empty, so starting it is always safe.
    local q_repo
    q_repo="$(shell_quote "$PI_REPO_DIR")"

    # Existing sites may still have a pre-relay checkout of the repository.
    if ! pi_ssh "grep -q 'preauth-relay' $q_repo/docker-compose.yml 2>/dev/null"; then
        info "Target repository predates the preauth-relay service — updating it"
        if ! pi_sudo "git -C $q_repo diff --quiet && git -C $q_repo pull --ff-only"; then
            die "Could not fast-forward the repository on the target host (local changes or diverged history).
Update it via the admin firmware page, or redo the clone with:
    sudo ./installer.sh --forget-step pi_repo_clone"
        fi
    fi

    info "Deploying pre-auth Microsoft sign-in relay (preauth-relay)"
    pi_sudo "cd $q_repo && if docker compose version >/dev/null 2>&1; then docker compose up -d preauth-relay; else docker-compose up -d preauth-relay; fi"

    if [ -z "${DOMAIN_AUTH_PROVIDERS:-}" ] && [ "${PREAUTH_HTTPS_RELAY_ENABLED:-auto}" = "auto" ]; then
        echo "preauth-relay installed but inactive (no DOMAIN_AUTH_PROVIDERS configured)."
        return 0
    fi

    info "Verifying pre-auth relay is intercepting portal HTTPS"
    pi_sudo "cd $q_repo && for attempt in \$(seq 1 30); do
        if docker logs preauth-relay 2>&1 | grep -q 'listening on'; then
            exit 0
        fi
        sleep 2
    done
    echo 'preauth-relay did not report listening; recent log:' >&2
    docker logs --tail=40 preauth-relay >&2
    exit 1" \
        || die "preauth-relay failed to start. Check 'docker logs preauth-relay' on the target host."

    pi_sudo "iptables -t nat -S PREROUTING | grep -q 'REDIRECT --to-ports ${PREAUTH_PROXY_PORT:-8443}'" \
        || die "preauth-relay nat redirect rule is missing on the target host."

    echo "Pre-auth Microsoft sign-in relay is active: unregistered devices can"
    echo "complete Microsoft password+MFA sign-in while other HTTPS stays blocked."
}

setup_nat_logger_keys() {
    local q_repo="$1"
    local ssh_dir="$REAL_HOME/.ssh"
    mkdir -p "$ssh_dir" && chmod 700 "$ssh_dir"

    # Keys live on the machine running the installer and are copied to the Pi
    # so nat-parser (/home/<pi-user>/.ssh → /config) can use them later.
    # nat_logger_type stays 'none' until set on the ISP Routers page.
    local udm_key="$ssh_dir/udm_key"
    local tel_key="$ssh_dir/tel_key"
    local pi_ssh_dir="/home/${PI_USER}/.ssh"

    echo
    echo "================================================================="
    echo "  NAT logger SSH keys"
    echo "================================================================="
    echo "ISP routers are seeded as nat_logger_type=none."
    echo "After install, set the type on Admin → ISP Routers."
    echo "nat-parser will then install the logger over SSH."
    echo

    if [ ! -f "$udm_key" ]; then
        echo "Generating UDM key: $udm_key"
        ssh-keygen -t ed25519 -f "$udm_key" -N "" -C "bf-network-udm-$(hostname)"
        chown "$REAL_USER":"$REAL_USER" "$udm_key" "$udm_key.pub"
    else
        echo "Using existing UDM key: $udm_key"
    fi

    if [ ! -f "$tel_key" ]; then
        echo "Generating OpenWRT/Teltonika key: $tel_key"
        ssh-keygen -t ed25519 -f "$tel_key" -N "" -C "bf-network-openwrt-$(hostname)"
        chown "$REAL_USER":"$REAL_USER" "$tel_key" "$tel_key.pub"
    else
        echo "Using existing OpenWRT key: $tel_key"
    fi

    pi_sudo "mkdir -p $(shell_quote "$pi_ssh_dir") && chmod 700 $(shell_quote "$pi_ssh_dir") && chown $PI_USER:$PI_USER $(shell_quote "$pi_ssh_dir")"
    pi_scp_to "$udm_key"     "/tmp/udm_key"
    pi_scp_to "$udm_key.pub" "/tmp/udm_key.pub"
    pi_scp_to "$tel_key"     "/tmp/tel_key"
    pi_scp_to "$tel_key.pub" "/tmp/tel_key.pub"
    pi_sudo "mv /tmp/udm_key /tmp/udm_key.pub /tmp/tel_key /tmp/tel_key.pub $(shell_quote "$pi_ssh_dir")/ && \
        chown $PI_USER:$PI_USER \
          $(shell_quote "$pi_ssh_dir")/udm_key \
          $(shell_quote "$pi_ssh_dir")/udm_key.pub \
          $(shell_quote "$pi_ssh_dir")/tel_key \
          $(shell_quote "$pi_ssh_dir")/tel_key.pub && \
        chmod 600 \
          $(shell_quote "$pi_ssh_dir")/udm_key \
          $(shell_quote "$pi_ssh_dir")/tel_key && \
        chmod 644 \
          $(shell_quote "$pi_ssh_dir")/udm_key.pub \
          $(shell_quote "$pi_ssh_dir")/tel_key.pub"

    echo
    echo "Install the matching public key on a router before setting its type."
    echo "ssh-copy-id from this machine, or paste the key on the router."
    echo
    echo "  UDM (key: ${udm_key}):"
    echo "    ssh-copy-id -i ${udm_key}.pub root@<UDM-IP>"
    echo "    # or on the UDM as root:"
    echo "    mkdir -p ~/.ssh && chmod 700 ~/.ssh"
    echo "    echo '$(cat "${udm_key}.pub")' >> ~/.ssh/authorized_keys"
    echo "    chmod 600 ~/.ssh/authorized_keys"
    echo
    echo "  OpenWRT / Teltonika (key: ${tel_key}):"
    echo "    ssh-copy-id -i ${tel_key}.pub root@<ROUTER-IP>"
    echo "    # or on the router as root:"
    echo "    mkdir -p ~/.ssh && chmod 700 ~/.ssh"
    echo "    echo '$(cat "${tel_key}.pub")' >> ~/.ssh/authorized_keys"
    echo "    chmod 600 ~/.ssh/authorized_keys"
    echo
    echo "  OPNsense (same key as OpenWRT: ${tel_key}):"
    echo "    System > Settings > Administration → enable Secure Shell (permit root login)"
    echo "    ssh-copy-id -i ${tel_key}.pub root@<OPNSENSE-IP>"
    echo "    # or on OPNsense as root:"
    echo "    mkdir -p ~/.ssh && chmod 700 ~/.ssh"
    echo "    echo '$(cat "${tel_key}.pub")' >> ~/.ssh/authorized_keys"
    echo "    chmod 600 ~/.ssh/authorized_keys"
    echo
    if ! answer_exists "nat_logger_keys_ready"; then
        prompt_ack "nat_logger_keys_ready" \
            "Press Enter after you have copied the public key to any router you will enable later (or Enter to do that afterwards)..."
    fi
}
# =============================================================================
# SSH key management for HP5130 and Pi containers
# =============================================================================

SSH_DIR="$REAL_HOME/.ssh"
BASE_KEY_NAME="id_ecdsa_hp5130"
DEFAULT_KEY_PATH="$SSH_DIR/$BASE_KEY_NAME"

if [ ! -d "$SSH_DIR" ]; then
    mkdir -p "$SSH_DIR"
    chmod 700 "$SSH_DIR"
    chown "$REAL_USER":"$REAL_USER" "$SSH_DIR"
fi

if answer_exists "switch_key_path"; then
    KEY_PATH="${SAVED_ANSWERS[switch_key_path]}"
    if [ ! -f "$KEY_PATH" ] || [ ! -f "$KEY_PATH.pub" ]; then
        echo "Saved switch key is incomplete or missing: $KEY_PATH"
        unset 'SAVED_ANSWERS[switch_key_path]'
        unset 'COMPLETED_STEPS[switch_key_ready]'
        state_save
    fi
fi

if ! answer_exists "switch_key_path"; then
    KEY_PATH="$DEFAULT_KEY_PATH"

    if [ -f "$KEY_PATH" ] && [ -f "$KEY_PATH.pub" ]; then
        echo
        echo "A key already exists at: $KEY_PATH"
        prompt_line create_new_key "Do you want to create a NEW key instead? (y/n): " "create_new_switch_key"

        if is_yes "$create_new_key"; then
            version=1
            while true; do
                VERSIONED_KEY="id_ecdsa_hp5130v$(printf "%03d" "$version")"
                NEW_KEY_PATH="$SSH_DIR/$VERSIONED_KEY"
                if [ ! -e "$NEW_KEY_PATH" ] && [ ! -e "$NEW_KEY_PATH.pub" ]; then
                    KEY_PATH="$NEW_KEY_PATH"
                    break
                fi
                version=$((version + 1))
            done
            save_answer "switch_key_path" "$KEY_PATH"
            echo "Creating new key: $KEY_PATH"
            ssh-keygen -t ecdsa -b 256 -f "$KEY_PATH" -N "" -C "hp5130-$(hostname)-v$(printf "%03d" "$version")"
            chown "$REAL_USER":"$REAL_USER" "$KEY_PATH" "$KEY_PATH.pub"
        else
            save_answer "switch_key_path" "$KEY_PATH"
            echo "Using existing key: $KEY_PATH"
        fi
    else
        rm -f "$KEY_PATH" "$KEY_PATH.pub"
        save_answer "switch_key_path" "$KEY_PATH"
        echo "Generating new SSH key pair for switch access..."
        ssh-keygen -t ecdsa -b 256 -f "$KEY_PATH" -N "" -C "hp5130-$(hostname)"
        chown "$REAL_USER":"$REAL_USER" "$KEY_PATH" "$KEY_PATH.pub"
    fi
fi

[ -f "$KEY_PATH" ] && [ -f "$KEY_PATH.pub" ] || die "Switch SSH key pair is missing at $KEY_PATH."
if ! step_done "switch_key_ready"; then
    complete_step "switch_key_ready"
else
    echo "Using saved switch key: $KEY_PATH"
fi

PUBLIC_KEY="$(comware_public_key_body "${KEY_PATH}.pub")" \
    || die "Failed to convert public key to HP 5130 format."

# =============================================================================
# Collect new switch username and Pi server setup questions
# =============================================================================

prompt_required NEW_USERNAME "Enter the NEW username for SSH access to HP5130 switches"

echo
cat <<EOF
==========================================
         PUBLIC KEY DEBUG OUTPUT
==========================================
Key path: $KEY_PATH
Key length (characters): ${#PUBLIC_KEY}

=== FULL PUBLIC KEY ===
$PUBLIC_KEY
==========================================
Public key converted to HP 5130 format successfully.
==========================================
EOF

info "Target host setup"
echo "Before continuing, install the OS (Raspberry Pi OS or Ubuntu Server) and confirm SSH works."
echo "Wi-Fi SSH is fine so you are not locked out while the wired NIC is reconfigured."
echo "By providing an SSH key you authorise this installer to use sudo on that host,"
echo "install Docker/Docker Compose, replace the bf-network repository directory,"
echo "configure systemd-networkd VLAN subinterfaces on the wired uplink, and reboot if required."
echo
echo "The install user MUST have passwordless sudo. On the target host run:"
echo
echo "  whoami"
echo "  sudo -n true && echo passwordless_ok || echo needs_password"
echo
echo "If that prints needs_password:"
echo
echo "  sudo mkdir -p /etc/sudoers.d"
echo "  echo \"\$(whoami) ALL=(ALL) NOPASSWD: ALL\" | sudo tee /etc/sudoers.d/bf-network"
echo "  sudo chmod 440 /etc/sudoers.d/bf-network"
echo "  sudo visudo -cf /etc/sudoers.d/bf-network"
echo "  sudo -n true && echo passwordless_ok"
echo
prompt_required PI_WIFI_IP "SSH address of the target host (Wi-Fi IP is OK)"
prompt_default PI_USER "SSH username on the target host" "admin"

info "Target host SSH key"

SAFE_PI="$(echo "$PI_WIFI_IP" | tr '.' '_' | tr -cd '[:alnum:]_')"
DEFAULT_PI_KEY_PATH="$SSH_DIR/pi_${SAFE_PI}"

if answer_exists "pi_key_path"; then
    PI_KEY_PATH="${SAVED_ANSWERS[pi_key_path]}"
    if [ ! -f "$PI_KEY_PATH" ]; then
        echo "Saved target host key missing: $PI_KEY_PATH"
        unset 'SAVED_ANSWERS[pi_key_path]'
        state_save
    fi
fi

if ! answer_exists "pi_key_path"; then
    prompt_line has_pi_key \
        "Do you already have an SSH private key for the target host? (y/n): " \
        "has_pi_key"

    if is_yes "$has_pi_key"; then
        while true; do
            prompt_required PI_KEY_PATH \
                "Enter full path to the private key" \
                "pi_existing_key_path"
            [ -f "$PI_KEY_PATH" ] && break
            echo "File not found: $PI_KEY_PATH"
            invalidate_answer "pi_existing_key_path"
        done
        save_answer "pi_key_path" "$PI_KEY_PATH"
    else
        PI_KEY_PATH="$DEFAULT_PI_KEY_PATH"
        save_answer "pi_key_path" "$PI_KEY_PATH"

        if [ ! -f "$PI_KEY_PATH" ]; then
            echo "Generating new SSH key pair for the target host: $PI_KEY_PATH"
            ssh-keygen -t ed25519 -f "$PI_KEY_PATH" -N "" -C "bf-network-pi-${SAFE_PI}"
            # fallback if ed25519 not wanted:
            # ssh-keygen -t rsa -b 4096 -f "$PI_KEY_PATH" -N "" -C "..."
            chown "$REAL_USER":"$REAL_USER" "$PI_KEY_PATH" "$PI_KEY_PATH.pub"
        fi

        if ! answer_exists "pi_public_key_installed"; then
            echo
            echo "============================================================"
            echo "  Install this public key on the target host"
            echo "============================================================"
            echo
            echo "On the target host (as ${PI_USER}), run:"
            echo
            echo "  mkdir -p ~/.ssh && chmod 700 ~/.ssh"
            echo "  echo '$(cat "${PI_KEY_PATH}.pub")' >> ~/.ssh/authorized_keys"
            echo "  chmod 600 ~/.ssh/authorized_keys"
            echo
            echo "Or from this machine (if password SSH still works once):"
            echo "  ssh-copy-id -i ${PI_KEY_PATH}.pub ${PI_USER}@${PI_WIFI_IP}"
            echo
            echo "Also enable passwordless sudo (required; this installer uses sudo -n):"
            echo
            echo "  whoami"
            echo "  sudo -n true && echo passwordless_ok || echo needs_password"
            echo
            echo "  sudo mkdir -p /etc/sudoers.d"
            echo "  echo '${PI_USER} ALL=(ALL) NOPASSWD: ALL' | sudo tee /etc/sudoers.d/bf-network"
            echo "  sudo chmod 440 /etc/sudoers.d/bf-network"
            echo "  sudo visudo -cf /etc/sudoers.d/bf-network"
            echo "  sudo -n true && echo passwordless_ok"
            echo
            echo
            echo "============================================================"
            prompt_ack "pi_public_key_installed" \
                "Press Enter after the public key and sudoers entry are installed on the target host..."
        fi 
    fi
fi

[ -f "$PI_KEY_PATH" ] || die "target host private key missing: $PI_KEY_PATH"


if ! pi_ssh_raw "echo pi SSH OK" >/dev/null 2>&1; then
    die "Cannot SSH to ${PI_USER}@${PI_WIFI_IP} with key $PI_KEY_PATH.
Install the public key on the target host first."
fi

if ! pi_ssh_raw "sudo -n true" >/dev/null 2>&1; then
    die "User ${PI_USER} on ${PI_WIFI_IP} does not have passwordless sudo.
On the target host run:

  whoami
  sudo -n true && echo passwordless_ok || echo needs_password

  sudo mkdir -p /etc/sudoers.d
  echo \"\$(whoami) ALL=(ALL) NOPASSWD: ALL\" | sudo tee /etc/sudoers.d/bf-network
  sudo chmod 440 /etc/sudoers.d/bf-network
  sudo visudo -cf /etc/sudoers.d/bf-network
  sudo -n true && echo passwordless_ok

Then re-run this installer."
fi

detect_vlan_parent_iface() {
    pi_ssh "bash -s -- $(shell_quote "$1")" <<'REMOTE'
set -o pipefail
ssh_iface="$1"
# Suggest an interface only when exactly one eligible wired NIC has carrier.
ip -o link show | awk -F': ' '
$0 !~ /[<,]LOWER_UP[,>]/ { next }
{
    n = $2
    if (n ~ /@/) next
    if (n == "lo") next
    if (n ~ /^(wlan|wlp|wwan|wwp)/) next
    if (n ~ /^(docker|veth|br-|virbr|cni|flannel|tailscale|tun|tap|wg|zt|macvlan)/) next
    if (n ~ /\./) next
    if (n ~ /^(eth|eno|ens|enp|enx)[0-9]/) print n
}
' | while IFS= read -r n; do
    [ "$n" = "$ssh_iface" ] && continue
    if [ -e "/sys/class/net/$n/device" ]; then
        printf '%s\n' "$n"
    fi
done
REMOTE
}
_ssh_iface="$(pi_ssh "ip -o -4 addr show to ${PI_WIFI_IP} | awk '{print \$2; exit}'" | tr -d '\r')"
_detected="$(detect_vlan_parent_iface "${_ssh_iface:-}" | tr -d '\r')"
echo "Target host interfaces:"
pi_ssh "ip -br link show"
if [ "$(printf '%s\n' "$_detected" | grep -c . || true)" -eq 1 ]; then
    prompt_default WAN_IFACE \
        "Wired interface that will carry 802.1Q VLANs (not the Wi-Fi SSH NIC)" \
        "$_detected"
else
    echo "No unique connected wired interface detected. Connect the switch trunk and select its interface."
    prompt_required WAN_IFACE \
        "Wired interface that will carry 802.1Q VLANs (not the Wi-Fi SSH NIC)"
fi

_default_kind="ubuntu"
case "$WAN_IFACE" in
    eth0|eth0.*) _default_kind="pi" ;;
esac
prompt_default TARGET_HOST_KIND \
    "Target host type: pi (Raspberry Pi OS / dhcpcd) or ubuntu (Intel/AMD, NetworkManager)" \
    "$_default_kind"

if [ -n "$_ssh_iface" ] && [ "$_ssh_iface" = "$WAN_IFACE" ]; then
    die "WAN_IFACE ($WAN_IFACE) is the same NIC as SSH ($PI_WIFI_IP / $_ssh_iface).
Pick the other interface for VLANs so this installer cannot drop SSH."
fi
PI_WIFI_IFACE="${_ssh_iface:-wlan0}"
echo "SSH stays on ${_ssh_iface:-unknown} ($PI_WIFI_IP); VLANs go on $WAN_IFACE."

prompt_default PI_REPO_DIR "Enter bf-network install directory" "/home/$PI_USER/bf-network"
# Branch, tag, or commit SHA. Default is BF_REPO_BRANCH (main).
# Example: 245da907b370bb407ca89b9cc990a267f103d50f
prompt_default BF_REPO_REF \
    "bf-network git ref to clone (branch, tag, or commit SHA)" \
    "$BF_REPO_BRANCH" \
    "bf_repo_ref"
if [ "${SAVED_ANSWERS[bf_repo_ref_applied]:-}" != "$BF_REPO_REF" ]; then
    echo "Git ref is '$BF_REPO_REF'; repository will be cloned/checked out again."
    unset 'COMPLETED_STEPS[pi_repo_clone]'
    unset 'COMPLETED_STEPS[pi_repo_patch]'
    unset 'COMPLETED_STEPS[pi_env_file]'
    unset 'COMPLETED_STEPS[pi_compose_up]'
    state_save
fi
prompt_default PORTAL_IP_BYTE "Enter target host server last octet" "4"
prompt_default HIJACK_DNS_IP_BYTE "Enter hijack DNS last octet" "5"
prompt_default ADMIN_EMAIL "Admin notification email" "robert.verrill@english.op.org"

# Owned email domains whose identity provider can verify user passwords
# directly (OAuth2 ROPC against Entra ID). Users on these domains can register
# devices with the same password they use to read their email. Format:
#   domain:tenant_id:client_id[;domain2:tenant_id2:client_id2]
# The client_id must be an Entra app registration with "Allow public client
# flows" enabled. Leave empty to disable (everyone uses BF-Network passwords).
info "Owned email domains for password verification"
echo "If you own an email domain (e.g. english.op.org on Microsoft 365), users on"
echo "that domain can register devices using their normal email password."
echo "Passwords for domains you do NOT own cannot be verified - those users will"
echo "use a BF-Network password instead."
prompt_default DOMAIN_AUTH_PROVIDERS \
    "Owned auth domains (domain:tenant_id:client_id;... or empty)" \
    "" \
    "domain_auth_providers"

# Ask for main domain
info "Oracle VPS Reverse Tunnel (Public Front Door)"
echo "You need one public VPS (e.g. Oracle Cloud) with Nginx installed."
echo "All domains will point to the same VPS IP."
echo

prompt_default MAIN_DOMAIN "Main domain (e.g. priory.english.op.org)" "priory.english.op.org"
PORTAL_URL="https://${MAIN_DOMAIN}"
CERT_STORE_DIR="/var/lib/bf-network-installer/certs/${MAIN_DOMAIN}"
CERT_REPO_DIR="${PI_REPO_DIR}/npm/letsencrypt/live/${MAIN_DOMAIN}"

prompt_default ORACLE_VPS_HTTPS_PORT \
    "Local HTTPS tunnel port on VPS - must be unique for each domain" \
    "9443" \
    "oracle_vps_https_port"

prompt_required ORACLE_VPS_HOST "Oracle VPS public IP or hostname"
DNS_ACK_KEY="oracle_dns_record_created_$(echo "$MAIN_DOMAIN" | tr '.-' '__' | tr -cd '[:alnum:]_')"

if ! answer_exists "$DNS_ACK_KEY"; then
    echo "IMPORTANT: Create DNS A record with name ${MAIN_DOMAIN} and value ${ORACLE_VPS_HOST}."
    prompt_ack "$DNS_ACK_KEY" "Press Enter after you have created this DNS record..."
else
    echo "Using saved acknowledgement: Oracle DNS A record created for this domain."
fi

prompt_default ORACLE_VPS_USER "Oracle VPS SSH username (usually ubuntu)" "ubuntu"



info "Oracle VPS SSH Key"

SAFE_DOMAIN="$(echo "$MAIN_DOMAIN" | tr '.' '_' | tr -cd '[:alnum:]_-')"
DEFAULT_ORACLE_KEY_PATH="$SSH_DIR/oracle_${SAFE_DOMAIN}"

echo "The reverse tunnel needs an SSH private key that can log into the Oracle VPS."
echo

if answer_exists "oracle_key_path"; then
    ORACLE_KEY_PATH="${SAVED_ANSWERS[oracle_key_path]}"
    if [ ! -f "$ORACLE_KEY_PATH" ]; then
        echo "Saved Oracle VPS key is missing: $ORACLE_KEY_PATH"
        unset 'SAVED_ANSWERS[oracle_key_path]'
        unset 'COMPLETED_STEPS[oracle_key_ready]'
        state_save
    fi
fi

if ! answer_exists "oracle_key_path"; then
    prompt_line has_oracle_key "Do you already have an SSH private key that works with the Oracle VPS for this domain? (y/n): " "has_oracle_key"

    if is_yes "$has_oracle_key"; then
        while true; do
            prompt_required ORACLE_KEY_PATH \
                "Enter the full path to the private key" \
                "oracle_existing_key_path"
            if [ -f "$ORACLE_KEY_PATH" ]; then
                break
            fi
            echo "File not found: $ORACLE_KEY_PATH"
            invalidate_answer "oracle_existing_key_path"
        done
        save_answer "oracle_key_path" "$ORACLE_KEY_PATH"
    else
        ORACLE_KEY_PATH="$DEFAULT_ORACLE_KEY_PATH"
        save_answer "oracle_key_path" "$ORACLE_KEY_PATH"

                if [ ! -f "$ORACLE_KEY_PATH" ]; then
            rm -f "$ORACLE_KEY_PATH.pub"
            echo "Generating a new SSH key pair for domain: $MAIN_DOMAIN"
            echo "Key will be saved as: $ORACLE_KEY_PATH"
            ssh-keygen -t ed25519 -f "$ORACLE_KEY_PATH" -N "" -C "oracle-${SAFE_DOMAIN}"
            chown "$REAL_USER":"$REAL_USER" "$ORACLE_KEY_PATH" "$ORACLE_KEY_PATH.pub"
        fi

        if ! answer_exists "oracle_public_key_installed"; then
            echo
            echo "============================================================"
            echo "  Install this public key on the Oracle VPS"
            echo "============================================================"
            echo
            echo "On the VPS (as ${ORACLE_VPS_USER}), run:"
            echo
            echo "  mkdir -p ~/.ssh && chmod 700 ~/.ssh"
            echo "  echo '$(cat "${ORACLE_KEY_PATH}.pub")' >> ~/.ssh/authorized_keys"
            echo "  chmod 600 ~/.ssh/authorized_keys"
            echo
            echo "Or from this machine (if password SSH still works once):"
            echo "  ssh-copy-id -i ${ORACLE_KEY_PATH}.pub ${ORACLE_VPS_USER}@${ORACLE_VPS_HOST}"
            echo
            echo "============================================================"
            prompt_ack \
                "oracle_public_key_installed" \
                "Press Enter after the public key is in authorized_keys on the Oracle VPS..."
        fi
    fi
fi

[ -f "$ORACLE_KEY_PATH" ] || die "Oracle VPS private key is missing: $ORACLE_KEY_PATH"
if ! step_done "oracle_key_ready"; then
    complete_step "oracle_key_ready"
else
    echo "Using saved Oracle VPS key: $ORACLE_KEY_PATH"
fi

ORACLE_VPS_SSH_KEY_PATH="/keys/oracle_rsa"
if [ "$RECOVERY_MODE" = "retarget-vps" ] && ! step_done "oracle_vps_configured"; then
    retarget_vps_seed_certificate
fi
if ! step_done "oracle_vps_configured"; then
    configure_oracle_vps
    complete_step "oracle_vps_configured"
fi
oracle_vps_registry_record

info "Admin SSH reverse tunnel via Oracle VPS"
echo "The Pi is not reachable from the internet. If you enable this, the Pi"
echo "opens a reverse SSH tunnel so you can hop: laptop -> VPS:22 -> VPS:localhost:PORT -> Pi:22."
echo "The extra port is bound on 127.0.0.1 only (GatewayPorts no). Port 22 on the VPS is unchanged."
echo
prompt_default INSTALL_SSH_TUNNEL \
    "Install admin SSH reverse tunnel via the VPS? (y/n)" \
    "y" \
    "install_ssh_tunnel"

if is_yes "$INSTALL_SSH_TUNNEL"; then
    if step_done "pi_ssh_reverse_tunnel" && answer_exists "oracle_vps_ssh_tunnel_port"; then
        ORACLE_VPS_SSH_TUNNEL_PORT="${SAVED_ANSWERS[oracle_vps_ssh_tunnel_port]}"
        echo "Admin SSH reverse tunnel already completed (127.0.0.1:${ORACLE_VPS_SSH_TUNNEL_PORT})."
        echo "Not allocating a new port and not starting a second tunnel."
        echo "To rebuild it:  sudo ./installer.sh --forget-step pi_ssh_reverse_tunnel"
    else
        pick_free_vps_tunnel_port 22022 \
            "oracle_vps_ssh_tunnel_port" \
            "VPS localhost port for Pi SSH reverse tunnel" \
            "reuse"
        ORACLE_VPS_SSH_TUNNEL_PORT="$REPLY_PORT"
        save_answer "oracle_vps_ssh_tunnel_port" "$ORACLE_VPS_SSH_TUNNEL_PORT"
    fi

    echo
    echo "These answers are only used to print copy-and-paste client instructions."
    _switch0_name="${SAVED_ANSWERS[switch_0_name]:-network}"
    _safe_site="$(printf '%s' "$_switch0_name" | tr '[:upper:]' '[:lower:]' | tr -cd '[:alpha:]' | head -c 24)"
    _default_tunnel_site="${CENTRAL_SITE_ID:-${SAVED_ANSWERS[central_site_id]:-bf-${_safe_site}-network}}"
    prompt_default SSH_TUNNEL_SITE_ID \
        "Site identifier for SSH Host aliases (Host <id>_pi; does not replace oracle-vps)" \
        "$_default_tunnel_site" \
        "ssh_tunnel_site_id"
    SSH_TUNNEL_SITE_ID="$(printf '%s' "$SSH_TUNNEL_SITE_ID" | tr '[:upper:]' '[:lower:]' | tr -cd '[:alnum:]._-' )"
    [ -n "$SSH_TUNNEL_SITE_ID" ] || SSH_TUNNEL_SITE_ID="site"
    save_answer "ssh_tunnel_site_id" "$SSH_TUNNEL_SITE_ID"
    echo "Pi SSH alias will be: ${SSH_TUNNEL_SITE_ID}_pi"

    prompt_default SSH_CLIENT_PLATFORM \
        "Print SSH client instructions for (windows/mac/linux/all)" \
        "all" \
        "ssh_client_platform"
    case "${SSH_CLIENT_PLATFORM,,}" in
        windows|mac|linux|all) ;;
        *)
            echo "Unknown platform '$SSH_CLIENT_PLATFORM'; using all."
            SSH_CLIENT_PLATFORM="all"
            save_answer "ssh_client_platform" "all"
            ;;
    esac
    if [[ "${SSH_CLIENT_PLATFORM,,}" == "windows" || "${SSH_CLIENT_PLATFORM,,}" == "all" ]]; then
        prompt_default WINDOWS_SSH_USER \
            "Windows account name (the folder name under C:\\Users)" \
            "RobertVerrill" \
            "windows_ssh_user"
        prompt_default WANT_PUTTY_INSTRUCTIONS \
            "Also print PuTTY instructions? (y/n)" \
            "y" \
            "want_putty_instructions"
    fi
    if [[ "${SSH_CLIENT_PLATFORM,,}" == "mac" || "${SSH_CLIENT_PLATFORM,,}" == "all" ]]; then
        prompt_default MAC_SSH_USER \
            "macOS account name (the folder name under /Users)" \
            "${REAL_USER:-admin}" \
            "mac_ssh_user"
    fi

    configure_oracle_vps_admin_sshd
else
    ORACLE_VPS_SSH_TUNNEL_PORT=""
    echo "Admin SSH reverse tunnel will not be installed."
fi


prompt_default PORTAL_POLL_URL "Portal poll URL" "$PORTAL_URL"
prompt_default INSTITUTION_URL "Institution URL" "https://english.op.org"
prompt_default INSTITUTION_BUTTON_TEXT "Institution button text" "Visit English Province"

prompt_default PORTAL_ADMIN_USER "Initial portal admin username" "admin"
prompt_secret_required PORTAL_ADMIN_PASSWORD "Initial portal admin password"
prompt_default EMAIL_VERIFICATION_REQUIRED "Require email verification?" "false"
prompt_default VERIFICATION_TIMEOUT_MINUTES "Verification timeout minutes" "15"
prompt_default WIFI_CONFIRM_TIMEOUT_SEC "WiFi confirmation timeout seconds" "1200"

info "Microsoft Graph Email"
echo
echo "Used to send portal / admin emails via Microsoft 365 (Graph API)."
echo
echo "How to obtain these values (Entra admin center):"
echo
echo "  1. Sign in as a tenant admin at https://entra.microsoft.com"
echo
echo "  2. Tenant ID"
echo "       Left menu: Entra ID → Overview → copy Tenant ID"
echo "       (Or open the app Overview: Directory (tenant) ID)"
echo
echo "  3. Register an application"
echo "       Entra ID → App registrations → New registration"
echo "       Name: e.g. London Network Admin"
echo "       Supported accounts: Single tenant only"
echo "       Redirect URI: leave blank (no platform)"
echo "       Click Register"
echo
echo "  4. Client ID"
echo "       On the app Overview page, copy Application (client) ID"
echo
echo "  5. Client secret"
echo "       Certificates & secrets → Client secrets → New client secret"
echo "       Add it, then copy the Value immediately (shown only once)"
echo
echo "  6. API permission"
echo "       API permissions → Add a permission → Microsoft Graph"
echo "       Choose Application permissions (not Delegated)"
echo "       Add Mail.Send → Add permissions"
echo "       Click Grant admin consent for your organisation"
echo
echo "  7. From email"
echo "       A mailbox in this tenant the app may send as"
echo "       (user or shared mailbox, e.g. noreply@english.op.org)"
echo
prompt_required GRAPH_TENANT_ID "Graph tenant ID"
prompt_required GRAPH_CLIENT_ID "Graph client ID"
prompt_secret_required GRAPH_CLIENT_SECRET "Graph client secret"
prompt_required GRAPH_FROM_EMAIL "Graph from email"

info "Nginx Proxy Manager"
prompt_default NPM_ADMIN_EMAIL "NPM admin email" "admin@example.com"
prompt_secret_required NPM_ADMIN_PASSWORD "NPM admin password"

info "Bunny.net DNS-01 Certificate (for local HTTPS)"

prompt_required BUNNY_API_KEY "Bunny.net API Key (Account → API Keys)"

info "Kea / Logging / Backups"
prompt_timezone
prompt_default KEA_LEASE_LIFETIME "Kea lease lifetime seconds" "86400"
prompt_default TEST_ENV "Enable TEST_ENV?" "true"
prompt_default ENABLE_DB_BACKUPS "Set up automatic database backups?" "y"
prompt_default BACKUP_RETENTION_DAYS "Backup retention days" "30"

info "Encrypted disaster-recovery backups"
echo "Each night the server makes an encrypted bundle (database without traffic"
echo "history, .env, keys, switch configs) and exchanges copies with the other"
echo "sites through bf-central. It needs the organisation's recovery PUBLIC key:"
echo "the BACKUP_PUBLIC_KEY value printed by  installer.sh --init-recovery-key ."
echo "Leave empty to set it up later; until then NO recovery bundles are made."
echo "(This answer is saved, so later installer runs keep the key in .env.)"
prompt_default BACKUP_PUBLIC_KEY \
    "Recovery public key (BACKUP_PUBLIC_KEY value, one line)" \
    "" \
    "backup_public_key"
BACKUP_PUBLIC_KEY="${BACKUP_PUBLIC_KEY#BACKUP_PUBLIC_KEY=}"
prompt_default NAT_RETENTION_DAYS "NAT log retention days" "90"
prompt_default DNS_RETENTION_DAYS "DNS log retention days" "90"
# Docker json-file logs rotate by size, not age: size x files caps each container (10m x 3 = 30 MB)
prompt_default DOCKER_LOG_MAX_SIZE "Docker per-container log max size before rotation" "10m"
prompt_default DOCKER_LOG_MAX_FILE "Docker rotated log files kept per container" "3"
prompt_default SWITCH_REPLUG_ENABLED "Enable automatic switch replug after wired approval?" "true"
prompt_default SWITCH_REPLUG_DELAY_SEC "Switch replug delay seconds" "3"
prompt_default SWITCH_POE \
    "PoE support for the HP 5130 switches (single yes/no applies to all, or comma-separated list matching SWITCH_HOSTS order, e.g. yes,no,yes)" \
    "yes" "switch_poe"
# Normalise: single value → yes/no; list → comma-separated yes/no in same order.
normalize_switch_poe() {
    local raw="$1"
    local out="" part lower
    # strip spaces around commas
    raw="$(printf '%s' "$raw" | tr -d ' ')"
    if [[ "$raw" != *,* ]]; then
        case "$(printf '%s' "$raw" | tr '[:upper:]' '[:lower:]')" in
            y|yes|true|1) printf 'yes' ;;
            *) printf 'no' ;;
        esac
        return
    fi
    IFS=',' read -ra parts <<< "$raw"
    for part in "${parts[@]}"; do
        lower="$(printf '%s' "$part" | tr '[:upper:]' '[:lower:]')"
        case "$lower" in
            y|yes|true|1) part=yes ;;
            *) part=no ;;
        esac
        if [ -n "$out" ]; then
            out="${out},${part}"
        else
            out="$part"
        fi
    done
    printf '%s' "$out"
}
SWITCH_POE="$(normalize_switch_poe "$SWITCH_POE")"
save_answer "switch_poe" "$SWITCH_POE"

info "UniFi Network Controller (Docker)"
prompt_default INSTALL_UNIFI_CONTROLLER "Install UniFi controller on the target host?" "y" "install_unifi_controller"



if is_yes "${INSTALL_UNIFI_CONTROLLER:-y}"; then
    # e.g. unifi → unifi.bf-network.duckdns.org  or  unifi.cambridge-network.english.op.org
    prompt_default UNIFI_SUBDOMAIN \
        "UniFi subdomain label (DNS name will be <label>.${MAIN_DOMAIN})" \
        "unifi" \
        "unifi_subdomain"

    UNIFI_FQDN="${UNIFI_SUBDOMAIN}.${MAIN_DOMAIN}"    

    DNS_UNIFI_KEY="oracle_dns_unifi_$(echo "$UNIFI_FQDN" | tr '.-' '__' | tr -cd '[:alnum:]_')"
    if ! answer_exists "$DNS_UNIFI_KEY"; then
        echo "IMPORTANT: Create a DNS A (or CNAME) record:"
        echo "  name:  ${UNIFI_FQDN}"
        echo "  value: ${ORACLE_VPS_HOST}"
        echo "  (same public IP as the portal VPS)"
        prompt_ack "$DNS_UNIFI_KEY" "Press Enter after the DNS record exists..."
    else
        echo "Using saved acknowledgement: DNS for ${UNIFI_FQDN}"
    fi

    pick_free_vps_tunnel_port "9446" "oracle_vps_unifi_https_port" \
        "Local HTTPS tunnel port on VPS for UniFi"
    ORACLE_VPS_UNIFI_HTTPS_PORT="$REPLY_PORT"

fi
# All of this site's tunnel ports are known now: keep the VPS registry current.
oracle_vps_registry_record

# If UniFi is newly enabled (or subdomain changed), cert SANs are wrong
if is_yes "${INSTALL_UNIFI_CONTROLLER:-y}"; then
    if [ "${SAVED_ANSWERS[install_unifi_controller_applied]:-}" != "y:${UNIFI_FQDN:-}" ]; then
        unset 'COMPLETED_STEPS[pi_dns_certificate]'
        unset 'COMPLETED_STEPS[pi_unifi_controller]'
        state_save
        echo "Will re-issue DNS-01 cert to include ${UNIFI_FQDN:-UniFi}."
    fi
    save_answer "install_unifi_controller_applied" "y:${UNIFI_FQDN}"
else
    if [ "${SAVED_ANSWERS[install_unifi_controller_applied]:-}" != "n" ]; then
        # Optional: re-issue without UniFi SAN, or leave old SANs (harmless)
        unset 'COMPLETED_STEPS[pi_dns_certificate]'
        state_save
    fi
    save_answer "install_unifi_controller_applied" "n"
fi



derive_pi_server_values

cat <<EOF

==========================================
Derived target host/server network settings
==========================================
NETWORK_WORD=$NETWORK_WORD
VALID_VLANS=$VALID_VLANS
VLAN_DEFAULTS=$VLAN_DEFAULTS
VLAN_PREFIX_MAP=$VLAN_PREFIX_MAP
ISP_VLAN_BASE=$ISP_VLAN_BASE
ISP_VLANS=$ISP_VLANS
EXTERNAL_VLANS=${EXTERNAL_VLANS:-}
EXTERNAL_VLAN_SUBNETS=${EXTERNAL_VLAN_SUBNETS:-}
MANAGEMENT_VLAN=$MANAGEMENT_VLAN
WIRED_VLAN=$WIRED_VLAN
PORTAL_IP=$PORTAL_IP
HIJACK_DNS_IP=$HIJACK_DNS_IP
UNREGISTERED_GW=$UNREGISTERED_GW
SWITCH_HOSTS=$SWITCH_HOSTS
SWITCH_HOSTS_BYTES=$SWITCH_HOSTS_BYTES
RADIUS_SERVER=$RADIUS_SERVER

SWITCH_KEY_PATH=$DOCKER_SWITCH_KEY_PATH
==========================================
EOF
prompt_ack "derived_settings_confirmed" "Press Enter to continue with switch configuration, then target host installation..."

# =============================================================================
# Downstream PoE switch / injector (non-PoE 5130 + UniFi APs)
# =============================================================================

info "PoE for UniFi APs (read this if the 5130 has no PoE)"
cat <<'EOF'
If this HP 5130 does not supply PoE and you power UniFi APs with a
separate PoE switch or injector (UGREEN and similar) that then plugs
into the 5130:

  Set the little mode switch on the back of that box to VLAN.

  On these units:
    Standard — all ports one LAN. AP DHCP Discovers often reach Kea
               but Offers never get back. The AP never gets an address.
    VLAN     — port isolation; downlinks only talk to the uplink.
               This is the required setting in front of a 5130 AP port.
    Extend   — long cable, 10 Mbps. Do not use this for APs.

  Use one uplink from the PoE box into one 5130 AP/hybrid port.
  Do not enable 5130 PoE on that same port while the injector is in line.
  If the 5130 itself has PoE and the AP is plugged straight into it,
  you can ignore this warning.
EOF
prompt_ack "poe_downstream_vlan_mode" \
    "Press Enter after any downstream PoE switch is set to VLAN (or if the 5130 itself supplies PoE)..."

# =============================================================================
# Main switch configuration loop
# =============================================================================

m=0
echo "DEBUG: IPS indices = ${!IPS[*]}"
echo "DEBUG: IPS values  = ${IPS[*]}"

# --restore-site rebuilds the server only; the switches are running.
if [ -n "$RESTORE_SITE_DIR" ]; then
    restore_site_skip_switches
fi



for j in "${!IPS[@]}"; do
    MGMT_IP="${IPS[$j]}"
    SWITCH_NUM=$((j + 1))
    IS_LAST_SWITCH=0
    if [ "$j" -eq $((${#IPS[@]} - 1)) ]; then
        IS_LAST_SWITCH=1
    fi


    echo
    echo "=========================================="
    echo "   Configuring Switch #$SWITCH_NUM ($MGMT_IP), j = $j"
    echo "=========================================="

    if step_done "switch_${j}_configured"; then
        echo "Switch #$SWITCH_NUM ($MGMT_IP) is already marked configured; skipping serial configuration."
        continue
    fi

        # Ask for switch name
    prompt_required SWITCH_NAME "Enter a name for this switch (e.g. AccessSW-01, CoreSW-02)" "switch_${j}_name"
    SAFE_SW_NAME="$(echo "$SWITCH_NAME" | tr -cd '[:alnum:]._-')"
    [ -n "$SAFE_SW_NAME" ] || SAFE_SW_NAME="switch${SWITCH_NUM}"

    SCHEDULER_CONFIG="
scheduler job backup-config
command 1 save force
command 2 tftp ${PORTAL_IP} put flash:/startup.cfg 5130-startup-${SAFE_SW_NAME}.cfg
#
scheduler schedule nightly-backup
user-role network-admin
job backup-config
time repeating at 03:15
#
"
    while true; do
        prompt_line KEA_PORT "Is a Kea target host server being connected to this switch? Enter port number (1-${NUMBER_OF_PORTS[$j]}) or press Enter for none: " "switch_${j}_kea_port"

        if [ -z "$KEA_PORT" ]; then
            KEA_PORT=""
            break
        fi

        if ! [[ "$KEA_PORT" =~ ^[0-9]+$ ]]; then
            echo "Please enter a valid number or press Enter for none."
            invalidate_answer "switch_${j}_kea_port"
            continue
        fi

        if [ "$KEA_PORT" -lt 1 ] || [ "$KEA_PORT" -gt "${NUMBER_OF_PORTS[$j]}" ]; then
            echo "Port must be between 1 and ${NUMBER_OF_PORTS[$j]}."
            invalidate_answer "switch_${j}_kea_port"
            continue
        fi
        break
    done

    prompt_secret_optional CURRENT_PASSWORD \
        "Enter the CURRENT admin password for this switch (press Enter if the password is empty)" \
        "switch_${j}_current_password"
    prompt_secret_optional NEW_ADMIN_PASSWORD "Enter NEW admin password for this switch (or press Enter to keep current)" "switch_${j}_new_admin_password"

    UPLINK_PORTS=()
    UPLINK_ISP_INDEXES=()
    uplink_prompt_index=0
    while [ $((NUM_ISPS - m)) -gt 0 ]; do
        uplink_key="switch_${j}_uplink_${uplink_prompt_index}"
        prompt_line port "Enter ISP uplink port (1-${NUMBER_OF_PORTS[$j]}) or press Enter to finish uplinks for this switch: " "$uplink_key"

        if [ -z "$port" ]; then
            if [ "$IS_LAST_SWITCH" -eq 1 ]; then
                echo "You must assign all remaining ISP uplinks on the last switch."
                invalidate_answer "$uplink_key"
                continue
            else
                break
            fi
        fi

        if ! [[ "$port" =~ ^[0-9]+$ ]] || [ "$port" -lt 1 ] || [ "$port" -gt "${NUMBER_OF_PORTS[$j]}" ]; then
            echo "Invalid port. Please enter a number between 1 and ${NUMBER_OF_PORTS[$j]}."
            invalidate_answer "$uplink_key"
            continue
        fi

        if [[ " ${UPLINK_PORTS[*]} " =~ " $port " ]]; then
            echo "Port $port is already assigned as an uplink on this switch."
            invalidate_answer "$uplink_key"
            continue
        fi

        UPLINK_PORTS+=("$port")
        UPLINK_ISP_INDEXES+=("$m")

        # ISP index m is attached on this switch, this port
        LAST_OCTET="$(last_octet "$MGMT_IP")"
        # Prefer mgmt VLAN IP; last octet is what ISPRouter.switch_host_ip() uses
        ISP_SWITCH_HOST[$m]="${LOCAL_BASE}.${MANAGEMENT_VLAN}.${LAST_OCTET}"
        # or, if you insist on the installer MGMT_IP:
        # ISP_SWITCH_HOST[$m]="$MGMT_IP"

        ISP_SWITCH_PORT[$m]="$(get_interface "$port" "${MAX_1GBS_PORT[$j]}")"
        save_answer "isp_${m}_switch_host" "${ISP_SWITCH_HOST[$m]}"
        save_answer "isp_${m}_switch_port" "${ISP_SWITCH_PORT[$m]}"

        
        m=$((m + 1))
        uplink_prompt_index=$((uplink_prompt_index + 1))
    done

    INTERSWITCH_PORTS=()
    interswitch_prompt_index=0
    while true; do
        interswitch_key="switch_${j}_interswitch_${interswitch_prompt_index}"
        prompt_line port "Enter inter-switch link port (1-${NUMBER_OF_PORTS[$j]}) or press Enter to finish: " "$interswitch_key"

        if [ -z "$port" ]; then
            break
        fi

        if ! [[ "$port" =~ ^[0-9]+$ ]] || [ "$port" -lt 1 ] || [ "$port" -gt "${NUMBER_OF_PORTS[$j]}" ]; then
            echo "Invalid port. Please enter a number between 1 and ${NUMBER_OF_PORTS[$j]}."
            invalidate_answer "$interswitch_key"
            continue
        fi

        if [[ " ${INTERSWITCH_PORTS[*]} " =~ " $port " ]]; then
            echo "Error: Port $port is already used as an inter-switch link on this switch."
            invalidate_answer "$interswitch_key"
            continue
        fi

        INTERSWITCH_PORTS+=("$port")
        interswitch_prompt_index=$((interswitch_prompt_index + 1))
    done

    LAST_OCTET="$(last_octet "$MGMT_IP")"

    VLAN_IFACE_CONFIG="
interface Vlan-interface1
description UNUSED-NATIVE-UNTAGGED
undo ip address
undo packet-filter
#
"
    for ((v=0; v<NUM_ISPS; v++)); do
        isp_vid="$(isp_vlan_id "$v")"
        VLAN_IFACE_CONFIG+="
interface Vlan-interface${isp_vid}
description UPLINK-TO-${ISP_NAMES[$v]}
ip address ${ISP_NETWORK_PORTION[$v]}.$LAST_OCTET 255.255.255.0
#
"
    done

    for vlan in "${VLAN_LIST[@]}"; do
        VLAN_IFACE_CONFIG+="
interface Vlan-interface$vlan
description GW_VLAN$vlan
ip address ${LOCAL_BASE}.${vlan}.${LAST_OCTET} 255.255.255.0
#
"
    done

    VLAN_IFACE_CONFIG+="
interface Vlan-interface$MANAGEMENT_VLAN
description GW_VLAN$MANAGEMENT_VLAN
ip address ${LOCAL_BASE}.${MANAGEMENT_VLAN}.${LAST_OCTET} 255.255.255.0
#
interface Vlan-interface$WIRED_VLAN
description GW_VLAN$WIRED_VLAN
ip address ${LOCAL_BASE}.${WIRED_VLAN}.${LAST_OCTET} 255.255.255.0
#
"

    for ext_vlan in "${EXTERNAL_VLAN_LIST[@]}"; do
        ext_ip="${EXTERNAL_VLAN_IP[${ext_vlan}_${j}]:-}"
        ext_prefix="${EXTERNAL_VLAN_PREFIX[$ext_vlan]:-24}"
        ext_mask="$(prefix_to_netmask "$ext_prefix")"
        if [ -n "$ext_ip" ]; then
            VLAN_IFACE_CONFIG+="
interface Vlan-interface$ext_vlan
description GW_EXTERNAL_VLAN$ext_vlan
ip address ${ext_ip} ${ext_mask}
#
"
        fi
    done

    UPLINK_CONFIG=""
    for idx in "${!UPLINK_PORTS[@]}"; do
        port="${UPLINK_PORTS[$idx]}"
        isp_index="${UPLINK_ISP_INDEXES[$idx]}"
        vlan_number="$(isp_vlan_id "$isp_index")"
        iface="$(get_interface "$port" "${MAX_1GBS_PORT[$j]}")"
        UPLINK_CONFIG+="
interface $iface
description UPLINK-TO-${ISP_NAMES[$isp_index]}
port link-type trunk
undo port trunk permit vlan 1
port trunk permit vlan $vlan_number
port trunk pvid vlan $vlan_number
dhcp snooping trust
arp detection trust
#
"
    done

    EXT_VLAN_SPACE=""
    if [ "${#EXTERNAL_VLAN_LIST[@]}" -gt 0 ]; then
        EXT_VLAN_SPACE="${EXTERNAL_VLAN_LIST[*]}"
    fi

    INTERSWITCH_CONFIG=""
    for port in "${INTERSWITCH_PORTS[@]}"; do
        iface="$(get_interface "$port" "${MAX_1GBS_PORT[$j]}")"
        INTERSWITCH_CONFIG+="$(build_interswitch_interface "$iface" "$(isp_trunk_vlan_span) ${VLAN_LIST[*]} $MANAGEMENT_VLAN $WIRED_VLAN $EXT_VLAN_SPACE")"
    done

    KEA_CONFIG=""
    if [ -n "$KEA_PORT" ]; then
        iface="$(get_interface "$KEA_PORT" "${MAX_1GBS_PORT[$j]}")"
        KEA_CONFIG+="
vlan ${PI_TRUNK_NATIVE_VLAN:-1028}
name pi_trunk_native
description UNUSED-NATIVE-ON-PI-TRUNK
#
interface $iface
description TRUNK-TO-PI-Kea
port link-type trunk
undo port trunk permit vlan 1
port trunk permit vlan $(isp_trunk_vlan_span) ${VLAN_LIST[*]} $MANAGEMENT_VLAN $WIRED_VLAN ${PI_TRUNK_NATIVE_VLAN:-1028}
port trunk pvid vlan ${PI_TRUNK_NATIVE_VLAN:-1028}
arp detection trust
dhcp snooping trust
#
"
    fi
    # VLAN-99 address for this switch (NAS-IP)
    SWITCH_NAS_IP="${LOCAL_BASE}.${MANAGEMENT_VLAN}.${LAST_OCTET}"

    DHCP_SNOOP_VLANS="$(isp_trunk_vlan_span)"
    # MANAGEMENT_VLAN must be snooped: APs DHCP on it and IPSG needs bindings
    for vlan in "${VLAN_LIST[@]}" "$MANAGEMENT_VLAN" "$WIRED_VLAN"; do
        DHCP_SNOOP_VLANS="$DHCP_SNOOP_VLANS $vlan"
    done

    RADIUS_CONFIG="
radius scheme rad1
primary authentication ${RADIUS_SERVER}
primary accounting ${RADIUS_SERVER}
key authentication simple ${RADIUS_SECRET}
key accounting simple ${RADIUS_SECRET}
user-name-format without-domain
nas-ip ${SWITCH_NAS_IP}
#
radius dynamic-author server
client ip ${RADIUS_SERVER} key simple ${RADIUS_SECRET}
#
domain macauth
authentication lan-access radius-scheme rad1
authorization lan-access radius-scheme rad1
accounting lan-access radius-scheme rad1
#
mac-authentication
mac-authentication domain macauth
#
stp bpdu-protection
#

dhcp snooping enable
dhcp snooping enable vlan $DHCP_SNOOP_VLANS
"
    DEFAULT_ROUTE_CONFIG=""
    if [ "$j" -eq 0 ]; then
        DEFAULT_ROUTE_CONFIG="
ip route-static 0.0.0.0 0 ${ISP_GW[0]}
#
"
    fi

    CLOCK_CONFIG="
clock timezone GMT add 00:00:00
clock summer-time BST 01:00:00 March last Sunday 02:00:00 October last Sunday 01:00:00
#
"
    NTP_CONFIG="
ntp-service enable
ntp-service source Vlan-interface${MANAGEMENT_VLAN}
ntp-service unicast-server ${PORTAL_IP}
ntp-service unicast-server 162.159.200.1
#
"

    DYNAMIC_CONFIG="$CLOCK_CONFIG$RADIUS_CONFIG$DEFAULT_ROUTE_CONFIG$ISP_VLAN_CONFIG$VLAN_IFACE_CONFIG$UPLINK_CONFIG$INTERSWITCH_CONFIG$KEA_CONFIG$NTP_CONFIG$SCHEDULER_CONFIG"

    

    if [ "$j" -eq 0 ]; then
        echo "Please plug the USB serial cable into the Pi installer/computer and the RJ45 end into the console port of the FIRST switch."
    else
        echo "Please move the RJ45 end of the serial cable to the console port of the NEXT switch ($MGMT_IP)."
    fi
    read -r -p "Press Enter when ready..."

    info "Phase 4: Detect Serial Port and Configure Switch #$SWITCH_NUM ($MGMT_IP)"

    if detect_switch_serial_port; then
        echo "Switch successfully detected on port: $DETECTED_PORT"
    else
        echo "Failed to detect switch on serial port. Skipping switch #$SWITCH_NUM."
        continue
    fi

    free_serial_port "$DETECTED_PORT"

    echo "Configuring switch $MGMT_IP via serial..."

    prompt_line wipe_switch  "Wipe switch #$SWITCH_NUM ($MGMT_IP) to factory defaults before applying new config? (y/n): "  "switch_${j}_wipe"

    NP_ARG=()
    if [ -n "$NEW_ADMIN_PASSWORD" ]; then
        NP_ARG=(-np "$NEW_ADMIN_PASSWORD")
    elif is_yes "$wipe_switch"; then
        NP_ARG=(-np "$CURRENT_PASSWORD")
    fi

    cmd=("$EXPECT_SCRIPT")
    if is_yes "$wipe_switch"; then
        cmd+=(-wipe)
    fi
    cmd+=(-port "$DETECTED_PORT")
    cmd+=(-cp "$CURRENT_PASSWORD")
    cmd+=("${NP_ARG[@]}")
    cmd+=(-user "$NEW_USERNAME")
    cmd+=(-pubkey "$PUBLIC_KEY")
    cmd+=(-ip "$MGMT_IP")

    if [ -n "$SWITCH_NAME" ]; then
        cmd+=(-name "$SWITCH_NAME")
    else
        echo "DEBUG: SWITCH_NAME is empty"
    fi

    if [ -n "$VLAN_CONFIG" ]; then
        cmd+=(-vlan-config "$VLAN_CONFIG")
    else
        echo "DEBUG: VLAN_CONFIG is empty"
    fi

    if [ -n "$DYNAMIC_CONFIG" ]; then
        cmd+=(-dynamic-config "$DYNAMIC_CONFIG")
    else
        echo "DEBUG: DYNAMIC_CONFIG is empty"
    fi

    cmd+=(-debug)

    # Do not print the full command because it contains switch passwords.
    echo
    echo "Calling Expect script for switch $MGMT_IP on $DETECTED_PORT (password arguments redacted)."
    echo 

    echo "Command array (shell-quoted):"
    printf '  %q\n' "${cmd[@]}"

    # Execute
    "${cmd[@]}"

    echo "Switch $MGMT_IP has been configured. j=$j."

    if [ -n "$NEW_ADMIN_PASSWORD" ]; then
        CURRENT_PASSWORD="$NEW_ADMIN_PASSWORD"
        save_answer "switch_${j}_current_password" "$CURRENT_PASSWORD"
        save_answer "switch_${j}_new_admin_password" ""
        echo "Saved new switch password as the current password for later runs."
    fi
    
    complete_step "switch_${j}_configured"
done

push_switch_config_backups() {
    local j host name safe mgmt
    [ -n "${PORTAL_IP:-}" ] || return 0
    [ -n "${KEY_PATH:-}" ] && [ -f "$KEY_PATH" ] || return 0
    info "Installing nightly startup.cfg backup on each switch"
    for j in "${!IPS[@]}"; do
        host="${LOCAL_BASE}.${MANAGEMENT_VLAN}.$(last_octet "${IPS[$j]}")"
        name="${SAVED_ANSWERS[switch_${j}_name]:-switch$((j + 1))}"
        safe="$(printf '%s' "$name" | tr -cd '[:alnum:]._-')"
        [ -n "$safe" ] || safe="switch$((j + 1))"
        echo "Backup job on $host -> 5130-startup-${safe}.cfg at $PORTAL_IP"
        ssh -i "$KEY_PATH" -tt \
            -o HostKeyAlgorithms=+ssh-rsa \
            -o PubkeyAcceptedAlgorithms=+ssh-rsa \
            -o StrictHostKeyChecking=no \
            -o UserKnownHostsFile=/dev/null \
            -o ConnectTimeout=10 \
            "${NEW_USERNAME}@${host}" <<EOF || echo "WARNING: could not install backup job on $host"
screen-length disable
system-view
undo scheduler schedule nightly-backup
undo scheduler job backup-config
scheduler job backup-config
 command 1 save force
 command 2 tftp ${PORTAL_IP} put flash:/startup.cfg 5130-startup-${safe}.cfg
quit
scheduler schedule nightly-backup
 user-role network-admin
 job backup-config
 time repeating at 03:15
quit
quit
save force
quit
EOF
    done
}

if [ -n "$RESTORE_SITE_DIR" ]; then
    echo "Restore mode: leaving the switches' nightly config-backup job as it is."
else
    push_switch_config_backups
fi

# =============================================================================
# Multi-ISP firmware requirement (after switch SSH is available)
# =============================================================================

if [ "${NUM_ISPS:-1}" -gt 1 ]; then
    info "Multi-ISP firmware check (HP 5130)"

    cat <<EOF

---------------------------------------------------------------------------
 Multiple ISPs selected (${NUM_ISPS}).

 Policy-based routing (PBR) — sending different VLANs out different ISP
 gateways — is unreliable on some older 5130 software builds (e.g. plain
 Release 3507). In practice, traffic can ignore per-VLAN next-hops and
 follow only the default route.

 Recommended software for this design:
   • System:  Release 3507P18  (or later in the R3507 line)
   • Hotfix: HS01 for that release (if published for your image)

 Without a current image + applicable hotpatch, multi-ISP PBR may not
 behave as configured even when ACLs, tracks, and NQA look correct.
---------------------------------------------------------------------------

How to check the running version (on each switch):

  <hostname>display version

Look for lines like:
  Comware Software, Version 7.1.070, Release 3507P18
  and any listed hot patches / feature images.

How to SSH in with the credentials this installer just configured:

EOF

    sw_ip="" last_oct="" mgmt_vlan_ip=""
    for sw_ip in "${IPS[@]}"; do
        last_oct="$(last_octet "$sw_ip")"
        mgmt_vlan_ip="${LOCAL_BASE}.${MANAGEMENT_VLAN}.${last_oct}"
        cat <<EOF
  # Installer management IP (often still reachable on VLAN 1 during setup):
  ssh -i ${KEY_PATH} \\
    -o HostKeyAlgorithms=+ssh-rsa \\
    -o PubkeyAcceptedAlgorithms=+ssh-rsa \\
    ${NEW_USERNAME}@${sw_ip}

  # After management VLAN is up, prefer:
  ssh -i ${KEY_PATH} \\
    -o HostKeyAlgorithms=+ssh-rsa \\
    -o PubkeyAcceptedAlgorithms=+ssh-rsa \\
    ${NEW_USERNAME}@${mgmt_vlan_ip}

EOF
    done

    cat <<EOF
Upgrade outline (do this from a machine that can TFTP/SCP to the switch,
or via serial if the network path is down):

  1. Download the official HPE FlexNetwork 5130 EI image for your SKU:
       5130ei-cmw710-*-r3507p18.bin   (boot + system as required)
     and the matching hotpatch package if HPE lists one (e.g. HS01).

  2. Copy images to flash: (e.g. with TFTP - you can install Tftpd64 by Ph. Jounin on Windows for example)
       tftp \${tftp-server} get 5130EI-CMW710-R3507P18.ipe
       tftp \${tftp-server} get 5130ei-cmw710-system-patch-r3507p18hs01.bin
       # use the exact filenames from HPE Support Center

  3. On the switch (names vary slightly by package):       
       boot-loader file flash:/5130EI-CMW710-R3507P18.ipe slot 1 main         
       save force
       quit
       display boot-loader
       reboot

  4. On the switch, install the patch:
       install activate patch flash:/5130ei-cmw710-system-patch-r3507p18hs01.bin slot 1
       install commit

  5. After reload, confirm:
       display version
       display install active
     then re-check PBR / NQA / track as needed.

Official images and release notes:
  https://support.hpe.com  → search your 5130 model (e.g. JG937A) → Software

You can quit now, upgrade firmware, then re-run this installer.
Completed switch steps are saved; use --forget-step switch_N_configured
only if you need to re-push serial config after the upgrade.
---------------------------------------------------------------------------
EOF

    fw_choice=""
    while true; do
        prompt_line fw_choice \
            "Continue installation without upgrading now? (y = continue, n = quit to upgrade firmware): " \
            "multi_isp_firmware_ack"
        if is_yes "$fw_choice"; then
            echo "Continuing. Ensure each 5130 is on R3507P18 (+ hotpatch) before relying on multi-ISP PBR."
            break
        fi
        case "$fw_choice" in
            n|N|no|NO|No)
                echo
                echo "Installer stopped so you can upgrade switch firmware."
                echo "Re-run:  sudo ./installer.sh"
                echo "State file kept: $STATE_FILE"
                exit 0
                ;;
            *)
                echo "Please answer y or n."
                invalidate_answer "multi_isp_firmware_ack"
                ;;
        esac
    done
fi

# =============================================================================
# Central API / bf-central integration
# =============================================================================

info "Central API (bf-central)"



prompt_default CENTRAL_HOST \
    "bf-central SSH hostname or IP" \
    "bf-central.english.op.org" \
    "central_ssh_host"

# Needed for the key comment below (used before the later reassignment of CENTRAL_HOST).
SAFE_CENTRAL="$(printf '%s' "$CENTRAL_HOST" | tr '.' '_' | tr -cd '[:alnum:]_')"
[ -n "$SAFE_CENTRAL" ] || SAFE_CENTRAL="central"

prompt_default CENTRAL_SSH_USER \
    "SSH username on bf-central" \
    "ubuntu" \
    "central_ssh_user"

if answer_exists "central_ssh_key"; then
    CENTRAL_SSH_KEY="${SAVED_ANSWERS[central_ssh_key]}"
    if [ ! -f "$CENTRAL_SSH_KEY" ]; then
        echo "Saved bf-central key missing: $CENTRAL_SSH_KEY"
        unset 'SAVED_ANSWERS[central_ssh_key]'
        state_save
    fi
fi
DEFAULT_CENTRAL_KEY="$REAL_HOME/.ssh/bf-central"

if ! answer_exists "central_ssh_key"; then
    prompt_line has_central_key \
        "Do you already have an SSH private key for bf-central? (y/n): " \
        "has_central_key"

    if is_yes "$has_central_key"; then
        while true; do
            prompt_required CENTRAL_SSH_KEY \
                "Enter full path to the private key" \
                "central_existing_key_path"
            [ -f "$CENTRAL_SSH_KEY" ] && break
            echo "File not found: $CENTRAL_SSH_KEY"
            invalidate_answer "central_existing_key_path"
        done
        save_answer "central_ssh_key" "$CENTRAL_SSH_KEY"
    else
        CENTRAL_SSH_KEY="$DEFAULT_CENTRAL_KEY"
        save_answer "central_ssh_key" "$CENTRAL_SSH_KEY"

        if [ ! -f "$CENTRAL_SSH_KEY" ]; then
            echo "Generating new SSH key pair for bf-central: $CENTRAL_SSH_KEY"
            ssh-keygen -t ed25519 -f "$CENTRAL_SSH_KEY" -N "" -C "bf-central-${SAFE_CENTRAL}"
            chown "$REAL_USER":"$REAL_USER" "$CENTRAL_SSH_KEY" "$CENTRAL_SSH_KEY.pub"
        fi

        if ! answer_exists "central_public_key_installed"; then
            echo
            echo "============================================================"
            echo "  Install this public key on the bf-central server"
            echo "============================================================"
            echo
            echo "On the central server (as ${CENTRAL_SSH_USER}), run:"
            echo
            echo "  mkdir -p ~/.ssh && chmod 700 ~/.ssh"
            echo "  echo '$(cat "${CENTRAL_SSH_KEY}.pub")' >> ~/.ssh/authorized_keys"
            echo "  chmod 600 ~/.ssh/authorized_keys"
            echo
            echo "Or from this machine (if password SSH still works once):"
            echo "  ssh-copy-id -i ${CENTRAL_SSH_KEY}.pub ${CENTRAL_SSH_USER}@${CENTRAL_HOST}"
            echo
            echo "============================================================"
            prompt_ack "central_public_key_installed" \
                "Press Enter after the public key is in authorized_keys on bf-central..."
        fi
    fi
fi

[ -f "$CENTRAL_SSH_KEY" ] || die "bf-central private key missing: $CENTRAL_SSH_KEY"




_central_domain_from_remote() {
    local extract_tmp domain
    extract_tmp="$(mktemp)"
    cat > "$extract_tmp" <<'EOF'
#!/bin/bash
if [ -f "$HOME/bf-central/.env" ]; then
    grep -E '^CENTRAL_DOMAIN=' "$HOME/bf-central/.env" | head -1 | cut -d= -f2- | tr -d "'\""
fi
EOF
    central_scp_to "$extract_tmp" "/tmp/extract-central-domain.sh"
    rm -f "$extract_tmp"
    domain="$(central_ssh "bash /tmp/extract-central-domain.sh && rm -f /tmp/extract-central-domain.sh" | tr -d '\r\n')"
    printf '%s' "$domain"
}

normalize_central_api_url() {
    local url="${1:-}"
    url="$(printf '%s' "$url" | tr -d '\r\n' | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
    case "$url" in
        CENTRAL_API_URL=*) url="${url#CENTRAL_API_URL=}" ;;
    esac
    url="$(printf '%s' "$url" | tr -d "'\"")"
    [ -n "$url" ] || { printf '%s' ""; return 0; }
    case "$url" in
        http://*|https://*) printf '%s' "$url" ;;
        *) printf 'http://%s' "$url" ;;
    esac
}
# central_ssh_raw / central_ssh / central_sudo / central_scp_to are defined in
# lib/central.sh (shared with --restore-central).
# After SSH test succeeds:
if central_ssh "test -d \$HOME/bf-central"; then
    CENTRAL_DOMAIN_CLEAN="$(_central_domain_from_remote)"
    if [ -n "$CENTRAL_DOMAIN_CLEAN" ]; then
        case "$CENTRAL_DOMAIN_CLEAN" in
            http://*|https://*) CENTRAL_API_URL="$CENTRAL_DOMAIN_CLEAN" ;;
            *)                  CENTRAL_API_URL="http://${CENTRAL_DOMAIN_CLEAN}" ;;
        esac
        CENTRAL_API_URL="$(normalize_central_api_url "${CENTRAL_API_URL:-}")"
        save_answer "central_api_url" "$CENTRAL_API_URL"
        echo "Using CENTRAL_DOMAIN from remote .env: $CENTRAL_API_URL"
    else
        prompt_default CENTRAL_API_URL \
            "Central API URL (not set in remote .env)" \
            "http://${CENTRAL_HOST}" \
            "central_api_url"
    fi
else
    prompt_default CENTRAL_API_URL \
        "Central API URL" \
        "http://${CENTRAL_HOST}" \
        "central_api_url"
    CENTRAL_DOMAIN_CLEAN="$(printf '%s' "$CENTRAL_API_URL" | sed -E 's|^https?://||; s|/.*||')"
fi

# Host part only (strip scheme and any path)
CENTRAL_HOST="$(printf '%s' "$CENTRAL_API_URL" | sed -E 's|^https?://||; s|/.*||')"

prompt_default CENTRAL_SSH_USER \
    "SSH username on bf-central" \
    "ubuntu" \
    "central_ssh_user"

info "bf-central SSH key"

SAFE_CENTRAL="$(printf '%s' "$CENTRAL_HOST" | tr '.' '_' | tr -cd '[:alnum:]_')"

# or: DEFAULT_CENTRAL_KEY="$SSH_DIR/bf-central_${SAFE_CENTRAL}"


# Site ID derived from first switch name (letters only, lower-cased)
_switch0_name="${SAVED_ANSWERS[switch_0_name]:-network}"
_safe_site="$(printf '%s' "$_switch0_name" \
    | tr '[:upper:]' '[:lower:]' \
    | tr -cd '[:alpha:]' \
    | head -c 24)"
_default_site_id="bf-${_safe_site}-network"

prompt_default CENTRAL_SITE_ID \
    "Central site ID" \
    "$_default_site_id" \
    "central_site_id"





# ---------------------------------------------------------------------------
# Install / register this site with bf-central
# Sets: CENTRAL_API_KEY, CENTRAL_PUSH_SECRET, ADMIN_KEY
# ---------------------------------------------------------------------------
setup_bf_central() {
    CENTRAL_API_KEY=""
    CENTRAL_PUSH_SECRET=""
    ADMIN_KEY=""

    if step_done "central_site_registered"; then
        echo "Skipping completed step: central site registration"
        CENTRAL_API_KEY="${SAVED_ANSWERS[central_api_key]:-}"
        CENTRAL_PUSH_SECRET="${SAVED_ANSWERS[central_push_secret]:-}"
        return 0
    fi
    unset 'COMPLETED_STEPS[central_site_env_update]'


    echo "Testing SSH access to ${CENTRAL_SSH_USER}@${CENTRAL_HOST} ..."
    if ! central_ssh_raw "echo central SSH OK" >/dev/null 2>&1; then
        die "Cannot SSH to ${CENTRAL_SSH_USER}@${CENTRAL_HOST} with key $CENTRAL_SSH_KEY.
Install the public key first, e.g.:
  ssh-copy-id -i ${CENTRAL_SSH_KEY}.pub ${CENTRAL_SSH_USER}@${CENTRAL_HOST}"
    fi

    if ! central_ssh "test -d \$HOME/bf-central"; then
        echo
        echo "bf-central is not present in the home directory of ${CENTRAL_SSH_USER}@${CENTRAL_HOST}."
        prompt_line install_central \
            "Would you like to install bf-central now? (y/n): " \
            "install_bf_central"

        if ! is_yes "$install_central"; then
            echo "Skipping bf-central integration. CENTRAL_API_KEY and CENTRAL_PUSH_SECRET will be left empty."
        else
            _install_bf_central_stack
        fi
    else
        echo "Found existing ~/bf-central on ${CENTRAL_HOST}."
        _recover_central_admin_key
    fi

    if [ -n "$ADMIN_KEY" ]; then
        _register_central_site
    fi

    complete_step "central_site_registered"

    if [ -n "$CENTRAL_API_KEY" ]; then
        save_answer "central_api_key" "$CENTRAL_API_KEY"
    fi
    if [ -n "$CENTRAL_PUSH_SECRET" ]; then
        save_answer "central_push_secret" "$CENTRAL_PUSH_SECRET"
    fi
}

# _install_bf_central_stack is defined in lib/central.sh (shared with
# --restore-central, which installs the same stack with the backed-up .env).

_recover_central_admin_key() {
    local extract_tmp
    extract_tmp="$(mktemp)"
    cat > "$extract_tmp" <<'EOF'
#!/bin/bash
if [ -f "$HOME/bf-central/.env" ]; then
    grep -E '^ADMIN_KEY=' "$HOME/bf-central/.env" | head -1 | cut -d= -f2- | tr -d "'\""
fi
EOF
    central_scp_to "$extract_tmp" "/tmp/extract-admin-key.sh"
    rm -f "$extract_tmp"

    ADMIN_KEY="$(central_ssh "bash /tmp/extract-admin-key.sh && rm -f /tmp/extract-admin-key.sh" | tr -d '\r\n')"

    if [ -z "$ADMIN_KEY" ]; then
        prompt_secret_required ADMIN_KEY \
            "Could not read ADMIN_KEY from remote .env – please enter it" \
            "central_admin_key"
    else
        echo "Recovered ADMIN_KEY from the remote .env (not shown)."
    fi
}

_register_central_site() {
    local _display_raw _display_name register_response update_tmp

    _display_raw="$(printf '%s' "$CENTRAL_SITE_ID" | tr -c '[:alpha:]' ' ' | tr -s ' ' | sed 's/^ *//;s/ *$//')"
    _display_name="$(printf '%s' "$_display_raw" | awk '{
  for (i = 1; i <= NF; i++) {
    $i = toupper(substr($i, 1, 1)) substr($i, 2)
  }
  print
}')"

    echo "Registering site ${CENTRAL_SITE_ID} with bf-central..."
    register_response="$(curl -s -X POST "${CENTRAL_API_URL}/api/v1/admin/site" \
        -H "X-Admin-Key: ${ADMIN_KEY}" \
        -H "Content-Type: application/json" \
        -d "$(printf '{"site_id":"%s","display_name":"%s","api_url":"%s"}' \
                "$CENTRAL_SITE_ID" "$_display_name" "$PORTAL_POLL_URL")")"

    CENTRAL_API_KEY="$(printf '%s' "$register_response" | python3 -c "
import sys, json
try:
    print(json.load(sys.stdin).get('api_key',''))
except Exception:
    sys.exit(1)
" 2>/dev/null || true)"

    if [ -z "$CENTRAL_API_KEY" ]; then
        echo "WARNING: Failed to obtain api_key from bf-central."
        echo "Response was: $register_response"
        echo "CENTRAL_API_KEY will be left empty."
        return 0
    fi

    echo "Received CENTRAL_API_KEY from bf-central."
    CENTRAL_PUSH_SECRET="$(generate_secret)"

    update_tmp="$(mktemp)"
    cat > "$update_tmp" <<EOF
#!/bin/bash
set -euo pipefail
cd "\$HOME/bf-central"

DB_USER=\$(grep -E '^POSTGRES_USER=' .env 2>/dev/null | cut -d= -f2- | tr -d "'\"" || echo "central_user")
DB_NAME=\$(grep -E '^POSTGRES_DB=' .env 2>/dev/null | cut -d= -f2- | tr -d "'\"" || echo "bf_central")
DB_USER=\${DB_USER:-central_user}
DB_NAME=\${DB_NAME:-bf_central}

docker compose exec -T db \
  psql -U "\$DB_USER" -d "\$DB_NAME" -v ON_ERROR_STOP=1 \
  -c "UPDATE sites SET push_secret = '$CENTRAL_PUSH_SECRET' WHERE site_id = '$CENTRAL_SITE_ID';"
EOF

    central_scp_to "$update_tmp" "/tmp/update-push-secret.sh"
    rm -f "$update_tmp"
    central_ssh "bash /tmp/update-push-secret.sh && rm -f /tmp/update-push-secret.sh"

    unset 'COMPLETED_STEPS[pi_env_file]'
    state_save
}

apply_central_secrets_to_pi() {

    if step_done "central_site_env_update"; then
        echo "Central secrets already applied to target host; skipping."
        return 0
    fi
    if [ -z "${CENTRAL_API_KEY:-}" ] && [ -z "${CENTRAL_PUSH_SECRET:-}" ]; then
        echo "No central secrets to apply on the target host."
        return 0
    fi

    local q_repo
    q_repo="$(shell_quote "$PI_REPO_DIR")"

    info "Writing central secrets into target host .env and restarting web"

    write_pi_env_file
    pi_scp_to "$ENV_TMP" "/tmp/bf-network.env"
    pi_sudo "mv /tmp/bf-network.env $q_repo/.env && chmod 600 $q_repo/.env && chown $PI_USER:$PI_USER $q_repo/.env"
    rm -f "$ENV_TMP"

    pi_sudo "cd $q_repo && docker compose up -d kea web --force-recreate --no-deps"
    echo "Restarted kea and web with CENTRAL_API_KEY / CENTRAL_PUSH_SECRET."
}

# Recreate the whole stack only after VLAN addresses exist, so Pi-hole/Kea
# can bind PORTAL_IP and the VLAN ifaces (they fail if started too early).
restart_pi_compose_stack() {
    if step_done "pi_compose_final_up"; then
        echo "Skipping completed step: final docker compose down/build/up"
        return 0
    fi

    local q_repo
    q_repo="$(shell_quote "$PI_REPO_DIR")"

    info "Final docker compose down / build / up (after VLAN interfaces)"

    pi_sudo "i=0
while [ \$i -lt 30 ]; do
  if ip -4 addr show dev ${WAN_IFACE}.${MANAGEMENT_VLAN} 2>/dev/null | grep -q 'inet '; then
    break
  fi
  echo \"waiting for ${WAN_IFACE}.${MANAGEMENT_VLAN} ...\"
  i=\$((i + 1))
  sleep 2
done
ip -4 addr show dev ${WAN_IFACE}.${MANAGEMENT_VLAN} || true
cd $q_repo && docker compose down && docker compose build && docker compose up -d"

    complete_step "pi_compose_final_up"
    # compose down/up starts a new FTL process; refresh dns.hosts so
    # /etc/pihole/hosts/custom.list is generated again.
    unset 'COMPLETED_STEPS[pi_pihole_local_dns]'
    apply_pihole_split_horizon_dns
}

verify_switch_port_discovery() {
    local q_repo
    q_repo="$(shell_quote "$PI_REPO_DIR")"
    info "Checking switch port discovery from the portal"
    if ! pi_sudo "cd $q_repo && docker compose exec -T web python -c '
from blueprints.admin.switch_ports import _discover_switch_ports
from core.switch import get_switch_hosts

hosts = get_switch_hosts()
if not hosts:
    raise SystemExit(\"No switches configured for port discovery\")
failed = []
for host in hosts:
    ports = _discover_switch_ports(host)
    print(f\"{host}: {len(ports)} ports discovered\", flush=True)
    if not ports:
        failed.append(host)
if failed:
    raise SystemExit(\"Port discovery failed for: \" + \", \".join(failed))
'"; then
        die "Switch port discovery failed. Check that the switch trunk is connected to ${WAN_IFACE}, VLAN ${MANAGEMENT_VLAN} is reachable, and switch SSH works. Check docker compose logs web on the target, then rerun the installer."
    fi
}

# =============================================================================
# Pi server installation
# =============================================================================

install_pi_server
# ---------------------------------------------------------------------------
# Decide whether to install / use bf-central
# ---------------------------------------------------------------------------
setup_bf_central
apply_central_secrets_to_pi

# Last Pi steps: VLAN NICs (no VLAN 1, no default on .99), optional ISP IPs,
# then Gateway= on management only after everything else has finished.
apply_pi_vlan_interfaces
finalize_pi_isp_mdns_interfaces
apply_pi_mgmt_default_route
apply_pihole_split_horizon_dns
restart_pi_compose_stack
verify_switch_port_discovery

# Keep a copy of the (encrypted) installer state on the server so that it is
# inside the nightly backup bundle.
push_installer_state_to_site

case "$RECOVERY_MODE" in
    retarget-vps) retarget_vps_finish ;;
    restore-site) restore_site_finished ;;
esac

echo
echo "============================================================================"
echo "Installation Complete!"
echo "============================================================================"
echo
echo "All switches and the target host server have been processed."
echo "Installer SSH during setup uses Wi-Fi. Day-to-day SSH is the management VLAN:"
echo "  ssh -i ${PI_KEY_PATH} ${PI_USER}@${LOCAL_BASE}.${MANAGEMENT_VLAN}.${PORTAL_IP_BYTE}"
echo "${WAN_IFACE} stays a VLAN parent (no IPv4). Do not put an address on the bare NIC."
print_ssh_tunnel_usage
echo
echo "----------------------------------------------------------------------------"
echo "MANUAL STEP STILL REQUIRED — UniFi client isolation"
echo "----------------------------------------------------------------------------"
echo "Switch ACLs only filter traffic that is ROUTED between VLANs or out to an"
echo "ISP. Two devices on the same Wi-Fi VLAN talk at layer 2 and never pass an"
echo "ACL, so an unregistered device can still reach other devices on its SSID."
echo "Enable Client Device Isolation on each SSID whose users should not see"
echo "each other (at minimum the guest SSID):"
echo
echo "  UniFi Network  →  Settings  →  WiFi  →  <SSID>  →  Advanced (Manual)"
echo "    →  Client Device Isolation  =  ON   →  Apply Changes"
echo
echo "SSIDs configured by this installer:"
for idx in "${!VLAN_LIST[@]}"; do
    _ssid="${VLAN_SSIDS[$idx]:-}"
    [ -n "$_ssid" ] || continue
    printf '  VLAN %-4s %-20s SSID: %s\n' "${VLAN_LIST[$idx]}" "${VLAN_NAMES[$idx]:-}" "$_ssid"
done
echo
echo "Leave isolation OFF on SSIDs where devices must discover each other"
echo "(casting, printers, smart speakers). Wired devices on the unregistered"
echo "VLAN ${WIRED_VLAN} are already limited to the portal by ACL 3000."
echo
echo "Installation Complete!"

