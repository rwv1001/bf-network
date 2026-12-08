#!/usr/bin/env bash
# =============================================================================
# migrate-switch-ssh-ecdsa.sh
#
# Safely migrate an existing bf-network site's HP 5130 switches from RSA SSH
# (host key + client key) to ECDSA (secp256r1 / ecdsa-sha2-nistp256) with zero
# lockout risk and no TFTP/SCP dependency.
#
# Usage:
#   ./scripts/migrate-switch-ssh-ecdsa.sh [--dry-run] [--remove-rsa] [--key PATH]
#
# Flags:
#   --dry-run     Read-only preflight: inspect switches and show planned actions.
#   --remove-rsa  After ECDSA cutover is verified, also destroy each switch's
#                 local RSA host key and remove the old <user>_KEY RSA peer key.
#   --key PATH    Use (or generate at) PATH for the ECDSA private key on this
#                 host (must live under ~/.ssh so containers see it at /keys/...).
# =============================================================================
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ENV_FILE="${ENV_FILE:-$REPO_DIR/.env}"
KNOWN_HOSTS_FILE="$REPO_DIR/shared/ssh-known-hosts/known_hosts"
SECP256R1_OID_HEX="06082A8648CE3D030107"
TEMP_USER="ecdsatest"

DRY_RUN=0
REMOVE_RSA=0
CUSTOM_KEY=""

usage() {
    sed -n '2,20p' "$0" | sed 's/^# \{0,1\}//'
}

die() {
    echo "ERROR: $*" >&2
    exit 1
}

info() {
    echo
    echo "=== $* ==="
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --dry-run)    DRY_RUN=1; shift ;;
        --remove-rsa) REMOVE_RSA=1; shift ;;
        --key)
            [ "$#" -ge 2 ] || die "--key requires a path"
            CUSTOM_KEY="$2"; shift 2 ;;
        -h|--help)    usage; exit 0 ;;
        *)            die "Unknown argument: $1 (try --help)" ;;
    esac
done

for cmd in ssh ssh-keygen openssl xxd docker; do
    command -v "$cmd" >/dev/null 2>&1 || die "Required command not found: $cmd"
done

[ -f "$ENV_FILE" ] || die ".env not found at $ENV_FILE"

env_get() {
    local key="$1" raw
    raw="$(grep -E "^[[:space:]]*${key}=" "$ENV_FILE" | tail -n 1 | sed -E "s/^[[:space:]]*${key}=//")"
    raw="${raw%\"}"
    raw="${raw#\"}"
    raw="${raw%\'}"
    raw="${raw#\'}"
    printf '%s' "$raw"
}

SWITCH_USER="$(env_get SWITCH_USER)"
SWITCH_USER="${SWITCH_USER:-robert}"
SWITCH_SSH_PORT="$(env_get SWITCH_SSH_PORT)"
SWITCH_SSH_PORT="${SWITCH_SSH_PORT:-22}"
CURRENT_KEY_ENV="$(env_get SWITCH_KEY_PATH)"
CURRENT_KEY_ENV="${CURRENT_KEY_ENV:-/keys/id_rsa}"
NETWORK_WORD="$(env_get NETWORK_WORD)"
MANAGEMENT_VLAN="$(env_get MANAGEMENT_VLAN)"
MANAGEMENT_VLAN="${MANAGEMENT_VLAN:-99}"
SWITCH_HOSTS_BYTES="$(env_get SWITCH_HOSTS_BYTES)"
SWITCH_HOSTS_RAW="$(env_get SWITCH_HOSTS)"

# Resolve switch list (matches core/vlan_utils.py resolution order).
declare -a SWITCHES=()
if [ -n "$SWITCH_HOSTS_BYTES" ] && [ -n "$NETWORK_WORD" ]; then
    IFS=',' read -r -a _octets <<< "$SWITCH_HOSTS_BYTES"
    for o in "${_octets[@]}"; do
        o="$(printf '%s' "$o" | tr -d '[:space:]')"
        [ -n "$o" ] && SWITCHES+=("${NETWORK_WORD}.${MANAGEMENT_VLAN}.${o}")
    done
elif [ -n "$SWITCH_HOSTS_RAW" ]; then
    read -r -a SWITCHES <<< "$SWITCH_HOSTS_RAW"
fi
[ "${#SWITCHES[@]}" -gt 0 ] || die "No switch hosts found in $ENV_FILE (SWITCH_HOSTS / SWITCH_HOSTS_BYTES)."

resolve_host_key() {
    case "$1" in
        /keys/*) printf '%s/.ssh/%s' "$HOME" "${1#/keys/}" ;;
        *)       printf '%s' "$1" ;;
    esac
}

CURRENT_KEY_HOST="$(resolve_host_key "$CURRENT_KEY_ENV")"
[ -r "$CURRENT_KEY_HOST" ] || die "Current switch private key not readable: $CURRENT_KEY_HOST (from SWITCH_KEY_PATH=$CURRENT_KEY_ENV)"

# Choose target ECDSA key path (must live under ~/.ssh so containers mount it at /keys/...).
if [ -n "$CUSTOM_KEY" ]; then
    ECDSA_KEY_HOST="$CUSTOM_KEY"
elif [ -f "${CURRENT_KEY_HOST}.pub" ] && grep -q '^ecdsa-sha2-nistp256 ' "${CURRENT_KEY_HOST}.pub"; then
    ECDSA_KEY_HOST="$CURRENT_KEY_HOST"
else
    ECDSA_KEY_HOST="$HOME/.ssh/id_ecdsa_hp5130v001"
fi

case "$ECDSA_KEY_HOST" in
    "$HOME/.ssh/"*) ECDSA_KEY_CONTAINER="/keys/${ECDSA_KEY_HOST#"$HOME/.ssh/"}" ;;
    *) die "ECDSA key path must be under $HOME/.ssh so containers can mount it at /keys/... (got: $ECDSA_KEY_HOST)" ;;
esac

PEER_KEY_NAME="${SWITCH_USER}_ECDSA"

comware_hex_body() {
    local pubfile="$1"
    ssh-keygen -f "$pubfile" -e -m pkcs8 \
        | openssl pkey -pubin -inform PEM -outform DER 2>/dev/null \
        | xxd -p -c 256 | tr -d '\n' | tr '[:lower:]' '[:upper:]' | fold -w 64
}

# Run commands on a switch using the current key (allows both ECDSA and RSA).
ssh_current() {
    local host="$1"
    ssh -tt \
        -i "$CURRENT_KEY_HOST" \
        -p "$SWITCH_SSH_PORT" \
        -o IdentitiesOnly=yes \
        -o BatchMode=yes \
        -o HostKeyAlgorithms=+ssh-rsa \
        -o PubkeyAcceptedAlgorithms=+ssh-rsa \
        -o StrictHostKeyChecking=no \
        -o UserKnownHostsFile=/dev/null \
        -o ConnectTimeout=10 \
        "${SWITCH_USER}@${host}"
}

# Run commands on a switch strictly using ECDSA (zero RSA allowed).
ssh_ecdsa_only() {
    local user="$1" host="$2"
    ssh -tt \
        -i "$ECDSA_KEY_HOST" \
        -p "$SWITCH_SSH_PORT" \
        -o IdentitiesOnly=yes \
        -o BatchMode=yes \
        -o HostKeyAlgorithms=ecdsa-sha2-nistp256 \
        -o PubkeyAcceptedAlgorithms=ecdsa-sha2-nistp256 \
        -o StrictHostKeyChecking=no \
        -o UserKnownHostsFile=/dev/null \
        -o ConnectTimeout=10 \
        "${user}@${host}"
}

cleanup_temp_user_all() {
    local h
    for h in "${STAGED_SWITCHES[@]:-}"; do
        [ -n "$h" ] || continue
        ssh_current "$h" >/dev/null 2>&1 <<EOF || true
screen-length disable
system-view
undo ssh user ${TEMP_USER}
undo local-user ${TEMP_USER} class manage
quit
quit
EOF
    done
}

info "Migration plan"
echo "  Repo:          $REPO_DIR"
echo "  Switches:      ${SWITCHES[*]}"
echo "  Switch user:   $SWITCH_USER"
echo "  Current key:   $CURRENT_KEY_HOST ($CURRENT_KEY_ENV)"
echo "  ECDSA key:     $ECDSA_KEY_HOST ($ECDSA_KEY_CONTAINER)"
echo "  Peer key name: $PEER_KEY_NAME"
echo "  Remove RSA:    $([ "$REMOVE_RSA" -eq 1 ] && echo yes || echo no)"
echo "  Mode:          $([ "$DRY_RUN" -eq 1 ] && echo 'DRY RUN (no changes)' || echo 'LIVE')"

# ---------------------------------------------------------------------------
# Phase 1: Preflight on all switches
# ---------------------------------------------------------------------------
info "Phase 1: Preflight check on all switches"
declare -A HAS_SECP256R1=()
declare -A HAS_ANY_ECDSA=()
for host in "${SWITCHES[@]}"; do
    out="$(ssh_current "$host" 2>&1 <<'EOF'
screen-length disable
display version | include Release
display public-key local ecdsa public
display public-key peer brief
display ssh user-information
quit
EOF
)" || die "Cannot SSH to ${SWITCH_USER}@${host} with current key $CURRENT_KEY_HOST"

    rel="$(printf '%s\n' "$out" | grep -m1 'Release Version:' | tr -d '\r' || true)"
    echo "  $host: ${rel:-connected}"
    compact="$(printf '%s' "$out" | tr -d ' \t\r\n' | tr '[:lower:]' '[:upper:]')"
    if printf '%s' "$compact" | grep -q "$SECP256R1_OID_HEX"; then
        HAS_SECP256R1["$host"]=1
        HAS_ANY_ECDSA["$host"]=1
        echo "    local ECDSA host key: secp256r1 already present"
    elif printf '%s' "$out" | grep -q 'Key type: ECDSA'; then
        HAS_SECP256R1["$host"]=0
        HAS_ANY_ECDSA["$host"]=1
        echo "    local ECDSA host key: present with non-secp256r1 curve (will replace with secp256r1)"
    else
        HAS_SECP256R1["$host"]=0
        HAS_ANY_ECDSA["$host"]=0
        echo "    local ECDSA host key: missing (will create secp256r1)"
    fi
done

if [ "$DRY_RUN" -eq 1 ]; then
    info "Dry run complete — no changes were made."
    exit 0
fi

# ---------------------------------------------------------------------------
# Phase 2: Ensure ECDSA-256 client keypair exists locally
# ---------------------------------------------------------------------------
info "Phase 2: Preparing ECDSA-256 client keypair"
if [ ! -f "$ECDSA_KEY_HOST" ] || [ ! -f "${ECDSA_KEY_HOST}.pub" ]; then
    ssh-keygen -t ecdsa -b 256 -f "$ECDSA_KEY_HOST" -N "" -C "hp5130-$(hostname)-ecdsa"
    chmod 600 "$ECDSA_KEY_HOST"
    chmod 644 "${ECDSA_KEY_HOST}.pub"
    echo "  Generated: $ECDSA_KEY_HOST"
else
    grep -q '^ecdsa-sha2-nistp256 ' "${ECDSA_KEY_HOST}.pub" \
        || die "Existing key ${ECDSA_KEY_HOST}.pub is not ecdsa-sha2-nistp256"
    echo "  Using existing ECDSA key: $ECDSA_KEY_HOST"
fi

ECDSA_HEX="$(comware_hex_body "${ECDSA_KEY_HOST}.pub")"
[ -n "$ECDSA_HEX" ] || die "Failed to convert ${ECDSA_KEY_HOST}.pub to Comware DER hex"

# ---------------------------------------------------------------------------
# Phase 3: Stage ECDSA host key, peer key, and temporary test user on all switches
# ---------------------------------------------------------------------------
info "Phase 3: Staging ECDSA keys and temporary user '${TEMP_USER}' (live user '${SWITCH_USER}' untouched)"
declare -a STAGED_SWITCHES=()
declare -A ALREADY_ECDSA=()
for host in "${SWITCHES[@]}"; do
    if [ "${HAS_SECP256R1[$host]}" -eq 1 ] && ssh_ecdsa_only "$SWITCH_USER" "$host" >/dev/null 2>&1 <<'EOF'
screen-length disable
display clock
quit
EOF
    then
        ALREADY_ECDSA["$host"]=1
        echo "  $host: '${SWITCH_USER}' already authenticates over strict ECDSA (skipping staging)"
        continue
    fi
    ALREADY_ECDSA["$host"]=0

    echo "  Staging on $host ..."
    if [ "${HAS_SECP256R1[$host]}" -eq 0 ]; then
        if [ "${HAS_ANY_ECDSA[$host]}" -eq 1 ]; then
            ssh_current "$host" >/dev/null <<'EOF'
screen-length disable
system-view
public-key local destroy ecdsa
Y
quit
quit
EOF
        fi
        ssh_current "$host" >/dev/null <<'EOF'
screen-length disable
system-view
public-key local create ecdsa secp256r1
quit
quit
EOF
    fi

    ssh_current "$host" >/dev/null <<EOF
screen-length disable
system-view
public-key peer ${PEER_KEY_NAME}
public-key-code begin
${ECDSA_HEX}
public-key-code end
peer-public-key end
local-user ${TEMP_USER} class manage
 service-type ssh
 authorization-attribute user-role network-admin
quit
ssh user ${TEMP_USER} service-type stelnet authentication-type publickey assign publickey ${PEER_KEY_NAME}
quit
quit
EOF
    STAGED_SWITCHES+=("$host")
done

# ---------------------------------------------------------------------------
# Phase 4: Verify strict ECDSA-only login on every staged switch before cutover
# ---------------------------------------------------------------------------
info "Phase 4: Verifying strict ECDSA-only SSH login via '${TEMP_USER}' (no RSA allowed)"
for host in "${STAGED_SWITCHES[@]:-}"; do
    [ -n "$host" ] || continue
    if ! ssh_ecdsa_only "$TEMP_USER" "$host" >/dev/null <<'EOF'
screen-length disable
display clock
quit
EOF
    then
        echo "ERROR: Strict ECDSA login failed on $host — rolling back temporary user '${TEMP_USER}'." >&2
        cleanup_temp_user_all
        die "Aborted before cutover. Live user '${SWITCH_USER}' and .env were NOT modified."
    fi
    echo "  $host: strict ECDSA host + client auth OK"
done

# ---------------------------------------------------------------------------
# Phase 5: Cut over SWITCH_USER, verify, clean up temp user, and save
# ---------------------------------------------------------------------------
info "Phase 5: Cutting over '${SWITCH_USER}' to '${PEER_KEY_NAME}' and saving switch config"
for host in "${SWITCHES[@]}"; do
    if [ "${ALREADY_ECDSA[$host]:-0}" -eq 0 ]; then
        ssh_ecdsa_only "$TEMP_USER" "$host" >/dev/null <<EOF
screen-length disable
system-view
ssh user ${SWITCH_USER} service-type stelnet authentication-type publickey assign publickey ${PEER_KEY_NAME}
quit
quit
EOF

        # Verify the real user now logs in over strict ECDSA before removing TEMP_USER.
        ssh_ecdsa_only "$SWITCH_USER" "$host" >/dev/null <<'EOF' \
            || die "Cutover check failed for ${SWITCH_USER}@${host}! '${TEMP_USER}' is still active for recovery."
screen-length disable
display clock
quit
EOF

        ssh_ecdsa_only "$SWITCH_USER" "$host" >/dev/null <<EOF
screen-length disable
system-view
undo ssh user ${TEMP_USER}
undo local-user ${TEMP_USER} class manage
quit
quit
EOF
    fi

    if [ "$REMOVE_RSA" -eq 1 ]; then
        echo "  $host: removing local RSA host key and legacy ${SWITCH_USER}_KEY peer key..."
        ssh_ecdsa_only "$SWITCH_USER" "$host" >/dev/null <<'EOF' || true
screen-length disable
system-view
public-key local destroy rsa
Y
quit
quit
EOF
        if [ "${SWITCH_USER}_KEY" != "$PEER_KEY_NAME" ]; then
            ssh_ecdsa_only "$SWITCH_USER" "$host" >/dev/null <<EOF || true
screen-length disable
system-view
undo public-key peer ${SWITCH_USER}_KEY
quit
quit
EOF
        fi
    fi

    if [ "${ALREADY_ECDSA[$host]:-0}" -eq 0 ] || [ "$REMOVE_RSA" -eq 1 ]; then
        ssh_ecdsa_only "$SWITCH_USER" "$host" >/dev/null <<'EOF'
screen-length disable
save force
quit
EOF
    fi
    echo "  $host: ECDSA active and saved"
done

# ---------------------------------------------------------------------------
# Phase 6: Refresh shared known_hosts, update .env, recreate containers, verify
# ---------------------------------------------------------------------------
info "Phase 6: Updating known_hosts, .env, and containers"
if [ -f "$KNOWN_HOSTS_FILE" ]; then
    for host in "${SWITCHES[@]}"; do
        ssh-keygen -R "$host" -f "$KNOWN_HOSTS_FILE" >/dev/null 2>&1 || true
    done
    rm -f "${KNOWN_HOSTS_FILE}.old"
    chmod 664 "$KNOWN_HOSTS_FILE" 2>/dev/null || true
    echo "  Cleared old host-key entries in $KNOWN_HOSTS_FILE (accept-new will pin ECDSA)"
fi

python3 - "$ENV_FILE" "$ECDSA_KEY_CONTAINER" <<'PY'
import os, re, sys, tempfile

env_path, new_key = sys.argv[1], sys.argv[2]
with open(env_path, 'r', encoding='utf-8') as f:
    lines = f.readlines()

replaced = False
out = []
for line in lines:
    if re.match(r'^\s*SWITCH_KEY_PATH\s*=', line):
        out.append(f"SWITCH_KEY_PATH='{new_key}'\n")
        replaced = True
    else:
        out.append(line)
if not replaced:
    out.append(f"SWITCH_KEY_PATH='{new_key}'\n")

fd, tmp = tempfile.mkstemp(dir=os.path.dirname(env_path), prefix='.env.ecdsa.')
try:
    with os.fdopen(fd, 'w', encoding='utf-8') as f:
        f.writelines(out)
    os.chmod(tmp, 0o600)
    os.replace(tmp, env_path)
except Exception:
    os.unlink(tmp)
    raise
PY
echo "  Updated SWITCH_KEY_PATH='${ECDSA_KEY_CONTAINER}' in $ENV_FILE"

(
    cd "$REPO_DIR"
    docker compose up -d --no-deps kea web watchdog
)

info "Phase 7: Verifying portal switch port discovery over ECDSA"
(
    cd "$REPO_DIR"
    docker compose exec -T web python -c '
from blueprints.admin.switch_ports import _discover_switch_ports
from core.switch import get_switch_hosts

hosts = get_switch_hosts()
if not hosts:
    raise SystemExit("No switches configured")
failed = []
for h in hosts:
    ports = _discover_switch_ports(h)
    print(f"  {h}: discovered {len(ports)} ports", flush=True)
    if not ports:
        failed.append(h)
if failed:
    raise SystemExit("Port discovery failed for: " + ", ".join(failed))
'
)

echo
echo "ECDSA migration complete for: ${SWITCHES[*]}"
if [ "$REMOVE_RSA" -eq 0 ]; then
    echo "Legacy RSA keys were kept on the switch(es) as a fallback."
    echo "Once satisfied, re-run with --remove-rsa to remove RSA completely."
fi
