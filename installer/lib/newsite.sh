# shellcheck shell=bash
# =============================================================================
# --new-site CODE: start a NEW site (e.g. Oxford) from an EXISTING site's
# installer answers (e.g. London). Sourced by installer.sh.
# Operator documentation: docs/RECOVERY.md section 10.
#
# Design rule (same as lib/recovery.sh): this file has no copy of install
# logic. It only writes a NEW encrypted installer state, state-<CODE>.gpg,
# holding the source site's answers rewritten for the new site. The operator
# then runs the NORMAL install with --config CODE against the new server and
# the new switches.
#
# What it never does
#   - write, re-encrypt or lock the source site's installer state;
#   - connect to the source site's server, switches, UniFi or database;
#   - change anything on the tunnel VPS except, after a typed confirmation,
#     CREATE port-reservation files in the port registry (never edits one).
# =============================================================================

NEWSITE_CODE=""             # new site code, e.g. oxf (set by --new-site)
NEWSITE_DRY_RUN=0           # --dry-run: read and report only
# VPS reverse-tunnel ports that early installs used as defaults. A site that
# was installed with them may not have recorded them anywhere, and while its
# tunnel is down nothing listens on them, so a new site never gets them.
NEWSITE_RESERVED_DEFAULT_PORTS="9443 9446 22022"
NEWSITE_HTTPS_RANGE_LO=9440
NEWSITE_HTTPS_RANGE_HI=9599
NEWSITE_SSH_RANGE_LO=22023
NEWSITE_SSH_RANGE_HI=22999

declare -A NS_SRC=()            # source answers (read-only copy, never saved)
declare -A NS_NEW=()            # answers for the new site
declare -A NS_RESET=()          # key -> why it is not copied
declare -A NS_USED_PORTS=()     # port -> where it was seen
declare -A NS_KNOWN_DOMAINS=()  # domain -> where it was seen
declare -A NS_KNOWN_SITE_IDS=() # central site id -> where it was seen
declare -a NS_UNREAD_STATES=()  # other installer states we could not open
NS_WORK=""
NS_SRC_LABEL=""
NS_SRC_PASS=""
NS_SRC_STATE_FILE=""
NS_NEW_STATE_FILE=""
NS_VPS_OK=0
NS_VPS_REG_PRESENT=0
declare -A NS_VPS_REG_NAMES=()  # registry file names already on the VPS
declare -A NS_VPS_CERTS=()      # Let's Encrypt certificate names on the VPS

newsite_cleanup() {
    if [ -n "${NS_WORK:-}" ] && [ -d "$NS_WORK" ]; then
        find "$NS_WORK" -type f -exec shred -u {} + 2>/dev/null || true
        rm -rf "$NS_WORK"
    fi
    NS_WORK=""
    recovery_cleanup || true
}

# Keys whose values may hold passwords/keys: never printed.
newsite_is_secret_key() {
    case "${1,,}" in
        *password*|*secret*|*api_key*|*admin_key*|bunny*|backup_public_key|domain_auth_providers) return 0 ;;
    esac
    return 1
}

newsite_show_value() {   # KEY VALUE
    if newsite_is_secret_key "$1"; then
        if [ -n "$2" ]; then printf '(set, hidden)'; else printf '(empty)'; fi
    else
        printf '%s' "$2"
    fi
}

# Why a source answer must NOT be carried into the new site. Prints the reason
# and returns 0, or returns 1 if the answer is copied (possibly rewritten).
# $2 = 1 when the operator chose to keep the switch/port layout.
newsite_reset_reason() {
    local key="$1" keep_layout="${2:-1}"
    case "$key" in
        isp_vlan_base|isp_vlan_numbering) return 1 ;;   # code version, not location
    esac
    case "$key" in
        PI_WIFI_IP|pi_wifi_ip_after_cutover|WAN_IFACE|TARGET_HOST_KIND|pi_networkd_scope|pi_default_route_*|pi_enable_isp_mdns)
            echo "new server: its address and network interface are asked again" ;;
        pi_key_path|has_pi_key|pi_existing_key_path|pi_public_key_installed)
            echo "new server: SSH key for the new server is chosen/generated again" ;;
        switch_*_management_ip)
            echo "new location: switch install-LAN addresses are asked again" ;;
        num_isps|isp_*|vlan_*_isp|multi_isp_firmware_ack|scan_isp_pi_ips|install_nmap_isp_pi)
            echo "new location: ISP routers, subnets and gateways are asked again" ;;
        num_external_vlans|external_vlan_*)
            echo "new location: upstream (external) VLANs are asked again" ;;
        scan_network|install_nmap)
            echo "new location: network scan choice asked again" ;;
        switch_key_path)
            echo "identity: the new site gets its OWN switch SSH key" ;;
        switch_*_current_password|switch_*_new_admin_password|switch_*_wipe)
            echo "identity: switch passwords/wipe choice asked for the new switches" ;;
        oracle_key_path|has_oracle_key|oracle_existing_key_path|oracle_public_key_installed|oracle_key_dest_name)
            echo "identity: the new site gets its OWN VPS tunnel key (you add its public key on the VPS)" ;;
        oracle_dns_record_created_*|oracle_dns_unifi_*)
            echo "DNS acknowledgement belongs to the source domain" ;;
        oracle_vps_https_port|oracle_vps_ssh_tunnel_port|oracle_vps_unifi_https_port)
            echo "VPS port: a NEW free port is allocated below" ;;
        central_api_key|central_push_secret|central_admin_key|install_bf_central)
            echo "bf-central: the new site is registered under its own site id" ;;
        PORTAL_ADMIN_PASSWORD|NPM_ADMIN_PASSWORD)
            echo "identity: new admin passwords are asked for the new site" ;;
        physical_connection|derived_settings_confirmed|poe_downstream_vlan_mode|nat_logger_keys_ready|bf_repo_ref_applied|install_unifi_controller_applied|newsite_*)
            echo "progress/acknowledgement of the source install" ;;
        add_switch_*)
            echo "--add-switch working answers of the source site" ;;
        NUM_SWITCHES|switch_*_number_of_ports|switch_*_max_1g_port|switch_*_kea_port|switch_*_uplink_*|switch_*_interswitch_*|switch_poe)
            if [ "$keep_layout" -eq 1 ]; then return 1; fi
            echo "switch layout: you chose to enter it again" ;;
        *) return 1 ;;
    esac
    return 0
}

# Copied byte-for-byte: organisation-wide credentials and settings, paths.
newsite_no_rewrite() {
    case "$1" in
        GRAPH_TENANT_ID|GRAPH_CLIENT_ID|GRAPH_CLIENT_SECRET|BUNNY_API_KEY|backup_public_key|domain_auth_providers) return 0 ;;
        central_api_url|central_ssh_host|central_ssh_user|central_ssh_key|central_existing_key_path|has_central_key|central_public_key_installed) return 0 ;;
        ORACLE_VPS_HOST|ORACLE_VPS_USER|PI_USER|PI_REPO_DIR|bf_repo_ref|timezone|isp_vlan_base|isp_vlan_numbering) return 0 ;;
        *_path|*_PATH|*_DIR) return 0 ;;
    esac
    return 1
}

# Read SAVED_ANSWERS of an encrypted installer state into the named array.
# newsite_read_state FILE PASSPHRASE ARRAYNAME  -> 0 ok, 1 cannot decrypt
newsite_read_state() {
    local file="$1" pass="$2" plain home rc=0 k v
    local -n _ns_dst="$3"
    plain="$(mktemp "$NS_WORK/state.XXXXXX")"
    home="$(mktemp -d "$NS_WORK/gnupg.XXXXXX")"; chmod 700 "$home"
    if ! printf '%s' "$pass" | GNUPGHOME="$home" gpg --batch --yes --quiet \
            --pinentry-mode loopback --passphrase-fd 0 --decrypt "$file" > "$plain" 2>/dev/null; then
        shred -u "$plain" 2>/dev/null || rm -f "$plain"
        rm -rf "$home"
        return 1
    fi
    rm -rf "$home"
    # The plaintext is our own declare -p output; read it in a subshell so the
    # caller's SAVED_ANSWERS / COMPLETED_STEPS / GENERATED_SECRETS stay untouched.
    # The sentinel pair proves the file loaded and had the expected format.
    local -A _ns_tmp=()
    while IFS= read -r -d '' k && IFS= read -r -d '' v; do
        _ns_tmp["$k"]="$v"
    done < <(
        # declare -g in the file replaces the (subshell copy of the) globals.
        # shellcheck disable=SC1090
        source "$plain" >/dev/null 2>&1 || exit 2
        [ "${STATE_FORMAT:-}" = "$STATE_FORMAT_EXPECTED" ] || exit 3
        for k in "${!SAVED_ANSWERS[@]}"; do printf '%s\0%s\0' "$k" "${SAVED_ANSWERS[$k]}"; done
        printf '%s\0%s\0' "__bf_newsite_loaded__" "1"
    )
    shred -u "$plain" 2>/dev/null || rm -f "$plain"
    [ "${_ns_tmp[__bf_newsite_loaded__]:-}" = "1" ] || return 1
    unset '_ns_tmp[__bf_newsite_loaded__]'
    for k in "${!_ns_tmp[@]}"; do _ns_dst["$k"]="${_ns_tmp[$k]}"; done
    return "$rc"
}

newsite_note_port() {    # PORT WHERE
    local p="$1" where="$2"
    [[ "$p" =~ ^[0-9]+$ ]] || return 0
    if [[ -v "NS_USED_PORTS[$p]" ]]; then
        case ", ${NS_USED_PORTS[$p]}," in *", $where,"*) return 0 ;; esac
        NS_USED_PORTS[$p]="${NS_USED_PORTS[$p]}, $where"
    else
        NS_USED_PORTS[$p]="$where"
    fi
}

# Record everything a site's answers say it uses (ports, domain, central id).
newsite_note_site_answers() {   # ARRAYNAME LABEL
    local -n _ns_a="$1"
    local label="$2" d
    newsite_note_port "${_ns_a[oracle_vps_https_port]:-}"       "$label https"
    newsite_note_port "${_ns_a[oracle_vps_ssh_tunnel_port]:-}"  "$label ssh tunnel"
    newsite_note_port "${_ns_a[oracle_vps_unifi_https_port]:-}" "$label unifi"
    d="${_ns_a[MAIN_DOMAIN]:-}"
    if [ -n "$d" ]; then
        NS_KNOWN_DOMAINS["${d,,}"]="$label"
        NS_KNOWN_DOMAINS["${_ns_a[unifi_subdomain]:-unifi}.${d,,}"]="$label"
    fi
    [ -n "${_ns_a[central_site_id]:-}" ] && NS_KNOWN_SITE_IDS["${_ns_a[central_site_id]}"]="$label"
    [ -n "${_ns_a[ssh_tunnel_site_id]:-}" ] && NS_KNOWN_SITE_IDS["${_ns_a[ssh_tunnel_site_id]}"]="$label (ssh alias)"
    return 0
}

# Ports a backup bundle records for its site (manifest + UniFi compose file).
newsite_note_bundle_ports() {
    local label p f
    label="bundle $(recovery_manifest_get site_id)"
    newsite_note_port "$(recovery_manifest_get tunnel_vps.https_port)" "$label https"
    newsite_note_port "$(recovery_manifest_get tunnel_vps.admin_ssh_tunnel_port)" "$label ssh tunnel"
    for f in "$RECOVERY_DIR/home/unifi/docker-compose.yml" "$RECOVERY_DIR/home/unifi/.env"; do
        [ -f "$f" ] || continue
        p="$(grep -oE 'ORACLE_VPS_UNIFI_HTTPS_PORT[=:][[:space:]]*[0-9]+' "$f" | grep -oE '[0-9]+$' | head -n1 || true)"
        newsite_note_port "$p" "$label unifi"
    done
    p="$(recovery_env_get PORTAL_URL)"; p="${p#https://}"; p="${p%%/*}"
    [ -n "$p" ] && NS_KNOWN_DOMAINS["${p,,}"]="$label"
    p="$(recovery_env_get CENTRAL_SITE_ID)"
    [ -n "$p" ] && NS_KNOWN_SITE_IDS["$p"]="$label"
    return 0
}

# Reconstruct SAVED_ANSWERS-equivalent source settings directly from an opened
# site backup bundle ($RECOVERY_DIR) when the bundle has no embedded
# installer-store/state/*.gpg. Never reads site-specific keys or secrets
# (DB_PASSWORD, SECRET_KEY, RADIUS_SECRET, PIHOLE_WEBPASSWORD, NPM_ADMIN_PASSWORD,
# CENTRAL_API_KEY, CENTRAL_PUSH_SECRET, SSH private keys, TLS certs).
# newsite_read_bundle_fallback ARRAYNAME
newsite_read_bundle_fallback() {
    local -n _ns_dst="$1"
    local k v
    while IFS= read -r -d '' k && IFS= read -r -d '' v; do
        _ns_dst["$k"]="$v"
    done < <(python3 - "$RECOVERY_DIR" <<'PY'
import json, os, re, sys
from pathlib import Path
from urllib.parse import urlparse

root = Path(sys.argv[1])
ans = {}

def read_text(p):
    try:
        return p.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""

# 1. Parse repo/.env (data only, never executing)
env = {}
env_path = root / "repo" / ".env"
if env_path.is_file():
    for raw in read_text(env_path).splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        k = k.strip()
        v = v.strip()
        if len(v) >= 2 and ((v[0] == '"' and v[-1] == '"') or (v[0] == "'" and v[-1] == "'")):
            v = v[1:-1]
        env[k] = v

manifest = {}
mpath = root / "manifest.json"
if mpath.is_file():
    try:
        manifest = json.loads(read_text(mpath))
    except Exception:
        manifest = {}

def put(key, val):
    if val is not None and str(val) != "":
        ans[key] = str(val)

def put_raw(key, val):
    if val is not None:
        ans[key] = str(val)

# Domain / portal URLs
portal_url = env.get("PORTAL_URL") or manifest.get("portal_url") or ""
if portal_url:
    parsed = urlparse(portal_url if "://" in portal_url else "https://" + portal_url)
    if parsed.hostname:
        put("MAIN_DOMAIN", parsed.hostname.lower())
put("PORTAL_POLL_URL", env.get("PORTAL_POLL_URL") or portal_url)

# Core network & VLAN plan
put("local_base", env.get("NETWORK_WORD"))
put("MANAGEMENT_VLAN", env.get("MANAGEMENT_VLAN"))
put("WIRED_VLAN", env.get("WIRED_VLAN"))
put("PORTAL_IP_BYTE", env.get("PORTAL_IP_BYTE"))
put("HIJACK_DNS_IP_BYTE", env.get("HIJACK_DNS_IP_BYTE"))

valid_vlans = [x.strip() for x in env.get("VALID_VLANS", "").split(",") if x.strip().isdigit()]
if valid_vlans:
    put("vlan_input", " ".join(valid_vlans))

# VLAN names from VLAN_DEFAULTS (e.g. "10:friars,20:staff,99:management,250:wired_unregistered")
vlan_names = {}
for item in env.get("VLAN_DEFAULTS", "").split(","):
    if ":" in item:
        vid, name = item.split(":", 1)
        vid, name = vid.strip(), name.strip()
        if vid.isdigit() and name:
            vlan_names[vid] = name

# Enrich VLAN names and SSIDs from db/captive_portal.sql (COPY public.vlan_mappings)
vlan_ssids = {}
sql_path = root / "db" / "captive_portal.sql"
if sql_path.is_file():
    in_copy = False
    cols = []
    for line in read_text(sql_path).splitlines():
        if not in_copy:
            m = re.match(r"^COPY\s+(?:public\.)?vlan_mappings\s*\(([^)]+)\)\s+FROM\s+stdin;", line)
            if m:
                cols = [c.strip().strip('"') for c in m.group(1).split(",")]
                in_copy = True
            continue
        if line == r"\.":
            break
        parts = line.split("\t")
        if len(parts) != len(cols):
            continue
        row = dict(zip(cols, parts))
        vid = row.get("vlan_id", "")
        if not vid.isdigit():
            continue
        def pg_val(v):
            return "" if v == r"\N" else v
        display = pg_val(row.get("display_name", "")) or pg_val(row.get("status", ""))
        ssid = pg_val(row.get("ssid", ""))
        if display and vid not in vlan_names:
            vlan_names[vid] = display
        elif display and vid in valid_vlans:
            vlan_names[vid] = display
        if ssid:
            vlan_ssids[vid] = ssid

for vid in valid_vlans:
    if vid in vlan_names:
        put(f"vlan_{vid}_name", vlan_names[vid])
    if vid in vlan_ssids:
        put(f"vlan_{vid}_ssid", vlan_ssids[vid])

# Direct 1:1 non-secret / org-wide .env -> SAVED_ANSWERS mappings
direct_map = {
    "ADMIN_EMAIL": "ADMIN_EMAIL",
    "DOMAIN_AUTH_PROVIDERS": "domain_auth_providers",
    "ORACLE_VPS_HOST": "ORACLE_VPS_HOST",
    "ORACLE_VPS_USER": "ORACLE_VPS_USER",
    "ORACLE_VPS_HTTPS_PORT": "oracle_vps_https_port",
    "INSTITUTION_URL": "INSTITUTION_URL",
    "INSTITUTION_BUTTON_TEXT": "INSTITUTION_BUTTON_TEXT",
    "EMAIL_VERIFICATION_REQUIRED": "EMAIL_VERIFICATION_REQUIRED",
    "EMAIL_ASYNC": "EMAIL_ASYNC",
    "EMAIL_MAX_RETRIES": "EMAIL_MAX_RETRIES",
    "VERIFICATION_TIMEOUT_MINUTES": "VERIFICATION_TIMEOUT_MINUTES",
    "WIFI_CONFIRM_TIMEOUT_SEC": "WIFI_CONFIRM_TIMEOUT_SEC",
    "VLAN_CAPACITY_SWEEP_ENABLED": "VLAN_CAPACITY_SWEEP_ENABLED",
    "VLAN_CAPACITY_SWEEP_INTERVAL": "VLAN_CAPACITY_SWEEP_INTERVAL",
    "VLAN_CAPACITY_HIGH_PCT": "VLAN_CAPACITY_HIGH_PCT",
    "VLAN_CAPACITY_LOW_PCT": "VLAN_CAPACITY_LOW_PCT",
    "VLAN_CAPACITY_HIGH_COOLDOWN_HOURS": "VLAN_CAPACITY_HIGH_COOLDOWN_HOURS",
    "VLAN_CAPACITY_LOW_WINDOW_DAYS": "VLAN_CAPACITY_LOW_WINDOW_DAYS",
    "GRAPH_TENANT_ID": "GRAPH_TENANT_ID",
    "GRAPH_CLIENT_ID": "GRAPH_CLIENT_ID",
    "GRAPH_CLIENT_SECRET": "GRAPH_CLIENT_SECRET",
    "GRAPH_FROM_EMAIL": "GRAPH_FROM_EMAIL",
    "NPM_ADMIN_EMAIL": "NPM_ADMIN_EMAIL",
    "TIMEZONE": "timezone",
    "KEA_VALID_LIFETIME": "KEA_LEASE_LIFETIME",
    "TEST_ENV": "TEST_ENV",
    "ENABLE_DB_BACKUPS": "ENABLE_DB_BACKUPS",
    "BACKUP_RETENTION_DAYS": "BACKUP_RETENTION_DAYS",
    "BACKUP_PUBLIC_KEY": "backup_public_key",
    "BACKUP_ENABLED": "BACKUP_ENABLED",
    "BACKUP_TIME": "BACKUP_TIME",
    "BACKUP_KEEP_LOCAL": "BACKUP_KEEP_LOCAL",
    "BACKUP_KEEP_PEER": "BACKUP_KEEP_PEER",
    "BACKUP_REPLICATE": "BACKUP_REPLICATE",
    "NAT_RETENTION_DAYS": "NAT_RETENTION_DAYS",
    "DNS_RETENTION_DAYS": "DNS_RETENTION_DAYS",
    "PIHOLE_POLL_INTERVAL_SECONDS": "PIHOLE_POLL_INTERVAL_SECONDS",
    "DISCOVERY_BCAST_PORTS": "DISCOVERY_BCAST_PORTS",
    "PREAUTH_HTTPS_RELAY_ENABLED": "PREAUTH_HTTPS_RELAY_ENABLED",
    "PREAUTH_PROXY_PORT": "PREAUTH_PROXY_PORT",
    "PREAUTH_ALLOWED_SNI": "PREAUTH_ALLOWED_SNI",
    "AP_INGRESS_ACL_ENABLED": "AP_INGRESS_ACL_ENABLED",
    "AP_INGRESS_ACL_DRY_RUN": "AP_INGRESS_ACL_DRY_RUN",
    "AP_INGRESS_ACL_NUMBER": "AP_INGRESS_ACL_NUMBER",
    "AP_INGRESS_ACL_INTERVAL": "AP_INGRESS_ACL_INTERVAL",
    "AP_INGRESS_ACL_MAX_IPS": "AP_INGRESS_ACL_MAX_IPS",
    "PI_FW_ENABLED": "PI_FW_ENABLED",
    "PI_FW_ALLOW_SSH_FROM_USER_VLANS": "PI_FW_ALLOW_SSH_FROM_USER_VLANS",
    "DOCKER_LOG_MAX_SIZE": "DOCKER_LOG_MAX_SIZE",
    "DOCKER_LOG_MAX_FILE": "DOCKER_LOG_MAX_FILE",
    "SWITCH_REPLUG_ENABLED": "SWITCH_REPLUG_ENABLED",
    "SWITCH_REPLUG_DELAY_SEC": "SWITCH_REPLUG_DELAY_SEC",
    "SWITCH_POE": "switch_poe",
    "SWITCH_USER": "NEW_USERNAME",
    "GIT_REPO_DIR": "PI_REPO_DIR",
    "CENTRAL_API_URL": "central_api_url",
    "CENTRAL_SITE_ID": "central_site_id",
}
for env_k, ans_k in direct_map.items():
    put(ans_k, env.get(env_k))

# Manifest fallbacks for VPS & central & paths
tvps = manifest.get("tunnel_vps") or {}
if "ORACLE_VPS_HOST" not in ans:
    put("ORACLE_VPS_HOST", tvps.get("host"))
if "ORACLE_VPS_USER" not in ans:
    put("ORACLE_VPS_USER", tvps.get("user"))
if "oracle_vps_https_port" not in ans:
    put("oracle_vps_https_port", tvps.get("https_port"))
if "central_api_url" not in ans:
    put("central_api_url", manifest.get("central_api_url"))
if "central_site_id" not in ans:
    put("central_site_id", manifest.get("site_id"))
if "central_api_url" in ans:
    chost = urlparse(ans["central_api_url"]).hostname
    if chost:
        put("central_ssh_host", chost)

repo_dir = ans.get("PI_REPO_DIR") or (manifest.get("host") or {}).get("repo_dir") or ""
if repo_dir:
    put("PI_REPO_DIR", repo_dir)
host_home = (manifest.get("host") or {}).get("home") or (str(Path(repo_dir).parent) if repo_dir else "")
if host_home and host_home.startswith("/home/"):
    pi_user = host_home[len("/home/"):].strip("/").split("/")[0]
    if pi_user:
        put("PI_USER", pi_user)

# Bunny API key (org-wide DNS-01 credential)
bunny_path = root / "root" / ".bunny_api_key"
if bunny_path.is_file():
    bval = read_text(bunny_path).strip()
    if bval.startswith("BUNNY_API_KEY="):
        bval = bval.split("=", 1)[1].strip().strip("\"'")
    put("BUNNY_API_KEY", bval)

# UniFi controller
unifi_compose = root / "home" / "unifi" / "docker-compose.yml"
unifi_env = root / "home" / "unifi" / ".env"
if unifi_compose.is_file() or unifi_env.is_file():
    put("install_unifi_controller", "y")
    put("unifi_subdomain", "unifi")
    for uf in (unifi_env, unifi_compose):
        if uf.is_file():
            m = re.search(r"ORACLE_VPS_UNIFI_HTTPS_PORT[=:]\s*(\d+)", read_text(uf))
            if m:
                put("oracle_vps_unifi_https_port", m.group(1))
                break
else:
    put("install_unifi_controller", "n")

# Admin SSH reverse tunnel
ssh_svc = root / "host" / "etc" / "systemd" / "system" / "pi-ssh-via-vps.service"
if ssh_svc.is_file():
    put("install_ssh_tunnel", "y")
    tport = tvps.get("admin_ssh_tunnel_port") or ""
    if not tport:
        m = re.search(r"-R\s*(?:[^:\s]+:)?(\d+):", read_text(ssh_svc))
        if m:
            tport = m.group(1)
    put("oracle_vps_ssh_tunnel_port", tport)
else:
    put("install_ssh_tunnel", "n")

# Switches: parse switches/*.cfg and align with SWITCH_HOSTS order
mgmt_vlan = env.get("MANAGEMENT_VLAN", "99")
switch_hosts = [h for h in (env.get("SWITCH_HOSTS") or manifest.get("switch_hosts") or "").split() if h]
parsed_cfgs = []
sw_dir = root / "switches"
if sw_dir.is_dir():
    for cfg in sorted(sw_dir.glob("*.cfg")):
        txt = read_text(cfg)
        m_name = re.search(r"^\s*sysname\s+(\S+)", txt, re.M)
        name = m_name.group(1) if m_name else ""
        if not name:
            # Fallback to filename like 5130-startup-Cam-01.cfg
            stem = cfg.stem
            stem = re.sub(r"^5130-startup-", "", stem)
            name = stem
        mgmt_ip = ""
        m_vlan = re.search(
            r"^interface\s+Vlan-interface" + re.escape(mgmt_vlan) + r"\b(.*?)(?=^#|\Z)",
            txt, re.M | re.S,
        )
        if m_vlan:
            m_ip = re.search(r"^\s*ip\s+address\s+(\d+\.\d+\.\d+\.\d+)", m_vlan.group(1), re.M)
            if m_ip:
                mgmt_ip = m_ip.group(1)
        ge_ports = [int(n) for n in re.findall(r"^interface\s+GigabitEthernet1/0/(\d+)\b", txt, re.M)]
        xge_ports = [int(n) for n in re.findall(r"^interface\s+Ten-GigabitEthernet1/0/(\d+)\b", txt, re.M)]
        max_1g = max(ge_ports) if ge_ports else 0
        total_ports = max(ge_ports + xge_ports) if (ge_ports or xge_ports) else 0
        kea_port = ""
        uplinks = []
        interswitches = []
        for m_if in re.finditer(
            r"^interface\s+(?:Ten-)?GigabitEthernet1/0/(\d+)\b(.*?)(?=^#|\Z)",
            txt, re.M | re.S,
        ):
            pnum = m_if.group(1)
            body = m_if.group(2)
            m_desc = re.search(r"^\s*description\s+(.+)$", body, re.M)
            if not m_desc:
                continue
            desc = m_desc.group(1).strip().lower()
            if "trunk-to-pi" in desc or "pi-kea" in desc:
                kea_port = pnum
            elif desc.startswith("uplink-to-"):
                uplinks.append(pnum)
            elif "inter-switch" in desc:
                interswitches.append(pnum)
        parsed_cfgs.append({
            "name": name,
            "mgmt_ip": mgmt_ip,
            "max_1g": max_1g,
            "total_ports": total_ports,
            "kea_port": kea_port,
            "uplinks": uplinks,
            "interswitches": interswitches,
        })

ordered = []
if switch_hosts and parsed_cfgs:
    by_ip = {c["mgmt_ip"]: c for c in parsed_cfgs if c["mgmt_ip"]}
    used = set()
    for host in switch_hosts:
        if host in by_ip:
            ordered.append(by_ip[host])
            used.add(id(by_ip[host]))
    for c in parsed_cfgs:
        if id(c) not in used:
            ordered.append(c)
else:
    ordered = parsed_cfgs

num_switches = len(ordered) if ordered else len(switch_hosts)
if num_switches:
    put("NUM_SWITCHES", num_switches)
default_ge_max = env.get("SWITCH_GE_MAX", "")
for idx, sw in enumerate(ordered):
    put(f"switch_{idx}_name", sw["name"])
    if sw["max_1g"]:
        put(f"switch_{idx}_max_1g_port", sw["max_1g"])
    elif default_ge_max:
        put(f"switch_{idx}_max_1g_port", default_ge_max)
    if sw["total_ports"]:
        put(f"switch_{idx}_number_of_ports", sw["total_ports"])
    # Preserve port roles from switch .cfg so the new site does not re-ask them
    put_raw(f"switch_{idx}_kea_port", sw["kea_port"])
    for u_i, pnum in enumerate(sw["uplinks"]):
        put(f"switch_{idx}_uplink_{u_i}", pnum)
    if idx < num_switches - 1:
        put_raw(f"switch_{idx}_uplink_{len(sw['uplinks'])}", "")
    for is_i, pnum in enumerate(sw["interswitches"]):
        put(f"switch_{idx}_interswitch_{is_i}", pnum)
    put_raw(f"switch_{idx}_interswitch_{len(sw['interswitches'])}", "")

out = []
for k, v in ans.items():
    out.extend([k, v])
sys.stdout.buffer.write(("\0".join(out) + ("\0" if out else "")).encode("utf-8", "surrogateescape"))
PY
)
}

# Remote probe, run on the VPS as the login user. Read-only. Prints:
#   OK <what>, PORT <source> <n>, DOMAIN <name>, REG <file> <kind> <n>, CERT <name>
newsite_vps_probe_script() {
    cat <<'REMOTE_EOF'
set -u
reg="${1:-/etc/bf-network/vps-ports.d}"
echo "BEGIN bf-newsite-probe"
if out="$(ss -ltnH 2>/dev/null)"; then
    echo "OK ss"
    printf '%s\n' "$out" | awk '{print $4}' | sed -n 's/.*:\([0-9][0-9]*\)$/\1/p' | sort -n -u | sed 's/^/PORT listening /'
fi
conf=""
if conf="$(sudo -n nginx -T 2>/dev/null)" && [ -n "$conf" ]; then
    echo "OK nginx-T"
elif [ ! -e /etc/nginx ]; then
    conf=""; echo "OK nginx-absent"
elif conf="$(cat /etc/nginx/sites-enabled/* /etc/nginx/sites-available/* /etc/nginx/conf.d/*.conf 2>/dev/null)" && [ -n "$conf" ]; then
    echo "OK nginx-files"
fi
printf '%s\n' "$conf" | grep -oE 'proxy_pass[[:space:]]+https?://(127\.0\.0\.1|localhost|\[::1\]):[0-9]+' \
    | sed 's/.*://' | sort -n -u | sed 's/^/PORT nginx-proxy_pass /'
printf '%s\n' "$conf" | grep -oE 'listen[[:space:]]+([0-9.]+:|\[::\]:)?[0-9]+' \
    | grep -oE '[0-9]+$' | sort -n -u | sed 's/^/PORT nginx-listen /'
printf '%s\n' "$conf" | grep -E '^[[:space:]]*server_name[[:space:]]' \
    | sed -E 's/^[[:space:]]*server_name[[:space:]]+//; s/;.*$//' | tr ' \t' '\n\n' | grep -v '^$' | sort -u | sed 's/^/DOMAIN /'
if [ -d "$reg" ]; then
    echo "OK registry"
    for f in "$reg"/*.ports; do
        [ -f "$f" ] || continue
        b="$(basename "$f")"
        echo "REGFILE $b"
        sed -n 's/^\(https\|unifi\|ssh\)=\([0-9][0-9]*\)[[:space:]]*$/\1 \2/p' "$f" | sed "s/^/REG $b /"
        sed -n 's/^domain=\(.*\)$/\1/p' "$f" | sed 's/^/DOMAIN /'
    done
else
    echo "OK registry-absent"
fi
for f in "$HOME/.ssh/authorized_keys"; do
    [ -f "$f" ] || continue
    grep -oE 'permitlisten="[^"]*"' "$f" | grep -oE '[0-9]+"$' | tr -d '"' | sed 's/^/PORT authorized_keys-permitlisten /'
done
sudo -n ls -1 /etc/letsencrypt/live 2>/dev/null | grep -v '^README$' | sed 's/^/CERT /'
echo "END bf-newsite-probe"
REMOTE_EOF
}

# Run the probe. Separate function so it can be replaced in tests.
newsite_vps_probe() {
    newsite_vps_probe_script | oracle_vps_ssh_raw bash -s -- "$VPS_PORT_REGISTRY_DIR"
}

# Query the VPS and fill NS_USED_PORTS / NS_KNOWN_DOMAINS. Fails closed.
newsite_scan_vps() {
    local out a b c d have_ss=0 have_nginx=0
    NS_VPS_OK=0; NS_VPS_REG_PRESENT=0; NS_VPS_REG_NAMES=(); NS_VPS_CERTS=()
    echo "Reading ports, nginx sites and the port registry on ${ORACLE_VPS_USER}@${ORACLE_VPS_HOST} (read-only)..."
    if ! out="$(newsite_vps_probe 2>/dev/null)"; then
        local pub_hint=""
        if [ -f "${ORACLE_KEY_PATH}.pub" ]; then
            pub_hint="
If this key is not yet in ~/.ssh/authorized_keys on the VPS, run on the VPS (as ${ORACLE_VPS_USER}):
  mkdir -p ~/.ssh && chmod 700 ~/.ssh
  echo '$(cat "${ORACLE_KEY_PATH}.pub")' >> ~/.ssh/authorized_keys
  chmod 600 ~/.ssh/authorized_keys"
        fi
        die "Could not run the read-only port check on ${ORACLE_VPS_USER}@${ORACLE_VPS_HOST} with key ${ORACLE_KEY_PATH}.
Ports cannot be verified, so nothing was written. Check that this key logs in
(ssh -i ${ORACLE_KEY_PATH} ${ORACLE_VPS_USER}@${ORACLE_VPS_HOST}) and try again.${pub_hint}"
    fi
    printf '%s\n' "$out" | grep -qx 'BEGIN bf-newsite-probe' && printf '%s\n' "$out" | grep -qx 'END bf-newsite-probe' \
        || die "The VPS port check returned incomplete output. Nothing was written."
    while IFS=' ' read -r a b c d; do
        case "$a" in
            OK)
                case "$b" in
                    ss) have_ss=1 ;;
                    nginx-*) have_nginx=1 ;;
                    registry) NS_VPS_REG_PRESENT=1 ;;
                esac ;;
            PORT)    newsite_note_port "$c" "VPS $b" ;;
            DOMAIN)  if [ -n "$b" ] && [ "$b" != "_" ]; then NS_KNOWN_DOMAINS["${b,,}"]="VPS nginx/registry"; fi ;;
            REGFILE) NS_VPS_REG_NAMES["$b"]=1 ;;
            REG)     newsite_note_port "$d" "VPS registry ${b%.ports} $c" ;;
            CERT)    if [ -n "$b" ]; then NS_VPS_CERTS["${b,,}"]=1; fi ;;
        esac
    done <<< "$out"
    [ "$have_ss" -eq 1 ] || die "Could not list listening ports on the VPS ('ss -ltn' failed). Ports cannot be verified; nothing was written."
    [ "$have_nginx" -eq 1 ] || die "Could not read the nginx configuration on the VPS (needs passwordless 'sudo nginx -T' or readable /etc/nginx/sites-*).
Ports used by other sites' proxies cannot be verified; nothing was written."
    NS_VPS_OK=1
}

newsite_port_taken() {   # PORT [ignore-allocated-name] -> 0 if taken; reason on stdout
    local p="$1" r
    if [[ -v "NS_USED_PORTS[$p]" ]]; then echo "${NS_USED_PORTS[$p]}"; return 0; fi
    for r in $NEWSITE_RESERVED_DEFAULT_PORTS; do
        [ "$p" = "$r" ] && { echo "reserved default port of earlier installs"; return 0; }
    done
    return 1
}

newsite_first_free() {   # LO HI EXCLUDE...
    local lo="$1" hi="$2" p x skip
    shift 2
    for ((p=lo; p<=hi; p++)); do
        skip=0
        for x in "$@"; do [ "$p" = "$x" ] && skip=1; done
        [ "$skip" -eq 1 ] && continue
        newsite_port_taken "$p" >/dev/null && continue
        echo "$p"; return 0
    done
    return 1
}

# newsite_choose_port VAR LABEL PROPOSED EXCLUDE...
newsite_choose_port() {
    local var="$1" label="$2" proposed="$3" answer why x
    shift 3
    while true; do
        read -r -p "  ${label} [${proposed}]: " answer
        answer="${answer:-$proposed}"
        if ! [[ "$answer" =~ ^[0-9]+$ ]] || [ "$answer" -lt 1024 ] || [ "$answer" -gt 65535 ]; then
            echo "  Enter a TCP port number between 1024 and 65535."; continue
        fi
        if why="$(newsite_port_taken "$answer")"; then
            echo "  Port $answer is not available: $why."; continue
        fi
        for x in "$@"; do
            if [ "$answer" = "$x" ]; then echo "  Port $answer is already chosen for another tunnel of this site."; continue 2; fi
        done
        printf -v "$var" '%s' "$answer"
        return 0
    done
}

# Parse a 1-based switch selection string against MAX_COUNT switches.
# Accepts: "" / "all", "0" / "none", or space/comma-separated numbers in 1..MAX.
# Prints 0-based selected indices (one per line), or "NONE" for 0/none.
# Returns 1 on invalid input.
newsite_parse_switch_selection() {   # RAW MAX_COUNT
    local raw="${1,,}" max="$2" tok n
    raw="${raw//,/ }"
    raw="$(printf '%s' "$raw" | xargs 2>/dev/null || printf '%s' "$raw")"
    if [ -z "$raw" ] || [ "$raw" = "all" ]; then
        for ((n=0; n<max; n++)); do echo "$n"; done
        return 0
    fi
    if [ "$raw" = "0" ] || [ "$raw" = "none" ]; then
        echo "NONE"
        return 0
    fi
    local -A seen=()
    local -a out=()
    for tok in $raw; do
        [[ "$tok" =~ ^[0-9]+$ ]] || return 1
        [ "$tok" -ge 1 ] && [ "$tok" -le "$max" ] || return 1
        n=$((tok - 1))
        if [[ ! -v "seen[$n]" ]]; then
            seen[$n]=1
            out+=("$n")
        fi
    done
    [ "${#out[@]}" -gt 0 ] || return 1
    printf '%s\n' "${out[@]}"
    return 0
}

# Re-index switch_<old>_* keys in NS_NEW to 0..(K-1) for the selected 0-based
# source switch indices, slice comma-separated switch_poe, and record dropped
# switches in NS_RESET. Pass no indices to drop all switches (enter from scratch).
newsite_apply_switch_selection() {   # [OLD_IDX...]
    local -a sel=("$@")
    local -A saved_sw=()
    local -A sel_set=()
    local k idx rest new_idx old_idx

    for idx in "${sel[@]}"; do sel_set[$idx]=1; done

    for k in "${!NS_NEW[@]}"; do
        if [[ "$k" =~ ^switch_([0-9]+)_(.+)$ ]]; then
            saved_sw["$k"]="${NS_NEW[$k]}"
            unset "NS_NEW[$k]"
        fi
    done

    if [ "${#sel[@]}" -eq 0 ]; then
        if [[ -v "NS_NEW[NUM_SWITCHES]" ]]; then
            unset 'NS_NEW[NUM_SWITCHES]'
            NS_RESET[NUM_SWITCHES]="switch selection: you chose to enter switches from scratch"
        fi
        if [[ -v "NS_NEW[switch_poe]" ]]; then
            unset 'NS_NEW[switch_poe]'
            NS_RESET[switch_poe]="switch selection: you chose to enter switches from scratch"
        fi
        for k in "${!saved_sw[@]}"; do
            NS_RESET["$k"]="switch selection: you chose to enter switches from scratch"
        done
        return 0
    fi

    NS_NEW[NUM_SWITCHES]="${#sel[@]}"
    for new_idx in "${!sel[@]}"; do
        old_idx="${sel[$new_idx]}"
        for k in "${!saved_sw[@]}"; do
            if [[ "$k" =~ ^switch_([0-9]+)_(.+)$ ]] && [ "${BASH_REMATCH[1]}" = "$old_idx" ]; then
                rest="${BASH_REMATCH[2]}"
                NS_NEW["switch_${new_idx}_${rest}"]="${saved_sw[$k]}"
            fi
        done
    done

    for k in "${!saved_sw[@]}"; do
        if [[ "$k" =~ ^switch_([0-9]+)_(.+)$ ]]; then
            old_idx="${BASH_REMATCH[1]}"
            if [[ ! -v "sel_set[$old_idx]" ]]; then
                NS_RESET["$k"]="switch selection: source switch #$((old_idx + 1)) not selected"
            fi
        fi
    done

    if [[ -v "NS_NEW[switch_poe]" ]] && [[ "${NS_NEW[switch_poe]}" == *,* ]]; then
        local -a poe_parts=() new_poe=()
        IFS=',' read -r -a poe_parts <<< "${NS_NEW[switch_poe]}"
        for old_idx in "${sel[@]}"; do
            if [ "$old_idx" -lt "${#poe_parts[@]}" ]; then
                new_poe+=("${poe_parts[$old_idx]}")
            else
                new_poe+=("${poe_parts[$((${#poe_parts[@]} - 1))]}")
            fi
        done
        local IFS=','
        NS_NEW[switch_poe]="${new_poe[*]}"
    fi
}

# Case-preserving whole-word substitution of the site code and site name in
# every copied answer (Lon-01 -> Oxf-01, lon.english.op.org -> oxf...,
# bf-lon-network -> bf-oxf-network, london.network@ -> oxford.network@).
# Reads NS_SRC-like pairs on stdin (NUL separated), writes them back.
newsite_rewrite_stream() {   # OLD_DOMAIN NEW_DOMAIN OLD_CODE NEW_CODE OLD_NAME NEW_NAME
    python3 -c '
import re, sys
old_dom, new_dom, old_code, new_code, old_name, new_name = sys.argv[1:7]
data = sys.stdin.buffer.read().decode("utf-8", "surrogateescape").split("\0")
pairs = []
if old_name and new_name:
    pairs.append((old_name, new_name))
pairs.append((old_code, new_code))
def like(src, new):
    if len(src) > 1 and src.isupper():
        return new.upper()
    if src[:1].isupper():
        return new[:1].upper() + new[1:].lower()
    return new.lower()
MARK = "\x01DOMAIN\x01"
def rewrite(v):
    if old_dom and new_dom:
        v = re.sub(re.escape(old_dom), MARK, v, flags=re.I)
    for old, new in pairs:
        v = re.sub(r"(?<![A-Za-z])" + re.escape(old) + r"(?![A-Za-z])",
                   lambda m: like(m.group(0), new), v, flags=re.I)
    return v.replace(MARK, new_dom)
out = []
for i in range(0, len(data) - 1, 2):
    out += [data[i], rewrite(data[i + 1])]
sys.stdout.buffer.write(("\0".join(out) + ("\0" if out else "")).encode("utf-8", "surrogateescape"))
' "$@"
}

newsite_valid_domain() {
    [[ "$1" =~ ^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]*[a-z0-9]$ ]]
}

newsite_registry_name() {   # domain -> registry file name
    printf '%s.ports' "$(printf '%s' "${1,,}" | tr -cd 'a-z0-9.-')"
}

newsite_registry_content() {   # DOMAIN SITE_ID HTTPS SSH UNIFI STATUS
    printf '# bf-network VPS tunnel-port registry: one file per site, written by installer.sh.\n'
    printf '# Other sites never take these ports. Do not reuse them while this site exists.\n'
    printf 'domain=%s\nsite=%s\n' "$1" "$2"
    [ -n "$3" ] && printf 'https=%s\n' "$3"
    [ -n "$4" ] && printf 'ssh=%s\n' "$4"
    [ -n "$5" ] && printf 'unifi=%s\n' "$5"
    printf 'status=%s\nupdated_utc=%s\n' "$6" "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
}

# Create (never overwrite) a registry file on the VPS.
newsite_registry_create() {   # NAME CONTENT
    local name="$1" b64
    b64="$(printf '%s\n' "$2" | base64 -w0)"
    oracle_vps_sudo "set -euo pipefail
d=$(shell_quote "$VPS_PORT_REGISTRY_DIR")
mkdir -p \"\$d\"; chmod 755 \"\$d\"
f=\"\$d\"/$(shell_quote "$name")
if [ -e \"\$f\" ]; then echo \"exists: \$f\" >&2; exit 3; fi
tmp=\"\$(mktemp \"\$d/.new.XXXXXX\")\"
printf '%s' $(shell_quote "$b64") | base64 -d > \"\$tmp\"
chmod 644 \"\$tmp\"
ln \"\$tmp\" \"\$f\" && rm -f \"\$tmp\""
}

# -----------------------------------------------------------------------------
# Main
# -----------------------------------------------------------------------------
newsite_main() {
    recovery_real_user
    NS_WORK="$(recovery_tmpdir)"; chmod 700 "$NS_WORK"
    trap newsite_cleanup EXIT

    local new_code="${NEWSITE_CODE,,}" state_dir safe answer attempt f key v reason
    [[ "$new_code" =~ ^[a-z][a-z0-9]{1,11}$ ]] \
        || die "--new-site needs a short lower-case site code of 2-12 letters/digits, starting with a letter (e.g. oxf). Got: '${NEWSITE_CODE}'"

    state_dir="$(dirname "$STATE_FILE")"
    NS_NEW_STATE_FILE="$state_dir/state-${new_code}.gpg"

    info "Create a NEW site from an existing site's installer answers"
    cat <<EOF
What this does
  - Reads the SOURCE site's saved installer answers (from this machine's
    installer state, or from the installer state inside a site backup bundle).
  - Writes a NEW installer state for site '${new_code}':
      ${NS_NEW_STATE_FILE}
    with the names rewritten for the new site (domain, UniFi name, switch
    names, bf-central site id, e-mail addresses, SSIDs ...), NEW Oracle VPS
    tunnel ports that are checked as free on the VPS, and everything that
    identifies a server, a location or a secret removed so that the normal
    installer asks for it or generates a new one.
  - You then run the normal installer:  sudo ./installer.sh --config ${new_code}

What this does NOT do
  - It does not change the source site's installer state, server, switches,
    UniFi controller, database or backups.
  - It copies no database rows: the new site starts with no users, devices,
    admins or registrations; its own install seeds VLANs and ISP routers.
  - It copies no keys, certificates or switch configurations: the new site's
    install creates its own SSH keys, secrets and TLS certificates.
  - On the VPS it only READS, unless you confirm recording a port reservation
    (new files in ${VPS_PORT_REGISTRY_DIR}; existing files are never edited).
EOF
    [ "$NEWSITE_DRY_RUN" -eq 1 ] && echo && echo "DRY RUN: nothing will be written anywhere."
    echo

    [ ! -e "$NS_NEW_STATE_FILE" ] || die "An installer state for '${new_code}' already exists: $NS_NEW_STATE_FILE
Nothing was changed. Pick another site code, or (if that state is an abandoned
attempt) remove it yourself first."

    # ---- Source answers ------------------------------------------------------
    local -a candidates=()
    local from_bundle_fallback=0
    if [ -n "$RECOVERY_BUNDLE" ]; then
        recovery_open_bundle "$RECOVERY_BUNDLE" site
        trap newsite_cleanup EXIT
        echo "Source backup bundle:"
        recovery_print_summary
        for f in "$RECOVERY_DIR"/installer-store/state/*.gpg "$RECOVERY_DIR"/installer-store/*.gpg; do
            [ -f "$f" ] && candidates+=("$f")
        done
        if [ "${#candidates[@]}" -gt 0 ]; then
            NS_SRC_STATE_FILE=""
            if [ -n "$CONFIG_NAME" ]; then
                safe="$(printf '%s' "$CONFIG_NAME" | tr -cd '[:alnum:]._-')"
                for f in "${candidates[@]}"; do
                    [ "$(basename "$f")" = "state-${safe}.gpg" ] && NS_SRC_STATE_FILE="$f"
                done
            fi
            if [ -z "$NS_SRC_STATE_FILE" ] && [ "${#candidates[@]}" -eq 1 ]; then
                NS_SRC_STATE_FILE="${candidates[0]}"
            fi
            if [ -z "$NS_SRC_STATE_FILE" ]; then
                echo "The bundle holds several installer states:"
                for f in "${!candidates[@]}"; do echo "  $((f + 1))) $(basename "${candidates[$f]}")"; done
                read -r -p "Which one is the source site? [1-${#candidates[@]}]: " answer
                [[ "$answer" =~ ^[0-9]+$ ]] && [ "$answer" -ge 1 ] && [ "$answer" -le "${#candidates[@]}" ] || die "Invalid choice. Nothing was changed."
                NS_SRC_STATE_FILE="${candidates[$((answer - 1))]}"
            fi
            NS_SRC_LABEL="bundle $(basename "$RECOVERY_BUNDLE") : $(basename "$NS_SRC_STATE_FILE")"
        else
            from_bundle_fallback=1
            NS_SRC_STATE_FILE=""
            NS_SRC_LABEL="bundle $(basename "$RECOVERY_BUNDLE") (from .env / switches / db)"
            echo
            echo "Note: this bundle does not contain an installer state file (installer-store/state/*.gpg)."
            echo "Reconstructing source settings from the bundle's .env, switch configs, and VLAN metadata."
            echo "(Site-specific keys, certificates, and passwords are NOT copied; new ones will be generated.)"
        fi
        newsite_note_bundle_ports
    else
        if [ -n "$CONFIG_NAME" ]; then
            safe="$(printf '%s' "$CONFIG_NAME" | tr -cd '[:alnum:]._-')"
            [ -n "$safe" ] || die "Invalid config name: $CONFIG_NAME"
            NS_SRC_STATE_FILE="$state_dir/state-${safe}.gpg"
        else
            NS_SRC_STATE_FILE="$STATE_FILE"
        fi
        [ -f "$NS_SRC_STATE_FILE" ] || die "No installer state for the source site at $NS_SRC_STATE_FILE.
Name the source with --config <source>, or use --from-backup <site bundle>."
        NS_SRC_LABEL="$NS_SRC_STATE_FILE"
    fi
    [ -z "$NS_SRC_STATE_FILE" ] || [ "$NS_SRC_STATE_FILE" != "$NS_NEW_STATE_FILE" ] || die "Source and new state are the same file."

    echo "Source: $NS_SRC_LABEL"
    if [ "$from_bundle_fallback" -eq 1 ]; then
        NS_SRC_PASS=""
        NS_SRC=()
        newsite_read_bundle_fallback NS_SRC
    else
        for attempt in 1 2 3; do
            if [ -n "${BF_INSTALL_STATE_PASSPHRASE:-}" ]; then
                NS_SRC_PASS="$BF_INSTALL_STATE_PASSPHRASE"
            else
                read -r -s -p "Installer-state passphrase of the SOURCE site: " NS_SRC_PASS; echo
            fi
            NS_SRC=()
            newsite_read_state "$NS_SRC_STATE_FILE" "$NS_SRC_PASS" NS_SRC && break
            [ -z "${BF_INSTALL_STATE_PASSPHRASE:-}" ] || die "Could not decrypt $NS_SRC_STATE_FILE with BF_INSTALL_STATE_PASSPHRASE."
            echo "Could not decrypt it (attempt $attempt of 3)."
            [ "$attempt" -lt 3 ] || die "Unable to decrypt the source installer state. Nothing was changed."
        done
    fi
    [ -n "${NS_SRC[MAIN_DOMAIN]:-}" ] || die "Could not determine MAIN_DOMAIN from the source; it does not look like a completed site install. Nothing was changed."
    newsite_note_site_answers NS_SRC "source site"

    # Other installer states on this machine: their ports and names are taken too.
    local -A other=()
    for f in "$state_dir"/state*.gpg "$state_dir"/state/*.gpg; do
        [ -f "$f" ] || continue
        [ "$f" = "$NS_SRC_STATE_FILE" ] && continue
        other=()
        if [ -n "$NS_SRC_PASS" ] && newsite_read_state "$f" "$NS_SRC_PASS" other; then
            newsite_note_site_answers other "$(basename "$f")"
            continue
        fi
        if [ -t 0 ] && [ -z "${BF_INSTALL_STATE_PASSPHRASE:-}" ]; then
            read -r -s -p "Passphrase for other site state $(basename "$f") (Enter to skip): " answer; echo
            if [ -n "$answer" ] && newsite_read_state "$f" "$answer" other; then
                newsite_note_site_answers other "$(basename "$f")"
                continue
            fi
        fi
        NS_UNREAD_STATES+=("$f")
    done

    # ---- Names for the new site ----------------------------------------------
    local src_domain="${NS_SRC[MAIN_DOMAIN],,}" src_code src_name new_name new_domain proposed
    src_code="${src_domain%%.*}"
    info "Names"
    echo "Source main domain: $src_domain"
    echo "Source switch names: $(for key in $(printf '%s\n' "${!NS_SRC[@]}" | grep -E '^switch_[0-9]+_name$' | sort -V || true); do printf '%s ' "${NS_SRC[$key]}"; done)"
    while true; do
        read -r -p "Short code of the SOURCE site as used in its names [${src_code}]: " answer
        answer="${answer:-$src_code}"; answer="${answer,,}"
        [[ "$answer" =~ ^[a-z][a-z0-9]{1,11}$ ]] && break
        echo "Use 2-12 letters/digits starting with a letter."
    done
    src_code="$answer"
    [ "$src_code" != "$new_code" ] || die "The new site code must differ from the source site code ($src_code)."
    echo "Whole-word occurrences of '$src_code' become '$new_code', keeping case (e.g. ${src_code^}-01 -> ${new_code^}-01)."
    read -r -p "Long name of the SOURCE site used in names/e-mails, e.g. london (Enter if none): " src_name
    src_name="$(printf '%s' "$src_name" | tr -d '[:space:]')"
    new_name=""
    if [ -n "$src_name" ]; then
        while [ -z "$new_name" ]; do
            read -r -p "Long name of the NEW site, e.g. oxford: " new_name
            new_name="$(printf '%s' "$new_name" | tr -d '[:space:]')"
        done
        [[ "$src_name" =~ ^[A-Za-z][A-Za-z0-9-]*$ && "$new_name" =~ ^[A-Za-z][A-Za-z0-9-]*$ ]] \
            || die "Site names may contain letters, digits and '-' only."
    fi

    proposed="$(printf 'd\0%s\0' "$src_domain" | newsite_rewrite_stream "" "" "$src_code" "$new_code" "$src_name" "$new_name" | tr '\0' '\n' | sed -n 2p)"
    [ "$proposed" != "$src_domain" ] || proposed=""
    while true; do
        if [ -n "$proposed" ]; then
            read -r -p "Main domain of the NEW site [${proposed}]: " new_domain
            new_domain="${new_domain:-$proposed}"
        else
            read -r -p "Main domain of the NEW site (e.g. ${new_code}.english.op.org): " new_domain
        fi
        new_domain="${new_domain,,}"
        if ! newsite_valid_domain "$new_domain"; then echo "Not a valid DNS name."; continue; fi
        if [ "$new_domain" = "$src_domain" ]; then echo "It must differ from the source domain."; continue; fi
        if [[ -v "NS_KNOWN_DOMAINS[$new_domain]" ]]; then
            echo "$new_domain is already used (${NS_KNOWN_DOMAINS[$new_domain]})."; continue
        fi
        break
    done

    # ---- Location / layout -----------------------------------------------------
    info "Network and switch layout"
    local keep_layout=1 new_base
    local -a src_sw_indices=() selected_sw_indices=()
    local sw_count="${NS_SRC[NUM_SWITCHES]:-0}" sw_i sw_name sw_ports sw_1g sw_poe_list="" sw_poe_val=""
    local -a _poe_arr=()
    if [[ "$sw_count" =~ ^[0-9]+$ ]] && [ "$sw_count" -gt 0 ]; then
        for ((sw_i=0; sw_i<sw_count; sw_i++)); do src_sw_indices+=("$sw_i"); done
    else
        while IFS= read -r sw_i; do
            [ -n "$sw_i" ] && src_sw_indices+=("$sw_i")
        done < <(printf '%s\n' "${!NS_SRC[@]}" | sed -n 's/^switch_\([0-9][0-9]*\)_name$/\1/p' | sort -n -u)
    fi

    if [ "${#src_sw_indices[@]}" -gt 0 ]; then
        sw_poe_list="${NS_SRC[switch_poe]:-}"
        if [[ "$sw_poe_list" == *,* ]]; then
            IFS=',' read -r -a _poe_arr <<< "$sw_poe_list"
        fi
        echo "Switches in the source site:"
        for sw_i in "${!src_sw_indices[@]}"; do
            local _orig="${src_sw_indices[$sw_i]}"
            sw_name="${NS_SRC[switch_${_orig}_name]:-Switch #$((_orig + 1))}"
            sw_ports="${NS_SRC[switch_${_orig}_number_of_ports]:-}"
            sw_1g="${NS_SRC[switch_${_orig}_max_1g_port]:-}"
            sw_poe_val=""
            if [ "${#_poe_arr[@]}" -gt 0 ] && [ "$_orig" -lt "${#_poe_arr[@]}" ]; then
                sw_poe_val="${_poe_arr[$_orig]}"
            elif [ -n "$sw_poe_list" ] && [[ "$sw_poe_list" != *,* ]]; then
                sw_poe_val="$sw_poe_list"
            fi
            local _meta=""
            [ -n "$sw_ports" ] && _meta="${sw_ports} ports"
            [ -n "$sw_1g" ] && _meta="${_meta:+${_meta}, }max 1G: ${sw_1g}"
            [ -n "$sw_poe_val" ] && _meta="${_meta:+${_meta}, }PoE: ${sw_poe_val}"
            printf '  %d) %s%s\n' "$((sw_i + 1))" "$sw_name" "${_meta:+  (${_meta})}"
        done
        echo
        local _sel_out
        while true; do
            read -r -p "Which switches to create in the new site? (numbers e.g. '1 2', 'all', or '0' for none) [all]: " answer
            if _sel_out="$(newsite_parse_switch_selection "$answer" "${#src_sw_indices[@]}")"; then
                selected_sw_indices=()
                if [ "$_sel_out" != "NONE" ]; then
                    while IFS= read -r sw_i; do
                        [ -n "$sw_i" ] && selected_sw_indices+=("${src_sw_indices[$sw_i]}")
                    done <<< "$_sel_out"
                fi
                break
            fi
            echo "Enter numbers between 1 and ${#src_sw_indices[@]} (separated by spaces or commas), 'all', or '0'."
        done

        if [ "${#selected_sw_indices[@]}" -eq 0 ]; then
            keep_layout=0
            echo "Switches will be entered from scratch during the new site's install."
        else
            keep_layout=1
            echo "Selected switches will keep their saved port counts and port roles (Kea trunk, uplinks, inter-switch links)."
        fi
    else
        echo "Source switch layout: ${NS_SRC[NUM_SWITCHES]:-?} switch(es); ports, uplinks, Kea port and PoE answers."
        read -r -p "Keep the same switch layout for the new site (same number of switches and port roles)? [Y/n]: " answer
        case "${answer,,}" in n|no) keep_layout=0 ;; esac
    fi
    echo
    echo "Local network base: the source uses ${NS_SRC[local_base]:-?} (VLAN n = ${NS_SRC[local_base]:-x.y}.n.0/24)."
    echo "Keeping it is fine for a separate network, but choose a different base if the"
    echo "sites might ever be joined (VPN, routed link) so the address ranges never overlap."
    while true; do
        read -r -p "Local network base for the new site [${NS_SRC[local_base]:-10.8}]: " new_base
        new_base="${new_base:-${NS_SRC[local_base]:-10.8}}"
        validate_private_base "$new_base" && break
        echo "Use 10.0-10.255, 172.16-172.31 or 192.168."
    done

    echo
    echo "New server hardware (NEVER copied from the source site):"
    echo "  Leave blank to let 'installer.sh --config ${new_code}' ask / auto-detect over SSH,"
    echo "  or enter them now to pin them into ${NS_NEW_STATE_FILE}."
    local new_pi_wifi_ip="" new_wan_iface="" new_host_kind=""
    while true; do
        read -r -p "  Target server SSH/Wi-Fi IP (Enter to ask during install): " new_pi_wifi_ip
        new_pi_wifi_ip="$(printf '%s' "$new_pi_wifi_ip" | tr -d '[:space:]')"
        [ -z "$new_pi_wifi_ip" ] && break
        if [ -n "${NS_SRC[PI_WIFI_IP]:-}" ] && [ "$new_pi_wifi_ip" = "${NS_SRC[PI_WIFI_IP]}" ]; then
            echo "  That matches the SOURCE site's server IP (${NS_SRC[PI_WIFI_IP]}). Enter the NEW server's IP or press Enter."
            continue
        fi
        break
    done

    echo "  To find WAN_IFACE on the new server, run:  ip -br link"
    echo "    Typical values: 'eth0' on a Raspberry Pi, or 'eno1'/'enpXsY'/'ensX' on a PC."
    echo "    Do NOT enter the Wi-Fi SSH interface (wlan0 / wlp...)."
    echo "    (PI_DEFAULT_ROUTE_DEV is derived automatically from WAN_IFACE.MANAGEMENT_VLAN during install.)"
    while true; do
        read -r -p "  Wired VLAN interface WAN_IFACE (Enter to auto-detect over SSH during install): " new_wan_iface
        new_wan_iface="$(printf '%s' "$new_wan_iface" | tr -d '[:space:]')"
        [ -z "$new_wan_iface" ] && break
        case "$new_wan_iface" in
            lo|wlan*|wlp*|wwan*|wwp*|*.*)
                echo "  '$new_wan_iface' looks like loopback, Wi-Fi, or a VLAN sub-interface. Enter the physical wired NIC (e.g. eth0, eno1, enp2s0) or press Enter."
                continue ;;
        esac
        break
    done
    if [ -n "$new_wan_iface" ]; then
        local _def_kind="ubuntu"
        case "$new_wan_iface" in eth0|eth0.*) _def_kind="pi" ;; esac
        while true; do
            read -r -p "  Target host type: pi (Raspberry Pi OS) or ubuntu (PC/Intel/AMD) [${_def_kind}]: " new_host_kind
            new_host_kind="${new_host_kind:-$_def_kind}"
            new_host_kind="${new_host_kind,,}"
            case "$new_host_kind" in
                pi|ubuntu) break ;;
                *) echo "  Enter 'pi' or 'ubuntu'." ;;
            esac
        done
    fi

    # ---- Tunnel VPS -------------------------------------------------------------
    info "Oracle VPS (public front door)"
    local src_vps="${NS_SRC[ORACLE_VPS_HOST]:-}" src_vps_user="${NS_SRC[ORACLE_VPS_USER]:-ubuntu}"
    read -r -p "VPS for the new site [${src_vps}]: " ORACLE_VPS_HOST
    ORACLE_VPS_HOST="${ORACLE_VPS_HOST:-$src_vps}"
    [ -n "$ORACLE_VPS_HOST" ] || die "A VPS address is required."
    read -r -p "VPS SSH user [${src_vps_user}]: " ORACLE_VPS_USER
    ORACLE_VPS_USER="${ORACLE_VPS_USER:-$src_vps_user}"

    local safe_new_domain new_oracle_key new_oracle_key_ready=0
    safe_new_domain="$(printf '%s' "$new_domain" | tr '.' '_' | tr -cd '[:alnum:]_-')"
    new_oracle_key="${REAL_HOME}/.ssh/oracle_${safe_new_domain}"
    ORACLE_KEY_PATH=""

    if [ -f "$new_oracle_key" ] && [ -f "${new_oracle_key}.pub" ]; then
        read -r -p "Use the existing VPS SSH key for ${new_domain} (${new_oracle_key})? [Y/n]: " answer
        case "${answer,,}" in
            n|no) ;;
            *)
                ORACLE_KEY_PATH="$new_oracle_key"
                new_oracle_key_ready=1
                ;;
        esac
    else
        read -r -p "Generate a NEW VPS SSH key for ${new_domain} (${new_oracle_key})? [Y/n]: " answer
        case "${answer,,}" in
            n|no) ;;
            *)
                mkdir -p "${REAL_HOME}/.ssh"
                chmod 700 "${REAL_HOME}/.ssh"
                chown "$REAL_USER":"$REAL_USER" "${REAL_HOME}/.ssh"
                rm -f "$new_oracle_key" "${new_oracle_key}.pub"
                echo "Generating a new SSH key pair for domain: ${new_domain}"
                echo "Key will be saved as: ${new_oracle_key}"
                ssh-keygen -t ed25519 -f "$new_oracle_key" -N "" -C "oracle-${safe_new_domain}"
                chown "$REAL_USER":"$REAL_USER" "$new_oracle_key" "${new_oracle_key}.pub"
                chmod 600 "$new_oracle_key"
                chmod 644 "${new_oracle_key}.pub"
                echo
                echo "============================================================"
                echo "  Install this public key on the Oracle VPS"
                echo "============================================================"
                echo
                echo "On the VPS (as ${ORACLE_VPS_USER}), run:"
                echo
                echo "  mkdir -p ~/.ssh && chmod 700 ~/.ssh"
                echo "  echo '$(cat "${new_oracle_key}.pub")' >> ~/.ssh/authorized_keys"
                echo "  chmod 600 ~/.ssh/authorized_keys"
                echo
                echo "Or from this machine (if password SSH still works once):"
                echo "  ssh-copy-id -i ${new_oracle_key}.pub ${ORACLE_VPS_USER}@${ORACLE_VPS_HOST}"
                echo
                echo "============================================================"
                read -r -p "Press Enter after the public key is in authorized_keys on the Oracle VPS..." _
                ORACLE_KEY_PATH="$new_oracle_key"
                new_oracle_key_ready=1
                ;;
        esac
    fi

    if [ -z "$ORACLE_KEY_PATH" ]; then
        if [ "$ORACLE_VPS_HOST" = "$src_vps" ] && [ -f "${NS_SRC[oracle_key_path]:-/nonexistent}" ]; then
            ORACLE_KEY_PATH="${NS_SRC[oracle_key_path]}"
        fi
        local _key_prompt="Existing SSH private key that logs into that VPS (used only to READ ports now)"
        [ "$NEWSITE_DRY_RUN" -eq 1 ] && _key_prompt="${_key_prompt}; Enter to skip live VPS check in dry run"
        read -r -p "${_key_prompt} [${ORACLE_KEY_PATH}]: " answer
        answer="${answer#\"}"; answer="${answer%\"}"; answer="${answer#\'}"; answer="${answer%\'}"
        if [[ "$answer" == "~/"* ]]; then
            answer="${REAL_HOME}/${answer#\~/}"
        fi
        ORACLE_KEY_PATH="${answer:-$ORACLE_KEY_PATH}"
    fi

    if [ -z "$ORACLE_KEY_PATH" ] && [ "$NEWSITE_DRY_RUN" -eq 1 ]; then
        NS_VPS_OK=0
        echo "DRY RUN: skipping live VPS port scan (no SSH key given)."
        echo "         Proposed ports below are checked only against known local/bundle data, NOT the live VPS."
    else
        [ -n "$ORACLE_KEY_PATH" ] && [ -f "$ORACLE_KEY_PATH" ] || die "SSH key not found: ${ORACLE_KEY_PATH:-<none>}. Ports cannot be verified; nothing was written."
        newsite_scan_vps
    fi
    local unifi_label="${NS_SRC[unifi_subdomain]:-unifi}" new_unifi
    new_unifi="${unifi_label}.${new_domain}"
    if [[ -v "NS_KNOWN_DOMAINS[$new_domain]" ]]; then
        die "$new_domain is already served or reserved on the VPS (${NS_KNOWN_DOMAINS[$new_domain]}). Nothing was written."
    fi
    if is_yes "${NS_SRC[install_unifi_controller]:-y}" && [[ -v "NS_KNOWN_DOMAINS[$new_unifi]" ]]; then
        die "$new_unifi is already served or reserved on the VPS (${NS_KNOWN_DOMAINS[$new_unifi]}). Nothing was written."
    fi
    if [[ -v "NS_VPS_REG_NAMES[$(newsite_registry_name "$new_domain")]" ]]; then
        die "The VPS port registry already has an entry for $new_domain. Nothing was written."
    fi
    if [[ -v "NS_VPS_CERTS[$new_domain]" ]]; then
        echo "NOTE: the VPS already holds a certificate named $new_domain (an earlier attempt?)."
        echo "      No nginx site uses it; the new install will reuse or renew it."
    fi

    # ---- Ports -------------------------------------------------------------------
    info "VPS tunnel ports for the new site"
    echo "Ports that are NOT available (seen on the VPS, recorded for another site, or reserved):"
    local p
    while IFS= read -r p; do
        [ -n "$p" ] || continue
        [ "$p" -ge 1024 ] || continue
        printf '  %-6s %s\n' "$p" "${NS_USED_PORTS[$p]}"
    done < <(printf '%s\n' "${!NS_USED_PORTS[@]}" | sort -n)
    printf '  %-6s %s\n' "-" "always reserved: ${NEWSITE_RESERVED_DEFAULT_PORTS}"
    echo "(Ports below 1024 seen on the VPS are not listed; they are never offered.)"
    local new_https="" new_ssh="" new_unifi_port="" want_ssh=0 want_unifi=0
    is_yes "${NS_SRC[install_ssh_tunnel]:-n}" && want_ssh=1
    is_yes "${NS_SRC[install_unifi_controller]:-y}" && want_unifi=1
    proposed="$(newsite_first_free "$NEWSITE_HTTPS_RANGE_LO" "$NEWSITE_HTTPS_RANGE_HI")" || die "No free port in ${NEWSITE_HTTPS_RANGE_LO}-${NEWSITE_HTTPS_RANGE_HI} on the VPS."
    newsite_choose_port new_https "Portal HTTPS tunnel port (ORACLE_VPS_HTTPS_PORT)" "$proposed"
    if [ "$want_unifi" -eq 1 ]; then
        proposed="$(newsite_first_free "$NEWSITE_HTTPS_RANGE_LO" "$NEWSITE_HTTPS_RANGE_HI" "$new_https")" || die "No free port for UniFi."
        newsite_choose_port new_unifi_port "UniFi HTTPS tunnel port" "$proposed" "$new_https"
    fi
    if [ "$want_ssh" -eq 1 ]; then
        proposed="$(newsite_first_free "$NEWSITE_SSH_RANGE_LO" "$NEWSITE_SSH_RANGE_HI" "$new_https" "$new_unifi_port")" || die "No free port for the SSH tunnel."
        newsite_choose_port new_ssh "Admin SSH reverse-tunnel port" "$proposed" "$new_https" "$new_unifi_port"
    fi

    # ---- Build the new answers ----------------------------------------------------
    local -a keys=()
    mapfile -t keys < <(printf '%s\n' "${!NS_SRC[@]}" | sort -V)
    NS_NEW=(); NS_RESET=()
    local -A to_rewrite=()
    for key in "${keys[@]}"; do
        if reason="$(newsite_reset_reason "$key" "$keep_layout")"; then
            NS_RESET["$key"]="$reason"; continue
        fi
        if newsite_no_rewrite "$key"; then
            NS_NEW["$key"]="${NS_SRC[$key]}"
        else
            to_rewrite["$key"]="${NS_SRC[$key]}"
        fi
    done
    while IFS= read -r -d '' key && IFS= read -r -d '' v; do
        NS_NEW["$key"]="$v"
    done < <(for key in "${!to_rewrite[@]}"; do printf '%s\0%s\0' "$key" "${to_rewrite[$key]}"; done \
             | newsite_rewrite_stream "$src_domain" "$new_domain" "$src_code" "$new_code" "$src_name" "$new_name")

    # Apply switch subset selection (re-indexing selected switches to 0..K-1)
    if [ "${#src_sw_indices[@]}" -gt 0 ]; then
        if [ "${#selected_sw_indices[@]}" -eq 0 ]; then
            newsite_apply_switch_selection
        else
            # Preserve selected switches' port counts / PoE even when port roles were reset
            if [ "$keep_layout" -eq 0 ]; then
                local _orig_i
                for _orig_i in "${selected_sw_indices[@]}"; do
                    for key in "switch_${_orig_i}_number_of_ports" "switch_${_orig_i}_max_1g_port"; do
                        if [[ -v "NS_SRC[$key]" ]]; then
                            NS_NEW["$key"]="${NS_SRC[$key]}"
                            unset "NS_RESET[$key]"
                        fi
                    done
                done
                if [[ -v "NS_SRC[switch_poe]" ]]; then
                    NS_NEW[switch_poe]="${NS_SRC[switch_poe]}"
                    unset 'NS_RESET[switch_poe]'
                fi
                unset 'NS_RESET[NUM_SWITCHES]'
            fi
            newsite_apply_switch_selection "${selected_sw_indices[@]}"
        fi
    fi

    NS_NEW[MAIN_DOMAIN]="$new_domain"
    NS_NEW[local_base]="$new_base"
    if [ -n "$new_pi_wifi_ip" ]; then
        NS_NEW[PI_WIFI_IP]="$new_pi_wifi_ip"
        unset 'NS_RESET[PI_WIFI_IP]'
    fi
    if [ -n "$new_wan_iface" ]; then
        NS_NEW[WAN_IFACE]="$new_wan_iface"
        unset 'NS_RESET[WAN_IFACE]'
    fi
    if [ -n "$new_host_kind" ]; then
        NS_NEW[TARGET_HOST_KIND]="$new_host_kind"
        unset 'NS_RESET[TARGET_HOST_KIND]'
    fi
    NS_NEW[ORACLE_VPS_HOST]="$ORACLE_VPS_HOST"
    NS_NEW[ORACLE_VPS_USER]="$ORACLE_VPS_USER"
    NS_NEW[oracle_vps_https_port]="$new_https"
    if [ "$new_oracle_key_ready" -eq 1 ]; then
        NS_NEW[oracle_key_path]="$ORACLE_KEY_PATH"
        NS_NEW[oracle_public_key_installed]="acknowledged"
    fi
    [ -n "$new_ssh" ] && NS_NEW[oracle_vps_ssh_tunnel_port]="$new_ssh"
    [ -n "$new_unifi_port" ] && NS_NEW[oracle_vps_unifi_https_port]="$new_unifi_port"
    # A separate switch key for the new site (the installer versions the name).
    NS_NEW[create_new_switch_key]="y"
    NS_NEW[newsite_source]="$NS_SRC_LABEL (${src_domain})"
    NS_NEW[newsite_created_utc]="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    if [ -n "${NS_NEW[PORTAL_POLL_URL]:-}" ] && [ "${NS_NEW[PORTAL_POLL_URL]}" = "${NS_SRC[PORTAL_POLL_URL]:-}" ]; then
        NS_NEW[PORTAL_POLL_URL]="https://${new_domain}"
    fi

    # bf-central site id: registering the SAME id again would replace the source
    # site's API key at central and mix the two sites' backups.
    local src_site_id="${NS_SRC[central_site_id]:-}" new_site_id="${NS_NEW[central_site_id]:-}"
    if [ -z "$new_site_id" ] || [ "$new_site_id" = "$src_site_id" ]; then
        new_site_id="bf-${new_code}-network"
    fi
    while true; do
        read -r -p "bf-central site id for the new site [${new_site_id}]: " answer
        answer="${answer:-$new_site_id}"
        if ! [[ "$answer" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{1,62}$ ]]; then echo "Use letters, digits, '.', '_' or '-'."; continue; fi
        if [ "$answer" = "$src_site_id" ] || [[ -v "NS_KNOWN_SITE_IDS[$answer]" ]]; then
            echo "Site id $answer is already used (${NS_KNOWN_SITE_IDS[$answer]:-source site})."; continue
        fi
        break
    done
    NS_NEW[central_site_id]="$answer"
    if [ -n "${NS_NEW[ssh_tunnel_site_id]:-}" ] && [ "${NS_NEW[ssh_tunnel_site_id]}" = "${NS_SRC[ssh_tunnel_site_id]:-}" ]; then
        NS_NEW[ssh_tunnel_site_id]="${NS_NEW[central_site_id],,}"
    fi

    # ---- Review -------------------------------------------------------------------
    newsite_print_plan "$src_domain" "$new_domain" "$new_unifi" "$want_unifi"
    while [ "$NEWSITE_DRY_RUN" -eq 0 ]; do
        read -r -p "Type an answer key to change it, or press Enter to continue: " key
        [ -n "$key" ] || break
        case "$key" in
            MAIN_DOMAIN|central_site_id|oracle_vps_*|local_base|ORACLE_VPS_*|newsite_*)
                echo "$key was chosen and checked above; start again to change it."; continue ;;
        esac
        if [[ ! -v "NS_NEW[$key]" ]]; then echo "No copied answer called '$key'."; continue; fi
        if newsite_is_secret_key "$key"; then
            read -r -s -p "New value for $key: " v; echo
        else
            read -r -p "New value for $key [${NS_NEW[$key]}]: " v
            v="${v:-${NS_NEW[$key]}}"
        fi
        NS_NEW["$key"]="$v"
        echo "  $key = $(newsite_show_value "$key" "$v")"
    done

    if [ "$NEWSITE_DRY_RUN" -eq 1 ]; then
        echo
        echo "DRY RUN complete: no installer state was written and nothing was changed on the VPS."
        echo "Run the same command without --dry-run to create the new site's installer state."
        return 0
    fi

    echo
    read -r -p "Type the new site code (${new_code}) to write ${NS_NEW_STATE_FILE}: " answer
    [ "$answer" = "$new_code" ] || die "Not confirmed. Nothing was written."

    # Re-check the VPS right before committing (another install may have run).
    local -A chosen=([https]="$new_https" [ssh]="$new_ssh" [unifi]="$new_unifi_port")
    NS_USED_PORTS=()
    newsite_note_site_answers NS_SRC "source site"
    newsite_scan_vps
    for key in "${!chosen[@]}"; do
        [ -n "${chosen[$key]}" ] || continue
        if reason="$(newsite_port_taken "${chosen[$key]}")"; then
            die "Port ${chosen[$key]} ($key) was taken while you were reviewing: $reason. Nothing was written; run again."
        fi
    done

    newsite_write_state

    # ---- Optional: record the reservation on the VPS --------------------------
    echo
    echo "Port reservation on the VPS"
    echo "  Until the new site's install brings its tunnels up, nothing listens on its"
    echo "  ports, so another install could pick them. Recording them in"
    echo "  ${VPS_PORT_REGISTRY_DIR}/ prevents that. This CREATES new files only:"
    echo "    $(newsite_registry_name "$new_domain")  (new site: https=${new_https}${new_ssh:+ ssh=$new_ssh}${new_unifi_port:+ unifi=$new_unifi_port})"
    local src_reg; src_reg="$(newsite_registry_name "$src_domain")"
    if [ "$ORACLE_VPS_HOST" = "$src_vps" ] && [[ ! -v "NS_VPS_REG_NAMES[$src_reg]" ]]; then
        echo "    ${src_reg}  (source site's ports from its installer state; describes them only,"
        echo "                 changes nothing for the source site)"
    fi
    read -r -p "Record the reservation on the VPS now? [Y/n]: " answer
    case "${answer,,}" in
        n|no)
            echo "Not recorded. Run the new site's install soon; it records its ports itself." ;;
        *)
            if newsite_registry_create "$(newsite_registry_name "$new_domain")" \
                    "$(newsite_registry_content "$new_domain" "${NS_NEW[central_site_id]}" "$new_https" "$new_ssh" "$new_unifi_port" "reserved-by-new-site")"; then
                echo "Recorded the new site's ports on the VPS."
            else
                echo "WARNING: could not record the reservation on the VPS (see above). The new state was still written."
            fi
            if [ "$ORACLE_VPS_HOST" = "$src_vps" ] && [[ ! -v "NS_VPS_REG_NAMES[$src_reg]" ]]; then
                local s_ssh=""
                is_yes "${NS_SRC[install_ssh_tunnel]:-n}" && s_ssh="${NS_SRC[oracle_vps_ssh_tunnel_port]:-22022}"
                newsite_registry_create "$src_reg" \
                    "$(newsite_registry_content "$src_domain" "${NS_SRC[central_site_id]:-}" "${NS_SRC[oracle_vps_https_port]:-}" "$s_ssh" \
                        "$(is_yes "${NS_SRC[install_unifi_controller]:-y}" && printf '%s' "${NS_SRC[oracle_vps_unifi_https_port]:-9446}")" \
                        "recorded-from-source-state")" \
                    && echo "Recorded the source site's existing ports on the VPS." \
                    || echo "NOTE: could not record the source site's ports (not required)."
            fi ;;
    esac

    newsite_print_next_steps "$new_code" "$new_domain" "$new_unifi" "$want_unifi"
}

newsite_print_plan() {   # SRC_DOMAIN NEW_DOMAIN NEW_UNIFI WANT_UNIFI
    local key old new
    info "Plan for the new site"
    echo "Source : $NS_SRC_LABEL"
    echo "New    : $NS_NEW_STATE_FILE"
    echo
    echo "Public names"
    echo "  portal  https://$1  ->  https://$2"
    [ "$4" -eq 1 ] && echo "  UniFi   ${NS_SRC[unifi_subdomain]:-unifi}.$1  ->  $3"
    echo
    echo "Target server & safety (option 7 NEVER connects to any server or switch)"
    if [ -n "${NS_NEW[PI_WIFI_IP]:-}" ]; then
        echo "  Target server IP (PI_WIFI_IP) : ${NS_NEW[PI_WIFI_IP]}  (pinned by you; nothing is installed yet)"
    else
        echo "  Target server IP (PI_WIFI_IP) : (not set — 'installer.sh --config ${NEWSITE_CODE,,}' will ask you before connecting)"
    fi
    if [ -n "${NS_NEW[WAN_IFACE]:-}" ]; then
        echo "  Wired VLAN NIC (WAN_IFACE)    : ${NS_NEW[WAN_IFACE]}  (host kind: ${NS_NEW[TARGET_HOST_KIND]:-auto}; PI_DEFAULT_ROUTE_DEV derived as ${NS_NEW[WAN_IFACE]}.${NS_NEW[MANAGEMENT_VLAN]:-99} if using management route)"
    else
        echo "  Wired VLAN NIC (WAN_IFACE)    : (not set — auto-detected over SSH during '--config ${NEWSITE_CODE,,}')"
    fi
    echo "  Switch IPs, ISP routers, server/switch SSH keys, and passwords are NEVER copied from the source."
    echo
    if [ "$NS_VPS_OK" -eq 1 ]; then
        echo "VPS ${ORACLE_VPS_USER}@${ORACLE_VPS_HOST} tunnel ports (all checked free on the VPS and in every known site)"
    else
        echo "VPS ${ORACLE_VPS_USER}@${ORACLE_VPS_HOST} tunnel ports (DRY RUN without live VPS scan — NOT yet verified on the VPS)"
    fi
    printf '  %-36s %-8s -> %s\n' "ORACLE_VPS_HTTPS_PORT (portal)" "${NS_SRC[oracle_vps_https_port]:-?}" "${NS_NEW[oracle_vps_https_port]}"
    [ -n "${NS_NEW[oracle_vps_unifi_https_port]:-}" ] && printf '  %-36s %-8s -> %s\n' "UniFi HTTPS tunnel" "${NS_SRC[oracle_vps_unifi_https_port]:-9446?}" "${NS_NEW[oracle_vps_unifi_https_port]}"
    [ -n "${NS_NEW[oracle_vps_ssh_tunnel_port]:-}" ] && printf '  %-36s %-8s -> %s\n' "Admin SSH reverse tunnel" "${NS_SRC[oracle_vps_ssh_tunnel_port]:-22022?}" "${NS_NEW[oracle_vps_ssh_tunnel_port]}"
    echo
    echo "REWRITTEN for the new site (source -> new)"
    while IFS= read -r key; do
        [ -n "$key" ] || continue
        case "$key" in oracle_vps_*|newsite_*) continue ;; esac
        old="${NS_SRC[$key]-<none>}"; new="${NS_NEW[$key]}"
        [ "$old" = "$new" ] && continue
        printf '  %-34s %s -> %s\n' "$key" "$(newsite_show_value "$key" "$old")" "$(newsite_show_value "$key" "$new")"
    done < <(printf '%s\n' "${!NS_NEW[@]}" | sort -V)
    echo
    echo "COPIED unchanged (settings shared by both sites)"
    while IFS= read -r key; do
        [ -n "$key" ] || continue
        [ "${NS_SRC[$key]-x}" = "${NS_NEW[$key]}" ] || continue
        printf '  %-34s %s\n' "$key" "$(newsite_show_value "$key" "${NS_NEW[$key]}")"
    done < <(printf '%s\n' "${!NS_NEW[@]}" | sort -V)
    echo
    echo "NOT copied: the installer asks again or generates new"
    local -A by_reason=()
    for key in "${!NS_RESET[@]}"; do
        by_reason["${NS_RESET[$key]}"]+="$key "
    done
    while IFS= read -r old; do
        [ -n "$old" ] || continue
        echo "  - $old:"
        printf '%s\n' ${by_reason[$old]} | sort -V | tr '\n' ' ' | fold -s -w 74 | sed 's/^/      /'
        echo
    done < <(printf '%s\n' "${!by_reason[@]}" | sort)
    echo "  - always asked fresh / derived during '--config ${NEWSITE_CODE,,}' (never copied from source):"
    local _hw_unset=""
    [ -z "${NS_NEW[PI_WIFI_IP]:-}" ] && _hw_unset="${_hw_unset:+${_hw_unset}, }PI_WIFI_IP"
    [ -z "${NS_NEW[WAN_IFACE]:-}" ] && _hw_unset="${_hw_unset:+${_hw_unset}, }WAN_IFACE (auto-detected via SSH)"
    [ -z "${NS_NEW[TARGET_HOST_KIND]:-}" ] && _hw_unset="${_hw_unset:+${_hw_unset}, }TARGET_HOST_KIND"
    echo "      ${_hw_unset:+${_hw_unset}, }pi_key_path, PI_DEFAULT_ROUTE_DEV (derived from WAN_IFACE.MANAGEMENT_VLAN)"
    echo "      switch_*_management_ip, switch passwords/wipe choice, ISP routers & gateways"
    echo "      PORTAL_ADMIN_PASSWORD, NPM_ADMIN_PASSWORD, central_api_key, central_push_secret"
    echo "  - all completed install steps (the new site is installed from the start)"
    echo "  - all generated secrets: DB_PASSWORD, SECRET_KEY, RADIUS_SECRET, PIHOLE_WEBPASSWORD"
    echo
    if [ "${#NS_UNREAD_STATES[@]}" -gt 0 ]; then
        echo "WARNING: these other installer states could not be opened, so only the ports"
        echo "their sites have live on the VPS (or in its registry) are known to be taken:"
        printf '  %s\n' "${NS_UNREAD_STATES[@]}"
        echo
    fi
}

newsite_write_state() {
    local state_dir key
    state_dir="$(dirname "$NS_NEW_STATE_FILE")"
    mkdir -p "$state_dir"; chmod 700 "$state_dir"
    exec 9>"$state_dir/installer.lock"
    flock -n 9 || die "Another installer process is using $state_dir. Nothing was written."
    [ ! -e "$NS_NEW_STATE_FILE" ] || die "$NS_NEW_STATE_FILE appeared meanwhile. Nothing was written."

    SAVED_ANSWERS=(); COMPLETED_STEPS=(); GENERATED_SECRETS=()
    for key in "${!NS_NEW[@]}"; do SAVED_ANSWERS["$key"]="${NS_NEW[$key]}"; done
    STATE_FILE="$NS_NEW_STATE_FILE"
    STATE_GNUPGHOME="$state_dir/gnupg"; mkdir -p "$STATE_GNUPGHOME"; chmod 700 "$STATE_GNUPGHOME"
    if [ -n "${BF_INSTALL_STATE_PASSPHRASE:-}" ]; then
        STATE_PASSPHRASE="$BF_INSTALL_STATE_PASSPHRASE"
    elif [ -n "${NS_SRC_PASS:-}" ]; then
        local same
        read -r -p "Protect the new state with the same passphrase as the source? [Y/n]: " same
        case "${same,,}" in
            n|no) STATE_PASSPHRASE=""; prompt_state_passphrase_new ;;
            *) STATE_PASSPHRASE="$NS_SRC_PASS" ;;
        esac
    else
        STATE_PASSPHRASE=""
        prompt_state_passphrase_new
    fi
    STATE_READY=1
    state_save
    STATE_READY=0
    echo "Wrote the new site's installer state: $NS_NEW_STATE_FILE (${#SAVED_ANSWERS[@]} answers)."
}

newsite_print_next_steps() {   # CODE DOMAIN UNIFI WANT_UNIFI
    cat <<EOF

============================================================================
NEW SITE '$1' PREPARED — nothing has been installed yet
============================================================================
 1. DNS: create A records pointing at ${ORACLE_VPS_HOST}:
      $2
EOF
    [ "$4" -eq 1 ] && echo "      $3"
    cat <<EOF
    (the installer also reminds you and waits.)
 2. At the NEW location, with the new server and the new switches (serial
    cable) ready, run the normal install:
      sudo ./installer.sh --config $1
    It asks only what was not copied: the new server's address and key, the
    switch install-LAN addresses, the ISP routers, admin passwords, etc.
 3. During that install:
$(if [ -n "${NS_NEW[oracle_key_path]:-}" ]; then
    printf '    - the new per-site VPS tunnel key (%s) is already generated\n      and verified on the VPS;\n' "${NS_NEW[oracle_key_path]}"
  else
    printf "    - answer 'n' when asked if you already have a VPS SSH key so a NEW\n      per-site VPS tunnel key is generated, and add its public key to\n      ~/.ssh/authorized_keys on the VPS when asked (the source site's key\n      stays separate);\n"
  fi)
    - a NEW switch SSH key, NEW server SSH key, NEW database/RADIUS/
      secret-key/Pi-hole secrets and NEW TLS certificates for the new names
      are created;
    - the site registers at bf-central as ${NS_NEW[central_site_id]} with its
      own API key and push secret.
 4. Check it with:  sudo ./installer.sh --config $1 --display-answers
    Change one answer with:  sudo ./installer.sh --config $1 --forget-answer KEY
 The source site, its server, switches, VPS proxy entries and tunnels were
 not changed.
============================================================================
EOF
}
