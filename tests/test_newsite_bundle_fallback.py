"""Unit tests for installer/lib/newsite.sh bundle fallback reconstruction.

Runs bash against installer/lib/newsite.sh with a synthetic decrypted site
backup directory (no installer-store/state/*.gpg) and verifies:
  - domain, VLANs, SSIDs, switch names/port counts, UniFi, SSH tunnel, and
    org-wide settings are reconstructed accurately;
  - site-specific keys and secrets are never extracted;
  - cam -> oxf / cambridge -> oxford rewriting produces expected new-site values.
"""

import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
NEWSITE_SH = REPO_ROOT / "installer" / "lib" / "newsite.sh"
INSTALLER_SH = REPO_ROOT / "installer" / "installer.sh"


def _make_synthetic_bundle(root: Path) -> None:
    (root / "repo").mkdir(parents=True)
    (root / "switches").mkdir()
    (root / "db").mkdir()
    (root / "root").mkdir()
    (root / "home" / "unifi").mkdir(parents=True)
    (root / "host" / "etc" / "systemd" / "system").mkdir(parents=True)

    (root / "repo" / ".env").write_text(
        "\n".join(
            [
                "DB_PASSWORD=supersecret_db_pw",
                "SECRET_KEY=supersecret_flask_key",
                "RADIUS_SECRET=supersecret_radius",
                "PIHOLE_WEBPASSWORD=supersecret_pihole",
                "NPM_ADMIN_PASSWORD=supersecret_npm",
                "CENTRAL_API_KEY=supersecret_central_api",
                "CENTRAL_PUSH_SECRET=supersecret_central_push",
                "PORTAL_URL=https://cam.english.op.org",
                "PORTAL_POLL_URL=https://cam.english.op.org",
                "NETWORK_WORD=10.8",
                "MANAGEMENT_VLAN=99",
                "WIRED_VLAN=250",
                "VALID_VLANS=10,20,30",
                "VLAN_DEFAULTS=10:friars,20:staff,30:guests,99:management,250:wired_unregistered",
                "PORTAL_IP_BYTE=4",
                "HIJACK_DNS_IP_BYTE=5",
                "ADMIN_EMAIL=cambridge.network@english.op.org",
                "DOMAIN_AUTH_PROVIDERS=english.op.org:tid:cid",
                "ORACLE_VPS_HOST=vps.example.com",
                "ORACLE_VPS_USER=ubuntu",
                "ORACLE_VPS_HTTPS_PORT=9444",
                "INSTITUTION_URL=https://english.op.org",
                'INSTITUTION_BUTTON_TEXT="Visit English Province"',
                "EMAIL_VERIFICATION_REQUIRED=false",
                "VERIFICATION_TIMEOUT_MINUTES=15",
                "WIFI_CONFIRM_TIMEOUT_SEC=1200",
                "GRAPH_TENANT_ID=tenant-123",
                "GRAPH_CLIENT_ID=client-456",
                "GRAPH_CLIENT_SECRET=graph-secret",
                "GRAPH_FROM_EMAIL=cambridge.network@english.op.org",
                "NPM_ADMIN_EMAIL=cambridge.network@english.op.org",
                "TIMEZONE=Europe/London",
                "KEA_VALID_LIFETIME=86400",
                "TEST_ENV=false",
                "ENABLE_DB_BACKUPS=y",
                "BACKUP_RETENTION_DAYS=30",
                "BACKUP_PUBLIC_KEY=PUBKEY_B64",
                "NAT_RETENTION_DAYS=90",
                "DNS_RETENTION_DAYS=90",
                "DOCKER_LOG_MAX_SIZE=10m",
                "DOCKER_LOG_MAX_FILE=3",
                "SWITCH_REPLUG_ENABLED=true",
                "SWITCH_REPLUG_DELAY_SEC=3",
                "SWITCH_POE=yes,no",
                "SWITCH_USER=puttyuser",
                'SWITCH_HOSTS="10.8.99.2 10.8.99.3"',
                "SWITCH_GE_MAX=48",
                "GIT_REPO_DIR=/home/admin/bf-network",
                "CENTRAL_API_URL=https://bf-central.english.op.org",
                "CENTRAL_SITE_ID=bf-cam-network",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    (root / "manifest.json").write_text(
        json.dumps(
            {
                "format": 1,
                "kind": "site",
                "site_id": "bf-cam-network",
                "portal_url": "https://cam.english.op.org",
                "central_api_url": "https://bf-central.english.op.org",
                "switch_hosts": "10.8.99.2 10.8.99.3",
                "host": {"repo_dir": "/home/admin/bf-network", "home": "/home/admin"},
                "tunnel_vps": {
                    "host": "vps.example.com",
                    "user": "ubuntu",
                    "https_port": "9444",
                    "admin_ssh_tunnel_port": "22024",
                },
            }
        ),
        encoding="utf-8",
    )

    (root / "root" / ".bunny_api_key").write_text("bunny-key-xyz\n", encoding="utf-8")

    (root / "home" / "unifi" / ".env").write_text(
        "ORACLE_VPS_UNIFI_HTTPS_PORT=9447\n", encoding="utf-8"
    )
    (root / "host" / "etc" / "systemd" / "system" / "pi-ssh-via-vps.service").write_text(
        "ExecStart=/usr/bin/ssh -R 127.0.0.1:22024:localhost:22 ubuntu@vps.example.com\n",
        encoding="utf-8",
    )

    # Deliberately name the files in reverse order of SWITCH_HOSTS to verify IP-based ordering
    (root / "switches" / "5130-startup-Cam-02.cfg").write_text(
        "\n".join(
            [
                " sysname Cam-02",
                "#",
                "interface Vlan-interface99",
                " ip address 10.8.99.3 255.255.255.0",
                "#",
                "interface GigabitEthernet1/0/1",
                "#",
                "interface GigabitEthernet1/0/24",
                "#",
                "interface Ten-GigabitEthernet1/0/28",
                " description Inter-switch link",
                "#",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    (root / "switches" / "5130-startup-Cam-01.cfg").write_text(
        "\n".join(
            [
                " sysname Cam-01",
                "#",
                "interface Vlan-interface99",
                " ip address 10.8.99.2 255.255.255.0",
                "#",
                "interface GigabitEthernet1/0/1",
                " description UPLINK-TO-BT",
                "#",
                "interface GigabitEthernet1/0/48",
                " description TRUNK-TO-PI-Kea",
                "#",
                "interface Ten-GigabitEthernet1/0/52",
                " description Inter-switch link",
                "#",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    (root / "db" / "captive_portal.sql").write_text(
        "\n".join(
            [
                "COPY public.vlan_mappings (id, status, vlan_id, display_name, ssid) FROM stdin;",
                "1\tfriars\t10\tFriars\tCam-Friars",
                "2\tstaff\t20\tStaff\tCam-Staff",
                "3\tguests\t30\tGuests\t\\N",
                "\\.",
            ]
        )
        + "\n",
        encoding="utf-8",
    )


class NewsiteBundleFallbackTests(unittest.TestCase):
    def test_shell_syntax_valid(self):
        for script in (INSTALLER_SH, NEWSITE_SH):
            res = subprocess.run(["bash", "-n", str(script)], capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, msg=res.stderr)

    def test_reconstructs_answers_without_secrets_and_rewrites_names(self):
        with tempfile.TemporaryDirectory() as tmp:
            bundle = Path(tmp)
            _make_synthetic_bundle(bundle)

            bash_code = f"""
set -euo pipefail
source "{NEWSITE_SH}"
RECOVERY_DIR="{bundle}"
declare -A SRC=()
newsite_read_bundle_fallback SRC
python3 - <<'PY' "$(for k in "${{!SRC[@]}}"; do printf '%s\\0%s\\0' "$k" "${{SRC[$k]}}"; done | base64 -w0)"
import base64, json, sys
raw = base64.b64decode(sys.argv[1]).decode("utf-8").split("\\0")
d = {{raw[i]: raw[i+1] for i in range(0, len(raw) - 1, 2)}}
print(json.dumps(d, sort_keys=True))
PY
"""
            res = subprocess.run(["bash", "-c", bash_code], capture_output=True, text=True, check=True)
            src = json.loads(res.stdout)

            # Core extracted fields
            self.assertEqual(src["MAIN_DOMAIN"], "cam.english.op.org")
            self.assertEqual(src["local_base"], "10.8")
            self.assertEqual(src["MANAGEMENT_VLAN"], "99")
            self.assertEqual(src["WIRED_VLAN"], "250")
            self.assertEqual(src["vlan_input"], "10 20 30")
            self.assertEqual(src["vlan_10_name"], "Friars")
            self.assertEqual(src["vlan_10_ssid"], "Cam-Friars")
            self.assertEqual(src["vlan_20_ssid"], "Cam-Staff")
            self.assertNotIn("vlan_30_ssid", src)  # \N must not become literal "\N"
            self.assertEqual(src["NUM_SWITCHES"], "2")
            # Ordered by SWITCH_HOSTS (10.8.99.2 -> Cam-01, 10.8.99.3 -> Cam-02)
            self.assertEqual(src["switch_0_name"], "Cam-01")
            self.assertEqual(src["switch_0_max_1g_port"], "48")
            self.assertEqual(src["switch_0_number_of_ports"], "52")
            self.assertEqual(src["switch_0_kea_port"], "48")
            self.assertEqual(src["switch_0_uplink_0"], "1")
            self.assertEqual(src["switch_0_uplink_1"], "")
            self.assertEqual(src["switch_0_interswitch_0"], "52")
            self.assertEqual(src["switch_0_interswitch_1"], "")
            self.assertEqual(src["switch_1_name"], "Cam-02")
            self.assertEqual(src["switch_1_max_1g_port"], "24")
            self.assertEqual(src["switch_1_number_of_ports"], "28")
            self.assertEqual(src["switch_1_kea_port"], "")
            self.assertEqual(src["switch_1_interswitch_0"], "28")
            self.assertEqual(src["switch_1_interswitch_1"], "")
            self.assertEqual(src["install_unifi_controller"], "y")
            self.assertEqual(src["oracle_vps_unifi_https_port"], "9447")
            self.assertEqual(src["install_ssh_tunnel"], "y")
            self.assertEqual(src["oracle_vps_ssh_tunnel_port"], "22024")
            self.assertEqual(src["BUNNY_API_KEY"], "bunny-key-xyz")
            self.assertEqual(src["central_site_id"], "bf-cam-network")
            self.assertEqual(src["central_ssh_host"], "bf-central.english.op.org")
            self.assertEqual(src["PI_USER"], "admin")

            # Site-specific secrets must NEVER be extracted
            for forbidden in (
                "DB_PASSWORD",
                "SECRET_KEY",
                "RADIUS_SECRET",
                "PIHOLE_WEBPASSWORD",
                "NPM_ADMIN_PASSWORD",
                "CENTRAL_API_KEY",
                "CENTRAL_PUSH_SECRET",
                "central_api_key",
                "central_push_secret",
            ):
                self.assertNotIn(forbidden, src)

            # Verify cam -> oxf and cambridge -> oxford rewriting
            rewrite_bash = f"""
set -euo pipefail
source "{NEWSITE_SH}"
printf '%s\\0%s\\0%s\\0%s\\0%s\\0%s\\0%s\\0%s\\0' \
    switch_0_name "Cam-01" \
    vlan_10_ssid "Cam-Friars" \
    ADMIN_EMAIL "cambridge.network@english.op.org" \
    central_site_id "bf-cam-network" \
| newsite_rewrite_stream "cam.english.op.org" "oxf.english.op.org" "cam" "oxf" "cambridge" "oxford" \
| base64 -w0
"""
            res2 = subprocess.run(["bash", "-c", rewrite_bash], capture_output=True, text=True, check=True)
            raw2 = subprocess.run(
                ["python3", "-c", "import base64,json,sys; r=base64.b64decode(sys.argv[1]).decode().split('\\0'); print(json.dumps({r[i]:r[i+1] for i in range(0,len(r)-1,2)}))", res2.stdout],
                capture_output=True,
                text=True,
                check=True,
            )
            rewritten = json.loads(raw2.stdout)
            self.assertEqual(rewritten["switch_0_name"], "Oxf-01")
            self.assertEqual(rewritten["vlan_10_ssid"], "Oxf-Friars")
            self.assertEqual(rewritten["ADMIN_EMAIL"], "oxford.network@english.op.org")
            self.assertEqual(rewritten["central_site_id"], "bf-oxf-network")

    def test_switch_selection_parsing_and_reindexing(self):
        bash_code = f"""
set -euo pipefail
source "{NEWSITE_SH}"

# Parse tests
out_all="$(newsite_parse_switch_selection "" 4 | tr '\\n' ' ')"
[ "$out_all" = "0 1 2 3 " ]
out_sub="$(newsite_parse_switch_selection "1, 3 1" 4 | tr '\\n' ' ')"
[ "$out_sub" = "0 2 " ]
out_none="$(newsite_parse_switch_selection "0" 4)"
[ "$out_none" = "NONE" ]
! newsite_parse_switch_selection "5" 4 >/dev/null
! newsite_parse_switch_selection "abc" 4 >/dev/null

# Re-index subset (pick switches 1 and 3 -> 0-based indices 0 and 2)
NS_NEW=(
    [NUM_SWITCHES]="4"
    [switch_0_name]="Oxf-01"
    [switch_0_number_of_ports]="52"
    [switch_0_max_1g_port]="48"
    [switch_1_name]="Oxf-02"
    [switch_1_number_of_ports]="28"
    [switch_1_max_1g_port]="24"
    [switch_2_name]="Oxf-03"
    [switch_2_number_of_ports]="28"
    [switch_2_max_1g_port]="24"
    [switch_3_name]="Oxf-04"
    [switch_3_number_of_ports]="52"
    [switch_3_max_1g_port]="48"
    [switch_poe]="yes,no,yes,no"
)
NS_RESET=()
newsite_apply_switch_selection 0 2

[ "${{NS_NEW[NUM_SWITCHES]}}" = "2" ]
[ "${{NS_NEW[switch_0_name]}}" = "Oxf-01" ]
[ "${{NS_NEW[switch_0_number_of_ports]}}" = "52" ]
[ "${{NS_NEW[switch_1_name]}}" = "Oxf-03" ]
[ "${{NS_NEW[switch_1_number_of_ports]}}" = "28" ]
[ "${{NS_NEW[switch_poe]}}" = "yes,yes" ]
[[ ! -v "NS_NEW[switch_2_name]" ]]
[[ ! -v "NS_NEW[switch_3_name]" ]]
[[ -v "NS_RESET[switch_1_name]" ]]
[[ -v "NS_RESET[switch_3_name]" ]]

# Drop all switches (enter from scratch)
newsite_apply_switch_selection
[[ ! -v "NS_NEW[NUM_SWITCHES]" ]]
[[ ! -v "NS_NEW[switch_0_name]" ]]
[[ ! -v "NS_NEW[switch_poe]" ]]
[[ -v "NS_RESET[NUM_SWITCHES]" ]]
echo "OK"
"""
        res = subprocess.run(["bash", "-c", bash_code], capture_output=True, text=True, check=True)
        self.assertEqual(res.stdout.strip(), "OK")


if __name__ == "__main__":
    unittest.main()
