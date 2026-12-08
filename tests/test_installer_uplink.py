"""Focused tests for the installer's target-host uplink detection."""
import os
import subprocess
import tempfile
from pathlib import Path
from unittest import TestCase


INSTALLER = Path(__file__).resolve().parents[1] / 'installer/installer.sh'


class UplinkDetectionTests(TestCase):
    def detect(self, links, physical, ssh_iface=''):
        source = INSTALLER.read_text()
        function = source.split('detect_vlan_parent_iface() {', 1)[1].split(
            '\n_detected=', 1)[0].rsplit('\n_ssh_iface=', 1)[0]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in physical:
                (root / 'sys' / name / 'device').mkdir(parents=True)
            ip = root / 'ip'
            ip.write_text('#!/bin/sh\nprintf "%s\\n" "$LINKS"\n')
            ip.chmod(0o755)
            function = function.replace('/sys/class/net/', str(root / 'sys') + '/')
            script = (
                "shell_quote() { printf '%q' \"$1\"; }\n"
                "pi_ssh() { bash -c \"$1\"; }\n"
                "detect_vlan_parent_iface() {" + function + "\n"
                'detect_vlan_parent_iface "$SSH_IFACE"\n'
            )
            result = subprocess.run(
                ['bash', '-c', script], check=True, capture_output=True, text=True,
                env={**os.environ, 'PATH': f'{tmp}:{os.environ["PATH"]}',
                     'LINKS': '\n'.join(links), 'SSH_IFACE': ssh_iface},
            )
            return result.stdout.splitlines()

    def test_selects_connected_physical_nic_not_first_up(self):
        links = [
            '2: enp2s0: <NO-CARRIER,BROADCAST,UP> mtu 1500',
            '3: enp3s0: <BROADCAST,UP,LOWER_UP> mtu 1500',
            '4: enp3s0.99@enp3s0: <BROADCAST,UP,LOWER_UP> mtu 1500',
            '5: veth123@if2: <BROADCAST,UP,LOWER_UP> mtu 1500',
            '6: wlp4s0: <BROADCAST,UP,LOWER_UP> mtu 1500',
        ]
        self.assertEqual(self.detect(links, ['enp2s0', 'enp3s0', 'wlp4s0']), ['enp3s0'])

    def test_multiple_candidates_are_not_hidden_and_ssh_is_excluded(self):
        links = [
            f'{i}: {name}: <BROADCAST,UP,LOWER_UP> mtu 1500'
            for i, name in enumerate(['enp1s0', 'enp2s0', 'enp3s0', 'eth9'], 1)
        ]
        self.assertEqual(
            self.detect(links, ['enp1s0', 'enp2s0', 'enp3s0'], 'enp1s0'),
            ['enp2s0', 'enp3s0'],
        )

    def test_no_carrier_has_no_suggested_interface(self):
        self.assertEqual(self.detect(['2: enp2s0: <NO-CARRIER,UP> mtu 1500'], ['enp2s0']), [])
