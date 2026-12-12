"""Run: python3 -m unittest discover -s tests -p 'test_vlan_subnet_resize.py' -v
No Flask, database, or network services required for these focused unit tests.
"""
import ast
import ipaddress
import json
import logging
import os
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import TestCase, main

ROOT = Path(__file__).resolve().parents[1]
VLANS_PY = ROOT / 'captive-portal/app/blueprints/admin/vlans.py'
VLAN_UTILS_PY = ROOT / 'captive-portal/app/core/vlan_utils.py'
PI_NET_SH = ROOT / 'scripts/pi-network-update.sh'
DNS_HIJACK_SH = ROOT / 'scripts/dns-hijack.sh'


def extract_function(filename, name, bindings):
    tree = ast.parse(filename.read_text(encoding='utf-8'))
    node = next(
        n for n in tree.body
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name == name
    )
    node.decorator_list = []
    exec(
        compile(ast.fix_missing_locations(ast.Module(body=[node], type_ignores=[])), str(filename), 'exec'),
        bindings,
    )
    return bindings[name]


_pool_bounds = extract_function(VLAN_UTILS_PY, 'pool_bounds_for_prefix', {})
_ip_from_offset = extract_function(VLAN_UTILS_PY, 'ip_from_offset', {'ipaddress': ipaddress})
_build_pools = extract_function(
    VLAN_UTILS_PY,
    'build_pools_for_vlan',
    {
        'ipaddress': ipaddress,
        '_net_word': lambda: '192.168',
        'pool_bounds_for_prefix': _pool_bounds,
        'ip_from_offset': _ip_from_offset,
    },
)

_vlans_bindings = {
    'os': os,
    'ipaddress': ipaddress,
    'logger': logging.getLogger('test_vlan_subnet_resize'),
    'get_wired_vlan_id': lambda: 250,
    'get_management_vlan_id': lambda: 99,
    'pool_bounds_for_prefix': _pool_bounds,
}
_validate_alignment = extract_function(VLANS_PY, '_validate_vlan_prefix_alignment', _vlans_bindings)
_valid_fixed_range = extract_function(VLANS_PY, '_valid_fixed_ip_range', _vlans_bindings)
_vlans_bindings['_valid_fixed_ip_range'] = _valid_fixed_range
_find_out_of_range_fixed_ips = extract_function(VLANS_PY, '_find_out_of_range_fixed_ips', _vlans_bindings)
_find_subnet_overlaps = extract_function(VLANS_PY, '_find_subnet_overlaps', _vlans_bindings)


class VlanSubnetResizeValidationTests(TestCase):
    def test_alignment_accepts_aligned_and_rejects_unaligned(self):
        self.assertIsNone(_validate_alignment(10, 24, '192.168'))
        self.assertIsNone(_validate_alignment(10, 23, '192.168'))
        self.assertIsNone(_validate_alignment(12, 22, '192.168'))
        self.assertIsNone(_validate_alignment(16, 21, '192.168'))

        err_23 = _validate_alignment(11, 23, '192.168')
        self.assertIsNotNone(err_23)
        self.assertIn('multiple of 2', err_23)

        err_22 = _validate_alignment(30, 22, '192.168')
        self.assertIsNotNone(err_22)
        self.assertIn('multiple of 4', err_22)

        err_overflow = _validate_alignment(252, 21, '192.168')
        self.assertIsNotNone(err_overflow)

    def test_overlap_detects_identical_normalized_networks_from_distinct_vlans(self):
        nets = [
            ('VLAN 10 (friars)', ipaddress.ip_network('192.168.10.0/23', strict=False)),
            ('VLAN 11 (staff)', ipaddress.ip_network('192.168.11.0/23', strict=False)),
        ]
        overlaps = _find_subnet_overlaps(nets)
        self.assertEqual(len(overlaps), 1)
        self.assertIn('VLAN 10 (friars)', overlaps[0][0])
        self.assertIn('VLAN 11 (staff)', overlaps[0][1])

    def test_overlap_allows_disjoint_and_skips_same_owner_duplicate(self):
        nets = [
            ('VLAN 16 (staff)', ipaddress.ip_network('192.168.16.0/22')),
            ('VLAN 16 (staff)', ipaddress.ip_network('192.168.16.0/22')),
            ('VLAN 20 (students)', ipaddress.ip_network('192.168.20.0/24')),
        ]
        self.assertEqual(_find_subnet_overlaps(nets), [])

    def test_downsize_rejects_fixed_ip_outside_subnet_and_in_blocked_pool(self):
        devices = [
            SimpleNamespace(
                mac_address='aa:bb:cc:dd:ee:01',
                device_name='Printer',
                fixed_ip='192.168.17.50',
                assigned_vlan=16,
                current_vlan=16,
            ),
            SimpleNamespace(
                mac_address='aa:bb:cc:dd:ee:02',
                device_name='Scanner',
                fixed_ip='192.168.16.220',
                assigned_vlan=16,
                current_vlan=16,
            ),
            SimpleNamespace(
                mac_address='aa:bb:cc:dd:ee:03',
                device_name='GoodHost',
                fixed_ip='192.168.16.50',
                assigned_vlan=16,
                current_vlan=16,
            ),
        ]
        errs = _find_out_of_range_fixed_ips(
            devices,
            vlan_map={'staff': 16},
            old_prefix_by_status={'staff': 23},
            new_prefix_by_status={'staff': 24},
            network_word='192.168',
            wired_vlan=250,
            mgmt_vlan=99,
        )
        self.assertEqual(len(errs), 1)
        msg = errs[0]
        self.assertIn('192.168.17.50', msg)
        self.assertIn('outside new subnet', msg)
        self.assertIn('192.168.16.220', msg)
        self.assertIn('inside new blocked pool', msg)
        self.assertNotIn('192.168.16.50', msg)
        self.assertIn('192.168.16.1 - 192.168.16.215', msg)

    def test_downsize_allows_valid_fixed_ips(self):
        devices = [
            SimpleNamespace(
                mac_address='aa:bb:cc:dd:ee:03',
                device_name='GoodHost',
                fixed_ip='192.168.16.50',
                assigned_vlan=16,
                current_vlan=16,
            ),
        ]
        errs = _find_out_of_range_fixed_ips(
            devices,
            vlan_map={'staff': 16},
            old_prefix_by_status={'staff': 23},
            new_prefix_by_status={'staff': 24},
            network_word='192.168',
            wired_vlan=250,
            mgmt_vlan=99,
        )
        self.assertEqual(errs, [])


class KeaConfigUpdateTests(TestCase):
    def test_update_kea_config_preserves_not_blocked_and_special_vlans(self):
        with TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / 'dhcp4.json'
            cfg_path.write_text(json.dumps({
                'Dhcp4': {
                    'subnet4': [
                        {'id': 16, 'subnet': '192.168.16.0/24', 'pools': []},
                        {'id': 250, 'subnet': '192.168.250.0/24', 'pools': []},
                        {'id': 99, 'subnet': '192.168.99.0/24', 'pools': []},
                    ]
                }
            }), encoding='utf-8')

            env_prev = os.environ.get('KEA_CONFIG_PATH')
            os.environ['KEA_CONFIG_PATH'] = str(cfg_path)
            try:
                update_kea_config = extract_function(
                    VLAN_UTILS_PY,
                    'update_kea_config',
                    {
                        'os': os,
                        'json': json,
                        'ipaddress': ipaddress,
                        '_net_word': lambda: '192.168',
                        'get_wired_vlan_id': lambda: 250,
                        'get_management_vlan_id': lambda: 99,
                        'build_pools_for_vlan': _build_pools,
                        'ip_from_offset': _ip_from_offset,
                    },
                )
                update_kea_config({16: 23, 250: 23, 99: 24})
            finally:
                if env_prev is None:
                    os.environ.pop('KEA_CONFIG_PATH', None)
                else:
                    os.environ['KEA_CONFIG_PATH'] = env_prev

            updated = json.loads(cfg_path.read_text(encoding='utf-8'))
            by_id = {s['id']: s for s in updated['Dhcp4']['subnet4']}

            self.assertEqual(by_id[16]['subnet'], '192.168.16.0/23')
            classes = [p.get('client-classes') for p in by_id[16]['pools']]
            self.assertEqual(classes, [['BLOCKED'], ['NOT_BLOCKED']])

            self.assertEqual(by_id[250]['subnet'], '192.168.250.0/23')
            self.assertEqual(len(by_id[250]['pools']), 1)
            self.assertNotIn('client-classes', by_id[250]['pools'][0])

            prefix_map = (Path(tmp) / 'vlan-prefix-map.txt').read_text(encoding='utf-8').strip()
            self.assertEqual(prefix_map, '16:23,99:24,250:23')


class ShellScriptRegressionTests(TestCase):
    def test_pi_network_update_has_no_stray_brace_and_valid_syntax(self):
        text = PI_NET_SH.read_text(encoding='utf-8')
        self.assertNotIn('${VLAN_ID}}', text)
        res = subprocess.run(['sh', '-n', str(PI_NET_SH)], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stderr)

    def test_dns_hijack_refresh_keeps_iprange_and_valid_syntax(self):
        text = DNS_HIJACK_SH.read_text(encoding='utf-8')
        self.assertNotIn('s/ -m / /g', text)
        self.assertIn('-m iprange --src-range', text)
        res = subprocess.run(['sh', '-n', str(DNS_HIJACK_SH)], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stderr)


class LeaseCleanupOnShrinkTests(TestCase):
    def test_cleanup_purges_out_of_subnet_and_pool_flipped_leases(self):
        kea_deleted = []
        unhijacked = []
        acl_deleted = []
        db_deleted = []
        cleared_device_ips = []
        committed = {'n': 0}

        class FakeKea:
            def get_leases_for_subnet(self, vid):
                return [
                    {'ip-address': '192.168.16.50'},   # still valid registered
                    {'ip-address': '192.168.16.220'},  # was registered in /23, now in /24 blocked pool
                    {'ip-address': '192.168.17.10'},   # outside /24
                ]

            def delete_lease(self, ip):
                kea_deleted.append(ip)
                return True

        leases = [
            SimpleNamespace(ip_address='192.168.16.50', vlan_id=16, from_blocked_pool=False, dns_hijacked=False),
            SimpleNamespace(ip_address='192.168.16.220', vlan_id=16, from_blocked_pool=False, dns_hijacked=True),
            SimpleNamespace(ip_address='192.168.17.10', vlan_id=16, from_blocked_pool=False, dns_hijacked=False),
        ]

        class FakeQuery:
            def __init__(self, rows):
                self._rows = rows
            def filter(self, *a, **kw):
                return self
            def all(self):
                return list(self._rows)

        class FakeDeviceQuery:
            def __init__(self):
                self._ip = None
            def filter(self, expr):
                self._ip = expr
                return self
            def update(self, vals, **kw):
                cleared_device_ips.append((self._ip, vals))

        class FakeCol:
            def __eq__(self, other):
                return other

        class FakeSession:
            def delete(self, obj):
                db_deleted.append(obj.ip_address)
            def execute(self, stmt, params):
                acl_deleted.append(params['ip'])
            def commit(self):
                committed['n'] += 1
            def rollback(self):
                pass

        import sys
        fake_kea_mod = SimpleNamespace(get_kea_client=lambda **kw: FakeKea())
        prev_kea_mod = sys.modules.get('kea_integration')
        sys.modules['kea_integration'] = fake_kea_mod
        try:
            cleanup = extract_function(
                VLANS_PY,
                '_cleanup_invalid_leases_for_prefix_changes',
                {
                    'os': os,
                    'ipaddress': ipaddress,
                    'logger': logging.getLogger('test_lease_cleanup'),
                    'get_wired_vlan_id': lambda: 250,
                    'get_management_vlan_id': lambda: 99,
                    'pool_bounds_for_prefix': _pool_bounds,
                    'IPLease': SimpleNamespace(vlan_id=FakeCol(), query=FakeQuery(leases)),
                    'Device': SimpleNamespace(ip_address=FakeCol(), query=FakeDeviceQuery()),
                    'manage_dns_hijack': lambda action, ip: unhijacked.append((action, ip)),
                    'db': SimpleNamespace(session=FakeSession()),
                    'text': lambda s: s,
                },
            )
            summary = cleanup([(16, 23, 24)])
        finally:
            if prev_kea_mod is None:
                sys.modules.pop('kea_integration', None)
            else:
                sys.modules['kea_integration'] = prev_kea_mod

        self.assertEqual(sorted(kea_deleted), ['192.168.16.220', '192.168.17.10'])
        self.assertEqual(sorted(db_deleted), ['192.168.16.220', '192.168.17.10'])
        self.assertEqual(unhijacked, [('unhijack', '192.168.16.220')])
        self.assertEqual(sorted(acl_deleted), ['192.168.16.220', '192.168.17.10'])
        self.assertEqual(sorted(ip for ip, _ in cleared_device_ips), ['192.168.16.220', '192.168.17.10'])
        self.assertEqual(summary, {'kea_deleted': 2, 'db_deleted': 2})
        self.assertEqual(committed['n'], 1)


if __name__ == '__main__':
    main()
