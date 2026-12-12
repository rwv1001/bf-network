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
SWEEPERS_PY = ROOT / 'captive-portal/app/core/sweepers.py'
EMAIL_PY = ROOT / 'captive-portal/app/email_service.py'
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


class VlanCapacityMonitorTests(TestCase):
    def setUp(self):
        self.evaluate = extract_function(SWEEPERS_PY, '_evaluate_vlan_capacity', {})

    def _obs(self, vlan_id=16, prefix=23, active=0, avail=430, next_avail=215,
             next_range='192.168.16.1 - 192.168.16.215', conflicting=None):
        return {
            'vlan_id': vlan_id,
            'status': 'staff',
            'display_name': 'Staff',
            'prefix': prefix,
            'active_leases': active,
            'available_leases': avail,
            'next_smaller_available': next_avail,
            'next_smaller_valid_range': next_range,
            'conflicting_fixed_ips': conflicting or [],
        }

    def test_high_utilization_alerts_and_respects_cooldown(self):
        t0 = 1_700_000_000.0
        obs = [self._obs(prefix=24, active=200, avail=215, next_avail=0)]  # 93.0%
        high, low, state = self.evaluate(obs, {}, t0, high_pct=90.0, high_cooldown_sec=3600.0)
        self.assertEqual(len(high), 1)
        self.assertEqual(high[0]['suggested_prefix'], 23)
        self.assertEqual(low, [])

        # Within cooldown -> no duplicate alert
        high2, _, state = self.evaluate(obs, state, t0 + 1800.0, high_pct=90.0, high_cooldown_sec=3600.0)
        self.assertEqual(high2, [])

        # After cooldown -> alerts again
        high3, _, _ = self.evaluate(obs, state, t0 + 3601.0, high_pct=90.0, high_cooldown_sec=3600.0)
        self.assertEqual(len(high3), 1)

    def test_high_utilization_does_not_alert_at_max_subnet_size(self):
        t0 = 1_700_000_000.0
        obs = [self._obs(prefix=21, active=1700, avail=1720, next_avail=860)]  # 98.8% but already /21
        high, _, _ = self.evaluate(obs, {}, t0, high_pct=90.0, min_prefix=21)
        self.assertEqual(high, [])

    def test_low_utilization_over_month_triggers_reduce_email_and_rolls_window(self):
        day = 86400.0
        t0 = 1_700_000_000.0
        obs_low = [self._obs(prefix=23, active=100, avail=430, next_avail=215,
                             conflicting=['192.168.17.50 (aa:bb:cc:dd:ee:01, Printer)'])]

        _, low1, state = self.evaluate(obs_low, {}, t0, low_pct=80.0, low_window_sec=30 * day)
        self.assertEqual(low1, [])

        # Day 15: peak rises to 150 (69.8% of /24's 215 <= 80%)
        _, low2, state = self.evaluate(
            [self._obs(prefix=23, active=150, avail=430, next_avail=215)],
            state, t0 + 15 * day, low_pct=80.0, low_window_sec=30 * day,
        )
        self.assertEqual(low2, [])

        # Day 30: drops to 80, peak over window was 150 (<= 80% of 215) -> alert!
        _, low3, state = self.evaluate(
            [self._obs(prefix=23, active=80, avail=430, next_avail=215,
                       conflicting=['192.168.17.50 (aa:bb:cc:dd:ee:01, Printer)'])],
            state, t0 + 30 * day, low_pct=80.0, low_window_sec=30 * day,
        )
        self.assertEqual(len(low3), 1)
        self.assertEqual(low3[0]['suggested_prefix'], 24)
        self.assertEqual(low3[0]['peak_leases'], 150)
        self.assertEqual(low3[0]['conflicting_fixed_ips'], ['192.168.17.50 (aa:bb:cc:dd:ee:01, Printer)'])
        # Window rolled forward
        self.assertEqual(state['16']['window_start'], t0 + 30 * day)
        self.assertEqual(state['16']['peak_leases'], 80)

    def test_mid_month_spike_blocks_reduce_recommendation(self):
        day = 86400.0
        t0 = 1_700_000_000.0
        _, _, state = self.evaluate([self._obs(prefix=23, active=50, avail=430, next_avail=215)], {}, t0)
        # Spike to 190 (> 80% of 215 = 172)
        _, _, state = self.evaluate([self._obs(prefix=23, active=190, avail=430, next_avail=215)], state, t0 + 10 * day)
        # Back down to 40 on day 30 -> must NOT recommend shrinking
        _, low, _ = self.evaluate([self._obs(prefix=23, active=40, avail=430, next_avail=215)], state, t0 + 30 * day)
        self.assertEqual(low, [])

    def test_smallest_subnet_never_triggers_reduce_recommendation(self):
        day = 86400.0
        t0 = 1_700_000_000.0
        obs = [self._obs(prefix=24, active=5, avail=215, next_avail=0)]
        _, _, state = self.evaluate(obs, {}, t0, max_prefix=24)
        _, low, _ = self.evaluate(obs, state, t0 + 31 * day, max_prefix=24)
        self.assertEqual(low, [])

    def test_email_notifications_include_fixed_ip_warning_and_valid_range(self):
        sent = []
        bindings = {
            'os': os,
            'logger': logging.getLogger('test_email'),
            'ADMIN_EMAIL': '',
            '_get_vlan_admin_recipients': lambda: [{'email': 'vlan-admin@example.com', 'username': 'Alice'}],
            'send_email': lambda to, subj, html, txt: sent.append((to, subj, html, txt)) or True,
        }
        notify_inc = extract_function(EMAIL_PY, 'notify_vlan_admins_subnet_increase', bindings)
        notify_dec = extract_function(EMAIL_PY, 'notify_vlan_admins_subnet_decrease', bindings)

        n1 = notify_inc({
            'vlan_id': 20, 'status': 'students', 'display_name': 'Students',
            'prefix': 24, 'suggested_prefix': 23,
            'active_leases': 200, 'available_leases': 215,
            'utilization_pct': 93.0, 'threshold_pct': 90.0,
        })
        n2 = notify_dec({
            'vlan_id': 16, 'status': 'staff', 'display_name': 'Staff',
            'prefix': 23, 'suggested_prefix': 24,
            'peak_leases': 110, 'available_leases': 430, 'next_smaller_available': 215,
            'current_peak_pct': 25.6, 'smaller_peak_pct': 51.2,
            'window_days': 30, 'threshold_pct': 80.0,
            'next_smaller_valid_range': '192.168.16.1 - 192.168.16.215',
            'conflicting_fixed_ips': ['192.168.17.50 (aa:bb:cc:dd:ee:01, Printer)'],
        })

        self.assertEqual((n1, n2), (1, 1))
        self.assertEqual(sent[0][0], 'vlan-admin@example.com')
        self.assertIn('Increase Subnet Size', sent[0][1])
        self.assertIn('/23', sent[0][3])

        self.assertEqual(sent[1][0], 'vlan-admin@example.com')
        self.assertIn('Safe to Reduce', sent[1][1])
        self.assertIn('192.168.16.1 - 192.168.16.215', sent[1][3])
        self.assertIn('192.168.17.50', sent[1][3])
        self.assertIn('fixed/reserved IPs', sent[1][3])


if __name__ == '__main__':
    main()
