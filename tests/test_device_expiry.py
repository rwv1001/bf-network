"""Run: python3 -m unittest discover -s tests -p 'test_device_expiry.py' -v
No Flask, database, or network services required for these focused unit tests.
"""
import ast
import sys
from datetime import date
from pathlib import Path
from types import SimpleNamespace
from unittest import TestCase, main

ROOT = Path(__file__).resolve().parents[1]
DEVICE_UTILS_PY = ROOT / 'captive-portal/app/core/device_utils.py'
SWEEPERS_PY = ROOT / 'captive-portal/app/core/sweepers.py'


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


_find_expired = extract_function(SWEEPERS_PY, '_find_expired_devices', {})


class DeviceExpiryScopeTests(TestCase):
    def _make_apply(self, uve_rows):
        deleted = []

        class FakeUserVlanExpiry:
            def __init__(self, user_id, vlan_id, expiry_date):
                self.user_id = user_id
                self.vlan_id = vlan_id
                self.expiry_date = expiry_date

            class _Query:
                @staticmethod
                def filter_by(user_id, vlan_id):
                    found = next(
                        (r for r in uve_rows if r.user_id == user_id and r.vlan_id == vlan_id),
                        None,
                    )
                    return SimpleNamespace(first=lambda: found)

            query = _Query()

        class FakeSession:
            def add(self, obj):
                uve_rows.append(obj)
            def delete(self, obj):
                deleted.append(obj)
                uve_rows.remove(obj)

        fake_models = SimpleNamespace(UserVlanExpiry=FakeUserVlanExpiry)
        apply_fn = extract_function(
            DEVICE_UTILS_PY,
            'apply_approval_expiry',
            {'db': SimpleNamespace(session=FakeSession())},
        )
        return apply_fn, fake_models, deleted

    def test_apply_expiry_scopes(self):
        uve_rows = []
        apply_fn, fake_models, deleted = self._make_apply(uve_rows)
        saved_models = sys.modules.get('models')
        sys.modules['models'] = fake_models
        try:
            user = SimpleNamespace(id=1, expiry_date=None)
            device = SimpleNamespace(mac_address='aa:bb:cc:dd:ee:01', expiry_date=date(2026, 12, 1))

            # 1. Default 'user' scope updates user.expiry_date and clears device.expiry_date
            scope = apply_fn(user, device, 40, date(2026, 12, 20), 'user')
            self.assertEqual(scope, 'user')
            self.assertEqual(user.expiry_date, date(2026, 12, 20))
            self.assertIsNone(device.expiry_date)

            # 2. 'device' scope sets only device.expiry_date without touching user.expiry_date
            scope = apply_fn(user, device, 40, date(2026, 12, 15), 'device')
            self.assertEqual(scope, 'device')
            self.assertEqual(device.expiry_date, date(2026, 12, 15))
            self.assertEqual(user.expiry_date, date(2026, 12, 20))

            # 3. 'user_vlan' scope upserts UserVlanExpiry and clears device.expiry_date
            scope = apply_fn(user, device, 40, date(2026, 12, 18), 'user_vlan')
            self.assertEqual(scope, 'user_vlan')
            self.assertIsNone(device.expiry_date)
            self.assertEqual(len(uve_rows), 1)
            self.assertEqual((uve_rows[0].user_id, uve_rows[0].vlan_id, uve_rows[0].expiry_date),
                             (1, 40, date(2026, 12, 18)))

            # Updating existing user_vlan row modifies it in place
            apply_fn(user, device, 40, date(2026, 12, 25), 'user_vlan')
            self.assertEqual(len(uve_rows), 1)
            self.assertEqual(uve_rows[0].expiry_date, date(2026, 12, 25))

            # Clearing expiry_date with 'user_vlan' removes the row
            apply_fn(user, device, 40, None, 'user_vlan')
            self.assertEqual(uve_rows, [])
            self.assertEqual(len(deleted), 1)
        finally:
            if saved_models is None:
                sys.modules.pop('models', None)
            else:
                sys.modules['models'] = saved_models

    def test_find_expired_devices_enforces_all_three_scopes_inclusively(self):
        today = date(2026, 12, 12)
        users = {
            1: SimpleNamespace(id=1, expiry_date=date(2026, 12, 11)),  # expired yesterday
            2: SimpleNamespace(id=2, expiry_date=date(2026, 12, 12)),  # valid today (inclusive)
            3: SimpleNamespace(id=3, expiry_date=None),                # no user expiry
        }
        devices = [
            # Expired via user.expiry_date
            SimpleNamespace(mac_address='aa:01', stale=False, registration_status='registered',
                            ownership_validated=True, assigned_vlan=40, current_vlan=40, expiry_date=None),
            # Valid today (expiry_date == today is inclusive)
            SimpleNamespace(mac_address='aa:02', stale=False, registration_status='registered',
                            ownership_validated=True, assigned_vlan=40, current_vlan=40, expiry_date=None),
            # Expired via per-device expiry_date
            SimpleNamespace(mac_address='aa:03', stale=False, registration_status='registered',
                            ownership_validated=True, assigned_vlan=20, current_vlan=20,
                            expiry_date=date(2026, 12, 10)),
            # Expired via user+VLAN 40 expiry
            SimpleNamespace(mac_address='aa:04', stale=False, registration_status='registered',
                            ownership_validated=True, assigned_vlan=40, current_vlan=40, expiry_date=None),
            # Same user 3 on VLAN 20 (NOT expired)
            SimpleNamespace(mac_address='aa:05', stale=False, registration_status='registered',
                            ownership_validated=True, assigned_vlan=20, current_vlan=20, expiry_date=None),
            # Already unregistered -> skipped
            SimpleNamespace(mac_address='aa:06', stale=False, registration_status='unregistered',
                            ownership_validated=False, assigned_vlan=None, current_vlan=40,
                            expiry_date=date(2026, 12, 1)),
        ]
        ownerships = {
            'aa:01': SimpleNamespace(user_id=1),
            'aa:02': SimpleNamespace(user_id=2),
            'aa:03': SimpleNamespace(user_id=3),
            'aa:04': SimpleNamespace(user_id=3),
            'aa:05': SimpleNamespace(user_id=3),
            'aa:06': SimpleNamespace(user_id=1),
        }
        vlan_expiries = {
            (3, 40): date(2026, 12, 11),
            (3, 20): date(2026, 12, 31),
        }

        expired = _find_expired(devices, ownerships, users, vlan_expiries, today)
        expired_macs = {d.mac_address: reason for d, reason in expired}

        self.assertEqual(set(expired_macs.keys()), {'aa:01', 'aa:03', 'aa:04'})
        self.assertIn('user expiry', expired_macs['aa:01'])
        self.assertIn('device expiry', expired_macs['aa:03'])
        self.assertIn('user+VLAN 40 expiry', expired_macs['aa:04'])

    def test_edit_device_sets_and_clears_expiry_date(self):
        from datetime import datetime
        import logging

        devices_py = ROOT / 'captive-portal/app/blueprints/admin/devices.py'
        dev = SimpleNamespace(
            id=5, mac_address='aa:bb:cc:dd:ee:05', device_name='Laptop',
            assigned_vlan=40, current_vlan=40, connection_type='wifi', is_wired=False,
            registration_status='registered', stale=False, user=None, admin=None,
            expiry_date=None,
        )
        form = {'owner': '', 'vlan_id': '', 'device_name': '', 'expiry_date': '2026-12-31'}
        bindings = {
            'datetime': datetime,
            'logger': logging.getLogger('test_edit_dev'),
            'Device': SimpleNamespace(query=SimpleNamespace(get_or_404=lambda i: dev)),
            'User': SimpleNamespace(query=SimpleNamespace(get=lambda i: None)),
            'Admin': SimpleNamespace(query=SimpleNamespace(get=lambda i: None)),
            'db': SimpleNamespace(session=SimpleNamespace(commit=lambda: None)),
            'request': SimpleNamespace(form=form, headers={'X-Requested-With': 'XMLHttpRequest'}),
            'jsonify': lambda p: p,
            'flash': lambda *a, **kw: None,
            'redirect': lambda u: u,
            'url_for': lambda e, **kw: f'/{e}',
            'get_active_ownership': lambda mac: None,
            'close_ownership': lambda *a, **kw: None,
            'open_ownership': lambda *a, **kw: None,
            'central_client': SimpleNamespace(
                queue_device_reassigned=lambda *a: None,
                queue_device_vlan_changed=lambda *a: None,
            ),
            '_get_kea': lambda: None,
            'send_coa_change': lambda *a: None,
            '_replug_switch_port_for_mac': lambda *a: None,
        }
        reassign_fn = extract_function(devices_py, 'reassign_device', bindings)

        # Set expiry date only
        res1 = reassign_fn(5)
        self.assertTrue(res1['ok'])
        self.assertEqual(dev.expiry_date, date(2026, 12, 31))
        self.assertEqual(res1['expiry_date'], '2026-12-31')

        # Clear expiry date only
        form['expiry_date'] = ''
        res2 = reassign_fn(5)
        self.assertTrue(res2['ok'])
        self.assertIsNone(dev.expiry_date)
        self.assertEqual(res2['expiry_date'], '')

    def test_device_search_wildcards_and_cidr(self):
        import ipaddress
        dash_py = ROOT / 'captive-portal/app/blueprints/admin/dashboard.py'
        like_fn = extract_function(dash_py, '_search_like_pattern', {})
        cidr_fn = extract_function(dash_py, '_parse_search_cidr', {'ipaddress': ipaddress})

        self.assertEqual(like_fn('10.7.11.*'), '10.7.11.%')
        self.assertEqual(like_fn('10.7.11.?'), '10.7.11._')
        self.assertEqual(like_fn('10.7.11.'), '%10.7.11.%')
        self.assertEqual(like_fn('100%_test'), '%100\\%\\_test%')

        self.assertEqual(cidr_fn('10.7.11.0/24'), '10.7.11.0/24')
        self.assertEqual(cidr_fn('10.7.11.5/24'), '10.7.11.0/24')
        self.assertIsNone(cidr_fn('10.7.11.*'))
        self.assertIsNone(cidr_fn('not/a/cidr'))

    def test_upsert_iplease_preserves_lease_start_on_renewal_and_history_after_expiry(self):
        from datetime import datetime, timedelta

        rows = []

        class FakeCol:
            def __eq__(self, o): return ('eq', o)
            def __gt__(self, o): return ('gt', o)
            def desc(self): return 'desc'

        class FakeIPLease:
            mac_address = FakeCol()
            ip_address = FakeCol()
            lease_expiry = FakeCol()
            lease_start = FakeCol()

            def __init__(self, **kw):
                for k, v in kw.items():
                    setattr(self, k, v)

            class _Query:
                def filter(self, *conds):
                    mac = conds[0][1]
                    ip = conds[1][1]
                    now = conds[2][1]
                    matches = [
                        r for r in rows
                        if r.mac_address == mac and r.ip_address == ip and r.lease_expiry > now
                    ]
                    matches.sort(key=lambda r: r.lease_start, reverse=True)
                    return SimpleNamespace(
                        order_by=lambda *a: SimpleNamespace(first=lambda: matches[0] if matches else None)
                    )

            query = _Query()

        class FakeSession:
            def add(self, obj):
                rows.append(obj)
            def commit(self):
                pass

        upsert = extract_function(
            DEVICE_UTILS_PY,
            'upsert_iplease',
            {
                'datetime': datetime,
                'IPLease': FakeIPLease,
                'db': SimpleNamespace(session=FakeSession()),
            },
        )

        t0 = datetime.utcnow() - timedelta(hours=2)
        exp1 = datetime.utcnow() + timedelta(hours=1)
        # 1. Initial lease insert
        upsert('aa:bb:cc:dd:ee:01', '10.7.11.20', 11, t0, exp1)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0].lease_start, t0)

        # 2. Renewal while still active -> preserves original lease_start t0, extends expiry
        t1 = datetime.utcnow()
        exp2 = datetime.utcnow() + timedelta(hours=12)
        upsert('aa:bb:cc:dd:ee:01', '10.7.11.20', 11, t1, exp2)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0].lease_start, t0)
        self.assertEqual(rows[0].lease_expiry, exp2)

        # 3. After lease expires, a new lease creates a new row so old history stays intact
        rows[0].lease_expiry = datetime.utcnow() - timedelta(minutes=5)
        t2 = datetime.utcnow()
        exp3 = datetime.utcnow() + timedelta(hours=12)
        upsert('aa:bb:cc:dd:ee:01', '10.7.11.20', 11, t2, exp3)
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0].lease_start, t0)
        self.assertEqual(rows[1].lease_start, t2)


if __name__ == '__main__':
    main()
