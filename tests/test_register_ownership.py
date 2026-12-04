"""Run: python -m unittest discover -s tests -p 'test_register_ownership.py' -v
No Flask, database, or network services required for these focused unit tests.
"""
import ast
import importlib.util
import json
import os
import re
import secrets
import sys
import time
from datetime import datetime, timedelta
from pathlib import Path
from types import ModuleType, SimpleNamespace
from typing import Optional
from unittest import TestCase, main
from unittest.mock import MagicMock, patch

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / 'captive-portal/app'
PORTAL = APP / 'blueprints/portal.py'
MAC_UTILS = APP / 'core/mac_utils.py'
CENTRAL_CLIENT = APP / 'central_client.py'

MAC = 'aa:bb:cc:dd:ee:01'


def load_names(filename, names, bindings):
    """Exec the named top-level functions / assignments of a module into bindings."""
    wanted = []
    for node in ast.parse(filename.read_text(encoding='utf-8')).body:
        if isinstance(node, ast.FunctionDef) and node.name in names:
            node.decorator_list = []
            wanted.append(node)
        elif isinstance(node, ast.Assign) and any(
                isinstance(t, ast.Name) and t.id in names for t in node.targets):
            wanted.append(node)
    module = ast.fix_missing_locations(ast.Module(body=wanted, type_ignores=[]))
    exec(compile(module, str(filename), 'exec'), bindings)
    return bindings


def load_outcome():
    spec = importlib.util.spec_from_file_location(
        'registration_outcome', APP / 'core/registration_outcome.py')
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod    # dataclasses resolves the module by name
    spec.loader.exec_module(mod)
    return mod


def make_user(uid, email):
    return SimpleNamespace(
        id=uid, email=email, first_name='Lee', last_name='Tester', phone_number='',
        blocked=False, has_network_password=True, require_approval_every_device=False,
        network_password_approval_mode=None,
        check_network_password=lambda password: password == 'right',
    )


class RegisterOwnershipTests(TestCase):
    """Ownership (Table 9) must not exist before the password step has passed."""

    def _env(self, owner_id=None, password=None, email='lee@example.test'):
        users = {u.email: u for u in (make_user(7, 'lee@example.test'),
                                      make_user(8, 'other@example.test'))}
        device = SimpleNamespace(
            mac_address=MAC, assigned_vlan=11 if owner_id else None, current_vlan=11,
            internet_blocked=None, internet_accessible=True if owner_id else None,
            device_name=None, registration_status='registered' if owner_id else 'pending',
            connection_type='wifi', ssid='Friars', is_wired=False, profile_snapshot=None,
            unregister_token='token', ownership_validated=True if owner_id else None,
            confirmation_token=None, confirmation_confirmed_at=None,
            confirmation_deadline=None,
        )
        form = {'registration_step': '2', 'email': email, 'first_name': 'Lee',
                'last_name': 'Tester', 'device_type': 'laptop'}
        if password is not None:
            form['network_password'] = password
        ownership = MagicMock()
        ownership.active.return_value = SimpleNamespace(user_id=owner_id) if owner_id else None
        bindings = {
            'request': SimpleNamespace(method='POST', form=form, args={},
                                       headers={'X-Requested-With': 'XMLHttpRequest'}),
            'session': {}, 'logger': MagicMock(), 're': re, 'os': os, 'json': json,
            'secrets': secrets, 'datetime': datetime, 'timedelta': timedelta, 'time': time,
            'render_template': lambda name, **context: context,
            'build_set_password_url': lambda token: '/set-network-password/' + token,
            'get_client_mac': lambda: MAC, 'get_client_ip': lambda: '10.7.11.9',
            'detect_connection_type': lambda ip: ('wifi', 11, 'Friars'),
            'get_wired_unregistered_vlan_id': lambda: 250,
            'get_wired_assignable_entries': lambda: [],
            'get_vlan_map': lambda: {'friars': 11},
            'portal_host_mismatch': lambda: False,
            '_reassignment_intent': lambda mac, vlan: None,
            '_build_prefill_from_request': lambda: {},
            '_hydrate_user_from_central': lambda email: (None, None),
            'Device': SimpleNamespace(query=SimpleNamespace(
                filter_by=lambda **kw: SimpleNamespace(first=lambda: device))),
            'User': SimpleNamespace(query=SimpleNamespace(
                filter_by=lambda **kw: SimpleNamespace(first=lambda: users.get(kw['email'])))),
            'RegistrationRequest': MagicMock(),
            'db': SimpleNamespace(session=MagicMock()),
            'get_active_ownership': ownership.active,
            'open_ownership': ownership.open, 'close_ownership': ownership.close,
            'load_domain_policy_map': lambda: {},
            'get_effective_vlans_for_user': lambda user, policies: ({11}, set()),
            'vlan_requires_password': lambda vlan: True,
            'decide_registration_outcome': load_outcome().decide_registration_outcome,
            '_get_kea': lambda: None, 'is_blocked_pool_ip': lambda ip: False,
            '_should_hijack_vlan': lambda vlan: False,
            'manage_switch_acl': MagicMock(), 'manage_dns_hijack': MagicMock(),
            'get_active_iplease': lambda mac: None,
            'set_internet_accessible': lambda d, value, commit: setattr(d, 'internet_accessible', value),
            'clear_unregistered_lease': MagicMock(),
            'build_unregister_url': lambda token: '/unregister/' + token,
            'get_ssid_for_vlan': lambda vlan: 'Friars',
            'send_wifi_registration_confirmation': MagicMock(),
            'central_client': SimpleNamespace(queue_device_registered=MagicMock()),
            'jsonify': lambda payload: payload,
        }
        load_names(PORTAL, {
            '_DEVICE_TYPE_MAX_LEN', '_normalize_device_type_text',
            '_resolve_submitted_device_type', '_INFLIGHT_REGISTRATION_KEY',
            '_INFLIGHT_FORM_FIELDS', '_inflight_registration',
            '_inflight_registration_user', 'register',
        }, bindings)
        domain_auth = ModuleType('domain_auth')
        domain_auth.get_provider_for_email = lambda email: None
        domain_auth.start_device_login = domain_auth.verify_domain_credentials = None
        email_service = ModuleType('email_service')
        email_service.send_network_password_set_email = bindings['send_set_email'] = MagicMock()

        def register():
            with patch.dict(sys.modules, {'domain_auth': domain_auth,
                                          'email_service': email_service}):
                return bindings['register']()

        return register, bindings, device, ownership, users

    def test_stopping_at_the_password_step_opens_no_ownership(self):
        register, b, device, ownership, users = self._env()
        self.assertEqual(register()['status'], 'need_password')
        ownership.open.assert_not_called()
        # The same browser can still be prompted for this user's password.
        self.assertIs(b['_inflight_registration_user'](MAC), users['lee@example.test'])
        self.assertIsNone(b['_inflight_registration_user']('aa:bb:cc:dd:ee:02'))

    def test_wrong_password_opens_no_ownership(self):
        register, b, device, ownership, users = self._env(password='wrong')
        answer, status = register()
        self.assertEqual((answer['status'], status), ('error', 400))
        ownership.open.assert_not_called()

    def test_correct_password_opens_ownership_and_registers(self):
        register, b, device, ownership, users = self._env(password='right')
        self.assertEqual(register()['status'], 'registered')
        ownership.open.assert_called_once_with(MAC, 7, commit=True)
        self.assertTrue(device.ownership_validated)
        self.assertEqual(device.assigned_vlan, 11)
        self.assertIsNone(b['_inflight_registration_user'](MAC))

    def test_another_users_device_is_untouched_until_the_password_passes(self):
        register, b, device, ownership, users = self._env(
            owner_id=8, password='wrong')
        register()
        ownership.close.assert_not_called()
        ownership.open.assert_not_called()
        self.assertTrue(device.ownership_validated)

        register, b, device, ownership, users = self._env(
            owner_id=8, password='right')
        self.assertEqual(register()['status'], 'registered')
        ownership.close.assert_called_once_with(MAC, commit=False)
        ownership.open.assert_called_once_with(MAC, 7, commit=True)

    def test_reopened_page_carries_the_details_the_password_prompt_submits(self):
        register, b, device, ownership, users = self._env()
        self.assertEqual(register()['status'], 'need_password')
        b['request'].method = 'GET'
        prefill = register()['prefill']
        self.assertEqual(
            (prefill['email'], prefill['first_name'], prefill['device_type']),
            ('lee@example.test', 'Lee', 'laptop'))

        # Nothing is carried over for a different device in the same browser.
        b['get_client_mac'] = lambda: 'aa:bb:cc:dd:ee:02'
        self.assertEqual(register()['prefill']['email'], '')

    def test_an_expired_set_password_link_is_replaced(self):
        for expires_in, replaced in ((timedelta(hours=-1), True), (timedelta(hours=1), False)):
            register, b, device, ownership, users = self._env()
            user = users['lee@example.test']
            user.has_network_password = False
            user.network_password_set_token = 'old-token'
            user.network_password_set_token_expires = datetime.utcnow() + expires_in
            self.assertEqual(register()['status'], 'pending_password')
            self.assertEqual(user.network_password_set_token != 'old-token', replaced)
            sent_url = b['send_set_email'].call_args.args[2]
            self.assertTrue(sent_url.endswith(user.network_password_set_token))


class ValidatedOwnershipTests(TestCase):
    """A device signs in as its owner only once that ownership is validated."""

    def _current_user_from_device(self, validated, owned=True):
        user = SimpleNamespace(id=7, blocked=False, is_active=True)
        device = SimpleNamespace(ownership_validated=validated, user=user,
                                 registration_status='registered')
        models = ModuleType('models')
        models.Device = SimpleNamespace(query=SimpleNamespace(
            filter_by=lambda **kw: SimpleNamespace(first=lambda: device)))
        device_utils = ModuleType('core.device_utils')
        device_utils.get_active_ownership = lambda mac: SimpleNamespace(user_id=7) if owned else None
        fn = load_names(MAC_UTILS, {'current_user_from_device'},
                        {'get_client_mac': lambda: MAC})['current_user_from_device']
        with patch.dict(sys.modules, {'models': models, 'core': ModuleType('core'),
                                      'core.device_utils': device_utils}):
            return fn(), (user, device)

    def test_unvalidated_device_does_not_identify_its_owner(self):
        # Registered under someone's e-mail on a no-password network, not yet accepted.
        for validated in (None, False):
            result, _ = self._current_user_from_device(validated)
            self.assertEqual(result, (None, None))
        result, _ = self._current_user_from_device(True, owned=False)
        self.assertEqual(result, (None, None))

    def test_validated_device_identifies_its_owner(self):
        result, expected = self._current_user_from_device(True)
        self.assertEqual(result, expected)

    def _session_user(self, session, device_user):
        users = {7: SimpleNamespace(id=7), 8: SimpleNamespace(id=8)}
        bindings = {
            'session': session,
            'User': SimpleNamespace(query=SimpleNamespace(get=users.get)),
            'current_user_from_device': lambda: (users.get(device_user), None),
        }
        return load_names(PORTAL, {'_portal_session_user'}, bindings)['_portal_session_user'](), users

    def test_cookie_without_a_password_sign_in_is_not_trusted(self):
        # e.g. issued while the device was unvalidated, or before it was unregistered
        session = {'portal_user_id': 7}
        user, _ = self._session_user(session, device_user=None)
        self.assertIsNone(user)
        self.assertNotIn('portal_user_id', session)

    def test_password_sign_in_stands_and_device_identity_is_rechecked(self):
        session = {'portal_user_id': 7, 'portal_auth': 'local_password'}
        user, users = self._session_user(session, device_user=None)
        self.assertIs(user, users[7])

        session = {'portal_user_id': 7}
        user, users = self._session_user(session, device_user=8)
        self.assertIs(user, users[8])
        self.assertEqual(session['portal_user_id'], 8)


class CentralImportValidationTests(TestCase):
    """A replication push must not stand in for the owner's own confirmation."""

    def _import(self, owned=True, deadline=None, confirmed_at=None):
        user = SimpleNamespace(id=7, email='lee@example.test', first_name='Lee',
                               last_name='Tester', blocked=False,
                               network_password_approval_mode=None)
        device = SimpleNamespace(
            mac_address=MAC, assigned_vlan=11, current_vlan=11, device_name='laptop',
            internet_blocked=None, is_wired=False, connection_type='wifi',
            registration_status='registered', registered_at=datetime.utcnow(),
            unregister_token='token', ownership_validated=None,
            confirmation_deadline=deadline, confirmation_confirmed_at=confirmed_at,
        )
        ownership_model = MagicMock()
        ownership_model.query.filter_by.return_value.first.return_value = (
            SimpleNamespace(user_id=7) if owned else None)
        models = ModuleType('models')
        models.User = SimpleNamespace(query=SimpleNamespace(
            filter_by=lambda **kw: SimpleNamespace(first=lambda: user)))
        models.Device = SimpleNamespace(query=SimpleNamespace(
            filter_by=lambda **kw: SimpleNamespace(first=lambda: device)))
        models.DeviceOwnership = ownership_model
        app = ModuleType('app')
        app.db = SimpleNamespace(session=MagicMock())
        fn = load_names(CENTRAL_CLIENT, {'import_device_from_central'}, {
            'logger': MagicMock(), 'Optional': Optional,
            'queue_device_registered': MagicMock(),
        })['import_device_from_central']
        with patch.dict(sys.modules, {'models': models, 'app': app}):
            fn(MAC, {'email': 'lee@example.test', 'assigned_vlan': 11})
        return device, app.db.session

    def test_local_registration_awaiting_acceptance_stays_unvalidated(self):
        device, _ = self._import(deadline=datetime.utcnow() + timedelta(minutes=10))
        self.assertFalse(device.ownership_validated)

    def test_other_imports_are_validated(self):
        device, _ = self._import(deadline=datetime.utcnow() + timedelta(minutes=10),
                                 confirmed_at=datetime.utcnow())
        self.assertTrue(device.ownership_validated)
        device, _ = self._import()
        self.assertTrue(device.ownership_validated)
        device, db_session = self._import(owned=False)
        self.assertTrue(device.ownership_validated)
        db_session.add.assert_called_once()


if __name__ == '__main__':
    main()
