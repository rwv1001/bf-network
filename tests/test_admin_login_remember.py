"""Run: python3 -m unittest discover -s tests -p 'test_admin_login_remember.py' -v
No Flask, database, or network services required for these focused unit tests.
"""
import ast
import sys
import types
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace
from unittest import TestCase, main
from unittest.mock import MagicMock

ROOT = Path(__file__).resolve().parents[1]
MANAGE_ADMINS = ROOT / 'captive-portal/app/blueprints/admin/manage_admins.py'


class FakeSession(dict):
    def __init__(self):
        super().__init__()
        self.permanent = False
        self.modified = False


def extract_function(filename, name, bindings):
    tree = ast.parse(filename.read_text(encoding='utf-8'))
    node = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == name)
    node.decorator_list = []
    exec(compile(ast.fix_missing_locations(ast.Module(body=[node], type_ignores=[])), str(filename), 'exec'), bindings)
    return bindings[name]


class AdminLoginRememberTests(TestCase):
    def _make_bindings(self, form_data, admin_obj, session_obj=None):
        sess = session_obj if session_obj is not None else FakeSession()
        login_calls = []
        db_stub = SimpleNamespace(session=SimpleNamespace(commit=MagicMock()))
        admin_cls = SimpleNamespace(
            query=SimpleNamespace(
                filter_by=lambda **kw: SimpleNamespace(first=lambda: admin_obj),
                get=lambda aid: admin_obj if admin_obj and admin_obj.id == aid else None,
            )
        )
        bindings = {
            'request': SimpleNamespace(method='POST', form=form_data, args={}),
            'current_user': SimpleNamespace(is_authenticated=False),
            'session': sess,
            'Admin': admin_cls,
            'db': db_stub,
            'datetime': datetime,
            'logger': MagicMock(),
            'flash': MagicMock(),
            'redirect': lambda url: ('redirect', url),
            'url_for': lambda ep, **kw: f'/{ep}',
            'render_template': lambda tpl, **kw: ('render', tpl, kw),
            'make_admin_user': lambda a: a,
            'login_user': lambda user, remember=False: login_calls.append((user, remember)),
            '_get_safe_next_url': lambda raw: raw if raw and str(raw).startswith('/') else None,
        }
        return bindings, sess, login_calls

    def test_mfa_personal_device_sets_remember_true(self):
        admin = SimpleNamespace(
            id=1, username='admin', mfa_enabled=True, mfa_secret='SECRET',
            check_password=lambda pw: pw == 'pw', last_login=None,
        )
        bindings, sess, login_calls = self._make_bindings(
            {'username': 'admin', 'password': 'pw', 'device_type': 'personal'}, admin
        )
        login_fn = extract_function(MANAGE_ADMINS, 'login', bindings)
        res = login_fn()
        self.assertEqual(res, ('redirect', '/admin.manage_admins.mfa_verify'))
        self.assertTrue(sess.get('mfa_remember'))

        # Now complete MFA verification with a stubbed pyotp
        fake_pyotp = types.ModuleType('pyotp')
        fake_pyotp.TOTP = lambda secret: SimpleNamespace(verify=lambda code, valid_window=1: code == '123456')
        old_pyotp = sys.modules.get('pyotp')
        sys.modules['pyotp'] = fake_pyotp
        try:
            mfa_bindings, _, mfa_login_calls = self._make_bindings(
                {'code': '123456'}, admin, session_obj=sess
            )
            mfa_fn = extract_function(MANAGE_ADMINS, 'mfa_verify', mfa_bindings)
            res2 = mfa_fn()
        finally:
            if old_pyotp is None:
                sys.modules.pop('pyotp', None)
            else:
                sys.modules['pyotp'] = old_pyotp

        self.assertEqual(res2, ('redirect', '/admin.dashboard.index'))
        self.assertEqual(mfa_login_calls, [(admin, True)])
        self.assertTrue(sess.permanent)
        self.assertNotIn('mfa_remember', sess)

    def test_mfa_public_device_sets_remember_false_and_non_permanent_session(self):
        admin = SimpleNamespace(
            id=1, username='admin', mfa_enabled=True, mfa_secret='SECRET',
            check_password=lambda pw: pw == 'pw', last_login=None,
        )
        bindings, sess, _ = self._make_bindings(
            {'username': 'admin', 'password': 'pw', 'device_type': 'public'}, admin
        )
        login_fn = extract_function(MANAGE_ADMINS, 'login', bindings)
        login_fn()
        self.assertFalse(sess.get('mfa_remember'))

        fake_pyotp = types.ModuleType('pyotp')
        fake_pyotp.TOTP = lambda secret: SimpleNamespace(verify=lambda code, valid_window=1: code == '123456')
        old_pyotp = sys.modules.get('pyotp')
        sys.modules['pyotp'] = fake_pyotp
        try:
            mfa_bindings, _, mfa_login_calls = self._make_bindings(
                {'code': '123456'}, admin, session_obj=sess
            )
            mfa_fn = extract_function(MANAGE_ADMINS, 'mfa_verify', mfa_bindings)
            mfa_fn()
        finally:
            if old_pyotp is None:
                sys.modules.pop('pyotp', None)
            else:
                sys.modules['pyotp'] = old_pyotp

        self.assertEqual(mfa_login_calls, [(admin, False)])
        self.assertFalse(sess.permanent)

    def test_non_mfa_personal_and_public_device(self):
        admin = SimpleNamespace(
            id=2, username='admin2', mfa_enabled=False, mfa_secret=None,
            check_password=lambda pw: pw == 'pw', last_login=None,
        )
        for device_type, expected_remember in [('personal', True), ('public', False), ('', False)]:
            bindings, sess, login_calls = self._make_bindings(
                {'username': 'admin2', 'password': 'pw', 'device_type': device_type}, admin
            )
            login_fn = extract_function(MANAGE_ADMINS, 'login', bindings)
            login_fn()
            self.assertEqual(login_calls, [(admin, expected_remember)])
            self.assertEqual(sess.permanent, expected_remember)


if __name__ == '__main__':
    main()
