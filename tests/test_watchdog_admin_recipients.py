"""Run: python3 -m unittest discover -s tests -p 'test_watchdog_admin_recipients.py' -v
No Flask, database, or network services required for these focused unit tests.
"""
import ast
import json
import logging
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import TestCase, main

ROOT = Path(__file__).resolve().parents[1]
MANAGE_ADMINS_PY = ROOT / 'captive-portal/app/blueprints/admin/manage_admins.py'
WATCHDOG_PY = ROOT / 'watchdog/watchdog.py'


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


class _FakeCol:
    def __eq__(self, other): return ('eq', other)
    def __ne__(self, other): return ('ne', other)
    def asc(self): return 'asc'


class _FakeAdminQuery:
    def __init__(self, admins):
        self._admins = admins

    def get_or_404(self, admin_id):
        for a in self._admins:
            if a.id == admin_id:
                return a
        raise LookupError(admin_id)

    def filter_by(self, **kwargs):
        matches = [
            a for a in self._admins
            if all(getattr(a, k, None) == v for k, v in kwargs.items())
        ]
        return SimpleNamespace(count=lambda: len(matches), all=lambda: matches)

    def filter(self, *exprs):
        matches = [
            a for a in self._admins
            if getattr(a, 'receive_watchdog_emails', False) and (a.email or '').strip()
        ]
        return SimpleNamespace(
            order_by=lambda *a: SimpleNamespace(all=lambda: matches),
            all=lambda: matches,
        )


def _make_admin(admin_id, username, email, super_admin=True, watchdog=False):
    return SimpleNamespace(
        id=admin_id,
        username=username,
        email=email,
        can_manage_users=True,
        can_manage_vlans=True,
        can_view_traffic=True,
        can_manage_admins=super_admin,
        can_manage_switch_ports=True,
        can_manage_isp_routers=True,
        can_manage_firmware=True,
        can_manage_pihole=True,
        receive_watchdog_emails=watchdog,
    )


class WatchdogAdminRecipientTests(TestCase):
    def _build_manage_bindings(self, admins, form_data, current_id='99'):
        flashed = []
        committed = {'n': 0}
        deleted = []
        synced = {'n': 0}

        class FakeAdmin:
            query = _FakeAdminQuery(admins)
            receive_watchdog_emails = _FakeCol()
            email = _FakeCol()
            id = _FakeCol()

        class FakeSession:
            def commit(self):
                committed['n'] += 1
            def delete(self, obj):
                deleted.append(obj.id)
                admins.remove(obj)

        bindings = {
            'os': os,
            'json': json,
            'logger': logging.getLogger('test_watchdog_admins'),
            'Admin': FakeAdmin,
            'db': SimpleNamespace(session=FakeSession()),
            'request': SimpleNamespace(form=form_data),
            'current_user': SimpleNamespace(id=str(current_id), username='super'),
            'flash': lambda msg, cat='info': flashed.append((cat, msg)),
            'redirect': lambda url: ('redirect', url),
            'url_for': lambda ep, **kw: f'/{ep}',
            'sync_watchdog_recipients': lambda *a, **kw: synced.__setitem__('n', synced['n'] + 1) or [],
            '_WATCHDOG_RECIPIENTS_FILE': '/tmp/unused.json',
        }
        return bindings, flashed, committed, deleted, synced

    def test_cannot_disable_last_watchdog_recipient(self):
        admins = [
            _make_admin(1, 'alice', 'alice@example.com', super_admin=True, watchdog=True),
            _make_admin(2, 'bob', 'bob@example.com', super_admin=True, watchdog=False),
        ]
        form = {'can_manage_admins': '1'}  # receive_watchdog_emails omitted (unchecked)
        bindings, flashed, committed, _, synced = self._build_manage_bindings(admins, form)
        update_fn = extract_function(MANAGE_ADMINS_PY, 'update_admin_permissions', bindings)

        update_fn(1)
        self.assertTrue(admins[0].receive_watchdog_emails)
        self.assertEqual(committed['n'], 0)
        self.assertEqual(synced['n'], 0)
        self.assertTrue(any(cat == 'error' and 'At least one admin' in msg for cat, msg in flashed))

    def test_can_disable_watchdog_when_another_admin_is_enabled(self):
        admins = [
            _make_admin(1, 'alice', 'alice@example.com', super_admin=True, watchdog=True),
            _make_admin(2, 'bob', 'bob@example.com', super_admin=True, watchdog=True),
        ]
        form = {'can_manage_admins': '1'}  # unchecking alice
        bindings, flashed, committed, _, synced = self._build_manage_bindings(admins, form)
        update_fn = extract_function(MANAGE_ADMINS_PY, 'update_admin_permissions', bindings)

        update_fn(1)
        self.assertFalse(admins[0].receive_watchdog_emails)
        self.assertEqual(committed['n'], 1)
        self.assertEqual(synced['n'], 1)
        self.assertTrue(any(cat == 'success' for cat, _ in flashed))

    def test_cannot_delete_last_watchdog_recipient(self):
        admins = [
            _make_admin(1, 'alice', 'alice@example.com', super_admin=False, watchdog=True),
            _make_admin(2, 'bob', 'bob@example.com', super_admin=True, watchdog=False),
        ]
        bindings, flashed, committed, deleted, _ = self._build_manage_bindings(admins, {}, current_id='2')
        delete_fn = extract_function(MANAGE_ADMINS_PY, 'delete_admin', bindings)

        delete_fn(1)
        self.assertEqual(deleted, [])
        self.assertEqual(committed['n'], 0)
        self.assertTrue(any(cat == 'error' and 'last admin receiving watchdog' in msg for cat, msg in flashed))

    def test_sync_and_watchdog_resolve_recipients_with_fallback(self):
        admins = [
            _make_admin(1, 'alice', 'Alice@Example.com', watchdog=True),
            _make_admin(2, 'bob', 'alice@example.com', watchdog=True),  # duplicate case-insensitive
            _make_admin(3, 'carol', 'carol@example.com', watchdog=True),
            _make_admin(4, 'dave', 'dave@example.com', watchdog=False),
            _make_admin(5, 'noemail', None, watchdog=True),
        ]
        bindings, *_ = self._build_manage_bindings(admins, {})
        sync_fn = extract_function(MANAGE_ADMINS_PY, 'sync_watchdog_recipients', bindings)
        resolve_fn = extract_function(
            WATCHDOG_PY, '_resolve_recipients', {'json': json, 'log': logging.getLogger('test_wd')}
        )

        with TemporaryDirectory() as tmp:
            rec_file = os.path.join(tmp, 'watchdog_recipients.json')
            emails = sync_fn(file_path=rec_file)
            self.assertEqual(emails, ['Alice@Example.com', 'carol@example.com'])

            # Watchdog reads synced list
            resolved = resolve_fn({'recipients_file': rec_file, 'admin_email': 'fallback@example.com'})
            self.assertEqual(resolved, ['Alice@Example.com', 'carol@example.com'])

            # Empty list in file -> falls back to ADMIN_EMAIL
            Path(rec_file).write_text(json.dumps({'emails': []}), encoding='utf-8')
            resolved_fallback = resolve_fn({'recipients_file': rec_file, 'admin_email': 'fallback@example.com'})
            self.assertEqual(resolved_fallback, ['fallback@example.com'])

            # Missing file -> falls back to ADMIN_EMAIL
            os.remove(rec_file)
            resolved_missing = resolve_fn({'recipients_file': rec_file, 'admin_email': 'fallback@example.com'})
            self.assertEqual(resolved_missing, ['fallback@example.com'])


from urllib.parse import urlsplit
from datetime import datetime
import sys


class AdminLoginNextRedirectTests(TestCase):
    def test_safe_next_url_accepts_relative_and_rejects_open_redirects(self):
        fn = extract_function(MANAGE_ADMINS_PY, '_get_safe_next_url', {'urlsplit': urlsplit})
        self.assertEqual(fn('/admin/approve-request/abc123'), '/admin/approve-request/abc123')
        self.assertEqual(fn('/admin/approve-request/abc?x=1'), '/admin/approve-request/abc?x=1')
        self.assertIsNone(fn(None))
        self.assertIsNone(fn(''))
        self.assertIsNone(fn('https://evil.example/admin'))
        self.assertIsNone(fn('//evil.example/admin'))
        self.assertIsNone(fn('/\\evil.example/admin'))
        self.assertIsNone(fn('javascript:alert(1)'))
        self.assertIsNone(fn('/admin\r\nSet-Cookie: a=b'))

    def test_login_and_mfa_preserve_next_redirect(self):
        safe_next = extract_function(MANAGE_ADMINS_PY, '_get_safe_next_url', {'urlsplit': urlsplit})

        class FakeSession(dict):
            permanent = False
            modified = False

        admin = SimpleNamespace(
            id=7,
            username='alice',
            mfa_enabled=True,
            mfa_secret='JBSWY3DPEHPK3PXP',
            last_login=None,
            check_password=lambda pw: pw == 'secret',
        )
        sess = FakeSession()
        logged_in = []

        class FakeAdmin:
            query = SimpleNamespace(
                filter_by=lambda **kw: SimpleNamespace(first=lambda: admin if kw.get('username') == 'alice' else None),
                get=lambda aid: admin if aid == 7 else None,
            )

        req_login = SimpleNamespace(
            method='POST',
            form={'username': 'alice', 'password': 'secret', 'next': '/admin/approve-request/tok99'},
            args={},
        )
        common = {
            'logger': logging.getLogger('test_login_next'),
            'datetime': datetime,
            'Admin': FakeAdmin,
            'db': SimpleNamespace(session=SimpleNamespace(commit=lambda: None)),
            'session': sess,
            'current_user': SimpleNamespace(is_authenticated=False),
            'make_admin_user': lambda a: a,
            'login_user': lambda u: logged_in.append(u.username),
            'flash': lambda *a, **kw: None,
            'render_template': lambda tpl, **kw: ('render', tpl, kw),
            'redirect': lambda url: ('redirect', url),
            'url_for': lambda ep, **kw: f'/{ep}',
            '_get_safe_next_url': safe_next,
        }

        login_fn = extract_function(MANAGE_ADMINS_PY, 'login', {**common, 'request': req_login})
        r1 = login_fn()
        self.assertEqual(r1, ('redirect', '/admin.manage_admins.mfa_verify'))
        self.assertEqual(sess.get('post_login_next'), '/admin/approve-request/tok99')

        req_mfa = SimpleNamespace(method='POST', form={'code': '123456'}, args={})
        saved_pyotp = sys.modules.get('pyotp')
        sys.modules['pyotp'] = SimpleNamespace(
            TOTP=lambda s: SimpleNamespace(verify=lambda code, valid_window=1: code == '123456')
        )
        try:
            mfa_fn = extract_function(MANAGE_ADMINS_PY, 'mfa_verify', {**common, 'request': req_mfa})
            r2 = mfa_fn()
        finally:
            if saved_pyotp is None:
                sys.modules.pop('pyotp', None)
            else:
                sys.modules['pyotp'] = saved_pyotp

        self.assertEqual(r2, ('redirect', '/admin/approve-request/tok99'))
        self.assertNotIn('post_login_next', sess)
        self.assertEqual(logged_in, ['alice'])

        # Non-MFA login also redirects straight to next_url
        admin.mfa_enabled = False
        r3 = login_fn()
        self.assertEqual(r3, ('redirect', '/admin/approve-request/tok99'))

    def test_mfa_verify_when_already_authenticated_redirects_without_session_expired_flash(self):
        safe_next = extract_function(MANAGE_ADMINS_PY, '_get_safe_next_url', {'urlsplit': urlsplit})
        flashed = []
        bindings = {
            'logger': logging.getLogger('test_mfa_authed'),
            'session': {},
            'current_user': SimpleNamespace(is_authenticated=True),
            'flash': lambda msg, cat='info': flashed.append((cat, msg)),
            'redirect': lambda url: ('redirect', url),
            'url_for': lambda ep, **kw: f'/{ep}',
            '_get_safe_next_url': safe_next,
        }
        saved_pyotp = sys.modules.get('pyotp')
        sys.modules['pyotp'] = SimpleNamespace()
        try:
            mfa_fn = extract_function(MANAGE_ADMINS_PY, 'mfa_verify', bindings)
            res = mfa_fn()
        finally:
            if saved_pyotp is None:
                sys.modules.pop('pyotp', None)
            else:
                sys.modules['pyotp'] = saved_pyotp

        self.assertEqual(res, ('redirect', '/admin.dashboard.index'))
        self.assertEqual(flashed, [])


if __name__ == '__main__':
    main()
