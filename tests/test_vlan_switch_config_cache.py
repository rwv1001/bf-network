"""Dependency-free tests for VLAN page switch-config caching helpers."""

import ast
import json
import os
import unittest
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from zoneinfo import ZoneInfo

VLANS_PY = Path(__file__).resolve().parents[1] / "captive-portal/app/blueprints/admin/vlans.py"


def _load_vlans_helpers(bindings):
    names = {
        '_SWITCH_CONFIG_CACHE_KEY',
        '_format_config_timestamp',
        '_load_switch_config_cache',
        '_save_switch_config_cache',
    }
    wanted = []
    for node in ast.parse(VLANS_PY.read_text(encoding='utf-8')).body:
        if isinstance(node, ast.FunctionDef) and node.name in names:
            node.decorator_list = []
            wanted.append(node)
        elif isinstance(node, ast.Assign) and any(
            isinstance(t, ast.Name) and t.id in names for t in node.targets
        ):
            wanted.append(node)
    mod = ast.fix_missing_locations(ast.Module(body=wanted, type_ignores=[]))
    exec(compile(mod, str(VLANS_PY), 'exec'), bindings)
    return bindings


class SwitchConfigCacheTests(unittest.TestCase):
    def _make_env(self, store=None, hosts=None):
        store = {} if store is None else store
        hosts = ['10.7.99.31', '10.7.99.32'] if hosts is None else hosts

        class FakeSetting:
            def __init__(self, key, value):
                self.key = key
                self.value = value

            @staticmethod
            def get_value(key, default=None):
                obj = store.get(key)
                return obj.value if obj is not None else default

        FakeSetting.query = SimpleNamespace(get=lambda key: store.get(key))

        added = []
        commits = []

        def add(obj):
            added.append(obj)
            store[obj.key] = obj

        fake_db = SimpleNamespace(
            session=SimpleNamespace(
                add=add,
                commit=lambda: commits.append(1),
                rollback=lambda: None,
            )
        )
        bindings = {
            'os': os,
            'json': json,
            'datetime': datetime,
            'timezone': timezone,
            'ZoneInfo': ZoneInfo,
            'Setting': FakeSetting,
            'db': fake_db,
            'get_switch_hosts': lambda: list(hosts),
            'logger': SimpleNamespace(warning=lambda *a, **kw: None),
        }
        return _load_vlans_helpers(bindings), store, commits

    def test_load_returns_none_when_empty(self):
        b, _, _ = self._make_env()
        self.assertIsNone(b['_load_switch_config_cache']())

    def test_save_and_load_preserves_host_order_and_formats_timestamp(self):
        b, store, commits = self._make_env(hosts=['10.7.99.32', '10.7.99.31'])
        iso = '2026-12-05T15:56:12+00:00'
        b['_save_switch_config_cache']({'10.7.99.31': 'cfg1', '10.7.99.32': 'cfg2'}, iso)
        self.assertEqual(len(commits), 1)

        loaded = b['_load_switch_config_cache']()
        self.assertTrue(loaded['cached'])
        self.assertEqual(loaded['fetched_at'], iso)
        self.assertIn('05 Dec 2026', loaded['fetched_at_display'])
        self.assertEqual(list(loaded['configs'].keys()), ['10.7.99.32', '10.7.99.31'])
        self.assertEqual(loaded['configs']['10.7.99.31'], 'cfg1')

        # Updating existing Setting row overwrites in place
        b['_save_switch_config_cache']({'10.7.99.31': 'cfg1-v2'}, '2026-12-05T16:00:00+00:00')
        loaded2 = b['_load_switch_config_cache']()
        self.assertEqual(loaded2['configs']['10.7.99.31'], 'cfg1-v2')
        self.assertEqual(len(commits), 2)


if __name__ == '__main__':
    unittest.main()
