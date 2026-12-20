"""Run: python3 -m unittest discover -s tests -p 'test_firmware_stream_resilience.py' -v
No Flask, database, or network services required.
"""
import ast
import logging
import queue
import subprocess
import sys
import threading
from datetime import datetime, timedelta
from pathlib import Path
from unittest import TestCase, main

ROOT = Path(__file__).resolve().parents[1]
FIRMWARE_PY = ROOT / 'captive-portal/app/blueprints/admin/firmware.py'
NAT_PARSER_PY = ROOT / 'captive-portal/nat-parser/nat-parser.py'
DNS_PARSER_PY = ROOT / 'captive-portal/dns-parser/dns-parser.py'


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


def extract_method(filename, class_name, method_name, bindings):
    tree = ast.parse(filename.read_text(encoding='utf-8'))
    cls_node = next(
        n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == class_name
    )
    fn_node = next(
        n for n in cls_node.body
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name == method_name
    )
    fn_node.decorator_list = []
    exec(
        compile(ast.fix_missing_locations(ast.Module(body=[fn_node], type_ignores=[])), str(filename), 'exec'),
        bindings,
    )
    return bindings[method_name]


_migration_env = extract_function(FIRMWARE_PY, '_migration_env', {})
_stream_subprocess = extract_function(
    FIRMWARE_PY,
    '_stream_subprocess',
    {'subprocess': subprocess, 'queue': queue, 'threading': threading},
)


class _FakeCursor:
    def __init__(self, rows=None, one=None):
        self._rows = rows if rows is not None else []
        self._one = one

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def execute(self, sql, params=None):
        pass

    def fetchall(self):
        return self._rows

    def fetchone(self):
        return self._one


class _FakeConn:
    def __init__(self, cursor):
        self._cursor = cursor
        self.commits = 0
        self.rollbacks = 0

    def cursor(self):
        return self._cursor

    def commit(self):
        self.commits += 1

    def rollback(self):
        self.rollbacks += 1


class FirmwareStreamResilienceTests(TestCase):
    def test_migration_env_sets_lock_timeout_without_clobbering_pgoptions(self):
        env1 = _migration_env({'DATABASE_URL': 'postgres://x'})
        self.assertEqual(env1['PGOPTIONS'], '-c lock_timeout=30s')

        env2 = _migration_env({'PGOPTIONS': '-c statement_timeout=60s'}, lock_timeout='15s')
        self.assertEqual(env2['PGOPTIONS'], '-c statement_timeout=60s -c lock_timeout=15s')

        env3 = _migration_env({'PGOPTIONS': '-c lock_timeout=5s'})
        self.assertEqual(env3['PGOPTIONS'], '-c lock_timeout=5s')

    def test_stream_subprocess_emits_keepalive_during_silent_wait(self):
        gen = _stream_subprocess(
            [sys.executable, '-c', 'import time; print("start", flush=True); time.sleep(0.15); print("done", flush=True)'],
            keepalive_interval=0.05,
        )
        chunks = []
        rc = None
        try:
            while True:
                chunks.append(next(gen))
        except StopIteration as stop:
            rc = stop.value

        self.assertEqual(rc, 0)
        self.assertIn('data: start\n\n', chunks)
        self.assertIn('data: done\n\n', chunks)
        self.assertIn(': keepalive\n\n', chunks)

    def test_nat_parser_load_routers_commits_read_transaction(self):
        load_routers = extract_method(
            NAT_PARSER_PY,
            'NATParser',
            'load_routers',
            {'datetime': datetime, 'logger': logging.getLogger('test_nat')},
        )
        conn = _FakeConn(_FakeCursor(rows=[(1, 'ISP1', 'udm', '10.0.0.0/24', '10.0.0.1')]))

        class Dummy:
            db_conn = conn
            cached_routers = []
            router_ip_to_id = {}
            last_router_sync = None

        d = Dummy()
        load_routers(d)
        self.assertEqual(conn.commits, 1)
        self.assertEqual(d.router_ip_to_id, {'10.0.0.1': 1})

    def test_dns_parser_store_dns_resolution_commits_on_dedup_skip(self):
        store_dns = extract_method(
            DNS_PARSER_PY,
            'DNSParser',
            'store_dns_resolution',
            {
                'datetime': datetime,
                'DEDUP_THRESHOLD_HOURS': 12,
                'logger': logging.getLogger('test_dns'),
            },
        )
        recent = datetime.now() - timedelta(minutes=5)
        conn = _FakeConn(_FakeCursor(one=(42, recent, 3)))

        class Dummy:
            db_conn = conn

        store_dns(Dummy(), 'example.com', '93.184.216.34')
        self.assertEqual(conn.commits, 1)


if __name__ == '__main__':
    main()
