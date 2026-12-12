"""Run: python3 -m unittest discover -s tests -p 'test_switch_health_cache.py' -v
No Flask, database, or network services required for these focused unit tests.
"""
import ast
import json
import logging
import os
import re
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest import TestCase, main
from zoneinfo import ZoneInfo

ROOT = Path(__file__).resolve().parents[1]
SWITCH_HEALTH_PY = ROOT / 'captive-portal/app/blueprints/admin/switch_health.py'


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


_SECTION_CMD_MAP = {
    'power': 'power',
    'fan': 'fan',
    'environment': 'environment',
}
_SUMMARY_CMDS = ('device', 'cpu-usage', 'memory', 'version')
_SECTION_HEADER_RE = re.compile(
    r'^(?:[^\n]*?[>\]])?\s*display\s+(power|fan|environment|device|cpu-usage|memory|version)\s*$',
    re.IGNORECASE | re.MULTILINE,
)

_parse_combined = extract_function(
    SWITCH_HEALTH_PY,
    '_parse_combined_health_output',
    {
        're': re,
        '_SECTION_CMD_MAP': _SECTION_CMD_MAP,
        '_SUMMARY_CMDS': _SUMMARY_CMDS,
        '_SECTION_HEADER_RE': _SECTION_HEADER_RE,
    },
)
_format_ts = extract_function(
    SWITCH_HEALTH_PY,
    '_format_health_timestamp',
    {'os': os, 'datetime': datetime, 'timezone': timezone, 'ZoneInfo': ZoneInfo},
)

SAMPLE_COMBINED = """<Oxf-01>screen-length disable
% Screen-length disabled.
<Oxf-01>display power
 Slot 1
 PowerID  State   Mode  Current(A)  Voltage(V)  Power(W)
 1        Normal  AC    0.50        12.00       6.00
<Oxf-01>display fan
 Slot 1:
 Fan 1:
 State : Normal
<Oxf-01>display environment
 Slot  Sensor    Temperature  Lower  Warning  Alarm  Shutdown
 1     hotspot1  45           0      95       105    NA
<Oxf-01>display device
 Slot  Type          State    Subslot  Soft Ver
 1     5130-48G-PoE  Master   0        Release 3507P18
<Oxf-01>display cpu-usage
 Slot 1 CPU 0 CPU usage:
   5% in last 5 seconds
<Oxf-01>display memory
 Memory statistics are measured in KB:
   Total: 524288  Used: 210000  Free: 314288
<Oxf-01>display version
 HPE Comware Software, Version 7.1.070, Release 3507P18
<Oxf-01>quit
"""


class SwitchHealthCacheTests(TestCase):
    def test_parse_combined_output_extracts_all_four_sections(self):
        parsed = _parse_combined(SAMPLE_COMBINED)
        self.assertIn('PowerID', parsed['power'])
        self.assertIn('Fan 1:', parsed['fan'])
        self.assertIn('hotspot1', parsed['environment'])
        self.assertIn('=== display device ===', parsed['diagnostic'])
        self.assertIn('=== display cpu-usage ===', parsed['diagnostic'])
        self.assertIn('=== display memory ===', parsed['diagnostic'])
        self.assertIn('=== display version ===', parsed['diagnostic'])
        self.assertNotIn('<Oxf-01>quit', parsed['diagnostic'])

    def test_single_ssh_per_switch_and_persistent_cache_fallback(self):
        store = {}
        ssh_calls = []

        class FakeSetting:
            def __init__(self, key, value):
                self.key = key
                self.value = value

            query = SimpleNamespace(
                get=lambda k: SimpleNamespace(key=k, value=store[k]) if k in store else None
            )

            @staticmethod
            def get_value(k, default=None):
                return store.get(k, default)

        class FakeSession:
            def add(self, obj):
                store[obj.key] = obj.value
            def commit(self):
                pass
            def rollback(self):
                pass

        # Let _save_switch_health_cache update store even on existing key
        def _save(switches, fetched_at_iso):
            store['switch_health_cache'] = json.dumps({'fetched_at': fetched_at_iso, 'switches': switches})

        def _load():
            raw = store.get('switch_health_cache')
            if not raw:
                return None
            p = json.loads(raw)
            return {
                'cached': True,
                'fetched_at': p['fetched_at'],
                'fetched_at_display': _format_ts(p['fetched_at']),
                'timestamp': _format_ts(p['fetched_at']),
                'switches': p['switches'],
                'errors': {},
            }

        fail_hosts = set()

        def fake_run_switch_command(host, cmd, **kw):
            ssh_calls.append((host, cmd, kw.get('timeout')))
            if host in fail_hosts:
                return None
            return SAMPLE_COMBINED

        req_args = {}
        bindings = {
            'os': os,
            'json': json,
            'logger': logging.getLogger('test_switch_health'),
            'datetime': datetime,
            'timezone': timezone,
            'ThreadPoolExecutor': ThreadPoolExecutor,
            'as_completed': as_completed,
            'request': SimpleNamespace(args=req_args),
            'jsonify': lambda payload: payload,
            'get_switch_hosts': lambda: ['10.8.99.24', '10.8.99.25'],
            'run_switch_command': fake_run_switch_command,
            '_parse_combined_health_output': _parse_combined,
            '_load_switch_health_cache': _load,
            '_save_switch_health_cache': _save,
            '_format_health_timestamp': _format_ts,
            'Setting': FakeSetting,
            'db': SimpleNamespace(session=FakeSession()),
        }
        health_data = extract_function(SWITCH_HEALTH_PY, 'switch_health_data', bindings)

        # 1. Live fetch uses exactly 1 SSH call per switch and populates cache
        res1 = health_data()
        self.assertFalse(res1['cached'])
        self.assertEqual(len(ssh_calls), 2)
        self.assertEqual(sorted(h for h, _, _ in ssh_calls), ['10.8.99.24', '10.8.99.25'])
        self.assertEqual(res1['errors'], {})
        self.assertIn('PowerID', res1['switches']['10.8.99.24']['power'])

        # 2. ?cached=1 returns cached snapshot without touching SSH
        ssh_calls.clear()
        req_args['cached'] = '1'
        res_cached = health_data()
        self.assertTrue(res_cached['cached'])
        self.assertEqual(ssh_calls, [])
        self.assertIn('10.8.99.24', res_cached['switches'])

        # 3. Live refresh when one switch fails preserves its cached output and records error
        req_args.clear()
        fail_hosts.add('10.8.99.24')
        res2 = health_data()
        self.assertIn('10.8.99.24', res2['errors'])
        self.assertNotIn('10.8.99.25', res2['errors'])
        self.assertIn('PowerID', res2['switches']['10.8.99.24']['power'])


if __name__ == '__main__':
    main()
