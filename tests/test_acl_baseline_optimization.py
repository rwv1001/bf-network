"""Run: python3 -m unittest discover -s tests -p 'test_acl_baseline_optimization.py' -v
No Flask, database, or network services required for these focused unit tests.
"""
import ast
import hashlib
import json
import logging
import os
import re
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import TestCase, main

ROOT = Path(__file__).resolve().parents[1]
NETWORK_PY = ROOT / 'captive-portal/app/core/network.py'
BASELINE_SH = ROOT / 'scripts/hp5130-acl-baseline.sh'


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


_parse_switch = extract_function(
    NETWORK_PY, 'parse_switch_isp_routers', {'re': re, 'datetime': datetime}
)
_compute_fp = extract_function(
    NETWORK_PY, '_compute_acl_baseline_fingerprint', {'hashlib': hashlib, 'json': json, 'os': os}
)


class AclBaselineOptimizationTests(TestCase):
    def test_parse_switch_extracts_acl_3001_rules(self):
        cfg = """
#
acl advanced 3001
 description PBR-local-traffic-normal-routing
 rule 10 permit ip source 10.7.0.0 0.0.255.255 destination 10.7.0.0 0.0.255.255
 rule 20 permit ip source 10.7.0.0 0.0.255.255 destination 192.168.1.0 0.0.0.255
 rule 40 permit ip source 192.168.1.0 0.0.0.255 destination 10.7.0.0 0.0.255.255
#
acl advanced 3951
 rule 5 permit ip source 10.7.99.4 0
#
"""
        parsed = _parse_switch(cfg)
        self.assertEqual(parsed['acl_3001_rules'], [10, 20, 40])

    def test_baseline_script_updates_acl_3001_in_place(self):
        text = BASELINE_SH.read_text(encoding='utf-8')
        self.assertNotIn('emit("undo acl advanced 3001")', text)
        self.assertNotIn("emit('undo acl advanced 3001')", text)
        self.assertIn('existing_acl_3001_rules', text)
        res = subprocess.run(['bash', '-n', str(BASELINE_SH)], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stderr)

    def test_fingerprint_ignores_generated_at_and_detects_real_changes(self):
        with TemporaryDirectory() as tmp:
            p = Path(tmp) / 'policy.json'
            k = Path(tmp) / 'dhcp4.json'
            s = Path(tmp) / 'baseline.sh'

            p.write_text(json.dumps({'generated_at': '2026-01-01T00:00:00Z', 'vlans': [10]}))
            k.write_text(json.dumps({'Dhcp4': {'subnet4': [{'id': 10, 'subnet': '10.7.10.0/24', 'pools': []}]}}))
            s.write_text('#!/bin/bash\necho v1\n')

            fp1 = _compute_fp(str(p), str(s), str(k))
            p.write_text(json.dumps({'generated_at': '2026-12-12T16:00:00Z', 'vlans': [10]}))
            fp2 = _compute_fp(str(p), str(s), str(k))
            self.assertEqual(fp1, fp2)

            # Policy change -> different fingerprint
            p.write_text(json.dumps({'generated_at': '2026-12-12T16:00:00Z', 'vlans': [10, 20]}))
            fp3 = _compute_fp(str(p), str(s), str(k))
            self.assertNotEqual(fp1, fp3)

            # Script change -> different fingerprint
            s.write_text('#!/bin/bash\necho v2\n')
            fp4 = _compute_fp(str(p), str(s), str(k))
            self.assertNotEqual(fp3, fp4)

    def test_reset_acl_baseline_skips_unchanged_and_pushes_in_parallel(self):
        with TemporaryDirectory() as tmp:
            p = Path(tmp) / 'policy.json'
            c = Path(tmp) / 'current.json'
            s = Path(tmp) / 'baseline.sh'
            s.write_text('#!/bin/bash\nexit 0\n')
            p.write_text(json.dumps({'vlans': [10]}))

            settings = {}
            pushed_hosts = []
            active_lock = threading.Lock()
            active = {'now': 0, 'max': 0}

            class FakeSetting:
                @staticmethod
                def get_value(k, default=None):
                    return settings.get(k, default)
                @staticmethod
                def set_value(k, v):
                    settings[k] = v

            def fake_run(cmd, **kw):
                host = kw['env']['SWITCH_HOSTS']
                with active_lock:
                    active['now'] += 1
                    active['max'] = max(active['max'], active['now'])
                time.sleep(0.05)
                with active_lock:
                    active['now'] -= 1
                    pushed_hosts.append(host)
                return SimpleNamespace(returncode=0, stdout='', stderr='')

            prev_env = {k: os.environ.get(k) for k in ('ACL_BASELINE_SCRIPT', 'HP5130_POLICY_PATH', 'HP5130_CURRENT_CONFIG_PATH')}
            os.environ['ACL_BASELINE_SCRIPT'] = str(s)
            os.environ['HP5130_POLICY_PATH'] = str(p)
            os.environ['HP5130_CURRENT_CONFIG_PATH'] = str(c)

            fake_core_switch = SimpleNamespace(
                get_switch_hosts=lambda: ['10.7.99.31', '10.7.99.32', '10.7.99.33'],
                run_switch_command=lambda host, cmd, **kw: 'acl advanced 3001\n rule 10 permit ip\n#',
            )
            fake_core_policy = SimpleNamespace(write_hp5130_policy_file=lambda path: path)
            fake_models = SimpleNamespace(Setting=FakeSetting)
            saved_mods = {m: sys.modules.get(m) for m in ('core.switch', 'core.hp5130_policy', 'models')}
            sys.modules['core.switch'] = fake_core_switch
            sys.modules['core.hp5130_policy'] = fake_core_policy
            sys.modules['models'] = fake_models

            try:
                reset_fn = extract_function(
                    NETWORK_PY,
                    'reset_acl_baseline',
                    {
                        'os': os,
                        'json': json,
                        'logger': logging.getLogger('test_baseline'),
                        'ThreadPoolExecutor': ThreadPoolExecutor,
                        'as_completed': as_completed,
                        'parse_switch_isp_routers': _parse_switch,
                        '_compute_acl_baseline_fingerprint': _compute_fp,
                        '_make_script_env': lambda h: {'SWITCH_HOSTS': h},
                        'subprocess': SimpleNamespace(run=fake_run, TimeoutExpired=subprocess.TimeoutExpired),
                        'db': SimpleNamespace(session=SimpleNamespace(commit=lambda: None, rollback=lambda: None)),
                    },
                )

                # First force=False run: no stored fingerprints -> pushes all 3 in parallel
                self.assertTrue(reset_fn(force=False))
                self.assertEqual(sorted(pushed_hosts), ['10.7.99.31', '10.7.99.32', '10.7.99.33'])
                self.assertGreaterEqual(active['max'], 2)

                # Second force=False run with nothing changed -> skips all 3
                pushed_hosts.clear()
                self.assertTrue(reset_fn(force=False))
                self.assertEqual(pushed_hosts, [])

                # Explicit force=True -> pushes all 3 again
                self.assertTrue(reset_fn(force=True))
                self.assertEqual(sorted(pushed_hosts), ['10.7.99.31', '10.7.99.32', '10.7.99.33'])
            finally:
                for k, v in prev_env.items():
                    if v is None:
                        os.environ.pop(k, None)
                    else:
                        os.environ[k] = v
                for m, mod in saved_mods.items():
                    if mod is None:
                        sys.modules.pop(m, None)
                    else:
                        sys.modules[m] = mod


SWITCH_PORTS_PY = ROOT / 'captive-portal/app/blueprints/admin/switch_ports.py'


class ApPoeFingerprintTests(TestCase):
    def test_refresh_ap_poe_skips_unchanged_and_pushes_on_change(self):
        store = {}
        pushed = []
        poe_state = {'enabled': True}

        class FakeSetting:
            @staticmethod
            def get_value(k, default=None):
                return store.get(k, default)
            @staticmethod
            def set_value(k, v):
                store[k] = v

        rows = [
            ('10.7.99.31', 'GE1/0/3', 'ap', 'AP-1'),
            ('10.7.99.32', 'GE1/0/7', 'ap', 'AP-2'),
        ]

        class FakeSession:
            def execute(self, stmt, params=None):
                return SimpleNamespace(fetchall=lambda: list(rows))
            def commit(self):
                pass
            def rollback(self):
                pass

        saved_models = sys.modules.get('models')
        sys.modules['models'] = SimpleNamespace(Setting=FakeSetting)
        try:
            refresh_fn = extract_function(
                SWITCH_PORTS_PY,
                'refresh_ap_poe',
                {
                    'db': SimpleNamespace(session=FakeSession()),
                    'text': lambda s: s,
                    'logger': logging.getLogger('test_ap_poe'),
                    '_build_port_config': lambda port, role, desc, switch_host=None: (
                        f"interface {port}\n{'poe enable' if poe_state['enabled'] else 'undo poe enable'}\n"
                    ),
                    'run_switch_command': lambda host, cmds: pushed.append((host, cmds)) or 'ok',
                },
            )

            # First run: no fingerprints -> pushes both AP ports
            s1 = refresh_fn(force=False)
            self.assertEqual(s1, {'pushed': 2, 'skipped': 0, 'failed': 0})
            self.assertEqual(len(pushed), 2)

            # Second run with unchanged config -> skips both
            pushed.clear()
            s2 = refresh_fn(force=False)
            self.assertEqual(s2, {'pushed': 0, 'skipped': 2, 'failed': 0})
            self.assertEqual(pushed, [])

            # Change SWITCH_POE -> pushes both again
            poe_state['enabled'] = False
            s3 = refresh_fn(force=False)
            self.assertEqual(s3, {'pushed': 2, 'skipped': 0, 'failed': 0})
            self.assertEqual(len(pushed), 2)
        finally:
            if saved_models is None:
                sys.modules.pop('models', None)
            else:
                sys.modules['models'] = saved_models


if __name__ == '__main__':
    main()
