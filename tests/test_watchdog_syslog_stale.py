"""Run: python3 -m unittest discover -s tests -p 'test_watchdog_syslog_stale.py' -v
No Docker, database, or network services required.
"""
import ast
import logging
import os
import time
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase, main

ROOT = Path(__file__).resolve().parents[1]
WATCHDOG_PY = ROOT / 'watchdog/watchdog.py'


def _load_watchdog_fns():
    tree = ast.parse(WATCHDOG_PY.read_text(encoding='utf-8'))
    wanted = {'_check_state', '_hint', 'check_syslog_stale'}
    nodes = [
        n for n in tree.body
        if isinstance(n, ast.FunctionDef) and n.name in wanted
    ]
    ns = {'os': os, 'time': time, 'log': logging.getLogger('test_watchdog_syslog')}
    exec(
        compile(ast.fix_missing_locations(ast.Module(body=nodes, type_ignores=[])), str(WATCHDOG_PY), 'exec'),
        ns,
    )
    return ns['check_syslog_stale']


check_syslog_stale = _load_watchdog_fns()


class WatchdogSyslogStaleTests(TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.log_path = os.path.join(self.tmp.name, 'remote-syslog.log')
        Path(self.log_path).write_text('line\n', encoding='utf-8')
        self.stale_sec = 14400
        self.cfg = {
            'syslog_log_path': self.log_path,
            'syslog_stale_sec': self.stale_sec,
        }

    def tearDown(self):
        self.tmp.cleanup()

    def _set_mtime_age(self, age_sec):
        ts = time.time() - age_sec
        os.utime(self.log_path, (ts, ts))

    def test_suppresses_alert_when_syslog_and_dns_both_stale(self):
        self._set_mtime_age(self.stale_sec + 600)
        state = {'health': {'last_dns_lookup_age_sec': self.stale_sec + 120}}
        alerts = check_syslog_stale(self.cfg, state)
        self.assertEqual(alerts, [])
        self.assertFalse(state['syslog_stale'].get('alerting'))

    def test_suppresses_alert_when_dns_age_unknown(self):
        self._set_mtime_age(self.stale_sec + 600)
        state = {'health': {'last_dns_lookup_age_sec': None}}
        alerts = check_syslog_stale(self.cfg, state)
        self.assertEqual(alerts, [])
        self.assertFalse(state['syslog_stale'].get('alerting'))

    def test_alerts_when_syslog_stale_but_dns_active_and_recovers(self):
        self._set_mtime_age(self.stale_sec + 600)
        state = {'health': {'last_dns_lookup_age_sec': 125}}
        alerts = check_syslog_stale(self.cfg, state)
        self.assertEqual(len(alerts), 1)
        self.assertIn('while DNS lookups are still being recorded', alerts[0])
        self.assertIn('2 minute(s) ago', alerts[0])
        self.assertTrue(state['syslog_stale']['alerting'])

        # Recovery once remote-syslog.log updates again
        self._set_mtime_age(5)
        rec = check_syslog_stale(self.cfg, state)
        self.assertEqual(len(rec), 1)
        self.assertTrue(rec[0].startswith('RECOVERED:'))
        self.assertFalse(state['syslog_stale']['alerting'])

    def test_missing_file_still_alerts_even_when_dns_idle(self):
        os.unlink(self.log_path)
        state = {'health': {'last_dns_lookup_age_sec': self.stale_sec + 999}}
        alerts = check_syslog_stale(self.cfg, state)
        self.assertEqual(len(alerts), 1)
        self.assertIn('not found', alerts[0])


if __name__ == '__main__':
    main()
