"""Run: python3 -m unittest discover -s tests -p 'test_data_usage.py' -v
No Flask, database, or router required for these focused unit tests.
"""
import ast
import importlib.util
import sys
from datetime import datetime
from pathlib import Path
from types import ModuleType, SimpleNamespace
from unittest import TestCase, main

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / 'captive-portal/app'
TRAFFIC = APP / 'blueprints/admin/traffic.py'
SWEEPERS = APP / 'core/sweepers.py'
NAT_PARSER = ROOT / 'captive-portal/nat-parser/nat-parser.py'


def load_names(filename, names, bindings):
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


class FormatBytesTests(TestCase):
    def setUp(self):
        self.b = load_names(TRAFFIC, {'format_bytes'}, {})

    def test_format_bytes_scales_units(self):
        fmt = self.b['format_bytes']
        self.assertEqual(fmt(0), '0 B')
        self.assertEqual(fmt(512), '512 B')
        self.assertEqual(fmt(1024), '1.00 KB')
        self.assertEqual(fmt(1024 ** 2 * 5), '5.00 MB')
        self.assertEqual(fmt(1024 ** 3 * 2.5), '2.50 GB')
        self.assertEqual(fmt(1024 ** 4), '1.00 TB')
        self.assertEqual(fmt(-10), '0 B')


class ThresholdDecisionTests(TestCase):
    def setUp(self):
        self.b = load_names(SWEEPERS, {'_should_send_data_usage_alert'}, {})
        self.decide = self.b['_should_send_data_usage_alert']

    def test_disabled_or_zero_threshold_never_alerts(self):
        self.assertFalse(self.decide(False, 100.0, 200.0, 0.0, 24.0, 100000.0))
        self.assertFalse(self.decide(True, 0.0, 200.0, 0.0, 24.0, 100000.0))

    def test_below_threshold_does_not_alert(self):
        self.assertFalse(self.decide(True, 100.0, 99.9, 0.0, 24.0, 100000.0))

    def test_at_or_above_threshold_respects_cooldown(self):
        now = 1_000_000.0
        # First alert fires
        self.assertTrue(self.decide(True, 100.0, 100.0, 0.0, 24.0, now))
        # Within 24h cooldown -> suppressed
        self.assertFalse(self.decide(True, 100.0, 150.0, now - 3600.0, 24.0, now))
        # After 24h cooldown -> fires again
        self.assertTrue(self.decide(True, 100.0, 150.0, now - 86401.0, 24.0, now))


class NatParserByteParsingTests(TestCase):
    def _load_parser_class(self):
        fake_pg = ModuleType('psycopg2')
        prev = sys.modules.get('psycopg2')
        sys.modules['psycopg2'] = fake_pg
        try:
            spec = importlib.util.spec_from_file_location('nat_parser_under_test', NAT_PARSER)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            return mod.NATParser
        finally:
            if prev is None:
                sys.modules.pop('psycopg2', None)
            else:
                sys.modules['psycopg2'] = prev

    def test_parse_nat_line_extracts_bytes_sent_and_recv(self):
        NATParser = self._load_parser_class()
        parser = NATParser()
        line = (
            '2026-12-17T19:25:01.123456+00:00 192.168.1.1 NAT-Logger: '
            'SNAT: local_src=10.7.11.30:51234 dst=142.250.180.14:443 '
            'wan_src_port=51234 wan_src_ip=192.168.0.50 event=UPDATE '
            'packets=42 bytes_sent=12345 bytes_recv=987654'
        )
        parsed = parser.parse_nat_line(line)
        self.assertIsNotNone(parsed)
        ts, src_ip, src_port, dst_ip, dst_port, wan_port, event, pkts, bsent, brecv = parsed
        self.assertEqual(src_ip, '10.7.11.30')
        self.assertEqual(src_port, 51234)
        self.assertEqual(dst_ip, '142.250.180.14')
        self.assertEqual(dst_port, 443)
        self.assertEqual(wan_port, 51234)
        self.assertEqual(event, 'UPDATE')
        self.assertEqual(pkts, 42)
        self.assertEqual(bsent, 12345)
        self.assertEqual(brecv, 987654)

    def test_process_nat_entry_keeps_max_cumulative_bytes(self):
        NATParser = self._load_parser_class()
        parser = NATParser()
        t1 = datetime(2026, 12, 17, 19, 25, 0)
        t2 = datetime(2026, 12, 17, 19, 25, 5)
        parser.process_nat_entry(t1, '10.7.11.30', 50000, '1.1.1.1', 443, 50000, 'NEW', 2, 100, 200)
        parser.process_nat_entry(t2, '10.7.11.30', 50000, '1.1.1.1', 443, 50000, 'UPDATE', 10, 5000, 80000)
        sess = parser.active_sessions[('10.7.11.30', 50000, '1.1.1.1', 443)]
        self.assertEqual(sess['bytes_sent'], 5000)
        self.assertEqual(sess['bytes_received'], 80000)


class ViewTrafficPermissionWiringTests(TestCase):
    def test_data_usage_route_requires_view_traffic_permission(self):
        src = TRAFFIC.read_text(encoding='utf-8')
        idx = src.index("def data_usage():")
        header = src[max(0, idx - 200):idx]
        self.assertIn("@traffic_bp.route('/data-usage'", header)
        self.assertIn("@permission_required('view_traffic')", header)

    def test_init_db_sql_includes_nat_session_byte_columns(self):
        init_sql = (ROOT / 'captive-portal/init-db.sql').read_text(encoding='utf-8')
        self.assertIn('bytes_sent BIGINT', init_sql)
        self.assertIn('bytes_received BIGINT', init_sql)
        self.assertIn('CREATE TABLE IF NOT EXISTS data_usage_hourly', init_sql)


class StackedChartBuilderTests(TestCase):
    def setUp(self):
        from datetime import timedelta
        self.b = load_names(
            TRAFFIC,
            {
                'DATA_USAGE_GRANULARITIES',
                '_USER_SERIES_COLORS',
                '_OTHER_USERS_COLOR',
                '_UNTRACKED_COLOR',
                '_bucket_sequence',
                '_format_bucket_label',
                'build_stacked_usage_chart',
            },
            {'datetime': datetime, 'timedelta': timedelta},
        )
        self.build = self.b['build_stacked_usage_chart']

    def test_all_granularities_produce_expected_bucket_counts(self):
        now = datetime(2026, 12, 18, 8, 30, 0)
        expected = {'hourly': 24, 'daily': 30, 'weekly': 12, 'monthly': 12, 'yearly': 5}
        for gran, count in expected.items():
            chart = self.build([], gran, now)
            self.assertEqual(chart['granularity'], gran)
            self.assertEqual(len(chart['buckets']), count)

    def test_stacks_top_users_other_and_untracked_separately(self):
        now = datetime(2026, 12, 18, 8, 30, 0)
        bucket = datetime(2026, 12, 18, 0, 0, 0)
        rows = [
            {'bucket': bucket, 'user_id': 1, 'user_email': 'a@op.org', 'user_name': 'Alice', 'upload_bytes': 100, 'download_bytes': 900},
            {'bucket': bucket, 'user_id': 2, 'user_email': 'b@op.org', 'user_name': 'Bob', 'upload_bytes': 50, 'download_bytes': 450},
            {'bucket': bucket, 'user_id': 3, 'user_email': 'c@op.org', 'user_name': 'Carol', 'upload_bytes': 20, 'download_bytes': 80},
            {'bucket': bucket, 'user_id': 0, 'user_email': '', 'user_name': '', 'upload_bytes': 300, 'download_bytes': 1700},
        ]
        chart = self.build(rows, 'daily', now, max_named_users=2)
        keys = [s['key'] for s in chart['series']]
        self.assertEqual(keys, ['u:1', 'u:2', 'other', 'untracked'])
        today_bar = chart['buckets'][-1]
        self.assertEqual(today_bar['total'], 3600)
        self.assertEqual(today_bar['segments']['untracked']['total'], 2000)
        self.assertEqual(today_bar['segments']['other']['total'], 100)


if __name__ == '__main__':
    main()
