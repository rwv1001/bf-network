"""Unit tests for bf-central/central-api/site_monitor.py."""

import contextlib
import importlib.util
import os
import sys
import tempfile
import types
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

import requests

SITE_MONITOR_PATH = Path(__file__).resolve().parent.parent / "bf-central" / "central-api" / "site_monitor.py"


def _load_site_monitor():
    # Stub flask and models so site_monitor.py can be imported without Flask installed.
    fake_flask = types.ModuleType("flask")

    class _FakeBlueprint:
        def __init__(self, name, import_name):
            self.name = name
            self.routes = {}

        def route(self, rule, methods=None):
            def deco(fn):
                self.routes[(rule, tuple(methods or ["GET"]))] = fn
                return fn
            return deco

    fake_flask.Blueprint = _FakeBlueprint
    fake_flask.jsonify = lambda obj: obj
    fake_flask.request = types.SimpleNamespace(headers={})

    fake_models = types.ModuleType("models")

    class _FakeSiteQuery:
        rows = []

        def filter_by(self, **kwargs):
            return self

        def order_by(self, *args):
            return self

        def all(self):
            return list(self.rows)

    class _FakeSite:
        site_id = "site_id"
        query = _FakeSiteQuery()

    fake_models.Site = _FakeSite

    prev_flask = sys.modules.get("flask")
    prev_models = sys.modules.get("models")
    sys.modules["flask"] = fake_flask
    sys.modules["models"] = fake_models
    try:
        spec = importlib.util.spec_from_file_location("bf_central_site_monitor", SITE_MONITOR_PATH)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod, _FakeSite
    finally:
        if prev_flask is None:
            sys.modules.pop("flask", None)
        else:
            sys.modules["flask"] = prev_flask
        if prev_models is None:
            sys.modules.pop("models", None)
        else:
            sys.modules["models"] = prev_models


class _FakeApp:
    @contextlib.contextmanager
    def app_context(self):
        yield


class SiteMonitorTests(unittest.TestCase):
    def setUp(self):
        self.mod, self.FakeSite = _load_site_monitor()
        self.tmpdir = tempfile.TemporaryDirectory()
        self.state_file = os.path.join(self.tmpdir.name, "site_monitor_state.json")
        self.app = _FakeApp()
        self.FakeSite.query.rows = [
            types.SimpleNamespace(
                site_id="oxford",
                display_name="Oxford",
                api_url="https://oxford.example.org",
                last_seen_at=datetime(2026, 12, 14, 12, 0, tzinfo=timezone.utc),
            )
        ]
        self.cfg = {
            "enabled": True,
            "interval_sec": 60,
            "timeout_sec": 10,
            "fail_threshold": 3,
            "state_file": self.state_file,
            "graph_tenant_id": "tid",
            "graph_client_id": "cid",
            "graph_client_secret": "sec",
            "graph_from_email": "noreply@example.org",
            "recipients": ["admin@example.org"],
            "central_domain": "central.example.org",
        }

    def tearDown(self):
        self.tmpdir.cleanup()

    def test_transient_failures_below_threshold_do_not_alert(self):
        with mock.patch.object(self.mod, "send_email", return_value=(True, None)) as m_email:
            with mock.patch.object(self.mod, "probe_site", return_value=(False, "Timed out after 10s")):
                self.mod.run_check_cycle(self.app, cfg=self.cfg, force=True)
                self.mod.run_check_cycle(self.app, cfg=self.cfg, force=True)
            m_email.assert_not_called()

            with mock.patch.object(self.mod, "probe_site", return_value=(True, None)):
                state = self.mod.run_check_cycle(self.app, cfg=self.cfg, force=True)
            m_email.assert_not_called()
            self.assertEqual(state["sites"]["oxford"]["status"], "up")
            self.assertEqual(state["sites"]["oxford"]["fail_count"], 0)

    def test_down_alert_at_threshold_no_duplicates_and_recovery_email(self):
        sent = []

        def _record_email(cfg, subject, body):
            sent.append((subject, body))
            return True, None

        with mock.patch.object(self.mod, "send_email", side_effect=_record_email):
            with mock.patch.object(self.mod, "probe_site", return_value=(False, "Connection refused")):
                self.mod.run_check_cycle(self.app, cfg=self.cfg, force=True)
                self.mod.run_check_cycle(self.app, cfg=self.cfg, force=True)
                self.assertEqual(len(sent), 0)

                # 3rd failure triggers DOWN alert
                state = self.mod.run_check_cycle(self.app, cfg=self.cfg, force=True)
                self.assertEqual(len(sent), 1)
                self.assertIn("ALERT: Site DOWN", sent[0][0])
                self.assertIn("Oxford", sent[0][0])
                self.assertIn("Connection refused", sent[0][1])
                self.assertEqual(state["sites"]["oxford"]["status"], "down")
                self.assertTrue(state["sites"]["oxford"]["alerted_down"])

                # 4th failure does not duplicate the alert
                self.mod.run_check_cycle(self.app, cfg=self.cfg, force=True)
                self.assertEqual(len(sent), 1)

            # Recovery sends RECOVERED email and resets state
            with mock.patch.object(self.mod, "probe_site", return_value=(True, None)):
                state = self.mod.run_check_cycle(self.app, cfg=self.cfg, force=True)
            self.assertEqual(len(sent), 2)
            self.assertIn("RECOVERED: Site UP", sent[1][0])
            self.assertIn("Outage Duration", sent[1][1])
            self.assertEqual(state["sites"]["oxford"]["status"], "up")
            self.assertFalse(state["sites"]["oxford"]["alerted_down"])

    def test_failed_down_email_retries_next_cycle(self):
        with mock.patch.object(self.mod, "probe_site", return_value=(False, "HTTP 502")):
            with mock.patch.object(self.mod, "send_email", return_value=(False, "Graph 503")) as m_email:
                for _ in range(3):
                    state = self.mod.run_check_cycle(self.app, cfg=self.cfg, force=True)
                self.assertEqual(m_email.call_count, 1)
                self.assertFalse(state["sites"]["oxford"]["alerted_down"])

            with mock.patch.object(self.mod, "send_email", return_value=(True, None)) as m_email:
                state = self.mod.run_check_cycle(self.app, cfg=self.cfg, force=True)
                self.assertEqual(m_email.call_count, 1)
                self.assertTrue(state["sites"]["oxford"]["alerted_down"])

    def test_interval_guard_prevents_duplicate_worker_run(self):
        with mock.patch.object(self.mod, "probe_site", return_value=(True, None)) as m_probe:
            first = self.mod.run_check_cycle(self.app, cfg=self.cfg, force=False)
            second = self.mod.run_check_cycle(self.app, cfg=self.cfg, force=False)
            self.assertIsNotNone(first)
            self.assertIsNone(second)
            self.assertEqual(m_probe.call_count, 1)

    def test_probe_site_statuses(self):
        ok_resp = mock.Mock(status_code=200)
        ok_resp.json.return_value = {"status": "healthy"}
        with mock.patch.object(self.mod.requests, "get", return_value=ok_resp):
            self.assertEqual(self.mod.probe_site("https://s.example.org/", 5), (True, None))

        unhealthy_200 = mock.Mock(status_code=200)
        unhealthy_200.json.return_value = {"status": "unhealthy", "db": "error"}
        with mock.patch.object(self.mod.requests, "get", return_value=unhealthy_200):
            up, err = self.mod.probe_site("https://s.example.org", 5)
            self.assertFalse(up)
            self.assertIn("unhealthy", err)

        err_502 = mock.Mock(status_code=502, text="Bad Gateway")
        err_502.json.side_effect = ValueError("not json")
        with mock.patch.object(self.mod.requests, "get", return_value=err_502):
            up, err = self.mod.probe_site("https://s.example.org", 5)
            self.assertFalse(up)
            self.assertIn("HTTP 502", err)

        with mock.patch.object(self.mod.requests, "get", side_effect=requests.exceptions.Timeout()):
            up, err = self.mod.probe_site("https://s.example.org", 5)
            self.assertFalse(up)
            self.assertIn("Timed out", err)


if __name__ == "__main__":
    unittest.main()
