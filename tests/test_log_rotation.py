"""Dependency-free tests for size-based log rotation helpers."""

import gzip
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SYSLOG_ENTRYPOINT = REPO_ROOT / "syslog-container" / "entrypoint.sh"
PORT_LOOKUP_SCRIPT = REPO_ROOT / "scripts" / "hp5130-port-lookup.sh"


class TestSyslogLogRotation(unittest.TestCase):
    def test_skips_rotation_below_threshold(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "remote-syslog.log"
            log.write_text("small log\n")
            marker = Path(tmp) / "reopened"

            env = {
                **os.environ,
                "SYSLOG_LOG_FILE": str(log),
                "SYSLOG_LOG_MAX_BYTES": "1024",
                "SYSLOG_LOG_KEEP": "3",
                "SYSLOG_REOPEN_CMD": f"touch {marker}",
            }
            res = subprocess.run(
                [str(SYSLOG_ENTRYPOINT), "--rotate-once"],
                env=env,
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertEqual(res.returncode, 0)
            self.assertEqual(log.read_text(), "small log\n")
            self.assertFalse(marker.exists())
            self.assertFalse((Path(tmp) / "remote-syslog.log.1.gz").exists())

    def test_rotates_compresses_reopens_and_enforces_keep(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "remote-syslog.log"
            marker = Path(tmp) / "reopened"

            env = {
                **os.environ,
                "SYSLOG_LOG_FILE": str(log),
                "SYSLOG_LOG_MAX_BYTES": "10",
                "SYSLOG_LOG_KEEP": "2",
                "SYSLOG_REOPEN_CMD": f"touch {marker}",
            }

            for idx in range(1, 4):
                log.write_text(f"generation-{idx}-payload\n")
                if marker.exists():
                    marker.unlink()
                subprocess.run(
                    [str(SYSLOG_ENTRYPOINT), "--rotate-once"],
                    env=env,
                    capture_output=True,
                    text=True,
                    check=True,
                )
                self.assertTrue(marker.exists(), "reopen command must be invoked")
                self.assertTrue(log.exists(), "active log file must be pre-created")
                self.assertEqual(log.stat().st_size, 0)
                self.assertEqual(log.stat().st_mode & 0o777, 0o644)

            gz1 = Path(tmp) / "remote-syslog.log.1.gz"
            gz2 = Path(tmp) / "remote-syslog.log.2.gz"
            gz3 = Path(tmp) / "remote-syslog.log.3.gz"
            self.assertTrue(gz1.exists())
            self.assertTrue(gz2.exists())
            self.assertFalse(gz3.exists(), "archives beyond KEEP must not accumulate")
            self.assertEqual(gzip.decompress(gz1.read_bytes()).decode(), "generation-3-payload\n")
            self.assertEqual(gzip.decompress(gz2.read_bytes()).decode(), "generation-2-payload\n")


class TestPortLookupLogRotation(unittest.TestCase):
    def test_rotates_port_lookup_log_above_threshold(self):
        # Extract rotate_port_lookup_log from scripts/hp5130-port-lookup.sh and run it
        src = PORT_LOOKUP_SCRIPT.read_text()
        start = src.index("rotate_port_lookup_log() {")
        end = src.index("\nrotate_port_lookup_log\n", start)
        func_body = src[start:end]

        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "hp5130-port-lookup.log"
            script = f"set -eu\n{func_body}\nrotate_port_lookup_log\n"
            env = {
                **os.environ,
                "LOG_FILE": str(log),
                "PORT_LOOKUP_LOG_MAX_BYTES": "10",
                "PORT_LOOKUP_LOG_KEEP": "2",
            }

            for idx in range(1, 4):
                log.write_text(f"lookup-{idx}-content\n")
                subprocess.run(["sh", "-c", script], env=env, check=True)
                self.assertFalse(log.exists())
                self.assertFalse((Path(tmp) / "hp5130-port-lookup.log.rotate.lock").exists())

            gz1 = Path(tmp) / "hp5130-port-lookup.log.1.gz"
            gz2 = Path(tmp) / "hp5130-port-lookup.log.2.gz"
            gz3 = Path(tmp) / "hp5130-port-lookup.log.3.gz"
            self.assertTrue(gz1.exists())
            self.assertTrue(gz2.exists())
            self.assertFalse(gz3.exists())
            self.assertEqual(gzip.decompress(gz1.read_bytes()).decode(), "lookup-3-content\n")
            self.assertEqual(gzip.decompress(gz2.read_bytes()).decode(), "lookup-2-content\n")


if __name__ == "__main__":
    unittest.main()
