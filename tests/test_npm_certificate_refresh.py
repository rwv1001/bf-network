import importlib.util
import sys
import unittest
from pathlib import Path
from unittest import mock

SETUP_PATH = Path(__file__).resolve().parents[1] / "npm" / "setup.py"
SPEC = importlib.util.spec_from_file_location("npm_setup", SETUP_PATH)
npm_setup = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(npm_setup)


class NpmCertificateRefreshTests(unittest.TestCase):
    def test_refresh_uploads_certificate_without_reconfiguring_proxy_host(self):
        with (
            mock.patch.object(npm_setup, "PORTAL_URL", "https://lon.english.op.org"),
            mock.patch.object(npm_setup, "_wait_for_npm"),
            mock.patch.object(npm_setup, "_ensure_admin_token", return_value="token"),
            mock.patch.object(npm_setup, "_import_custom_certificate", return_value=17) as upload,
            mock.patch.object(npm_setup, "_set_default_site_redirect") as redirect,
            mock.patch.object(npm_setup, "_create_or_get_proxy_host") as proxy_host,
            mock.patch.object(sys, "argv", ["setup.py", "--refresh-certificate-only"]),
        ):
            npm_setup.main()
            upload.assert_called_once_with("token", "lon.english.op.org")
            redirect.assert_not_called()
            proxy_host.assert_not_called()

    def test_refresh_fails_if_certificate_files_are_missing(self):
        with (
            mock.patch.object(npm_setup, "PORTAL_URL", "https://lon.english.op.org"),
            mock.patch.object(npm_setup, "_wait_for_npm"),
            mock.patch.object(npm_setup, "_ensure_admin_token", return_value="token"),
            mock.patch.object(npm_setup, "_import_custom_certificate", return_value=None) as upload,
            mock.patch.object(npm_setup, "_set_default_site_redirect") as redirect,
            mock.patch.object(npm_setup, "_create_or_get_proxy_host") as proxy_host,
            mock.patch.object(sys, "argv", ["setup.py", "--refresh-certificate-only"]),
        ):
            with self.assertRaises(SystemExit):
                npm_setup.main()
            upload.assert_called_once_with("token", "lon.english.op.org")
            redirect.assert_not_called()
            proxy_host.assert_not_called()


if __name__ == "__main__":
    unittest.main()
