"""Focused unit tests for ECDSA switch SSH key conversion in installer.sh."""
import subprocess
import tempfile
from pathlib import Path
from unittest import TestCase

ROOT = Path(__file__).resolve().parents[1]
INSTALLER = ROOT / 'installer/installer.sh'
MIGRATE = ROOT / 'scripts/migrate-switch-ssh-ecdsa.sh'
SECP256R1_OID_HEX = '06082A8648CE3D030107'


def _extract_comware_public_key_body() -> str:
    text = INSTALLER.read_text(encoding='utf-8')
    start = text.index('comware_public_key_body() {')
    end = text.index('\n}\n', start) + 3
    return text[start:end]


class ComwarePublicKeyBodyTests(TestCase):
    def _run_helper(self, pubfile: Path) -> str:
        fn = _extract_comware_public_key_body()
        script = f'{fn}\ncomware_public_key_body "$1"\n'
        res = subprocess.run(
            ['bash', '-c', script, '_', str(pubfile)],
            check=True, capture_output=True, text=True,
        )
        return res.stdout

    def test_ecdsa_256_converts_to_spki_der_hex_with_secp256r1_oid(self):
        with tempfile.TemporaryDirectory() as tmp:
            key = Path(tmp) / 'id_ecdsa'
            subprocess.run(
                ['ssh-keygen', '-t', 'ecdsa', '-b', '256', '-f', str(key), '-N', '', '-q'],
                check=True,
            )
            out = self._run_helper(Path(f'{key}.pub'))
            lines = out.strip().splitlines()
            self.assertTrue(all(len(line) <= 64 for line in lines))
            compact = ''.join(lines)
            # ASN.1 SubjectPublicKeyInfo for P-256 is 91 bytes = 182 hex chars
            self.assertEqual(len(compact), 182)
            self.assertIn(SECP256R1_OID_HEX, compact)
            self.assertTrue(all(c in '0123456789ABCDEF' for c in compact))

    def test_rsa_2048_still_converts_cleanly_for_backwards_compatibility(self):
        with tempfile.TemporaryDirectory() as tmp:
            key = Path(tmp) / 'id_rsa'
            subprocess.run(
                ['ssh-keygen', '-t', 'rsa', '-b', '2048', '-f', str(key), '-N', '', '-q'],
                check=True,
            )
            out = self._run_helper(Path(f'{key}.pub'))
            compact = ''.join(out.strip().splitlines())
            # RSA-2048 SubjectPublicKeyInfo starts with 3082 and is ~588 hex chars
            self.assertTrue(compact.startswith('3082'))
            self.assertGreater(len(compact), 500)

    def test_migrate_script_syntax_and_help(self):
        subprocess.run(['bash', '-n', str(MIGRATE)], check=True)
        res = subprocess.run(['bash', str(MIGRATE), '--help'], check=True, capture_output=True, text=True)
        self.assertIn('--remove-rsa', res.stdout)
        self.assertIn('--dry-run', res.stdout)
