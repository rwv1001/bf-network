"""Run: python3 -m unittest discover -s tests -p 'test_firmware_reattach_head.py' -v
No Flask, database, or network services required for these focused unit tests.
"""
import ast
import json
import os
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase, main

ROOT = Path(__file__).resolve().parents[1]
FIRMWARE_PY = ROOT / 'captive-portal/app/blueprints/admin/firmware.py'
FIRMWARE_SH = ROOT / 'scripts/firmware-manager.sh'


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


_reattach_head_if_at_latest = extract_function(
    FIRMWARE_PY,
    '_reattach_head_if_at_latest',
    {'subprocess': subprocess},
)


def _git(cwd, *args):
    return subprocess.run(
        ['git', '-C', str(cwd), *args],
        capture_output=True, text=True, check=True,
    )


def _commit_file(repo, name, content, msg):
    (repo / name).write_text(content, encoding='utf-8')
    _git(repo, 'add', name)
    _git(repo, 'commit', '-m', msg)
    return _git(repo, 'rev-parse', 'HEAD').stdout.strip()


class FirmwareReattachHeadTests(TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        base = Path(self.tmp.name)
        self.origin = base / 'origin.git'
        self.seed = base / 'seed'
        self.repo = base / 'repo'

        _git(base, 'init', '--bare', '-b', 'main', str(self.origin))
        _git(base, 'init', '-b', 'main', str(self.seed))
        _git(self.seed, 'config', 'user.email', 'test@example.com')
        _git(self.seed, 'config', 'user.name', 'Test User')
        _git(self.seed, 'remote', 'add', 'origin', str(self.origin))

        self.c1 = _commit_file(self.seed, 'app.txt', 'v1\n', 'commit 1')
        self.c2 = _commit_file(self.seed, 'app.txt', 'v2\n', 'commit 2')
        self.c3 = _commit_file(self.seed, 'app.txt', 'v3\n', 'commit 3')
        _git(self.seed, 'push', '-u', 'origin', 'main')

        _git(base, 'clone', str(self.origin), str(self.repo))
        _git(self.repo, 'config', 'user.email', 'test@example.com')
        _git(self.repo, 'config', 'user.name', 'Test User')
        # Put local main back at c1 to simulate a device behind origin/main
        _git(self.repo, 'reset', '--hard', self.c1)

    def tearDown(self):
        self.tmp.cleanup()

    def _status(self):
        env = dict(os.environ, GIT_REPO_DIR=str(self.repo))
        res = subprocess.run(
            ['/bin/bash', str(FIRMWARE_SH), 'status'],
            capture_output=True, text=True, check=True, env=env,
        )
        return json.loads(res.stdout)

    def test_status_reports_upstream_ref_and_branch(self):
        status = self._status()
        self.assertEqual(status['upstream_ref'], 'origin/main')
        self.assertEqual(status['upstream_branch'], 'main')
        self.assertEqual(status['latest_full'], self.c3)

    def test_reattaches_head_when_updated_to_latest(self):
        status = self._status()
        _git(self.repo, 'checkout', '-f', self.c3)

        ok, msg = _reattach_head_if_at_latest(str(self.repo), self.c3, status)
        self.assertTrue(ok, msg)
        self.assertIn('Reattached HEAD to main', msg)
        self.assertEqual(_git(self.repo, 'symbolic-ref', 'HEAD').stdout.strip(), 'refs/heads/main')
        self.assertEqual(_git(self.repo, 'rev-parse', 'refs/heads/main').stdout.strip(), self.c3)
        self.assertEqual(
            _git(self.repo, 'rev-parse', '--abbrev-ref', '--symbolic-full-name', '@{u}').stdout.strip(),
            'origin/main',
        )

    def test_preserves_dirty_and_untracked_files(self):
        status = self._status()
        _git(self.repo, 'checkout', '-f', self.c3)
        (self.repo / 'app.txt').write_text('v3-local-edit\n', encoding='utf-8')
        (self.repo / 'local.cfg').write_text('switch-config\n', encoding='utf-8')

        ok, msg = _reattach_head_if_at_latest(str(self.repo), self.c3, status)
        self.assertTrue(ok, msg)
        self.assertEqual(_git(self.repo, 'symbolic-ref', 'HEAD').stdout.strip(), 'refs/heads/main')
        self.assertEqual((self.repo / 'app.txt').read_text(encoding='utf-8'), 'v3-local-edit\n')
        self.assertEqual((self.repo / 'local.cfg').read_text(encoding='utf-8'), 'switch-config\n')

    def test_stays_detached_for_intermediate_commit(self):
        status = self._status()
        _git(self.repo, 'checkout', '-f', self.c2)

        ok, msg = _reattach_head_if_at_latest(str(self.repo), self.c2, status)
        self.assertFalse(ok)
        self.assertEqual(msg, '')
        sym = subprocess.run(
            ['git', '-C', str(self.repo), 'symbolic-ref', '--quiet', 'HEAD'],
            capture_output=True, text=True,
        )
        self.assertNotEqual(sym.returncode, 0)
        self.assertEqual(_git(self.repo, 'rev-parse', 'refs/heads/main').stdout.strip(), self.c1)

    def test_refuses_to_overwrite_diverged_local_branch(self):
        local_commit = _commit_file(self.repo, 'local_only.txt', 'wip\n', 'unpushed local work')
        _git(self.repo, 'checkout', '-f', self.c1)
        status = self._status()
        _git(self.repo, 'checkout', '-f', self.c3)

        ok, msg = _reattach_head_if_at_latest(str(self.repo), self.c3, status)
        self.assertFalse(ok)
        self.assertIn('diverged', msg)
        # Local main must still point to the unpushed commit
        self.assertEqual(_git(self.repo, 'rev-parse', 'refs/heads/main').stdout.strip(), local_commit)
        sym = subprocess.run(
            ['git', '-C', str(self.repo), 'symbolic-ref', '--quiet', 'HEAD'],
            capture_output=True, text=True,
        )
        self.assertNotEqual(sym.returncode, 0)

    def test_creates_local_branch_when_missing(self):
        _git(self.repo, 'checkout', '--detach', self.c1)
        _git(self.repo, 'branch', '-D', 'main')
        status = self._status()
        _git(self.repo, 'checkout', '-f', self.c3)

        ok, msg = _reattach_head_if_at_latest(str(self.repo), self.c3, status)
        self.assertTrue(ok, msg)
        self.assertEqual(_git(self.repo, 'symbolic-ref', 'HEAD').stdout.strip(), 'refs/heads/main')
        self.assertEqual(_git(self.repo, 'rev-parse', 'refs/heads/main').stdout.strip(), self.c3)


if __name__ == '__main__':
    main()
