"""
Admin — Firmware Management (spec section 12 / CODEBASE section 12).

Routes:
  GET      /admin/firmware                      firmware status page
  GET/POST /admin/firmware/preflight/<action>   pre-flight checklist
  GET      /admin/firmware/do/<action>          streaming page
  GET      /admin/firmware/stream/<action>      SSE stream
  POST     /admin/firmware/mark-done/<action>   record completed op in session
  GET      /admin/firmware/verify-last          verify last op (test mode only)
"""

import json
import logging
import os
import queue
import subprocess
import threading

from flask import (
    Blueprint, Response, flash, jsonify, redirect,
    render_template, request, session, stream_with_context, url_for,
)
from flask_login import login_required

from core.auth import permission_required
from .firmware_notices import (
    pending_notices, record_step, record_fallback, acknowledge_notices,
)

logger = logging.getLogger(__name__)

firmware_bp = Blueprint('firmware', __name__)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _env_path():
    return os.path.join(os.environ['GIT_REPO_DIR'], '.env')

def _run_firmware_script(action, extra_args=None):
    git_repo_dir = os.environ['GIT_REPO_DIR']
    script_path  = '/scripts/firmware-manager.sh'
    cmd = ['/bin/bash', script_path, action] + (extra_args or [])
    env = dict(os.environ)
    env['GIT_REPO_DIR'] = git_repo_dir
    return subprocess.run(cmd, capture_output=True, text=True, timeout=30, env=env)


def _reattach_head_if_at_latest(git_repo_dir, target_hash, status):
    """Reattach HEAD to the upstream tracking branch when at the latest commit.

    Uses git plumbing (update-ref + symbolic-ref) so the working tree and index
    are never modified, and refuses to move the local branch if it contains
    unpushed/diverged commits.

    Returns (reattached: bool, message: str).
    """
    latest_full = (status or {}).get('latest_full') or ''
    if not target_hash or not latest_full or target_hash != latest_full:
        return False, ''

    def _git(*args):
        return subprocess.run(
            ['git', '-C', git_repo_dir, *args],
            capture_output=True, text=True, timeout=10,
        )

    upstream_ref = (status or {}).get('upstream_ref') or ''
    upstream_branch = (status or {}).get('upstream_branch') or ''

    if not upstream_branch:
        sym = _git('symbolic-ref', '--quiet', '--short', 'refs/remotes/origin/HEAD')
        if sym.returncode == 0 and sym.stdout.strip().startswith('origin/'):
            upstream_ref = sym.stdout.strip()
            upstream_branch = upstream_ref[len('origin/'):]
        elif _git('rev-parse', '--verify', '--quiet', 'refs/remotes/origin/main').returncode == 0:
            upstream_ref = 'origin/main'
            upstream_branch = 'main'

    if not upstream_branch or upstream_branch == 'HEAD':
        return False, 'Skipped reattaching HEAD: could not determine upstream branch.'

    if not upstream_ref:
        upstream_ref = f'origin/{upstream_branch}'

    head_res = _git('rev-parse', '--verify', '--quiet', 'HEAD')
    upstream_res = _git('rev-parse', '--verify', '--quiet', upstream_ref)
    if (
        head_res.returncode != 0
        or upstream_res.returncode != 0
        or head_res.stdout.strip() != target_hash
        or upstream_res.stdout.strip() != target_hash
    ):
        return False, f'Skipped reattaching HEAD: HEAD is not at {upstream_ref}.'

    local_ref = f'refs/heads/{upstream_branch}'
    cur_sym = _git('symbolic-ref', '--quiet', 'HEAD')
    if cur_sym.returncode == 0 and cur_sym.stdout.strip() == local_ref:
        return True, f'HEAD is already attached to {upstream_branch}.'

    if _git('rev-parse', '--verify', '--quiet', local_ref).returncode == 0:
        anc = _git('merge-base', '--is-ancestor', local_ref, target_hash)
        if anc.returncode != 0:
            return (
                False,
                f'WARNING: Local branch {upstream_branch} has diverged from '
                f'{upstream_ref} — leaving HEAD detached to preserve local commits.',
            )

    upd = _git('update-ref', local_ref, target_hash)
    if upd.returncode != 0:
        err = (upd.stderr or upd.stdout).strip()
        return False, f'WARNING: Could not update branch {upstream_branch}: {err}'

    sym_set = _git('symbolic-ref', 'HEAD', local_ref)
    if sym_set.returncode != 0:
        err = (sym_set.stderr or sym_set.stdout).strip()
        return False, f'WARNING: Could not reattach HEAD to {upstream_branch}: {err}'

    # Best-effort upstream tracking setup; non-fatal if remote ref differs
    _git('branch', f'--set-upstream-to={upstream_ref}', upstream_branch)

    return True, f'Reattached HEAD to {upstream_branch} ({target_hash[:7]}).'



def _load_commit_manifest(tree_hash, file_hash):
    if not tree_hash or not file_hash:
        return None
    git_repo_dir = os.environ['GIT_REPO_DIR']
    candidates = [file_hash[:7], file_hash]
    # origin/main fallback lets newer commits supply manifests for older steps
    trees = [tree_hash, 'origin/main', 'origin/HEAD']
    for name in candidates:
        blob_path = f'captive-portal/commit-migrations/{name}.json'
        for tree in trees:
            try:
                result = subprocess.run(
                    ['git', '-C', git_repo_dir, 'show', f'{tree}:{blob_path}'],
                    capture_output=True, text=True, timeout=10,
                )
                if result.returncode == 0 and result.stdout.strip():
                    return json.loads(result.stdout)
            except Exception:
                pass
        fs_path = os.path.join(git_repo_dir, blob_path)
        try:
            if os.path.exists(fs_path):
                with open(fs_path) as f:
                    return json.load(f)
        except Exception:
            pass
    return None


def _materialize_migration_script(git_repo_dir, rel_path):
    """Return a runnable path for a migration script.

    Prefers the working-tree file; if absent (retroactive manifest whose script
    only exists in a newer commit), extracts the blob from origin/main to /tmp.
    """
    script_path = os.path.join(git_repo_dir, 'captive-portal', rel_path)
    if os.path.exists(script_path):
        return script_path
    for tree in ('origin/main', 'origin/HEAD'):
        try:
            result = subprocess.run(
                ['git', '-C', git_repo_dir, 'show', f'{tree}:captive-portal/{rel_path}'],
                capture_output=True, text=True, timeout=10,
            )
            if result.returncode == 0 and result.stdout:
                tmp_path = os.path.join('/tmp', f'fw-migration-{os.path.basename(rel_path)}')
                with open(tmp_path, 'w') as f:
                    f.write(result.stdout)
                os.chmod(tmp_path, 0o755)
                return tmp_path
        except Exception:
            pass
    return None


def _read_env_file() -> dict:
    git_repo_dir = os.environ['GIT_REPO_DIR']
    env_path = _env_path()
    result = {}
    if not os.path.exists(env_path):
        return result
    with open(env_path) as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith('#') and '=' in line:
                key, _, val = line.partition('=')
                result[key.strip()] = val.strip()
    return result


def _write_env_vars(new_vars: dict) -> None:
    if not new_vars:
        return
    git_repo_dir = os.environ['GIT_REPO_DIR']
    env_path = _env_path()
    lines = []
    if os.path.exists(env_path):
        with open(env_path) as f:
            lines = f.readlines()
    updated = set()
    new_lines = []
    for line in lines:
        stripped = line.strip()
        if stripped and not stripped.startswith('#') and '=' in stripped:
            key = stripped.split('=', 1)[0].strip()
            if key in new_vars:
                new_lines.append(f'{key}={new_vars[key]}\n')
                updated.add(key)
                continue
        new_lines.append(line)
    for key, value in new_vars.items():
        if key not in updated:
            new_lines.append(f'{key}={value}\n')
    with open(env_path, 'w') as f:
        f.writelines(new_lines)


def _remove_env_vars(keys) -> None:
    keys = set(keys)
    if not keys:
        return
    git_repo_dir = os.environ['GIT_REPO_DIR']
    env_path = _env_path()
    if not os.path.exists(env_path):
        return
    with open(env_path) as f:
        lines = f.readlines()
    new_lines = []
    for line in lines:
        stripped = line.strip()
        if stripped and not stripped.startswith('#') and '=' in stripped:
            key = stripped.split('=', 1)[0].strip()
            if key in keys:
                continue
        new_lines.append(line)
    with open(env_path, 'w') as f:
        f.writelines(new_lines)


def _migration_env(base_env, lock_timeout='30s'):
    """Return subprocess env with a PostgreSQL lock_timeout for DDL migrations."""
    env = dict(base_env)
    existing = (env.get('PGOPTIONS') or '').strip()
    if 'lock_timeout' not in existing:
        opt = f'-c lock_timeout={lock_timeout}'
        env['PGOPTIONS'] = f'{existing} {opt}'.strip() if existing else opt
    return env


def _clear_idle_in_transaction_sessions(min_age_seconds=5):
    """Terminate stale idle-in-transaction DB sessions so DDL migrations don't hang."""
    try:
        from extensions import db
        from sqlalchemy import text
        rows = db.session.execute(
            text(
                "SELECT pid, pg_terminate_backend(pid) "
                "FROM pg_stat_activity "
                "WHERE datname = current_database() "
                "  AND state = 'idle in transaction' "
                "  AND xact_start < now() - (:age * interval '1 second') "
                "  AND pid <> pg_backend_pid()"
            ),
            {'age': int(min_age_seconds)},
        ).fetchall()
        db.session.commit()
        db.session.remove()
        return sum(1 for row in rows if row[1])
    except Exception as exc:
        logger.warning('Could not clear idle-in-transaction sessions: %s', exc)
        try:
            from extensions import db
            db.session.remove()
        except Exception:
            pass
        return 0


def _stream_subprocess(cmd, cwd=None, env=None, keepalive_interval=10.0):
    """Stream subprocess output as SSE data lines with periodic keepalive comments."""
    proc = subprocess.Popen(
        cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        text=True, bufsize=1, cwd=cwd, env=env,
    )
    line_queue = queue.Queue()

    def _reader():
        try:
            for ln in proc.stdout:
                line_queue.put(ln.rstrip())
        finally:
            try:
                proc.stdout.close()
            except Exception:
                pass
            line_queue.put(None)

    reader_thread = threading.Thread(target=_reader, daemon=True)
    reader_thread.start()

    while True:
        try:
            item = line_queue.get(timeout=keepalive_interval)
        except queue.Empty:
            yield ": keepalive\n\n"
            continue
        if item is None:
            break
        yield f"data: {item}\n\n"

    reader_thread.join(timeout=5)
    proc.wait()
    return proc.returncode


def _run_db_verify_check(check: dict) -> dict:
    from extensions import db
    from sqlalchemy import text
    ctype = check.get('type', '')
    try:
        if ctype in ('column', 'column_absent'):
            tbl = check.get('table', '')
            col = check.get('column', '')
            exists = bool(db.session.execute(
                text("SELECT COUNT(*) FROM information_schema.columns "
                     "WHERE table_name = :t AND column_name = :c"),
                {'t': tbl, 'c': col},
            ).scalar())
            want_present = (ctype == 'column')
            passed = exists if want_present else not exists
            if want_present:
                detail = f"Column {tbl}.{col} exists ✓" if passed else f"Column {tbl}.{col} MISSING ✗"
            else:
                detail = f"Column {tbl}.{col} absent ✓" if passed else f"Column {tbl}.{col} still present ✗"
            return {'category': 'db', 'name': f"{tbl}.{col}", 'pass': passed, 'detail': detail}

        elif ctype in ('table', 'table_absent'):
            name = check.get('name', '')
            exists = bool(db.session.execute(
                text("SELECT COUNT(*) FROM information_schema.tables WHERE table_name = :n"),
                {'n': name},
            ).scalar())
            want_present = (ctype == 'table')
            passed = exists if want_present else not exists
            if want_present:
                detail = f"Table {name} exists ✓" if passed else f"Table {name} MISSING ✗"
            else:
                detail = f"Table {name} absent ✓" if passed else f"Table {name} still present ✗"
            return {'category': 'db', 'name': name, 'pass': passed, 'detail': detail}

        else:
            return {'category': 'db', 'name': ctype, 'pass': False,
                    'detail': f"Unknown check type: {ctype!r}"}
    except Exception as exc:
        return {'category': 'db', 'name': str(check.get('name', check)),
                'pass': False, 'detail': f"Error running check: {exc}"}


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------

@firmware_bp.route('/firmware')
@login_required
@permission_required('manage_firmware')
def admin_firmware():
    status = {}
    error  = None
    next_manifest    = None
    current_manifest = None
    try:
        result = _run_firmware_script('status')
        if result.returncode == 0:
            status = json.loads(result.stdout)
            next_manifest    = _load_commit_manifest(status.get('next_full'),    status.get('current_full'))
            current_manifest = _load_commit_manifest(status.get('current_full'), status.get('prev_full'))
        else:
            error = (result.stderr or result.stdout or 'Script returned non-zero exit').strip()
    except Exception as exc:
        error = str(exc)

    try:
        notices = pending_notices()
        notice_error = None
    except Exception as exc:
        notices = []
        notice_error = str(exc)
        logger.exception('Could not load post-update instructions')

    restart_needed = None

    return render_template(
        'admin_firmware.html',
        status=status,
        error=error,
        next_manifest=next_manifest,
        current_manifest=current_manifest,
        last_op=session.get('firmware_last_op'),
        test_enabled=os.getenv('FIRMWARE_TEST_ENABLED', '').lower() not in ('', '0', 'false', 'no'),
        commits_ahead_count=len(status.get('commits_ahead', [])),
        restart_needed=restart_needed,
        pending_notices=notices, notice_error=notice_error,
    )


@firmware_bp.route('/firmware/preflight/<action>', methods=['GET', 'POST'])
@login_required
@permission_required('manage_firmware')
def preflight(action):
    if action not in ('update', 'rollback', 'update-latest'):
        return jsonify({'error': 'Invalid action'}), 400

    status_result = _run_firmware_script('status')
    if status_result.returncode != 0:
        flash('Could not read git status — is the repo accessible?', 'danger')
        return redirect(url_for('admin.firmware.admin_firmware'))
    status = json.loads(status_result.stdout)

    if action == 'update':
        target_hash    = status.get('next_full')
        target_short   = status.get('next_short')
        target_subject = status.get('next_subject')
        if not target_hash:
            flash('Already on the latest commit — nothing to update.', 'warning')
            return redirect(url_for('admin.firmware.admin_firmware'))
        manifest = _load_commit_manifest(target_hash, status.get('current_full'))

    elif action == 'update-latest':
        commits_ahead  = status.get('commits_ahead', [])
        target_hash    = status.get('latest_full')
        target_short   = status.get('latest_short')
        target_subject = status.get('latest_subject')
        if not commits_ahead or not target_hash:
            flash('Already on the latest commit — nothing to update.', 'warning')
            return redirect(url_for('admin.firmware.admin_firmware'))
        agg_add, agg_remove = {}, {}
        migration_count = 0
        for commit in commits_ahead:
            m = _load_commit_manifest(commit['full'], commit['from_full'])
            if not m:
                continue
            for entry in (m.get('env') or {}).get('add', []):
                k = entry.get('key', '')
                if k and k not in agg_add:
                    agg_add[k] = entry
            for entry in (m.get('env') or {}).get('remove', []):
                if isinstance(entry, dict):
                    k = entry.get('key', '')
                    if k and k not in agg_remove:
                        agg_remove[k] = entry
            if (m.get('db') or {}).get('up'):
                migration_count += 1
        manifest = {
            'description': f'Update {len(commits_ahead)} commit(s) to {target_short}: {target_subject}',
            'env': {'add': list(agg_add.values()), 'remove': list(agg_remove.values())},
            'db': {'up': f'({migration_count} migration script(s) will run in sequence)'} if migration_count else None,
        }

    else:  # rollback
        target_hash    = status.get('current_full')
        target_short   = status.get('current_short')
        target_subject = status.get('current_subject')
        if not status.get('prev_full'):
            flash('Already on the first commit — cannot roll back.', 'warning')
            return redirect(url_for('admin.firmware.admin_firmware'))
        manifest = _load_commit_manifest(target_hash, status.get('prev_full'))

    current_env = _read_env_file()

    if request.method == 'POST':
        new_vars = {}
        errors   = []
        if manifest and action in ('update', 'update-latest'):
            for entry in manifest.get('env', {}).get('add', []):
                key = entry['key']
                val = request.form.get(f'env_{key}', '').strip()
                if not val and entry.get('required'):
                    val = current_env.get(key, '')
                    if not val:
                        errors.append(f'{key} is required.')
                if val:
                    new_vars[key] = val

        if manifest and action == 'rollback':
            for entry in manifest.get('env', {}).get('remove', []):
                if not isinstance(entry, dict):
                    continue
                key = entry.get('key', '')
                if not key:
                    continue
                val = request.form.get(f'env_restore_{key}', '').strip()
                if not val:
                    val = current_env.get(key, '')
                    if not val and entry.get('required'):
                        errors.append(f'{key} is required for rollback.')
                if val:
                    new_vars[key] = val

        if errors:
            for e in errors:
                flash(e, 'danger')
            return render_template(
                'admin_firmware_preflight.html',
                action=action, status=status, manifest=manifest,
                target_hash=target_hash, target_short=target_short,
                target_subject=target_subject, current_env=current_env,                
            )

        if new_vars:
            try:
                _write_env_vars(new_vars)
            except Exception as exc:
                flash(f'Failed to write .env: {exc}', 'danger')
                return redirect(url_for('admin.firmware.admin_firmware'))

        session['firmware_preflight_approved'] = action
        session['firmware_preflight_hash']     = target_hash
        return redirect(url_for('admin.firmware.do', action=action))

    return render_template(
        'admin_firmware_preflight.html',
        action=action, status=status, manifest=manifest,
        target_hash=target_hash, target_short=target_short,
        target_subject=target_subject, current_env=current_env,        
    )


@firmware_bp.route('/firmware/do/<action>')
@login_required
@permission_required('manage_firmware')
def do(action):
    if action not in ('update', 'rollback', 'update-latest'):
        return redirect(url_for('admin.firmware.admin_firmware'))
    approved = session.get('firmware_preflight_approved')
    if approved != action:
        flash('Please complete the pre-flight checklist first.', 'warning')
        return redirect(url_for('admin.firmware.preflight', action=action))
    return render_template('admin_firmware_do.html', action=action)


@firmware_bp.route('/firmware/stream/<action>')
@login_required
@permission_required('manage_firmware')
def stream(action):
    if action not in ('update', 'rollback', 'update-latest'):
        return jsonify({'error': 'Invalid action'}), 400

    if session.get('firmware_preflight_approved') != action:
        def _denied():
            yield "data: ERROR: Pre-flight not completed.\n\n"
            yield "data: __EXIT__:1\n\n"
        return Response(stream_with_context(_denied()),
                        mimetype='text/event-stream',
                        headers={'Cache-Control': 'no-cache', 'X-Accel-Buffering': 'no'})

    session.pop('firmware_preflight_approved', None)
    session.pop('firmware_preflight_hash', None)

    # Release the SQLAlchemy transaction opened by Flask-Login's load_user()
    # (SELECT ... FROM admins). Without this, stream_with_context() keeps that
    # session idle-in-transaction for the whole SSE stream, deadlocking any
    # migration script that runs ALTER TABLE admins.
    try:
        from extensions import db
        db.session.remove()
    except Exception:
        pass

    def generate():
        git_repo_dir = os.environ['GIT_REPO_DIR']
        script_env   = dict(os.environ)
        script_env['GIT_REPO_DIR'] = git_repo_dir

        def emit(line):
            return f"data: {line}\n\n"

        def stream_proc(cmd, cwd=None, env=None):
            return (yield from _stream_subprocess(cmd, cwd=cwd, env=(env or script_env)))

        def run_migration(script_path):
            cleared = _clear_idle_in_transaction_sessions()
            if cleared:
                yield emit(f"Cleared {cleared} stale idle-in-transaction DB session(s) before migration.")
            return (yield from stream_proc(
                ['/bin/bash', script_path],
                cwd=os.path.join(git_repo_dir, 'captive-portal'),
                env=_migration_env(script_env),
            ))

        try:
            status_result = _run_firmware_script('status')
            if status_result.returncode != 0:
                yield emit("ERROR: Could not read git status.")
                yield emit("__EXIT__:1")
                return
            status = json.loads(status_result.stdout)

            if action == 'update':
                next_hash    = status.get('next_full')
                changed_dirs = status.get('forward_dirs', [])
                if not next_hash:
                    yield emit("ERROR: No next commit available.")
                    yield emit("__EXIT__:1")
                    return

                yield emit(f"=== Step 1/3: Checking out {status.get('next_short')} ===")
                rc = yield from stream_proc(['git', '-C', git_repo_dir, 'checkout', '-f', next_hash])
                if rc != 0:
                    yield emit("ERROR: git checkout failed — aborting.")
                    yield emit("__EXIT__:1")
                    return
                _, reattach_msg = _reattach_head_if_at_latest(git_repo_dir, next_hash, status)
                if reattach_msg:
                    yield emit(reattach_msg)
                yield emit("")

                manifest = _load_commit_manifest(next_hash, status.get('current_full'))
                env_remove_entries = (manifest or {}).get('env', {}).get('remove', [])
                env_remove_keys = [e['key'] if isinstance(e, dict) else e
                                   for e in (env_remove_entries or []) if e]
                if env_remove_keys:
                    yield emit(f"Removing obsolete .env var(s): {', '.join(env_remove_keys)}")
                    try:
                        _remove_env_vars(env_remove_keys)
                    except Exception as exc:
                        yield emit(f"WARNING: Could not remove .env var(s): {exc}")

                db_script = (manifest or {}).get('db', {}).get('up')
                if db_script:
                    script_path = _materialize_migration_script(git_repo_dir, db_script)
                    yield emit(f"=== Step 2/3: Running database migration: {db_script} ===")
                    if not script_path:
                        yield emit(f"ERROR: Migration script not found: {db_script}")
                        yield emit("__EXIT__:1")
                        return
                    rc = yield from run_migration(script_path)
                    if rc != 0:
                        yield emit(f"ERROR: Migration {db_script} failed — aborting.")
                        yield emit("__EXIT__:1")
                        return
                    yield emit("")
                else:
                    yield emit("=== Step 2/3: No database migration needed ===")
                    yield emit("")

                # Persist manual instructions BEFORE the SSE completes. Flask
                # cookie-session writes from a streaming generator are lost.
                try:
                    if record_step('update', status.get('current_full'), next_hash, manifest):
                        yield emit('Post-update instructions saved for administrator.')
                except Exception as exc:
                    yield emit(f'ERROR: Could not save post-update instructions: {exc}')
                    yield emit('__EXIT__:1')
                    return

            elif action == 'rollback':
                changed_dirs    = status.get('back_dirs', [])
                current_hash    = status.get('current_full')
                current_short   = status.get('current_short')
                current_subject = status.get('current_subject')
                if not status.get('prev_full'):
                    yield emit("ERROR: Already on the first commit — cannot roll back.")
                    yield emit("__EXIT__:1")
                    return

                manifest  = _load_commit_manifest(current_hash, status.get('prev_full'))
                db_script = (manifest or {}).get('db', {}).get('down')
                if db_script:
                    script_path = _materialize_migration_script(git_repo_dir, db_script)
                    yield emit(f"=== Step 1/3: Running rollback migration: {db_script} ===")
                    if not script_path:
                        yield emit(f"ERROR: Migration script not found: {db_script}")
                        yield emit("__EXIT__:1")
                        return
                    rc = yield from run_migration(script_path)
                    if rc != 0:
                        yield emit(f"ERROR: Rollback migration {db_script} failed — aborting.")
                        yield emit("__EXIT__:1")
                        return
                    yield emit("")
                else:
                    yield emit("=== Step 1/3: No database rollback migration needed ===")
                    yield emit("")

                yield emit(f"=== Step 2/3: Rolling back from {current_short} ===")
                rc = yield from stream_proc(['git', '-C', git_repo_dir, 'checkout', '-f', 'HEAD^'])
                if rc != 0:
                    yield emit("ERROR: git checkout HEAD^ failed — aborting.")
                    yield emit("__EXIT__:1")
                    return

                env_added = [e['key'] for e in (manifest or {}).get('env', {}).get('add', []) if e.get('key')]
                if env_added:
                    yield emit(f"Removing .env var(s) added by rolled-back commit: {', '.join(env_added)}")
                    try:
                        _remove_env_vars(env_added)
                    except Exception as exc:
                        yield emit(f"WARNING: Could not remove .env var(s): {exc}")
                yield emit("")

                try:
                    if record_step('rollback', current_hash, status.get('prev_full'), manifest):
                        yield emit('Post-rollback instructions saved for administrator.')
                except Exception as exc:
                    yield emit(f'ERROR: Could not save post-rollback instructions: {exc}')
                    yield emit('__EXIT__:1')
                    return

            elif action == 'update-latest':
                commits_ahead    = status.get('commits_ahead', [])
                all_changed_dirs = status.get('latest_dirs', [])
                latest_hash      = status.get('latest_full')
                if not commits_ahead or not latest_hash:
                    yield emit("ERROR: No commits ahead — nothing to update.")
                    yield emit("__EXIT__:1")
                    return

                def _rk(entries):
                    return [e['key'] if isinstance(e, dict) else e for e in (entries or []) if e]

                total_commits = len(commits_ahead)
                for i, commit in enumerate(commits_ahead):
                    step           = i + 1
                    commit_hash    = commit['full']
                    commit_short   = commit['short']
                    commit_subject = commit['subject']
                    from_full      = commit['from_full']

                    yield emit(f"=== Commit {step}/{total_commits}: {commit_short} — {commit_subject} ===")
                    rc = yield from stream_proc(['git', '-C', git_repo_dir, 'checkout', '-f', commit_hash])
                    if rc != 0:
                        yield emit("ERROR: git checkout failed — aborting.")
                        yield emit("__EXIT__:1")
                        return
                    yield emit("")

                    step_manifest = _load_commit_manifest(commit_hash, from_full)
                    rm_keys = _rk((step_manifest or {}).get('env', {}).get('remove', []))
                    if rm_keys:
                        yield emit(f"  Removing .env var(s): {', '.join(rm_keys)}")
                        try:
                            _remove_env_vars(rm_keys)
                        except Exception as exc:
                            yield emit(f"  WARNING: Could not remove .env var(s): {exc}")

                    db_script = (step_manifest or {}).get('db', {}).get('up')
                    if db_script:
                        sp = _materialize_migration_script(git_repo_dir, db_script)
                        yield emit(f"  DB migration: {db_script}")
                        if not sp:
                            yield emit(f"ERROR: Migration script not found: {db_script}")
                            yield emit("__EXIT__:1")
                            return
                        rc = yield from run_migration(sp)
                        if rc != 0:
                            yield emit(f"ERROR: Migration {db_script} failed — aborting.")
                            yield emit("__EXIT__:1")
                            return
                    else:
                        yield emit("  No DB migration for this commit.")
                    try:
                        if record_step('update', from_full, commit_hash, step_manifest):
                            yield emit('  Saved manual follow-up instructions for this commit.')
                    except Exception as exc:
                        yield emit(f'ERROR: Could not save instructions for {commit_short}: {exc}')
                        yield emit('__EXIT__:1')
                        return
                    yield emit("")

                # Overall no-manifest fallback for affected Compose stacks.
                try:
                    if all_changed_dirs and not any(
                        i.get('from_commit') in {c['from_full'][:7] for c in commits_ahead}
                        and i.get('direction') == 'update'
                        for i in pending_notices()
                    ):
                        record_fallback('update', status.get('current_full'), latest_hash,
                                        all_changed_dirs)
                except Exception as exc:
                    yield emit(f'ERROR: Could not save stack reminder: {exc}')
                    yield emit('__EXIT__:1')
                    return

                _, reattach_msg = _reattach_head_if_at_latest(git_repo_dir, latest_hash, status)
                if reattach_msg:
                    yield emit(reattach_msg)

                yield emit("")
                yield emit("=" * 50)
                yield emit(f"UPDATE TO LATEST COMPLETE — now at {latest_hash[:7]}")
                session['firmware_last_op'] = 'update'
                session.modified = True
                yield emit("__EXIT__:0")
                return

            
            # === Collect affected stacks for manual restart message ===
            affected_stacks = []
            if action in ('update', 'rollback') and 'changed_dirs' in locals():
                affected_stacks = changed_dirs
            elif action == 'update-latest' and 'all_changed_dirs' in locals():
                affected_stacks = all_changed_dirs

            # If there was no explicit per-commit notice, still surface an
            # affected-stack reminder that survives page reloads.
            try:
                direction = 'rollback' if action == 'rollback' else 'update'
                from_hash = status.get('current_full') if direction == 'rollback' else status.get('current_full')
                to_hash = status.get('prev_full') if direction == 'rollback' else status.get('next_full')
                existing_id = f'{direction}:{from_hash}:{to_hash}'
                if affected_stacks and not any(i['id'] == existing_id for i in pending_notices()):
                    record_fallback(direction, from_hash, to_hash, affected_stacks)
            except Exception as exc:
                yield emit(f'ERROR: Could not persist restart reminder: {exc}')
                yield emit('__EXIT__:1')
                return

            yield emit("=== Step 3/3: No automatic restart — please restart manually ===")

            op = "UPDATE" if action == 'update' else "ROLLBACK"
            yield emit("")
            yield emit("=" * 50)
            yield emit(f"{op} COMPLETE")
            session['firmware_last_op'] = action
            session.modified = True
            yield emit("__EXIT__:0")

        except Exception as exc:
            yield emit(f"ERROR: {exc}")
            yield emit("__EXIT__:1")

    return Response(
        stream_with_context(generate()),
        mimetype='text/event-stream',
        headers={'Cache-Control': 'no-cache', 'X-Accel-Buffering': 'no'},
    )


@firmware_bp.route('/firmware/mark-done/<action>', methods=['POST'])
@login_required
@permission_required('manage_firmware')
def mark_done(action):
    if action in ('update', 'rollback', 'update-latest'):
        session['firmware_last_op'] = 'update' if action == 'update-latest' else action
        session.modified = True
    return jsonify({'ok': True})


@firmware_bp.route('/firmware/acknowledge-instructions', methods=['POST'])
@login_required
@permission_required('manage_firmware')
def acknowledge_instructions():
    try:
        ids = (request.get_json(silent=True) or {}).get('ids')
        count = acknowledge_notices(ids)
    except (ValueError, OSError, TypeError, json.JSONDecodeError) as exc:
        return jsonify({'ok': False, 'error': str(exc)}), 400
    return jsonify({'ok': True, 'completed': count})


@firmware_bp.route('/firmware/verify-last')
@login_required
@permission_required('manage_firmware')
def verify_last():
    if os.getenv('FIRMWARE_TEST_ENABLED', '').lower() in ('', '0', 'false', 'no'):
        return jsonify({'ok': False, 'error': 'Test mode not enabled'}), 403

    last_op = session.get('firmware_last_op')
    if not last_op:
        return jsonify({'ok': False, 'error': 'No operation recorded in session.'})

    status_result = _run_firmware_script('status')
    if status_result.returncode != 0:
        return jsonify({'ok': False, 'error': 'Could not read git status.'})
    status = json.loads(status_result.stdout)

    checks      = []
    manifest    = None
    current_env = _read_env_file()

    if last_op == 'update':
        manifest = _load_commit_manifest(status.get('current_full'), status.get('prev_full'))
        if manifest:
            for chk in (manifest.get('db') or {}).get('verify_up', []):
                checks.append(_run_db_verify_check(chk))
            for entry in (manifest.get('env') or {}).get('add', []):
                key     = entry['key']
                value   = current_env.get(key, '').strip()
                present = bool(value)
                required = entry.get('required', False)
                if present:
                    display = '(set)' if entry.get('sensitive') else repr(value[:40])
                    detail  = f'Present: {display}'
                    passed  = True
                elif required:
                    detail = 'MISSING — required env var not set'
                    passed = False
                else:
                    detail = 'Not set (optional — has default)'
                    passed = True
                checks.append({'category': 'env', 'name': key,
                               'description': entry.get('description', ''),
                               'pass': passed, 'detail': detail})
            for entry in (manifest.get('env') or {}).get('remove', []):
                key    = entry['key'] if isinstance(entry, dict) else entry
                if not key:
                    continue
                absent = key not in current_env
                desc   = entry.get('description', '') if isinstance(entry, dict) else ''
                checks.append({'category': 'env', 'name': key, 'description': desc,
                               'pass': absent,
                               'detail': 'Absent ✓' if absent else 'Still present ✗'})
    else:  # rollback
        manifest = _load_commit_manifest(status.get('next_full'), status.get('current_full'))
        if manifest:
            for chk in (manifest.get('db') or {}).get('verify_down', []):
                checks.append(_run_db_verify_check(chk))
            for entry in (manifest.get('env') or {}).get('add', []):
                key    = entry['key'] if isinstance(entry, dict) else entry
                if not key:
                    continue
                absent = key not in current_env
                desc   = entry.get('description', '') if isinstance(entry, dict) else ''
                checks.append({'category': 'env', 'name': key, 'description': desc,
                               'pass': absent,
                               'detail': 'Absent ✓' if absent else 'Still present ✗'})
            for entry in (manifest.get('env') or {}).get('remove', []):
                key     = entry['key'] if isinstance(entry, dict) else entry
                if not key:
                    continue
                present = key in current_env
                checks.append({'category': 'env', 'name': key,
                               'description': 'Should be restored by rollback preflight form',
                               'pass': present,
                               'detail': 'Present ✓' if present else 'MISSING ✗'})

    overall_ok = all(c['pass'] for c in checks)
    return jsonify({
        'ok':          overall_ok,
        'has_manifest': manifest is not None,
        'last_op':     last_op,
        'checks':      checks,
    })