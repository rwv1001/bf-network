"""Run: python -m unittest discover -s tests -p 'test_switch_port_sync.py' -v
No Flask, database, or switch required for these focused unit tests.
"""
import ast
import os
import re
import sys
from pathlib import Path
from types import ModuleType, SimpleNamespace
from unittest import TestCase, main
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / 'captive-portal/app'
SWITCH_PORTS = APP / 'blueprints/admin/switch_ports.py'
ISP_ROUTERS = APP / 'blueprints/admin/isp_routers.py'
CORE_SWITCH = APP / 'core/switch.py'


def load_names(filename, names, bindings):
    """Exec the named top-level functions / assignments of a module into bindings."""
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


def switch_ports_bindings():
    core = load_names(CORE_SWITCH, {'COMMON_PORT_UNDO_COMMANDS', 'expand_switch_iface_name'}, {})
    bindings = {
        'os': os, 're': re,
        'get_management_vlan_id': lambda: 99,
        'get_wired_vlan_id': lambda: 250,
        'switch_poe_supported': lambda host=None: False,
        'common_port_undo_commands': lambda host=None: list(core['COMMON_PORT_UNDO_COMMANDS']),
        'expand_switch_iface_name': core['expand_switch_iface_name'],
        'COMMON_PORT_UNDO_COMMANDS': core['COMMON_PORT_UNDO_COMMANDS'],
        'port_roles_for_ui': lambda: {'unknown': 'Unclassified'},
    }
    load_names(SWITCH_PORTS, {
        'LEGACY_MIGRATION_WIRED', '_PHYSICAL_IFACE_RE',
        'wired_vlan_role_key', 'parse_wired_vlan_role', 'wired_vlan_description',
        '_parse_interface_configs', '_vlan_set', 'classify_port_config',
        '_build_port_config', '_interface_block',
        '_canonical_description', '_config_saved', '_push_outcome',
    }, bindings)
    return bindings, core


def stub_modules(core):
    """Modules _build_port_config imports at call time."""
    routers = [SimpleNamespace(vlan_id=2), SimpleNamespace(vlan_id=3)]
    isp_router = SimpleNamespace(query=SimpleNamespace(
        order_by=lambda *a: SimpleNamespace(all=lambda: routers)), vlan_id=None)
    models = ModuleType('models')
    models.ISPRouter = isp_router
    core_switch = ModuleType('core.switch')
    core_switch.COMMON_PORT_UNDO_COMMANDS = core['COMMON_PORT_UNDO_COMMANDS']
    core_switch.expand_switch_iface_name = core['expand_switch_iface_name']
    return patch.dict(sys.modules, {
        'models': models, 'core': ModuleType('core'), 'core.switch': core_switch})


def run_session(commands):
    """Minimal Comware view model: [(view the command ran in, command)].

    Matches what the switches do: a system-view command typed in interface
    view ('undo port-security enable') runs and leaves the session in system
    view, and 'quit' in user view logs out so nothing after it runs.
    """
    view, ran = 'user', []
    for raw in commands.splitlines():
        cmd = raw.strip()
        if view == 'closed':
            break
        ran.append((view, cmd))
        if view == 'user':
            if cmd == 'system-view':
                view = 'system'
            elif cmd == 'quit':
                view = 'closed'
        elif cmd == 'quit':
            view = 'user' if view == 'system' else 'system'
        elif cmd.startswith('interface '):
            view = 'interface'
        elif cmd.startswith('vlan '):
            view = 'vlan'
        elif cmd == 'undo port-security enable':
            view = 'system'
    return ran


AP = ['description Uplink to UniFi AP', 'port link-type hybrid',
      'port hybrid vlan 2 to 3 11 21 31 41 51 tagged', 'port hybrid vlan 1 99 untagged',
      'port hybrid pvid vlan 99', 'stp edged-port']
WIRED = ['port link-type hybrid', 'port hybrid vlan 1 3 11 21 31 41 51 99 250 untagged',
         'port hybrid pvid vlan 250', 'mac-vlan enable', 'mac-authentication',
         'mac-authentication max-user 16', 'mac-authentication guest-vlan 250']


class ClassifyPortConfigTests(TestCase):
    def setUp(self):
        self.b, _ = switch_ports_bindings()
        self.classify = self.b['classify_port_config']

    def test_roles_follow_the_interface_config(self):
        cases = [
            ([], '', 'unknown'),
            (['description wired port'], 'wired port', 'unknown'),
            (['port access vlan 3'], 'Migration wired VLAN 3', 'wired_vlan_3'),
            (AP, 'Uplink to UniFi AP', 'ap'),
            (['port link-type hybrid', 'port hybrid vlan 11 21 tagged',
              'port hybrid vlan 99 250 untagged', 'port hybrid pvid vlan 2'], '', 'migration_ap'),
            (WIRED, 'wired port', 'wired'),
            (WIRED[:5] + ['mac-authentication max-user 256'], '', 'cheapap'),
            (['port link-type hybrid', 'port hybrid vlan 21 untagged', 'port hybrid pvid vlan 21',
              'ip source binding ip-address 10.7.21.9 mac-address aabb-ccdd-eeff'], '', 'fixed_ip'),
            (['port link-type trunk', 'port trunk permit vlan 1 to 3 11 21 31 41 51 99 250 1028',
              'port trunk pvid vlan 1028'], 'TRUNK-TO-PI-Kea', 'pi'),
            (['port link-type trunk', 'port trunk permit vlan 1 to 3 11 21 31 41 51 99 250',
              'port trunk pvid vlan 2'], 'Inter-switch link', 'inter_switch'),
            (['port link-type trunk', 'port trunk permit vlan 1 to 3 11 21 31 41 51 99 250',
              'port trunk pvid vlan 2'], 'TRUNK-TO-PI-Kea', 'pi'),
            # An ISP uplink whose description says nothing useful.
            (['port link-type trunk', 'undo port trunk permit vlan 1', 'port trunk permit vlan 2',
              'port trunk pvid vlan 2'], 'UPLINK-TO-O2', 'uplink_udm'),
        ]
        for lines, description, role in cases:
            with self.subTest(role=role, lines=lines):
                self.assertEqual(self.classify(lines, description), role)

    def test_truncated_output_never_yields_a_half_read_port(self):
        output = (
            '<Cam-01>display current-configuration interface\r\n'
            '#\r\ninterface Vlan-interface99\r\n ip address 10.7.99.31 255.255.255.0\r\n'
            '#\r\ninterface GigabitEthernet1/0/1\r\n#\r\n'
            'interface GigabitEthernet1/0/2\r\n port access vlan 3\r\n#\r\n'
            'interface Ten-GigabitEthernet1/0/49\r\n port link-type hybrid\r\n'
        )
        self.assertEqual(self.b['_parse_interface_configs'](output), {
            'GigabitEthernet1/0/1': [],
            'GigabitEthernet1/0/2': ['port access vlan 3'],
        })


class PushReachesSaveTests(TestCase):
    def setUp(self):
        self.b, self.core = switch_ports_bindings()

    def assert_saved_from_user_view(self, commands):
        ran = run_session(commands)
        self.assertIn(('user', 'save force'), ran)
        misplaced = [cmd for view, cmd in ran
                     if view == 'user' and cmd not in ('system-view', 'save force')]
        self.assertEqual(misplaced, [])

    def test_unclassified_port_is_saved(self):
        with stub_modules(self.core):
            for description in ('', 'Printer'):
                with self.subTest(description=description):
                    self.assert_saved_from_user_view(
                        self.b['_build_port_config']('GE1/0/5', 'unknown', description))

    def test_batch_survives_an_unclassified_port(self):
        with stub_modules(self.core):
            blocks = [self.b['_interface_block'](port, role, '')
                      for port, role in (('GE1/0/5', 'unknown'), ('GE1/0/6', 'wired_vlan_3'))]
        commands = '\n'.join(['system-view', *blocks, 'quit', 'save force'])
        self.assert_saved_from_user_view(commands)
        self.assertIn(('interface', 'port access vlan 3'), run_session(commands))

    def test_isp_port_reset_does_not_log_out(self):
        isp = load_names(ISP_ROUTERS, {'_build_reset_port_config', '_combine_switch_cmds'}, {
            'expand_switch_iface_name': self.core['expand_switch_iface_name'],
            'COMMON_PORT_UNDO_COMMANDS': self.core['COMMON_PORT_UNDO_COMMANDS'],
        })
        commands = isp['_combine_switch_cmds'](
            isp['_build_reset_port_config']('GE1/0/47'),
            'system-view\ninterface GigabitEthernet1/0/48\n port link-type trunk\nquit\nquit\nsave force',
        )
        self.assert_saved_from_user_view(commands)
        self.assertIn(('interface', 'port link-type trunk'), run_session(commands))


class PushOutcomeTests(TestCase):
    SAVED = 'Validating file. Please wait...\nSaved the current configuration to mainboard device successfully.'

    def setUp(self):
        self.outcome = switch_ports_bindings()[0]['_push_outcome']

    def test_applied_role_is_recorded(self):
        self.assertEqual(
            self.outcome('sw', 'wired_vlan_3', '', self.SAVED, ('wired_vlan_3', 'Migration wired VLAN 3')),
            ('wired_vlan_3', 'Migration wired VLAN 3', None))

    def test_db_follows_the_switch_when_the_role_was_not_applied(self):
        role, description, error = self.outcome('sw', 'wired', '', self.SAVED, ('unknown', ''))
        self.assertEqual((role, description), ('unknown', ''))
        self.assertIn('did not apply', error)

    def test_unsaved_or_unreadable_push_is_an_error(self):
        self.assertIn('save force', self.outcome('sw', 'unknown', '', 'no confirmation', ('unknown', ''))[2])
        self.assertEqual(self.outcome('sw', 'wired', '', None, None)[:2], (None, None))


class FastLinkStatusPollTests(TestCase):
    BRIEF = """
Brief information on interfaces in bridge mode:
Link: ADM - administratively down; Stby - standby
Interface            Link Speed   Duplex Type PVID Description
GE1/0/1              UP   1000M   F(a)   H    250  wired port
GigabitEthernet1/0/2 DOWN auto    A      H    250
XGE1/0/49            UP   10G     F      T    2    Inter-switch link
Ten-GigabitEthernet1/0/50 ADM auto A     A    1
Vlan1                UP   --      --     --   --
"""

    def _load(self, **overrides):
        bindings = {
            'os': os,
            're': re,
            'text': lambda sql: sql,
            'logger': SimpleNamespace(warning=lambda *a, **kw: None, info=lambda *a, **kw: None),
            'get_switch_hosts': lambda: ['10.7.99.31'],
            'run_switch_command': lambda *a, **kw: self.BRIEF,
        }
        bindings.update(overrides)
        load_names(SWITCH_PORTS, {
            '_INTERFACE_BRIEF_ROW_RE',
            '_shorten_iface_name',
            '_normalize_link_status',
            '_parse_interface_brief',
            '_LINK_POLL_ADVISORY_LOCK',
            'refresh_switch_link_statuses',
        }, bindings)
        return bindings

    def test_parse_interface_brief_normalizes_names_and_statuses(self):
        b = self._load()
        parsed = b['_parse_interface_brief'](self.BRIEF)
        self.assertEqual(parsed, {
            'GE1/0/1': 'UP',
            'GE1/0/2': 'DOWN',
            'XGE1/0/49': 'UP',
            'XGE1/0/50': 'ADMDOWN',
        })

    def test_refresh_skips_when_advisory_lock_held(self):
        ssh_calls = []

        class FakeConn:
            def __enter__(self): return self
            def __exit__(self, *a): return False
            def execute(self, sql, params=None):
                return SimpleNamespace(scalar=lambda: False)

        fake_db = SimpleNamespace(
            engine=SimpleNamespace(connect=lambda: FakeConn()),
            session=SimpleNamespace(execute=lambda *a, **kw: None, commit=lambda: None),
        )
        b = self._load(
            db=fake_db,
            run_switch_command=lambda *a, **kw: ssh_calls.append(a) or self.BRIEF,
        )
        res = b['refresh_switch_link_statuses'](min_age_sec=60)
        self.assertEqual(res, {'refreshed': False, 'reason': 'locked', 'updated': {}})
        self.assertEqual(ssh_calls, [])

    def test_refresh_skips_when_data_is_fresh_and_releases_lock(self):
        lock_ops, ssh_calls = [], []

        class FakeConn:
            def __enter__(self): return self
            def __exit__(self, *a): return False
            def execute(self, sql, params=None):
                lock_ops.append(sql)
                return SimpleNamespace(scalar=lambda: True)

        fake_db = SimpleNamespace(
            engine=SimpleNamespace(connect=lambda: FakeConn()),
            session=SimpleNamespace(
                execute=lambda sql, params=None: SimpleNamespace(fetchall=lambda: [('10.7.99.31',)]),
                commit=lambda: None,
            ),
        )
        b = self._load(
            db=fake_db,
            run_switch_command=lambda *a, **kw: ssh_calls.append(a) or self.BRIEF,
        )
        res = b['refresh_switch_link_statuses'](min_age_sec=60)
        self.assertEqual(res, {'refreshed': False, 'reason': 'fresh', 'updated': {}})
        self.assertEqual(ssh_calls, [])
        self.assertEqual(len(lock_ops), 2)
        self.assertIn('pg_advisory_unlock', lock_ops[1])

    def test_refresh_updates_link_statuses_only_and_releases_lock(self):
        lock_ops, updates, commits = [], [], []

        class FakeConn:
            def __enter__(self): return self
            def __exit__(self, *a): return False
            def execute(self, sql, params=None):
                lock_ops.append(sql)
                return SimpleNamespace(scalar=lambda: True)

        def fake_exec(sql, params=None):
            if 'UPDATE switch_ports' in sql:
                self.assertNotIn('UPPER(:link)', sql)
                updates.append(params)
                return SimpleNamespace()
            return SimpleNamespace(fetchall=lambda: [])

        fake_db = SimpleNamespace(
            engine=SimpleNamespace(connect=lambda: FakeConn()),
            session=SimpleNamespace(execute=fake_exec, commit=lambda: commits.append(1)),
        )
        b = self._load(db=fake_db)
        res = b['refresh_switch_link_statuses'](min_age_sec=60)
        self.assertTrue(res['refreshed'])
        self.assertEqual(res['updated'], {'10.7.99.31': 4})
        self.assertEqual(len(updates), 4)
        self.assertTrue(all('is_up' in u for u in updates))
        up_map = {u['name']: u['is_up'] for u in updates}
        self.assertTrue(up_map['GE1/0/1'])
        self.assertFalse(up_map['GE1/0/2'])
        self.assertEqual(len(commits), 1)
        self.assertIn('pg_advisory_unlock', lock_ops[-1])


class WiredUnregisterAndReplugTests(TestCase):

    def test_admin_delete_device_commits_then_disconnects_and_replugs_wired(self):
        events = []
        dev = SimpleNamespace(
            mac_address='84:47:09:49:d5:06',
            ip_address='10.7.21.15',
            assigned_vlan=21,
            current_vlan=21,
            connection_type='wired',
            internet_accessible=False,
        )
        bindings = {
            'Device': SimpleNamespace(query=SimpleNamespace(get_or_404=lambda _id: dev)),
            'is_blocked_pool_ip': lambda _ip: False,
            '_get_kea': lambda: None,
            'close_ownership': lambda mac, commit=False: events.append(('close_ownership', mac)),
            'sync_registration_status': lambda d: events.append(('sync', d.stale)),
            'central_client': SimpleNamespace(
                queue_device_unregistered=lambda mac: events.append(('central', mac)),
            ),
            'db': SimpleNamespace(session=SimpleNamespace(commit=lambda: events.append(('commit',)))),
            'send_coa_disconnect': lambda mac: events.append(('coa_disconnect', mac)) or True,
            '_replug_switch_port_for_mac': lambda mac: events.append(('replug', mac)) or True,
            'cleanup_orphan_hijack_rules': lambda: events.append(('cleanup',)),
            'flash': lambda *a, **kw: None,
            'logger': SimpleNamespace(info=lambda *a, **kw: None, warning=lambda *a, **kw: None),
            'redirect': lambda url: url,
            'url_for': lambda ep: ep,
        }
        load_names(APP / 'blueprints/admin/devices.py', {'delete_device'}, bindings)
        bindings['delete_device'](2348)

        commit_idx = events.index(('commit',))
        coa_idx = events.index(('coa_disconnect', '84:47:09:49:d5:06'))
        replug_idx = events.index(('replug', '84:47:09:49:d5:06'))
        self.assertLess(commit_idx, coa_idx)
        self.assertLess(coa_idx, replug_idx)

    def test_replug_script_uses_psql_database_url_for_cache_lookup_and_update(self):
        script = (ROOT / 'scripts/hp5130-replug.sh').read_text(encoding='utf-8')
        self.assertIn('psql "${DATABASE_URL}" -tAc \\\n    "SELECT switch_iface, COALESCE(switch_host, \'\') FROM mac_port_cache', script)
        self.assertIn('psql "${DATABASE_URL}" -c "$_cache_sql"', script)


if __name__ == '__main__':
    main()
