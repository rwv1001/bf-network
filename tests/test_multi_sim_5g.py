"""Run: python3 -m unittest discover -s tests -p 'test_multi_sim_5g.py' -v
No Flask, database, or modem required for these focused unit tests.
"""
import importlib.util
from datetime import datetime
from pathlib import Path
from unittest import TestCase, main

ROOT = Path(__file__).resolve().parents[1]
ROUTER_5G = ROOT / 'captive-portal/app/core/router_5g.py'


def _load_router_5g():
    spec = importlib.util.spec_from_file_location('router_5g_under_test', ROUTER_5G)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class MultiSimLogicTests(TestCase):
    def setUp(self):
        self.m = _load_router_5g()

    def test_billing_cycle_start_before_and_after_reset_day(self):
        # On Dec 19 with billing day 15 -> Dec 15 00:00
        self.assertEqual(
            self.m.compute_billing_cycle_start(datetime(2026, 12, 19, 14, 0), 15),
            datetime(2026, 12, 15, 0, 0, 0),
        )
        # On Jan 10 with billing day 15 -> Dec 15 of previous year
        self.assertEqual(
            self.m.compute_billing_cycle_start(datetime(2027, 1, 10, 8, 0), 15),
            datetime(2026, 12, 15, 0, 0, 0),
        )

    def test_quota_window_respects_last_switch_to_prevent_ping_pong(self):
        now = datetime(2026, 12, 19, 12, 0)
        switched = datetime(2026, 12, 18, 3, 0)
        self.assertEqual(
            self.m.compute_quota_window_start(now, 'rolling_30d', 1, switched),
            switched,
        )
        self.assertEqual(
            self.m.compute_quota_window_start(now, 'billing_cycle', 1, None),
            datetime(2026, 12, 1, 0, 0, 0),
        )

    def test_periodic_switch_fires_once_after_scheduled_time(self):
        now = datetime(2026, 12, 15, 3, 5)
        ok, reason = self.m.should_auto_switch_sim(
            is_multi_sim=True,
            switch_mode='periodic',
            now_utc=now,
            last_switched_at=datetime(2026, 11, 15, 3, 5),
            switch_day=15,
            switch_time='03:00',
        )
        self.assertTrue(ok)
        self.assertIn('periodic', reason)

        # Already switched after this month's scheduled slot -> do not repeat
        ok2, _ = self.m.should_auto_switch_sim(
            is_multi_sim=True,
            switch_mode='periodic',
            now_utc=datetime(2026, 12, 15, 6, 0),
            last_switched_at=datetime(2026, 12, 15, 3, 5),
            switch_day=15,
            switch_time='03:00',
        )
        self.assertFalse(ok2)

    def test_quota_switch_fires_at_threshold_and_respects_cooldown(self):
        now = datetime(2026, 12, 19, 12, 0)
        ok, reason = self.m.should_auto_switch_sim(
            is_multi_sim=True,
            switch_mode='quota',
            now_utc=now,
            last_switched_at=None,
            quota_gb=600.0,
            used_gb=601.5,
        )
        self.assertTrue(ok)
        self.assertIn('quota exceeded', reason)

        # Below quota -> false
        ok_low, _ = self.m.should_auto_switch_sim(
            is_multi_sim=True,
            switch_mode='quota',
            now_utc=now,
            last_switched_at=None,
            quota_gb=600.0,
            used_gb=599.9,
        )
        self.assertFalse(ok_low)

        # Within 1h cooldown -> false
        ok_cd, _ = self.m.should_auto_switch_sim(
            is_multi_sim=True,
            switch_mode='quota',
            now_utc=now,
            last_switched_at=datetime(2026, 12, 19, 11, 30),
            quota_gb=600.0,
            used_gb=650.0,
        )
        self.assertFalse(ok_cd)

    def test_next_sim_slot_cycles(self):
        self.assertEqual(self.m.next_sim_slot(1, 2), 2)
        self.assertEqual(self.m.next_sim_slot(2, 2), 1)

    def test_multi_board_slots_and_skipping_disabled_slots(self):
        import json
        from types import SimpleNamespace
        router = SimpleNamespace(
            sim_count=4,
            sim1_label='EE', sim1_apn='everywhere',
            sim2_label='', sim2_apn='',
            sim_slots_json=json.dumps([
                {'slot': 1, 'label': 'EE #1', 'apn': 'everywhere', 'enabled': True},
                {'slot': 2, 'label': 'Empty', 'apn': '', 'enabled': False},
                {'slot': 3, 'label': 'Three #1', 'apn': 'three.co.uk', 'enabled': True},
                {'slot': 4, 'label': 'Vodafone #1', 'apn': 'wap.vodafone.co.uk', 'enabled': True},
            ]),
        )
        slots = self.m.get_sim_slots(router)
        self.assertEqual(len(slots), 4)
        self.assertEqual((slots[2]['board'], slots[2]['board_slot']), (2, 1))
        self.assertEqual((slots[3]['board'], slots[3]['board_slot']), (2, 2))
        # Slot 2 is disabled -> from 1 skips directly to 3, then 4, then wraps to 1
        self.assertEqual(self.m.next_sim_slot(1, 4, slots), 3)
        self.assertEqual(self.m.next_sim_slot(3, 4, slots), 4)
        self.assertEqual(self.m.next_sim_slot(4, 4, slots), 1)

    def test_slot_states_default_location_and_skipping_empty_and_expired(self):
        import json
        from datetime import date
        from types import SimpleNamespace

        today = date(2026, 12, 20)
        router = SimpleNamespace(
            sim_count=4,
            sim1_label='', sim1_apn='',
            sim2_label='', sim2_apn='',
            sim_slots_json=json.dumps([
                {'slot': 1, 'label': 'EE Active', 'sim_status': 'no_expiry', 'enabled': True},
                {'slot': 2, 'label': 'Unused', 'sim_status': 'empty', 'enabled': True},
                {'slot': 3, 'label': 'Old Prepaid', 'sim_status': 'expires', 'expiry_date': '2026-12-19', 'enabled': True},
                {'slot': 4, 'label': 'Three Valid', 'sim_status': 'expires', 'expiry_date': '2026-12-25', 'enabled': True},
            ]),
        )
        slots = self.m.get_sim_slots(router)
        # Empty slot is forced disabled; default Waveshare locations include board & silkscreen SIM1/SIM2
        self.assertFalse(slots[1]['enabled'])
        self.assertEqual(slots[1]['sim_status'], 'empty')
        self.assertIn('Waveshare #2', slots[2]['location'])
        self.assertIn('SIM1', slots[2]['location'])
        self.assertIn('Waveshare #2', slots[3]['location'])
        self.assertIn('SIM2', slots[3]['location'])

        # From slot 1: skips slot 2 (empty) and slot 3 (expired) -> lands on slot 4
        self.assertEqual(self.m.next_sim_slot(1, 4, slots, today=today), 4)
        # From slot 4: wraps to slot 1 (no_expiry)
        self.assertEqual(self.m.next_sim_slot(4, 4, slots, today=today), 1)

        # If all slots are empty or expired -> returns None
        all_bad = [
            {'slot': 1, 'sim_status': 'empty', 'enabled': False},
            {'slot': 2, 'sim_status': 'expires', 'expiry_date': '2026-12-01', 'enabled': True},
        ]
        self.assertIsNone(self.m.next_sim_slot(1, 2, all_bad, today=today))

        # Active expired SIM triggers auto-switch
        ok, reason = self.m.should_auto_switch_sim(
            is_multi_sim=True,
            switch_mode='periodic',
            now_utc=datetime(2026, 12, 20, 12, 0),
            last_switched_at=None,
            active_slot_expired=True,
        )
        self.assertTrue(ok)
        self.assertIn('expired', reason)

    def test_evaluate_sim_alerts_expiry_and_data_limit_with_dedup_and_reset(self):
        from datetime import date

        today = date(2026, 12, 20)
        slots = [
            {
                'slot': 1, 'board': 1, 'board_slot': 1, 'label': 'EE Prepaid',
                'location': 'Waveshare #1 – SIM1 slot (silkscreen SIM1 / UIM1)',
                'sim_status': 'expires', 'expiry_date': '2026-12-25',  # 5 days -> 7d stage
                'data_limit_gb': 100.0, 'data_used_gb': 30.0, 'usage_reset_at': None, 'enabled': True,
            },
            {
                'slot': 2, 'board': 1, 'board_slot': 2, 'label': 'Empty Slot',
                'location': 'Waveshare #1 – SIM2 slot (silkscreen SIM2 / UIM2)',
                'sim_status': 'empty', 'expiry_date': None,
                'data_limit_gb': None, 'data_used_gb': 0.0, 'usage_reset_at': None, 'enabled': False,
            },
            {
                'slot': 3, 'board': 2, 'board_slot': 1, 'label': 'Rolling Contract',
                'location': 'Waveshare #2 – SIM1 slot (silkscreen SIM1 / UIM1)',
                'sim_status': 'no_expiry', 'expiry_date': None,
                'data_limit_gb': None, 'data_used_gb': 0.0, 'usage_reset_at': None, 'enabled': True,
            },
            {
                'slot': 4, 'board': 2, 'board_slot': 2, 'label': 'Expired Standby',
                'location': 'Waveshare #2 – SIM2 slot (silkscreen SIM2 / UIM2)',
                'sim_status': 'expires', 'expiry_date': '2026-12-19',  # expired
                'data_limit_gb': None, 'data_used_gb': 0.0, 'usage_reset_at': None, 'enabled': True,
            },
        ]

        # Slot 1 is active with 55 GB in current segment -> 30 + 55 = 85 GB (85% -> 80% alert)
        alerts, state = self.m.evaluate_sim_alerts(
            router_id=7, router_name='5G-Primary', slots=slots,
            active_sim=1, current_period_gb=55.0, today=today, alert_state={},
        )
        kinds_slots = {(a['kind'], a['slot']) for a in alerts}
        self.assertEqual(kinds_slots, {('expiry', 1), ('data_limit', 1), ('expiry', 4)})

        exp1 = next(a for a in alerts if a['kind'] == 'expiry' and a['slot'] == 1)
        self.assertEqual(exp1['stage'], '7d')
        self.assertEqual(exp1['location'], 'Waveshare #1 – SIM1 slot (silkscreen SIM1 / UIM1)')

        data1 = next(a for a in alerts if a['kind'] == 'data_limit' and a['slot'] == 1)
        self.assertEqual(data1['threshold'], 80)
        self.assertAlmostEqual(data1['used_gb'], 85.0)

        # Re-evaluating with same state produces no duplicate alerts
        alerts2, _ = self.m.evaluate_sim_alerts(
            router_id=7, router_name='5G-Primary', slots=slots,
            active_sim=1, current_period_gb=55.0, today=today, alert_state=state,
        )
        self.assertEqual(alerts2, [])

        # Accumulating usage across switch preserves slot 1's 85 GB
        acc = self.m.accumulate_active_sim_usage(slots, active_sim=1, delta_gb=55.0)
        self.assertAlmostEqual(acc[0]['data_used_gb'], 85.0)

        # Replacing SIM 1 (new usage_reset_at & expiry) re-arms alerts for the new SIM
        slots[0]['usage_reset_at'] = '2026-12-20T18:00:00'
        slots[0]['data_used_gb'] = 0.0
        alerts3, _ = self.m.evaluate_sim_alerts(
            router_id=7, router_name='5G-Primary', slots=slots,
            active_sim=1, current_period_gb=96.0, today=today, alert_state=state,
        )
        self.assertEqual(len(alerts3), 1)
        self.assertEqual(alerts3[0]['kind'], 'data_limit')
        self.assertEqual(alerts3[0]['threshold'], 95)


class RfSwitchSafetyTests(TestCase):
    def test_board_to_ab_bits_truth_table(self):
        rf_path = ROOT / 'scripts/ubuntu-5g-rf-switch.py'
        spec = importlib.util.spec_from_file_location('rf_switch_under_test', rf_path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        self.assertEqual(mod.board_to_ab_bits(1), 0b00)
        self.assertEqual(mod.board_to_ab_bits(2), 0b01)
        self.assertEqual(mod.board_to_ab_bits(3), 0b10)
        self.assertEqual(mod.board_to_ab_bits(4), 0b11)
        self.assertEqual(mod.board_to_ab_bits(2, swap_ab=True), 0b10)
        with self.assertRaises(ValueError):
            mod.board_to_ab_bits(5)

    def test_sim_control_turns_all_radios_off_before_rf_switch_and_radio_on(self):
        src = (ROOT / 'scripts/ubuntu-5g-sim-control.sh').read_text(encoding='utf-8')
        idx_cfun4 = src.index('AT+CFUN=4')
        idx_rf = src.index('/usr/local/bin/bf-5g-rf-switch set')
        idx_cfun1 = src.index('AT+CFUN=1')
        self.assertLess(idx_cfun4, idx_rf)
        self.assertLess(idx_rf, idx_cfun1)


if __name__ == '__main__':
    main()
