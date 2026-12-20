"""Run: python3 -m unittest discover -s tests -p 'test_acl_rule_allocations.py' -v
Verifies ACL rule_num range constraints and blocked-pool pre-allocation guards.
"""
from pathlib import Path
from unittest import TestCase, main

ROOT = Path(__file__).resolve().parents[1]


class AclRuleAllocationTests(TestCase):
    def test_range_constraint_is_10000_to_19999_everywhere(self):
        for rel in (
            'captive-portal/init-db.sql',
            'docker-compose.yml',
            'captive-portal/commit-migrations/acl-rule-alloc-up.sh',
        ):
            src = (ROOT / rel).read_text(encoding='utf-8')
            self.assertIn(
                'CHECK (rule_num BETWEEN 10000 AND 19999)',
                src,
                f'{rel} should constrain acl_rule_allocations.rule_num to 10000..19999',
            )
            self.assertNotIn(
                'CHECK (rule_num BETWEEN 1 AND 19999)',
                src,
                f'{rel} still allows rule_num 1..9999 (overlaps baseline ACL rules)',
            )

    def test_hp5130_acl_checks_blocked_pool_before_inserting_in_both_paths(self):
        src = (ROOT / 'scripts/hp5130-acl.sh').read_text(encoding='utf-8')
        # RULE_BASE is clamped to 10000..19999
        self.assertIn('[ "$RULE_BASE" -lt 10000 ] || [ "$RULE_BASE" -gt 19999 ]', src)

        # Find both INSERT INTO acl_rule_allocations occurrences (batch + single)
        insert_positions = []
        pos = 0
        while True:
            idx = src.find('INSERT INTO acl_rule_allocations', pos)
            if idx == -1:
                break
            insert_positions.append(idx)
            pos = idx + 1
        self.assertEqual(len(insert_positions), 2)

        # Each INSERT must be preceded closely by an ip_in_blocked_pool guard
        for idx in insert_positions:
            preceding = src[max(0, idx - 1200):idx]
            self.assertIn(
                'ip_in_blocked_pool',
                preceding,
                'ip_in_blocked_pool must run BEFORE INSERT INTO acl_rule_allocations',
            )


if __name__ == '__main__':
    main()
