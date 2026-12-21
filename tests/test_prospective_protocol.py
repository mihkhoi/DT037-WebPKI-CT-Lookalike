"""Time and development-group leakage barriers, using synthetic rows."""

import unittest
from datetime import datetime, timedelta, timezone

from prospective_evaluation import exclusion_reason


class ProspectiveProtocolTests(unittest.TestCase):
    def setUp(self):
        self.start = datetime(2026, 12, 11, tzinfo=timezone.utc)
        self.finish = self.start + timedelta(seconds=30)
        self.row = {
            "log_state": "usable",
            "ct_timestamp_utc": (self.start + timedelta(seconds=10)).isoformat(),
            "registered_domain": "new.test",
        }

    def test_new_group_after_registration_is_eligible(self):
        self.assertIsNone(exclusion_reason(self.row, self.start, self.finish, {"old.test"}))

    def test_readonly_leaf_is_never_future_test_data(self):
        row = {**self.row, "log_state": "readonly"}
        self.assertEqual(
            exclusion_reason(row, self.start, self.finish, set()), "log_not_usable_at_capture"
        )

    def test_old_leaf_downloaded_today_is_excluded(self):
        row = {**self.row, "ct_timestamp_utc": (self.start - timedelta(milliseconds=1)).isoformat()}
        self.assertEqual(
            exclusion_reason(row, self.start, self.finish, set()),
            "leaf_before_protocol_registration",
        )

    def test_subdomain_of_a_seen_registration_group_is_excluded(self):
        self.assertEqual(
            exclusion_reason(self.row, self.start, self.finish, {"new.test"}),
            "registered_domain_seen_in_development",
        )

    def test_far_future_timestamp_is_excluded(self):
        row = {**self.row, "ct_timestamp_utc": (self.finish + timedelta(seconds=6)).isoformat()}
        self.assertEqual(
            exclusion_reason(row, self.start, self.finish, set()),
            "leaf_timestamp_outside_capture_clock_tolerance",
        )


if __name__ == "__main__":
    unittest.main()
