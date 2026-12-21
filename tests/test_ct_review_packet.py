import csv
import tempfile
import unittest
from pathlib import Path

from prepare_ct_review import (
    POLICY_ORDER, RATER_COLUMNS, build_packet, group_rankings, write_csv,
)


def score(policy, host, registered, brand="Google", value=0.9, catalogue=False):
    return {"policy": policy, "domain_ascii": host, "registered_domain": registered,
            "brand": brand, "priority_score": value, "catalog_domain_match": catalogue}


def observation(host, registered, wildcard=False):
    return {"domain_ascii": host, "registered_domain": registered,
            "dns_name": ("*." if wildcard else "") + host, "is_wildcard": wildcard,
            "operator": "Fixture", "leaf_index": "1", "ct_timestamp_utc": "2026-01-01T00:00:00Z",
            "source_file": "Fixture/fixture.json"}


class ReviewPacketTests(unittest.TestCase):
    def test_group_score_is_maximum_and_count_is_unique_hosts(self):
        rows = [score("B0", "a.demo.test", "demo.test", value=0.8),
                score("B0", "b.demo.test", "demo.test", value=0.95),
                score("B0", "x.other.test", "other.test", value=0.9)]
        rankings, selected = group_rankings(rows, 1)
        self.assertEqual(rankings[0]["registered_domain"], "demo.test")
        self.assertEqual(rankings[0]["max_priority_score"], 0.95)
        self.assertEqual(rankings[0]["policy_group_host_count"], 2)
        self.assertEqual(selected, {("Google", "demo.test")})

    def test_ties_order_by_domain_then_brand_independent_of_input(self):
        rows = [score("B0", "z.z.test", "z.test"),
                score("B0", "x.a.test", "a.test", brand="PayPal"),
                score("B0", "y.a.test", "a.test", brand="Google")]
        first, _ = group_rankings(rows, 5)
        second, _ = group_rankings(list(reversed(rows)), 5)
        self.assertEqual(first, second)
        self.assertEqual([(r["registered_domain"], r["brand"]) for r in first],
                         [("a.test", "Google"), ("a.test", "PayPal"), ("z.test", "Google")])

    def test_catalogue_filtered_without_inventing_negative_label(self):
        rows = [score("B0", "www.google.com", "google.com", value=1, catalogue="True"),
                score("B0", "low.demo.test", "demo.test", value=0.1)]
        rankings, selected = group_rankings(rows, 1)
        self.assertEqual(len(rankings), 1)
        self.assertEqual(selected, {("Google", "demo.test")})
        self.assertNotIn("label", rankings[0])

    def test_top_k_union_keeps_case_selected_by_other_policy(self):
        rows = [score("B0", "a.a.test", "a.test", value=0.9), score("B0", "b.b.test", "b.test", value=0.8),
                score("B1", "a.a.test", "a.test", value=0.7), score("B1", "b.b.test", "b.test", value=0.95)]
        rankings, selected = group_rankings(rows, 1)
        self.assertEqual(selected, {("Google", "a.test"), ("Google", "b.test")})
        self.assertTrue(all(row["case_in_union"] for row in rankings))
        self.assertEqual(sum(row["selected_for_this_policy"] for row in rankings), 2)

    def test_common_case_roster_includes_hosts_not_assigned_by_policy(self):
        rows = [score("B0", "one.demo.test", "demo.test")]
        obs = [observation("one.demo.test", "demo.test"), observation("two.demo.test", "demo.test", True)]
        packet = build_packet(rows, obs, [{"brand": "Google", "official_domain": "google.com"}], 1)
        self.assertEqual(packet["cases"][0]["case_host_count"], 2)
        self.assertEqual(packet["cases"][0]["policy_group_host_counts"], '{"B0": 1}')
        self.assertEqual(len(packet["hosts"]), 2)
        self.assertTrue(any(host["has_wildcard_observation"] for host in packet["hosts"]))
        self.assertEqual(len(packet["sources"]), 2)

    def test_rater_fields_are_genuinely_blank_after_csv_roundtrip(self):
        packet = build_packet([score("B0", "a.demo.test", "demo.test")],
                              [observation("a.demo.test", "demo.test")], [], 1)
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "reviewer.csv"
            write_csv(target, packet["raters"], RATER_COLUMNS)
            with target.open(encoding="utf-8-sig", newline="") as file:
                rows = list(csv.DictReader(file))
        self.assertEqual(len(rows), 1)
        for field in ("label", "reviewer_id", "evidence", "notes"):
            self.assertEqual(rows[0][field], "")

    def test_empty_sample_is_supported_with_header_only_rater_sheet(self):
        packet = build_packet([], [], [], 50)
        self.assertEqual(packet["cases"], [])
        self.assertEqual(packet["raters"], [])
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "empty.csv"
            write_csv(path, [], RATER_COLUMNS)
            with path.open(encoding="utf-8-sig", newline="") as file:
                reader = csv.DictReader(file)
                self.assertEqual(reader.fieldnames, list(RATER_COLUMNS))
                self.assertEqual(list(reader), [])

    def test_invalid_top_k_and_duplicate_policy_host_rejected(self):
        with self.assertRaises(ValueError):
            group_rankings([], 0)
        row = score("B0", "a.demo.test", "demo.test")
        with self.assertRaises(ValueError):
            group_rankings([row, row], 1)

    def test_case_ids_and_representative_hosts_are_deterministic(self):
        rows = [score(policy, "a.demo.test", "demo.test", value=0.9) for policy in POLICY_ORDER]
        obs = [observation("a.demo.test", "demo.test")]
        first = build_packet(rows, obs, [], 1)
        second = build_packet(list(reversed(rows)), obs, [], 1)
        self.assertEqual(first["cases"], second["cases"])
        self.assertEqual(first["raters"], second["raters"])


if __name__ == "__main__":
    unittest.main()
