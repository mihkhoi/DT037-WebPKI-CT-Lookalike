"""Synthetic .test fixtures only; no labels are written to the real review store."""

import json
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from ct_review_metrics import evaluate
from review_server import ReviewServer
from review_store import ReviewStore, consensus_records


def fixture_packet():
    cases = {
        key: {
            "case_id": key,
            "brand": "Example",
            "registered_domain": key + ".test",
            "catalogue_domain": "example.test",
            "case_host_count": "1",
        }
        for key in ("one", "two")
    }
    hosts = {key: [{"domain_ascii": key + ".test"}] for key in cases}
    rankings = [
        {"policy": policy, "rank": str(i + 1), "case_id": key, "registered_domain": key + ".test"}
        for policy in ("B0", "B1", "B1_U", "B1_S", "B2")
        for i, key in enumerate(cases)
    ]
    packet = SimpleNamespace(
        cases=cases,
        hosts=hosts,
        rankings=rankings,
        fingerprint="synthetic-fixture",
        folder=Path("synthetic-fixture"),
    )
    packet.detail = lambda key: {"case_id": key, "brand": "Example", "hosts": hosts[key]}
    return packet


def review(slot="A", case_id="one", label="look_alike", **changes):
    record = {
        "slot": slot,
        "case_id": case_id,
        "label": label,
        "reviewer_id": "fixture-" + slot,
        "evidence": "Synthetic fixture roster only",
        "notes": "Synthetic explanation, not an experimental label",
        "witness_host": case_id + ".test",
        "roster_reviewed": True,
        "human_declaration": True,
        "expected_revision": 0,
    }
    return {**record, **changes}


class ReviewStoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.packet = fixture_packet()
        self.store = ReviewStore(self.packet, Path(self.tmp.name) / "state.json")

    def test_empty_store_stays_empty_and_does_not_create_labels(self):
        self.assertEqual(self.store.load()["records"], {})
        self.assertFalse(self.store.path.exists())

    def test_revision_and_audit_chain_detect_tampering(self):
        first = self.store.save(review())
        self.assertEqual(first["revision"], 1)
        self.store.save(review(expected_revision=1, notes="Updated synthetic rationale"))
        self.assertEqual(len(self.store.load()["events"]), 2)
        state = json.loads(self.store.path.read_bytes())
        state["events"][0]["record"]["label"] = "uncertain"
        self.store.path.write_text(json.dumps(state), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "audit chain"):
            self.store.load()

    def test_same_person_cannot_fill_both_forms(self):
        self.store.save(review(reviewer_id="Reviewer-01"))
        with self.assertRaisesRegex(ValueError, "same reviewer"):
            self.store.save(review(slot="B", reviewer_id=" reviewer-01 "))

    def test_form_identity_and_expected_revision_are_enforced(self):
        self.store.save(review())
        with self.assertRaisesRegex(ValueError, "another window"):
            self.store.save(review())
        with self.assertRaisesRegex(ValueError, "consistent reviewer"):
            self.store.save(review(case_id="two", reviewer_id="somebody-else"))

    def test_positive_requires_observed_witness_and_human_declaration(self):
        for changes in (
            {"witness_host": "not-in-roster.test"},
            {"human_declaration": False},
            {"case_id": "unknown"},
        ):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                self.store.save(review(**changes))

    def test_negative_requires_full_roster_and_official_context_source(self):
        with self.assertRaisesRegex(ValueError, "full hostname"):
            self.store.save(review(label="lexical_collision", roster_reviewed=False))
        with self.assertRaisesRegex(ValueError, "HTTPS"):
            self.store.save(review(label="verified_official"))

    def test_uncertain_and_disagreement_remain_unknown(self):
        self.store.save(review(label="uncertain"))
        self.store.save(review(slot="B"))
        self.assertIsNone(consensus_records(self.packet, self.store.load())[0]["relevance"])
        self.store.save(review(expected_revision=1, label="lexical_collision"))
        row = consensus_records(self.packet, self.store.load())[0]
        self.assertIsNone(row["relevance"])
        self.assertEqual(row["status"], "disagreement")

    def test_other_reviewer_answers_are_not_exported(self):
        self.store.save(review())
        self.store.save(review(slot="B", label="uncertain"))
        self.assertEqual(self.store.own_records("A")["one"]["label"], "look_alike")
        self.assertTrue(all(r["slot"] == "A" for r in self.store.own_records("A").values()))

    def test_packet_binding_prevents_reusing_labels_on_changed_data(self):
        self.store.save(review())
        self.packet.fingerprint = "different"
        with self.assertRaisesRegex(ValueError, "different packet"):
            self.store.load()


class CTMetricsTests(unittest.TestCase):
    def setUp(self):
        self.packet = fixture_packet()

    def test_no_labels_produces_bounds_not_a_fabricated_precision(self):
        summary, _, rows, _ = evaluate(self.packet, {"records": {}}, ks=(1, 2))
        self.assertIsNone(summary["binary_cohen_kappa"])
        self.assertTrue(
            all(r["precision_at_k"] is None and r["ndcg_at_k_union_pool"] is None for r in rows)
        )
        self.assertTrue(
            all(r["precision_lower_bound"] == 0 and r["precision_upper_bound"] == 1 for r in rows)
        )

    def test_consensus_metrics_and_false_positive_categories(self):
        records = {}
        for slot in ("A", "B"):
            for key, label in (("one", "look_alike"), ("two", "lexical_collision")):
                records[slot + ":" + key] = review(slot, key, label)
        summary, _, rows, categories = evaluate(self.packet, {"records": records}, ks=(2,))
        self.assertTrue(summary["all_union_cases_resolved"])
        self.assertEqual(summary["binary_cohen_kappa"], 1)
        self.assertTrue(
            all(r["precision_at_k"] == 0.5 and r["ndcg_at_k_union_pool"] == 1 for r in rows)
        )
        self.assertTrue(any(r["category"] == "lexical_collision" for r in categories))

    def test_one_resolved_case_does_not_resolve_missing_case(self):
        records = {slot + ":one": review(slot) for slot in ("A", "B")}
        _, _, rows, _ = evaluate(self.packet, {"records": records}, ks=(1, 2))
        top_two = [r for r in rows if r["k_requested"] == 2]
        self.assertTrue(
            all(r["precision_at_k"] is None and r["precision_lower_bound"] == 0.5 for r in top_two)
        )


class LocalHTTPTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.server = ReviewServer(
            ("127.0.0.1", 0), fixture_packet(), Path(cls.tmp.name) / "state.json"
        )
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = f"http://127.0.0.1:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=3)
        cls.tmp.cleanup()

    def request(self, path, data=None, **headers):
        defaults = {
            "Content-Type": "application/json",
            "Origin": self.base,
            "X-CSRF-Token": self.server.token,
        }
        request = Request(
            self.base + path,
            data=json.dumps(data).encode() if data is not None else None,
            headers={**defaults, **headers},
        )
        return urlopen(request, timeout=5)

    def test_no_directory_listing_or_path_traversal(self):
        with self.assertRaises(HTTPError) as raised:
            self.request("/../../data/brands.csv")
        self.assertEqual(raised.exception.code, 404)
        raised.exception.close()

    def test_bad_origin_token_and_host_are_rejected(self):
        for headers in (
            {"Origin": "http://evil.test"},
            {"X-CSRF-Token": "wrong"},
            {"Host": "evil.test"},
        ):
            with self.subTest(headers=headers), self.assertRaises(HTTPError) as raised:
                self.request("/api/review", review(), **headers)
            self.assertEqual(raised.exception.code, 403)
            raised.exception.close()

    def test_valid_fixture_save_and_invalid_label(self):
        with self.request("/api/review", review(case_id="two")) as response:
            self.assertEqual(json.load(response)["revision"], 1)
        with self.assertRaises(HTTPError) as raised:
            self.request("/api/review", review(label="malicious"))
        self.assertEqual(raised.exception.code, 400)
        raised.exception.close()

    def test_input_url_is_rejected_without_visiting_candidate(self):
        for value in ("https://candidate.test/path", "candidate.test", "127.0.0.1"):
            with self.subTest(value=value), self.assertRaises(HTTPError) as raised:
                self.request("/api/score", {"domain": value})
            self.assertEqual(raised.exception.code, 400)
            raised.exception.close()

    def test_official_catalogue_match_has_score_but_is_not_queued(self):
        with self.request("/api/score", {"domain": "mail.google.com"}) as response:
            result = json.load(response)
        self.assertEqual(result["normalized"]["registered_domain"], "google.com")
        self.assertEqual(len(result["scores"]), 5)
        self.assertTrue(all(row["catalog_domain_match"] for row in result["scores"]))
        self.assertTrue(all(not row["review_flag"] for row in result["scores"]))


if __name__ == "__main__":
    unittest.main()
