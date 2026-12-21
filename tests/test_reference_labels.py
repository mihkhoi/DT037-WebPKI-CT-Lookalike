"""Source labels stay separate from score features and hostname-wide verdicts."""
import csv
import json
from pathlib import Path
import tempfile
import unittest

from reference_labels import (
    FEATURE_FIELDS, SOURCE_FIELDS, _validate_saved_rows,
    build_pools, build_reference_pool, load_aliases,
)

ROOT = Path(__file__).resolve().parents[1]


def row(phish_id, host, target, registered="example.com", **extra):
    return {"phish_id": str(phish_id), "domain_ascii": host,
            "registered_domain": registered, "reported_target": target, **extra}


def write_rows(path, rows, fields):
    with path.open("w", encoding="utf-8", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)


class AliasValidationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.folder = Path(self.temp.name)
        self.catalogue = self.folder / "brands.csv"
        self.aliases = self.folder / "aliases.csv"
        write_rows(self.catalogue, [{"brand": "Amazon"}, {"brand": "PayPal"}], ["brand"])

    def load(self, rows):
        write_rows(self.aliases, rows, ["source_target", "brand"])
        return load_aliases(self.aliases, self.catalogue)

    def test_only_strip_casefold_and_canonical_catalogue_brand(self):
        aliases = self.load([{"source_target": " Amazon.com ", "brand": "amazon"}])
        self.assertEqual(aliases, {"amazon.com": "Amazon"})
        self.assertNotIn("amazon payments", aliases)

    def test_duplicate_normalized_alias_rejected_even_same_destination(self):
        with self.assertRaisesRegex(ValueError, "Duplicate normalized"):
            self.load([{"source_target": "PayPal", "brand": "PayPal"},
                       {"source_target": " paypal ", "brand": "PayPal"}])

    def test_unknown_target_is_not_a_negative_or_mapped_brand(self):
        for target in ["Other", " UNKNOWN ", ""]:
            with self.subTest(target=target), self.assertRaises(ValueError):
                self.load([{"source_target": target, "brand": "PayPal"}])

    def test_outside_catalogue_destination_rejected(self):
        with self.assertRaisesRegex(ValueError, "outside"):
            self.load([{"source_target": "Google", "brand": "Google"}])


class ReferencePoolTests(unittest.TestCase):
    aliases = {"paypal": "PayPal", "amazon": "Amazon", "amazon.com": "Amazon"}

    def test_multiple_urls_preserve_ids_but_make_one_pair(self):
        result = build_pools([row(1, "shop.example.com", "Amazon"),
                              row(2, "shop.example.com", "Amazon.com")], self.aliases)
        self.assertEqual(len(result["pairs"]), 1)
        self.assertEqual(result["pairs"][0]["source_url_records"], 2)
        self.assertEqual(result["pairs"][0]["phish_ids"], ["1", "2"])
        self.assertEqual(result["pairs"][0]["observed_source_targets"], ["Amazon", "Amazon.com"])
        self.assertEqual(result["strict_hosts"][0]["source_brand"], "Amazon")

    def test_multibrand_source_is_preserved_not_forced_into_one_class(self):
        result = build_pools([row(1, "shared.example.com", "PayPal"),
                              row(2, "shared.example.com", "Amazon")], self.aliases)
        self.assertEqual(len(result["pairs"]), 2)
        self.assertEqual(result["hosts"][0]["source_brands"], ["Amazon", "PayPal"])
        self.assertIsNone(result["hosts"][0]["strict_source_brand"])
        self.assertEqual(result["strict_hosts"], [])

    def test_other_or_outside_target_excludes_strict_stratum_not_known_pair(self):
        for extra_target in ["Other", "Outside Brand", ""]:
            with self.subTest(extra_target=extra_target):
                result = build_pools([row(1, "shared.example.com", "PayPal"),
                                      row(2, "shared.example.com", extra_target)], self.aliases)
                self.assertEqual(len(result["pairs"]), 1)
                self.assertTrue(result["hosts"][0]["has_unmapped_source_reports"])
                self.assertEqual(result["hosts"][0]["source_report_count"], 2)
                self.assertEqual(result["strict_hosts"], [])

    def test_predictions_cannot_manufacture_source_target(self):
        result = build_pools([row(1, "x.example.com", "Other", B2_brand="PayPal", priority_score=1.0),
                              row(2, "y.example.com", "Amazon", B2_brand="PayPal", priority_score=1.0)],
                             self.aliases)
        self.assertEqual([(p["domain_ascii"], p["source_brand"]) for p in result["pairs"]],
                         [("y.example.com", "Amazon")])
        self.assertEqual(len(result["hosts"]), 2)
        self.assertNotIn("safe", json.dumps(result))

    def test_duplicate_source_id_or_conflicting_boundary_rejected(self):
        with self.assertRaisesRegex(ValueError, "unique"):
            build_pools([row(1, "x.example.com", "PayPal"), row(1, "y.example.com", "Amazon")], self.aliases)
        with self.assertRaisesRegex(ValueError, "Conflicting"):
            build_pools([row(1, "x.example.com", "PayPal"),
                         row(2, "x.example.com", "PayPal", registered="other.com")], self.aliases)

    def test_empty_and_unmapped_only_are_json_safe(self):
        self.assertEqual(build_pools([], self.aliases), {"pairs": [], "hosts": [], "strict_hosts": []})
        result = build_pools([row(1, "x.example.com", "Other")], self.aliases)
        self.assertEqual(result["pairs"], [])
        self.assertEqual(result["hosts"][0]["source_brands"], [])
        json.dumps(result)


class SourceProvenanceTests(unittest.TestCase):
    def fixture(self):
        expected = {field: "" for field in SOURCE_FIELDS + FEATURE_FIELDS}
        expected.update({"phish_id": "1", "hostname_raw": "mail.example.com", "reported_target": "PayPal",
                         "domain_ascii": "mail.example.com", "registered_domain": "example.com",
                         "is_wildcard": False, "is_idn": False})
        saved = {key: str(value) for key, value in expected.items()}
        return expected, saved

    def test_derived_target_and_features_must_match_raw_reconstruction(self):
        expected, saved = self.fixture()
        self.assertEqual(_validate_saved_rows([saved], {"1": expected}), [expected])
        for key, replacement in [("reported_target", "Amazon"), ("domain_ascii", "other.com"),
                                 ("is_idn", "True"), ("verification_time", "invented")]:
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "Source mismatch"):
                _validate_saved_rows([{**saved, key: replacement}], {"1": expected})

    def test_missing_or_duplicated_normalized_records_rejected(self):
        expected, saved = self.fixture()
        with self.assertRaisesRegex(ValueError, "exactly all"):
            _validate_saved_rows([], {"1": expected})
        with self.assertRaisesRegex(ValueError, "Duplicate"):
            _validate_saved_rows([saved, saved], {"1": expected})

    def test_bad_boolean_not_silently_converted(self):
        expected, saved = self.fixture()
        with self.assertRaisesRegex(ValueError, "Invalid boolean"):
            _validate_saved_rows([{**saved, "is_idn": "anything"}], {"1": expected})

    def test_frozen_real_snapshot_reconstructs_full_flow(self):
        # Alias fixture is temporary; no public source/derived file is edited.
        brands = ["Google", "Microsoft", "PayPal", "Apple", "GitHub", "Amazon", "Netflix", "Spotify", "Dropbox", "Adobe"]
        with tempfile.TemporaryDirectory() as temp:
            aliases_path = Path(temp) / "aliases.csv"
            aliases = [{"source_target": brand, "brand": brand} for brand in brands]
            aliases.append({"source_target": "Amazon.com", "brand": "Amazon"})
            write_rows(aliases_path, aliases, ["source_target", "brand"])
            result = build_reference_pool(ROOT, aliases_path)
        counts = result["counts"]
        self.assertEqual(counts["raw_known_target_url_records"], 760)
        self.assertEqual(counts["known_target_url_records"], 757)
        self.assertEqual(counts["excluded_known_target_url_records"], 3)
        self.assertEqual(counts["known_target_pairs"], 544)
        self.assertEqual(counts["known_target_hosts"], 521)
        self.assertEqual(counts["strict_retrieval_hosts"], 466)
        self.assertEqual(counts["strict_registered_clusters"], 425)
        self.assertEqual(counts["pairs_by_brand"]["GitHub"], 0)
        self.assertEqual(len(result["known_url_rows"]), 760)
        self.assertEqual(sum(row["normalization_status"] == "excluded" for row in result["known_url_rows"]), 3)
        json.dumps(result)


if __name__ == "__main__":
    unittest.main()
