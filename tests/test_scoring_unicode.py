"""Offline checks for the Unicode ranking policies.

The hostnames below are in-memory lexical fixtures. They are never visited,
and no fixture is appended to either public dataset. Initialize the frozen
Unicode snapshot before running this suite.

Run from the project root:
    .venv\\Scripts\\python.exe -m unittest discover -s tests -p test_scoring_unicode.py -v
"""

import hashlib
import importlib
import json
from pathlib import Path
import sys
import unicodedata
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


class UnicodeScoringTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        table_path = ROOT / "data" / "raw" / "unicode" / "confusables.txt"
        metadata_path = table_path.with_suffix(".metadata.json")

        if not table_path.is_file() or not metadata_path.is_file():
            raise AssertionError(
                "Initialize the frozen Unicode snapshot before testing. "
                "The test suite deliberately does not download source data."
            )

        # Block a first-time download if the prerequisite check ever regresses.
        with mock.patch(
            "urllib.request.urlopen",
            side_effect=AssertionError("Network access is forbidden in tests."),
        ):
            cls.unicode = importlib.import_module("scoring_unicode_utils")
            cls.base = importlib.import_module("scoring_utils")
            cls.domains = importlib.import_module("domain_utils")
            cls.idna = importlib.import_module("idna")
            cls.brands = cls.unicode.load_brands(ROOT / "data" / "brands.csv")

        cls.paypal = [
            brand for brand in cls.brands
            if brand["brand"].casefold() == "paypal"
        ]
        if len(cls.paypal) != 1:
            raise AssertionError("The source catalogue must contain one PayPal row.")

        cls.table_path = table_path
        cls.metadata_path = metadata_path

    def candidate(self, hostname):
        return self.domains.normalize_domain(hostname)

    def test_cyrillic_label_matches_without_acquiring_catalog_identity(self):
        candidate = self.candidate("\u0440\u0430ypal.com")
        self.assertNotEqual(candidate["domain_ascii"], "paypal.com")

        for policy in ("B1_U", "B2"):
            with self.subTest(policy=policy):
                result = self.unicode.score_candidate(candidate, self.paypal, policy)
                self.assertEqual(result["brand"], "PayPal")
                self.assertEqual(result["priority_score"], 1.0)
                self.assertFalse(result["catalog_domain_match"])
                self.assertEqual(
                    result["candidate_comparison"], result["brand_comparison"]
                )

    def test_unicode_and_punycode_inputs_have_identical_identity_and_scores(self):
        ulabel = "\u0440\u0430ypal.com"
        alabel = self.idna.encode(ulabel, uts46=True).decode("ascii")
        unicode_candidate = self.candidate(ulabel)
        ascii_candidate = self.candidate(alabel)
        self.assertEqual(unicode_candidate, ascii_candidate)

        for policy in self.unicode.POLICIES:
            with self.subTest(policy=policy):
                self.assertEqual(
                    self.unicode.score_candidate(
                        unicode_candidate, self.brands, policy
                    ),
                    self.unicode.score_candidate(
                        ascii_candidate, self.brands, policy
                    ),
                )

    def test_unicode_subdomain_is_decoded_before_skeleton_matching(self):
        candidate = self.candidate("\u0440\u0430ypal.zzzz.com")
        self.assertTrue(candidate["subdomain"].startswith("xn--"))
        result = self.unicode.score_candidate(candidate, self.paypal, "B2")
        self.assertEqual(result["priority_score"], 1.0)
        self.assertEqual(result["subdomain_signal"], 1.0)
        self.assertEqual(result["matched_subdomain"], candidate["subdomain"])
        self.assertEqual(result["reason"], "unicode_subdomain_label")
        self.assertFalse(result["catalog_domain_match"])

    def test_subdomain_branch_requires_a_whole_label_not_a_substring(self):
        exact = self.candidate("paypal.zzzz.com")
        substring = self.candidate("notpaypal.zzzz.com")

        for policy in ("B1_S", "B2"):
            with self.subTest(policy=policy):
                exact_result = self.unicode.score_candidate(exact, self.paypal, policy)
                substring_result = self.unicode.score_candidate(
                    substring, self.paypal, policy
                )
                self.assertEqual(exact_result["subdomain_signal"], 1.0)
                self.assertEqual(substring_result["subdomain_signal"], 0.0)
                self.assertEqual(substring_result["matched_subdomain"], "")
                self.assertLess(substring_result["priority_score"], 1.0)

    def test_catalog_check_uses_the_alabel_host_boundary(self):
        fixtures = [
            ("paypal.com", True),
            ("mail.paypal.com", True),
            ("paypal.com.zzzz.com", False),
            ("notpaypal.com", False),
            ("\u0440\u0430ypal.com", False),
        ]

        for hostname, expected in fixtures:
            for policy in self.unicode.POLICIES:
                with self.subTest(hostname=hostname, policy=policy):
                    result = self.unicode.score_candidate(
                        self.candidate(hostname), self.paypal, policy
                    )
                    self.assertEqual(result["catalog_domain_match"], expected)

    def test_private_psl_keeps_the_hosting_tenant_boundary(self):
        candidate = self.candidate("login.paypal.github.io")
        self.assertEqual(candidate["registered_domain"], "paypal.github.io")
        self.assertEqual(candidate["label_ascii"], "paypal")
        self.assertEqual(candidate["subdomain"], "login")

        for policy in self.unicode.POLICIES:
            with self.subTest(policy=policy):
                result = self.unicode.score_candidate(candidate, self.brands, policy)
                self.assertFalse(result["catalog_domain_match"])
                self.assertEqual(result["subdomain_signal"], 0.0)

    def test_original_policy_fields_equal_the_base_implementation(self):
        fixtures = [
            "mail.google.com",
            "paypal.zzzz.com",
            "notpaypal.zzzz.com",
            "\u0440\u0430ypal.com",
            "login.paypal.github.io",
            "microsoft-int.com",
        ]

        for hostname in fixtures:
            candidate = self.candidate(hostname)
            for policy in self.base.POLICIES:
                with self.subTest(hostname=hostname, policy=policy):
                    expected = self.base.score_candidate(candidate, self.brands, policy)
                    result = self.unicode.score_candidate(candidate, self.brands, policy)
                    for key, value in expected.items():
                        self.assertEqual(result[key], value, msg=key)

    def test_tied_scores_do_not_depend_on_catalogue_order(self):
        first = {**self.paypal[0], "brand": "TieAlpha"}
        second = {**self.paypal[0], "brand": "TieZulu"}
        candidate = self.candidate("paypal.zzzz.com")

        for policy in self.unicode.POLICIES:
            with self.subTest(policy=policy):
                forward = self.unicode.score_candidate(
                    candidate, [first, second], policy
                )
                reverse = self.unicode.score_candidate(
                    candidate, [second, first], policy
                )
                self.assertEqual(forward, reverse)
                self.assertEqual(forward["brand"], "TieZulu")

    def test_b2_does_not_reduce_the_unicode_registered_branch(self):
        fixtures = [
            "zzzz.com",
            "paypal.zzzz.com",
            "\u0440\u0430ypal.zzzz.com",
            "\u0440\u0430ypal.com",
            "microsoft-int.com",
            "login.paypal.github.io",
        ]

        for hostname in fixtures:
            with self.subTest(hostname=hostname):
                candidate = self.candidate(hostname)
                registered = self.unicode.score_candidate(
                    candidate, self.brands, "B1_U"
                )
                combined = self.unicode.score_candidate(candidate, self.brands, "B2")
                self.assertGreaterEqual(
                    combined["priority_score"], registered["priority_score"]
                )

    def test_all_policies_return_the_same_export_fields(self):
        expected = {
            "policy", "brand", "brand_domain", "priority_score",
            "registered_levenshtein", "registered_jaro_winkler",
            "subdomain_signal", "matched_subdomain", "reason",
            "candidate_comparison", "brand_comparison", "catalog_domain_match",
        }
        candidate = self.candidate("paypal.zzzz.com")

        for policy in self.unicode.POLICIES:
            with self.subTest(policy=policy):
                result = self.unicode.score_candidate(candidate, self.brands, policy)
                self.assertEqual(set(result), expected)
                self.assertEqual(result["policy"], policy)
                self.assertGreaterEqual(result["priority_score"], 0.0)
                self.assertLessEqual(result["priority_score"], 1.0)

    def test_unsupported_policy_is_rejected(self):
        with self.assertRaises(ValueError):
            self.unicode.score_candidate(
                self.candidate("zzzz.com"), self.brands, "unknown-policy"
            )

    def test_empty_catalogue_is_rejected_for_every_policy(self):
        for policy in self.unicode.POLICIES:
            with self.subTest(policy=policy):
                with self.assertRaises(ValueError):
                    self.unicode.score_candidate(self.candidate("zzzz.com"), [], policy)

    def test_frozen_table_sha_matches_both_metadata_records(self):
        digest = hashlib.sha256(self.table_path.read_bytes()).hexdigest()
        disk_metadata = json.loads(self.metadata_path.read_bytes())
        self.assertEqual(digest, disk_metadata["sha256"])
        self.assertEqual(digest, self.unicode.UNICODE_METADATA["sha256"])
        self.assertGreater(self.unicode.UNICODE_METADATA["mapping_count"], 0)

    def test_table_and_python_unicode_versions_are_reported_separately(self):
        header_version = next(
            line.split(":", 1)[1].strip()
            for line in self.table_path.read_text(encoding="utf-8-sig").splitlines()
            if line.startswith("# Version:")
        )
        self.assertEqual(
            self.unicode.UNICODE_METADATA["table_version"], header_version
        )
        self.assertEqual(
            self.unicode.UNICODE_METADATA["python_unicode_version"],
            unicodedata.unidata_version,
        )
        # These are distinct version sources; equality is not assumed.

    def test_skeleton_handles_casefold_and_canonical_equivalence(self):
        self.assertEqual(
            self.unicode.skeleton("PAYPAL"), self.unicode.skeleton("paypal")
        )
        self.assertEqual(
            self.unicode.skeleton("\u00e9"), self.unicode.skeleton("e\u0301")
        )
        transformed = self.unicode.skeleton("\u00e9PAYPAL")
        self.assertEqual(
            transformed, unicodedata.normalize("NFD", transformed)
        )


if __name__ == "__main__":
    unittest.main()
