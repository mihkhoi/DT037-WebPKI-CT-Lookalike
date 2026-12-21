import importlib.util
import unittest
from pathlib import Path

from domain_utils import normalize_domain
from scoring_unicode_utils import load_brands


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("reference_error_analysis", ROOT / "11_analyze_reference_errors.py")
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


class ReferenceDiagnosticTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.brands = {row["brand"]: row for row in load_brands(ROOT / "data/brands.csv")}

    def signal(self, hostname, brand="PayPal"):
        return MODULE.token_signal_in_host(normalize_domain(hostname), self.brands[brand])

    def test_exact_registration_and_unicode_skeleton(self):
        self.assertEqual(self.signal("paypal.example.com", "Google"), None)
        self.assertEqual(self.signal("paypal.com"), "registered_exact")
        self.assertEqual(self.signal("\u0440\u0430ypal.com"), "registered_exact")

    def test_exact_subdomain_is_separate_from_substring(self):
        self.assertEqual(self.signal("paypal.account.example.com"), "subdomain_exact")
        self.assertEqual(self.signal("notpaypal.account.example.com"), "subdomain_contains_token")

    def test_registered_substring(self):
        self.assertEqual(self.signal("paypal-login.com"), "registered_contains_token")

    def test_missing_literal_is_not_an_invented_negative_label(self):
        self.assertIsNone(self.signal("unrelated.example.com"))
        self.assertIsNone(self.signal("paypa.com"))
        # Bảng Unicode có ánh xạ 1 -> l; đây vẫn là khớp biểu diễn,
        # không phải danh tính DNS hoặc một nhãn giả mạo được xác minh.
        self.assertEqual(self.signal("paypa1.com"), "registered_exact")

    def test_URL_host_is_not_mistaken_for_URL_remainder(self):
        self.assertFalse(MODULE.remainder_contains_target("https://paypal.example.com/a", "paypal"))

    def test_percent_decoding_query_and_fragment(self):
        self.assertTrue(MODULE.remainder_contains_target("https://example.com/%70aypal", "paypal"))
        self.assertTrue(MODULE.remainder_contains_target("https://example.com/?brand=PayPal", "paypal"))
        self.assertTrue(MODULE.remainder_contains_target("https://example.com/#PAYPAL", "paypal"))

    def test_all_transition_states_and_csv_string_rejection(self):
        self.assertEqual(MODULE.transition(False, True), "gain")
        self.assertEqual(MODULE.transition(True, False), "loss")
        self.assertEqual(MODULE.transition(True, True), "both")
        self.assertEqual(MODULE.transition(False, False), "neither")
        with self.assertRaises(ValueError):
            MODULE.transition("False", "True")

    def test_no_mutation_and_empty_token_rejected(self):
        features = normalize_domain("paypal.account.example.com")
        original = features.copy()
        MODULE.token_signal_in_host(features, self.brands["PayPal"])
        self.assertEqual(features, original)
        with self.assertRaises(ValueError):
            MODULE.remainder_contains_target("https://example.com/", "")


if __name__ == "__main__":
    unittest.main()
