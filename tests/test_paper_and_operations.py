"""Method boundaries, provenance integrity and latency missingness."""

import math
import shutil
import tempfile
import unittest
from pathlib import Path

from operational_evaluation import latency_summary
from paper_reproduction import SOURCE, verify_and_compute, voting_result


class PaperReproductionTests(unittest.TestCase):
    def test_ca_two_thirds_boundary_and_browser_strict_majority(self):
        self.assertTrue(voting_result(2, 1, 2, 1, True)["passed"])
        self.assertFalse(voting_result(2, 1, 2, 2, True)["passed"])
        self.assertFalse(voting_result(1, 1, 2, 0, True)["passed"])
        self.assertFalse(voting_result(2, 1, 2, 1, False)["passed"])
        self.assertFalse(voting_result(0, 0, 1, 0, True)["ca_met"])

    def test_negative_and_boolean_vote_counts_are_invalid(self):
        for value in (-1, True, 1.5):
            with self.subTest(value=value), self.assertRaises(ValueError):
                voting_result(value, 1, 2, 1, True)

    def test_actual_public_notices_are_verified_before_aggregation(self):
        rows, counts, paper = verify_and_compute()
        self.assertEqual(len(rows), 10)
        self.assertEqual(sum(counts.values()), 9)
        self.assertEqual(
            [counts[k] for k in ((True, True), (True, False), (False, True), (False, False))],
            [7, 1, 1, 0],
        )
        self.assertEqual(sum(paper.values()), 186)

    def test_modified_notice_is_rejected_by_hash(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp) / "paper"
            shutil.copytree(SOURCE, folder)
            path = folder / "sources/ballot-161.html"
            path.write_bytes(path.read_bytes() + b"corruption")
            with self.assertRaisesRegex(ValueError, "checksum"):
                verify_and_compute(folder)


class LatencyTests(unittest.TestCase):
    def test_absent_alert_has_undefined_latency(self):
        self.assertEqual(
            latency_summary([]), {"n": 0, "p50_ms": None, "p95_ms": None, "max_ms": None}
        )

    def test_seconds_are_converted_to_milliseconds(self):
        result = latency_summary([0.001, 0.003, 0.005])
        self.assertEqual(result["n"], 3)
        self.assertEqual(result["p50_ms"], 3)
        self.assertEqual(result["max_ms"], 5)

    def test_invalid_latencies_are_rejected(self):
        for value in (-1, math.nan, math.inf):
            with self.subTest(value=value), self.assertRaises(ValueError):
                latency_summary([value])


if __name__ == "__main__":
    unittest.main()
