"""In-memory metric checks; no source data, network, or training is used."""

import math
from pathlib import Path
import sys
import unittest

import numpy as np


ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from evaluation_utils import cluster_ratio_interval, retrieval_metrics


class RetrievalMetricTests(unittest.TestCase):
    def test_known_ranking_has_hand_computed_metrics(self):
        result = retrieval_metrics([1, 0, 1, 1, 0], total_relevant=3, k=3)
        ideal = 1 + 1 / math.log2(3) + 1 / math.log2(4)
        self.assertEqual(result["k_requested"], 3)
        self.assertEqual(result["k_effective"], 3)
        self.assertEqual(result["hits"], 2)
        self.assertAlmostEqual(result["precision_at_k"], 2 / 3)
        self.assertAlmostEqual(result["recall_at_k"], 2 / 3)
        self.assertAlmostEqual(result["ndcg_at_k"], 1.5 / ideal)

    def test_perfect_ranking_reaches_one(self):
        result = retrieval_metrics([1, 1, 0, 0], total_relevant=2, k=2)
        self.assertEqual(result["precision_at_k"], 1.0)
        self.assertEqual(result["recall_at_k"], 1.0)
        self.assertEqual(result["ndcg_at_k"], 1.0)

    def test_k_is_limited_to_available_positions(self):
        result = retrieval_metrics([1, 0, 1], total_relevant=2, k=10)
        self.assertEqual(result["k_effective"], 3)
        self.assertAlmostEqual(result["precision_at_k"], 2 / 3)
        self.assertEqual(result["recall_at_k"], 1.0)

    def test_no_positives_does_not_invent_recall_or_ndcg(self):
        result = retrieval_metrics([0, 0, 0], total_relevant=0, k=2)
        self.assertEqual(result["precision_at_k"], 0.0)
        self.assertIsNone(result["recall_at_k"])
        self.assertIsNone(result["ndcg_at_k"])

    def test_empty_pool_has_undefined_metrics(self):
        result = retrieval_metrics([], total_relevant=0, k=10)
        self.assertEqual(result["k_effective"], 0)
        self.assertEqual(result["hits"], 0)
        self.assertIsNone(result["precision_at_k"])
        self.assertIsNone(result["recall_at_k"])
        self.assertIsNone(result["ndcg_at_k"])

    def test_empty_ranking_can_miss_a_nonempty_reference_pool(self):
        result = retrieval_metrics([], total_relevant=4, k=10)
        self.assertIsNone(result["precision_at_k"])
        self.assertEqual(result["recall_at_k"], 0.0)
        self.assertIsNone(result["ndcg_at_k"])

    def test_binary_validation_rejects_scores_and_strings(self):
        for label in (-1, 2, 0.5, "1", None, float("nan")):
            with self.subTest(label=label):
                with self.assertRaises(ValueError):
                    retrieval_metrics([1, label], total_relevant=2, k=2)

    def test_invalid_counts_are_rejected(self):
        for k in (0, -1, 1.5, True):
            with self.subTest(k=k):
                with self.assertRaises(ValueError):
                    retrieval_metrics([1], total_relevant=1, k=k)
        for total in (-1, 1.5, True):
            with self.subTest(total=total):
                with self.assertRaises(ValueError):
                    retrieval_metrics([1], total_relevant=total, k=1)
        with self.assertRaises(ValueError):
            retrieval_metrics([1, 1], total_relevant=1, k=1)


class ClusterRatioTests(unittest.TestCase):
    def test_estimate_is_ratio_of_totals_not_mean_of_cluster_ratios(self):
        result = cluster_ratio_interval([1, 2, 0], [2, 2, 1], replicates=200)
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["clusters"], 3)
        self.assertAlmostEqual(result["estimate"], 3 / 5)
        self.assertGreaterEqual(result["ci_low"], 0.0)
        self.assertLessEqual(result["ci_high"], 1.0)
        self.assertLessEqual(result["ci_low"], result["ci_high"])

    def test_seeded_interval_is_reproducible(self):
        first = cluster_ratio_interval([1, 2, 0], [2, 2, 1], seed=42, replicates=300)
        second = cluster_ratio_interval([1, 2, 0], [2, 2, 1], seed=42, replicates=300)
        self.assertEqual(first, second)
        self.assertEqual(first["seed"], 42)
        self.assertEqual(first["replicates"], 300)

    def test_resampling_uses_clusters_uniformly_not_individual_reports(self):
        # Two reference-bearing clusters: one failure and nine successes.
        # Uniform two-cluster resampling has support {0, 0.9, 1}; it is
        # deliberately wider than treating the ten reports as independent.
        result = cluster_ratio_interval([0, 9], [1, 9], seed=42, replicates=1000)
        self.assertAlmostEqual(result["estimate"], 0.9)
        self.assertEqual(result["ci_low"], 0.0)
        self.assertEqual(result["ci_high"], 1.0)

    def test_signed_numerators_support_paired_differences(self):
        result = cluster_ratio_interval([-1, 1, 0], [1, 2, 1], seed=42, replicates=400)
        self.assertEqual(result["estimate"], 0.0)
        self.assertLess(result["ci_low"], 0.0)
        self.assertGreater(result["ci_high"], 0.0)
        self.assertGreaterEqual(result["ci_low"], -1.0)
        self.assertLessEqual(result["ci_high"], 1.0)

    def test_equal_cluster_ratios_have_zero_bootstrap_spread(self):
        result = cluster_ratio_interval([1, 10, 100], [2, 20, 200], replicates=200)
        self.assertEqual(result["estimate"], 0.5)
        self.assertEqual(result["ci_low"], 0.5)
        self.assertEqual(result["ci_high"], 0.5)

    def test_empty_and_zero_reference_arrays_return_nulls(self):
        for numerators, denominators in (([], []), ([0, 0], [0, 0])):
            with self.subTest(denominators=denominators):
                result = cluster_ratio_interval(numerators, denominators)
                self.assertEqual(result["status"], "no_reference_labels")
                self.assertEqual(result["clusters"], 0)
                self.assertIsNone(result["estimate"])
                self.assertIsNone(result["ci_low"])
                self.assertIsNone(result["ci_high"])

    def test_one_reference_cluster_cannot_produce_an_interval(self):
        result = cluster_ratio_interval([2], [5])
        self.assertEqual(result["status"], "too_few_clusters")
        self.assertEqual(result["clusters"], 1)
        self.assertEqual(result["estimate"], 0.4)
        self.assertIsNone(result["ci_low"])
        self.assertIsNone(result["ci_high"])

    def test_zero_reference_clusters_are_not_counted_or_resampled(self):
        one = cluster_ratio_interval([0, 2], [0, 4])
        self.assertEqual(one["clusters"], 1)
        self.assertEqual(one["status"], "too_few_clusters")
        with_zero = cluster_ratio_interval([0, 1, 3], [0, 2, 4], seed=42, replicates=200)
        without_zero = cluster_ratio_interval([1, 3], [2, 4], seed=42, replicates=200)
        self.assertEqual(with_zero, without_zero)

    def test_invalid_contributions_are_rejected(self):
        invalid = [
            ([1], [1, 2]),
            ([[1]], [[1]]),
            ([1], [-1]),
            ([2], [1]),
            ([-2], [1]),
            ([1], [0]),
            ([float("nan")], [1]),
            ([0], [float("inf")]),
        ]
        for numerators, denominators in invalid:
            with self.subTest(numerators=numerators, denominators=denominators):
                with self.assertRaises(ValueError):
                    cluster_ratio_interval(numerators, denominators)

    def test_invalid_bootstrap_settings_are_rejected(self):
        for replicates in (0, -1, 1.5, True):
            with self.subTest(replicates=replicates):
                with self.assertRaises(ValueError):
                    cluster_ratio_interval([1, 0], [1, 1], replicates=replicates)
        for seed in (-1, 1.5, True):
            with self.subTest(seed=seed):
                with self.assertRaises(ValueError):
                    cluster_ratio_interval([1, 0], [1, 1], seed=seed)

    def test_input_arrays_are_not_modified(self):
        numerators = np.array([0.0, 1.0, 3.0])
        denominators = np.array([0.0, 2.0, 4.0])
        before_numerators = numerators.copy()
        before_denominators = denominators.copy()
        cluster_ratio_interval(numerators, denominators, replicates=100)
        np.testing.assert_array_equal(numerators, before_numerators)
        np.testing.assert_array_equal(denominators, before_denominators)


if __name__ == "__main__":
    unittest.main()
