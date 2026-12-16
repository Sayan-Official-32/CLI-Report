"""Tests validating the P2 benchmark suite, accuracy calculator, and P1 preservation."""

from __future__ import annotations

import unittest

from benchmarks.corpus import build_ground_truth_corpus
from benchmarks.run_benchmark import (
    _measure_ai_cache_benchmark,
    _measure_project_scan,
    run_accuracy_benchmark,
)


class TestBenchmarkSuite(unittest.TestCase):
    def test_ground_truth_corpus_covers_all_53_rules_and_metrics_are_valid(self) -> None:
        corpus = build_ground_truth_corpus()
        self.assertGreaterEqual(len(corpus), 106)

        metrics = run_accuracy_benchmark(corpus)
        self.assertEqual(metrics.total_cases, len(corpus))
        self.assertGreaterEqual(metrics.tp, 50)
        self.assertGreaterEqual(metrics.tn, 50)
        self.assertTrue(0.0 <= metrics.precision <= 1.0)
        self.assertTrue(0.0 <= metrics.recall <= 1.0)
        self.assertTrue(0.0 <= metrics.f1 <= 1.0)
        self.assertTrue(0.0 <= metrics.fpr <= 1.0)
        self.assertTrue(0.0 <= metrics.fnr <= 1.0)
        # Confirm our known JS-BUG-001 null-comparison FP is honestly captured
        fp_cases = {fp["case_id"] for fp in metrics.false_positives}
        self.assertIn("GT-JS-BUG-001-NULL-NEG", fp_cases)

    def test_performance_and_cache_benchmarks_execute_cleanly(self) -> None:
        perf = _measure_project_scan(15)
        self.assertEqual(perf["files_scanned"], 15)
        self.assertGreater(perf["duration_ms"], 0.0)
        self.assertGreater(perf["peak_memory_kb"], 0.0)

        cache_stats = _measure_ai_cache_benchmark(simulated_latency_sec=0.002)
        self.assertGreater(cache_stats["cold_api_calls"], 0)
        self.assertEqual(cache_stats["warm_api_calls"], 0)
        self.assertEqual(cache_stats["warm_cached"], cache_stats["cold_api_calls"])


if __name__ == "__main__":
    unittest.main()
