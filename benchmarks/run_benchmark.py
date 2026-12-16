"""Reproducible accuracy and performance benchmark runner for aicode."""

from __future__ import annotations

import argparse
import json
import os
import platform
import subprocess
import sys
import tempfile
import time
import tracemalloc
from collections import defaultdict
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from aicode.config import ScanConfig
from aicode.rules import run_rules_on_file
from aicode.scanner import run_scan
from benchmarks.corpus import GroundTruthCase, build_ground_truth_corpus


@dataclass
class AccuracyMetrics:
    total_cases: int
    positive_cases: int
    negative_cases: int
    tp: int
    fp: int
    tn: int
    fn: int
    precision: float
    recall: float
    f1: float
    fpr: float
    fnr: float
    false_positives: list[dict[str, Any]]
    false_negatives: list[dict[str, Any]]
    by_category: dict[str, dict[str, Any]]


def _safe_div(num: float, den: float) -> float:
    return round(num / den, 4) if den > 0 else 0.0


def _compute_rates(tp: int, fp: int, tn: int, fn: int) -> dict[str, float]:
    precision = _safe_div(tp, tp + fp)
    recall = _safe_div(tp, tp + fn)
    f1 = _safe_div(2.0 * precision * recall, precision + recall)
    fpr = _safe_div(fp, fp + tn)
    fnr = _safe_div(fn, fn + tp)
    return {
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "fpr": fpr,
        "fnr": fnr,
    }


def _evaluate_case(case: GroundTruthCase) -> tuple[int, int, int, int, list[dict[str, Any]], list[dict[str, Any]]]:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        for rel, content in case.files.items():
            target = root / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")

        if len(case.files) == 1:
            only_rel = next(iter(case.files))
            actual_findings = run_rules_on_file(root / only_rel, only_rel)
        else:
            actual_findings = run_scan(ScanConfig(target=root)).findings

    expected_keys = {(e.rule_id, e.file_path, e.line): e for e in case.expected}
    actual_keys = {(f.rule_id, f.file_path, f.line): f for f in actual_findings}

    tp_keys = set(expected_keys) & set(actual_keys)
    fn_keys = set(expected_keys) - set(actual_keys)
    fp_keys = set(actual_keys) - set(expected_keys)

    tp = len(tp_keys)
    fn = len(fn_keys)
    fp = len(fp_keys)
    tn = 1 if (case.kind == "negative" and not actual_findings) else 0

    fps = [
        {
            "case_id": case.case_id,
            "rule_id": actual_keys[k].rule_id,
            "file_path": actual_keys[k].file_path,
            "line": actual_keys[k].line,
            "snippet": actual_keys[k].snippet,
        }
        for k in sorted(fp_keys)
    ]
    fns = [
        {
            "case_id": case.case_id,
            "rule_id": expected_keys[k].rule_id,
            "file_path": expected_keys[k].file_path,
            "line": expected_keys[k].line,
        }
        for k in sorted(fn_keys)
    ]
    return tp, fp, tn, fn, fps, fns


def run_accuracy_benchmark(corpus: list[GroundTruthCase] | None = None) -> AccuracyMetrics:
    """Evaluate precision, recall, F1, FPR, and FNR on the labeled ground-truth dataset."""
    dataset = corpus if corpus is not None else build_ground_truth_corpus()
    total_tp = total_fp = total_tn = total_fn = 0
    all_fps: list[dict[str, Any]] = []
    all_fns: list[dict[str, Any]] = []
    cat_counts: dict[str, list[int]] = defaultdict(lambda: [0, 0, 0, 0])

    for case in dataset:
        tp, fp, tn, fn, fps, fns = _evaluate_case(case)
        total_tp += tp
        total_fp += fp
        total_tn += tn
        total_fn += fn
        all_fps.extend(fps)
        all_fns.extend(fns)
        bucket = cat_counts[case.category_group]
        bucket[0] += tp
        bucket[1] += fp
        bucket[2] += tn
        bucket[3] += fn

    overall = _compute_rates(total_tp, total_fp, total_tn, total_fn)
    by_category: dict[str, dict[str, Any]] = {}
    for cat, (ctp, cfp, ctn, cfn) in sorted(cat_counts.items()):
        rates = _compute_rates(ctp, cfp, ctn, cfn)
        by_category[cat] = {"tp": ctp, "fp": cfp, "tn": ctn, "fn": cfn, **rates}

    pos_count = sum(1 for c in dataset if c.kind == "positive")
    neg_count = sum(1 for c in dataset if c.kind == "negative")
    return AccuracyMetrics(
        total_cases=len(dataset),
        positive_cases=pos_count,
        negative_cases=neg_count,
        tp=total_tp,
        fp=total_fp,
        tn=total_tn,
        fn=total_fn,
        precision=overall["precision"],
        recall=overall["recall"],
        f1=overall["f1"],
        fpr=overall["fpr"],
        fnr=overall["fnr"],
        false_positives=all_fps,
        false_negatives=all_fns,
        by_category=by_category,
    )


def _populate_synthetic_project(root: Path, total_files: int) -> None:
    """Generate a deterministic multi-language project of `total_files` files."""
    for idx in range(total_files):
        mod = idx % 5
        sub = root / f"pkg_{idx // 25}"
        sub.mkdir(parents=True, exist_ok=True)
        if mod == 0:
            (sub / f"service_{idx}.py").write_text(
                "import hashlib\n\n"
                f"def process_{idx}(items=None):\n"
                "    data = [] if items is None else items\n"
                "    return hashlib.sha256(str(len(data)).encode()).hexdigest()\n",
                encoding="utf-8",
            )
        elif mod == 1:
            (sub / f"worker_{idx}.py").write_text(
                "import yaml\n\n"
                f"def handle_{idx}(raw, cache=[]):\n"
                "    if raw == None:\n"
                "        return {}\n"
                "    return yaml.load(raw)\n",
                encoding="utf-8",
            )
        elif mod == 2:
            (sub / f"view_{idx}.js").write_text(
                f"export function render_{idx}(name) {{\n"
                "  const el = document.getElementById('root');\n"
                "  el.textContent = name;\n"
                "}\n",
                encoding="utf-8",
            )
        elif mod == 3:
            (sub / f"cfg_{idx}.yaml").write_text(
                f"service: svc-{idx}\ndebug: false\nport: {8000 + idx}\n",
                encoding="utf-8",
            )
        else:
            (sub / f"helper_{idx}.py").write_text(
                "def check_val(x):\n"
                "    if x == 'a' or 'b':\n"
                "        return True\n"
                "    return False\n",
                encoding="utf-8",
            )


def _measure_project_scan(file_count: int) -> dict[str, Any]:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        _populate_synthetic_project(root, file_count)

        tracemalloc.start()
        start = time.perf_counter()
        result = run_scan(ScanConfig(target=root))
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        _, peak_bytes = tracemalloc.get_traced_memory()
        tracemalloc.stop()

    files_per_sec = round(result.files_scanned / (elapsed_ms / 1000.0), 1) if elapsed_ms > 0 else 0.0
    return {
        "files_requested": file_count,
        "files_scanned": result.files_scanned,
        "findings": len(result.findings),
        "duration_ms": round(elapsed_ms, 2),
        "files_per_sec": files_per_sec,
        "peak_memory_kb": round(peak_bytes / 1024.0, 2),
    }


def _measure_ai_cache_benchmark(simulated_latency_sec: float = 0.01) -> dict[str, Any]:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "vulns.py").write_text(
            "import yaml\n"
            "def f1(a=[]): return a\n"
            "def f2(b=[]): return b\n"
            "def f3(c=[]): return c\n"
            "def f4(x): return eval(x)\n"
            "def f5(x): return yaml.load(x)\n"
            "def f6(x):\n    try:\n        return x\n    except:\n        return None\n",
            encoding="utf-8",
        )

        def simulated_transport(_url: str, _headers: dict[str, str], _body: bytes, _timeout: float) -> bytes:
            time.sleep(simulated_latency_sec)
            return json.dumps(
                {
                    "content": [
                        {
                            "type": "text",
                            "text": json.dumps(
                                {
                                    "explanation": "Simulated explanation.",
                                    "impact": "Simulated impact.",
                                    "fix": "Simulated fix.",
                                }
                            ),
                        }
                    ]
                }
            ).encode("utf-8")

        cfg = ScanConfig(target=root, explain=True, provider="claude", max_ai_findings=10)
        os.environ.setdefault("ANTHROPIC_API_KEY", "sk-ant-benchmark-placeholder-000000")

        t0 = time.perf_counter()
        cold = run_scan(cfg, transport=simulated_transport)
        cold_ms = (time.perf_counter() - t0) * 1000.0

        t1 = time.perf_counter()
        warm = run_scan(cfg, transport=simulated_transport)
        warm_ms = (time.perf_counter() - t1) * 1000.0

    return {
        "simulated_api_latency_ms": round(simulated_latency_sec * 1000.0, 1),
        "cold_duration_ms": round(cold_ms, 2),
        "cold_api_calls": cold.ai_calls,
        "cold_cached": cold.ai_cached,
        "warm_duration_ms": round(warm_ms, 2),
        "warm_api_calls": warm.ai_calls,
        "warm_cached": warm.ai_cached,
        "speedup_x": round(cold_ms / warm_ms, 2) if warm_ms > 0 else 0.0,
    }


def _measure_incremental_git_benchmark(total_files: int = 60, changed_count: int = 2) -> dict[str, Any]:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        _populate_synthetic_project(root, total_files)
        subprocess.run(["git", "init"], cwd=str(root), capture_output=True, check=True)
        subprocess.run(["git", "config", "user.email", "bench@example.com"], cwd=str(root), capture_output=True, check=True)
        subprocess.run(["git", "config", "user.name", "Bench"], cwd=str(root), capture_output=True, check=True)
        subprocess.run(["git", "add", "."], cwd=str(root), capture_output=True, check=True)
        subprocess.run(["git", "commit", "-m", "baseline"], cwd=str(root), capture_output=True, check=True)

        for idx in range(changed_count):
            (root / f"changed_{idx}.py").write_text("def unsafe(x):\n    return eval(x)\n", encoding="utf-8")

        t0 = time.perf_counter()
        full_res = run_scan(ScanConfig(target=root))
        full_ms = (time.perf_counter() - t0) * 1000.0

        t1 = time.perf_counter()
        inc_res = run_scan(ScanConfig(target=root, changed_only=True))
        inc_ms = (time.perf_counter() - t1) * 1000.0

    return {
        "repo_files": full_res.files_scanned,
        "full_scan_ms": round(full_ms, 2),
        "changed_files_scanned": inc_res.files_scanned,
        "changed_scan_ms": round(inc_ms, 2),
    }


def run_all_benchmarks() -> dict[str, Any]:
    """Run accuracy, performance, memory, cache, and incremental Git benchmarks."""
    prev_key = os.environ.get("ANTHROPIC_API_KEY")
    try:
        accuracy = run_accuracy_benchmark()
        sizes = [_measure_project_scan(n) for n in (20, 100, 300)]
        cache_bench = _measure_ai_cache_benchmark()
        git_bench = _measure_incremental_git_benchmark()
    finally:
        if prev_key is None:
            os.environ.pop("ANTHROPIC_API_KEY", None)
        else:
            os.environ["ANTHROPIC_API_KEY"] = prev_key

    return {
        "environment": {
            "python": sys.version.split()[0],
            "platform": platform.platform(),
            "cpu_count": os.cpu_count(),
        },
        "accuracy": asdict(accuracy),
        "performance_by_size": sizes,
        "ai_cache": cache_bench,
        "git_changed": git_bench,
    }


def _print_report(data: dict[str, Any]) -> None:
    env = data["environment"]
    acc = data["accuracy"]
    print("=== aicode P2 Benchmark Report ===")
    print(f"Environment: Python {env['python']} | {env['platform']} | CPUs={env['cpu_count']}")
    print("\n--- Accuracy (Ground-Truth Dataset) ---")
    print(
        f"Cases: {acc['total_cases']} ({acc['positive_cases']} positive, {acc['negative_cases']} negative) | "
        f"TP={acc['tp']}, FP={acc['fp']}, TN={acc['tn']}, FN={acc['fn']}"
    )
    print(
        f"Precision={acc['precision']:.4f} | Recall={acc['recall']:.4f} | F1={acc['f1']:.4f} | "
        f"FPR={acc['fpr']:.4f} | FNR={acc['fnr']:.4f}"
    )
    for cat, stats in acc["by_category"].items():
        print(
            f"  - {cat:<12}: TP={stats['tp']:>2} FP={stats['fp']:>2} TN={stats['tn']:>2} FN={stats['fn']:>2} | "
            f"P={stats['precision']:.3f} R={stats['recall']:.3f} F1={stats['f1']:.3f}"
        )
    if acc["false_positives"]:
        print("  Observed False Positives:")
        for fp in acc["false_positives"]:
            print(f"    * {fp['case_id']} -> {fp['rule_id']} at {fp['file_path']}:{fp['line']}")
    if acc["false_negatives"]:
        print("  Observed False Negatives:")
        for fn in acc["false_negatives"]:
            print(f"    * {fn['case_id']} -> missed {fn['rule_id']} at {fn['file_path']}:{fn['line']}")

    print("\n--- Performance & Memory (Local Static Scan) ---")
    for row in data["performance_by_size"]:
        print(
            f"  {row['files_scanned']:>3} files: {row['duration_ms']:>7.2f} ms | "
            f"{row['files_per_sec']:>7.1f} files/sec | peak_mem={row['peak_memory_kb']:>7.1f} KB | "
            f"findings={row['findings']}"
        )

    c = data["ai_cache"]
    print("\n--- AI Cache Benchmark (Simulated 10ms Transport) ---")
    print(
        f"  Cold: {c['cold_duration_ms']} ms (api_calls={c['cold_api_calls']}, cached={c['cold_cached']}) | "
        f"Warm: {c['warm_duration_ms']} ms (api_calls={c['warm_api_calls']}, cached={c['warm_cached']}) | "
        f"Speedup={c['speedup_x']}x"
    )

    g = data["git_changed"]
    print("\n--- Incremental Git (--changed) vs Full Scan ---")
    print(
        f"  Full ({g['repo_files']} files): {g['full_scan_ms']} ms | "
        f"--changed ({g['changed_files_scanned']} files): {g['changed_scan_ms']} ms"
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run aicode accuracy & performance benchmarks.")
    parser.add_argument("--json", action="store_true", help="Print results as JSON.")
    args = parser.parse_args(argv)
    data = run_all_benchmarks()
    if args.json:
        print(json.dumps(data, indent=2))
    else:
        _print_report(data)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
