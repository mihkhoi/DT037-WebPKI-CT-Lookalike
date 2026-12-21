"""Observed polling latency and separately labelled offline replay cost.

Never replace missing live alert delay by replay measurements. Replay starts
when a saved DNS observation is handed to normalization, excluding CT/network
wait and actual issuance time. It is a local processing benchmark only.
"""

import csv
import ctypes
import importlib.util
import json
import math
import os
import platform
import statistics
import sys
import time
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

from domain_utils import normalize_domain
from project_io import ROOT, read_csv
from project_io import sha256_file as sha

if not (ROOT / "data/raw/unicode/confusables.txt").is_file():
    raise FileNotFoundError(
        "The benchmark requires the frozen Unicode table; no download is performed."
    )
from scoring_unicode_utils import load_brands, score_candidate


def latency_summary(values):
    values = list(values)
    if any(not math.isfinite(value) or value < 0 for value in values):
        raise ValueError("Latencies must be finite nonnegative seconds.")
    if not values:
        return {"n": 0, "p50_ms": None, "p95_ms": None, "max_ms": None}
    return {
        "n": len(values),
        "p50_ms": float(np.quantile(values, 0.5) * 1000),
        "p95_ms": float(np.quantile(values, 0.95) * 1000),
        "max_ms": max(values) * 1000,
    }


def memory_snapshot():
    if os.name != "nt":
        return {"working_set_bytes": None, "peak_process_working_set_bytes": None}

    class MemoryCounters(ctypes.Structure):
        _fields_ = [
            ("cb", ctypes.c_ulong),
            ("faults", ctypes.c_ulong),
            *[
                (name, ctypes.c_size_t)
                for name in (
                    "peak",
                    "working",
                    "quota_peak_paged",
                    "quota_paged",
                    "quota_peak_nonpaged",
                    "quota_nonpaged",
                    "pagefile",
                    "peak_pagefile",
                )
            ],
        ]

    counters = MemoryCounters()
    counters.cb = ctypes.sizeof(counters)
    get_process = ctypes.windll.kernel32.GetCurrentProcess
    get_process.restype = ctypes.c_void_p
    memory_info = ctypes.windll.psapi.GetProcessMemoryInfo
    memory_info.argtypes = (ctypes.c_void_p, ctypes.POINTER(MemoryCounters), ctypes.c_ulong)
    if not memory_info(get_process(), ctypes.byref(counters), counters.cb):
        return {"working_set_bytes": None, "peak_process_working_set_bytes": None}
    return {"working_set_bytes": counters.working, "peak_process_working_set_bytes": counters.peak}


def replay_once(observations, brands, policy):
    started, cpu = time.perf_counter(), time.process_time()
    all_delays, first_alerts, observed = [], {}, set()
    for observation in observations:
        received = time.perf_counter()
        candidate = normalize_domain(observation["dns_name"])
        result = score_candidate(candidate, brands, policy)
        delay = time.perf_counter() - received
        all_delays.append(delay)
        host = candidate["domain_ascii"]
        if (
            host not in observed
            and result["priority_score"] >= 0.8
            and not result["catalog_domain_match"]
        ):
            first_alerts[host] = delay
        observed.add(host)
    return {
        "wall_seconds": time.perf_counter() - started,
        "cpu_seconds": time.process_time() - cpu,
        "observations": len(observations),
        "unique_hosts": len(observed),
        "queued_unique_hosts": len(first_alerts),
        "processing": latency_summary(all_delays),
        "replay_alert_latency": latency_summary(first_alerts.values()),
        "memory": memory_snapshot(),
    }, set(first_alerts)


def main():
    base = ROOT / "outputs/evidence/dataflow"
    capture = ROOT / json.loads((base / "latest.json").read_bytes())["output"]
    spec = importlib.util.spec_from_file_location("ct_polling", ROOT / "13_capture_data_flow.py")
    polling = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(polling)
    polling.verify_session(capture)
    observations = read_csv(capture / "normalized_observations.csv")
    decisions = read_csv(capture / "policy_decisions.csv")
    batches = json.loads((capture / "batches.json").read_bytes())
    by_operator = defaultdict(list)
    for row in observations:
        by_operator[row["operator"]].append(float(row["receive_to_score_seconds"]))
    live = [
        {"operator": operator, **latency_summary(values)}
        for operator, values in sorted(by_operator.items())
    ]
    first_alerts = {}
    for row in sorted(decisions, key=lambda row: row["decision_at_utc"]):
        if row["policy"] == "B2" and row["review_flag"].lower() == "true":
            first_alerts.setdefault(row["domain_ascii"], float(row["receive_to_score_seconds"]))
    live_alerts = list(first_alerts.values())
    frozen = read_csv(ROOT / "data/processed/20261209T162133_721002Z/domain_observations.csv")
    scoring_base = ROOT / "outputs/results/20261209T162133_721002Z/policy_comparison_unicode"
    scoring = ROOT / json.loads((scoring_base / "latest.json").read_bytes())["output"]
    expected = defaultdict(set)
    for row in read_csv(scoring / "run-1/CT_scores.csv"):
        if float(row["priority_score"]) >= 0.8 and row["catalog_domain_match"].lower() != "true":
            expected[row["policy"]].add(row["domain_ascii"])
    brands = load_brands(ROOT / "data/brands.csv")
    runs = []
    for run in range(1, 4):
        # Alternate execution order to reduce a systematic warm-cache/order effect.
        policies = ("B0", "B2") if run % 2 else ("B2", "B0")
        for policy in policies:
            result, alerts = replay_once(frozen, brands, policy)
            if alerts != expected[policy]:
                raise ValueError("Replay decisions differ from saved experiment results.")
            runs.append({"run": run, "policy": policy, **result})
    session = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S_%fZ")
    container = ROOT / "outputs/operational_evaluation"
    output = container / session
    output.mkdir(parents=True)
    summary = {
        "capture": capture.relative_to(ROOT).as_posix(),
        "live_observation_latency": live,
        "live_B2_alert_latency": latency_summary(live_alerts),
        "live_B2_unique_flagged_hosts": len(first_alerts),
        "alert_latency_definition": "first B2 review-flag decision per canonical hostname after receiving its batch, before proof/persistence/notification",
        "notification_delivery_delay_seconds": None,
        "live_B2_alert_delay_status": "observed_processing_delays_only"
        if live_alerts
        else "undefined_no_B2_alert_in_capture",
        "representative_proof_ready_latency": latency_summary(
            float(row["receive_to_evidence_ready_seconds"]) for row in batches
        ),
        "no_issuance_to_alert_or_attack_lead_time_claim": True,
        "live_timing_scope": "one delay per DNS observation, after all five scores; excludes polling and proof requests; correlated within batches",
        "replay_timing_scope": "saved SAN observation handed to normalization until score/queue decision; local simulation, excludes network and issuance delay",
        "replay_runs": runs,
        "replay_order": "B0,B2 / B2,B0 / B0,B2; one process, first run can include cache initialization",
        "memory_scope": "process working set and cumulative peak, including Python/libraries; not isolated per-policy allocations",
        "environment": {
            "python": sys.version,
            "platform": platform.platform(),
            "processor": platform.processor(),
            "logical_cpus": os.cpu_count(),
        },
        "threshold": 0.8,
        "threshold_was_not_tuned": True,
        "script_sha256": sha(Path(__file__)),
        "input_sha256": {
            str(p.relative_to(ROOT)): sha(p)
            for p in [
                capture / "policy_decisions.csv",
                capture / "normalized_observations.csv",
                capture / "batches.json",
                ROOT / "data/processed/20261209T162133_721002Z/domain_observations.csv",
                scoring / "run-1/CT_scores.csv",
            ]
        },
    }
    (output / "summary.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    rows = [
        {
            "run": r["run"],
            "policy": r["policy"],
            "wall_seconds": r["wall_seconds"],
            "cpu_seconds": r["cpu_seconds"],
            "observations": r["observations"],
            "queued_unique_hosts": r["queued_unique_hosts"],
            "processing_p50_ms": r["processing"]["p50_ms"],
            "processing_p95_ms": r["processing"]["p95_ms"],
            "replay_queue_p50_ms": r["replay_alert_latency"]["p50_ms"],
            "replay_queue_p95_ms": r["replay_alert_latency"]["p95_ms"],
            **r["memory"],
        }
        for r in runs
    ]
    for name, values in (("replay_costs.csv", rows), ("observed_decision_latency.csv", live)):
        with (output / name).open("w", encoding="utf-8-sig", newline="") as file:
            writer = csv.DictWriter(file, fieldnames=list(values[0]))
            writer.writeheader()
            writer.writerows(values)
    fig, axes = plt.subplots(1, 2, figsize=(11, 4.5))
    x = np.arange(len(live))
    axes[0].bar(x - 0.18, [r["p50_ms"] for r in live], 0.36, label="p50")
    axes[0].bar(x + 0.18, [r["p95_ms"] for r in live], 0.36, label="p95")
    axes[0].set_xticks(x, [r["operator"] for r in live])
    axes[0].set_ylabel("Receive-to-decision (ms)")
    axes[0].set_title("Observed polling · not issuance-to-alert")
    axes[0].legend()
    values = [[r["wall_seconds"] for r in runs if r["policy"] == p] for p in ("B0", "B2")]
    axes[1].bar(
        ["B0", "B2"],
        [statistics.mean(v) for v in values],
        yerr=[statistics.stdev(v) for v in values],
        capsize=5,
        color=["#416e99", "#177a70"],
    )
    axes[1].set_ylabel("Full replay wall time (s) · mean ± SD")
    axes[1].set_title("Offline replay · 5,241 observations × 3 runs")
    fig.tight_layout()
    fig.savefig(output / "latency_and_replay_cost.png", dpi=180)
    plt.close(fig)
    (output / "artifact_manifest.json").write_text(
        json.dumps({p.name: sha(p) for p in output.iterdir() if p.is_file()}, indent=2),
        encoding="utf-8",
    )
    (container / "latest.json").write_text(
        json.dumps({"session": session, "output": output.relative_to(ROOT).as_posix()}, indent=2),
        encoding="utf-8",
    )
    print("Observed B2 alert latency:", summary["live_B2_alert_delay_status"])
    print(
        "Offline replay queue counts:",
        [(r["run"], r["policy"], r["queued_unique_hosts"]) for r in runs],
    )
    print("Output:", output)


if __name__ == "__main__":
    main()
