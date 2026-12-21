"""So sánh năm chính sách trên snapshot thật, giữ từng lần chạy riêng."""
import argparse
import csv
import hashlib
import json
import platform
import statistics
import subprocess
import sys
import time
from datetime import datetime, timezone
from importlib.metadata import distributions
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

from domain_utils import PSL_HASH
from scoring_unicode_utils import (
    POLICIES, UNICODE_METADATA, load_brands, score_candidate,
)

ROOT = Path(__file__).resolve().parent
CT_RUN_ID = "20261209T162133_721002Z"
PT_SNAPSHOT_ID = "20261210"
THRESHOLD = 0.80
THRESHOLDS = (0.50, 0.60, 0.70, 0.80, 0.90, 0.95, 1.00)
BASE = ROOT / "outputs" / "results" / CT_RUN_ID
BRANDS = ROOT / "data" / "brands.csv"
DATASETS = {
    "CT": ROOT / "data" / "processed" / CT_RUN_ID / "candidates.csv",
    "PhishTank": ROOT / "data" / "processed" / "phishtank" / PT_SNAPSHOT_ID / "phishtank_hosts.csv",
}
DEFINITIONS = {
    "B0": "ASCII registration-label Levenshtein",
    "B1": "ASCII max(Levenshtein, Jaro-Winkler)",
    "B1_U": "max(Levenshtein, Jaro-Winkler) on Unicode comparison skeletons",
    "B1_S": "max(B1, exact whole ASCII subdomain-label signal)",
    "B2": "max(B1_U, exact whole Unicode-skeleton subdomain-label signal)",
}


def read_csv(path):
    with path.open(encoding="utf-8-sig", newline="") as file:
        return list(csv.DictReader(file))


def write_csv(path, rows, columns=None):
    path.parent.mkdir(parents=True, exist_ok=True)
    if columns is None:
        columns = list(rows[0])
    with path.open("w", encoding="utf-8-sig", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=columns)
        writer.writeheader()
        writer.writerows(rows)


def write_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2), encoding="utf-8")


def sha256_file(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def is_true(value):
    return str(value).lower() == "true"


def validate_sources():
    """Không đổi dữ liệu/danh mục khi chuyển từ ba sang năm chính sách."""
    previous = json.loads((BASE / "policy_comparison" / "experiment_config.json").read_bytes())
    if previous["brands_sha256"] != sha256_file(BRANDS):
        raise ValueError("Danh muc thuong hieu da doi so voi buoc 08.")
    if previous["psl_sha256"] != PSL_HASH:
        raise ValueError("PSL da doi so voi buoc 08.")
    for name, path in DATASETS.items():
        if previous["input_sha256"][name] != sha256_file(path):
            raise ValueError(f"Du lieu {name} da doi so voi buoc 08.")
    preparation = json.loads((BASE / ("phishtank_" + PT_SNAPSHOT_ID) / "preparation_summary.json").read_bytes())
    if preparation["psl_sha256"] != PSL_HASH:
        raise ValueError("PSL khac buoc 07.")
    if preparation["normalizer_sha256"] != sha256_file(ROOT / "domain_utils.py"):
        raise ValueError("Ham chuan hoa da doi; can doi chieu buoc 07 truoc.")
    feed = ROOT / "data" / "raw" / "phishtank" / PT_SNAPSHOT_ID / "online-valid.csv.gz"
    if preparation["phishtank_raw_sha256"] != sha256_file(feed):
        raise ValueError("Snapshot PhishTank goc da doi.")


def check_legacy(dataset, scores):
    original_rows = read_csv(BASE / "policy_comparison" / f"{dataset}_scores.csv")
    original = {(row["domain_ascii"], row["policy"]): row for row in original_rows}
    if len(original) != len(original_rows):
        raise ValueError("Trung khoa trong ket qua tham chieu buoc 08.")
    legacy = [row for row in scores if row["policy"] in {"B0", "B1", "B1_S"}]
    if set(original) != {(row["domain_ascii"], row["policy"]) for row in legacy}:
        raise ValueError("Pham vi B0/B1/B1_S khac buoc 08.")
    numeric = ("priority_score", "registered_levenshtein", "registered_jaro_winkler", "subdomain_signal")
    textual = ("brand", "brand_domain", "matched_subdomain", "reason", "catalog_domain_match")
    for row in legacy:
        before = original[(row["domain_ascii"], row["policy"])]
        if any(abs(float(row[key]) - float(before[key])) > 1e-12 for key in numeric):
            raise ValueError(f"Diem cu khong khop: {dataset}/{row['domain_ascii']}/{row['policy']}")
        if any(str(row[key]) != str(before[key]) for key in textual):
            raise ValueError(f"Giai thich cu khong khop: {dataset}/{row['domain_ascii']}/{row['policy']}")
    return len(legacy)


def worker(run_index, output):
    validate_sources()
    output.mkdir(parents=True, exist_ok=False)
    brands = load_brands(BRANDS)
    summary, thresholds, regression = [], [], {}
    for dataset, path in DATASETS.items():
        candidates = read_csv(path)
        if not candidates or len({row["domain_ascii"] for row in candidates}) != len(candidates):
            raise ValueError(f"Tap {dataset} rong hoac trung ung vien.")
        all_scores, top_rows, by_policy = [], [], {}
        for policy in POLICIES:
            started = time.perf_counter()
            scores = []
            for candidate in candidates:
                result = score_candidate(candidate, brands, policy)
                score = result["priority_score"]
                if not 0.0 <= score <= 1.0:
                    raise ValueError("Diem nam ngoai [0,1].")
                scores.append({
                    "dataset": dataset,
                    "domain_ascii": candidate["domain_ascii"],
                    "registered_domain": candidate["registered_domain"],
                    "label_ascii": candidate["label_ascii"],
                    "subdomain": candidate["subdomain"],
                    "is_idn": is_true(candidate["is_idn"]),
                    **result,
                    "passed_threshold": score >= THRESHOLD,
                    "review_flag": score >= THRESHOLD and not result["catalog_domain_match"],
                })
            elapsed = time.perf_counter() - started
            by_policy[policy] = {row["domain_ascii"]: row for row in scores}
            eligible = sorted((row for row in scores if not row["catalog_domain_match"]),
                              key=lambda row: (-row["priority_score"], row["domain_ascii"]))
            selected = [row for row in eligible if row["review_flag"]]
            summary.append({
                "run": run_index, "dataset": dataset, "policy": policy,
                "candidate_hosts": len(candidates),
                "catalog_domain_matches": len(scores) - len(eligible),
                "eligible_hosts": len(eligible),
                "score_ge_threshold_all_hosts": sum(row["passed_threshold"] for row in scores),
                "selected_review_hosts": len(selected),
                "brand_registered_groups": len({(row["brand"], row["registered_domain"]) for row in selected}),
                "threshold": THRESHOLD, "scoring_seconds": elapsed,
            })
            for threshold in THRESHOLDS:
                chosen = [row for row in eligible if row["priority_score"] >= threshold]
                thresholds.append({
                    "run": run_index, "dataset": dataset, "policy": policy, "threshold": threshold,
                    "selected_review_hosts": len(chosen),
                    "brand_registered_groups": len({(row["brand"], row["registered_domain"]) for row in chosen}),
                })
            all_scores.extend(scores)
            top_rows.extend(eligible[:20])
            print(f"{dataset} {policy}: {len(selected)} review hosts", flush=True)
        regression[dataset] = check_legacy(dataset, all_scores)
        for host, row in by_policy["B2"].items():
            if row["priority_score"] < by_policy["B1_U"][host]["priority_score"]:
                raise ValueError("B2 phai >= B1_U theo quy tac max.")
        write_csv(output / f"{dataset}_scores.csv", all_scores)
        write_csv(output / f"{dataset}_top20_per_policy.csv", top_rows)
    write_csv(output / "policy_summary.csv", summary)
    write_csv(output / "policy_threshold_counts.csv", thresholds)
    write_json(output / "regression_checks.json", {
        "B0_B1_B1_S_match_step08": True, "checked_rows": regression,
        "B2_ge_B1_U": True, "test_fixtures_added_to_datasets": False,
    })


def export_cases(reference, output):
    changes, idn, catalogue = [], [], []
    comparisons = (("B1", "B1_U"), ("B1", "B1_S"), ("B1_U", "B2"), ("B1", "B2"))
    for dataset in DATASETS:
        rows = read_csv(reference / f"{dataset}_scores.csv")
        indexed = {(row["domain_ascii"], row["policy"]): row for row in rows}
        idn.extend(row for row in rows if is_true(row["is_idn"]))
        catalogue.extend(row for row in rows if is_true(row["catalog_domain_match"]))
        hosts = sorted({row["domain_ascii"] for row in rows})
        for before_policy, after_policy in comparisons:
            for host in hosts:
                before, after = indexed[(host, before_policy)], indexed[(host, after_policy)]
                delta = float(after["priority_score"]) - float(before["priority_score"])
                if abs(delta) <= 1e-12 and before["brand"] == after["brand"]:
                    continue
                changes.append({
                    "dataset": dataset, "comparison": f"{before_policy}_to_{after_policy}",
                    "domain_ascii": host, "registered_domain": after["registered_domain"],
                    "is_idn": after["is_idn"], "brand_before": before["brand"], "brand_after": after["brand"],
                    "score_before": before["priority_score"], "score_after": after["priority_score"],
                    "score_delta": delta, "review_before": before["review_flag"], "review_after": after["review_flag"],
                    "reason_after": after["reason"], "matched_subdomain": after["matched_subdomain"],
                    "candidate_comparison": after["candidate_comparison"], "brand_comparison": after["brand_comparison"],
                })
    write_csv(output / "changed_cases.csv", changes)
    write_csv(output / "idn_cases.csv", idn)
    write_csv(output / "catalog_matches.csv", catalogue)


def plot_results(summary, output, field, filename, ylabel):
    fig, axes = plt.subplots(1, 2, figsize=(12, 4.8))
    for ax, dataset in zip(axes, DATASETS):
        rows = [row for row in summary if row["dataset"] == dataset]
        bars = ax.bar([row["policy"] for row in rows], [row[field] for row in rows],
                      color=["#87939d", "#245785", "#d58432", "#4d8d66", "#8056a3"])
        ax.bar_label(bars, padding=3)
        ax.set_title(f"{dataset} — threshold {THRESHOLD:.2f}")
        ax.set_ylabel(ylabel)
        ax.margins(y=0.20)
        ax.spines[["top", "right"]].set_visible(False)
    fig.text(0.5, 0.015, "Source: frozen public snapshots; descriptive counts, not detection accuracy.",
             ha="center", fontsize=9, color="#555555")
    fig.tight_layout(rect=(0, 0.045, 1, 1))
    fig.savefig(output / filename, dpi=200)
    plt.close(fig)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runs", type=int, default=3, help="So tien trinh doc lap (mac dinh 3).")
    parser.add_argument("--worker", type=int, help=argparse.SUPPRESS)
    parser.add_argument("--output", type=Path, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.worker is not None:
        if args.output is None:
            parser.error("Worker can duong dan output.")
        worker(args.worker, args.output)
        return
    if not 1 <= args.runs <= 10:
        parser.error("--runs phai tu 1 den 10.")
    validate_sources()
    session = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S_%fZ")
    container = BASE / "policy_comparison_unicode"
    output = container / session
    output.mkdir(parents=True, exist_ok=False)
    source_files = [BRANDS, *DATASETS.values(), ROOT / "data/raw/public_suffix_list.dat",
                    ROOT / "data/raw/unicode/confusables.txt", ROOT / "data/raw/unicode/confusables.metadata.json"]
    code_files = [ROOT / name for name in ("09_compare_unicode.py", "domain_utils.py", "scoring_utils.py", "scoring_unicode_utils.py", "tests/test_scoring_unicode.py")]
    write_json(output / "experiment_config.json", {
        "executed_at_utc": datetime.now(timezone.utc).isoformat(), "runs": args.runs,
        "ct_run_id": CT_RUN_ID, "phishtank_snapshot_id": PT_SNAPSHOT_ID,
        "policies": DEFINITIONS, "policy_order": list(POLICIES), "threshold": THRESHOLD,
        "thresholds": THRESHOLDS, "threshold_status": "illustrative_not_optimized",
        "unicode": UNICODE_METADATA, "jaro_winkler_prefix_weight": 0.1,
        "exact_subdomain_signal": 1.0, "tie_break": "maximum score, then brand name",
        "seed": None, "seed_note": "Deterministic rules; no random sampling or training in this script.",
        "environment": {"python": sys.version, "platform": platform.platform(),
                        "packages": {d.metadata["Name"]: d.version for d in distributions()}},
        "input_sha256": {p.relative_to(ROOT).as_posix(): sha256_file(p) for p in source_files},
        "code_sha256": {p.relative_to(ROOT).as_posix(): sha256_file(p) for p in code_files},
        "limitations": [
            "Counts describe review workload, not precision or phishing accuracy.",
            "PhishTank reference labels apply to reported URLs, not all URLs on their hosts.",
            "Catalogue matching is a filtering heuristic, not a safe-domain label.",
            "Three processes measure determinism and computation cost, not independent detection quality.",
            "Policy order is fixed; the shared skeleton cache warms within each process. Timings are order-dependent.",
            "Skeleton feature is not a claim of full UTS #39 conformance; Unicode table and Python versions are separate.",
            "Current snapshots are exploratory/development data; no new held-out accuracy claim is made.",
        ],
    })
    print("Kiem tra 15 tinh huong...", flush=True)
    with (output / "tests.log").open("w", encoding="utf-8") as logfile:
        tests = subprocess.run([sys.executable, "-X", "utf8", "-m", "unittest", "discover", "-s", "tests", "-v"],
                               cwd=ROOT, stdout=logfile, stderr=subprocess.STDOUT)
    if tests.returncode:
        raise RuntimeError(f"Kiem thu that bai. Xem {output / 'tests.log'}")
    print("Kiem thu: DAT", flush=True)
    all_summary, all_thresholds, process_times = [], [], []
    for number in range(1, args.runs + 1):
        print(f"Dang chay luot {number}/{args.runs}...", flush=True)
        run_folder = output / f"run-{number}"
        started = time.perf_counter()
        with (output / f"run-{number}.log").open("w", encoding="utf-8") as logfile:
            run = subprocess.run([sys.executable, "-X", "utf8", str(Path(__file__).resolve()),
                                  "--worker", str(number), "--output", str(run_folder)],
                                 cwd=ROOT, stdout=logfile, stderr=subprocess.STDOUT)
        process_times.append({"run": number, "elapsed_process_seconds": time.perf_counter() - started})
        if run.returncode:
            raise RuntimeError(f"Luot {number} that bai. Xem {output / f'run-{number}.log'}")
        all_summary.extend(read_csv(run_folder / "policy_summary.csv"))
        all_thresholds.extend(read_csv(run_folder / "policy_threshold_counts.csv"))
    stable = {}
    for dataset in DATASETS:
        hashes = [sha256_file(output / f"run-{i}" / f"{dataset}_scores.csv") for i in range(1, args.runs + 1)]
        if len(set(hashes)) != 1:
            raise ValueError(f"Ket qua {dataset} thay doi giua cac luot.")
        stable[dataset] = {"identical_score_files": True, "sha256": hashes[0]}
    combined = []
    constant_fields = ("candidate_hosts", "catalog_domain_matches", "eligible_hosts", "score_ge_threshold_all_hosts",
                       "selected_review_hosts", "brand_registered_groups")
    for dataset in DATASETS:
        for policy in POLICIES:
            rows = [row for row in all_summary if row["dataset"] == dataset and row["policy"] == policy]
            for field in constant_fields:
                if len({row[field] for row in rows}) != 1:
                    raise ValueError(f"So dem khong on dinh: {dataset}/{policy}/{field}")
            times = [float(row["scoring_seconds"]) for row in rows]
            combined.append({"dataset": dataset, "policy": policy, **{field: int(rows[0][field]) for field in constant_fields},
                             "threshold": THRESHOLD, "runs": len(rows),
                             "scoring_seconds_mean": statistics.mean(times),
                             "scoring_seconds_sd": statistics.stdev(times) if len(times) > 1 else 0.0,
                             "score_files_identical": True})
    write_csv(output / "policy_summary.csv", combined)
    write_csv(output / "all_run_metrics.csv", all_summary)
    write_csv(output / "policy_threshold_counts.csv", all_thresholds)
    write_csv(output / "process_timing.csv", process_times)
    export_cases(output / "run-1", output)
    plot_results(combined, output, "selected_review_hosts", "policy_comparison_unicode.png", "Selected review hostnames")
    plot_results(combined, output, "brand_registered_groups", "grouped_review_workload.png", "Brand / registered-domain groups")
    write_json(output / "validation.json", {"tests_passed": True, "runs_completed": args.runs,
               "independent_processes": True, "stability": stable, "legacy_regression_passed_all_runs": True,
               "synthetic_rows_added": False, "field_accuracy_computed": False})
    write_json(output / "artifact_manifest.json", {p.relative_to(output).as_posix(): sha256_file(p)
               for p in sorted(output.rglob("*")) if p.is_file() and p.name != "artifact_manifest.json"})
    write_json(container / "latest.json", {"session": session, "output": output.relative_to(ROOT).as_posix()})
    print("\nHOAN THANH", flush=True)
    for row in combined:
        print(f"{row['dataset']:10} {row['policy']:5} selected={row['selected_review_hosts']:4} groups={row['brand_registered_groups']:4}")
    print("Scores and figures:", output)
    print("Tests: DAT | Old-policy regression: KHOP | Repeated score files: GIONG NHAU")


if __name__ == "__main__":
    main()
