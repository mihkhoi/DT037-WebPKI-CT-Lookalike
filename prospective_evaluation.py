"""Register fixed methods before a new CT capture; prepare unseen-group review.

This produces an unlabelled prospective pool, never an automatic test score.
It excludes historical/read-only observations and development PSL groups.
"""

import argparse
import csv
import importlib.util
import json
import subprocess
import sys
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path

from prepare_ct_review import (
    CASE_COLUMNS,
    HOST_COLUMNS,
    RANK_COLUMNS,
    RATER_COLUMNS,
    SOURCE_COLUMNS,
    build_packet,
)
from project_io import ROOT, latest_output, read_csv, sha256_file


def write_json(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2), encoding="utf-8")


def write_csv(path, rows, columns):
    with path.open("w", encoding="utf-8-sig", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=columns)
        writer.writeheader()
        writer.writerows(rows)


def seal(folder):
    write_json(
        folder / "artifact_manifest.json",
        {
            p.relative_to(folder).as_posix(): sha256_file(p)
            for p in sorted(folder.rglob("*"))
            if p.is_file() and p.name != "artifact_manifest.json"
        },
    )


def exclusion_reason(row, registered_at, finished_at, development_groups):
    if row["log_state"] != "usable":
        return "log_not_usable_at_capture"
    observed = datetime.fromisoformat(row["ct_timestamp_utc"])
    if observed < registered_at:
        return "leaf_before_protocol_registration"
    if observed > finished_at + timedelta(seconds=5):
        return "leaf_timestamp_outside_capture_clock_tolerance"
    if row["registered_domain"] in development_groups:
        return "registered_domain_seen_in_development"
    return None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--collect",
        action="store_true",
        help="Explicitly call public CT APIs after registering the protocol.",
    )
    args = parser.parse_args()
    now = datetime.now(timezone.utc)
    session = now.strftime("%Y%m%dT%H%M%S_%fZ")
    container = ROOT / "outputs/prospective_evaluation"
    output = container / session
    output.mkdir(parents=True)
    paths = [
        ROOT / name
        for name in (
            "domain_utils.py",
            "scoring_utils.py",
            "scoring_unicode_utils.py",
            "prepare_ct_review.py",
            "data/brands.csv",
            "data/raw/public_suffix_list.dat",
            "data/raw/unicode/confusables.txt",
            "docs/CT_REVIEW_GUIDE.md",
            "docs/METHOD_AND_PROTOCOL.md",
            "data/processed/20261209T162133_721002Z/candidates.csv",
            "data/processed/phishtank/20261210/phishtank_hosts.csv",
        )
    ]
    protocol = {
        "registered_at_utc": now.isoformat(),
        "seed": 20261211,
        "threshold": 0.8,
        "top_k": [10, 25, 50],
        "cycles": 3,
        "budget_per_log_per_cycle": 64,
        "policies": ["B0", "B1", "B1_U", "B1_S", "B2"],
        "exclusions": [
            "not usable",
            "leaf before registration",
            "future clock outlier",
            "development registered-domain group",
        ],
        "labels": "not created; two independent human forms required by current primary protocol",
        "input_sha256": {p.relative_to(ROOT).as_posix(): sha256_file(p) for p in paths},
        "script_sha256": sha256_file(Path(__file__)),
        "collected": False,
        "quality_metrics": None,
    }
    write_json(output / "registered_protocol.json", protocol)
    if not args.collect:
        seal(output)
        print(
            "Protocol registered only; no data collected. Use --collect to register a NEW protocol and collect after it."
        )
        print(output)
        return
    # Flush the pre-collection protocol before launching the public API collector.
    before = latest_output(ROOT / "outputs/evidence/dataflow")
    subprocess.run(
        [
            sys.executable,
            "-X",
            "utf8",
            str(ROOT / "13_capture_data_flow.py"),
            "--cycles",
            "3",
            "--budget",
            "64",
            "--interval",
            "2",
        ],
        check=True,
        cwd=ROOT,
    )
    capture = latest_output(ROOT / "outputs/evidence/dataflow")
    if capture == before:
        raise ValueError("Collector did not produce a fresh session.")
    config = json.loads((capture / "capture_config.json").read_bytes())
    if datetime.fromisoformat(config["started_at_utc"]) < now:
        raise ValueError("Capture predates method registration.")
    for rel, digest in protocol["input_sha256"].items():
        if sha256_file(ROOT / rel) != digest:
            raise ValueError("Registered method/input changed while collecting: " + rel)
    spec = importlib.util.spec_from_file_location(
        "prospective_ct_polling", ROOT / "13_capture_data_flow.py"
    )
    polling = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(polling)
    verification = polling.verify_session(capture)
    finished = datetime.fromisoformat(
        json.loads((capture / "summary.json").read_bytes())["finished_at_utc"]
    )
    development = set()
    for path in paths[-2:]:
        development.update(row["registered_domain"] for row in read_csv(path))
    accepted, excluded, seen = [], [], set()
    reasons = Counter()
    for row in read_csv(capture / "normalized_observations.csv"):
        reason = exclusion_reason(row, now, finished, development)
        identity = (row["operator"], row["leaf_index"], row["raw_dns_name"])
        if not reason and identity in seen:
            reason = "duplicate_leaf_dns_observation"
        if reason:
            reasons[reason] += 1
            excluded.append({**row, "exclusion_reason": reason})
        else:
            seen.add(identity)
            accepted.append(row)
    hosts = {row["domain_ascii"] for row in accepted}
    scores = [
        row for row in read_csv(capture / "policy_decisions.csv") if row["domain_ascii"] in hosts
    ]
    # One score per canonical hostname and policy; repeated leaves do not become
    # duplicate ranking items or move a known development group into the pool.
    unique_scores = {}
    for row in scores:
        key = row["domain_ascii"], row["policy"]
        unique_scores.setdefault(key, row)
    source_rows = [
        {**row, "dns_name": row["raw_dns_name"], "source_file": row["entries_file"]}
        for row in accepted
    ]
    packet = build_packet(
        list(unique_scores.values()), source_rows, read_csv(ROOT / "data/brands.csv"), 50
    )
    for row in packet["sources"]:
        sidecar = capture / Path(row["source_file"]).with_suffix(".metadata.json")
        metadata = json.loads(sidecar.read_bytes())
        row["source_url"], row["source_sha256"] = metadata["source_url"], metadata["sha256"]
    review = output / "review_packet"
    review.mkdir()
    for name, rows, columns in (
        ("cases.csv", packet["cases"], CASE_COLUMNS),
        ("case_hosts.csv", packet["hosts"], HOST_COLUMNS),
        ("CT_candidate_sources.csv", packet["sources"], SOURCE_COLUMNS),
        ("group_rankings.csv", packet["rankings"], RANK_COLUMNS),
        ("reviewer_A.csv", packet["raters"], RATER_COLUMNS),
        ("reviewer_B.csv", packet["raters"], RATER_COLUMNS),
    ):
        write_csv(review / name, rows, columns)
    write_json(
        review / "selection_config.json",
        {
            "protocol": str(output / "registered_protocol.json"),
            "capture": str(capture),
            "top_k_per_policy": 50,
            "labels_created": False,
            "group_unit": ["brand", "registered_domain"],
        },
    )
    seal(review)
    if accepted:
        write_csv(output / "eligible_observations.csv", accepted, list(accepted[0]))
    if excluded:
        write_csv(output / "excluded_observations.csv", excluded, list(excluded[0]))
    summary = {
        "registered_protocol_sha256": sha256_file(output / "registered_protocol.json"),
        "capture": capture.relative_to(ROOT).as_posix(),
        "verification": verification,
        "eligible_observations": len(accepted),
        "eligible_hosts": len(hosts),
        "eligible_registered_groups": len({r["registered_domain"] for r in accepted}),
        "excluded_observations": len(excluded),
        "exclusion_counts": dict(reasons),
        "development_registered_groups": len(development),
        "review_cases": len(packet["cases"]),
        "labels_created": 0,
        "precision_at_k": None,
        "ndcg": None,
        "scope": "prospective time-and-group filtered pool; quality unmeasured until real reviews",
        "sampling_limit": "short bounded polling; 3 cycles are correlated, not independent folds; representative proof coverage only",
    }
    write_json(output / "summary.json", summary)
    seal(output)
    write_json(
        container / "latest.json",
        {"session": session, "output": output.relative_to(ROOT).as_posix()},
    )
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    print("Prospective review packet:", review)


if __name__ == "__main__":
    main()
