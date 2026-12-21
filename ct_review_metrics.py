"""Evaluate real CT reviews; missing/uncertain/disputed labels remain unknown."""

import argparse
import csv
import hashlib
import json
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

from evaluation_utils import cluster_ratio_interval, retrieval_metrics
from project_io import ROOT
from review_store import ReviewPacket, ReviewStore, consensus_records, default_packet, default_store


def evaluate(packet, state, ks=(10, 25, 50)):
    consensus = consensus_records(packet, state)
    lookup = {row["case_id"]: row for row in consensus}
    complete = all(row["relevance"] is not None for row in consensus) and bool(consensus)
    total_positive = sum(row["relevance"] for row in consensus) if complete else None
    metrics, categories = [], []
    for policy in ("B0", "B1", "B1_U", "B1_S", "B2"):
        ranked = sorted(
            (r for r in packet.rankings if r["policy"] == policy), key=lambda r: int(r["rank"])
        )
        for k in ks:
            selected = ranked[:k]
            labels = [lookup.get(r["case_id"], {}).get("relevance") for r in selected]
            known = [v for v in labels if v is not None]
            unknown, hits, effective = len(labels) - len(known), sum(known), len(selected)
            interval = {
                "ci_low": None,
                "ci_high": None,
                "status": "incomplete_labels",
                "clusters": 0,
            }
            if not unknown and effective:
                groups = defaultdict(lambda: [0, 0])
                for r, label in zip(selected, labels, strict=True):
                    groups[r["registered_domain"]][0] += label
                    groups[r["registered_domain"]][1] += 1
                interval = cluster_ratio_interval(
                    [v[0] for v in groups.values()], [v[1] for v in groups.values()], seed=20261211
                )
            ndcg = (
                retrieval_metrics(labels, total_positive, k)["ndcg_at_k"]
                if complete and not unknown
                else None
            )
            metrics.append(
                {
                    "policy": policy,
                    "k_requested": k,
                    "k_effective": effective,
                    "known_labels": len(known),
                    "unknown_labels": unknown,
                    "known_positive": hits,
                    "precision_at_k": hits / effective if effective and not unknown else None,
                    "precision_lower_bound": hits / effective if effective else None,
                    "precision_upper_bound": (hits + unknown) / effective if effective else None,
                    "precision_ci_low": interval["ci_low"],
                    "precision_ci_high": interval["ci_high"],
                    "ci_status": interval["status"],
                    "ci_registered_clusters": interval["clusters"],
                    "ndcg_at_k_union_pool": ndcg,
                    "status": "complete_top_k"
                    if effective and not unknown
                    else "needs_human_labels",
                }
            )
            counts = Counter(
                lookup.get(r["case_id"], {}).get("status", "outside_review_pool") for r in selected
            )
            for category, count in sorted(counts.items()):
                categories.append({"policy": policy, "k": k, "category": category, "count": count})
    paired = [r for r in consensus if r["label_A"] and r["label_B"]]
    certain = [r for r in paired if "uncertain" not in (r["label_A"], r["label_B"])]
    binary = [
        (int(r["label_A"] == "look_alike"), int(r["label_B"] == "look_alike")) for r in certain
    ]
    agreement = sum(a == b for a, b in binary) / len(binary) if binary else None
    if binary:
        pa = sum(a for a, b in binary) / len(binary)
        pb = sum(b for a, b in binary) / len(binary)
        chance = pa * pb + (1 - pa) * (1 - pb)
        kappa = (agreement - chance) / (1 - chance) if chance < 1 else None
    else:
        kappa = None
    summary = {
        "review_cases": len(consensus),
        "records_A": sum(r["slot"] == "A" for r in state["records"].values()),
        "records_B": sum(r["slot"] == "B" for r in state["records"].values()),
        "consensus_status_counts": dict(Counter(r["status"] for r in consensus)),
        "all_union_cases_resolved": complete,
        "union_positive_cases": total_positive,
        "two_form_records": len(paired),
        "binary_certain_pairs": len(binary),
        "binary_agreement": agreement,
        "binary_cohen_kappa": kappa,
        "exact_category_agreement": sum(r["label_A"] == r["label_B"] for r in paired) / len(paired)
        if paired
        else None,
        "reviewer_identity_is_self_declared": True,
        "human_independence_not_automatically_verified": True,
        "phishing_detection_precision": None,
        "scope": "name-brand resemblance at fixed group ranking; not maliciousness or population prevalence",
        "ndcg_universe": "fixed union of top-50 groups from five policies, not the entire CT population",
        "ci_scope": "descriptive registered-domain cluster bootstrap within each fully labelled selected top-k; seed 20261211, 1000 draws",
    }
    return summary, consensus, metrics, categories


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--packet", type=Path, default=None)
    parser.add_argument("--store", type=Path)
    parser.add_argument(
        "--prospective", action="store_true", help="Evaluate the new time/group-filtered pool."
    )
    args = parser.parse_args()
    args.store = args.store or default_store(args.prospective)
    packet = ReviewPacket(args.packet or default_packet(args.prospective))
    state = ReviewStore(packet, args.store).load()
    summary, consensus, metrics, categories = evaluate(packet, state)
    session = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S_%fZ")
    container = ROOT / (
        "outputs/ct_review_evaluation_prospective"
        if args.prospective
        else "outputs/ct_review_evaluation"
    )
    output = container / session
    output.mkdir(parents=True)
    for name, value in (
        ("summary.json", summary),
        ("review_state_snapshot.json", state),
        (
            "evaluation_config.json",
            {
                "packet": str(packet.folder),
                "packet_fingerprint": packet.fingerprint,
                "review_store": str(args.store.resolve()),
                "ks": [10, 25, 50],
                "seed": 20261211,
                "missing_label_policy": "unknown; no zero imputation; strict identical-category consensus",
                "script_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
            },
        ),
    ):
        (output / name).write_text(
            json.dumps(value, ensure_ascii=False, indent=2), encoding="utf-8"
        )
    for name, rows in (
        ("consensus.csv", consensus),
        ("ct_precision_bounds.csv", metrics),
        ("review_outcome_categories.csv", categories),
    ):
        with (output / name).open("w", encoding="utf-8-sig", newline="") as file:
            empty_columns = {
                "consensus.csv": [
                    "case_id",
                    "brand",
                    "registered_domain",
                    "label_A",
                    "label_B",
                    "relevance",
                    "status",
                ],
                "review_outcome_categories.csv": ["policy", "k", "category", "count"],
            }
            writer = csv.DictWriter(file, fieldnames=list(rows[0]) if rows else empty_columns[name])
            writer.writeheader()
            writer.writerows(rows)
    (output / "artifact_manifest.json").write_text(
        json.dumps(
            {
                p.name: hashlib.sha256(p.read_bytes()).hexdigest()
                for p in output.iterdir()
                if p.is_file()
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    (container / "latest.json").write_text(
        json.dumps({"session": session, "output": output.relative_to(ROOT).as_posix()}, indent=2),
        encoding="utf-8",
    )
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    print("Output:", output)


if __name__ == "__main__":
    main()
