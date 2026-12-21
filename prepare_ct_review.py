"""Chuẩn bị phiếu duyệt CT; không tạo nhãn thay người đánh giá."""
import argparse
import csv
import hashlib
import json
import shutil
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path


ROOT = Path(__file__).resolve().parent
CT_RUN_ID = "20261209T162133_721002Z"
POLICY_ORDER = ("B0", "B1", "B1_U", "B1_S", "B2")
LABELS = ("look_alike", "benign_reference", "lexical_collision", "verified_official", "uncertain")
RATER_COLUMNS = (
    "case_id", "brand", "registered_domain", "case_host_count",
    "representative_hosts", "label", "reviewer_id", "evidence", "notes",
)
CASE_COLUMNS = (
    "case_id", "brand", "registered_domain", "catalogue_domain", "case_host_count",
    "representative_hosts", "selected_by_policies", "policy_group_host_counts",
)
RANK_COLUMNS = (
    "policy", "rank", "brand", "registered_domain", "max_priority_score",
    "policy_group_host_count", "policy_representative_host", "case_id",
    "selected_for_this_policy", "case_in_union",
)
HOST_COLUMNS = (
    "case_id", "brand", "registered_domain", "domain_ascii", "has_exact_observation",
    "has_wildcard_observation", "observation_count", "representative",
)
SOURCE_COLUMNS = (
    "case_id", "brand", "registered_domain", "domain_ascii", "dns_name", "is_wildcard",
    "operator", "leaf_index", "ct_timestamp_utc", "source_file", "source_url", "source_sha256",
)


def read_csv(path):
    with path.open(encoding="utf-8-sig", newline="") as file:
        return list(csv.DictReader(file))


def write_csv(path, rows, columns):
    with path.open("w", encoding="utf-8-sig", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=columns)
        writer.writeheader()
        writer.writerows(rows)


def sha256_file(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write_json(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2), encoding="utf-8")


def is_true(value):
    return str(value).lower() == "true"


def case_id(brand, registered_domain):
    identity = (brand + "\0" + registered_domain).encode("utf-8")
    return "CT-" + hashlib.sha256(identity).hexdigest()[:12]


def group_rankings(scores, top_k=50):
    """Mỗi phương án xếp nhóm bằng điểm lớn nhất, không dùng ngưỡng lọc."""
    if top_k < 1:
        raise ValueError("top_k phai duong.")
    grouped = {}
    seen = set()
    for row in scores:
        policy = row["policy"]
        if policy not in POLICY_ORDER:
            raise ValueError("Chinh sach khong ho tro: " + policy)
        score = float(row["priority_score"])
        if not 0 <= score <= 1:
            raise ValueError("Diem khong hop le.")
        if is_true(row["catalog_domain_match"]):
            continue
        identity = (policy, row["domain_ascii"])
        if identity in seen:
            raise ValueError("Trung ung vien trong mot chinh sach.")
        seen.add(identity)
        key = (policy, row["brand"], row["registered_domain"])
        group = grouped.setdefault(key, {"hosts": {}, "max_score": score})
        group["hosts"][row["domain_ascii"]] = score
        group["max_score"] = max(group["max_score"], score)
    rankings, selected = [], set()
    for policy in POLICY_ORDER:
        groups = [(key, value) for key, value in grouped.items() if key[0] == policy]
        groups.sort(key=lambda item: (-item[1]["max_score"], item[0][2], item[0][1]))
        for rank, ((_, brand, registered), group) in enumerate(groups, 1):
            if rank <= top_k:
                selected.add((brand, registered))
            representative = min(group["hosts"], key=lambda host: (-group["hosts"][host], host))
            rankings.append({
                "policy": policy, "rank": rank, "brand": brand, "registered_domain": registered,
                "max_priority_score": group["max_score"],
                "policy_group_host_count": len(group["hosts"]),
                "policy_representative_host": representative,
                "selected_for_this_policy": rank <= top_k,
            })
    for row in rankings:
        key = (row["brand"], row["registered_domain"])
        row["case_id"] = case_id(*key) if key in selected else ""
        row["case_in_union"] = key in selected
    return rankings, selected


def build_packet(scores, observations, brands, top_k=50):
    rankings, selected = group_rankings(scores, top_k)
    by_registered = defaultdict(list)
    for row in observations:
        by_registered[row["registered_domain"]].append(row)
    by_key = defaultdict(list)
    for row in rankings:
        if row["case_in_union"]:
            by_key[(row["brand"], row["registered_domain"])].append(row)
    official = {row["brand"]: row["official_domain"] for row in brands}
    cases, hosts, sources = [], [], []
    for brand, registered in sorted(selected):
        identity = case_id(brand, registered)
        roster = by_registered.get(registered, [])
        if not roster:
            raise ValueError("Nhom duoc chon khong co quan sat CT goc: " + registered)
        # Cùng một roster cho mọi phương án, không lấy roster từ nhãn do mô hình dự đoán.
        host_observations = defaultdict(list)
        for row in roster:
            host_observations[row["domain_ascii"]].append(row)
        representatives = []
        for row in sorted(by_key[(brand, registered)], key=lambda row: (row["rank"], POLICY_ORDER.index(row["policy"]))):
            host = row["policy_representative_host"]
            if host not in representatives:
                representatives.append(host)
        representatives = representatives[:5]
        selected_policies = [row["policy"] for row in by_key[(brand, registered)] if row["selected_for_this_policy"]]
        group_sizes = {row["policy"]: row["policy_group_host_count"] for row in by_key[(brand, registered)]}
        cases.append({
            "case_id": identity, "brand": brand, "registered_domain": registered,
            "catalogue_domain": official.get(brand, ""), "case_host_count": len(host_observations),
            "representative_hosts": json.dumps(representatives, ensure_ascii=False),
            "selected_by_policies": ";".join(selected_policies),
            "policy_group_host_counts": json.dumps(group_sizes, ensure_ascii=False, sort_keys=True),
        })
        for host in sorted(host_observations):
            host_rows = host_observations[host]
            hosts.append({
                "case_id": identity, "brand": brand, "registered_domain": registered,
                "domain_ascii": host,
                "has_exact_observation": any(not is_true(row["is_wildcard"]) for row in host_rows),
                "has_wildcard_observation": any(is_true(row["is_wildcard"]) for row in host_rows),
                "observation_count": len(host_rows), "representative": host in representatives,
            })
            for row in host_rows:
                sources.append({
                    "case_id": identity, "brand": brand, "registered_domain": registered,
                    "domain_ascii": host, "dns_name": row["dns_name"], "is_wildcard": row["is_wildcard"],
                    "operator": row["operator"], "leaf_index": row["leaf_index"],
                    "ct_timestamp_utc": row["ct_timestamp_utc"], "source_file": row["source_file"],
                    "source_url": "", "source_sha256": "",
                })
    ids = [row["case_id"] for row in cases]
    if len(ids) != len(set(ids)):
        raise ValueError("Trung ma ho so.")
    raters = [{key: row[key] if key in row else "" for key in RATER_COLUMNS} for row in cases]
    return {"cases": cases, "hosts": hosts, "sources": sources, "rankings": rankings, "raters": raters}


def make_review_packet(output, top_k=50, scores_path=None):
    parent = ROOT / "outputs" / "results" / CT_RUN_ID / "policy_comparison_unicode"
    if scores_path is None:
        pointer = json.loads((parent / "latest.json").read_bytes())
        session = ROOT / pointer["output"]
        scores_path = session / "run-1" / "CT_scores.csv"
    else:
        scores_path = Path(scores_path).resolve()
        session = scores_path.parent.parent
    experiment_path = session / "experiment_config.json"
    experiment = json.loads(experiment_path.read_bytes()) if experiment_path.is_file() else {}
    source_manifest = session / "artifact_manifest.json"
    if source_manifest.is_file():
        manifest = json.loads(source_manifest.read_bytes())
        relative = scores_path.relative_to(session).as_posix()
        if manifest.get(relative) != sha256_file(scores_path):
            raise ValueError("Checksum ket qua CT khong khop manifest.")
    observations_path = ROOT / "data" / "processed" / CT_RUN_ID / "normalized_observations.csv"
    brands_path = ROOT / "data" / "brands.csv"
    packet = build_packet(read_csv(scores_path), read_csv(observations_path), read_csv(brands_path), top_k)
    raw_root = (ROOT / "data" / "raw" / "ct" / CT_RUN_ID).resolve()
    fingerprints = {p.relative_to(ROOT).as_posix(): sha256_file(p) for p in (scores_path, observations_path, brands_path)}
    if experiment_path.is_file():
        fingerprints[experiment_path.relative_to(ROOT).as_posix()] = sha256_file(experiment_path)
    metadata_cache = {}
    for row in packet["sources"]:
        relative = row["source_file"]
        if relative not in metadata_cache:
            source = (raw_root / relative).resolve()
            if not source.is_relative_to(raw_root):
                raise ValueError("Duong dan nguon nam ngoai snapshot CT.")
            sidecar = source.with_suffix(".metadata.json")
            metadata = json.loads(sidecar.read_bytes())
            digest = sha256_file(source)
            if digest != metadata["sha256"]:
                raise ValueError("Checksum phan hoi CT goc khong khop.")
            metadata_cache[relative] = metadata
            fingerprints[source.relative_to(ROOT).as_posix()] = digest
            fingerprints[sidecar.relative_to(ROOT).as_posix()] = sha256_file(sidecar)
        row["source_url"] = metadata_cache[relative]["source_url"]
        row["source_sha256"] = metadata_cache[relative]["sha256"]
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)  # Không ghi đè phiếu đã được người điền.
    write_csv(output / "cases.csv", packet["cases"], CASE_COLUMNS)
    write_csv(output / "case_hosts.csv", packet["hosts"], HOST_COLUMNS)
    write_csv(output / "reviewer_A.csv", packet["raters"], RATER_COLUMNS)
    write_csv(output / "reviewer_B.csv", packet["raters"], RATER_COLUMNS)
    write_csv(output / "CT_candidate_sources.csv", packet["sources"], SOURCE_COLUMNS)
    write_csv(output / "group_rankings.csv", packet["rankings"], RANK_COLUMNS)
    guide = ROOT / "docs" / "CT_REVIEW_GUIDE.md"
    if guide.is_file():
        shutil.copy2(guide, output / "CT_REVIEW_GUIDE.md")
    write_json(output / "selection_config.json", {
        "created_at_utc": datetime.now(timezone.utc).isoformat(), "ct_run_id": CT_RUN_ID,
        "score_file": scores_path.relative_to(ROOT).as_posix(), "top_k_per_policy": top_k,
        "policy_order": POLICY_ORDER, "group_unit": ["brand", "registered_domain"],
        "ranking": "max score desc, registered_domain asc, brand asc",
        "catalogue_matches_excluded_from_ranking": True,
        "threshold_used_for_selection": None,
        "illustrative_scoring_threshold": experiment.get("threshold"),
        "scoring_threshold_status": experiment.get("threshold_status"),
        "threshold_note": "Top-k budget selection; illustrative score threshold is not applied.",
        "case_roster": "All observed CT names with the registered_domain, independent of predicted brand/policy.",
        "label_task": "Lexical/structural look-alike relation to the specified brand; not phishing or intent.",
        "allowed_labels": LABELS, "automated_labels_created": False,
        "human_reviewers_assigned": False, "source_sha256": fingerprints,
        "script_sha256": sha256_file(Path(__file__)),
    })
    summary = {
        "cases": len(packet["cases"]), "case_host_rows": len(packet["hosts"]),
        "source_observation_rows": len(packet["sources"]), "labels_filled": 0,
        "reviewer_ids_filled": 0, "independent_human_review_complete": False,
        "precision_at_k": None, "ndcg_with_human_labels": None,
        "per_policy_selected_groups": {policy: sum(row["policy"] == policy and row["selected_for_this_policy"] for row in packet["rankings"]) for policy in POLICY_ORDER},
        "limitations": [
            "A top-ranked union sample is not representative of all CT or the Internet.",
            "Representative hosts are navigation aids; negative group judgments require full-roster review or uncertain.",
            "AI simulations are not two independent human reviewers.",
            "No labels, phishing verdicts or false-positive claims have been generated.",
        ],
    }
    write_json(output / "review_status.json", summary)
    write_json(output / "artifact_manifest.json", {p.name: sha256_file(p) for p in sorted(output.iterdir()) if p.is_file() and p.name != "artifact_manifest.json"})
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--top-k", type=int, default=50)
    parser.add_argument("--scores", type=Path)
    args = parser.parse_args()
    output = args.output or ROOT / "outputs" / "review_packets" / datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S_%fZ")
    summary = make_review_packet(output, args.top_k, args.scores)
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    print("Review packet:", output.resolve())


if __name__ == "__main__":
    main()
