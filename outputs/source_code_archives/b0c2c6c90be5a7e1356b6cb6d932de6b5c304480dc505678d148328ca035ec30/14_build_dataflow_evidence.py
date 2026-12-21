"""Truy vết snapshot thí nghiệm, lấy proof cho ba ví dụ gốc và vẽ luồng số liệu."""
import argparse
import csv
import gzip
import io
import json
import shutil
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch

from ct_evidence_utils import decode_leaf, verify_inclusion, verify_log_id, verify_sth
from domain_utils import normalize_domain
if any(arg == "--verify" or arg.startswith("--verify=") for arg in sys.argv[1:]):
    if not (Path(__file__).resolve().parent / "data/raw/unicode/confusables.txt").is_file():
        raise FileNotFoundError("Offline verification requires the frozen Unicode table; it will not download missing inputs.")
from scoring_unicode_utils import POLICIES, load_brands, score_candidate

# Script 13 contains an import-safe HTTP archiver; it never calls capture on import.
import importlib.util

ROOT = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("ct_flow_archiver", ROOT / "13_capture_data_flow.py")
ARCHIVER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ARCHIVER)
sha = ARCHIVER.sha
write_json = ARCHIVER.write_json
write_csv = ARCHIVER.write_csv
read_json = ARCHIVER.read_json


def read_csv(path):
    with path.open(encoding="utf-8-sig", newline="") as file:
        return list(csv.DictReader(file))


def latest(kind):
    base = ROOT / "outputs/results/20261209T162133_721002Z"
    folder = ROOT / read_json(base / kind / "latest.json")["output"]
    for rel, digest in read_json(folder / "artifact_manifest.json").items():
        if sha(folder / rel) != digest:
            raise ValueError(f"Upstream artifact changed: {rel}")
    return folder


def draw_snapshot_flow(output, counts):
    fig, ax = plt.subplots(figsize=(15, 10))
    ax.axis("off")
    ax.set_xlim(0, 1)
    ax.set_ylim(0, 1)
    def box(x, y, title, body, color):
        ax.add_patch(FancyBboxPatch((x, y), .42, .13, boxstyle="round,pad=.01", facecolor=color, edgecolor="#245785"))
        ax.text(x + .21, y + .095, title, ha="center", va="center", fontsize=12, weight="bold", color="#173e61")
        ax.text(x + .21, y + .045, body, ha="center", va="center", fontsize=10.5)
    ct = [
        ("CT snapshot — 09 Dec 2026 download", f"{counts['ct_entries']:,} archived entries / 3 operators\nGoogle leaves are historical; leaf and download dates differ"),
        ("Decode certificate / logged TBS", f"{counts['ct_dns_observations']:,} DNS observations\n{counts['ct_unique_raw_names']:,} exact SAN name strings"),
        ("IDNA + frozen PSL + wildcard flags", f"{counts['ct_candidates']:,} comparison hosts\n{counts['ct_registered_groups']:,} PSL registration groups"),
        ("Five policies → CT review workload", " / ".join(f"{p}: {counts['ct_selected_hosts'][p]}" for p in POLICIES) + f"\nAt threshold 0.8; {counts['review_cases']} review cases remain unlabelled"),
    ]
    pt = [
        ("PhishTank snapshot — 10 Dec 2026", f"{counts['pt_raw_urls']:,} reported URL records\nURL-level source labels, not hostname-wide verdicts"),
        ("URL parsing + same IDNA / PSL", f"{counts['pt_normalized_urls']:,} normalized URL records\n{counts['pt_hosts']:,} unique hostnames; exclusions retained"),
        ("Independent source-target aliases", f"{counts['known_raw_urls']:,} raw known-target URLs → {counts['known_normalized_urls']:,} normalized\n{counts['known_pairs']:,} host / source-brand references"),
        ("Source-target evaluation", f"{counts['strict_hosts']:,} snapshot-consistent hosts for target retrieval\nP@k / nDCG here are not CT field precision"),
    ]
    for x, rows, color in ((.04, ct, "#eef4f8"), (.54, pt, "#f8f1e8")):
        for index, (title, body) in enumerate(rows):
            y = .79 - .19 * index
            box(x, y, title, body, color)
            if index < len(rows) - 1:
                ax.annotate("", xy=(x + .21, y - .045), xytext=(x + .21, y - .012), arrowprops={"arrowstyle": "->", "color": "#245785", "lw": 1.6})
    ax.text(.5, .105, f"Exact non-wildcard CT-name / PhishTank-host overlap: {counts['matched_exact_hosts']} in these snapshots.\nNo PhishTank absence is converted into a benign CT label.", ha="center", fontsize=11, color="#7a3e2c")
    ax.set_title("Experiment data flow — frozen sources, counts and separate evaluation scopes", fontsize=16, pad=18)
    fig.tight_layout()
    fig.savefig(output / "experiment_data_flow.png", dpi=180)
    fig.savefig(output / "experiment_data_flow.svg")
    plt.close(fig)


def verify_bundle(output):
    for rel, digest in read_json(output / "artifact_manifest.json").items():
        if sha(output / rel) != digest:
            raise ValueError(f"Evidence file changed: {rel}")
    local = read_json(output / "local_inputs.json")
    for rel, digest in local.items():
        if sha(ROOT / rel) != digest:
            raise ValueError(f"Reproduction dependency changed: {rel}")
    frozen_hashes = read_json(output / "frozen_CT_source_hashes.json")
    for rel, digest in frozen_hashes.items():
        if sha(ROOT / rel) != digest:
            raise ValueError(f"Original CT source changed: {rel}")
    logs = {row["operator"]: row for row in read_json(output / "selected_logs.json")}
    brands = load_brands(ROOT / "data/brands.csv")
    for case in read_json(output / "snapshot_trace_cases.json"):
        if sha(ROOT / case["stored_score_file"]) != case["stored_score_file_sha256"]:
            raise ValueError("Stored experiment score file changed")
        log = logs[case["operator"]]
        verify_log_id(log["key"], log["log_id"])
        head = read_json(output / case["sth_file"])
        verify_sth(head, log["key"])
        entries = read_json(output / case["entries_file"])["entries"]
        entry = entries[case["entry_offset"]]
        proof = read_json(output / case["proof_file"])
        if proof["leaf_input"] != entry["leaf_input"] or proof["extra_data"] != entry["extra_data"]:
            raise ValueError("Frozen entry and proof endpoint disagree")
        if not verify_inclusion(entry["leaf_input"], case["leaf_index"], head["tree_size"], proof["audit_path"], head["sha256_root_hash"]):
            raise ValueError("Historical-root inclusion proof failed")
        if case["raw_dns_name"] not in decode_leaf(entry)["dns_names"]:
            raise ValueError("Trace name is not committed in SAN")
        normalized = normalize_domain(case["raw_dns_name"])
        if normalized != case["normalized"]:
            raise ValueError("Normalization did not reproduce")
        for policy in POLICIES:
            current = score_candidate(normalized, brands, policy)
            if current != case["scores"][policy]:
                raise ValueError("Trace scores did not reproduce")
    return {"historical_snapshot_cases_reverified": len(logs), "original_CT_source_files_hash_checked": len(frozen_hashes), "proofs_match_frozen_STH_roots": True,
            "network_requests_during_verification": 0, "model_inputs_match": True}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verify", type=Path)
    args = parser.parse_args()
    if args.verify:
        print(json.dumps(verify_bundle(args.verify.resolve()), indent=2))
        return
    scoring, evaluation = latest("policy_comparison_unicode"), latest("reference_evaluation")
    ct_raw = ROOT / "data/raw/ct/20261209T162133_721002Z"
    ct_data = ROOT / "data/processed/20261209T162133_721002Z"
    pt_prep = read_json(ROOT / "outputs/results/20261209T162133_721002Z/phishtank_20261210/preparation_summary.json")
    norm = read_json(ct_data / "normalization_summary.json")
    refs = read_json(evaluation / "reference_pool_counts.json")
    session = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S_%fZ")
    container = ROOT / "outputs/evidence/experiment_flow"
    output = container / session
    output.mkdir(parents=True, exist_ok=False)
    logs = read_json(ct_raw / "selected_logs.json")
    write_json(output / "selected_logs.json", logs)
    names = read_csv(ct_data / "domain_observations.csv")
    expected = defaultdict(list)
    for row in names:
        expected[(row["operator"], int(row["leaf_index"]))].append(row["dns_name"])
    candidate_hosts = {row["domain_ascii"] for row in read_csv(ct_data / "candidates.csv")}
    score_rows = {(row["domain_ascii"], row["policy"]): row for row in read_csv(scoring / "run-1/CT_scores.csv")}
    brands = load_brands(ROOT / "data/brands.csv")
    counters, source_hashes, candidates = Counter(), {}, {}
    def frozen(path):
        metadata_path = path.with_suffix(".metadata.json")
        metadata = read_json(metadata_path)
        if sha(path) != metadata["sha256"]:
            raise ValueError(f"Frozen source checksum mismatch: {path}")
        source_hashes[path.relative_to(ROOT).as_posix()] = sha(path)
        source_hashes[metadata_path.relative_to(ROOT).as_posix()] = sha(metadata_path)
        return read_json(path), metadata
    for log in logs:
        operator = log["operator"]
        verify_log_id(log["key"], log["log_id"])
        head, _ = frozen(ct_raw / operator / "sth.json")
        verify_sth(head, log["key"])
        paths = sorted((ct_raw / operator).glob("entries_*.json"), key=lambda path: int(path.stem.split("_")[1]))
        for path in paths:
            if path.name.endswith(".metadata.json"):
                continue
            batch, metadata = frozen(path)
            first = int(path.stem.split("_")[1])
            for offset, entry in enumerate(batch["entries"]):
                parsed = decode_leaf(entry)
                index = first + offset
                if parsed["dns_names"] != expected.get((operator, index), []):
                    raise ValueError("Committed names differ from extraction table")
                counters["ct_entries"] += 1
                counters["ct_dns_observations"] += len(parsed["dns_names"])
                if operator not in candidates:
                    possible = []
                    for raw_name in parsed["dns_names"]:
                        try:
                            normalized = normalize_domain(raw_name)
                            if normalized["domain_ascii"] in candidate_hosts:
                                possible.append((normalized["domain_ascii"], raw_name, normalized))
                        except ValueError:
                            pass
                    if possible:
                        _, raw_name, normalized = sorted(possible, key=lambda item: (item[0], item[1]))[0]
                        candidates[operator] = {"path": path, "metadata": metadata, "head": head,
                                                "offset": offset, "index": index, "entry": entry,
                                                "raw_name": raw_name, "normalized": normalized, "parsed": parsed}
    if counters["ct_entries"] != sum(int(row["entries_received"]) for row in read_csv(ct_raw / "collection_summary.csv")) or counters["ct_dns_observations"] != len(names):
        raise ValueError("Frozen raw-source counts differ from saved tables")
    cases = []
    for log in logs:
        op = log["operator"]
        c = candidates[op]
        directory = output / "raw" / op
        directory.mkdir(parents=True, exist_ok=True)
        for original, destination in ((c["path"], directory / "entries.json"), (ct_raw / op / "sth.json", directory / "sth.json")):
            shutil.copyfile(original, destination)
            shutil.copyfile(original.with_suffix(".metadata.json"), destination.with_suffix(".metadata.json"))
        proof_file = f"raw/{op}/proof.json"
        proof_url = log["url"].rstrip("/") + f"/ct/v1/get-entry-and-proof?leaf_index={c['index']}&tree_size={c['head']['tree_size']}"
        proof, proof_meta, _ = ARCHIVER.request_json(output, proof_url, proof_file)
        if proof["leaf_input"] != c["entry"]["leaf_input"] or proof["extra_data"] != c["entry"]["extra_data"]:
            raise ValueError("Re-fetched proof entry differs from experiment snapshot")
        if not verify_inclusion(c["entry"]["leaf_input"], c["index"], c["head"]["tree_size"], proof["audit_path"], c["head"]["sha256_root_hash"]):
            raise ValueError("Historical inclusion proof did not verify")
        scores = {p: score_candidate(c["normalized"], brands, p) for p in POLICIES}
        for policy, result in scores.items():
            stored = score_rows[(c["normalized"]["domain_ascii"], policy)]
            if abs(result["priority_score"] - float(stored["priority_score"])) > 1e-12 or result["brand"] != stored["brand"]:
                raise ValueError("Traced score differs from experiment result")
        cases.append({"operator": op, "leaf_index": c["index"], "entry_offset": c["offset"],
                      "raw_dns_name": c["raw_name"], "entry_type": c["parsed"]["entry_type"],
                      "ct_timestamp_utc": c["parsed"]["ct_timestamp_utc"],
                      "original_download_at_utc": c["metadata"]["retrieved_at_utc"],
                      "original_api_url": c["metadata"]["source_url"], "original_response_sha256": c["metadata"]["sha256"],
                      "original_file": c["path"].relative_to(ROOT).as_posix(),
                      "entries_file": f"raw/{op}/entries.json", "sth_file": f"raw/{op}/sth.json", "proof_file": proof_file,
                      "proof_retrieved_at_utc": proof_meta["retrieved_at_utc"],
                      "normalized": c["normalized"], "scores": scores,
                      "stored_score_file": (scoring / "run-1/CT_scores.csv").relative_to(ROOT).as_posix(),
                      "stored_score_file_sha256": sha(scoring / "run-1/CT_scores.csv"),
                      "source_STH_signature_verified": True, "historical_root_inclusion_verified": True,
                      "scores_match_stored_experiment": True, "analyst_verdict": None})
        print(f"{op}: original leaf {c['index']} + old signed root proof + stored scores MATCH", flush=True)
    pt_raw = ROOT / "data/raw/phishtank/20261210/online-valid.csv.gz"
    pt_metadata = read_json(pt_raw.with_name("metadata.json"))
    if sha(pt_raw) != pt_metadata["sha256"]:
        raise ValueError("PhishTank raw hash differs")
    raw_pt_records = list(csv.DictReader(io.StringIO(gzip.decompress(pt_raw.read_bytes()).decode("utf-8-sig"))))
    (output / "raw/PhishTank").mkdir()
    shutil.copyfile(pt_raw, output / "raw/PhishTank/online-valid.csv.gz")
    shutil.copyfile(pt_raw.with_name("metadata.json"), output / "raw/PhishTank/metadata.json")
    counts = {**dict(counters), "ct_unique_raw_names": len({row["dns_name"] for row in names}),
              "ct_candidates": norm["unique_candidate_hosts"], "ct_registered_groups": norm["unique_registered_domains"],
              "pt_raw_urls": len(raw_pt_records), "pt_normalized_urls": pt_prep["normalized_url_records"],
              "pt_hosts": pt_prep["unique_phishtank_hosts"], "known_raw_urls": refs["raw_known_target_url_records"],
              "known_normalized_urls": refs["known_target_url_records"], "known_pairs": refs["known_target_pairs"],
              "strict_hosts": refs["strict_retrieval_hosts"],
              "ct_selected_hosts": {row["policy"]: int(row["selected_review_hosts"]) for row in read_csv(scoring / "policy_summary.csv") if row["dataset"] == "CT"},
              "review_cases": read_json(evaluation / "review_packet/review_status.json")["cases"],
              "matched_exact_hosts": pt_prep["matched_exact_hosts"]}
    write_json(output / "snapshot_trace_cases.json", cases)
    write_json(output / "experiment_flow_counts.json", counts)
    write_json(output / "frozen_CT_source_hashes.json", source_hashes)
    local_files = ["data/brands.csv", "data/raw/public_suffix_list.dat", "data/raw/unicode/confusables.txt",
                   "domain_utils.py", "scoring_utils.py", "scoring_unicode_utils.py", "ct_evidence_utils.py"]
    write_json(output / "local_inputs.json", {rel: sha(ROOT / rel) for rel in local_files})
    stage_sources = [
        ("CT", "raw_entries", counts["ct_entries"], "CT entries", ct_raw / "collection_summary.csv"),
        ("CT", "DNS_observations", counts["ct_dns_observations"], "SAN DNS occurrences", ct_data / "domain_observations.csv"),
        ("CT", "comparison_hosts", counts["ct_candidates"], "unique comparison hosts", ct_data / "normalization_summary.json"),
        ("PhishTank", "raw_URL_records", counts["pt_raw_urls"], "URL records", pt_raw),
        ("PhishTank", "normalized_URL_records", counts["pt_normalized_urls"], "URL records", ROOT / "outputs/results/20261209T162133_721002Z/phishtank_20261210/preparation_summary.json"),
        ("PhishTank", "source_brand_references", counts["known_pairs"], "host and source-brand pairs", evaluation / "reference_pool_counts.json"),
        ("PhishTank", "retrieval_pool", counts["strict_hosts"], "snapshot-consistent source-target hosts", evaluation / "strict_source_target_hosts.csv"),
    ]
    write_csv(output / "dataflow_stage_sources.csv", [
        {"dataset": dataset, "stage": stage, "count": count, "unit": unit, "source_file": path.relative_to(ROOT).as_posix(), "source_sha256": sha(path)}
        for dataset, stage, count, unit, path in stage_sources
    ], ["dataset", "stage", "count", "unit", "source_file", "source_sha256"])
    draw_snapshot_flow(output, counts)
    guide = ["DT037 — LUỒNG DỮ LIỆU VÀ BẰNG CHỨNG CỦA CHÍNH SNAPSHOT THỰC NGHIỆM", "",
             "1. experiment_data_flow.png/svg: hai nhánh CT và PhishTank có số đếm lấy từ tệp nguồn.",
             "2. frozen_CT_source_hashes.json: đã đọc lại toàn bộ JSON CT, kiểm checksum, giải mã và khớp từng danh sách DNS với bảng bước03.",
             "3. snapshot_trace_cases.json: ba ví dụ chọn theo chỉ số, mỗi operator một leaf có DNS hợp lệ; không chọn theo điểm cao.",
             "4. Trong mỗi ví dụ, mở raw/<operator>/entries.json và xem phần tử entry_offset. So sánh raw_dns_name, normalized và scores với file điểm đã lưu.",
             "5. raw/<operator>/sth.json là đầu cây đã ký của lần thu gốc. proof.json tải sau, nhưng được kiểm với CHÍNH root và tree_size gốc đó.",
             "6. Ba leaf đại diện có proof, không phải toàn bộ 3.072 leaf đã có proof riêng. Không xác minh chuỗi TLS hoặc nhãn giả mạo.",
             "7. PhishTank gzip và metadata là bản gốc công khai được dùng trong thí nghiệm; không bấm truy cập các URL nghi vấn trong dữ liệu.", "",
             "CÁC MỐC THỜI GIAN", "ct_timestamp_utc: thời điểm leaf ghi nhận trong CT. original_download_at_utc: lúc dự án thu snapshot.",
             "proof_retrieved_at_utc: lúc kiểm chứng bổ sung; không dùng mốc này như thời gian phát hiện hoặc cấp chứng thư.",
             "Google là log readonly và các leaf cũ; không gọi các leaf đó là chứng thư mới được cấp hôm nay.", "",
             "Bản thu polling hiện tại nằm riêng trong outputs/evidence/dataflow. Không trộn số đếm của phiên nhỏ đó vào bảng kết quả nghiên cứu.",
             "Chạy --verify <thư mục này> để kiểm lại ngoại tuyến. Cần cùng phiên bản mã, PSL, danh mục và Unicode đã ghi trong local_inputs.json."]
    (output / "HUONG_DAN_TRUY_VET.txt").write_text("\n".join(guide) + "\n", encoding="utf-8")
    write_json(output / "capture_config.json", {"created_at_utc": datetime.now(timezone.utc).isoformat(),
               "source_scoring_session": scoring.relative_to(ROOT).as_posix(), "source_evaluation_session": evaluation.relative_to(ROOT).as_posix(),
               "script_sha256": sha(Path(__file__)), "selection": "first canonical DNS from first DNS-bearing frozen leaf per operator, no score selection",
               "additional_labels_created": False, "historical_leaf_proofs": len(cases), "candidate_sites_contacted": False})
    write_json(output / "artifact_manifest.json", {p.relative_to(output).as_posix(): sha(p) for p in sorted(output.rglob("*")) if p.is_file() and p.name != "artifact_manifest.json"})
    result = verify_bundle(output)
    write_json(container / f"{session}.verification.json", result)
    write_json(container / "latest.json", {"session": session, "output": output.relative_to(ROOT).as_posix()})
    print("HOAN THANH", result)
    print("Evidence:", output)


if __name__ == "__main__":
    main()
