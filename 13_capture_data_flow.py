"""Thu phiên polling CT nhỏ và xuất bằng chứng nguồn → tên → điểm.

Chỉ gọi API CT công khai. Không truy cập hostname được đọc từ chứng thư.
Mỗi lô kiểm inclusion proof cho MỘT leaf đại diện, không tuyên bố cho cả lô.
"""
import argparse
import base64
import csv
import hashlib
import json
import subprocess
import sys
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen
from urllib.parse import urlsplit

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch
from matplotlib.ticker import MaxNLocator

from ct_evidence_utils import decode_leaf, verify_inclusion, verify_log_id, verify_sth
from domain_utils import normalize_domain, PSL_HASH
if any(arg == "--verify" or arg.startswith("--verify=") for arg in sys.argv[1:]):
    if not (Path(__file__).resolve().parent / "data/raw/unicode/confusables.txt").is_file():
        raise FileNotFoundError("Offline verification requires the frozen Unicode table; it will not download missing inputs.")
from scoring_unicode_utils import POLICIES, UNICODE_METADATA, load_brands, score_candidate

ROOT = Path(__file__).resolve().parent
CATALOG_URL = "https://www.gstatic.com/ct/log_list/v3/log_list.json"
CHOSEN = {"Google": "Google Argon2026h2", "Cloudflare": "Cloudflare Nimbus2026", "DigiCert": "DigiCert Wyvern2026h2"}
API_HOSTS = {"Google": "ct.googleapis.com", "Cloudflare": "ct.cloudflare.com", "DigiCert": "wyvern.ct.digicert.com"}
THRESHOLD = 0.8


def utcnow():
    return datetime.now(timezone.utc).isoformat()


def write_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2), encoding="utf-8")


def read_json(path):
    return json.loads(path.read_bytes())


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write_csv(path, rows, fields):
    with path.open("w", encoding="utf-8-sig", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)


def request_json(output, url, relative):
    path = output / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    started, requested = time.perf_counter(), utcnow()
    request = Request(url, headers={"User-Agent": "DT037-academic-evidence/1.0 (passive CT API monitoring)"})
    for attempt in range(3):
        try:
            with urlopen(request, timeout=20) as response:
                raw = response.read(16 * 1024 * 1024 + 1)
                received_perf, received_utc = time.perf_counter(), utcnow()
                metadata = {"source_url": url, "requested_at_utc": requested, "retrieved_at_utc": received_utc,
                            "status": response.status, "content_type": response.headers.get("Content-Type"),
                            "etag": response.headers.get("ETag"), "attempts": attempt + 1}
            break
        except HTTPError as error:
            if error.code not in (429, 500, 502, 503, 504) or attempt == 2:
                raise
            retry = error.headers.get("Retry-After", "2")
            try:
                delay = max(1.0, float(retry))
            except ValueError:
                raise
            if delay > 10:
                raise
            time.sleep(delay)
    if len(raw) > 16 * 1024 * 1024:
        raise ValueError("CT response exceeds bounded evidence size")
    path.write_bytes(raw)
    metadata.update({"sha256": hashlib.sha256(raw).hexdigest(), "bytes": len(raw),
                     "request_seconds_including_retries": received_perf - started})
    write_json(path.with_suffix(".metadata.json"), metadata)
    return json.loads(raw), metadata, received_perf


def chosen_logs(catalog):
    chosen = []
    for operator in catalog["operators"]:
        for log in operator.get("logs", []):
            if CHOSEN.get(operator["name"]) == log["description"]:
                address = urlsplit(log["url"])
                if address.scheme != "https" or address.hostname != API_HOSTS[operator["name"]] or address.username or address.password or address.port not in (None, 443):
                    raise ValueError("Unexpected CT endpoint; inspect the source catalogue before changing selection")
                verify_log_id(log["key"], log["log_id"])
                chosen.append({"operator": operator["name"], **log,
                               "state_name": next(iter(log.get("state", {})), "unknown")})
    if len(chosen) != len(CHOSEN):
        raise ValueError("Khong tim du log RFC6962 da chi dinh trong danh muc hien tai.")
    return chosen


def first_dns_entry(decoded):
    for item in decoded:
        if item["observations"]:
            return item
    return decoded[0]


def make_flow_figure(output, summary):
    boxes = [
        ("Public CT log APIs", f"{summary['operators']} operators / {summary['cycles']} polling cycles\n1 historical read-only log; active logs shown in polls.csv"),
        ("Archive and authenticate", f"{summary['signed_heads_verified']} signed tree heads\n{summary['entries_committed']} CT entries committed\n{summary['representative_inclusion_proofs']} representative leaf proofs"),
        ("Decode committed SAN identities", f"{summary['dns_name_observations']} DNS-name observations\nNames come from leaf certificate / logged TBSCertificate"),
        ("IDNA + frozen PSL", f"{summary['valid_name_observations']} accepted observations\n{summary['unique_candidate_hosts']} distinct comparison hosts; wildcard flags retained"),
        ("Five transparent scoring policies", f"{summary['policy_decisions']} per-observation decisions\n{summary['B2_review_hosts']} distinct B2 review hosts at threshold 0.80"),
        ("Traceable evidence, not maliciousness labels", "trace_case.json + raw responses + SHA-256\nNo candidate website contacted; no analyst verdict invented"),
    ]
    fig, ax = plt.subplots(figsize=(13, 10))
    ax.set_xlim(0, 1)
    ax.set_ylim(0, 1)
    ax.axis("off")
    for index, (title, description) in enumerate(boxes):
        y = 0.91 - index * 0.155
        ax.add_patch(FancyBboxPatch((0.12, y - 0.09), 0.76, 0.12,
                                   boxstyle="round,pad=0.012", facecolor="#f1f5f8", edgecolor="#245785", linewidth=1.6))
        ax.text(0.5, y - 0.005, title, ha="center", va="center", fontsize=13, weight="bold", color="#173e61")
        ax.text(0.5, y - 0.052, description, ha="center", va="center", fontsize=10.5)
        if index < len(boxes) - 1:
            ax.annotate("", xy=(0.5, y - 0.122), xytext=(0.5, y - 0.102), arrowprops={"arrowstyle": "->", "color": "#245785", "lw": 1.6})
    ax.set_title("Measured CT data flow — bounded polling evidence", fontsize=17, pad=14)
    fig.tight_layout()
    fig.savefig(output / "data_flow.png", dpi=180)
    fig.savefig(output / "data_flow.svg")
    plt.close(fig)


def verify_session(output):
    manifest = read_json(output / "artifact_manifest.json")
    for rel, digest in manifest.items():
        if sha(output / rel) != digest:
            raise ValueError(f"Evidence file changed: {rel}")
    for path in (output / "raw").rglob("*.metadata.json"):
        original = path.with_name(path.name.replace(".metadata.json", ".json"))
        if sha(original) != read_json(path)["sha256"]:
            raise ValueError(f"Raw metadata mismatch: {original}")
    selected = {log["operator"]: log for log in read_json(output / "selected_logs.json")}
    for log in selected.values():
        verify_log_id(log["key"], log["log_id"])
    sth_paths = set()
    for operator, log in selected.items():
        for path in (output / "raw" / operator).glob("cycle-*/sth.json"):
            verify_sth(read_json(path), log["key"])
            sth_paths.add(path.relative_to(output).as_posix())
    proof_count = 0
    for batch in read_json(output / "batches.json"):
        log = selected[batch["operator"]]
        head = read_json(output / batch["sth_file"])
        verify_sth(head, log["key"])
        entries = read_json(output / batch["entries_file"])["entries"]
        proof = read_json(output / batch["proof_file"])
        entry = entries[batch["proved_leaf_index"] - batch["start_index"]]
        if proof["leaf_input"] != entry["leaf_input"] or proof["extra_data"] != entry["extra_data"]:
            raise ValueError("Proof endpoint does not match archived batch entry")
        if not verify_inclusion(entry["leaf_input"], batch["proved_leaf_index"], head["tree_size"], proof["audit_path"], head["sha256_root_hash"]):
            raise ValueError("Archived inclusion proof failed")
        proof_count += 1
    trace = read_json(output / "trace_case.json")
    if trace.get("available"):
        batch = next(batch for batch in read_json(output / "batches.json") if batch["entries_file"] == trace["entries_file"])
        entry = read_json(output / batch["entries_file"])["entries"][trace["leaf_index"] - batch["start_index"]]
        parsed = decode_leaf(entry)
        if trace["raw_dns_name"] not in parsed["dns_names"]:
            raise ValueError("Trace name is not in committed SAN")
        normalized = normalize_domain(trace["raw_dns_name"])
        if normalized != trace["normalized"]:
            raise ValueError("Trace normalization changed")
        config = read_json(output / "capture_config.json")
        # Recompute with the same catalogue, PSL and code, never with labels.
        for rel, digest in config["local_input_sha256"].items():
            if sha(ROOT / rel) != digest:
                raise ValueError(f"Current scoring input differs: {rel}")
        brands = load_brands(ROOT / "data/brands.csv")
        for policy in POLICIES:
            if score_candidate(normalized, brands, policy) != trace["scores"][policy]:
                raise ValueError("Trace score does not reproduce")
    return {"manifest_files_verified": len(manifest), "sampled_leaf_proofs_reverified": proof_count,
            "signed_heads_reverified": len(sth_paths), "trace_recomputed": trace.get("available", False),
            "network_requests_during_verification": 0}


def capture(args):
    if not 1 <= args.cycles <= 10 or not 1 <= args.budget <= 128 or not 0 <= args.interval <= 30:
        raise ValueError("cycles1..10, budget1..128, interval0..30")
    session = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S_%fZ")
    container = ROOT / "outputs/evidence/dataflow"
    output = container / session
    output.mkdir(parents=True, exist_ok=False)
    catalog, _, _ = request_json(output, CATALOG_URL, "raw/log_list.json")
    logs = chosen_logs(catalog)
    write_json(output / "selected_logs.json", logs)
    inputs = ["data/brands.csv", "data/raw/public_suffix_list.dat", "data/raw/unicode/confusables.txt",
              "domain_utils.py", "scoring_utils.py", "scoring_unicode_utils.py", "ct_evidence_utils.py"]
    write_json(output / "capture_config.json", {
        "started_at_utc": utcnow(), "cycles": args.cycles, "budget_per_log_per_cycle": args.budget,
        "interval_seconds_between_cycles": args.interval, "initial_tail_per_log": args.budget,
        "log_list_version": catalog["version"], "threshold": THRESHOLD, "policies": POLICIES,
        "psl_sha256": PSL_HASH, "unicode": UNICODE_METADATA,
        "local_input_sha256": {rel: sha(ROOT / rel) for rel in inputs}, "script_sha256": sha(Path(__file__)),
        "selection": "one proof per API batch, first DNS-bearing entry by index; trace prefers usable log; no score-based case selection",
        "scope": "bounded polling, current API responses; readonly log leaves are historical; not a continuous or representative monitor",
        "verification_scope": "STH signature against key from HTTPS log list; inclusion only for one representative leaf per batch; no log-list-signature, consistency/gossip or TLS-chain verification",
        "timing_scope": "receive_to_score_seconds excludes proof requests and polling wait; evidence_ready_seconds includes representative proof; neither proves lead time before attack",
        "candidate_sites_contacted": False, "benchmark_snapshots_modified": False,
    })
    brands = load_brands(ROOT / "data/brands.csv")
    cursor, previous_heads = {}, {}
    polls, inventory, observations, decisions, errors, batches = [], [], [], [], [], []
    trace_candidates = []
    counters = Counter()
    for cycle in range(1, args.cycles + 1):
        for log in logs:
            operator, base_url = log["operator"], log["url"].rstrip("/") + "/"
            poll = {"cycle": cycle, "operator": operator, "log_state": log["state_name"], "received_at_utc": "",
                    "tree_size": "", "next_index_before": "", "next_index_after": "", "entries": 0,
                    "backlog_after": "", "sth_signature_verified": False, "status": "error"}
            try:
                sth_file = f"raw/{operator}/cycle-{cycle}/sth.json"
                head, metadata, _ = request_json(output, base_url + "ct/v1/get-sth", sth_file)
                verify_sth(head, log["key"])
                counters["signed_heads_verified"] += 1
                prior = previous_heads.get(operator)
                if prior and (head["tree_size"] < prior["tree_size"] or (head["tree_size"] == prior["tree_size"] and head["sha256_root_hash"] != prior["sha256_root_hash"])):
                    raise ValueError("Tree shrank or equal-size root changed")
                previous_heads[operator] = head
                if operator not in cursor:
                    cursor[operator] = max(0, head["tree_size"] - args.budget)
                poll.update({"received_at_utc": metadata["retrieved_at_utc"], "tree_size": head["tree_size"],
                             "next_index_before": cursor[operator], "sth_signature_verified": True})
                remaining = args.budget
                while remaining and cursor[operator] < head["tree_size"]:
                    start = cursor[operator]
                    end = min(start + remaining - 1, head["tree_size"] - 1)
                    entries_file = f"raw/{operator}/cycle-{cycle}/entries_{start}_{end}.json"
                    response, entry_meta, received_perf = request_json(output, base_url + f"ct/v1/get-entries?start={start}&end={end}", entries_file)
                    entries = response["entries"]
                    if not 0 < len(entries) <= end - start + 1:
                        raise ValueError("Invalid CT batch length")
                    decoded, local_inventory, local_observations, local_decisions = [], [], [], []
                    local_counts = Counter()
                    counters["entries_received_from_API"] += len(entries)
                    for offset, entry in enumerate(entries):
                        index = start + offset
                        info = {"leaf_index": index, "entry": entry, "observations": []}
                        try:
                            parsed = decode_leaf(entry)
                            local_counts["entries_decoded"] += 1
                            local_counts["dns_name_observations"] += len(parsed["dns_names"])
                            local_inventory.append({"operator": operator, "cycle": cycle, "leaf_index": index,
                                "entry_type": parsed["entry_type"], "ct_timestamp_utc": parsed["ct_timestamp_utc"],
                                "dns_names": len(parsed["dns_names"]), "entries_file": entries_file, "parse_status": "decoded"})
                            for raw_name in parsed["dns_names"]:
                                try:
                                    normalized = normalize_domain(raw_name)
                                    scores = {policy: score_candidate(normalized, brands, policy) for policy in POLICIES}
                                    decision_at = utcnow()
                                    elapsed = time.perf_counter() - received_perf
                                    item = {"operator": operator, "cycle": cycle, "log_state": log["state_name"], "leaf_index": index,
                                            "raw_dns_name": raw_name, "ct_timestamp_utc": parsed["ct_timestamp_utc"],
                                            "received_at_utc": entry_meta["retrieved_at_utc"], "decision_at_utc": decision_at,
                                            "domain_ascii": normalized["domain_ascii"], "registered_domain": normalized["registered_domain"],
                                            "is_wildcard": normalized["is_wildcard"], "entries_file": entries_file,
                                            "representative_inclusion_verified": False, "receive_to_score_seconds": elapsed}
                                    local_observations.append(item)
                                    info["observations"].append({"raw_name": raw_name, "normalized": normalized, "scores": scores, "parsed": parsed})
                                    for policy, result in scores.items():
                                        local_decisions.append({"operator": operator, "cycle": cycle, "leaf_index": index,
                                            "raw_dns_name": raw_name, "domain_ascii": normalized["domain_ascii"],
                                            "registered_domain": normalized["registered_domain"], **result,
                                            "review_flag": result["priority_score"] >= THRESHOLD and not result["catalog_domain_match"],
                                            "receive_to_score_seconds": elapsed, "decision_at_utc": decision_at})
                                except ValueError as error:
                                    errors.append({"cycle": cycle, "operator": operator, "leaf_index": index, "stage": "normalize", "error": str(error)})
                        except Exception as error:
                            local_inventory.append({"operator": operator, "cycle": cycle, "leaf_index": index,
                                "entry_type": "unknown", "ct_timestamp_utc": "", "dns_names": "", "entries_file": entries_file, "parse_status": "error"})
                            errors.append({"cycle": cycle, "operator": operator, "leaf_index": index, "stage": "decode", "error": f"{type(error).__name__}: {error}"})
                        decoded.append(info)
                    representative = first_dns_entry(decoded)
                    proof_file = f"raw/{operator}/cycle-{cycle}/proof_{representative['leaf_index']}.json"
                    proof_url = base_url + f"ct/v1/get-entry-and-proof?leaf_index={representative['leaf_index']}&tree_size={head['tree_size']}"
                    proof, _, _ = request_json(output, proof_url, proof_file)
                    original = representative["entry"]
                    if proof["leaf_input"] != original["leaf_input"] or proof["extra_data"] != original["extra_data"]:
                        raise ValueError("Proof endpoint leaf differs from batch")
                    if not verify_inclusion(original["leaf_input"], representative["leaf_index"], head["tree_size"], proof["audit_path"], head["sha256_root_hash"]):
                        raise ValueError("Representative leaf inclusion proof failed")
                    counters["representative_inclusion_proofs"] += 1
                    for item in local_observations:
                        item["representative_inclusion_verified"] = item["leaf_index"] == representative["leaf_index"]
                    batch = {"operator": operator, "cycle": cycle, "start_index": start, "entries_received": len(entries),
                             "proved_leaf_index": representative["leaf_index"], "sth_file": sth_file,
                             "entries_file": entries_file, "proof_file": proof_file,
                             "sth_signature_verified": True, "representative_inclusion_verified": True,
                             "receive_to_evidence_ready_seconds": time.perf_counter() - received_perf}
                    batches.append(batch)
                    if representative["observations"]:
                        name = sorted(representative["observations"], key=lambda row: (row["normalized"]["domain_ascii"], row["raw_name"]))[0]
                        trace_candidates.append({"available": True, "operator": operator, "log_state": log["state_name"],
                            "leaf_index": representative["leaf_index"], "raw_dns_name": name["raw_name"],
                            "ct_timestamp_utc": name["parsed"]["ct_timestamp_utc"], "entry_type": name["parsed"]["entry_type"],
                            "identity_source": name["parsed"]["identity_source"], "entries_file": entries_file,
                            "source_url": entry_meta["source_url"], "source_sha256": entry_meta["sha256"],
                            "retrieved_at_utc": entry_meta["retrieved_at_utc"], "normalized": name["normalized"],
                            "scores": name["scores"], "sth_file": sth_file, "proof_file": proof_file,
                            "sth_signature_verified": True, "inclusion_proof_verified_for_this_leaf": True,
                            "analyst_verdict": None})
                    inventory.extend(local_inventory)
                    counters.update(local_counts)
                    observations.extend(local_observations)
                    decisions.extend(local_decisions)
                    cursor[operator] += len(entries)
                    remaining -= len(entries)
                    poll["entries"] += len(entries)
                    counters["entries_committed"] += len(entries)
                poll.update({"next_index_after": cursor[operator], "backlog_after": head["tree_size"] - cursor[operator],
                             "status": "no_new_entries" if poll["entries"] == 0 else "collected"})
                print(f"Cycle {cycle} {operator}: {poll['entries']} entries; backlog={poll['backlog_after']}; state={log['state_name']}", flush=True)
            except Exception as error:
                errors.append({"cycle": cycle, "operator": operator, "leaf_index": cursor.get(operator, ""), "stage": "fetch_or_verify", "error": f"{type(error).__name__}: {error}"})
                poll["next_index_after"] = cursor.get(operator, "")
                print(f"Cycle {cycle} {operator}: ERROR {error}", flush=True)
            polls.append(poll)
            write_json(output / "polls.json", polls)
            write_json(output / "batches.json", batches)
            write_json(output / "errors.json", errors)
        if cycle < args.cycles:
            time.sleep(args.interval)
    trace_candidates.sort(key=lambda row: (row["log_state"] != "usable", row["operator"], row["leaf_index"]))
    trace = trace_candidates[0] if trace_candidates else {"available": False, "reason": "No proved canonical DNS name in this bounded session"}
    write_json(output / "trace_case.json", trace)
    write_csv(output / "polls.csv", polls, ["cycle", "operator", "log_state", "received_at_utc", "tree_size", "next_index_before", "next_index_after", "entries", "backlog_after", "sth_signature_verified", "status"])
    write_csv(output / "entry_inventory.csv", inventory, ["operator", "cycle", "leaf_index", "entry_type", "ct_timestamp_utc", "dns_names", "entries_file", "parse_status"])
    write_csv(output / "normalized_observations.csv", observations, ["operator", "cycle", "log_state", "leaf_index", "raw_dns_name", "ct_timestamp_utc", "received_at_utc", "decision_at_utc", "domain_ascii", "registered_domain", "is_wildcard", "entries_file", "representative_inclusion_verified", "receive_to_score_seconds"])
    decision_fields = ["operator", "cycle", "leaf_index", "raw_dns_name", "domain_ascii", "registered_domain", "policy", "brand", "brand_domain", "priority_score", "registered_levenshtein", "registered_jaro_winkler", "subdomain_signal", "matched_subdomain", "reason", "candidate_comparison", "brand_comparison", "catalog_domain_match", "review_flag", "receive_to_score_seconds", "decision_at_utc"]
    write_csv(output / "policy_decisions.csv", decisions, decision_fields)
    summary = {"session": session, "finished_at_utc": utcnow(), "operators": len(logs), "cycles": args.cycles,
               **dict(counters), "valid_name_observations": len(observations),
               "unique_candidate_hosts": len({row["domain_ascii"] for row in observations}), "policy_decisions": len(decisions),
               "B2_review_hosts": len({row["domain_ascii"] for row in decisions if row["policy"] == "B2" and row["review_flag"]}),
               "failed_polls": sum(row["status"] == "error" for row in polls), "trace_available": trace["available"],
               "source_log_list_version": catalog["version"], "historical_readonly_operators": [log["operator"] for log in logs if log["state_name"] == "readonly"],
               "no_candidate_sites_contacted": True, "not_a_field_accuracy_evaluation": True}
    for key in ("entries_committed", "dns_name_observations", "signed_heads_verified", "representative_inclusion_proofs"):
        summary.setdefault(key, 0)
    write_json(output / "summary.json", summary)
    make_flow_figure(output, summary)
    explanation = ["DT037 — BẰNG CHỨNG LUỒNG DỮ LIỆU THẬT", "", json.dumps(summary, ensure_ascii=False, indent=2), "",
        "MỞ KHI TRÌNH BÀY", "1. data_flow.png: sơ đồ có số đếm từ chính phiên API này.",
        "2. raw/log_list.json và selected_logs.json: nguồn log, trạng thái, khóa công khai.",
        "3. trace_case.json: một tên được lấy theo chỉ số, không chọn vì điểm đẹp; đọc lần lượt URL, leaf index, ngày CT, ngày nhận, tên gốc, tên đã tách và điểm từng phương án.",
        "4. Theo entries_file mở phản hồi gốc, dùng leaf_index - start_index để tìm đúng phần tử. SAN được đọc từ leaf đã ghi vào cây, không lấy danh tính từ extra_data.",
        "5. sth_file và proof_file: chữ ký STH được kiểm bằng khóa trong danh mục HTTPS; audit path chứng minh leaf đại diện nằm trong root đã ký.",
        "6. Chạy --verify để kiểm lại ngoại tuyến; policy_decisions.csv có điểm, lý do và cờ hàng đợi. Chưa có nhãn của người phân tích.", "",
        "PHẠM VI", "Đây là phiên polling ngắn với ngân sách cố định, không bảo đảm theo kịp log. Sau điểm khởi tạo ở đuôi, cursor đọc tiếp, không nhảy qua backlog.",
        "Google ở trạng thái readonly: các leaf là lịch sử dù API được tải hôm nay. Hai mốc ct_timestamp_utc và retrieved_at_utc được giữ riêng.",
        "Một leaf đại diện mỗi lô có inclusion proof. Các leaf khác chưa có proof riêng; không nói toàn bộ lô đều đã chứng minh inclusion.",
        "Không kiểm chữ ký danh mục log riêng, consistency/gossip, chuỗi tin cậy chứng thư hoặc nội dung website. Không suy ra giả mạo chỉ từ điểm.",
        "receive_to_score_seconds là thời gian từ nhận đủ lô đến quyết định, chưa gồm proof và polling. receive_to_evidence_ready_seconds gồm proof đại diện; không phải thời gian từ khi cấp chứng thư hoặc trước một cuộc tấn công.",
        "Dữ liệu này tách khỏi snapshot thực nghiệm. Không trộn vào test cũ hoặc đổi kết quả đã báo cáo."]
    (output / "HUONG_DAN_CHUNG_CU.txt").write_text("\n".join(explanation) + "\n", encoding="utf-8")
    write_json(output / "artifact_manifest.json", {p.relative_to(output).as_posix(): sha(p) for p in sorted(output.rglob("*")) if p.is_file() and p.name != "artifact_manifest.json"})
    verified = verify_session(output)
    # Verification result is outside the sealed bundle to keep the manifest immutable.
    write_json(container / f"{session}.verification.json", verified)
    write_json(container / "latest.json", {"session": session, "output": output.relative_to(ROOT).as_posix()})
    print("HOAN THANH", json.dumps(summary, ensure_ascii=False), flush=True)
    print("Offline verification:", verified)
    print("Evidence:", output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cycles", type=int, default=3)
    parser.add_argument("--budget", type=int, default=8)
    parser.add_argument("--interval", type=float, default=2.0)
    parser.add_argument("--verify", type=Path, help="Kiem lai goi da luu, khong goi mang.")
    args = parser.parse_args()
    if args.verify:
        print(json.dumps(verify_session(args.verify.resolve()), ensure_ascii=False, indent=2))
    else:
        capture(args)


if __name__ == "__main__":
    main()
