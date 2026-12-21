"""Phân tích tín hiệu và hai chiều thay đổi; không sửa nhãn hoặc mô hình."""
import argparse
import csv
import gzip
import hashlib
import io
import json
import subprocess
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import unquote, urlsplit

import idna
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.ticker import MaxNLocator

from scoring_unicode_utils import load_brands, skeleton

ROOT = Path(__file__).resolve().parent
BASE = ROOT / "outputs/results/20261209T162133_721002Z"
HOST_CATEGORIES = ("registered_exact", "subdomain_exact", "registered_contains_token", "subdomain_contains_token")
SIGNAL_CATEGORIES = (*HOST_CATEGORIES, "url_remainder_token_only", "no_literal_target_token", "normalization_excluded")
COMPARISONS = (("B1", "B2"), ("B1", "B1_U"), ("B1", "B1_S"), ("B1_U", "B2"), ("B0", "B2"))


def read_csv(path):
    with path.open(encoding="utf-8-sig", newline="") as file:
        return list(csv.DictReader(file))


def write_csv(path, rows, columns=None):
    if columns is None:
        columns = list(rows[0])
    with path.open("w", encoding="utf-8-sig", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=columns)
        writer.writeheader()
        writer.writerows(rows)


def write_json(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2), encoding="utf-8")


def sha256_file(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def truth(value):
    return str(value).lower() == "true"


def token_signal_in_host(features, brand):
    """Vị trí token ASCII/skeleton, không phải nhãn look-alike hoặc độc hại."""
    expected_ascii = brand["label_ascii"].casefold()
    expected_skeleton = brand["skeleton"]
    if not expected_ascii or not expected_skeleton:
        raise ValueError("Brand comparison token must not be empty.")
    registered = features["label_ascii"]
    registered_skeleton = skeleton(features["label_unicode"])
    sublabels = [label for label in features["subdomain"].split(".") if label]
    sub_skeletons = [skeleton(idna.decode(label)) for label in sublabels]
    if registered == expected_ascii or registered_skeleton == expected_skeleton:
        return "registered_exact"
    if expected_ascii in sublabels or expected_skeleton in sub_skeletons:
        return "subdomain_exact"
    if expected_ascii in registered or expected_skeleton in registered_skeleton:
        return "registered_contains_token"
    if any(expected_ascii in label for label in sublabels) or any(expected_skeleton in label for label in sub_skeletons):
        return "subdomain_contains_token"
    return None


def remainder_contains_target(url, token):
    if not token:
        raise ValueError("Target token must not be empty.")
    parsed = urlsplit(url)
    remainder = unquote("\n".join((parsed.path, parsed.query, parsed.fragment))).casefold()
    return token.casefold() in remainder


def transition(before, after):
    if not isinstance(before, bool) or not isinstance(after, bool):
        raise ValueError("Transitions require actual booleans, not CSV strings.")
    if before and after:
        return "both"
    if not before and after:
        return "gain"
    if before and not after:
        return "loss"
    return "neither"


def validate_upstream(source):
    manifest = json.loads((source / "artifact_manifest.json").read_bytes())
    for rel, digest in manifest.items():
        if sha256_file(source / rel) != digest:
            raise ValueError(f"Ket qua 10 da thay doi: {rel}")
    config = json.loads((source / "experiment_config.json").read_bytes())
    for rel, digest in config["reference_source_sha256"].items():
        if sha256_file(ROOT / rel) != digest:
            raise ValueError(f"Nguon tham chieu da thay doi: {rel}")
    for rel, digest in config["code_sha256"].items():
        if sha256_file(ROOT / rel) != digest:
            raise ValueError(f"Ma danh gia da thay doi: {rel}")
    score_folder = ROOT / config["input_score_session"]
    score_manifest_path = score_folder / "artifact_manifest.json"
    if sha256_file(score_manifest_path) != config["input_score_manifest_sha256"]:
        raise ValueError("Manifest 09 da thay doi.")
    score_config = json.loads((score_folder / "experiment_config.json").read_bytes())
    for rel, digest in score_config["input_sha256"].items():
        if sha256_file(ROOT / rel) != digest:
            raise ValueError(f"Dau vao cham diem da thay doi: {rel}")
    return config


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evaluation-session", type=Path)
    args = parser.parse_args()
    source = args.evaluation_session.resolve() if args.evaluation_session else ROOT / json.loads((BASE / "reference_evaluation/latest.json").read_bytes())["output"]
    upstream = validate_upstream(source)
    protocol = upstream["protocol"]
    snapshot = protocol["phishtank_snapshot_id"]
    raw_path = ROOT / "data/raw/phishtank" / snapshot / "online-valid.csv.gz"
    raw_rows = list(csv.DictReader(io.StringIO(gzip.decompress(raw_path.read_bytes()).decode("utf-8-sig"))))
    raw = {row["phish_id"]: row for row in raw_rows}
    if len(raw) != len(raw_rows):
        raise ValueError("Trung phish_id trong nguon.")
    labels = json.loads((source / "reference_labels.json").read_bytes())
    features = {row["domain_ascii"]: row for row in read_csv(ROOT / "data/processed/phishtank" / snapshot / "phishtank_hosts.csv")}
    predictions = {(row["domain_ascii"], row["source_brand"], row["policy"]): row for row in read_csv(source / "reference_pair_predictions.csv")}
    brands = {row["brand"]: row for row in load_brands(ROOT / "data/brands.csv")}
    session = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S_%fZ")
    container = BASE / "reference_error_analysis"
    output = container / session
    output.mkdir(parents=True, exist_ok=False)
    with (output / "tests.log").open("w", encoding="utf-8") as logfile:
        tests = subprocess.run([sys.executable, "-X", "utf8", "-m", "unittest", "discover", "-s", "tests", "-v"],
                               cwd=ROOT, stdout=logfile, stderr=subprocess.STDOUT)
    if tests.returncode:
        raise RuntimeError(f"Kiem thu that bai: {output / 'tests.log'}")
    pair_rows = []
    for pair in labels["pairs"]:
        host, target = pair["domain_ascii"], pair["source_brand"]
        feature, brand = features[host], brands[target]
        host_signal = token_signal_in_host(feature, brand)
        remainder_count = sum(remainder_contains_target(raw[pid]["url"], brand["label_ascii"]) for pid in pair["phish_ids"])
        category = host_signal or ("url_remainder_token_only" if remainder_count else "no_literal_target_token")
        row = {"domain_ascii": host, "source_brand": target, "registered_domain": pair["registered_domain"],
               "is_idn": truth(feature["is_idn"]), "signal_category": category,
               "source_url_records": pair["source_url_records"], "urls_with_target_token_in_remainder": remainder_count,
               "source_phish_ids": json.dumps(pair["phish_ids"])}
        for policy in ("B0", "B1", "B1_U", "B1_S", "B2"):
            pred = predictions[(host, target, policy)]
            row[f"{policy}_predicted_brand"] = pred["predicted_brand"]
            row[f"{policy}_target_match"] = truth(pred["target_match"])
            row[f"{policy}_correct_target_queued"] = truth(pred["correct_target_queued"])
        pair_rows.append(row)
    raw_diagnostics = []
    for reference in labels["known_url_rows"]:
        host, target = reference["domain_ascii"], reference["source_brand"]
        if host:
            host_signal = token_signal_in_host(features[host], brands[target])
            remainder = remainder_contains_target(raw[reference["phish_id"]]["url"], brands[target]["label_ascii"])
            category = host_signal or ("url_remainder_token_only" if remainder else "no_literal_target_token")
        else:
            category = "normalization_excluded"
        raw_diagnostics.append({"phish_id": reference["phish_id"], "domain_ascii": host or "",
                                "source_brand": target, "signal_category": category,
                                "normalization_status": reference["normalization_status"]})
    signal_counts = []
    for unit, rows in (("host_source_brand_pair", pair_rows), ("raw_known_target_URL", raw_diagnostics)):
        counts = Counter(row["signal_category"] for row in rows)
        for category in SIGNAL_CATEGORIES:
            signal_counts.append({"unit": unit, "signal_category": category, "count": counts[category], "denominator": len(rows)})
    changes, transition_counts = [], []
    for before, after in COMPARISONS:
        for metric in ("target_match", "correct_target_queued"):
            for stratum in ("all", "IDN", "ASCII"):
                rows = [row for row in pair_rows if stratum == "all" or row["is_idn"] == (stratum == "IDN")]
                counts = Counter(transition(row[f"{before}_{metric}"], row[f"{after}_{metric}"]) for row in rows)
                before_n = sum(row[f"{before}_{metric}"] for row in rows)
                after_n = sum(row[f"{after}_{metric}"] for row in rows)
                if counts["gain"] - counts["loss"] != after_n - before_n:
                    raise ValueError("Chuyen trang thai khong khop so dem.")
                transition_counts.append({"comparison": f"{before}_to_{after}", "reference_metric": metric,
                                          "stratum": stratum, "reference_pairs": len(rows), "before_count": before_n,
                                          "after_count": after_n, **{key: counts[key] for key in ("gain", "loss", "both", "neither")}})
            for row in pair_rows:
                state = transition(row[f"{before}_{metric}"], row[f"{after}_{metric}"])
                if state in {"gain", "loss"}:
                    changes.append({"comparison": f"{before}_to_{after}", "reference_metric": metric, "transition": state,
                                    "domain_ascii": row["domain_ascii"], "source_brand": row["source_brand"],
                                    "is_idn": row["is_idn"], "signal_category": row["signal_category"],
                                    "brand_before": row[f"{before}_predicted_brand"], "brand_after": row[f"{after}_predicted_brand"],
                                    "source_phish_ids": row["source_phish_ids"]})
    write_csv(output / "pair_signal_diagnostics.csv", pair_rows)
    write_csv(output / "raw_url_signal_diagnostics.csv", raw_diagnostics)
    write_csv(output / "signal_counts.csv", signal_counts)
    write_csv(output / "policy_transition_counts.csv", transition_counts)
    write_csv(output / "all_gained_and_lost_references.csv", changes,
              ["comparison", "reference_metric", "transition", "domain_ascii", "source_brand", "is_idn", "signal_category", "brand_before", "brand_after", "source_phish_ids"])
    view = [row for row in transition_counts if row["reference_metric"] == "target_match" and row["stratum"] == "all"]
    fig, ax = plt.subplots(figsize=(11, 5.5))
    x = list(range(len(view)))
    ax.bar([v - 0.18 for v in x], [row["gain"] for row in view], width=0.36, color="#4d8d66", label="New source-target agreement")
    ax.bar([v + 0.18 for v in x], [row["loss"] for row in view], width=0.36, color="#c45b4e", label="Lost source-target agreement")
    for values, positions in (([row["gain"] for row in view], [v - .18 for v in x]), ([row["loss"] for row in view], [v + .18 for v in x])):
        for pos, value in zip(positions, values):
            ax.text(pos, value + .4, str(value), ha="center")
    ax.set_xticks(x, [row["comparison"].replace("_to_", " → ") for row in view])
    ax.set_ylabel("Observed hostname / source-brand references")
    ax.set_title("Both directions of change on the same reference pool")
    ax.yaxis.set_major_locator(MaxNLocator(integer=True))
    ax.margins(y=.22)
    ax.legend(frameon=False)
    fig.tight_layout()
    fig.savefig(output / "agreement_gains_and_losses.png", dpi=200)
    plt.close(fig)
    display = [row for row in signal_counts if row["unit"] == "host_source_brand_pair" and row["count"]]
    fig, ax = plt.subplots(figsize=(11, 5.5))
    bars = ax.barh([row["signal_category"].replace("_", " ") for row in display], [row["count"] for row in display], color="#245785")
    ax.bar_label(bars, padding=3)
    ax.invert_yaxis()
    ax.set_xlabel("Observed hostname / source-brand references")
    ax.set_title("Target-token location\nDescriptive counts; not look-alike ground truth")
    ax.margins(x=.18)
    fig.tight_layout(rect=(0, 0, 1, 0.95))
    fig.savefig(output / "target_token_locations.png", dpi=200)
    plt.close(fig)
    core = next(row for row in transition_counts if row["comparison"] == "B1_to_B2" and row["reference_metric"] == "target_match" and row["stratum"] == "all")
    text = ["DT037 — GIẢI THÍCH PHÂN TÍCH LỖI", "",
            f"B1 → B2: thêm {core['gain']} cặp khớp thương hiệu nguồn, mất {core['loss']} cặp; tăng ròng {core['after_count'] - core['before_count']} cặp.",
            "Đây là đối chiếu thương hiệu do nguồn ghi cho URL, chưa phải đúng/sai giả mạo của hostname.",
            "Bảng all_gained_and_lost_references.csv giữ toàn bộ trường hợp tăng và giảm, không chọn riêng ví dụ thuận lợi.", "",
            "VỊ TRÍ TOKEN", "Các nhóm dùng nhãn đăng ký/nhãn phụ ở dạng ASCII hoặc skeleton và token thương hiệu chính trong danh mục.",
            "Nếu không thấy token ở hostname nhưng thấy trong path/query/fragment của ít nhất một URL nguồn thì cặp vào url_remainder_token_only.",
            "Không có token nguyên vẹn không đồng nghĩa không look-alike: lỗi gõ, từ thay thế hoặc tên sản phẩm có thể vẫn gây nhầm.",
            "Có token cũng không xác nhận mạo danh hoặc quan hệ sở hữu. Đây là chẩn đoán sau thực nghiệm, không tạo nhãn và không đổi điểm mô hình.",
            "Nội dung path/query/fragment được xử lý tại máy và không xuất trong bảng chẩn đoán. Không website ứng viên nào được truy cập.", "",
            "UNICODE VÀ ASCII", "policy_transition_counts.csv tách all/IDN/ASCII. Skeleton có thể đổi cả chữ ASCII, ví dụ m thành rn; thay đổi ở phương án U không tự chứng minh đã tìm thêm một domain đồng hình IDN.",
            "Trong 544 cặp có thương hiệu nguồn phù hợp, không có hostname IDN. Hiệu ứng U ở tập tham chiếu này nằm trên chuỗi ASCII sau ánh xạ skeleton, chưa chứng minh hiệu quả phát hiện domain IDN đồng hình.",
            "Các snapshot đã dùng để khám phá: không sửa quy tắc theo kết quả này rồi gọi cùng dữ liệu là test độc lập."]
    (output / "READ_ME_FIRST.txt").write_text("\n".join(text) + "\n", encoding="utf-8")
    write_json(output / "analysis_config.json", {
        "executed_at_utc": datetime.now(timezone.utc).isoformat(), "source_evaluation": source.relative_to(ROOT).as_posix(),
        "source_manifest_sha256": sha256_file(source / "artifact_manifest.json"), "code_sha256": sha256_file(Path(__file__)),
        "signal_priority": SIGNAL_CATEGORIES, "comparisons": COMPARISONS, "post_hoc_diagnostic": True,
        "new_labels_created": False, "models_or_thresholds_changed": False, "candidate_websites_contacted": False,
        "outputs_exclude_raw_URL_paths_and_queries": True,
    })
    write_json(output / "validation.json", {"tests_passed": True, "pair_count": len(pair_rows), "raw_known_url_count": len(raw_diagnostics),
               "gain_loss_reconciled": True, "upstream_hashes_verified": True, "source_labels_unchanged": True})
    write_json(output / "artifact_manifest.json", {p.relative_to(output).as_posix(): sha256_file(p)
               for p in sorted(output.rglob("*")) if p.is_file() and p.name != "artifact_manifest.json"})
    write_json(container / "latest.json", {"session": session, "output": output.relative_to(ROOT).as_posix()})
    print("HOAN THANH")
    print(f"B1 to B2: gains={core['gain']}, losses={core['loss']}, net={core['after_count'] - core['before_count']}")
    print("Signal counts:", [(row["signal_category"], row["count"]) for row in display])
    print("Results:", output)


if __name__ == "__main__":
    main()
