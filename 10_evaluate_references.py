"""Đánh giá tham chiếu thương hiệu từ PhishTank; không gán nhãn CT."""
import argparse
import csv
import hashlib
import json
import math
import statistics
import subprocess
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.ticker import MaxNLocator

from evaluation_utils import cluster_ratio_interval, retrieval_metrics
from reference_labels import build_reference_pool
from scoring_unicode_utils import POLICIES, load_brands, score_candidate

ROOT = Path(__file__).resolve().parent
PROTOCOL_PATH = ROOT / "configs/reference_evaluation.json"
ALIASES_PATH = ROOT / "configs/reference_brand_aliases.csv"
BRANDS_PATH = ROOT / "data/brands.csv"


def read_csv(path):
    with path.open(encoding="utf-8-sig", newline="") as file:
        return list(csv.DictReader(file))


def write_csv(path, rows, columns=None):
    if columns is None:
        if not rows:
            raise ValueError(f"Can khai bao cot cho bang rong: {path.name}")
        columns = list(rows[0])
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8-sig", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=columns)
        writer.writeheader()
        writer.writerows(rows)


def write_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2), encoding="utf-8")


def sha256_file(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def truth(value):
    return str(value).lower() == "true"


def inspect_scores(source, protocol):
    manifest = json.loads((source / "artifact_manifest.json").read_bytes())
    for rel, digest in manifest.items():
        if sha256_file(source / rel) != digest:
            raise ValueError(f"Ket qua 09 da thay doi: {rel}")
    config = json.loads((source / "experiment_config.json").read_bytes())
    if config["ct_run_id"] != protocol["ct_run_id"] or config["phishtank_snapshot_id"] != protocol["phishtank_snapshot_id"]:
        raise ValueError("Snapshot khac giao thuc danh gia.")
    if config["threshold"] != protocol["threshold"]:
        raise ValueError("Khong duoc doi nguong khi doc ket qua danh gia.")
    for rel, digest in config["input_sha256"].items():
        if sha256_file(ROOT / rel) != digest:
            raise ValueError(f"Dau vao 09 da thay doi: {rel}")
    for name in ("domain_utils.py", "scoring_utils.py", "scoring_unicode_utils.py"):
        if sha256_file(ROOT / name) != config["code_sha256"][name]:
            raise ValueError(f"Bo cham diem da doi: {name}. Can chay lai 09.")
    rows = read_csv(source / "run-1/PhishTank_scores.csv")
    scores = {(row["domain_ascii"], row["policy"]): row for row in rows}
    if len(scores) != len(rows):
        raise ValueError("Trung khoa diem PhishTank.")
    for row in rows:
        expected = float(row["priority_score"]) >= protocol["threshold"] and not truth(row["catalog_domain_match"])
        if truth(row["review_flag"]) != expected:
            raise ValueError("Co hang doi khong khop giao thuc.")
    return scores, config


def make_primary_metrics(pool, scores, brand_names, protocol, output):
    pairs = pool["pairs"]
    hosts = [row for row in pool["hosts"] if row["source_brands"]]
    clusters = sorted({row["registered_domain"] for row in pairs})
    denominator = [sum(row["registered_domain"] == group for row in pairs) for group in clusters]
    settings = protocol["bootstrap"]
    bootstrap = lambda num, den: cluster_ratio_interval(num, den, seed=settings["seed"], replicates=settings["replicates"])
    metrics, per_brand, error_rows, errors, confusion, contributions, end_urls = [], [], [], [], [], [], []
    vectors = {}
    for policy in POLICIES:
        policy_errors, policy_rows = [], []
        for pair in pairs:
            score = scores[(pair["domain_ascii"], policy)]
            matched = score["brand"] == pair["source_brand"]
            queued = truth(score["review_flag"])
            catalogue = truth(score["catalog_domain_match"])
            if catalogue:
                category = "catalog_filtered_url_reference"
            elif matched and queued:
                category = "correct_target_queued"
            elif matched:
                category = "correct_target_below_threshold"
            elif queued:
                category = "different_source_target_above_threshold"
            else:
                category = "different_source_target_below_threshold"
            record = {
                "policy": policy, "domain_ascii": pair["domain_ascii"],
                "registered_domain": pair["registered_domain"], "source_brand": pair["source_brand"],
                "predicted_brand": score["brand"], "priority_score": float(score["priority_score"]),
                "target_match": matched, "review_flag": queued,
                "correct_target_queued": matched and queued, "catalog_domain_match": catalogue,
                "routing_category": category, "reason": score["reason"],
                "source_url_records": pair["source_url_records"],
                "source_phish_ids": json.dumps(pair["phish_ids"]),
                "scope": "observed_URL_source_target_reference",
            }
            policy_rows.append(record)
            errors.append(record)
        category_counts = Counter(row["routing_category"] for row in policy_rows)
        for category, count in sorted(category_counts.items()):
            error_rows.append({"policy": policy, "routing_category": category, "host_brand_pairs": count})
        agree = [sum(row["target_match"] for row in policy_rows if row["registered_domain"] == group) for group in clusters]
        cover = [sum(row["correct_target_queued"] for row in policy_rows if row["registered_domain"] == group) for group in clusters]
        vectors[policy] = {"agreement": agree, "coverage": cover}
        a, c = bootstrap(agree, denominator), bootstrap(cover, denominator)
        for group, den, num_a, num_c in zip(clusters, denominator, agree, cover):
            contributions.append({"policy": policy, "registered_domain": group, "reference_pairs": den,
                                  "source_target_matches": num_a, "correct_target_queued": num_c})
        brand_rates, brand_coverage = [], []
        for brand in brand_names:
            group = [row for row in policy_rows if row["source_brand"] == brand]
            n = len(group)
            rate = sum(row["target_match"] for row in group) / n if n else None
            coverage = sum(row["correct_target_queued"] for row in group) / n if n else None
            if n:
                brand_rates.append(rate)
                brand_coverage.append(coverage)
            per_brand.append({"policy": policy, "source_brand": brand, "reference_pairs": n,
                              "target_match_count": sum(row["target_match"] for row in group),
                              "correct_target_queued_count": sum(row["correct_target_queued"] for row in group),
                              "source_target_agreement": rate, "reference_queue_coverage": coverage,
                              "status": "available" if n else "no_source_references"})
            for predicted in brand_names:
                confusion.append({"policy": policy, "source_brand": brand, "predicted_brand": predicted,
                                  "reference_pairs": sum(row["predicted_brand"] == predicted for row in group)})
        host_matches, host_queued = 0, 0
        for host in hosts:
            row = scores[(host["domain_ascii"], policy)]
            match = row["brand"] in host["source_brands"]
            host_matches += match
            host_queued += match and truth(row["review_flag"])
        raw_correct, raw_queued = 0, 0
        for reference in pool["known_url_rows"]:
            host = reference["domain_ascii"]
            row = scores[(host, policy)] if host else None
            match = row is not None and row["brand"] == reference["source_brand"]
            queued = row is not None and truth(row["review_flag"])
            raw_correct += match
            raw_queued += match and queued
            end_urls.append({"policy": policy, "phish_id": reference["phish_id"],
                             "source_brand": reference["source_brand"], "domain_ascii": host or "",
                             "normalization_status": reference["normalization_status"],
                             "predicted_brand": row["brand"] if row else "",
                             "target_match": match, "correct_target_queued": match and queued})
        raw_n = len(pool["known_url_rows"])
        metrics.append({
            "policy": policy, "reference_pairs": len(pairs), "registered_clusters": len(clusters),
            "target_match_count": sum(agree), "source_target_agreement": a["estimate"],
            "agreement_ci_low": a["ci_low"], "agreement_ci_high": a["ci_high"],
            "correct_target_queued_count": sum(cover), "reference_queue_coverage": c["estimate"],
            "coverage_ci_low": c["ci_low"], "coverage_ci_high": c["ci_high"],
            "queued_reference_pairs_any_brand": sum(row["review_flag"] for row in policy_rows),
            "catalog_filtered_reference_pairs": sum(row["catalog_domain_match"] for row in policy_rows),
            "macro_brand_agreement": statistics.mean(brand_rates) if brand_rates else None,
            "macro_brand_queue_coverage": statistics.mean(brand_coverage) if brand_coverage else None,
            "brands_in_macro": len(brand_rates), "known_target_hosts": len(hosts),
            "observed_target_set_host_agreement": host_matches / len(hosts) if hosts else None,
            "observed_target_set_host_queue_coverage": host_queued / len(hosts) if hosts else None,
            "raw_known_target_url_references": raw_n,
            "end_to_end_correct_target_queued_urls": raw_queued,
            "end_to_end_url_reference_coverage": raw_queued / raw_n if raw_n else None,
            "normalization_excluded_known_urls": sum(not row["domain_ascii"] for row in pool["known_url_rows"]),
        })
    differences = []
    for newer, older in (("B1", "B0"), ("B1_U", "B1"), ("B1_S", "B1"), ("B2", "B1"), ("B2", "B1_U"), ("B2", "B0")):
        for metric in ("agreement", "coverage"):
            nums = [a - b for a, b in zip(vectors[newer][metric], vectors[older][metric])]
            result = bootstrap(nums, denominator)
            differences.append({"newer": newer, "older": older, "reference_metric": metric,
                                **result, "scope": "paired_cluster_difference_in_current_reference_pool"})
    write_csv(output / "reference_policy_metrics.csv", metrics)
    write_csv(output / "per_brand_reference_metrics.csv", per_brand)
    write_csv(output / "reference_pair_predictions.csv", errors)
    write_csv(output / "routing_error_categories.csv", error_rows)
    write_csv(output / "source_target_confusion.csv", confusion)
    write_csv(output / "cluster_metric_contributions.csv", contributions)
    write_csv(output / "paired_policy_differences.csv", differences)
    write_csv(output / "raw_url_reference_results.csv", end_urls)
    return metrics, per_brand, error_rows, confusion, differences


def cutoff_bounds(ranking, k):
    effective = min(k, len(ranking))
    if not effective:
        return {"cutoff_score": None, "cutoff_tie_hosts": 0, "cutoff_tie_selected": 0,
                "precision_tie_low": None, "precision_tie_high": None}
    cutoff = ranking[effective - 1]
    tie = [row for row in ranking if row["catalog_domain_match"] == cutoff["catalog_domain_match"]
           and abs(row["score"] - cutoff["score"]) <= 1e-12]
    selected_tie = [row for row in ranking[:effective] if row["catalog_domain_match"] == cutoff["catalog_domain_match"]
                    and abs(row["score"] - cutoff["score"]) <= 1e-12]
    selected_tie_hosts = {row["domain_ascii"] for row in selected_tie}
    fixed_hits = sum(row["relevance"] for row in ranking[:effective] if row["domain_ascii"] not in selected_tie_hosts)
    t, p, r = len(tie), sum(row["relevance"] for row in tie), len(selected_tie)
    return {"cutoff_score": cutoff["score"], "cutoff_tie_hosts": t, "cutoff_tie_selected": r,
            "precision_tie_low": (fixed_hits + max(0, r - (t - p))) / effective,
            "precision_tie_high": (fixed_hits + min(r, p)) / effective}


def make_retrieval_metrics(pool, scores, brands, protocol, output):
    strict = pool["strict_hosts"]
    features_path = ROOT / "data/processed/phishtank" / protocol["phishtank_snapshot_id"] / "phishtank_hosts.csv"
    features = {row["domain_ascii"]: row for row in read_csv(features_path)}
    strict_labels = {row["domain_ascii"]: row["source_brand"] for row in strict}
    results, ranked_rows = [], []
    for policy in POLICIES:
        for brand in brands:
            query = brand["brand"]
            ranking = []
            for host in sorted(strict_labels):
                result = score_candidate(features[host], [brand], policy)
                global_score = scores[(host, policy)]
                if result["priority_score"] > float(global_score["priority_score"]) + 1e-12:
                    raise ValueError("Diem mot query vuot diem max toan danh muc.")
                ranking.append({"policy": policy, "query_brand": query, "domain_ascii": host,
                                "source_brand": strict_labels[host], "relevance": int(strict_labels[host] == query),
                                "score": result["priority_score"],
                                "catalog_domain_match": truth(global_score["catalog_domain_match"]),
                                "reason": result["reason"]})
            ranking.sort(key=lambda row: (row["catalog_domain_match"], -row["score"], row["domain_ascii"]))
            for rank, row in enumerate(ranking, 1):
                ranked_rows.append({"rank": rank, **row})
            positives = sum(row["relevance"] for row in ranking)
            for k in protocol["retrieval_k"]:
                metric = retrieval_metrics([row["relevance"] for row in ranking], positives, k)
                bounds = cutoff_bounds(ranking, k)
                if not positives:
                    for key in ("precision_at_k", "recall_at_k", "ndcg_at_k"):
                        metric[key] = None
                    bounds["precision_tie_low"] = bounds["precision_tie_high"] = None
                effective = metric["k_effective"]
                results.append({"policy": policy, "query_brand": query, "pool_hosts": len(ranking),
                                "positive_reference_hosts": positives,
                                "reference_prevalence": positives / len(ranking) if ranking else None,
                                "precision_ceiling_at_k": min(positives, effective) / effective if positives and effective else None,
                                **metric, **bounds,
                                "status": "available" if positives else "no_source_references",
                                "scope": "closed_set_snapshot_unambiguous_source_target_retrieval"})
    macros = []
    for policy in POLICIES:
        for k in protocol["retrieval_k"]:
            rows = [row for row in results if row["policy"] == policy and row["k_requested"] == k and row["status"] == "available"]
            macros.append({"policy": policy, "k": k, "queries_total": len(brands), "queries_with_references": len(rows),
                           "pool_hosts": len(strict),
                           "macro_target_precision_at_k": statistics.mean(row["precision_at_k"] for row in rows) if rows else None,
                           "macro_target_recall_at_k": statistics.mean(row["recall_at_k"] for row in rows) if rows else None,
                           "macro_target_ndcg_at_k": statistics.mean(row["ndcg_at_k"] for row in rows) if rows else None,
                           "scope": "source_target_retrieval_not_CT_field_precision"})
    write_csv(output / "target_retrieval_metrics.csv", results)
    write_csv(output / "target_retrieval_macro.csv", macros)
    write_csv(output / "target_query_rankings.csv", ranked_rows)
    return results, macros


def make_figures(metrics, errors, confusion, retrieval_macro, brands, output):
    fig, axes = plt.subplots(1, 2, figsize=(12, 4.8))
    for ax, field, low, high, title in (
        (axes[0], "source_target_agreement", "agreement_ci_low", "agreement_ci_high", "Source-target agreement"),
        (axes[1], "reference_queue_coverage", "coverage_ci_low", "coverage_ci_high", "Correct-target queue coverage"),
    ):
        estimates = [row[field] * 100 for row in metrics]
        lower = [max(0, row[field] - row[low]) * 100 for row in metrics]
        upper = [max(0, row[high] - row[field]) * 100 for row in metrics]
        ax.errorbar(range(len(metrics)), estimates, yerr=[lower, upper], fmt="o", capsize=5, color="#245785")
        ax.set_xticks(range(len(metrics)), [row["policy"] for row in metrics])
        ax.set_ylim(bottom=0)
        ax.set_ylabel("Percent of observed host / source-brand pairs")
        ax.set_title(title)
        ax.grid(axis="y", alpha=0.2)
    fig.text(0.5, 0.015, "Exploratory source-target references; 95% registered-domain cluster bootstrap, not phishing accuracy.", ha="center", fontsize=9)
    fig.tight_layout(rect=(0, 0.055, 1, 0.96))
    fig.savefig(output / "reference_agreement_and_coverage.png", dpi=200)
    plt.close(fig)

    categories = ["correct_target_queued", "correct_target_below_threshold", "different_source_target_above_threshold",
                  "different_source_target_below_threshold", "catalog_filtered_url_reference"]
    colors = ["#4d8d66", "#aac9b5", "#d58432", "#87939d", "#8056a3"]
    fig, ax = plt.subplots(figsize=(12, 6))
    bottom = [0] * len(POLICIES)
    index = {(row["policy"], row["routing_category"]): row["host_brand_pairs"] for row in errors}
    for category, color in zip(categories, colors):
        values = [index.get((policy, category), 0) for policy in POLICIES]
        ax.bar(POLICIES, values, bottom=bottom, label=category.replace("_", " "), color=color)
        bottom = [a + b for a, b in zip(bottom, values)]
    ax.set_ylabel("Observed host / source-brand pairs")
    ax.set_title("Routing outcomes on the same reference pool")
    ax.yaxis.set_major_locator(MaxNLocator(integer=True))
    ax.legend(loc="upper left", bbox_to_anchor=(1.01, 1), frameon=False)
    fig.tight_layout()
    fig.savefig(output / "routing_error_categories.png", dpi=200)
    plt.close(fig)

    names = [brand["brand"] for brand in brands]
    matrix = [[next(row["reference_pairs"] for row in confusion if row["policy"] == "B2" and row["source_brand"] == source and row["predicted_brand"] == prediction)
               for prediction in names] for source in names]
    fig, ax = plt.subplots(figsize=(9, 8))
    image = ax.imshow(matrix, cmap="Blues")
    for i, row in enumerate(matrix):
        for j, value in enumerate(row):
            ax.text(j, i, str(value), ha="center", va="center", fontsize=8,
                    color="white" if value > max(map(max, matrix)) * 0.55 else "#222222")
    ax.set_xticks(range(len(names)), names, rotation=45, ha="right")
    ax.set_yticks(range(len(names)), names)
    ax.set_xlabel("Predicted target brand")
    ax.set_ylabel("Observed source target brand")
    ax.set_title("B2 source-target routing — not a phishing confusion matrix")
    fig.colorbar(image, ax=ax, shrink=0.8, label="Host / source-brand references")
    fig.tight_layout()
    fig.savefig(output / "B2_source_target_confusion.png", dpi=200)
    plt.close(fig)

    fig, axes = plt.subplots(1, 2, figsize=(12, 4.8))
    for ax, field, title in (
        (axes[0], "macro_target_precision_at_k", "Macro target-retrieval P@k"),
        (axes[1], "macro_target_ndcg_at_k", "Macro target-retrieval nDCG@k"),
    ):
        for policy in POLICIES:
            rows = [row for row in retrieval_macro if row["policy"] == policy]
            ax.plot([row["k"] for row in rows], [row[field] for row in rows], marker="o", label=policy)
        ax.set_xlabel("k")
        ax.set_ylim(0, 1.03)
        ax.set_title(title)
        ax.grid(alpha=0.2)
    axes[1].legend(loc="best")
    fig.text(0.5, 0.015, "Closed-set source-target retrieval; 8 reference-bearing queries. This is not CT field precision.", ha="center", fontsize=9)
    fig.tight_layout(rect=(0, 0.055, 1, 0.96))
    fig.savefig(output / "target_retrieval_metrics.png", dpi=200)
    plt.close(fig)


def write_readme(output, pool, metrics, macros, differences, review):
    counts = pool["counts"]
    lines = [
        "DT037 — ĐỌC KẾT QUẢ ĐÁNH GIÁ THAM CHIẾU", "",
        "Đây là phân tích khám phá trên snapshot phát triển đã xem; chưa phải đánh giá held-out hay độ chính xác phishing ngoài thực địa.",
        "Nhãn PhishTank mô tả URL được nguồn ghi nhận. Một hostname có thể phục vụ nhiều URL hoặc nhiều thương hiệu bị nhắm tới.", "",
        "PHẠM VI VÀ DỮ LIỆU", json.dumps(counts, ensure_ascii=False, indent=2), "",
        "TỶ LỆ ĐỐI CHIẾU THƯƠNG HIỆU", "policy | đúng thương hiệu nguồn | đúng thương hiệu và vào hàng đợi | mẫu số",
    ]
    for row in metrics:
        lines.append(f"{row['policy']} | {row['target_match_count']}/{row['reference_pairs']} ({row['source_target_agreement']:.2%}) | {row['correct_target_queued_count']}/{row['reference_pairs']} ({row['reference_queue_coverage']:.2%}) | cặp hostname–thương hiệu nguồn")
    lines.extend(["", "CI trong reference_policy_metrics.csv là bootstrap 1.000 lần theo nhóm tên miền, seed 20261210. Đây là biến thiên trong tập tham chiếu hiện tại, không xác nhận khả năng tổng quát hóa.",
                  "Các cặp bị lọc do danh mục và hostname có nhiều thương hiệu vẫn nằm trong mẫu số chính. raw_url_reference_results.csv giữ cả hồ sơ bị loại ở bước chuẩn hóa.",
                  "Sai khác thương hiệu nguồn không đồng nghĩa với cảnh báo phishing nhầm. routing_error_categories.csv phân tích lỗi định tuyến thương hiệu của mô hình.", "",
                  "P@k VÀ nDCG", "target_retrieval_metrics.csv đánh giá truy hồi thương hiệu trong nhóm hostname mà tất cả hồ sơ hiện có cùng chỉ một thương hiệu thuộc danh mục.",
                  "Đó là nhóm nhất quán trong snapshot, không chứng minh mọi URL hoặc URL tương lai trên hostname có cùng thương hiệu.",
                  "Mỗi thương hiệu là một truy vấn. Mức liên quan lấy từ thương hiệu do nguồn ghi nhận, không lấy từ điểm mô hình.",
                  "GitHub và Spotify không có tham chiếu phù hợp: để trống/NA, macro chỉ gồm 8 truy vấn có nguồn. Số mẫu dương, prevalence và trần P@k có ở từng dòng.",
                  "precision_tie_low/high là khoảng biến động khi đổi thứ tự các điểm bằng nhau tại ranh giới k, không phải confidence interval.",
                  "Các chỉ số này KHÔNG phải precision@k của cảnh báo CT hoặc độ chính xác phát hiện phishing.", "",
                  "CẢNH BÁO CT VÀ PHIẾU DUYỆT", json.dumps(review, ensure_ascii=False, indent=2),
                  "review_packet/reviewer_A.csv và reviewer_B.csv còn trống. Cần người duyệt thực sự; không tạo hai người bằng AI hoặc dùng điểm mô hình làm nhãn.",
                  "CT_field_metrics.json giữ null cho các chỉ số cần nhãn. Không dùng 0 hoặc 100% thay cho thiếu dữ liệu.",
                  "Chưa có time-to-alert từ phép đánh giá batch này. Sẽ cần phép đo vận hành riêng có mốc thời gian rõ ràng.", "",
                  "TỆP CẦN MỞ", "reference_policy_metrics.csv: số đếm và CI; paired_policy_differences.csv: chênh lệch ghép cặp.",
                  "reference_pair_predictions.csv: từng trường hợp; source_flow.csv: luồng dữ liệu và hồ sơ không dùng được.",
                  "target_retrieval_macro.csv và target_retrieval_metrics.csv: truy hồi thương hiệu; *_confusion.png: ma trận định tuyến thương hiệu.",
                  "experiment_config.json và artifact_manifest.json: cấu hình, phiên bản và checksum."])
    (output / "READ_ME_FIRST.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--score-session", type=Path, help="Mac dinh dung phien 09 gan nhat.")
    args = parser.parse_args()
    protocol = json.loads(PROTOCOL_PATH.read_bytes())
    base = ROOT / "outputs/results" / protocol["ct_run_id"]
    if args.score_session:
        source = args.score_session.resolve()
    else:
        source = ROOT / json.loads((base / "policy_comparison_unicode/latest.json").read_bytes())["output"]
    scores, score_config = inspect_scores(source, protocol)
    pool = build_reference_pool(ROOT, ALIASES_PATH)
    if not pool["pairs"] or not pool["strict_hosts"]:
        raise ValueError("Khong co du tham chieu phu hop voi giao thuc hien tai.")
    brands = load_brands(BRANDS_PATH)
    names = [brand["brand"] for brand in brands]
    session = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S_%fZ")
    container = base / "reference_evaluation"
    output = container / session
    output.mkdir(parents=True, exist_ok=False)
    print("Kiem thu...", flush=True)
    with (output / "tests.log").open("w", encoding="utf-8") as logfile:
        tests = subprocess.run([sys.executable, "-X", "utf8", "-m", "unittest", "discover", "-s", "tests", "-v"], cwd=ROOT,
                               stdout=logfile, stderr=subprocess.STDOUT)
    if tests.returncode:
        raise RuntimeError(f"Kiem thu that bai: {output / 'tests.log'}")
    write_json(output / "reference_pool_counts.json", pool["counts"])
    write_json(output / "reference_labels.json", {key: pool[key] for key in ("pairs", "hosts", "strict_hosts", "known_url_rows")})
    write_csv(output / "source_flow.csv", pool["source_flow"])
    write_csv(output / "strict_source_target_hosts.csv", pool["strict_hosts"], ["domain_ascii", "registered_domain", "source_brand"])
    print("Danh gia tham chieu thuong hieu...", flush=True)
    metrics, per_brand, errors, confusion, differences = make_primary_metrics(pool, scores, names, protocol, output)
    print("Danh gia truy hoi thuong hieu va cac truong hop bang diem...", flush=True)
    retrieval, macros = make_retrieval_metrics(pool, scores, brands, protocol, output)
    make_figures(metrics, errors, confusion, macros, brands, output)
    print("Chuan bi phieu duyet CT, khong tao nhan...", flush=True)
    with (output / "review_packet.log").open("w", encoding="utf-8") as logfile:
        packet = subprocess.run([sys.executable, "-X", "utf8", str(ROOT / "prepare_ct_review.py"),
                                 "--output", str(output / "review_packet"), "--top-k", str(protocol["ct_review_top_groups_per_policy"]),
                                 "--scores", str(source / "run-1/CT_scores.csv")], cwd=ROOT, stdout=logfile, stderr=subprocess.STDOUT)
    if packet.returncode:
        raise RuntimeError(f"Tao phieu that bai: {output / 'review_packet.log'}")
    review = json.loads((output / "review_packet/review_status.json").read_bytes())
    ct_status = {
        "task": "independent_lexical_look_alike_review_on_CT_groups", "independent_review_complete": False,
        "labels_filled": review["labels_filled"], "review_cases": review["cases"],
        "look_alike_precision_at_k": {p: {str(k): None for k in protocol["ct_review_k"]} for p in POLICIES},
        "look_alike_ndcg_at_k": None, "field_phishing_precision": None, "time_to_alert": None,
        "reason": "No completed independent human review; batch scoring is not an alert-latency measurement.",
        "reference_target_retrieval_metrics_are_separate": True,
    }
    write_json(output / "CT_field_metrics.json", ct_status)
    code = ["10_evaluate_references.py", "reference_labels.py", "evaluation_utils.py", "prepare_ct_review.py",
            "domain_utils.py", "scoring_utils.py", "scoring_unicode_utils.py"]
    write_json(output / "experiment_config.json", {
        "executed_at_utc": datetime.now(timezone.utc).isoformat(), "protocol": protocol,
        "protocol_sha256": sha256_file(PROTOCOL_PATH), "aliases_sha256": sha256_file(ALIASES_PATH),
        "input_score_session": source.relative_to(ROOT).as_posix(),
        "input_score_manifest_sha256": sha256_file(source / "artifact_manifest.json"),
        "reference_source_sha256": pool["fingerprints"],
        "code_sha256": {name: sha256_file(ROOT / name) for name in code},
        "scoring_environment": score_config["environment"], "unicode": score_config["unicode"],
        "references_derived_from_predictions": False, "negative_phishing_labels_created": False,
        "human_review_simulated": False, "held_out_quality_claim": False,
    })
    write_readme(output, pool, metrics, macros, differences, review)
    write_json(output / "validation.json", {"tests_passed": True,
        "source_score_manifest_verified": True, "source_target_labels_cross_checked_with_raw": True,
        "bootstrap_seed": protocol["bootstrap"]["seed"], "bootstrap_replicates": protocol["bootstrap"]["replicates"],
        "ct_human_labels_created": False, "negative_phishing_labels_created": False,
        "ct_field_metrics_available": False, "ct_review_cases": review["cases"]})
    write_json(output / "artifact_manifest.json", {p.relative_to(output).as_posix(): sha256_file(p)
               for p in sorted(output.rglob("*")) if p.is_file() and p != output / "artifact_manifest.json"})
    write_json(container / "latest.json", {"session": session, "output": output.relative_to(ROOT).as_posix()})
    print("\nHOAN THANH")
    for row in metrics:
        print(f"{row['policy']:5} target-match={row['target_match_count']}/{row['reference_pairs']} "
              f"correct-target-queued={row['correct_target_queued_count']}/{row['reference_pairs']}")
    print("CT cases awaiting real review:", review["cases"])
    print("Results:", output)


if __name__ == "__main__":
    main()
