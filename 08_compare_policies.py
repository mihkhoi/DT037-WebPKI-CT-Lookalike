import csv
import hashlib
import json
import time
from datetime import datetime, timezone
from importlib.metadata import version
from pathlib import Path

import matplotlib.pyplot as plt

from domain_utils import normalize_domain, PSL_HASH
from scoring_utils import POLICIES, load_brands, score_candidate


# 1. Cấu hình cố định
ROOT = Path(__file__).resolve().parent
CT_RUN_ID = "20261209T162133_721002Z"
PT_SNAPSHOT_ID = "20261210"

THRESHOLD = 0.80
THRESHOLDS = [0.50, 0.60, 0.70, 0.80, 0.90, 0.95, 1.00]

BASE_RESULT_DIR = ROOT / "outputs" / "results" / CT_RUN_ID
RESULT_DIR = BASE_RESULT_DIR / "policy_comparison"

FIGURE_DIR = ROOT / "outputs" / "figures" / CT_RUN_ID

RESULT_DIR.mkdir(parents=True, exist_ok=True)
FIGURE_DIR.mkdir(parents=True, exist_ok=True)

BRAND_PATH = ROOT / "data" / "brands.csv"

DATASETS = {
    "CT": (
        ROOT / "data" / "processed"
        / CT_RUN_ID / "candidates.csv"
    ),
    "PhishTank": (
        ROOT / "data" / "processed"
        / "phishtank" / PT_SNAPSHOT_ID
        / "phishtank_hosts.csv"
    ),
}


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


# 2. Kiểm tra cùng danh mục và PSL
baseline_summary = json.loads(
    (BASE_RESULT_DIR / "baseline_summary.json").read_bytes()
)

if sha256_file(BRAND_PATH) != baseline_summary["brands_sha256"]:
    raise ValueError(
        "Danh muc brand khac baseline. Can doi chieu lai buoc 05."
    )

if PSL_HASH != baseline_summary["psl_sha256"]:
    raise ValueError("PSL khac baseline.")

pt_preparation = json.loads(
    (
        BASE_RESULT_DIR
        / ("phishtank_" + PT_SNAPSHOT_ID)
        / "preparation_summary.json"
    ).read_bytes()
)

if PSL_HASH != pt_preparation["psl_sha256"]:
    raise ValueError("PSL khac buoc chuan bi PhishTank.")

brands = load_brands(BRAND_PATH)


# 3. Kiểm thử quy tắc bằng các chuỗi minh họa cục bộ
example = normalize_domain(
    "google.com.account.example.com"
)

result = score_candidate(example, brands, "B1_S")

assert result["subdomain_signal"] == 1.0
assert not result["catalog_domain_match"]

example = normalize_domain(
    "mygoogle.account.example.com"
)

result = score_candidate(example, brands, "B1_S")

assert result["subdomain_signal"] == 0.0

example = normalize_domain("login.google.com")

assert score_candidate(
    example, brands, "B1_S"
)["catalog_domain_match"]

assert normalize_domain(
    "google.github.io"
)["registered_domain"] == "google.github.io"

print("Kiem thu quy tac: DAT")


# 4. Đọc baseline đã lưu để kiểm tra hồi quy B0
old_baseline = {
    row["domain_ascii"]: row
    for row in read_csv(
        BASE_RESULT_DIR / "baseline_all_scores.csv"
    )
}

summary_rows = []
threshold_rows = []


# 5. Chạy từng phương án trên từng tập
for dataset, input_path in DATASETS.items():
    candidates = read_csv(input_path)

    if not candidates:
        raise ValueError(f"Tap du lieu rong: {dataset}")

    dataset_scores = []
    dataset_top20 = []

    for policy in POLICIES:
        started = time.perf_counter()
        scores = []

        for candidate in candidates:
            result = score_candidate(
                candidate,
                brands,
                policy,
            )

            passed_threshold = (
                result["priority_score"] >= THRESHOLD
            )

            review_flag = (
                passed_threshold
                and not result["catalog_domain_match"]
            )

            scores.append({
                "dataset": dataset,
                "domain_ascii": candidate["domain_ascii"],
                "registered_domain": candidate["registered_domain"],
                "label_ascii": candidate["label_ascii"],
                "subdomain": candidate["subdomain"],
                **result,
                "passed_threshold": passed_threshold,
                "review_flag": review_flag,
            })

        scoring_seconds = time.perf_counter() - started

        # B0 mới phải tái tạo điểm và brand của bước 05
        if dataset == "CT" and policy == "B0":
            if set(old_baseline) != {
                row["domain_ascii"] for row in scores
            }:
                raise ValueError("Tap ung vien CT khac baseline.")

            for row in scores:
                old = old_baseline[row["domain_ascii"]]

                if (
                    abs(
                        row["priority_score"]
                        - float(old["B0_score"])
                    ) > 1e-12
                    or row["brand"] != old["B0_brand"]
                ):
                    raise ValueError(
                        "B0 khong khop baseline: "
                        + row["domain_ascii"]
                    )

            print("Doi chieu B0 voi buoc 05: KHOP")

        eligible = sorted(
            [
                row
                for row in scores
                if not row["catalog_domain_match"]
            ],
            key=lambda row: (
                -row["priority_score"],
                row["domain_ascii"],
            ),
        )

        selected = [
            row
            for row in eligible
            if row["review_flag"]
        ]

        summary_rows.append({
            "dataset": dataset,
            "policy": policy,
            "candidate_hosts": len(candidates),
            "catalog_domain_matches": sum(
                row["catalog_domain_match"]
                for row in scores
            ),
            "eligible_hosts": len(eligible),
            "score_ge_threshold_all_hosts": sum(
                row["passed_threshold"]
                for row in scores
            ),
            "selected_review_hosts": len(selected),
            "brand_registered_groups": len({
                (row["brand"], row["registered_domain"])
                for row in selected
            }),
            "threshold": THRESHOLD,
            "scoring_seconds": scoring_seconds,
        })

        for threshold in THRESHOLDS:
            chosen = [
                row
                for row in eligible
                if row["priority_score"] >= threshold
            ]

            threshold_rows.append({
                "dataset": dataset,
                "policy": policy,
                "threshold": threshold,
                "selected_review_hosts": len(chosen),
                "brand_registered_groups": len({
                    (row["brand"], row["registered_domain"])
                    for row in chosen
                }),
            })

        dataset_scores.extend(scores)
        dataset_top20.extend(eligible[:20])

        print(
            dataset,
            policy,
            "selected:",
            len(selected),
        )

    write_csv(
        RESULT_DIR / f"{dataset}_scores.csv",
        dataset_scores,
        list(dataset_scores[0]),
    )

    write_csv(
        RESULT_DIR / f"{dataset}_top20_per_policy.csv",
        dataset_top20,
        list(dataset_scores[0]),
    )


# 6. Xuất bảng tổng hợp
write_csv(
    RESULT_DIR / "policy_summary.csv",
    summary_rows,
    list(summary_rows[0]),
)

write_csv(
    RESULT_DIR / "policy_threshold_counts.csv",
    threshold_rows,
    list(threshold_rows[0]),
)


# 7. Vẽ khối lượng tên được chọn ở ngưỡng minh họa
fig, axes = plt.subplots(1, 2, figsize=(11, 4.5))

for ax, dataset in zip(axes, DATASETS):
    rows = [
        row
        for row in summary_rows
        if row["dataset"] == dataset
    ]

    bars = ax.bar(
        [row["policy"] for row in rows],
        [row["selected_review_hosts"] for row in rows],
        color=["#87939d", "#245785", "#4d8d66"],
    )

    ax.bar_label(bars, padding=3)
    ax.set_title(f"{dataset} — threshold {THRESHOLD}")
    ax.set_ylabel("Selected review hostnames")
    ax.margins(y=0.18)

fig.tight_layout()
fig.savefig(
    FIGURE_DIR / "policy_comparison.png",
    dpi=200,
)
plt.close(fig)


# 8. Lưu cấu hình và nguồn kết quả
config = {
    "executed_at_utc": datetime.now(timezone.utc).isoformat(),
    "ct_run_id": CT_RUN_ID,
    "phishtank_snapshot_id": PT_SNAPSHOT_ID,
    "threshold": THRESHOLD,
    "threshold_status": "illustrative_not_optimized",
    "policies": {
        "B0": "ASCII registration label Levenshtein",
        "B1": "max(Levenshtein, Jaro-Winkler)",
        "B1_S": "max(B1, exact whole subdomain-label signal)",
    },
    "jaro_winkler_prefix_weight": 0.1,
    "exact_subdomain_signal": 1.0,
    "tie_break": "maximum score, then brand name",
    "rapidfuzz_version": version("rapidfuzz"),
    "psl_sha256": PSL_HASH,
    "brands_sha256": sha256_file(BRAND_PATH),
    "input_sha256": {
        name: sha256_file(path)
        for name, path in DATASETS.items()
    },
    "code_sha256": {
        name: sha256_file(ROOT / name)
        for name in [
            "domain_utils.py",
            "scoring_utils.py",
            "08_compare_policies.py",
        ]
    },
    "interpretation": (
        "Workload and score comparison; "
        "not field precision or phishing accuracy."
    ),
}

(RESULT_DIR / "experiment_config.json").write_text(
    json.dumps(config, ensure_ascii=False, indent=2),
    encoding="utf-8",
)

print("\nHOAN THANH")
print("Results:", RESULT_DIR)
print("Figure:", FIGURE_DIR / "policy_comparison.png")
