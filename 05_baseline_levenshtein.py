import csv
import hashlib
import json
import time
from datetime import datetime, timezone
from importlib.metadata import version
from pathlib import Path

import idna
import matplotlib.pyplot as plt
import tldextract
from rapidfuzz.distance import Levenshtein


# 1. Cấu hình
ROOT = Path(__file__).resolve().parent
RUN_ID = "20261209T162133_721002Z"

# Ngưỡng minh họa, chưa phải ngưỡng đã tối ưu
THRESHOLD = 0.80
THRESHOLDS = [0.50, 0.60, 0.70, 0.80, 0.90, 0.95, 1.00]

DATA_DIR = ROOT / "data" / "processed" / RUN_ID
RESULT_DIR = ROOT / "outputs" / "results" / RUN_ID
FIGURE_DIR = ROOT / "outputs" / "figures" / RUN_ID

RESULT_DIR.mkdir(parents=True, exist_ok=True)
FIGURE_DIR.mkdir(parents=True, exist_ok=True)

CANDIDATE_PATH = DATA_DIR / "candidates.csv"
BRAND_PATH = ROOT / "data" / "brands.csv"
PSL_PATH = ROOT / "data" / "raw" / "public_suffix_list.dat"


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


# 2. Dùng cùng bản PSL với bước chuẩn hóa
normalization = json.loads(
    (DATA_DIR / "normalization_summary.json").read_bytes()
)

if sha256_file(PSL_PATH) != normalization["psl_sha256"]:
    raise ValueError("PSL da thay doi so voi buoc 04.")

extract = tldextract.TLDExtract(
    suffix_list_urls=(PSL_PATH.resolve().as_uri(),),
    fallback_to_snapshot=False,
    include_psl_private_domains=True,
    cache_dir=str(
        ROOT / ".cache" / ("psl-" + normalization["psl_sha256"][:12])
    ),
)


# 3. Đọc dữ liệu và chuẩn bị nhãn thương hiệu
candidates = read_csv(CANDIDATE_PATH)
brands = read_csv(BRAND_PATH)

if not candidates or not brands:
    raise ValueError("Bang ung vien hoac danh muc thuong hieu rong.")

for brand in brands:
    official = idna.encode(
        brand["official_domain"].strip(),
        uts46=True,
        transitional=False,
        std3_rules=True,
    ).decode("ascii").lower()

    parts = extract(official)

    if not parts.domain or not parts.suffix:
        raise ValueError(f"Ten mien thuong hieu khong hop le: {official}")

    brand["official_domain"] = official
    brand["label_ascii"] = parts.domain

# Giữ lại đúng danh mục đã sử dụng trong lần chạy này
(RESULT_DIR / "brands_snapshot.csv").write_bytes(
    BRAND_PATH.read_bytes()
)


# 4. Hàm kiểm tra ranh giới tên trong danh mục
def matches_catalog(host, official):
    return host == official or host.endswith("." + official)


# Kiểm tra một trường hợp đúng và một trường hợp dễ nhầm
assert matches_catalog("mail.google.com", "google.com")
assert not matches_catalog("google.com.other.test", "google.com")


# 5. Chấm điểm từng ứng viên
all_scores = []
started = time.perf_counter()

for candidate in candidates:
    label = candidate["label_ascii"]
    best = None

    for brand in brands:
        score = Levenshtein.normalized_similarity(
            label,
            brand["label_ascii"],
        )

        item = {
            "brand": brand["brand"],
            "official_domain": brand["official_domain"],
            "brand_label": brand["label_ascii"],
            "score": float(score),
        }

        # Khi bằng điểm, dùng tên brand để thứ tự luôn xác định
        if best is None or (
            item["score"], item["brand"]
        ) > (
            best["score"], best["brand"]
        ):
            best = item

    catalog_match = any(
        matches_catalog(
            candidate["domain_ascii"],
            brand["official_domain"],
        )
        for brand in brands
    )

    distance = Levenshtein.distance(
        label,
        best["brand_label"],
    )

    all_scores.append({
        **candidate,
        "B0_brand": best["brand"],
        "B0_official_domain": best["official_domain"],
        "B0_distance": distance,
        "B0_score": best["score"],
        "catalog_domain_match": catalog_match,
        "review_flag": (
            not catalog_match
            and best["score"] >= THRESHOLD
        ),
    })

scoring_seconds = time.perf_counter() - started


# 6. Tạo hàng đợi xem xét
ranking = sorted(
    [
        row
        for row in all_scores
        if not row["catalog_domain_match"]
    ],
    key=lambda row: (-row["B0_score"], row["domain_ascii"]),
)

alerts = [
    row
    for row in ranking
    if row["review_flag"]
]

columns = list(all_scores[0])

write_csv(
    RESULT_DIR / "baseline_all_scores.csv",
    all_scores,
    columns,
)

write_csv(
    RESULT_DIR / "baseline_ranking.csv",
    ranking,
    columns,
)

write_csv(
    RESULT_DIR / "baseline_top20.csv",
    ranking[:20],
    columns,
)

write_csv(
    RESULT_DIR / "baseline_alerts.csv",
    alerts,
    columns,
)


# 7. Đếm số tên được chọn tại các ngưỡng định trước
threshold_rows = []

for threshold in THRESHOLDS:
    selected = [
        row
        for row in ranking
        if row["B0_score"] >= threshold
    ]

    threshold_rows.append({
        "threshold": threshold,
        "candidate_hosts": len(selected),
        "brand_registered_groups": len({
            (row["B0_brand"], row["registered_domain"])
            for row in selected
        }),
    })

write_csv(
    RESULT_DIR / "baseline_threshold_counts.csv",
    threshold_rows,
    ["threshold", "candidate_hosts", "brand_registered_groups"],
)


# 8. Vẽ hình từ kết quả vừa tính
fig, axes = plt.subplots(1, 2, figsize=(12, 4.5))

axes[0].hist(
    [row["B0_score"] for row in ranking],
    bins=[index / 20 for index in range(21)],
    color="#245785",
    edgecolor="white",
)

axes[0].axvline(
    THRESHOLD,
    color="#c74432",
    linestyle="--",
    label=f"Threshold = {THRESHOLD}",
)

axes[0].set_xlabel("Levenshtein similarity")
axes[0].set_ylabel("Candidate hostnames")
axes[0].set_title("B0 score distribution")
axes[0].legend()

bars = axes[1].bar(
    [str(row["threshold"]) for row in threshold_rows],
    [row["candidate_hosts"] for row in threshold_rows],
    color="#245785",
)

axes[1].bar_label(bars, padding=3)
axes[1].set_xlabel("Threshold")
axes[1].set_ylabel("Selected candidate hostnames")
axes[1].set_title("Review workload by threshold")
axes[1].margins(y=0.15)

fig.tight_layout()
fig.savefig(
    FIGURE_DIR / "baseline_overview.png",
    dpi=200,
)
plt.close(fig)


# 9. Lưu cấu hình, số đếm, thời gian và checksum
summary = {
    "run_id": RUN_ID,
    "executed_at_utc": datetime.now(timezone.utc).isoformat(),
    "policy": "B0_ASCII_Levenshtein",
    "threshold": THRESHOLD,
    "threshold_status": "illustrative_not_optimized",
    "brand_count": len(brands),
    "candidate_hosts": len(candidates),
    "catalog_domain_matches": sum(
        row["catalog_domain_match"]
        for row in all_scores
    ),
    "eligible_for_review": len(ranking),
    "selected_at_threshold": len(alerts),
    "scoring_seconds": scoring_seconds,
    "rapidfuzz_version": version("rapidfuzz"),
    "candidates_sha256": sha256_file(CANDIDATE_PATH),
    "brands_sha256": sha256_file(BRAND_PATH),
    "psl_sha256": sha256_file(PSL_PATH),
    "script_sha256": sha256_file(Path(__file__)),
    "ranking_sha256": sha256_file(
        RESULT_DIR / "baseline_ranking.csv"
    ),
}

(RESULT_DIR / "baseline_summary.json").write_text(
    json.dumps(summary, ensure_ascii=False, indent=2),
    encoding="utf-8",
)

print("HOAN THANH")
print(json.dumps(summary, ensure_ascii=False, indent=2))
print("Results:", RESULT_DIR)
print("Figure:", FIGURE_DIR / "baseline_overview.png")
