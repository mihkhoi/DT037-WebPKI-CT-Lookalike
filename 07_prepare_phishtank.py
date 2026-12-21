import csv
import gzip
import hashlib
import io
import json
from collections import Counter
from pathlib import Path
from urllib.parse import urlsplit

import matplotlib.pyplot as plt

from domain_utils import normalize_domain, PSL_HASH


# 1. Chọn các snapshot cố định
ROOT = Path(__file__).resolve().parent
CT_RUN_ID = "20261209T162133_721002Z"
PT_SNAPSHOT_ID = "20261210"

CT_DIR = ROOT / "data" / "processed" / CT_RUN_ID

PT_RAW_DIR = (
    ROOT / "data" / "raw" / "phishtank" / PT_SNAPSHOT_ID
)

PT_DATA_DIR = (
    ROOT / "data" / "processed" / "phishtank" / PT_SNAPSHOT_ID
)

RESULT_DIR = (
    ROOT / "outputs" / "results" / CT_RUN_ID
    / ("phishtank_" + PT_SNAPSHOT_ID)
)

FIGURE_DIR = ROOT / "outputs" / "figures" / CT_RUN_ID

PT_DATA_DIR.mkdir(parents=True, exist_ok=True)
RESULT_DIR.mkdir(parents=True, exist_ok=True)
FIGURE_DIR.mkdir(parents=True, exist_ok=True)


def read_csv(path):
    with path.open(encoding="utf-8-sig", newline="") as file:
        return list(csv.DictReader(file))


def write_csv(path, rows, columns):
    with path.open("w", encoding="utf-8-sig", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=columns)
        writer.writeheader()
        writer.writerows(rows)


# 2. Kiểm tra nguồn và cùng phiên bản PSL
ct_summary = json.loads(
    (CT_DIR / "normalization_summary.json").read_bytes()
)

if ct_summary["psl_sha256"] != PSL_HASH:
    raise ValueError("PSL khac ban da dung cho CT.")

raw_path = PT_RAW_DIR / "online-valid.csv.gz"
raw_bytes = raw_path.read_bytes()

source_metadata = json.loads(
    (PT_RAW_DIR / "metadata.json").read_bytes()
)

raw_hash = hashlib.sha256(raw_bytes).hexdigest()

if raw_hash != source_metadata["sha256"]:
    raise ValueError("Checksum PhishTank khong khop.")

source_rows = list(csv.DictReader(
    io.StringIO(gzip.decompress(raw_bytes).decode("utf-8-sig"))
))


# 3. Chỉ dùng tên SAN chính xác để đối chiếu
ct_candidates = read_csv(CT_DIR / "candidates.csv")

ct_exact_hosts = {
    row["domain_ascii"]
    for row in ct_candidates
    if row["has_exact_observation"].lower() == "true"
}


# 4. Chuẩn hóa từng hostname trong PhishTank
records = []
excluded = []

feature_fields = list(normalize_domain("example.com"))

for row in source_rows:
    hostname = ""

    try:
        if (
            row["verified"].lower() != "yes"
            or row["online"].lower() != "yes"
        ):
            raise ValueError("not_verified_online_in_source")

        parsed = urlsplit(row["url"])

        if (
            parsed.scheme.lower() not in {"http", "https"}
            or not parsed.hostname
        ):
            raise ValueError("invalid_http_url")

        hostname = parsed.hostname

        if hostname.startswith("*."):
            raise ValueError("wildcard_not_http_hostname")

        normalized = normalize_domain(hostname)

        records.append({
            "phish_id": row["phish_id"],
            "hostname_raw": hostname,
            "reported_target": row.get("target", ""),
            "submission_time": row.get("submission_time", ""),
            "verification_time": row.get("verification_time", ""),
            **normalized,
            "ct_exact_san_match": (
                normalized["domain_ascii"] in ct_exact_hosts
            ),
        })

    except ValueError as error:
        excluded.append({
            "phish_id": row.get("phish_id", ""),
            "hostname_raw": hostname,
            "exclusion_reason": str(error),
        })


# 5. Tạo bảng hostname duy nhất
by_host = {
    row["domain_ascii"]: row
    for row in records
}

url_counts = Counter(
    row["domain_ascii"]
    for row in records
)

host_rows = []

for host in sorted(by_host):
    representative = by_host[host]

    host_rows.append({
        **{
            key: representative[key]
            for key in feature_fields
        },
        "url_reports": url_counts[host],
        "ct_exact_san_match": host in ct_exact_hosts,
    })

pt_hosts = set(by_host)
matched_hosts = pt_hosts & ct_exact_hosts


# 6. Lưu hồ sơ và dữ liệu bị loại
record_fields = [
    "phish_id",
    "hostname_raw",
    "reported_target",
    "submission_time",
    "verification_time",
] + feature_fields + ["ct_exact_san_match"]

write_csv(
    PT_DATA_DIR / "phishtank_normalized_urls.csv",
    records,
    record_fields,
)

write_csv(
    PT_DATA_DIR / "phishtank_hosts.csv",
    host_rows,
    feature_fields + ["url_reports", "ct_exact_san_match"],
)

write_csv(
    PT_DATA_DIR / "phishtank_excluded.csv",
    excluded,
    ["phish_id", "hostname_raw", "exclusion_reason"],
)


# 7. Đối chiếu CT, giữ không khớp là chưa biết
ct_reference_rows = []

for row in ct_candidates:
    host = row["domain_ascii"]
    exact_match = host in matched_hosts

    ct_reference_rows.append({
        **row,
        "phishtank_exact_reference_match": exact_match,
        "url_reports_on_same_exact_ct_name": (
            url_counts[host] if exact_match else 0
        ),
        "external_reference_status": (
            "reported_URL_on_same_host"
            if exact_match
            else "unknown"
        ),
    })

write_csv(
    RESULT_DIR / "ct_reference_status.csv",
    ct_reference_rows,
    list(ct_candidates[0]) + [
        "phishtank_exact_reference_match",
        "url_reports_on_same_exact_ct_name",
        "external_reference_status",
    ],
)

write_csv(
    RESULT_DIR / "matched_url_records.csv",
    [
        row
        for row in records
        if row["ct_exact_san_match"]
    ],
    record_fields,
)


# 8. Xuất số liệu và hình đối chiếu
overlap_rows = [
    {
        "group": "CT exact SAN hosts",
        "unique_hostnames": len(ct_exact_hosts),
    },
    {
        "group": "PhishTank hosts",
        "unique_hostnames": len(pt_hosts),
    },
    {
        "group": "Exact overlap",
        "unique_hostnames": len(matched_hosts),
    },
]

write_csv(
    RESULT_DIR / "source_overlap_counts.csv",
    overlap_rows,
    ["group", "unique_hostnames"],
)

fig, ax = plt.subplots(figsize=(8, 5))

bars = ax.bar(
    [row["group"] for row in overlap_rows],
    [row["unique_hostnames"] for row in overlap_rows],
    color=["#245785", "#d58432", "#4d8d66"],
)

ax.bar_label(bars, padding=3)
ax.set_ylabel("Unique hostnames")
ax.set_title("Exact hostname overlap — frozen snapshots")
ax.margins(y=0.15)

fig.tight_layout()
fig.savefig(
    FIGURE_DIR / "ct_phishtank_overlap.png",
    dpi=200,
)
plt.close(fig)


# 9. Lưu tổng kết và checksum đầu vào
summary = {
    "ct_run_id": CT_RUN_ID,
    "phishtank_snapshot_id": PT_SNAPSHOT_ID,
    "source_url_records": len(source_rows),
    "normalized_url_records": len(records),
    "excluded_url_records": len(excluded),
    "unique_phishtank_hosts": len(pt_hosts),
    "registered_groups": len({
        row["registered_domain"]
        for row in host_rows
    }),
    "unique_idn_hosts": sum(
        row["is_idn"]
        for row in host_rows
    ),
    "ct_candidate_hosts": len(ct_candidates),
    "ct_exact_san_hosts": len(ct_exact_hosts),
    "matched_exact_hosts": len(matched_hosts),
    "matched_url_records": sum(
        row["ct_exact_san_match"]
        for row in records
    ),
    "phishtank_raw_sha256": raw_hash,
    "psl_sha256": PSL_HASH,
    "ct_candidates_sha256": hashlib.sha256(
        (CT_DIR / "candidates.csv").read_bytes()
    ).hexdigest(),
    "normalizer_sha256": hashlib.sha256(
        (ROOT / "domain_utils.py").read_bytes()
    ).hexdigest(),
    "label_scope": "URL reference, not a hostname-wide verdict",
}

(RESULT_DIR / "preparation_summary.json").write_text(
    json.dumps(summary, ensure_ascii=False, indent=2),
    encoding="utf-8",
)

print("HOAN THANH")
print(json.dumps(summary, ensure_ascii=False, indent=2))
print("PhishTank data:", PT_DATA_DIR)
print("Comparison results:", RESULT_DIR)
