import csv
import gzip
import hashlib
import io
import json
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit
from urllib.request import Request, urlopen


# 1. Mỗi ngày UTC giữ một snapshot riêng
ROOT = Path(__file__).resolve().parent
SNAPSHOT_ID = datetime.now(timezone.utc).strftime("%Y%m%d")

RAW_DIR = ROOT / "data" / "raw" / "phishtank" / SNAPSHOT_ID
PROCESSED_DIR = (
    ROOT / "data" / "processed" / "phishtank" / SNAPSHOT_ID
)

RAW_DIR.mkdir(parents=True, exist_ok=True)
PROCESSED_DIR.mkdir(parents=True, exist_ok=True)

SOURCE_URL = "https://data.phishtank.com/data/online-valid.csv.gz"
RAW_PATH = RAW_DIR / "online-valid.csv.gz"
METADATA_PATH = RAW_DIR / "metadata.json"


def write_csv(path, rows, columns):
    with path.open("w", encoding="utf-8-sig", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=columns)
        writer.writeheader()
        writer.writerows(rows)


# 2. Chỉ tải nếu chưa có snapshot của ngày này
if not RAW_PATH.exists():
    request = Request(
        SOURCE_URL,
        headers={
            "User-Agent": (
                "DT037-coursework/0.1 "
                "(academic passive analysis)"
            ),
        },
    )

    with urlopen(request, timeout=60) as response:
        raw_bytes = response.read()

        metadata = {
            "source": "PhishTank",
            "source_url": SOURCE_URL,
            "documentation_url": (
                "https://www.phishtank.org/developer_info.php"
            ),
            "retrieved_at_utc": (
                datetime.now(timezone.utc).isoformat()
            ),
            "etag": response.headers.get("ETag"),
            "last_modified": response.headers.get("Last-Modified"),
            "sha256": hashlib.sha256(raw_bytes).hexdigest(),
            "label_scope": "URL reported and verified by PhishTank",
        }

    RAW_PATH.write_bytes(raw_bytes)

    METADATA_PATH.write_text(
        json.dumps(metadata, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )


# 3. Đọc lại bản đã lưu và kiểm tra checksum
raw_bytes = RAW_PATH.read_bytes()
metadata = json.loads(METADATA_PATH.read_bytes())

if hashlib.sha256(raw_bytes).hexdigest() != metadata["sha256"]:
    raise ValueError("Checksum du lieu PhishTank khong khop.")

csv_text = gzip.decompress(raw_bytes).decode("utf-8-sig")
reader = csv.DictReader(io.StringIO(csv_text))

required_fields = {"phish_id", "url", "verified", "online"}

if not required_fields.issubset(reader.fieldnames or []):
    raise ValueError("Cau truc CSV khac du kien.")

feed_rows = list(reader)


# 4. Trích hostname, giữ nhãn và thời điểm từ nguồn
records = []
excluded = []

for row in feed_rows:
    try:
        if (
            row.get("verified", "").strip().lower() != "yes"
            or row.get("online", "").strip().lower() != "yes"
        ):
            raise ValueError("not_verified_online_in_source")

        parsed = urlsplit(row["url"])

        if parsed.scheme.lower() not in {"http", "https"}:
            raise ValueError("unsupported_url_scheme")

        if not parsed.hostname:
            raise ValueError("missing_hostname")

        records.append({
            "phish_id": row["phish_id"],
            "hostname_raw": parsed.hostname.lower(),
            "reported_target": row.get("target", ""),
            "submission_time": row.get("submission_time", ""),
            "verification_time": row.get("verification_time", ""),
            "verified": row["verified"],
            "online": row["online"],
            "label_source": "PhishTank",
            "label_scope": "reported_URL",
        })

    except ValueError as error:
        excluded.append({
            "phish_id": row.get("phish_id", ""),
            "reason": str(error),
        })


# 5. Xuất bảng, chưa gán nhãn cho toàn bộ hostname
write_csv(
    PROCESSED_DIR / "reported_url_hosts_raw.csv",
    records,
    [
        "phish_id",
        "hostname_raw",
        "reported_target",
        "submission_time",
        "verification_time",
        "verified",
        "online",
        "label_source",
        "label_scope",
    ],
)

unique_hosts = sorted({
    row["hostname_raw"]
    for row in records
})

write_csv(
    PROCESSED_DIR / "unique_host_strings_raw.csv",
    [{"hostname_raw": host} for host in unique_hosts],
    ["hostname_raw"],
)

write_csv(
    PROCESSED_DIR / "excluded_records.csv",
    excluded,
    ["phish_id", "reason"],
)


# 6. Lưu tổng kết
summary = {
    "snapshot_id": SNAPSHOT_ID,
    "source": "PhishTank",
    "source_retrieved_at_utc": metadata["retrieved_at_utc"],
    "raw_feed_records": len(feed_rows),
    "exported_url_records": len(records),
    "unique_host_strings_before_validation": len(unique_hosts),
    "excluded_records": len(excluded),
    "raw_sha256": metadata["sha256"],
    "normalization_status": "not_yet_IDNA_PSL_validated",
    "label_scope": "reported_URL_not_all_URLs_on_hostname",
}

(PROCESSED_DIR / "summary.json").write_text(
    json.dumps(summary, ensure_ascii=False, indent=2),
    encoding="utf-8",
)

print("HOAN THANH")
print(json.dumps(summary, ensure_ascii=False, indent=2))
print("Raw data:", RAW_DIR)
print("Processed data:", PROCESSED_DIR)
