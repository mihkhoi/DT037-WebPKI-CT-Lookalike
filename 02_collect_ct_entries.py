import csv
import hashlib
import json
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.request import urlopen


# 1. Cấu hình đợt thu dữ liệu
ROOT = Path(__file__).resolve().parent
COUNT_PER_LOG = 1024
BATCH_SIZE = 64

run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S_%fZ")
RUN_DIR = ROOT / "data" / "raw" / "ct" / run_id
RUN_DIR.mkdir(parents=True, exist_ok=True)

CHOSEN_LOGS = {
    "Google": "Google Argon2026h2",
    "Cloudflare": "Cloudflare Nimbus2026",
    "DigiCert": "DigiCert Wyvern2026h2",
}


# 2. Hàm tải JSON và lưu bằng chứng nguồn
def download_json(url, path):
    with urlopen(url, timeout=30) as response:
        raw_bytes = response.read()

    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(raw_bytes)

    metadata = {
        "source_url": url,
        "retrieved_at_utc": datetime.now(timezone.utc).isoformat(),
        "sha256": hashlib.sha256(raw_bytes).hexdigest(),
    }

    metadata_path = path.with_suffix(".metadata.json")
    metadata_path.write_text(
        json.dumps(metadata, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )

    return json.loads(raw_bytes)


# 3. Đọc danh mục đã tải và chọn đúng ba log
catalog_bytes = (ROOT / "data" / "raw" / "log_list.json").read_bytes()
catalog = json.loads(catalog_bytes)

# Giữ một bản danh mục riêng cho đợt thu này
(RUN_DIR / "log_list.json").write_bytes(catalog_bytes)

selected = []

for operator in catalog["operators"]:
    wanted = CHOSEN_LOGS.get(operator["name"])

    for log in operator.get("logs", []):
        if log["description"] == wanted:
            selected.append({
                "operator": operator["name"],
                **log,
            })

if len(selected) != 3:
    raise ValueError("Khong tim du ba log trong danh muc da tai.")

(RUN_DIR / "selected_logs.json").write_text(
    json.dumps(selected, ensure_ascii=False, indent=2),
    encoding="utf-8",
)


# 4. Thu bản ghi từ từng log
summary = []

for log in selected:
    operator = log["operator"]
    base_url = log["url"].rstrip("/") + "/"
    log_dir = RUN_DIR / operator

    print("\nDang thu:", log["description"], flush=True)

    head = download_json(
        base_url + "ct/v1/get-sth",
        log_dir / "sth.json",
    )

    tree_size = int(head["tree_size"])
    start_index = max(0, tree_size - COUNT_PER_LOG)
    cursor = start_index
    received = 0

    while cursor < tree_size:
        end_index = min(cursor + BATCH_SIZE - 1, tree_size - 1)

        url = (
            base_url
            + f"ct/v1/get-entries?start={cursor}&end={end_index}"
        )

        batch = download_json(
            url,
            log_dir / f"entries_{cursor}_{end_index}.json",
        )

        entries = batch["entries"]

        if not 0 < len(entries) <= end_index - cursor + 1:
            raise ValueError("So ban ghi tra ve khong hop le.")

        cursor += len(entries)
        received += len(entries)

        print("  Da nhan:", received, flush=True)
        time.sleep(0.25)

    summary.append({
        "operator": operator,
        "log": log["description"],
        "state": next(iter(log.get("state", {})), "unknown"),
        "tree_size": tree_size,
        "start_index": start_index,
        "end_index": tree_size - 1,
        "entries_received": received,
    })


# 5. Xuất bảng tổng hợp
summary_path = RUN_DIR / "collection_summary.csv"

with summary_path.open("w", encoding="utf-8-sig", newline="") as file:
    writer = csv.DictWriter(file, fieldnames=list(summary[0]))
    writer.writeheader()
    writer.writerows(summary)

print("\nHOAN THANH")
print("Thu muc du lieu:", RUN_DIR)
print("Tong so muc CT:", sum(row["entries_received"] for row in summary))
print("Bang tong hop:", summary_path)
