import csv
import hashlib
import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from urllib.request import urlopen

import matplotlib.pyplot as plt


# 1. Khai báo nguồn và tạo thư mục đầu ra
ROOT = Path(__file__).resolve().parent
SOURCE_URL = "https://www.gstatic.com/ct/log_list/v3/log_list.json"

RAW_DIR = ROOT / "data" / "raw"
PROCESSED_DIR = ROOT / "data" / "processed"
FIGURE_DIR = ROOT / "outputs" / "figures"

for folder in [RAW_DIR, PROCESSED_DIR, FIGURE_DIR]:
    folder.mkdir(parents=True, exist_ok=True)


# 2. Tải và lưu nguyên dữ liệu từ nguồn công khai
with urlopen(SOURCE_URL, timeout=30) as response:
    raw_bytes = response.read()

data = json.loads(raw_bytes)
raw_path = RAW_DIR / "log_list.json"
raw_path.write_bytes(raw_bytes)


# 3. Ghi thông tin để truy lại nguồn dữ liệu
metadata = {
    "source_url": SOURCE_URL,
    "retrieved_at_utc": datetime.now(timezone.utc).isoformat(),
    "version": data["version"],
    "log_list_timestamp": data.get("log_list_timestamp"),
    "sha256": hashlib.sha256(raw_bytes).hexdigest(),
    "usage_policy_url": (
        "https://googlechrome.github.io/"
        "CertificateTransparency/log_lists.html"
    ),
}

metadata_path = RAW_DIR / "log_list_metadata.json"
metadata_path.write_text(
    json.dumps(metadata, ensure_ascii=False, indent=2),
    encoding="utf-8",
)


# 4. Chuyển danh mục JSON thành các dòng dữ liệu
rows = []

for operator in data["operators"]:
    for group in ["logs", "tiled_logs"]:
        for log in operator.get(group, []):
            rows.append({
                "operator": operator["name"],
                "description": log.get("description", ""),
                "type": group,
                "state": next(iter(log.get("state", {})), "unknown"),
                "url": log.get("url") or log.get("monitoring_url", ""),
            })

if not rows:
    raise ValueError("Khong tim thay log. Can kiem tra cau truc JSON.")


# 5. Xuất bảng CSV
csv_path = PROCESSED_DIR / "ct_logs.csv"

with csv_path.open("w", encoding="utf-8-sig", newline="") as file:
    writer = csv.DictWriter(file, fieldnames=list(rows[0]))
    writer.writeheader()
    writer.writerows(rows)


# 6. Vẽ biểu đồ từ số đếm thực tế
counts = Counter(row["operator"] for row in rows)
top_operators = counts.most_common(10)

names = [name for name, count in top_operators]
values = [count for name, count in top_operators]

fig, ax = plt.subplots(figsize=(10, 6))
bars = ax.barh(names, values, color="#245785")
ax.bar_label(bars, padding=3)
ax.invert_yaxis()
ax.set_xlabel("Number of logs listed")
ax.set_title("CT logs by operator — top 10")
ax.margins(x=0.15)

fig.tight_layout()
fig.savefig(FIGURE_DIR / "logs_by_operator.png", dpi=200)
plt.close(fig)


# 7. In kết quả để kiểm tra
print("Version:", metadata["version"])
print("Operators in source:", len(data["operators"]))
print("Logs exported:", len(rows))
print("CSV:", csv_path)
print("Figure:", FIGURE_DIR / "logs_by_operator.png")
