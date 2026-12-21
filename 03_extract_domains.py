import base64
import csv
import hashlib
import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from asn1crypto import x509


# 1. Chọn đúng đợt dữ liệu đã thu
ROOT = Path(__file__).resolve().parent
RUN_ID = "20261209T162133_721002Z"

INPUT_DIR = ROOT / "data" / "raw" / "ct" / RUN_ID
OUTPUT_DIR = ROOT / "data" / "processed" / RUN_ID
OUTPUT_DIR.mkdir(parents=True, exist_ok=True)


def write_csv(path, rows, columns):
    with path.open("w", encoding="utf-8-sig", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=columns)
        writer.writeheader()
        writer.writerows(rows)


# 2. Đọc một trường có độ dài được ghi ở đầu
def read_vector(data, position, width=3):
    if position + width > len(data):
        raise ValueError("Thieu byte ghi do dai.")

    size = int.from_bytes(
        data[position:position + width],
        "big",
    )

    start = position + width
    end = start + size

    if end > len(data):
        raise ValueError("Du lieu ngan hon do dai khai bao.")

    return data[start:end], end


# 3. Giải mã một mục CT và đọc DNS trong SAN
def parse_entry(entry):
    leaf = base64.b64decode(entry["leaf_input"], validate=True)

    if len(leaf) < 12 or leaf[:2] != b"\x00\x00":
        raise ValueError("Phien ban hoac loai CT leaf chua ho tro.")

    timestamp_ms = int.from_bytes(leaf[2:10], "big")
    entry_type = int.from_bytes(leaf[10:12], "big")

    if entry_type == 0:
        certificate_bytes, position = read_vector(leaf, 12)

        certificate = x509.Certificate.load(
            certificate_bytes,
            strict=True,
        )

        tbs = certificate["tbs_certificate"]
        kind = "certificate"

    elif entry_type == 1:
        # Tiền chứng thư có thêm issuer_key_hash dài 32 byte
        tbs_bytes, position = read_vector(leaf, 44)

        tbs = x509.TbsCertificate.load(
            tbs_bytes,
            strict=True,
        )

        kind = "precertificate"

    else:
        raise ValueError("Loai muc CT chua ho tro.")

    # Kiểm tra trường extensions cuối CT leaf
    _, end = read_vector(leaf, position, width=2)

    if end != len(leaf):
        raise ValueError("Co byte du sau CT leaf.")

    dns_names = []

    for extension in tbs["extensions"]:
        if extension["extn_id"].native == "subject_alt_name":
            for name in extension["extn_value"].parsed:
                if name.name == "dns_name":
                    # Giữ nguyên chuỗi ASCII được ghi trong SAN
                    dns_names.append(
                        name.chosen.contents.decode("ascii")
                    )

    timestamp_utc = datetime.fromtimestamp(
        timestamp_ms / 1000,
        timezone.utc,
    ).isoformat()

    return kind, timestamp_utc, dns_names


# 4. Tìm các phản hồi chứa bản ghi
files = sorted(
    path
    for path in INPUT_DIR.glob("*/entries_*.json")
    if not path.name.endswith(".metadata.json")
)

if not files:
    raise FileNotFoundError("Khong tim thay du lieu. Kiem tra RUN_ID.")

observations = []
errors = []
counts = Counter()
input_hashes = {}
seen_entries = set()


for path in files:
    raw_bytes = path.read_bytes()

    metadata = json.loads(
        path.with_suffix(".metadata.json").read_bytes()
    )

    digest = hashlib.sha256(raw_bytes).hexdigest()

    if digest != metadata["sha256"]:
        raise ValueError(f"Checksum khong khop: {path.name}")

    source_file = path.relative_to(INPUT_DIR).as_posix()
    input_hashes[source_file] = digest

    operator = path.parent.name
    first_index = int(path.stem.split("_")[1])
    entries = json.loads(raw_bytes)["entries"]

    for offset, entry in enumerate(entries):
        leaf_index = first_index + offset
        entry_id = (operator, leaf_index)

        if entry_id in seen_entries:
            raise ValueError(f"Trung muc CT: {entry_id}")

        seen_entries.add(entry_id)
        counts["entries_total"] += 1

        try:
            kind, timestamp, names = parse_entry(entry)

        except Exception as error:
            errors.append({
                "source_file": source_file,
                "leaf_index": leaf_index,
                "error": f"{type(error).__name__}: {error}",
            })
            continue

        counts["decoded_entries"] += 1
        counts[kind] += 1

        if not names:
            counts["entries_without_dns_san"] += 1

        for name in names:
            observations.append({
                "dns_name": name,
                "operator": operator,
                "leaf_index": leaf_index,
                "entry_type": kind,
                "ct_timestamp_utc": timestamp,
                "source_file": source_file,
            })


# 5. Loại trùng chuỗi tên giống hệt nhau
unique_names = sorted({
    row["dns_name"]
    for row in observations
})


# 6. Lưu bảng kết quả và lỗi
write_csv(
    OUTPUT_DIR / "domain_observations.csv",
    observations,
    [
        "dns_name",
        "operator",
        "leaf_index",
        "entry_type",
        "ct_timestamp_utc",
        "source_file",
    ],
)

write_csv(
    OUTPUT_DIR / "unique_names_raw.csv",
    [{"dns_name": name} for name in unique_names],
    ["dns_name"],
)

write_csv(
    OUTPUT_DIR / "parse_errors.csv",
    errors,
    ["source_file", "leaf_index", "error"],
)

summary = {
    "run_id": RUN_ID,
    "entries_total": counts["entries_total"],
    "decoded_entries": counts["decoded_entries"],
    "certificate_entries": counts["certificate"],
    "precertificate_entries": counts["precertificate"],
    "entries_without_dns_san": counts["entries_without_dns_san"],
    "parse_errors": len(errors),
    "name_observations": len(observations),
    "unique_exact_san_names": len(unique_names),
    "input_sha256": input_hashes,
}

(OUTPUT_DIR / "extraction_summary.json").write_text(
    json.dumps(summary, ensure_ascii=False, indent=2),
    encoding="utf-8",
)

print("HOAN THANH")
for key, value in summary.items():
    if key != "input_sha256":
        print(f"{key}: {value}")

print("Output:", OUTPUT_DIR)
