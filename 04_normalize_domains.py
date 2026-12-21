import csv
import hashlib
import ipaddress
import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from urllib.request import urlopen

import idna
import matplotlib.pyplot as plt
import tldextract


# 1. Đường dẫn
ROOT = Path(__file__).resolve().parent
RUN_ID = "20261209T162133_721002Z"

DATA_DIR = ROOT / "data" / "processed" / RUN_ID
FIGURE_DIR = ROOT / "outputs" / "figures" / RUN_ID
FIGURE_DIR.mkdir(parents=True, exist_ok=True)

PSL_URL = "https://publicsuffix.org/list/public_suffix_list.dat"
PSL_PATH = ROOT / "data" / "raw" / "public_suffix_list.dat"
PSL_METADATA = PSL_PATH.with_suffix(".metadata.json")


def write_csv(path, rows, columns):
    with path.open("w", encoding="utf-8-sig", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=columns)
        writer.writeheader()
        writer.writerows(rows)


# 2. Tải PSL một lần, giữ lại để tái lập
if not PSL_PATH.exists():
    with urlopen(PSL_URL, timeout=30) as response:
        psl_bytes = response.read()

    PSL_PATH.write_bytes(psl_bytes)

    metadata = {
        "source_url": PSL_URL,
        "retrieved_at_utc": datetime.now(timezone.utc).isoformat(),
        "sha256": hashlib.sha256(psl_bytes).hexdigest(),
    }

    PSL_METADATA.write_text(
        json.dumps(metadata, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )

psl_bytes = PSL_PATH.read_bytes()
psl_hash = hashlib.sha256(psl_bytes).hexdigest()
psl_metadata = json.loads(PSL_METADATA.read_bytes())

if psl_hash != psl_metadata["sha256"]:
    raise ValueError("Checksum PSL khong khop.")

extract = tldextract.TLDExtract(
    suffix_list_urls=(PSL_PATH.resolve().as_uri(),),
    fallback_to_snapshot=False,
    include_psl_private_domains=True,
    cache_dir=str(ROOT / ".cache" / ("psl-" + psl_hash[:12])),
)


# 3. Chuẩn hóa và tách một tên miền
def normalize_domain(value):
    if not value or any(character.isspace() for character in value):
        raise ValueError("empty_or_whitespace")

    is_wildcard = value.startswith("*.")
    host = value[2:] if is_wildcard else value

    host = idna.uts46_remap(
        host,
        std3_rules=True,
        transitional=False,
    )

    # Chấp nhận một dấu chấm gốc ở cuối tên
    if host.endswith("."):
        host = host[:-1]

    if host.endswith("."):
        raise ValueError("multiple_root_dots")

    ascii_name = idna.encode(
        host,
        strict=True,
    ).decode("ascii").lower()

    if len(ascii_name) > 253:
        raise ValueError("name_too_long")

    try:
        ipaddress.ip_address(ascii_name)
    except ValueError:
        pass
    else:
        raise ValueError("ip_address_not_domain")

    parts = extract(ascii_name)

    if not parts.domain or not parts.suffix:
        raise ValueError("no_registrable_domain_in_frozen_psl")

    return {
        "domain_ascii": ascii_name,
        "domain_unicode": idna.decode(ascii_name),
        "registered_domain": parts.domain + "." + parts.suffix,
        "label_ascii": parts.domain,
        "label_unicode": idna.decode(parts.domain),
        "subdomain": parts.subdomain,
        "suffix": parts.suffix,
        "is_wildcard": is_wildcard,
        "is_idn": any(
            label.startswith("xn--")
            for label in ascii_name.split(".")
        ),
    }


# 4. Đọc toàn bộ quan sát, giữ cả dữ liệu bị loại
input_path = DATA_DIR / "domain_observations.csv"

with input_path.open(encoding="utf-8-sig", newline="") as file:
    rows = list(csv.DictReader(file))

normalized = []
excluded = []

for row in rows:
    try:
        result = normalize_domain(row["dns_name"])
        normalized.append({**row, **result})

    except ValueError as error:
        excluded.append({
            **row,
            "exclusion_reason": str(error),
        })


# 5. Gộp thành các tên ứng viên để chấm điểm
candidate_fields = [
    "domain_ascii",
    "domain_unicode",
    "registered_domain",
    "label_ascii",
    "label_unicode",
    "subdomain",
    "suffix",
    "is_idn",
]

groups = {}

for row in normalized:
    host = row["domain_ascii"]

    if host not in groups:
        groups[host] = {
            key: row[key]
            for key in candidate_fields
        }
        groups[host].update({
            "observations": 0,
            "has_wildcard_observation": False,
            "has_exact_observation": False,
        })

    groups[host]["observations"] += 1

    if row["is_wildcard"]:
        groups[host]["has_wildcard_observation"] = True
    else:
        groups[host]["has_exact_observation"] = True

candidates = [
    groups[host]
    for host in sorted(groups)
]


# 6. Xuất các bảng dữ liệu
source_fields = [
    "dns_name",
    "operator",
    "leaf_index",
    "entry_type",
    "ct_timestamp_utc",
    "source_file",
]

write_csv(
    DATA_DIR / "normalized_observations.csv",
    normalized,
    source_fields + candidate_fields + ["is_wildcard"],
)

write_csv(
    DATA_DIR / "excluded_observations.csv",
    excluded,
    source_fields + ["exclusion_reason"],
)

write_csv(
    DATA_DIR / "candidates.csv",
    candidates,
    candidate_fields + [
        "observations",
        "has_wildcard_observation",
        "has_exact_observation",
    ],
)


# 7. Thống kê ứng viên theo hậu tố PSL
suffix_counts = Counter(
    row["suffix"]
    for row in candidates
)

suffix_rows = [
    {"suffix": suffix, "candidate_hosts": count}
    for suffix, count in suffix_counts.most_common()
]

write_csv(
    DATA_DIR / "candidate_suffix_counts.csv",
    suffix_rows,
    ["suffix", "candidate_hosts"],
)

if suffix_rows:
    top = suffix_rows[:10]

    fig, ax = plt.subplots(figsize=(10, 6))
    bars = ax.barh(
        [row["suffix"] for row in top],
        [row["candidate_hosts"] for row in top],
        color="#245785",
    )

    ax.bar_label(bars, padding=3)
    ax.invert_yaxis()
    ax.set_xlabel("Number of candidate hostnames")
    ax.set_title("Candidate hostnames by PSL suffix — top 10")
    ax.margins(x=0.15)

    fig.tight_layout()
    fig.savefig(
        FIGURE_DIR / "candidate_suffix_counts.png",
        dpi=200,
    )
    plt.close(fig)


# 8. Ghi số đếm và nguồn đầu vào
summary = {
    "run_id": RUN_ID,
    "input_observations": len(rows),
    "valid_observations": len(normalized),
    "excluded_observations": len(excluded),
    "unique_candidate_hosts": len(candidates),
    "unique_dns_identities": len({
        (row["domain_ascii"], row["is_wildcard"])
        for row in normalized
    }),
    "unique_registered_domains": len({
        row["registered_domain"]
        for row in candidates
    }),
    "wildcard_observations": sum(
        row["is_wildcard"]
        for row in normalized
    ),
    "unique_idn_candidates": sum(
        row["is_idn"]
        for row in candidates
    ),
    "psl_sha256": psl_hash,
    "include_psl_private_domains": True,
    "input_sha256": hashlib.sha256(
        input_path.read_bytes()
    ).hexdigest(),
}

(DATA_DIR / "normalization_summary.json").write_text(
    json.dumps(summary, ensure_ascii=False, indent=2),
    encoding="utf-8",
)

print("HOAN THANH")
print(json.dumps(summary, ensure_ascii=False, indent=2))
print("Data:", DATA_DIR)
print("Figures:", FIGURE_DIR)
