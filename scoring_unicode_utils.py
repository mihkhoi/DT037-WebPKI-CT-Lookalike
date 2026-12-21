import hashlib
import json
import unicodedata
from datetime import datetime, timezone
from functools import lru_cache
from importlib.metadata import version
from pathlib import Path
from urllib.request import urlopen

import idna
from rapidfuzz.distance import Levenshtein, JaroWinkler

from scoring_utils import (
    load_brands as base_load_brands,
    matches_catalog,
    score_candidate as base_score_candidate,
)


ROOT = Path(__file__).resolve().parent
RAW_DIR = ROOT / "data" / "raw" / "unicode"
RAW_DIR.mkdir(parents=True, exist_ok=True)

SOURCE_URL = (
    "https://www.unicode.org/Public/security/latest/confusables.txt"
)

TABLE_PATH = RAW_DIR / "confusables.txt"
METADATA_PATH = RAW_DIR / "confusables.metadata.json"

POLICIES = ("B0", "B1", "B1_U", "B1_S", "B2")


# 1. Tải một lần, giữ nguyên snapshot để chạy lại
if not TABLE_PATH.exists():
    print("Dang tai bang Unicode confusables...", flush=True)

    with urlopen(SOURCE_URL, timeout=30) as response:
        raw_bytes = response.read()

    text = raw_bytes.decode("utf-8-sig")

    table_version = next(
        (
            line.split(":", 1)[1].strip()
            for line in text.splitlines()
            if line.startswith("# Version:")
        ),
        None,
    )

    if not table_version:
        raise ValueError("Khong doc duoc phien ban bang Unicode.")

    metadata = {
        "source_url": SOURCE_URL,
        "retrieved_at_utc": datetime.now(timezone.utc).isoformat(),
        "table_version": table_version,
        "sha256": hashlib.sha256(raw_bytes).hexdigest(),
        "terms_url": "https://www.unicode.org/terms_of_use.html",
    }

    TABLE_PATH.write_bytes(raw_bytes)

    METADATA_PATH.write_text(
        json.dumps(metadata, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )


# 2. Kiểm tra bản đã lưu
raw_bytes = TABLE_PATH.read_bytes()
metadata = json.loads(METADATA_PATH.read_bytes())

if hashlib.sha256(raw_bytes).hexdigest() != metadata["sha256"]:
    raise ValueError("Checksum bang Unicode khong khop.")


# 3. Đọc bảng ánh xạ
CONFUSABLES = {}

for line in raw_bytes.decode("utf-8-sig").splitlines():
    body = line.split("#", 1)[0].strip()

    if not body:
        continue

    source, target, *_ = body.split(";")

    source_text = "".join(
        chr(int(codepoint, 16))
        for codepoint in source.split()
    )

    target_text = "".join(
        chr(int(codepoint, 16))
        for codepoint in target.split()
    )

    if len(source_text) != 1:
        raise ValueError("Gap anh xa nguon nhieu ky tu chua ho tro.")

    if source_text in CONFUSABLES:
        raise ValueError("Trung ky tu nguon trong bang anh xa.")

    CONFUSABLES[source_text] = target_text


UNICODE_METADATA = {
    **metadata,
    "mapping_count": len(CONFUSABLES),
    "python_unicode_version": unicodedata.unidata_version,
    "idna_version": version("idna"),
    "comparison": "NFD(casefold) -> single-pass mapping -> NFD",
}


# 4. Tạo biểu diễn so sánh, không thay đổi danh tính DNS
@lru_cache(maxsize=100000)
def skeleton(text):
    first = unicodedata.normalize("NFD", text.casefold())

    mapped = "".join(
        CONFUSABLES.get(character, character)
        for character in first
    )

    return unicodedata.normalize("NFD", mapped)


def load_brands(path):
    brands = base_load_brands(path)

    for brand in brands:
        brand["label_unicode"] = idna.decode(
            brand["label_ascii"]
        )

        brand["skeleton"] = skeleton(
            brand["label_unicode"]
        )

    return brands


# 5. Giữ nguyên ba phương án cũ
def score_candidate(candidate, brands, policy):
    if not brands:
        raise ValueError("Danh muc thuong hieu rong.")

    if policy in {"B0", "B1", "B1_S"}:
        result = base_score_candidate(
            candidate,
            brands,
            policy,
        )

        matched_brand = next(
            brand
            for brand in brands
            if (
                brand["brand"] == result["brand"]
                and brand["official_domain"]
                == result["brand_domain"]
            )
        )

        return {
            **result,
            "candidate_comparison": candidate["label_ascii"],
            "brand_comparison": matched_brand["label_ascii"],
        }

    if policy not in {"B1_U", "B2"}:
        raise ValueError("Chinh sach Unicode khong hop le.")

    comparison = skeleton(candidate["label_unicode"])

    subdomain_features = []

    if policy == "B2":
        for label in candidate["subdomain"].split("."):
            if label:
                subdomain_features.append((
                    label,
                    skeleton(idna.decode(label)),
                ))

    best = None

    for brand in brands:
        target = brand["skeleton"]

        lev = float(Levenshtein.normalized_similarity(
            comparison,
            target,
        ))

        jw = float(JaroWinkler.similarity(
            comparison,
            target,
            prefix_weight=0.1,
        ))

        registered_score = max(lev, jw)

        matched_subdomain = next(
            (
                original
                for original, feature in subdomain_features
                if feature == target
            ),
            "",
        )

        subdomain_signal = (
            1.0 if matched_subdomain else 0.0
        )

        priority_score = max(
            registered_score,
            subdomain_signal,
        )

        if subdomain_signal > registered_score:
            reason = "unicode_subdomain_label"
        elif jw > lev:
            reason = "unicode_registered_jaro_winkler"
        else:
            reason = "unicode_registered_levenshtein"

        item = {
            "policy": policy,
            "brand": brand["brand"],
            "brand_domain": brand["official_domain"],
            "priority_score": priority_score,
            "registered_levenshtein": lev,
            "registered_jaro_winkler": jw,
            "subdomain_signal": subdomain_signal,
            "matched_subdomain": matched_subdomain,
            "reason": reason,
            "candidate_comparison": comparison,
            "brand_comparison": target,
        }

        if best is None or (
            item["priority_score"], item["brand"]
        ) > (
            best["priority_score"], best["brand"]
        ):
            best = item

    return {
        **best,
        "catalog_domain_match": matches_catalog(
            candidate["domain_ascii"],
            brands,
        ),
    }
