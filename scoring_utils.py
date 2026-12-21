import csv

from rapidfuzz.distance import Levenshtein, JaroWinkler

from domain_utils import normalize_domain


POLICIES = ("B0", "B1", "B1_S")


def load_brands(path):
    with path.open(encoding="utf-8-sig", newline="") as file:
        brands = list(csv.DictReader(file))

    if not brands:
        raise ValueError("Danh muc thuong hieu rong.")

    for brand in brands:
        normalized = normalize_domain(
            brand["official_domain"].strip()
        )

        brand["official_domain"] = normalized["domain_ascii"]
        brand["label_ascii"] = normalized["label_ascii"]

    return brands


def matches_catalog(host, brands):
    return any(
        host == brand["official_domain"]
        or host.endswith("." + brand["official_domain"])
        for brand in brands
    )


def score_candidate(candidate, brands, policy):
    if policy not in POLICIES:
        raise ValueError("Chinh sach cham diem khong hop le.")

    if not brands:
        raise ValueError("Danh muc thuong hieu rong.")

    best = None

    for brand in brands:
        lev = float(Levenshtein.normalized_similarity(
            candidate["label_ascii"],
            brand["label_ascii"],
        ))

        # B0 không sử dụng Jaro–Winkler
        jw = 0.0

        if policy in {"B1", "B1_S"}:
            jw = float(JaroWinkler.similarity(
                candidate["label_ascii"],
                brand["label_ascii"],
                prefix_weight=0.1,
            ))

        registered_score = max(lev, jw)

        # Chỉ so từng nhãn đầy đủ, không tìm chuỗi con
        matched_subdomain = ""

        if policy == "B1_S":
            subdomain_labels = candidate["subdomain"].split(".")

            if brand["label_ascii"] in subdomain_labels:
                matched_subdomain = brand["label_ascii"]

        subdomain_signal = (
            1.0 if matched_subdomain else 0.0
        )

        priority_score = max(
            registered_score,
            subdomain_signal,
        )

        if subdomain_signal > registered_score:
            reason = "exact_subdomain_label"
        elif jw > lev:
            reason = "registered_jaro_winkler"
        else:
            reason = "registered_levenshtein"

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
        }

        # Cố định cách xử lý khi bằng điểm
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
