"""Source-target reference pools; no prediction is used to manufacture a label.

Labels describe the target recorded for a reported PhishTank URL. They do not
assert that a whole hostname is malicious or that its name is look-alike.
"""
import csv
import gzip
import hashlib
import importlib.util
import io
import json
from collections import Counter
from pathlib import Path
from urllib.parse import urlsplit

CT_RUN_ID = "20261209T162133_721002Z"
PT_SNAPSHOT_ID = "20261210"
FEATURE_FIELDS = (
    "domain_ascii", "domain_unicode", "registered_domain", "label_ascii",
    "label_unicode", "subdomain", "suffix", "is_wildcard", "is_idn",
)
SOURCE_FIELDS = ("phish_id", "hostname_raw", "reported_target", "submission_time", "verification_time")
FORBIDDEN_ALIASES = {"", "other", "unknown", "n/a"}


def _read_csv(path):
    with Path(path).open(encoding="utf-8-sig", newline="") as file:
        return list(csv.DictReader(file))


def _sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def load_aliases(aliases_path, catalogue_path):
    """Read exact aliases (source_target,brand); only strip/casefold for lookup."""
    catalogue = _read_csv(catalogue_path)
    valid = {}
    for row in catalogue:
        brand = row["brand"].strip()
        if not brand or brand.casefold() in valid:
            raise ValueError("Catalogue brand names must be nonempty and unique.")
        valid[brand.casefold()] = brand
    if not valid:
        raise ValueError("Empty brand catalogue.")
    aliases = {}
    for row in _read_csv(aliases_path):
        if "source_target" not in row or "brand" not in row:
            raise ValueError("Alias CSV requires source_target,brand columns.")
        key = row["source_target"].strip().casefold()
        if key in FORBIDDEN_ALIASES:
            raise ValueError("Unknown/Other targets must remain unmapped.")
        if key in aliases:
            raise ValueError(f"Duplicate normalized source alias: {key}")
        brand = valid.get(row["brand"].strip().casefold())
        if brand is None:
            raise ValueError(f"Alias points outside the frozen catalogue: {row['brand']}")
        aliases[key] = brand
    if not aliases:
        raise ValueError("No source-target aliases provided.")
    return aliases


def build_pools(normalized_rows, aliases):
    """Build pairs and observed-host strata without using any score fields.

    hosts includes every normalized host, including wholly unmapped ones.
    strict_hosts requires all observed normalized source reports to map to one
    in-catalogue brand; it is not a claim about all content on that hostname.
    """
    host_data, pair_data, seen_ids = {}, {}, set()
    for row in normalized_rows:
        for field in ("phish_id", "domain_ascii", "registered_domain", "reported_target"):
            if field not in row:
                raise ValueError(f"Missing normalized source field: {field}")
        phish_id = str(row["phish_id"])
        if not phish_id or phish_id in seen_ids:
            raise ValueError("Source phish_id must be nonempty and unique.")
        seen_ids.add(phish_id)
        host, registered = row["domain_ascii"], row["registered_domain"]
        if not host or not registered:
            raise ValueError("Missing normalized host or registered domain.")
        target = row["reported_target"]
        brand = aliases.get(target.strip().casefold())
        info = host_data.setdefault(host, {
            "domain_ascii": host, "registered_domain": registered,
            "source_brands": set(), "all_reported_targets": set(),
            "has_unmapped_source_reports": False,
            "source_report_count": 0, "mapped_report_count": 0,
        })
        if info["registered_domain"] != registered:
            raise ValueError(f"Conflicting registered-domain boundary for {host}")
        info["all_reported_targets"].add(target)
        info["source_report_count"] += 1
        if brand is None:
            info["has_unmapped_source_reports"] = True
            continue
        info["source_brands"].add(brand)
        info["mapped_report_count"] += 1
        pair = pair_data.setdefault((host, brand), {
            "domain_ascii": host, "source_brand": brand, "registered_domain": registered,
            "source_url_records": 0, "phish_ids": [], "observed_source_targets": set(),
        })
        pair["source_url_records"] += 1
        pair["phish_ids"].append(phish_id)
        pair["observed_source_targets"].add(target)
    pairs = []
    for key in sorted(pair_data):
        pair = pair_data[key]
        pairs.append({**pair, "phish_ids": sorted(pair["phish_ids"]),
                      "observed_source_targets": sorted(pair["observed_source_targets"])})
    hosts, strict_hosts = [], []
    for host in sorted(host_data):
        info = host_data[host]
        brands = sorted(info["source_brands"])
        strict = brands[0] if len(brands) == 1 and not info["has_unmapped_source_reports"] else None
        hosts.append({**info, "source_brands": brands,
                      "all_reported_targets": sorted(info["all_reported_targets"]),
                      "strict_source_brand": strict})
        if strict is not None:
            strict_hosts.append({"domain_ascii": host, "registered_domain": info["registered_domain"],
                                 "source_brand": strict})
    return {"pairs": pairs, "hosts": hosts, "strict_hosts": strict_hosts}


def _validate_saved_rows(saved_rows, expected_by_id):
    """Compare every derived identity and target back to reconstructed raw data."""
    saved = {}
    for row in saved_rows:
        phish_id = row.get("phish_id", "")
        if phish_id in saved:
            raise ValueError(f"Duplicate phish_id in normalized CSV: {phish_id}")
        saved[phish_id] = row
    if set(saved) != set(expected_by_id):
        raise ValueError("Normalized CSV does not contain exactly all supported raw source records.")
    validated = []
    for phish_id, expected in expected_by_id.items():
        actual = saved[phish_id]
        for field in SOURCE_FIELDS + FEATURE_FIELDS:
            if field not in actual:
                raise ValueError(f"Normalized CSV missing {field} for {phish_id}")
            value = actual[field]
            if isinstance(expected[field], bool):
                if str(value).lower() not in {"true", "false"}:
                    raise ValueError(f"Invalid boolean {field} for {phish_id}")
                value = str(value).lower() == "true"
            if value != expected[field]:
                raise ValueError(f"Source mismatch: {phish_id}/{field}")
        validated.append(expected)
    return validated


def build_reference_pool(root: Path, aliases_path: Path):
    root = Path(root).resolve()
    aliases_path = Path(aliases_path)
    if not aliases_path.is_absolute():
        aliases_path = root / aliases_path
    aliases_path = aliases_path.resolve()
    catalogue_path = root / "data/brands.csv"
    aliases = load_aliases(aliases_path, catalogue_path)
    raw_dir = root / "data/raw/phishtank" / PT_SNAPSHOT_ID
    data_dir = root / "data/processed/phishtank" / PT_SNAPSHOT_ID
    preparation_path = root / "outputs/results" / CT_RUN_ID / ("phishtank_" + PT_SNAPSHOT_ID) / "preparation_summary.json"
    raw_path, metadata_path = raw_dir / "online-valid.csv.gz", raw_dir / "metadata.json"
    psl_path = root / "data/raw/public_suffix_list.dat"
    psl_metadata_path = psl_path.with_suffix(".metadata.json")
    normalizer_path = root / "domain_utils.py"
    normalized_path = data_dir / "phishtank_normalized_urls.csv"
    excluded_path = data_dir / "phishtank_excluded.csv"
    metadata = json.loads(metadata_path.read_bytes())
    preparation = json.loads(preparation_path.read_bytes())
    raw_bytes = raw_path.read_bytes()
    raw_hash = hashlib.sha256(raw_bytes).hexdigest()
    if raw_hash != metadata["sha256"] or raw_hash != preparation["phishtank_raw_sha256"]:
        raise ValueError("Raw PhishTank snapshot checksum mismatch.")
    psl_hash = _sha256(psl_path)
    if psl_hash != preparation["psl_sha256"] or psl_hash != json.loads(psl_metadata_path.read_bytes())["sha256"]:
        raise ValueError("Frozen PSL checksum mismatch.")
    if _sha256(normalizer_path) != preparation["normalizer_sha256"]:
        raise ValueError("Normalizer changed after step 07.")
    spec = importlib.util.spec_from_file_location("_reference_frozen_domain_utils", normalizer_path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    normalize = module.normalize_domain
    if module.PSL_HASH != psl_hash:
        raise ValueError("Loaded normalizer does not use the frozen PSL.")
    reader = csv.DictReader(io.StringIO(gzip.decompress(raw_bytes).decode("utf-8-sig")))
    required = {"phish_id", "url", "target", "submission_time", "verification_time", "verified", "online"}
    if not required.issubset(reader.fieldnames or []):
        raise ValueError("Unexpected raw PhishTank CSV schema.")
    raw_rows = list(reader)
    raw_by_id, reconstructed, exclusion_reasons = {}, {}, {}
    for row in raw_rows:
        phish_id = row["phish_id"]
        if not phish_id.isdigit() or int(phish_id) <= 0 or phish_id in raw_by_id:
            raise ValueError("Raw source phish_id must be positive and unique.")
        raw_by_id[phish_id] = row
        hostname = ""
        try:
            if row["verified"].lower() != "yes" or row["online"].lower() != "yes":
                raise ValueError("not_verified_online_in_source")
            parsed = urlsplit(row["url"])
            if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
                raise ValueError("invalid_http_url")
            hostname = parsed.hostname
            if hostname.startswith("*."):
                raise ValueError("wildcard_not_http_hostname")
            features = normalize(hostname)
            reconstructed[phish_id] = {
                "phish_id": phish_id, "hostname_raw": hostname, "reported_target": row["target"],
                "submission_time": row["submission_time"], "verification_time": row["verification_time"],
                **features,
            }
        except ValueError as error:
            exclusion_reasons[phish_id] = {"hostname_raw": hostname, "exclusion_reason": str(error)}
    normalized = _validate_saved_rows(_read_csv(normalized_path), reconstructed)
    saved_exclusions = _read_csv(excluded_path)
    exclusions = {row["phish_id"]: row for row in saved_exclusions}
    if len(exclusions) != len(saved_exclusions) or set(exclusions) != set(exclusion_reasons):
        raise ValueError("Exclusion CSV does not match the unsupported raw records.")
    for phish_id, expected in exclusion_reasons.items():
        if any(exclusions[phish_id].get(key) != value for key, value in expected.items()):
            raise ValueError(f"Exclusion provenance mismatch: {phish_id}")
    if (len(raw_rows) != preparation["source_url_records"]
            or len(normalized) != preparation["normalized_url_records"]
            or len(exclusions) != preparation["excluded_url_records"]):
        raise ValueError("Reconstructed source flow differs from step 07.")
    result = build_pools(normalized, aliases)
    known_url_rows = []
    for row in raw_rows:
        brand = aliases.get(row["target"].strip().casefold())
        if brand is None:
            continue
        supported = reconstructed.get(row["phish_id"])
        known_url_rows.append({
            "phish_id": row["phish_id"], "source_brand": brand, "reported_target": row["target"],
            "domain_ascii": supported["domain_ascii"] if supported else None,
            "normalization_status": "normalized" if supported else "excluded",
            "exclusion_reason": "" if supported else exclusion_reasons[row["phish_id"]]["exclusion_reason"],
        })
    result["known_url_rows"] = known_url_rows
    known_hosts = [host for host in result["hosts"] if host["source_brands"]]
    source_brands = [row["brand"].strip() for row in _read_csv(catalogue_path)]
    catalogue_domains = [normalize(row["official_domain"].strip())["domain_ascii"] for row in _read_csv(catalogue_path)]
    def catalogued(host):
        return any(host == domain or host.endswith("." + domain) for domain in catalogue_domains)
    url_brand_counts = Counter(alias for row in normalized if (alias := aliases.get(row["reported_target"].strip().casefold())))
    pair_brand_counts = Counter(pair["source_brand"] for pair in result["pairs"])
    strict_brand_counts = Counter(host["source_brand"] for host in result["strict_hosts"])
    counts = {
        "source_url_records": len(raw_rows), "normalized_url_records": len(normalized),
        "excluded_url_records": len(exclusions), "all_normalized_hosts": len(result["hosts"]),
        "raw_known_target_url_records": len(known_url_rows),
        "known_target_url_records": sum(url_brand_counts.values()),
        "excluded_known_target_url_records": sum(row["normalization_status"] == "excluded" for row in known_url_rows),
        "known_target_pairs": len(result["pairs"]), "known_target_hosts": len(known_hosts),
        "known_target_registered_clusters": len({host["registered_domain"] for host in known_hosts}),
        "strict_retrieval_hosts": len(result["strict_hosts"]),
        "strict_registered_clusters": len({host["registered_domain"] for host in result["strict_hosts"]}),
        "multi_in_scope_target_hosts": sum(len(host["source_brands"]) > 1 for host in known_hosts),
        "known_hosts_with_unmapped_reports": sum(host["has_unmapped_source_reports"] for host in known_hosts),
        "catalogue_matched_known_reference_hosts": sum(catalogued(host["domain_ascii"]) for host in known_hosts),
        "catalogue_matched_known_reference_pairs": sum(catalogued(pair["domain_ascii"]) for pair in result["pairs"]),
        "strict_catalogue_hosts": sum(catalogued(host["domain_ascii"]) for host in result["strict_hosts"]),
        "url_records_by_brand": {brand: url_brand_counts[brand] for brand in source_brands},
        "pairs_by_brand": {brand: pair_brand_counts[brand] for brand in source_brands},
        "strict_hosts_by_brand": {brand: strict_brand_counts[brand] for brand in source_brands},
    }
    result["counts"] = counts
    stage_specs = (
        ("source_url_records", "URL record", "All raw PhishTank snapshot records"),
        ("normalized_url_records", "URL record", "Records supported by the frozen IDNA/PSL rules"),
        ("excluded_url_records", "URL record", "Unsupported records retained with exclusion reasons"),
        ("raw_known_target_url_records", "URL record", "Raw source targets mapped to the frozen brand catalogue"),
        ("known_target_url_records", "URL record", "Mapped target references after normalization"),
        ("excluded_known_target_url_records", "URL record", "Mapped references outside supported normalization"),
        ("known_target_pairs", "host-brand pair", "Unique normalized source-target references"),
        ("known_target_hosts", "hostname", "Hosts with at least one observed in-scope source target"),
        ("known_target_registered_clusters", "PSL registered-domain cluster", "Clusters for reference-pool uncertainty"),
        ("strict_retrieval_hosts", "hostname", "All observed normalized reports map to the same in-scope brand"),
        ("strict_registered_clusters", "PSL registered-domain cluster", "Clusters in the snapshot-unambiguous stratum"),
    )
    result["source_flow"] = [{"stage": key, "count": counts[key], "unit": unit, "description": description}
                             for key, unit, description in stage_specs]
    paths = (catalogue_path, aliases_path, raw_path, metadata_path, preparation_path,
             normalized_path, excluded_path, psl_path, psl_metadata_path, normalizer_path)
    result["fingerprints"] = {}
    for path in paths:
        try:
            name = path.relative_to(root).as_posix()
        except ValueError:
            name = path.as_posix()
        result["fingerprints"][name] = _sha256(path)
    return result
