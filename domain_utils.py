import hashlib
import ipaddress
import json
from pathlib import Path

import idna
import tldextract


ROOT = Path(__file__).resolve().parent
PSL_PATH = ROOT / "data" / "raw" / "public_suffix_list.dat"
PSL_METADATA = PSL_PATH.with_suffix(".metadata.json")

PSL_HASH = hashlib.sha256(PSL_PATH.read_bytes()).hexdigest()
metadata = json.loads(PSL_METADATA.read_bytes())

if PSL_HASH != metadata["sha256"]:
    raise ValueError("Checksum PSL khong khop.")

extract = tldextract.TLDExtract(
    suffix_list_urls=(PSL_PATH.resolve().as_uri(),),
    fallback_to_snapshot=False,
    include_psl_private_domains=True,
    cache_dir=str(ROOT / ".cache" / ("psl-" + PSL_HASH[:12])),
)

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
