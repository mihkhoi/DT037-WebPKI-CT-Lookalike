"""Synthetic signer/Merkle trees; isolated tests never create study labels."""

import base64
import hashlib
import json
import struct

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from ct_monitor_store import utcnow
from project_io import ROOT


def b64(data):
    return base64.b64encode(data).decode()


def merkle_root(leaves):
    if not leaves:
        return hashlib.sha256(b"").digest()
    if len(leaves) == 1:
        return hashlib.sha256(b"\x00" + leaves[0]).digest()
    split = 1 << ((len(leaves) - 1).bit_length() - 1)
    return hashlib.sha256(
        b"\x01" + merkle_root(leaves[:split]) + merkle_root(leaves[split:])
    ).digest()


def consistency_path(old_size, leaves, known=True):
    if old_size == len(leaves):
        return [] if known else [merkle_root(leaves)]
    split = 1 << ((len(leaves) - 1).bit_length() - 1)
    if old_size <= split:
        return consistency_path(old_size, leaves[:split], known) + [merkle_root(leaves[split:])]
    return consistency_path(old_size - split, leaves[split:], False) + [merkle_root(leaves[:split])]


def inclusion_path(index, leaves):
    if len(leaves) == 1:
        return []
    split = 1 << ((len(leaves) - 1).bit_length() - 1)
    if index < split:
        return inclusion_path(index, leaves[:split]) + [merkle_root(leaves[split:])]
    return inclusion_path(index - split, leaves[split:]) + [merkle_root(leaves[:split])]


def raw_entry():
    folder = ROOT / "outputs/evidence/dataflow/20261211T033937_773068Z"
    batch = json.loads((folder / "batches.json").read_bytes())[0]
    return json.loads((folder / batch["entries_file"]).read_bytes())["entries"][7]


class FakeCTClient:
    """No sockets: a temporary ECDSA key signs a small synthetic log."""

    def __init__(self, size=2):
        self.private = ec.generate_private_key(ec.SECP256R1())
        public = self.private.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        self.log = {
            "operator": "Cloudflare",
            "description": "Synthetic test signer",
            "key": b64(public),
            "log_id": b64(hashlib.sha256(public).digest()),
            "url": "https://ct.cloudflare.com/test-only/",
            "state_name": "usable",
        }
        self.entries = [raw_entry() for _ in range(8)]
        self.size, self.calls, self.bad_proof, self.fail_method = size, [], False, None

    def head(self):
        leaves = [base64.b64decode(e["leaf_input"]) for e in self.entries[: self.size]]
        root = merkle_root(leaves)
        timestamp = 1000 + self.size
        signed = b"\x00\x01" + struct.pack(">QQ", timestamp, self.size) + root
        signature = self.private.sign(signed, ec.ECDSA(hashes.SHA256()))
        return {
            "tree_size": self.size,
            "timestamp": timestamp,
            "sha256_root_hash": b64(root),
            "tree_head_signature": b64(b"\x04\x03" + len(signature).to_bytes(2, "big") + signature),
        }

    def request(self, url, relative):
        from urllib.parse import parse_qs, urlsplit

        parsed = urlsplit(url)
        method = parsed.path.rsplit("/", 1)[-1]
        parameters = parse_qs(parsed.query)
        self.calls.append((method, parameters))
        if method == self.fail_method:
            raise OSError("Synthetic network interruption")
        if method == "get-sth":
            value = self.head()
        elif method == "get-entries":
            start, end = int(parameters["start"][0]), int(parameters["end"][0])
            value = {"entries": self.entries[start : end + 1]}
        elif method == "get-sth-consistency":
            old = int(parameters["first"][0])
            leaves = [base64.b64decode(e["leaf_input"]) for e in self.entries[: self.size]]
            value = {"consistency": [b64(n) for n in consistency_path(old, leaves)]}
        else:
            index = int(parameters["leaf_index"][0])
            leaves = [base64.b64decode(e["leaf_input"]) for e in self.entries[: self.size]]
            path = [b64(n) for n in inclusion_path(index, leaves)]
            if self.bad_proof:
                path[0] = b64(b"x" * 32)
            value = {**self.entries[index], "audit_path": path}
        import time

        return (
            value,
            {
                "source_url": url,
                "source_file": "synthetic-test-only/" + relative,
                "retrieved_at_utc": utcnow(),
                "sha256": hashlib.sha256(json.dumps(value).encode()).hexdigest(),
            },
            time.perf_counter(),
        )


def synthetic_score(candidate, brands, policy):
    return {
        "policy": policy,
        "brand": "SyntheticFixture",
        "brand_domain": "fixture.test",
        "priority_score": 0.9,
        "registered_levenshtein": 0.9,
        "registered_jaro_winkler": 0.9,
        "subdomain_signal": 0,
        "reason": "synthetic test signal",
        "catalog_domain_match": False,
    }
