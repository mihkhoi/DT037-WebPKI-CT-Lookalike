"""RFC 6962 leaf parsing, signed tree heads and sampled-leaf inclusion.

Signature/proof algorithms follow RFC 6962. Names come from the committed
certificate/TBSCertificate in leaf_input, not extra_data. No trust-chain or
website-content validation is claimed.
"""
import base64
import hashlib
import struct
from datetime import datetime, timezone

from asn1crypto import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa


def vector(data, offset, width=3):
    if width not in (2, 3) or offset < 0 or offset + width > len(data):
        raise ValueError("Truncated vector length")
    size = int.from_bytes(data[offset:offset + width], "big")
    start = offset + width
    if size > 2_000_000 or start + size > len(data):
        raise ValueError("Truncated or oversized vector")
    return data[start:start + size], start + size


def decode_leaf(entry):
    leaf = base64.b64decode(entry["leaf_input"], validate=True)
    if len(leaf) < 12 or leaf[:2] != b"\x00\x00":
        raise ValueError("Unsupported CT leaf version/type")
    timestamp = int.from_bytes(leaf[2:10], "big")
    kind = int.from_bytes(leaf[10:12], "big")
    if kind == 0:
        der, end = vector(leaf, 12)
        tbs = x509.Certificate.load(der, strict=True)["tbs_certificate"]
    elif kind == 1:
        der, end = vector(leaf, 44)
        tbs = x509.TbsCertificate.load(der, strict=True)
    else:
        raise ValueError("Unsupported CT entry type")
    _, final = vector(leaf, end, 2)
    if final != len(leaf):
        raise ValueError("Unexpected trailing CT leaf bytes")
    names = []
    for extension in tbs["extensions"]:
        if extension["extn_id"].native == "subject_alt_name":
            names.extend(name.chosen.contents.decode("ascii")
                         for name in extension["extn_value"].parsed if name.name == "dns_name")
    return {
        "entry_type": "certificate" if kind == 0 else "precertificate",
        "ct_timestamp_ms": timestamp,
        "ct_timestamp_utc": datetime.fromtimestamp(timestamp / 1000, timezone.utc).isoformat(),
        "dns_names": names,
        "leaf_sha256": hashlib.sha256(leaf).hexdigest(),
        "tbs_sha256": hashlib.sha256(tbs.dump()).hexdigest(),
        "identity_source": "certificate_in_leaf" if kind == 0 else "logged_TBSCertificate_in_leaf",
    }


def verify_log_id(public_key_b64, log_id_b64):
    key = base64.b64decode(public_key_b64, validate=True)
    expected = base64.b64decode(log_id_b64, validate=True)
    if hashlib.sha256(key).digest() != expected:
        raise ValueError("Log ID is not SHA-256 of the listed key")
    return True


def verify_sth(sth, public_key_b64):
    for field in ("timestamp", "tree_size"):
        if isinstance(sth[field], bool) or not isinstance(sth[field], int) or not 0 <= sth[field] < 2**64:
            raise ValueError("STH timestamp/tree_size must be uint64 integers")
    signature = base64.b64decode(sth["tree_head_signature"], validate=True)
    root = base64.b64decode(sth["sha256_root_hash"], validate=True)
    if len(signature) < 4 or len(root) != 32:
        raise ValueError("Malformed signed tree head")
    hash_alg, signature_alg = signature[0], signature[1]
    length = int.from_bytes(signature[2:4], "big")
    if hash_alg != 4 or length != len(signature) - 4:
        raise ValueError("Unsupported STH signature encoding")
    data = b"\x00\x01" + struct.pack(">QQ", int(sth["timestamp"]), int(sth["tree_size"])) + root
    key = serialization.load_der_public_key(base64.b64decode(public_key_b64, validate=True))
    if isinstance(key, ec.EllipticCurvePublicKey) and signature_alg == 3:
        key.verify(signature[4:], data, ec.ECDSA(hashes.SHA256()))
    elif isinstance(key, rsa.RSAPublicKey) and signature_alg == 1:
        key.verify(signature[4:], data, padding.PKCS1v15(), hashes.SHA256())
    else:
        raise ValueError("Unsupported STH public key/signature pair")
    return True


def verify_inclusion(leaf_input_b64, leaf_index, tree_size, audit_path, root_b64):
    if isinstance(leaf_index, bool) or isinstance(tree_size, bool) or not isinstance(leaf_index, int) or not isinstance(tree_size, int) or not 0 <= leaf_index < tree_size:
        return False
    fn, sn = leaf_index, tree_size - 1
    value = hashlib.sha256(b"\x00" + base64.b64decode(leaf_input_b64, validate=True)).digest()
    for sibling_b64 in audit_path:
        sibling = base64.b64decode(sibling_b64, validate=True)
        if sn == 0 or len(sibling) != 32:
            return False
        if fn & 1 or fn == sn:
            value = hashlib.sha256(b"\x01" + sibling + value).digest()
            while fn != 0 and not fn & 1:
                fn >>= 1
                sn >>= 1
        else:
            value = hashlib.sha256(b"\x01" + value + sibling).digest()
        fn >>= 1
        sn >>= 1
    root = base64.b64decode(root_b64, validate=True)
    return len(root) == 32 and sn == 0 and value == root
