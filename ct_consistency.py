"""Verify RFC 6962 section 2.1.2 consistency between two Merkle roots.

This is independent of the frozen inclusion/STH helper used by old experiments.
No gossip, certificate trust-chain or maliciousness verification is implied.
"""

import base64
import binascii
import hashlib


def verify_consistency(old_size, new_size, old_root_b64, new_root_b64, proof):
    """Return False for a malformed proof or incompatible signed tree heads."""
    if any(isinstance(n, bool) or not isinstance(n, int) for n in (old_size, new_size)):
        return False
    if not 0 <= old_size <= new_size < 2**64 or not isinstance(proof, list) or len(proof) > 64:
        return False
    try:
        old = base64.b64decode(old_root_b64, validate=True)
        new = base64.b64decode(new_root_b64, validate=True)
        path = [base64.b64decode(node, validate=True) for node in proof]
    except ValueError, TypeError, binascii.Error:
        return False
    if len(old) != 32 or len(new) != 32 or any(len(node) != 32 for node in path):
        return False
    if old_size == 0:
        return old == hashlib.sha256(b"").digest() and not path
    if old_size == new_size:
        return old == new and not path
    first, last = old_size - 1, new_size - 1
    while first & 1:
        first >>= 1
        last >>= 1
    if first == 0:
        previous = current = old
    elif path:
        previous = current = path.pop(0)
    else:
        return False
    for sibling in path:
        if last == 0:
            return False
        if first & 1 or first == last:
            previous = hashlib.sha256(b"\x01" + sibling + previous).digest()
            current = hashlib.sha256(b"\x01" + sibling + current).digest()
            while first and not first & 1:
                first >>= 1
                last >>= 1
        else:
            current = hashlib.sha256(b"\x01" + current + sibling).digest()
        first >>= 1
        last >>= 1
    return last == 0 and previous == old and current == new
