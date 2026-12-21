import base64
import csv
import hashlib
import json
import importlib.util
import struct
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from ct_evidence_utils import decode_leaf, vector, verify_inclusion, verify_log_id, verify_sth

ROOT = Path(__file__).resolve().parents[1]


def b64(value):
    return base64.b64encode(value).decode("ascii")


def leaf(value):
    return hashlib.sha256(b"\x00" + value).digest()


def node(left, right):
    return hashlib.sha256(b"\x01" + left + right).digest()


class InclusionTests(unittest.TestCase):
    def test_single_leaf_and_invalid_indices(self):
        self.assertTrue(verify_inclusion(b64(b"a"), 0, 1, [], b64(leaf(b"a"))))
        self.assertFalse(verify_inclusion(b64(b"a"), 1, 1, [], b64(leaf(b"a"))))
        self.assertFalse(verify_inclusion(b64(b"a"), -1, 1, [], b64(leaf(b"a"))))
        self.assertFalse(verify_inclusion(b64(b"a"), False, 1, [], b64(leaf(b"a"))))

    def test_all_paths_in_unbalanced_three_leaf_tree(self):
        a, b, c = (leaf(value) for value in (b"a", b"b", b"c"))
        root = node(node(a, b), c)
        paths = [[b64(b), b64(c)], [b64(a), b64(c)], [b64(node(a, b))]]
        for index, value in enumerate((b"a", b"b", b"c")):
            self.assertTrue(verify_inclusion(b64(value), index, 3, paths[index], b64(root)))

    def test_tampered_leaf_root_sibling_and_surplus_path(self):
        a, b = leaf(b"a"), leaf(b"b")
        root = b64(node(a, b))
        self.assertFalse(verify_inclusion(b64(b"tampered"), 0, 2, [b64(b)], root))
        self.assertFalse(verify_inclusion(b64(b"a"), 0, 2, [b64(b)], b64(b"x" * 32)))
        self.assertFalse(verify_inclusion(b64(b"a"), 0, 2, [b64(b"short")], root))
        self.assertFalse(verify_inclusion(b64(b"a"), 0, 2, [b64(b), b64(a)], root))
        self.assertFalse(verify_inclusion(b64(b"a"), 0, 2, [], root))


class SignedHeadTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = ec.generate_private_key(ec.SECP256R1())
        cls.der = cls.key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        root = leaf(b"unit-test-only")
        data = b"\x00\x01" + struct.pack(">QQ", 1000, 1) + root
        signature = cls.key.sign(data, ec.ECDSA(hashes.SHA256()))
        cls.head = {"timestamp": 1000, "tree_size": 1, "sha256_root_hash": b64(root),
                    "tree_head_signature": b64(b"\x04\x03" + len(signature).to_bytes(2, "big") + signature)}

    def test_signature_and_key_identifier(self):
        self.assertTrue(verify_sth(self.head, b64(self.der)))
        self.assertTrue(verify_log_id(b64(self.der), b64(hashlib.sha256(self.der).digest())))

    def test_tampered_head_and_wrong_key_rejected(self):
        changed = {**self.head, "tree_size": 2}
        with self.assertRaises(InvalidSignature):
            verify_sth(changed, b64(self.der))
        wrong = ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        with self.assertRaises(InvalidSignature):
            verify_sth(self.head, b64(wrong))
        with self.assertRaises(ValueError):
            verify_log_id(b64(self.der), b64(b"x" * 32))

    def test_invalid_signature_encoding_and_numeric_head_rejected(self):
        with self.assertRaises(ValueError):
            verify_sth({**self.head, "tree_head_signature": b64(b"\x04\x03\x00\x00bad")}, b64(self.der))
        with self.assertRaises(ValueError):
            verify_sth({**self.head, "tree_size": 1.5}, b64(self.der))


class LeafParsingTests(unittest.TestCase):
    def test_bounded_vectors_and_invalid_header(self):
        self.assertEqual(vector(b"\x00\x00\x01a", 0), (b"a", 4))
        with self.assertRaises(ValueError):
            vector(b"\x00\x00\x05a", 0)
        with self.assertRaises(ValueError):
            vector(b"x", -1)
        with self.assertRaises(ValueError):
            decode_leaf({"leaf_input": b64(b"bad")})

    def test_committed_leaf_matches_archived_DNS_observations_for_both_types(self):
        source = ROOT / "data/raw/ct/20261209T162133_721002Z"
        expected = {}
        with (ROOT / "data/processed/20261209T162133_721002Z/domain_observations.csv").open(encoding="utf-8-sig", newline="") as file:
            for row in csv.DictReader(file):
                expected.setdefault((row["operator"], int(row["leaf_index"])), []).append(row["dns_name"])
        found = set()
        for path in sorted(source.glob("*/entries_*.json")):
            if path.name.endswith(".metadata.json"):
                continue
            start = int(path.stem.split("_")[1])
            for offset, entry in enumerate(json.loads(path.read_bytes())["entries"]):
                result = decode_leaf(entry)
                kind = result["entry_type"]
                if kind in found:
                    continue
                self.assertEqual(result["dns_names"], expected.get((path.parent.name, start + offset), []))
                # extra_data is not the committed identity source.
                self.assertEqual(decode_leaf({**entry, "extra_data": b64(b"tampered-extra")}), result)
                found.add(kind)
                if len(found) == 2:
                    return
        self.fail("Frozen sample did not exercise both certificate and precertificate")


class OfflineEvidenceTests(unittest.TestCase):
    def test_offline_entry_points_refuse_missing_table_without_network(self):
        original = Path.is_file
        def missing_table(path):
            return False if path.name == "confusables.txt" and path.parent.name == "unicode" else original(path)
        for script in ("13_capture_data_flow.py", "14_build_dataflow_evidence.py"):
            with self.subTest(script=script), patch.object(Path, "is_file", missing_table), patch.object(sys, "argv", [script, "--verify", "unused"]), patch("urllib.request.urlopen", side_effect=AssertionError("No network allowed")):
                spec = importlib.util.spec_from_file_location("offline_missing_inputs", ROOT / script)
                module = importlib.util.module_from_spec(spec)
                with self.assertRaises(FileNotFoundError):
                    spec.loader.exec_module(module)


if __name__ == "__main__":
    unittest.main()
