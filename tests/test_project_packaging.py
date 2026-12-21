"""Submission integrity checks on temporary fixtures, not real artifacts."""

import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from project_io import ROOT
from project_packaging import copy_monitor_evidence, redact_review_snapshot, verify_bundle


class BundleIntegrityTests(unittest.TestCase):
    def test_public_monitor_evidence_uses_short_paths_and_retains_hashes(self):
        temp_root = ROOT / "tmp"
        temp_root.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=temp_root) as temporary:
            work = Path(temporary).resolve()
            self.assertTrue(work.is_relative_to(temp_root.resolve()))
            source, bundle = work / "source", work / "bundle"
            raw = source / "state/live/evidence/session/cycle/operator/id/entries.json"
            raw.parent.mkdir(parents=True)
            raw.write_bytes(b'{"synthetic_fixture":true}')
            private = source / "state/live/monitor.sqlite3"
            private.write_bytes(b"not for distribution")
            target = bundle / "monitor"
            target.mkdir(parents=True)
            copy_monitor_evidence(source, target, bundle)
            mapping = json.loads((target / "raw_source_map.json").read_bytes())
            record = mapping[raw.relative_to(ROOT).as_posix()]
            packaged = bundle / record["packaged_file"]
            self.assertEqual(packaged.read_bytes(), raw.read_bytes())
            self.assertLess(len(packaged.relative_to(bundle).parts), 4)
            self.assertFalse(any(path.suffix == ".sqlite3" for path in bundle.rglob("*")))
            self.assertEqual(hashlib.sha256(packaged.read_bytes()).hexdigest(), record["sha256"])

    def test_private_snapshot_is_omitted_without_breaking_aggregate_manifest(self):
        with tempfile.TemporaryDirectory() as temporary:
            source, target = Path(temporary) / "source", Path(temporary) / "target"
            source.mkdir()
            target.mkdir()
            private = source / "review_state_snapshot.json"
            private.write_text(
                '{"records":{"synthetic_id":"synthetic private notes"}}', encoding="utf-8"
            )
            public = source / "summary.json"
            public.write_text('{"scope":"synthetic fixture"}', encoding="utf-8")
            manifest = {
                path.name: hashlib.sha256(path.read_bytes()).hexdigest()
                for path in (private, public)
            }
            (source / "artifact_manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
            (target / public.name).write_bytes(public.read_bytes())
            redact_review_snapshot(source, target)
            filtered = json.loads((target / "artifact_manifest.json").read_bytes())
            self.assertNotIn(private.name, filtered)
            self.assertFalse((target / private.name).exists())
            self.assertTrue(private.exists())
            self.assertEqual(filtered[public.name], manifest[public.name])
            for rel, digest in filtered.items():
                self.assertEqual(hashlib.sha256((target / rel).read_bytes()).hexdigest(), digest)

    def test_changed_file_and_path_escape_are_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            folder = Path(temporary)
            data = folder / "fixture.txt"
            data.write_bytes(b"synthetic fixture")
            manifest = folder / "BUNDLE_MANIFEST.json"
            manifest.write_text(
                json.dumps({"fixture.txt": hashlib.sha256(data.read_bytes()).hexdigest()}),
                encoding="utf-8",
            )
            self.assertTrue(verify_bundle(folder)["sha256_verified"])
            data.write_bytes(b"corruption")
            with self.assertRaisesRegex(ValueError, "changed"):
                verify_bundle(folder)
            manifest.write_text(json.dumps({"../outside.txt": "not-used"}), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "changed"):
                verify_bundle(folder)


if __name__ == "__main__":
    unittest.main()
