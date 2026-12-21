"""Resume/atomicity/crypto/queue tests. All writable state is temporary."""

import base64
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from monitor_fixtures import FakeCTClient, b64, consistency_path, merkle_root, synthetic_score

from ct_consistency import verify_consistency
from ct_monitor import MonitorEngine, MonitorService, load_config
from ct_monitor_sources import MonitorStopped, endpoint
from ct_monitor_store import MonitorStore, WorkerLock
from project_io import ROOT


class ConsistencyProofTests(unittest.TestCase):
    def test_all_prefixes_of_balanced_and_unbalanced_trees(self):
        for new in range(2, 35):
            leaves = [str(i).encode() for i in range(new)]
            for old in range(1, new):
                proof = [b64(n) for n in consistency_path(old, leaves)]
                with self.subTest(old=old, new=new):
                    self.assertTrue(
                        verify_consistency(
                            old,
                            new,
                            b64(merkle_root(leaves[:old])),
                            b64(merkle_root(leaves)),
                            proof,
                        )
                    )

    def test_tampered_and_missing_nodes_roots_and_indices_are_rejected(self):
        leaves = [str(i).encode() for i in range(7)]
        old, new = b64(merkle_root(leaves[:3])), b64(merkle_root(leaves))
        proof = [b64(n) for n in consistency_path(3, leaves)]
        self.assertFalse(verify_consistency(3, 7, old, new, proof[:-1]))
        self.assertFalse(verify_consistency(3, 7, old, new, [b64(b"x" * 32), *proof[1:]]))
        self.assertFalse(verify_consistency(True, 7, old, new, proof))
        self.assertFalse(verify_consistency(7, 3, new, old, proof))
        self.assertFalse(verify_consistency(3, 7, old, "invalid-base64", proof))
        self.assertFalse(verify_consistency(3, 7, old, new, [*proof, b64(b"z" * 32)]))

    def test_equal_and_empty_trees(self):
        empty = b64(merkle_root([]))
        root = b64(merkle_root([b"a"]))
        self.assertTrue(verify_consistency(0, 1, empty, root, []))
        self.assertTrue(verify_consistency(1, 1, root, root, []))
        self.assertFalse(verify_consistency(1, 1, root, empty, []))


class TemporaryMonitorTests(unittest.TestCase):
    def setUp(self):
        target = ROOT / "tmp"
        target.mkdir(exist_ok=True)
        self.temp = tempfile.TemporaryDirectory(prefix="ct-monitor-test-", dir=target)
        self.directory = Path(self.temp.name).resolve()
        self.assertTrue(self.directory.is_relative_to(target.resolve()))
        self.addCleanup(self.temp.cleanup)
        self.config = {
            **load_config(),
            "replay_pause_seconds": 0,
            "initial_tail": 2,
            "batch_size": 2,
        }


class ReplayResumeTests(TemporaryMonitorTests):
    def service(self):
        return MonitorService(self.directory, self.config)

    def run_replay(self, service, once=False):
        service.start("replay", once)
        service.thread.join(timeout=10)
        self.assertFalse(service.thread.is_alive())
        self.assertNotEqual(service.status("replay")["worker"]["phase"], "error")
        return service.status("replay")

    def test_restart_continues_and_repeat_does_not_duplicate_or_erase_triage(self):
        first = self.service()
        with patch(
            "ct_monitor_sources.PublicCTClient.request",
            side_effect=AssertionError("Replay must be offline"),
        ):
            partial = self.run_replay(first, once=True)
        self.assertEqual((partial["entries"], partial["alerts"]), (27, 4))
        identity = first.store("replay").list_alerts()["items"][0]["id"]
        first.store("replay").set_state(
            identity, "reviewed", "Synthetic UI note, not a research label", 0
        )
        resumed = self.service()
        complete = self.run_replay(resumed)
        self.assertEqual(
            (complete["entries"], complete["unique_hosts"], complete["alerts"]), (320, 990, 6)
        )
        before = resumed.store("replay").detail(identity)
        repeated = self.run_replay(self.service())
        self.assertEqual(repeated["worker"]["entries_this_run"], 0)
        self.assertEqual(repeated["worker"]["new_alerts_this_run"], 0)
        self.assertEqual(repeated["worker"]["duplicate_batches_this_run"], 7)
        after = resumed.store("replay").detail(identity)
        self.assertEqual(
            (after["state"], after["notes"], after["occurrences"]),
            (before["state"], before["notes"], before["occurrences"]),
        )

    def test_database_rejects_a_different_algorithm_fingerprint(self):
        service = self.service()
        path = service.store("replay").path
        with self.assertRaisesRegex(ValueError, "Scoring inputs"):
            MonitorStore(path, "changed-method", "replay")

    def test_corrupted_cursor_cannot_silently_skip_entries_on_restart(self):
        service = self.service()
        self.run_replay(service, once=True)
        with service.store("replay").connection() as db:
            db.execute("UPDATE logs SET next_index=next_index+1")
        with self.assertRaisesRegex(ValueError, "contiguous committed"):
            self.service().store("replay")

    def test_replay_proof_scope_and_export_private_notes_are_explicit(self):
        service = self.service()
        self.run_replay(service, once=True)
        store = service.store("replay")
        item = store.list_alerts()["items"][0]
        store.set_state(item["id"], "uncertain", "PRIVATE_SYNTHETIC_NOTE", 0)
        exported = store.export_public()
        self.assertNotIn("PRIVATE_SYNTHETIC_NOTE", json.dumps(exported))
        self.assertEqual(exported["research_labels_created"], 0)
        self.assertTrue(
            all(
                not a["first_observation"]["provenance"]["leaf_inclusion_verified"]
                for a in exported["alerts"]
            )
        )

    def test_same_database_cannot_have_two_workers(self):
        path = self.service().store("replay").path
        with WorkerLock(path), self.assertRaisesRegex(ValueError, "already owns"):
            with WorkerLock(path):
                pass
        with WorkerLock(path):
            pass

    def test_stop_after_preparation_does_not_advance_cursor(self):
        service = self.service()
        prepare = service.engine.prepare

        def stop_before_commit(*args, **kwargs):
            result = prepare(*args, **kwargs)
            service.stop_event.set()
            return result

        with patch.object(service.engine, "prepare", side_effect=stop_before_commit):
            service.start("replay")
            service.thread.join(timeout=5)
        data = service.status("replay")
        self.assertEqual(data["entries"], 0)
        self.assertEqual(data["logs"][0]["next_index"], data["logs"][0]["first_index"])
        self.assertEqual(self.run_replay(self.service())["entries"], 320)


class LiveTransactionTests(TemporaryMonitorTests):
    def setUp(self):
        super().setUp()
        self.engine = MonitorEngine(self.config)
        self.engine.score = synthetic_score
        self.client = FakeCTClient()
        self.store = MonitorStore(self.directory / "live.sqlite3", "synthetic-test-only", "live")
        self.stop = threading.Event()

    def poll(self):
        return self.engine.poll_log(self.store, self.client, self.client.log, "fixture", self.stop)

    def test_live_resume_uses_saved_index_and_verifies_growing_root(self):
        self.poll()
        self.client.size = 5
        self.poll()
        starts = [int(q["start"][0]) for method, q in self.client.calls if method == "get-entries"]
        self.assertEqual(starts, [0, 2])
        self.assertTrue(any(method == "get-sth-consistency" for method, q in self.client.calls))
        self.assertEqual(self.store.get_log(self.client.log["log_id"])["next_index"], 4)
        self.assertTrue(
            all(
                a["first_observation"]["provenance"]["leaf_inclusion_verified"]
                for a in self.store.export_public()["alerts"]
            )
        )

    def test_bad_proof_does_not_move_cursor_or_insert_alerts(self):
        self.client.bad_proof = True
        with self.assertRaisesRegex(ValueError, "inclusion proof"):
            self.poll()
        self.assertEqual(self.store.stats()["entries"], 0)
        self.assertEqual(self.store.get_log(self.client.log["log_id"])["next_index"], 0)
        self.client.bad_proof = False
        self.assertEqual(self.poll()["entries"], 2)

    def test_network_failure_leaves_initial_cursor_for_retry(self):
        self.client.fail_method = "get-entries"
        with self.assertRaisesRegex(OSError, "Synthetic"):
            self.poll()
        self.assertEqual(self.store.get_log(self.client.log["log_id"])["next_index"], 0)
        self.client.fail_method = None
        self.assertEqual(self.poll()["entries"], 2)

    def test_transaction_failure_rolls_back_entries_alerts_and_cursor_together(self):
        self.store.ensure_log(self.client.log, self.client.head(), 0)
        with self.store.connection() as db:
            db.execute(
                "CREATE TRIGGER synthetic_failure BEFORE UPDATE OF next_index ON logs BEGIN SELECT RAISE(ABORT,'synthetic interrupted transaction'); END"
            )
        with self.assertRaisesRegex(sqlite3.IntegrityError, "interrupted"):
            self.poll()
        state = self.store.stats()
        self.assertEqual((state["entries"], state["observations"], state["alerts"]), (0, 0, 0))
        self.assertEqual(state["logs"][0]["next_index"], 0)
        with self.store.connection() as db:
            db.execute("DROP TRIGGER synthetic_failure")
        self.assertEqual(self.poll()["entries"], 2)

    def test_stop_before_commit_keeps_cursor(self):
        original = self.client.request

        def request_and_stop(url, relative):
            result = original(url, relative)
            if "get-entry-and-proof" in url:
                self.stop.set()
            return result

        with (
            patch.object(self.client, "request", side_effect=request_and_stop),
            self.assertRaises(MonitorStopped),
        ):
            self.poll()
        self.assertEqual(self.store.stats()["entries"], 0)

    def test_killed_process_releases_lock_and_rolls_back_uncommitted_cursor(self):
        self.store.ensure_log(self.client.log, self.client.head(), 0)
        ready = self.directory / "child-ready.txt"
        code = """
import sqlite3,sys,time
from pathlib import Path
from ct_monitor_store import WorkerLock
with WorkerLock(sys.argv[1]):
 db=sqlite3.connect(sys.argv[1]);db.execute("BEGIN IMMEDIATE")
 db.execute("UPDATE logs SET next_index=1")
 Path(sys.argv[2]).write_text("ready")
 time.sleep(30)
"""
        process = subprocess.Popen(
            [sys.executable, "-c", code, str(self.store.path), str(ready)],
            cwd=ROOT,
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
        )
        try:
            deadline = time.monotonic() + 5
            while not ready.exists() and time.monotonic() < deadline:
                time.sleep(0.02)
            self.assertTrue(ready.exists())
        finally:
            process.terminate()
            process.wait(timeout=5)
        reopened = MonitorStore(self.store.path, "synthetic-test-only", "live")
        self.assertEqual(reopened.stats()["logs"][0]["next_index"], 0)
        with WorkerLock(self.store.path):
            pass

    def test_endpoint_rejects_candidate_site_and_unknown_method(self):
        with self.assertRaisesRegex(ValueError, "endpoint"):
            endpoint({**self.client.log, "url": "https://candidate.test/"}, "get-sth")
        with self.assertRaisesRegex(ValueError, "Unsupported"):
            endpoint(self.client.log, "visit-candidate")

    def test_corrupt_leaf_is_quarantined_and_counted(self):
        entries = self.engine.prepare(
            0,
            [{"leaf_input": base64.b64encode(b"bad").decode(), "extra_data": ""}],
            {"received_at_utc": "2026-01-01T00:00:00+00:00"},
        )
        self.assertEqual(entries[0]["parse_status"], "quarantined")
        self.assertEqual(entries[0]["observations"], [])


if __name__ == "__main__":
    unittest.main()
