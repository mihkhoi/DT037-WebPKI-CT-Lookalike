"""Resumable CT ingestion using the existing five frozen ranking policies.

Network replay and live polling share parsing/scoring/transaction code. The
operational queue remains separate from independently labelled experiments.
"""

import hashlib
import json
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

from ct_evidence_utils import decode_leaf, verify_sth
from ct_monitor_sources import (
    ArchivedCTSource,
    MonitorStopped,
    PublicCTClient,
    endpoint,
    verify_entry_proof,
    verify_head_progress,
)
from ct_monitor_store import MonitorStore, WorkerLock, json_text, utcnow
from domain_utils import normalize_domain
from project_io import ROOT, sha256_file


def load_config():
    config = json.loads((ROOT / "configs/ct_monitor.json").read_bytes())
    if config["schema"] != 1 or config["alert_policy"] != "B2" or config["threshold"] != 0.8:
        raise ValueError("The monitor uses the existing B2 policy at the frozen threshold 0.8.")
    for key in ("initial_tail", "batch_size"):
        value = config[key]
        if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 128:
            raise ValueError("Invalid bounded CT batch size.")
    if (
        not 2 <= config["poll_interval_seconds"] <= 60
        or not 1 <= config["request_timeout_seconds"] <= 20
    ):
        raise ValueError("Invalid CT polling interval/timeout.")
    if not 0 <= config["replay_pause_seconds"] <= 5:
        raise ValueError("Invalid replay pacing.")
    return config


class MonitorEngine:
    def __init__(self, config):
        if not (ROOT / "data/raw/unicode/confusables.txt").is_file():
            raise FileNotFoundError(
                "Frozen Unicode inputs are required; monitoring will not download replacements."
            )
        from scoring_unicode_utils import POLICIES, load_brands, score_candidate

        self.config, self.policies = config, POLICIES
        self.brands, self.score = load_brands(ROOT / "data/brands.csv"), score_candidate
        paths = (
            "domain_utils.py",
            "scoring_utils.py",
            "scoring_unicode_utils.py",
            "ct_evidence_utils.py",
            "data/brands.csv",
            "data/raw/public_suffix_list.dat",
            "data/raw/unicode/confusables.txt",
            "requirements-lock.txt",
        )
        self.scoring_inputs = {path: sha256_file(ROOT / path) for path in paths}

    def fingerprint(self, replay_source=None):
        value = {
            "inputs": self.scoring_inputs,
            "policy": self.config["alert_policy"],
            "threshold": self.config["threshold"],
            "replay_source": replay_source,
        }
        return hashlib.sha256(json_text(value).encode()).hexdigest()

    def assert_inputs_unchanged(self):
        for relative, digest in self.scoring_inputs.items():
            if sha256_file(ROOT / relative) != digest:
                raise ValueError(
                    "Scoring inputs changed while monitoring; stop and use a separate database: "
                    + relative
                )

    def prepare(self, start, raw_entries, provenance, received_perf=None):
        """Parse committed leaf identities; quarantine parse errors without hiding them."""
        received_perf = time.perf_counter() if received_perf is None else received_perf
        records = []
        for offset, raw in enumerate(raw_entries):
            index = start + offset
            record = {
                "leaf_index": index,
                "entry_sha256": hashlib.sha256(json_text(raw).encode()).hexdigest(),
                "parse_status": "decoded",
                "observations": [],
                "normalization_errors": [],
            }
            try:
                decoded = decode_leaf(raw)
                record.update(
                    {
                        key: decoded[key]
                        for key in ("ct_timestamp_utc", "entry_type", "identity_source")
                    }
                )
                record["raw_dns_names"] = decoded["dns_names"]
            except (ValueError, TypeError, KeyError, IndexError, OverflowError) as error:
                record.update(parse_status="quarantined", error=f"{type(error).__name__}: {error}")
                records.append(record)
                continue
            for name in dict.fromkeys(decoded["dns_names"]):
                try:
                    candidate = normalize_domain(name)
                    scores = {
                        policy: self.score(candidate, self.brands, policy)
                        for policy in self.policies
                    }
                except ValueError as error:
                    record["normalization_errors"].append({"dns_name": name, "error": str(error)})
                    continue
                record["observations"].append(
                    {
                        "dns_name": name,
                        "normalized": candidate,
                        "scores": scores,
                        "ct_timestamp_utc": decoded["ct_timestamp_utc"],
                        "received_at_utc": provenance["received_at_utc"],
                        "scored_at_utc": utcnow(),
                        "receive_to_score_seconds": time.perf_counter() - received_perf,
                        "provenance": {
                            **provenance,
                            "leaf_index": index,
                            "leaf_inclusion_verified": index
                            in provenance.get("proved_indices", []),
                        },
                    }
                )
            records.append(record)
        return records

    def alerted_indices(self, entries):
        policy, threshold = self.config["alert_policy"], self.config["threshold"]
        return {
            entry["leaf_index"]
            for entry in entries
            for observation in entry["observations"]
            if observation["scores"][policy]["priority_score"] >= threshold
            and not observation["scores"][policy]["catalog_domain_match"]
        }

    def replay(self, store, source, stop, steps, progress):
        committed = 0
        for batch in source.batches:
            if stop.is_set():
                raise MonitorStopped()
            log, head, raw, original = source.read_batch(batch)
            self.assert_inputs_unchanged()
            store.ensure_log(log, head, batch["start_index"])
            provenance = {
                **original,
                "received_at_utc": utcnow(),
                "original_retrieved_at_utc": original["retrieved_at_utc"],
                "timing_scope": "offline replay processing, not original network/issuance delay",
            }
            entries = self.prepare(batch["start_index"], raw, provenance)
            if stop.is_set():
                raise MonitorStopped()
            result = store.commit_batch(
                log["log_id"], batch["start_index"], head, entries, provenance
            )
            progress(log["operator"], result)
            if not result["duplicate_batch"]:
                committed += 1
                if steps and committed >= steps:
                    return "paused"
                if stop.wait(self.config["replay_pause_seconds"]):
                    raise MonitorStopped()
        return "replay_complete"

    def live(self, store, client, stop, cycles, progress):
        logs, skipped, catalog = client.usable_logs()
        progress(
            "catalogue",
            {
                "skipped_logs": [log["operator"] + ":" + log["state_name"] for log in skipped],
                "catalogue_file": catalog["source_file"],
            },
        )
        cycle = 0
        while not stop.is_set():
            cycle += 1
            for log in logs:
                if stop.is_set():
                    raise MonitorStopped()
                self.assert_inputs_unchanged()
                tag = f"{cycle}-{log['operator'][:3]}-{uuid.uuid4().hex[:8]}"
                try:
                    result = self.poll_log(store, client, log, tag, stop)
                    progress(log["operator"], result)
                except MonitorStopped:
                    raise
                except Exception as error:
                    # A failed network/crypto/transaction batch never moves its cursor.
                    store.failure(log["operator"], f"{type(error).__name__}: {error}")
                    progress(log["operator"], {"error": f"{type(error).__name__}: {error}"})
            if cycles and cycle >= cycles:
                return "paused"
            if stop.wait(self.config["poll_interval_seconds"]):
                raise MonitorStopped()
        return "stopped"

    def poll_log(self, store, client, log, tag, stop):
        head, head_metadata, _ = client.request(endpoint(log, "get-sth"), tag + "/sth.json")
        verify_sth(head, log["key"])
        saved = store.get_log(log["log_id"])
        had_previous = saved is not None
        consistency_file = None
        if saved:
            previous = json.loads(saved["head"])
            verify_sth(previous, log["key"])
            proof = []
            if head["tree_size"] > previous["tree_size"]:
                response, consistency_meta, _ = client.request(
                    endpoint(
                        log,
                        "get-sth-consistency",
                        first=previous["tree_size"],
                        second=head["tree_size"],
                    ),
                    tag + "/consistency.json",
                )
                proof = response["consistency"]
                consistency_file = consistency_meta["source_file"]
            verify_head_progress(previous, head, proof)
        else:
            start = max(0, head["tree_size"] - self.config["initial_tail"])
            saved = store.ensure_log(log, head, start)
        start = saved["next_index"]
        if start >= head["tree_size"]:
            store.idle(log["log_id"], head)
            return {"entries": 0, "observations": 0, "new_alerts": 0, "idle": True}
        end = min(head["tree_size"] - 1, start + self.config["batch_size"] - 1)
        response, metadata, received_perf = client.request(
            endpoint(log, "get-entries", start=start, end=end), tag + "/entries.json"
        )
        raw = response["entries"]
        if not isinstance(raw, list) or not 0 < len(raw) <= end - start + 1:
            raise ValueError("CT API returned an invalid batch size.")
        provenance = {
            **metadata,
            "mode": "live",
            "received_at_utc": metadata["retrieved_at_utc"],
            "original_retrieved_at_utc": metadata["retrieved_at_utc"],
            "sth_file": head_metadata["source_file"],
            "sth_signature_verified": True,
            "start_index": start,
            "entry_count": len(raw),
            "consistency_status": "verified" if had_previous else "initial_signed_head",
            "previous_head": json.loads(saved["head"]) if had_previous else None,
            "consistency_file": consistency_file,
            "proved_indices": [],
            "proof_files": {},
        }
        entries = self.prepare(start, raw, provenance, received_perf)
        # Prove every alerted leaf, plus one representative even for an empty queue.
        indices = sorted(self.alerted_indices(entries) | {start})
        for index in indices:
            proof, proof_meta, _ = client.request(
                endpoint(log, "get-entry-and-proof", leaf_index=index, tree_size=head["tree_size"]),
                tag + f"/proof-{index}.json",
            )
            verify_entry_proof(log, head, index, raw[index - start], proof)
            provenance["proved_indices"].append(index)
            provenance["proof_files"][str(index)] = proof_meta["source_file"]
        if stop.is_set():
            raise MonitorStopped()
        provenance["evidence_ready_at_utc"] = utcnow()
        provenance["receive_to_evidence_ready_seconds"] = time.perf_counter() - received_perf
        for entry in entries:
            for observation in entry["observations"]:
                observation["provenance"] = {
                    **provenance,
                    "leaf_index": entry["leaf_index"],
                    "leaf_inclusion_verified": entry["leaf_index"] in indices,
                }
        return store.commit_batch(log["log_id"], start, head, entries, provenance)


class MonitorService:
    """One background worker per application; OS lock covers other processes."""

    def __init__(self, directory=None, config=None):
        self.directory = Path(directory or ROOT / "outputs/ct_monitor").resolve()
        self.config = config or load_config()
        self.engine = MonitorEngine(self.config)
        self.lock, self.stop_event = threading.RLock(), threading.Event()
        self.thread, self.stores = None, {}
        self.runtime = {"running": False, "phase": "not_started", "mode": None}

    def source(self):
        folder = (ROOT / self.config["replay_capture"]).resolve()
        if not folder.is_relative_to(ROOT):
            raise ValueError("Replay source must stay within the project.")
        return ArchivedCTSource(folder)

    def store(self, mode):
        if mode not in ("live", "replay"):
            raise ValueError("Unknown monitoring mode.")
        with self.lock:
            if mode not in self.stores:
                source_hash = self.source().fingerprint if mode == "replay" else None
                fingerprint = self.engine.fingerprint(source_hash)
                self.stores[mode] = MonitorStore(
                    self.directory / mode / "monitor.sqlite3", fingerprint, mode
                )
            return self.stores[mode]

    def status(self, mode="replay"):
        data = self.store(mode).stats()
        with self.lock:
            return {
                **data,
                "worker": dict(self.runtime),
                "policy": self.config["alert_policy"],
                "threshold": self.config["threshold"],
                "replay_capture": self.config["replay_capture"],
                "triage_is_not_research_ground_truth": True,
            }

    def start(self, mode, once=False):
        if not isinstance(once, bool):
            raise ValueError("The once flag must be Boolean.")
        store = self.store(mode)
        with self.lock:
            if self.thread and self.thread.is_alive():
                raise ValueError(
                    "A monitoring worker is already running. Stop it before starting another."
                )
            self.stop_event.clear()
            self.runtime = {
                "running": True,
                "phase": "starting",
                "mode": mode,
                "started_at_utc": utcnow(),
                "entries_this_run": 0,
                "new_alerts_this_run": 0,
                "duplicate_batches_this_run": 0,
                "errors_this_run": 0,
            }
            self.thread = threading.Thread(
                target=self._run, args=(mode, store, once), daemon=True, name="dt037-ct-monitor"
            )
            self.thread.start()
        return self.status(mode)

    def _progress(self, operator, result):
        with self.lock:
            self.runtime.update(phase="running", last_operator=operator, last_result=result)
            self.runtime["entries_this_run"] += result.get("entries", 0)
            self.runtime["new_alerts_this_run"] += result.get("new_alerts", 0)
            self.runtime["duplicate_batches_this_run"] += int(result.get("duplicate_batch", False))
            if "skipped_logs" in result:
                self.runtime["skipped_logs"] = result["skipped_logs"]
            if "error" in result:
                self.runtime["errors_this_run"] += 1
                self.runtime["last_error"] = result["error"]

    def _run(self, mode, store, once):
        phase = "stopped"
        try:
            with WorkerLock(store.path):
                if mode == "replay":
                    phase = self.engine.replay(
                        store, self.source(), self.stop_event, 1 if once else None, self._progress
                    )
                else:
                    session = (
                        datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S_") + uuid.uuid4().hex[:4]
                    )
                    client = PublicCTClient(
                        self.directory / "live/evidence" / session,
                        self.stop_event,
                        self.config["request_timeout_seconds"],
                    )
                    phase = self.engine.live(
                        store, client, self.stop_event, 1 if once else None, self._progress
                    )
        except MonitorStopped:
            phase = "stopped"
        except Exception as error:
            phase = "error"
            store.failure("worker", f"{type(error).__name__}: {error}")
            with self.lock:
                self.runtime["error"] = f"{type(error).__name__}: {error}"
        finally:
            with self.lock:
                if phase == "paused" and self.runtime.get("errors_this_run"):
                    phase = "paused_with_errors"
                self.runtime.update(running=False, phase=phase, finished_at_utc=utcnow())

    def stop(self, wait=False):
        self.stop_event.set()
        with self.lock:
            if self.thread and self.thread.is_alive():
                self.runtime["phase"] = "stopping"
            thread = self.thread
        if wait and thread:
            thread.join(timeout=self.config["request_timeout_seconds"] + 2)
        return {"stop_requested": True}
