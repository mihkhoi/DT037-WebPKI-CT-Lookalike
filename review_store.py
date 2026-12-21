"""Independent CT review records, kept outside immutable experiment packets.

No scoring function is used to create a label. A/B identify forms, not people.
The local journal records self-declarations; it cannot prove human independence.
"""

import hashlib
import json
import os
import tempfile
import threading
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

import idna

from project_io import ROOT, read_csv

LABELS = ("look_alike", "benign_reference", "lexical_collision", "verified_official", "uncertain")
NEGATIVE = frozenset(LABELS[1:4])
SLOTS = ("A", "B")


def digest_bytes(payload):
    return hashlib.sha256(payload).hexdigest()


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode(
        "utf-8"
    )


def default_packet(prospective=False):
    base = (
        ROOT / "outputs/prospective_evaluation"
        if prospective
        else ROOT / "outputs/results/20261209T162133_721002Z/reference_evaluation"
    )
    return ROOT / json.loads((base / "latest.json").read_bytes())["output"] / "review_packet"


def default_store(prospective=False):
    name = "reviews_prospective" if prospective else "reviews"
    return ROOT / "outputs" / name / "state.json"


class ReviewPacket:
    def __init__(self, folder):
        self.folder = Path(folder).resolve()
        manifest = json.loads((self.folder / "artifact_manifest.json").read_bytes())
        for rel, expected in manifest.items():
            path = (self.folder / rel).resolve()
            if not path.is_relative_to(self.folder) or digest_bytes(path.read_bytes()) != expected:
                raise ValueError("Review packet checksum mismatch: " + rel)
        names = ("cases.csv", "case_hosts.csv", "CT_candidate_sources.csv", "group_rankings.csv")
        self.fingerprint = digest_bytes(
            canonical({name: digest_bytes((self.folder / name).read_bytes()) for name in names})
        )
        self.cases = {row["case_id"]: row for row in read_csv(self.folder / "cases.csv")}
        self.hosts, self.sources = defaultdict(list), defaultdict(list)
        for row in read_csv(self.folder / "case_hosts.csv"):
            self.hosts[row["case_id"]].append(row)
        for row in read_csv(self.folder / "CT_candidate_sources.csv"):
            self.sources[row["case_id"]].append(row)
        self.rankings = read_csv(self.folder / "group_rankings.csv")
        for case_id, case in self.cases.items():
            if len(self.hosts[case_id]) != int(case["case_host_count"]):
                raise ValueError("Incomplete common hostname roster: " + case_id)

    def detail(self, case_id):
        if case_id not in self.cases:
            raise ValueError("Unknown case.")
        # Algorithm selections, rankings and scores are deliberately absent here.
        case = self.cases[case_id]
        return {
            "case_id": case_id,
            "brand": case["brand"],
            "registered_domain": case["registered_domain"],
            "catalogue_domain": case["catalogue_domain"],
            "host_count": int(case["case_host_count"]),
            "hosts": [
                {**row, "domain_unicode": idna.decode(row["domain_ascii"])}
                for row in self.hosts[case_id]
            ],
            "sources": self.sources[case_id],
        }


class ReviewStore:
    def __init__(self, packet, path):
        self.packet, self.path = packet, Path(path)
        self.lock = threading.RLock()

    def empty(self):
        return {
            "schema": 1,
            "packet_fingerprint": self.packet.fingerprint,
            "packet_path": str(self.packet.folder),
            "records": {},
            "events": [],
            "scope": "human self-declared review of name-brand resemblance, not phishing intent",
        }

    def load(self):
        with self.lock:
            state = json.loads(self.path.read_bytes()) if self.path.exists() else self.empty()
            if state["schema"] != 1 or state["packet_fingerprint"] != self.packet.fingerprint:
                raise ValueError(
                    "Review store belongs to a different packet; use its original packet or a new store."
                )
            previous, rebuilt = "", {}
            for event in state["events"]:
                payload = {key: value for key, value in event.items() if key != "sha256"}
                if (
                    event["previous_sha256"] != previous
                    or digest_bytes(canonical(payload)) != event["sha256"]
                ):
                    raise ValueError("Review audit chain is inconsistent.")
                previous = event["sha256"]
                record = event["record"]
                self.validate(record)
                key = record["slot"] + ":" + record["case_id"]
                if record["revision"] != rebuilt.get(key, {}).get("revision", 0) + 1:
                    raise ValueError("Review revision sequence is inconsistent.")
                rebuilt[key] = record
            if rebuilt != state["records"]:
                raise ValueError("Review records differ from their audit journal.")
            self._identities(state["records"])
            return state

    def validate(self, record):
        if record.get("slot") not in SLOTS or record.get("case_id") not in self.packet.cases:
            raise ValueError("Invalid reviewer form or case.")
        if record.get("label") not in LABELS:
            raise ValueError("Invalid label.")
        for key, minimum, maximum in (
            ("reviewer_id", 2, 80),
            ("evidence", 10, 4000),
            ("notes", 10, 4000),
        ):
            value = record.get(key)
            if not isinstance(value, str) or not minimum <= len(value.strip()) <= maximum:
                raise ValueError(f"{key}: length must be between {minimum} and {maximum}.")
        if record.get("human_declaration") is not True:
            raise ValueError(
                "A real reviewer must explicitly confirm their own independent assessment."
            )
        if record["label"] in NEGATIVE and record.get("roster_reviewed") is not True:
            raise ValueError("A negative group label requires reviewing the full hostname roster.")
        if record["label"] == "look_alike":
            allowed = {row["domain_ascii"] for row in self.packet.hosts[record["case_id"]]}
            if record.get("witness_host") not in allowed:
                raise ValueError("A positive group label needs a hostname from this case.")
        if record["label"] in ("verified_official", "benign_reference"):
            if "https://" not in record["evidence"]:
                raise ValueError(
                    "Official/reference context needs a documented HTTPS source; it is never fetched automatically."
                )

    @staticmethod
    def _identities(records):
        identities = {slot: set() for slot in SLOTS}
        for record in records.values():
            identities[record["slot"]].add(record["reviewer_id"].strip().casefold())
        if any(len(values) > 1 for values in identities.values()):
            raise ValueError("Each form must have one consistent reviewer ID.")
        if identities["A"] & identities["B"]:
            raise ValueError("The same reviewer cannot be counted as both A and B.")

    def save(self, incoming):
        allowed = (
            "slot",
            "case_id",
            "label",
            "reviewer_id",
            "evidence",
            "notes",
            "witness_host",
            "roster_reviewed",
            "human_declaration",
        )
        record = {
            key: incoming.get(
                key, "" if key not in ("roster_reviewed", "human_declaration") else False
            )
            for key in allowed
        }
        for key in ("reviewer_id", "evidence", "notes", "witness_host"):
            if isinstance(record[key], str):
                record[key] = record[key].strip()
        self.validate(record)
        with self.lock:
            state = self.load()
            key = record["slot"] + ":" + record["case_id"]
            revision = state["records"].get(key, {}).get("revision", 0)
            expected = incoming.get("expected_revision")
            if isinstance(expected, bool) or not isinstance(expected, int) or expected != revision:
                raise ValueError("The form changed in another window. Reload it before saving.")
            record.update(
                revision=revision + 1, saved_at_utc=datetime.now(timezone.utc).isoformat()
            )
            proposed = {**state["records"], key: record}
            self._identities(proposed)
            event = {
                "previous_sha256": state["events"][-1]["sha256"] if state["events"] else "",
                "record": record,
            }
            event["sha256"] = digest_bytes(canonical(event))
            state["events"].append(event)
            state["records"] = proposed
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile(
                "w", encoding="utf-8", dir=self.path.parent, suffix=".tmp", delete=False
            ) as file:
                temporary = Path(file.name)
                json.dump(state, file, ensure_ascii=False, indent=2)
                file.flush()
                os.fsync(file.fileno())
            try:
                os.replace(temporary, self.path)
            finally:
                temporary.unlink(missing_ok=True)
            return record

    def own_records(self, slot):
        if slot not in SLOTS:
            raise ValueError("Invalid reviewer form.")
        return {
            row["case_id"]: row for row in self.load()["records"].values() if row["slot"] == slot
        }


def consensus_records(packet, state):
    rows = []
    for case_id, case in packet.cases.items():
        a, b = (state["records"].get(slot + ":" + case_id) for slot in SLOTS)
        relevance, category = None, "missing_review"
        if a and b:
            if "uncertain" in (a["label"], b["label"]):
                category = "uncertain"
            elif a["label"] == b["label"]:
                relevance = int(a["label"] == "look_alike")
                category = a["label"]
            else:
                category = "disagreement"
        rows.append(
            {
                "case_id": case_id,
                "brand": case["brand"],
                "registered_domain": case["registered_domain"],
                "label_A": a["label"] if a else "",
                "label_B": b["label"] if b else "",
                "relevance": relevance,
                "status": category,
            }
        )
    return rows
