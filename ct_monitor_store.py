"""Transactional CT checkpoints and a deduplicated operational alert queue.

This database contains triage state, never research ground-truth labels.
One transaction commits entries, observations, alerts and the next leaf index.
"""

import hashlib
import json
import os
import re
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

APPLICATION_ID = 0x44543337
ALERT_STATES = ("new", "reviewed", "uncertain")


def utcnow():
    return datetime.now(timezone.utc).isoformat()


def json_text(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def alert_id(policy, hostname, brand):
    return hashlib.sha256(f"{policy}\0{hostname}\0{brand}".encode()).hexdigest()[:24]


class WorkerLock:
    """OS-released process lock; a killed worker cannot leave a stale lease."""

    def __init__(self, database):
        self.path = Path(str(database) + ".worker.lock")
        self.file = None

    def __enter__(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        handle = self.path.open("a+b")
        if handle.seek(0, 2) == 0:
            handle.write(b"0")
            handle.flush()
        handle.seek(0)
        try:
            if os.name == "nt":
                import msvcrt

                msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl

                fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as error:
            handle.close()
            raise ValueError(
                "A worker already owns this database; stop it before starting another."
            ) from error
        self.file = handle
        return self

    def __exit__(self, *args):
        if self.file:
            self.file.seek(0)
            if os.name == "nt":
                import msvcrt

                msvcrt.locking(self.file.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                import fcntl

                fcntl.flock(self.file.fileno(), fcntl.LOCK_UN)
            self.file.close()
            self.file = None


class MonitorStore:
    def __init__(self, path, fingerprint, mode):
        if mode not in ("live", "replay"):
            raise ValueError("Unknown monitoring mode.")
        self.path, self.mode = Path(path).resolve(), mode
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.connection() as db:
            app_id = db.execute("PRAGMA application_id").fetchone()[0]
            schema_version = db.execute("PRAGMA user_version").fetchone()[0]
            occupied = db.execute(
                "SELECT COUNT(*) FROM sqlite_master WHERE type='table'"
            ).fetchone()[0]
            if app_id not in (0, APPLICATION_ID) or (app_id == 0 and occupied):
                raise ValueError("This file is not a DT037 monitoring database.")
            if schema_version not in (0, 1):
                raise ValueError("Unsupported monitoring database schema; preserve the file.")
            db.execute("PRAGMA journal_mode=WAL")
            db.executescript("""
                CREATE TABLE IF NOT EXISTS metadata(key TEXT PRIMARY KEY, value TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS logs(
                    log_id TEXT PRIMARY KEY, operator TEXT NOT NULL, definition TEXT NOT NULL,
                    first_index INTEGER NOT NULL, next_index INTEGER NOT NULL,
                    head TEXT NOT NULL, last_poll_at TEXT NOT NULL, last_error TEXT NOT NULL DEFAULT ''
                );
                CREATE TABLE IF NOT EXISTS entries(
                    log_id TEXT NOT NULL, leaf_index INTEGER NOT NULL, entry_sha256 TEXT NOT NULL,
                    parse_status TEXT NOT NULL, payload TEXT NOT NULL,
                    PRIMARY KEY(log_id,leaf_index), FOREIGN KEY(log_id) REFERENCES logs(log_id)
                );
                CREATE TABLE IF NOT EXISTS observations(
                    log_id TEXT NOT NULL, leaf_index INTEGER NOT NULL, dns_name TEXT NOT NULL,
                    domain_ascii TEXT NOT NULL, payload TEXT NOT NULL,
                    PRIMARY KEY(log_id,leaf_index,dns_name),
                    FOREIGN KEY(log_id,leaf_index) REFERENCES entries(log_id,leaf_index)
                );
                CREATE INDEX IF NOT EXISTS observations_host ON observations(domain_ascii);
                CREATE TABLE IF NOT EXISTS alerts(
                    id TEXT PRIMARY KEY, policy TEXT NOT NULL, domain_ascii TEXT NOT NULL,
                    brand TEXT NOT NULL, score REAL NOT NULL, reason TEXT NOT NULL,
                    first_seen_at TEXT NOT NULL, last_seen_at TEXT NOT NULL, occurrences INTEGER NOT NULL,
                    first_log_id TEXT NOT NULL, first_leaf_index INTEGER NOT NULL, first_dns_name TEXT NOT NULL,
                    state TEXT NOT NULL DEFAULT 'new', notes TEXT NOT NULL DEFAULT '', revision INTEGER NOT NULL DEFAULT 0,
                    UNIQUE(policy,domain_ascii,brand)
                );
                CREATE TABLE IF NOT EXISTS batches(
                    id INTEGER PRIMARY KEY, log_id TEXT NOT NULL, start_index INTEGER NOT NULL,
                    next_index INTEGER NOT NULL, entries INTEGER NOT NULL, observations INTEGER NOT NULL,
                    new_alerts INTEGER NOT NULL, committed_at TEXT NOT NULL, provenance TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS events(
                    id INTEGER PRIMARY KEY, at_utc TEXT NOT NULL, kind TEXT NOT NULL, detail TEXT NOT NULL
                );
            """)
            existing = dict(db.execute("SELECT key,value FROM metadata"))
            if existing and (
                existing.get("fingerprint") != fingerprint or existing.get("mode") != mode
            ):
                raise ValueError(
                    "Scoring inputs or replay source changed. Keep this database and choose a new monitor directory."
                )
            db.execute(f"PRAGMA application_id={APPLICATION_ID}")
            db.execute("PRAGMA user_version=1")
            db.executemany(
                "INSERT OR IGNORE INTO metadata VALUES(?,?)",
                [("fingerprint", fingerprint), ("mode", mode), ("created_at_utc", utcnow())],
            )
        self.validate_checkpoints()

    @contextmanager
    def connection(self):
        db = sqlite3.connect(self.path, timeout=5)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("PRAGMA synchronous=FULL")
        try:
            with db:
                yield db
        finally:
            db.close()

    def validate_checkpoints(self):
        """Catch accidental cursor/entry corruption before a restarted worker can skip."""
        with self.connection() as db:
            db.execute("BEGIN")
            for log in db.execute("SELECT log_id,first_index,next_index FROM logs"):
                bounds = db.execute(
                    "SELECT COUNT(*),MIN(leaf_index),MAX(leaf_index) FROM entries WHERE log_id=?",
                    (log["log_id"],),
                ).fetchone()
                expected = log["next_index"] - log["first_index"]
                if (
                    expected < 0
                    or bounds[0] != expected
                    or (
                        expected
                        and (bounds[1] != log["first_index"] or bounds[2] != log["next_index"] - 1)
                    )
                ):
                    raise ValueError(
                        "Saved cursor does not match contiguous committed entries; preserve and inspect this database."
                    )

    def get_log(self, log_id):
        with self.connection() as db:
            row = db.execute("SELECT * FROM logs WHERE log_id=?", (log_id,)).fetchone()
            return dict(row) if row else None

    def ensure_log(self, definition, head, start_index):
        with self.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                "SELECT * FROM logs WHERE log_id=?", (definition["log_id"],)
            ).fetchone()
            if row:
                previous = json.loads(row["definition"])
                if any(previous[key] != definition[key] for key in ("key", "url")):
                    raise ValueError("The saved log identity/endpoint changed.")
            else:
                if not 0 <= start_index <= head["tree_size"]:
                    raise ValueError("Invalid initial leaf index.")
                db.execute(
                    "INSERT INTO logs(log_id,operator,definition,first_index,next_index,head,last_poll_at) VALUES(?,?,?,?,?,?,?)",
                    (
                        definition["log_id"],
                        definition["operator"],
                        json_text(definition),
                        start_index,
                        start_index,
                        json_text(head),
                        utcnow(),
                    ),
                )
        return self.get_log(definition["log_id"])

    @staticmethod
    def _check_head(previous, current):
        if (
            current["tree_size"] < previous["tree_size"]
            or current["timestamp"] < previous["timestamp"]
        ):
            raise ValueError("A signed tree head went backwards; checkpoint was not advanced.")
        if (
            current["tree_size"] == previous["tree_size"]
            and current["sha256_root_hash"] != previous["sha256_root_hash"]
        ):
            raise ValueError("A root changed at the same tree size.")

    def idle(self, log_id, head):
        with self.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            old = db.execute("SELECT head FROM logs WHERE log_id=?", (log_id,)).fetchone()
            self._check_head(json.loads(old["head"]), head)
            db.execute(
                "UPDATE logs SET head=?,last_poll_at=?,last_error='' WHERE log_id=?",
                (json_text(head), utcnow(), log_id),
            )

    def commit_batch(
        self, log_id, start_index, head, entries, provenance, policy="B2", threshold=0.8
    ):
        """Atomic checkpoint; a retry of the same batch changes no alert counts."""
        if not entries or [row["leaf_index"] for row in entries] != list(
            range(start_index, start_index + len(entries))
        ):
            raise ValueError("Entries must be nonempty and contiguous.")
        stop = start_index + len(entries)
        with self.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            log = db.execute("SELECT * FROM logs WHERE log_id=?", (log_id,)).fetchone()
            if start_index < log["next_index"]:
                if stop > log["next_index"]:
                    raise ValueError("Partially overlapping batch.")
                for entry in entries:
                    stored = db.execute(
                        "SELECT entry_sha256 FROM entries WHERE log_id=? AND leaf_index=?",
                        (log_id, entry["leaf_index"]),
                    ).fetchone()
                    if not stored or stored[0] != entry["entry_sha256"]:
                        raise ValueError("A repeated leaf differs from its committed record.")
                return {"entries": 0, "observations": 0, "new_alerts": 0, "duplicate_batch": True}
            if start_index != log["next_index"] or stop > head["tree_size"]:
                raise ValueError("A batch would skip the saved cursor or exceed the signed tree.")
            self._check_head(json.loads(log["head"]), head)
            inserted_alerts, observation_count = 0, 0
            committed_at = utcnow()
            for entry in entries:
                db.execute(
                    "INSERT INTO entries VALUES(?,?,?,?,?)",
                    (
                        log_id,
                        entry["leaf_index"],
                        entry["entry_sha256"],
                        entry["parse_status"],
                        json_text(entry),
                    ),
                )
                for observation in entry["observations"]:
                    candidate = observation["normalized"]
                    db.execute(
                        "INSERT INTO observations VALUES(?,?,?,?,?)",
                        (
                            log_id,
                            entry["leaf_index"],
                            observation["dns_name"],
                            candidate["domain_ascii"],
                            json_text(observation),
                        ),
                    )
                    observation_count += 1
                    decision = observation["scores"][policy]
                    if decision["priority_score"] < threshold or decision["catalog_domain_match"]:
                        continue
                    identity = alert_id(policy, candidate["domain_ascii"], decision["brand"])
                    old = db.execute("SELECT id FROM alerts WHERE id=?", (identity,)).fetchone()
                    if old:
                        db.execute(
                            "UPDATE alerts SET last_seen_at=?,occurrences=occurrences+1 WHERE id=?",
                            (committed_at, identity),
                        )
                    else:
                        db.execute(
                            "INSERT INTO alerts(id,policy,domain_ascii,brand,score,reason,first_seen_at,last_seen_at,occurrences,first_log_id,first_leaf_index,first_dns_name) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                            (
                                identity,
                                policy,
                                candidate["domain_ascii"],
                                decision["brand"],
                                decision["priority_score"],
                                decision["reason"],
                                committed_at,
                                committed_at,
                                1,
                                log_id,
                                entry["leaf_index"],
                                observation["dns_name"],
                            ),
                        )
                        inserted_alerts += 1
            db.execute(
                "INSERT INTO batches(log_id,start_index,next_index,entries,observations,new_alerts,committed_at,provenance) VALUES(?,?,?,?,?,?,?,?)",
                (
                    log_id,
                    start_index,
                    stop,
                    len(entries),
                    observation_count,
                    inserted_alerts,
                    committed_at,
                    json_text(provenance),
                ),
            )
            db.execute(
                "UPDATE logs SET next_index=?,head=?,last_poll_at=?,last_error='' WHERE log_id=?",
                (stop, json_text(head), committed_at, log_id),
            )
            return {
                "entries": len(entries),
                "observations": observation_count,
                "new_alerts": inserted_alerts,
                "duplicate_batch": False,
            }

    def failure(self, operator, message):
        with self.connection() as db:
            db.execute("UPDATE logs SET last_error=? WHERE operator=?", (message[:2000], operator))
            db.execute(
                "INSERT INTO events(at_utc,kind,detail) VALUES(?,?,?)",
                (
                    utcnow(),
                    "poll_error",
                    json_text({"operator": operator, "error": message[:2000]}),
                ),
            )

    def stats(self):
        with self.connection() as db:
            db.execute("BEGIN")
            logs = [dict(row) for row in db.execute("SELECT * FROM logs ORDER BY operator")]
            for log in logs:
                log["head"] = json.loads(log["head"])
                log["definition"] = json.loads(log["definition"])
                log["backlog"] = max(0, log["head"]["tree_size"] - log["next_index"])
            return {
                "mode": self.mode,
                "database": str(self.path),
                "logs": logs,
                "entries": db.execute("SELECT COUNT(*) FROM entries").fetchone()[0],
                "observations": db.execute("SELECT COUNT(*) FROM observations").fetchone()[0],
                "unique_hosts": db.execute(
                    "SELECT COUNT(DISTINCT domain_ascii) FROM observations"
                ).fetchone()[0],
                "alerts": db.execute("SELECT COUNT(*) FROM alerts").fetchone()[0],
                "states": dict(db.execute("SELECT state,COUNT(*) FROM alerts GROUP BY state")),
                "parse_errors": db.execute(
                    "SELECT COUNT(*) FROM entries WHERE parse_status!='decoded'"
                ).fetchone()[0],
                "batches": [
                    dict(row)
                    for row in db.execute("SELECT * FROM batches ORDER BY id DESC LIMIT 10")
                ],
            }

    def export_public(self):
        """Consistent public evidence snapshot; private triage notes stay local."""
        with self.connection() as db:
            db.execute("BEGIN")
            logs = [dict(row) for row in db.execute("SELECT * FROM logs ORDER BY operator")]
            for log in logs:
                log["head"], log["definition"] = (
                    json.loads(log["head"]),
                    json.loads(log["definition"]),
                )
            alerts = []
            for row in db.execute("SELECT * FROM alerts ORDER BY first_seen_at,id LIMIT 1000"):
                item = {key: value for key, value in dict(row).items() if key != "notes"}
                observation = db.execute(
                    "SELECT payload FROM observations WHERE log_id=? AND leaf_index=? AND dns_name=?",
                    (row["first_log_id"], row["first_leaf_index"], row["first_dns_name"]),
                ).fetchone()
                item["first_observation"] = json.loads(observation[0])
                alerts.append(item)
            total = db.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
            return {
                "schema": 1,
                "mode": self.mode,
                "exported_at_utc": utcnow(),
                "metadata": dict(db.execute("SELECT key,value FROM metadata")),
                "logs": logs,
                "alerts": alerts,
                "total_alerts": total,
                "truncated": total > len(alerts),
                "entries": db.execute("SELECT COUNT(*) FROM entries").fetchone()[0],
                "private_notes_included": False,
                "research_labels_created": 0,
                "scope": "operational name-priority decisions and triage states, not phishing ground truth",
            }

    def list_alerts(self, state="all", offset=0, limit=50):
        if (
            state not in (*ALERT_STATES, "all")
            or not 0 <= offset <= 1_000_000
            or not 1 <= limit <= 100
        ):
            raise ValueError("Invalid alert filter/pagination.")
        where, arguments = ("", []) if state == "all" else (" WHERE state=?", [state])
        with self.connection() as db:
            db.execute("BEGIN")
            total = db.execute("SELECT COUNT(*) FROM alerts" + where, arguments).fetchone()[0]
            rows = db.execute(
                "SELECT * FROM alerts" + where + " ORDER BY first_seen_at DESC,id LIMIT ? OFFSET ?",
                [*arguments, limit, offset],
            ).fetchall()
            return {
                "total": total,
                "offset": offset,
                "limit": limit,
                "items": [dict(row) for row in rows],
            }

    def detail(self, identity):
        if not re.fullmatch(r"[0-9a-f]{24}", identity):
            raise ValueError("Invalid alert ID.")
        with self.connection() as db:
            db.execute("BEGIN")
            row = db.execute("SELECT * FROM alerts WHERE id=?", (identity,)).fetchone()
            if not row:
                raise ValueError("Unknown alert.")
            alert = dict(row)
            first = db.execute(
                "SELECT payload FROM observations WHERE log_id=? AND leaf_index=? AND dns_name=?",
                (row["first_log_id"], row["first_leaf_index"], row["first_dns_name"]),
            ).fetchone()
            alert["first_observation"] = json.loads(first[0])
            occurrences = db.execute(
                "SELECT log_id,leaf_index,payload FROM observations WHERE domain_ascii=? ORDER BY rowid DESC LIMIT 20",
                (row["domain_ascii"],),
            ).fetchall()
            alert["recent_observations"] = [
                {
                    "log_id": item["log_id"],
                    "leaf_index": item["leaf_index"],
                    **json.loads(item["payload"]),
                }
                for item in occurrences
            ]
            return alert

    def set_state(self, identity, state, notes, revision):
        if state not in ALERT_STATES or not isinstance(notes, str) or len(notes) > 2000:
            raise ValueError("Invalid triage state or notes.")
        if isinstance(revision, bool) or not isinstance(revision, int):
            raise ValueError("Invalid revision.")
        self.detail(identity)
        with self.connection() as db:
            cursor = db.execute(
                "UPDATE alerts SET state=?,notes=?,revision=revision+1 WHERE id=? AND revision=?",
                (state, notes.strip(), identity, revision),
            )
            if cursor.rowcount != 1:
                raise ValueError("This alert changed in another window. Reload before saving.")
            db.execute(
                "INSERT INTO events(at_utc,kind,detail) VALUES(?,?,?)",
                (utcnow(), "triage_state", json_text({"alert_id": identity, "state": state})),
            )
        return self.detail(identity)
