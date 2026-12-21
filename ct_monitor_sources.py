"""Bounded public CT HTTP transport and authenticated archived replay input."""

import hashlib
import json
import time
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from ct_consistency import verify_consistency
from ct_evidence_utils import verify_inclusion, verify_log_id, verify_sth
from ct_monitor_store import utcnow
from project_io import ROOT, sha256_file

CATALOG_URL = "https://www.gstatic.com/ct/log_list/v3/log_list.json"
SELECTED_LOGS = {
    "Google": "Google Argon2026h2",
    "Cloudflare": "Cloudflare Nimbus2026",
    "DigiCert": "DigiCert Wyvern2026h2",
}
API_HOSTS = {
    "Google": "ct.googleapis.com",
    "Cloudflare": "ct.cloudflare.com",
    "DigiCert": "wyvern.ct.digicert.com",
}


def path_reference(path):
    path = Path(path).resolve()
    return path.relative_to(ROOT).as_posix() if path.is_relative_to(ROOT) else str(path)


class MonitorStopped(Exception):
    """A requested stop, not a source/data failure."""


class NoRedirects(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ValueError("CT monitoring does not follow redirects to another endpoint.")


def validate_log(log):
    address = urlsplit(log["url"])
    if (
        address.scheme != "https"
        or address.hostname != API_HOSTS.get(log["operator"])
        or address.username
        or address.password
        or address.port not in (None, 443)
        or address.query
        or address.fragment
    ):
        raise ValueError("Unexpected public CT endpoint.")
    verify_log_id(log["key"], log["log_id"])


def endpoint(log, method, **parameters):
    validate_log(log)
    if method not in ("get-sth", "get-entries", "get-entry-and-proof", "get-sth-consistency"):
        raise ValueError("Unsupported CT API method.")
    query = "?" + urlencode(parameters) if parameters else ""
    return log["url"].rstrip("/") + "/ct/v1/" + method + query


def verify_head_progress(previous, current, proof=None):
    if current["timestamp"] < previous["timestamp"] or current["tree_size"] < previous["tree_size"]:
        raise ValueError("A signed tree head went backwards.")
    if not verify_consistency(
        previous["tree_size"],
        current["tree_size"],
        previous["sha256_root_hash"],
        current["sha256_root_hash"],
        proof or [],
    ):
        raise ValueError("Signed tree heads are not consistent; cursor remains unchanged.")


def verify_entry_proof(log, head, index, entry, proof):
    verify_sth(head, log["key"])
    if proof["leaf_input"] != entry["leaf_input"] or proof["extra_data"] != entry["extra_data"]:
        raise ValueError("Proof endpoint returned a different CT entry.")
    if not verify_inclusion(
        entry["leaf_input"], index, head["tree_size"], proof["audit_path"], head["sha256_root_hash"]
    ):
        raise ValueError("CT leaf inclusion proof failed.")


class PublicCTClient:
    def __init__(self, evidence_dir, stop_event, timeout=10):
        self.folder = Path(evidence_dir)
        self.stop_event, self.timeout = stop_event, timeout
        self.opener = build_opener(NoRedirects())

    def request(self, url, relative):
        address = urlsplit(url)
        allowed = {"www.gstatic.com", *API_HOSTS.values()}
        if (
            address.scheme != "https"
            or address.hostname not in allowed
            or address.username
            or address.password
            or address.port not in (None, 443)
        ):
            raise ValueError("Only configured public CT HTTPS endpoints are allowed.")
        if address.hostname == "www.gstatic.com" and url != CATALOG_URL:
            raise ValueError("Unexpected log-list URL.")
        destination = (self.folder / relative).resolve()
        if not destination.is_relative_to(self.folder.resolve()):
            raise ValueError("Evidence path escaped its session.")
        requested_at, started = utcnow(), time.perf_counter()
        for attempt in range(3):
            if self.stop_event.is_set():
                raise MonitorStopped()
            try:
                request = Request(
                    url, headers={"User-Agent": "DT037-local-monitor/1.0 public-CT-only"}
                )
                with self.opener.open(request, timeout=self.timeout) as response:
                    status = response.status
                    payload = response.read(16 * 1024 * 1024 + 1)
                    received_perf, received_at = time.perf_counter(), utcnow()
                    headers = {
                        key: response.headers.get(key)
                        for key in ("ETag", "Last-Modified", "Content-Type")
                    }
                break
            except HTTPError as error:
                code, retry = error.code, error.headers.get("Retry-After", "2")
                error.close()
                if code not in (429, 500, 502, 503, 504) or attempt == 2:
                    raise
                delay = max(1.0, float(retry))
                if delay > 10:
                    raise ValueError(
                        "CT endpoint requested a longer pause; retry in a later cycle."
                    ) from None
                if self.stop_event.wait(delay):
                    raise MonitorStopped() from None
        if len(payload) > 16 * 1024 * 1024:
            raise ValueError("CT response exceeds the evidence size limit.")
        value = json.loads(payload)
        if not isinstance(value, dict):
            raise ValueError("Expected a CT JSON object.")
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(payload)
        metadata = {
            "status": status,
            "source_url": url,
            "requested_at_utc": requested_at,
            "retrieved_at_utc": received_at,
            "sha256": hashlib.sha256(payload).hexdigest(),
            "bytes": len(payload),
            "request_seconds_including_retries": received_perf - started,
            "attempts": attempt + 1,
            "headers": headers,
            "source_file": path_reference(destination),
        }
        destination.with_suffix(".metadata.json").write_text(
            json.dumps(metadata, indent=2), encoding="utf-8"
        )
        return value, metadata, received_perf

    def usable_logs(self):
        catalog, metadata, _ = self.request(CATALOG_URL, "log_list.json")
        selected, skipped = [], []
        for operator in catalog["operators"]:
            for log in operator.get("logs", []):
                if SELECTED_LOGS.get(operator["name"]) != log["description"]:
                    continue
                source = {
                    **log,
                    "operator": operator["name"],
                    "state_name": next(iter(log.get("state", {})), "unknown"),
                }
                validate_log(source)
                (selected if source["state_name"] == "usable" else skipped).append(source)
        if not selected:
            raise ValueError(
                "No configured log is currently usable; use archived replay or inspect the catalogue."
            )
        return selected, skipped, metadata


class ArchivedCTSource:
    def __init__(self, folder):
        self.folder = Path(folder).resolve()
        self.manifest = json.loads((self.folder / "artifact_manifest.json").read_bytes())
        for relative, digest in self.manifest.items():
            path = (self.folder / relative).resolve()
            if not path.is_relative_to(self.folder) or sha256_file(path) != digest:
                raise ValueError("Archived CT evidence changed: " + relative)
        config = json.loads((self.folder / "capture_config.json").read_bytes())
        for relative, digest in config["local_input_sha256"].items():
            path = (ROOT / relative).resolve()
            if not path.is_relative_to(ROOT) or sha256_file(path) != digest:
                raise ValueError("Archived replay requires its frozen scoring inputs: " + relative)
        self.logs = {
            log["operator"]: log
            for log in json.loads((self.folder / "selected_logs.json").read_bytes())
        }
        for log in self.logs.values():
            validate_log(log)
        self.batches = json.loads((self.folder / "batches.json").read_bytes())
        self.fingerprint = sha256_file(self.folder / "artifact_manifest.json")

    def archive_path(self, relative):
        path = (self.folder / relative).resolve()
        if (
            not path.is_relative_to(self.folder)
            or path.relative_to(self.folder).as_posix() not in self.manifest
        ):
            raise ValueError("Archived batch references an unmanifested/outside file.")
        return path

    def read_batch(self, batch):
        log = self.logs[batch["operator"]]
        entries_path = self.archive_path(batch["entries_file"])
        entries = json.loads(entries_path.read_bytes())["entries"]
        metadata = json.loads(entries_path.with_suffix(".metadata.json").read_bytes())
        if (
            metadata["sha256"] != sha256_file(entries_path)
            or len(entries) != batch["entries_received"]
        ):
            raise ValueError("Archived CT response metadata disagrees with its batch.")
        head = json.loads(self.archive_path(batch["sth_file"]).read_bytes())
        verify_sth(head, log["key"])
        proof = json.loads(self.archive_path(batch["proof_file"]).read_bytes())
        index = batch["proved_leaf_index"]
        verify_entry_proof(log, head, index, entries[index - batch["start_index"]], proof)
        provenance = {
            **metadata,
            "mode": "replay",
            "source_file": path_reference(entries_path),
            "start_index": batch["start_index"],
            "entry_count": len(entries),
            "sth_file": path_reference(self.archive_path(batch["sth_file"])),
            "sth_signature_verified": True,
            "proof_files": {str(index): path_reference(self.archive_path(batch["proof_file"]))},
            "proved_indices": [index],
            "consistency_status": "not_available_in_archived_capture",
            "source_capture": str(self.folder),
        }
        return log, head, entries, provenance
