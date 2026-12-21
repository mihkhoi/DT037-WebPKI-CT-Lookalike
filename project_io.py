"""Small shared helpers for paths, tabular input and artifact checksums."""

import csv
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def read_csv(path):
    with Path(path).open(encoding="utf-8-sig", newline="") as file:
        return list(csv.DictReader(file))


def sha256_file(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def latest_output(container):
    pointer = Path(container) / "latest.json"
    return ROOT / json.loads(pointer.read_bytes())["output"] if pointer.exists() else None
