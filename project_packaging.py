"""Build a reproducible local code/demo bundle without venv or private reviews."""

import argparse
import json
import re
import shutil
import zipfile
from datetime import datetime, timezone
from pathlib import Path

from project_io import ROOT, latest_output, read_csv, sha256_file

BASE = ROOT / "outputs/results/20261209T162133_721002Z"
EXTRA_KINDS = (
    "paper_reproduction",
    "operational_evaluation",
    "ct_review_evaluation",
    "ct_review_evaluation_prospective",
    "prospective_evaluation",
    "for_presentation",
)


def verify_bundle(folder):
    folder = Path(folder).resolve()
    manifest = json.loads((folder / "BUNDLE_MANIFEST.json").read_bytes())
    for rel, digest in manifest.items():
        path = (folder / rel).resolve()
        if not path.is_relative_to(folder) or sha256_file(path) != digest:
            raise ValueError("Bundle file missing or changed: " + rel)
    return {"files_verified": len(manifest), "sha256_verified": True}


def redact_review_snapshot(source, target):
    """Keep aggregate results verifiable without exporting reviewer identities/notes."""
    private_name = "review_state_snapshot.json"
    private = source / private_name
    if not private.is_file():
        return
    source_manifest = source / "artifact_manifest.json"
    manifest = json.loads(source_manifest.read_bytes())
    omitted_digest = manifest.pop(private_name)
    if sha256_file(private) != omitted_digest:
        raise ValueError("The private review snapshot changed before packaging.")
    notice_name = "PRIVATE_REVIEW_SNAPSHOT_OMITTED.json"
    notice = {
        "omitted_file": private_name,
        "omitted_file_sha256": omitted_digest,
        "source_artifact_manifest_sha256": sha256_file(source_manifest),
        "reason": "Reviewer identifiers, notes and evidence remain in the owner's private backup.",
        "aggregate_result_files_unchanged": True,
        "manifest_scope": "privacy-filtered copy of the evaluation artifacts; original local artifacts remain intact",
    }
    (target / notice_name).write_text(json.dumps(notice, indent=2), encoding="utf-8")
    manifest[notice_name] = sha256_file(target / notice_name)
    (target / "artifact_manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")


def copy_monitor_evidence(source, target, bundle_root):
    """Flatten public HTTP artifacts for Windows; retain bytes and original paths."""
    mapping = {}
    raw_root = source / "state/live/evidence"
    if raw_root.is_dir():
        for path in sorted(raw_root.rglob("*.json")):
            digest = sha256_file(path)
            destination = target / "raw" / (digest[:12] + "-" + path.name)
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(path, destination)
            mapping[path.relative_to(ROOT).as_posix()] = {
                "packaged_file": destination.relative_to(bundle_root).as_posix(),
                "sha256": digest,
            }
    (target / "raw_source_map.json").write_text(json.dumps(mapping, indent=2), encoding="utf-8")
    source_manifest = source / "artifact_manifest.json"
    if source_manifest.exists():
        shutil.copyfile(source_manifest, target / "original_artifact_manifest.json")
    (target / "READ_PORTABLE_EVIDENCE.txt").write_text(
        "Public HTTP response bytes are unchanged. Long paths from the original run remain in JSON for provenance.\n"
        "Resolve each original path through raw_source_map.json to find its shorter file in this bundle.\n"
        "SQLite/WAL files and private triage notes are not distributed.\n",
        encoding="utf-8",
    )
    manifest = {
        p.relative_to(target).as_posix(): sha256_file(p)
        for p in sorted(target.rglob("*"))
        if p.is_file() and p.name != "artifact_manifest.json"
    }
    (target / "artifact_manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verify", type=Path)
    args = parser.parse_args()
    if args.verify:
        print(json.dumps(verify_bundle(args.verify), indent=2))
        return
    session = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S_%fZ")
    container = ROOT / "outputs/submission"
    output = container / session
    output.mkdir(parents=True)
    files = set()

    def add_file(path):
        path = Path(path).resolve()
        if not path.is_relative_to(ROOT):
            raise ValueError("Packaging path escaped the project.")
        if path.is_file() and path.name != "review_state_snapshot.json":
            files.add(path)

    def add_folder(folder):
        if folder and folder.is_dir():
            for path in folder.rglob("*"):
                if "__pycache__" not in path.parts and path.suffix != ".pyc":
                    add_file(path)

    for pattern in (
        "*.py",
        "*.cmd",
        "*.md",
        "*.toml",
        "requirements*.txt",
        "requirements*.lock",
        ".gitignore",
    ):
        for path in ROOT.glob(pattern):
            add_file(path)
    for name in ("data", "configs", "docs", "tests", "web", "paper_replication"):
        add_folder(ROOT / name)
    original_manifest = (
        ROOT / "outputs/integration_unicode/20261210T013133_428798Z/before_manifest.json"
    )
    add_file(original_manifest)
    for rel, digest in json.loads(original_manifest.read_bytes()).items():
        if rel.startswith(("data/", "outputs/")):
            path = ROOT / rel
            if sha256_file(path) != digest:
                raise ValueError("A protected original data/result file changed: " + rel)
            add_file(path)
    folders = []
    for kind in ("policy_comparison_unicode", "reference_evaluation", "reference_error_analysis"):
        add_file(BASE / kind / "latest.json")
        folders.append(latest_output(BASE / kind))
    for kind in EXTRA_KINDS:
        add_file(ROOT / "outputs" / kind / "latest.json")
        folder = latest_output(ROOT / "outputs" / kind)
        if folder:
            folders.append(folder)
    for kind in ("experiment_flow", "dataflow"):
        source = ROOT / "outputs/evidence" / kind
        add_file(source / "latest.json")
        folder = latest_output(source)
        if folder:
            folders.append(folder)
            add_file(source / (folder.name + ".verification.json"))
            if kind == "experiment_flow":
                for case in json.loads((folder / "snapshot_trace_cases.json").read_bytes()):
                    add_file(ROOT / case["stored_score_file"])
                for row in read_csv(folder / "dataflow_stage_sources.csv"):
                    add_file(ROOT / row["source_file"])
    for folder in folders:
        add_folder(folder)
    # Archived method source is needed for the pre-collection protocol hash.
    add_folder(ROOT / "outputs/source_code_archives")
    demo_root = ROOT / "outputs/demo_verification"
    demos = sorted(p for p in demo_root.iterdir() if p.is_dir()) if demo_root.exists() else []
    if demos:
        add_folder(demos[-1])
    monitor_checks = ROOT / "outputs/monitor_verification"
    add_file(monitor_checks / "latest.json")
    monitor_folder = latest_output(monitor_checks)
    if monitor_folder:
        # Public CT responses, screenshots and note-free exports only.
        # Never distribute operational SQLite/WAL files or private triage notes.
        for path in monitor_folder.iterdir():
            if (
                path.is_file()
                and path.suffix in (".json", ".png", ".csv", ".txt")
                and path.name != "artifact_manifest.json"
            ):
                add_file(path)
    for name in ("latest-tests.log", "code_quality.json", "current_validation.json"):
        add_file(ROOT / "outputs" / name)
    for path in sorted(files):
        relative = path.relative_to(ROOT)
        destination = output / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(path, destination)
    for folder in folders:
        redact_review_snapshot(folder, output / folder.relative_to(ROOT))
    if monitor_folder:
        copy_monitor_evidence(monitor_folder, output / monitor_folder.relative_to(ROOT), output)
    tests = (ROOT / "outputs/latest-tests.log").read_text(encoding="utf-8-sig")
    match = re.search(r"Ran (\d+) tests", tests)
    reviewed_folder = latest_output(ROOT / "outputs/ct_review_evaluation_prospective")
    reviewed_summary = (
        json.loads((reviewed_folder / "summary.json").read_bytes()) if reviewed_folder else {}
    )
    labels_resolved = reviewed_summary.get("all_union_cases_resolved", False)
    state = {
        "created_at_utc": datetime.now(timezone.utc).isoformat(),
        "scope": "code, frozen/public-source data, demonstration and explanations; Word/PPT deferred by student",
        "tests_passed": int(match.group(1)) if match and tests.strip().endswith("OK") else None,
        "source_files_copied": len(files),
        "private_review_stores_included": False,
        "private_operational_monitor_databases_included": False,
        "human_CT_labels_created_by_this_packager": 0,
        "CT_prospective_labels_resolved": labels_resolved,
        "remaining_external_work": []
        if labels_resolved
        else [
            "real independent review of name-brand relation; retain uncertain/disputed labels",
            "then rerun step16 and interpret quality within the specified sample",
        ],
        "not_claimed": [
            "phishing intent from score alone",
            "outperforming the paper",
            "Internet-wide accuracy",
            "attack lead time or notification delivery latency",
        ],
    }
    (output / "BUNDLE_STATUS.json").write_text(
        json.dumps(state, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    manifest = {
        p.relative_to(output).as_posix(): sha256_file(p)
        for p in sorted(output.rglob("*"))
        if p.is_file()
    }
    (output / "BUNDLE_MANIFEST.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    verification = verify_bundle(output)
    archive = Path(shutil.make_archive(str(output), "zip", root_dir=output))
    with zipfile.ZipFile(archive) as zipped:
        if zipped.testzip() is not None:
            raise ValueError("ZIP CRC check failed.")
    archive.with_suffix(".zip.sha256").write_text(
        sha256_file(archive) + "  " + archive.name + "\n", encoding="utf-8"
    )
    (container / "latest.json").write_text(
        json.dumps(
            {
                "session": session,
                "output": output.relative_to(ROOT).as_posix(),
                "zip": archive.relative_to(ROOT).as_posix(),
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    print("Bundle:", output)
    print("ZIP:", archive)
    print("Verification:", verification)
    print("Missing human labels remain missing. No Word/PPT generated in this code/demo scope.")


if __name__ == "__main__":
    main()
