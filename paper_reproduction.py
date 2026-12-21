"""Selective reproduction of Table 2 voting rules on archived public notices.

The paper studies institutions, not a look-alike classifier. Published aggregate
counts and a small independently recomputed notice subset are kept separate.
"""

import csv
import json
import re
import time
from collections import Counter
from datetime import datetime, timezone
from html.parser import HTMLParser
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

from project_io import ROOT, read_csv
from project_io import sha256_file as sha

SOURCE = ROOT / "paper_replication"
ORDER = ((True, True), (True, False), (False, True), (False, False))


class PageText(HTMLParser):
    def __init__(self):
        super().__init__()
        self.parts = []

    def handle_data(self, data):
        self.parts.append(data)


def voting_result(ca_yes, ca_no, browser_yes, browser_no, quorum):
    for value in (ca_yes, ca_no, browser_yes, browser_no):
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise ValueError("Vote counts must be nonnegative integers.")
    if not isinstance(quorum, bool):
        raise ValueError("Quorum must be a separately documented Boolean input.")
    ca_met = ca_yes + ca_no > 0 and 3 * ca_yes >= 2 * (ca_yes + ca_no)
    browser_met = browser_yes > browser_no
    return {
        "ca_met": ca_met,
        "browser_met": browser_met,
        "passed": quorum and ca_met and browser_met,
    }


def verify_and_compute(source=SOURCE):
    manifest = json.loads((source / "sources_manifest.json").read_bytes())
    documents = {row["ballot"]: row for row in manifest["documents"]}
    for item in [manifest["paper"], *documents.values()]:
        path = (source / item["file"]).resolve()
        if not path.is_relative_to(source.resolve()) or sha(path) != item["sha256"]:
            raise ValueError("Paper/notices checksum mismatch: " + item["file"])
    ballots = read_csv(source / "ballots_2016.csv")
    if len({r["ballot"] for r in ballots}) != len(ballots):
        raise ValueError("Duplicate ballot IDs.")
    counts, results = Counter(), []
    for ballot in ballots:
        evidence = documents[ballot["ballot"]]
        if ballot["source"] != evidence["url"]:
            raise ValueError("Ballot URL does not match source manifest.")
        parser = PageText()
        parser.feed((source / evidence["file"]).read_text(encoding="utf-8"))
        text = " ".join(" ".join(parser.parts).split())
        start = re.search(rf"Voting on Ballot {ballot['ballot']}\b", text)
        if not start:
            raise ValueError("Missing vote result notice.")
        result_text = text[start.start() : start.start() + 900]
        for prefix, category in (("ca", "CAs"), ("browser", "Browsers")):
            match = re.search(
                rf"From the {category}.*?(\d+|zero) YES votes?.*?(\d+|zero) NO votes?.*?(\d+|zero) Abstention",
                result_text,
                re.I,
            )
            observed = (
                [0 if value.lower() == "zero" else int(value) for value in match.groups()]
                if match
                else None
            )
            recorded = [int(ballot[f"{prefix}_{kind}"]) for kind in ("yes", "no", "abstain")]
            if observed != recorded:
                raise ValueError("Vote transcription mismatch: " + ballot["ballot"])
        if ballot["quorum"] not in ("0", "1") or ballot["published_pass"] not in ("0", "1"):
            raise ValueError("Invalid published status.")
        quorum = ballot["quorum"] == "1"
        if bool(re.search(r"quorum was not met", result_text, re.I)) and quorum:
            raise ValueError("Quorum status contradicts notice.")
        result = voting_result(
            *(int(ballot[k]) for k in ("ca_yes", "ca_no", "browser_yes", "browser_no")), quorum
        )
        if result["passed"] != (ballot["published_pass"] == "1"):
            raise ValueError("Computed result differs from published notice.")
        if quorum:
            counts[result["browser_met"], result["ca_met"]] += 1
        results.append(
            {
                **ballot,
                **result,
                "source_sha256": evidence["sha256"],
                "quorum_scope": "transcribed published status; full membership-history denominator not reconstructed",
            }
        )
    paper = {
        (r["browser_threshold"] == "met", r["ca_threshold"] == "met"): int(r["ballots"])
        for r in read_csv(source / "table2.csv")
    }
    if tuple(paper[k] for k in ORDER) != (167, 7, 8, 4):
        raise ValueError("Published Table 2 transcription differs from verified PDF p12.")
    return results, counts, paper


def main():
    started = time.perf_counter()
    runs = []
    for index in range(3):
        begin = time.perf_counter()
        ballots, counts, paper = verify_and_compute()
        runs.append(
            {
                "run": index + 1,
                "seconds": time.perf_counter() - begin,
                "subset_matrix": [counts[k] for k in ORDER],
                "notice_results_verified": len(ballots),
            }
        )
    session = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S_%fZ")
    container = ROOT / "outputs/paper_reproduction"
    output = container / session
    output.mkdir(parents=True)
    matrix = [
        {
            "browser_threshold": "met" if b else "not_met",
            "ca_threshold": "met" if c else "not_met",
            "published_paper_count": paper[b, c],
            "public_notice_subset_count": counts[b, c],
        }
        for b, c in ORDER
    ]
    for name, rows in (("verified_ballot_results.csv", ballots), ("table2_comparison.csv", matrix)):
        with (output / name).open("w", encoding="utf-8-sig", newline="") as file:
            writer = csv.DictWriter(file, fieldnames=list(rows[0]))
            writer.writeheader()
            writer.writerows(rows)
    summary = {
        "paper_doi": "10.1093/cybsec/tyaf018",
        "paper_pdf_sha256": sha(SOURCE / "sources/tyaf018.pdf"),
        "paper_table_page": 12,
        "paper_ballots_considered": 209,
        "paper_quorum_ballots": sum(paper.values()),
        "paper_matrix": [paper[k] for k in ORDER],
        "subset_notices": len(ballots),
        "subset_quorum": sum(counts.values()),
        "subset_matrix": [counts[k] for k in ORDER],
        "subset_period": "February–August 2016 convenience subset",
        "paper_table_period": "January 2014–July 2023",
        "runs": runs,
        "elapsed_seconds": time.perf_counter() - started,
        "full_paper_dataset_reproduced": False,
        "scope": "selective method reproduction; published aggregates are a separate input, not a reproduced raw dataset",
        "source_manifest_sha256": sha(SOURCE / "sources_manifest.json"),
        "script_sha256": sha(Path(__file__)),
    }
    (output / "summary.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    fig, axes = plt.subplots(1, 2, figsize=(10, 4.2))
    for ax, values, title in (
        (axes[0], paper, "Published Table 2 · n=186"),
        (axes[1], counts, "Recomputed public subset · n=9"),
    ):
        array = [
            [values[True, True], values[True, False]],
            [values[False, True], values[False, False]],
        ]
        ax.imshow(array, cmap="Blues")
        ax.set_xticks([0, 1], ["CA threshold met", "CA not met"])
        ax.set_yticks([0, 1], ["Browser met", "Browser not met"])
        ax.set_title(title, fontsize=12)
        for y in range(2):
            for x in range(2):
                ax.text(
                    x,
                    y,
                    array[y][x],
                    ha="center",
                    va="center",
                    fontsize=21,
                    color="white" if x == y == 0 else "#153b5d",
                )
    fig.suptitle("Same voting rules, different datasets and periods", fontsize=15)
    fig.tight_layout()
    fig.savefig(output / "paper_table2_selective_reproduction.png", dpi=180)
    plt.close(fig)
    manifest = {p.name: sha(p) for p in output.iterdir() if p.is_file()}
    (output / "artifact_manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    (container / "latest.json").write_text(
        json.dumps({"session": session, "output": output.relative_to(ROOT).as_posix()}, indent=2),
        encoding="utf-8",
    )
    print("Paper Table 2:", summary["paper_matrix"], "| public subset:", summary["subset_matrix"])
    print("Three verified reruns; not three independent datasets. Output:", output)


if __name__ == "__main__":
    main()
