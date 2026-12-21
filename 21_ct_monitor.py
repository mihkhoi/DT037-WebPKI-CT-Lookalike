"""Run the same monitoring engine as the UI, or inspect/export its checkpoint."""

import argparse
import json
import time
from pathlib import Path

from ct_monitor import MonitorService
from ct_monitor_store import utcnow
from project_io import ROOT, sha256_file


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("replay", "live", "status", "export"))
    parser.add_argument("--mode", choices=("replay", "live"), default="replay")
    parser.add_argument(
        "--once", action="store_true", help="One new replay batch or one live cycle."
    )
    parser.add_argument("--directory", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--json", action="store_true", help="Print full machine-readable status.")
    args = parser.parse_args()
    service = MonitorService(args.directory)
    mode = args.action if args.action in ("live", "replay") else args.mode
    if args.action == "export":
        output = args.output or ROOT / "outputs/monitor_exports" / (
            utcnow().replace(":", "-") + ".json"
        )
        output.parent.mkdir(parents=True, exist_ok=True)
        if output.exists():
            raise ValueError("Refusing to overwrite an existing evidence export.")
        output.write_text(
            json.dumps(service.store(mode).export_public(), ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        output.with_suffix(".json.sha256").write_text(
            sha256_file(output) + "  " + output.name + "\n", encoding="utf-8"
        )
        print("Public monitoring evidence:", output)
        return
    if args.action in ("replay", "live"):
        service.start(mode, args.once)
        try:
            while service.status(mode)["worker"]["running"]:
                time.sleep(0.2)
        except KeyboardInterrupt:
            service.stop(wait=True)
    result = service.status(mode)
    display = (
        result
        if args.json or args.action == "status"
        else {
            "mode": mode,
            "entries": result["entries"],
            "unique_hosts": result["unique_hosts"],
            "alerts": result["alerts"],
            "worker": result["worker"],
            "next_indices": {log["operator"]: log["next_index"] for log in result["logs"]},
        }
    )
    print(json.dumps(display, ensure_ascii=False, indent=2))
    if result["worker"].get("phase") == "error" or result["worker"].get("errors_this_run"):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
