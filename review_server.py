"""Local offline analyst interface. Bind to loopback; never visit candidate sites."""

import argparse
import json
import secrets
import sqlite3
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from ct_monitor_http import get_monitor_response, post_monitor_response
from project_io import ROOT, latest_output
from review_store import LABELS, ReviewPacket, ReviewStore, default_packet, default_store


class ReviewServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address, packet, store_path, monitor=None):
        self.monitor = monitor
        self.packet, self.store = packet, ReviewStore(packet, store_path)
        self.store.load()
        self.token = secrets.token_urlsafe(32)
        super().__init__(address, Handler)
        self.allowed_hosts = {f"127.0.0.1:{self.server_port}", f"localhost:{self.server_port}"}
        self.origins = {"http://" + host for host in self.allowed_hosts}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass  # Avoid logging reviewer IDs, private notes or user-entered hostnames.

    def send(
        self, value, status=200, content_type="application/json; charset=utf-8", download=False
    ):
        payload = (
            value
            if isinstance(value, bytes)
            else json.dumps(value, ensure_ascii=False).encode("utf-8")
        )
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
        )
        if download:
            filename = download if isinstance(download, str) else "my-review.json"
            self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
        self.end_headers()
        self.wfile.write(payload)

    def valid_host(self):
        if self.headers.get("Host") not in self.server.allowed_hosts:
            self.send({"error": "This service accepts only its local host address."}, 403)
            return False
        return True

    def do_GET(self):
        if not self.valid_host():
            return
        route = urlsplit(self.path)
        query = parse_qs(route.query)
        try:
            static = {
                "/": ("index.html", "text/html"),
                "/app.js": ("app.js", "text/javascript"),
                "/style.css": ("style.css", "text/css"),
                "/monitor.js": ("monitor.js", "text/javascript"),
            }
            if route.path in static:
                name, mime = static[route.path]
                self.send((ROOT / "web" / name).read_bytes(), content_type=mime + "; charset=utf-8")
            elif route.path == "/api/bootstrap":
                self.send(
                    {
                        "csrf_token": self.server.token,
                        "labels": LABELS,
                        "case_count": len(self.server.packet.cases),
                        "packet_fingerprint": self.server.packet.fingerprint,
                        "store": str(self.server.store.path),
                        "monitor_available": self.server.monitor is not None,
                    }
                )
            elif route.path.startswith("/api/monitor/"):
                self.send(
                    get_monitor_response(self.server.monitor, route.path, query),
                    download="ct-monitor-evidence.json"
                    if route.path == "/api/monitor/export"
                    else False,
                )
            elif route.path == "/api/cases":
                slot = query.get("slot", ["A"])[0]
                own = self.server.store.own_records(slot)
                self.send(
                    [
                        {
                            "case_id": key,
                            "brand": row["brand"],
                            "registered_domain": row["registered_domain"],
                            "host_count": int(row["case_host_count"]),
                            "saved": key in own,
                            "own_label": own.get(key, {}).get("label", ""),
                        }
                        for key, row in sorted(self.server.packet.cases.items())
                    ]
                )
            elif route.path == "/api/case":
                slot, case_id = query.get("slot", ["A"])[0], query.get("id", [""])[0]
                self.send(
                    {
                        **self.server.packet.detail(case_id),
                        "own_record": self.server.store.own_records(slot).get(case_id),
                    }
                )
            elif route.path == "/api/export":
                slot = query.get("slot", ["A"])[0]
                self.send(
                    {
                        "packet_fingerprint": self.server.packet.fingerprint,
                        "slot": slot,
                        "records": self.server.store.own_records(slot),
                    },
                    download=True,
                )
            elif route.path == "/api/evidence":
                values = {}
                for kind, filename in (
                    ("experiment_flow", "experiment_flow_counts.json"),
                    ("dataflow", "summary.json"),
                ):
                    folder = latest_output(ROOT / "outputs/evidence" / kind)
                    if folder:
                        values[kind] = {
                            "folder": str(folder),
                            "counts": json.loads((folder / filename).read_bytes()),
                        }
                        casefile = folder / (
                            "snapshot_trace_cases.json"
                            if kind == "experiment_flow"
                            else "trace_case.json"
                        )
                        values[kind]["trace"] = json.loads(casefile.read_bytes())
                self.send(values)
            else:
                self.send({"error": "Not found."}, 404)
        except (ValueError, KeyError) as error:
            self.send({"error": str(error)}, 400)
        except (OSError, sqlite3.Error) as error:
            self.send({"error": "Local data could not be read: " + str(error)}, 500)

    def do_POST(self):
        if not self.valid_host():
            return
        if (
            self.headers.get("X-CSRF-Token") != self.server.token
            or self.headers.get("Origin") not in self.server.origins
        ):
            self.send({"error": "Local origin or CSRF token is invalid."}, 403)
            return
        try:
            size = int(self.headers.get("Content-Length", "-1"))
            if not 0 < size <= 16384:
                raise ValueError("Request too large or empty.")
            if self.headers.get("Content-Type", "").split(";")[0] != "application/json":
                raise ValueError("Expected JSON.")
            body = json.loads(self.rfile.read(size))
            if not isinstance(body, dict):
                raise ValueError("Expected an object.")
            if self.path.startswith("/api/monitor/"):
                self.send(post_monitor_response(self.server.monitor, self.path, body))
            elif self.path == "/api/review":
                self.send(self.server.store.save(body))
            elif self.path == "/api/score":
                raw = body.get("domain", "")
                if not isinstance(raw, str) or not 0 < len(raw) < 300 or "://" in raw or "/" in raw:
                    raise ValueError("Enter only a DNS name, without protocol or URL path.")
                # Require frozen local inputs before imports; the UI must not fetch them.
                if not (ROOT / "data/raw/unicode/confusables.txt").is_file():
                    raise ValueError("Missing frozen Unicode table. Prepare the project first.")
                from domain_utils import normalize_domain
                from scoring_unicode_utils import POLICIES, load_brands, score_candidate

                candidate = normalize_domain(raw)
                brands = load_brands(ROOT / "data/brands.csv")
                scores = []
                for policy in POLICIES:
                    result = score_candidate(candidate, brands, policy)
                    scores.append(
                        {
                            **result,
                            "review_flag": result["priority_score"] >= 0.8
                            and not result["catalog_domain_match"],
                        }
                    )
                self.send(
                    {
                        "input_scope": "manual input demonstration, never added to experimental data",
                        "normalized": candidate,
                        "scores": scores,
                        "candidate_website_contacted": False,
                    }
                )
            else:
                self.send({"error": "Not found."}, 404)
        except (ValueError, KeyError, TypeError) as error:
            self.send({"error": str(error)}, 400)
        except (OSError, sqlite3.Error) as error:
            self.send({"error": "Local state could not be saved: " + str(error)}, 500)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8037)
    parser.add_argument("--packet", type=Path)
    parser.add_argument("--store", type=Path)
    parser.add_argument(
        "--monitor-root",
        type=Path,
        help="Separate operational checkpoints/queues; never research labels.",
    )
    parser.add_argument(
        "--prospective",
        action="store_true",
        help="Use the new time/group-filtered CT pool and a separate review store.",
    )
    args = parser.parse_args()
    from ct_monitor import MonitorService

    monitor = MonitorService(args.monitor_root)
    server = ReviewServer(
        ("127.0.0.1", args.port),
        ReviewPacket(args.packet or default_packet(args.prospective)),
        args.store or default_store(args.prospective),
        monitor=monitor,
    )
    print(f"DT037: http://127.0.0.1:{server.server_port}", flush=True)
    print(
        "Stored-data demo + optional public CT monitoring. No candidate websites are contacted.",
        flush=True,
    )
    print("Ctrl+C to stop. Labels are saved outside the frozen packet.", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        monitor.stop(wait=True)
        server.server_close()


if __name__ == "__main__":
    main()
