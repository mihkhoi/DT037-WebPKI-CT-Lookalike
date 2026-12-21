"""Local API controls are protected; queue triage never becomes a study label."""

import json
import threading
import unittest
from types import SimpleNamespace
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from test_ct_monitor import TemporaryMonitorTests

from ct_monitor import MonitorService
from review_server import ReviewServer


class MonitorHTTPTests(TemporaryMonitorTests):
    def setUp(self):
        super().setUp()
        self.service = MonitorService(self.directory / "monitor", self.config)
        packet = SimpleNamespace(
            cases={}, fingerprint="synthetic-http-fixture", folder=self.directory
        )
        self.server = ReviewServer(
            ("127.0.0.1", 0), packet, self.directory / "review.json", monitor=self.service
        )
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base = f"http://127.0.0.1:{self.server.server_port}"
        self.addCleanup(self.close)

    def close(self):
        self.service.stop(wait=True)
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)

    def request(self, path, body=None, **headers):
        request = Request(
            self.base + path,
            data=json.dumps(body).encode() if body is not None else None,
            headers={
                "Origin": self.base,
                "X-CSRF-Token": self.server.token,
                "Content-Type": "application/json",
                **headers,
            },
        )
        return urlopen(request, timeout=5)

    def test_start_view_triage_and_private_note_free_download(self):
        with self.request("/api/monitor/start", {"mode": "replay", "once": True}) as response:
            self.assertEqual(response.status, 200)
        self.service.thread.join(timeout=5)
        with self.request("/api/monitor/alerts?mode=replay") as response:
            row = json.load(response)["items"][0]
        with self.request(
            "/api/monitor/state",
            {
                "mode": "replay",
                "id": row["id"],
                "state": "reviewed",
                "notes": "PRIVATE_API_TEST_NOTE",
                "revision": 0,
            },
        ) as response:
            self.assertEqual(json.load(response)["state"], "reviewed")
        with self.request("/api/monitor/export?mode=replay") as response:
            self.assertIn("ct-monitor-evidence.json", response.headers["Content-Disposition"])
            exported = response.read().decode()
        self.assertNotIn("PRIVATE_API_TEST_NOTE", exported)
        self.assertEqual(json.loads(exported)["research_labels_created"], 0)
        self.assertFalse((self.directory / "review.json").exists())

    def test_bad_origin_and_directory_like_mode_are_rejected(self):
        for body, headers, status in (
            ({"mode": "replay"}, {"Origin": "http://evil.test"}, 403),
            ({"mode": "../../outside"}, {}, 400),
        ):
            with self.subTest(body=body), self.assertRaises(HTTPError) as raised:
                self.request("/api/monitor/start", body, **headers)
            self.assertEqual(raised.exception.code, status)
            raised.exception.close()
        self.assertFalse(self.service.status("replay")["worker"]["running"])

    def test_research_labels_cannot_be_used_as_queue_state(self):
        self.service.start("replay", True)
        self.service.thread.join(timeout=5)
        identity = self.service.store("replay").list_alerts()["items"][0]["id"]
        with self.assertRaises(HTTPError) as raised:
            self.request(
                "/api/monitor/state",
                {
                    "mode": "replay",
                    "id": identity,
                    "state": "look_alike",
                    "notes": "",
                    "revision": 0,
                },
            )
        self.assertEqual(raised.exception.code, 400)
        raised.exception.close()


if __name__ == "__main__":
    unittest.main()
