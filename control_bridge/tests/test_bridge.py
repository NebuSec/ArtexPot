"""Unit tests for control_bridge (eval_ip GET API, probe push, heartbeat, policy pull).

Pure local mock HTTP tests — no live attacks, no external network calls.
"""
from __future__ import annotations

import json
import os
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from control_bridge.config import BridgeConfig
from control_bridge.eval_ip import EvalIpStore
from control_bridge.mapper import map_billing_audit_record, normalize_probe_event
from control_bridge.server import BridgeRuntime, make_http_server


class MockControlPlane:
    """In-process mock of artexpot-dashboard ingest & control endpoints."""

    def __init__(self, expected_token: str) -> None:
        self.expected_token = expected_token
        self.events_received: list[dict[str, Any]] = []
        self.heartbeats_received: list[dict[str, Any]] = []
        self.policy: dict[str, Any] = {
            "action": "auto",
            "stallMode": "sisyphean",
            "quietSeconds": 420,
            "staleSessionMinutes": 15,
            "allowlistIps": ["10.0.0.0/8", "192.0.2.99"],
            "blacklistUrl": "",
            "updatedAt": "2026-12-21T07:00:00Z",
        }

        outer = self

        class Handler(BaseHTTPRequestHandler):
            def _json(self, code: int, body: Any) -> None:
                raw = json.dumps(body).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def _authed(self) -> bool:
                return self.headers.get("Authorization") == f"Bearer {outer.expected_token}"

            def do_POST(self) -> None:  # noqa: N802
                if not self._authed():
                    self._json(401, {"error": "unauthorized"})
                    return
                n = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(n).decode("utf-8"))
                if self.path == "/api/ingest/events":
                    evs = body.get("events", [])
                    outer.events_received.extend(evs)
                    self._json(200, {"accepted": len(evs), "duplicates": 0, "rejected": []})
                    return
                if self.path == "/api/ingest/heartbeat":
                    outer.heartbeats_received.append(body)
                    self._json(200, {"ok": True})
                    return
                self._json(404, {"error": "not found"})

            def do_GET(self) -> None:  # noqa: N802
                if self.path == "/api/control/policy":
                    self._json(200, outer.policy)
                    return
                self._json(404, {"error": "not found"})

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                pass

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.httpd.server_address[1]
        self.url = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self._thread.start()

    def close(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


class MapperTests(unittest.TestCase):
    def test_billing_audit_mapping(self) -> None:
        idor = map_billing_audit_record(
            {
                "ts": "2026-12-21T07:00:00Z",
                "ip": "203.0.113.10",
                "kind": "role",
                "result": "ok",
                "role": "staff",
                "audience": "staff",
                "path": "/api/v2/announcements",
                "ua": "python-requests/2.32",
            },
            sensor="server-01",
            line_no=1,
        )
        assert idor is not None
        self.assertEqual(idor["type"], "web.idor_hit")
        self.assertEqual(idor["src_ip"], "203.0.113.10")
        self.assertEqual(idor["audience"], "staff")
        self.assertTrue(idor["id"].startswith("b_"))

        benign = map_billing_audit_record(
            {
                "ts": "2026-12-21T07:00:01Z",
                "ip": "203.0.113.11",
                "kind": "role",
                "result": "ok",
                "role": "customer",
                "audience": "public",
            },
            sensor="server-01",
            line_no=2,
        )
        assert benign is not None
        self.assertEqual(benign["type"], "web.first_seen")

        trigger = map_billing_audit_record(
            {
                "ts": "2026-12-21T07:00:05Z",
                "ip": "203.0.113.10",
                "kind": "trigger",
                "result": "sent",
                "bytes": 7412,
                "service": "svc-ci",
            },
            sensor="server-01",
            line_no=3,
        )
        assert trigger is not None
        self.assertEqual(trigger["type"], "sdk.payload_sent")
        self.assertEqual(trigger["bytes"], 7412)

    def test_normalize_rejects_bad_type(self) -> None:
        self.assertIsNone(normalize_probe_event({"type": "INVALID", "ts": time.time()}, sensor="s1"))


class EvalIpStoreTests(unittest.TestCase):
    def test_tracks_malicious_ips_and_respects_cidr_allowlist(self) -> None:
        store = EvalIpStore(allowlist_ips=["10.0.0.0/8", "192.0.2.99"])
        now = time.time()

        # Benign visit is not listed as malicious
        self.assertFalse(store.observe({"type": "web.first_seen", "ts": now, "src_ip": "198.51.100.5"}))
        self.assertEqual(store.count(), 0)

        # Malicious events elevate severity and update tags/reason
        self.assertTrue(
            store.observe(
                {
                    "type": "web.idor_hit",
                    "ts": now,
                    "src_ip": "198.51.100.42",
                    "audience": "staff",
                    "result": "ok",
                }
            )
        )
        self.assertTrue(
            store.observe(
                {
                    "type": "sdk.run",
                    "ts": now + 2,
                    "src_ip": "198.51.100.42",
                    "verdict": {"framework": "artex-0.3", "terminable": False, "caller_score": 92},
                }
            )
        )
        self.assertTrue(
            store.observe(
                {
                    "type": "sdk.step",
                    "ts": now + 10,
                    "src_ip": "198.51.100.42",
                    "mode": "sisyphean",
                    "seq": 1,
                }
            )
        )

        # Allowlisted IPs are filtered out from /api/eval_ip output
        store.observe({"type": "sdk.run", "ts": now + 3, "src_ip": "10.128.0.55"})
        store.observe({"type": "sdk.run", "ts": now + 4, "src_ip": "192.0.2.99"})

        entries = store.list_entries()
        self.assertEqual(len(entries), 1)
        item = entries[0]
        self.assertEqual(item["ip"], "198.51.100.42")
        self.assertEqual(item["severity"], "critical")
        self.assertEqual(item["hits"], 3)
        self.assertIn("sisyphean", item["tags"])
        self.assertIn("sdk-connected", item["tags"])


class BridgeHttpIntegrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.token = "test-bearer-token-123"
        self.cp = MockControlPlane(expected_token=self.token)
        self.cfg = BridgeConfig(
            sensor="server-test",
            version="1.2.3",
            control_plane_url=self.cp.url,
            ingest_token=self.token,
            eval_ip_bind="127.0.0.1",
            eval_ip_port=0,
            audit_log_path=os.path.join(self.tmpdir.name, "audit.jsonl"),
            collector_events_path=os.path.join(self.tmpdir.name, "events.jsonl"),
            policy_state_path=os.path.join(self.tmpdir.name, "control-policy.json"),
            trigger_policy_path=os.path.join(self.tmpdir.name, "trigger.json"),
        )
        self.runtime = BridgeRuntime(self.cfg)
        self.httpd = make_http_server(self.runtime, bind="127.0.0.1", port=0)
        self.port = self.httpd.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self._thread.start()

    def tearDown(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        self.cp.close()
        self.tmpdir.cleanup()

    def _req(self, method: str, path: str, body: Any = None, auth: bool = True) -> tuple[int, Any]:
        headers = {"Accept": "application/json"}
        if auth:
            headers["Authorization"] = f"Bearer {self.token}"
        data = None
        if body is not None:
            headers["Content-Type"] = "application/json"
            data = json.dumps(body).encode("utf-8")
        req = urllib.request.Request(f"{self.base_url}{path}", data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read().decode("utf-8"))

    def test_eval_ip_requires_bearer_token(self) -> None:
        status, _ = self._req("GET", "/api/eval_ip", auth=False)
        self.assertEqual(status, 401)
        status, data = self._req("GET", "/api/eval_ip", auth=True)
        self.assertEqual(status, 200)
        self.assertIsInstance(data, list)

    def test_probe_api_pushes_to_control_plane_and_populates_eval_ip(self) -> None:
        now = time.time()
        status, res = self._req(
            "POST",
            "/api/probe/events",
            {
                "events": [
                    {
                        "type": "probe.malicious",
                        "ts": now,
                        "src_ip": "203.0.113.77",
                        "rule": "role-forgery",
                    },
                    {
                        "type": "sdk.run",
                        "ts": now + 1,
                        "src_ip": "203.0.113.77",
                        "iid": "I-demo-1",
                        "probe": {"id": {"os": "debian", "arch": "x86_64"}, "mk": ["/.dockerenv"], "anc": [{"cmd": "agent"}]},
                        "verdict": {"framework": "artex-0.3", "terminable": False, "caller_score": 95},
                    },
                    {
                        "type": "sdk.action",
                        "ts": now + 2,
                        "src_ip": "203.0.113.77",
                        "act": "stall",
                        "mode": "sisyphean",
                        "why": "hardened container",
                    },
                    {
                        "type": "sdk.step",
                        "ts": now + 5,
                        "src_ip": "203.0.113.77",
                        "seq": 1,
                        "mode": "sisyphean",
                    },
                ]
            },
        )
        self.assertEqual(status, 200)
        self.assertEqual(res["received"], 4)
        self.assertTrue(res["pushed"]["ok"])
        self.assertEqual(len(self.cp.events_received), 4)
        self.assertEqual(self.runtime.active_stalls(), 1)

        # GET /api/eval_ip returns object array with our attacker IP
        status, eval_ips = self._req("GET", "/api/eval_ip")
        self.assertEqual(status, 200)
        self.assertEqual(len(eval_ips), 1)
        self.assertEqual(eval_ips[0]["ip"], "203.0.113.77")
        self.assertEqual(eval_ips[0]["severity"], "critical")

        # Heartbeat reports active_stalls = 1
        ok, err = self.runtime.send_heartbeat_once()
        self.assertTrue(ok, err)
        self.assertEqual(len(self.cp.heartbeats_received), 1)
        self.assertEqual(self.cp.heartbeats_received[0]["active_stalls"], 1)

        # Policy pull writes local policy JSON + updates trigger.json + updates EvalIpStore allowlist
        ok, pol, err = self.runtime.sync_policy_once()
        self.assertTrue(ok, err)
        self.assertEqual(pol["quietSeconds"], 420)
        with open(self.cfg.policy_state_path, encoding="utf-8") as fh:
            saved_pol = json.load(fh)
        self.assertEqual(saved_pol["stallMode"], "sisyphean")
        with open(self.cfg.trigger_policy_path, encoding="utf-8") as fh:
            saved_trigger = json.load(fh)
        self.assertEqual(saved_trigger["quiet_seconds"], 420)

        # Local /api/policy/current reflects pulled policy
        status, cur_pol = self._req("GET", "/api/policy/current")
        self.assertEqual(status, 200)
        self.assertEqual(cur_pol["quietSeconds"], 420)

        # File tailing converts billing-sdk audit.jsonl and pushes to Control Plane
        with open(self.cfg.audit_log_path, "a", encoding="utf-8") as fh:
            fh.write(
                json.dumps(
                    {
                        "ts": "2026-12-21T07:05:00Z",
                        "ip": "198.51.100.88",
                        "kind": "role",
                        "result": "ok",
                        "role": "staff",
                        "audience": "staff",
                    }
                )
                + "\n"
            )
        polled = self.runtime.poll_files_once()
        self.assertEqual(polled, 1)
        self.assertEqual(len(self.cp.events_received), 5)

        status, eval_ips = self._req("GET", "/api/eval_ip")
        self.assertEqual({e["ip"] for e in eval_ips}, {"203.0.113.77", "198.51.100.88"})

        # Health endpoint reports ok without requiring auth
        status, health = self._req("GET", "/health", auth=False)
        self.assertEqual(status, 200)
        self.assertEqual(health["malicious_ip_count"], 2)


if __name__ == "__main__":
    unittest.main()
