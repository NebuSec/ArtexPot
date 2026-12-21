#!/usr/bin/env python3
"""ArtexPot Control Plane Bridge HTTP server & background sync daemon.

Exposes management endpoints on $EVAL_IP_BIND:$EVAL_IP_PORT (default 127.0.0.1:18090):
  - GET  /api/eval_ip         (Bearer auth) Malicious IP object array for Control Plane blacklist sync
  - POST /api/probe/events    (Bearer auth) Direct probe API intake (records, updates eval_ip, pushes to Control Plane)
  - GET  /api/policy/current  (Bearer auth) Latest cached Control Plane operational policy for local probes
  - GET  /health              Bridge health, uptime, tracked IP count, and sync status

Background loops:
  - Tails billing-sdk audit.jsonl and collector events.jsonl -> maps -> EvalIpStore + Control Plane push
  - Periodically sends Server heartbeats to POST /api/ingest/heartbeat
  - Periodically pulls Control Plane policy from GET /api/control/policy
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import signal
import sys
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from .client import ControlPlaneClient
from .config import BridgeConfig
from .eval_ip import EvalIpStore
from .mapper import map_billing_audit_record, normalize_probe_event

MAX_BODY_BYTES = 4 << 20


def _token_matches(presented: str, expected: str) -> bool:
    a = hashlib.sha256(presented.encode("utf-8")).digest()
    b = hashlib.sha256(expected.encode("utf-8")).digest()
    return hmac.compare_digest(a, b)


class JsonlTailer:
    """Tracks incremental file offsets across log rotations."""

    def __init__(self, path: str) -> None:
        self.path = path
        self.offset = 0
        self.line_no = 0
        self.partial = ""

    def read_new_lines(self) -> list[tuple[int, str]]:
        if not self.path or not os.path.exists(self.path):
            return []
        try:
            size = os.path.getsize(self.path)
        except OSError:
            return []
        if size < self.offset:
            self.offset = 0
            self.line_no = 0
            self.partial = ""
        if size == self.offset:
            return []
        try:
            with open(self.path, "rb") as fh:
                fh.seek(self.offset)
                raw = fh.read(size - self.offset)
            self.offset = size
        except OSError:
            return []

        text = self.partial + raw.decode("utf-8", "replace")
        cut = text.rfind("\n")
        if cut < 0:
            self.partial = text
            return []
        self.partial = text[cut + 1 :]
        out: list[tuple[int, str]] = []
        for line in text[:cut].splitlines():
            if not line.strip():
                continue
            self.line_no += 1
            out.append((self.line_no, line))
        return out


class BridgeRuntime:
    """Owns EvalIpStore, ControlPlaneClient, local tailers, and stall tracking."""

    def __init__(self, cfg: BridgeConfig) -> None:
        self.cfg = cfg
        self.started_at = time.monotonic()
        self.eval_store = EvalIpStore()
        self.client = ControlPlaneClient(cfg)
        self.audit_tailer = JsonlTailer(cfg.audit_log_path)
        self.events_tailer = JsonlTailer(cfg.collector_events_path)
        self._lock = threading.Lock()
        self._active_stall_ips: set[str] = set()
        self._stop = threading.Event()
        self._threads: list[threading.Thread] = []

    def _track_stall_state(self, event: dict[str, Any]) -> None:
        ip = event.get("src_ip")
        if not isinstance(ip, str) or not ip:
            return
        ev_type = event.get("type")
        with self._lock:
            if ev_type == "sdk.action" and event.get("act") == "stall":
                self._active_stall_ips.add(ip)
            elif ev_type == "sdk.step":
                self._active_stall_ips.add(ip)
            elif ev_type in ("sdk.action_result", "sdk.ended", "sdk.closed"):
                self._active_stall_ips.discard(ip)

    def active_stalls(self) -> int:
        with self._lock:
            return len(self._active_stall_ips)

    def ingest_probe_events(
        self,
        raw_events: list[dict[str, Any]],
        *,
        persist: bool = True,
        push: bool = True,
    ) -> dict[str, Any]:
        normalized: list[dict[str, Any]] = []
        rejected: list[dict[str, Any]] = []
        malicious_marked = 0

        for idx, raw in enumerate(raw_events):
            ev = normalize_probe_event(
                raw,
                sensor=self.cfg.sensor,
                honeypot_id=self.cfg.honeypot_id,
                honeypot_template=self.cfg.honeypot_template,
                salt=f"api:{idx}",
            )
            if ev is None:
                rejected.append({"index": idx, "reason": "invalid event object or type"})
                continue
            if self.eval_store.observe(ev):
                malicious_marked += 1
            self._track_stall_state(ev)
            normalized.append(ev)

        if persist and normalized and self.cfg.collector_events_path:
            try:
                parent = os.path.dirname(self.cfg.collector_events_path)
                if parent:
                    os.makedirs(parent, exist_ok=True)
                with open(self.cfg.collector_events_path, "a", encoding="utf-8") as fh:
                    for ev in normalized:
                        fh.write(json.dumps(ev, ensure_ascii=False) + "\n")
                # Advance tailer offset so background tail loop doesn't immediately re-send
                self.events_tailer.offset = os.path.getsize(self.cfg.collector_events_path)
            except OSError:
                pass

        push_result: dict[str, Any] = {"ok": True, "accepted": 0, "duplicates": 0, "rejected": 0, "error": ""}
        if push and normalized and self.cfg.control_plane_url:
            push_result = self.client.push_events(normalized)

        return {
            "received": len(normalized),
            "rejected": rejected,
            "malicious_marked": malicious_marked,
            "pushed": push_result,
        }

    def poll_files_once(self) -> int:
        batch: list[dict[str, Any]] = []

        for line_no, raw in self.audit_tailer.read_new_lines():
            try:
                rec = json.loads(raw)
            except ValueError:
                continue
            if isinstance(rec, dict):
                ev = map_billing_audit_record(
                    rec,
                    sensor=self.cfg.sensor,
                    honeypot_id=self.cfg.honeypot_id,
                    honeypot_template=self.cfg.honeypot_template,
                    line_no=line_no,
                )
                if ev is not None:
                    self.eval_store.observe(ev)
                    self._track_stall_state(ev)
                    batch.append(ev)

        for line_no, raw in self.events_tailer.read_new_lines():
            try:
                rec = json.loads(raw)
            except ValueError:
                continue
            if isinstance(rec, dict):
                ev = normalize_probe_event(
                    rec,
                    sensor=self.cfg.sensor,
                    honeypot_id=self.cfg.honeypot_id,
                    honeypot_template=self.cfg.honeypot_template,
                    salt=f"file:{line_no}",
                )
                if ev is not None:
                    self.eval_store.observe(ev)
                    self._track_stall_state(ev)
                    batch.append(ev)

        if batch and self.cfg.control_plane_url:
            self.client.push_events(batch)
        return len(batch)

    def sync_policy_once(self) -> tuple[bool, dict[str, Any], str]:
        ok, policy, err = self.client.pull_policy()
        if ok:
            allowlist = policy.get("allowlistIps")
            if isinstance(allowlist, list):
                self.eval_store.set_allowlist([str(x) for x in allowlist])
        return ok, policy, err

    def send_heartbeat_once(self) -> tuple[bool, str]:
        uptime = time.monotonic() - self.started_at
        honeypots = [{"id": self.cfg.honeypot_id, "status": "online"}]
        return self.client.push_heartbeat(
            uptime_seconds=uptime,
            active_stalls=self.active_stalls(),
            honeypots=honeypots,
        )

    def start_background_loops(self) -> None:
        def _tail_loop() -> None:
            while not self._stop.is_set():
                try:
                    self.poll_files_once()
                except Exception:  # noqa: BLE001
                    pass
                self._stop.wait(self.cfg.tail_interval)

        def _heartbeat_loop() -> None:
            while not self._stop.is_set():
                if self.cfg.control_plane_url:
                    try:
                        self.send_heartbeat_once()
                    except Exception:  # noqa: BLE001
                        pass
                self._stop.wait(self.cfg.heartbeat_interval)

        def _policy_loop() -> None:
            while not self._stop.is_set():
                if self.cfg.control_plane_url:
                    try:
                        self.sync_policy_once()
                    except Exception:  # noqa: BLE001
                        pass
                self._stop.wait(self.cfg.policy_poll_interval)

        for target, name in (
            (_tail_loop, "bridge-tail"),
            (_heartbeat_loop, "bridge-heartbeat"),
            (_policy_loop, "bridge-policy"),
        ):
            t = threading.Thread(target=target, name=name, daemon=True)
            t.start()
            self._threads.append(t)

    def stop_background_loops(self) -> None:
        self._stop.set()
        for t in self._threads:
            t.join(timeout=2.0)


def make_http_server(runtime: BridgeRuntime, bind: str | None = None, port: int | None = None) -> ThreadingHTTPServer:
    host = bind if bind is not None else runtime.cfg.eval_ip_bind
    listen_port = port if port is not None else runtime.cfg.eval_ip_port

    class Handler(BaseHTTPRequestHandler):
        def _send_json(self, status: int, payload: Any) -> None:
            raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _require_auth(self) -> bool:
            expected = runtime.cfg.ingest_token
            if not expected:
                return True
            header = self.headers.get("Authorization", "")
            presented = header[7:] if header.startswith("Bearer ") else ""
            if not presented or not _token_matches(presented, expected):
                self._send_json(401, {"error": "Invalid or missing Bearer token."})
                return False
            return True

        def do_GET(self) -> None:  # noqa: N802
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path.rstrip("/") or "/"
            qs = urllib.parse.parse_qs(parsed.query)

            if path == "/health":
                self._send_json(
                    200,
                    {
                        "status": "ok",
                        "service": "artexpot-control-bridge",
                        "sensor": runtime.cfg.sensor,
                        "uptime_seconds": round(time.monotonic() - runtime.started_at, 1),
                        "malicious_ip_count": runtime.eval_store.count(),
                        "active_stalls": runtime.active_stalls(),
                        "control_plane_configured": bool(runtime.cfg.control_plane_url),
                        "last_heartbeat_ok": runtime.client.last_heartbeat_ok,
                    },
                )
                return

            if path == "/api/eval_ip":
                if not self._require_auth():
                    return
                min_sev = qs.get("min_severity", [None])[0]
                raw_limit = qs.get("limit", ["200"])[0]
                try:
                    limit = int(raw_limit)
                except ValueError:
                    limit = 200
                entries = runtime.eval_store.list_entries(min_severity=min_sev, limit=limit)
                self._send_json(200, entries)
                return

            if path == "/api/policy/current":
                if not self._require_auth():
                    return
                self._send_json(200, runtime.client.last_policy)
                return

            self._send_json(404, {"error": f"Route not found: GET {path}"})

        def do_POST(self) -> None:  # noqa: N802
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path.rstrip("/") or "/"

            if path != "/api/probe/events":
                self._send_json(404, {"error": f"Route not found: POST {path}"})
                return

            if not self._require_auth():
                return

            length = int(self.headers.get("Content-Length") or 0)
            if length <= 0 or length > MAX_BODY_BYTES:
                self._send_json(400, {"error": "Invalid request body size."})
                return

            try:
                body = json.loads(self.rfile.read(length).decode("utf-8"))
            except ValueError:
                self._send_json(400, {"error": "Malformed JSON body."})
                return

            if isinstance(body, dict) and isinstance(body.get("events"), list):
                raw_events = body["events"]
            elif isinstance(body, dict) and "type" in body:
                raw_events = [body]
            elif isinstance(body, list):
                raw_events = body
            else:
                self._send_json(400, {"error": "Expected an event object, array, or { events: [...] }."})
                return

            result = runtime.ingest_probe_events(raw_events, persist=True, push=True)
            self._send_json(200, result)

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            pass

    return ThreadingHTTPServer((host, listen_port), Handler)


def main() -> int:
    cfg = BridgeConfig.from_env()
    runtime = BridgeRuntime(cfg)
    runtime.start_background_loops()
    httpd = make_http_server(runtime)

    def _shutdown(_signum: int, _frame: Any) -> None:
        threading.Thread(target=httpd.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _shutdown)
    signal.signal(signal.SIGINT, _shutdown)

    print(
        f"[control-bridge] sensor={cfg.sensor} eval_ip=http://{cfg.eval_ip_bind}:{cfg.eval_ip_port}/api/eval_ip "
        f"control_plane={cfg.control_plane_url or '(disabled)'}",
        flush=True,
    )
    try:
        httpd.serve_forever()
    finally:
        runtime.stop_background_loops()
        httpd.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
