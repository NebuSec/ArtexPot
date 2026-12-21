"""HTTP client for pushing events/heartbeats to Control Plane and pulling operational policy."""
from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.request
from typing import Any

from .config import BridgeConfig

MAX_BATCH = 200


def _write_json_atomic(path: str, payload: dict[str, Any]) -> None:
    if not path:
        return
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    tmp = f"{path}.{os.getpid()}.tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, ensure_ascii=False, indent=2)
    os.replace(tmp, path)


class ControlPlaneClient:
    """Stdlib HTTP client speaking Bearer-authenticated JSON to artexpot-dashboard."""

    def __init__(self, cfg: BridgeConfig) -> None:
        self.cfg = cfg
        self.last_policy: dict[str, Any] = {
            "action": "auto",
            "stallMode": "sisyphean",
            "quietSeconds": 600,
            "staleSessionMinutes": 15,
            "allowlistIps": [],
        }
        self.last_heartbeat_ok: bool = False
        self.last_policy_sync_ts: float = 0.0
        self.last_heartbeat_ts: float = 0.0
        self.last_latency_ms: int = 0

    def _headers(self, has_body: bool = False) -> dict[str, str]:
        headers = {"Accept": "application/json"}
        if has_body:
            headers["Content-Type"] = "application/json"
        if self.cfg.ingest_token:
            headers["Authorization"] = f"Bearer {self.cfg.ingest_token}"
        return headers

    def _request_json(
        self,
        method: str,
        path: str,
        body: dict[str, Any] | None = None,
        retries: int = 3,
    ) -> tuple[bool, dict[str, Any] | None, str]:
        if not self.cfg.control_plane_url:
            return False, None, "CONTROL_PLANE_URL is not set"

        url = f"{self.cfg.control_plane_url}{path}"
        data = json.dumps(body, ensure_ascii=False).encode("utf-8") if body is not None else None

        last_err = ""
        for attempt in range(1, max(1, retries) + 1):
            t0 = time.monotonic()
            req = urllib.request.Request(
                url,
                data=data,
                headers=self._headers(has_body=data is not None),
                method=method,
            )
            try:
                with urllib.request.urlopen(req, timeout=self.cfg.http_timeout) as resp:
                    raw = resp.read().decode("utf-8", "replace")
                    self.last_latency_ms = max(1, int((time.monotonic() - t0) * 1000))
                    parsed = json.loads(raw) if raw.strip() else {}
                    return True, parsed if isinstance(parsed, dict) else {"data": parsed}, ""
            except urllib.error.HTTPError as exc:
                err_body = exc.read().decode("utf-8", "replace")[:200]
                last_err = f"HTTP {exc.code}: {err_body}"
                if exc.code < 500:
                    return False, None, last_err
            except Exception as exc:  # noqa: BLE001
                last_err = repr(exc)

            if attempt < retries:
                time.sleep(min(4.0, 0.25 * (2 ** (attempt - 1))))

        return False, None, last_err

    def push_events(self, events: list[dict[str, Any]], retries: int = 3) -> dict[str, Any]:
        """Pushes normalized events in idempotent batches to POST /api/ingest/events."""
        totals = {"accepted": 0, "duplicates": 0, "rejected": 0, "ok": True, "error": ""}
        if not events:
            return totals

        for idx in range(0, len(events), MAX_BATCH):
            chunk = events[idx : idx + MAX_BATCH]
            ok, reply, err = self._request_json(
                "POST",
                "/api/ingest/events",
                {"sensor": self.cfg.sensor, "events": chunk},
                retries=retries,
            )
            if not ok or reply is None:
                totals["ok"] = False
                totals["error"] = err
                return totals
            totals["accepted"] += int(reply.get("accepted", 0))
            totals["duplicates"] += int(reply.get("duplicates", 0))
            rej = reply.get("rejected", [])
            totals["rejected"] += len(rej) if isinstance(rej, list) else int(rej or 0)
        return totals

    def push_heartbeat(
        self,
        *,
        uptime_seconds: float,
        active_stalls: int,
        honeypots: list[dict[str, str]],
    ) -> tuple[bool, str]:
        """Sends Server health heartbeat to POST /api/ingest/heartbeat."""
        ok, _reply, err = self._request_json(
            "POST",
            "/api/ingest/heartbeat",
            {
                "sensor": self.cfg.sensor,
                "version": self.cfg.version,
                "uptime_seconds": round(max(0.0, uptime_seconds), 1),
                "latency_ms": self.last_latency_ms or 10,
                "active_stalls": max(0, int(active_stalls)),
                "honeypots": honeypots,
            },
            retries=2,
        )
        self.last_heartbeat_ok = ok
        if ok:
            self.last_heartbeat_ts = time.time()
        return ok, err

    def pull_policy(self) -> tuple[bool, dict[str, Any], str]:
        """Pulls Control Plane policy from GET /api/control/policy and writes local state."""
        ok, reply, err = self._request_json("GET", "/api/control/policy", retries=2)
        if not ok or not isinstance(reply, dict):
            return False, self.last_policy, err

        self.last_policy = reply
        self.last_policy_sync_ts = time.time()

        if self.cfg.policy_state_path:
            try:
                _write_json_atomic(self.cfg.policy_state_path, reply)
            except OSError:
                pass

        # Optionally sync quiet_seconds into billing-sdk's /state/trigger.json
        if self.cfg.trigger_policy_path and isinstance(reply.get("quietSeconds"), (int, float)):
            self._sync_trigger_policy(reply)

        return True, reply, ""

    def _sync_trigger_policy(self, policy: dict[str, Any]) -> None:
        path = self.cfg.trigger_policy_path
        current: dict[str, Any] = {"mode": "first", "quiet_seconds": 600}
        try:
            with open(path, "r", encoding="utf-8") as fh:
                loaded = json.load(fh)
                if isinstance(loaded, dict):
                    current.update(loaded)
        except (OSError, ValueError):
            pass

        current["quiet_seconds"] = int(policy["quietSeconds"])
        if policy.get("action") == "observe_only":
            current["mode"] = "off"
        elif current.get("mode") == "off":
            current["mode"] = "first"

        try:
            _write_json_atomic(path, current)
        except OSError:
            pass
