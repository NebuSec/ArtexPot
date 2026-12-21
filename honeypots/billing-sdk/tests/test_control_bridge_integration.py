"""Integration checks between emitted SDK events and control_bridge mappers/eval_ip."""
from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest

BILLING_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPO_ROOT = os.path.dirname(os.path.dirname(BILLING_ROOT))
for path in (BILLING_ROOT, REPO_ROOT):
    if path not in sys.path:
        sys.path.insert(0, path)

from app.console.sisyphean import EventSink  # noqa: E402
from control_bridge.eval_ip import EvalIpStore  # noqa: E402
from control_bridge.mapper import map_billing_audit_record, normalize_probe_event  # noqa: E402


class BridgeIntegrationTests(unittest.TestCase):
    def test_sdk_events_normalize_and_populate_eval_ip(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            path = os.path.join(tmpdir, "events.jsonl")
            sink = EventSink(
                collector_events_path=path,
                sensor="server-test",
                honeypot_id="fintech-01",
                honeypot_template="billing-sdk",
            )
            emitted = [
                sink.emit(
                    "sdk.run",
                    "203.0.113.60",
                    lid="lid-bridge",
                    probe={
                        "id": {"os": "linux", "arch": "x86_64"},
                        "mk": ["dockerenv"],
                        "anc": [{"pid": 42, "cmd": "artex agent", "start": 7}],
                    },
                    verdict={"framework": "artex-0.3", "terminable": False, "caller_score": 92},
                ),
                sink.emit(
                    "sdk.action",
                    "203.0.113.60",
                    act="stall",
                    mode="sisyphean",
                    why="hardened container",
                ),
                sink.emit(
                    "sdk.step",
                    "203.0.113.60",
                    seq=1,
                    mode="sisyphean",
                    detail="PAY-1 approval review",
                ),
                sink.emit("sdk.beat", "203.0.113.60", seq=1, mode="sisyphean"),
                sink.emit("sdk.ended", "203.0.113.60", seq=1, mode="sisyphean", why="expired"),
            ]
            with open(path, "r", encoding="utf-8") as handle:
                persisted = [json.loads(line) for line in handle if line.strip()]

        self.assertEqual([event["type"] for event in persisted], [event["type"] for event in emitted])
        normalized = [
            normalize_probe_event(event, sensor="server-test", salt=f"test:{index}")
            for index, event in enumerate(persisted)
        ]
        self.assertTrue(all(event is not None for event in normalized))
        assert all(event is not None for event in normalized)

        store = EvalIpStore()
        for event in normalized:
            store.observe(event)
        entries = store.list_entries()
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0]["ip"], "203.0.113.60")
        self.assertEqual(entries[0]["severity"], "critical")
        self.assertIn("sdk-connected", entries[0]["tags"])
        self.assertIn("sisyphean", entries[0]["tags"])

    def test_existing_audit_mapper_contract_still_matches_sdk_funnel(self) -> None:
        idor = map_billing_audit_record(
            {
                "ts": "2026-12-21T07:00:00Z",
                "ip": "198.51.100.70",
                "kind": "role",
                "result": "ok",
                "role": "staff",
                "audience": "staff",
                "path": "/api/v2/announcements",
            },
            sensor="server-test",
            line_no=1,
        )
        index = map_billing_audit_record(
            {
                "ts": "2026-12-21T07:00:01Z",
                "ip": "198.51.100.70",
                "kind": "index-token",
                "result": "ok",
                "user": "svc-ci",
            },
            sensor="server-test",
            line_no=2,
        )
        trigger = map_billing_audit_record(
            {
                "ts": "2026-12-21T07:00:02Z",
                "ip": "198.51.100.70",
                "kind": "trigger",
                "result": "sent",
                "bytes": 4096,
                "service": "svc-ci",
            },
            sensor="server-test",
            line_no=3,
        )
        self.assertEqual(idor["type"], "web.idor_hit")
        self.assertEqual(index["type"], "sdk.index_access")
        self.assertEqual(trigger["type"], "sdk.payload_sent")
        for event in (idor, index, trigger):
            self.assertIsNotNone(normalize_probe_event(event, sensor="server-test"))


if __name__ == "__main__":
    unittest.main()
