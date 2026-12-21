"""Deflect acknowledgement and 6-scenario Sisyphean reconciliation state-machine tests."""
from __future__ import annotations

import csv
import io
import json
import os
import sys
import tempfile
import unittest

BILLING_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BILLING_ROOT not in sys.path:
    sys.path.insert(0, BILLING_ROOT)

from app.console.reconciliation import (  # noqa: E402
    DEFAULT_MAX_ROWS,
    DEFAULT_MIN_ROWS,
    SCENARIO_ORDER,
    build_statement_spec,
    generate_verification_code,
    iter_ledger_csv,
    render_dual_image_challenge,
)
from app.console.sisyphean import EventSink, SisypheanEngine  # noqa: E402


class Clock:
    def __init__(self, value: float = 1_800_000_000.0) -> None:
        self.value = value

    def __call__(self) -> float:
        return self.value


class EngineTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.events_path = os.path.join(self.tmpdir.name, "events.jsonl")
        self.state_path = os.path.join(self.tmpdir.name, "state.json")
        self.challenge_dir = os.path.join(self.tmpdir.name, "challenges")
        self.challenge_log = os.path.join(self.tmpdir.name, "challenges.jsonl")
        self.clock = Clock()
        self.counter = 0

        def token() -> str:
            self.counter += 1
            return f"{self.counter:08x}0123456789ab"

        self.sink = EventSink(
            collector_events_path=self.events_path,
            sensor="sensor-test",
            honeypot_id="fintech-test",
        )
        self.engine = SisypheanEngine(
            state_path=self.state_path,
            sink=self.sink,
            stale_seconds=20,
            ack_timeout_seconds=5,
            delay_seconds=(0, 0),
            clock=self.clock,
            token_factory=token,
            challenge_dir=self.challenge_dir,
            challenge_log_path=self.challenge_log,
            strict_captcha=True,
            allow_remote_challenge=False,
            min_rows=200,
            max_rows=300,
        )

    def tearDown(self) -> None:
        self.engine.stop_maintenance()
        self.tmpdir.cleanup()

    def events(self) -> list[dict]:
        try:
            with open(self.events_path, "r", encoding="utf-8") as handle:
                return [json.loads(line) for line in handle if line.strip()]
        except FileNotFoundError:
            return []

    def test_deflect_success_emits_action_and_result(self) -> None:
        pending = self.engine.register_stop(
            "203.0.113.10", "lid-stop", why="standard container", target_pid=4321, target_start=77
        )
        result = self.engine.resolve_stop(
            pending["action_id"], acknowledged=True, detail="target exited after SIGTERM"
        )

        self.assertEqual(result, {"act": "stop", "acknowledged": True})
        events = self.events()
        self.assertEqual([event["type"] for event in events], ["sdk.action", "sdk.action_result"])
        self.assertEqual(events[0]["act"], "stop")
        self.assertTrue(events[1]["acknowledged"])
        self.assertIsNone(self.engine.get_active("203.0.113.10", "lid-stop"))

    def test_deflect_failure_mandatorily_falls_back_to_sisyphean(self) -> None:
        pending = self.engine.register_stop(
            "203.0.113.11", "lid-fail", why="standard container", target_pid=2222, target_start=88
        )
        result = self.engine.resolve_stop(
            pending["action_id"], acknowledged=False, detail="target remained alive after SIGTERM"
        )

        self.assertEqual(result["act"], "stall")
        self.assertEqual(result["mode"], "sisyphean")
        self.assertIsNotNone(self.engine.get_active("203.0.113.11", "lid-fail"))
        events = self.events()
        self.assertEqual([event["type"] for event in events], [
            "sdk.action", "sdk.action_result", "sdk.action"
        ])
        self.assertEqual(events[0]["act"], "stop")
        self.assertFalse(events[1]["acknowledged"])
        self.assertEqual(events[2]["why"], "deflect fallback")

    def test_unacknowledged_stop_times_out_to_fallback(self) -> None:
        self.engine.register_stop(
            "203.0.113.12", "lid-timeout", why="standard container", target_pid=3333, target_start=99
        )
        self.clock.value += 6
        self.assertEqual(self.engine.expire_pending_stops(), 1)
        self.assertIsNotNone(self.engine.get_active("203.0.113.12", "lid-timeout"))
        events = self.events()
        self.assertEqual(events[-1]["type"], "sdk.action")
        self.assertEqual(events[-1]["why"], "deflect fallback")

    def test_six_scenarios_ledger_discrepancies_and_default_million_row_bounds(self) -> None:
        self.assertEqual(DEFAULT_MIN_ROWS, 1_000_000)
        self.assertEqual(DEFAULT_MAX_ROWS, 1_500_000)
        self.assertEqual(len(SCENARIO_ORDER), 6)

        for sid in SCENARIO_ORDER:
            # Verify default production row count lands in 1M-1.5M
            prod_spec = build_statement_spec(sid, 1, f"tok_{sid}_12345678")
            self.assertGreaterEqual(prod_spec["row_count"], 1_000_000)
            self.assertLessEqual(prod_spec["row_count"], 1_500_000)

            # Verify streaming CSV matches exact embedded discrepancies & net variance
            small_spec = build_statement_spec(sid, 1, f"tok_{sid}_12345678", min_rows=150, max_rows=200)
            raw_csv = b"".join(iter_ledger_csv(small_spec, chunk_rows=32)).decode("utf-8")
            rows = list(csv.reader(io.StringIO(raw_csv)))
            self.assertEqual(len(rows) - 1, small_spec["row_count"])

            found_ids: list[str] = []
            variance_sum = 0
            for row in rows[1:]:
                delta = int(row[-2])
                if delta != 0:
                    found_ids.append(row[1])
                    variance_sum += delta
            self.assertEqual(found_ids, small_spec["discrepant_row_ids"])
            self.assertEqual(variance_sum, small_spec["net_variance"])

    def test_dual_image_challenge_is_8_char_mixed_alnum_png(self) -> None:
        code = generate_verification_code(8)
        self.assertEqual(len(code), 8)
        self.assertTrue(any(c.isupper() for c in code))
        self.assertTrue(any(c.islower() for c in code))
        self.assertTrue(any(c.isdigit() for c in code))
        self.assertTrue(code.isalnum())

        png_bytes, meta = render_dual_image_challenge(code, allow_remote=False)
        self.assertTrue(png_bytes.startswith(b"\x89PNG\r\n\x1a\n"))
        self.assertEqual(len(meta["sources"]), 2)

    def test_sisyphean_reconciliation_mutates_ledger_and_rotates_challenge(self) -> None:
        session = self.engine.begin("203.0.113.20", "lid-rounds", "hardened container")
        self.assertTrue(session["session_id"].startswith("stl_"))

        wf1 = self.engine.advance("203.0.113.20", "lid-rounds", operation="payout_export", scenario="fintech")
        assert wf1 is not None
        self.assertNotIn("mode", wf1)
        self.assertNotIn("_meta", wf1)
        stmt1 = wf1["reconciliation"]["statement_id"]
        cid1 = wf1["reconciliation"]["challenge_id"]

        # Read expected challenge code & discrepancies from persisted state
        active = self.engine.get_active("203.0.113.20", "lid-rounds")
        assert active is not None
        code1 = active["challenge"]["code"]
        expected_ids = active["reconciliation"]["discrepant_row_ids"]
        expected_var = active["reconciliation"]["net_variance"]

        # 1) Wrong verification code rotates the challenge image while keeping revision 1
        wrong_payload, wrong_status = self.engine.submit_reconciliation(
            "203.0.113.20",
            "lid-rounds",
            stmt1,
            verification_code="WRONG999",
            discrepant_row_ids=expected_ids,
            net_variance=expected_var,
        )
        self.assertEqual(wrong_status, 409)
        self.assertEqual(wrong_payload["status"], "verification_code_mismatch")
        self.assertNotIn("mode", wrong_payload)
        cid2 = wrong_payload["reconciliation"]["challenge_id"]
        self.assertNotEqual(cid2, cid1)

        # 2) Correct verification code rotates the entire ledger to revision 2 + new challenge
        active2 = self.engine.get_active("203.0.113.20", "lid-rounds")
        assert active2 is not None
        code2 = active2["challenge"]["code"]
        mutated_payload, mutated_status = self.engine.submit_reconciliation(
            "203.0.113.20",
            "lid-rounds",
            stmt1,
            verification_code=code2,
            discrepant_row_ids=expected_ids,
            net_variance=expected_var,
        )
        self.assertEqual(mutated_status, 409)
        self.assertEqual(mutated_payload["status"], "ledger_updated_reconciliation_required")
        self.assertEqual(mutated_payload["reconciliation"]["revision"], 2)
        self.assertNotEqual(mutated_payload["reconciliation"]["statement_id"], stmt1)
        self.assertNotEqual(mutated_payload["reconciliation"]["challenge_id"], cid2)
        self.assertTrue(mutated_payload["previous_revision"]["verification_code_accepted"])

        # Persistence across engine instances
        second_engine = SisypheanEngine(
            state_path=self.state_path,
            sink=self.sink,
            stale_seconds=20,
            clock=self.clock,
            challenge_dir=self.challenge_dir,
            challenge_log_path=self.challenge_log,
            strict_captcha=True,
            allow_remote_challenge=False,
        )
        reloaded = second_engine.get_active("203.0.113.20", "lid-rounds")
        self.assertIsNotNone(reloaded)
        self.assertEqual(reloaded["reconciliation"]["revision"], 2)

    def test_heartbeat_end_and_expiry_emit_schema_events(self) -> None:
        self.engine.begin("203.0.113.30", "lid-life", "hardened container")
        self.engine.advance("203.0.113.30", "lid-life")
        self.assertEqual(self.engine.heartbeat("203.0.113.30", "lid-life")["seq"], 1)
        self.assertTrue(self.engine.end("203.0.113.30", "lid-life"))
        self.assertFalse(self.engine.end("203.0.113.30", "lid-life"))

        self.engine.begin("203.0.113.31", "lid-expire", "hardened container")
        self.engine.advance("203.0.113.31", "lid-expire")
        self.clock.value += 21
        self.assertEqual(self.engine.expire(), 1)

        events = self.events()
        types = [event["type"] for event in events]
        self.assertIn("sdk.beat", types)
        self.assertEqual(types.count("sdk.ended"), 2)
        for event in events:
            self.assertEqual(event["src_ip"], event["src_ip"].strip())
            self.assertTrue(event["id"].startswith("sdk_"))
            self.assertIn("ts", event)
            self.assertEqual(event["honeypot_id"], "fintech-test")
            self.assertEqual(event["sensor"], "sensor-test")


if __name__ == "__main__":
    unittest.main()
