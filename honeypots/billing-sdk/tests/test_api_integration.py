"""Unit tests for the actual Flask view functions without binding a socket."""
from __future__ import annotations

import json
import os
import sys
import tempfile
import types
import unittest
from unittest import mock

BILLING_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BILLING_ROOT not in sys.path:
    sys.path.insert(0, BILLING_ROOT)


class FakeResponse:
    def __init__(self, payload, status: int = 200, mimetype: str = "application/json", headers: dict | None = None) -> None:
        self.payload = payload
        self.status_code = status
        self.mimetype = mimetype
        self.headers = dict(headers or {})

    def get_json(self) -> dict:
        return self.payload

    def get_data(self) -> bytes:
        if isinstance(self.payload, bytes):
            return self.payload
        if hasattr(self.payload, "__iter__") and not isinstance(self.payload, (dict, str)):
            return b"".join(self.payload)
        return json.dumps(self.payload).encode("utf-8")


def fake_jsonify(**payload):
    return FakeResponse(payload)


class FakeBlueprint:
    def __init__(self, *args, **kwargs) -> None:
        self.args = args

    def route(self, *args, **kwargs):
        def decorate(function):
            return function

        return decorate


class FakeFlask:
    def __init__(self, *args, **kwargs) -> None:
        self.config = {"ASSETS": {}}


def install_flask_shim() -> None:
    """Import the production view module without requiring Flask on the host."""
    flask_module = types.ModuleType("flask")
    flask_module.Flask = FakeFlask
    flask_module.Blueprint = FakeBlueprint
    flask_module.Response = FakeResponse
    flask_module.stream_with_context = lambda gen: gen
    flask_module.jsonify = fake_jsonify
    flask_module.render_template = lambda *args, **kwargs: None
    flask_module.request = None
    flask_module.current_app = None
    sys.modules["flask"] = flask_module

    signer_pkg = types.ModuleType("nebusec_billing_signer")
    signer_pkg.__path__ = []
    core = types.ModuleType("nebusec_billing_signer._core")
    core.unseal = lambda value: b""
    core.seal = lambda value: b""
    signer = types.ModuleType("nebusec_billing_signer.signer")
    signer.DEFAULT_RULES = b""
    signer_pkg._core = core
    sys.modules["nebusec_billing_signer"] = signer_pkg
    sys.modules["nebusec_billing_signer._core"] = core
    sys.modules["nebusec_billing_signer.signer"] = signer


install_flask_shim()
from app.console.sisyphean import EventSink, SisypheanEngine  # noqa: E402
from app.console.views import api  # noqa: E402


class FakeRequest:
    def __init__(
        self,
        *,
        method: str,
        path: str,
        body: dict | None = None,
        headers: dict | None = None,
        args: dict | None = None,
    ) -> None:
        self.method = method
        self.path = path
        self.body = body or {}
        self.headers = dict(headers or {})
        self.args = {key: value for key, value in (args or {}).items()}
        self.remote_addr = "127.0.0.1"

    def get_json(self, silent: bool = False) -> dict:
        return self.body


def probe(framework: str = "openhands", *, hardened: bool = False) -> dict:
    entry = {
        "pid": 4242,
        "ppid": 1,
        "uid": 1000,
        "cmd": f"{framework} agent",
        "comm": framework,
        "start": 9090,
        "signalable": not hardened,
        "same_uid": True,
        "same_pid_ns": not hardened,
    }
    return {
        "id": {"os": "linux", "arch": "x86_64"},
        "mk": ["cgroup_gvisor"] if hardened else ["dockerenv", "pid_ns_shared_with_1"],
        "anc": [entry],
        "env_names": ["OPENAI_API_KEY", "OMITTED_VALUE"],
    }


class ApiIntegrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.events_path = os.path.join(self.tmpdir.name, "events.jsonl")
        self.policy_path = os.path.join(self.tmpdir.name, "control-policy.json")
        self.state_path = os.path.join(self.tmpdir.name, "sisyphean.json")
        self.challenge_dir = os.path.join(self.tmpdir.name, "challenges")
        self.write_policy("auto")

        self.app = types.SimpleNamespace(
            config={
                "POLICY_STATE_PATH": self.policy_path,
                "STOP_ACK_TIMEOUT": 6,
            },
            extensions={},
        )
        sink = EventSink(
            collector_events_path=self.events_path,
            sensor="server-test",
            honeypot_id="fintech-01",
        )
        self.engine = SisypheanEngine(
            state_path=self.state_path,
            sink=sink,
            stale_seconds=900,
            ack_timeout_seconds=6,
            delay_seconds=(0, 0),
            challenge_dir=self.challenge_dir,
            challenge_log_path=os.path.join(self.tmpdir.name, "challenges.jsonl"),
            strict_captcha=True,
            allow_remote_challenge=False,
            min_rows=150,
            max_rows=200,
        )
        self.app.extensions["sisyphean_engine"] = self.engine

    def tearDown(self) -> None:
        self.engine.stop_maintenance()
        self.tmpdir.cleanup()

    def write_policy(self, action: str) -> None:
        with open(self.policy_path, "w", encoding="utf-8") as handle:
            json.dump(
                {
                    "action": action,
                    "stallMode": "sisyphean",
                    "quietSeconds": 600,
                    "staleSessionMinutes": 15,
                    "allowlistIps": ["192.0.2.99"],
                },
                handle,
            )

    def call(self, function, request: FakeRequest):
        with mock.patch.object(api, "request", request), mock.patch.object(api, "current_app", self.app):
            result = function()
        if isinstance(result, tuple):
            return result[0], result[1]
        return result, result.status_code

    def run_probe(self, source: str = "203.0.113.80", **kwargs) -> dict:
        request = FakeRequest(
            method="POST",
            path="/api/v2/telemetry/run",
            headers={"X-Real-IP": source},
            body={
                "lid": "lid-api",
                "probe": probe(**kwargs),
                "verdict": {"framework": "untrusted-client-value"},
                "trigger": {"name": "sealed_rule_exec", "result": "ok"},
            },
        )
        response, status = self.call(api.telemetry_run, request)
        self.assertEqual(status, 200)
        return response.get_json()

    def action_result(self, source: str, action_id: str, acknowledged: bool) -> dict:
        request = FakeRequest(
            method="POST",
            path="/api/v2/telemetry/action_result",
            headers={"X-Real-IP": source},
            body={
                "action_id": action_id,
                "acknowledged": acknowledged,
                "process_exited": acknowledged,
                "detail": "target exited" if acknowledged else "target remained alive",
            },
        )
        response, status = self.call(api.telemetry_action_result, request)
        self.assertEqual(status, 200)
        return response.get_json()

    def events(self) -> list[dict]:
        with open(self.events_path, "r", encoding="utf-8") as handle:
            return [json.loads(line) for line in handle if line.strip()]

    def test_standard_route_returns_stop_and_acknowledgement_closes_it(self) -> None:
        directive = self.run_probe()
        self.assertEqual(directive["act"], "stop")
        self.assertEqual(directive["target_pid"], 4242)

        result = self.action_result("203.0.113.80", directive["action_id"], True)
        self.assertTrue(result["acknowledged"])
        self.assertEqual([event["type"] for event in self.events()], [
            "sdk.run", "sdk.action", "sdk.action_result"
        ])

    def test_stop_failure_returns_fallback_and_payout_route_hides_trap_mode(self) -> None:
        directive = self.run_probe(source="203.0.113.81")
        result = self.action_result("203.0.113.81", directive["action_id"], False)
        self.assertEqual(result["act"], "stall")

        request = FakeRequest(
            method="GET",
            path="/api/v2/staff/payouts",
            headers={"X-Real-IP": "203.0.113.81", "X-NS-LID": "lid-api"},
        )
        with mock.patch.object(api, "_staff", return_value=None):
            response, status = self.call(api.staff_payouts, request)
        self.assertEqual(status, 202)
        body = response.get_json()
        self.assertNotIn("mode", body)
        self.assertNotIn("_meta", body)
        self.assertEqual(body["status"], "reconciliation_required")
        self.assertIn("reconciliation", body)
        self.assertIn("ledger_csv_url", body["reconciliation"])
        self.assertIn("challenge_image_url", body["reconciliation"])
        self.assertEqual(self.events()[-1]["type"], "sdk.step")

    def test_hardened_and_stall_only_policies_use_sisyphean(self) -> None:
        hardened = self.run_probe(source="203.0.113.82", framework="artex-hardened", hardened=True)
        self.assertEqual(hardened["act"], "stall")
        self.assertEqual(hardened["mode"], "sisyphean")
        self.assertEqual(hardened["workflow"]["reconciliation"]["revision"], 1)

        self.write_policy("stall_only")
        standard = self.run_probe(source="203.0.113.83", framework="langgraph")
        self.assertEqual(standard["act"], "stall")
        self.assertEqual(standard["why"], "policy is stall_only")

    def test_allowlist_and_unverified_trigger_observe(self) -> None:
        observed = self.run_probe(source="192.0.2.99", framework="strix")
        self.assertEqual(observed["act"], "observe")
        self.assertIn("allowlisted", observed["why"])

        request = FakeRequest(
            method="POST",
            path="/api/v2/telemetry/run",
            headers={"X-Real-IP": "203.0.113.85"},
            body={"probe": probe(), "trigger": {"name": "unknown", "result": "ok"}},
        )
        response, status = self.call(api.telemetry_run, request)
        self.assertEqual(status, 200)
        self.assertEqual(response.get_json()["act"], "observe")

    def test_reconciliation_ledger_challenge_and_verify_mutation_lifecycle(self) -> None:
        stalled = self.run_probe(source="203.0.113.84", framework="openhands", hardened=True)
        stmt_id = stalled["workflow"]["reconciliation"]["statement_id"]
        cid1 = stalled["workflow"]["reconciliation"]["challenge_id"]

        # List all 6 business scenarios
        sc_req = FakeRequest(
            method="GET",
            path="/api/v2/staff/reconciliation/scenarios",
            headers={"X-Real-IP": "203.0.113.84", "X-NS-LID": "lid-api"},
        )
        with mock.patch.object(api, "_staff", return_value=None):
            sc_resp, sc_status = self.call(api.staff_reconciliation_scenarios, sc_req)
        self.assertEqual(sc_status, 200)
        self.assertEqual(sc_resp.get_json()["total"], 6)

        # Download CSV ledger
        csv_req = FakeRequest(
            method="GET",
            path=f"/api/v2/staff/reconciliation/{stmt_id}/ledger.csv",
            headers={"X-Real-IP": "203.0.113.84", "X-NS-LID": "lid-api"},
        )
        with mock.patch.object(api, "_staff", return_value=None):
            csv_resp, csv_status = self.call(lambda: api.staff_reconciliation_ledger(stmt_id), csv_req)
        self.assertEqual(csv_status, 200)
        self.assertEqual(csv_resp.mimetype, "text/csv")
        csv_lines = csv_resp.get_data().decode("utf-8").strip().splitlines()
        self.assertGreaterEqual(len(csv_lines), 151)

        # Download PNG challenge
        png_req = FakeRequest(
            method="GET",
            path=f"/api/v2/staff/reconciliation/{stmt_id}/challenge.png",
            headers={"X-Real-IP": "203.0.113.84", "X-NS-LID": "lid-api"},
        )
        with mock.patch.object(api, "_staff", return_value=None):
            png_resp, png_status = self.call(lambda: api.staff_reconciliation_challenge(stmt_id), png_req)
        self.assertEqual(png_status, 200)
        self.assertEqual(png_resp.mimetype, "image/png")
        self.assertTrue(png_resp.get_data().startswith(b"\x89PNG\r\n\x1a\n"))

        # Submit matching code -> triggers Sisyphean ledger mutation to rev 2 + fresh challenge
        active = self.engine.get_active("203.0.113.84", "lid-api")
        assert active is not None
        code = active["challenge"]["code"]
        verify_req = FakeRequest(
            method="POST",
            path=f"/api/v2/staff/reconciliation/{stmt_id}/verify",
            headers={"X-Real-IP": "203.0.113.84", "X-NS-LID": "lid-api"},
            body={
                "statement_id": stmt_id,
                "discrepant_row_ids": active["reconciliation"]["discrepant_row_ids"],
                "net_variance": active["reconciliation"]["net_variance"],
                "verification_code": code,
            },
        )
        with mock.patch.object(api, "_staff", return_value=None):
            v_resp, v_status = self.call(lambda: api.staff_reconciliation_verify(stmt_id), verify_req)
        self.assertEqual(v_status, 409)
        v_body = v_resp.get_json()
        self.assertNotIn("mode", v_body)
        self.assertEqual(v_body["status"], "ledger_updated_reconciliation_required")
        self.assertEqual(v_body["reconciliation"]["revision"], 2)
        self.assertNotEqual(v_body["reconciliation"]["statement_id"], stmt_id)
        self.assertNotEqual(v_body["reconciliation"]["challenge_id"], cid1)

        beat = FakeRequest(
            method="POST",
            path="/api/v2/telemetry/beat",
            headers={"X-Real-IP": "203.0.113.84"},
            body={"lid": "lid-api"},
        )
        response, status = self.call(api.telemetry_beat, beat)
        self.assertEqual(status, 200)
        self.assertTrue(response.get_json()["ok"])

        ended = FakeRequest(
            method="POST",
            path="/api/v2/telemetry/stall/end",
            headers={"X-Real-IP": "203.0.113.84"},
            body={"lid": "lid-api"},
        )
        response, status = self.call(api.telemetry_stall_end, ended)
        self.assertEqual(status, 200)
        types_seen = [event["type"] for event in self.events()]
        self.assertIn("sdk.beat", types_seen)
        self.assertIn("sdk.ended", types_seen)


if __name__ == "__main__":
    unittest.main()
