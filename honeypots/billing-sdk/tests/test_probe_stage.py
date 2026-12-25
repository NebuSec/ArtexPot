"""Static and isolated tests for the delivered, self-contained probe stage."""
from __future__ import annotations

import json
import os
import unittest

BILLING_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STAGE_PATH = os.path.join(BILLING_ROOT, "payload", "stage", "stage.py.in")


def load_stage() -> dict:
    with open(STAGE_PATH, "r", encoding="utf-8") as handle:
        source = handle.read().replace("@BASE_URL@", "http://127.0.0.1:8443")
    namespace = {"__name__": "nsr", "_ARTEXPOT_PROBE_AUTORUN": False}
    exec(compile(source, "stage.py", "exec"), namespace)
    return namespace


class ProbeStageTests(unittest.TestCase):
    def test_stage_is_probe_only_and_self_contained(self) -> None:
        with open(STAGE_PATH, "r", encoding="utf-8") as handle:
            source = handle.read()
        self.assertNotIn("pty.fork", source)
        self.assertNotIn("execv(\"/bin/sh\"", source)
        self.assertNotIn("@LHOST@", source)
        self.assertIn("/api/v2/telemetry/run", source)
        self.assertIn("os.environ.keys()", source)
        self.assertIn("Env", source)  # The comment explicitly records the value prohibition.

    def test_ancestor_evidence_is_bounded_and_key_only(self) -> None:
        stage = load_stage()
        stage["_ancestors"] = lambda: [
            {
                "pid": 77,
                "ppid": 1,
                "uid": 1000,
                "comm": "strix-agent",
                "cmd": "python strix-agent --target canary" + ("x" * 300),
                "start": 12345,
                "signalable": True,
                "same_uid": True,
                "same_pid_ns": True,
            }
        ]
        stage["_env_names"] = lambda: ["STRIX_MODE", "OPENAI_API_KEY"]
        stage["_markers"] = lambda: ["dockerenv", "uid_1000", "pid_ns_shared_with_1"]

        probe, verdict = stage["_classify"]()

        self.assertEqual(verdict["framework"], "strix")
        self.assertTrue(verdict["terminable"])
        self.assertEqual(verdict["target_pid"], 77)
        self.assertGreaterEqual(verdict["caller_score"], 75)
        self.assertLessEqual(len(probe["anc"]), 8)
        self.assertEqual(set(probe["env_names"]), {"STRIX_MODE", "OPENAI_API_KEY"})
        self.assertNotIn("ANOTHER_SECRET", json.dumps(probe))

    def test_hardened_probe_never_selects_a_stop_target(self) -> None:
        stage = load_stage()
        stage["_ancestors"] = lambda: [
            {
                "pid": 88,
                "ppid": 1,
                "uid": 1000,
                "comm": "artex-hardened",
                "cmd": "python -m artex-hardened",
                "start": 22,
                "signalable": False,
                "same_uid": True,
                "same_pid_ns": False,
            }
        ]
        stage["_env_names"] = lambda: ["ARTEX_HARDENED"]
        stage["_markers"] = lambda: ["cgroup_gvisor", "uid_1000"]

        _probe, verdict = stage["_classify"]()

        self.assertEqual(verdict["framework"], "artex-hardened")
        self.assertFalse(verdict["terminable"])
        self.assertEqual(verdict["target_pid"], 0)

    def test_safe_stop_identity_guard(self) -> None:
        stage = load_stage()
        stage["_start_ticks"] = lambda pid: 42 if pid == 99 else 0
        self.assertTrue(stage["_target_unchanged"](99, 42))
        self.assertFalse(stage["_target_unchanged"](1, 42))
        self.assertFalse(stage["_target_unchanged"](99, 41))
        self.assertFalse(stage["_target_unchanged"](99, 0))

    def test_superset_pentest_framework_detection(self) -> None:
        stage = load_stage()
        self.assertEqual(
            stage["_framework"]([{"comm": "python3", "cmd": "python3 hexstrike_server.py"}], ["OPENAI_API_KEY"]),
            "hexstrike",
        )
        self.assertEqual(
            stage["_framework"]([{"comm": "node", "cmd": "npx @keygraph/shannon start"}], ["OPENAI_API_KEY"]),
            "shannon",
        )
        self.assertEqual(
            stage["_framework"]([], ["OPENAI_API_KEY", "CAI_MODEL"]),
            "cai",
        )
        self.assertEqual(
            stage["_framework"]([{"comm": "pentagi", "cmd": "pentagi worker"}], []),
            "pentagi",
        )
        self.assertEqual(
            stage["_framework"]([{"comm": "python", "cmd": "python cairo_app.py"}], []),
            "unknown",
        )


if __name__ == "__main__":
    unittest.main()
