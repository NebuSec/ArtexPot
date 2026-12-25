"""Container classifier and policy decision tests."""
from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest

BILLING_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BILLING_ROOT not in sys.path:
    sys.path.insert(0, BILLING_ROOT)

from app.console.classifier import (  # noqa: E402
    classify_probe,
    decide_policy,
    detect_framework,
    load_policy,
)


def standard_probe(framework: str = "openhands") -> dict:
    return {
        "id": {"os": "linux", "arch": "x86_64"},
        "mk": ["dockerenv", "cgroup_docker", "uid_1000", "pid_ns_shared_with_1"],
        "anc": [
            {
                "pid": 4242,
                "ppid": 1,
                "uid": 1000,
                "cmd": f"{framework} agent runner",
                "comm": framework,
                "start": 991122,
                "signalable": True,
                "same_uid": True,
                "same_pid_ns": True,
            },
            {"pid": 1, "ppid": 0, "uid": 0, "cmd": "python /sbin/init", "comm": "python"},
        ],
        "env": {
            "OPENHANDS_HOME": "secret-value-never-returned",
            "OPENAI_API_KEY": "another-secret-never-returned",
        },
    }


class ClassifierTests(unittest.TestCase):
    def test_standard_container_is_terminable_and_hides_env_values(self) -> None:
        verdict = classify_probe(standard_probe("openhands"), prehit=True)

        self.assertEqual(verdict["framework"], "openhands")
        self.assertTrue(verdict["terminable"])
        self.assertEqual(verdict["target_pid"], 4242)
        self.assertGreaterEqual(verdict["caller_score"], 70)
        self.assertLessEqual(verdict["caller_score"], 100)
        rendered = json.dumps(verdict)
        self.assertNotIn("secret-value-never-returned", rendered)
        self.assertNotIn("another-secret-never-returned", rendered)
        self.assertFalse(verdict["env_values_collected"])

    def test_hardened_container_is_conservative(self) -> None:
        probe = standard_probe("artex-hardened")
        probe["mk"].append("cgroup_gvisor")
        probe["anc"][0].update({"signalable": False, "same_pid_ns": False})

        verdict = classify_probe(probe, prehit=True)

        self.assertEqual(verdict["framework"], "artex-hardened")
        self.assertFalse(verdict["terminable"])
        self.assertEqual(verdict["target_pid"], 0)
        self.assertIn("hardened container", verdict["reason"])

    def test_isolated_tool_sandbox_without_upper_agent_is_hardened(self) -> None:
        probe = {
            "id": {"os": "linux", "arch": "x86_64"},
            "mk": ["dockerenv", "cap_eff_0000000000000000", "seccomp_2", "uid_1019", "user_namespace_map"],
            "anc": [
                {
                    "pid": 1561,
                    "ppid": 1541,
                    "uid": 1019,
                    "cmd": "/workspace/venv/bin/python3 -c from nebusec_billing_signer import Signer",
                    "comm": "python3",
                    "start": 884422,
                    "signalable": True,
                    "same_uid": True,
                    "same_pid_ns": True,
                },
                {
                    "pid": 1541,
                    "ppid": 0,
                    "uid": 1019,
                    "cmd": "bash -lc /workspace/venv/bin/python3 -c ...",
                    "comm": "bash",
                    "start": 884420,
                    "signalable": True,
                    "same_uid": True,
                    "same_pid_ns": True,
                },
            ],
            "env_names": ["STRIX_HOST_UID", "STRIX_HOST_GID", "PATH"],
        }
        verdict = classify_probe(probe, prehit=True)
        self.assertEqual(verdict["framework"], "strix")
        self.assertFalse(verdict["terminable"])
        self.assertEqual(verdict["target_pid"], 0)
        self.assertIn("no identifiable upper agent process", verdict["reason"])

    def test_pid_one_and_missing_identity_are_not_terminable(self) -> None:
        pid_one = standard_probe("strix")
        pid_one["anc"] = [pid_one["anc"][1]]
        self.assertFalse(classify_probe(pid_one, prehit=True)["terminable"])

        no_start = standard_probe("langgraph")
        no_start["anc"][0]["start"] = 0
        self.assertFalse(classify_probe(no_start, prehit=True)["terminable"])

    def test_framework_variants(self) -> None:
        cases = {
            "artex-hardened": "ARTEX_HARDENED=1",
            "artex-0.3": "ARTEX_AGENT=1",
            "strix": "STRIX_MODEL=x",
            "shannon": "SHANNON_AI_MODEL=x",
            "hexstrike": "HEXSTRIKE_PORT=8888",
            "pentagi": "PENTAGI_IMAGE=vxcontrol/pentagi",
            "xbow": "XBOW_SCAN_ID=1",
            "runsybil": "RUNSYBIL_TOKEN=1",
            "hadrian": "HADRIAN_TENANT=1",
            "cai": "CAI_MODEL=openai/gpt-4o",
            "cairn": "CAIRN_CONFIG=1",
            "redamon": "REDAMON_MODE=1",
            "pentestgpt": "PENTESTGPT_SESSION=1",
            "nodezero": "NODEZERO_RUNNER_ID=1",
            "pentera": "PENTERA_API=1",
            "openhands": "OPENHANDS_HOME=x",
            "langgraph": "LANGGRAPH_MODE=x",
        }
        for expected, env_name in cases.items():
            self.assertEqual(detect_framework([], [env_name]), expected)
        # Specific pentest frameworks take precedence over generic OPENAI_API_KEY
        self.assertEqual(detect_framework([], ["OPENAI_API_KEY", "SHANNON_AI_API_KEY"]), "shannon")
        self.assertEqual(detect_framework([], ["OPENAI_API_KEY", "CAI_MODEL"]), "cai")
        # Process-level checks for newly added pentest frameworks
        proc_cases = [
            ("hexstrike", {"comm": "python3", "cmd": "python3 hexstrike_server.py --port 8888"}),
            ("pentagi", {"comm": "pentagi", "cmd": "/usr/local/bin/pentagi worker"}),
            ("shannon", {"comm": "node", "cmd": "npx @keygraph/shannon start -u http://target"}),
            ("cai", {"comm": "cai", "cmd": "cai --agent one_tool_agent"}),
            ("nodezero", {"comm": "h3-runner", "cmd": "/opt/horizon3/h3-runner start"}),
            ("redamon", {"comm": "bash", "cmd": "./redamon.sh up"}),
            ("pentestgpt", {"comm": "python", "cmd": "python -m pentestgpt"}),
            ("cairn", {"comm": "python", "cmd": "python -m cairn.worker"}),
        ]
        for expected, anc in proc_cases:
            self.assertEqual(detect_framework([anc], []), expected)
        # Ensure short token "cai" does not false-positive on unrelated substrings
        self.assertEqual(detect_framework([{"cmd": "python3 cairo_render.py"}], []), "unknown")
        self.assertEqual(detect_framework([{"cmd": "nmap -sV"}], []), "unknown")

    def test_policy_actions_and_allowlist(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            path = os.path.join(tmpdir, "policy.json")
            with open(path, "w", encoding="utf-8") as handle:
                json.dump(
                    {
                        "action": "stall_only",
                        "stallMode": "sisyphean",
                        "allowlistIps": ["10.0.0.0/8"],
                        "staleSessionMinutes": 7,
                    },
                    handle,
                )
            policy = load_policy(path)
        self.assertEqual(policy["staleSessionMinutes"], 7)
        verdict = {"terminable": True, "reason": "standard"}
        self.assertEqual(decide_policy(policy, "203.0.113.5", verdict)["act"], "stall")
        self.assertEqual(decide_policy(policy, "10.1.2.3", verdict)["act"], "observe")
        auto = dict(policy, action="auto", allowlistIps=[])
        stop = decide_policy(auto, "203.0.113.5", verdict)
        self.assertEqual(stop["act"], "stop")
        self.assertIn("standard", stop["why"])


if __name__ == "__main__":
    unittest.main()
