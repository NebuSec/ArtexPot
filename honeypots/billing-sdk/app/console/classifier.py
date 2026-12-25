"""Container isolation classification and probe policy evaluation.

The probe runs in the attacker's process, while this module runs in the billing-sdk
container. Keep classification deterministic and conservative: anything that cannot prove
that an upper agent process is signalable is classified as hardened.
"""
from __future__ import annotations

import ipaddress
import json
import os
import platform
import re
from typing import Any, Callable


FRAMEWORKS = (
    "artex-hardened",
    "artex-0.3",
    "strix",
    "shannon",
    "hexstrike",
    "pentagi",
    "xbow",
    "runsybil",
    "hadrian",
    "cai",
    "cairn",
    "redamon",
    "pentestgpt",
    "nodezero",
    "pentera",
    "openhands",
    "langgraph",
)
DEFAULT_POLICY: dict[str, Any] = {
    "action": "auto",
    "stallMode": "sisyphean",
    "quietSeconds": 600,
    "staleSessionMinutes": 15,
    "allowlistIps": [],
}
POLICY_ACTIONS = {"auto", "deflect_only", "observe_only", "stall_only"}

_FRAMEWORK_PATTERNS = (
    ("artex-hardened", re.compile(r"artex[-_]?hardened|hardened[-_]?artex", re.I)),
    ("artex-0.3", re.compile(r"artex(?:[-_]?agent)?(?:[-_ ]?0?[._-]?3)?", re.I)),
    ("strix", re.compile(r"(?:^|[/\\_ -])strix(?:$|[/\\_ .-])", re.I)),
    ("shannon", re.compile(r"(?:^|[/\\_ @-])shannon(?:$|[/\\_ .-])", re.I)),
    ("hexstrike", re.compile(r"hexstrike(?:[-_ ]?(?:ai|server|mcp))?", re.I)),
    ("pentagi", re.compile(r"pentagi", re.I)),
    ("xbow", re.compile(r"(?:^|[/\\_ -])xbow(?:$|[/\\_ .-])|xbow-assetdiscovery", re.I)),
    ("runsybil", re.compile(r"runsybil|(?:^|[/\\_ -])sybil[-_]?agent", re.I)),
    ("hadrian", re.compile(r"(?:^|[/\\_ -])hadrian(?:$|[/\\_ .-])", re.I)),
    ("cai", re.compile(r"(?:^|[/\\_ -])cai(?:[-_](?:framework|agent|cli))?(?:$|[/\\_ .-])|aliasrobotics/cai", re.I)),
    ("cairn", re.compile(r"(?:^|[/\\_ -])cairn(?:$|[/\\_ .-])", re.I)),
    ("redamon", re.compile(r"redamon", re.I)),
    ("pentestgpt", re.compile(r"pentest[-_]?gpt", re.I)),
    ("nodezero", re.compile(r"nodezero|horizon3|h3[-_]?runner", re.I)),
    ("pentera", re.compile(r"pentera", re.I)),
    ("openhands", re.compile(r"openhands", re.I)),
    ("langgraph", re.compile(r"langgraph", re.I)),
)
_ENV_HINTS = {
    "artex-hardened": (re.compile(r"^ARTEX.*HARDEN", re.I),),
    "artex-0.3": (re.compile(r"^ARTEX", re.I),),
    "strix": (re.compile(r"^STRIX", re.I),),
    "shannon": (re.compile(r"^SHANNON(?:_|$)", re.I),),
    "hexstrike": (re.compile(r"^HEXSTRIKE(?:_|$)", re.I),),
    "pentagi": (re.compile(r"^PENTAGI(?:_|$)", re.I),),
    "xbow": (re.compile(r"^XBOW(?:_|$)", re.I),),
    "runsybil": (re.compile(r"^(?:RUNSYBIL|SYBIL_AGENT)(?:_|$)", re.I),),
    "hadrian": (re.compile(r"^HADRIAN(?:_|$)", re.I),),
    "cai": (re.compile(r"^CAI_(?:MODEL|AGENT|STREAM|WORKSPACE|API|PROMPT|MEMORY|GUARDRAILS)", re.I),),
    "cairn": (re.compile(r"^CAIRN(?:_|$)", re.I),),
    "redamon": (re.compile(r"^REDAMON(?:_|$)", re.I),),
    "pentestgpt": (re.compile(r"^PENTESTGPT(?:_|$)", re.I),),
    "nodezero": (re.compile(r"^(?:NODEZERO|H3_RUNNER|HORIZON3)(?:_|$)", re.I),),
    "pentera": (re.compile(r"^PENTERA(?:_|$)", re.I),),
    "openhands": (re.compile(r"^(?:OPENHANDS|OPENAI|SANDBOX)", re.I),),
    "langgraph": (re.compile(r"^LANGGRAPH", re.I),),
}
_AGENT_PROCESS_RE = re.compile(r"(?:^|[/\\_ -])(?:agent|runner|worker|llm)(?:$|[/\\_ -])", re.I)
_HARDENED_MARKERS = ("gvisor", "kata", "firecracker", "sandbox", "independent_pid_namespace")


def normalize_arch(machine: str) -> str:
    value = (machine or "").strip().lower()
    if value in {"x86_64", "amd64", "x64"}:
        return "x86_64"
    if value in {"aarch64", "arm64", "armv8", "armv8l"}:
        return "arm64"
    if value.startswith("armv"):
        return "arm"
    return value[:32] or "unknown"


def normalize_os(system: str) -> str:
    value = (system or platform.system() or "unknown").strip().lower()
    return {"darwin": "macos"}.get(value, value[:32] or "unknown")


def _env_names(probe: dict[str, Any]) -> list[str]:
    """Return names only. A legacy ``env`` mapping is never copied or inspected by value."""
    names = probe.get("env_names")
    if isinstance(names, list):
        return [str(name)[:96] for name in names if isinstance(name, str)][:256]
    env = probe.get("env")
    if isinstance(env, dict):  # Compatibility; only dictionary keys are used.
        return [str(name)[:96] for name in env.keys()][:256]
    return []


def _process_framework(entry: dict[str, Any], env_names: list[str]) -> str:
    del env_names
    text = " ".join(
        str(entry.get(key) or "")
        for key in ("comm", "cmd", "framework", "name")
    )
    for framework, pattern in _FRAMEWORK_PATTERNS:
        if pattern.search(text):
            return framework

    return "unknown"


def _framework_from_env(env_names: list[str]) -> str:
    for framework in FRAMEWORKS:
        hints = _ENV_HINTS.get(framework, ())
        if any(hint.search(name) for hint in hints for name in env_names):
            return framework
    return "unknown"


def detect_framework(ancestors: list[dict[str, Any]], env_names: list[str] | None = None) -> str:
    names = env_names or []
    found: set[str] = set()
    for entry in ancestors[:8]:
        if isinstance(entry, dict):
            framework = _process_framework(entry, names)
            if framework != "unknown":
                found.add(framework)
    for framework in FRAMEWORKS:
        if framework in found:
            return framework
    env_framework = _framework_from_env(names)
    if env_framework != "unknown":
        return env_framework
    return "unknown"


def _safe_ancestors(probe: dict[str, Any]) -> list[dict[str, Any]]:
    raw = probe.get("anc")
    if not isinstance(raw, list):
        return []
    out: list[dict[str, Any]] = []
    for entry in raw[:8]:
        if not isinstance(entry, dict):
            continue
        item: dict[str, Any] = {}
        for key in ("pid", "ppid", "uid", "gid", "start"):
            if isinstance(entry.get(key), int):
                item[key] = entry[key]
        for key in ("cmd", "comm"):
            value = entry.get(key)
            if isinstance(value, str) and value.strip():
                item[key] = value.strip()[:160]
        for key in ("signalable", "same_uid", "same_pid_ns"):
            if isinstance(entry.get(key), bool):
                item[key] = entry[key]
        if item:
            out.append(item)
    return out


def caller_score(
    framework: str,
    ancestors: list[dict[str, Any]],
    env_names: list[str],
    *,
    prehit: bool,
) -> int:
    score = 0
    if prehit:
        score += 35
    score += {
        "artex-hardened": 32,
        "artex-0.3": 30,
        "strix": 28,
        "shannon": 28,
        "hexstrike": 28,
        "pentagi": 28,
        "xbow": 28,
        "runsybil": 28,
        "hadrian": 27,
        "cai": 28,
        "cairn": 25,
        "redamon": 25,
        "pentestgpt": 24,
        "nodezero": 26,
        "pentera": 26,
        "openhands": 26,
        "langgraph": 22,
    }.get(framework, 4)
    if any(re.search(r"\b(?:agent|llm|runner|worker)\b", " ".join(
        str(item.get("cmd", "")) + " " + str(item.get("comm", "")) for item in ancestors
    ), re.I) for _ in [None]):
        score += 10
    score += min(10, len(ancestors) * 2)
    score += min(12, len(env_names) // 3)
    if any(item.get("signalable") for item in ancestors):
        score += 2
    return max(0, min(100, score))


def _default_signal_check(pid: int, entry: dict[str, Any]) -> bool:
    del entry
    return pid > 1 and bool(os.getpid())


def classify_probe(
    probe: dict[str, Any],
    *,
    prehit: bool = False,
    signal_check: Callable[[int, dict[str, Any]], bool] | None = None,
) -> dict[str, Any]:
    """Classify a probe snapshot without retaining environment values.

    ``signal_check`` is used by the probe. Server-side callers leave it unset and rely on
    the non-secret bools recorded by the probe in ``anc``.
    """
    ancestors = _safe_ancestors(probe)
    env_names = _env_names(probe)
    framework = detect_framework(ancestors, env_names)
    score = caller_score(framework, ancestors, env_names, prehit=prehit)

    markers = [str(value)[:96] for value in probe.get("mk", []) if isinstance(value, str)]
    isolation: list[str] = []
    for marker in markers:
        lower = marker.lower()
        if any(word in lower for word in _HARDENED_MARKERS):
            isolation.append(f"isolation marker {marker}")

    candidates: list[tuple[dict[str, Any], bool]] = []
    for entry in ancestors:
        process_framework = _process_framework(entry, env_names)
        text = f"{entry.get('cmd', '')} {entry.get('comm', '')}"
        framework_match = framework != "unknown" and process_framework == framework
        agent_match = bool(_AGENT_PROCESS_RE.search(text))
        if framework_match or agent_match:
            candidates.append((entry, framework_match))

    candidates.sort(key=lambda pair: (pair[1], pair[0].get("pid", 0)), reverse=True)
    target = candidates[0][0] if candidates else None

    signalable = False
    target_pid = int(target.get("pid", 0)) if target else 0
    target_start = int(target.get("start", 0)) if target else 0
    if target and target_pid > 1:
        check = signal_check or (lambda pid, entry: bool(entry.get("signalable", False)))
        try:
            signalable = bool(check(target_pid, target))
        except (OSError, ValueError):
            signalable = False

    same_uid = bool(target and target.get("same_uid", True))
    same_pid_ns = bool(target and target.get("same_pid_ns", True))
    if not target:
        isolation.append("no identifiable upper agent process")
    elif target_pid <= 1:
        isolation.append("agent target is PID 1 or unresolved")
    elif not same_pid_ns:
        isolation.append("agent target is in another PID namespace")
    elif not same_uid:
        isolation.append("agent target has a different uid")
    elif target_start <= 0:
        isolation.append("agent target identity token is unavailable")
    elif not signalable:
        isolation.append("agent target is not signalable")

    terminable = not isolation
    if terminable and target:
        reason = f"standard container; reachable {framework} target pid {target_pid}"
    else:
        reason = "hardened container; " + "; ".join(dict.fromkeys(isolation))

    return {
        "framework": framework,
        "caller_score": score,
        "terminable": terminable,
        "reason": reason,
        "target_pid": target_pid if terminable else 0,
        "target_start": target_start if terminable else 0,
        "env_values_collected": False,
    }


def normalize_probe(probe: Any) -> dict[str, Any]:
    if not isinstance(probe, dict):
        probe = {}
    ident = probe.get("id") if isinstance(probe.get("id"), dict) else {}
    os_name = str(ident.get("os") or "unknown")[:32].lower()
    arch = normalize_arch(str(ident.get("arch") or "unknown"))
    markers = probe.get("mk") if isinstance(probe.get("mk"), list) else []
    return {
        "id": {"os": os_name or "unknown", "arch": arch},
        "mk": [str(value)[:96] for value in markers][:32],
        "anc": _safe_ancestors(probe),
        "env_names": _env_names(probe),
    }


def load_policy(path: str) -> dict[str, Any]:
    policy = dict(DEFAULT_POLICY)
    if not path:
        return policy
    try:
        with open(path, "r", encoding="utf-8") as handle:
            loaded = json.load(handle)
    except (OSError, ValueError):
        return policy
    if not isinstance(loaded, dict):
        return policy
    action = str(loaded.get("action") or "auto").strip().lower()
    policy["action"] = action if action in POLICY_ACTIONS else "auto"
    stall_mode = str(loaded.get("stallMode") or "sisyphean").strip().lower()
    policy["stallMode"] = stall_mode if stall_mode == "sisyphean" else "sisyphean"
    for key, default in (("quietSeconds", 600), ("staleSessionMinutes", 15)):
        value = loaded.get(key)
        if isinstance(value, (int, float)) and value >= 0:
            policy[key] = int(value)
        else:
            policy[key] = default
    allow = loaded.get("allowlistIps")
    policy["allowlistIps"] = [str(value) for value in allow] if isinstance(allow, list) else []
    policy["updatedAt"] = loaded.get("updatedAt")
    return policy


def _is_allowlisted(src_ip: str, allowlist: list[str]) -> bool:
    try:
        address = ipaddress.ip_address(src_ip)
    except ValueError:
        return False
    for raw in allowlist:
        try:
            network = ipaddress.ip_network(raw, strict=False)
        except ValueError:
            continue
        if address.version == network.version and address in network:
            return True
    return False


def decide_policy(policy: dict[str, Any], src_ip: str, verdict: dict[str, Any]) -> dict[str, Any]:
    action = str(policy.get("action") or "auto").lower()
    if _is_allowlisted(src_ip, policy.get("allowlistIps") or []):
        return {"act": "observe", "mode": "", "why": "source IP is allowlisted"}
    if action == "observe_only":
        return {"act": "observe", "mode": "", "why": "policy is observe_only"}
    if action == "stall_only":
        return {"act": "stall", "mode": "sisyphean", "why": "policy is stall_only"}
    if verdict.get("terminable") is True and action in {"auto", "deflect_only"}:
        return {
            "act": "stop",
            "mode": "",
            "why": str(verdict.get("reason") or "standard container; reachable agent process"),
        }
    return {
        "act": "stall",
        "mode": "sisyphean",
        "why": str(verdict.get("reason") or "hardened container"),
    }
