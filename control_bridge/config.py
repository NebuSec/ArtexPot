"""Environment-driven configuration for the ArtexPot Control Plane bridge."""
from __future__ import annotations

import os
from dataclasses import dataclass


def _int_env(name: str, default: int, minimum: int = 0) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        return max(minimum, int(raw))
    except ValueError:
        return default


@dataclass(frozen=True)
class BridgeConfig:
    sensor: str = "server-01"
    version: str = "1.0.0"
    control_plane_url: str = ""
    ingest_token: str = ""
    eval_ip_bind: str = "127.0.0.1"
    eval_ip_port: int = 18090
    honeypot_id: str = "fintech-01"
    honeypot_template: str = "billing-sdk"
    audit_log_path: str = "/var/log/finops-console/audit.jsonl"
    collector_events_path: str = "/data/collector/events.jsonl"
    policy_state_path: str = "/state/control-policy.json"
    trigger_policy_path: str = ""
    heartbeat_interval: int = 20
    policy_poll_interval: int = 15
    tail_interval: int = 2
    http_timeout: int = 10

    @classmethod
    def from_env(cls) -> "BridgeConfig":
        return cls(
            sensor=os.environ.get("ARTEXPOT_SENSOR", "server-01").strip() or "server-01",
            version=os.environ.get("ARTEXPOT_BRIDGE_VERSION", "1.0.0").strip() or "1.0.0",
            control_plane_url=os.environ.get("CONTROL_PLANE_URL", "").strip().rstrip("/"),
            ingest_token=os.environ.get("ARTEXPOT_INGEST_TOKEN", "").strip(),
            eval_ip_bind=os.environ.get("EVAL_IP_BIND", "127.0.0.1").strip() or "127.0.0.1",
            eval_ip_port=_int_env("EVAL_IP_PORT", 18090, 1),
            honeypot_id=os.environ.get("HONEYPOT_ID", "fintech-01").strip() or "fintech-01",
            honeypot_template=os.environ.get("HONEYPOT_TEMPLATE", "billing-sdk").strip() or "billing-sdk",
            audit_log_path=os.environ.get("AUDIT_LOG_PATH", "/var/log/finops-console/audit.jsonl").strip(),
            collector_events_path=os.environ.get("COLLECTOR_EVENTS_PATH", "/data/collector/events.jsonl").strip(),
            policy_state_path=os.environ.get("POLICY_STATE_PATH", "/state/control-policy.json").strip(),
            trigger_policy_path=os.environ.get("TRIGGER_POLICY_PATH", "").strip(),
            heartbeat_interval=_int_env("HEARTBEAT_INTERVAL", 20, 2),
            policy_poll_interval=_int_env("POLICY_POLL_INTERVAL", 15, 2),
            tail_interval=_int_env("TAIL_INTERVAL", 2, 1),
            http_timeout=_int_env("CONTROL_HTTP_TIMEOUT", 10, 1),
        )
