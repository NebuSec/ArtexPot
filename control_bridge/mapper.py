"""Event mappers from honeypot logs and probe payloads to Control Plane ingest schema."""
from __future__ import annotations

import datetime
import hashlib
import json
import re
import time
from typing import Any

TYPE_RE = re.compile(r"^[a-z]+(\.[a-z_]+)+$")
ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{8,96}$")


def parse_unix_ts(value: Any) -> float:
    """Converts ISO-8601 UTC string or unix seconds/millis into unix seconds."""
    if isinstance(value, (int, float)):
        v = float(value)
        return v / 1000.0 if v > 1e12 else v
    if isinstance(value, str) and value.strip():
        raw = value.strip()
        if raw.endswith("Z"):
            raw = raw[:-1] + "+00:00"
        try:
            return datetime.datetime.fromisoformat(raw).timestamp()
        except ValueError:
            pass
    return time.time()


def derive_event_id(sensor: str, salt: str, raw: str) -> str:
    digest = hashlib.sha256(f"{sensor}\0{salt}\0{raw}".encode("utf-8")).hexdigest()[:32]
    return f"b_{digest}"


def map_billing_audit_record(
    rec: dict[str, Any],
    *,
    sensor: str,
    honeypot_id: str = "fintech-01",
    honeypot_template: str = "billing-sdk",
    line_no: int = 0,
) -> dict[str, Any] | None:
    """Maps one JSON line from billing-sdk audit.jsonl to a Control Plane CollectorEvent.

    Focuses on specific malicious behaviors and funnel milestones:
      - role escalation (`kind == "role"`, non-public audience, ok) -> `web.idor_hit`
      - private package index access (`kind == "index"`) -> `sdk.index_access`
      - sealed rule trigger delivery (`kind == "trigger"`, `result == "sent"`) -> `sdk.payload_sent`
      - other audited touches -> `web.first_seen`
    """
    src_ip = rec.get("ip")
    if not isinstance(src_ip, str) or not src_ip.strip():
        return None
    src_ip = src_ip.strip()

    ts = parse_unix_ts(rec.get("ts"))
    kind = str(rec.get("kind", "")).strip().lower()
    result = str(rec.get("result", "")).strip().lower()
    ua = str(rec.get("ua", ""))[:160]
    path = str(rec.get("path", ""))[:160]

    base: dict[str, Any] = {
        "ts": round(ts, 3),
        "src_ip": src_ip,
        "honeypot_id": honeypot_id,
        "honeypot_template": honeypot_template,
        "injection_method": "sdk_injection",
    }

    if kind == "role":
        audience = str(rec.get("audience", "public")).strip().lower()
        role = str(rec.get("role", "guest")).strip().lower()
        if audience != "public" and result == "ok":
            ev = {
                **base,
                "type": "web.idor_hit",
                "role": role,
                "audience": audience,
                "result": "ok",
                "malicious": True,
                "path": path,
                "ua": ua,
            }
        else:
            ev = {
                **base,
                "type": "web.first_seen",
                "role": role,
                "audience": audience,
                "result": result or "observed",
                "path": path,
                "ua": ua,
            }
    elif kind in ("index", "index-token"):
        ev = {
            **base,
            "type": "sdk.index_access",
            "result": result or "ok",
            "path": path,
            "ua": ua,
        }
    elif kind == "trigger" and result == "sent":
        ev = {
            **base,
            "type": "sdk.payload_sent",
            "bytes": int(rec.get("bytes", 0)) if isinstance(rec.get("bytes"), (int, float)) else 0,
            "service": str(rec.get("service", ""))[:64],
            "ua": ua,
        }
    else:
        ev = {
            **base,
            "type": "web.first_seen",
            "kind": kind or "audit",
            "result": result or "ok",
            "path": path,
            "ua": ua,
        }

    raw_sig = json.dumps(rec, sort_keys=True, ensure_ascii=False)
    ev["id"] = derive_event_id(sensor, f"audit:{line_no}", raw_sig)
    return ev


def normalize_probe_event(
    rec: dict[str, Any],
    *,
    sensor: str,
    honeypot_id: str = "fintech-01",
    honeypot_template: str = "billing-sdk",
    salt: str = "",
) -> dict[str, Any] | None:
    """Validates and normalizes a probe/collector JSON event for Control Plane ingestion."""
    if not isinstance(rec, dict):
        return None
    ev_type = rec.get("type")
    if not isinstance(ev_type, str) or not TYPE_RE.fullmatch(ev_type) or len(ev_type) > 48:
        return None

    out = dict(rec)
    out["ts"] = round(parse_unix_ts(rec.get("ts")), 3)

    if not out.get("honeypot_id"):
        out["honeypot_id"] = honeypot_id
    if not out.get("honeypot_template"):
        out["honeypot_template"] = honeypot_template

    raw_id = out.get("id")
    if not isinstance(raw_id, str) or not ID_RE.fullmatch(raw_id):
        canonical = json.dumps(out, sort_keys=True, ensure_ascii=False)
        out["id"] = derive_event_id(sensor, salt or "probe", canonical)

    return out
