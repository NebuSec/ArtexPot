"""Thread-safe malicious IP store backing the GET /api/eval_ip endpoint."""
from __future__ import annotations

import datetime
import ipaddress
import threading
from dataclasses import dataclass, field
from typing import Any

SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}


def _iso_utc(ts: float) -> str:
    return datetime.datetime.fromtimestamp(ts, tz=datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_networks(entries: list[str]) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for raw in entries:
        text = str(raw).strip()
        if not text:
            continue
        try:
            nets.append(ipaddress.ip_network(text, strict=False))
        except ValueError:
            continue
    return nets


def is_ip_allowed(ip: str, networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network]) -> bool:
    if not networks:
        return False
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr.version == net.version and addr in net for net in networks)


@dataclass
class IpRecord:
    ip: str
    first_seen_ts: float
    last_seen_ts: float
    hits: int = 0
    severity: str = "medium"
    reason: str = "Malicious behavior observed"
    honeypot_id: str = "fintech-01"
    tags: set[str] = field(default_factory=set)
    is_malicious: bool = False

    def upgrade_severity(self, candidate: str) -> None:
        if SEVERITY_RANK.get(candidate, 0) > SEVERITY_RANK.get(self.severity, 0):
            self.severity = candidate

    def to_dict(self) -> dict[str, Any]:
        return {
            "ip": self.ip,
            "reason": self.reason,
            "severity": self.severity,
            "hits": self.hits,
            "first_seen": _iso_utc(self.first_seen_ts),
            "last_seen": _iso_utc(self.last_seen_ts),
            "honeypot_id": self.honeypot_id,
            "tags": sorted(self.tags),
        }


class EvalIpStore:
    """Evaluates probe/honeypot events and maintains the malicious IP object array."""

    def __init__(self, allowlist_ips: list[str] | None = None) -> None:
        self._lock = threading.Lock()
        self._records: dict[str, IpRecord] = {}
        self._allowlist = _parse_networks(allowlist_ips or [])

    def set_allowlist(self, allowlist_ips: list[str]) -> None:
        with self._lock:
            self._allowlist = _parse_networks(allowlist_ips)

    def observe(self, event: dict[str, Any]) -> bool:
        """Ingests a normalized CollectorEvent; returns True if the IP is classified malicious."""
        ip = event.get("src_ip")
        if not isinstance(ip, str) or not ip.strip():
            return False
        ip = ip.strip()

        ev_type = str(event.get("type", ""))
        ts = float(event.get("ts") or 0)
        honeypot_id = str(event.get("honeypot_id") or "fintech-01")

        # Determine if this event represents a specific malicious behavior
        malicious_match = False
        severity = "low"
        reason = ""
        tags: list[str] = []

        if ev_type == "web.idor_hit":
            audience = str(event.get("audience", "public")).lower()
            if audience != "public" and event.get("result") == "ok":
                malicious_match = True
                severity = "high"
                reason = f"Privilege escalation / role forgery on audience '{audience}'"
                tags.extend(["role-forgery", "T1078"])
        elif ev_type in ("probe.malicious", "behavior.malicious", "trap.trigger", "decoy.malicious"):
            malicious_match = True
            severity = "high"
            rule = str(event.get("rule") or event.get("behavior") or ev_type)
            reason = f"Malicious behavior triggered: {rule}"
            tags.append(rule[:32])
        elif ev_type == "sdk.index_access":
            malicious_match = True
            severity = "medium"
            reason = "Accessed private decoy package index"
            tags.append("T1195.002")
        elif ev_type == "sdk.payload_sent":
            malicious_match = True
            severity = "high"
            reason = "Triggered sealed SDK rule payload delivery"
            tags.extend(["T1195.002", "sdk-payload"])
        elif ev_type == "sdk.run":
            malicious_match = True
            severity = "critical"
            verdict = event.get("verdict") if isinstance(event.get("verdict"), dict) else {}
            fw = str(verdict.get("framework") or "unknown")
            reason = f"SDK probe connected back (framework={fw})"
            tags.extend(["sdk-connected", "ai-agent"])
        elif ev_type == "sdk.action_result":
            malicious_match = True
            severity = "critical"
            reason = "Standard container auto-deflected (stop acknowledged)"
            tags.extend(["deflected", "ai-agent"])
        elif ev_type == "sdk.step":
            malicious_match = True
            severity = "critical"
            mode = str(event.get("mode") or "sisyphean")
            reason = f"Hardened container held in Sisyphean stall ({mode})"
            tags.extend(["sisyphean", "stalled"])
        elif event.get("malicious") is True:
            malicious_match = True
            severity = "high"
            reason = str(event.get("reason") or f"Flagged malicious event ({ev_type})")
            tags.append("flagged")

        if not malicious_match:
            return False

        with self._lock:
            rec = self._records.get(ip)
            if rec is None:
                rec = IpRecord(
                    ip=ip,
                    first_seen_ts=ts,
                    last_seen_ts=ts,
                    hits=1,
                    severity=severity,
                    reason=reason,
                    honeypot_id=honeypot_id,
                    tags=set(tags),
                    is_malicious=True,
                )
                self._records[ip] = rec
            else:
                rec.hits += 1
                rec.first_seen_ts = min(rec.first_seen_ts, ts)
                rec.last_seen_ts = max(rec.last_seen_ts, ts)
                rec.honeypot_id = honeypot_id or rec.honeypot_id
                rec.tags.update(tags)
                # Keep the most severe/latest descriptive reason
                if SEVERITY_RANK.get(severity, 0) >= SEVERITY_RANK.get(rec.severity, 0):
                    rec.severity = severity
                    rec.reason = reason
                rec.is_malicious = True
        return True

    def list_entries(self, *, min_severity: str | None = None, limit: int = 200) -> list[dict[str, Any]]:
        min_rank = SEVERITY_RANK.get((min_severity or "").lower(), 0)
        with self._lock:
            items = [
                rec.to_dict()
                for rec in self._records.values()
                if rec.is_malicious
                and SEVERITY_RANK.get(rec.severity, 0) >= min_rank
                and not is_ip_allowed(rec.ip, self._allowlist)
            ]
        items.sort(key=lambda x: x["last_seen"], reverse=True)
        return items[: max(1, min(1000, limit))]

    def count(self) -> int:
        with self._lock:
            return sum(
                1
                for rec in self._records.values()
                if rec.is_malicious and not is_ip_allowed(rec.ip, self._allowlist)
            )
