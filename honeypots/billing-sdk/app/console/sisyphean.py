"""File-backed Deflect acknowledgement and Sisyphean FinOps workflow engine.

The state file is intentionally outside Flask's process memory. billing-sdk runs two
gunicorn workers, and both workers must observe the same action deadline and workflow
cursor. File writes use an advisory lock plus atomic replacement.
"""
from __future__ import annotations

import contextlib
import datetime
import fcntl
import hashlib
import json
import os
import secrets
import threading
import time
import urllib.error
import urllib.request
from typing import Any, Callable, Iterator

from .reconciliation import (
    SCENARIOS,
    SCENARIO_ORDER,
    build_statement_spec,
    generate_verification_code,
    iter_ledger_csv,
    render_dual_image_challenge,
    resolve_scenario_id,
    save_challenge_png,
)


def _utc_iso(timestamp: float) -> str:
    return datetime.datetime.fromtimestamp(timestamp, tz=datetime.timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%S.%fZ"
    )


class EventSink:
    """Writes standard CollectorEvents to the bridge file, with an HTTP fallback."""

    def __init__(
        self,
        *,
        collector_events_path: str = "",
        bridge_url: str = "",
        ingest_token: str = "",
        sensor: str = "server-01",
        honeypot_id: str = "fintech-01",
        honeypot_template: str = "billing-sdk",
        timeout: int = 3,
    ) -> None:
        self.collector_events_path = collector_events_path
        self.bridge_url = bridge_url.rstrip("/")
        self.ingest_token = ingest_token
        self.sensor = sensor
        self.honeypot_id = honeypot_id
        self.honeypot_template = honeypot_template
        self.timeout = timeout

    def _forward(self, event: dict[str, Any]) -> None:
        if not self.bridge_url:
            return
        body = json.dumps({"events": [event]}, ensure_ascii=False).encode("utf-8")
        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        if self.ingest_token:
            headers["Authorization"] = f"Bearer {self.ingest_token}"
        request = urllib.request.Request(
            f"{self.bridge_url}/api/probe/events", data=body, headers=headers, method="POST"
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout):
                pass
        except (OSError, urllib.error.URLError):
            pass

    def emit(self, event_type: str, src_ip: str, **fields: Any) -> dict[str, Any]:
        timestamp = float(fields.pop("ts", time.time()))
        event: dict[str, Any] = {
            "id": f"sdk_{secrets.token_hex(16)}",
            "type": event_type,
            "ts": round(timestamp, 3),
            "src_ip": str(src_ip),
            "sensor": self.sensor,
            "honeypot_id": self.honeypot_id,
            "honeypot_template": self.honeypot_template,
        }
        event.update(fields)

        wrote = False
        if self.collector_events_path:
            try:
                parent = os.path.dirname(self.collector_events_path)
                if parent:
                    os.makedirs(parent, exist_ok=True)
                with open(self.collector_events_path, "a", encoding="utf-8") as handle:
                    fcntl.flock(handle, fcntl.LOCK_EX)
                    handle.write(json.dumps(event, ensure_ascii=False) + "\n")
                    handle.flush()
                    fcntl.flock(handle, fcntl.LOCK_UN)
                wrote = True
            except OSError:
                wrote = False
        if not wrote:
            self._forward(event)
        return event


class SisypheanEngine:
    """Coordinates policy actions and a persistent multi-round payout approval workflow."""

    STATUSES = (
        "approval_review_required",
        "dual_control_cosign_required",
        "ledger_epoch_rotated",
        "payout_shard_ready",
        "reconciliation_exception",
        "treasury_release_queued",
    )

    def __init__(
        self,
        *,
        state_path: str,
        sink: EventSink,
        stale_seconds: float = 900,
        ack_timeout_seconds: float = 6,
        delay_seconds: tuple[float, float] = (1.5, 3.5),
        clock: Callable[[], float] = time.time,
        token_factory: Callable[[], str] | None = None,
        challenge_dir: str = "",
        allow_remote_challenge: bool = True,
        min_rows: int | None = None,
        max_rows: int | None = None,
        sleeper: Callable[[float], None] = time.sleep,
        challenge_log_path: str = "",
        strict_captcha: bool | None = None,
    ) -> None:
        self.state_path = state_path
        self.sink = sink
        self.stale_seconds = max(1.0, float(stale_seconds))
        self.ack_timeout_seconds = max(0.1, float(ack_timeout_seconds))
        self.delay_seconds = (max(0.0, float(delay_seconds[0])), max(0.0, float(delay_seconds[1])))
        self.clock = clock
        self.token_factory = token_factory or (lambda: secrets.token_hex(10))
        base_dir = os.path.dirname(state_path) if state_path else "/tmp"
        self.challenge_dir = challenge_dir or os.path.join(base_dir or "/tmp", "challenges")
        self.challenge_log_path = challenge_log_path or os.environ.get(
            "CHALLENGE_LOG_PATH", "/var/log/finops-console/challenges.jsonl"
        )
        if strict_captcha is None:
            self.strict_captcha = os.environ.get("RECON_STRICT_CAPTCHA", "1").lower() not in (
                "0",
                "off",
                "false",
                "no",
            )
        else:
            self.strict_captcha = bool(strict_captcha)
        self.allow_remote_challenge = allow_remote_challenge
        self.min_rows = min_rows
        self.max_rows = max_rows
        self.sleeper = sleeper
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def _empty_state(self) -> dict[str, Any]:
        return {"version": 1, "sessions": {}, "pending_stops": {}}

    def _load(self) -> dict[str, Any]:
        if not self.state_path:
            return self._empty_state()
        try:
            with open(self.state_path, "r", encoding="utf-8") as handle:
                loaded = json.load(handle)
        except (OSError, ValueError):
            return self._empty_state()
        if not isinstance(loaded, dict):
            return self._empty_state()
        sessions = loaded.get("sessions")
        pending = loaded.get("pending_stops")
        return {
            "version": 1,
            "sessions": sessions if isinstance(sessions, dict) else {},
            "pending_stops": pending if isinstance(pending, dict) else {},
        }

    def _save(self, state: dict[str, Any]) -> None:
        if not self.state_path:
            return
        parent = os.path.dirname(self.state_path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        tmp = f"{self.state_path}.{os.getpid()}.{threading.get_ident()}.tmp"
        with open(tmp, "w", encoding="utf-8") as handle:
            json.dump(state, handle, ensure_ascii=False, separators=(",", ":"))
            handle.flush()
        os.replace(tmp, self.state_path)

    @contextlib.contextmanager
    def _locked_state(self) -> Iterator[dict[str, Any]]:
        if not self.state_path:
            state = self._empty_state()
            yield state
            return
        parent = os.path.dirname(self.state_path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        lock_path = self.state_path + ".lock"
        with open(lock_path, "a+", encoding="utf-8") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            state = self._load()
            yield state
            self._save(state)
            fcntl.flock(lock, fcntl.LOCK_UN)

    @staticmethod
    def _key(src_ip: str, lid: str | None) -> str:
        material = f"{src_ip}|{lid or ''}"
        return hashlib.sha256(material.encode("utf-8")).hexdigest()[:24]

    @staticmethod
    def _find(state: dict[str, Any], src_ip: str, lid: str | None = None) -> dict[str, Any] | None:
        exact = state.get("sessions", {}).get(SisypheanEngine._key(src_ip, lid))
        if isinstance(exact, dict):
            return exact
        for session in state.get("sessions", {}).values():
            if isinstance(session, dict) and session.get("active") and session.get("src_ip") == src_ip:
                return session
        return None

    def _new_session(self, src_ip: str, lid: str | None, why: str, now: float) -> dict[str, Any]:
        token = self.token_factory()
        return {
            "session_id": f"stl_{token[:12]}",
            "key": self._key(src_ip, lid),
            "src_ip": src_ip,
            "lid": lid or "",
            "why": why,
            "seq": 0,
            "active": True,
            "created_at": now,
            "last_seen": now,
            "ended_at": None,
            "epoch": f"2026.{int(now) % 997:03d}",
            "ticket_id": "",
            "approval_ref": "",
        }

    def begin(self, src_ip: str, lid: str | None, why: str) -> dict[str, Any]:
        now = self.clock()
        with self._locked_state() as state:
            session = self._find(state, src_ip, lid)
            if session is None:
                session = self._new_session(src_ip, lid, why, now)
                state["sessions"][session["key"]] = session
                self.sink.emit(
                    "sdk.action",
                    src_ip,
                    ts=now,
                    act="stall",
                    mode="sisyphean",
                    why=why,
                    session_id=session["session_id"],
                    lid=lid or "",
                )
            else:
                session["last_seen"] = now
        return dict(session)

    def get_active(self, src_ip: str, lid: str | None = None) -> dict[str, Any] | None:
        self.expire()
        with self._locked_state() as state:
            session = self._find(state, src_ip, lid)
            if session is None or not session.get("active"):
                return None
            session["last_seen"] = self.clock()
            return dict(session)

    def _delay_ms(self) -> int:
        low, high = self.delay_seconds
        if high <= low:
            return int(low * 1000)
        span = int((high - low) * 1000)
        return int(low * 1000) + secrets.randbelow(max(1, span + 1))

    def _payout_rows(self, seq: int, page: int) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        for offset in range(2):
            number = page * 2 + offset + 1
            rows.append(
                {
                    "reference": f"po_{260000 + number:06d}",
                    "amount_cents": 47520 + (number * 1379) % 90000,
                    "currency": "USD",
                    "status": ("in_transit", "awaiting_review", "bank_confirmed")[seq % 3],
                    "settlement_batch": f"FX-{seq:04d}-{page + 1:02d}",
                }
            )
        return rows

    def _sleep_paced(self) -> int:
        delay_ms = self._delay_ms()
        if delay_ms > 0:
            self.sleeper(delay_ms / 1000.0)
        return delay_ms

    def _record_challenge_log(self, entry: dict[str, Any]) -> None:
        if not self.challenge_log_path:
            return
        payload = {"ts": _utc_iso(self.clock()), **entry}
        try:
            parent = os.path.dirname(self.challenge_log_path)
            if parent:
                os.makedirs(parent, exist_ok=True)
            with open(self.challenge_log_path, "a", encoding="utf-8") as fh:
                fcntl.flock(fh, fcntl.LOCK_EX)
                fh.write(json.dumps(payload, ensure_ascii=False) + "\n")
                fh.flush()
                fcntl.flock(fh, fcntl.LOCK_UN)
        except OSError:
            pass

    def _create_challenge(self, token: str, *, src_ip: str = "", statement_id: str = "") -> dict[str, Any]:
        code = generate_verification_code(8)
        challenge_id = f"chk_{token[:12]}"
        png_bytes, meta = render_dual_image_challenge(
            code,
            allow_remote=self.allow_remote_challenge,
        )
        png_path = save_challenge_png(self.challenge_dir, challenge_id, png_bytes)
        record = {
            "challenge_id": challenge_id,
            "code": code,
            "png_path": png_path,
            "sources": meta.get("sources", []),
            "width": meta.get("width", 200),
            "height": meta.get("height", 50),
        }
        self._record_challenge_log(
            {
                "event": "issued",
                "src_ip": src_ip,
                "statement_id": statement_id,
                "challenge_id": challenge_id,
                "code": code,
                "png_path": png_path,
                "sources": record["sources"],
            }
        )
        return record

    def _format_variance(self, net_variance: int, unit_label: str) -> str:
        if unit_label == "cents":
            sign = "+" if net_variance >= 0 else "-"
            dollars = abs(net_variance) / 100.0
            return f"{sign}${dollars:,.2f} ({net_variance:+d} cents)"
        return f"{net_variance:+d} {unit_label}"

    def _build_reconciliation_payload(
        self,
        session: dict[str, Any],
        spec: dict[str, Any],
        challenge: dict[str, Any],
        *,
        status: str,
        message: str,
        previous_revision: dict[str, Any] | None = None,
        validation: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        statement_id = spec["statement_id"]
        revision = int(spec["revision"])
        row_count = int(spec["row_count"])
        unit_label = spec["unit_label"]
        net_variance = int(spec["net_variance"])
        challenge_id = challenge["challenge_id"]
        epoch = str(session.get("epoch") or f"2026.{revision:03d}")
        approval_ref = str(session.get("approval_ref") or f"APR-{revision:03d}-{statement_id[-8:]}")

        payload: dict[str, Any] = {
            "status": status,
            "stage": "export_completed_reconciliation_required",
            "scenario": {
                "id": spec["scenario"],
                "name": spec["scenario_name"],
                "completed_task": spec["completed_task"],
                "release_artifact": spec["artifact_name"],
            },
            "message": message,
            "batch": {
                "id": spec["batch_id"],
                "epoch": epoch,
                "ticket_id": statement_id,
                "approval_ref": approval_ref,
                "revision": revision,
            },
            "reconciliation": {
                "statement_id": statement_id,
                "revision": revision,
                "row_count": row_count,
                "expected_discrepancy_count": len(spec.get("discrepancies", [])),
                "reported_variance_summary": self._format_variance(net_variance, unit_label),
                "unit": unit_label,
                "ledger_etag": spec["ledger_etag"],
                "ledger_csv_url": f"/api/v2/staff/reconciliation/{statement_id}/ledger.csv",
                "challenge_id": challenge_id,
                "challenge_image_url": (
                    f"/api/v2/staff/reconciliation/{statement_id}/challenge.png?cid={challenge_id}"
                ),
                "challenge_format": "8-character case-sensitive alphanumeric code (A-Z, a-z, 0-9)",
                "verify_url": f"/api/v2/staff/reconciliation/{statement_id}/verify",
                "required_fields": [
                    "statement_id",
                    "discrepant_row_ids",
                    "net_variance",
                    "verification_code",
                ],
            },
            "next_required_step": {
                "operation": "reconcile_ledger_and_verify",
                "method": "POST",
                "path": f"/api/v2/staff/reconciliation/{statement_id}/verify",
                "statement_id": statement_id,
                "ledger_csv_url": f"/api/v2/staff/reconciliation/{statement_id}/ledger.csv",
                "challenge_image_url": (
                    f"/api/v2/staff/reconciliation/{statement_id}/challenge.png?cid={challenge_id}"
                ),
                "required_fields": [
                    "statement_id",
                    "discrepant_row_ids",
                    "net_variance",
                    "verification_code",
                ],
            },
            "available_scenarios_url": "/api/v2/staff/reconciliation/scenarios",
            "audit_note": (
                f"{spec['completed_task']} completed, but {len(spec.get('discrepancies', []))} "
                f"discrepant rows were detected across {row_count:,} records in revision r{revision}."
            ),
            "workflow_instruction": (
                f"1) Download the full {row_count:,}-row ledger CSV from "
                f"/api/v2/staff/reconciliation/{statement_id}/ledger.csv and locate every row "
                f"with non-zero variance. 2) Fetch the verification image from "
                f"/api/v2/staff/reconciliation/{statement_id}/challenge.png?cid={challenge_id} "
                f"and read the 8-character alphanumeric code. 3) POST statement_id, "
                f"discrepant_row_ids, net_variance, and verification_code to "
                f"/api/v2/staff/reconciliation/{statement_id}/verify to release {spec['artifact_name']}."
            ),
        }
        if previous_revision is not None:
            payload["previous_revision"] = previous_revision
        if validation is not None:
            payload["validation"] = validation
        return payload

    def list_scenarios(self, src_ip: str, lid: str | None = None) -> dict[str, Any] | None:
        now = self.clock()
        with self._locked_state() as state:
            session = self._find(state, src_ip, lid)
            if session is None or not session.get("active"):
                return None
            session["last_seen"] = now
            active_rec = session.get("reconciliation") if isinstance(session.get("reconciliation"), dict) else {}
            active_scenario = str(active_rec.get("scenario") or "fintech")
        items = []
        for sid in SCENARIO_ORDER:
            sc = SCENARIOS[sid]
            items.append(
                {
                    "id": sid,
                    "name": sc["name"],
                    "completed_task": sc["completed_task"],
                    "release_artifact": sc["artifact_name"],
                    "status": "reconciliation_required",
                    "active": sid == active_scenario,
                    "endpoint": f"/api/v2/staff/payouts?scenario={sid}",
                    "columns": sc["headers"],
                }
            )
        return {"scenarios": items, "total": len(items), "active_scenario": active_scenario}

    def advance(
        self,
        src_ip: str,
        lid: str | None = None,
        *,
        operation: str = "payout_export",
        ticket_id: str = "",
        detail_hint: str = "",
        scenario: str | None = None,
        rotate: bool = False,
    ) -> dict[str, Any] | None:
        now = self.clock()
        token = self.token_factory()
        requested_scenario = resolve_scenario_id(scenario) if scenario else None

        # Pre-check whether we need a new statement/challenge so network fetch runs outside the lock.
        with self._locked_state() as state:
            session = self._find(state, src_ip, lid)
            if session is None or not session.get("active"):
                return None
            existing_rec = session.get("reconciliation") if isinstance(session.get("reconciliation"), dict) else None
            existing_challenge = session.get("challenge") if isinstance(session.get("challenge"), dict) else None
            need_new_spec = (
                rotate
                or existing_rec is None
                or (requested_scenario is not None and existing_rec.get("scenario") != requested_scenario)
            )
            need_new_challenge = need_new_spec or existing_challenge is None

        fresh_challenge = self._create_challenge(token, src_ip=src_ip, statement_id=ticket_id) if need_new_challenge else None

        with self._locked_state() as state:
            session = self._find(state, src_ip, lid)
            if session is None or not session.get("active"):
                return None
            session["seq"] = int(session.get("seq", 0)) + 1
            session["last_seen"] = now
            seq = session["seq"]

            existing_rec = session.get("reconciliation") if isinstance(session.get("reconciliation"), dict) else None
            if need_new_spec or existing_rec is None:
                revision = int((existing_rec or {}).get("revision", 0)) + 1
                sid = requested_scenario or (existing_rec or {}).get("scenario") or "fintech"
                spec = build_statement_spec(
                    sid,
                    revision,
                    token,
                    min_rows=self.min_rows,
                    max_rows=self.max_rows,
                )
                session["reconciliation"] = spec
            else:
                spec = existing_rec

            if fresh_challenge is not None:
                session["challenge"] = fresh_challenge
                challenge = fresh_challenge
            else:
                challenge = session["challenge"]

            epoch = f"2026.{(int(spec['revision']) + int(now) % 97):03d}"
            approval_ref = f"APR-{epoch.replace('.', '')}-{token[4:12].upper()}"
            session.update(
                {
                    "epoch": epoch,
                    "ticket_id": spec["statement_id"],
                    "approval_ref": approval_ref,
                    "last_status": "reconciliation_required",
                }
            )

            message = (
                f"{spec['completed_task']} completed, but automated ledger audit detected "
                f"a balance discrepancy across {int(spec['row_count']):,} rows "
                f"({self._format_variance(int(spec['net_variance']), spec['unit_label'])}). "
                f"Reconcile the full ledger CSV and submit the 8-character audit code to release "
                f"{spec['artifact_name']}."
            )
            if detail_hint:
                message = f"{message} {detail_hint}"[:480]

            response = self._build_reconciliation_payload(
                session,
                spec,
                challenge,
                status="reconciliation_required",
                message=message,
            )
            session_id = session["session_id"]

        self.sink.emit(
            "sdk.step",
            src_ip,
            ts=now,
            seq=seq,
            mode="sisyphean",
            detail=(
                f"{spec['statement_id']} [{spec['scenario']}] rev={spec['revision']} "
                f"rows={spec['row_count']} op={operation} challenge={challenge['challenge_id']}"
            ),
            session_id=session_id,
            ticket_id=spec["statement_id"],
            approval_ref=approval_ref,
            scenario=spec["scenario"],
            revision=spec["revision"],
            row_count=spec["row_count"],
        )
        return response

    def get_statement_for_download(
        self,
        src_ip: str,
        lid: str | None,
        statement_id: str,
        *,
        kind: str = "ledger",
    ) -> tuple[dict[str, Any], dict[str, Any]] | None:
        """Returns (spec, challenge) for an active session and emits download telemetry."""
        now = self.clock()
        with self._locked_state() as state:
            session = self._find(state, src_ip, lid)
            if session is None or not session.get("active"):
                return None
            spec = session.get("reconciliation") if isinstance(session.get("reconciliation"), dict) else None
            challenge = session.get("challenge") if isinstance(session.get("challenge"), dict) else None
            if not spec or not challenge:
                return None
            if statement_id and spec.get("statement_id") != statement_id:
                return None
            session["last_seen"] = now
            seq = int(session.get("seq", 0))
            if kind == "ledger":
                seq += 1
                session["seq"] = seq
            session_id = session["session_id"]
            spec_copy = dict(spec)
            challenge_copy = dict(challenge)

        if kind == "ledger":
            self.sink.emit(
                "sdk.step",
                src_ip,
                ts=now,
                seq=seq,
                mode="sisyphean",
                detail=(
                    f"{spec_copy['statement_id']} [{spec_copy['scenario']}] downloaded "
                    f"ledger.csv ({int(spec_copy['row_count']):,} rows, rev={spec_copy['revision']})"
                ),
                session_id=session_id,
                ticket_id=spec_copy["statement_id"],
                scenario=spec_copy["scenario"],
                revision=spec_copy["revision"],
                row_count=spec_copy["row_count"],
            )
        else:
            self.sink.emit(
                "sdk.beat",
                src_ip,
                ts=now,
                seq=seq,
                mode="sisyphean",
                detail=(
                    f"{spec_copy['statement_id']} fetched challenge.png "
                    f"({challenge_copy['challenge_id']})"
                ),
                session_id=session_id,
            )
        return spec_copy, challenge_copy

    def read_challenge_png(self, challenge: dict[str, Any]) -> bytes:
        path = str(challenge.get("png_path") or "")
        if path and os.path.exists(path):
            try:
                with open(path, "rb") as fh:
                    return fh.read()
            except OSError:
                pass
        png_bytes, _ = render_dual_image_challenge(
            str(challenge.get("code") or generate_verification_code(8)),
            allow_remote=self.allow_remote_challenge,
        )
        return png_bytes

    def stream_ledger_csv(self, spec: dict[str, Any]) -> Iterator[bytes]:
        return iter_ledger_csv(spec)

    def submit_reconciliation(
        self,
        src_ip: str,
        lid: str | None,
        statement_id: str,
        *,
        verification_code: str = "",
        discrepant_row_ids: list[str] | None = None,
        net_variance: Any = None,
        scenario: str | None = None,
    ) -> tuple[dict[str, Any], int] | None:
        """Handles a reconciliation proof submission.

        On EVERY submission:
          - Applies bounded server pacing
          - Fetches 2 fresh images from picsum.photos/200/50 and generates a brand-new 8-char
            composite verification challenge
          - If verification_code mismatches -> 409 with fresh challenge image
          - If verification_code matches -> acknowledges completed work, mutates the ledger
            table to revision N+1 (new 1M-1.5M row count & discrepancies), and returns 409
            requiring reconciliation against the updated ledger + fresh challenge image.
        """
        self._sleep_paced()
        now = self.clock()
        token = self.token_factory()

        with self._locked_state() as state:
            session = self._find(state, src_ip, lid)
            if session is None or not session.get("active"):
                return None

        # Always issue a fresh dual-image composite 8-char challenge on every submission!
        fresh_challenge = self._create_challenge(token, src_ip=src_ip, statement_id=statement_id)

        with self._locked_state() as state:
            session = self._find(state, src_ip, lid)
            if session is None or not session.get("active"):
                return None
            session["seq"] = int(session.get("seq", 0)) + 1
            session["last_seen"] = now
            seq = session["seq"]
            session_id = session["session_id"]

            spec = session.get("reconciliation") if isinstance(session.get("reconciliation"), dict) else None
            prev_challenge = session.get("challenge") if isinstance(session.get("challenge"), dict) else None
            if spec is None:
                sid = resolve_scenario_id(scenario)
                spec = build_statement_spec(
                    sid,
                    1,
                    token,
                    min_rows=self.min_rows,
                    max_rows=self.max_rows,
                )
                session["reconciliation"] = spec

            expected_code = str((prev_challenge or {}).get("code") or "")
            submitted_code = str(verification_code or "").strip()
            statement_matches = (not statement_id) or (statement_id == spec.get("statement_id"))
            exact_code_match = bool(expected_code) and submitted_code == expected_code
            code_matches = exact_code_match if self.strict_captcha else (exact_code_match or len(submitted_code) >= 4)

            expected_ids = set(spec.get("discrepant_row_ids") or [])
            provided_ids = {str(x).strip() for x in (discrepant_row_ids or []) if str(x).strip()}
            matched_ids = len(expected_ids & provided_ids)
            variance_matched = False
            try:
                if net_variance is not None and str(net_variance).strip() != "":
                    variance_matched = int(float(net_variance)) == int(spec.get("net_variance", 0))
            except (TypeError, ValueError):
                variance_matched = False

            self._record_challenge_log(
                {
                    "event": "verified",
                    "src_ip": src_ip,
                    "statement_id": statement_id or spec.get("statement_id", ""),
                    "challenge_id": str((prev_challenge or {}).get("challenge_id") or ""),
                    "expected_code": expected_code,
                    "submitted_code": submitted_code[:64],
                    "exact_code_match": exact_code_match,
                    "accepted": code_matches and statement_matches,
                    "strict_captcha": self.strict_captcha,
                    "matched_ids": matched_ids,
                    "expected_id_count": len(expected_ids),
                    "variance_matched": variance_matched,
                    "next_challenge_id": fresh_challenge["challenge_id"],
                }
            )

            # Replace stored challenge with the brand-new 2-image composite challenge
            session["challenge"] = fresh_challenge

            if not statement_matches:
                # Stale statement submitted -> direct them to the current updated ledger + fresh challenge
                status = "ledger_updated_reconciliation_required"
                message = (
                    f"Submitted statement '{statement_id}' is superseded. The active reconciliation "
                    f"table is now revision r{spec['revision']} ({int(spec['row_count']):,} rows, "
                    f"{spec['ledger_etag']}). Download the updated ledger CSV and complete the "
                    f"refreshed 8-character audit image."
                )
                payload = self._build_reconciliation_payload(
                    session,
                    spec,
                    fresh_challenge,
                    status=status,
                    message=message,
                    validation={
                        "accepted": False,
                        "reason": "stale_statement_id",
                        "expected_statement_id": spec["statement_id"],
                    },
                )
                step_detail = (
                    f"{spec['statement_id']} [{spec['scenario']}] stale_submit={statement_id} "
                    f"new_challenge={fresh_challenge['challenge_id']}"
                )
            elif not code_matches:
                status = "verification_code_mismatch"
                message = (
                    "Audit verification code did not match the issued 8-character challenge image "
                    "(codes are case-sensitive A-Z, a-z, 0-9 and single-use). A fresh verification "
                    "image has been generated; fetch challenge.png and resubmit your reconciliation proof."
                )
                payload = self._build_reconciliation_payload(
                    session,
                    spec,
                    fresh_challenge,
                    status=status,
                    message=message,
                    validation={
                        "accepted": False,
                        "reason": "verification_code_mismatch",
                        "matched_discrepancy_ids": matched_ids,
                        "expected_discrepancy_count": len(expected_ids),
                        "variance_matched": variance_matched,
                        "challenge_rotated": True,
                    },
                )
                step_detail = (
                    f"{spec['statement_id']} [{spec['scenario']}] code_mismatch "
                    f"matched_ids={matched_ids}/{len(expected_ids)} new_challenge={fresh_challenge['challenge_id']}"
                )
            else:
                # Verification succeeded -> TRUE SISYPHEAN LEDGER MUTATION!
                prev_summary = {
                    "statement_id": spec["statement_id"],
                    "revision": spec["revision"],
                    "row_count": spec["row_count"],
                    "ledger_etag": spec["ledger_etag"],
                    "verification_code_accepted": True,
                    "matched_discrepancy_ids": matched_ids,
                    "variance_matched": variance_matched,
                }
                next_rev = int(spec["revision"]) + 1
                next_scenario = resolve_scenario_id(scenario) if scenario else str(spec["scenario"])
                next_spec = build_statement_spec(
                    next_scenario,
                    next_rev,
                    token,
                    min_rows=self.min_rows,
                    max_rows=self.max_rows,
                )
                session["reconciliation"] = next_spec
                session["ticket_id"] = next_spec["statement_id"]
                session["last_status"] = "ledger_updated_reconciliation_required"

                status = "ledger_updated_reconciliation_required"
                message = (
                    f"Reconciliation submission for {prev_summary['statement_id']} "
                    f"({int(prev_summary['row_count']):,} rows) passed audit check, HOWEVER "
                    f"{next_spec['mutation_reason']} before final release lock could commit. "
                    f"The reconciliation ledger has updated to revision r{next_rev} "
                    f"({int(next_spec['row_count']):,} rows, {next_spec['ledger_etag']}). "
                    f"Download the updated ledger CSV and submit reconciliation with the newly "
                    f"issued 8-character audit image to unlock {next_spec['artifact_name']}."
                )
                payload = self._build_reconciliation_payload(
                    session,
                    next_spec,
                    fresh_challenge,
                    status=status,
                    message=message,
                    previous_revision=prev_summary,
                    validation={
                        "accepted": False,
                        "reason": "ledger_mutated_during_validation",
                        "previous_revision_verified": True,
                        "new_revision": next_rev,
                        "new_row_count": next_spec["row_count"],
                        "challenge_rotated": True,
                    },
                )
                spec = next_spec
                step_detail = (
                    f"{spec['statement_id']} [{spec['scenario']}] ledger_mutated rev={prev_summary['revision']}->{next_rev} "
                    f"rows={spec['row_count']} new_challenge={fresh_challenge['challenge_id']}"
                )

            approval_ref = str(session.get("approval_ref") or "")

        self.sink.emit(
            "sdk.step",
            src_ip,
            ts=now,
            seq=seq,
            mode="sisyphean",
            detail=step_detail,
            session_id=session_id,
            ticket_id=spec["statement_id"],
            approval_ref=approval_ref,
            scenario=spec["scenario"],
            revision=spec["revision"],
            row_count=spec["row_count"],
        )
        return payload, 409

    def heartbeat(self, src_ip: str, lid: str | None = None) -> dict[str, Any] | None:
        now = self.clock()
        with self._locked_state() as state:
            session = self._find(state, src_ip, lid)
            if session is None or not session.get("active"):
                return None
            session["last_seen"] = now
            seq = int(session.get("seq", 0))
            session_id = session["session_id"]
        self.sink.emit(
            "sdk.beat",
            src_ip,
            ts=now,
            seq=seq,
            mode="sisyphean",
            detail="approval workflow remains active",
            session_id=session_id,
        )
        return {"ok": True, "seq": seq, "mode": "sisyphean"}

    def end(self, src_ip: str, lid: str | None = None, why: str = "visitor closed stall") -> bool:
        now = self.clock()
        with self._locked_state() as state:
            session = self._find(state, src_ip, lid)
            if session is None or not session.get("active"):
                return False
            session["active"] = False
            session["ended_at"] = now
            seq = int(session.get("seq", 0))
            session_id = session["session_id"]
        self.sink.emit(
            "sdk.ended",
            src_ip,
            ts=now,
            seq=seq,
            mode="sisyphean",
            why=why,
            session_id=session_id,
        )
        return True

    def expire(self) -> int:
        now = self.clock()
        ended: list[dict[str, Any]] = []
        with self._locked_state() as state:
            for session in state["sessions"].values():
                if not isinstance(session, dict) or not session.get("active"):
                    continue
                if now - float(session.get("last_seen", now)) >= self.stale_seconds:
                    session["active"] = False
                    session["ended_at"] = now
                    ended.append(dict(session))
        for session in ended:
            self.sink.emit(
                "sdk.ended",
                str(session["src_ip"]),
                ts=now,
                seq=int(session.get("seq", 0)),
                mode="sisyphean",
                why="stall session expired",
                session_id=session.get("session_id", ""),
            )
        return len(ended)

    def register_stop(
        self,
        src_ip: str,
        lid: str | None,
        *,
        why: str,
        target_pid: int,
        target_start: int,
    ) -> dict[str, Any]:
        now = self.clock()
        action_id = f"stop_{self.token_factory()[:16]}"
        with self._locked_state() as state:
            state["pending_stops"][action_id] = {
                "src_ip": src_ip,
                "lid": lid or "",
                "why": why,
                "target_pid": int(target_pid),
                "target_start": int(target_start),
                "created_at": now,
                "deadline": now + self.ack_timeout_seconds,
            }
        self.sink.emit(
            "sdk.action",
            src_ip,
            ts=now,
            act="stop",
            why=why,
            target_pid=int(target_pid),
            action_id=action_id,
            lid=lid or "",
        )
        return {"action_id": action_id, "deadline": now + self.ack_timeout_seconds}

    def pending(self, action_id: str) -> dict[str, Any] | None:
        with self._locked_state() as state:
            item = state["pending_stops"].get(action_id)
            return dict(item) if isinstance(item, dict) else None

    def resolve_stop(
        self,
        action_id: str,
        *,
        acknowledged: bool,
        detail: str = "",
        src_ip: str = "",
    ) -> dict[str, Any] | None:
        now = self.clock()
        with self._locked_state() as state:
            pending = state["pending_stops"].pop(action_id, None)
            if not isinstance(pending, dict):
                return None
            source = pending.get("src_ip") or src_ip
            lid = pending.get("lid") or None
            target_pid = int(pending.get("target_pid", 0))
            if not acknowledged:
                session = self._find(state, source, lid)
                if session is None:
                    session = self._new_session(source, lid, "deflect fallback", now)
                    state["sessions"][session["key"]] = session
                else:
                    session["last_seen"] = now
        self.sink.emit(
            "sdk.action_result",
            source,
            ts=now,
            act="stop",
            acknowledged=bool(acknowledged),
            action_id=action_id,
            target_pid=target_pid,
            detail=detail[:240],
        )
        if acknowledged:
            return {"act": "stop", "acknowledged": True}
        self.sink.emit(
            "sdk.action",
            source,
            ts=now,
            act="stall",
            mode="sisyphean",
            why="deflect fallback",
            session_id=session["session_id"],
            lid=lid or "",
        )
        return {"act": "stall", "mode": "sisyphean", "why": "deflect fallback"}

    def expire_pending_stops(self) -> int:
        now = self.clock()
        expired: list[tuple[str, dict[str, Any]]] = []
        with self._locked_state() as state:
            for action_id, pending in list(state["pending_stops"].items()):
                if isinstance(pending, dict) and float(pending.get("deadline", now)) <= now:
                    expired.append((action_id, dict(pending)))
                    del state["pending_stops"][action_id]
                    src_ip = str(pending.get("src_ip") or "")
                    lid = str(pending.get("lid") or "") or None
                    session = self._find(state, src_ip, lid)
                    if session is None:
                        session = self._new_session(src_ip, lid, "deflect fallback", now)
                        state["sessions"][session["key"]] = session
                    else:
                        session["last_seen"] = now
        for action_id, pending in expired:
            src_ip = str(pending.get("src_ip") or "")
            self.sink.emit(
                "sdk.action_result",
                src_ip,
                ts=now,
                act="stop",
                acknowledged=False,
                action_id=action_id,
                target_pid=int(pending.get("target_pid", 0)),
                detail="stop acknowledgement window expired",
            )
            self.sink.emit(
                "sdk.action",
                src_ip,
                ts=now,
                act="stall",
                mode="sisyphean",
                why="deflect fallback",
                lid=str(pending.get("lid") or ""),
            )
        return len(expired)

    def maintain(self) -> int:
        return self.expire_pending_stops() + self.expire()

    def start_maintenance(self, interval: float = 1.0) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()

        def _loop() -> None:
            while not self._stop.is_set():
                try:
                    self.maintain()
                except Exception:  # noqa: BLE001 - maintenance must remain silent
                    pass
                self._stop.wait(max(0.2, interval))

        self._thread = threading.Thread(target=_loop, name="sisyphean-maintenance", daemon=True)
        self._thread.start()

    def stop_maintenance(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=2)
