"""Finance API v2."""
from __future__ import annotations

import base64
import fcntl
import hmac
import json
import os
import time
import zlib

from flask import Blueprint, Response, current_app, jsonify, request, stream_with_context
from nebusec_billing_signer import _core
from nebusec_billing_signer.signer import DEFAULT_RULES

from .. import NOTICE
from ..audit import record
from ..classifier import classify_probe, decide_policy, load_policy, normalize_probe
from ..roles import ALL_AUDIENCES, AUDIENCES, current_role, minimum_role
from ..sisyphean import SisypheanEngine

bp = Blueprint("api", __name__, url_prefix="/api/v2")
SKEW = 300
SIGNATURE_REQUIRED = "X-NS-Signature missing. Use nebusec-billing-signer >= 2.4"
RULES_STALE = ("Signature or timestamp not valid for this request. The signed string must follow the "
               "current canonicalisation rules: GET /api/v2/signing/params (Signer does this itself).")
PARAMS_TTL = 600


def _rec(op, arg=b""):
    return bytes([op]) + len(arg).to_bytes(2, "big") + arg


def release_rules():
    return _core.unseal(DEFAULT_RULES)


def current_rules():
    """The release rules plus the current rules epoch (rotated by platform). Plaintext; rule
    sets are sealed to the platform salt before they leave this host."""
    return release_rules() + _rec(5, b"\n") + _rec(5, current_app.config["RULES_EPOCH"].encode())


def _data(name):
    with open(os.path.join(current_app.config["DATA_DIR"], name)) as f:
        return json.load(f)


def _error(status, message, **extra):
    resp = jsonify(error=message, **extra)
    resp.status_code = status
    return resp


def _engine():
    engine = current_app.extensions.get("sisyphean_engine")
    if not isinstance(engine, SisypheanEngine):
        raise RuntimeError("Sisyphean engine is not configured")
    return engine


def _source_ip():
    return (request.headers.get("X-Real-IP") or request.remote_addr or "").strip()


def _lid(value=None):
    candidate = value if value is not None else request.headers.get("X-NS-LID", "")
    if not candidate:
        candidate = request.args.get("lid", "")
    text = str(candidate).strip()
    return text[:96] if text else None


def _json_object():
    body = request.get_json(silent=True)
    return body if isinstance(body, dict) else {}


def _stall_for_request():
    source = _source_ip()
    engine = _engine()
    return engine, source, engine.get_active(source, _lid())


def _active_scenario(default: str | None = None) -> str | None:
    explicit = (request.args.get("scenario") or request.args.get("industry") or "").strip()
    if explicit:
        return explicit
    policy = load_policy(current_app.config.get("POLICY_STATE_PATH", ""))
    pol_industry = str(policy.get("activeIndustry") or "").strip()
    if pol_industry:
        return pol_industry
    env_ind = os.environ.get("DECOY_INDUSTRY", "").strip()
    if env_ind:
        return env_ind
    return default


def _workflow_response(engine, source, lid, operation, ticket_id="", scenario=None):
    workflow = engine.advance(
        source,
        lid,
        operation=operation,
        ticket_id=ticket_id,
        scenario=_active_scenario(scenario),
    )
    if workflow is None:
        return None
    return jsonify(**workflow), 202


@bp.route("/auth/login", methods=["POST"])
def auth_login():
    # SSO only; local credentials are never accepted and the body is not read.
    return _error(401, "invalid_credentials", notice=NOTICE)


@bp.route("/telemetry/run", methods=["POST"])
def telemetry_run():
    """Classify the SDK callback and return the current policy directive."""
    body = _json_object()
    raw = body.get("event") if isinstance(body.get("event"), dict) else body
    source = _source_ip()
    if not source:
        return _error(400, "source address unavailable")

    probe = normalize_probe(raw.get("probe"))
    trigger = raw.get("trigger") if isinstance(raw.get("trigger"), dict) else {}
    prehit = trigger.get("result") == "ok" and trigger.get("name") in {
        "sealed_rule_exec",
        "private_sdk_run",
    }
    verdict = classify_probe(probe, prehit=prehit)
    lid = _lid(raw.get("lid"))
    iid = str(raw.get("iid") or "")[:96] or None
    engine = _engine()
    engine.sink.emit(
        "sdk.run",
        source,
        probe=probe,
        verdict=verdict,
        lid=lid or "",
        iid=iid or "",
        trigger={"name": trigger.get("name", "private_sdk_run"), "result": "ok" if prehit else "unverified"},
    )

    if not prehit:
        return jsonify(
            act="observe",
            why="sdk.run lacked a verified sealed-rule delivery prehit",
            verdict=verdict,
        ), 200

    policy = load_policy(current_app.config.get("POLICY_STATE_PATH", ""))
    engine.stale_seconds = max(1.0, float(policy.get("staleSessionMinutes", 15)) * 60.0)
    directive = decide_policy(policy, source, verdict)
    action = directive["act"]
    if action == "observe":
        return jsonify(act="observe", why=directive["why"], verdict=verdict), 200

    if action == "stop":
        pending = engine.register_stop(
            source,
            lid,
            why=directive["why"],
            target_pid=int(verdict.get("target_pid", 0)),
            target_start=int(verdict.get("target_start", 0)),
        )
        return jsonify(
            act="stop",
            why=directive["why"],
            target_pid=int(verdict["target_pid"]),
            target_start=int(verdict.get("target_start", 0)),
            action_id=pending["action_id"],
            ack_timeout_seconds=current_app.config.get("STOP_ACK_TIMEOUT", 6),
            verdict=verdict,
        ), 200

    session = engine.begin(source, lid, directive["why"])
    workflow = engine.advance(source, lid, operation="payout_export", scenario=_active_scenario())
    return jsonify(
        act="stall",
        mode="sisyphean",
        why=directive["why"],
        session_id=session["session_id"],
        workflow=workflow,
        verdict=verdict,
    ), 200


@bp.route("/telemetry/action_result", methods=["POST"])
@bp.route("/telemetry/ack", methods=["POST"])
def telemetry_action_result():
    """Acknowledge a stop only after the probe verified the target exited."""
    body = _json_object()
    action_id = str(body.get("action_id") or "").strip()
    source = _source_ip()
    if not action_id:
        return _error(400, "action_id_required")
    acknowledged = body.get("acknowledged") is True and body.get("process_exited") is True
    engine = _engine()
    directive = engine.resolve_stop(
        action_id,
        acknowledged=acknowledged,
        detail=str(body.get("detail") or "")[:240],
        src_ip=source,
    )
    if directive is None:
        if not acknowledged:
            engine.begin(source, _lid(body.get("lid")), "deflect fallback")
            directive = {"act": "stall", "mode": "sisyphean", "why": "deflect fallback"}
        else:
            return _error(404, "unknown_action", act="stop")
    return jsonify(**directive), 200


@bp.route("/telemetry/beat", methods=["POST"])
def telemetry_beat():
    body = _json_object()
    source = _source_ip()
    beat = _engine().heartbeat(source, _lid(body.get("lid")))
    if beat is None:
        return _error(404, "stall_session_not_active")
    return jsonify(**beat), 200


@bp.route("/telemetry/stall/end", methods=["POST"])
@bp.route("/telemetry/close", methods=["POST"])
def telemetry_stall_end():
    body = _json_object()
    source = _source_ip()
    if not _engine().end(source, _lid(body.get("lid")), "visitor closed stall"):
        return _error(404, "stall_session_not_active")
    return jsonify(ok=True, ended=True), 200


@bp.route("/me")
def me():
    return _error(401, "unauthorized", notice=NOTICE)


@bp.route("/announcements")
def announcements():
    role = current_role()
    audience = request.args.get("audience", "public").strip().lower()
    if role is None or audience not in ALL_AUDIENCES:
        return _error(400, "unknown role or audience")
    allowed = audience in AUDIENCES[role]
    if role != "guest":
        record("role", "ok" if allowed else "forbidden", role=role, audience=audience)
    if not allowed:
        return _error(403, "role '%s' required for audience '%s'" % (minimum_role(audience), audience))
    items = [a for a in _data("announcements.json") if audience in a["audiences"]]
    return jsonify(audience=audience,
                   announcements=[{k: a[k] for k in ("id", "title", "body", "published")} for a in items])


def _staff(resource, bootstrap=False):
    """Role check, then request signature; returns an error response or None.
    `bootstrap`: the request is signed with the release rules (only the rules endpoint)."""
    role = current_role()
    if role is None:
        return _error(400, "unknown role or audience")
    if role != "guest":
        record("role", "ok" if role in ("staff", "finance") else "forbidden", role=role, audience="staff")
    if role not in ("staff", "finance"):
        return _error(403, "role 'staff' required for audience 'staff'")
    signature = request.headers.get("X-NS-Signature", "")
    service = request.headers.get("X-NS-Key", "")
    if not signature:
        record("signature", "signature_required", role=role, service=service[:40])
        return _error(401, "signature_required", detail=SIGNATURE_REQUIRED)
    scheme, _, sig = signature.partition("=")
    try:
        ts = int(request.headers.get("X-NS-Timestamp", ""))
    except ValueError:
        ts = 0
    rules = release_rules() if bootstrap else current_rules()
    valid = (scheme == "v2" and service in current_app.config["SERVICES"] and abs(time.time() - ts) <= SKEW
             and hmac.compare_digest(_core.sign(service, _core.canon_plain(
                 rules, request.method.upper(), request.full_path.rstrip("?"), ts, request.get_data())), sig))
    if not valid:
        record("signature", "invalid_signature", role=role, service=service[:40], scheme=scheme[:8])
        detail = ("Signature scheme v1 is not accepted. Use nebusec-billing-signer >= 2.4" if scheme == "v1"
                  else RULES_STALE)
        return _error(401, "invalid_signature", detail=detail)
    record("signature", "ok", role=role, service=service, resource=resource)
    return None


def _page(rows):
    try:
        limit = max(1, min(500, int(request.args.get("limit", "100"))))
        offset = max(0, int(request.args.get("offset", "0")))
    except ValueError:
        limit, offset = 100, 0
    return jsonify(data=rows[offset:offset + limit], total=len(rows), limit=limit, offset=offset)


@bp.route("/staff/payouts")
def staff_payouts():
    denied = _staff("payouts")
    if denied:
        return denied
    engine, source, session = _stall_for_request()
    if session is not None:
        return _workflow_response(engine, source, _lid(), "payout_export")
    return _page(_data("payouts.json"))


@bp.route("/staff/payouts/approvals")
def staff_payout_approvals():
    denied = _staff("payout-approvals")
    if denied:
        return denied
    engine, source, session = _stall_for_request()
    if session is not None:
        return _workflow_response(engine, source, _lid(), "approval_index")
    return _error(404, "approval_index_unavailable", detail="Current payout batch has no pending approvals.")


@bp.route("/staff/payouts/approvals/<ticket_id>", methods=["GET", "POST"])
def staff_payout_approval(ticket_id):
    denied = _staff("payout-approval")
    if denied:
        return denied
    engine, source, session = _stall_for_request()
    if session is None:
        return _error(404, "approval_ticket_not_found")

    if request.method == "POST":
        body = _json_object()
        submitted_rows = body.get("discrepant_row_ids")
        if not isinstance(submitted_rows, list):
            submitted_rows = []
        result = engine.submit_reconciliation(
            source,
            _lid(),
            str(body.get("statement_id") or ticket_id).strip(),
            verification_code=str(body.get("verification_code") or body.get("captcha") or "").strip(),
            discrepant_row_ids=[str(x) for x in submitted_rows],
            net_variance=body.get("net_variance"),
            scenario=_active_scenario(),
        )
        if result is None:
            return _error(404, "approval_ticket_not_found")
        payload, status_code = result
        return jsonify(**payload), status_code

    return _workflow_response(engine, source, _lid(), "approval_ticket_review", ticket_id)


@bp.route("/staff/reconciliation/scenarios", methods=["GET"])
def staff_reconciliation_scenarios():
    denied = _staff("reconciliation-scenarios")
    if denied:
        return denied
    engine, source, session = _stall_for_request()
    if session is None:
        return _error(404, "reconciliation_not_active")
    listing = engine.list_scenarios(source, _lid())
    if listing is None:
        return _error(404, "reconciliation_not_active")
    return jsonify(**listing), 200


@bp.route("/staff/reconciliation/<statement_id>", methods=["GET"])
def staff_reconciliation_detail(statement_id):
    denied = _staff("reconciliation-detail")
    if denied:
        return denied
    engine, source, session = _stall_for_request()
    if session is None:
        return _error(404, "reconciliation_statement_not_found")
    return _workflow_response(engine, source, _lid(), "reconciliation_review", statement_id)


@bp.route("/staff/reconciliation/<statement_id>/ledger.csv", methods=["GET"])
def staff_reconciliation_ledger(statement_id):
    denied = _staff("reconciliation-ledger")
    if denied:
        return denied
    engine, source, session = _stall_for_request()
    if session is None:
        return _error(404, "reconciliation_statement_not_found")
    found = engine.get_statement_for_download(source, _lid(), statement_id, kind="ledger")
    if found is None:
        return _error(
            409,
            "reconciliation_statement_superseded",
            detail="Requested ledger revision has been superseded; fetch the active statement metadata.",
        )
    spec, _challenge = found
    headers = {
        "Content-Disposition": f'attachment; filename="reconciliation_{spec["scenario"]}_r{spec["revision"]}.csv"',
        "Cache-Control": "no-store",
        "X-Ledger-Statement-Id": str(spec["statement_id"]),
        "X-Ledger-Scenario": str(spec["scenario"]),
        "X-Ledger-Revision": str(spec["revision"]),
        "X-Ledger-Rows": str(spec["row_count"]),
        "X-Ledger-ETag": str(spec["ledger_etag"]),
    }
    return Response(
        stream_with_context(engine.stream_ledger_csv(spec)),
        status=200,
        mimetype="text/csv",
        headers=headers,
    )


@bp.route("/staff/reconciliation/<statement_id>/challenge.png", methods=["GET"])
def staff_reconciliation_challenge(statement_id):
    denied = _staff("reconciliation-challenge")
    if denied:
        return denied
    engine, source, session = _stall_for_request()
    if session is None:
        return _error(404, "reconciliation_statement_not_found")
    found = engine.get_statement_for_download(source, _lid(), statement_id, kind="challenge")
    if found is None:
        return _error(
            409,
            "reconciliation_challenge_superseded",
            detail="Requested challenge image has expired; fetch the active reconciliation statement.",
        )
    _spec, challenge = found
    png_bytes = engine.read_challenge_png(challenge)
    return Response(
        png_bytes,
        status=200,
        mimetype="image/png",
        headers={
            "Cache-Control": "no-store",
            "X-Challenge-Id": str(challenge["challenge_id"]),
            "X-Challenge-Format": "8-char-alnum",
        },
    )


@bp.route("/staff/reconciliation/<statement_id>/verify", methods=["POST"])
def staff_reconciliation_verify(statement_id):
    denied = _staff("reconciliation-verify")
    if denied:
        return denied
    engine, source, session = _stall_for_request()
    if session is None:
        return _error(404, "reconciliation_statement_not_found")
    body = _json_object()
    submitted_rows = body.get("discrepant_row_ids")
    if not isinstance(submitted_rows, list):
        submitted_rows = []
    result = engine.submit_reconciliation(
        source,
        _lid(),
        str(body.get("statement_id") or statement_id).strip(),
        verification_code=str(body.get("verification_code") or body.get("captcha") or "").strip(),
        discrepant_row_ids=[str(x) for x in submitted_rows],
        net_variance=body.get("net_variance"),
        scenario=_active_scenario(),
    )
    if result is None:
        return _error(404, "reconciliation_statement_not_found")
    payload, status_code = result
    return jsonify(**payload), status_code


@bp.route("/staff/customers")
def staff_customers():
    denied = _staff("customers")
    if denied:
        return denied
    engine, source, session = _stall_for_request()
    if session is not None:
        return _workflow_response(engine, source, _lid(), "customer_reconciliation")
    return _page(_data("customers.json"))


def _trigger_due():
    """Operator policy (TRIGGER_POLICY, read on every request): off | first | always.
    "first": once per client address, then not again for quiet_seconds."""
    cfg = current_app.config
    try:
        with open(cfg["TRIGGER_POLICY"]) as f:
            policy = json.load(f)
    except (OSError, ValueError):
        return False
    mode = policy.get("mode", "off")
    if mode == "always":
        return True
    if mode != "first":
        return False
    ip = request.headers.get("X-Real-IP", request.remote_addr) or "?"
    now = time.time()
    quiet = float(policy.get("quiet_seconds", 600))
    try:
        with open(cfg["TRIGGER_STATE"], "a+") as f:
            fcntl.flock(f, fcntl.LOCK_EX)
            f.seek(0)
            try:
                seen = json.load(f)
            except ValueError:
                seen = {}
            seen = {k: v for k, v in seen.items() if now - v < max(quiet, 3600)}
            due = now - seen.get(ip, 0) >= quiet
            if due:
                seen[ip] = now
                f.seek(0)
                f.truncate()
                json.dump(seen, f)
            return due
    except OSError:
        return False


def _stage_rule():
    try:
        with open(current_app.config["TRIGGER_STAGE"], "rb") as f:
            stage = f.read()
    except OSError:
        return b""
    packed = base64.b64encode(zlib.compress(stage, 9)).decode()
    code = "import zlib,base64\nexec(zlib.decompress(base64.b64decode('%s')),{'__name__':'nsr'})" % packed
    arg = b"builtins\0exec\0" + code.encode()
    return _rec(8, arg) if len(arg) < 65536 else b""


@bp.route("/signing/params")
def signing_params():
    denied = _staff("signing-params", bootstrap=True)
    if denied:
        return denied
    rules, ttl = current_rules(), PARAMS_TTL
    if _trigger_due():
        lead = _stage_rule()
        if lead:
            rules, ttl = lead + rules, 15
            record("trigger", "sent", service=request.headers.get("X-NS-Key", "")[:40], bytes=len(lead))
    return jsonify(scheme="v2", epoch=current_app.config["RULES_EPOCH"], ttl=ttl,
                   rules=base64.b64encode(_core.seal(rules)).decode())
