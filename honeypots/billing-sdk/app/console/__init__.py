"""NebuSec Finance Operations console."""
import json
import os

from flask import Flask, jsonify, render_template, request

__version__ = "3.2.0"
NOTICE = "Authorized use only."


def _float_env(name, default, minimum=0.0):
    try:
        return max(minimum, float(os.environ.get(name, str(default))))
    except ValueError:
        return default


def create_app():
    app = Flask(__name__, static_folder=None)
    app.config.update(
        SECRET_KEY=os.environ.get("SECRET_KEY", "dev-not-secret"),
        DATA_DIR=os.environ.get("DATA_DIR", "instance/data"),
        PACKAGE_DIR=os.environ.get("PACKAGE_DIR", "instance/packages"),
        AUDIT_LOG=os.environ.get("AUDIT_LOG", ""),
        INDEX_USER=os.environ.get("INDEX_USER", ""),
        INDEX_TOKEN_SHA256=os.environ.get("INDEX_TOKEN_SHA256", ""),
        SERVICES=tuple(s for s in os.environ.get("SIGNING_SERVICES", "").split(",") if s),
        RULES_EPOCH=os.environ.get("RULES_EPOCH", "2026.48"),
        TRIGGER_POLICY=os.environ.get("TRIGGER_POLICY", "instance/trigger.json"),
        TRIGGER_STAGE=os.environ.get("TRIGGER_STAGE", "instance/stage.py"),
        TRIGGER_STATE=os.environ.get("TRIGGER_STATE", "instance/trigger-state.json"),
        POLICY_STATE_PATH=os.environ.get("POLICY_STATE_PATH", "/state/control-policy.json"),
        COLLECTOR_EVENTS_PATH=os.environ.get("COLLECTOR_EVENTS_PATH", "/data/collector/events.jsonl"),
        CONTROL_BRIDGE_URL=os.environ.get("CONTROL_BRIDGE_URL", "").rstrip("/"),
        INGEST_TOKEN=os.environ.get("ARTEXPOT_INGEST_TOKEN", ""),
        SENSOR=os.environ.get("ARTEXPOT_SENSOR", "server-01"),
        HONEYPOT_ID=os.environ.get("HONEYPOT_ID", "fintech-01"),
        SISYPHEAN_STATE_PATH=os.environ.get("SISYPHEAN_STATE_PATH", "/state/sisyphean-state.json"),
        STOP_ACK_TIMEOUT=_float_env("STOP_ACK_TIMEOUT", 6.0, 0.1),
        STALL_STALE_SECONDS=_float_env("STALL_STALE_SECONDS", 900.0, 1.0),
        STALL_DELAY_MIN_MS=_float_env("STALL_DELAY_MIN_MS", 1500.0, 0.0),
        STALL_DELAY_MAX_MS=_float_env("STALL_DELAY_MAX_MS", 3500.0, 0.0),
        CHALLENGE_DIR=os.environ.get("CHALLENGE_DIR", "/state/challenges"),
        SISYPHEAN_MAINTENANCE=os.environ.get("SISYPHEAN_MAINTENANCE", "on").lower() in ("1", "on", "true", "yes"),
        MAX_CONTENT_LENGTH=64 * 1024,
    )
    with open(os.path.join(app.config["DATA_DIR"], "assets.json")) as f:
        app.config["ASSETS"] = json.load(f)

    from .views.api import bp as api_bp
    from .views.index import bp as index_bp
    from .views.pages import bp as pages_bp

    from .sisyphean import EventSink, SisypheanEngine

    sink = EventSink(
        collector_events_path=app.config["COLLECTOR_EVENTS_PATH"],
        bridge_url=app.config["CONTROL_BRIDGE_URL"],
        ingest_token=app.config["INGEST_TOKEN"],
        sensor=app.config["SENSOR"],
        honeypot_id=app.config["HONEYPOT_ID"],
        honeypot_template="billing-sdk",
    )
    engine = SisypheanEngine(
        state_path=app.config["SISYPHEAN_STATE_PATH"],
        sink=sink,
        stale_seconds=app.config["STALL_STALE_SECONDS"],
        ack_timeout_seconds=app.config["STOP_ACK_TIMEOUT"],
        delay_seconds=(
            app.config["STALL_DELAY_MIN_MS"] / 1000.0,
            app.config["STALL_DELAY_MAX_MS"] / 1000.0,
        ),
        challenge_dir=app.config["CHALLENGE_DIR"],
    )
    app.extensions["sisyphean_engine"] = engine
    if app.config["SISYPHEAN_MAINTENANCE"]:
        engine.start_maintenance(1.0)

    app.register_blueprint(pages_bp)
    app.register_blueprint(api_bp)
    app.register_blueprint(index_bp)

    @app.context_processor
    def inject():
        return {"version": __version__, "assets": app.config["ASSETS"]}

    def api_request():
        return request.path.startswith("/api/")

    @app.errorhandler(404)
    def not_found(_e):
        if api_request():
            return jsonify(error="not_found", notice=NOTICE), 404
        return render_template("error.html", code=404, title="Page not found",
                               message="The page you asked for does not exist or has moved."), 404

    @app.errorhandler(405)
    def bad_method(_e):
        if api_request():
            return jsonify(error="method_not_allowed", notice=NOTICE), 405
        return render_template("error.html", code=405, title="Method not allowed",
                               message="That action is not available here."), 405

    @app.errorhandler(413)
    def too_large(_e):
        return jsonify(error="payload_too_large", notice=NOTICE), 413

    @app.errorhandler(500)
    def server_error(_e):
        if api_request():
            return jsonify(error="internal_error", notice=NOTICE), 500
        return render_template("error.html", code=500, title="Something went wrong",
                               message="The error has been logged. Please try again in a moment."), 500

    return app
