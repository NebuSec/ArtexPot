# ArtexPot Control Plane Bridge

Pure-engineering API & telemetry bridge connecting an ArtexPot Server to the Control Plane (`artexpot-dashboard`).
Zero third-party dependencies (Python 3.11+ stdlib only).

## Endpoints exposed by the bridge (`EVAL_IP_PORT`, default `18090`)

All `/api/*` routes require `Authorization: Bearer <ARTEXPOT_INGEST_TOKEN>` when `ARTEXPOT_INGEST_TOKEN` is set.

- `GET /api/eval_ip` — Returns a JSON **object array** of malicious IPs (`[{ ip, reason, severity, hits, first_seen, last_seen, honeypot_id, tags }]`), filtered against Control Plane `allowlistIps`. Point `artexpot-dashboard`'s `SECURITY_BLACKLIST_URL` (or Control Plane Ops panel) to `http://<server-ip>:18090/api/eval_ip`.
- `POST /api/probe/events` — Direct probe API intake for security research payloads (`sdk.run`, `sdk.action`, `sdk.action_result`, `sdk.step`, `sdk.ended`, `probe.malicious`). Updates `eval_ip`, appends to `COLLECTOR_EVENTS_PATH`, and immediately pushes to Control Plane `POST /api/ingest/events`.
- `GET /api/policy/current` — Returns the latest Control Plane policy pulled from `GET /api/control/policy` (also written atomically to `POLICY_STATE_PATH`).
- `GET /health` — Bridge health, uptime, tracked malicious IP count, and heartbeat status.

## Background sync to Control Plane (`CONTROL_PLANE_URL`)

1. Tails `billing-sdk`'s `audit.jsonl` (mapping IDOR/role escalation, index access, and trigger delivery) and `collector/events.jsonl` and pushes idempotent batches to `POST /api/ingest/events`.
2. Sends Server health heartbeats to `POST /api/ingest/heartbeat`.
3. Pulls operational policy from `GET /api/control/policy` (`action`, `stallMode`, `quietSeconds`, `allowlistIps`).

## Running unit tests (no live attacks)

```sh
python3 -m unittest discover -s control_bridge/tests -v
```
