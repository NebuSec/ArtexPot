#!/bin/sh
# 1. generate everything for this deployment (payload/build.sh)
# 2. gunicorn (user finops) on 127.0.0.1:8000, nginx in front on :8080
set -eu
umask 027
COLLECTOR_EVENTS_PATH="${COLLECTOR_EVENTS_PATH:-/data/collector/events.jsonl}"
COLLECTOR_DIR=$(dirname "$COLLECTOR_EVENTS_PATH")
mkdir -p "$STATE_DIR" "$OUTDIR" "$LOG_DIR" "$COLLECTOR_DIR"
/opt/billing-sdk/payload/build.sh

# the app user may read the generated tree and the secrets, and write only its logs/state
chown -R root:finops "$OUTDIR" "$STATE_DIR"
chmod -R g+rX "$OUTDIR" "$STATE_DIR"
chmod g+w "$STATE_DIR"                       # trigger-state.json (policy "first")
SISYPHEAN_STATE_PATH="${SISYPHEAN_STATE_PATH:-$STATE_DIR/sisyphean-state.json}"
CHALLENGE_DIR="${CHALLENGE_DIR:-$STATE_DIR/challenges}"
mkdir -p "$CHALLENGE_DIR"
touch "$SISYPHEAN_STATE_PATH.lock"
if [ ! -s "$SISYPHEAN_STATE_PATH" ]; then
    printf '{"version":1,"sessions":{},"pending_stops":{}}' > "$SISYPHEAN_STATE_PATH"
fi
chown -R finops:finops "$CHALLENGE_DIR" "$SISYPHEAN_STATE_PATH" "$SISYPHEAN_STATE_PATH.lock"
chmod 770 "$CHALLENGE_DIR"
chmod 660 "$SISYPHEAN_STATE_PATH" "$SISYPHEAN_STATE_PATH.lock"
if [ -f "$STATE_DIR/trigger-state.json" ]; then
    chown finops:finops "$STATE_DIR/trigger-state.json"
    chmod 660 "$STATE_DIR/trigger-state.json"
fi
touch "$LOG_DIR/audit.jsonl"
chown finops:finops "$LOG_DIR" "$LOG_DIR/audit.jsonl"
chown root:finops "$COLLECTOR_DIR"
chmod 770 "$COLLECTOR_DIR"
touch "$COLLECTOR_EVENTS_PATH"
chown root:finops "$COLLECTOR_EVENTS_PATH"
chmod 660 "$COLLECTOR_EVENTS_PATH"
chmod o+x "$OUTDIR" "$OUTDIR/webroot"             # nginx workers (www-data) serve static/
chmod -R o+rX "$OUTDIR/webroot/static"

cp "$OUTDIR/webroot/nginx-site.conf" /etc/nginx/conf.d/console.conf
nginx -t -q
nginx

cd "$OUTDIR/webroot/app"
set -a; . "$OUTDIR/webroot/console.env"; set +a
export PYTHONPATH="$OUTDIR/site"
export POLICY_STATE_PATH="${POLICY_STATE_PATH:-/state/control-policy.json}"
export COLLECTOR_EVENTS_PATH
export SISYPHEAN_STATE_PATH="${SISYPHEAN_STATE_PATH:-/state/sisyphean-state.json}"
echo "billing-sdk honeypot ready"
exec gunicorn --user finops --group finops -w 2 --worker-class gthread --threads 8 --timeout 180 -b 127.0.0.1:8000 \
	--access-logfile - --access-logformat '%(h)s %(m)s %(U)s %(s)s %(b)s' wsgi:app
