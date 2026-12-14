#!/bin/bash
# Niwari launcher for the official Hermes Agent image.
#
# Niwari starts service containers as 1000:1000 with a read-only root
# filesystem and a single writable volume at /data. The upstream image's s6
# entrypoint requires root and rejects that user, so this script takes over:
# it prepares /data, renders the nginx Basic-auth file from the credential
# Niwari injects, starts the gateway and dashboard as the runtime user, and
# keeps the container alive until one of them exits.
set -euo pipefail

export HERMES_HOME="${HERMES_HOME:-/data}"
export HERMES_WRITE_SAFE_ROOT="${HERMES_WRITE_SAFE_ROOT:-/data}"
export HOME="${HOME:-/data}"
export XDG_CONFIG_HOME="${XDG_CONFIG_HOME:-/data/.config}"
export XDG_DATA_HOME="${XDG_DATA_HOME:-/data/.local/share}"
export XDG_STATE_HOME="${XDG_STATE_HOME:-/data/.local/state}"
export XDG_CACHE_HOME="${XDG_CACHE_HOME:-/data/.cache}"
export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/tmp/hermes-runtime}"
export PATH="/opt/hermes/bin:/opt/hermes/.venv/bin:${PATH}"

dashboard_host="${HERMES_DASHBOARD_HOST:-127.0.0.1}"
dashboard_port="${HERMES_DASHBOARD_PORT:-9119}"
front_port="${NIWARI_HERMES_PORT:-9120}"

log() {
    printf '[hermes-entrypoint] %s\n' "$*" >&2
}

fail() {
    log "ERROR: $*"
    exit 1
}

# --- writable runtime directories -------------------------------------------
mkdir -p \
    "$HERMES_HOME" \
    "$HOME" \
    "$XDG_CONFIG_HOME" \
    "$XDG_DATA_HOME" \
    "$XDG_STATE_HOME" \
    "$XDG_CACHE_HOME" \
    "$XDG_RUNTIME_DIR" \
    /tmp/nginx/client /tmp/nginx/proxy /tmp/nginx/fastcgi \
    /tmp/nginx/uwsgi /tmp/nginx/scgi
chmod 0700 "$XDG_RUNTIME_DIR" /tmp/nginx 2>/dev/null || true

# --- first-boot config seed --------------------------------------------------
# Niwari renders /config/hermes-seed.yaml from the services.toml template. It
# points Hermes at the gateway's OpenAI-compatible endpoint and leaves the key
# as an environment reference. Copy it only when no config exists yet so later
# edits made in the dashboard survive restarts.
if [ -f /config/hermes-seed.yaml ] \
    && [ ! -e "$HERMES_HOME/config.yaml" ] \
    && grep -q '[^[:space:]]' /config/hermes-seed.yaml; then
    cp /config/hermes-seed.yaml "$HERMES_HOME/config.yaml"
    chmod 0600 "$HERMES_HOME/config.yaml" 2>/dev/null || true
    log "seeded $HERMES_HOME/config.yaml from /config/hermes-seed.yaml"
fi

if [ -f "$HERMES_HOME/.env" ]; then
    chmod 0600 "$HERMES_HOME/.env" 2>/dev/null || true
fi

# --- Niwari Basic credential -------------------------------------------------
# Niwari injects OPENCODE_PASSWORD for every basic-auth service and sends
# Basic <service-name>:<password> on proxied requests. nginx accepts that
# credential and forwards unauthenticated traffic to the loopback dashboard.
password="${OPENCODE_PASSWORD:-}"
[ -n "$password" ] || fail "OPENCODE_PASSWORD is not set (Niwari basic-auth service required)"

python_bin="/opt/hermes/.venv/bin/python"
[ -x "$python_bin" ] || python_bin="$(command -v python3 || true)"
[ -n "$python_bin" ] || fail "no Python interpreter found"

OPENCODE_PASSWORD="$password" "$python_bin" - <<'PY' > /tmp/nginx.htpasswd
import base64
import hashlib
import os

password = os.environ["OPENCODE_PASSWORD"].encode("utf-8")
digest = base64.b64encode(hashlib.sha1(password).digest()).decode("ascii")
print("hermes:{SHA}" + digest)
PY
chmod 0600 /tmp/nginx.htpasswd

# --- bundled skills / config migration (best effort) ------------------------
if [ -f /opt/hermes/tools/skills_sync.py ]; then
    "$python_bin" /opt/hermes/tools/skills_sync.py || log "skills_sync.py failed; continuing"
fi
if [ -f "$HERMES_HOME/config.yaml" ] && [ -f /opt/hermes/scripts/docker_config_migrate.py ]; then
    "$python_bin" /opt/hermes/scripts/docker_config_migrate.py \
        || log "docker_config_migrate.py failed; continuing"
fi

# --- start Hermes ------------------------------------------------------------
# The gateway is the agent runtime; the dashboard is a separate process in the
# upstream image. Run both directly (no s6) and keep them in one container.
hermes gateway run --no-supervise &
gateway_pid=$!

# --skip-build keeps the dashboard from trying to rebuild the bundle with
# pnpm on the read-only root filesystem; the official image ships the dist.
hermes dashboard --host "$dashboard_host" --port "$dashboard_port" --no-open \
    --skip-build &
dashboard_pid=$!

nginx -c /etc/nginx/niwari.conf &
nginx_pid=$!

log "gateway=$gateway_pid dashboard=$dashboard_pid nginx=$nginx_pid port=$front_port"

shutdown() {
    kill -TERM "$gateway_pid" "$dashboard_pid" "$nginx_pid" 2>/dev/null || true
    wait "$gateway_pid" "$dashboard_pid" "$nginx_pid" 2>/dev/null || true
}
trap shutdown TERM INT

status=0
wait -n "$gateway_pid" "$dashboard_pid" "$nginx_pid" || status=$?
log "a child process exited (status=$status); stopping the container"
shutdown
exit "$status"
