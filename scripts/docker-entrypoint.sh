#!/bin/sh
set -eu

export HOME="${HOME:-/data}"
export SQLITE_TMPDIR="${SQLITE_TMPDIR:-/data}"
export BSB_INIT_LISTEN="${BSB_INIT_LISTEN:-0.0.0.0:9876}"
export BSB_INIT_DATA_DIR="${BSB_INIT_DATA_DIR:-/data}"

BSB_BIN="${BSB_MESH_BIN:-/usr/local/bin/bsb-mesh}"
CF_BIN="${CLOUDFLARED_BIN:-/usr/local/bin/cloudflared}"

# Drop root privileges to UID/GID 10001 via util-linux `setpriv` (fixes /data ownership first,
# then re-execs this entrypoint unprivileged so both bsb-mesh and optional cloudflared run as 10001).
if [ "$(id -u)" = "0" ] && [ "${BSB_SKIP_ROOT_DROP:-0}" != "1" ]; then
    mkdir -p /data
    chown bsb-mesh:bsb-mesh /data 2>/dev/null || true
    find /data -maxdepth 2 ! -user 10001 -exec chown bsb-mesh:bsb-mesh {} + 2>/dev/null || true
    exec setpriv --reuid=10001 --regid=10001 --clear-groups "$0" "$@"
fi

# Strip surrounding whitespace without passing secret token in command-line arguments.
_cf_token=$(printf '%s' "${CLOUDFLARE_TUNNEL_TOKEN:-}" | tr -d ' \t\r\n')

# Zero-overhead fast path when CLOUDFLARE_TUNNEL_TOKEN is unset/empty OR running any one-shot CLI
# subcommand other than `serve` (e.g. `preflight`, `verify-genesis`, `export-snapshot`, `init`).
if [ -z "$_cf_token" ] || [ "${1:-}" != "serve" ]; then
    unset CLOUDFLARE_TUNNEL_TOKEN TUNNEL_TOKEN _cf_token
    exec "$BSB_BIN" "$@"
fi

if [ ! -x "$CF_BIN" ]; then
    echo "[bsb-mesh-entrypoint] ERROR: CLOUDFLARE_TUNNEL_TOKEN is set, but $CF_BIN is missing or not executable." >&2
    exit 1
fi

# Tell bsb-mesh onboarding to configure loopback trusted_proxies + client_ip_header="cf-connecting-ip"
# while scrubbing the raw tunnel secret from bsb-mesh's environment.
unset CLOUDFLARE_TUNNEL_TOKEN TUNNEL_TOKEN
export BSB_TUNNEL_ACTIVE=1

RECONNECT_BASE_SECS="${BSB_TUNNEL_BACKOFF_MIN_SECS:-2}"
RECONNECT_MAX_SECS="${BSB_TUNNEL_BACKOFF_MAX_SECS:-30}"

"$BSB_BIN" "$@" &
BSB_PID=$!

# Decoupled background Cloudflare Tunnel supervisor:
# - Uses HTTP/2 + IPv4 edge to avoid UDP/QUIC blocking on home/ISP NAT routers.
# - Passes TUNNEL_TOKEN strictly via environment (never command-line argv).
# - Reconnects with exponential backoff on tunnel disconnects and NEVER kills bsb-mesh.
(
    set +e
    cf_child=""
    sleep_pid=""
    stop_sup=0
    trap 'stop_sup=1; if [ -n "$cf_child" ]; then kill -TERM "$cf_child" 2>/dev/null || true; fi; if [ -n "$sleep_pid" ]; then kill -TERM "$sleep_pid" 2>/dev/null || true; fi; exit 0' TERM INT QUIT
    backoff="$RECONNECT_BASE_SECS"
    while [ "$stop_sup" = "0" ]; do
        started_at=$(date +%s 2>/dev/null || echo 0)
        TUNNEL_TOKEN="$_cf_token" "$CF_BIN" tunnel \
            --no-autoupdate \
            --edge-ip-version 4 \
            --protocol http2 \
            run &
        cf_child=$!
        wait "$cf_child"
        rc=$?
        cf_child=""
        if [ "$stop_sup" = "1" ]; then
            break
        fi
        ended_at=$(date +%s 2>/dev/null || echo 0)
        ran_for=$((ended_at - started_at))
        if [ "$ran_for" -ge 60 ]; then
            backoff="$RECONNECT_BASE_SECS"
        fi
        echo "[bsb-mesh-entrypoint] cloudflared exited (code=${rc}); reconnecting in ${backoff}s (bsb-mesh unaffected)..." >&2
        sleep "$backoff" &
        sleep_pid=$!
        wait "$sleep_pid" 2>/dev/null || true
        sleep_pid=""
        if [ "$backoff" -lt "$RECONNECT_MAX_SECS" ]; then
            backoff=$((backoff * 2))
            if [ "$backoff" -gt "$RECONNECT_MAX_SECS" ]; then
                backoff="$RECONNECT_MAX_SECS"
            fi
        fi
    done
) &
SUP_PID=$!
unset _cf_token

shutdown_all() {
    trap - TERM INT QUIT
    if [ -n "${SUP_PID:-}" ]; then
        kill -TERM "$SUP_PID" 2>/dev/null || true
    fi
    if [ -n "${BSB_PID:-}" ]; then
        kill -TERM "$BSB_PID" 2>/dev/null || true
        wait "$BSB_PID" 2>/dev/null || true
    fi
    if [ -n "${SUP_PID:-}" ]; then
        wait "$SUP_PID" 2>/dev/null || true
    fi
    exit 0
}

trap shutdown_all TERM INT QUIT

set +e
wait "$BSB_PID"
BSB_EXIT=$?
set -e

kill -TERM "$SUP_PID" 2>/dev/null || true
wait "$SUP_PID" 2>/dev/null || true
exit "$BSB_EXIT"
