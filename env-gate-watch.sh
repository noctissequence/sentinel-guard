#!/bin/bash
# env-gate-watch.sh — background timeout watcher untuk env-gate.sh
# Pakai: bash env-gate-watch.sh start|stop|status
# Loop 5 detik: panggil env_gate_timeout_watch → edit pesan alert
# jadi "⌛ timed out" kalau tidak di-approve dalam ENV_GATE_TTL (default 60s).
set -u
GATE_DIR="$(cd "$(dirname "$0")" && pwd)"
STATE_DIR="${ENV_GATE_STATE_DIR:-$HOME/.env-gate-state}"
PID_FILE="$STATE_DIR/watch.pid"
mkdir -p "$STATE_DIR"

watch_loop() {
    # shellcheck disable=SC1091
    . "$GATE_DIR/env-gate.sh"
    while true; do
        env_gate_timeout_watch 2>/dev/null
        sleep 5
    done
}

case "${1:-start}" in
    start)
        if [ -f "$PID_FILE" ] && kill -0 "$(cat "$PID_FILE")" 2>/dev/null; then
            echo "env-gate-watch: sudah jalan (pid $(cat "$PID_FILE"))"; exit 0
        fi
        # bersihkan pidfile basi
        rm -f "$PID_FILE"
        watch_loop &
        echo $! > "$PID_FILE"
        disown
        echo "env-gate-watch: started (pid $!, ttl ${ENV_GATE_TTL:-60}s)"
        ;;
    stop)
        if [ -f "$PID_FILE" ] && kill "$(cat "$PID_FILE")" 2>/dev/null; then
            rm -f "$PID_FILE"; echo "env-gate-watch: stopped"
        else
            echo "env-gate-watch: tidak jalan"; exit 1
        fi
        ;;
    status)
        if [ -f "$PID_FILE" ] && kill -0 "$(cat "$PID_FILE")" 2>/dev/null; then
            echo "env-gate-watch: RUNNING (pid $(cat "$PID_FILE"))"
        else
            echo "env-gate-watch: STOPPED"; exit 1
        fi
        ;;
    *)
        echo "pakai: $0 start|stop|status"; exit 2
        ;;
esac
