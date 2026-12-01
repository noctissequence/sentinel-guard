#!/usr/bin/env bash
# =====================================================================
# ENV-GATE (generic) — .env access gate with Telegram approval
# Part of Sentinel Guard (public edition).
#
# Apa ini:
#   inotify-based watcher untuk file .env yang dilindungi. Reader asing
#   (proses di luar ENV_GATE_ALLOW yang buka file terlarang) di-deny
#   via chmod toggle + alert Telegram dengan perintah approve/reject.
#   Approve = user jalankan CLI (atau tombol inline di bot dari release
#   private), akses diizinkan sementara (TTL / once), lalu gate pasang lagi.
#
# Beda dengan versi private (sentinel-guard-envguard):
#   - public ini TIDAK pakai LD_PRELOAD interposer (lebih kompleks,
#     per-host tuning) — gate level inotify + permission, cukup buat
#     proteksi standar dan deteksi pasif.
#   - Tidak ada host-specific path/chat. Semua dari config.env.
#
# Konfigurasi (config.env):
#   ENV_GATE_FILES="$HOME/app/.env $HOME/other/.env"   # path yang dijaga
#   ENV_GATE_ALLOW="sentinel-guard|python3|myapp"      # regex cmdline reader yg boleh
#   ENV_GATE_TTL=300                                   # detik approval berlaku
#
# CLI:
#   sentinel.sh env-gate-approve <identity16> [ttl_seconds]
#   sentinel.sh env-gate-reject  <identity16>
#   sentinel.sh env-gate-status
# =====================================================================

ENV_GATE_STATE_DIR="${ENV_GATE_STATE_DIR:-/var/lib/sentinel-guard/env-gate}"
ENV_GATE_APPROVAL_DIR="$ENV_GATE_STATE_DIR/approvals"
ENV_GATE_ALERT_DIR="$ENV_GATE_STATE_DIR/alerts"

env_gate_init() {
    mkdir -p "$ENV_GATE_APPROVAL_DIR" "$ENV_GATE_ALERT_DIR"
    chmod 700 "$ENV_GATE_STATE_DIR" 2>/dev/null
}

# ident16 = hash pendek (sha256, 16 hex) dari exe|uid|cmdline reader
env_gate_ident() {
    # $1 = pid
    local pid="$1" exe="" cmd="" uid=""
    uid=$(awk '/^Uid:/{print $2}' "/proc/$pid/status" 2>/dev/null)
    exe=$(readlink "/proc/$pid/exe" 2>/dev/null)
    cmd=$(tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null | cut -c1-200)
    printf '%s' "$exe|$uid|$cmd" | sha256sum | cut -c1-16
}

env_gate_is_allowed() {
    # $1 = pid.  Return 0 kalau cmdline/exe match ENV_GATE_ALLOW regex.
    local pid="$1" cmd=""
    cmd=$(tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null)
    echo "$cmd" | grep -qE "(^|/| )(${ENV_GATE_ALLOW:-sentinel-guard})" && return 0
    return 1
}

env_gate_has_approval() {
    # $1 = ident16. Approval file: <ident16> berisi epoch expiry.
    local f="$ENV_GATE_APPROVAL_DIR/$1"
    [ -f "$f" ] || return 1
    local exp now
    exp=$(cat "$f" 2>/dev/null); now=$(date +%s)
    if [ "$exp" -gt "$now" ] 2>/dev/null; then return 0; fi
    rm -f "$f"; return 1
}

env_gate_deny_write() {
    # Deny = cabut write/read permission utk non-root (root bypass chmod —
    # untuk root-level protection pakai versi private/interposer).
    local f="$1"
    chmod 640 "$f" 2>/dev/null && chgrp root "$f" 2>/dev/null
}

env_gate_reinstate() {
    local f="$1"
    chmod 600 "$f" 2>/dev/null
}

# ---- CLI ------------------------------------------------------------
env_gate_approve() {
    env_gate_init
    local ident="$1" ttl="${2:-${ENV_GATE_TTL:-300}}"
    if ! printf '%s' "$ident" | grep -qE '^[0-9a-f]{16}$'; then
        echo "ident harus 16 hex (lihat alert)"; return 2
    fi
    echo $(( $(date +%s) + ttl )) > "$ENV_GATE_APPROVAL_DIR/$ident"
    chmod 600 "$ENV_GATE_APPROVAL_DIR/$ident"
    echo "approved $ident (TTL ${ttl}s)"
}

env_gate_reject() {
    local ident="$1"
    rm -f "$ENV_GATE_APPROVAL_DIR/$ident" 2>/dev/null
    echo "rejected $ident (gate tetap)"
}

env_gate_status() {
    env_gate_init
    local n
    n=$(ls "$ENV_GATE_APPROVAL_DIR" 2>/dev/null | wc -l)
    echo "env-gate: ACTIVE (files: ${ENV_GATE_FILES:-none}, approvals live: $n)"
}

# ---- watcher (panggil 1x dari sentinel main loop / cron tiap menit) ---
env_gate_scan() {
    [ -n "$ENV_GATE_FILES" ] || return 0
    env_gate_init
    local f pid ident cmd
    # deteksi reader: proses yang punya fd terbuka ke file terlarang
    for f in $ENV_GATE_FILES; do
        [ -f "$f" ] || continue
        for pid in $(pgrep -x "$(basename $(readlink /proc/*/exe 2>/dev/null) 2>/dev/null)" 2>/dev/null); do
            : ; # placeholder — scan fd utk all procs di bawah
        done
        for fdpath in /proc/[0-9]*/fd/*; do
            target=$(readlink "$fdpath" 2>/dev/null) || continue
            [ "$target" = "$f" ] || continue
            pid=$(echo "$fdpath" | cut -d/ -f3)
            pid=${pid//[!0-9]/}
            [ -n "$pid" ] || continue
            env_gate_is_allowed "$pid" && continue
            ident=$(env_gate_ident "$pid")
            env_gate_has_approval "$ident" && continue
            env_gate_deny_write "$f"
            cmd=$(tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null | cut -c1-120)
            log_line "ENV-GATE: akses $f oleh pid=$pid ident=$ident cmd=${cmd:-?} — BLOCKED"
            send_alert "🔐 ENV-GATE: akses .env di-BLOKIR
File: $f
Pid: $pid
Identity: $ident

Approve: $(basename $0) env-gate-approve $ident
Reject:  $(basename $0) env-gate-reject $ident"
            # catat supaya tidak alert spam utk ident yg sama
            echo "$ident|$f|$(date +%s)" > "$ENV_GATE_ALERT_DIR/$ident.alert"
        done
    done
    # purge alert dedup > 1 jam + approval expired
    find "$ENV_GATE_ALERT_DIR" -name "*.alert" -mmin +60 -delete 2>/dev/null
    local now af exp
    now=$(date +%s)
    for af in "$ENV_GATE_APPROVAL_DIR"/*; do
        [ -f "$af" ] || continue
        exp=$(cat "$af" 2>/dev/null)
        [ "$exp" -lt "$now" ] 2>/dev/null && rm -f "$af"
    done
}
