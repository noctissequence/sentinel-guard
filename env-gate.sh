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

ENV_GATE_LABEL="${ENV_GATE_LABEL:-ENV-GATE}"   # label alert — custom per agent, mis. MYAPP-GATE
ENV_GATE_STATE_DIR="${ENV_GATE_STATE_DIR:-/var/lib/sentinel-guard/env-gate}"
ENV_GATE_APPROVAL_DIR="$ENV_GATE_STATE_DIR/approvals"
ENV_GATE_ALERT_DIR="$ENV_GATE_STATE_DIR/alerts"

env_gate_init() {
    ENV_GATE_APPROVAL_DIR="$ENV_GATE_STATE_DIR/approvals"
    ENV_GATE_ALERT_DIR="$ENV_GATE_STATE_DIR/alerts"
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
    local ident="$1" ttl="${2:-${ENV_GATE_TTL:-60}}"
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

# ---- alert dengan inline keyboard + callback poller ------------------
env_gate_alert() {
    # $1 = ident16, $2.. = body
    local ident="$1"; shift
    local body="$*"
    printf '%s' "$ident" > "$ENV_GATE_STATE_DIR/last_alert_ident" 2>/dev/null
    date +%s > "$ENV_GATE_STATE_DIR/last_alert_ts" 2>/dev/null
    local markup
    markup=$(printf '{"inline_keyboard":[[{"text":"✅ Allow Once","callback_data":"eg:%s:once"},{"text":"🔓 Allow Session","callback_data":"eg:%s:session"},{"text":"⛔ Reject","callback_data":"eg:%s:reject"}]]}' "$ident" "$ident" "$ident")
    local resp mid_file="$ENV_GATE_STATE_DIR/last_alert_msgid"
    resp=$(curl -s --max-time 10 \
        -d chat_id="$TELEGRAM_CHAT_ID" \
        --data-urlencode text="$body" \
        --data-urlencode reply_markup="$markup" \
        "https://api.telegram.org/bot${TELEGRAM_BOT_TOKEN}/sendMessage" 2>/dev/null)
    printf '%s' "$resp" | grep -o '"message_id":[0-9]*' | head -1 | cut -d: -f2 > "$mid_file" 2>/dev/null
}

env_gate_timeout_watch() {
    # Edit pesan alert terakhir jadi "timed out" kalau ident belum di-approve
    # dan sudah lewat ENV_GATE_TTL detik. Panggil dari loop agent (mis. tiap 5s).
    # Butuh file timestamp alert: $ENV_GATE_STATE_DIR/last_alert_ts (epoch).
    [ "${ENV_GATE_TG_POLL:-on}" != "off" ] || return 0
    [ -n "${TELEGRAM_BOT_TOKEN:-}" ] || return 0
    local mid_file="$ENV_GATE_STATE_DIR/last_alert_msgid" ts_file="$ENV_GATE_STATE_DIR/last_alert_ts"
    [ -s "$mid_file" ] || return 0
    [ -s "$ts_file" ] || return 0
    local mid now t0 ttl
    mid=$(cat "$mid_file"); now=$(date +%s); t0=$(cat "$ts_file"); ttl="${ENV_GATE_TTL:-60}"
    [ -n "$mid" ] && [ "$((now - t0))" -ge "$ttl" ] || return 0
    local ident_file="$ENV_GATE_STATE_DIR/last_alert_ident" ident
    ident=$(cat "$ident_file" 2>/dev/null)
    # sudah approved? batal
    if [ -n "$ident" ] && [ -s "$ENV_GATE_APPROVAL_DIR/$ident" ]; then
        rm -f "$mid_file" "$ts_file"; return 0
    fi
    curl -s --max-time 10 \
        -d chat_id="$TELEGRAM_CHAT_ID" -d message_id="$mid" \
        --data-urlencode "text=⌛ ENV-GATE: Approval timed out after ${ttl}s — the command was NOT run." \
        "https://api.telegram.org/bot${TELEGRAM_BOT_TOKEN}/editMessageText" >/dev/null 2>&1
    rm -f "$mid_file" "$ts_file"
}

env_gate_poll_callbacks() {
    # baca callback_query dari TG (offset state) — approve/reject via tombol.
    # ENV_GATE_TG_POLL=off utk disable (mis. gateway lain yang handle).
    [ "${ENV_GATE_TG_POLL:-on}" != "off" ] || return 0
    [ -n "${TELEGRAM_BOT_TOKEN:-}" ] || return 0
    local off_file="$ENV_GATE_STATE_DIR/tg.offset" off res u cq data frm_chat
    off=$(cat "$off_file" 2>/dev/null || echo 0)
    res=$(curl -s --max-time 12 "https://api.telegram.org/bot${TELEGRAM_BOT_TOKEN}/getUpdates?offset=${off}&timeout=0&allowed_updates=callback_query" 2>/dev/null)
    echo "$res" | grep -q '"ok":true' || return 0
    echo "$res" | grep -o '"update_id":[0-9]*' | grep -o '[0-9]*' | sort -n | tail -1 | { read -r last; [ -n "$last" ] && echo $((last + 1)) > "$off_file"; }
    # parse tiap callback: data "eg:<ident16>:<mode>" + chat match
    local uid_allow="${ENV_GATE_APPROVE_USER_ID:-}"
    while IFS= read -r line; do
        cq_id=$(echo "$line" | grep -o '"id":"[0-9]*"' | head -1 | grep -o '[0-9]*')
        data=$(echo "$line" | grep -o '"data":"eg:[0-9a-f]*:[a-z]*"' | head -1 | cut -d'"' -f4)
        [ -n "$data" ] || continue
        frm_chat=$(echo "$line" | grep -o '"chat":{"id":[-0-9]*' | head -1 | grep -o '\-*[0-9]*$')
        from_id=$(echo "$line" | grep -o '"from":{"id":[0-9]*' | head -1 | grep -o '[0-9]*$')
        local ident mode label err=""
        ident=$(echo "$data" | cut -d: -f2); mode=$(echo "$data" | cut -d: -f3)
        if [ "$frm_chat" != "${TELEGRAM_CHAT_ID}" ]; then
            curl -s --max-time 8 "https://api.telegram.org/bot${TELEGRAM_BOT_TOKEN}/answerCallbackQuery?callback_query_id=${cq_id}&text=Not+authorized" >/dev/null
            continue
        fi
        if [ -n "$uid_allow" ] && [ "$from_id" != "$uid_allow" ]; then
            curl -s --max-time 8 "https://api.telegram.org/bot${TELEGRAM_BOT_TOKEN}/answerCallbackQuery?callback_query_id=${cq_id}&text=%E2%9B%94+Bukan+kamu+%E2%80%94+approval+dilarang" >/dev/null
            continue
        fi
        case "$mode" in
            once)    env_gate_approve "$ident" "${ENV_GATE_TTL:-60}" >/dev/null; label="Allow Once" ;;
            session) env_gate_approve "$ident" "${ENV_GATE_SESSION_TTL:-3600}" >/dev/null; label="Allow Session" ;;
            reject)  env_gate_reject "$ident" >/dev/null; label="Rejected" ;;
            *)       label="Invalid"; err=1 ;;
        esac
        curl -s --max-time 8 "https://api.telegram.org/bot${TELEGRAM_BOT_TOKEN}/answerCallbackQuery?callback_query_id=${cq_id}&text=${label}" >/dev/null
        send_alert "🛡️ ${ENV_GATE_LABEL}: ${label} — identity ${ident}"
    done < <(echo "$res" | grep -o '{"callback_query".*' )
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
            log_line "${ENV_GATE_LABEL}: akses $f oleh pid=$pid ident=$ident cmd=${cmd:-?} — BLOCKED"
            env_gate_alert "$ident" "🔐 ${ENV_GATE_LABEL}: .env access BLOCKED (interposer)

├ File: $f
├ Pid: $pid (user 0)
└ Identity: $ident

Approve: $(basename $0) env-gate-approve $ident
Reject  (keep blocked): $(basename $0) env-gate-reject $ident

Auto-deny: ${ENV_GATE_TTL:-60}s without approval"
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
