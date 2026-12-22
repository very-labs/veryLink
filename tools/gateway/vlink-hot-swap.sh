#!/usr/bin/env bash
# Blue/green hot-swap for vlinkd / vlink-relay. For --gateway upgrades set
# VLINK_SWAP_PROBE to an executable accepting a private loopback TCP port.
# Other roles require a deployment-specific VLINK_SWAP_CHECK executable (PID, log).
# Usage: vlink-hot-swap.sh NEW_BIN PID_FILE CURRENT_LINK [BINARY_ARGS...]
#
# Safety guarantees:
#   - Serialized via atomic lock directory (prevents concurrent swap races).
#   - Resolves absolute path for NEW_BIN and verifies CURRENT_LINK is not a directory.
#   - Launches candidate with nohup + per-run timestamped log (never deletes old instance's active log).
#   - Validates OLD_PID is a positive integer matching expected process name before signaling.
#   - Until commit the old instance keeps serving; never force-kill a draining instance.
set -euo pipefail

if [ "$#" -lt 3 ]; then
    echo "usage: $0 NEW_BIN PID_FILE CURRENT_LINK [ARGS...]" >&2
    exit 2
fi

NEW_BIN_RAW="$1"
PID_FILE="$2"
CURRENT_LINK="$3"
shift 3

[ -x "$NEW_BIN_RAW" ] || { echo "error: NEW_BIN not executable: $NEW_BIN_RAW" >&2; exit 2; }
NEW_BIN="$(cd "$(dirname "$NEW_BIN_RAW")" && pwd)/$(basename "$NEW_BIN_RAW")"
EXPECTED_COMM="$(basename "$NEW_BIN")"

if [ -e "$CURRENT_LINK" ] && [ ! -L "$CURRENT_LINK" ]; then
    echo "error: CURRENT_LINK exists and is not a symlink: $CURRENT_LINK" >&2
    exit 2
fi

LOCK_DIR="${PID_FILE}.swap.lock"
if ! mkdir "$LOCK_DIR" 2>/dev/null; then
    echo "error: another hot-swap is already in progress ($LOCK_DIR)" >&2
    exit 1
fi

COMMITTED=0
NEW_PID=""
OLD_PID=""
GATEWAY=0
PREPARED=0
FLIPPED=0
OLD_LINK="$(readlink "$CURRENT_LINK" || true)"
cleanup() {
    set +e
    if [ "$COMMITTED" -eq 0 ]; then
        if [ "$FLIPPED" = 1 ]; then
            if [ -n "$OLD_LINK" ]; then
                ln -s "$OLD_LINK" "${CURRENT_LINK}.restore.$$" && mv -f "${CURRENT_LINK}.restore.$$" "$CURRENT_LINK"
            elif [ "$(readlink "$CURRENT_LINK")" = "$NEW_BIN" ]; then
                unlink "$CURRENT_LINK"
            fi
            if [ -n "$OLD_PID" ]; then
                printf '%s\n' "$OLD_PID" > "${PID_FILE}.restore.$$" && mv -f "${PID_FILE}.restore.$$" "$PID_FILE"
            fi
        fi
        if [ -n "$NEW_PID" ]; then
            if [ "$PREPARED" = 1 ]; then kill -USR1 "$NEW_PID" 2>/dev/null
            else kill -TERM "$NEW_PID" 2>/dev/null; fi
        fi
    fi
    rmdir "$LOCK_DIR" 2>/dev/null || true
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

if [ -f "$PID_FILE" ]; then
    RAW_PID="$(tr -d '[:space:]' < "$PID_FILE" 2>/dev/null || true)"
    if [[ "$RAW_PID" =~ ^[1-9][0-9]*$ ]] && kill -0 "$RAW_PID" 2>/dev/null; then
        PROC_COMM="$(ps -p "$RAW_PID" -o comm= 2>/dev/null | awk -F/ '{print $NF}' || true)"
        if [ "$PROC_COMM" = "$EXPECTED_COMM" ]; then
            OLD_PID="$RAW_PID"
        else
            echo "[hot-swap] refusing to signal unexpected process $PROC_COMM" >&2
            exit 1
        fi
    fi
fi

# Strip duplicate --reuse-port before appending a single canonical flag
CLEAN_ARGS=()
for arg in "$@"; do
    if [ "$arg" = --gateway ]; then GATEWAY=1; fi
    if [ "$arg" != "--reuse-port" ]; then
        CLEAN_ARGS+=("$arg")
    fi
done
set -- "${CLEAN_ARGS[@]}"

unset VLINK_SWAP_STAGE
if [ "$GATEWAY" = 1 ] && [ -n "$OLD_PID" ]; then
    [ "$#" -ge 5 ] && [ "$3" = --gateway ] || exit 2
    [ -x "${VLINK_SWAP_PROBE:-}" ] || { echo 'gateway upgrade requires VLINK_SWAP_PROBE' >&2; exit 2; }
    # SIGUSR2 has a terminating default disposition. Never send it to an
    # unversioned deployment or a PID discovered only from the process name.
    [ -f "${PID_FILE}.gateway.$OLD_PID" ] && [ "$(<"${PID_FILE}.gateway.$OLD_PID")" = "$2:$5" ] || {
        echo 'old gateway lacks prepare support or ports changed; refusing live swap' >&2; exit 2;
    }
    export VLINK_SWAP_STAGE=1
elif [ -n "$OLD_PID" ]; then
    [ -x "${VLINK_SWAP_CHECK:-}" ] || { echo 'upgrade requires a candidate-specific VLINK_SWAP_CHECK' >&2; exit 2; }
fi

STAMP="$(date +%Y%m%dT%H%M%S)-$$"
LOG_FILE="${PID_FILE}.${STAMP}.log"

echo "[hot-swap] 1/5 launching candidate $NEW_BIN (--reuse-port)..."
nohup "$NEW_BIN" "${CLEAN_ARGS[@]}" --reuse-port </dev/null >>"$LOG_FILE" 2>&1 &
NEW_PID=$!

echo "[hot-swap] 2/5 probing candidate PID=$NEW_PID for READY (timeout 5s)..."
READY_OK=0
for _ in $(seq 1 50); do
    if ! kill -0 "$NEW_PID" 2>/dev/null; then
        break
    fi
    if grep -q "^READY " "$LOG_FILE" 2>/dev/null; then
        if kill -0 "$NEW_PID" 2>/dev/null; then
            READY_OK=1
            break
        fi
    fi
    sleep 0.1
done

if [ "$READY_OK" -ne 1 ]; then
    echo "[hot-swap] 3/5 PROBE FAILED -> rolling back candidate PID=$NEW_PID (old PID=${OLD_PID:-none} untouched)" >&2
    kill -TERM "$NEW_PID" 2>/dev/null || true
    wait "$NEW_PID" 2>/dev/null || true
    NEW_PID=""
    cat "$LOG_FILE" >&2 || true
    exit 1
fi

wait_event() {
    local pattern=$1 i
    for i in $(seq 1 120); do
        kill -0 "$NEW_PID" 2>/dev/null || return 1
        if grep -qE "$pattern" "$LOG_FILE"; then return 0; fi
        sleep 0.1
    done
    echo "[hot-swap] timeout: $pattern" >&2
    return 1
}

# A probe that never returns must not strand the swap lock or retire the old relay.
check_candidate() {
    local probe_pid i
    "$@" &
    probe_pid=$!
    for i in $(seq 1 80); do
        if ! kill -0 "$probe_pid" 2>/dev/null; then wait "$probe_pid"; return $?; fi
        sleep 0.1
    done
    kill -TERM "$probe_pid" 2>/dev/null || true
    echo 'candidate probe timeout' >&2
    return 1
}

if [ "$GATEWAY" = 1 ]; then
    wait_event "^SWAP_GATEWAY 1 $5$"
    if [ -n "$OLD_PID" ]; then
        kill -USR2 "$OLD_PID"
        wait_event '^PROBE [0-9]+$'
        probe_port=$(awk '/^PROBE / {p=$2} END {print p}' "$LOG_FILE")
        check_candidate "$VLINK_SWAP_PROBE" "$probe_port" || { echo 'candidate business probe failed' >&2; exit 1; }
        kill -0 "$OLD_PID"
        PREPARED=1
        kill -USR2 "$NEW_PID"
        wait_event '^ONLINE$'
        # The old listener still serves. Verify the public path before committing.
        check_candidate "$VLINK_SWAP_PROBE" "$5" || { echo 'entry probe failed' >&2; exit 1; }
    fi
    printf '%s\n' "$2:$5" > "${PID_FILE}.gateway.$NEW_PID"
elif [ -n "$OLD_PID" ]; then
    PREPARED=1
    check_candidate "$VLINK_SWAP_CHECK" "$NEW_PID" "$LOG_FILE" || exit 1
fi
kill -0 "$NEW_PID"

echo "[hot-swap] 4/5 candidate READY -> flipping symlink $CURRENT_LINK & recording PID=$NEW_PID"
# Defer interruption across the metadata/ownership commit boundary. A failed
# command still triggers the EXIT handler, restoring the previous pointers.
trap '' INT TERM
ln -sfn "$NEW_BIN" "${CURRENT_LINK}.next.$$"
mv -f "${CURRENT_LINK}.next.$$" "$CURRENT_LINK"
FLIPPED=1
printf "%s\n" "$NEW_PID" > "${PID_FILE}.next.$$"
mv -f "${PID_FILE}.next.$$" "$PID_FILE"
if [ -n "$OLD_PID" ] && [ "$OLD_PID" != "$NEW_PID" ]; then
    echo "[hot-swap] 5/5 sending SIGUSR1 graceful drain to old PID=$OLD_PID..."
    kill -0 "$NEW_PID"
    kill -USR1 "$OLD_PID"
fi
COMMITTED=1
echo "[hot-swap] complete (active PID=$NEW_PID)"
