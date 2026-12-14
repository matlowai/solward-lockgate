#!/bin/sh
# Solward Lockgate independent fail-closed POSIX /bin/sh hook supervisor (v0.5.1 — Astra P0-E + Mythos hardened).
#
# Guarantees valid single-document fail-closed JSON with exit code 0 even if Python fails
# to start, the venv is deleted/broken, the worker crashes, prints invalid/multi-document JSON
# (`{"decision":"allow",}` or `{} {}`), spawns a descendant holding stdout, or stalls past deadline.
#
# Usage:
#   lockgate-hook-supervisor.sh <host: agy|claude|pi> <worker-cmd> [worker-args...]
#
# Optional env:
#   LOCKGATE_SUPERVISOR_TIMEOUT (default: 20 seconds; +1s kill grace = 21s max, safely under 25s host timeout)

HOST="${1:-agy}"
TMP_OUT=""
cleanup() {
    if [ -n "$TMP_OUT" ] && [ -f "$TMP_OUT" ]; then
        rm -f "$TMP_OUT" 2>/dev/null || true
    fi
}
trap cleanup EXIT

fail_closed() {
    MSG="$1"
    if [ "$HOST" = "claude" ]; then
        printf '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"ask","permissionDecisionReason":"[lockgate:supervisor] %s"}}\n' "$MSG"
    else
        printf '{"decision":"force_ask","reason":"[lockgate:supervisor] %s"}\n' "$MSG"
    fi
    exit 0
}

if [ "$#" -lt 2 ]; then
    fail_closed "Missing worker command; failing closed."
fi
shift

TIMEOUT_S="${LOCKGATE_SUPERVISOR_TIMEOUT:-20}"

# Never run worker unbounded if `timeout` is missing from PATH (Astra P0-E).
if ! command -v timeout >/dev/null 2>&1; then
    fail_closed "Required timeout utility missing from PATH; failing closed."
fi

# Capture stdout to a private temp file (NOT a `$(...)` pipe!) so a descendant holding stdout
# cannot block the supervisor past the deadline (fixes Astra v0.5.0 Blocker #4 & Mythos!).
TMP_DIR="${XDG_RUNTIME_DIR:-${HOME}/.cache}"
mkdir -p "$TMP_DIR" 2>/dev/null || true
if [ -d "$TMP_DIR" ] && [ -w "$TMP_DIR" ]; then
    TMP_OUT=$(mktemp "$TMP_DIR/lockgate-sup.XXXXXX" 2>/dev/null)
else
    TMP_OUT=$(mktemp 2>/dev/null)
fi
if [ -z "$TMP_OUT" ] || [ ! -f "$TMP_OUT" ]; then
    fail_closed "Could not create supervisor capture file; failing closed."
fi
chmod 600 "$TMP_OUT" 2>/dev/null || true

timeout -k 1 "$TIMEOUT_S" "$@" >"$TMP_OUT" 2>/dev/null
RC=$?

if [ "$RC" -ne 0 ]; then
    fail_closed "Hook worker failed or timed out (exit $RC); failing closed."
fi

if [ ! -s "$TMP_OUT" ]; then
    fail_closed "Hook worker emitted empty output; failing closed."
fi

# Reject multi-line output immediately
LINES=$(wc -l < "$TMP_OUT" | tr -d ' ')
if [ "$LINES" -gt 1 ]; then
    fail_closed "Hook worker emitted non-single-line output; failing closed."
fi

# Strict SINGLE-DOCUMENT JSON & host-contract validation (`jq -s` requires `length == 1` — rejects `{} {}`!).
VALID=0
if command -v jq >/dev/null 2>&1; then
    case "$HOST" in
        agy)
            if jq -s -e '
                length == 1 and (.[0] | type == "object" and (
                    (length == 0) or
                    (
                        (keys | all(. == "decision" or . == "reason")) and
                        (.decision | type == "string") and
                        (.decision == "allow" or .decision == "deny" or .decision == "ask" or .decision == "force_ask") and
                        ((has("reason") | not) or (.reason | type == "string"))
                    )
                ))
            ' "$TMP_OUT" >/dev/null 2>&1; then
                VALID=1
            fi
            ;;
        claude)
            if jq -s -e '
                length == 1 and (.[0] | type == "object" and (
                    (length == 0) or
                    (
                        (keys == ["hookSpecificOutput"]) and
                        (.hookSpecificOutput | type == "object") and
                        (.hookSpecificOutput.hookEventName == "PreToolUse") and
                        (.hookSpecificOutput.permissionDecision == "allow" or .hookSpecificOutput.permissionDecision == "deny" or .hookSpecificOutput.permissionDecision == "ask")
                    )
                ))
            ' "$TMP_OUT" >/dev/null 2>&1; then
                VALID=1
            fi
            ;;
        pi)
            if jq -s -e '
                length == 1 and (.[0] | type == "object" and (.decision | type == "string") and
                (.decision == "allow" or .decision == "deny" or .decision == "force_ask" or .decision == "passthrough"))
            ' "$TMP_OUT" >/dev/null 2>&1; then
                VALID=1
            fi
            ;;
    esac
elif command -v python3 >/dev/null 2>&1; then
    if python3 -I -S -c '
import json, sys
host = sys.argv[1]
raw = open(sys.argv[2], "r", encoding="utf-8").read()
def no_dups(pairs):
    d = {}
    for k, v in pairs:
        if k in d:
            raise ValueError("dup")
        d[k] = v
    return d
try:
    obj = json.loads(raw, object_pairs_hook=no_dups)
except Exception:
    sys.exit(1)
if not isinstance(obj, dict):
    sys.exit(1)
if host == "agy":
    if obj == {}:
        sys.exit(0)
    if set(obj.keys()) <= {"decision", "reason"} and obj.get("decision") in {"allow", "deny", "ask", "force_ask"}:
        if "reason" not in obj or isinstance(obj["reason"], str):
            sys.exit(0)
elif host == "claude":
    if obj == {}:
        sys.exit(0)
    h = obj.get("hookSpecificOutput")
    if set(obj.keys()) == {"hookSpecificOutput"} and isinstance(h, dict) and h.get("hookEventName") == "PreToolUse" and h.get("permissionDecision") in {"allow", "deny", "ask"}:
        sys.exit(0)
elif host == "pi":
    if obj.get("decision") in {"allow", "deny", "force_ask", "passthrough"}:
        sys.exit(0)
sys.exit(1)
' "$HOST" "$TMP_OUT" >/dev/null 2>&1; then
        VALID=1
    fi
fi

if [ "$VALID" -eq 1 ]; then
    cat "$TMP_OUT"
    exit 0
fi

fail_closed "Hook worker emitted invalid JSON contract for host $HOST; failing closed."
