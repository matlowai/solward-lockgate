#!/bin/sh
# Solward Lockgate independent fail-closed POSIX /bin/sh hook supervisor (v0.5.0 — Astra P0-E + Mythos hardened).
#
# Guarantees valid fail-closed JSON with exit code 0 even if Python fails to start,
# the venv is deleted/broken, the worker crashes (non-zero / SIGKILL), prints invalid JSON
# (e.g. trailing commas, bogus decisions, --help, tracebacks), or stalls past the deadline.
#
# Usage:
#   lockgate-hook-supervisor.sh <host: agy|claude|pi> <worker-cmd> [worker-args...]
#
# Optional env:
#   LOCKGATE_SUPERVISOR_TIMEOUT (default: 20 seconds; +1s kill grace = 21s max, safely under 25s host timeout)

HOST="${1:-agy}"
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

# Run worker under strict timeout + 1s kill grace (total <= 21s, safely under 25s host timeout).
OUT=$(timeout -k 1 "$TIMEOUT_S" "$@" 2>/dev/null)
RC=$?

if [ "$RC" -ne 0 ]; then
    fail_closed "Hook worker failed or timed out (exit $RC); failing closed."
fi

if [ -z "$OUT" ]; then
    fail_closed "Hook worker emitted empty output; failing closed."
fi

# Reject multi-line output immediately
LINES=$(printf '%s\n' "$OUT" | wc -l)
if [ "$LINES" -ne 1 ]; then
    fail_closed "Hook worker emitted non-single-line output; failing closed."
fi

# Strict JSON & host-contract validation (rejects trailing commas, bogus decisions, extra keys!)
VALID=0
if command -v jq >/dev/null 2>&1; then
    case "$HOST" in
        agy)
            if printf '%s\n' "$OUT" | jq -e '
                type == "object" and (
                    (length == 0) or
                    (
                        (keys | all(. == "decision" or . == "reason")) and
                        (.decision | type == "string") and
                        (.decision == "allow" or .decision == "deny" or .decision == "ask" or .decision == "force_ask") and
                        ((has("reason") | not) or (.reason | type == "string"))
                    )
                )
            ' >/dev/null 2>&1; then
                VALID=1
            fi
            ;;
        claude)
            if printf '%s\n' "$OUT" | jq -e '
                type == "object" and (
                    (length == 0) or
                    (
                        (keys == ["hookSpecificOutput"]) and
                        (.hookSpecificOutput | type == "object") and
                        (.hookSpecificOutput.hookEventName == "PreToolUse") and
                        (.hookSpecificOutput.permissionDecision == "allow" or .hookSpecificOutput.permissionDecision == "deny" or .hookSpecificOutput.permissionDecision == "ask")
                    )
                )
            ' >/dev/null 2>&1; then
                VALID=1
            fi
            ;;
        pi)
            if printf '%s\n' "$OUT" | jq -e '
                type == "object" and (.decision | type == "string") and
                (.decision == "allow" or .decision == "deny" or .decision == "force_ask" or .decision == "passthrough")
            ' >/dev/null 2>&1; then
                VALID=1
            fi
            ;;
    esac
elif command -v python3 >/dev/null 2>&1; then
    if printf '%s\n' "$OUT" | python3 -I -S -c '
import json, sys
host = sys.argv[1]
try:
    obj = json.loads(sys.stdin.read())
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
' "$HOST" >/dev/null 2>&1; then
        VALID=1
    fi
fi

if [ "$VALID" -eq 1 ]; then
    printf '%s\n' "$OUT"
    exit 0
fi

fail_closed "Hook worker emitted invalid JSON contract for host $HOST; failing closed."
