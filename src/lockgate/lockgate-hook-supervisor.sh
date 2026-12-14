#!/bin/sh
# Solward Lockgate independent fail-closed POSIX /bin/sh hook supervisor (P0-E).
#
# Guarantees valid fail-closed JSON with exit code 0 even if Python fails to start,
# the venv is broken, the worker crashes abruptly (non-zero / SIGKILL), prints non-JSON
# (e.g. --help or traceback), or stalls past the deadline.
#
# Usage:
#   lockgate-hook-supervisor.sh <host: agy|claude|pi> <worker-cmd> [worker-args...]
#
# Optional env:
#   LOCKGATE_SUPERVISOR_TIMEOUT (default: 23 seconds; strictly below 25s host timeout)

HOST="${1:-agy}"
if [ "$#" -lt 2 ]; then
    if [ "$HOST" = "claude" ]; then
        printf '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"ask","permissionDecisionReason":"[lockgate:supervisor] Missing worker command; failing closed."}}\n'
    else
        printf '{"decision":"force_ask","reason":"[lockgate:supervisor] Missing worker command; failing closed."}\n'
    fi
    exit 0
fi
shift

fail_closed() {
    MSG="$1"
    if [ "$HOST" = "claude" ]; then
        printf '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"ask","permissionDecisionReason":"[lockgate:supervisor] %s"}}\n' "$MSG"
    else
        printf '{"decision":"force_ask","reason":"[lockgate:supervisor] %s"}\n' "$MSG"
    fi
    exit 0
}

TIMEOUT_S="${LOCKGATE_SUPERVISOR_TIMEOUT:-23}"

if command -v timeout >/dev/null 2>&1; then
    OUT=$(timeout -k 2 "$TIMEOUT_S" "$@" 2>/dev/null)
    RC=$?
else
    OUT=$("$@" 2>/dev/null)
    RC=$?
fi

if [ "$RC" -ne 0 ]; then
    fail_closed "Hook worker failed or timed out (exit $RC); failing closed."
fi

if [ -z "$OUT" ]; then
    fail_closed "Hook worker emitted empty output; failing closed."
fi

# Reject multi-line output (e.g., usage text or tracebacks)
LINES=$(printf '%s\n' "$OUT" | wc -l)
if [ "$LINES" -ne 1 ]; then
    fail_closed "Hook worker emitted non-single-line output; failing closed."
fi

# Strict host output shape check before forwarding
case "$HOST" in
    agy)
        case "$OUT" in
            '{}')
                printf '%s\n' "$OUT"
                exit 0
                ;;
            '{"decision":'*'}')
                case "$OUT" in
                    *'"allow"'*|*'"deny"'*|*'"ask"'*|*'"force_ask"'*)
                        printf '%s\n' "$OUT"
                        exit 0
                        ;;
                esac
                ;;
        esac
        ;;
    claude)
        case "$OUT" in
            '{}'|'{"hookSpecificOutput":'*'}')
                printf '%s\n' "$OUT"
                exit 0
                ;;
        esac
        ;;
    pi)
        case "$OUT" in
            '{"decision":'*'}')
                printf '%s\n' "$OUT"
                exit 0
                ;;
        esac
        ;;
esac

fail_closed "Hook worker emitted invalid JSON contract for host $HOST; failing closed."
