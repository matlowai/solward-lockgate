"""HostPort adapters for Antigravity (`agy`), Claude Code, and `pi` (v0.5.0 structurally hardened).

Fixes:
  - Prefer command's own `args.Cwd` over session `cwd` (Mythos F6)
  - Fail closed via `ToolAction.schema_error` on missing/wrong-type required args or empty `{}` payload
  - Decode `BypassSandbox` on agy `run_command` and preserve `root_conversation_id`
  - Handle Claude Code `Monitor` and `NotebookEdit` tools
"""

from __future__ import annotations

import json
import os
from typing import Any

from lockgate.types import ActionKind, DecisionKind, FinalDecision, ToolAction

_AGY_FILE_TOOLS = frozenset(
    {
        "read_file",
        "write_file",
        "write_to_file",
        "edit_file",
        "replace_file_content",
        "multi_replace_file_content",
        "list_dir",
        "grep_search",
        "find_by_name",
    }
)
_AGY_PATH_REQUIRED_TOOLS = frozenset({"read_file", "write_file", "write_to_file", "edit_file", "replace_file_content", "multi_replace_file_content"})

_CLAUDE_FILE_TOOLS = frozenset({"Read", "Write", "Edit", "MultiEdit", "NotebookEdit", "Glob", "Grep", "LS"})
_CLAUDE_PATH_REQUIRED_TOOLS = frozenset({"Read", "Write", "Edit", "MultiEdit", "NotebookEdit"})
_PI_FILE_TOOLS = frozenset({"read", "write", "edit", "grep", "find", "ls"})
_PI_PATH_REQUIRED_TOOLS = frozenset({"read", "write", "edit"})

def _extract_cwd(args: dict[str, Any], payload: dict[str, Any], *, arg_key: str) -> tuple[str, str | None]:
    """Validate cwd strictly as an absolute path str when provided (Astra P1 + Mythos N7!)."""
    for src_name, val in ((arg_key, args.get(arg_key)), ("cwd", payload.get("cwd"))):
        if val is None or val == "":
            continue
        if not isinstance(val, str):
            return "", f"Field '{src_name}' must be str, got {type(val).__name__}"
        if not os.path.isabs(os.path.expanduser(val)):
            return "", f"Field '{src_name}' must be an absolute path, got {val!r}"
        return val, None
    return "", None


_SAFE_INTERACTIVE_CONFIRMATIONS = frozenset({"y", "n", "yes", "no"})


_PATH_KEYS = ("Path", "path", "file_path", "filePath", "notebook_path", "TargetFile", "DirectoryPath", "SearchPath", "AbsolutePath")


def _extract_paths(args: dict[str, Any]) -> tuple[tuple[str, ...], str | None]:
    paths: list[str] = []
    for key in _PATH_KEYS:
        if key not in args:
            continue
        val = args[key]
        if not isinstance(val, str):
            return (), f"Argument '{key}' must be str, got {type(val).__name__}"
        if val.strip():
            paths.append(val.strip())
    return tuple(dict.fromkeys(paths)), None


class AgyHostAdapter:
    """HostPort for Google Antigravity CLI (`agy`) PreToolUse hooks (hooks.json)."""

    host_name = "agy"

    def decode_input(self, payload: dict[str, Any]) -> ToolAction:
        tc = payload.get("toolCall")
        if not isinstance(tc, dict) or not isinstance(tc.get("name"), str) or not tc["name"].strip():
            return ToolAction(
                host=self.host_name,
                tool_name="",
                kind=ActionKind.OTHER_TOOL,
                schema_error="Missing or invalid 'toolCall.name' in agy PreToolUse payload",
            )

        tool_name = tc["name"].strip()
        raw_args = tc.get("args")
        if raw_args is None:
            args: dict[str, Any] = {}
        elif isinstance(raw_args, dict):
            args = raw_args
        else:
            return ToolAction(
                host=self.host_name,
                tool_name=tool_name,
                kind=ActionKind.OTHER_TOOL,
                schema_error=f"Expected dict for toolCall.args, got {type(raw_args).__name__}",
            )

        # FIX Mythos F6 + Astra P1: prefer command's explicit `args.Cwd` and reject non-string Cwd!
        cwd, cwd_err = _extract_cwd(args, payload, arg_key="Cwd")
        if cwd_err:
            return ToolAction(
                host=self.host_name,
                tool_name=tool_name,
                kind=ActionKind.OTHER_TOOL,
                schema_error=cwd_err,
                raw_args=args,
            )
        workspaces = tuple(str(p) for p in (payload.get("workspacePaths") or []) if isinstance(p, str))
        conv_id = str(payload.get("conversationId") or "")
        root_conv_id = str(payload.get("rootConversationId") or conv_id)
        last_user = str(payload.get("lastUserInput") or "")
        transcript = str(payload.get("transcriptPath") or "")

        if tool_name == "run_command":
            cmd_val = args.get("CommandLine")
            if not isinstance(cmd_val, str) or not cmd_val.strip():
                return ToolAction(
                    host=self.host_name,
                    tool_name=tool_name,
                    kind=ActionKind.SHELL_COMMAND,
                    cwd=cwd,
                    workspace_paths=workspaces,
                    conversation_id=conv_id,
                    root_conversation_id=root_conv_id,
                    schema_error="run_command missing valid string CommandLine",
                    raw_args=args,
                )
            if not cwd:
                return ToolAction(
                    host=self.host_name,
                    tool_name=tool_name,
                    kind=ActionKind.SHELL_COMMAND,
                    command_line=cmd_val,
                    cwd="",
                    workspace_paths=workspaces,
                    conversation_id=conv_id,
                    root_conversation_id=root_conv_id,
                    schema_error="run_command missing required absolute cwd (Mythos N7)",
                    raw_args=args,
                )
            return ToolAction(
                host=self.host_name,
                tool_name=tool_name,
                kind=ActionKind.SHELL_COMMAND,
                command_line=cmd_val,
                cwd=cwd,
                workspace_paths=workspaces,
                conversation_id=conv_id,
                root_conversation_id=root_conv_id,
                last_user_input=last_user,
                transcript_path=transcript,
                bypass_sandbox=bool(args.get("BypassSandbox", False)),
                raw_args=args,
            )

        if tool_name == "manage_task" and str(args.get("Action") or "") == "send_input":
            inp = args.get("Input")
            if not isinstance(inp, str):
                return ToolAction(
                    host=self.host_name,
                    tool_name=tool_name,
                    kind=ActionKind.OTHER_TOOL,
                    cwd=cwd,
                    schema_error=f"manage_task send_input Input must be str, got {type(inp).__name__}",
                    raw_args=args,
                )
            # Only exact y/n/yes/no confirmations stay passthrough; ALL other non-empty input is inspected as shell!
            if inp.strip().lower() not in _SAFE_INTERACTIVE_CONFIRMATIONS and inp.strip():
                if not cwd:
                    return ToolAction(
                        host=self.host_name,
                        tool_name=tool_name,
                        kind=ActionKind.SHELL_COMMAND,
                        command_line=inp,
                        cwd="",
                        schema_error="manage_task send_input shell input missing required absolute cwd",
                        raw_args=args,
                    )
                return ToolAction(
                    host=self.host_name,
                    tool_name=tool_name,
                    kind=ActionKind.SHELL_COMMAND,
                    command_line=inp,
                    cwd=cwd,
                    workspace_paths=workspaces,
                    conversation_id=conv_id,
                    root_conversation_id=root_conv_id,
                    last_user_input=last_user,
                    transcript_path=transcript,
                    raw_args=args,
                )

        paths, path_err = _extract_paths(args)
        schema_err = path_err
        if not schema_err and tool_name in _AGY_PATH_REQUIRED_TOOLS and not paths:
            schema_err = f"File tool '{tool_name}' missing required path argument"

        kind = ActionKind.FILE_ACCESS if tool_name in _AGY_FILE_TOOLS else ActionKind.OTHER_TOOL
        return ToolAction(
            host=self.host_name,
            tool_name=tool_name,
            kind=kind,
            file_paths=paths,
            cwd=cwd,
            workspace_paths=workspaces,
            conversation_id=conv_id,
            root_conversation_id=root_conv_id,
            last_user_input=last_user,
            transcript_path=transcript,
            schema_error=schema_err,
            raw_args=args,
        )

    def encode_output(self, decision: FinalDecision) -> tuple[str, int]:
        # Strict protojson contract (local hooks.md): ONLY `decision` ("allow"|"deny"|"ask"|"force_ask") & `reason`, exit 0!
        if decision.decision == DecisionKind.PASSTHROUGH:
            return ("{}\n", 0)
        if decision.decision == DecisionKind.ALLOW:
            return (json.dumps({"decision": "allow"}) + "\n", 0)
        out = {
            "decision": decision.decision.value,
            "reason": f"[lockgate:{decision.deciding_node}] {decision.reason}",
        }
        return (json.dumps(out) + "\n", 0)


class ClaudeCodeHostAdapter:
    """HostPort for Claude Code PreToolUse hooks (~/.claude/settings.json)."""

    host_name = "claude"

    def decode_input(self, payload: dict[str, Any]) -> ToolAction:
        tool_name = payload.get("tool_name")
        if not isinstance(tool_name, str) or not tool_name.strip():
            return ToolAction(
                host=self.host_name,
                tool_name="",
                kind=ActionKind.OTHER_TOOL,
                schema_error="Missing or invalid 'tool_name' in Claude Code PreToolUse payload",
            )
        tool_name = tool_name.strip()
        raw_args = payload.get("tool_input")
        if raw_args is None:
            args: dict[str, Any] = {}
        elif isinstance(raw_args, dict):
            args = raw_args
        else:
            return ToolAction(
                host=self.host_name,
                tool_name=tool_name,
                kind=ActionKind.OTHER_TOOL,
                schema_error=f"Expected dict for tool_input, got {type(raw_args).__name__}",
            )

        cwd, cwd_err = _extract_cwd(args, payload, arg_key="cwd")
        if cwd_err:
            return ToolAction(
                host=self.host_name,
                tool_name=tool_name,
                kind=ActionKind.OTHER_TOOL,
                schema_error=cwd_err,
                raw_args=args,
            )
        conv_id = str(payload.get("session_id") or "")
        root_conv_id = str(payload.get("agent_id") or conv_id)
        transcript = str(payload.get("transcript_path") or "")

        if tool_name in {"Bash", "bash", "shell", "run_shell_command", "Monitor"}:
            cmd_val = args.get("command")
            if not isinstance(cmd_val, str) or not cmd_val.strip():
                return ToolAction(
                    host=self.host_name,
                    tool_name=tool_name,
                    kind=ActionKind.SHELL_COMMAND,
                    cwd=cwd,
                    conversation_id=conv_id,
                    root_conversation_id=root_conv_id,
                    schema_error=f"{tool_name} missing valid string command",
                    raw_args=args,
                )
            if not cwd:
                return ToolAction(
                    host=self.host_name,
                    tool_name=tool_name,
                    kind=ActionKind.SHELL_COMMAND,
                    command_line=cmd_val,
                    cwd="",
                    conversation_id=conv_id,
                    root_conversation_id=root_conv_id,
                    schema_error=f"{tool_name} missing required absolute cwd (Mythos N7)",
                    raw_args=args,
                )
            return ToolAction(
                host=self.host_name,
                tool_name=tool_name,
                kind=ActionKind.SHELL_COMMAND,
                command_line=cmd_val,
                cwd=cwd,
                conversation_id=conv_id,
                root_conversation_id=root_conv_id,
                transcript_path=transcript,
                raw_args=args,
            )

        paths, path_err = _extract_paths(args)
        schema_err = path_err
        if not schema_err and tool_name in _CLAUDE_PATH_REQUIRED_TOOLS and not paths:
            schema_err = f"File tool '{tool_name}' missing required path argument"

        kind = ActionKind.FILE_ACCESS if tool_name in _CLAUDE_FILE_TOOLS else ActionKind.OTHER_TOOL
        return ToolAction(
            host=self.host_name,
            tool_name=tool_name,
            kind=kind,
            file_paths=paths,
            cwd=cwd,
            conversation_id=conv_id,
            root_conversation_id=root_conv_id,
            transcript_path=transcript,
            schema_error=schema_err,
            raw_args=args,
        )

    def encode_output(self, decision: FinalDecision) -> tuple[str, int]:
        if decision.decision == DecisionKind.PASSTHROUGH:
            return ("{}\n", 0)
        perm = "ask" if decision.decision == DecisionKind.FORCE_ASK else decision.decision.value
        body = {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": perm,
                "permissionDecisionReason": f"[lockgate:{decision.deciding_node}] {decision.reason}",
            }
        }
        return (json.dumps(body) + "\n", 0)


class PiHostAdapter:
    """HostPort for `pi` coding agent tool-call extensions."""

    host_name = "pi"

    def decode_input(self, payload: dict[str, Any]) -> ToolAction:
        tool_name = str(payload.get("toolName") or payload.get("tool_name") or payload.get("name") or "").strip()
        raw_args = payload.get("input") if "input" in payload else (payload.get("arguments") if "arguments" in payload else payload.get("args"))
        if raw_args is None:
            args: dict[str, Any] = {}
        elif isinstance(raw_args, dict):
            args = raw_args
        else:
            return ToolAction(
                host=self.host_name,
                tool_name=tool_name,
                kind=ActionKind.OTHER_TOOL,
                schema_error=f"Expected dict for pi tool args, got {type(raw_args).__name__}",
            )

        cwd, cwd_err = _extract_cwd(args, payload, arg_key="cwd")
        if cwd_err:
            return ToolAction(
                host=self.host_name,
                tool_name=tool_name,
                kind=ActionKind.OTHER_TOOL,
                schema_error=cwd_err,
                raw_args=args,
            )
        conv_id = str(payload.get("sessionId") or payload.get("session_id") or "")
        transcript = str(payload.get("transcriptPath") or payload.get("sessionFile") or "")
        last_user = str(payload.get("lastUserInput") or "")

        if tool_name in {"bash", "Bash", "shell", "run_command"} or ("command" in payload and not tool_name):
            cmd_val = args.get("command") if "command" in args else payload.get("command")
            if not isinstance(cmd_val, str) or not cmd_val.strip():
                return ToolAction(
                    host=self.host_name,
                    tool_name=tool_name or "bash",
                    kind=ActionKind.SHELL_COMMAND,
                    cwd=cwd,
                    conversation_id=conv_id,
                    schema_error="pi shell tool missing valid string command",
                    raw_args=args,
                )
            if not cwd:
                return ToolAction(
                    host=self.host_name,
                    tool_name=tool_name or "bash",
                    kind=ActionKind.SHELL_COMMAND,
                    command_line=cmd_val,
                    cwd="",
                    conversation_id=conv_id,
                    schema_error="pi shell tool missing required absolute cwd",
                    raw_args=args,
                )
            return ToolAction(
                host=self.host_name,
                tool_name=tool_name or "bash",
                kind=ActionKind.SHELL_COMMAND,
                command_line=cmd_val,
                cwd=cwd,
                conversation_id=conv_id,
                root_conversation_id=conv_id,
                last_user_input=last_user,
                transcript_path=transcript,
                raw_args=args,
            )

        if not tool_name:
            return ToolAction(
                host=self.host_name,
                tool_name="",
                kind=ActionKind.OTHER_TOOL,
                schema_error="Missing toolName in pi payload",
            )

        paths, path_err = _extract_paths(args)
        schema_err = path_err
        if not schema_err and tool_name in _PI_PATH_REQUIRED_TOOLS and not paths:
            schema_err = f"File tool '{tool_name}' missing required path argument"

        kind = ActionKind.FILE_ACCESS if tool_name in _PI_FILE_TOOLS else ActionKind.OTHER_TOOL
        return ToolAction(
            host=self.host_name,
            tool_name=tool_name,
            kind=kind,
            file_paths=paths,
            cwd=cwd,
            conversation_id=conv_id,
            root_conversation_id=conv_id,
            last_user_input=last_user,
            transcript_path=transcript,
            schema_error=schema_err,
            raw_args=args,
        )

    def encode_output(self, decision: FinalDecision) -> tuple[str, int]:
        out = {
            "decision": decision.decision.value,
            "provenance": decision.provenance.value,
            "decidingNode": decision.deciding_node,
            "reason": decision.reason,
        }
        return (json.dumps(out) + "\n", 0)
