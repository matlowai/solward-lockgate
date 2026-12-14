"""JSONL history harvester, deterministic policy replay bench, and safe suggestion loop (v0.5.0).

Fixes from Astra + Mythos review:
  - Extracts Codex `exec_command` (JSON-encoded `arguments`), Pi `toolCall.arguments`, and nested `agy` `args.Cwd`
  - Reports file truncation and unreadable/malformed counts honestly (no silent drops)
  - `replay_receipts` distinguishes deterministic Stage 1 changes from historical LLM decisions
  - `suggest_from_receipts` NEVER proposes unsafe multi-purpose executables (`rsync`, `python`, `bash`, `curl`, `mv`, `ssh`, `docker`, `uv`, etc.)
"""

from __future__ import annotations

import json
import os
import re
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from lockgate.composition import build_offline_engine
from lockgate.config import PolicyConfig
from lockgate.types import ActionKind, DecisionKind, Provenance, ToolAction

# Multi-purpose / mutating / code-executing binaries that must NEVER be auto-suggested as blanket greenlist prefixes
_NEVER_SUGGEST_EXES = frozenset(
    {
        "rm", "mv", "cp", "rsync", "dd", "shred", "chmod", "chown", "ln", "mkdir", "rmdir", "install", "tee",
        "sh", "bash", "zsh", "dash", "fish", "ksh", "ash", "csh", "tcsh", "pwsh", "busybox", "eval", "exec", "sudo", "env", "xargs", "find",
        "python", "python3", "ipython", "ipython3", "pypy", "pypy3", "pytest", "py.test", "unittest", "tox", "nox", "node", "nodejs", "bun", "deno", "perl", "ruby", "php", "lua",
        "make", "just", "cmake", "ninja", "cargo", "go", "rustc", "gcc", "clang", "cc",
        "curl", "wget", "ssh", "scp", "sftp", "nc", "ncat", "docker", "podman", "kubectl", "terraform",
        "uv", "uvx", "npm", "pnpm", "yarn", "npx", "pip", "pip3", "pipx", "poetry", "pdm", "hatch", "rye", "git", "sed", "awk", "gawk", "mawk", "nawk", "tar", "sqlite3", "duckdb",
    }
)
_VERSIONED_INTERP_RE = re.compile(r"^(i?python|pypy|node|nodejs|ruby|perl|php|lua|gcc|clang|pytest|py\.test)\d*(\.\d+)*$")


def _is_unsafe_suggest_exe(raw_exe: str) -> bool:
    """Normalize absolute/versioned executable names (fixes Astra P1: `python3.14`, `/usr/bin/python3`, `pytest`)."""
    if "/" in raw_exe and not raw_exe.startswith(("/bin/", "/usr/bin/", "/usr/local/bin/")):
        return True
    base = os.path.basename(raw_exe)
    if base in _NEVER_SUGGEST_EXES:
        return True
    if _VERSIONED_INTERP_RE.match(base):
        return True
    return False


@dataclass(frozen=True)
class HarvestedCommand:
    source_file: str
    host_hint: str
    command_line: str
    cwd: str = ""


@dataclass(frozen=True)
class HarvestReport:
    files_discovered: int
    files_scanned: int
    files_truncated: int
    parse_errors: int
    commands_extracted: int
    counts_by_bucket: dict[str, int]
    denied_samples: list[dict[str, str]]
    force_ask_samples: list[dict[str, str]]
    gray_area_clusters: list[dict[str, Any]]
    policy_version: str


def _iter_jsonl_files(paths: list[Path]) -> list[Path]:
    found: list[Path] = []
    for p in paths:
        expanded = p.expanduser()
        if expanded.is_file():
            found.append(expanded)
        elif expanded.is_dir():
            for child in sorted(expanded.rglob("*.jsonl")):
                if child.is_file():
                    found.append(child)
    return found


def _unwrap_cmd(val: Any) -> str:
    if not isinstance(val, str):
        return ""
    s = val.strip()
    if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
        try:
            decoded = json.loads(s)
            if isinstance(decoded, str):
                s = decoded.strip()
        except Exception:
            pass
    return s


def _maybe_parse_json_dict(val: Any) -> dict[str, Any] | None:
    if isinstance(val, dict):
        return val
    if isinstance(val, str) and val.strip().startswith("{"):
        try:
            parsed = json.loads(val)
            if isinstance(parsed, dict):
                return parsed
        except Exception:
            return None
    return None


def _extract_commands_from_obj(obj: Any, source_file: str, out: list[HarvestedCommand], cwd_hint: str = "") -> None:
    if isinstance(obj, list):
        for item in obj:
            _extract_commands_from_obj(item, source_file, out, cwd_hint)
        return
    if not isinstance(obj, dict):
        return

    cur_cwd = _unwrap_cmd(obj.get("Cwd") or obj.get("cwd")) or cwd_hint
    name = str(obj.get("name") or "")

    # Pattern 1: agy `run_command`
    if name == "run_command":
        args = _maybe_parse_json_dict(obj.get("args"))
        if args:
            cmd = _unwrap_cmd(args.get("CommandLine"))
            nested_cwd = _unwrap_cmd(args.get("Cwd")) or cur_cwd
            if cmd:
                out.append(HarvestedCommand(source_file, "agy", cmd, nested_cwd))
                return

    # Pattern 2: Claude Code / Pi / Codex shell tools (`Bash`, `bash`, `shell`, `exec_command`, `run_shell_command`)
    if name in {"Bash", "bash", "shell", "run_shell_command", "exec_command", "shell_command"}:
        inp = (
            _maybe_parse_json_dict(obj.get("input"))
            or _maybe_parse_json_dict(obj.get("tool_input"))
            or _maybe_parse_json_dict(obj.get("arguments"))
            or _maybe_parse_json_dict(obj.get("args"))
        )
        if inp:
            cmd = _unwrap_cmd(inp.get("command") or inp.get("cmd") or inp.get("CommandLine"))
            nested_cwd = _unwrap_cmd(inp.get("workdir") or inp.get("cwd") or inp.get("Cwd")) or cur_cwd
            if cmd:
                host = "codex" if name in {"exec_command", "shell_command"} else ("pi" if "arguments" in obj else "claude")
                out.append(HarvestedCommand(source_file, host, cmd, nested_cwd))
                return

    # Pattern 3: agy direct CommandLine dict
    if isinstance(obj.get("CommandLine"), str):
        cmd = _unwrap_cmd(obj["CommandLine"])
        if cmd:
            out.append(HarvestedCommand(source_file, "agy", cmd, cur_cwd))
            return

    # Pattern 4: Lockgate receipt JSONL line
    if "command_line" in obj and "deciding_node" in obj and isinstance(obj["command_line"], str):
        cmd = _unwrap_cmd(obj["command_line"])
        if cmd:
            out.append(HarvestedCommand(source_file, str(obj.get("host", "receipt")), cmd, cur_cwd))
            return

    for k, v in obj.items():
        if k in {"content", "message", "messages", "steps", "toolCall", "tool_calls", "parts", "payload", "data", "item", "function"}:
            _extract_commands_from_obj(v, source_file, out, cur_cwd)


def extract_commands_from_jsonl(paths: list[Path], max_files: int = 500) -> tuple[int, int, int, list[HarvestedCommand]]:
    all_files = _iter_jsonl_files(paths)
    files_discovered = len(all_files)
    files = all_files[:max_files]
    extracted: list[HarvestedCommand] = []
    parse_errors = 0

    for f in files:
        try:
            with f.open("r", encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    if not line.strip():
                        continue
                    if not any(
                        tok in line
                        for tok in ("CommandLine", "run_command", '"Bash"', '"bash"', '"shell"', "exec_command", "command_line")
                    ):
                        continue
                    try:
                        obj = json.loads(line)
                    except Exception:
                        parse_errors += 1
                        continue
                    _extract_commands_from_obj(obj, str(f), extracted)
        except OSError:
            parse_errors += 1
            continue
    return files_discovered, len(files), parse_errors, extracted


def harvest_and_replay(
    paths: list[Path],
    *,
    policy_path: str | Path | None = None,
    config: PolicyConfig | None = None,
    top_n: int = 20,
    max_files: int = 500,
) -> HarvestReport:
    engine, cfg, _ = build_offline_engine(policy_path=policy_path, config=config)
    discovered, scanned, parse_errors, commands = extract_commands_from_jsonl(paths, max_files=max_files)

    buckets: Counter[str] = Counter()
    denied_samples: list[dict[str, str]] = []
    force_ask_samples: list[dict[str, str]] = []
    gray_clusters: Counter[str] = Counter()
    gray_examples: dict[str, str] = {}

    for hc in commands:
        action = ToolAction(
            host=hc.host_hint,
            tool_name="run_command",
            kind=ActionKind.SHELL_COMMAND,
            command_line=hc.command_line,
            cwd=hc.cwd,
        )
        decision, fact = engine.evaluate_action(action)
        if decision.provenance == Provenance.GREENLIST:
            buckets["greenlit_allow"] += 1
        elif decision.provenance in {Provenance.HARD_LAW, Provenance.FAIL_CLOSED} and decision.decision == DecisionKind.DENY:
            buckets["hard_law_deny"] += 1
            denied_samples.append(
                {"node": decision.deciding_node, "command": hc.command_line[:160], "reason": decision.reason}
            )
        elif decision.provenance in {Provenance.HARD_LAW, Provenance.FAIL_CLOSED} and decision.decision == DecisionKind.FORCE_ASK:
            buckets["hard_law_force_ask"] += 1
            force_ask_samples.append(
                {"node": decision.deciding_node, "command": hc.command_line[:160], "reason": decision.reason}
            )
        else:
            buckets["escalate_to_judge"] += 1
            top_cmds = [c for c in (fact.commands if fact else ()) if c.depth == 0]
            if top_cmds:
                c0 = top_cmds[0]
                sub = c0.tokens[1] if len(c0.tokens) > 1 and not c0.tokens[1].startswith("-") else ""
                key = f"{c0.executable} {sub}".strip()
            else:
                key = "(unparsed)"
            gray_clusters[key] += 1
            gray_examples.setdefault(key, hc.command_line[:120])

    clusters_out = [
        {"prefix": prefix, "count": count, "example": gray_examples[prefix]}
        for prefix, count in gray_clusters.most_common(top_n)
    ]

    return HarvestReport(
        files_discovered=discovered,
        files_scanned=scanned,
        files_truncated=max(0, discovered - scanned),
        parse_errors=parse_errors,
        commands_extracted=len(commands),
        counts_by_bucket=dict(buckets),
        denied_samples=denied_samples,
        force_ask_samples=force_ask_samples,
        gray_area_clusters=clusters_out,
        policy_version=cfg.policy_version,
    )


def replay_receipts(
    receipts_path: Path,
    *,
    policy_path: str | Path | None = None,
    config: PolicyConfig | None = None,
) -> dict[str, Any]:
    """Replay recorded DecisionReceipts against a candidate policy cleanly.

    Separates genuine Stage-1 deterministic changes from historical Stage-2 LLM decisions
    (so replaying an unchanged policy with LLM approvals does NOT falsely report diffs!).
    """
    engine, cfg, _ = build_offline_engine(policy_path=policy_path, config=config)
    total = 0
    skipped_non_shell = 0
    historical_llm_unchanged = 0
    historical_grant_diffs = 0
    changed: list[dict[str, Any]] = []
    shadow_disagreements: list[dict[str, Any]] = []

    with receipts_path.expanduser().open("r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            if not line.strip():
                continue
            try:
                rec = json.loads(line)
            except Exception:
                continue
            cmd = str(rec.get("command_line") or "")
            if not cmd:
                skipped_non_shell += 1
                continue
            total += 1
            action = ToolAction(
                host=str(rec.get("host") or "agy"),
                tool_name=str(rec.get("tool_name") or "run_command"),
                kind=ActionKind.SHELL_COMMAND,
                command_line=cmd,
                cwd=str(rec.get("cwd") or ""),
            )
            new_dec, _ = engine.evaluate_action(action)
            old_decision = str(rec.get("decision") or "")
            old_prov = str(rec.get("provenance") or "")
            old_node = str(rec.get("deciding_node") or "")

            # If old receipt was decided by Stage 2 LLM and new policy STILL routes it to Stage 2
            # (offline fallback), that is NOT a policy change!
            if old_prov == Provenance.LLM_HYPOTHESIS.value and new_dec.provenance == Provenance.OFFLINE_POLICY:
                historical_llm_unchanged += 1
            elif old_prov == Provenance.SCOPED_GRANT.value and new_dec.provenance == Provenance.HARD_LAW and new_dec.decision == DecisionKind.FORCE_ASK:
                historical_grant_diffs += 1
            elif new_dec.decision.value != old_decision or new_dec.deciding_node != old_node:
                changed.append(
                    {
                        "command": cmd[:140],
                        "before": f"{old_decision} ({old_node})",
                        "after": f"{new_dec.decision.value} ({new_dec.deciding_node})",
                    }
                )

            if rec.get("shadow_decision") and rec.get("shadow_decision") != old_decision:
                shadow_disagreements.append(
                    {
                        "command": cmd[:140],
                        "live": old_decision,
                        "shadow": rec.get("shadow_decision"),
                        "shadow_model": rec.get("shadow_model"),
                        "shadow_reason": rec.get("shadow_reason"),
                    }
                )

    return {
        "policy_version": cfg.policy_version,
        "total_replayed": total,
        "skipped_non_shell": skipped_non_shell,
        "historical_llm_still_escalated": historical_llm_unchanged,
        "historical_scoped_grant_diffs": historical_grant_diffs,
        "changed_count": len(changed),
        "changed": changed,
        "shadow_disagreements": shadow_disagreements,
    }


def suggest_from_receipts(
    receipts_path: Path,
    *,
    min_count: int = 3,
) -> dict[str, Any]:
    """Solward Suggested adaptation: surface safe recurring prefixes & shadow diffs.

    Explicitly filters out dangerous multi-purpose executables (`rsync`, `python`, `bash`, etc.)
    so repeated archival commands never become blanket authorization for unsafe tools.
    """
    p = receipts_path.expanduser()
    if not p.is_file():
        return {"receipts_read": 0, "greenlist_candidates": [], "skipped_unsafe_prefixes": [], "shadow_disagreements": []}

    llm_allowed: Counter[str] = Counter()
    examples: dict[str, str] = {}
    shadow_diffs: list[dict[str, Any]] = []
    total = 0

    with p.open("r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            if not line.strip():
                continue
            try:
                rec = json.loads(line)
            except Exception:
                continue
            total += 1
            cmd = str(rec.get("command_line") or "").strip()
            if rec.get("provenance") == Provenance.LLM_HYPOTHESIS.value and rec.get("decision") == "allow" and cmd:
                parts = cmd.split()
                exe = parts[0] if parts else ""
                prefix = " ".join(parts[:2]) if len(parts) >= 2 and not parts[1].startswith("-") else exe
                if prefix:
                    llm_allowed[prefix] += 1
                    examples.setdefault(prefix, cmd[:120])
            if rec.get("shadow_decision") and rec.get("shadow_decision") != rec.get("decision"):
                shadow_diffs.append(
                    {
                        "command": cmd[:120],
                        "live": rec.get("decision"),
                        "shadow": rec.get("shadow_decision"),
                        "shadow_model": rec.get("shadow_model"),
                        "shadow_reason": rec.get("shadow_reason"),
                    }
                )

    candidates: list[dict[str, Any]] = []
    skipped_unsafe: list[dict[str, Any]] = []
    for pref, cnt in llm_allowed.most_common():
        if cnt < min_count:
            continue
        base_exe = pref.split()[0]
        item = {"prefix": pref, "approved_count": cnt, "example": examples[pref]}
        if _is_unsafe_suggest_exe(base_exe):
            skipped_unsafe.append(item)
        else:
            candidates.append(item)

    return {
        "receipts_read": total,
        "greenlist_candidates": candidates,
        "skipped_unsafe_prefixes": skipped_unsafe,
        "shadow_disagreements": shadow_diffs,
    }
