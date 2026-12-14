"""Strict TOML policy & grants loader with zero hidden code defaults.

Every required key must be present, exact, and within safe numeric bounds.
Unknown keys raise ConfigError (no phantom knobs).
Repo-local configs are NEVER auto-discovered or merged.
"""

from __future__ import annotations

import importlib.resources
import json
import math
import os
import time
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from lockgate.types import ScopedGrant


class ConfigError(ValueError):
    """Raised when policy.toml or grants.json is missing, malformed, or out-of-bounds."""


@dataclass(frozen=True)
class EngineConfig:
    max_recursion_depth: int
    max_command_bytes: int
    max_ast_nodes: int
    hook_deadline_seconds: int
    fail_closed_decision: str
    recursion_guard_env: str


@dataclass(frozen=True)
class LawsConfig:
    recursive_delete_action: str
    recursive_delete_reason: str
    block_tmp_deletes: bool
    block_glob_deletes: bool
    bulk_delete_min_targets: int
    git_history_rewrite_action: str
    git_history_rewrite_reason: str
    sensitive_path_action: str
    sensitive_path_reason: str
    sensitive_paths: tuple[str, ...]
    write_protected_paths: tuple[str, ...]
    env_benign_suffixes: tuple[str, ...]
    dangerous_env_vars: tuple[str, ...]
    safe_env_var_values: dict[str, tuple[str, ...]]


@dataclass(frozen=True)
class GreenlistConfig:
    simple_commands: tuple[str, ...]
    allow_readonly_find: bool
    safe_git_subcommands: tuple[str, ...]
    trusted_workspace_roots: tuple[str, ...]
    trusted_dev_subcommands: tuple[tuple[str, str], ...]
    extra_allowed_prefixes: tuple[str, ...]
    auto_allow_tools: tuple[str, ...]


@dataclass(frozen=True)
class GrantsConfig:
    path: str


@dataclass(frozen=True)
class ContextConfig:
    include_transcript_tail: bool
    max_transcript_entries: int
    max_chars_per_entry: int
    max_tail_bytes: int
    redact_context_secrets: bool


@dataclass(frozen=True)
class JudgeConfig:
    provider: str
    model: str
    effort: str
    neutral_cwd: str
    timeout_seconds: int
    min_allow_confidence: float
    shadow_provider: str
    shadow_model: str
    shadow_effort: str
    policy_guidance: str


@dataclass(frozen=True)
class ReceiptsConfig:
    scope: str
    path: str
    max_bytes: int
    redact_secrets: bool


@dataclass(frozen=True)
class PolicyConfig:
    schema_version: int
    policy_version: str
    engine: EngineConfig
    laws: LawsConfig
    greenlist: GreenlistConfig
    grants: GrantsConfig
    context: ContextConfig
    judge: JudgeConfig
    receipts: ReceiptsConfig
    source_path: str = ""


_TOP_KEYS = frozenset(
    {
        "schema_version",
        "policy_version",
        "engine",
        "laws",
        "greenlist",
        "grants",
        "context",
        "judge",
        "receipts",
    }
)


def _check_exact_keys(table: dict[str, Any], expected: set[str], section: str) -> None:
    if not isinstance(table, dict):
        raise ConfigError(f"Section '{section}' must be a TOML table")
    missing = sorted(expected - set(table.keys()))
    unknown = sorted(set(table.keys()) - expected)
    if missing:
        raise ConfigError(f"Missing required key(s) in '{section}': {', '.join(missing)}")
    if unknown:
        raise ConfigError(f"Unknown key(s) in '{section}' (phantom knob rejected): {', '.join(unknown)}")


def _req_type(table: dict[str, Any], key: str, expected_type: type, section: str) -> Any:
    val = table[key]
    if expected_type is int and isinstance(val, bool):
        raise ConfigError(f"'{section}.{key}' must be int, not bool")
    if expected_type is float:
        if isinstance(val, bool):
            raise ConfigError(f"'{section}.{key}' must be float, not bool")
        if isinstance(val, int):
            val = float(val)
        if not isinstance(val, float) or not math.isfinite(val):
            raise ConfigError(f"'{section}.{key}' must be a finite float")
        return val
    if not isinstance(val, expected_type):
        raise ConfigError(
            f"'{section}.{key}' must be {expected_type.__name__}, got {type(val).__name__}"
        )
    return val


def _req_str_list(table: dict[str, Any], key: str, section: str) -> tuple[str, ...]:
    raw = _req_type(table, key, list, section)
    out: list[str] = []
    for idx, item in enumerate(raw):
        if not isinstance(item, str):
            raise ConfigError(f"'{section}.{key}[{idx}]' must be str")
        out.append(item)
    return tuple(out)


def _req_enum(table: dict[str, Any], key: str, allowed: set[str], section: str) -> str:
    val = _req_type(table, key, str, section)
    if val not in allowed:
        raise ConfigError(f"'{section}.{key}' must be one of {sorted(allowed)}, got {val!r}")
    return val


def _check_abs_or_tilde_path(val: str, field: str, *, allow_empty: bool = False) -> str:
    s = val.strip()
    if not s:
        if allow_empty:
            return ""
        raise ConfigError(f"'{field}' must be a non-empty absolute or ~/ path")
    if not (s.startswith("/") or s.startswith("~/")):
        raise ConfigError(f"'{field}' must be an absolute or ~/ path, got {val!r}")
    return s


def read_packaged_default_policy_bytes() -> tuple[bytes, str]:
    """Load packaged policy.default.toml via importlib.resources (works in wheels & editable installs)."""
    try:
        res = importlib.resources.files("lockgate").joinpath("policy.default.toml")
        return res.read_bytes(), str(res)
    except Exception:
        fallback = Path(__file__).resolve().parents[2] / "policy.default.toml"
        return fallback.read_bytes(), str(fallback)


def default_policy_path() -> Path | None:
    """Resolve explicit user policy path if configured, else None (meaning packaged default)."""
    env_path = os.environ.get("LOCKGATE_POLICY", "").strip()
    if env_path:
        return Path(env_path).expanduser()
    user_path = Path("~/.config/solward-lockgate/policy.toml").expanduser()
    if user_path.is_file():
        return user_path
    return None


def parse_policy_dict(data: dict[str, Any], source_path: str = "<memory>") -> PolicyConfig:
    """Validate every section, key, and range strictly. Zero defaults."""
    _check_exact_keys(data, set(_TOP_KEYS), "root")

    schema_version = _req_type(data, "schema_version", int, "root")
    if schema_version != 1:
        raise ConfigError(f"Unsupported schema_version: {schema_version}")
    policy_version = _req_type(data, "policy_version", str, "root").strip()
    if not policy_version:
        raise ConfigError("policy_version must be non-empty")

    eng = data["engine"]
    _check_exact_keys(
        eng,
        {
            "max_recursion_depth",
            "max_command_bytes",
            "max_ast_nodes",
            "hook_deadline_seconds",
            "fail_closed_decision",
            "recursion_guard_env",
        },
        "engine",
    )
    engine_cfg = EngineConfig(
        max_recursion_depth=_req_type(eng, "max_recursion_depth", int, "engine"),
        max_command_bytes=_req_type(eng, "max_command_bytes", int, "engine"),
        max_ast_nodes=_req_type(eng, "max_ast_nodes", int, "engine"),
        hook_deadline_seconds=_req_type(eng, "hook_deadline_seconds", int, "engine"),
        fail_closed_decision=_req_enum(
            eng, "fail_closed_decision", {"force_ask", "deny"}, "engine"
        ),
        recursion_guard_env=_req_type(eng, "recursion_guard_env", str, "engine").strip(),
    )
    if engine_cfg.max_recursion_depth < 1 or engine_cfg.max_recursion_depth > 32:
        raise ConfigError("engine.max_recursion_depth must be in [1, 32]")
    if engine_cfg.max_command_bytes < 1024:
        raise ConfigError("engine.max_command_bytes must be >= 1024")
    if engine_cfg.max_ast_nodes < 32:
        raise ConfigError("engine.max_ast_nodes must be >= 32")
    if engine_cfg.hook_deadline_seconds < 4 or engine_cfg.hook_deadline_seconds > 19:
        raise ConfigError("engine.hook_deadline_seconds must be in [4, 19] (strictly under 20s supervisor / 25s host timeout)")
    if not engine_cfg.recursion_guard_env:
        raise ConfigError("engine.recursion_guard_env must be non-empty")

    law = data["laws"]
    _check_exact_keys(
        law,
        {
            "recursive_delete_action",
            "recursive_delete_reason",
            "block_tmp_deletes",
            "block_glob_deletes",
            "bulk_delete_min_targets",
            "git_history_rewrite_action",
            "git_history_rewrite_reason",
            "sensitive_path_action",
            "sensitive_path_reason",
            "sensitive_paths",
            "write_protected_paths",
            "env_benign_suffixes",
            "dangerous_env_vars",
            "safe_env_var_values",
        },
        "laws",
    )
    raw_safe_env = _req_type(law, "safe_env_var_values", dict, "laws")
    safe_env_vals: dict[str, tuple[str, ...]] = {}
    for k, v in raw_safe_env.items():
        if not isinstance(k, str) or not isinstance(v, list) or not all(isinstance(x, str) for x in v):
            raise ConfigError(f"'laws.safe_env_var_values.{k}' must be list[str]")
        safe_env_vals[k] = tuple(v)

    bulk_min = _req_type(law, "bulk_delete_min_targets", int, "laws")
    if bulk_min < 2:
        raise ConfigError("laws.bulk_delete_min_targets must be >= 2")

    laws_cfg = LawsConfig(
        recursive_delete_action=_req_enum(
            law, "recursive_delete_action", {"deny", "force_ask"}, "laws"
        ),
        recursive_delete_reason=_req_type(law, "recursive_delete_reason", str, "laws"),
        block_tmp_deletes=_req_type(law, "block_tmp_deletes", bool, "laws"),
        block_glob_deletes=_req_type(law, "block_glob_deletes", bool, "laws"),
        bulk_delete_min_targets=bulk_min,
        git_history_rewrite_action=_req_enum(
            law, "git_history_rewrite_action", {"deny", "force_ask"}, "laws"
        ),
        git_history_rewrite_reason=_req_type(law, "git_history_rewrite_reason", str, "laws"),
        sensitive_path_action=_req_enum(
            law, "sensitive_path_action", {"deny", "force_ask"}, "laws"
        ),
        sensitive_path_reason=_req_type(law, "sensitive_path_reason", str, "laws"),
        sensitive_paths=_req_str_list(law, "sensitive_paths", "laws"),
        write_protected_paths=_req_str_list(law, "write_protected_paths", "laws"),
        env_benign_suffixes=_req_str_list(law, "env_benign_suffixes", "laws"),
        dangerous_env_vars=_req_str_list(law, "dangerous_env_vars", "laws"),
        safe_env_var_values=safe_env_vals,
    )

    gl = data["greenlist"]
    _check_exact_keys(
        gl,
        {
            "simple_commands",
            "allow_readonly_find",
            "safe_git_subcommands",
            "trusted_workspace_roots",
            "trusted_dev_subcommands",
            "extra_allowed_prefixes",
            "auto_allow_tools",
        },
        "greenlist",
    )
    raw_dev = _req_type(gl, "trusted_dev_subcommands", list, "greenlist")
    dev_pairs: list[tuple[str, str]] = []
    for idx, pair in enumerate(raw_dev):
        if (
            not isinstance(pair, list)
            or len(pair) != 2
            or not isinstance(pair[0], str)
            or not isinstance(pair[1], str)
        ):
            raise ConfigError(f"'greenlist.trusted_dev_subcommands[{idx}]' must be [str, str]")
        dev_pairs.append((pair[0], pair[1]))

    trusted_roots = tuple(
        _check_abs_or_tilde_path(r, f"greenlist.trusted_workspace_roots[{i}]")
        for i, r in enumerate(_req_str_list(gl, "trusted_workspace_roots", "greenlist"))
    )

    greenlist_cfg = GreenlistConfig(
        simple_commands=_req_str_list(gl, "simple_commands", "greenlist"),
        allow_readonly_find=_req_type(gl, "allow_readonly_find", bool, "greenlist"),
        safe_git_subcommands=_req_str_list(gl, "safe_git_subcommands", "greenlist"),
        trusted_workspace_roots=trusted_roots,
        trusted_dev_subcommands=tuple(dev_pairs),
        extra_allowed_prefixes=_req_str_list(gl, "extra_allowed_prefixes", "greenlist"),
        auto_allow_tools=_req_str_list(gl, "auto_allow_tools", "greenlist"),
    )

    gr = data["grants"]
    _check_exact_keys(gr, {"path"}, "grants")
    grants_cfg = GrantsConfig(
        path=_check_abs_or_tilde_path(_req_type(gr, "path", str, "grants"), "grants.path", allow_empty=True)
    )

    ctx = data["context"]
    _check_exact_keys(
        ctx,
        {
            "include_transcript_tail",
            "max_transcript_entries",
            "max_chars_per_entry",
            "max_tail_bytes",
            "redact_context_secrets",
        },
        "context",
    )
    context_cfg = ContextConfig(
        include_transcript_tail=_req_type(ctx, "include_transcript_tail", bool, "context"),
        max_transcript_entries=_req_type(ctx, "max_transcript_entries", int, "context"),
        max_chars_per_entry=_req_type(ctx, "max_chars_per_entry", int, "context"),
        max_tail_bytes=_req_type(ctx, "max_tail_bytes", int, "context"),
        redact_context_secrets=_req_type(ctx, "redact_context_secrets", bool, "context"),
    )
    if context_cfg.max_transcript_entries < 0 or context_cfg.max_chars_per_entry < 32:
        raise ConfigError("context.max_transcript_entries >= 0 and max_chars_per_entry >= 32 required")
    if context_cfg.max_tail_bytes < 1024:
        raise ConfigError("context.max_tail_bytes must be >= 1024")

    jd = data["judge"]
    _check_exact_keys(
        jd,
        {
            "provider",
            "model",
            "effort",
            "neutral_cwd",
            "timeout_seconds",
            "min_allow_confidence",
            "shadow_provider",
            "shadow_model",
            "shadow_effort",
            "policy_guidance",
        },
        "judge",
    )
    judge_cfg = JudgeConfig(
        provider=_req_enum(
            jd, "provider", {"claude_cli", "agy_cli", "fail_ask", "allow_passthrough"}, "judge"
        ),
        model=_req_type(jd, "model", str, "judge"),
        effort=_req_enum(jd, "effort", {"none", "low", "medium", "high"}, "judge"),
        neutral_cwd=_check_abs_or_tilde_path(_req_type(jd, "neutral_cwd", str, "judge"), "judge.neutral_cwd"),
        timeout_seconds=_req_type(jd, "timeout_seconds", int, "judge"),
        min_allow_confidence=_req_type(jd, "min_allow_confidence", float, "judge"),
        shadow_provider=_req_enum(
            jd, "shadow_provider", {"none", "claude_cli", "agy_cli", "fail_ask"}, "judge"
        ),
        shadow_model=_req_type(jd, "shadow_model", str, "judge"),
        shadow_effort=_req_enum(jd, "shadow_effort", {"none", "low", "medium", "high"}, "judge"),
        policy_guidance=_req_type(jd, "policy_guidance", str, "judge"),
    )
    if judge_cfg.timeout_seconds < 2:
        raise ConfigError("judge.timeout_seconds must be >= 2")
    if judge_cfg.timeout_seconds >= engine_cfg.hook_deadline_seconds:
        raise ConfigError("judge.timeout_seconds must be strictly less than engine.hook_deadline_seconds")
    if not (0.0 <= judge_cfg.min_allow_confidence <= 1.0):
        raise ConfigError("'judge.min_allow_confidence' must be in [0.0, 1.0]")

    rc = data["receipts"]
    _check_exact_keys(rc, {"scope", "path", "max_bytes", "redact_secrets"}, "receipts")
    receipts_cfg = ReceiptsConfig(
        scope=_req_enum(rc, "scope", {"none", "blocked", "non_trivial", "all"}, "receipts"),
        path=_check_abs_or_tilde_path(_req_type(rc, "path", str, "receipts"), "receipts.path"),
        max_bytes=_req_type(rc, "max_bytes", int, "receipts"),
        redact_secrets=_req_type(rc, "redact_secrets", bool, "receipts"),
    )
    if receipts_cfg.max_bytes < 1024:
        raise ConfigError("receipts.max_bytes must be >= 1024")

    return PolicyConfig(
        schema_version=schema_version,
        policy_version=policy_version,
        engine=engine_cfg,
        laws=laws_cfg,
        greenlist=greenlist_cfg,
        grants=grants_cfg,
        context=context_cfg,
        judge=judge_cfg,
        receipts=receipts_cfg,
        source_path=source_path,
    )


def load_policy(path: str | Path | None = None) -> PolicyConfig:
    resolved = Path(path).expanduser() if path is not None else default_policy_path()
    try:
        if resolved is None:
            raw, src = read_packaged_default_policy_bytes()
        else:
            if not resolved.is_file():
                raise ConfigError(f"Policy file not found: {resolved}")
            raw, src = resolved.read_bytes(), str(resolved)
        if raw.startswith(b"\xef\xbb\xbf"):
            raw = raw[3:]
        data = tomllib.loads(raw.decode("utf-8"))
    except ConfigError:
        raise
    except Exception as exc:
        raise ConfigError(f"Failed to parse TOML policy {resolved}: {exc}") from exc
    return parse_policy_dict(data, source_path=src)


def load_scoped_grants(grants_path: str, now_epoch: float | None = None) -> tuple[ScopedGrant, ...]:
    """Load strictly validated, unexpired, explicitly scoped ScopedGrants.

    Rejects wildcard rule_id="*", missing/implicit global scope, and non-finite or missing expiry.
    """
    if not grants_path.strip():
        return ()
    p = Path(grants_path).expanduser()
    if not p.is_file():
        return ()
    now = time.time() if now_epoch is None else now_epoch
    try:
        raw = json.loads(p.read_text(encoding="utf-8"))
    except Exception as exc:
        raise ConfigError(f"Invalid grants file {p}: {exc}") from exc
    if not isinstance(raw, list):
        raise ConfigError(f"Grants file {p} must be a JSON array")

    grants: list[ScopedGrant] = []
    for idx, entry in enumerate(raw):
        if not isinstance(entry, dict):
            raise ConfigError(f"Grant entry [{idx}] in {p} must be an object")
        for req_k in ("grant_id", "rule_id", "command_prefix", "scope", "source", "reason", "expires_at_epoch"):
            if req_k not in entry:
                raise ConfigError(f"Grant entry [{idx}] in {p} missing required field '{req_k}'")

        rule_id = entry["rule_id"]
        if not isinstance(rule_id, str) or not rule_id.strip() or rule_id.strip() == "*":
            raise ConfigError(f"Grant entry [{idx}] has invalid or wildcard rule_id: {rule_id!r}")

        scope = entry["scope"]
        if not isinstance(scope, str) or not (scope.startswith("conversation:") or scope.startswith("cwd:")):
            raise ConfigError(
                f"Grant entry [{idx}] scope must start with 'conversation:' or 'cwd:' (global disallowed), got {scope!r}"
            )
        if scope.startswith("cwd:"):
            cwd_val = scope.split(":", 1)[1]
            if not (cwd_val.startswith("/") or cwd_val.startswith("~/")):
                raise ConfigError(f"Grant entry [{idx}] cwd scope must be absolute: {scope!r}")

        exp = entry["expires_at_epoch"]
        if isinstance(exp, bool) or not isinstance(exp, (int, float)) or not math.isfinite(float(exp)):
            raise ConfigError(f"Grant entry [{idx}] expires_at_epoch must be a finite number")
        if float(exp) <= now:
            continue

        prefix = entry["command_prefix"]
        if not isinstance(prefix, str) or not prefix.strip():
            raise ConfigError(f"Grant entry [{idx}] command_prefix must be non-empty")

        grants.append(
            ScopedGrant(
                grant_id=str(entry["grant_id"]),
                rule_id=rule_id.strip(),
                command_prefix=prefix.strip(),
                scope=scope,
                source=str(entry["source"]),
                reason=str(entry["reason"]),
                expires_at_epoch=float(exp),
                reversibility=str(entry.get("reversibility", "removable")),
            )
        )
    return tuple(grants)
