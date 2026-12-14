"""Typed domain contracts with strict meaning & provenance separation.

Solward principle (SC-098 §3): never let a hypothesis masquerade as a law,
never let incomplete parse analysis reach an approving judge, and never let
reference context masquerade as authority.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class ActionKind(str, Enum):
    SHELL_COMMAND = "shell_command"
    FILE_ACCESS = "file_access"
    OTHER_TOOL = "other_tool"


class ParseCompleteness(str, Enum):
    COMPLETE = "complete"
    INCOMPLETE = "incomplete"
    FAILED = "failed"


class LawOutcome(str, Enum):
    DENY = "deny"
    FORCE_ASK = "force_ask"
    GREENLIT = "greenlit"
    UNDECIDED = "undecided"


class DecisionKind(str, Enum):
    ALLOW = "allow"
    FORCE_ASK = "force_ask"
    DENY = "deny"
    PASSTHROUGH = "passthrough"


class Provenance(str, Enum):
    RECURSION_GUARD = "recursion_guard"
    FAIL_CLOSED = "fail_closed"
    HARD_LAW = "hard_law"
    SCOPED_GRANT = "scoped_grant"
    GREENLIST = "greenlist"
    LLM_HYPOTHESIS = "llm_hypothesis"
    JUDGE_ERROR = "judge_error"
    OFFLINE_POLICY = "offline_policy"
    HOST_PASSTHROUGH = "host_passthrough"


@dataclass(frozen=True)
class ToolAction:
    """Canonical representation of an incoming tool call from any host."""

    host: str
    tool_name: str
    kind: ActionKind
    command_line: str = ""
    file_paths: tuple[str, ...] = ()
    cwd: str = ""
    workspace_paths: tuple[str, ...] = ()
    conversation_id: str = ""
    root_conversation_id: str = ""
    last_user_input: str = ""
    transcript_path: str = ""
    bypass_sandbox: bool = False
    schema_error: str | None = None
    raw_args: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class PathAccessFact:
    """Pure observation of a path reference inside a command or redirect."""

    raw_path: str
    access_kind: str  # arg | redirect_in | redirect_out | cd | python_write
    effective_cwd: str
    command_exe: str
    dynamic: bool = False
    possible_cwds: tuple[str, ...] = ()


@dataclass(frozen=True)
class ParsedCommand:
    """One atomic command extracted from the Bash AST (including nested subshells)."""

    executable: str
    raw_executable: str
    tokens: tuple[str, ...]
    raw_words: tuple[str, ...]
    env_assignments: tuple[tuple[str, str], ...] = ()
    redirects: tuple[tuple[str, str], ...] = ()
    depth: int = 0
    origin: str = "top"
    pipeline_id: int = -1
    effective_cwd: str = ""
    possible_cwds: tuple[str, ...] = ()


@dataclass(frozen=True)
class PythonScriptFact:
    """Pure observational AST findings for inline `python -c` / heredoc code (NO policy labels)."""

    source: str
    observed_calls: tuple[str, ...] = ()
    observed_names: tuple[str, ...] = ()
    observed_attrs: tuple[str, ...] = ()
    observed_subscripts: tuple[str, ...] = ()
    open_write_mode: bool = False
    write_targets: tuple[str, ...] = ()
    has_dynamic_write_target: bool = False
    parse_error: str | None = None


@dataclass(frozen=True)
class ParseUncertainty:
    """Explicit marker when a shell construct cannot be statically proven safe."""

    kind: str
    detail: str
    fatal: bool = False  # True => triggers ParseCompleteness.FAILED/INCOMPLETE


@dataclass(frozen=True)
class ParseFact:
    """Pure observational output of ParserPort. Contains NO policy judgments."""

    raw_command: str
    completeness: ParseCompleteness = ParseCompleteness.COMPLETE
    commands: tuple[ParsedCommand, ...] = ()
    python_scripts: tuple[PythonScriptFact, ...] = ()
    path_accesses: tuple[PathAccessFact, ...] = ()
    uncertainties: tuple[ParseUncertainty, ...] = ()
    output_redirects: tuple[tuple[str, str], ...] = ()
    input_redirects: tuple[tuple[str, str], ...] = ()
    env_assignments: tuple[tuple[str, str], ...] = ()
    all_possible_cwds: tuple[str, ...] = ()
    has_compound_construct: bool = False
    parse_error: str | None = None


@dataclass(frozen=True)
class LawViolation:
    """One individual deterministic policy violation found on an action."""

    outcome: LawOutcome  # DENY | FORCE_ASK
    rule_id: str
    reason: str
    non_overridable: bool = True
    matched_command: str = ""
    command_index: int = -1


@dataclass(frozen=True)
class LawVerdict:
    """Complete deterministic judgment from LawPort (preserves ALL violations!)."""

    outcome: LawOutcome
    rule_id: str
    reason: str
    violations: tuple[LawViolation, ...] = ()
    all_other_commands_greenlit: bool = False
    non_overridable: bool = False
    matched_command: str = ""


@dataclass(frozen=True)
class ReferenceContext:
    """Conversation context for Stage 2 judge. Explicitly REFERENCE_ONLY, never authority."""

    authority: str = "REFERENCE_ONLY"
    cwd: str = ""
    last_user_input: str = ""
    recent_turns: tuple[str, ...] = ()


@dataclass(frozen=True)
class JudgeHypothesis:
    """Probabilistic judgment from Stage 2 LLM JudgePort. Never overrides a hard law."""

    proposed_decision: DecisionKind
    confidence: float
    reason: str
    model_id: str
    latency_ms: float
    error: str | None = None
    is_offline_fallback: bool = False


@dataclass(frozen=True)
class ScopedGrant:
    """User-authored temporary or scoped override with explicit provenance & finite expiry."""

    grant_id: str
    rule_id: str
    command_prefix: str
    scope: str  # "conversation:<id>" | "cwd:<abs-path>" (no implicit global default!)
    source: str
    reason: str
    expires_at_epoch: float
    reversibility: str = "removable"


@dataclass(frozen=True)
class FinalDecision:
    """Resolved verdict emitted back through HostPort."""

    decision: DecisionKind
    provenance: Provenance
    deciding_node: str
    reason: str
    policy_version: str
    latency_ms: float
    shadow_hypothesis: JudgeHypothesis | None = None


@dataclass(frozen=True)
class DecisionReceipt:
    """Append-only audit record for replay, explain, and suggestion loops."""

    timestamp_utc: str
    host: str
    tool_name: str
    command_line: str
    cwd: str
    policy_version: str
    decision: str
    provenance: str
    deciding_node: str
    reason: str
    parsed_executables: tuple[str, ...]
    uncertainties: tuple[str, ...]
    latency_ms: float
    shadow_decision: str | None = None
    shadow_reason: str | None = None
    shadow_model: str | None = None
