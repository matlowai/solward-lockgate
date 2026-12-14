"""Narrow typed port protocols (Solward architecture discipline).

Domain and engine code depend ONLY on these protocols and `lockgate.types`.
Concrete adapters live in `lockgate.adapters.*` and are wired solely in `composition.py`.
"""

from __future__ import annotations

from typing import Any, Protocol

from lockgate.types import (
    DecisionReceipt,
    FinalDecision,
    JudgeHypothesis,
    LawVerdict,
    ParseFact,
    ReferenceContext,
    ToolAction,
)


class HostPort(Protocol):
    """Translates a host CLI's wire JSON to ToolAction and formats FinalDecision."""

    host_name: str

    def decode_input(self, payload: dict[str, Any]) -> ToolAction: ...

    def encode_output(self, decision: FinalDecision) -> tuple[str, int]:
        """Return (stdout_text, exit_code) for the host."""
        ...


class ParserPort(Protocol):
    """Pure observational parser: raw shell command -> ParseFact."""

    def parse_command(self, command_line: str, initial_cwd: str = "") -> ParseFact: ...


class LawPort(Protocol):
    """Deterministic policy evaluator: (ToolAction, ParseFact) -> LawVerdict."""

    def evaluate(self, action: ToolAction, fact: ParseFact | None) -> LawVerdict: ...


class ContextPort(Protocol):
    """Loads bounded, REFERENCE_ONLY recent context for the Stage 2 judge."""

    def load_context(self, action: ToolAction) -> ReferenceContext: ...


class JudgePort(Protocol):
    """Evaluates UNDECIDED (gray-area) actions and returns a JudgeHypothesis."""

    model_id: str

    def judge(
        self,
        action: ToolAction,
        fact: ParseFact,
        context: ReferenceContext,
        law_note: str,
        deadline_monotonic: float | None = None,
    ) -> JudgeHypothesis: ...


class ReceiptPort(Protocol):
    """Append-only receipt sink for replay, explain, and shadow diffs."""

    def record(self, receipt: DecisionReceipt) -> None: ...
