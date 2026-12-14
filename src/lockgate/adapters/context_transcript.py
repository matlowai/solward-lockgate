"""ContextPort adapter: seeks from EOF to tail recent JSONL entries as REFERENCE_ONLY.

Fixes:
  - Bounded EOF seek (`max_tail_bytes`) instead of reading whole transcripts from byte 0
  - Supports Claude Code block-array message contents
  - Redacts secrets before context reaches any external Stage 2 judge
"""

from __future__ import annotations

import json
import os
from pathlib import Path

from lockgate.adapters.receipt_jsonl import redact_text
from lockgate.config import ContextConfig
from lockgate.types import ReferenceContext, ToolAction


def _extract_text_from_content(content: object) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts: list[str] = []
        for block in content:
            if isinstance(block, dict) and block.get("type") == "text" and isinstance(block.get("text"), str):
                parts.append(block["text"])
        return " ".join(parts)
    return ""


def _summarize_jsonl_line(line: str, max_chars: int, *, redact: bool) -> str | None:
    try:
        obj = json.loads(line)
    except Exception:
        return None
    if not isinstance(obj, dict):
        return None

    role = str(obj.get("role") or obj.get("type") or "")
    text = _extract_text_from_content(obj.get("content"))
    if not text and isinstance(obj.get("message"), dict):
        role = str(obj["message"].get("role") or role)
        text = _extract_text_from_content(obj["message"].get("content"))
    if not text and isinstance(obj.get("text"), str):
        text = obj["text"]
    if not text and isinstance(obj.get("userInput"), str):
        role = "user"
        text = obj["userInput"]

    text = " ".join(text.split())
    if not text:
        return None
    if redact:
        text = redact_text(text)
    if len(text) > max_chars:
        text = text[: max_chars - 3] + "..."
    return f"[{role or 'entry'}] {text}"


_TRUSTED_TRANSCRIPT_ROOTS = (
    "~/.gemini",
    "~/.claude",
    "~/.pi",
    "~/.codex",
)


def _is_trusted_transcript_path(p: Path) -> bool:
    """Restrict transcript reads to trusted local agent session roots (Astra P1-7)."""
    try:
        real = os.path.realpath(str(p))
    except OSError:
        return False
    for root in _TRUSTED_TRANSCRIPT_ROOTS:
        r_real = os.path.realpath(os.path.expanduser(root))
        if real == r_real or real.startswith(r_real + os.sep):
            return True
    return False


class TranscriptContextAdapter:
    """Bounded, read-only ContextPort seeking only the tail bytes of `action.transcript_path`."""

    def __init__(self, config: ContextConfig) -> None:
        self._cfg = config

    def load_context(self, action: ToolAction) -> ReferenceContext:
        recent: list[str] = []
        if self._cfg.include_transcript_tail and action.transcript_path and self._cfg.max_transcript_entries > 0:
            p = Path(action.transcript_path).expanduser()
            if p.is_file() and _is_trusted_transcript_path(p):
                try:
                    size = p.stat().st_size
                    start_pos = max(0, size - self._cfg.max_tail_bytes)
                    with p.open("rb") as fh:
                        if start_pos > 0:
                            fh.seek(start_pos)
                            fh.readline()  # discard partial first line
                        raw_tail = fh.read().decode("utf-8", errors="replace")
                    for raw_line in raw_tail.splitlines():
                        if not raw_line.strip():
                            continue
                        summary = _summarize_jsonl_line(
                            raw_line,
                            self._cfg.max_chars_per_entry,
                            redact=self._cfg.redact_context_secrets,
                        )
                        if summary:
                            recent.append(summary)
                    recent = recent[-self._cfg.max_transcript_entries :]
                except OSError:
                    pass

        last_input = action.last_user_input if self._cfg.include_transcript_tail else ""
        if last_input and self._cfg.redact_context_secrets:
            last_input = redact_text(last_input)
        if len(last_input) > self._cfg.max_chars_per_entry:
            last_input = last_input[: self._cfg.max_chars_per_entry - 3] + "..."

        return ReferenceContext(
            authority="REFERENCE_ONLY",
            cwd=action.cwd,
            last_user_input=last_input,
            recent_turns=tuple(recent),
        )
