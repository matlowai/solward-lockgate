"""Append-only JSONL ReceiptPort with secret redaction, scope filtering, and size rotation."""

from __future__ import annotations

import json
import os
import re
import sys
from dataclasses import asdict
from pathlib import Path

from lockgate.config import ReceiptsConfig
from lockgate.types import DecisionReceipt, Provenance

_SECRET_PATTERNS = (
    re.compile(r"(sk-[A-Za-z0-9_-]{16,})"),
    re.compile(r"(gh[pousr]_[A-Za-z0-9]{20,})"),
    re.compile(r"(AIza[0-9A-Za-z_-]{20,})"),
    re.compile(r"(AKIA[0-9A-Z]{16})"),
    re.compile(r"(eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})"),
    re.compile(r"(Bearer\s+[A-Za-z0-9._-]{16,})", re.IGNORECASE),
    # FIX Astra P1: redact quoted (`password="secret"`), unquoted (`--access-key=abc`), AND space-separated CLI flags (`--token VALUE`)!
    re.compile(r"((?:password|passwd|secret|secret[-_]key|token|api[-_]key|apikey|access[-_]key|auth[-_]token)\s*[=:]\s*)(?:\"[^\"]+\"|'[^']+'|[^\s'\"&;]+)", re.IGNORECASE),
    re.compile(r"((?:--(?:password|passwd|secret|secret[-_]key|token|api[-_]key|apikey|access[-_]key|auth[-_]token))\s+)(?:\"[^\"]+\"|'[^']+'|[^\s'\"&;]+)", re.IGNORECASE),
)


def redact_text(text: str) -> str:
    out = text
    for pat in _SECRET_PATTERNS:
        if pat.groups == 1 and (pat.pattern.startswith("((?:password") or pat.pattern.startswith("((?:--")):
            out = pat.sub(r"\1[REDACTED]", out)
        else:
            out = pat.sub("[REDACTED]", out)
    return out


class JsonlReceiptAdapter:
    """Appends structured DecisionReceipts to a local 0600 JSONL ledger with size rotation."""

    def __init__(self, config: ReceiptsConfig) -> None:
        self._cfg = config

    def _should_record(self, receipt: DecisionReceipt) -> bool:
        scope = self._cfg.scope
        if scope == "none":
            return False
        if scope == "all":
            return True
        if scope == "blocked":
            return receipt.decision in {"deny", "force_ask"}
        # "non_trivial": skip boring greenlist allows AND boring host passthroughs unless shadow ran
        if receipt.shadow_decision is not None:
            return True
        return receipt.provenance not in {
            Provenance.GREENLIST.value,
            Provenance.HOST_PASSTHROUGH.value,
        }

    def record(self, receipt: DecisionReceipt) -> None:
        if not self._should_record(receipt):
            return
        data = asdict(receipt)
        if self._cfg.redact_secrets:
            data["command_line"] = redact_text(str(data["command_line"]))
            data["reason"] = redact_text(str(data["reason"]))
            if data.get("shadow_reason"):
                data["shadow_reason"] = redact_text(str(data["shadow_reason"]))

        p = Path(self._cfg.path).expanduser()
        try:
            p.parent.mkdir(parents=True, exist_ok=True)
            if p.is_file() and p.stat().st_size >= self._cfg.max_bytes:
                rotated = p.with_suffix(p.suffix + ".1")
                os.replace(p, rotated)
            fd = os.open(str(p), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            with os.fdopen(fd, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(data, ensure_ascii=False) + "\n")
        except OSError as exc:
            # Report receipt-write failure on stderr (never pollute stdout hook JSON!)
            print(f"[lockgate:receipt-warn] Failed to write receipt to {p}: {exc}", file=sys.stderr)


class NullReceiptAdapter:
    """In-memory / no-op ReceiptPort for tests, explain, and replay."""

    def __init__(self) -> None:
        self.items: list[DecisionReceipt] = []

    def record(self, receipt: DecisionReceipt) -> None:
        self.items.append(receipt)
