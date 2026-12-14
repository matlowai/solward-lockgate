"""THE single composition root for Solward Lockgate (v0.2.0).

This is the ONLY module allowed to choose and instantiate concrete adapters
for `HostPort`, `ParserPort`, `LawPort`, `ContextPort`, `JudgePort`, and `ReceiptPort`.
"""

from __future__ import annotations

from pathlib import Path

from lockgate.adapters.context_transcript import TranscriptContextAdapter
from lockgate.adapters.hosts import AgyHostAdapter, ClaudeCodeHostAdapter, PiHostAdapter
from lockgate.adapters.judge_hydrogen import (
    AgyHydrogenJudgeAdapter,
    AllowPassthroughJudgeAdapter,
    AlwaysAllowProbeJudge,
    ClaudeCliJudgeAdapter,
    FailAskJudgeAdapter,
)
from lockgate.adapters.law_engine import DeterministicLawEngine
from lockgate.adapters.parser_parable import ParableParserAdapter
from lockgate.adapters.receipt_jsonl import JsonlReceiptAdapter, NullReceiptAdapter
from lockgate.config import ConfigError, PolicyConfig, load_policy, load_scoped_grants
from lockgate.engine import LockgateEngine
from lockgate.ports import HostPort, JudgePort, ReceiptPort
from lockgate.types import ScopedGrant


def build_host_adapter(host: str) -> HostPort:
    key = host.strip().lower()
    if key == "agy":
        return AgyHostAdapter()
    if key in {"claude", "claude-code"}:
        return ClaudeCodeHostAdapter()
    if key == "pi":
        return PiHostAdapter()
    raise ConfigError(f"Unknown host '{host}' (expected: agy, claude, pi)")


def _build_judge(
    provider: str,
    config: PolicyConfig,
    *,
    model_override: str | None = None,
    effort_override: str | None = None,
) -> JudgePort:
    if provider == "claude_cli":
        return ClaudeCliJudgeAdapter(
            config.judge,
            recursion_guard_env=config.engine.recursion_guard_env,
            model_override=model_override,
            effort_override=effort_override,
        )
    if provider == "agy_cli":
        return AgyHydrogenJudgeAdapter(
            config.judge,
            recursion_guard_env=config.engine.recursion_guard_env,
            model_override=model_override,
            effort_override=effort_override,
        )
    if provider == "fail_ask":
        return FailAskJudgeAdapter()
    if provider == "allow_passthrough":
        return AllowPassthroughJudgeAdapter()
    raise ConfigError(f"Unsupported judge provider: {provider!r}")


def build_engine(
    *,
    policy_path: str | Path | None = None,
    config: PolicyConfig | None = None,
    judge_override: JudgePort | None = None,
    shadow_override: JudgePort | None = None,
    receipts_override: ReceiptPort | None = None,
    grants_override: tuple[ScopedGrant, ...] | None = None,
    disable_shadow: bool = False,
    resolve_fs: bool = True,
) -> tuple[LockgateEngine, PolicyConfig]:
    cfg = config if config is not None else load_policy(policy_path)
    parser = ParableParserAdapter(
        max_recursion_depth=cfg.engine.max_recursion_depth,
        max_command_bytes=cfg.engine.max_command_bytes,
        max_ast_nodes=cfg.engine.max_ast_nodes,
    )
    law = DeterministicLawEngine(cfg, resolve_fs=resolve_fs)
    ctx = TranscriptContextAdapter(cfg.context)
    judge = judge_override if judge_override is not None else _build_judge(cfg.judge.provider, cfg)

    shadow: JudgePort | None = None
    if shadow_override is not None:
        shadow = shadow_override
    elif not disable_shadow and cfg.judge.shadow_provider != "none":
        shadow = _build_judge(
            cfg.judge.shadow_provider,
            cfg,
            model_override=cfg.judge.shadow_model,
            effort_override=cfg.judge.shadow_effort,
        )

    receipts: ReceiptPort = (
        receipts_override if receipts_override is not None else JsonlReceiptAdapter(cfg.receipts)
    )
    grants = grants_override if grants_override is not None else load_scoped_grants(cfg.grants.path)

    engine = LockgateEngine(
        config=cfg,
        parser=parser,
        law_engine=law,
        context_port=ctx,
        judge=judge,
        receipts=receipts,
        grants=grants,
        shadow_judge=shadow,
    )
    return engine, cfg


def build_offline_engine(
    *,
    policy_path: str | Path | None = None,
    config: PolicyConfig | None = None,
    resolve_fs: bool = True,
) -> tuple[LockgateEngine, PolicyConfig, NullReceiptAdapter]:
    """Deterministic engine for `explain`, `harvest`, `replay`, and tests.

    Never reads live user `grants.json`, never calls live LLMs, never writes disk receipts.
    """
    null_receipts = NullReceiptAdapter()
    engine, cfg = build_engine(
        policy_path=policy_path,
        config=config,
        judge_override=FailAskJudgeAdapter(),
        receipts_override=null_receipts,
        grants_override=(),
        disable_shadow=True,
        resolve_fs=resolve_fs,
    )
    return engine, cfg, null_receipts


def build_probe_engine(
    *,
    policy_path: str | Path | None = None,
    config: PolicyConfig | None = None,
    resolve_fs: bool = True,
) -> tuple[LockgateEngine, PolicyConfig, AlwaysAllowProbeJudge]:
    """Fault-detecting engine using `AlwaysAllowProbeJudge` for `lockgate check` & negative controls!

    If any hard-law command accidentally leaks into Stage 2, the probe judge returns ALLOW
    so broken Stage 1 laws fail loudly instead of hiding behind FailAskJudgeAdapter.
    """
    probe_judge = AlwaysAllowProbeJudge()
    engine, cfg = build_engine(
        policy_path=policy_path,
        config=config,
        judge_override=probe_judge,
        receipts_override=NullReceiptAdapter(),
        grants_override=(),
        disable_shadow=True,
        resolve_fs=resolve_fs,
    )
    return engine, cfg, probe_judge
