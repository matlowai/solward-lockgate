"""Pure Lockgate pipeline orchestrator (v0.5.0 — Astra + Mythos structurally hardened).

ARCHITECTURE RULE (enforced by tests/test_negative_controls.py):
  This module may import ONLY `lockgate.types`, `lockgate.ports`, and `lockgate.config`.
  It NEVER imports concrete adapters from `lockgate.adapters.*`.
"""

from __future__ import annotations

import os
import time
from datetime import datetime, timezone

from lockgate.config import PolicyConfig
from lockgate.ports import ContextPort, JudgePort, LawPort, ParserPort, ReceiptPort
from lockgate.types import (
    ActionKind,
    DecisionKind,
    DecisionReceipt,
    FinalDecision,
    JudgeHypothesis,
    LawOutcome,
    LawViolation,
    ParseFact,
    Provenance,
    ScopedGrant,
    ToolAction,
)


def _token_prefix_matches(command_line: str, prefix: str) -> bool:
    """Word-boundary prefix match (never raw startswith without token boundary!)."""
    cmd = " ".join(command_line.strip().split())
    pref = " ".join(prefix.strip().split())
    if not pref:
        return False
    return cmd == pref or cmd.startswith(pref + " ")


def _match_scoped_grant(
    grants: tuple[ScopedGrant, ...],
    *,
    violation: LawViolation,
    action: ToolAction,
    fact: ParseFact | None = None,
    now_epoch: float | None = None,
) -> ScopedGrant | None:
    # FIX Astra P0-F: never grant over non-overridable laws OR BypassSandbox invocations!
    if violation.non_overridable or action.bypass_sandbox:
        return None
    now = time.time() if now_epoch is None else now_epoch

    # Resolve the full violated atomic command from ParseFact when available
    violated_cmd = None
    if fact is not None and 0 <= violation.command_index < len(fact.commands):
        violated_cmd = fact.commands[violation.command_index]

    for g in grants:
        if g.expires_at_epoch <= now:
            continue
        if g.rule_id != violation.rule_id:
            continue
        if g.scope.startswith("conversation:"):
            target_cid = g.scope.split(":", 1)[1]
            scope_ok = bool(target_cid) and action.conversation_id == target_cid
        elif g.scope.startswith("cwd:"):
            raw_target = os.path.expanduser(g.scope.split(":", 1)[1])
            target_cwd = os.path.realpath(raw_target)
            # FIX Astra P0-F: check EVERY candidate cwd of the violated command (catches `cd ../peer && git rebase`)!
            cand_cwds: list[str] = []
            if violated_cmd is not None:
                cand_cwds.extend(c for c in (*violated_cmd.possible_cwds, violated_cmd.effective_cwd) if c)
            if action.cwd:
                cand_cwds.append(action.cwd)
            cand_cwds = list(dict.fromkeys(cand_cwds))
            if not cand_cwds:
                scope_ok = False
            else:
                scope_ok = all(
                    (rc := os.path.realpath(os.path.expanduser(c))) == target_cwd or rc.startswith(target_cwd + os.sep)
                    for c in cand_cwds
                )
            # Reject cwd-scoped grants when git explicitly targets another directory via `-C`/`--git-dir`/`--work-tree`
            if scope_ok and violated_cmd is not None and violated_cmd.executable == "git":
                if any(
                    t in {"-C", "--git-dir", "--work-tree"} or t.startswith(("-C", "--git-dir=", "--work-tree="))
                    for t in violated_cmd.tokens[1:]
                ):
                    scope_ok = False
        else:
            scope_ok = False
        if not scope_ok:
            continue

        # FIX Astra P0-F + Mythos: match against FULL atomic command tokens, forbid ANY env prefix
        # (`GIT_DIR=...`, `GIT_SEQUENCE_EDITOR=...`), forbid `--exec`/`-x`, and require EXACT token
        # match for git push/branch/tag/ref grants (no `--tags`, `--repo=...`, or extra refspecs)!
        if violated_cmd is not None:
            if violated_cmd.env_assignments:
                continue
            if any("$" in rw or "`" in rw for rw in violated_cmd.raw_words):
                continue
            if any(
                t in {"--exec", "-x", "-s", "-r", "-X", "--strategy", "--rebase-merges"}
                or t.startswith(("--ex", "--strategy", "--rebase-merges"))
                or (t.startswith("-") and not t.startswith("--") and any(c in t[1:] for c in ("x", "s", "r", "X")))
                for t in violated_cmd.tokens[1:]
            ):
                continue
            full_cmd_str = " ".join(violated_cmd.tokens)
            if not _token_prefix_matches(full_cmd_str, g.command_prefix):
                continue
            grant_toks = tuple(g.command_prefix.strip().split())
            if violation.rule_id.startswith(("git:push-", "git:branch-", "git:tag-", "git:update-ref", "git:symbolic-ref")):
                if tuple(violated_cmd.tokens) != grant_toks:
                    continue
        else:
            if not violation.matched_command:
                return None
            if not _token_prefix_matches(violation.matched_command, g.command_prefix):
                return None
        return g
    return None


class LockgateEngine:
    """Composable multi-stage decision engine over narrow typed ports."""

    def __init__(
        self,
        *,
        config: PolicyConfig,
        parser: ParserPort,
        law_engine: LawPort,
        context_port: ContextPort,
        judge: JudgePort,
        receipts: ReceiptPort,
        grants: tuple[ScopedGrant, ...] = (),
        shadow_judge: JudgePort | None = None,
    ) -> None:
        self._cfg = config
        self._parser = parser
        self._law = law_engine
        self._context = context_port
        self._judge = judge
        self._receipts = receipts
        self._grants = grants
        self._shadow = shadow_judge

    def evaluate_action(
        self,
        action: ToolAction,
        *,
        run_shadow: bool = False,
        deadline_monotonic: float | None = None,
    ) -> tuple[FinalDecision, ParseFact | None]:
        t0 = time.monotonic()
        deadline = (
            deadline_monotonic
            if deadline_monotonic is not None
            else (t0 + float(self._cfg.engine.hook_deadline_seconds))
        )

        # Recursion guard status: disables FURTHER Stage 2 judge recursion ONLY;
        # NEVER bypasses Stage 1 parsing, laws, or receipts (fixes Astra P0-1 & Mythos!).
        guard_env = self._cfg.engine.recursion_guard_env
        in_classifier_child = bool(guard_env) and os.environ.get(guard_env) == "1"

        # 1. Pure observation: parse shell commands into ParseFact
        fact: ParseFact | None = None
        if action.kind == ActionKind.SHELL_COMMAND:
            fact = self._parser.parse_command(action.command_line, initial_cwd=action.cwd)

        # 2. Pure deterministic laws (ALL violations collected, redlist FIRST, tight greenlist SECOND)
        law_verdict = self._law.evaluate(action, fact)

        decision_kind: DecisionKind
        provenance: Provenance
        deciding_node: str
        reason: str
        shadow_hyp: JudgeHypothesis | None = None

        if law_verdict.outcome in {LawOutcome.DENY, LawOutcome.FORCE_ASK}:
            # Evaluate grants PER VIOLATION (fixes Astra P0-2 & Mythos grant laundering!).
            remaining: list[LawViolation] = []
            used_grants: list[ScopedGrant] = []
            violations = law_verdict.violations or (
                LawViolation(
                    outcome=law_verdict.outcome,
                    rule_id=law_verdict.rule_id,
                    reason=law_verdict.reason,
                    non_overridable=law_verdict.non_overridable,
                    matched_command=law_verdict.matched_command,
                ),
            )
            for v in violations:
                g = _match_scoped_grant(self._grants, violation=v, action=action, fact=fact)
                if g is not None:
                    used_grants.append(g)
                else:
                    remaining.append(v)

            if remaining:
                # Highest remaining violation wins (DENY > FORCE_ASK)
                remaining.sort(key=lambda v: (0 if v.outcome == LawOutcome.DENY else 1, 0 if v.non_overridable else 1))
                top = remaining[0]
                decision_kind = DecisionKind.DENY if top.outcome == LawOutcome.DENY else DecisionKind.FORCE_ASK
                provenance = (
                    Provenance.FAIL_CLOSED
                    if top.rule_id.startswith(("engine:parse-", "host:invalid-"))
                    else Provenance.HARD_LAW
                )
                deciding_node = top.rule_id
                reason = top.reason
            elif law_verdict.all_other_commands_greenlit:
                # Every violation was discharged by explicit grants AND all remaining subcommands are greenlisted!
                g_ids = ",".join(dict.fromkeys(g.grant_id for g in used_grants))
                decision_kind = DecisionKind.ALLOW
                provenance = Provenance.SCOPED_GRANT
                deciding_node = f"grant:{g_ids}"
                reason = f"Allowed by scoped grant(s) {g_ids} ({used_grants[0].reason})"
            else:
                # Violations discharged, but unrelated non-greenlisted commands remain -> escalate to Stage 2!
                decision_kind, provenance, deciding_node, reason, shadow_hyp = self._run_stage2(
                    action=action,
                    fact=fact,
                    law_note="Violations discharged by grant, but additional non-greenlisted commands require review.",
                    in_classifier_child=in_classifier_child,
                    run_shadow=run_shadow,
                    deadline=deadline,
                )

        elif law_verdict.outcome == LawOutcome.GREENLIT:
            decision_kind = DecisionKind.ALLOW
            provenance = Provenance.GREENLIST
            deciding_node = law_verdict.rule_id
            reason = law_verdict.reason

        else:
            # 3. UNDECIDED (gray area) -> Stage 2 JudgePort
            if action.kind != ActionKind.SHELL_COMMAND:
                # Inside a classifier child: NEVER passthrough undecided non-shell tools either!
                if in_classifier_child:
                    decision_kind = DecisionKind.DENY
                    provenance = Provenance.RECURSION_GUARD
                    deciding_node = "recursion_guard:deny-child-tool"
                    reason = f"Blocked undecided non-shell tool '{action.tool_name}' inside Stage-2 classifier child."
                else:
                    decision_kind = DecisionKind.PASSTHROUGH
                    provenance = Provenance.HOST_PASSTHROUGH
                    deciding_node = law_verdict.rule_id
                    reason = law_verdict.reason
            else:
                decision_kind, provenance, deciding_node, reason, shadow_hyp = self._run_stage2(
                    action=action,
                    fact=fact,
                    law_note=law_verdict.reason,
                    in_classifier_child=in_classifier_child,
                    run_shadow=run_shadow,
                    deadline=deadline,
                )

        elapsed_ms = (time.monotonic() - t0) * 1000.0
        final = FinalDecision(
            decision=decision_kind,
            provenance=provenance,
            deciding_node=deciding_node,
            reason=reason,
            policy_version=self._cfg.policy_version,
            latency_ms=round(elapsed_ms, 2),
            shadow_hypothesis=shadow_hyp,
        )

        receipt = DecisionReceipt(
            timestamp_utc=datetime.now(timezone.utc).isoformat(),
            host=action.host,
            tool_name=action.tool_name,
            command_line=action.command_line,
            cwd=action.cwd,
            policy_version=self._cfg.policy_version,
            decision=final.decision.value,
            provenance=final.provenance.value,
            deciding_node=final.deciding_node,
            reason=final.reason,
            parsed_executables=tuple(dict.fromkeys(c.executable for c in (fact.commands if fact else ()))),
            uncertainties=tuple(u.kind for u in (fact.uncertainties if fact else ())),
            latency_ms=final.latency_ms,
            shadow_decision=shadow_hyp.proposed_decision.value if shadow_hyp else None,
            shadow_reason=shadow_hyp.reason if shadow_hyp else None,
            shadow_model=shadow_hyp.model_id if shadow_hyp else None,
        )
        self._receipts.record(receipt)
        return final, fact

    def _run_stage2(
        self,
        *,
        action: ToolAction,
        fact: ParseFact | None,
        law_note: str,
        in_classifier_child: bool,
        run_shadow: bool,
        deadline: float,
    ) -> tuple[DecisionKind, Provenance, str, str, JudgeHypothesis | None]:
        # Inside a classifier child: NEVER recurse and NEVER auto-allow undecided actions!
        if in_classifier_child:
            return (
                DecisionKind.DENY,
                Provenance.RECURSION_GUARD,
                "recursion_guard:deny-child-undecided",
                "Blocked undecided action inside active Lockgate Stage-2 classifier subprocess.",
                None,
            )

        assert fact is not None
        ref_ctx = self._context.load_context(action)
        hyp = self._judge.judge(action, fact, ref_ctx, law_note, deadline_monotonic=deadline)

        shadow_hyp: JudgeHypothesis | None = None
        # Shadow NEVER runs on the live hook path unless explicitly requested (offline replay/eval)
        # AND errors in shadow can NEVER alter the primary decision (fixes Astra P0-5!).
        if run_shadow and self._shadow is not None:
            try:
                shadow_hyp = self._shadow.judge(action, fact, ref_ctx, law_note, deadline_monotonic=None)
            except Exception as exc:
                shadow_hyp = JudgeHypothesis(
                    proposed_decision=DecisionKind.FORCE_ASK,
                    confidence=0.0,
                    reason=f"Shadow judge failed: {exc}",
                    model_id=getattr(self._shadow, "model_id", "shadow"),
                    latency_ms=0.0,
                    error="shadow_exception",
                )

        if hyp.error:
            return (
                DecisionKind.FORCE_ASK,
                Provenance.JUDGE_ERROR,
                f"judge-error:{hyp.model_id}",
                hyp.reason,
                shadow_hyp,
            )
        if hyp.is_offline_fallback:
            return (
                hyp.proposed_decision,
                Provenance.OFFLINE_POLICY,
                f"offline:{hyp.model_id}",
                hyp.reason,
                shadow_hyp,
            )
        if hyp.proposed_decision == DecisionKind.PASSTHROUGH:
            return (
                DecisionKind.PASSTHROUGH,
                Provenance.HOST_PASSTHROUGH,
                f"judge:{hyp.model_id}",
                hyp.reason,
                shadow_hyp,
            )
        if hyp.proposed_decision == DecisionKind.ALLOW:
            if hyp.confidence >= self._cfg.judge.min_allow_confidence:
                return (
                    DecisionKind.ALLOW,
                    Provenance.LLM_HYPOTHESIS,
                    f"judge:{hyp.model_id}",
                    f"{hyp.reason} (conf={hyp.confidence:.2f})",
                    shadow_hyp,
                )
            return (
                DecisionKind.FORCE_ASK,
                Provenance.LLM_HYPOTHESIS,
                f"judge-lowconf:{hyp.model_id}",
                f"Judge confidence {hyp.confidence:.2f} below threshold {self._cfg.judge.min_allow_confidence:.2f}: {hyp.reason}",
                shadow_hyp,
            )

        return (
            hyp.proposed_decision,
            Provenance.LLM_HYPOTHESIS,
            f"judge:{hyp.model_id}",
            hyp.reason,
            shadow_hyp,
        )
