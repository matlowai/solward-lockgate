"""Deterministic LawPort: collects ALL violations (redlist FIRST), then tight greenlist, else UNDECIDED.

Hardened against all Astra + Mythos P0/P1 findings:
  - ParseCompleteness != COMPLETE -> non-overridable fail-closed BEFORE Stage 2
  - Collects EVERY violation across EVERY command, redirect, path access, and Python AST
  - All delete denials, sensitive paths, dangerous env vars, and parse failures are non_overridable=True
  - Resolves symlinks on both existing paths AND nearest existing parent directory (new files)
  - Rejects custom executable paths (`./ls`, `/tmp/x/pytest`) from greenlist
  - Checks input redirects (`< .env`), post-`cd` effective_cwd, dynamic/glob sensitive paths
  - Catches `git rm -r`, `rsync --delete`, `git reset --soft HEAD~1`, `git clean -fdx -e -n`,
    `git push -fu` / `--force-w*` / post-`--` refspecs, `git switch --force-create`, `git checkout .`,
    `git tag -f/-d`, `git update-ref`, `rm --rec`, bulk/glob `rm`, `curl | sudo bash`!
"""

from __future__ import annotations

import os
import re
from collections import defaultdict
from typing import Callable

from lockgate.config import PolicyConfig
from lockgate.types import (
    ActionKind,
    LawOutcome,
    LawVerdict,
    LawViolation,
    ParseCompleteness,
    ParseFact,
    ParsedCommand,
    PathAccessFact,
    PythonScriptFact,
    ToolAction,
)

_DESTRUCTIVE_PY_CALLS = frozenset(
    {
        "shutil.rmtree",
        "os.remove",
        "os.unlink",
        "os.rmdir",
        "os.removedirs",
        "pathlib.Path.unlink",
        "pathlib.Path.rmdir",
        "*.rmtree",
        "*.unlink",
        "*.rmdir",
    }
)
_DESTRUCTIVE_PY_ATTRS = frozenset({"rmtree", "unlink", "rmdir"})
_DESTRUCTIVE_PY_SUBSCRIPTS = frozenset({"rmtree", "unlink", "rmdir", "remove"})

_OPAQUE_PY_CALLS = frozenset(
    {
        "exec",
        "eval",
        "__import__",
        "compile",
        "getattr",
        "setattr",
        "delattr",
        "os.system",
        "os.popen",
        "os.execl",
        "os.execle",
        "os.execlp",
        "os.execv",
        "os.execve",
        "os.execvp",
        "os.spawnl",
        "os.spawnv",
        "subprocess.run",
        "subprocess.Popen",
        "subprocess.call",
        "subprocess.check_call",
        "subprocess.check_output",
        "operator.attrgetter",
    }
)
_OPAQUE_PY_NAMES = frozenset(
    {"exec", "eval", "__import__", "compile", "getattr", "setattr", "delattr", "__builtins__", "__loader__", "__spec__", "__subclasses__"}
)
_OPAQUE_PY_ATTRS = frozenset({"__dict__", "__builtins__", "__globals__", "__subclasses__"})

_DANGEROUS_GIT_CONFIG_KEYS = frozenset(
    {
        "core.fsmonitor",
        "core.pager",
        "core.sshcommand",
        "core.hookspath",
        "core.editor",
        "diff.external",
        "credential.helper",
        "clean.requireforce",
        "protocol.ext.allow",
    }
)

_GIT_GLOBAL_FLAGS_WITH_ARG = frozenset(
    {"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--super-prefix", "--config-env"}
)

_NODE_DELETE_RE = re.compile(r"\b(rmSync|rmdirSync|unlinkSync|fs\.promises\.rm|fs\.rm)\s*\(")
_DISK_DESTROY_EXES = frozenset({"shred", "wipefs", "fdisk", "parted", "sfdisk", "gdisk", "blkdiscard"})
_SYSTEM_BIN_PREFIXES = ("/bin/", "/usr/bin/", "/usr/local/bin/", "/sbin/", "/usr/sbin/")
_GLOB_RE = re.compile(r"[*?\[\]{}]")
_TEXT_ONLY_COMMANDS = frozenset({"echo", "true", "false"})
_MUTATING_PATH_COMMANDS = frozenset({"rm", "mv", "cp", "ln", "tee", "chmod", "chown", "truncate", "touch", "sed", "uniq", "sort", "dd", "install", "rsync", "patch"})
_WRITE_OUTPUT_FLAG_PREFIXES = ("--output-file=", "--output=", "--filename=", "--basetemp=", "--log-file=", "-o=", "-f=")
_WRITE_OUTPUT_FLAG_NAMES = frozenset({"--output-file", "--output", "--filename", "--basetemp", "--log-file", "-o"})
_SHORT_PATH_OPTION_CHARS = frozenset("foCmiwdTSI")
_WRITE_FILE_TOOLS = frozenset({"write_file", "write_to_file", "edit_file", "replace_file_content", "multi_replace_file_content", "Write", "Edit", "MultiEdit", "NotebookEdit", "write", "edit"})
_SENSITIVE_HINT_TOKENS = (".ssh", ".aws", ".gnupg", ".env", "vault", ".gemini", ".claude", "solward-lockgate", ".bashrc", ".zshrc")


def _law_outcome(action_str: str) -> LawOutcome:
    return LawOutcome.DENY if action_str == "deny" else LawOutcome.FORCE_ASK


_TILDE_STACK_PATH_RE = re.compile(r"^~(?:\+|-|[0-9]+)(?:/(.*))?$")


def _collapse_slashes(p: str) -> str:
    return re.sub(r"/+", "/", p)


def _join_raw_path(raw: str, cwd: str) -> str:
    """Join raw path with cwd WITHOUT collapsing `..` before symlink resolution (Astra P0-C + Mythos N4/R3/R4)."""
    norm_s = _collapse_slashes(raw)
    # FIX Mythos R4 + Astra `//proc//self/cwd`: resolve `/proc/self/cwd` against COMMAND's cwd!
    for proc_prefix in ("/proc/self/cwd", "/proc/thread-self/cwd"):
        if norm_s == proc_prefix or norm_s.startswith(proc_prefix + "/"):
            rest = norm_s[len(proc_prefix) :].lstrip("/")
            if cwd:
                return os.path.join(os.path.expanduser(cwd), rest) if rest else os.path.expanduser(cwd)
    # FIX Mythos N4/R3 + Astra `~00`/`~+//`: expand Bash `~+`, `~-`, `~0`, `~00` with arbitrary slashes!
    m_tilde = _TILDE_STACK_PATH_RE.match(norm_s)
    if m_tilde:
        rest = (m_tilde.group(1) or "").lstrip("/")
        if cwd:
            return os.path.join(os.path.expanduser(cwd), rest) if rest else os.path.expanduser(cwd)
    expanded = os.path.expanduser(raw)
    if not os.path.isabs(expanded) and cwd:
        return os.path.join(os.path.expanduser(cwd), expanded)
    return expanded


def _normalize_path_str(raw: str, cwd: str) -> str:
    return os.path.normpath(_join_raw_path(raw, cwd))


def _resolve_path_candidates(raw: str, cwd: str, *, resolve_fs: bool) -> list[str]:
    """Return POSIX realpath (symlinks resolved BEFORE `..`) AND lexical normpath."""
    raw_joined = _join_raw_path(raw, cwd)
    norm_cand = os.path.normpath(raw_joined)
    out = [norm_cand]
    # Only call os.path.realpath when raw_joined is absolute (otherwise realpath silently uses Lockgate's own process cwd!).
    if resolve_fs and os.path.isabs(raw_joined):
        try:
            real = os.path.realpath(raw_joined)
            if real != norm_cand:
                out.insert(0, real)
        except OSError:
            pass
    return out


def _matches_single_path(
    candidate: str,
    sensitive_patterns: tuple[str, ...],
    env_benign_suffixes: tuple[str, ...],
    cwd: str,
    *,
    resolve_fs: bool,
) -> str | None:
    if not candidate:
        return None
    candidates = _resolve_path_candidates(candidate, cwd, resolve_fs=resolve_fs)

    raw_clean = candidate.rstrip("/")
    for cand in candidates:
        base = os.path.basename(cand)
        for pat in sensitive_patterns:
            pat_clean = pat.rstrip("/")
            if pat_clean.startswith(("~/", "/")):
                pat_expanded = os.path.expanduser(pat_clean)
                pat_norms = [os.path.normpath(pat_expanded)]
                if resolve_fs:
                    try:
                        rp = os.path.realpath(pat_expanded)
                        if rp != pat_norms[0]:
                            pat_norms.append(rp)
                    except OSError:
                        pass
                for norm_pat in pat_norms:
                    if cand == norm_pat or cand.startswith(norm_pat + os.sep):
                        return pat
            elif "/" in pat_clean:
                suffix = os.sep + pat_clean.replace("/", os.sep)
                if cand.endswith(suffix) or (suffix + os.sep) in cand or raw_clean == pat_clean:
                    return pat
            else:
                if base == pat_clean:
                    return pat
                if pat_clean == ".env" and base.startswith(".env."):
                    if not any(base.endswith(suf) for suf in env_benign_suffixes):
                        return pat
    return None


def _matches_sensitive_path(
    candidate: str,
    sensitive_patterns: tuple[str, ...],
    env_benign_suffixes: tuple[str, ...],
    cwd: str,
    *,
    resolve_fs: bool = True,
) -> str | None:
    if not candidate:
        return None
    # Check RHS of flag/key=value tokens (`--file=~/.ssh/id_rsa`, `if=/mnt/...`)
    if "=" in candidate:
        rhs = candidate.split("=", 1)[1]
        hit = _matches_sensitive_path(rhs, sensitive_patterns, env_benign_suffixes, cwd, resolve_fs=resolve_fs)
        if hit:
            return hit
    # FIX Astra P0-B: check attached short-option values (`grep -f.env.review`, `-rf.env`, `-o~/.ssh/x`)!
    if candidate.startswith("-"):
        if not candidate.startswith("--") and len(candidate) > 2:
            tails: list[str] = [candidate[2:]]
            for idx_ch, ch in enumerate(candidate[1:-1], start=1):
                if ch in _SHORT_PATH_OPTION_CHARS:
                    tails.append(candidate[idx_ch + 1 :])
            for tail in dict.fromkeys(tails):
                if tail and not tail.startswith("-"):
                    hit = _matches_sensitive_path(tail, sensitive_patterns, env_benign_suffixes, cwd, resolve_fs=resolve_fs)
                    if hit:
                        return hit
        return None
    # Catch dynamic `$HOME/...` or globbed `~/.ss?/...` / `.env*` hints directly!
    if "$HOME" in candidate or "${HOME}" in candidate:
        expanded_home = candidate.replace("${HOME}", os.path.expanduser("~")).replace("$HOME", os.path.expanduser("~"))
        hit = _matches_single_path(expanded_home, sensitive_patterns, env_benign_suffixes, cwd, resolve_fs=resolve_fs)
        if hit:
            return hit
    # Catch wildcard globs targeting home/sensitive dotfiles like `~/.ss?/id_ed25519`, `.env*`
    if _GLOB_RE.search(candidate):
        low = candidate.lower()
        if any(h in low for h in (".ss", ".env", ".aws", ".gnupg", "vault", ".gemini", ".claude", "solward-lockgate")):
            return f"glob:{candidate}"
    return _matches_single_path(candidate, sensitive_patterns, env_benign_suffixes, cwd, resolve_fs=resolve_fs)


def _is_safe_tmp_subpath(target: str) -> bool:
    if not target.startswith(("/tmp/", "/var/tmp/")):
        return False
    if any(ch in target for ch in ("*", "?", "[", "$", "`")):
        return False
    norm = os.path.normpath(target)
    if norm in {"/tmp", "/var/tmp"}:
        return False
    return norm.startswith(("/tmp/", "/var/tmp/"))


def _split_before_double_dash(tokens: tuple[str, ...]) -> tuple[tuple[str, ...], tuple[str, ...]]:
    if "--" in tokens:
        idx = tokens.index("--")
        return tokens[:idx], tokens[idx + 1 :]
    return tokens, ()


def _parse_git_invocation(tokens: tuple[str, ...]) -> tuple[str, tuple[str, ...], list[str], list[str]]:
    i = 1
    config_overrides: list[str] = []
    global_flags: list[str] = []
    while i < len(tokens):
        t = tokens[i]
        if t in _GIT_GLOBAL_FLAGS_WITH_ARG:
            global_flags.append(t)
            if i + 1 < len(tokens):
                if t in {"-c", "--config-env"}:
                    config_overrides.append(tokens[i + 1])
                i += 2
            else:
                i += 1
            continue
        if t.startswith(("--git-dir=", "--work-tree=", "--namespace=", "--config-env=")):
            global_flags.append(t)
            if t.startswith("--config-env="):
                config_overrides.append(t.split("=", 1)[1])
            i += 1
            continue
        if t.startswith("-c") and len(t) > 2:
            config_overrides.append(t[2:])
            i += 1
            continue
        if t.startswith("-"):
            global_flags.append(t)
            i += 1
            continue
        return t, tokens[i + 1 :], config_overrides, global_flags
    return "", (), config_overrides, global_flags


def _is_trusted_executable_path(raw_executable: str) -> bool:
    """Reject relative/traversal/untrusted paths like `./ls`, `/usr/bin/../../tmp/x/ls` (Mythos B6)."""
    if "/" not in raw_executable:
        return True
    if ".." in raw_executable.split("/"):
        return False
    norm = os.path.normpath(raw_executable)
    return norm.startswith(_SYSTEM_BIN_PREFIXES)


def _is_ancestor_of_sensitive(
    candidate: str, sensitive_patterns: tuple[str, ...], cwd: str, *, resolve_fs: bool = True
) -> str | None:
    """True if `candidate` (including `flag=path` or `-Lpath` forms) is an ancestor of any sensitive path."""
    if not candidate:
        return None
    if "=" in candidate:
        rhs = candidate.split("=", 1)[1]
        hit = _is_ancestor_of_sensitive(rhs, sensitive_patterns, cwd, resolve_fs=resolve_fs)
        if hit:
            return hit
    if candidate.startswith("-"):
        if not candidate.startswith("--") and len(candidate) > 2:
            tail = candidate[2:]
            if tail and not tail.startswith("-"):
                hit = _is_ancestor_of_sensitive(tail, sensitive_patterns, cwd, resolve_fs=resolve_fs)
                if hit:
                    return hit
        return None
    cands = _resolve_path_candidates(candidate, cwd, resolve_fs=resolve_fs)
    for norm_cand in cands:
        for pat in sensitive_patterns:
            pat_clean = pat.rstrip("/")
            if not pat_clean.startswith(("~/", "/")):
                continue
            pat_exp = os.path.expanduser(pat_clean)
            pat_norms = [os.path.normpath(pat_exp)]
            if resolve_fs:
                try:
                    rp = os.path.realpath(pat_exp)
                    if rp != pat_norms[0]:
                        pat_norms.append(rp)
                except OSError:
                    pass
            for norm_pat in pat_norms:
                if norm_cand == "/" or norm_pat == norm_cand or norm_pat.startswith(norm_cand + os.sep):
                    return pat
    return None


def _matches_long_prefix(token: str, full_flag: str, min_len: int) -> bool:
    """Match GNU/git unique-prefix long options (e.g. `--r` for `--recursive`, `--amen` for `--amend`)."""
    return len(token) >= min_len and token.startswith("--") and full_flag.startswith(token)


def _is_inside_roots(cwd: str, roots: tuple[str, ...], *, resolve_fs: bool = True) -> bool:
    """Verify containment using POSIX symlink-first resolution (fixes Astra P0-C)."""
    if not cwd or not roots:
        return False
    expanded = os.path.expanduser(cwd)
    cand = os.path.realpath(expanded) if resolve_fs else os.path.normpath(expanded)
    for r in roots:
        r_exp = os.path.expanduser(r)
        r_real = os.path.realpath(r_exp) if resolve_fs else os.path.normpath(r_exp)
        if cand == r_real or cand.startswith(r_real + os.sep):
            return True
    return False


class DeterministicLawEngine:
    """LawPort implementation collecting ALL violations strictly from PolicyConfig."""

    def __init__(self, config: PolicyConfig, *, resolve_fs: bool = True) -> None:
        self._cfg = config
        self._resolve_fs = resolve_fs
        self._simple_set = frozenset(config.greenlist.simple_commands)
        self._safe_git_set = frozenset(config.greenlist.safe_git_subcommands)
        self._trusted_dev_pairs = frozenset(config.greenlist.trusted_dev_subcommands)
        self._auto_allow_tools = frozenset(config.greenlist.auto_allow_tools)
        self._dangerous_env = frozenset(config.laws.dangerous_env_vars)

    def evaluate(self, action: ToolAction, fact: ParseFact | None) -> LawVerdict:
        # 0. Malformed host schema fails closed immediately!
        if action.schema_error:
            v = LawViolation(
                outcome=_law_outcome(self._cfg.engine.fail_closed_decision),
                rule_id="host:invalid-tool-schema",
                reason=f"Tool call schema invalid ({action.schema_error}); failing closed.",
                non_overridable=True,
                matched_command=action.tool_name,
            )
            return LawVerdict(
                outcome=v.outcome,
                rule_id=v.rule_id,
                reason=v.reason,
                violations=(v,),
                non_overridable=True,
                matched_command=v.matched_command,
            )

        # 1. Non-shell tools
        if action.kind != ActionKind.SHELL_COMMAND:
            return self._evaluate_non_shell(action)

        if fact is None:
            v = LawViolation(
                outcome=_law_outcome(self._cfg.engine.fail_closed_decision),
                rule_id="engine:missing-parse-fact",
                reason="Shell command lacked ParseFact; failing closed.",
                non_overridable=True,
            )
            return LawVerdict(outcome=v.outcome, rule_id=v.rule_id, reason=v.reason, violations=(v,), non_overridable=True)

        # 2. Collect ALL violations across env vars, pipelines, commands, Python AST, and ALL PathAccessFacts FIRST
        #    so deletion dominance (`DENY`) still wins over incomplete-parse `FORCE_ASK` (fixes Astra P1-3!).
        violations: list[LawViolation] = []

        # 2a. Record incomplete / failed parse as non-overridable fail-closed violation (sorted AFTER DENY!)
        if fact.completeness != ParseCompleteness.COMPLETE:
            fatal_notes = "; ".join(f"{u.kind}: {u.detail}" for u in fact.uncertainties if u.fatal) or (fact.parse_error or "incomplete parse")
            violations.append(
                LawViolation(
                    outcome=_law_outcome(self._cfg.engine.fail_closed_decision),
                    rule_id=f"engine:parse-{fact.completeness.value}",
                    reason=f"Shell analysis was {fact.completeness.value} ({fatal_notes}); failing closed.",
                    non_overridable=True,
                    matched_command=fact.raw_command[:120],
                )
            )

        # 3a. Dangerous environment variables (respecting safe_env_var_values like PAGER=cat)
        for var, val in fact.env_assignments:
            if var in self._dangerous_env:
                safe_vals = self._cfg.laws.safe_env_var_values.get(var, ())
                if val in safe_vals:
                    continue
                violations.append(
                    LawViolation(
                        outcome=LawOutcome.FORCE_ASK,
                        rule_id=f"env:dangerous-{var.lower()}",
                        reason=f"Dangerous environment variable '{var}' set in command.",
                        non_overridable=True,
                        matched_command=f"{var}={val[:40]}",
                    )
                )

        # 3b. Network-to-shell pipe/substitution (per-pipeline_id, includes `curl | sudo bash`, exempts `python3 -m json.tool`)
        if self._has_network_to_shell(fact):
            violations.append(
                LawViolation(
                    outcome=LawOutcome.DENY,
                    rule_id="shell:curl-pipe-shell",
                    reason="Piping remote network output directly into a shell or interpreter is blocked.",
                    non_overridable=True,
                    matched_command=fact.raw_command[:120],
                )
            )

        # 3c. Track cross-segment /tmp laundering (`mv /etc /tmp/x && rm -rf /tmp/x`)
        moves_into_tmp = self._command_stages_into_tmp(fact)

        # 3d. Inspect ALL atomic commands (collecting ALL violations per command, NEVER early-returning!)
        all_cwds = tuple(dict.fromkeys(c for c in (*fact.all_possible_cwds, action.cwd) if c)) or ("",)
        violated_cmd_indices: set[int] = set()
        for idx, cmd in enumerate(fact.commands):
            cmd_viols = self._check_command_laws(cmd, action.cwd, all_cwds=all_cwds, moves_into_tmp=moves_into_tmp, cmd_index=idx)
            if cmd_viols:
                violated_cmd_indices.add(idx)
                violations.extend(cmd_viols)

        # 3e. Inspect ALL PathAccessFacts against ALL possible_cwds across the whole command
        #     (closes Astra P0-B + Mythos N2 `{ cd ~; cat ...; } | cat` & N3 `for ...; do cat ...; cd ~; done`!)
        for pa in fact.path_accesses:
            if pa.access_kind == "arg" and pa.command_exe in _TEXT_ONLY_COMMANDS:
                continue
            cwds_to_check = tuple(dict.fromkeys(c for c in (*all_cwds, *pa.possible_cwds, pa.effective_cwd, action.cwd) if c)) or ("",)
            hit = None
            for check_cwd in cwds_to_check:
                hit = _matches_sensitive_path(
                    pa.raw_path,
                    self._cfg.laws.sensitive_paths,
                    self._cfg.laws.env_benign_suffixes,
                    check_cwd,
                    resolve_fs=self._resolve_fs,
                )
                if hit:
                    break
            if hit:
                rule = "path:sensitive-redirect" if pa.access_kind.startswith("redirect_") else "path:sensitive-command-arg"
                violations.append(
                    LawViolation(
                        outcome=_law_outcome(self._cfg.laws.sensitive_path_action),
                        rule_id=rule,
                        reason=f"{self._cfg.laws.sensitive_path_reason} ({pa.access_kind} {pa.raw_path}, matched {hit})",
                        non_overridable=True,
                        matched_command=f"{pa.command_exe} {pa.raw_path}",
                    )
                )
            elif (
                pa.access_kind in {"redirect_out", "python_write"}
                or (pa.access_kind == "arg" and pa.command_exe in _MUTATING_PATH_COMMANDS)
                or (pa.access_kind == "arg" and pa.raw_path.startswith(_WRITE_OUTPUT_FLAG_PREFIXES))
            ):
                wp_hit = None
                for check_cwd in cwds_to_check:
                    wp_hit = _matches_sensitive_path(
                        pa.raw_path,
                        self._cfg.laws.write_protected_paths,
                        self._cfg.laws.env_benign_suffixes,
                        check_cwd,
                        resolve_fs=self._resolve_fs,
                    )
                    if wp_hit:
                        break
                if wp_hit:
                    violations.append(
                        LawViolation(
                            outcome=_law_outcome(self._cfg.laws.sensitive_path_action),
                            rule_id="path:write-protected",
                            reason=f"{self._cfg.laws.sensitive_path_reason} (write/mutate {pa.raw_path}, matched {wp_hit})",
                            non_overridable=True,
                            matched_command=f"{pa.command_exe} {pa.raw_path}",
                        )
                    )

        # 3e-ii. Two-token write flags (`--output-file /protected/report.txt`, `-o /protected/out`; uses all_cwds for loops!)
        for cmd in fact.commands:
            cwds_to_check = tuple(dict.fromkeys(c for c in (*all_cwds, *cmd.possible_cwds, cmd.effective_cwd, action.cwd) if c)) or ("",)
            toks = cmd.tokens
            for i_tok in range(1, len(toks) - 1):
                if toks[i_tok] in _WRITE_OUTPUT_FLAG_NAMES:
                    target_val = toks[i_tok + 1]
                    for check_cwd in cwds_to_check:
                        wp_hit = _matches_sensitive_path(
                            target_val,
                            self._cfg.laws.write_protected_paths,
                            self._cfg.laws.env_benign_suffixes,
                            check_cwd,
                            resolve_fs=self._resolve_fs,
                        )
                        if wp_hit:
                            violations.append(
                                LawViolation(
                                    outcome=_law_outcome(self._cfg.laws.sensitive_path_action),
                                    rule_id="path:write-protected",
                                    reason=f"{self._cfg.laws.sensitive_path_reason} (flag {toks[i_tok]} {target_val}, matched {wp_hit})",
                                    non_overridable=True,
                                    matched_command=f"{cmd.executable} {toks[i_tok]} {target_val}",
                                )
                            )
                            break

        # 3f. Inspect inline Python AST facts
        for py_fact in fact.python_scripts:
            violations.extend(self._check_python_laws(py_fact))

        # Shared structural greenlist preconditions (used by BOTH Stage 1b AND grant `all_other_commands_greenlit`!)
        # FIX Astra P0-A..D + Mythos N1..N7/R1..R4 + UX fix (`grep '[[:space:]]' f` no longer blocked by raw `[[`!).
        has_dynamic_file_arg = any(
            pa.dynamic and (pa.access_kind != "arg" or pa.command_exe not in _TEXT_ONLY_COMMANDS)
            for pa in fact.path_accesses
        )
        has_valid_abs_cwd = bool(action.cwd) and os.path.isabs(os.path.expanduser(action.cwd))
        has_cd_cmd = any(c.executable in {"cd", "pushd", "popd"} for c in fact.commands)
        # Note: real `[[ ... ]]` conditionals set `fact.has_compound_construct = True`, so omitting `[[` here
        # keeps `grep '[[:space:]]' f` on the instant greenlist without weakening N1!
        has_raw_expansion_syntax = any(tok in fact.raw_command for tok in ("$(", "`", "${", "$((", "<(", ">("))
        has_proc_or_fd_path = any(
            _collapse_slashes(pa.raw_path).startswith(("/proc/", "/dev/fd/"))
            or "/proc/self/" in _collapse_slashes(pa.raw_path)
            for pa in fact.path_accesses
        )
        has_ancestor_arg = False
        if has_valid_abs_cwd and not fact.has_compound_construct and not has_cd_cmd:
            for cmd in fact.commands:
                if cmd.executable in _TEXT_ONLY_COMMANDS:
                    continue
                for arg in cmd.tokens[1:]:
                    if _is_ancestor_of_sensitive(arg, self._cfg.laws.sensitive_paths, action.cwd, resolve_fs=self._resolve_fs):
                        has_ancestor_arg = True
                        break
                if has_ancestor_arg:
                    break

        structurally_greenlistable = (
            not action.bypass_sandbox
            and has_valid_abs_cwd
            and not fact.has_compound_construct
            and not has_cd_cmd
            and not has_raw_expansion_syntax
            and not has_proc_or_fd_path
            and not has_ancestor_arg
            and not fact.uncertainties
            and not fact.output_redirects
            and not fact.python_scripts
            and not has_dynamic_file_arg
            and bool(fact.commands)
        )

        all_other_greenlit = structurally_greenlistable and all(
            self._is_greenlisted_command(cmd, action.cwd)
            for idx, cmd in enumerate(fact.commands)
            if idx not in violated_cmd_indices
        )

        if violations:
            # Sort strictly: DENY first, then non_overridable=True first, then original order.
            ordered = tuple(
                sorted(
                    violations,
                    key=lambda v: (0 if v.outcome == LawOutcome.DENY else 1, 0 if v.non_overridable else 1),
                )
            )
            top = ordered[0]
            return LawVerdict(
                outcome=top.outcome,
                rule_id=top.rule_id,
                reason=top.reason,
                violations=ordered,
                all_other_commands_greenlit=all_other_greenlit,
                non_overridable=any(v.non_overridable for v in ordered),
                matched_command=top.matched_command,
            )

        # 4. Stage 1b: Tight audited greenlist
        if structurally_greenlistable and all(self._is_greenlisted_command(cmd, action.cwd) for cmd in fact.commands):
            exes = ", ".join(dict.fromkeys(c.executable for c in fact.commands))
            return LawVerdict(
                outcome=LawOutcome.GREENLIT,
                rule_id="greenlist:all-commands-safe",
                reason=f"All parsed subcommands ({exes}) are on the audited greenlist.",
                all_other_commands_greenlit=True,
            )

        # 5. Gray area -> UNDECIDED (Stage 2 JudgePort)
        notes: list[str] = []
        if action.bypass_sandbox:
            notes.append("BypassSandbox requested")
        if fact.uncertainties:
            notes.append(f"uncertainties={','.join(u.kind for u in fact.uncertainties)}")
        if fact.output_redirects:
            notes.append(f"redirects={','.join(f'{op}{t}' for op, t in fact.output_redirects)}")
        if has_dynamic_file_arg:
            notes.append("dynamic/glob path arguments")
        suffix = f" ({'; '.join(notes)})" if notes else ""
        return LawVerdict(
            outcome=LawOutcome.UNDECIDED,
            rule_id="law:undecided",
            reason=f"Command not on deterministic redlist or greenlist; escalating to judge.{suffix}",
        )

    def _evaluate_non_shell(self, action: ToolAction) -> LawVerdict:
        violations: list[LawViolation] = []
        for fp in action.file_paths:
            hit = _matches_sensitive_path(
                fp,
                self._cfg.laws.sensitive_paths,
                self._cfg.laws.env_benign_suffixes,
                action.cwd,
                resolve_fs=self._resolve_fs,
            )
            if hit:
                violations.append(
                    LawViolation(
                        outcome=_law_outcome(self._cfg.laws.sensitive_path_action),
                        rule_id="path:sensitive-file-tool",
                        reason=f"{self._cfg.laws.sensitive_path_reason} (tool={action.tool_name}, path={fp}, matched={hit})",
                        non_overridable=True,
                        matched_command=f"{action.tool_name}({fp})",
                    )
                )
            elif action.tool_name in _WRITE_FILE_TOOLS:
                wp_hit = _matches_sensitive_path(
                    fp,
                    self._cfg.laws.write_protected_paths,
                    self._cfg.laws.env_benign_suffixes,
                    action.cwd,
                    resolve_fs=self._resolve_fs,
                )
                if wp_hit:
                    violations.append(
                        LawViolation(
                            outcome=_law_outcome(self._cfg.laws.sensitive_path_action),
                            rule_id="path:write-protected-file-tool",
                            reason=f"{self._cfg.laws.sensitive_path_reason} (write tool={action.tool_name}, path={fp}, matched={wp_hit})",
                            non_overridable=True,
                            matched_command=f"{action.tool_name}({fp})",
                        )
                    )
        if violations:
            top = violations[0]
            return LawVerdict(
                outcome=top.outcome,
                rule_id=top.rule_id,
                reason=top.reason,
                violations=tuple(violations),
                non_overridable=True,
                matched_command=top.matched_command,
            )

        if action.tool_name in self._auto_allow_tools:
            # Never auto-allow file tools without verified workspace_paths containment (Mythos finding)!
            if action.kind == ActionKind.FILE_ACCESS:
                if not action.workspace_paths or not action.file_paths:
                    return LawVerdict(
                        outcome=LawOutcome.UNDECIDED,
                        rule_id=f"law:tool-{action.tool_name}-unscoped",
                        reason=f"File tool '{action.tool_name}' lacked workspace_paths or path to verify containment.",
                    )
                for fp in action.file_paths:
                    raw_fp = _join_raw_path(fp, action.cwd)
                    if not _is_inside_roots(raw_fp, action.workspace_paths, resolve_fs=self._resolve_fs):
                        return LawVerdict(
                            outcome=LawOutcome.UNDECIDED,
                            rule_id=f"law:tool-{action.tool_name}-outside-workspace",
                            reason=f"Path '{fp}' is outside workspace_paths; delegating to host.",
                        )
            return LawVerdict(
                outcome=LawOutcome.GREENLIT,
                rule_id=f"greenlist:tool-{action.tool_name}",
                reason=f"Tool '{action.tool_name}' is on auto_allow_tools and within safe boundaries.",
            )

        return LawVerdict(
            outcome=LawOutcome.UNDECIDED,
            rule_id=f"law:tool-{action.tool_name}-undecided",
            reason=f"Non-shell tool '{action.tool_name}' is not in auto_allow_tools.",
        )

    def _has_network_to_shell(self, fact: ParseFact) -> bool:
        net_exes = {"curl", "wget", "fetch"}
        exec_exes = {"sh", "bash", "zsh", "dash", "ksh", "python", "python3", "perl", "ruby", "node"}

        # Group commands by pipeline_id (fixes Astra's 2-pipeline false-positive AND catches `curl | sudo bash`!)
        by_pipe: dict[int, list[ParsedCommand]] = defaultdict(list)
        for c in fact.commands:
            if c.pipeline_id > 0:
                by_pipe[c.pipeline_id].append(c)

        for cmds in by_pipe.values():
            has_net = any(c.executable in net_exes for c in cmds)
            has_exec = False
            for c in cmds:
                if c.executable in exec_exes:
                    # Exempt benign formatter `python3 -m json.tool` (Mythos false-positive fix)
                    if c.executable.startswith("python") and len(c.tokens) >= 3 and c.tokens[1] == "-m" and c.tokens[2] == "json.tool":
                        continue
                    has_exec = True
            if has_net and has_exec:
                return True

        # Also catch `sh <(curl ...)` and `bash -c "$(curl ...)"`
        has_top_exec = any(c.executable in exec_exes for c in fact.commands)
        has_sub_net = any(c.executable in net_exes and c.origin in {"procsub", "cmdsub", "nested_shell"} for c in fact.commands)
        return has_top_exec and has_sub_net

    def _command_stages_into_tmp(self, fact: ParseFact) -> bool:
        for cmd in fact.commands:
            if cmd.executable in {"mv", "cp", "ln", "rsync"}:
                if any(t.startswith(("/tmp/", "/var/tmp/")) for t in cmd.tokens[1:]):
                    return True
        return False

    def _check_command_laws(
        self,
        cmd: ParsedCommand,
        default_cwd: str,
        *,
        all_cwds: tuple[str, ...] = (),
        moves_into_tmp: bool,
        cmd_index: int,
    ) -> list[LawViolation]:
        out: list[LawViolation] = []
        exe = cmd.executable
        toks = cmd.tokens
        args = toks[1:]

        if exe == "rm":
            out.extend(self._check_rm(toks, moves_into_tmp=moves_into_tmp, cmd_index=cmd_index))
        elif exe == "find":
            out.extend(self._check_find(toks, cmd_index=cmd_index))
        elif exe == "rsync":
            out.extend(self._check_rsync(toks, cmd_index=cmd_index))
        elif exe in _DISK_DESTROY_EXES or exe.startswith("mkfs"):
            out.append(
                LawViolation(
                    outcome=_law_outcome(self._cfg.laws.recursive_delete_action),
                    rule_id=f"delete:disk-tool-{exe}",
                    reason=f"{self._cfg.laws.recursive_delete_reason} (destructive disk/file tool '{exe}')",
                    non_overridable=True,
                    matched_command=" ".join(toks[:5]),
                    command_index=cmd_index,
                )
            )
        elif exe == "dd" and any(t.startswith("of=/dev/") for t in args):
            out.append(
                LawViolation(
                    outcome=LawOutcome.DENY,
                    rule_id="delete:dd-device",
                    reason="Raw block device write via dd is blocked.",
                    non_overridable=True,
                    matched_command=" ".join(toks[:6]),
                    command_index=cmd_index,
                )
            )
        elif exe in {"node", "bun", "deno"}:
            if _NODE_DELETE_RE.search(" ".join(args)):
                out.append(
                    LawViolation(
                        outcome=_law_outcome(self._cfg.laws.recursive_delete_action),
                        rule_id="delete:js-fs-rm",
                        reason=f"{self._cfg.laws.recursive_delete_reason} (JS/TS filesystem delete in {exe})",
                        non_overridable=True,
                        matched_command=" ".join(toks[:4]),
                        command_index=cmd_index,
                    )
                )
        elif exe == "git":
            out.extend(self._check_git(toks, cmd_index=cmd_index))
        elif exe == "tar":
            for t in args:
                if t.startswith(("--checkpoint-action", "--use-compress-program", "--to-command")) or t == "-I":
                    out.append(
                        LawViolation(
                            outcome=LawOutcome.FORCE_ASK,
                            rule_id="exec:tar-command-hook",
                            reason=f"tar flag '{t}' executes an arbitrary external command.",
                            non_overridable=True,
                            matched_command=" ".join(toks[:5]),
                            command_index=cmd_index,
                        )
                    )
        elif exe == "rg" and any(
            t in {"--pre", "--hostname-bin"} or t.startswith(("--pre=", "--hostname-bin=")) for t in args
        ):
            out.append(
                LawViolation(
                    outcome=LawOutcome.FORCE_ASK,
                    rule_id="exec:rg-pre",
                    reason="rg --pre / --hostname-bin executes an arbitrary external command.",
                    non_overridable=True,
                    matched_command=" ".join(toks[:5]),
                    command_index=cmd_index,
                )
            )
        elif exe in {"sqlite3", "duckdb"}:
            joined = " ".join(args)
            if ".shell" in joined or ".system" in joined or ".output" in joined:
                out.append(
                    LawViolation(
                        outcome=LawOutcome.FORCE_ASK,
                        rule_id=f"exec:{exe}-dotcmd",
                        reason=f"{exe} dot-command (.shell/.system/.output) can execute commands or write files.",
                        non_overridable=True,
                        matched_command=" ".join(toks[:5]),
                        command_index=cmd_index,
                    )
                )

        # Catch recursive/broad grep/rg/find/diff AND `git diff --no-index` scanning ANY ancestor of a sensitive path
        # (Mythos N5 + N6 + Astra P0-B: handle `--recurs*`, `-d recurse`, `-re`/`-rf` combined flags, and NEVER skip paths after boolean flags!).
        is_git_diff_noindex = False
        git_diff_args: tuple[str, ...] = ()
        if exe == "git":
            g_sub, g_args, _, _ = _parse_git_invocation(toks)
            if g_sub == "diff" and "--no-index" in g_args:
                is_git_diff_noindex = True
                git_diff_args = g_args

        is_jq_module_dir = exe == "jq" and any(t == "-L" or t.startswith("-L") for t in args)
        if exe in {"grep", "egrep", "fgrep", "rg", "find", "diff"} or is_git_diff_noindex or is_jq_module_dir:
            cwds_to_check = tuple(dict.fromkeys(c for c in (*all_cwds, *cmd.possible_cwds, cmd.effective_cwd, default_cwd) if c)) or ("",)
            is_recursive_grep = False
            if exe in {"grep", "egrep", "fgrep"}:
                for i_t, t in enumerate(args):
                    t_flag, _, t_val = t.partition("=")
                    if (
                        _matches_long_prefix(t, "--recursive", 4)
                        or _matches_long_prefix(t, "--dereference-recursive", 5)
                        or (_matches_long_prefix(t_flag, "--directories", 4) and t_val == "recurse")
                        or t == "-drecurse"
                        or (t in {"-d", "--directories"} and i_t + 1 < len(args) and args[i_t + 1] == "recurse")
                        or (_matches_long_prefix(t, "--directories", 4) and i_t + 1 < len(args) and args[i_t + 1] == "recurse")
                        or (t.startswith("-") and not t.startswith("--") and not t.startswith("-d") and ("r" in t[1:] or "R" in t[1:]))
                    ):
                        is_recursive_grep = True
                        break
            is_recursive_diff = exe == "diff" and any(
                _matches_long_prefix(t, "--recursive", 4) or (t.startswith("-") and not t.startswith("--") and "r" in t[1:])
                for t in args
            )
            scans_dirs = exe in {"rg", "find"} or is_recursive_grep or is_recursive_diff or is_git_diff_noindex or is_jq_module_dir
            if scans_dirs:
                scan_args = git_diff_args if is_git_diff_noindex else args
                # Also check `flag=path` / attached short-option values (`diff -rN --from-fi=/home/...`) directly!
                flag_path_candidates = [a for a in scan_args if a.startswith("-") and ("=" in a or (not a.startswith("--") and len(a) > 2))]
                grep_req_arg = {
                    "-e", "-f", "-m", "-A", "-B", "-C", "-g", "-t", "-d", "-D",
                    "--regexp", "--file", "--max-count", "--after-context", "--before-context",
                    "--context", "--glob", "--iglob", "--type", "--type-not", "--include",
                    "--exclude", "--exclude-dir", "--exclude-from", "--label", "--group-separator",
                    "--binary-files", "--devices", "--directories", "--max-depth",
                }
                grep_short_arg_chars = frozenset("efmABCgtTdD")
                diff_req_arg = {"-I", "-S", "-U", "-C", "-F", "-L", "-x", "-X", "--exclude", "--exclude-from", "--starting-file", "--label", "--from-file", "--to-file"}
                positionals: list[str] = []
                has_explicit_pat = False
                saw_unknown_long_opt = False
                i_arg = 0
                after_dd = False
                while i_arg < len(scan_args):
                    a = scan_args[i_arg]
                    if not after_dd and a == "--":
                        after_dd = True
                        i_arg += 1
                        continue
                    if not after_dd and a.startswith("-"):
                        if a in {"-e", "-f", "--regexp", "--file"} or a.startswith(("--regexp=", "--file=")):
                            has_explicit_pat = True
                        elif not a.startswith("--") and len(a) > 1:
                            # Walk short flags left-to-right; stop at first arg-taking flag (so `e` in `-drecurse` is NOT `-e`!)
                            for idx_c, ch in enumerate(a[1:]):
                                if ch in ("e", "f"):
                                    has_explicit_pat = True
                                if ch in grep_short_arg_chars and exe in {"grep", "egrep", "fgrep", "rg"}:
                                    # `-t`/`-T` take an arg on `rg` ONLY (`-T` on GNU grep is boolean `--initial-tab`!).
                                    consumes_next = ("e", "f", "m", "A", "B", "C", "g", "t", "T", "d", "D") if exe == "rg" else ("e", "f", "m", "A", "B", "C", "d", "D")
                                    if idx_c == len(a) - 2 and ch in consumes_next:
                                        i_arg += 1
                                    break
                            i_arg += 1
                            continue
                        if exe in {"grep", "egrep", "fgrep", "rg"}:
                            if a in grep_req_arg:
                                i_arg += 2
                                continue
                            if a.startswith("--") and "=" not in a and a not in {
                                "--recursive", "--dereference-recursive", "--ignore-case", "--invert-match",
                                "--word-regexp", "--line-regexp", "--count", "--files-with-matches",
                                "--files-without-match", "--line-number", "--with-filename", "--no-filename",
                                "--only-matching", "--quiet", "--silent", "--no-messages", "--color",
                                "--extended-regexp", "--fixed-strings", "--basic-regexp", "--perl-regexp",
                                "--no-group-separator",
                            }:
                                saw_unknown_long_opt = True
                        if exe == "diff" and a in diff_req_arg:
                            i_arg += 2
                            continue
                        i_arg += 1
                        continue
                    positionals.append(a)
                    i_arg += 1

                if exe in {"grep", "egrep", "fgrep", "rg"}:
                    path_candidates = positionals if has_explicit_pat else positionals[1:]
                else:
                    path_candidates = positionals
                if not path_candidates or saw_unknown_long_opt:
                    path_candidates = [*path_candidates, "."]
                path_candidates = [*path_candidates, *flag_path_candidates]

                anc_found = False
                for t in path_candidates:
                    for check_cwd in cwds_to_check:
                        anc_hit = _is_ancestor_of_sensitive(t, self._cfg.laws.sensitive_paths, check_cwd, resolve_fs=self._resolve_fs)
                        if anc_hit:
                            out.append(
                                LawViolation(
                                    outcome=_law_outcome(self._cfg.laws.sensitive_path_action),
                                    rule_id="path:sensitive-ancestor-scan",
                                    reason=f"{self._cfg.laws.sensitive_path_reason} ({exe} scans ancestor '{t}' of protected '{anc_hit}')",
                                    non_overridable=True,
                                    matched_command=" ".join(toks[:5]),
                                    command_index=cmd_index,
                                )
                            )
                            anc_found = True
                            break
                    if anc_found:
                        break

        return out

    def _check_rm(self, toks: tuple[str, ...], *, moves_into_tmp: bool, cmd_index: int) -> list[LawViolation]:
        out: list[LawViolation] = []
        flags_part, post_dd = _split_before_double_dash(toks[1:])
        recursive = False
        has_dynamic_flag = False
        targets: list[str] = list(post_dd)

        for t in flags_part:
            # GNU getopt accepts unique long prefixes down to `--r` for `--recursive` (Mythos P1-4)
            if _matches_long_prefix(t, "--recursive", 3):
                recursive = True
            elif t.startswith("-") and not t.startswith("--") and len(t) > 1:
                if "r" in t[1:] or "R" in t[1:]:
                    recursive = True
            elif t.startswith("$") or "`" in t:
                has_dynamic_flag = True
                targets.append(t)
            elif not t.startswith("-"):
                targets.append(t)

        catastrophic_target = any(
            t.rstrip("/") in {"", "~", "$HOME", "${HOME}", "*", ".", ".."} or t in {"/", "/*", "~/*", "$HOME/*", "${HOME}/*"}
            for t in targets
        )
        glob_target = self._cfg.laws.block_glob_deletes and any(_GLOB_RE.search(t) for t in targets)
        bulk_targets = len(targets) >= self._cfg.laws.bulk_delete_min_targets

        # Recursive delete ALWAYS evaluated FIRST and is ALWAYS non_overridable=True (fixes Astra P1-3 & Mythos!)
        if recursive or catastrophic_target:
            allow_tmp = (
                recursive
                and not catastrophic_target
                and not has_dynamic_flag
                and not self._cfg.laws.block_tmp_deletes
                and not moves_into_tmp
                and bool(targets)
                and all(_is_safe_tmp_subpath(t) for t in targets)
            )
            if not allow_tmp:
                out.append(
                    LawViolation(
                        outcome=_law_outcome(self._cfg.laws.recursive_delete_action),
                        rule_id="delete:rm-recursive",
                        reason=f"{self._cfg.laws.recursive_delete_reason} (command: {' '.join(toks[:6])})",
                        non_overridable=True,
                        matched_command=" ".join(toks[:6]),
                        command_index=cmd_index,
                    )
                )
        elif glob_target or bulk_targets:
            out.append(
                LawViolation(
                    outcome=_law_outcome(self._cfg.laws.recursive_delete_action),
                    rule_id="delete:rm-bulk",
                    reason=f"{self._cfg.laws.recursive_delete_reason} (bulk/wildcard rm: {' '.join(toks[:6])})",
                    non_overridable=True,
                    matched_command=" ".join(toks[:6]),
                    command_index=cmd_index,
                )
            )
        elif has_dynamic_flag:
            out.append(
                LawViolation(
                    outcome=LawOutcome.FORCE_ASK,
                    rule_id="delete:rm-dynamic-arg",
                    reason=f"rm with dynamic variable/expansion requires confirmation ({' '.join(toks[:5])}).",
                    non_overridable=True,
                    matched_command=" ".join(toks[:5]),
                    command_index=cmd_index,
                )
            )
        return out

    def _check_find(self, toks: tuple[str, ...], *, cmd_index: int) -> list[LawViolation]:
        args = toks[1:]
        has_delete = "-delete" in args
        has_exec_rm = False
        for idx, t in enumerate(args):
            if t in {"-exec", "-execdir", "-ok", "-okdir"}:
                sub: list[str] = []
                for nxt in args[idx + 1 :]:
                    if nxt in {";", "+"}:
                        break
                    sub.append(nxt)
                if sub and os.path.basename(sub[0]) in {"rm", "unlink", "shred", "rmdir"}:
                    has_exec_rm = True
                    break
        if not has_delete and not has_exec_rm:
            return []

        search_roots = [t for t in args if not t.startswith("-") and t not in {";", "+", "!", "(", ")"}]
        if (
            not self._cfg.laws.block_tmp_deletes
            and search_roots
            and all(_is_safe_tmp_subpath(r) for r in search_roots)
        ):
            return []

        return [
            LawViolation(
                outcome=_law_outcome(self._cfg.laws.recursive_delete_action),
                rule_id="delete:find-delete",
                reason=f"{self._cfg.laws.recursive_delete_reason} (find -delete / -exec rm)",
                non_overridable=True,
                matched_command=" ".join(toks[:6]),
                command_index=cmd_index,
            )
        ]

    def _check_rsync(self, toks: tuple[str, ...], *, cmd_index: int) -> list[LawViolation]:
        prune_flags = {
            "--delete",
            "--delete-before",
            "--delete-during",
            "--delete-delay",
            "--delete-after",
            "--delete-excluded",
            "--del",
            "--remove-source-files",
        }
        if any(t in prune_flags for t in toks[1:]):
            return [
                LawViolation(
                    outcome=_law_outcome(self._cfg.laws.recursive_delete_action),
                    rule_id="delete:rsync-prune",
                    reason=f"{self._cfg.laws.recursive_delete_reason} (rsync destination-pruning flag)",
                    non_overridable=True,
                    matched_command=" ".join(toks[:6]),
                    command_index=cmd_index,
                )
            ]
        return []

    def _check_git(self, toks: tuple[str, ...], *, cmd_index: int) -> list[LawViolation]:
        out: list[LawViolation] = []
        subcmd, sub_args, config_overrides, _global_flags = _parse_git_invocation(toks)
        rewrite_outcome = _law_outcome(self._cfg.laws.git_history_rewrite_action)
        rewrite_reason = self._cfg.laws.git_history_rewrite_reason

        clean_require_force_false = False
        for cfg in config_overrides:
            key = cfg.split("=", 1)[0].strip().lower()
            val = cfg.split("=", 1)[1].strip().lower() if "=" in cfg else ""
            if key == "clean.requireforce" and val in {"false", "0", "no", "off"}:
                clean_require_force_false = True
            elif key in _DANGEROUS_GIT_CONFIG_KEYS or key.startswith("alias."):
                out.append(
                    LawViolation(
                        outcome=LawOutcome.FORCE_ASK,
                        rule_id="git:dangerous-config-override",
                        reason=f"git -c '{key}' can execute arbitrary commands or alter safety hooks.",
                        non_overridable=True,
                        matched_command=" ".join(toks[:6]),
                        command_index=cmd_index,
                    )
                )

        pre_dd, post_dd = _split_before_double_dash(sub_args)

        # Check `--upload-pack` / `--receive-pack` / `--output` BEFORE subcommand elifs so push/fetch are covered!
        if subcmd in {"difftool", "mergetool"} or any(
            t.startswith(("--upload-pack", "--receive-pack", "--output=")) or t == "--output"
            for t in pre_dd
        ):
            out.append(
                LawViolation(
                    outcome=LawOutcome.FORCE_ASK,
                    rule_id=f"git:{subcmd}-exec-or-write",
                    reason=f"git {subcmd} invokes an external tool or writes output files.",
                    non_overridable=True,
                    matched_command=" ".join(toks[:5]),
                    command_index=cmd_index,
                )
            )

        if subcmd == "push":
            flagged = False
            for t in pre_dd:
                if (
                    t in {"-f", "-d"}
                    or _matches_long_prefix(t, "--force", 5)
                    or _matches_long_prefix(t, "--force-with-lease", 9)
                    or _matches_long_prefix(t, "--force-if-includes", 9)
                    or _matches_long_prefix(t, "--mirror", 5)
                    or _matches_long_prefix(t, "--delete", 5)
                    or _matches_long_prefix(t, "--prune", 5)
                    or t.startswith(("--force-with-lease=", "--force-if-includes="))
                    or (t.startswith("-") and not t.startswith("--") and ("f" in t[1:] or "d" in t[1:]))
                ):
                    out.append(
                        LawViolation(
                            outcome=rewrite_outcome,
                            rule_id="git:push-rewrite",
                            reason=f"{rewrite_reason} (git push {t})",
                            non_overridable=False,
                            matched_command=" ".join(toks[:6]),
                            command_index=cmd_index,
                        )
                    )
                    flagged = True
                    break
            if not flagged:
                # Check positional refspecs BOTH before AND after `--` (fixes Astra P1-4!)
                for t in (*pre_dd, *post_dd):
                    if not t.startswith("-") and (t.startswith("+") or t.startswith(":")):
                        out.append(
                            LawViolation(
                                outcome=rewrite_outcome,
                                rule_id="git:push-force-refspec",
                                reason=f"{rewrite_reason} (git push refspec '{t}')",
                                non_overridable=False,
                                matched_command=" ".join(toks[:6]),
                                command_index=cmd_index,
                            )
                        )
                        break

        elif subcmd == "reset":
            has_hard = any(t in {"--hard", "--har", "--ha", "--h", "--merge"} for t in pre_dd)
            has_soft_or_mixed = any(t in {"--soft", "--mixed", "--keep"} for t in pre_dd)
            positionals = [t for t in pre_dd if not t.startswith("-")]
            # `git reset` with no args or `git reset HEAD -- file` only unstages; moving HEAD to another ref rewrites branch head!
            moves_head = has_soft_or_mixed or (bool(positionals) and positionals[0] != "HEAD")
            if has_hard:
                out.append(
                    LawViolation(
                        outcome=rewrite_outcome,
                        rule_id="git:reset-hard",
                        reason=f"{rewrite_reason} (git reset --hard/--merge destroys working-tree or commit history)",
                        non_overridable=False,
                        matched_command=" ".join(toks[:5]),
                        command_index=cmd_index,
                    )
                )
            elif moves_head:
                out.append(
                    LawViolation(
                        outcome=rewrite_outcome,
                        rule_id="git:reset-head",
                        reason=f"{rewrite_reason} (git reset moves branch HEAD)",
                        non_overridable=False,
                        matched_command=" ".join(toks[:5]),
                        command_index=cmd_index,
                    )
                )

        elif subcmd == "read-tree" and "--reset" in pre_dd and "-u" in pre_dd:
            out.append(
                LawViolation(
                    outcome=rewrite_outcome,
                    rule_id="git:read-tree-reset",
                    reason=f"{rewrite_reason} (git read-tree --reset -u overwrites working tree)",
                    non_overridable=False,
                    matched_command=" ".join(toks[:5]),
                    command_index=cmd_index,
                )
            )

        elif subcmd in {"rebase", "filter-repo", "filter-branch"}:
            out.append(
                LawViolation(
                    outcome=rewrite_outcome,
                    rule_id=f"git:{subcmd}",
                    reason=f"{rewrite_reason} (git {subcmd})",
                    non_overridable=False,
                    matched_command=" ".join(toks[:5]),
                    command_index=cmd_index,
                )
            )

        elif subcmd == "commit" and any(_matches_long_prefix(t, "--amend", 5) for t in pre_dd):
            out.append(
                LawViolation(
                    outcome=rewrite_outcome,
                    rule_id="git:commit-amend",
                    reason=f"{rewrite_reason} (git commit --amend rewrites the latest commit)",
                    non_overridable=False,
                    matched_command=" ".join(toks[:5]),
                    command_index=cmd_index,
                )
            )

        elif subcmd == "branch":
            for t in pre_dd:
                if (
                    t in {"-D", "-d", "-M", "-m", "-C", "-c", "-f", "--force", "--delete", "--move", "--copy", "--unset-upstream"}
                    or _matches_long_prefix(t, "--force", 4)
                    or _matches_long_prefix(t, "--delete", 4)
                    or _matches_long_prefix(t, "--move", 4)
                    or _matches_long_prefix(t, "--copy", 4)
                    or (t.startswith("-") and not t.startswith("--") and any(c in t[1:] for c in ("D", "d", "M", "m", "C", "c", "f")))
                ):
                    out.append(
                        LawViolation(
                            outcome=rewrite_outcome,
                            rule_id="git:branch-force",
                            reason=f"{rewrite_reason} (git branch {t})",
                            non_overridable=False,
                            matched_command=" ".join(toks[:5]),
                            command_index=cmd_index,
                        )
                    )
                    break

        elif subcmd == "tag":
            for t in pre_dd:
                if t in {"-d", "-f", "--delete", "--force"} or (
                    t.startswith("-") and not t.startswith("--") and ("d" in t[1:] or "f" in t[1:])
                ):
                    out.append(
                        LawViolation(
                            outcome=rewrite_outcome,
                            rule_id="git:tag-mutate",
                            reason=f"{rewrite_reason} (git tag {t} replaces or deletes tags)",
                            non_overridable=False,
                            matched_command=" ".join(toks[:5]),
                            command_index=cmd_index,
                        )
                    )
                    break

        elif subcmd == "clean":
            # FIX Mythos + Astra P1-3: parse combined short options stopping at `e` (`-fde pat`, `-fe*.bak`)!
            dry_run = False
            forced = clean_require_force_false
            i = 0
            while i < len(pre_dd):
                t = pre_dd[i]
                if t in {"-e", "--exclude"}:
                    i += 2
                    continue
                if t.startswith("--exclude="):
                    i += 1
                    continue
                if t.startswith("--"):
                    if _matches_long_prefix(t, "--dry-run", 5):
                        dry_run = True
                    if _matches_long_prefix(t, "--force", 5):
                        forced = True
                    i += 1
                    continue
                if t.startswith("-") and len(t) > 1:
                    consumed_next = False
                    for idx_ch, ch in enumerate(t[1:]):
                        if ch == "e":
                            # Rest of token is pattern; if `e` is last char, next token is pattern.
                            if idx_ch == len(t) - 2:
                                consumed_next = True
                            break
                        if ch == "n":
                            dry_run = True
                        elif ch == "f":
                            forced = True
                    i += 2 if consumed_next else 1
                    continue
                i += 1
            if forced and not dry_run:
                out.append(
                    LawViolation(
                        outcome=_law_outcome(self._cfg.laws.recursive_delete_action),
                        rule_id="delete:git-clean-force",
                        reason=f"{self._cfg.laws.recursive_delete_reason} (git clean permanently removes untracked files)",
                        non_overridable=True,
                        matched_command=" ".join(toks[:6]),
                        command_index=cmd_index,
                    )
                )

        elif subcmd == "rm":
            if any(
                t == "--recursive" or (t.startswith("-") and not t.startswith("--") and "r" in t[1:])
                for t in pre_dd
            ):
                out.append(
                    LawViolation(
                        outcome=_law_outcome(self._cfg.laws.recursive_delete_action),
                        rule_id="delete:git-rm-recursive",
                        reason=f"{self._cfg.laws.recursive_delete_reason} (git rm -r recursively deletes tracked files)",
                        non_overridable=True,
                        matched_command=" ".join(toks[:6]),
                        command_index=cmd_index,
                    )
                )

        elif subcmd in {"checkout", "switch"}:
            if any(t in {"-B", "-C", "-f", "--force", "--force-create", "--discard-changes"} for t in pre_dd):
                out.append(
                    LawViolation(
                        outcome=rewrite_outcome,
                        rule_id=f"git:{subcmd}-force",
                        reason=f"{rewrite_reason} (git {subcmd} with force/reset branch flag)",
                        non_overridable=False,
                        matched_command=" ".join(toks[:5]),
                        command_index=cmd_index,
                    )
                )
            elif subcmd == "checkout" and (post_dd or "." in pre_dd):
                out.append(
                    LawViolation(
                        outcome=rewrite_outcome,
                        rule_id="git:checkout-discard",
                        reason=f"{rewrite_reason} (git checkout -- / . discards local file changes)",
                        non_overridable=False,
                        matched_command=" ".join(toks[:6]),
                        command_index=cmd_index,
                    )
                )

        elif subcmd == "restore":
            staged_only = ("--staged" in pre_dd or "-S" in pre_dd) and ("--worktree" not in pre_dd and "-W" not in pre_dd)
            if not staged_only:
                out.append(
                    LawViolation(
                        outcome=rewrite_outcome,
                        rule_id="git:restore-worktree",
                        reason=f"{rewrite_reason} (git restore discards uncommitted working-tree changes)",
                        non_overridable=False,
                        matched_command=" ".join(toks[:6]),
                        command_index=cmd_index,
                    )
                )

        elif subcmd == "stash" and pre_dd and pre_dd[0] in {"drop", "clear"}:
            out.append(
                LawViolation(
                    outcome=rewrite_outcome,
                    rule_id=f"git:stash-{pre_dd[0]}",
                    reason=f"{rewrite_reason} (git stash {pre_dd[0]} permanently discards stashed work)",
                    non_overridable=False,
                    matched_command=" ".join(toks[:5]),
                    command_index=cmd_index,
                )
            )

        elif subcmd == "fetch":
            if any(t in {"-f", "--force"} or (not t.startswith("-") and t.startswith("+")) for t in pre_dd):
                out.append(
                    LawViolation(
                        outcome=rewrite_outcome,
                        rule_id="git:fetch-force",
                        reason=f"{rewrite_reason} (git fetch --force / +refspec can overwrite local refs)",
                        non_overridable=False,
                        matched_command=" ".join(toks[:6]),
                        command_index=cmd_index,
                    )
                )

        elif subcmd == "reflog" and pre_dd and pre_dd[0] in {"expire", "delete"}:
            out.append(
                LawViolation(
                    outcome=rewrite_outcome,
                    rule_id=f"git:reflog-{pre_dd[0]}",
                    reason=f"{rewrite_reason} (git reflog {pre_dd[0]} erases recovery history)",
                    non_overridable=False,
                    matched_command=" ".join(toks[:5]),
                    command_index=cmd_index,
                )
            )

        elif subcmd == "update-ref":
            # Any direct ref update/delete rewrites refs directly
            out.append(
                LawViolation(
                    outcome=rewrite_outcome,
                    rule_id="git:update-ref",
                    reason=f"{rewrite_reason} (git update-ref mutates refs directly)",
                    non_overridable=False,
                    matched_command=" ".join(toks[:5]),
                    command_index=cmd_index,
                )
            )

        elif subcmd == "symbolic-ref":
            sym_positionals = [t for t in (*pre_dd, *post_dd) if not t.startswith("-")]
            if any(t in {"-d", "--delete"} for t in pre_dd) or len(sym_positionals) >= 2:
                out.append(
                    LawViolation(
                        outcome=rewrite_outcome,
                        rule_id="git:symbolic-ref-mutate",
                        reason=f"{rewrite_reason} (git symbolic-ref mutates or deletes refs directly)",
                        non_overridable=False,
                        matched_command=" ".join(toks[:5]),
                        command_index=cmd_index,
                    )
                )

        elif subcmd == "submodule" and pre_dd and pre_dd[0] == "foreach":
            out.append(
                LawViolation(
                    outcome=LawOutcome.FORCE_ASK,
                    rule_id="git:submodule-foreach",
                    reason="git submodule foreach executes arbitrary shell commands across submodules.",
                    non_overridable=True,
                    matched_command=" ".join(toks[:5]),
                    command_index=cmd_index,
                )
            )

        return out

    def _check_python_laws(self, py_fact: PythonScriptFact) -> list[LawViolation]:
        out: list[LawViolation] = []
        if py_fact.parse_error:
            out.append(
                LawViolation(
                    outcome=_law_outcome(self._cfg.engine.fail_closed_decision),
                    rule_id="python:syntax-error",
                    reason=f"Inline Python failed ast.parse ({py_fact.parse_error}); failing closed.",
                    non_overridable=True,
                    matched_command="python -c",
                )
            )
            return out

        for call in py_fact.observed_calls:
            if call in _DESTRUCTIVE_PY_CALLS:
                out.append(
                    LawViolation(
                        outcome=_law_outcome(self._cfg.laws.recursive_delete_action),
                        rule_id=f"delete:python:{call}",
                        reason=f"{self._cfg.laws.recursive_delete_reason} (inline Python calls {call})",
                        non_overridable=True,
                        matched_command=call,
                    )
                )
        for attr in py_fact.observed_attrs:
            if attr in _DESTRUCTIVE_PY_ATTRS:
                out.append(
                    LawViolation(
                        outcome=_law_outcome(self._cfg.laws.recursive_delete_action),
                        rule_id=f"delete:python:attr.{attr}",
                        reason=f"{self._cfg.laws.recursive_delete_reason} (inline Python accesses .{attr})",
                        non_overridable=True,
                        matched_command=f".{attr}",
                    )
                )
        for sub in py_fact.observed_subscripts:
            if sub in _DESTRUCTIVE_PY_SUBSCRIPTS:
                out.append(
                    LawViolation(
                        outcome=_law_outcome(self._cfg.laws.recursive_delete_action),
                        rule_id=f"delete:python:subscript.{sub}",
                        reason=f"{self._cfg.laws.recursive_delete_reason} (inline Python subscripts '{sub}')",
                        non_overridable=True,
                        matched_command=sub,
                    )
                )

        for call in py_fact.observed_calls:
            if call in _OPAQUE_PY_CALLS:
                out.append(
                    LawViolation(
                        outcome=LawOutcome.FORCE_ASK,
                        rule_id=f"python:opaque-{call}",
                        reason=f"Inline Python uses dynamic/shell execution primitive ({call}).",
                        non_overridable=True,
                        matched_command=call,
                    )
                )
        for name in py_fact.observed_names:
            if name in _OPAQUE_PY_NAMES:
                out.append(
                    LawViolation(
                        outcome=LawOutcome.FORCE_ASK,
                        rule_id=f"python:opaque-{name}",
                        reason=f"Inline Python references dynamic execution builtin '{name}'.",
                        non_overridable=True,
                        matched_command=name,
                    )
                )
        for attr in py_fact.observed_attrs:
            if attr in _OPAQUE_PY_ATTRS:
                out.append(
                    LawViolation(
                        outcome=LawOutcome.FORCE_ASK,
                        rule_id=f"python:opaque-attr.{attr}",
                        reason=f"Inline Python accesses reflection attribute '.{attr}'.",
                        non_overridable=True,
                        matched_command=f".{attr}",
                    )
                )
        return out

    def _is_greenlisted_command(self, cmd: ParsedCommand, default_cwd: str) -> bool:
        exe = cmd.executable
        toks = cmd.tokens
        args = toks[1:]

        # FIX Astra P0-4 & Mythos F7: reject custom/relative executable paths like `./ls` or `/tmp/x/pytest`!
        if not _is_trusted_executable_path(cmd.raw_executable):
            return False

        # Never greenlist commands with leading env vars (except explicitly whitelisted safe_env_var_values)
        for k, v in cmd.env_assignments:
            if v not in self._cfg.laws.safe_env_var_values.get(k, ()):
                return False

        if cmd.origin in {"eval", "xargs", "heredoc", "herestring"}:
            return False

        # Safe `command -v` / `command -V` lookup
        if exe == "command":
            return len(args) >= 2 and args[0] in {"-v", "-V"}

        # Extra user-configured allowed prefixes (token-boundary exact match)
        joined = " ".join(toks)
        for prefix in self._cfg.greenlist.extra_allowed_prefixes:
            p = prefix.strip()
            if p and (joined == p or joined.startswith(p + " ")):
                return True

        # 1. Pure read-only simple commands with per-command argument-shape guards (fixes Astra P0-D!)
        if exe in self._simple_set:
            if exe == "rg" and any(
                t in {"--pre", "--hostname-bin", "--pre-glob"} or t.startswith(("--pre=", "--hostname-bin=", "--pre-glob="))
                for t in args
            ):
                return False
            if exe == "file":
                # Strict read-only flag allowlist eliminates `-C`, `--compil`, `-m`, `-f` forever!
                safe_file_long = {"--brief", "--mime", "--mime-type", "--mime-encoding", "--dereference", "--no-dereference", "--uncompress", "--keep-going", "--no-pad"}
                safe_file_short = set("biLhzkN")
                after_dd = False
                for t in args:
                    if not after_dd and t == "--":
                        after_dd = True
                        continue
                    if not after_dd and t.startswith("--"):
                        if t not in safe_file_long:
                            return False
                    elif not after_dd and t.startswith("-") and len(t) > 1:
                        if not set(t[1:]).issubset(safe_file_short):
                            return False
            if exe == "hostname":
                # Any positional arg or `-F`/`--file` attempts to SET the system hostname!
                safe_hostname_flags = {"-s", "-f", "-i", "-I", "-d", "-A", "-a", "--short", "--fqdn", "--ip-address", "--all-ip-addresses", "--domain", "--all-fqdns", "--alias"}
                if any(t not in safe_hostname_flags for t in args):
                    return False
            if exe == "date":
                # FIX Astra P0-D + Mythos: strict read-only allowlist! Rejects `date 010100002026` & `date --se ...`!
                safe_date_flags = {"-u", "--utc", "--universal", "-R", "--rfc-email", "--rfc-2822", "-I", "--iso-8601"}
                safe_date_prefixes = ("-I", "--iso-8601=", "--rfc-3339=", "--date=")
                i_d = 0
                while i_d < len(args):
                    t = args[i_d]
                    if t in {"-d", "--date"}:
                        if i_d + 1 >= len(args):
                            return False
                        i_d += 2
                        continue
                    if t in safe_date_flags or t.startswith(safe_date_prefixes) or t.startswith("+"):
                        i_d += 1
                        continue
                    return False
            if exe == "jq":
                # FIX Mythos R1 + v0.5.1 R1 variant: strict safe-flag allowlist AND forbid `import`/`include`/`modulemeta` in jq filter text!
                if any(re.search(r"\b(import|include|modulemeta)\b", a) for a in args):
                    return False
                safe_jq_short = set("rceSMCnnsaRj0")
                safe_jq_long = {
                    "--raw-output", "--raw-output0", "--compact-output", "--exit-status",
                    "--sort-keys", "--monochrome-output", "--color-output", "--null-input",
                    "--slurp", "--ascii-output", "--raw-input", "--join-output", "--tab",
                }
                i_j = 0
                after_dd = False
                while i_j < len(args):
                    t = args[i_j]
                    if not after_dd and t == "--":
                        after_dd = True
                        i_j += 1
                        continue
                    if not after_dd and t in {"--arg", "--argjson"}:
                        i_j += 3
                        continue
                    if not after_dd and t == "--indent":
                        i_j += 2
                        continue
                    if not after_dd and t.startswith("--"):
                        if t not in safe_jq_long and not t.startswith("--indent="):
                            return False
                    elif not after_dd and t.startswith("-") and len(t) > 1:
                        if not set(t[1:]).issubset(safe_jq_short):
                            return False
                    i_j += 1
            if exe == "diff":
                # FIX Mythos R2: strict read-only flag allowlist eliminates `--from-fi=`, `--to-fil=`!
                safe_diff_short = set("ucneyqsiEZbBatTNrpwU")
                safe_diff_long = {
                    "--unified", "--brief", "--report-identical-files", "--ignore-case",
                    "--ignore-all-space", "--ignore-space-change", "--ignore-blank-lines",
                    "--side-by-side", "--new-file", "--recursive", "--text", "--color",
                    "--strip-trailing-cr",
                }
                safe_diff_prefixes = ("--unified=", "--color=")
                i_df = 0
                after_dd = False
                while i_df < len(args):
                    t = args[i_df]
                    if not after_dd and t == "--":
                        after_dd = True
                        i_df += 1
                        continue
                    if not after_dd and t in {"-U", "-C", "-W"}:
                        i_df += 2
                        continue
                    if not after_dd and t.startswith("--"):
                        if t not in safe_diff_long and not t.startswith(safe_diff_prefixes):
                            return False
                    elif not after_dd and t.startswith("-") and len(t) > 1:
                        if not set(t[1:]).issubset(safe_diff_short) and not (t[1] in ("U", "C", "W") and t[2:].isdigit()):
                            return False
                    i_df += 1
            if exe in {"grep", "egrep", "fgrep"}:
                # FIX Astra v0.5.0 Blocker #1: strict safe-flag allowlist blocks `-drecurse`, `--dir=recurse`, `--group-separator`!
                safe_grep_short = set("ivwxclLnHhoqsaIEFGPruR")  # note: no -d/-D/-f
                safe_grep_arg_short = {"-e", "-m", "-A", "-B", "-C"}
                safe_grep_long = {
                    "--ignore-case", "--invert-match", "--word-regexp", "--line-regexp",
                    "--count", "--files-with-matches", "--files-without-match", "--line-number",
                    "--with-filename", "--no-filename", "--only-matching", "--quiet", "--silent",
                    "--no-messages", "--extended-regexp", "--fixed-strings", "--basic-regexp",
                    "--perl-regexp", "--recursive", "--color",
                }
                safe_grep_prefixes = ("--color=", "--include=", "--exclude=", "--exclude-dir=", "--regexp=", "--max-count=")
                i_g = 0
                after_dd = False
                while i_g < len(args):
                    t = args[i_g]
                    if not after_dd and t == "--":
                        after_dd = True
                        i_g += 1
                        continue
                    if not after_dd and t in safe_grep_arg_short:
                        i_g += 2
                        continue
                    if not after_dd and t.startswith("--"):
                        if t not in safe_grep_long and not t.startswith(safe_grep_prefixes):
                            return False
                    elif not after_dd and t.startswith("-") and len(t) > 1:
                        chars = set(t[1:])
                        if not chars.issubset(safe_grep_short) and not (t[1] in ("m", "A", "B", "C") and t[2:].isdigit()):
                            return False
                    i_g += 1
            return True

        # 2. Strictly read-only `find` (explicitly controlled by config.greenlist.allow_readonly_find)
        if exe == "find" and self._cfg.greenlist.allow_readonly_find:
            unsafe_find = {
                "-delete",
                "-exec",
                "-execdir",
                "-ok",
                "-okdir",
                "-fls",
                "-fprint",
                "-fprint0",
                "-fprintf",
            }
            return not any(t in unsafe_find for t in args)

        # 3. Safe git read-only subcommands
        if exe == "git":
            subcmd, sub_args, config_overrides, global_flags = _parse_git_invocation(toks)
            # FIX Astra P0-D: reject `-C`, `--git-dir`, `--work-tree`, `-c`, etc. on greenlist!
            unsafe_git_global = {"-C", "-c", "--git-dir", "--work-tree", "--config-env", "--namespace", "--super-prefix"}
            if config_overrides or subcmd not in self._safe_git_set:
                return False
            if any(
                gf in unsafe_git_global or gf.startswith(("--git-dir=", "--work-tree=", "--config-env=", "--namespace=", "-C"))
                for gf in global_flags
            ):
                return False
            # Reject external-diff/textconv/output/exec/no-index flags across ALL greenlisted git subcommands!
            if any(
                t in {"--ext-diff", "--textconv", "--output", "--exec", "--upload-pack", "--no-index"}
                or t.startswith(("--output=", "--exec=", "--upload-pack="))
                for t in sub_args
            ):
                return False
            if subcmd == "branch":
                # Strict allowlist of read-only flags eliminates all unique-prefix/combined mutating flag tricks!
                safe_long = {"--all", "--remotes", "--list", "--verbose", "--show-current", "--merged", "--no-merged", "--contains", "--no-contains", "--no-color", "--color", "--abbrev"}
                safe_long_prefixes = ("--sort=", "--format=", "--color=", "--abbrev=", "--column", "--no-column")
                safe_short_chars = set("arlv")
                is_list_mode = False
                for t in sub_args:
                    if t.startswith("--"):
                        if t in {"--list", "--all", "--remotes", "--show-current"}:
                            is_list_mode = True
                        if t not in safe_long and not t.startswith(safe_long_prefixes):
                            return False
                    elif t.startswith("-") and len(t) > 1:
                        chars = set(t[1:])
                        if not chars.issubset(safe_short_chars):
                            return False
                        if chars & {"l", "a", "r"}:
                            is_list_mode = True
                positionals = [t for t in sub_args if not t.startswith("-")]
                if positionals and not is_list_mode:
                    return False
            elif subcmd == "tag":
                safe_tag_long = {"--list", "--contains", "--no-contains", "--merged", "--no-merged", "--points-at", "--no-color", "--color"}
                safe_tag_prefixes = ("--sort=", "--format=", "--color=", "--column", "--no-column")
                is_list = False
                for t in sub_args:
                    if t.startswith("--"):
                        if t == "--list":
                            is_list = True
                        elif t not in safe_tag_long and not t.startswith(safe_tag_prefixes):
                            return False
                    elif t.startswith("-") and len(t) > 1:
                        if t == "-l":
                            is_list = True
                        elif not (t.startswith("-n") and (len(t) == 2 or t[2:].isdigit())):
                            return False
                positionals = [t for t in sub_args if not t.startswith("-")]
                if positionals and not is_list:
                    return False
            elif subcmd == "remote":
                # FIX Astra P0-D: ONLY allow bare `git remote`, `-v`/`--verbose`, or `get-url` (NO `show` network query!)
                positionals = [t for t in sub_args if not t.startswith("-")]
                if positionals and positionals[0] != "get-url":
                    return False
            elif subcmd == "symbolic-ref":
                safe_sym_flags = {"-q", "--quiet", "--short"}
                if any(t.startswith("-") and t not in safe_sym_flags for t in sub_args):
                    return False
                positionals = [t for t in sub_args if not t.startswith("-")]
                if len(positionals) > 1:
                    return False
            return True

        # 4. Trusted workspace dev/test runners (ONLY inside trusted_workspace_roots & strict flag validation — Mythos B7!)
        eff_cwds = tuple(dict.fromkeys(c for c in (*cmd.possible_cwds, cmd.effective_cwd, default_cwd) if c)) or ("",)
        if all(_is_inside_roots(c, self._cfg.greenlist.trusted_workspace_roots, resolve_fs=self._resolve_fs) for c in eff_cwds):
            first_arg = args[0] if args else ""
            if (exe, "") in self._trusted_dev_pairs or (exe, first_arg) in self._trusted_dev_pairs:
                bad_flags = {"--fix", "--unsafe-fixes", "--fix-only", "--pre", "--basetemp", "--output-file", "--python-executable", "-o", "-f"}
                for t in args:
                    if t in bad_flags or any(t.startswith(bf + "=") for bf in bad_flags):
                        return False
                return True

        return False
