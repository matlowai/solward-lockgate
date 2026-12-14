"""Hardened, purely observational Parable Bash AST parser + Python ast.parse() extractor.

Implements `ParserPort` (`command_line -> ParseFact`). Contains NO policy judgments.
Covers EVERY node kind emitted by vendored Parable (verified by unit test):
  - Negation & Time via `.pipeline` (fixes Mythos F1!)
  - Array literal elements `x=($(rm -rf ...))` (fixes Mythos F2!)
  - Full bash word unquoting `r''m`, `-del''ete`, `--pr''e` (fixes Mythos F3!)
  - Hyphenated Parable kinds: `brace-group`, `for-arith`, `arith-cmd`, `cond-expr`,
    `binary-op`, `unary-op`, `ternary`, `assign`, `pipe-both`, `param-indirect`, `param-len`
    (fixes Astra P1-1 & Mythos!)
  - Explicit `ParseCompleteness` (`COMPLETE` | `INCOMPLETE` | `FAILED`) so parser
    exceptions, budget exhaustion, and unrecognized nodes NEVER reach Stage 2 (fixes Astra P1-2!)
  - Input AND output redirects + sequential `cd` tracking -> `PathAccessFact` (fixes Astra P0-3 & Mythos F5!)
  - `bash -o pipefail -c ...`, `bash <<< '...'`, `command -v ...`, `pipeline_id` tracking!
"""

from __future__ import annotations

import ast as py_ast
import codecs
import os
import re
from typing import Any

from lockgate.types import (
    ParseCompleteness,
    ParseFact,
    ParseUncertainty,
    ParsedCommand,
    PathAccessFact,
    PythonScriptFact,
)
from lockgate.vendor.parable import ParseError, parse as parable_parse

_ENV_ASSIGN_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)=(.*)$", re.DOTALL)
_FD_DUP_TARGET_RE = re.compile(r"^&(\d+|-)$")
_SHELL_NAMES = frozenset({"bash", "sh", "zsh", "dash", "ksh", "ash", "fish"})
_SHELL_OPT_WITH_ARG = frozenset({"-o", "+o", "-O", "+O", "--rcfile", "--init-file"})
_PYTHON_RE = re.compile(r"^python(\d+(\.\d+)?)?$")
_DYNAMIC_EXPANSION_RE = re.compile(r"\$\(|`|\$\(\(")
_NOFORK_CMDSUB_RE = re.compile(r"\$\{[\s|]")
_PLAIN_PARAM_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*|[0-9]+|[?#*$!@-])$")
_TILDE_DIR_RE = re.compile(r"(?:^|[:=])~(?:\+|-|[0-9])")
_GLOB_CHARS_RE = re.compile(r"[*?\[\]{}]")
_MAX_EMBEDDED_EXTRACTIONS = 8


def _has_brace_expansion(text: str) -> bool:
    """Linear O(n) detector for bash brace expansion (`{a,b}`, `{1..5}`, nested) — zero ReDoS."""
    if "{" not in text or "}" not in text:
        return False
    stack: list[bool] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "\\" and i + 1 < n:
            i += 2
            continue
        if ch == "{":
            stack.append(False)
        elif ch == ",":
            if stack:
                stack[-1] = True
        elif ch == "." and i + 1 < n and text[i + 1] == ".":
            if stack:
                stack[-1] = True
            i += 2
            continue
        elif ch == "}":
            if stack and stack.pop():
                return True
        i += 1
    return False

_SIMPLE_WRAPPERS = frozenset(
    {
        "sudo",
        "time",
        "timeout",
        "nice",
        "nohup",
        "command",
        "builtin",
        "exec",
        "strace",
        "ltrace",
        "systemd-run",
        "setsid",
        "stdbuf",
        "ionice",
        "chrt",
        "taskset",
        "watch",
    }
)
_WRAPPER_FLAGS_WITH_ARG: dict[str, set[str]] = {
    "sudo": {"-u", "-g", "-C", "-D", "-h", "-p", "-r", "-t", "-T", "-U", "--user", "--group", "--chdir"},
    "timeout": {"-k", "-s", "--kill-after", "--signal"},
    "nice": {"-n", "--adjustment"},
    "strace": {"-o", "-e", "-p", "-s", "-S", "-u", "-P", "-E"},
    "ltrace": {"-o", "-e", "-p", "-s", "-S", "-u"},
    "systemd-run": {"-p", "--property", "-u", "--unit", "--description", "--slice", "--working-directory", "-E", "--setenv"},
    "stdbuf": {"-i", "-o", "-e"},
    "ionice": {"-c", "-n"},
    "taskset": {"-c"},
    "watch": {"-n", "--interval"},
}


def unquote_bash_word(raw: str) -> str:
    """Properly unquote bash words including embedded quotes like `r''m`, `-del''ete`, `$'-rf'`."""
    if not raw:
        return raw
    out: list[str] = []
    i = 0
    n = len(raw)
    while i < n:
        ch = raw[i]
        # ANSI-C quoting $'...'
        if ch == "$" and i + 1 < n and raw[i + 1] == "'":
            j = i + 2
            buf: list[str] = []
            while j < n:
                if raw[j] == "\\" and j + 1 < n:
                    buf.append(raw[j : j + 2])
                    j += 2
                    continue
                if raw[j] == "'":
                    break
                buf.append(raw[j])
                j += 1
            inner = "".join(buf)
            try:
                out.append(codecs.decode(inner, "unicode_escape"))
            except Exception:
                out.append(inner)
            i = j + 1 if j < n else n
            continue
        # Single-quoted segment '...'
        if ch == "'":
            j = raw.find("'", i + 1)
            if j == -1:
                out.append(raw[i + 1 :])
                break
            out.append(raw[i + 1 : j])
            i = j + 1
            continue
        # Double-quoted segment "..."
        if ch == '"':
            j = i + 1
            while j < n and raw[j] != '"':
                if raw[j] == "\\" and j + 1 < n and raw[j + 1] in {'"', "\\", "$", "`", "\n"}:
                    out.append(raw[j + 1])
                    j += 2
                    continue
                out.append(raw[j])
                j += 1
            i = j + 1 if j < n else n
            continue
        # Unquoted backslash escape
        if ch == "\\" and i + 1 < n:
            out.append(raw[i + 1])
            i += 2
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _normalize_executable(raw_token: str) -> tuple[str, str]:
    """Return (basename_executable, unquoted_raw_executable) preserving path prefix."""
    unquoted = unquote_bash_word(raw_token)
    if "/" in unquoted:
        base = os.path.basename(unquoted)
        return (base or unquoted), unquoted
    return unquoted, unquoted


def _is_fd_dup(op: str, target: str) -> bool:
    """Distinguish genuine unquoted `2>&1` / `>&2` / `2>&-` from quoted literal filenames `> '&1'`!"""
    if "'" in target or '"' in target or "\\" in target:
        return False
    clean = target.strip()
    if _FD_DUP_TARGET_RE.match(clean):
        return True
    return op.endswith((">&", "<&")) and (clean.isdigit() or clean == "-")


def _inspect_python_source(source: str) -> PythonScriptFact:
    """Pure observational Python AST extraction (NO policy labels)."""
    try:
        tree = py_ast.parse(source)
    except SyntaxError as exc:
        return PythonScriptFact(source=source, parse_error=str(exc))

    imported_modules: dict[str, str] = {}
    imported_symbols: dict[str, str] = {}
    name_aliases: dict[str, str] = {}
    observed_calls: list[str] = []
    observed_names: list[str] = []
    observed_attrs: list[str] = []
    observed_subscripts: list[str] = []
    open_write = False

    for node in py_ast.walk(tree):
        if isinstance(node, py_ast.Import):
            for alias in node.names:
                local = alias.asname or alias.name.split(".")[0]
                imported_modules[local] = alias.name
        elif isinstance(node, py_ast.ImportFrom):
            mod = node.module or ""
            for alias in node.names:
                local = alias.asname or alias.name
                imported_symbols[local] = f"{mod}.{alias.name}"
        elif isinstance(node, py_ast.Assign):
            if isinstance(node.value, py_ast.Name):
                for tgt in node.targets:
                    if isinstance(tgt, py_ast.Name):
                        name_aliases[tgt.id] = node.value.id
        elif isinstance(node, py_ast.Name):
            observed_names.append(node.id)
        elif isinstance(node, py_ast.Attribute):
            observed_attrs.append(node.attr)
        elif isinstance(node, py_ast.Subscript):
            if isinstance(node.slice, py_ast.Constant) and isinstance(node.slice.value, str):
                observed_subscripts.append(node.slice.value)

    def _extract_py_str(expr: Any) -> str | None:
        if isinstance(expr, py_ast.Constant) and isinstance(expr.value, str):
            return expr.value
        # Handle Path("...") or pathlib.Path("...")
        if isinstance(expr, py_ast.Call) and expr.args:
            fn = expr.func
            fn_name = fn.id if isinstance(fn, py_ast.Name) else (fn.attr if isinstance(fn, py_ast.Attribute) else "")
            if fn_name in {"Path", "PosixPath", "PurePath"}:
                parts: list[str] = []
                for a in expr.args:
                    if isinstance(a, py_ast.Constant) and isinstance(a.value, str):
                        parts.append(a.value)
                    else:
                        return None
                return os.path.join(*parts) if parts else None
        # Handle Path("a") / "b"
        if isinstance(expr, py_ast.BinOp) and isinstance(expr.op, py_ast.Div):
            left = _extract_py_str(expr.left)
            right = _extract_py_str(expr.right)
            if left and right:
                return os.path.join(left, right)
        return None

    write_targets: list[str] = []
    has_dynamic_write = False

    for node in py_ast.walk(tree):
        if not isinstance(node, py_ast.Call):
            continue
        func = node.func
        resolved = ""
        if isinstance(func, py_ast.Name):
            target = name_aliases.get(func.id, func.id)
            resolved = imported_symbols.get(target, target)
        elif isinstance(func, py_ast.Attribute) and isinstance(func.value, py_ast.Name):
            base = imported_modules.get(func.value.id, func.value.id)
            resolved = f"{base}.{func.attr}"
        elif isinstance(func, py_ast.Attribute):
            resolved = f"*.{func.attr}"
        if resolved:
            observed_calls.append(resolved)
            if resolved in {"open", "io.open", "builtins.open"}:
                mode_arg = ""
                if len(node.args) >= 2 and isinstance(node.args[1], py_ast.Constant) and isinstance(node.args[1].value, str):
                    mode_arg = node.args[1].value
                for kw in node.keywords:
                    if kw.arg == "mode" and isinstance(kw.value, py_ast.Constant) and isinstance(kw.value.value, str):
                        mode_arg = kw.value.value
                if any(ch in mode_arg for ch in ("w", "a", "x", "+")):
                    open_write = True
                    p_arg = node.args[0] if node.args else next((kw.value for kw in node.keywords if kw.arg == "file"), None)
                    lit = _extract_py_str(p_arg)
                    if lit:
                        write_targets.append(lit)
                    else:
                        has_dynamic_write = True
            elif resolved in {"os.open", "os.remove", "os.unlink", "os.rmdir", "os.rename", "os.replace", "shutil.rmtree", "shutil.move", "shutil.copy", "shutil.copy2", "shutil.copyfile", "shutil.copytree"}:
                # FIX Astra v0.5.0 Regression #3a: match `os.open` BEFORE generic `*.open`!
                open_write = True
                for a in node.args[:2]:
                    lit = _extract_py_str(a)
                    if lit:
                        write_targets.append(lit)
                    else:
                        has_dynamic_write = True
            elif resolved.endswith(".open"):
                mode_arg = ""
                if node.args and isinstance(node.args[0], py_ast.Constant) and isinstance(node.args[0].value, str):
                    mode_arg = node.args[0].value
                for kw in node.keywords:
                    if kw.arg == "mode" and isinstance(kw.value, py_ast.Constant) and isinstance(kw.value.value, str):
                        mode_arg = kw.value.value
                if any(ch in mode_arg for ch in ("w", "a", "x", "+")):
                    open_write = True
                    if isinstance(func, py_ast.Attribute):
                        lit = _extract_py_str(func.value)
                        if lit:
                            write_targets.append(lit)
                        else:
                            has_dynamic_write = True
            elif resolved.endswith((".write_text", ".write_bytes", ".unlink", ".rmdir", ".mkdir", ".touch")):
                open_write = True
                if isinstance(func, py_ast.Attribute):
                    lit = _extract_py_str(func.value)
                    if lit:
                        write_targets.append(lit)
                    else:
                        has_dynamic_write = True

    return PythonScriptFact(
        source=source,
        observed_calls=tuple(dict.fromkeys(observed_calls)),
        observed_names=tuple(dict.fromkeys(observed_names)),
        observed_attrs=tuple(dict.fromkeys(observed_attrs)),
        observed_subscripts=tuple(dict.fromkeys(observed_subscripts)),
        open_write_mode=open_write,
        write_targets=tuple(dict.fromkeys(write_targets)),
        has_dynamic_write_target=has_dynamic_write,
    )


def _as_nodes(val: Any) -> tuple[Any, ...]:
    if val is None:
        return ()
    if isinstance(val, (list, tuple)):
        return tuple(val)
    return (val,)


# Complete set of Parable node kinds intentionally handled by walk_node / walk_word_parts.
HANDLED_PARABLE_KINDS = frozenset(
    {
        "ansi-c",
        "arith",
        "arith-cmd",
        "arith-concat",
        "arith-deprecated",
        "array",
        "assign",
        "binary-op",
        "binary-test",
        "brace-group",
        "case",
        "cmdsub",
        "comma",
        "command",
        "comment",
        "cond-and",
        "cond-expr",
        "cond-not",
        "cond-or",
        "cond-paren",
        "coproc",
        "empty",
        "escape",
        "for",
        "for-arith",
        "function",
        "heredoc",
        "if",
        "list",
        "locale",
        "negation",
        "number",
        "operator",
        "param",
        "param-indirect",
        "param-len",
        "pattern",
        "pipe-both",
        "pipeline",
        "post-decr",
        "post-incr",
        "pre-decr",
        "pre-incr",
        "procsub",
        "redirect",
        "select",
        "subscript",
        "subshell",
        "ternary",
        "time",
        "unary-op",
        "unary-test",
        "until",
        "var",
        "while",
        "word",
    }
)


class ParableParserAdapter:
    """Hardened ParserPort implementation backed by vendored MIT Parable."""

    def __init__(
        self,
        *,
        max_recursion_depth: int,
        max_command_bytes: int,
        max_ast_nodes: int,
    ) -> None:
        self._max_depth = max_recursion_depth
        self._max_bytes = max_command_bytes
        self._max_nodes = max_ast_nodes

    def parse_command(self, command_line: str, initial_cwd: str = "") -> ParseFact:
        if len(command_line.encode("utf-8", errors="replace")) > self._max_bytes:
            return ParseFact(
                raw_command=command_line,
                completeness=ParseCompleteness.INCOMPLETE,
                uncertainties=(
                    ParseUncertainty(
                        "command_too_large",
                        f"Command exceeds max_command_bytes ({self._max_bytes})",
                        fatal=True,
                    ),
                ),
            )

        commands: list[ParsedCommand] = []
        py_scripts: list[PythonScriptFact] = []
        path_accesses: list[PathAccessFact] = []
        uncertainties: list[ParseUncertainty] = []
        output_redirects: list[tuple[str, str]] = []
        input_redirects: list[tuple[str, str]] = []
        env_assignments_all: list[tuple[str, str]] = []
        node_counter = [0]
        pipeline_counter = [0]
        cwd_state = [initial_cwd]
        possible_cwds: list[str] = [initial_cwd] if initial_cwd else [""]
        all_seen_cwds: list[str] = [initial_cwd] if initial_cwd else [""]
        has_compound_construct = [False]

        def _add_possible_cwd(path_str: str) -> None:
            if path_str and path_str not in all_seen_cwds and len(all_seen_cwds) < 32:
                all_seen_cwds.append(path_str)
            if path_str and path_str not in possible_cwds:
                if len(possible_cwds) < 24:
                    possible_cwds.append(path_str)
                else:
                    uncertainties.append(ParseUncertainty("cwd_branch_budget", "Too many candidate working directories"))

        def _record_python_fact(pf: PythonScriptFact, py_exe: str) -> None:
            py_scripts.append(pf)
            if pf.parse_error:
                mark_fatal("python_syntax_error", pf.parse_error)
            cwds_snap = tuple(possible_cwds)
            for wt in pf.write_targets:
                path_accesses.append(
                    PathAccessFact(wt, "python_write", cwd_state[0], py_exe, dynamic=False, possible_cwds=cwds_snap)
                )
            if pf.has_dynamic_write_target:
                uncertainties.append(ParseUncertainty("python_dynamic_write", f"Dynamic Python write target in {py_exe}"))

        def _extract_nofork_cmdsubs(text: str, depth: int, origin: str) -> None:
            """Extract embedded Bash 5.3 `${ cmd; }` / `${|cmd;}` no-fork cmdsubs inside nested args/heredocs."""
            pos = 0
            count = 0
            while pos < len(text) and count < _MAX_EMBEDDED_EXTRACTIONS:
                m = _NOFORK_CMDSUB_RE.search(text, pos)
                if not m:
                    break
                count += 1
                tail = text[m.end() :]
                # Match balanced `{` ... `}`
                bdepth = 1
                end_idx = -1
                for j, ch in enumerate(tail):
                    if ch == "{":
                        bdepth += 1
                    elif ch == "}":
                        bdepth -= 1
                        if bdepth == 0:
                            end_idx = j
                            break
                inner = (tail[:end_idx] if end_idx != -1 else tail).strip()
                if inner:
                    parse_and_walk(inner, depth, origin)
                pos = m.end() + (end_idx + 1 if end_idx != -1 else len(tail))

        def _bump_nodes(count: int = 1, *, allow_overflow_tail: bool = False) -> bool:
            node_counter[0] += count
            if node_counter[0] > self._max_nodes:
                if not any(u.kind == "max_ast_nodes" for u in uncertainties):
                    mark_fatal("max_ast_nodes", f"AST exceeded {self._max_nodes} nodes")
                if allow_overflow_tail and node_counter[0] <= self._max_nodes + 64:
                    return True
                return False
            return True

        def mark_fatal(kind: str, detail: str) -> None:
            uncertainties.append(ParseUncertainty(kind, detail, fatal=True))

        def parse_and_walk(src: str, depth: int, origin: str, pipe_id: int = -1) -> None:
            if depth > self._max_depth:
                mark_fatal("max_recursion_depth", f"Exceeded depth {self._max_depth} at {origin}")
                return
            stripped = src.strip()
            if not stripped:
                return
            try:
                nodes = parable_parse(stripped)
            except ParseError as exc:
                mark_fatal("parse_error", f"{origin}: {exc}")
                return
            except Exception as exc:
                mark_fatal("parser_exception", f"{origin}: {exc}")
                return
            for node in nodes:
                walk_node(node, depth, origin, pipe_id)

        def _extract_embedded_cmdsubs(text: str, depth: int, origin: str) -> None:
            """Extract and scan embedded `$(...)` and backtick snippets with strict iteration cap (fixes B9)."""
            # 1. Backtick command substitutions `` `...` ``
            bt_count = 0
            bt_idx = 0
            while bt_idx < len(text):
                start = text.find("`", bt_idx)
                if start == -1:
                    break
                end = text.find("`", start + 1)
                if end == -1:
                    mark_fatal("unclosed_backtick", f"Unclosed backtick in {origin}")
                    return
                bt_count += 1
                if bt_count > _MAX_EMBEDDED_EXTRACTIONS:
                    mark_fatal("embedded_cmdsub_budget", f"Too many backtick substitutions in {origin}")
                    return
                inner = text[start + 1 : end]
                if inner.strip():
                    parse_and_walk(inner, depth, origin)
                bt_idx = end + 1

            # 2. `$(...)` command substitutions with hard cap preventing quadratic re-parse
            idx = 0
            n = len(text)
            extractions = 0
            while idx < n:
                start = text.find("$(", idx)
                if start == -1:
                    break
                extractions += 1
                if extractions > _MAX_EMBEDDED_EXTRACTIONS:
                    mark_fatal("embedded_cmdsub_budget", f"Too many embedded $(...) substitutions in {origin}")
                    return
                snippet = text[start:]
                try:
                    sub_nodes = parable_parse(f"echo {snippet}")
                    for sn in sub_nodes:
                        walk_node(sn, depth, origin)
                    return
                except Exception:
                    end = text.find(")", start + 2)
                    inner = text[start + 2 : end] if end != -1 else text[start + 2 :]
                    if inner.strip():
                        parse_and_walk(inner, depth, origin)
                    idx = (end + 1) if end != -1 else n

        def walk_arith_expr(expr: Any, depth: int, origin: str) -> None:
            if expr is None:
                return
            if depth > self._max_depth:
                mark_fatal("max_recursion_depth", f"Exceeded depth {self._max_depth} in arith ({origin})")
                return
            if isinstance(expr, str):
                if _DYNAMIC_EXPANSION_RE.search(expr):
                    uncertainties.append(ParseUncertainty("dynamic_arith", expr[:80]))
                    _extract_embedded_cmdsubs(expr, depth + 1, origin)
                return
            for item in _as_nodes(expr):
                if isinstance(item, str):
                    if _DYNAMIC_EXPANSION_RE.search(item):
                        uncertainties.append(ParseUncertainty("dynamic_arith", item[:80]))
                        _extract_embedded_cmdsubs(item, depth + 1, origin)
                    continue
                if not _bump_nodes():
                    return
                ikind = getattr(item, "kind", "")
                if ikind in {"cmdsub", "procsub"}:
                    for sub in _as_nodes(getattr(item, "command", None)):
                        walk_node(sub, depth + 1, origin)
                elif ikind in {"number", "var", "empty"}:
                    # FIX Astra P0-A: Parable represents `"$(cmd)"` inside `$((...))` as `ArithNumber("$(cmd)")`!
                    for attr in ("value", "name"):
                        raw_v = getattr(item, attr, None)
                        if isinstance(raw_v, str) and (_DYNAMIC_EXPANSION_RE.search(raw_v) or "$" in raw_v or "`" in raw_v):
                            uncertainties.append(ParseUncertainty("dynamic_arith", f"{ikind}.{attr}: {raw_v[:80]}"))
                            if _DYNAMIC_EXPANSION_RE.search(raw_v):
                                _extract_embedded_cmdsubs(raw_v, depth + 1, origin)
                    continue
                elif ikind in {"binary-op", "comma"}:
                    walk_arith_expr(getattr(item, "left", None), depth + 1, origin)
                    walk_arith_expr(getattr(item, "right", None), depth + 1, origin)
                    for sub in _as_nodes(getattr(item, "expressions", None)):
                        walk_arith_expr(sub, depth + 1, origin)
                elif ikind == "assign":
                    walk_arith_expr(getattr(item, "target", None), depth + 1, origin)
                    walk_arith_expr(getattr(item, "value", None), depth + 1, origin)
                elif ikind in {"unary-op", "pre-incr", "post-incr", "pre-decr", "post-decr"}:
                    walk_arith_expr(getattr(item, "operand", None), depth + 1, origin)
                elif ikind == "ternary":
                    walk_arith_expr(getattr(item, "condition", None), depth + 1, origin)
                    walk_arith_expr(getattr(item, "if_true", None), depth + 1, origin)
                    walk_arith_expr(getattr(item, "if_false", None), depth + 1, origin)
                elif ikind == "subscript":
                    walk_arith_expr(getattr(item, "array", None), depth + 1, origin)
                    walk_arith_expr(getattr(item, "index", None), depth + 1, origin)
                elif ikind == "arith-concat":
                    for p in _as_nodes(getattr(item, "parts", None)):
                        walk_arith_expr(p, depth + 1, origin)
                elif ikind in {"param", "param-indirect", "param-len"}:
                    walk_word_parts(item, depth + 1)
                elif ikind == "word":
                    walk_word_parts(item, depth + 1)
                else:
                    mark_fatal("unrecognized_arith_node", f"Unrecognized arith node: {ikind!r}")

        def walk_word_parts(word: Any, depth: int) -> None:
            if depth > self._max_depth:
                mark_fatal("max_recursion_depth", f"Exceeded depth {self._max_depth} in word parts")
                return
            wkind = getattr(word, "kind", "")
            # Allow passing param/part directly
            parts = _as_nodes(getattr(word, "parts", None)) if wkind == "word" or hasattr(word, "parts") else (word,)
            for part in parts:
                if not _bump_nodes():
                    return
                pkind = getattr(part, "kind", "")
                if pkind == "cmdsub":
                    for sub in _as_nodes(getattr(part, "command", None)):
                        walk_node(sub, depth + 1, "cmdsub")
                elif pkind == "procsub":
                    for sub in _as_nodes(getattr(part, "command", None)):
                        walk_node(sub, depth + 1, "procsub")
                elif pkind in {"arith", "arith-deprecated"}:
                    walk_arith_expr(getattr(part, "expression", None), depth + 1, "arith")
                elif pkind == "array":
                    # FIX Mythos F2: walk Array.elements!
                    for elem in _as_nodes(getattr(part, "elements", None)):
                        walk_word_parts(elem, depth + 1)
                elif pkind in {"param", "param-indirect", "param-len"}:
                    # FIX Astra P0-A + Dippy #3: catch Bash 5.3 `${ cmd; }` / `${|cmd;}` no-fork cmdsubs
                    # (which Parable parses as `param` with leading space or `|`) AND all dynamic fields!
                    for label in ("param", "arg", "pattern", "replacement", "offset", "length"):
                        val = getattr(part, label, None)
                        if not val:
                            continue
                        if isinstance(val, str):
                            if label == "param" and not _PLAIN_PARAM_RE.match(val):
                                uncertainties.append(
                                    ParseUncertainty("non_plain_param", f"{pkind}.param: {val[:80]}")
                                )
                                if val[:1] in {" ", "\t", "\n", "|"}:
                                    # Parable splits `-`, `/`, `:`, etc. inside `${ cmd -flags; }` across param/op/arg/pattern/replacement!
                                    pieces = [val]
                                    for extra_lbl in ("op", "arg", "pattern", "replacement"):
                                        ev = getattr(part, extra_lbl, None)
                                        if isinstance(ev, str) and ev:
                                            pieces.append(ev)
                                    body = "".join(pieces).lstrip(" \t\n|").strip()
                                    if body:
                                        parse_and_walk(body, depth + 1, "nofork_cmdsub")
                            if _DYNAMIC_EXPANSION_RE.search(val):
                                uncertainties.append(
                                    ParseUncertainty("dynamic_param_expansion", f"{pkind}.{label}: {val[:80]}")
                                )
                                _extract_embedded_cmdsubs(val, depth + 1, "param")
                            if _NOFORK_CMDSUB_RE.search(val):
                                uncertainties.append(
                                    ParseUncertainty("dynamic_param_expansion", f"{pkind}.{label}: {val[:80]}")
                                )
                                _extract_nofork_cmdsubs(val, depth + 1, "nofork_cmdsub")
                        else:
                            for sub in _as_nodes(val):
                                walk_word_parts(sub, depth + 1)
                elif pkind == "locale":
                    # FIX Astra P0-A + P1-1: Parable locale (`$"..."`) stores text in `.content`!
                    for attr in ("content", "value", "text"):
                        raw_v = getattr(part, attr, None)
                        if isinstance(raw_v, str) and (
                            _DYNAMIC_EXPANSION_RE.search(raw_v) or _NOFORK_CMDSUB_RE.search(raw_v) or "${" in raw_v
                        ):
                            uncertainties.append(ParseUncertainty("dynamic_locale", raw_v[:80]))
                            parse_and_walk(f'echo "{raw_v}"', depth + 1, "locale")
                    for sub in _as_nodes(getattr(part, "parts", None)):
                        walk_word_parts(sub, depth + 1)
                    continue
                elif pkind in {"number", "var"}:
                    for attr in ("value", "text", "name"):
                        raw_v = getattr(part, attr, None)
                        if isinstance(raw_v, str) and (_DYNAMIC_EXPANSION_RE.search(raw_v) or _NOFORK_CMDSUB_RE.search(raw_v)):
                            uncertainties.append(ParseUncertainty(f"dynamic_{pkind}", raw_v[:80]))
                            _extract_embedded_cmdsubs(raw_v, depth + 1, pkind)
                    continue
                elif pkind in {"ansi-c", "escape", "empty"}:
                    continue
                elif pkind == "word" or hasattr(part, "parts"):
                    walk_word_parts(part, depth + 1)
                else:
                    mark_fatal("unrecognized_word_part", f"Unrecognized word part kind: {pkind!r}")

        def walk_redirects(redirects: Any, depth: int, target_exe: str = "", pipe_id: int = -1) -> None:
            for redir in _as_nodes(redirects):
                if not _bump_nodes():
                    return
                rkind = getattr(redir, "kind", "")
                if rkind == "redirect":
                    op = getattr(redir, "op", "") or ""
                    target_word = getattr(redir, "target", None)
                    target_val = getattr(target_word, "value", "") if target_word is not None else ""
                    if target_word is not None:
                        walk_word_parts(target_word, depth)
                    unquoted_target = unquote_bash_word(target_val)
                    # Here-string `<<<` into a shell or python interpreter! (Fixes Mythos `bash <<< 'rm -rf'`)
                    if op == "<<<":
                        if target_exe in _SHELL_NAMES:
                            parse_and_walk(unquoted_target, depth + 1, "herestring", pipe_id)
                        elif _PYTHON_RE.match(target_exe):
                            _record_python_fact(_inspect_python_source(unquoted_target), target_exe)
                        continue
                    if _is_fd_dup(op, target_val):
                        continue
                    is_single_q_redir = len(target_val) >= 2 and target_val[0] == "'" and target_val[-1] == "'" and "'" not in target_val[1:-1]
                    if not is_single_q_redir and _TILDE_DIR_RE.search(target_val):
                        uncertainties.append(ParseUncertainty("tilde_dir_expansion", f"Tilde dir-stack redirect: {target_val[:80]}"))
                    is_dyn = "$" in target_val or "`" in target_val or bool(_GLOB_CHARS_RE.search(unquoted_target))
                    cwds_snap = tuple(possible_cwds)
                    if ">" in op:
                        output_redirects.append((op, unquoted_target))
                        path_accesses.append(
                            PathAccessFact(unquoted_target, "redirect_out", cwd_state[0], target_exe, dynamic=is_dyn, possible_cwds=cwds_snap)
                        )
                    if "<" in op:
                        input_redirects.append((op, unquoted_target))
                        path_accesses.append(
                            PathAccessFact(unquoted_target, "redirect_in", cwd_state[0], target_exe, dynamic=is_dyn, possible_cwds=cwds_snap)
                        )
                elif rkind == "heredoc":
                    quoted = bool(getattr(redir, "quoted", False))
                    content = getattr(redir, "content", "") or ""
                    if not quoted and (_DYNAMIC_EXPANSION_RE.search(content) or _NOFORK_CMDSUB_RE.search(content)):
                        uncertainties.append(
                            ParseUncertainty("unquoted_heredoc_expansion", "Unquoted heredoc contains shell expansion")
                        )
                        if _DYNAMIC_EXPANSION_RE.search(content):
                            _extract_embedded_cmdsubs(content, depth + 1, "heredoc")
                        if _NOFORK_CMDSUB_RE.search(content):
                            _extract_nofork_cmdsubs(content, depth + 1, "heredoc")
                    if target_exe in _SHELL_NAMES:
                        parse_and_walk(content, depth + 1, "heredoc", pipe_id)
                    elif _PYTHON_RE.match(target_exe):
                        _record_python_fact(_inspect_python_source(content), target_exe)

        def handle_simple_command(node: Any, depth: int, origin: str, pipe_id: int) -> None:
            words = _as_nodes(getattr(node, "words", None))
            # FIX Astra P1-3: if a single command exceeds max_ast_nodes (e.g. `rm -rf ./x <2050 args>`),
            # STILL inspect the command head (first 64 words) so deletion DENY dominates over incomplete parse!
            budget_exceeded = not _bump_nodes(len(words))
            scan_words = words[:64] if budget_exceeded else words
            raw_values: list[str] = []
            for w in scan_words:
                if not budget_exceeded:
                    walk_word_parts(w, depth)
                raw_values.append(getattr(w, "value", str(w)))

            env_pairs: list[tuple[str, str]] = []
            idx = 0
            while idx < len(raw_values):
                m = _ENV_ASSIGN_RE.match(raw_values[idx])
                if m and not raw_values[idx].startswith(("'", '"')):
                    k, v = m.group(1), unquote_bash_word(m.group(2))
                    env_pairs.append((k, v))
                    env_assignments_all.append((k, v))
                    idx += 1
                else:
                    break

            cmd_raw = raw_values[idx:]
            if not cmd_raw:
                # FIX Mythos B4: standalone variable assignments (`HOME=/mnt/vault; ...`) are ALWAYS uncertain!
                if env_pairs:
                    uncertainties.append(
                        ParseUncertainty(
                            "standalone_assignment",
                            f"Standalone variable assignment: {', '.join(k for k, _ in env_pairs)}",
                        )
                    )
                walk_redirects(getattr(node, "redirects", None), depth, pipe_id=pipe_id)
                return

            decoded_tokens = tuple(unquote_bash_word(t) for t in cmd_raw)
            exe, raw_exe = _normalize_executable(cmd_raw[0])
            if "$" in cmd_raw[0] or "`" in cmd_raw[0]:
                uncertainties.append(ParseUncertainty("dynamic_executable", f"Dynamic executable: {cmd_raw[0]}"))

            # FIX Mythos B1, B3, N4 & R3: flag unquoted brace expansion & `~+` / `~-` / `~0` tilde dir expansions!
            for raw_t in cmd_raw:
                is_single_quoted = len(raw_t) >= 2 and raw_t[0] == "'" and raw_t[-1] == "'" and "'" not in raw_t[1:-1]
                is_double_quoted = len(raw_t) >= 2 and raw_t[0] == '"' and raw_t[-1] == '"' and '"' not in raw_t[1:-1]
                if not is_single_quoted and not is_double_quoted and _has_brace_expansion(raw_t):
                    uncertainties.append(ParseUncertainty("brace_expansion", f"Unquoted brace expansion: {raw_t[:80]}"))
                if not is_single_quoted and _TILDE_DIR_RE.search(raw_t):
                    uncertainties.append(ParseUncertainty("tilde_dir_expansion", f"Tilde dir-stack expansion: {raw_t[:80]}"))

            # FIX Mythos v0.5.0/v0.5.1: Bash builtins that evaluate quoted array subscripts arithmetically!
            if exe in {"test", "[", "let", "printf", "read", "declare", "typeset"}:
                for raw_t in cmd_raw[1:]:
                    if _DYNAMIC_EXPANSION_RE.search(raw_t) or _NOFORK_CMDSUB_RE.search(raw_t):
                        uncertainties.append(ParseUncertainty("builtin_dynamic_operand", raw_t[:80]))
                        if _DYNAMIC_EXPANSION_RE.search(raw_t):
                            _extract_embedded_cmdsubs(raw_t, depth + 1, exe)
                        if _NOFORK_CMDSUB_RE.search(raw_t):
                            _extract_nofork_cmdsubs(raw_t, depth + 1, exe)

            # Record path accesses for non-flag args (and key=val args) with ALL possible cwds (fixes Astra P0-B!)
            cwds_snap = tuple(possible_cwds)
            for raw_t, dec_t in zip(cmd_raw[1:], decoded_tokens[1:]):
                is_single_quoted = len(raw_t) >= 2 and raw_t[0] == "'" and raw_t[-1] == "'" and "'" not in raw_t[1:-1]
                is_dyn = (not is_single_quoted) and ("$" in raw_t or "`" in raw_t or bool(_GLOB_CHARS_RE.search(dec_t)))
                path_accesses.append(
                    PathAccessFact(dec_t, "arg", cwd_state[0], exe, dynamic=is_dyn, possible_cwds=cwds_snap)
                )

            redir_pairs: list[tuple[str, str]] = []
            for r in _as_nodes(getattr(node, "redirects", None)):
                if getattr(r, "kind", "") == "redirect":
                    tw = getattr(r, "target", None)
                    redir_pairs.append((getattr(r, "op", ""), getattr(tw, "value", "") if tw else ""))

            walk_redirects(getattr(node, "redirects", None), depth, target_exe=exe, pipe_id=pipe_id)

            parsed_cmd = ParsedCommand(
                executable=exe,
                raw_executable=raw_exe,
                tokens=decoded_tokens,
                raw_words=tuple(cmd_raw),
                env_assignments=tuple(env_pairs),
                redirects=tuple(redir_pairs),
                depth=depth,
                origin=origin,
                pipeline_id=pipe_id,
                effective_cwd=cwd_state[0],
                possible_cwds=cwds_snap,
            )
            commands.append(parsed_cmd)

            # FIX Astra P0-B + Mythos N2/N3: track `cd`/`pushd`/`popd` EVERYWHERE (including inside
            # pipelines `{ cd ~; cat ...; } | cat` and loops `for ...; do cat ...; cd ~; done`)!
            if exe in {"cd", "pushd"}:
                if has_compound_construct[0] or pipe_id != -1 or origin != "top":
                    uncertainties.append(ParseUncertainty("conditional_cd", f"Directory change ({exe}) inside compound/list/pipeline"))
                cd_args = [t for t in decoded_tokens[1:] if not t.startswith("-") or t == "-"]
                if not cd_args:
                    home = os.path.expanduser("~")
                    cwd_state[0] = home
                    _add_possible_cwd(home)
                elif cd_args[0] == "-":
                    uncertainties.append(ParseUncertainty("dynamic_cd", f"{exe} - depends on OLDPWD"))
                elif "$" not in cmd_raw[-1] and "`" not in cmd_raw[-1]:
                    tgt = os.path.expanduser(cd_args[0])
                    if os.path.isabs(tgt):
                        cwd_state[0] = tgt
                        _add_possible_cwd(tgt)
                    else:
                        new_candidates: list[str] = []
                        for base in list(possible_cwds):
                            cand = os.path.join(base, tgt) if base else tgt
                            new_candidates.append(cand)
                        if new_candidates:
                            cwd_state[0] = new_candidates[-1]
                            for c in new_candidates:
                                _add_possible_cwd(c)
                else:
                    uncertainties.append(ParseUncertainty("dynamic_cd", f"Dynamic {exe} target: {cd_args[0]}"))
            elif exe == "popd":
                uncertainties.append(ParseUncertainty("dynamic_cd", "popd changes cwd from directory stack"))

            # If a wrapper like `sudo bash <<EOF` has a heredoc attached to the outer command, pass heredocs along!
            outer_heredocs = [r for r in _as_nodes(getattr(node, "redirects", None)) if getattr(r, "kind", "") == "heredoc"]
            _recurse_into_nested(parsed_cmd, depth, pipe_id, outer_heredocs)

        def _recurse_into_nested(cmd: ParsedCommand, depth: int, pipe_id: int, inherited_heredocs: list[Any]) -> None:
            exe = cmd.executable
            toks = cmd.tokens

            if exe == "eval":
                uncertainties.append(ParseUncertainty("eval", "Shell eval cannot be statically greenlit"))
                if len(toks) > 1:
                    parse_and_walk(" ".join(toks[1:]), depth + 1, "eval", pipe_id)
                return

            if exe in _SHELL_NAMES:
                # If inherited heredocs exist (e.g. `sudo bash <<EOF`), scan them as shell!
                for hd in inherited_heredocs:
                    parse_and_walk(getattr(hd, "content", "") or "", depth + 1, "heredoc", pipe_id)
                i = 1
                while i < len(toks):
                    t = toks[i]
                    if t == "--":
                        i += 1
                        break
                    if t in _SHELL_OPT_WITH_ARG:
                        if t in {"--rcfile", "--init-file"}:
                            uncertainties.append(ParseUncertainty("shell_rcfile", f"{exe} {t} loads external script"))
                        i += 2
                        continue
                    if t in {"-c", "-C"} or (t.startswith("-") and not t.startswith("--") and "c" in t[1:]):
                        if i + 1 < len(toks):
                            parse_and_walk(toks[i + 1], depth + 1, "nested_shell", pipe_id)
                        else:
                            uncertainties.append(ParseUncertainty("nested_shell", f"{exe} {t} missing script"))
                        return
                    if t.startswith(("-", "+")):
                        i += 1
                        continue
                    uncertainties.append(ParseUncertainty("external_script", f"{exe} executes script file {t}"))
                    return
                return

            if exe == "env":
                i = 1
                while i < len(toks):
                    t = toks[i]
                    if t in {"-S", "--split-string"}:
                        if i + 1 < len(toks):
                            parse_and_walk(toks[i + 1], depth + 1, "env_split", pipe_id)
                        else:
                            uncertainties.append(ParseUncertainty("env_split", "env -S without argument"))
                        return
                    if t.startswith("--split-string="):
                        parse_and_walk(t.split("=", 1)[1], depth + 1, "env_split", pipe_id)
                        return
                    if t in {"-u", "--unset", "-C", "--chdir"}:
                        if t in {"-C", "--chdir"} and i + 1 < len(toks):
                            ch_tgt = os.path.expanduser(toks[i + 1])
                            if os.path.isabs(ch_tgt):
                                _add_possible_cwd(ch_tgt)
                            elif cwd_state[0]:
                                _add_possible_cwd(os.path.join(cwd_state[0], ch_tgt))
                        i += 2
                        continue
                    if t.startswith("-"):
                        i += 1
                        continue
                    m = _ENV_ASSIGN_RE.match(t)
                    if m:
                        env_assignments_all.append((m.group(1), m.group(2)))
                        i += 1
                        continue
                    if i < len(cmd.raw_words):
                        parse_and_walk(" ".join(cmd.raw_words[i:]), depth + 1, "env_wrapper", pipe_id)
                    return
                return

            if exe in _SIMPLE_WRAPPERS:
                # FIX Mythos v0.2.0 regression: ONLY `command -v`/`command -V` as FIRST arg is a lookup!
                # (`command rm -rf ./src -v` MUST still unwrap and catch `rm -rf ./src`!)
                if exe == "command" and len(toks) >= 2 and toks[1] in {"-v", "-V"}:
                    return
                flags_with_arg = _WRAPPER_FLAGS_WITH_ARG.get(exe, set())
                i = 1
                while i < len(toks):
                    t = toks[i]
                    if t == "--":
                        i += 1
                        break
                    if t in flags_with_arg:
                        if exe in {"strace", "ltrace"} and t == "-o" and i + 1 < len(toks):
                            output_redirects.append((f"{exe}-o", toks[i + 1]))
                            path_accesses.append(PathAccessFact(toks[i + 1], "redirect_out", cwd_state[0], exe, possible_cwds=tuple(possible_cwds)))
                        elif t in {"-D", "--chdir", "--working-directory"} and i + 1 < len(toks):
                            ch_tgt = os.path.expanduser(toks[i + 1])
                            _add_possible_cwd(ch_tgt if os.path.isabs(ch_tgt) else os.path.join(cwd_state[0], ch_tgt))
                        i += 2
                        continue
                    if exe in {"strace", "ltrace"} and t.startswith("-o") and len(t) > 2:
                        output_redirects.append((f"{exe}-o", t[2:]))
                        path_accesses.append(PathAccessFact(t[2:], "redirect_out", cwd_state[0], exe, possible_cwds=tuple(possible_cwds)))
                        i += 1
                        continue
                    if t.startswith("-"):
                        i += 1
                        continue
                    if exe in {"timeout", "chrt"} or (exe == "taskset" and "-c" not in toks[:i]):
                        i += 1
                        break
                    break
                if i < len(cmd.raw_words):
                    inner_exe, _ = _normalize_executable(cmd.raw_words[i])
                    if inherited_heredocs and inner_exe in _SHELL_NAMES:
                        for hd in inherited_heredocs:
                            parse_and_walk(getattr(hd, "content", "") or "", depth + 1, "heredoc", pipe_id)
                    elif inherited_heredocs and _PYTHON_RE.match(inner_exe):
                        for hd in inherited_heredocs:
                            _record_python_fact(_inspect_python_source(getattr(hd, "content", "") or ""), inner_exe)
                    parse_and_walk(" ".join(cmd.raw_words[i:]), depth + 1, f"wrapper:{exe}", pipe_id)
                return

            if exe == "xargs":
                uncertainties.append(ParseUncertainty("xargs_dynamic_args", "xargs constructs arguments from stdin"))
                xargs_flags_with_arg = {"-I", "-L", "-n", "-P", "-s", "-d", "-E", "-a", "--max-args", "--max-procs", "--replace", "--delimiter"}
                i = 1
                while i < len(toks):
                    t = toks[i]
                    if t == "--":
                        i += 1
                        break
                    if t in xargs_flags_with_arg:
                        i += 2
                        continue
                    if t.startswith("-"):
                        i += 1
                        continue
                    break
                if i < len(cmd.raw_words):
                    parse_and_walk(" ".join(cmd.raw_words[i:]), depth + 1, "xargs", pipe_id)
                return

            if _PYTHON_RE.match(exe):
                i = 1
                while i < len(toks):
                    t = toks[i]
                    if t == "-c" and i + 1 < len(toks):
                        _record_python_fact(_inspect_python_source(toks[i + 1]), exe)
                        return
                    if t.startswith("-c") and len(t) > 2:
                        _record_python_fact(_inspect_python_source(t[2:]), exe)
                        return
                    if t in {"-m", "-W", "-X"}:
                        i += 2
                        continue
                    if t.startswith("-"):
                        i += 1
                        continue
                    uncertainties.append(ParseUncertainty("python_script_file", f"Executes Python script {t}"))
                    return
                return

        def _scan_cond_operand(w: Any, depth: int) -> None:
            """FIX Mythos N1: Bash evaluates `[[ 'a[$(cmd)]' -eq 0 ]]` and `[[ -v 'a[$(cmd)]' ]]`
            arithmetically EVEN WHEN SINGLE-QUOTED! Always scan raw operand text for cmdsubs!"""
            walk_word_parts(w, depth)
            raw_val = getattr(w, "value", "")
            if isinstance(raw_val, str) and (
                _DYNAMIC_EXPANSION_RE.search(raw_val) or _NOFORK_CMDSUB_RE.search(raw_val)
            ):
                uncertainties.append(ParseUncertainty("cond_expr_dynamic", raw_val[:80]))
                if _DYNAMIC_EXPANSION_RE.search(raw_val):
                    _extract_embedded_cmdsubs(raw_val, depth + 1, "cond-expr")
                if _NOFORK_CMDSUB_RE.search(raw_val):
                    m_nf = _NOFORK_CMDSUB_RE.search(raw_val)
                    if m_nf:
                        tail = raw_val[m_nf.end() :]
                        end_b = tail.rfind("}")
                        inner = tail[:end_b].strip() if end_b != -1 else tail.strip()
                        if inner:
                            parse_and_walk(inner, depth + 1, "cond-expr")

        def walk_cond_expr(node: Any, depth: int) -> None:
            if node is None:
                return
            if depth > self._max_depth:
                mark_fatal("max_recursion_depth", f"Exceeded depth {self._max_depth} in cond-expr")
                return
            if not _bump_nodes():
                return
            ckind = getattr(node, "kind", "")
            if ckind == "binary-test":
                for f in ("left", "right"):
                    w = getattr(node, f, None)
                    if w is not None:
                        _scan_cond_operand(w, depth)
            elif ckind == "unary-test":
                w = getattr(node, "operand", None)
                if w is not None:
                    _scan_cond_operand(w, depth)
            elif ckind in {"cond-and", "cond-or"}:
                walk_cond_expr(getattr(node, "left", None), depth + 1)
                walk_cond_expr(getattr(node, "right", None), depth + 1)
            elif ckind in {"cond-not", "cond-paren"}:
                walk_cond_expr(getattr(node, "operand", None) or getattr(node, "inner", None) or getattr(node, "expr", None), depth + 1)
            elif ckind == "word":
                _scan_cond_operand(node, depth)
            else:
                mark_fatal("unrecognized_cond_node", f"Unrecognized cond node: {ckind!r}")

        def walk_node(node: Any, depth: int, origin: str, pipe_id: int = -1) -> None:
            if depth > self._max_depth:
                mark_fatal("max_recursion_depth", f"Exceeded depth {self._max_depth} at {origin}")
                return
            if not _bump_nodes():
                return
            kind = getattr(node, "kind", "")
            if kind == "command":
                handle_simple_command(node, depth, origin, pipe_id)
            elif kind == "list":
                for part in _as_nodes(getattr(node, "parts", None)):
                    if getattr(part, "kind", "") != "operator":
                        walk_node(part, depth, "list", pipe_id)
            elif kind == "pipeline":
                pipeline_counter[0] += 1
                cur_pipe = pipeline_counter[0]
                for c in _as_nodes(getattr(node, "commands", None)):
                    if getattr(c, "kind", "") == "pipe-both":
                        continue
                    walk_node(c, depth, "pipeline", cur_pipe)
            elif kind in {"subshell", "brace-group"}:
                has_compound_construct[0] = True
                saved_cwd = cwd_state[0]
                saved_possible = list(possible_cwds)
                for body in _as_nodes(getattr(node, "body", None) or getattr(node, "commands", None)):
                    walk_node(body, depth + 1, kind, pipe_id)
                walk_redirects(getattr(node, "redirects", None), depth, pipe_id=pipe_id)
                if kind == "subshell":
                    cwd_state[0] = saved_cwd
                    possible_cwds[:] = saved_possible
            elif kind == "if":
                has_compound_construct[0] = True
                for field_name in ("condition", "then_body", "else_body"):
                    for sub in _as_nodes(getattr(node, field_name, None)):
                        walk_node(sub, depth + 1, "if", pipe_id)
                for branch in _as_nodes(getattr(node, "branches", None)):
                    for field_name in ("condition", "body"):
                        for sub in _as_nodes(getattr(branch, field_name, None)):
                            walk_node(sub, depth + 1, "if", pipe_id)
                walk_redirects(getattr(node, "redirects", None), depth, pipe_id=pipe_id)
            elif kind in {"for", "while", "until", "select"}:
                has_compound_construct[0] = True
                loop_words = _as_nodes(getattr(node, "words", None))
                # FIX Astra v0.5.0 Regression #3b: on oversized loop word list (`for i in <2060 words>; do rm -rf ...`),
                # mark `max_ast_nodes` fatal AND STILL inspect the loop body so DENY dominates over FORCE_ASK!
                loop_overflow = not _bump_nodes(len(loop_words))
                for w in (loop_words[:32] if loop_overflow else loop_words):
                    if not loop_overflow:
                        walk_word_parts(w, depth)
                # Always preserve at least 64 nodes of budget to inspect loop body for DENY laws
                # (covers both 2,060-word overflow AND 2,047-word near-boundary loops!).
                saved_counter = node_counter[0]
                if node_counter[0] > self._max_nodes - 64:
                    node_counter[0] = max(0, self._max_nodes - 64)
                for field_name in ("condition", "body"):
                    for sub in _as_nodes(getattr(node, field_name, None)):
                        walk_node(sub, depth + 1, kind, pipe_id)
                if saved_counter > self._max_nodes:
                    node_counter[0] = saved_counter
                walk_redirects(getattr(node, "redirects", None), depth, pipe_id=pipe_id)
            elif kind == "for-arith":
                has_compound_construct[0] = True
                # FIX Astra P1-1: Parable emits `for-arith` with `.init`, `.cond`, `.incr`!
                for field_name in ("init", "cond", "incr", "step"):
                    val = getattr(node, field_name, None)
                    if isinstance(val, str) and _DYNAMIC_EXPANSION_RE.search(val):
                        uncertainties.append(ParseUncertainty("dynamic_for_arith", val[:80]))
                        _extract_embedded_cmdsubs(val, depth + 1, "for-arith")
                for sub in _as_nodes(getattr(node, "body", None)):
                    walk_node(sub, depth + 1, "for-arith", pipe_id)
                walk_redirects(getattr(node, "redirects", None), depth, pipe_id=pipe_id)
            elif kind == "case":
                has_compound_construct[0] = True
                w = getattr(node, "word", None)
                if w is not None:
                    walk_word_parts(w, depth)
                for pat in _as_nodes(getattr(node, "patterns", None)):
                    pat_str = getattr(pat, "pattern", None)
                    if isinstance(pat_str, str) and _DYNAMIC_EXPANSION_RE.search(pat_str):
                        uncertainties.append(ParseUncertainty("dynamic_case_pattern", pat_str[:80]))
                        _extract_embedded_cmdsubs(pat_str, depth + 1, "case")
                    elif not isinstance(pat_str, str) and pat_str:
                        for pw in _as_nodes(pat_str):
                            walk_word_parts(pw, depth)
                    for sub in _as_nodes(getattr(pat, "body", None)):
                        walk_node(sub, depth + 1, "case", pipe_id)
                walk_redirects(getattr(node, "redirects", None), depth, pipe_id=pipe_id)
            elif kind in {"negation", "time"}:
                # FIX Mythos F1: Negation & Time store `.pipeline`, NOT `.command`!
                for sub in _as_nodes(getattr(node, "pipeline", None) or getattr(node, "command", None)):
                    walk_node(sub, depth, kind, pipe_id)
            elif kind == "coproc":
                has_compound_construct[0] = True
                for sub in _as_nodes(getattr(node, "command", None) or getattr(node, "body", None)):
                    walk_node(sub, depth + 1, "coproc", pipe_id)
            elif kind == "function":
                has_compound_construct[0] = True
                uncertainties.append(ParseUncertainty("function_def", "Function definition in command"))
                for sub in _as_nodes(getattr(node, "body", None)):
                    walk_node(sub, depth + 1, "function", pipe_id)
            elif kind == "arith-cmd":
                has_compound_construct[0] = True
                # FIX Astra P1-1: Parable emits `arith-cmd`!
                walk_arith_expr(getattr(node, "expression", None), depth, "arith-cmd")
                walk_redirects(getattr(node, "redirects", None), depth, pipe_id=pipe_id)
            elif kind == "cond-expr":
                has_compound_construct[0] = True
                # FIX Astra P1-1: Parable emits `cond-expr`!
                walk_cond_expr(getattr(node, "body", None), depth)
                walk_redirects(getattr(node, "redirects", None), depth, pipe_id=pipe_id)
            elif kind in {"operator", "comment", "empty", "pipe-both"}:
                return
            else:
                mark_fatal("unrecognized_ast_node", f"Unrecognized node kind: {kind!r}")

        parse_and_walk(command_line, depth=0, origin="top", pipe_id=-1)

        has_fatal = any(u.fatal for u in uncertainties)
        parse_err = next((u.detail for u in uncertainties if u.kind == "parse_error"), None)
        if parse_err:
            completeness = ParseCompleteness.FAILED
        elif has_fatal:
            completeness = ParseCompleteness.INCOMPLETE
        else:
            completeness = ParseCompleteness.COMPLETE

        return ParseFact(
            raw_command=command_line,
            completeness=completeness,
            commands=tuple(commands),
            python_scripts=tuple(py_scripts),
            path_accesses=tuple(path_accesses),
            uncertainties=tuple(uncertainties),
            output_redirects=tuple(output_redirects),
            input_redirects=tuple(input_redirects),
            env_assignments=tuple(env_assignments_all),
            all_possible_cwds=tuple(all_seen_cwds),
            has_compound_construct=has_compound_construct[0],
            parse_error=parse_err,
        )
