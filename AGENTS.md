# AGENTS.md — Coding Agent Guide for `solward-lockgate`

Read this before modifying anything in `/mnt/work/AI/solward-lockgate`. For the full security & architectural "why", see [`docs/DESIGN_RATIONALE.md`](docs/DESIGN_RATIONALE.md).

---

## 1. Repository Map

```text
policy.default.toml                     # Repo-root copy (MUST stay byte-identical to src/lockgate/policy.default.toml!)
pyproject.toml                          # Zero runtime deps; packages policy.default.toml + lockgate-hook-supervisor.sh
src/lockgate/
  __init__.py                           # __version__ (keep synced with pyproject.toml & policy.default.toml)
  types.py                              # Pure data contracts (ParseFact, LawVerdict, JudgeHypothesis, ScopedGrant, FinalDecision)
  ports.py                              # Protocol interfaces ONLY (HostPort, ParserPort, LawPort, ContextPort, JudgePort, ReceiptPort)
  config.py                             # Strict TOML parser & bounds validator (ZERO hidden code defaults!)
  engine.py                             # Pure pipeline orchestrator (Stage 1a -> Grants -> Stage 1b -> Stage 2 -> Receipts)
  composition.py                        # Single composition root wiring concrete adapters
  cli.py                                # Entrypoint (`hook`, `explain`, `check`, `harvest`, `replay`, `suggest`, `grant`, `init`)
  harvest.py                            # Multi-harness JSONL harvester, replay bench, and safe suggestion filter
  policy.default.toml                   # Packaged default policy contract
  lockgate-hook-supervisor.sh           # Independent zero-Python POSIX /bin/sh fail-closed supervisor (copied to ~/.config/solward-lockgate/ by `init`)
  adapters/
    parser_parable.py                   # Purely observational Bash AST (vendored Parable) + Python ast.parse() extractor
    law_engine.py                       # Stage 1a hard laws + Stage 1b structural greenlist
    judge_hydrogen.py                   # Stage 2 CLI judges (`claude_cli`, `agy_cli`, `fail_ask`, `allow_passthrough`, `always_allow`)
    hosts.py                            # Host adapters (`agy`, `claude`, `pi`) with strict schema & absolute-cwd checks
    context_transcript.py               # Bounded EOF-seeking REFERENCE_ONLY transcript tail (restricted to trusted agent dirs)
    receipt_jsonl.py                    # Append-only 0600 JSONL receipts + secret redaction
  vendor/
    parable.py                          # Vendored MIT Parable Bash AST parser (do NOT hand-edit casually)
tests/
  test_negative_controls.py             # Arch checks, Parable node coverage, strict config, Astra/Mythos regression suites
  test_pipeline_and_hosts.py            # Supervisor subprocess tests, SIGALRM watchdog, import guard, grants, hosts, harvest/replay
skills/lockgate-onboard/SKILL.md        # Interactive onboarding & policy tuning skill
docs/DESIGN_RATIONALE.md                # Full "why" behind every design & security decision
```

---

## 2. Hard Invariants (Never Violate These)

1. **Ports isolation:** `types.py`, `ports.py`, `config.py`, and `engine.py` MUST NEVER import `lockgate.adapters.*`. Verified by `test_core_modules_do_not_import_adapters`.
2. **Zero hidden code defaults:** Every tunable belongs in `policy.default.toml` and is strictly validated in `config.py`. Never silently fall back to hardcoded defaults on missing/unknown keys, and NEVER load repo-local config files (`.lockgate`, `.dippy`, etc.).
3. **Fail-closed `hook` mode (`agy` fails open on errors!):** In `hook` mode, EVERY failure (import error, argparse error, `--help`, `ConfigError`, `SIGALRM` watchdog, crash, invalid JSON, timeout) MUST still exit `0` with valid host JSON (`{"decision": "force_ask", ...}` for `agy`).
4. **Identical dual policy blobs:** `policy.default.toml` and `src/lockgate/policy.default.toml` MUST remain byte-for-byte identical (`diff -u policy.default.toml src/lockgate/policy.default.toml` must exit `0`).
5. **Recursion guard never skips Stage 1:** `LOCKGATE_CLASSIFIER_ACTIVE=1` disables *further* Stage 2 judge recursion only. It must NEVER bypass Stage 1 parsing, laws, or receipts.
6. **Fault-detecting controls only:** Every negative control in `cli.py:_build_check_controls()` and `tests/test_negative_controls.py` runs against `AlwaysAllowProbeJudge` and asserts **zero judge calls**. Never test Stage 1 laws against a `fail_ask` judge (that masks leaks!).
7. **Pinned non-editable install:** Live host installations use a pinned non-editable venv (`~/.local/share/solward-lockgate/venv`) and a persistent supervisor copy outside the venv (`~/.config/solward-lockgate/lockgate-hook-supervisor.sh`). After editing the repo, nothing changes live until you explicitly reinstall the venv and re-run `lockgate init --force` (if supervisor changed).

---

## 3. Non-Obvious Load-Bearing Subtleties ("Do Not Accidentally Break")

If you refactor any of these areas, read the exact reason they are written this way first:

- **`_is_fd_dup` (`parser_parable.py`):** Parable emits `ls 2>&1` as `op='2>'`, `target='&1'` (unquoted) and `echo ok > '&1'` as `op='>'`, `target="'&1'"` (quoted). You MUST check for quote characters BEFORE stripping quotes, otherwise either `ls 2>&1` breaks on the greenlist OR `echo ok > '&1'` bypasses write protection.
- **`os.open` before `*.open` (`parser_parable.py`):** In `_inspect_python_source`, `os.open` MUST be matched before generic `resolved.endswith(".open")` (which handles `Path(...).open('w')`), otherwise `os.open('file', os.O_WRONLY | os.O_CREAT)` gets shadowed because its mode is an integer bitmask, not `'w'`.
- **Oversized command & loop `DENY` dominance (`parser_parable.py` + `law_engine.py`):** Incomplete/overflowed parses must NOT early-return `FORCE_ASK` before running Stage 1 deletion laws, and oversized `for` loops / commands must still inspect their body/head (with bounded 64-node headroom) so `rm -rf` still produces `DENY`.
- **POSIX symlink resolution order (`law_engine.py`):** Never call `os.path.normpath` before `os.path.realpath` (`link/../new.txt` must follow `link` BEFORE collapsing `..`). And ONLY call `os.path.realpath` on absolute paths — calling it on relative paths with `cwd=""` silently resolves against Lockgate's own process cwd!
- **Why `[[` is NOT in `has_raw_expansion_syntax` (`law_engine.py`):** Parable already sets `fact.has_compound_construct=True` for real `[[ ... ]]` conditionals. Keeping `[[` out of the raw substring list preserves instant greenlist for POSIX regexes like `grep '[[:space:]]' README.md`.
- **`rg -t` vs GNU `grep -T` (`law_engine.py`):** `-t`/`-T` take an argument in `rg`, while `-T` in GNU `grep` is a boolean flag (`--initial-tab`). Don't unify them carelessly!
- **Supervisor capture file & `jq -s` (`lockgate-hook-supervisor.sh`):** Never switch back to `OUT=$(timeout ...)` (a descendant holding stdout hangs the subshell pipe past the 25s host timeout), and never drop `-s` / `length == 1` from `jq` (otherwise two JSON objects on one line `{} {}` pass validation and make `agy` fail open).
- **Timeout ladder (`config.py`, `policy.default.toml`, `lockgate-hook-supervisor.sh`, `cli.py`):** Keep `judge.timeout_seconds (14)` < `hook_deadline_seconds (19)` < `supervisor (20 + 1 = 21)` < `hooks.json host timeout (25)`.
- **Lazy `_build_check_controls()` (`cli.py`):** Module-level references to `DecisionKind`/`Provenance` in `cli.py` would crash the `_IMPORT_ERROR` fail-closed guard with `NameError` before `main()` runs. Keep control construction inside `_build_check_controls()`.
- **Linear `_has_brace_expansion` (`parser_parable.py`):** Never replace it with a regex like `\{[^}]*(?:,|\.\.)[^}]*\}` — that triggers cubic ReDoS on unclosed `{,` tokens.

---

## 4. Verification & Reinstall Commands

Run these from `/mnt/work/AI/solward-lockgate` after any code change:

```bash
# 1. Verify dual policy blobs are byte-identical
diff -u policy.default.toml src/lockgate/policy.default.toml

# 2. Run full unit + adversarial regression test suite (26 tests, 0 warnings)
PYTHONPATH=src python3 -m unittest discover -s tests -v

# 3. Run built-in fault-detecting controls against AlwaysAllowProbeJudge (91 controls)
PYTHONPATH=src python3 -m lockgate.cli check --policy src/lockgate/policy.default.toml

# 4. Verify live Stage 2 claude_cli judge (~3s, stripped env, strict envelope)
PYTHONPATH=src python3 -m lockgate.cli explain "mv old_experiment _archive/old_experiment" \
  --cwd /mnt/work/AI/sample-project \
  --policy src/lockgate/policy.default.toml \
  --live-judge
```

To upgrade the pinned live installation after a reviewed release (ask the operator first):

```bash
uv pip install --python ~/.local/share/solward-lockgate/venv/bin/python --reinstall /mnt/work/AI/solward-lockgate
# If lockgate-hook-supervisor.sh changed, copy the updated supervisor to ~/.config/solward-lockgate/ (0700):
install -m 0700 src/lockgate/lockgate-hook-supervisor.sh ~/.config/solward-lockgate/lockgate-hook-supervisor.sh
~/.local/bin/lockgate check
```

## 5. Safety Boundaries for Agents Working Here
- Never touch `~/.gemini/config/hooks.json`, `~/.claude/settings.json`, or `/mnt/vault` without explicit operator approval.
- Never write persistent artifacts or worktrees in `/tmp`.
- Never weaken a negative control or test to make a refactor pass; if a check changes, explain the security/UX invariant and retain full regression coverage.
