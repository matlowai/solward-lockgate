# Solward Lockgate — Design Rationale ("Why Every Piece Exists")

This document explains **why** `solward-lockgate` is built the way it is: the threat model, the prior-art lessons, the Solward architectural invariants, the security-vs-UX tradeoffs, and the concrete bug classes eliminated across the `v0.1.0` → `v0.5.2` adversarial hardening rounds (reviewed independently by GPT-6.3-Astra and Claude Mythos 5.2).

---

## 1. The Operator Goal & Threat Model

The operator wants an AI coding agent workflow that feels **fast and un-naggy** (similar to Claude Code's auto-classifier) while enforcing three non-negotiable guardrails:

1. **Block recursive/bulk deletion (`DENY`):** Steer agents to archive into `_archive/` instead of running `rm -rf`, `find -delete`, `git clean -fd`, `git rm -r`, `rsync --delete`, Python `shutil.rmtree`, or Node `fs.rmSync`.
2. **Slow down on git history/ref/working-tree rewrites & sensitive paths (`FORCE_ASK`):** Require explicit operator approval for `git push --force*`, `git reset`, `git rebase`, `git commit --amend`, `git branch -D/-d/-M/-m`, `git checkout --`, `git restore`, `git update-ref`, `git symbolic-ref`, and any read/write touching credentials, vaults, agent hook configs, or Lockgate's own source/policy.
3. **Auto-approve routine dev work without nagging:** Pure read-only inspection returns in `<1 ms` in-process (Stage 1b greenlist). Gray-area commands (`mv`, `cp`, builds, tests, normal `git commit`, compound scripts) escalate to a fast, isolated Stage 2 LLM judge (~3s with `claude_cli` Opus `low`).

### Why `agy`'s host contract shaped the whole design

Antigravity (`agy`) user/workspace `PreToolUse` hooks **fail open** on:
- non-zero exit codes,
- empty stdout,
- malformed JSON or unrecognized `decision` values,
- timeouts.

And `agy`'s `{"decision": "allow"}` defers to `agy`'s own permission mode (it does not override a prompt if `agy` itself wants to ask), whereas `deny` and `force_ask` enforce unconditionally even when `agy` runs in yolo / skip-permissions mode.

**Consequence:** Lockgate is designed to pair with a permissive host mode while acting as an authoritative **fail-closed** gate — every crash, bad config, parser overflow, broken import, or timeout MUST still exit `0` with valid `{"decision": "force_ask", "reason": "..."}`.

---

## 2. Prior-Art Audit: What We Took & What We Rejected

Before writing Lockgate, we audited three open-source agent safety hooks line by line:
- `destructive_command_guard` (v0.18.1)
- `cc-safety-net` (v2.9.6)
- `Dippy` (v0.2.7)

| Lesson from prior art | How Lockgate applies it |
|---|---|
| Regex-only command scanners miss quoting, wrappers, subshells, and nested interpreters (`r''m -rf`, `bash -c`, `$(( $(...) ))`, `env -S`). | Vendored MIT **Parable** Bash AST parser + Python `ast.parse()` for inline `python -c`/heredocs. |
| Repo-local config files (`.dippy`, `.lockgate`, `.cc-safety-net`) let an untrusted repo weaken the user's security policy. | **Never loaded.** Policy lives strictly in user-owned `~/.config/solward-lockgate/policy.toml` (`0600`). |
| Skipping `/tmp` deletes globally allows `mv /etc /tmp/x && rm -rf /tmp/x` laundering. | Cross-segment `/tmp` staging detection disables `/tmp` delete exemptions whenever the same command stages into `/tmp`. |
| Returning on the first violation lets a scoped grant for `git rebase` launder `git rebase && cat ~/.ssh/id_ed25519`. | Law engine collects **ALL** violations across every subcommand, redirect, env var, and Python script; every violation must be independently discharged. |
| Allowing an LLM classifier to override hard laws turns prompt injection into `rm -rf`. | Strict meaning separation: Stage 1 hard laws are deterministic and non-overridable by Stage 2. |

---

## 3. Solward Composability Invariants

Lockgate applies Solward's composability discipline directly to authorization:

1. **Meaning Separation (`src/lockgate/types.py`):**
   - `ParseFact` + `ParseCompleteness` (`COMPLETE` | `INCOMPLETE` | `FAILED`) — pure shell/Python observation, **zero** policy decisions.
   - `LawVerdict` + `tuple[LawViolation, ...]` — deterministic invariants from `policy.toml`.
   - `JudgeHypothesis` — untrusted probabilistic classification from Stage 2.
   - `ScopedGrant` — explicit, finite-TTL, scope-bound user consent (disabled by default).
   - `FinalDecision` + `DecisionReceipt` — immutable verdict with provenance (`hard_law`, `greenlist`, `llm_hypothesis`, `scoped_grant`, `fail_closed`, `recursion_guard`, `host_passthrough`).

2. **Narrow Ports + One Composition Root (`ports.py`, `composition.py`):**
   - Core modules (`types.py`, `ports.py`, `config.py`, `engine.py`) **never** import `lockgate.adapters.*`. This is enforced by an AST unit test (`test_core_modules_do_not_import_adapters`).
   - All concrete wiring lives in `composition.py`, making it trivial to swap `AlwaysAllowProbeJudge` for fault-detecting tests or swap `claude_cli` ↔ `agy_cli` ↔ `fail_ask` via config.

3. **Zero Hidden Code Defaults (`config.py`, `policy.default.toml`):**
   - Every policy tunable lives in `policy.toml` (validated strictly for exact keys, types, enums, and bounds).
   - Missing, unknown, or out-of-range keys raise `ConfigError` and fail closed to `force_ask`.
   - `policy.default.toml` (repo root) and `src/lockgate/policy.default.toml` (packaged resource) are kept byte-identical so wheel installs never drift from the repo.

4. **Fault-Detecting Negative Controls (`lockgate check`):**
   - Every security control runs against **`AlwaysAllowProbeJudge`**, asserting exact `DecisionKind`, `HARD_LAW`/`FAIL_CLOSED` provenance, deciding node prefix, AND **zero calls to the judge**.
   - Why? Under a `fail_ask` judge, a broken Stage 1 law still produces `force_ask` and looks green! With `AlwaysAllowProbeJudge`, any Stage 1 leak immediately flips to `ALLOW` and fails loudly. A meta-test injects a broken law engine to prove `run_check_controls` catches it.

---

## 4. Why Each Hardening Layer Exists

### 4.1 Independent Zero-Python POSIX Supervisor (`lockgate-hook-supervisor.sh`)
- **Why in-process `try/except BaseException` + `SIGALRM` isn't enough:** If Python fails to start, the venv is deleted/upgraded, the worker exits abruptly (e.g., `SIGKILL` or `exit 7`), or prints multi-line/invalid JSON, `agy` fails **open**.
- **Why copied outside the venv:** `lockgate init` installs a `0700` copy at `~/.config/solward-lockgate/lockgate-hook-supervisor.sh` (inside `sensitive_paths`) so running `uv venv --clear` during an upgrade cannot break `/bin/sh` execution.
- **Why private temp-file stdout instead of `OUT=$(timeout ...)`:** Command-substitution pipes wait until every descendant closes stdout; a backgrounded descendant could hold the pipe past the 25s host timeout. Redirecting to a `0600` temp file (`mktemp` + `trap rm EXIT`) lets the supervisor return immediately (~0.1s) when the worker exits or is killed.
- **Why `jq -s -e 'length == 1 and ...'`:** Plain `jq -e` accepts a stream of multiple JSON objects on one line (`{} {}`), which `agy` rejects as invalid JSON (failing open). Slurping (`-s`) enforces a single JSON document matching the exact host schema (with `python3 -I -S` + duplicate-key rejection fallback if `jq` is absent).
- **Why timeouts are strictly staggered:**
  - `judge.timeout_seconds = 14`
  - `engine.hook_deadline_seconds = 19` (enforced in `[4, 19]` by `config.py`, backed by `SIGALRM`)
  - `supervisor = 20s + 1s kill grace` (max `21s`)
  - `hooks.json host timeout = 25s`
  - If `timeout` is missing from `PATH`, the supervisor fails closed immediately instead of running unbounded.

### 4.2 Parser Completeness & Deletion Dominance (`parser_parable.py`)
- **100% Parable node-kind accounting:** A unit test extracts every node kind declared in `vendor/parable.py` and asserts it is in `HANDLED_PARABLE_KINDS`. Unrecognized nodes trigger `ParseCompleteness.INCOMPLETE` → fail closed.
- **Why raw-text & semantic scans sit alongside AST walking:** Parable represents several Bash constructs in non-obvious ways:
  - `Negation` / `Time` store `.pipeline` (not `.command`).
  - `Array` stores `.elements`.
  - Quoted arithmetic expressions (`$((1 + "$(cmd)"))`) appear as `ArithNumber("$(cmd)")`.
  - Bash 5.3 no-fork command substitutions (`${ cmd; }` / `${|cmd;}`) appear as `ParamExpansion` with leading whitespace/`|` and flags split across `param`/`op`/`arg`/`pattern`/`replacement`.
  - Locale strings (`$"..."`) store text in `.content`.
  - `[[ 'a[$(cmd)]' -eq 0 ]]`, `test -v 'a[$(cmd)]'`, `let`, `printf -v`, `read`, `declare`, `typeset` evaluate quoted array subscripts arithmetically in Bash.
- **Why deletion `DENY` runs BEFORE incomplete-parse `FORCE_ASK`:** Otherwise an attacker or buggy command like `rm -rf ./src && python3 -c '('` or `for i in <2060 words>; do rm -rf ./src; done` would downgrade a hard `DENY` into a `FORCE_ASK`. Oversized commands and loop lists still scan their head/body with a bounded 64-node headroom so `DENY` always dominates.
- **Why `_has_brace_expansion` is linear `O(n)`:** Our original regex `\{[^}]*(?:,|\.\.)[^}]*\}` suffered cubic `O(n^3)` ReDoS on 10KB of unclosed `{,` tokens (21s → `SIGALRM`). The stack-based linear scanner handles the same input in `0.10s`.
- **Why `_is_fd_dup` checks quotes BEFORE unquoting:** Parable emits `ls 2>&1` as `op='2>'`, `target='&1'` (unquoted) and `echo ok > '&1'` as `op='>'`, `target="'&1'"` (quoted). Checking for quotes before recognizing `&1` keeps `ls 2>&1` on the greenlist while catching `echo ok > '&1'` as a literal file write.

### 4.3 Path Resolution, `possible_cwds`, and `sensitive_paths` vs. `write_protected_paths` (`law_engine.py`)
- **POSIX symlink-first resolution (before `..`):** Calling `os.path.normpath` before `os.path.realpath` lexically collapses `link/../new.txt` before following `link -> <protected>/nested`. Lockgate joins raw path + `cwd` without `normpath` first, then runs `os.path.realpath` (only when absolute, so empty `cwd` never silently resolves against Lockgate's own process cwd!).
- **`all_possible_cwds` accumulation:** A command like `cd ~; false && cd /tmp; cat .config/solward-lockgate/policy.toml`, `{ cd ~; cat .ssh/id_ed25519; } | cat`, or `for i in 1 2; do cat .ssh/id_ed25519; cd ~; done` can execute `cat` under initial, intermediate, or later-iteration working directories. Accumulating every candidate `cd` target across the command catches all of them deterministically.
- **Special path aliases:** `/proc/self/cwd` and `/proc/thread-self/cwd` (even with repeated slashes `//proc//self/cwd`) are resolved against the **command's** `cwd`, never Lockgate's own process cwd; Bash directory-stack tildes (`~+`, `~-`, `~0`, `~00`) are expanded and flagged.
- **Split between `sensitive_paths` (read+write) and `write_protected_paths` (write/mutate only):** Putting a local Lockgate checkout in read+write `sensitive_paths` blocked every benign `git status` / `ls` while working inside Lockgate itself. Splitting read-sensitive paths (`~/.ssh`, `~/.aws`, `~/.config/solward-lockgate`, `.env`, and any operator-added vaults) from write-protected paths (`~/.local/share/solward-lockgate`, shell RC files, and any operator-added local checkout) protects Lockgate's code from tampering without breaking local read/dev commands.

### 4.4 Structural Greenlist Discipline & UX Tradeoffs (`law_engine.py`)
Early audit rounds kept discovering new greenlist bypasses one by one because the greenlist approved whatever the parser didn't flag. In `v0.5.0`–`v0.5.2`, we switched to **structural preconditions**:
- **Never greenlist** if:
  - `BypassSandbox=True`
  - `cwd` is missing or non-absolute
  - Any compound construct (`for`, `if`, `{ ...; }`, `( ... )`, `[[ ]]`, `(( ))`) appears
  - Any `cd`/`pushd`/`popd` appears
  - Raw text contains `$(`, `` ` ``, `${`, `$((`, `<(`, `>(`
  - Any path starts with `/proc/` or `/dev/fd/`
  - Any argument is an ancestor of a sensitive path
- **Strict read-only flag allowlists** on `grep`, `jq`, `diff`, `file`, `date`, `hostname`, `git branch`, `git tag`, `git remote`, `git symbolic-ref` (plus rejecting `import`/`include`/`modulemeta` in `jq` filters and rejecting `git -C`/`--git-dir`/`--ext-diff`/`--no-index`).
- **Deliberate UX preservation:**
  - `[[` is intentionally **omitted** from the raw-text expansion check because Parable already sets `has_compound_construct=True` on real `[[ ... ]]` conditionals — this keeps POSIX character classes like `grep '[[:space:]]' README.md` on the instant `<1 ms` greenlist.
  - `ls 2>&1`, `grep -rn TODO src/`, `jq -r '.name' package.json`, `diff -u a.txt b.txt`, and `git status` all stay instant greenlist (verified by explicit UX regression tests).
  - Commands like `cd src && ls` or `wc -l src/*.py` escalate to Stage 2 (~3s auto-approve with Opus `low`, zero operator prompt) rather than risking cwd/glob greenlist bypasses.

### 4.5 Stage 2 Judge Selection & Isolation (`judge_hydrogen.py`)
- **Why `claude_cli` (`opus` / `low`) is the default:** Local Linux benchmarks measured `claude -p --model opus --effort low` at **3.0–3.2s** (faster than `agy` headless `claude-opus-5-5-low` at `5.8s` and `gemini-4-hydrogen-low` at `6.2s`), with explicit `--tools ""`, `--strict-mcp-config --mcp-config '{"mcpServers":{}}'`, and `--no-session-persistence` (zero tool surface, zero saved session clutter).
- **Defense in depth for the child subprocess:**
  - Prompt sent via `stdin` (never argv / `ps`), wrapped in per-call random `<UNTRUSTED_DATA_nonce>` fences, with inline secrets (`sk-*`, `ghp_*`, `Bearer`, `password=`, `--token`, `--access-key=`) redacted beforehand.
  - Stripped child environment (drops unrelated AWS/GitHub/DB tokens) + `LOCKGATE_CLASSIFIER_ACTIVE=1` recursion guard.
  - **Recursion guard invariant:** `LOCKGATE_CLASSIFIER_ACTIVE=1` disables *further* Stage 2 recursion only — it **never** disables Stage 1 hard laws, and denies undecided child tool calls.
  - Empty, owner-owned, non-symlink `neutral_cwd` (`0700`); fails closed if tampered with or non-empty.
  - Provider-aware outer JSON envelope validation + duplicate JSON key rejection (`object_pairs_hook`) + strict 3-key `structured_output` schema (`decision`, finite `confidence` in `[0,1]`, non-empty `reason`).

### 4.6 Scoped Grants (`engine.py`, `cli.py`)
- Disabled by default (`grants.path = ""`).
- When enabled, grants are finite-TTL (`<= 30d`), `fcntl.flock`-locked atomic `0600` writes, scoped to `cwd:<abs>` or `conversation:<id>` (wildcards and global grants rejected).
- Never override `non_overridable` laws (deletes, sensitive paths, env vars) or `BypassSandbox=True`.
- Require all candidate cwds of the violated command inside `cwd:` scope, reject any leading env assignments (`GIT_DIR`, `GIT_SEQUENCE_EDITOR`), reject `git rebase` execution/strategy flags (`-x`, `-ix`, `--ex*`, `-s`, `-r`, `-X`), require exact token match for push/branch/tag/ref grants, and require all other subcommands in the command line to satisfy the full `structurally_greenlistable` preconditions.

---

## 5. Hardening Changelog Summary (`v0.1.0` → `v0.5.2`)

- **`v0.1.0`:** Initial Solward ports-and-adapters implementation, Parable vendoring, `harvest`/`replay`/`suggest`/`grant`/`init`/`check`.
- **`v0.2.0` (`c5eda2d`):** Closed Round 1 P0/P1 findings from GPT-6.3-Astra (`xhigh`) and Claude Mythos 5.2 (recursion guard never skips Stage 1; per-violation grant evaluation; `Negation`/`Time`/`.elements` AST fixes; `bash -o`/`<<<`/redirects/`cd` tracking; fault-detecting `AlwaysAllowProbeJudge` controls).
- **`v0.3.0` (`a7888b3`):** Closed Mythos Round 2 blockers B1–B9 (`command rm -rf ... -v` regression, `SIGALRM` watchdog, stripped judge child env, ancestor scans, GNU unique-prefix flags, split `sensitive_paths` vs `write_protected_paths`).
- **`v0.3.1` (`911c8a4`):** Closed Mythos CONDITIONAL-GO items (failed/skipped `cd`, bare/relative ancestor scans, lazy `_CHECK_CONTROLS` import guard) and replaced ReDoS-prone `_BRACE_EXPANSION_RE` with linear `O(n)` `_has_brace_expansion`.
- **`v0.4.0` (`d4e665e`):** Closed Astra Round 2 P0-A..P0-F & P1s (`ArithNumber` cmdsub inspection, `possible_cwds`, POSIX symlink-first resolution before `..`, attached short-option path scanning, dynamic redirect non-exemption on `echo`, independent POSIX `/bin/sh` supervisor, parser depth/node budgets, deletion dominance over incomplete parses, strict judge envelope & secret redaction, `uv venv` packaging).
- **`v0.5.0` (`169cfd7`):** Structural greenlist discipline (refusing compound constructs, `cd`, raw expansions, missing/relative `cwd`, sensitive ancestors), Bash 5.3 `${ cmd; }` reconstruction, `locale.content`, `[[ ]]` raw operand scanning (Mythos N1–N7), supervisor moved outside venv into `~/.config/solward-lockgate/` with `jq` validation and `20s+1s` deadline (`hook_deadline_seconds = 19`).
- **`v0.5.1` (`c95e142`):** Strict flag allowlists on `grep`/`jq`/`diff`, quoted fd-dup fix, `os.open` & oversized `for`-loop `DENY` dominance fixes, supervisor `jq -s` single-document check + private temp-file stdout (no descendant pipe hang), duplicate JSON key rejection, trusted transcript roots, restored `grep '[[:space:]]'` UX.
- **`v0.5.2` (`afad8e6`):** Restored genuine `ls 2>&1` greenlist while keeping `echo ok > '&1'` blocked, fixed `rg -t` vs GNU `grep -T`, multi-digit `~00` & `//proc//self/cwd`, `jq` `import`/`include`/`modulemeta`, `let`/`printf`/`read`/`declare`/`typeset` quoted subscripts, `2,047`-word near-boundary loop `DENY` dominance, and `git rebase -r`/`-X` grant exclusions (`26/26` unit tests, `91/91` fault-detecting controls).
