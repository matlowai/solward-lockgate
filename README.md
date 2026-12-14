# Solward Lockgate (`matlowai/solward-lockgate`)

Composable, contract-driven `PreToolUse` security and approval gate for AI coding agents (**Antigravity `agy`**, **Claude Code**, **Pi**, and others).

Zero runtime pip dependencies — pure Python 3.11+ stdlib (`tomllib`, `ast`) plus vendored MIT [`Parable`](https://github.com/ldayton/Parable) for full Bash AST parsing.

## Why Lockgate?

Built after auditing `destructive_command_guard`, `cc-safety-net`, and `Dippy` line by line and applying Solward's composability discipline:

1. **Meaning separation (`types.py`)**: Pure parse observations (`ParseFact`), non-overridable deterministic invariants (`LawVerdict`), probabilistic LLM judgments (`JudgeHypothesis`), and expiring user consent (`ScopedGrant`) are distinct types. An LLM hypothesis can never override a hard law, and untrusted repo files can never weaken user policy.
2. **Narrow ports + one composition root (`ports.py`, `composition.py`)**: `HostPort`, `ParserPort`, `LawPort`, `ContextPort`, `JudgePort`, and `ReceiptPort` keep the core engine host-agnostic and trivially testable.
3. **Zero hidden code defaults (`config.py`, `policy.default.toml`)**: Every knob lives in `policy.toml`. Missing or unknown keys raise `ConfigError` and fail closed to `force_ask`.
4. **3-stage execution**:
   - **Stage 1a (Hard Laws, <15 ms):** Hardened `Parable` AST walker + Python `ast.parse()` catches recursive deletes (`rm -rf`, `rm -r -f`, `find -delete`, `git clean -fd`, `shutil.rmtree`), git history rewrites (`push --force*`, `reset --hard`, `rebase`, `filter-repo`, `commit --amend`, `branch -D`), sensitive paths (`/mnt/vault`, `~/.ssh`, `.env`, `~/.gemini`), and shell evasion traps (`bash -c '...' -h`, `$(( $(...) ))`, `${x[$(...)]}`, `1>`, `LD_PRELOAD`, `git -c core.fsmonitor=...`, `git clean -fd -- -n`).
   - **Stage 1b (Audited Greenlist, <15 ms):** Commands with zero uncertainties, zero file redirects, and all subcommands on the tight greenlist return instant `allow`.
   - **Stage 2 (Configurable LLM Judge + Shadow Mode):** Only the remaining gray area escalates to `JudgePort` — defaulting to **`claude_cli`** (`opus` at `effort = "low"`, `--tools ""`, `--no-session-persistence`) or swappable in one line of `policy.toml` to **`agy_cli`** (`claude-opus-5-5-low` / `gemini-4-hydrogen-low`), **`fail_ask`**, or **`allow_passthrough`**, with `LOCKGATE_CLASSIFIER_ACTIVE=1` recursion guard, bounded `REFERENCE_ONLY` transcript tail, strict JSON schema, and inner timeout fail-closed. Supports running a candidate judge in `shadow_provider` mode without affecting live decisions.
5. **History harvesting & replay (`harvest`, `replay`, `skills/lockgate-onboard/SKILL.md`)**: Crawl existing `agy` / Claude Code / `pi` / Codex JSONL logs to replay past commands against `policy.toml` and surface recurring greenlist candidates — or use the onboarding skill to interview unsatisfied policy slots interactively.

## Quickstart (Pinned Non-Editable Install Recommended)

Install into an isolated, non-editable venv (using `uv`, or a standard `pip` environment with build isolation enabled) so edits in your working checkout never affect the live security gate:

```bash
git clone https://github.com/matlowai/solward-lockgate.git
cd solward-lockgate

uv venv ~/.local/share/solward-lockgate/venv
uv pip install --python ~/.local/share/solward-lockgate/venv/bin/python .
ln -sf ~/.local/share/solward-lockgate/venv/bin/lockgate ~/.local/bin/lockgate

# Create ~/.config/solward-lockgate/policy.toml (0600) and print the supervised agy hooks.json snippet
lockgate init

# Validate schema + run built-in fault-detecting negative-control suite
lockgate check
```

*(Note on latency: in-process evaluation takes ~0.1–0.3 ms; full cold Python subprocess hook startup is ~75–80 ms on this hardware. `lockgate init` wraps the worker inside the zero-Python POSIX `/bin/sh` fail-closed supervisor `lockgate-hook-supervisor.sh` so crashes, missing modules, or timeouts still emit valid fail-closed JSON with exit code 0.)*

```bash
# Trace any command offline
lockgate explain "git push --force-with-lease origin main"
lockgate explain "ls -la && git status"

# Crawl your real agy / Claude Code JSONL transcripts and preview impact
lockgate harvest ~/.gemini/antigravity-cli/brain/ ~/.claude/projects/

# Replay recorded receipts against a candidate policy.toml
lockgate replay ~/.config/solward-lockgate/receipts.jsonl --policy ./policy.candidate.toml
```

## Running Tests

```bash
cd solward-lockgate
PYTHONPATH=src python3 -m unittest discover -s tests -v
PYTHONPATH=src python3 -m lockgate.cli check --policy src/lockgate/policy.default.toml
```

## Documentation & Notes

- **Why every piece exists (human-readable rationale, threat model, UX tradeoffs, audit history):** [`docs/DESIGN_RATIONALE.md`](docs/DESIGN_RATIONALE.md)
- **Coding agent handbook (repo map, hard invariants, non-obvious pitfalls, verify/upgrade commands):** [`AGENTS.md`](AGENTS.md) and [`CLAUDE.md`](CLAUDE.md)
- **Interactive onboarding & policy-tuning skill:** [`skills/lockgate-onboard/SKILL.md`](skills/lockgate-onboard/SKILL.md)

## Host Behavior Note (`agy` vs Claude Code)

- In `agy`, `{"decision": "allow"}` defers to `agy`'s own permission mode, whereas `deny` and `force_ask` enforce unconditionally. To get Claude-Code-style "auto-approve routine dev work, only pause for git rewrites / sensitive paths / deletes", run `agy` in a permissive/auto mode with Lockgate enforcing `deny` + `force_ask` via `~/.gemini/config/hooks.json` (and restart `agy` after editing `hooks.json`).
- `lockgate init` copies `lockgate-hook-supervisor.sh` (`0700`) outside the venv into `~/.config/solward-lockgate/` so upgrading or recreating the venv never breaks hook startup.
