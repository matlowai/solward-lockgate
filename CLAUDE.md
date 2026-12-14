# CLAUDE.md — Solward Lockgate

Start by reading [`AGENTS.md`](AGENTS.md) (repo map, hard invariants, load-bearing subtleties, and verification commands) and [`docs/DESIGN_RATIONALE.md`](docs/DESIGN_RATIONALE.md) (full design "why" and audit history through `v0.5.2`).

## Key Things to Know Immediately

1. **Architecture:** Zero-dependency Python 3.11+ `PreToolUse` security gate using vendored MIT Parable (`src/lockgate/vendor/parable.py`) + Python `ast.parse()`, strict typed ports (`ports.py`), a single composition root (`composition.py`), and zero hidden code defaults (`policy.default.toml` === `src/lockgate/policy.default.toml`).
2. **Host failure model:** Antigravity (`agy`) user hooks **fail open** on non-zero exit, invalid JSON, or timeouts. Every error path in `hook` mode AND the independent POSIX `/bin/sh` supervisor (`src/lockgate/lockgate-hook-supervisor.sh`, installed to `~/.config/solward-lockgate/`) must emit single-document fail-closed JSON with exit `0`.
3. **Testing rule:** Never test Stage 1 laws against `fail_ask` — always run `PYTHONPATH=src python3 -m unittest discover -s tests -v` and `PYTHONPATH=src python3 -m lockgate.cli check --policy src/lockgate/policy.default.toml`, which use `AlwaysAllowProbeJudge` to expose any Stage 1 leak immediately.
4. **Live install is pinned & separate:** Editing this checkout does NOT change `~/.local/share/solward-lockgate/venv` or `~/.config/solward-lockgate/`. Do not modify host hook configs or operator-protected secret directories without explicit operator approval.
5. **Version sync:** Whenever cutting a release, keep `pyproject.toml`, `src/lockgate/__init__.py`, `policy.default.toml`, and `src/lockgate/policy.default.toml` in sync.
