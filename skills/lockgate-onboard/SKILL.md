---
name: lockgate-onboard
description: >-
  Onboard and tailor Solward Lockgate (`policy.toml`) for any AI coding harness
  (`agy`, Claude Code, `pi`, Codex). Crawls existing JSONL session logs via
  `lockgate harvest` to learn real command patterns and preview impact, OR
  interviews the operator slot-by-slot until every required policy contract key
  is explicitly satisfied and passes `lockgate check`.
---

# Solward Lockgate — Agentic Onboarding & Policy Calibration Skill

Use this skill when setting up `solward-lockgate` for a new user, a new machine, or a new coding harness (`agy`, Claude Code, `pi`), or when refining `policy.toml` from accumulated receipts.

## Core Rules
- **Never guess silently:** Every key in `policy.toml` is required (zero hidden code defaults). If a slot is undecided, ask the operator directly in plain text.
- **Never auto-mutate `~/.gemini/config/hooks.json` or `~/.claude/settings.json`** without showing the exact diff/snippet and getting operator confirmation.
- **Evidence before edits:** Always run `lockgate harvest` (or `lockgate replay`) before proposing greenlist expansions so the operator sees real counts and example commands.

---

## Procedure

### Step 1: Discover Existing Session History
Check which JSONL transcript directories exist on the machine (read-only):
- **Antigravity CLI (`agy`):** `~/.gemini/antigravity-cli/brain/` (`transcript.jsonl`)
- **Claude Code:** `~/.claude/projects/` (`*.jsonl`)
- **Pi:** `~/.pi/` (`*.jsonl`)
- **Codex:** `~/.codex/sessions/` (`*.jsonl`)
- **Existing Lockgate receipts:** `~/.config/solward-lockgate/receipts.jsonl`

Ask the operator which log locations (if any) they want crawled.

### Step 2A: If History Exists — Harvest & Replay
Run:
```bash
lockgate harvest <chosen-log-paths...> --policy ~/.config/solward-lockgate/policy.toml
```
*(If `~/.config/solward-lockgate/policy.toml` does not exist yet, omit `--policy` to baseline against `policy.default.toml`.)*

Present a concise summary to the operator:
1. Total commands replayed and bucket breakdown (`greenlit_allow`, `hard_law_deny`, `hard_law_force_ask`, `escalate_to_judge`).
2. Every sample in `hard_law_deny` and `hard_law_force_ask` — verify none are false positives on the operator's real workflow.
3. Top recurring prefixes in `gray_area_clusters` — ask which ones belong in `greenlist.extra_allowed_prefixes` (fast <15ms allow) vs. which should stay on Stage 2 LLM review.

### Step 2B: If No History Exists (or For Remaining Unsatisfied Slots) — Interactive Contract Interview
Walk through every required policy contract slot in plain text until explicitly answered:

1. **Deletion & Archiving Law (`[laws].recursive_delete_action`, `block_tmp_deletes`, `recursive_delete_reason`)**:
   - Should recursive deletes (`rm -rf`, `find -delete`, `git clean -fd`, `shutil.rmtree`) be **`deny`** (steering the agent to archive to `_archive/`) or **`force_ask`**?
   - Should `/tmp/<subpath>` deletes also be blocked?
2. **Git History Rewrite Law (`[laws].git_history_rewrite_action`)**:
   - Should `git push --force*` / `reset --hard` / `rebase` / `filter-repo` / `commit --amend` be **`force_ask`** or **`deny`**?
3. **Sensitive Paths (`[laws].sensitive_paths`, `sensitive_path_action`)**:
   - Which extra paths on this machine must always require approval (e.g. `/mnt/vault`, kubeconfigs, prod `.env` paths, model weights)?
4. **Stage 2 Gray-Area Judge (`[judge].provider`, `model`, `effort`, `shadow_provider`, `min_allow_confidence`, `policy_guidance`)**:
   - Use **`claude_cli`** (default: `opus` at `effort = "low"`, zero session clutter), **`agy_cli`** (`claude-opus-5-5-low` or `gemini-4-hydrogen-low` on Antigravity quota), **`fail_ask`** (pure deterministic offline), or **`allow_passthrough`**?
   - Want to run a candidate model in **`shadow_provider`** mode first to compare disagreements in `receipts.jsonl`?
5. **Receipt Logging (`[receipts].scope`)**:
   - Keep `non_trivial` (logs laws, judge calls, and shadow diffs; skips routine `ls`/`git status`), `blocked`, or `none`?

### Step 3: Write Policy, Validate, and Re-Replay
1. Write `~/.config/solward-lockgate/policy.toml` with an incremented `policy_version`.
2. Run:
   ```bash
   lockgate check --policy ~/.config/solward-lockgate/policy.toml
   ```
   Confirm **both** strict schema validation and all negative-control checks pass.
3. If history existed, re-run `lockgate harvest` (or `lockgate replay`) with the updated policy and show the before/after delta.

### Step 4: Wire the Host Hook (With Operator Confirmation)
Show the exact hook registration block for the target harness (`lockgate init` prints the `agy` block for `~/.gemini/config/hooks.json`) and confirm before editing any host config file.
