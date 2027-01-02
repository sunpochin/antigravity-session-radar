<!-- 檔案用途：本工具的協作憲法與防膨脹邊界；所在層：根目錄；主要關聯：CONTRIBUTING.md、TECHNICAL.md、scripts/resume_paused.py。 -->
# Agent & Contributor Constitution (`AGENTS.md`)

Read [TECHNICAL.md](TECHNICAL.md) and only the modules relevant to your task before editing code.

## Core Architecture Invariants（不可退讓的底線）

- **Zero external dependencies**: Production `scripts/` and `tests/` must use the Python 3.9+ standard library only.
- **SSRF-hardened loopback RPC**: Every `ConversationService` call must pass `validate_loopback_url()` (`127.0.0.1` / `::1` only) and block HTTP redirects via `_NoRedirectHandler`. Never print, log, or leak `ANTIGRAVITY_CSRF_TOKEN`.
- **`O(1)` `< 1 ms` non-blocking hook contract**: `scripts/auto_archive_hook.py` must perform only a single-file `stat` check on ordinary non-handoff turns with zero spawns, zero RPCs, and zero `git` calls, returning strict protojson (`{"decision":"stop"}` on `Stop`, `{}` on `SessionStart`).
- **Fail closed on safety gates**: Protect `BLOCKED_GATE`, `WAITING_USER`, `STALLED_LOOP`, `DRIFTED_WORKTREE`, worktree collisions, and malformed RPC / JSON / path inputs. Bulk `--resume --include-waiting` only accepts explicit Tier-2 EOF-contract `WAITING_USER` sessions, never heuristic-only guesses.
- **Zero-PII local state & synthetic tests**: Persist any local state using hashed keys, `0o600` permissions, `O_NOFOLLOW`, and atomic `mkstemp` + `os.replace`. Use 100% synthetic data in `tests/` (never real home paths, UUIDs, tokens, or transcripts).
- **Conventions & Layer SSOT**: Use concise Traditional Chinese file-purpose headers and why-not-what comments. Preserve the `agy-session-radar` install path and plugin ID for hook compatibility. Defer PR delivery/review gates to [`sunpochin/reviewlatch`](https://github.com/sunpochin/reviewlatch) (Layer 3 SSOT).

## Anti-Bloat Guardrails（不應該膨脹的邊界 — Mandatory Review Gate）

- **Freeze Tier-3 natural-language regex & homoglyph arms race**: Tier 1 (RPC/JSONL structural events) and Tier 2 (explicit EOF contract `<!-- radar-state:{"v":1,...} -->`) are authoritative. Do **NOT** add new bilingual phrasing regexes, negation heuristics, Unicode homoglyph mappings, or multi-round NL adversarial red-team test waves to `scripts/radar_text_hygiene.py`. When deterministic terminal state classification is needed, emit the Tier-2 EOF contract instead. Only real-world P0 safety regressions not solvable by Tier 2 may touch Tier 3, with explicit justification in the PR.
- **No hot-path subprocess or unbounded disk-state creep**: Default `--scan` MUST execute zero external subprocesses (no `git`, `gh`, `reviewlatch`) and stay `< 200 ms`. `scripts/auto_archive_hook.py` MUST NOT spawn background workers, RPC calls, or `git` on ordinary non-handoff `Stop` turns. Do NOT add new persistent per-session baseline/cache directories (especially raw `{cid}.json` files or raw workspace paths) when existing immutable anchors or stateless checks suffice.
- **Single source of truth across modules (no copy-paste parallel logic)**: Do NOT duplicate transcript parsing, anchor loaders, git-ref readers, or classifier trees across `resume_paused.py`, `radar_explain.py`, `radar_circuit_breaker.py`, etc. Reuse or extract shared helpers.
- **Restraint on CLI flags, modules & peripheral surfaces**: Before adding a new `scripts/radar_*.py` module, new CLI flag, new dashboard/HTML/SVG view, or cross-host feature, prove why an existing module/flag cannot absorb it and why it belongs in Layer 2 (session continuity) rather than Layer 1 (`agent-verification-skills`) or Layer 3 (`reviewlatch`).
- **Mandatory anti-bloat review checklist**: Any PR modifying `scripts/radar_text_hygiene.py`, `scripts/auto_archive_hook.py`, `scripts/hook_adapter.py`, `scripts/radar_html.py`, or adding `> 300` net production LOC or new CLI flags MUST answer in the PR description:
  1. Why can't this use a structured contract instead of heuristics?
  2. Does it add subprocesses or I/O to default `--scan` or `Stop` hooks?
  3. Can existing code be reused or deleted instead of adding a parallel path?

## Workflow & Verification

- Work on a task branch scoped to an agreed issue; preserve unrelated work.
- Run `python3 -m py_compile scripts/*.py tests/*.py`, `python3 scripts/demo.py`, and `PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s tests -p "test_*.py" -v`, and report exact outputs in the PR.
- Never claim live IDE hook or real merge behavior was verified when only mocks/offline tests ran.
- Do not merge, tag, or publish without explicit user authorization covering that action.
