<!-- 檔案用途：開源貢獻指南與 AI 輔助 PR 把關規範；所在層：根目錄；主要關聯：README.md、README.zh-TW.md、TECHNICAL.md、tests/。 -->
# Contributing to Antigravity Session Radar

Thank you for helping keep multi-window agent sessions reliable and deterministic! Antigravity Session Radar has **zero external dependencies** (Python 3.9+ standard library only) and runs its full offline test suite without a live Antigravity instance or credentials.

## Quick Start

1. Ensure Python 3.9+ is installed.
2. Fork and clone the repository, then run the synthetic demo and unit tests:
   ```sh
   python3 scripts/demo.py
   python3 -m unittest discover -s tests -p "test_*.py" -v
   ```
3. Read [AGENTS.md](AGENTS.md) and [TECHNICAL.md](TECHNICAL.md), then only the modules relevant to your change.

## Core Architecture Rules (Must Keep)

See [AGENTS.md](AGENTS.md) for the full constitution and mandatory **Anti-Bloat Guardrails**. Highlights:

- **Zero external dependencies**: Production code (`scripts/resume_paused.py`, `scripts/auto_archive_hook.py`, `scripts/demo.py`) and tests must use the Python 3.9+ standard library only.
- **SSRF-hardened loopback RPC**: Any call to `ConversationService` must pass `validate_loopback_url()` (`127.0.0.1` / `::1` only) and block HTTP redirects via `_NoRedirectHandler`. Never print or leak `ANTIGRAVITY_CSRF_TOKEN`.
- **`O(1)` `< 1 ms` hook contract**: `scripts/auto_archive_hook.py` must return strict Antigravity protojson immediately (`{"decision":"stop"}` on `Stop`, `{}` on `SessionStart`) without blocking conversation teardown or spawning workers/git on non-handoff turns.
- **Synthetic test data only**: Never commit personal home paths, real workspace names, real conversation IDs, or real `.jsonl` transcripts. Use `tempfile.TemporaryDirectory()`, `example`, and synthetic fixtures (see [docs/CLASSIFIER_GOLDEN_CORPUS.md](docs/CLASSIFIER_GOLDEN_CORPUS.md) when adding classifier or lineage regression cases).
- **Why-not-what comments**: Explain non-obvious design decisions, invariants, and edge-case traps with concise Traditional Chinese comments.

## AI-Assisted Contributions

**AI-assisted PRs must be disclosed, verified locally, and scoped to an agreed issue.**

- Disclose which AI tools or models were used in your PR description.
- Run `python3 scripts/demo.py` and `python3 -m unittest discover -s tests -p "test_*.py" -v` locally on your final commit and report the exact output.
- Keep changes tightly scoped to an agreed issue—avoid drive-by refactors, speculative abstractions, or unrequested edits.

## Pull Request Checklist

- [ ] Work on a feature branch off `main`.
- [ ] Run `python3 scripts/demo.py` and `python3 -m unittest discover -s tests -p "test_*.py" -v` after your final edit.
- [ ] Explain **why** in your PR description and include synthetic test coverage for any behavior change.
- [ ] Confirm [AGENTS.md](AGENTS.md) anti-bloat guardrails (answer the 3-item checklist if touching Tier-3 hygiene, hooks, HTML, new CLI flags, or `> 300` net production LOC).
- [ ] Disclose any AI assistance and confirm the PR is scoped to an agreed issue.
