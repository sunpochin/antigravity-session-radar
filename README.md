<!-- 檔案用途：公開專案入口、效能基準與快速開始；所在層：根目錄；主要關聯：README.zh-TW.md、TECHNICAL.md、plugin.json。 -->
# Antigravity Session Radar

[![CI](https://github.com/sunpochin/antigravity-session-radar/actions/workflows/ci.yml/badge.svg)](https://github.com/sunpochin/antigravity-session-radar/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**Sub-second deterministic discovery, safety-gated parallel resume, and `O(1)` auto-archiving for multi-window Antigravity sessions.**

[繁體中文](README.zh-TW.md) · [Constitution](AGENTS.md) · [Technical Architecture](TECHNICAL.md) · [Skill Specification](skills/resume-paused/SKILL.md) · [Contributing](CONTRIBUTING.md)

When running parallel coding agents across multiple repositories and handoff chains in Google Antigravity, asking an LLM agent to *"find and resume all paused conversations"* natively degrades into an `O(N²)` multi-turn hunt across `ListConversations`, raw `.jsonl` transcripts, and handoff anchor directories.

In real multi-project workloads (80+ active/historical sessions across 6+ generations of context handoffs), an LLM-driven audit took **35 tool turns, 13.5 minutes of wall-clock latency, and ~5.12M cumulative input tokens**.

**Antigravity Session Radar** replaces multi-turn LLM transcript hunting with a zero-dependency deterministic Python state machine and an `O(1)` detached lifecycle hook:

| Metric | Naive Multi-Turn LLM Hunt | Antigravity Session Radar | Improvement |
| --- | --- | --- | --- |
| Discovery latency | ~13.5 min (810 s) | **~0.1 s (102–295 ms)** | **~8,000× faster** |
| LLM turns for discovery | ~35 turns | **1 tool call (0 LLM search turns)** | **35× fewer turns** |
| Cumulative discovery tokens | ~5.12M input tokens | **0 discovery tokens** (< 2 KB Markdown summary) | **~100% eliminated** |
| Superseded parent cleanup | Manual sidebar archiving | **Automatic `< 1 ms` `Stop` / `SessionStart` hook** | Zero sidebar clutter |

<p align="center">
  <img src="assets/hero-radar-flow.svg" alt="Antigravity Session Radar architecture and multi-turn LLM hunt comparison" width="100%" />
</p>

## Try it in 30 seconds

<p align="center">
  <img src="assets/radar-demo.gif" alt="Antigravity Session Radar offline 65-session terminal demo" width="100%" />
</p>

Requires Python 3.9+ (standard library only — **zero external dependencies**). No live Antigravity instance or credentials are needed for the synthetic benchmark and test suite:

```sh
git clone https://github.com/sunpochin/antigravity-session-radar.git
cd antigravity-session-radar
python3 scripts/demo.py
python3 -m unittest discover -s tests -p "test_*.py" -v
```

`scripts/demo.py` synthesizes a multi-project workspace with 65 conversations across handoff lineages and prints the live Markdown radar classification and safe auto-resume target selection in milliseconds.

## Deterministic 6-State Session Classifier

Every non-superseded leaf conversation within `--max-age-hours` (default `72`) is classified deterministically from loopback `ConversationService` state, JSONL transcript tail events, and optional [Compaction Guard](https://github.com/Riho-He/antigravity-compaction-guard) relay metadata:

| State | Meaning | Auto-Resumed by `--resume`? |
| --- | --- | --- |
| `PAUSED_UNSTARTED` | Created or handed off (`--mode idle`), never executed a planner step | **Yes** |
| `PAUSED_INTERRUPTED` | Stopped mid-turn (tool result, error, or empty reply without final `PLANNER_RESPONSE:DONE`) | **Yes** |
| `PAUSED_PENDING_RELAY` | Interrupted mid-transaction during context handoff | **Yes** |
| `WAITING_USER` | Ended on an explicit user choice (`Option A / B`) or question | **Protected** (bulk `--include-waiting` allows explicit Tier-2 EOF-contract `WAITING_USER` only; or target via `--cid <prefix> --prompt "..."`) |
| `BLOCKED_GATE` | Stopped at a human/review/release safety gate (extensible via `AGY_SESSION_RADAR_EXTRA_GATE_REGEX`) | **Protected** (requires explicit human action; `--cid <prefix> --cross-vendor-review --prompt "..."` attaches the opt-in continuation hint — see [ReviewLatch](https://github.com/sunpochin/reviewlatch) as the SSOT for PR delivery & cross-vendor review gates) |
| `RUNNING` / `DONE` | Currently executing or cleanly completed | Skipped |

## Security & Operational Guardrails

- **SSRF-Hardened Loopback RPC**: `validate_loopback_url()` parses and verifies `ipaddress.ip_address(...).is_loopback` (`127.0.0.1` / `::1`) and blocks all HTTP redirects (`_NoRedirectHandler`), ensuring `ANTIGRAVITY_CSRF_TOKEN` can never leak to non-loopback endpoints.
- **Tier-2 EOF State Contract (`parse_eof_state_contract()`) & Anti-Bloat Constitution ([AGENTS.md](AGENTS.md))**: After `PLANNER_RESPONSE:DONE` (and in idle Section 5), an optional trailing HTML comment (`<!-- radar-state:{"v":1,"state":"DONE|WAITING_USER|BLOCKED_GATE","reason":"short_code","gate":null|"gate_name"} -->`) outside code fences takes precedence over frozen Tier-3 natural-language heuristics. Bulk `--resume --include-waiting` fails closed on heuristic-only `WAITING_USER` sessions, and `AGENTS.md` freezes further Tier-3 regex/homoglyph expansion.
- **Worktree Collision Guard, Pre-Resume Drift Guard & Atomic Dispatch Locks (`radar_guardrails.py`)**: `--scan` flags `⚠️同目錄衝突` (`worktree_conflicts`) when active leaves or running subagents share a git worktree (still zero subprocesses on default `--scan`); `--resume` holds back `CONFLICT_RUNNING_WORKTREE` / `CONFLICT_SHARED_WORKTREE`, guards live dispatches with OS-level `SourceDispatchLock` & `WorktreeDispatchLock` (`--dispatch-cooldown-sec`, default `30`s), and runs a read-only post-lock Git drift check (`DRIFTED_WORKTREE` via existing anchor `Base Commit`/`Branch` and post-pause commit/`mtime`, overridable only for a single explicit `--cid <prefix>` via `--inject-git-delta` or `--allow-drift`).
- **Deterministic Priority Ordering & Launch Throttling (`radar_scheduler.py`)**: `--resume` orders targets deterministically (`PAUSED_PENDING_RELAY` > `PAUSED_INTERRUPTED` > `PAUSED_UNSTARTED` > `WAITING_USER` > `BLOCKED_GATE`, tie-broken by `update_epoch` descending then `cid`), supports batch capping via `--max-resume <int>` (`0` = unlimited; excess reported in `skipped` as `MAX_RESUME_CAP`), bounds worker concurrency via `--max-workers <int>` (default `6`, clamped `1..16`), and paces worker submissions monotonically via `--stagger-ms <float>` (`0..300000`, `0` sleep during `--dry-run`).
- **Resume Retry Budget & `STALLED_LOOP` Circuit Breaker (`radar_circuit_breaker.py`)**: Walks `.relays`, `.bindings`, and `resumed-from:<cid>` ancestor edges to count consecutive unprogressed auto-resumes (`PAUSED_*` generations with zero new human `USER_EXPLICIT` messages). Surfaces `retry_depth` and `STALLED_LOOP` in `--scan` / `--json`, protects bulk `--resume` by skipping with `skipped_reason="RETRY_BUDGET_EXCEEDED"` once retries reach `--max-retries <int>` (default `3`; `0` disables), and allows explicit single-target recovery via `--cid <prefix> --allow-stalled-loop`.
- **Adversarially Hardened Classifier (270 Adversarial Cases, 0% Leakage)**: Tested across 3 waves of Red-Blue co-evolution covering fence/code spoofing, gate push-down, bilingual negation/interrogative traps, Section-5 idle anchors, and Unicode/homoglyph perturbations (see [Adversarial Benchmark](docs/ADVERSARIAL_CLASSIFIER_BENCHMARK.md); frozen against further Tier-3 expansion per [AGENTS.md](AGENTS.md)).
- **Lineage Deduplication**: Collapses superseded ancestor sessions via both `Compaction Guard` (`.relays` / `.bindings`, when installed) and native `resumed-from:<cid>` / `lineage:<id>` tags—while preserving any parent where the user sent a newer message after `max(relay.created_at, child.last_user_epoch)` or any branch still actively `RUNNING`.
- **Read-Only Rule Trace & Lineage DAG Visualizer (`radar_explain.py`)**: `--explain <cid_or_prefix>` prints a redacted, step-by-step trace of the 6-state classifier and supersession/reactivation checks (failing closed on ambiguous prefixes via `AmbiguousCidError`), while `--tree` renders multi-generation handoff DAGs (`.relays`, `.bindings`, `resumed-from:`, `lineage:`) with explicit retention annotations for non-archived parents and active forks.
- **`O(1)` `< 1 ms` Detached Auto-Archiver**: `auto_archive_hook.py` performs a single-file `stat` check on `Stop` and `SessionStart`, returning strict Antigravity protojson immediately (`{"decision":"stop"}` on `Stop`, `{}` on `SessionStart`) while a detached worker waits for the superseded parent to become `RUN_STATE_IDLE` and verifies child existence before setting `archived=true`.
- **Zero-PII State Transition Diff & Read-Only Watch (`radar_watch.py`)**: `--since-last` diffs the live scan against an atomic `0o600` snapshot (`~/.antigravity-anchors/.radar-state.json`, overrideable via `AGY_SESSION_RADAR_STATE_FILE`) storing only `(cid, category, run_state, step_count, project_id, update_epoch)`—zero prompts, titles, or file paths on disk—and highlights `RUNNING -> BLOCKED_GATE`, `RUNNING -> WAITING_USER`, `RUNNING -> PAUSED_INTERRUPTED`, `RUNNING -> DONE`, `NEW`, and `DISAPPEARED_OR_ARCHIVED` transitions; `--watch <seconds>` (with optional `--max-iterations <int>`) streams read-only transition deltas or heartbeats in Markdown or line-delimited JSON (`--json`).
- **Privacy-Safe Local Operational Telemetry (`radar_telemetry.py`, `--stats`)**: Records zero-PII numeric/enum operational counters in `0o600` `~/.antigravity-anchors/.radar-telemetry.jsonl` (bounded to `2,000` events / `512 KB`; overrideable via `AGY_SESSION_RADAR_TELEMETRY_FILE`, disabled on `--dry-run` or `AGY_SESSION_RADAR_NO_TELEMETRY=1`) and summarizes scan latency `p50`/`p95`, sessions recovered, parents archived, guardrail saves, and modeled discovery tokens avoided via `--stats` (`--stats-days 7` / `30`, `--json`).
- **Graceful Degradation**: Works seamlessly with or without `Compaction Guard`; falls back automatically to native `ConversationService/CreateConversation` with `resumed-from:<cid>` lineage tags.

## Installation (Antigravity Plugin or Standalone Skill)

### Option A: Native Antigravity Plugin (Recommended)

```sh
./scripts/install.sh --plugin
```

Installs `plugin.json`, `hooks.json` (`Stop` + `SessionStart` auto-archiver), `skills/resume-paused/SKILL.md`, and `scripts/` under `~/.gemini/config/plugins/agy-session-radar` *(directory name intentionally preserved for backward compatibility with existing installed hooks)*.

### Option B: Standalone Global Skill

```sh
./scripts/install.sh --standalone
```

## CLI Usage Inside Antigravity

```sh
# 1. Read-only sub-second radar scan
python3 ~/.gemini/config/plugins/agy-session-radar/scripts/resume_paused.py --scan

# 1b. Mobile brief mode (<=15 lines: running / review / blocked + one-click resume command)
python3 ~/.gemini/config/plugins/agy-session-radar/scripts/resume_paused.py --scan --mobile

# 1c. Highlight state transitions since the last snapshot (or stream periodic read-only deltas / NDJSON)
python3 ~/.gemini/config/plugins/agy-session-radar/scripts/resume_paused.py --scan --since-last
python3 ~/.gemini/config/plugins/agy-session-radar/scripts/resume_paused.py --watch 10 --json

# 1d. Scan two projects and preview resuming just one
python3 ~/.gemini/config/plugins/agy-session-radar/scripts/resume_paused.py --scan --project example --project tools
python3 ~/.gemini/config/plugins/agy-session-radar/scripts/resume_paused.py --resume --project example --dry-run

# 2. Preview parallel resume actions without spawning sessions
python3 ~/.gemini/config/plugins/agy-session-radar/scripts/resume_paused.py --resume --dry-run

# 3. Resume all safe PAUSED_* leaf sessions in parallel (and auto-archive replaced IDLE sources)
python3 ~/.gemini/config/plugins/agy-session-radar/scripts/resume_paused.py --resume

# 3b. Priority-capped & staggered resume (top 4 targets, max 2 workers, 250 ms launch spacing)
python3 ~/.gemini/config/plugins/agy-session-radar/scripts/resume_paused.py \
  --resume --max-resume 4 --max-workers 2 --stagger-ms 250

# 4. Resume a specific WAITING_USER session with an explicit decision
python3 ~/.gemini/config/plugins/agy-session-radar/scripts/resume_paused.py \
  --resume --cid 9c15d883 --prompt "Proceed with Option A (SQLite WAL) and run unit tests."

# 5. Resume a specific BLOCKED_GATE session with explicit human authorization (PR review & fallback rules live in sunpochin/reviewlatch)
python3 ~/.gemini/config/plugins/agy-session-radar/scripts/resume_paused.py \
  --resume --cid a1b2c3d4 --cross-vendor-review --prompt "Continue fixing and re-reviewing"

# 5b. Explicitly override a STALLED_LOOP session after fixing its broken environment
python3 ~/.gemini/config/plugins/agy-session-radar/scripts/resume_paused.py \
  --resume --cid deadbeef --allow-stalled-loop --prompt "Environment credentials restored; retry now."

# 6. Optional cross-layer telemetry (git freshness, Compaction Guard .state-v4, PR status) & fleet SVG / interactive HTML export
python3 ~/.gemini/config/plugins/agy-session-radar/scripts/resume_paused.py \
  --scan --enrich --with-reviewlatch --export-svg /tmp/fleet-overview.svg --export-html /tmp/fleet-dashboard.html

# 7. Bulk-archive historical superseded IDLE parent conversations
python3 ~/.gemini/config/plugins/agy-session-radar/scripts/resume_paused.py --archive-superseded

# 8. Summarize privacy-safe local operational metrics (default 7 days, or 30 days / JSON)
python3 ~/.gemini/config/plugins/agy-session-radar/scripts/resume_paused.py --stats
python3 ~/.gemini/config/plugins/agy-session-radar/scripts/resume_paused.py --stats --stats-days 30 --json

# 9. Read-only rule trace for a single session & multi-generation lineage DAG tree (add --json for structured output)
python3 ~/.gemini/config/plugins/agy-session-radar/scripts/resume_paused.py --explain d302a119
python3 ~/.gemini/config/plugins/agy-session-radar/scripts/resume_paused.py --tree
```

Repeat `--project` to match **any** listed project name or workspace basename
(exact, case-insensitive). Sessions without a workspace can still match by name.
The full audit resolves handoffs first. Its `listed`, `superseded` and JSON `stats`
stay global, while leaf and category counts reflect the filter. On resume, `--cid`
selects only within matching projects. Running sessions in other projects still
protect shared worktrees. Archive, watch, snapshot diff (`--since-last`), stats,
and diagnostic (`--explain` / `--tree`) commands do not accept `--project`.

## Companion Ecosystem (3-Layer Agent Reliability Suite)

`Antigravity Session Radar` handles session continuity and leaves behavioral playbooks and PR merge enforcement to dedicated companion repos (single source of truth per layer):

| Layer | Repository | Focus |
| --- | --- | --- |
| 1. Behavioral Methodology | [`sunpochin/agent-verification-skills`](https://github.com/sunpochin/agent-verification-skills) | Five portable verification playbooks (`awm-*`) for onboarding, debugging, review evidence, frontend checks, and skill safety |
| 2. Session Continuity | [`sunpochin/antigravity-session-radar`](https://github.com/sunpochin/antigravity-session-radar) | Sub-second session discovery, safety-gated parallel resume, and `O(1)` auto-archiving (this repo) |
| 3. Delivery Enforcement | [`sunpochin/reviewlatch`](https://github.com/sunpochin/reviewlatch) | Fail-closed GitHub PR gate, read-only `audit-history`, merge-head lock, and cross-vendor review loop SSOT |

## Cross-Repo Offline Benchmark Summary

Hosted in [`sunpochin/agent-verification-skills/benchmarks`](https://github.com/sunpochin/agent-verification-skills/tree/main/benchmarks), two separate offline, deterministic Python stdlib suites verify pure-Python replicas of the **3 self-built suite repositories** (`Agent Verification Skills` × `Antigravity Session Radar` × `ReviewLatch`), keeping third-party [Compaction Guard](https://github.com/Riho-He/antigravity-compaction-guard) strictly distinct as **optional external interop**:

| Suite | Scope | Baseline | **Hardened 3-Layer Stack** | AST Mutation Kill Score |
| --- | --- | --- | --- | --- |
| [`synthetic-harness`](https://github.com/sunpochin/agent-verification-skills/tree/main/benchmarks/synthetic-harness) | 36 single-pass cases (`23` landmines + `13` benign controls) | `2/23 (8.7%)` caught, `4/13 (30.8%)` FP, `13.8%` F1, `0.0356 ms` median | **`23/23 (100.0%)` caught, `0/13 (0.0%)` FP, `100.0%` F1, `0.4995 ms` median** | — |
| [`lifecycle-mutation-arena`](https://github.com/sunpochin/agent-verification-skills/tree/main/benchmarks/lifecycle-mutation-arena) | 50 multi-turn traces (`34` chaos + `16` paired controls) & 195 AST mutants | `0/34 (0.0%)` caught, `3/16 (18.75%)` FP, `2/16 (12.5%)` behavioral mismatches | **`34/34 (100.0%)` caught, `0/16 (0.0%)` FP, `0/16` mismatches, `0` replay drift** | **`195/195 (100.0%)`** (`chaos_only=90`, `both=62`, `control_only=43`; `killed_by_chaos=152`, `killed_by_control=105`) |

AST attribution across layers: Layer 1 AVS `25/25`, optional external interop (Compaction Guard) `34/34`, Layer 2 Session Radar `43/43`, Layer 3 ReviewLatch `93/93`. These numbers measure deterministic local Python replicas only — not live LLM inference, token cost, real GitHub merges, or IDE hook execution.

Read [TECHNICAL.md](TECHNICAL.md) for the complexity analysis, transcript tail parser design, and hook protocol invariants, or run this repo's local [Synthetic 3-Piece Harness Benchmark](docs/3-piece-harness-benchmark.md) (`python3 -B scripts/benchmark_3piece_harness.py`) across the 3-piece harness (`agent-verification-skills`, `antigravity-session-radar`, and `reviewlatch`; plus optional Compaction Guard handoff-artifact compatibility checks).

MIT © 2026 sunpochin.
