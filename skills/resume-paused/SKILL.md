---
name: resume-paused
description: >-
  Deterministically scan and resume paused, unstarted, or mid-work interrupted
  Antigravity sessions in under 1 second without multi-turn transcript hunting.
  Use whenever the user asks to check unfinished/paused/idle sessions, resume
  all paused conversations, or continue stalled handoffs across projects.
---

# Resume Paused Sessions (Fast Deterministic Scanner & Dispatcher)

Do **not** manually loop over `ListConversations`, `transcript.jsonl`, or
`~/.antigravity-anchors` across multiple LLM turns. Run the bundled
deterministic scanner script so discovery finishes in **1 tool call (< 0.5 s)**
and stays well under any 8 KB output cutoff.

Resolve the script path (supports both plugin and standalone skill installs):

```bash
# 保留既有本機目錄 agy-session-radar，確保升級後已安裝的 plugin hook 仍能解析同一支腳本。
RADAR_PY="${HOME}/.gemini/config/plugins/agy-session-radar/scripts/resume_paused.py"
[ -f "$RADAR_PY" ] || RADAR_PY="${HOME}/.gemini/config/skills/resume-paused/scripts/resume_paused.py"
```

## Step 1: Sub-second deterministic scan (Read-Only)

Run `resume_paused.py` with `--scan`:

```bash
python3 "$RADAR_PY" --scan
```

- **手機極簡戰報模式（Mobile Brief Mode，<= 15 行）**：當使用者在手機或窄螢幕快速巡檢，加上 `--mobile` 輸出固定 15 行以內的精簡戰報，依序摘要「進行中 / 待驗收 / 卡住」項目並於底部附上可直接複製的一鍵續跑指令：
  ```bash
  python3 "$RADAR_PY" --scan --mobile
  ```

- **State transition diff & periodic watch (`--since-last` / `--watch`)**:
  Compare the live scan against the previous minimal `0o600` snapshot (`~/.antigravity-anchors/.radar-state.json`, overrideable via `AGY_SESSION_RADAR_STATE_FILE`; add `--dry-run` to inspect transitions without updating the snapshot), or poll read-only deltas every N seconds (`--max-iterations <int>` defaults to `0` = until `SIGINT`, `--json` emits line-delimited JSON):
  ```bash
  python3 "$RADAR_PY" --scan --since-last
  python3 "$RADAR_PY" --watch 10 --max-iterations 3 --json
  ```

To narrow a scan or resume, repeat `--project` for each project name or workspace
basename (exact, case-insensitive). Keep the same filters when resuming.
The audit counts cover all projects. Resume resolves `--cid` within the
matching projects only. Archive, watch, `--since-last`, `--stats`, `--explain`,
and `--tree` commands do not accept `--project`.

```bash
python3 "$RADAR_PY" --scan --project example --project tools
python3 "$RADAR_PY" --resume --project example --project tools --dry-run
```

Optional read-only cross-layer probe, SVG fleet card, and offline interactive HTML fleet dashboard (opt-in so default `--scan` stays `< 200 ms`):

```bash
python3 "$RADAR_PY" --scan --enrich --with-reviewlatch --export-svg /tmp/fleet.svg --export-html /tmp/fleet.html
```

Optional read-only rule trace and multi-generation lineage DAG visualizer (supports `--json`; `--explain` fails closed with `AMBIGUOUS_CID` / exit code 2 if a prefix matches multiple sessions):

```bash
python3 "$RADAR_PY" --explain <cid-or-prefix>
python3 "$RADAR_PY" --tree
```

If a terminal sandbox blocks loopback HTTP (`SANDBOX_BLOCKED` / `SERVICE_OFFLINE`
/ connection refused on `127.0.0.1`), retry the exact same command outside the
sandbox.

The scanner automatically:
1. Queries `ConversationService/ListConversations` over loopback only (with
   strict IP loopback validation and HTTP redirect blocking).
2. Collapses superseded parent sessions using both `Compaction Guard`
   (`.relays` / `.bindings`, when installed) and native `resumed-from:<cid>` /
   `lineage:<id>` conversation tags, unless a user sent a newer message in the
   parent.
3. Classifies every active leaf session within `--max-age-hours` (default `72`):
   - `PAUSED_UNSTARTED`: Created or handed off (`--mode idle`), never executed.
   - `PAUSED_INTERRUPTED`: Stopped mid-turn (tool result / error / empty reply
     at tail without a final `PLANNER_RESPONSE:DONE`).
   - `PAUSED_PENDING_RELAY`: Interrupted `Compaction Guard` relay transaction.
   - `WAITING_USER` / `BLOCKED_GATE`: Stopped on a user question, choice prompt,
     or safety/review gate (protected from blind auto-resume by default).
   - `RUNNING` / `DONE`: Active or cleanly delivered.

## Step 2: Parallel resume dispatch

- **Resume all safe auto-resumable sessions (`PAUSED_*`) in parallel**:
  ```bash
  python3 "$RADAR_PY" --resume
  ```
- **Resume specific session(s) by 8-char prefix or full ID** (also works for
  `WAITING_USER` sessions once the user gives a decision via `--prompt`):
  ```bash
  python3 "$RADAR_PY" --resume --cid <id-prefix> --prompt "<user decision or continuation instruction>"
  ```
- **Resuming `BLOCKED_GATE` with explicit user authorization**:
  <!-- 保持 BLOCKED_GATE 預設不自動喚醒；PR 審查、跨廠商複審與降級規範以 sunpochin/reviewlatch 為單一真相來源，避免多處維護漂移。 -->
  `BLOCKED_GATE` sessions remain protected from blind bulk `--resume`. Only when
  the user explicitly instructs **"繼續修"** (continue fixing) on a specific
  `BLOCKED_GATE` session, dispatch with
  `--cid <id-prefix> --cross-vendor-review --prompt "<user instruction>"`
  (positive, unnegated continue-fix wording in `--prompt` auto-attaches the
  script's opt-in continuation hint). Follow
  [`sunpochin/reviewlatch`](https://github.com/sunpochin/reviewlatch) as the
  Single Source of Truth for PR delivery gates, cross-vendor re-review, and
  quota-fallback rules.
- **Preview payloads without creating conversations**: add `--dry-run`.
- **Priority ordering & burst throttling**: targets are ordered deterministically (`PAUSED_PENDING_RELAY` > `PAUSED_INTERRUPTED` > `PAUSED_UNSTARTED` > `WAITING_USER` > `BLOCKED_GATE`, tie-broken by `update_epoch` descending then `cid`). Use `--max-resume <int>` (default `0` = unlimited; excess reported in `skipped` with `skipped_reason="MAX_RESUME_CAP"`), `--max-workers <int>` (default `6`, clamped `1..16`), and `--stagger-ms <float>` (default `0.0`, range `0..300000`, monotonic launch pacing with `0` sleep during `--dry-run`) to avoid rate-limit or CPU bursts when 10+ sessions are paused.
- **Retry budget & `STALLED_LOOP` circuit breaker**: `--resume` automatically skips paused leaves that have reached `--max-retries <int>` (default `3`; `0` disables; `< 0` or non-finite values fail with exit code `2` `INVALID_ARGS`) consecutive unprogressed auto-resumes (`PAUSED_*` ancestors with zero new human `USER_EXPLICIT` messages) with `skipped_reason="RETRY_BUDGET_EXCEEDED"`, and surfaces `retry_depth` / `STALLED_LOOP` in `--scan` and `--json`. After fixing the underlying environment or permission issue, override explicitly for a specific session via `--cid <id-prefix> --allow-stalled-loop` (optionally with `--prompt "..."`).
- **Worktree collision, drift & stampede guardrails**: `--resume` automatically holds back `CONFLICT_RUNNING_WORKTREE` and `CONFLICT_SHARED_WORKTREE` targets (`--cid <prefix>` resolves only `CONFLICT_SHARED_WORKTREE`; for `CONFLICT_RUNNING_WORKTREE`, wait for the running session or explicitly override with `--allow-worktree-collision`), guards live dispatches with OS file locks + cooldown (`--dispatch-cooldown-sec`, default `30`), and checks Git worktree drift post-lock (`DRIFTED_WORKTREE` via existing anchor `Base Commit`/`Branch` and post-pause commit/`mtime`, with zero `Stop`-hook or default `--scan` overhead). For a single drifted `--cid <id-prefix>`, use `--inject-git-delta` (soft drift: prepends a bounded `[SYSTEM WORKTREE DRIFT NOTICE]` after intent detection) or `--allow-drift` (explicit override including hard blocks such as `BRANCH_CHANGED` / `GIT_CHECK_FAILED`).
- **Tier-2 EOF state contract (authoritative terminal marker)**:
  When finishing a turn that requires human input or hits a safety/review gate,
  append ONE machine-readable HTML comment as the very last non-empty line
  (outside any code block):
  `<!-- radar-state:{"v":1,"state":"WAITING_USER|BLOCKED_GATE","reason":"short_code","gate":null|"gate_name"} -->`
  Bulk `--resume --include-waiting` fails closed and only allows explicit Tier-2 EOF-contract `WAITING_USER` sessions (never heuristic-only guesses).
- **Archive all superseded `IDLE` parent conversations in bulk**:
  ```bash
  python3 "$RADAR_PY" --archive-superseded
  ```
  *(Note: `--resume` and the `Stop` / `SessionStart` hook in `hooks.json`
  automatically archive replaced `IDLE` parent sessions once the successor
  conversation exists.)*
- **Archive old completed `DONE` leaf conversations** (helps mitigate `--limit 80` radar blindness within a bounded window of `max(--limit, 200)` non-archived conversations per run—pass a larger `--limit` if older `DONE` leaves sit beyond it; fail-closed to `RUN_STATE_IDLE` `DONE` leaves older than `--older-than-hours`, default `24.0`, checking both RPC `updateTime` and transcript write/user timestamps; note that archival runs from a snapshot so a conversation reopened mid-flight may still be reversibly archived):
  ```bash
  python3 "$RADAR_PY" --archive-done --older-than-hours 24 --dry-run
  python3 "$RADAR_PY" --archive-done --older-than-hours 24
  ```
- **Inspect privacy-safe local operational metrics (`--stats`)**:
  ```bash
  python3 "$RADAR_PY" --stats
  python3 "$RADAR_PY" --stats --stats-days 30 --json
  ```
  Summarizes total scans, measured `p50`/`p95` scan latency, paused sessions
  recovered, superseded parents archived, guardrail collision/lock saves, and
  modeled multi-turn LLM discovery tokens avoided from `0o600`
  `~/.antigravity-anchors/.radar-telemetry.jsonl` (zero PII; override via
  `AGY_SESSION_RADAR_TELEMETRY_FILE`, disable via
  `AGY_SESSION_RADAR_NO_TELEMETRY=1`).

Report each newly spawned continuation using clickable
`[<title>](conversation://<spawned-id>)` links, and list any `BLOCKED_GATE` or
`WAITING_USER` sessions separately so the user can decide on them explicitly.
