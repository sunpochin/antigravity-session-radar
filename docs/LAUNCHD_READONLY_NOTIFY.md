<!-- 檔案用途：macOS launchd 唯讀第 3 層定時掃描與系統通知的安裝、驗證、移除與安全邊界說明；所在層：docs/；主要關聯：scripts/radar_notify.py、examples/launchd/com.sunpochin.agy-session-radar-notify.plist、TECHNICAL.md。 -->
# macOS `launchd` Read-Only Notification (Layer 3)

`scripts/radar_notify.py` runs a **pure-local, zero-RPC, zero-credential** read-only scan over:
- `~/.gemini/antigravity/brain/<cid>/.system_generated/logs/transcript.jsonl` (tail only, default `256 KiB`, `O_NOFOLLOW | O_NONBLOCK`)
- `~/.antigravity-anchors/.relays`, `.bindings`, and `.operations` (reusing `radar_transcript.load_anchor_store()`)

It notifies via macOS `osascript` (`on run argv`, zero shell, zero AppleScript string interpolation) **only when new events appear**:
- `SERVER_RESTART` (`SYSTEM_MESSAGE` with `source == "SYSTEM"` containing `stopped due to server restart`)
- `PAUSED_PENDING_RELAY` (incomplete `.operations/cid-*.json` past `--min-idle-sec`)
- `PAUSED_INTERRUPTED` (non-`PLANNER_RESPONSE:DONE` tail past `--min-idle-sec`)
- `PAUSED_UNSTARTED` (untruncated transcript with zero `PLANNER_RESPONSE`, or pending idle relay not parked at a Tier-2 EOF / Section-5 gate, past `--min-idle-sec`)

> **Safety Boundary**: This agent is **strictly read-only**. It NEVER executes `--resume`, NEVER reads `ANTIGRAVITY_CSRF_TOKEN` or `ANTIGRAVITY_LS_ADDRESS`, and stores only SHA-256 hashed keys (`0o600`, atomic `mkstemp` + `os.replace`) in `~/.antigravity-anchors/.radar-notify-state.json`. Nothing is printed containing prompts, titles, raw CIDs, or workspace paths.

## 1. Dry-Run First (Does Not Notify or Write State)

```sh
/usr/bin/python3 ~/.gemini/config/plugins/agy-session-radar/scripts/radar_notify.py --once --dry-run --json
```

The first non-`--dry-run` invocation silently establishes the baseline (so existing historical conversations do not trigger a notification storm):

```sh
/usr/bin/python3 ~/.gemini/config/plugins/agy-session-radar/scripts/radar_notify.py --once --json
```

## 2. Manual Installation (Not Auto-Enabled)

The repository does **not** run `launchctl load` or `launchctl bootstrap` automatically. First install the plugin files (`sh scripts/install.sh --plugin` or `sh scripts/install.sh --standalone` and adjust the script path accordingly), review the plist template, then install manually:

```sh
DEST="$HOME/Library/LaunchAgents/com.sunpochin.agy-session-radar-notify.plist"
mkdir -p "$HOME/Library/LaunchAgents"
sed "s|__HOME__|$HOME|g" \
  examples/launchd/com.sunpochin.agy-session-radar-notify.plist > "$DEST"
chmod 600 "$DEST"
plutil -lint "$DEST"
```

Enable on macOS (modern `launchctl bootstrap`; legacy equivalent is `launchctl load -w "$DEST"`):

```sh
launchctl bootstrap "gui/$(id -u)" "$DEST"
```

Optional immediate manual test trigger:

```sh
launchctl kickstart -k "gui/$(id -u)/com.sunpochin.agy-session-radar-notify"
```

## 3. Uninstall

```sh
DEST="$HOME/Library/LaunchAgents/com.sunpochin.agy-session-radar-notify.plist"
launchctl bootout "gui/$(id -u)/com.sunpochin.agy-session-radar-notify" 2>/dev/null || true
rm -f "$DEST"
# Optional: remove the local 0o600 dedup state file
rm -f "$HOME/.antigravity-anchors/.radar-notify-state.json"
```

## 4. Environment / Flag Overrides

| Flag / Env Var | Default | Purpose |
| --- | --- | --- |
| `--once` | on | Single read-only scan pass (used by `launchd`). |
| `--dry-run` | off | Print counts without calling `osascript` or writing state. |
| `--json` | off | Single-line zero-PII JSON summary. |
| `--max-age-hours` | `72.0` | Ignore transcripts/ops older than this window. |
| `--min-idle-sec` | `120.0` | Grace period before treating non-`DONE` tails or pending ops as stalled. |
| `--tail-bytes` | `262144` | Tail bytes read per `transcript.jsonl` (`4096..4194304`). |
| `AGY_SESSION_RADAR_NOTIFY_STATE_FILE` | `~/.antigravity-anchors/.radar-notify-state.json` | Override dedup state path (`--state-file` takes precedence). |

## 5. Note on Subagents & Offline Accuracy

Without loopback RPC `ListConversations`, local-only scanning cannot see `runState` or `parentConversationId`. Mitigation:
- `--min-idle-sec 120` prevents alerting on actively streaming turns.
- `radar_transcript.load_anchor_store()` collapses superseded relay ancestors while protecting post-relay `USER_EXPLICIT` reactivations.
- `SERVER_RESTART` matches only `type == "SYSTEM_MESSAGE"` with `source == "SYSTEM"` so quoted text inside model/tool replies never causes false positives.
- Notifications are read-only reminders only; inspect details interactively via `resume_paused.py --scan`.
