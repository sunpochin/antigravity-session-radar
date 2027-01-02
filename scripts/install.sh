#!/usr/bin/env sh
# 檔案用途：將 Antigravity Session Radar 安裝為 Antigravity 原生插件（預設）或獨立 Skill + Hook。
set -eu

REPO_ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
MODE="${1:---plugin}"

if [ "$MODE" = "--plugin" ]; then
  # 保留既有本機路徑 agy-session-radar，避免既有已註冊的 Stop/SessionStart Hook 失效。
  DEST="${HOME}/.gemini/config/plugins/agy-session-radar"
  mkdir -p "$DEST"
  cp -R "$REPO_ROOT/plugin.json" "$REPO_ROOT/hooks.json" "$REPO_ROOT/assets" "$REPO_ROOT/scripts" "$REPO_ROOT/skills" "$DEST/"
  chmod +x "$DEST/scripts/"*.py
  echo "Installed Antigravity Session Radar plugin to: $DEST"
elif [ "$MODE" = "--standalone" ]; then
  DEST="${HOME}/.gemini/config/skills/resume-paused"
  mkdir -p "$DEST/scripts"
  cp "$REPO_ROOT/skills/resume-paused/SKILL.md" "$DEST/SKILL.md"
  # 以引號包裹含空白風險的目錄前綴，一併複製 hook_adapter.py（供 auto_archive_hook.py 匯入）與所有 radar_*.py 核心子模組（含排程節流器、斷路器、狀態巡檢雷達、營運指標、唯讀規則追蹤 radar_explain.py、離線 HTML 儀表板 radar_html.py 與拆分子系統）至 standalone 目錄
  cp "$REPO_ROOT/scripts/resume_paused.py" "$REPO_ROOT/scripts/auto_archive_hook.py" "$REPO_ROOT/scripts/hook_adapter.py" "$REPO_ROOT/scripts/"radar_*.py "$DEST/scripts/"
  chmod +x "$DEST/scripts/"*.py
  echo "Installed standalone resume-paused skill to: $DEST"
  echo "Register Stop & SessionStart hooks in ~/.gemini/config/hooks.json pointing to $DEST/scripts/auto_archive_hook.py"
else
  echo "Usage: $0 [--plugin | --standalone]" >&2
  exit 1
fi
