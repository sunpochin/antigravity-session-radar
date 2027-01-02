<!-- 檔案用途：繁體中文專案說明、ELI5 解說與快速開始；所在層：根目錄；主要關聯：README.md、TECHNICAL.md。 -->
# Antigravity Session Radar

[![CI](https://github.com/sunpochin/antigravity-session-radar/actions/workflows/ci.yml/badge.svg)](https://github.com/sunpochin/antigravity-session-radar/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**以亞秒級確定性狀態機掃描、安全閘門平行續跑與 `O(1)` 背景自動封存，徹底消除 Antigravity 多視窗對話清查的 Token 暴衝與側邊欄堆積。**

[English](README.md) · [協作憲法](AGENTS.md) · [技術架構文件](TECHNICAL.md) · [Skill 規格](skills/resume-paused/SKILL.md) · [貢獻指南](CONTRIBUTING.md)

## ELI5（白話說清楚解決什麼痛點）

以前同時開十幾個 Antigravity 專案視窗工作時，如果問 AI：「幫我看看有哪些對話斷掉或還沒跑完？幫我繼續跑！」AI 得像盲人摸象一樣，一間一間打開對話紀錄翻找，來回跑 35 輪、花掉 **13.5 分鐘**、燒掉 **512 萬顆累計輸入 Tokens**。而且長對話自動交棒（Handoff）後，左邊清單還會留下一大堆已經退休的「舊對話空殼」。

**Antigravity Session Radar** 就像裝了一台「機場塔台雷達」加上「自動收碗機器人」：
1. **塔台雷達（`resume_paused.py`）**：不用 AI 慢慢翻紀錄，直接用零依賴 Python 確定性腳本在 **0.1 秒（0 探索 Token）** 內掃完全部專案、折疊交棒家譜，精準分出「真的中途斷線該續跑」與「停在安全閘門／選擇題等人類拍板（絕不亂動）」的對話，再一口氣平行派發續跑。
2. **自動收碗機器人（`auto_archive_hook.py`）**：平常每次對話結束只花不到 **1 毫秒**做單檔檢查；一旦發現舊對話已經交棒給新對話，就在背景靜默等舊對話停穩（`IDLE`）後自動封存，保持左側清單永遠乾淨。

## 實測效能對比

| 指標 | 傳統多輪 LLM 翻查 | Antigravity Session Radar | 改善幅度 |
| --- | --- | --- | --- |
| 全域清查耗時 | ~13.5 分鐘（810 秒） | **~0.1 秒（102–295 ms）** | **快 ~8,000 倍** |
| 探索所需 LLM 輪數 | ~35 輪工具呼叫 | **1 次指令呼叫（0 輪 LLM 翻找）** | **減少 35 倍輪數** |
| 累計探索輸入 Tokens | ~512 萬 input tokens | **0 探索 tokens**（輸出 < 2 KB 摘要） | **接近 100% 消除** |
| 已交棒舊父對話清理 | 人工逐筆封存 | **`< 1 ms` `Stop` / `SessionStart` 自動背景封存** | 側邊欄零堆積 |

<p align="center">
  <img src="assets/hero-radar-flow.svg" alt="Antigravity Session Radar 架構與多輪 LLM 翻查對照圖" width="100%" />
</p>

## 30 秒離線體驗（免安裝外部套件、免啟動 Antigravity）

<p align="center">
  <img src="assets/radar-demo.gif" alt="Antigravity Session Radar 65 筆合成對話離線終端機示範" width="100%" />
</p>

僅需 Python 3.9+ 標準函式庫，無任何第三方依賴：

```sh
git clone https://github.com/sunpochin/antigravity-session-radar.git
cd antigravity-session-radar
python3 scripts/demo.py
python3 scripts/demo.py --mobile   # 手機極簡戰報模式（<=15 行：進行中／待驗收／卡住＋一鍵續跑指令）
python3 -m unittest discover -s tests -p "test_*.py" -v
```

## 安裝方式

```sh
# 推薦：安裝為 Antigravity 原生插件（自動啟用 Skill + Stop/SessionStart 自動封存 Hook）
# 為維持既有已安裝 Hook 相容，本機安裝目錄維持 ~/.gemini/config/plugins/agy-session-radar
./scripts/install.sh --plugin

# 或：僅安裝為獨立全域 Skill
./scripts/install.sh --standalone
```

## 職責邊界與多視窗併發防護

<!-- 為避免跨 repo 規則漂移，詳細的跨廠商 PR 審查、配額降級與合併閘門統一收斂於 sunpochin/reviewlatch 作為單一真相來源（SSOT）。 -->
本工具專注於 **Antigravity 多視窗會話探索、安全平行續跑與 `O(1)` 自動封存**：
- **Tier-2 EOF 狀態契約（`parse_eof_state_contract()`）與防膨脹憲法（[AGENTS.md](AGENTS.md)）**：`PLANNER_RESPONSE:DONE`（及閒置交接筆記第五節）尾端若附帶位於程式碼區塊外的單行 HTML 註解 `<!-- radar-state:{"v":1,"state":"DONE|WAITING_USER|BLOCKED_GATE","reason":"short_code","gate":null|"gate_name"} -->`，即優先於已凍結的 Tier-3 自然語言規則。批次 `--resume --include-waiting` 預設 fail-closed，僅放行顯式 EOF 契約的 `WAITING_USER`；`AGENTS.md` 亦明定不再擴充 Tier-3 正則與同形字規則軍備競賽。
- **Worktree 衝突防護、續跑前漂移檢查與原子派發鎖（`radar_guardrails.py`）**：`--scan` 主動標註 `⚠️同目錄衝突`（預設 `--scan` 仍零子程序），`--resume` 自動暫緩與 `RUNNING` 衝突或同批共目錄的目標（`--cid <prefix>` 僅用於解除 `CONFLICT_SHARED_WORKTREE` 單選；若為 `CONFLICT_RUNNING_WORKTREE` 請等待執行中對話結束或顯式加 `--allow-worktree-collision` 覆寫），透過 OS 檔案鎖 + 冷卻收據（`--dispatch-cooldown-sec`）防止多終端機重複派發，並於取得鎖後執行唯讀 Git 漂移檢查（`DRIFTED_WORKTREE`：沿用既有交接快照 `Base Commit`/`Branch` 與暫停時間戳 `mtime`，零 `Stop` Hook 開銷；單一 `--cid <prefix>` 可搭配 `--inject-git-delta` 或 `--allow-drift` 明確處理）。
- **確定性優先序排程與節流派發（`radar_scheduler.py`）**：`--resume` 固定依 `PAUSED_PENDING_RELAY` > `PAUSED_INTERRUPTED` > `PAUSED_UNSTARTED` > `WAITING_USER` > `BLOCKED_GATE`（同級依 `update_epoch` 由新到舊、再依 `cid` 排序）決定派發順序，並支援 `--max-resume <int>` 單批上限（預設 `0` 不限，超額項目以 `MAX_RESUME_CAP` 列入 `skipped`）、`--max-workers <int>` 併發上限（預設 `6`，夾限 `1..16`）與 `--stagger-ms <float>` 單調時鐘啟動間隔（範圍 `0..300000`，`--dry-run` 自動 `0` 等待）。
- **自動續跑重試預算與 `STALLED_LOOP` 斷路器（`radar_circuit_breaker.py`）**：回溯 `.relays`、`.bindings` 與 `resumed-from:<cid>` 祖先鏈，計算連續無真人新 `USER_EXPLICIT` 訊息介入且重複停在 `PAUSED_*` 的自動續跑代數；達 `--max-retries <int>`（預設 `3`；`0` 停用）時於 `--scan` / `--json` 標註 `STALLED_LOOP` 與 `retry_depth`，並在批次 `--resume` 以 `RETRY_BUDGET_EXCEEDED` 自動攔截止血，排除環境問題後可用 `--cid <prefix> --allow-stalled-loop` 顯式單點覆寫。
- **三波紅藍對抗強化分類器**：通過 270 項對抗與配對良性測試案例（[基準報告](docs/ADVERSARIAL_CLASSIFIER_BENCHMARK.md)），100% 攔截 `BLOCKED_GATE` / `WAITING_USER` 並達到 0% 誤報（依 [AGENTS.md](AGENTS.md) 凍結不再擴充 Tier-3）。
- **選配唯讀跨層探針與 SVG／互動式 HTML 儀表板匯出（`--enrich` / `--with-reviewlatch` / `--export-svg` / `--export-html`）**：預設 `--scan` 維持零外部子程序 <200ms；顯式開啟時唯讀探測 Git 分支／合併／髒工作區、Compaction Guard `.state-v4` 懸崖與 ReviewLatch PR 狀態，並可匯出暗色系艦隊 SVG 圖卡或 100% 離線零依賴單檔互動式 HTML5 艦隊儀表板（支援亮暗主題切換、六態摘要卡、專案／狀態膠囊篩選、即時搜尋與一鍵複製安全續跑指令）。
- **零敏感資訊狀態轉移比對與週期巡檢雷達（`radar_watch.py`：`--since-last` / `--watch`）**：`--since-last` 以 `0o600` 原子寫入最小化狀態快照（`~/.antigravity-anchors/.radar-state.json`，僅存 `cid/category/run_state/step_count/project_id/update_epoch` 六欄，零標題、零提示詞、零路徑落盤），醒目標示 `RUNNING -> BLOCKED_GATE`、`RUNNING -> WAITING_USER`、`RUNNING -> PAUSED_INTERRUPTED`、`RUNNING -> DONE`、`NEW` 與 `DISAPPEARED_OR_ARCHIVED` 變化；`--watch <seconds>`（可搭配 `--max-iterations <int>` 與 `--json` 單行 NDJSON）提供純唯讀週期狀態變化串流。
- **零個資本機營運指標與統計報表（`radar_telemetry.py`、`--stats`）**：以 `0o600` 權限於 `~/.antigravity-anchors/.radar-telemetry.jsonl` 記錄純數值與狀態枚舉計數（絕不寫入 CID、標題、提示詞或工作區路徑；上限 `2,000` 筆／`512 KB` 自動輪替，支援 `AGY_SESSION_RADAR_TELEMETRY_FILE` 覆寫，並於 `--dry-run` 或 `AGY_SESSION_RADAR_NO_TELEMETRY=1` 時停用），透過 `--stats`（支援 `--stats-days 30` 與 `--json`）一鍵查看實測掃描延遲 `p50`/`p95`、續跑恢復數、舊父對話封存數、防撞鎖攔截數與推估省下之多輪探索 Tokens。
- **唯讀規則追蹤與多代交棒家譜視覺化（`radar_explain.py`：`--explain <cid>` / `--tree`）**：`--explain <cid_or_prefix>`（撞碼時以 `AmbiguousCidError` fail-closed）逐步拆解六態分類、交接筆記第五節閘門、淘汰目標與使用者重啟時間戳並自動遮罩敏感憑證；`--tree` 繪製跨 `.relays`、`.bindings`、`resumed-from:` 與 `lineage:` 的多代交棒 DAG 森林，明確標註未封存父對話被保留的原因（如 `REACTIVATED_BY_USER`、`ACTIVE_FORK_PROTECTION`），兩者皆支援 `--json`。

`BLOCKED_GATE` 預設仍受保護，不被批次 `--resume` 誤觸；只有在使用者明確指定 `--cid <id>` 並授權繼續修（例如 `--cross-vendor-review` 或正向未遭否定之 `繼續修`）時，`resume_paused.py` 才會附加精簡續跑提示。

PR 交付門閂、跨廠商審查輪次、收據信任與配額降級規則請統一參閱單一真相來源（SSOT）：[`sunpochin/reviewlatch`](https://github.com/sunpochin/reviewlatch)。

## 配套生態系（3 層 Agent 可靠度套件）

| 層級 | 儲存庫 | 職責 |
| --- | --- | --- |
| 1. 行為方法論 | [`sunpochin/agent-verification-skills`](https://github.com/sunpochin/agent-verification-skills) | 5 套可攜式驗證手冊（`awm-*`），涵蓋專案接手、除錯、審查證據、前端檢視與外部 skill 安全檢查 |
| 2. 會話連續性 | [`sunpochin/antigravity-session-radar`](https://github.com/sunpochin/antigravity-session-radar) | 亞秒級對話探索、安全平行續跑與 `O(1)` 自動封存（本專案） |
| 3. 交付強制門閂 | [`sunpochin/reviewlatch`](https://github.com/sunpochin/reviewlatch) | Fail-closed GitHub PR 門閂、唯讀 `audit-history`、合併 SHA 鎖定與跨廠商審查規則 SSOT |

詳細設計決策、時間複雜度推導與排除方案請見 [TECHNICAL.md](TECHNICAL.md)。

MIT © 2026 sunpochin.
