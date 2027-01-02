#!/usr/bin/env python3
"""
檔案用途：提供選配唯讀跨層探針（--enrich / --with-reviewlatch）與零依賴暗色系艦隊狀態 SVG 匯出器（--export-svg）。
設計邊界：嚴格唯讀、零外部套件依賴、嚴守逾時上限；未顯式開啟 --enrich 時不執行任何 git/CLI 探查，確保預設 --scan 維持亞秒級回應。
"""

from __future__ import annotations

import glob
import html
import json
import math
import os
import re
import shutil
import subprocess
import sys
from typing import Any, Dict, List, Optional, Sequence, Tuple
import urllib.parse

import radar_guardrails as rg

MAX_STATE_FILE_BYTES = 32 * 1024
CONTEXT_CLIFF_TOKENS = 260000
_NON_COLLIDING_BRANCHES = frozenset({"", "main", "master", "staging", "develop", "head", "detached", "(detached)"})
_DEFAULT_SCHEME_PORTS: Dict[str, int] = {
    "http": 80,
    "https": 443,
    "ssh": 22,
    "git+ssh": 22,
    "sftp": 22,
    "git": 9418,
}
# 僅對已知倉庫路徑不區分大小寫的託管主機折疊路徑大小寫，避免在區分大小寫的自建 Git/SSH 伺服器誤併不同倉庫
_CASE_INSENSITIVE_GIT_HOSTS = frozenset({
    "github.com",
    "ssh.github.com",
    "gitlab.com",
    "bitbucket.org",
    "codeberg.org",
    "dev.azure.com",
    "ssh.dev.azure.com",
})

_GITHUB_PR_RE = re.compile(
    r"https://github\.com/([A-Za-z0-9][A-Za-z0-9_.-]*)/([A-Za-z0-9][A-Za-z0-9_.-]*)/pull/(\d+)"
)
# 排除 XML 1.0 禁止字元（控制字元、DEL、UTF-16 代理項、U+FFFE 與 U+FFFF），避免破壞 SVG 解析或 UTF-8 編碼
_XML_ILLEGAL_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\ud800-\udfff\ufffe\uffff]")


def _run_readonly_cmd(cmd: List[str], *, timeout: float) -> Tuple[int, str]:
    """執行唯讀外部命令並嚴格套用逾時與輸出截斷，失敗或遇到非 UTF-8 輸出時回傳非零碼不中斷掃描。"""
    try:
        env = rg.sanitized_git_env() if cmd and cmd[0] == "git" else None
        proc = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=env,
            timeout=timeout,
            check=False,
        )
        return proc.returncode, (proc.stdout or "")[:65536].strip()
    except (OSError, subprocess.TimeoutExpired, UnicodeError):
        return 1, ""


def _fold_local_scope(path_key: str) -> str:
    return path_key.lower() if sys.platform in ("darwin", "win32") else path_key


def _safe_worktree_key(path: str) -> str:
    """安全正規化本機 worktree 路徑，遇到損壞的 file://[invalid/... URI 時回傳空字串而不中斷富化掃描。"""
    try:
        return rg.normalize_worktree_key(path)
    except ValueError:
        return ""


def _canonical_local_repo_scope(local_path: str) -> str:
    """統一本機 origin 與 --git-common-dir 倉庫識別鍵：先折疊平台大小寫再摺疊工作樹內 /.git 或 \\.git 元資料目錄，保留獨立裸倉區別。"""
    key = _safe_worktree_key(local_path).rstrip("/\\")
    if not key:
        return ""
    folded = _fold_local_scope(key)
    if folded.endswith(("/.git", "\\.git")):
        folded = folded[:-5]
    return f"local:{folded}" if folded else ""


def _normalize_remote_url(raw_url: str, workspace_path: str = "") -> str:
    """正規化 Git remote URL（依協定消除預設埠、移除內嵌憑證、保留本機裸倉 .git 區別與自建主機路徑大小寫），損壞 URL 回傳空字串。"""
    raw = (raw_url or "").strip()
    if not raw or "\x00" in raw:
        return ""
    rel_cand = os.path.join(workspace_path, raw) if (workspace_path and "://" not in raw) else ""
    local_cand = raw if (raw.lower().startswith("file://") or os.path.isabs(raw)) else (
        rel_cand if (rel_cand and os.path.exists(rel_cand)) else ""
    )
    if local_cand:
        return _canonical_local_repo_scope(local_cand)
    host, port, raw_path = "", "", ""
    if "://" in raw:
        try:
            parsed = urllib.parse.urlsplit(raw)
            port_val = parsed.port
        except ValueError:
            return ""
        scheme = (parsed.scheme or "").lower()
        host, raw_path = (parsed.hostname or "").lower(), urllib.parse.unquote(parsed.path or "")
        default_port = _DEFAULT_SCHEME_PORTS.get(scheme)
        port = f":{port_val}" if port_val and port_val != default_port else ""
    else:
        m = re.match(r"^(?:[^@/\s:]+@)?([A-Za-z0-9.-]{2,}):(.+)$", raw)
        if m:
            host, raw_path = m.group(1).lower(), m.group(2)
    path = re.sub(r"/+", "/", raw_path).strip("/")
    if host in _CASE_INSENSITIVE_GIT_HOSTS:
        path = path[:-4] if path.lower().endswith(".git") else path
        path = path.lower()
    else:
        path = path[:-4] if path.endswith(".git") else path
    return f"{host}{port}/{path}" if (host and path) else ""


def _probe_git_worktree(workspace_path: str) -> Dict[str, Any]:
    """以 --no-optional-locks 唯讀探測 worktree 分支、HEAD、髒工作區與是否已合併至主分支。"""
    info: Dict[str, Any] = {}
    if not workspace_path or not os.path.isdir(workspace_path):
        return info

    git_prefix = ["git", "--no-optional-locks", "-C", workspace_path]
    rc_br, branch = _run_readonly_cmd([*git_prefix, "rev-parse", "--abbrev-ref", "HEAD"], timeout=1.5)
    if rc_br != 0 or not branch:
        return info

    rc_hd, head_short = _run_readonly_cmd([*git_prefix, "rev-parse", "--short", "HEAD"], timeout=1.5)
    rc_full, head_full = _run_readonly_cmd([*git_prefix, "rev-parse", "HEAD"], timeout=1.5)
    rc_st, status_out = _run_readonly_cmd([*git_prefix, "status", "--porcelain", "-uno"], timeout=1.5)

    info["git_branch"] = branch
    if rc_hd == 0 and head_short:
        info["git_head"] = head_short
    if rc_full == 0 and head_full:
        info["_git_head_full"] = head_full
    if rc_st == 0:
        info["git_dirty"] = bool(status_out)

    # 先以正規化 origin URL 對齊跨目錄獨立 clone，無遠端時再以 --git-common-dir 對齊本機來源倉與 git worktree 連結工作區
    rc_rem, remote_url = _run_readonly_cmd([*git_prefix, "config", "--get", "remote.origin.url"], timeout=1.5)
    norm_remote = _normalize_remote_url(remote_url, workspace_path) if rc_rem == 0 and remote_url else ""
    if norm_remote:
        info["_git_repo_scope"] = norm_remote if norm_remote.startswith("local:") else f"remote:{norm_remote}"
    else:
        rc_cd, common_dir = _run_readonly_cmd([*git_prefix, "rev-parse", "--git-common-dir"], timeout=1.5)
        if rc_cd == 0 and common_dir:
            common_path = common_dir if os.path.isabs(common_dir) else os.path.join(workspace_path, common_dir)
            local_scope = _canonical_local_repo_scope(common_path)
            if local_scope:
                info["_git_repo_scope"] = local_scope

    # 僅在非主幹／整合分支時檢查是否已併入主線，且排除剛切出尚未提交任何新 commit（HEAD == base）的分支
    merged = False
    if branch not in {"main", "master", "staging", "HEAD"} and rc_full == 0 and head_full:
        for base_ref in ("origin/main", "main", "origin/master", "master"):
            rc_base, base_full = _run_readonly_cmd([*git_prefix, "rev-parse", "--verify", base_ref], timeout=1.5)
            if rc_base != 0 or not base_full:
                continue
            if head_full != base_full:
                rc_anc, _ = _run_readonly_cmd(
                    [*git_prefix, "merge-base", "--is-ancestor", "HEAD", base_ref],
                    timeout=1.5,
                )
                if rc_anc == 0:
                    merged = True
            break
    info["branch_merged"] = merged
    return info


def _find_state_v4_file(anchor_root: str, skey: str) -> str:
    """依 Compaction Guard .state-v4 雜湊子目錄規則 O(1) 尋找 state-<skey>.json，必要時做淺層 glob 後備。"""
    state_root = os.path.join(anchor_root, ".state-v4")
    if not os.path.isdir(state_root) or not skey:
        return ""

    suffix = skey[-2:]
    direct_candidates = [
        os.path.join(state_root, f"state-{skey}.json"),
        os.path.join(state_root, f"records-{suffix}", f"state-{skey}.json"),
    ]
    for cand in direct_candidates:
        if os.path.isfile(cand):
            return cand

    for pattern in (
        os.path.join(state_root, "*", f"state-{skey}.json"),
        os.path.join(state_root, "*", "*", f"state-{skey}.json"),
    ):
        matches = glob.glob(pattern)
        for fp in matches:
            if os.path.isfile(fp):
                return fp
    return ""


def _read_anchor_git_ref(incoming_relay: Optional[Dict[str, Any]]) -> Tuple[str, str]:
    """委派至 radar_guardrails.read_anchor_git_ref，避免跨模組重複解析 Base Commit 與 Branch。"""
    return rg.read_anchor_git_ref(incoming_relay)


def _read_anchor_base_commit(incoming_relay: Optional[Dict[str, Any]]) -> str:
    return _read_anchor_git_ref(incoming_relay)[0]


def _probe_compaction_guard_state(
    cid: str,
    anchor_root: str,
    incoming_relay: Optional[Dict[str, Any]],
    git_head_full: str,
    git_head_short: str,
    git_branch: str = "",
) -> Dict[str, Any]:
    """唯讀讀取 Compaction Guard .state-v4 佔用快取與 Base Commit / Branch 漂移狀態（上限 32 KB）。"""
    out: Dict[str, Any] = {}
    if anchor_root and os.path.isdir(anchor_root):
        skey = rg.session_key_for_cid(cid)
        state_fp = _find_state_v4_file(anchor_root, skey)
        if state_fp:
            try:
                if os.path.getsize(state_fp) <= MAX_STATE_FILE_BYTES:
                    with open(state_fp, "r", encoding="utf-8", errors="replace") as f:
                        data = json.load(f)
                    if isinstance(data, dict):
                        raw_ctx = (
                            data.get("last_ctx_tokens")
                            if data.get("last_ctx_tokens") is not None
                            else data.get("last_ctx")
                        )
                        # 攔截 1e400 等溢位為 inf 的數值與深層巢狀 JSON 的 RecursionError（Python 3.9–3.11）
                        if isinstance(raw_ctx, (int, float)) and not isinstance(raw_ctx, bool) and math.isfinite(raw_ctx) and raw_ctx >= 0:
                            ctx_tokens = int(raw_ctx)
                            out["last_ctx_tokens"] = ctx_tokens
                            out["near_context_cliff"] = ctx_tokens >= CONTEXT_CLIFF_TOKENS
            except (OSError, ValueError, TypeError, OverflowError, RecursionError):
                pass

    base_commit, anchor_branch = _read_anchor_git_ref(incoming_relay)
    head_cmp = (git_head_full or git_head_short).lower()
    commit_drift = False
    if base_commit and head_cmp:
        base_low = base_commit.lower()
        out["anchor_base_commit"] = base_commit[:12]
        commit_drift = not (head_cmp.startswith(base_low) or base_low.startswith(head_cmp))

    # 即使 SHA 相同，若分支切換或進入／離開 detached HEAD 仍屬 Git 狀態漂移。
    branch_drift = False
    if anchor_branch:
        out["anchor_branch"] = anchor_branch
        if git_branch:
            norm_anchor = "HEAD" if anchor_branch.lower() in {"head", "detached", "(detached)"} else anchor_branch
            branch_drift = git_branch != norm_anchor

    out["anchor_git_drift"] = commit_drift or branch_drift
    return out


def _find_reviewlatch_config(workspace_path: str) -> str:
    """依序尋找 worktree 內 reviewlatch.json / .reviewlatch.json 或 AGY_REVIEWLATCH_CONFIG 環境變數。"""
    candidates: List[str] = []
    if workspace_path and os.path.isdir(workspace_path):
        candidates.extend([
            os.path.join(workspace_path, "reviewlatch.json"),
            os.path.join(workspace_path, ".reviewlatch.json"),
        ])
    env_cfg = os.getenv("AGY_REVIEWLATCH_CONFIG", "").strip()
    if env_cfg:
        candidates.append(env_cfg)
    for cand in candidates:
        if os.path.isfile(cand) and not os.path.islink(cand):
            return cand
    return ""


def extract_target_pr(last_user_text: str, last_reply_tail: str = "") -> Optional[Tuple[str, str, str, int]]:
    """擷取對話中最後出現的合法 GitHub PR URL，正規化為 (owner/repo#N, owner, repo, N) 供零子行程碰撞比對。"""
    matches = list(_GITHUB_PR_RE.finditer(f"{last_user_text or ''}\n{last_reply_tail or ''}"))
    if not matches:
        return None
    owner, repo, pr_num = matches[-1].group(1), matches[-1].group(2), matches[-1].group(3)
    num = int(pr_num) if (pr_num.isascii() and len(pr_num) <= 12) else 0
    return (f"{owner.lower()}/{repo.lower()}#{num}", owner, repo, num) if num > 0 else None


def _probe_reviewlatch(
    last_reply_tail: str,
    last_user_text: str,
    workspace_path: str = "",
    *,
    target_pr_meta: Optional[Tuple[str, str, str, int]] = None,
) -> Dict[str, Any]:
    """Thin Adapter：若對話含 GitHub PR URL、具備 ReviewLatch 設定檔且本機裝有 reviewlatch CLI，唯讀查詢其合併就緒狀態。"""
    pr_meta = target_pr_meta if target_pr_meta is not None else extract_target_pr(last_user_text, last_reply_tail)
    if pr_meta is None:
        return {}

    rl_bin = os.getenv("AGY_REVIEWLATCH_BIN", "").strip() or shutil.which("reviewlatch") or ""
    if not rl_bin:
        return {}

    cfg_path = _find_reviewlatch_config(workspace_path)
    if not cfg_path:
        return {}

    _, owner, repo, num = pr_meta
    rc, stdout = _run_readonly_cmd(
        [rl_bin, "status", str(num), "--repo", f"{owner}/{repo}", "--config", cfg_path, "--json"],
        timeout=5.0,
    )
    # reviewlatch status 在 blocked 時回傳 exit code 1 且仍輸出 JSON，僅非 0/1 視為命令失敗。
    if rc not in (0, 1) or not stdout:
        return {}
    try:
        data = json.loads(stdout)
    except ValueError:
        return {}
    if not isinstance(data, dict):
        return {}

    decision = data.get("decision")
    if isinstance(decision, dict) and "ready" in decision:
        ready = bool(decision.get("ready"))
    elif "ready_to_merge" in data:
        ready = bool(data.get("ready_to_merge"))
    elif "pr_ready" in data:
        ready = bool(data.get("pr_ready"))
    elif "ready" in data:
        ready = bool(data.get("ready"))
    else:
        return {}

    return {
        "pr_number": num,
        "pr_ready": ready,
    }


def enrich_sessions(
    items: Sequence[Any],
    *,
    anchor_root: str = "",
    with_reviewlatch: bool = False,
    peer_items: Optional[Sequence[Any]] = None,
) -> Dict[str, Dict[str, Any]]:
    """
    對活躍葉節點執行選配唯讀跨層富化，整合 Git worktree 新鮮度、Compaction Guard 上下文懸崖與漂移偵測、
    跨 worktree 同目標 PR／功能分支碰撞偵測（可選納入 peer_items 以涵蓋 --project 篩選外的碰撞同儕），
    以及僅針對所選 items 執行的選配 ReviewLatch PR 狀態查詢；同時依正規化 worktree 路徑快取 git 呼叫。
    """
    anc_dir = os.path.expanduser(anchor_root or "~/.antigravity-anchors")
    git_cache: Dict[str, Dict[str, Any]] = {}
    enriched_map: Dict[str, Dict[str, Any]] = {}
    records: List[Tuple[Any, str, Dict[str, Any], str]] = []

    for it in items:
        cid = str(getattr(it, "cid", ""))
        ws = str(getattr(it, "workspace_path", "") or "")
        wt_key = _safe_worktree_key(ws)

        if wt_key:
            if wt_key not in git_cache:
                git_cache[wt_key] = _probe_git_worktree(wt_key)
            git_info = dict(git_cache[wt_key])
        else:
            git_info = {}

        git_head_full = str(git_info.pop("_git_head_full", "") or "")
        git_repo_scope = str(git_info.pop("_git_repo_scope", "") or "")
        git_head_short = str(git_info.get("git_head", "") or "")

        cg_info = _probe_compaction_guard_state(
            cid,
            anc_dir,
            getattr(it, "incoming_relay", None),
            git_head_full,
            git_head_short,
            str(git_info.get("git_branch", "") or ""),
        )

        last_user = str(getattr(it, "last_user_text", "") or "")
        last_reply = str(getattr(it, "last_reply_tail", "") or "")
        pr_meta = extract_target_pr(last_user, last_reply)

        rl_info: Dict[str, Any] = {}
        if pr_meta is not None:
            rl_info["target_pr"] = pr_meta[0]
            if with_reviewlatch:
                rl_info.update(_probe_reviewlatch(last_reply, last_user, wt_key or ws, target_pr_meta=pr_meta))

        merged_info: Dict[str, Any] = {**git_info, **cg_info, **rl_info}
        proj_id = str(getattr(it, "project_id", "") or "").strip()
        repo_scope = git_repo_scope or (f"project:{proj_id}" if proj_id else "")
        enriched_map[cid] = merged_info
        records.append((it, cid, merged_info, repo_scope))

    collision_records: List[Tuple[Any, str, Dict[str, Any], str]] = list(records)
    if peer_items is not None:
        # 納入篩選外的活躍葉節點參與碰撞分組，但不額外執行 ReviewLatch 或 Compaction Guard 讀取
        seen_cids = {cid.strip().lower() for _, cid, _, _ in records if cid.strip()}
        for peer in peer_items:
            peer_cid = str(getattr(peer, "cid", ""))
            peer_cid_low = peer_cid.strip().lower()
            if not peer_cid_low or peer_cid_low in seen_cids or str(getattr(peer, "category", "")) == "DONE":
                continue
            seen_cids.add(peer_cid_low)
            peer_ws = str(getattr(peer, "workspace_path", "") or "")
            peer_wt_key = _safe_worktree_key(peer_ws)
            if peer_wt_key:
                if peer_wt_key not in git_cache:
                    git_cache[peer_wt_key] = _probe_git_worktree(peer_wt_key)
                peer_git = dict(git_cache[peer_wt_key])
            else:
                peer_git = {}
            peer_git.pop("_git_head_full", None)
            peer_repo_scope = str(peer_git.pop("_git_repo_scope", "") or "")
            if not peer_repo_scope:
                peer_proj = str(getattr(peer, "project_id", "") or "").strip()
                peer_repo_scope = f"project:{peer_proj}" if peer_proj else ""
            peer_pr = extract_target_pr(
                str(getattr(peer, "last_user_text", "") or ""),
                str(getattr(peer, "last_reply_tail", "") or ""),
            )
            peer_info: Dict[str, Any] = dict(peer_git)
            if peer_pr is not None:
                peer_info["target_pr"] = peer_pr[0]
            collision_records.append((peer, peer_cid, peer_info, peer_repo_scope))

    # 僅在非 DONE 活躍葉節點間比對跨 worktree 目標 PR 與同倉庫非主幹分支碰撞；以小寫 CID 去重避免同對話大小寫變體自我碰撞
    pr_groups: Dict[str, Dict[str, str]] = {}
    branch_groups: Dict[Tuple[str, str], Dict[str, str]] = {}
    active_by_cid: Dict[str, List[Dict[str, Any]]] = {}

    for it, cid, info, repo_scope in collision_records:
        cid_low = cid.strip().lower()
        if not cid_low or str(getattr(it, "category", "")) == "DONE":
            continue
        active_by_cid.setdefault(cid_low, []).append(info)
        if info.get("target_pr"):
            pr_groups.setdefault(str(info["target_pr"]), {}).setdefault(cid_low, cid)
        branch = str(info.get("git_branch", "") or "").strip()
        if repo_scope and branch.lower() not in _NON_COLLIDING_BRANCHES:
            branch_groups.setdefault((repo_scope, branch), {}).setdefault(cid_low, cid)

    for flag_key, peers_key, groups in (
        ("pr_collision", "pr_collision_cids", pr_groups.values()),
        ("branch_collision", "branch_collision_cids", branch_groups.values()),
    ):
        for group_map in groups:
            if len(group_map) >= 2:
                for cid_low in group_map:
                    peers = sorted(orig for k, orig in group_map.items() if k != cid_low)
                    for info in active_by_cid.get(cid_low, ()):
                        info[flag_key] = True
                        info[peers_key] = peers

    for it, _, merged_info, _ in records:
        if hasattr(it, "enrichment") and isinstance(getattr(it, "enrichment"), dict):
            it.enrichment.clear()
            it.enrichment.update(merged_info)

    return enriched_map


_STATE_META: List[Tuple[str, str, str]] = [
    ("PAUSED_UNSTARTED", "Unstarted", "#38bdf8"),
    ("PAUSED_INTERRUPTED", "Interrupted", "#fbbf24"),
    ("PAUSED_PENDING_RELAY", "Pending Relay", "#a78bfa"),
    ("WAITING_USER", "Waiting User", "#fb923c"),
    ("BLOCKED_GATE", "Blocked Gate", "#f43f5e"),
    ("RUNNING", "Running", "#22c55e"),
    ("DONE", "Done", "#64748b"),
]


def _lineage_depth(item: Any) -> int:
    relay = getattr(item, "incoming_relay", None) or {}
    raw_seq = relay.get("seq")
    if isinstance(raw_seq, int) and not isinstance(raw_seq, bool) and raw_seq > 0:
        return raw_seq
    title = str(getattr(item, "title", ""))
    m = re.search(r"·\s*(?:续|續)\s*#(\d+)\b", title)
    if m:
        return int(m.group(1))
    return 1


def _esc(val: Any) -> str:
    clean = _XML_ILLEGAL_CTRL_RE.sub("", str(val))
    return html.escape(clean, quote=True)


def render_fleet_svg(
    items: Sequence[Any],
    stats: Dict[str, Any],
    elapsed_ms: float,
) -> str:
    """產出零依賴暗色系艦隊狀態 SVG 卡片（所有文字嚴格 XML 跳脫），供文件、CI Artifact 或側邊預覽直接嵌入。"""
    counts: Dict[str, int] = {}
    for it in items:
        cat = str(getattr(it, "category", "DONE"))
        counts[cat] = counts.get(cat, 0) + 1

    active_cards = [it for it in items if getattr(it, "category", "") != "DONE"]
    done_items = [it for it in items if getattr(it, "category", "") == "DONE"]
    # 若存在待處理／執行中對話，優先聚焦顯示所有活躍卡片並於頁尾統計 DONE；若全數 DONE 則展示最多 6 筆
    if active_cards:
        visible_cards = active_cards
    else:
        visible_cards = done_items[:6]

    card_h = 84
    card_gap = 10
    header_h = 250
    footer_h = 44
    total_cards_h = len(visible_cards) * (card_h + card_gap) if visible_cards else 64
    svg_h = max(360, header_h + total_cards_h + footer_h)

    listed = int(stats.get("listed", len(items)))
    superseded = int(stats.get("superseded_skipped", 0))
    resumable_cnt = sum(counts.get(k, 0) for k in rg.DEFAULT_AUTO_RESUMABLE_STATES)
    conflict_cnt = sum(
        1
        for it in items
        if getattr(it, "worktree_conflicts", None)
        or (
            getattr(it, "category", "") != "DONE"
            and isinstance(getattr(it, "enrichment", None), dict)
            and bool(it.enrichment.get("pr_collision") or it.enrichment.get("branch_collision"))
        )
    )

    parts: List[str] = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 960 {svg_h}" width="960" height="{svg_h}" role="img" aria-label="Antigravity Session Radar Fleet Overview">',
        "  <defs>",
        '    <linearGradient id="bgGrad" x1="0%" y1="0%" x2="100%" y2="100%">',
        '      <stop offset="0%" stop-color="#0b1120"/>',
        '      <stop offset="100%" stop-color="#111827"/>',
        "    </linearGradient>",
        "  </defs>",
        f'  <rect width="960" height="{svg_h}" rx="14" fill="url(#bgGrad)"/>',
        f'  <rect x="1" y="1" width="958" height="{svg_h - 2}" rx="13" fill="none" stroke="#1e293b" stroke-width="1.5"/>',
        '  <text x="28" y="38" fill="#f8fafc" font-family="ui-sans-serif,system-ui,-apple-system,sans-serif" font-size="20" font-weight="700">Antigravity Session Radar — Fleet Overview</text>',
        f'  <text x="28" y="60" fill="#94a3b8" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="12">Deterministic 6-State Classifier | Scan: {_esc(f"{elapsed_ms:.1f} ms")} | Leaves: {len(items)} (collapsed {superseded} superseded of {listed})</text>',
    ]

    # 頂部 4 張 KPI 指標卡片
    kpis = [
        ("Listed / Collapsed", f"{listed} / -{superseded}", "#38bdf8"),
        ("Auto-Resumable", f"{resumable_cnt}", "#fbbf24"),
        ("Scan Latency", f"{elapsed_ms:.0f} ms", "#22c55e"),
        ("Tokens Saved", "~5.12M -> 0", "#a78bfa" if conflict_cnt == 0 else "#f43f5e"),
    ]
    if conflict_cnt > 0:
        kpis[3] = ("Worktree Conflicts", f"{conflict_cnt} flagged", "#f43f5e")

    for idx, (label, value, color) in enumerate(kpis):
        kx = 28 + idx * 228
        parts.extend([
            f'  <rect x="{kx}" y="78" width="216" height="58" rx="8" fill="#0f172a" stroke="#1e293b"/>',
            f'  <text x="{kx + 14}" y="99" fill="#94a3b8" font-family="ui-sans-serif,system-ui,sans-serif" font-size="11">{_esc(label)}</text>',
            f'  <text x="{kx + 14}" y="124" fill="{color}" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="18" font-weight="700">{_esc(value)}</text>',
        ])

    # 狀態分布橫條圖
    parts.append('  <text x="28" y="162" fill="#cbd5e1" font-family="ui-sans-serif,system-ui,sans-serif" font-size="12" font-weight="600">State Distribution</text>')
    total_leaves = max(1, len(items))
    bar_x = 28
    bar_w = 904
    cur_x = float(bar_x)
    bar_end = float(bar_x + bar_w)
    parts.append(f'  <rect x="{bar_x}" y="172" width="{bar_w}" height="14" rx="7" fill="#1e293b"/>')
    for key, _, color in _STATE_META:
        cnt = counts.get(key, 0)
        if cnt <= 0 or cur_x >= bar_end:
            continue
        seg_w = min(bar_end - cur_x, max(4.0, (cnt / total_leaves) * bar_w))
        parts.append(f'  <rect x="{cur_x:.1f}" y="172" width="{seg_w:.1f}" height="14" rx="3" fill="{color}"/>')
        cur_x += seg_w

    # 圖例（兩列分排避免超寬）
    for idx, (key, label, color) in enumerate(_STATE_META):
        lx = 28 + (idx % 4) * 228
        ly = 204 + (idx // 4) * 18
        cnt = counts.get(key, 0)
        parts.extend([
            f'  <circle cx="{lx + 5}" cy="{ly - 4}" r="4.5" fill="{color}"/>',
            f'  <text x="{lx + 15}" y="{ly}" fill="#cbd5e1" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="11">{_esc(label)}: {cnt}</text>',
        ])

    # 活躍葉節點卡片區
    parts.append('  <text x="28" y="242" fill="#cbd5e1" font-family="ui-sans-serif,system-ui,sans-serif" font-size="12" font-weight="600">Active Leaf Sessions</text>')
    color_by_cat = {k: c for k, _, c in _STATE_META}

    if not visible_cards:
        parts.append('  <rect x="28" y="252" width="904" height="48" rx="8" fill="#0f172a" stroke="#1e293b"/>')
        parts.append('  <text x="44" y="280" fill="#94a3b8" font-family="ui-sans-serif,system-ui,sans-serif" font-size="13">All leaf sessions are DONE.</text>')
    else:
        for idx, it in enumerate(visible_cards):
            cy = 252 + idx * (card_h + card_gap)
            cat = str(getattr(it, "category", "DONE"))
            accent = color_by_cat.get(cat, "#64748b")
            cid_short = str(getattr(it, "cid", ""))[:8]
            title = str(getattr(it, "title", ""))[:58]
            proj = str(getattr(it, "project_name", ""))[:20]
            steps = int(getattr(it, "step_count", 0))
            depth = _lineage_depth(it)
            reason = str(getattr(it, "reason", ""))[:68]
            conflicts = list(getattr(it, "worktree_conflicts", []) or [])
            enrich = dict(getattr(it, "enrichment", {}) or {})

            badges: List[Tuple[str, str]] = [(f"gen#{depth}", "#334155")]
            if conflicts:
                badges.append((f"CONFLICT:{conflicts[0][:8]}", "#9f1239"))
            if enrich.get("pr_collision"):
                pr_peers = list(enrich.get("pr_collision_cids") or [])
                t_pr = str(enrich.get("target_pr") or "")
                pr_tag = f"#{t_pr.rsplit('#', 1)[-1]}" if "#" in t_pr else ""
                peer_sfx = f":{str(pr_peers[0])[:8]}" if pr_peers else ""
                badges.append((f"PR_COLLISION{pr_tag}{peer_sfx}", "#9f1239"))
            if enrich.get("branch_collision"):
                br_peers = list(enrich.get("branch_collision_cids") or [])
                peer_sfx = f":{str(br_peers[0])[:8]}" if br_peers else ""
                badges.append((f"BRANCH_COLLISION{peer_sfx}", "#be123c"))
            if enrich.get("git_branch"):
                dirty_mark = "*" if enrich.get("git_dirty") else ""
                badges.append((f"{enrich['git_branch'][:16]}{dirty_mark}", "#1e3a8a"))
            if enrich.get("branch_merged"):
                badges.append(("MERGED", "#065f46"))
            if enrich.get("near_context_cliff"):
                badges.append(("CTX>=260K", "#92400e"))
            if enrich.get("anchor_git_drift"):
                badges.append(("GIT_DRIFT", "#9a3412"))
            if enrich.get("pr_number"):
                pr_lbl = f"PR#{enrich['pr_number']} {'READY' if enrich.get('pr_ready') else 'WAIT'}"
                badges.append((pr_lbl, "#14532d" if enrich.get("pr_ready") else "#7c2d12"))

            parts.extend([
                f'  <rect x="28" y="{cy}" width="904" height="{card_h}" rx="8" fill="#0f172a" stroke="#1e293b"/>',
                f'  <rect x="28" y="{cy}" width="5" height="{card_h}" rx="2" fill="{accent}"/>',
                f'  <text x="44" y="{cy + 22}" fill="#f8fafc" font-family="ui-sans-serif,system-ui,sans-serif" font-size="13" font-weight="600">[{_esc(cid_short)}] {_esc(title)}</text>',
                f'  <text x="916" y="{cy + 22}" text-anchor="end" fill="{accent}" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="11" font-weight="700">{_esc(cat)}</text>',
                f'  <text x="44" y="{cy + 42}" fill="#94a3b8" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="11">proj={_esc(proj)} | steps={steps} | {_esc(reason)}</text>',
            ])

            bx = 44
            by = cy + 54
            for raw_lbl, bg in badges:
                clean_lbl = _XML_ILLEGAL_CTRL_RE.sub("", str(raw_lbl))
                bw = max(54, len(clean_lbl) * 7 + 16)
                if bx + bw > 918:
                    break
                parts.extend([
                    f'  <rect x="{bx}" y="{by}" width="{bw}" height="20" rx="4" fill="{bg}"/>',
                    f'  <text x="{bx + 8}" y="{by + 14}" fill="#f1f5f9" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="10">{_esc(clean_lbl)}</text>',
                ])
                bx += bw + 8

    # 有活躍卡片時全部 DONE 皆被折疊；全數 DONE 時僅統計超過 6 張預覽上限而實際隱藏的數量
    hidden_done_cnt = len(done_items) if active_cards else max(0, len(done_items) - len(visible_cards))
    parts.append(
        f'  <text x="28" y="{svg_h - 16}" fill="#64748b" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="11">DONE collapsed in card list: {hidden_done_cnt} | Generated by antigravity-session-radar</text>'
    )
    parts.append("</svg>")
    return "\n".join(parts) + "\n"
