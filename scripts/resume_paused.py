#!/usr/bin/env python3
"""
檔案用途：以單次確定性本機掃描取代多輪 LLM 翻查，於 0.5 秒內清查並平行續跑所有暫停／未啟動／中途斷線的 Antigravity 對話。
設計邊界：零外部套件依賴、零硬編碼專案路徑、零個資；選配整合 Compaction Guard，未安裝時自動降級為原生 ConversationService 標籤接力。
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
import hashlib
import json
import math
import os
import re
import shlex
import sys
import time
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple
import urllib.parse

# 解析 symlink 指向的真實 scripts 目錄，避免 python3 -P / PYTHONSAFEPATH=1 下找不到同層模組或遭 symlink 目錄遮蔽
_SCRIPT_DIR = os.path.dirname(os.path.realpath(__file__))
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

import radar_circuit_breaker as rcb  # noqa: E402
import radar_enrich as re_enrich  # noqa: E402
import radar_explain as rx  # noqa: E402
import radar_guardrails as rg  # noqa: E402
import radar_html as rh  # noqa: E402
import radar_rpc  # noqa: E402
import radar_scheduler as rs  # noqa: E402
from radar_rpc import (  # noqa: E402
    MAX_RPC_BYTES,
    LoopbackRpcError,
    _NoRedirectHandler,
    _as_dict,
    _as_str_list,
    _finite_epoch,
    _optional_dict,
    _parse_nonneg_int,
    _validated_run_state,
    call_conversation_rpc,
    parse_iso_epoch,
    validate_loopback_url,
)
import radar_telemetry as rt  # noqa: E402
import radar_text_hygiene  # noqa: E402
from radar_text_hygiene import (  # noqa: E402
    CROSS_VENDOR_REVIEW_POLICY_BODY,
    CROSS_VENDOR_REVIEW_POLICY_PROMPT,
    CROSS_VENDOR_REVIEW_TAG,
    DEFAULT_CONTINUE_PROMPT,
    EofStateContract,
    _BLANK_FILLERS_RE,
    _CONFUSABLE_HOMOGLYPHS,
    _CONTINUE_FIX_CONDITIONAL_RE,
    _CONTINUE_FIX_INTERROGATIVE_RE,
    _CONTINUE_FIX_NEGATION_RE,
    _CONTINUE_FIX_PATTERNS,
    _CONTINUE_FIX_SUFFIX_NEG_RE,
    _DONE_MARKERS,
    _EOF_CONTRACT_ALLOWED_KEYS,
    _EOF_CONTRACT_ALLOWED_STATES,
    _EOF_CONTRACT_MAX_BYTES,
    _EOF_CONTRACT_RE,
    _GATE_PATTERNS,
    _IDLE_COMPLETED_DOUBLE_NEG_RE,
    _IDLE_COMPLETED_NEGATED_RE,
    _IDLE_COMPLETED_PATTERNS,
    _URL_RE,
    _USER_CHOICE_PATTERNS,
    _has_positive_continue_fix_intent,
    _strip_fenced_and_inline_code,
    _strip_fenced_code,
    _strip_indented_code_blocks,
    _strip_inline_code_spans,
    _strip_invisible_unicode,
    _strip_quoted_mentions,
    build_cross_vendor_policy_text,
    build_effective_continue_prompt,
    matches_gate_pattern,
    parse_eof_state_contract,
)
import radar_transcript  # noqa: E402
from radar_transcript import (  # noqa: E402
    AnchorLineageStore,
    TranscriptSummary,
    _ANCHOR_TRUNCATED_SENTINEL,
    _SEC5_COUNT_WORDS,
    _SEC5_HEADING_RE,
    _has_active_target,
    classify_anchor_section5,
    effective_supersession_epoch,
    extract_anchor_section5,
    extract_user_request_body,
    inspect_transcript,
    load_anchor_store,
    load_projects_map,
    read_anchor_section5,
)
import radar_watch as rw  # noqa: E402

RESUMED_FROM_PREFIX = "resumed-from:"
AUTO_RESUMABLE_STATES = {
    "PAUSED_UNSTARTED",
    "PAUSED_INTERRUPTED",
    "PAUSED_PENDING_RELAY",
}
MOBILE_BRIEF_MAX_LINES = 15
DEFAULT_SCAN_LIMIT = 80
DEFAULT_MAX_AGE_HOURS = 72.0
# RUNNING 狀態下 transcript 超過此秒數無任何寫入時，僅於唯讀掃描標示疑似卡死（絕不自動終止或續跑）
DEFAULT_STALE_RUNNING_SECONDS = 1800.0
# --archive-done 預設只歸檔超過 24 小時的已完成 DONE 葉節點，避免誤收剛結束的對話
DEFAULT_ARCHIVE_DONE_OLDER_THAN_HOURS = 24.0
_MOBILE_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f\x85\u2028\u2029]+")
_MOBILE_SPACE_OR_CONTROL_RE = re.compile(r"[\s\x00-\x1f\x7f\x85\u2028\u2029]")
_MOBILE_STATUS_TAGS = {
    "RUNNING": "執行中",
    "WAITING_USER": "待拍板",
    "DONE": "已交付",
    "BLOCKED_GATE": "閘門",
    "PAUSED_INTERRUPTED": "中斷",
    "PAUSED_PENDING_RELAY": "交棒",
    "PAUSED_UNSTARTED": "未啟",
}


class AmbiguousCidError(ValueError):
    """--cid 前綴命中多筆非執行中對話時拋出，強制 fail-closed 避免誤傷其他對話。"""

    def __init__(self, prefix: str, matches: List["SessionAuditItem"]) -> None:
        self.prefix = prefix
        self.matches = matches
        sample = ", ".join(it.cid for it in matches[:5])
        suffix = f" (and {len(matches) - 5} more)" if len(matches) > 5 else ""
        super().__init__(
            f"CID prefix '{prefix}' matched {len(matches)} sessions: {sample}{suffix}. Use a full CID."
        )


def _format_shell_path(
    raw_path: str,
    *,
    home_dir: Optional[str] = None,
    use_realpath: bool = True,
) -> str:
    """安全跳脫執行路徑；位於家目錄下時保留未引號 ~/ 以維持跨機可攜性與隱私。"""
    if not use_realpath and os.sep not in raw_path and (not os.altsep or os.altsep not in raw_path):
        return shlex.quote(raw_path)

    # 腳本檔用 realpath 追回實際安裝目錄；Python 執行檔僅用 abspath，避免破壞 venv 的 pyvenv.cfg 解析
    resolved_path = os.path.realpath(raw_path) if use_realpath else os.path.abspath(raw_path)
    raw_home = home_dir if home_dir is not None else os.environ.get("HOME", "")
    if raw_home:
        base_home = os.path.realpath(raw_home) if use_realpath else os.path.abspath(raw_home)
        if os.path.isabs(base_home) and base_home != os.sep:
            try:
                if os.path.commonpath([base_home, resolved_path]) == base_home:
                    rel = os.path.relpath(resolved_path, base_home)
                    if rel != ".":
                        # ~ 必須留在引號外並緊接 /，POSIX shell 才會展開家目錄，僅對相對後綴做 shlex.quote
                        return "~/" + shlex.quote(rel)
            except ValueError:
                pass
    return shlex.quote(resolved_path)


def _resolve_default_mobile_script_cmd(
    *,
    script_path: Optional[str] = None,
    python_exe: Optional[str] = None,
    home_dir: Optional[str] = None,
) -> str:
    """由實際執行中的腳本位置推導指令，同時支援 plugin 與 standalone 安裝路徑。"""
    py = (python_exe if python_exe is not None else sys.executable) or "python3"
    target = script_path if script_path is not None else __file__
    py_tok = _format_shell_path(py, home_dir=home_dir, use_realpath=False)
    script_tok = _format_shell_path(target, home_dir=home_dir, use_realpath=True)
    return f"{py_tok} {script_tok}"


DEFAULT_MOBILE_SCRIPT_CMD = _resolve_default_mobile_script_cmd()


def session_key_for_cid(cid: str) -> str:
    """與 Compaction Guard 一致的 O(1) 雜湊鍵，避免每次 Hook 觸發都掃描整個目錄。"""
    c = (cid or "").strip()
    if not c:
        return ""
    if c.startswith("cid-") and len(c) == 28 and re.fullmatch(r"cid-[0-9a-f]{24}", c):
        return c
    return "cid-" + hashlib.sha256(c.encode("utf-8")).hexdigest()[:24]


def archive_conversation(
    cid: str,
    *,
    dry_run: bool = False,
    ls_address: Optional[str] = None,
    csrf_token: Optional[str] = None,
    rpc_fn: Optional[Callable[..., Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """將已交棒完畢且處於 IDLE 的舊對話設為 archived=true（僅收進封存區，完整保留歷史紀錄）。"""
    target = (cid or "").strip()
    if not target:
        return {"ok": False, "cid": target, "error": "EMPTY_CID"}
    if dry_run:
        return {"ok": True, "cid": target, "archived": True, "dry_run": True}
    # 呼叫期動態讀取本模組 call_conversation_rpc（或顯式注入之 rpc_fn），確保 mock.patch 持續攔截所有 RPC
    rpc = call_conversation_rpc if rpc_fn is None else rpc_fn
    resp = rpc(
        "UpdateConversation",
        {"conversationId": target, "annotations": {"archived": True}},
        ls_address=ls_address,
        csrf_token=csrf_token,
    )
    conv = _as_dict(resp.get("conversation")) if isinstance(resp, dict) else {}
    if not conv and isinstance(resp, dict):
        conv = resp
    ann = _as_dict(conv.get("annotations"))
    return {"ok": bool(ann.get("archived", True)), "cid": target, "archived": True, "dry_run": False}


def archive_after_stop_worker(
    source_cid: str,
    verify_child_cid: str = "",
    *,
    brain_root: Optional[str] = None,
    anchor_root: Optional[str] = None,
    max_wait_sec: float = 4.0,
    now_epoch: Optional[float] = None,
    dry_run: bool = False,
    rpc_fn: Optional[Callable[..., Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """
    由 Stop / SessionStart Hook 背景呼叫：等待舊對話完全離開 RUNNING 並確認新對話存在後，才安全封存舊對話。
    避免在舊對話尚於回合內輸出最後一段交接連結時將自己強制封存。
    """
    src = (source_cid or "").strip()
    child = (verify_child_cid or "").strip()
    if not src or src == child:
        return {"ok": False, "reason": "INVALID_SOURCE_OR_SELF"}

    anc_dir = os.path.expanduser(
        anchor_root or os.getenv("COMPACTION_GUARD_ANCHOR_ROOT") or "~/.antigravity-anchors"
    )
    brain_dir = os.path.expanduser(
        brain_root or os.getenv("ANTIGRAVITY_BRAIN_ROOT") or "~/.gemini/antigravity/brain"
    )

    # 若未顯式傳入 child，嘗試由 O(1) relay 紀錄反查；必須同時驗證 source_cid 與 spawned_cid 完全相符
    relay_ts = 0.0
    skey = session_key_for_cid(src)
    relay_fp = os.path.join(anc_dir, ".relays", f"relay-{skey}.json")
    if os.path.isfile(relay_fp):
        try:
            with open(relay_fp, "r", encoding="utf-8") as f:
                rel = json.load(f)
            if isinstance(rel, dict):
                rel_src = str(rel.get("source_cid") or "").strip()
                rel_spawned = str(rel.get("spawned_cid") or "").strip()
                if not rel_src or rel_src == src:
                    if not child:
                        child = rel_spawned
                    if child and rel_spawned == child:
                        relay_ts = _finite_epoch(rel.get("created_at"))
        except (OSError, ValueError, RecursionError):
            pass

    if not child or child == src:
        return {"ok": False, "reason": "NO_CHILD_TO_VERIFY"}

    # 若 relay 缺失、格式異常或指向不同子對話，改查完全吻合的 binding 紀錄；仍無有效正時間戳時於此直接 fail-closed，
    # 嚴禁以子對話 transcript 時間戳把 0.0 偷升成有效交棒時間。
    if relay_ts <= 0:
        ckey = session_key_for_cid(child)
        binding_fp = os.path.join(anc_dir, ".bindings", f"binding-{ckey}.json")
        if os.path.isfile(binding_fp):
            try:
                with open(binding_fp, "r", encoding="utf-8") as f:
                    bnd = json.load(f)
                if isinstance(bnd, dict):
                    bnd_parent = str(bnd.get("parent_cid") or "").strip()
                    bnd_spawned = str(bnd.get("spawned_cid") or "").strip()
                    if bnd_parent == src and (not bnd_spawned or bnd_spawned == child):
                        relay_ts = _finite_epoch(bnd.get("created_at"))
            except (OSError, ValueError, RecursionError):
                pass

    if relay_ts <= 0:
        return {"ok": False, "reason": "MISSING_SUPERSESSION_TIMESTAMP"}

    # 未指定時鐘覆寫時預設採用真實系統時間，避免 CLI / Hook 正式路徑關閉未來時間戳防護；
    # 若明確傳入 bool 或非有限值，直接 fail-closed 而非靜默解除上限。
    now = time.time() if now_epoch is None else now_epoch
    if isinstance(now, bool) or not isinstance(now, (int, float)) or not math.isfinite(now):
        return {"ok": False, "reason": "INVALID_NOW_EPOCH"}
    max_epoch = now + 300.0
    if relay_ts > max_epoch:
        return {"ok": False, "reason": "FUTURE_SUPERSESSION_TIMESTAMP"}

    # 若父對話在交棒（含子對話最新活動）後又有新的使用者發言，代表使用者重新啟用原視窗
    ts_info = inspect_transcript(brain_dir, src)
    eff_ts = effective_supersession_epoch(
        brain_dir,
        relay_ts,
        child,
        source_cid=src,
        max_epoch=max_epoch,
        inspect_fn=inspect_transcript,
    )
    if eff_ts <= 0:
        return {"ok": False, "reason": "MISSING_SUPERSESSION_TIMESTAMP"}
    if ts_info.last_user_epoch > (eff_ts + 10.0):
        return {"ok": False, "reason": "REACTIVATED_BY_USER"}

    # 確認新對話確實存在且未封存，防止交接中途失敗或接棒目標已封存卻把唯一舊視窗藏起來
    try:
        rpc = call_conversation_rpc if rpc_fn is None else rpc_fn
        child_resp = rpc("GetConversation", {"conversationId": child})
        child_conv = (
            _as_dict(child_resp.get("conversation")) or child_resp
            if isinstance(child_resp, dict)
            else {}
        )
        if not isinstance(child_conv, dict) or not child_conv.get("id"):
            return {"ok": False, "reason": "CHILD_NOT_FOUND"}
        # 存在但非 dict 的 annotations 無法確認子對話是否已封存，必須 fail-closed 不得繼續封存父對話。
        child_ann = _optional_dict(child_conv.get("annotations"))
        if child_ann is None:
            return {"ok": False, "reason": "INVALID_CHILD_ANNOTATIONS"}
        if child_ann.get("archived"):
            return {"ok": False, "reason": "CHILD_ARCHIVED"}
    except LoopbackRpcError as exc:
        return {"ok": False, "reason": f"CHILD_CHECK_FAILED:{exc.code}"}

    # 輪詢等待舊對話從 RUNNING 轉為 IDLE（通常 Stop 返回後 <0.5 秒即完成狀態切換）；
    # 每次「檢查 archived -> UpdateConversation」均以單父對話鎖序列化，並在 sleep 前釋放鎖，
    # 確保 Stop 與 SessionStart 並發重疊時只有唯一 worker 執行狀態轉換與計數。
    deadline = time.monotonic() + max(0.5, max_wait_sec)
    while True:
        lock_wait = max(1.0, (deadline - time.monotonic()) + 1.0)
        try:
            with rg.ParentArchiveLock(
                src,
                anchor_root=anc_dir,
                timeout_sec=lock_wait,
                dry_run=dry_run,
            ) as arc_lock:
                if not arc_lock.acquired:
                    return {"ok": False, "reason": arc_lock.reason or "ARCHIVE_LOCK_TIMEOUT"}
                src_resp = rpc("GetConversation", {"conversationId": src})
                src_conv = (
                    _as_dict(src_resp.get("conversation")) or src_resp
                    if isinstance(src_resp, dict)
                    else {}
                )
                if not isinstance(src_conv, dict) or not src_conv.get("id"):
                    return {"ok": False, "reason": "SOURCE_NOT_FOUND"}
                # 不可將畸形 annotations / state / runState 靜默正規化為未封存的 IDLE，必須先驗證再決定封存。
                src_ann = _optional_dict(src_conv.get("annotations"))
                if src_ann is None:
                    return {"ok": False, "reason": "INVALID_SOURCE_ANNOTATIONS"}
                if src_ann.get("archived"):
                    return {"ok": True, "cid": src, "already_archived": True}
                src_state = _optional_dict(src_conv.get("state"))
                if src_state is None:
                    return {"ok": False, "reason": "INVALID_SOURCE_STATE"}
                rs = _validated_run_state(src_state)
                if rs is None:
                    return {"ok": False, "reason": "INVALID_SOURCE_STATE"}
                if rs == "RUN_STATE_IDLE":
                    return (
                        archive_conversation(src, dry_run=dry_run)
                        if rpc_fn is None
                        else archive_conversation(src, dry_run=dry_run, rpc_fn=rpc_fn)
                    )
        except LoopbackRpcError as exc:
            return {"ok": False, "reason": f"SOURCE_CHECK_FAILED:{exc.code}"}
        except OSError:
            return {"ok": False, "reason": "ARCHIVE_LOCK_UNAVAILABLE"}

        if time.monotonic() >= deadline:
            return {"ok": False, "reason": "SOURCE_STILL_RUNNING"}
        time.sleep(0.5)


@dataclass
class SessionAuditItem:
    cid: str
    title: str
    project_id: str
    project_name: str
    workspace_path: str
    run_state: str
    category: str
    reason: str
    update_epoch: float
    step_count: int
    model: str = ""
    incoming_relay: Optional[Dict[str, Any]] = None
    incoming_binding: Optional[Dict[str, Any]] = None
    last_user_text: str = ""
    last_reply_tail: str = ""
    worktree_conflicts: List[str] = field(default_factory=list)
    enrichment: Dict[str, Any] = field(default_factory=dict)
    retry_depth: int = 0
    stalled_loop: bool = False
    state_source: str = ""
    stale_running: bool = False
    running_idle_mins: int = 0


def _collect_tag_lineage_details(
    conversations: List[Dict[str, Any]],
    anchor_store: Optional[AnchorLineageStore] = None,
) -> Tuple[
    Dict[str, float],
    Set[str],
    Dict[str, List[Tuple[float, str]]],
    Dict[str, Tuple[str, float]],
]:
    """
    從原生 tags 解析去重關係並保留真實子對話 CID 邊與 lineage 終端節點資訊，供 audit 與 auto-archive 共用。
    """
    superseded_at: Dict[str, float] = {}
    tag_edges: Dict[str, List[Tuple[float, str]]] = {}
    lineage_members: Dict[str, List[Tuple[int, int, float, float, str]]] = {}

    for conv in conversations:
        if not isinstance(conv, dict):
            continue
        cid = str(conv.get("id") or "").strip()
        if not cid:
            continue
        meta = _as_dict(conv.get("metadata"))
        ann_opt = _optional_dict(conv.get("annotations"))
        ann = ann_opt if ann_opt is not None else {}
        state = _as_dict(conv.get("state"))
        tags = _as_str_list(meta.get("tags")) + _as_str_list(ann.get("tags"))
        created_ts = _finite_epoch(parse_iso_epoch(meta.get("createTime")))
        updated_ts = _finite_epoch(parse_iso_epoch(state.get("updateTime"))) or created_ts
        is_running = 1 if str(state.get("runState") or "") in {"RUN_STATE_RUNNING", "RUN_STATE_CANCELLING"} else 0

        inc = _as_dict(anchor_store.incoming_by_spawned.get(cid)) if anchor_store else {}
        seq = _parse_nonneg_int(inc.get("seq"))
        if not seq:
            title_str = str(ann.get("title") or state.get("summary") or "")
            m_seq = re.search(r"·\s*(?:续|續)\s*#(\d+)\b", title_str)
            if m_seq:
                seq = _parse_nonneg_int(m_seq.group(1))
        lineage_id = str(inc.get("lineage_id") or "").strip()

        for tag in tags:
            if tag.startswith(RESUMED_FROM_PREFIX):
                parent_cid = tag[len(RESUMED_FROM_PREFIX) :].strip()
                # 排除自指標籤，並保留真實子對話 cid 以便計算子對話最新使用者活動時間
                if parent_cid and parent_cid != cid:
                    edge_ts = created_ts or updated_ts
                    superseded_at[parent_cid] = max(superseded_at.get(parent_cid, 0.0), edge_ts)
                    if edge_ts > 0:
                        tag_edges.setdefault(parent_cid, []).append((edge_ts, cid))
            elif tag.startswith("lineage:") and not lineage_id:
                lineage_id = tag.split(":", 1)[1].strip()

        # 已封存節點、畸形 annotations 與子代理不得競逐 lineage tip，避免把唯一仍活躍的主對話誤判為舊兄弟節點
        if lineage_id and ann_opt is not None and not ann.get("archived") and not meta.get("parentConversationId"):
            lineage_members.setdefault(lineage_id, []).append(
                (is_running, seq, created_ts, updated_ts, cid)
            )

    older_lineage_siblings: Set[str] = set()
    older_lineage_tips: Dict[str, Tuple[str, float]] = {}
    for members in lineage_members.values():
        if len(members) <= 1:
            continue
        # 同時保留「最高 seq／最晚建立的最終葉節點」以及「任何仍在 RUNNING 的分岔節點」，避免較早分岔執行中時誤封存最終葉節點
        tip = max(members, key=lambda m: (m[1], m[2], m[3], m[4]))
        tip_cid = tip[4]
        tip_ts = tip[2] or tip[3]
        for is_running, _, _, _, m_cid in members:
            if m_cid != tip_cid and not is_running:
                older_lineage_siblings.add(m_cid)
                prev_tip = older_lineage_tips.get(m_cid)
                if prev_tip is None or (tip_ts, tip_cid) > (prev_tip[1], prev_tip[0]):
                    older_lineage_tips[m_cid] = (tip_cid, tip_ts)

    return superseded_at, older_lineage_siblings, tag_edges, older_lineage_tips


def _collect_tag_lineage_with_edges(
    conversations: List[Dict[str, Any]],
    anchor_store: Optional[AnchorLineageStore] = None,
) -> Tuple[Dict[str, float], Set[str], Dict[str, List[Tuple[float, str]]]]:
    """
    從原生 tags 解析去重關係並保留真實子對話 CID 邊，供 audit 與 auto-archive 共用。
    """
    superseded_at, older_lineage_siblings, tag_edges, _ = _collect_tag_lineage_details(
        conversations, anchor_store
    )
    return superseded_at, older_lineage_siblings, tag_edges


def collect_tag_lineage(
    conversations: List[Dict[str, Any]],
    anchor_store: Optional[AnchorLineageStore] = None,
) -> Tuple[Dict[str, float], Set[str]]:
    """
    從原生 tags 解析兩類去重關係：
    1. resumed-from:<cid> 明確交棒時間；
    2. lineage:<id> 同一任務鏈中較舊的分岔／舊序號兄弟節點（例如 续 #2 未用、改由父節點另開 续 #3..#8）。
    """
    superseded_at, older_lineage_siblings, _ = _collect_tag_lineage_with_edges(conversations, anchor_store)
    return superseded_at, older_lineage_siblings


def _build_supersession_edges(
    anchor_store: AnchorLineageStore,
    tag_edges: Dict[str, List[Tuple[float, str]]],
) -> Dict[str, List[Tuple[float, str]]]:
    """整併原生標籤與 Compaction Guard relay 的有效出向交棒邊，過濾無效時間戳與自指循環。"""
    edges: Dict[str, List[Tuple[float, str]]] = {}
    for src_cid, edge_list in tag_edges.items():
        for ts, dst in edge_list:
            clean_ts = _finite_epoch(ts)
            if dst and dst != src_cid and clean_ts > 0:
                edges.setdefault(src_cid, []).append((clean_ts, dst))
    for src_cid, rel_list in anchor_store.outgoing_by_source.items():
        for rel in rel_list:
            dst = str(rel.get("spawned_cid") or "").strip()
            clean_ts = _finite_epoch(rel.get("created_at"))
            if dst and dst != src_cid and clean_ts > 0:
                edges.setdefault(src_cid, []).append((clean_ts, dst))
    return edges


def _best_supersession_target(
    brain_dir: str,
    src_cid: str,
    edges: Dict[str, List[Tuple[float, str]]],
    *,
    active_cids: Set[str],
    transcript_cache: Dict[str, TranscriptSummary],
    max_epoch: Optional[float] = None,
) -> Tuple[float, str]:
    """在所有存在活躍接棒目標的出向邊中選出有效時間點最大的子對話（避免早期 relay 的較新子對話活動被後建邊覆蓋）。"""
    best_eff = 0.0
    best_sup = 0.0
    best_dst = ""
    for sup_ts, dst in edges.get(src_cid, ()):
        if not _has_active_target(dst, active_cids, edges, source_cid=src_cid):
            continue
        eff = effective_supersession_epoch(
            brain_dir,
            sup_ts,
            dst,
            source_cid=src_cid,
            active_cids=active_cids,
            transcript_cache=transcript_cache,
            max_epoch=max_epoch,
            inspect_fn=inspect_transcript,
        )
        if (eff, sup_ts, dst) > (best_eff, best_sup, best_dst):
            best_eff = eff
            best_sup = sup_ts
            best_dst = dst
    return best_eff, best_dst

def _format_eof_contract_reason(contract: EofStateContract, *, from_section5: bool = False) -> str:
    prefix = "Idle 交接筆記 EOF 契約" if from_section5 else "EOF 狀態契約"
    detail = contract.gate or contract.reason
    if detail:
        return f"{prefix}: {contract.state} ({detail})"
    return f"{prefix}: {contract.state}"


def classify_leaf_session(
    conv: Dict[str, Any],
    ts_info: TranscriptSummary,
    anchor_store: AnchorLineageStore,
    project_name: str,
    workspace_path: str,
    *,
    now_epoch: Optional[float] = None,
    stale_running_sec: float = DEFAULT_STALE_RUNNING_SECONDS,
) -> SessionAuditItem:
    cid = str(conv.get("id") or "")
    meta = _as_dict(conv.get("metadata"))
    ann = _as_dict(conv.get("annotations"))
    state = _as_dict(conv.get("state"))
    run_state = str(state.get("runState") or "RUN_STATE_IDLE")
    title = str(ann.get("title") or state.get("summary") or f"Session {cid[:8]}").strip()
    update_epoch = parse_iso_epoch(state.get("updateTime") or meta.get("createTime"))
    project_id = str(meta.get("projectId") or "")

    raw_relay = anchor_store.incoming_by_spawned.get(cid)
    incoming_relay = raw_relay if isinstance(raw_relay, dict) else None
    incoming_binding = None
    if incoming_relay:
        if incoming_relay.get("workspace_path"):
            workspace_path = str(incoming_relay["workspace_path"])
        op_id = str(incoming_relay.get("operation_id") or "").strip()
        raw_binding = anchor_store.bindings_by_op.get(op_id)
        incoming_binding = raw_binding if isinstance(raw_binding, dict) else None

    model = (
        ts_info.last_model
        or str((incoming_relay or {}).get("model") or (incoming_relay or {}).get("requested_model") or "")
    )
    tail_snippet = re.sub(r"\s+", " ", ts_info.last_content.strip())[-180:]

    if run_state in {"RUN_STATE_RUNNING", "RUN_STATE_CANCELLING"}:
        stale_running = False
        running_idle_mins = 0
        running_reason = "正在執行中"
        if (
            ts_info.exists
            and ts_info.mtime_epoch > 0
            and math.isfinite(ts_info.mtime_epoch)
            and math.isfinite(stale_running_sec)
            and stale_running_sec > 0
        ):
            ref_now = time.time() if now_epoch is None else now_epoch
            idle_sec = ref_now - ts_info.mtime_epoch
            if math.isfinite(idle_sec) and idle_sec >= stale_running_sec:
                stale_running = True
                running_idle_mins = int(idle_sec // 60)
                running_reason = f"正在執行中 ⚠️疑似卡死 (transcript 閒置 {running_idle_mins}m)"
        return SessionAuditItem(
            cid=cid,
            title=title,
            project_id=project_id,
            project_name=project_name,
            workspace_path=workspace_path,
            run_state=run_state,
            category="RUNNING",
            reason=running_reason,
            update_epoch=update_epoch,
            step_count=ts_info.step_count,
            model=model,
            incoming_relay=incoming_relay,
            incoming_binding=incoming_binding,
            last_user_text=ts_info.last_user_text,
            last_reply_tail=tail_snippet,
            state_source="structural",
            stale_running=stale_running,
            running_idle_mins=running_idle_mins,
        )

    # 1. Compaction Guard 交接寫到一半中斷的交易
    if cid in anchor_store.pending_ops_by_source:
        op = anchor_store.pending_ops_by_source[cid]
        return SessionAuditItem(
            cid=cid,
            title=title,
            project_id=project_id,
            project_name=project_name,
            workspace_path=workspace_path,
            run_state=run_state,
            category="PAUSED_PENDING_RELAY",
            reason=f"交接交易未完成 (phase={op.get('phase')})",
            update_epoch=update_epoch,
            step_count=ts_info.step_count,
            model=model,
            incoming_relay=incoming_relay,
            incoming_binding=incoming_binding,
            last_user_text=ts_info.last_user_text,
            last_reply_tail=tail_snippet,
            state_source="structural",
        )

    # 2. 已建立 handoff 續集（如 --mode idle）但尚未啟動：先檢查第五節 EOF 契約或凍結之安全閘門／選擇題／已完工啟發式規則
    unconsumed_binding = bool(
        incoming_binding
        and incoming_binding.get("delivery_state") != "acknowledged"
        and not incoming_binding.get("consumed_at")
    )
    if (unconsumed_binding and ts_info.planner_count == 0) or (
        incoming_relay and ts_info.planner_count == 0
    ) or (not ts_info.exists) or (ts_info.step_count > 0 and ts_info.planner_count == 0):
        sec5 = read_anchor_section5(incoming_relay)
        sec5_match = classify_anchor_section5(sec5)
        if sec5_match is not None:
            sec5_category, sec5_reason, sec5_source, sec5_tail = sec5_match
            return SessionAuditItem(
                cid=cid,
                title=title,
                project_id=project_id,
                project_name=project_name,
                workspace_path=workspace_path,
                run_state=run_state,
                category=sec5_category,
                reason=sec5_reason,
                update_epoch=update_epoch,
                step_count=ts_info.step_count,
                model=model,
                incoming_relay=incoming_relay,
                incoming_binding=incoming_binding,
                last_user_text=ts_info.last_user_text,
                last_reply_tail=sec5_tail,
                state_source=sec5_source,
            )
        return SessionAuditItem(
            cid=cid,
            title=title,
            project_id=project_id,
            project_name=project_name,
            workspace_path=workspace_path,
            run_state=run_state,
            category="PAUSED_UNSTARTED",
            reason="已建立對話或交接快照，但尚未開始執行",
            update_epoch=update_epoch,
            step_count=ts_info.step_count,
            model=model,
            incoming_relay=incoming_relay,
            incoming_binding=incoming_binding,
            last_user_text=ts_info.last_user_text,
            last_reply_tail=tail_snippet,
            state_source="structural",
        )

    # 3. 執行中途斷線：最後一步不是完成的文字回覆（例如停在工具輸出、錯誤、取消或空白回應）
    if (
        ts_info.last_type != "PLANNER_RESPONSE"
        or ts_info.last_status != "DONE"
        or not ts_info.last_content.strip()
    ):
        return SessionAuditItem(
            cid=cid,
            title=title,
            project_id=project_id,
            project_name=project_name,
            workspace_path=workspace_path,
            run_state=run_state,
            category="PAUSED_INTERRUPTED",
            reason=f"執行中途停住 (last={ts_info.last_type or 'EMPTY'}:{ts_info.last_status or 'NONE'})",
            update_epoch=update_epoch,
            step_count=ts_info.step_count,
            model=model,
            incoming_relay=incoming_relay,
            incoming_binding=incoming_binding,
            last_user_text=ts_info.last_user_text,
            last_reply_tail=tail_snippet,
            state_source="structural",
        )

    # Tier-2 顯式 EOF 狀態契約：必須傳入未呼叫 .strip() 的原始文本，避免削去首行 4 空格／Tab 縮排而將縮排程式碼範例誤判為真實契約
    eof_contract = parse_eof_state_contract(ts_info.last_content)
    if eof_contract is not None:
        return SessionAuditItem(
            cid=cid,
            title=title,
            project_id=project_id,
            project_name=project_name,
            workspace_path=workspace_path,
            run_state=run_state,
            category=eof_contract.state,
            reason=_format_eof_contract_reason(eof_contract),
            update_epoch=update_epoch,
            step_count=ts_info.step_count,
            model=model,
            incoming_relay=incoming_relay,
            incoming_binding=incoming_binding,
            last_user_text=ts_info.last_user_text,
            last_reply_tail=tail_snippet,
            state_source="eof_contract",
        )

    # 4. Tier-3（已凍結維護模式）：命中憲法安全閘門或審查上限，必須由人類決策
    # 先剝除已閉合的圍欄程式碼區塊與空行，掃描完整非圍欄內容（不截斷 200 行／64K），防堵長列表推擠繞過
    last_text = ts_info.last_content.strip()
    non_fenced = _strip_fenced_code(last_text)
    gate_full_lines = [ln for ln in non_fenced.splitlines() if ln.strip()]
    norm_full_lines = [_strip_invisible_unicode(ln) for ln in gate_full_lines]
    gate_full_text = "\n".join(norm_full_lines)

    # 先於完整正規化文字（含引用區塊）檢查未合併否定詞，防止 ZWSP 拆字或 > PR #2 尚未合併遭掩蓋
    neg_merged = re.search(
        r"(?:\bNOT\s*(?:YET\s*)?MERGED\b|\bdo\s*not\s*merge\b|\bdon't\s*merge\b|尚未\s*(?:合併|merge)|還沒\s*(?:合併|merge)|還未\s*(?:合併|merge)|未合併|待合併|\bunmerged\b)",
        gate_full_text,
        re.IGNORECASE,
    )
    unquoted_lines = [
        ln_norm for ln_raw, ln_norm in zip(gate_full_lines, norm_full_lines)
        if not ln_raw.lstrip().startswith(">")
    ]
    unquoted_text = "\n".join(unquoted_lines)
    pos_merged = re.search(
        r"(?:已合併至\s*(?:main|master)\b|\bMERGED\s+(?:into|to)\s+(?:main|master)\b|PR\s*#?\d+\s*(?:已合併|MERGED))",
        unquoted_text,
        re.IGNORECASE,
    )
    has_real_done_heading = bool(
        re.search(r"(?m)^ {0,3}###\s+Done(?:\s*$|\s*\(|\s*[:—-]\s*(?!NOT\b))", unquoted_text, re.IGNORECASE)
    )
    has_merged_done = bool(has_real_done_heading and pos_merged and not neg_merged)

    if has_merged_done:
        # 僅安全忽略明確標記「歷史說明／先前曾觸發」且未含任何仍待處理／英文阻擋詞或 PR 編號的引用行
        filtered_lines: List[str] = []
        for ln_raw, ln_norm in zip(gate_full_lines, norm_full_lines):
            if ln_raw.lstrip().startswith(">"):
                is_historical_note = bool(
                    re.search(r"^\s*>\s*(?:歷史說明|先前曾觸發)", ln_norm, re.IGNORECASE)
                    and not re.search(
                        r"(?:但|目前|尚未|還沒|未通過|請勿|禁止|勿|停|失敗|缺少|風險|仍|待|PR\s*#?\d+|"
                        r"\b(?:required|needed|must|before|pending|awaiting|blocked|destructive|missing|failing|failed|not|don't|do\s+not|stop|stopped|halted|risk|warning|unapproved|unmerged|after|grant(?:ed)?|still)\b)",
                        ln_norm,
                        re.IGNORECASE,
                    )
                )
                if is_historical_note:
                    continue
            filtered_lines.append(ln_raw)
        gate_inspect_text = "\n".join(filtered_lines)
    else:
        gate_inspect_text = "\n".join(gate_full_lines)

    # 僅在未經 NFKC 轉換的原始文本確有 ASCII `### Done` 標題、且僅針對嚴格位於 ### Done 節內
    # （遇到任何 #..###### 標題即重設）之純粹文件／測試說明行（經 ZWSP 正規化檢查且不含任何阻擋詞）才豁免行內反引號
    gate_hit = matches_gate_pattern(gate_inspect_text)
    if gate_hit and has_real_done_heading and re.search(r"(?m)^ {0,3}###\s+Done(?:\s*$|\s*\(|\s*[:—-])", non_fenced, re.IGNORECASE):
        in_done_section = False
        sanitized_lines: List[str] = []
        for ln_raw in gate_inspect_text.splitlines():
            ln_norm = _strip_invisible_unicode(ln_raw)
            if re.match(r"^ {0,3}#{1,6}\s+", ln_raw):
                in_done_section = bool(re.match(r"^ {0,3}###\s+Done(?:\s*$|\s*\(|\s*[:—-])", ln_raw, re.IGNORECASE))
            is_doc_note = bool(
                in_done_section
                and re.search(r"(?:文件|說明|更新|新增|修正|測試|\b(?:regex|pattern|docs?|readme|tests?|examples?|comments?)\b)", ln_norm, re.IGNORECASE)
                and not re.search(
                    r"(?:需要|必須|需|狀態|等待|待|阻擋|暫停|確認|上限|達|觸發|尚未|還沒|未通過|請勿|禁止|勿|停|失敗|缺少|風險|仍|"
                    r"\b(?:status|blocked|pending|waiting|awaiting|upon|requires?|needed|needs|hit|reached|exceeded|triggered|limit|before|missing|failing|failed|not|don't|do\s+not|stop|stopped|halted|risk|warning|unapproved|unmerged|after|grant(?:ed)?|still)\b)",
                    ln_norm,
                    re.IGNORECASE,
                )
            )
            sanitized_lines.append(_strip_inline_code_spans(ln_raw) if is_doc_note else ln_raw)
        gate_hit = matches_gate_pattern("\n".join(sanitized_lines))

    if gate_hit:
        return SessionAuditItem(
            cid=cid,
            title=title,
            project_id=project_id,
            project_name=project_name,
            workspace_path=workspace_path,
            run_state=run_state,
            category="BLOCKED_GATE",
            reason="停在審查／擁有者安全閘門，需人工確認",
            update_epoch=update_epoch,
            step_count=ts_info.step_count,
            model=model,
            incoming_relay=incoming_relay,
            incoming_binding=incoming_binding,
            last_user_text=ts_info.last_user_text,
            last_reply_tail=tail_snippet,
            state_source="heuristic_fallback",
        )

    # 5. 結尾是詢問使用者的選擇題或確認問句（清掉圍欄／縮排／行內碼／URL 與句尾粗體標記，避免範例選項或 **問句？** 誤判）
    choice_text = _strip_fenced_and_inline_code(last_text)
    choice_tail_lines = [ln for ln in choice_text.splitlines() if ln.strip()][-30:]
    choice_tail_block = "\n".join(choice_tail_lines)[-4000:]
    last_line_raw = choice_tail_lines[-1].strip() if choice_tail_lines else ""
    last_line = re.sub(r"[*_~\"'」』）)]+$", "", last_line_raw)
    if _USER_CHOICE_PATTERNS.search(choice_tail_block) or last_line.endswith(("?", "？")):
        return SessionAuditItem(
            cid=cid,
            title=title,
            project_id=project_id,
            project_name=project_name,
            workspace_path=workspace_path,
            run_state=run_state,
            category="WAITING_USER",
            reason="停在選擇題或確認提問，等待使用者回覆",
            update_epoch=update_epoch,
            step_count=ts_info.step_count,
            model=model,
            incoming_relay=incoming_relay,
            incoming_binding=incoming_binding,
            last_user_text=ts_info.last_user_text,
            last_reply_tail=tail_snippet,
            state_source="heuristic_fallback",
        )

    # 6. 正常完成回覆
    return SessionAuditItem(
        cid=cid,
        title=title,
        project_id=project_id,
        project_name=project_name,
        workspace_path=workspace_path,
        run_state=run_state,
        category="DONE",
        reason="已完成當輪交付",
        update_epoch=update_epoch,
        step_count=ts_info.step_count,
        model=model,
        incoming_relay=incoming_relay,
        incoming_binding=incoming_binding,
        last_user_text=ts_info.last_user_text,
        last_reply_tail=tail_snippet,
        state_source="heuristic_fallback",
    )


def find_superseded_conversations(
    *,
    limit: int = 200,
    caller_cid: Optional[str] = None,
    brain_root: Optional[str] = None,
    anchor_root: Optional[str] = None,
    conversations: Optional[List[Dict[str, Any]]] = None,
    now_epoch: Optional[float] = None,
) -> List[Dict[str, Any]]:
    """找出目前未封存清單中「已確認交棒給後續對話、且本身處於 IDLE」的所有舊世代對話。"""
    caller = (
        caller_cid
        if caller_cid is not None
        else os.getenv("ANTIGRAVITY_CONVERSATION_ID", "")
    ).strip()
    brain_dir = os.path.expanduser(brain_root or "~/.gemini/antigravity/brain")
    anc_dir = os.path.expanduser(anchor_root or "~/.antigravity-anchors")

    convs = conversations if conversations is not None else list_recent_conversations(limit)
    anchor_store = load_anchor_store(anc_dir)
    _, older_lineage_siblings, tag_edges, older_lineage_tips = _collect_tag_lineage_details(
        convs, anchor_store
    )
    supersession_edges = _build_supersession_edges(anchor_store, tag_edges)
    # 畸形 annotations 無法確認是否已封存，排除於 active_cids 之外以免誤壓制或觸發父對話封存。
    active_cids: Set[str] = set()
    for conv in convs:
        if not isinstance(conv, dict):
            continue
        conv_id = str(conv.get("id") or "").strip()
        if not conv_id:
            continue
        conv_ann = _optional_dict(conv.get("annotations"))
        if conv_ann is not None and not conv_ann.get("archived"):
            active_cids.add(conv_id)
    transcript_cache: Dict[str, TranscriptSummary] = {}
    # 未指定時鐘覆寫時預設採用真實系統時間，確保正式路徑同樣執行未來時間戳防護；非有限值或 bool 直接 fail-closed。
    now = time.time() if now_epoch is None else now_epoch
    if isinstance(now, bool) or not isinstance(now, (int, float)) or not math.isfinite(now):
        return []
    max_epoch = now + 300.0

    candidates: List[Dict[str, Any]] = []
    for conv in convs:
        if not isinstance(conv, dict):
            continue
        cid = str(conv.get("id") or "").strip()
        if not cid or cid == caller:
            continue
        ann = _optional_dict(conv.get("annotations"))
        if ann is None or ann.get("archived"):
            continue
        state = _optional_dict(conv.get("state"))
        if state is None:
            continue
        run_state = _validated_run_state(state)
        # 絕對不可封存仍在執行中、或 state/annotations/runState 畸形而無法確認已停止的對話
        if run_state != "RUN_STATE_IDLE":
            continue

        title = str(ann.get("title") or state.get("summary") or f"Session {cid[:8]}").strip()
        if cid in older_lineage_siblings:
            ts_info = transcript_cache.get(cid) or inspect_transcript(brain_dir, cid)
            transcript_cache[cid] = ts_info
            tip_cid, tip_ts = older_lineage_tips.get(cid, ("", 0.0))
            eff_tip_ts = effective_supersession_epoch(
                brain_dir,
                tip_ts,
                tip_cid,
                source_cid=cid,
                active_cids=active_cids,
                transcript_cache=transcript_cache,
                max_epoch=max_epoch,
                inspect_fn=inspect_transcript,
            )
            # 若 tip 時間戳被判定為未來偏差（tip_ts > 0 但 eff_tip_ts == 0），一律 fail-closed 不得封存兄弟節點；
            # 若使用者在終端葉節點之後又回到舊兄弟節點發言，同樣保留不封存。
            if (eff_tip_ts > 0 or tip_ts <= 0) and ts_info.last_user_epoch <= (eff_tip_ts + 10.0):
                candidates.append(
                    {
                        "cid": cid,
                        "title": title,
                        "reason": "older_lineage_sibling",
                    }
                )
                continue

        eff_ts, dst = _best_supersession_target(
            brain_dir,
            cid,
            supersession_edges,
            active_cids=active_cids,
            transcript_cache=transcript_cache,
            max_epoch=max_epoch,
        )
        if eff_ts > 0 and dst:
            ts_info = transcript_cache.get(cid) or inspect_transcript(brain_dir, cid)
            transcript_cache[cid] = ts_info
            if ts_info.last_user_epoch <= (eff_ts + 10.0):
                candidates.append(
                    {
                        "cid": cid,
                        "title": title,
                        "reason": f"handed_off_to:{dst[:8]}",
                    }
                )
    return candidates


def _archive_targets_parallel(
    targets: List[Dict[str, Any]],
    *,
    dry_run: bool = False,
) -> List[Dict[str, Any]]:
    """共用平行封存派發器，供 --archive-superseded 與 --archive-done 單一來源複用。"""
    if not targets:
        return []
    results: List[Dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=min(8, len(targets))) as pool:
        fut_map = {
            pool.submit(archive_conversation, item["cid"], dry_run=dry_run): item
            for item in targets
        }
        for fut in as_completed(fut_map):
            item = fut_map[fut]
            try:
                res = fut.result()
                results.append({**item, **res})
            except Exception as exc:
                results.append({**item, "ok": False, "error": str(exc)})
    return results


def archive_superseded_sessions(
    *,
    limit: int = 200,
    dry_run: bool = False,
    caller_cid: Optional[str] = None,
    brain_root: Optional[str] = None,
    anchor_root: Optional[str] = None,
    conversations: Optional[List[Dict[str, Any]]] = None,
    now_epoch: Optional[float] = None,
) -> List[Dict[str, Any]]:
    targets = find_superseded_conversations(
        limit=limit,
        caller_cid=caller_cid,
        brain_root=brain_root,
        anchor_root=anchor_root,
        conversations=conversations,
        now_epoch=now_epoch,
    )
    return _archive_targets_parallel(targets, dry_run=dry_run)


def parse_older_than_hours(raw: Any) -> float:
    """嚴格驗證 --older-than-hours（必須為有限非負數，拒絕布林值與 NaN/Inf）。"""
    if isinstance(raw, bool):
        raise ValueError("--older-than-hours must be a finite number >= 0.")
    raw_str = str(raw).strip()
    if not raw_str:
        raise ValueError("--older-than-hours must be a finite number >= 0.")
    try:
        val = float(raw_str)
    except ValueError as exc:
        raise ValueError(f"--older-than-hours must be a valid number (got {raw!r}).") from exc
    if not math.isfinite(val) or val < 0.0 or not math.isfinite(val * 3600.0):
        raise ValueError(f"--older-than-hours must be finite, >= 0, and not overflow seconds (got {raw!r}).")
    return val


def _normalize_older_than_hours_argv(argv: Sequence[str], other_value_flags: Set[str]) -> List[str]:
    """將 `--older-than-hours -inf/-nan` 預先綁定為 `--older-than-hours=<val>`，避免 argparse 誤判為短旗標遺失 JSON 錯誤。"""
    out: List[str] = []
    idx = 0
    total = len(argv)
    while idx < total:
        tok = argv[idx]
        if tok == "--":
            out.extend(argv[idx:])
            break
        if tok in other_value_flags and (idx + 1) < total:
            out.append(tok)
            out.append(argv[idx + 1])
            idx += 2
            continue
        if (
            tok == "--older-than-hours"
            and (idx + 1) < total
            and argv[idx + 1].strip().lower() in {"-inf", "-infinity", "-nan"}
        ):
            out.append(f"--older-than-hours={argv[idx + 1]}")
            idx += 2
            continue
        out.append(tok)
        idx += 1
    return out


def find_archivable_done_sessions(
    *,
    older_than_hours: float = DEFAULT_ARCHIVE_DONE_OLDER_THAN_HOURS,
    limit: int = 200,
    caller_cid: Optional[str] = None,
    brain_root: Optional[str] = None,
    config_root: Optional[str] = None,
    anchor_root: Optional[str] = None,
    conversations: Optional[List[Dict[str, Any]]] = None,
    now_epoch: Optional[float] = None,
) -> List[Dict[str, Any]]:
    """
    找出可安全封存的歷史 DONE 葉節點，防止大量已完成對話擠爆 --limit 80 視窗造成雷達失明。
    嚴格 Fail-Closed：僅挑 RUN_STATE_IDLE 且分類為 DONE、具明確 updateTime 且早於 cutoff、
    無未封存交棒前驅／同 lineage 兄弟／活躍子代理後代的葉節點。
    """
    eff_hours = parse_older_than_hours(older_than_hours)
    now = time.time() if now_epoch is None else now_epoch
    if isinstance(now, bool) or not isinstance(now, (int, float)) or not math.isfinite(now):
        return []
    cutoff_epoch = now - (eff_hours * 3600.0)
    caller = (caller_cid if caller_cid is not None else os.environ.get("ANTIGRAVITY_CONVERSATION_ID", "")).strip()
    brain_dir = os.path.expanduser(brain_root or "~/.gemini/antigravity/brain")
    anc_dir = os.path.expanduser(anchor_root or "~/.antigravity-anchors")
    convs = conversations if conversations is not None else list_recent_conversations(limit)

    anchor_store = load_anchor_store(anc_dir)
    _, _, tag_edges, _ = _collect_tag_lineage_details(convs, anchor_store)
    supersession_edges = _build_supersession_edges(anchor_store, tag_edges)

    # 將畸形 annotations 視為未封存，避免誤判前驅或子代理已安全離場
    unarchived_cids: Set[str] = set()
    parent_of: Dict[str, str] = {}
    lineage_members: Dict[str, Set[str]] = {}
    blocking_subagents: List[str] = []
    confirmed_idle_cids: Set[str] = set()
    for conv in convs:
        if not isinstance(conv, dict):
            continue
        cid = str(conv.get("id") or "").strip()
        if not cid:
            continue
        # 記錄所有節點的 parent 連結（含已封存中繼節點），避免中繼 subagent 已封存時截斷後代保護鏈
        meta = _optional_dict(conv.get("metadata"))
        raw_parent = meta.get("parentConversationId") if meta is not None else None
        parent_cid = raw_parent.strip() if isinstance(raw_parent, str) else ""
        if parent_cid and parent_cid != cid:
            parent_of[cid] = parent_cid
        ann = _optional_dict(conv.get("annotations"))
        if ann is not None and ann.get("archived"):
            continue
        unarchived_cids.add(cid)
        state = _optional_dict(conv.get("state"))

        # 收集同 lineage 的未封存成員（含 anchor 與 tags），防止封存 tip 讓舊兄弟復活成幽靈 PAUSED_*
        inc = _as_dict(anchor_store.incoming_by_spawned.get(cid)) if anchor_store else {}
        lineage_id = str(inc.get("lineage_id") or "").strip()
        if not lineage_id:
            tags = (
                (_as_str_list(meta.get("tags")) if meta is not None else [])
                + (_as_str_list(ann.get("tags")) if ann is not None else [])
            )
            for tag in tags:
                if tag.startswith("lineage:"):
                    lineage_id = tag.split(":", 1)[1].strip()
                    if lineage_id:
                        break
        if lineage_id:
            lineage_members.setdefault(lineage_id, set()).add(cid)

        explicit_upd = _finite_epoch(parse_iso_epoch(state.get("updateTime"))) if state is not None else 0.0
        run_state = _validated_run_state(state) if state is not None else None
        is_confirmed_idle_old = (
            meta is not None
            and ann is not None
            and state is not None
            and run_state == "RUN_STATE_IDLE"
            and explicit_upd > 0.0
            and explicit_upd <= cutoff_epoch
        )
        # 子代理若仍執行中、剛更新、是呼叫端自身、欄位畸形或 transcript 剛寫入，須保護其所有父層免於被封存
        sub_ts_recent = False
        if parent_cid and is_confirmed_idle_old:
            sub_ts = inspect_transcript(brain_dir, cid)
            if sub_ts.exists and (
                not math.isfinite(sub_ts.mtime_epoch)
                or sub_ts.mtime_epoch <= 0.0
                or sub_ts.mtime_epoch > cutoff_epoch
                or sub_ts.last_user_epoch > cutoff_epoch
            ):
                sub_ts_recent = True
        if parent_cid and (cid == caller or not is_confirmed_idle_old or sub_ts_recent):
            blocking_subagents.append(cid)
        # 必須先驗證原始 metadata/annotations/state/runState 與明確 updateTime（不退回 createTime），避免 audit_sessions 正規化後誤封存
        if cid != caller and is_confirmed_idle_old:
            confirmed_idle_cids.add(cid)

    # 沿 parentConversationId 鏈向上剔除具活躍／近期／畸形子代理後代之父層（含環狀防護）
    for sub_cid in blocking_subagents:
        seen_parents: Set[str] = set()
        cur_parent = parent_of.get(sub_cid, "")
        while cur_parent and cur_parent not in seen_parents:
            seen_parents.add(cur_parent)
            confirmed_idle_cids.discard(cur_parent)
            cur_parent = parent_of.get(cur_parent, "")

    # 若存在交棒前驅邊（即使前驅已落在有限視窗外，寧可保守不封存以免誤復活）或同 lineage 兄弟，
    # 先禁止封存終端 DONE 以免舊節點復活重複續跑；僅在明確看到前驅 annotations.archived==True 時視為已封存。
    archived_cids = {
        str(c.get("id") or "").strip()
        for c in convs
        if isinstance(c, dict)
        and str(c.get("id") or "").strip()
        and (_optional_dict(c.get("annotations")) or {}).get("archived")
    }
    protected_by_lineage: Set[str] = set()
    for members in lineage_members.values():
        if len(members) >= 2:
            protected_by_lineage.update(members)
    confirmed_idle_cids.difference_update(protected_by_lineage)

    has_unarchived_predecessor: Set[str] = set()
    for src, edges in supersession_edges.items():
        if src in archived_cids:
            continue
        seen_dst: Set[str] = {src}
        stack = [dst for _, dst in edges]
        while stack:
            dst = stack.pop()
            if not dst or dst in seen_dst:
                continue
            seen_dst.add(dst)
            has_unarchived_predecessor.add(dst)
            for _, nxt in supersession_edges.get(dst, ()):
                if nxt not in seen_dst:
                    stack.append(nxt)
    confirmed_idle_cids.difference_update(has_unarchived_predecessor)

    if not confirmed_idle_cids:
        return []

    # 停用 max_age_hours 過濾並重用同一份 conversations，以掃描完整 limit 視窗且維持 active_cids 一致
    items, _ = audit_sessions(
        limit=limit,
        max_age_hours=0.0,
        caller_cid=caller,
        brain_root=brain_root,
        config_root=config_root,
        anchor_root=anchor_root,
        conversations=convs,
        now_epoch=now,
    )
    targets: List[Dict[str, Any]] = []
    for it in items:
        if it.cid not in confirmed_idle_cids or it.category != "DONE" or it.run_state != "RUN_STATE_IDLE":
            continue
        if not math.isfinite(it.update_epoch) or it.update_epoch <= 0.0:
            continue
        if it.update_epoch > cutoff_epoch:
            continue
        # 若 transcript 讀取失敗、mtime 未知/非有限，或近期有新發言/寫入（含 assistant／tool 回覆），
        # 即使 RPC updateTime 滯後亦必須 fail-closed 不得封存。
        ts_info = inspect_transcript(brain_dir, it.cid)
        if (
            not ts_info.exists
            or not math.isfinite(ts_info.mtime_epoch)
            or ts_info.mtime_epoch <= 0.0
            or ts_info.last_user_epoch > cutoff_epoch
            or ts_info.mtime_epoch > cutoff_epoch
        ):
            continue
        age_hours = max(0.0, (now - it.update_epoch) / 3600.0)
        targets.append(
            {
                "cid": it.cid,
                "title": it.title,
                "project_name": it.project_name,
                "age_hours": round(age_hours, 1),
                "reason": f"已完成 DONE 葉節點 (閒置 {age_hours:.1f}h >= {eff_hours:g}h)",
            }
        )
    return targets


def archive_done_sessions(
    *,
    older_than_hours: float = DEFAULT_ARCHIVE_DONE_OLDER_THAN_HOURS,
    limit: int = 200,
    dry_run: bool = False,
    caller_cid: Optional[str] = None,
    brain_root: Optional[str] = None,
    config_root: Optional[str] = None,
    anchor_root: Optional[str] = None,
    conversations: Optional[List[Dict[str, Any]]] = None,
    now_epoch: Optional[float] = None,
) -> List[Dict[str, Any]]:
    targets = find_archivable_done_sessions(
        older_than_hours=older_than_hours,
        limit=limit,
        caller_cid=caller_cid,
        brain_root=brain_root,
        config_root=config_root,
        anchor_root=anchor_root,
        conversations=conversations,
        now_epoch=now_epoch,
    )
    return _archive_targets_parallel(targets, dry_run=dry_run)


def list_recent_conversations(
    limit: int,
    ls_address: Optional[str] = None,
    csrf_token: Optional[str] = None,
    *,
    rpc_fn: Optional[Callable[..., Dict[str, Any]]] = None,
) -> List[Dict[str, Any]]:
    rpc = call_conversation_rpc if rpc_fn is None else rpc_fn
    collected: List[Dict[str, Any]] = []
    page_token = ""
    while len(collected) < limit:
        page_size = min(100, limit - len(collected))
        body: Dict[str, Any] = {"pageSize": page_size, "includeArchived": False}
        if page_token:
            body["pageToken"] = page_token
        resp = rpc(
            "ListConversations",
            body,
            ls_address=ls_address,
            csrf_token=csrf_token,
        )
        if not isinstance(resp, dict):
            break
        batch = resp.get("conversations") or []
        if not isinstance(batch, list) or not batch:
            break
        collected.extend(batch)
        page_token = str(resp.get("nextPageToken") or "")
        if not page_token:
            break
    return collected[:limit]


def audit_sessions(
    *,
    limit: int = DEFAULT_SCAN_LIMIT,
    max_age_hours: float = DEFAULT_MAX_AGE_HOURS,
    max_retries: int = rcb.DEFAULT_MAX_RETRIES,
    caller_cid: Optional[str] = None,
    brain_root: Optional[str] = None,
    config_root: Optional[str] = None,
    anchor_root: Optional[str] = None,
    conversations: Optional[List[Dict[str, Any]]] = None,
    now_epoch: Optional[float] = None,
    extra_running_out: Optional[List[SessionAuditItem]] = None,
) -> Tuple[List[SessionAuditItem], Dict[str, int]]:
    eff_max_retries = rcb.validate_max_retries(max_retries)
    now = time.time() if now_epoch is None else now_epoch
    caller = (
        caller_cid
        if caller_cid is not None
        else os.getenv("ANTIGRAVITY_CONVERSATION_ID", "")
    ).strip()
    brain_dir = os.path.expanduser(brain_root or "~/.gemini/antigravity/brain")
    cfg_dir = os.path.expanduser(config_root or "~/.gemini/config")
    anc_dir = os.path.expanduser(anchor_root or "~/.antigravity-anchors")

    convs = conversations if conversations is not None else list_recent_conversations(limit)
    projects_map = load_projects_map(cfg_dir)
    anchor_store = load_anchor_store(anc_dir)
    _, older_lineage_siblings, tag_edges, older_lineage_tips = _collect_tag_lineage_details(
        convs, anchor_store
    )
    supersession_edges = _build_supersession_edges(anchor_store, tag_edges)
    active_cids = {
        rcb._as_valid_cid(conv.get("id"))
        for conv in convs
        if isinstance(conv, dict)
        and rcb._as_valid_cid(conv.get("id"))
        and not _as_dict(conv.get("annotations")).get("archived")
    }
    transcript_cache: Dict[str, TranscriptSummary] = {}
    max_epoch = (now + 300.0) if math.isfinite(now) else None

    cutoff_epoch = (
        now - (max_age_hours * 3600.0)
        if math.isfinite(now) and math.isfinite(max_age_hours) and max_age_hours > 0
        else 0.0
    )
    stats = {
        "listed": len(convs),
        "superseded_skipped": 0,
        "age_skipped": 0,
        "subagent_skipped": 0,
        "anchor_store": 1 if anchor_store.available else 0,
    }
    items: List[SessionAuditItem] = []

    convs_by_id = {
        rcb._as_valid_cid(c.get("id")): c
        for c in convs
        if isinstance(c, dict) and rcb._as_valid_cid(c.get("id"))
    }
    for conv in convs:
        if not isinstance(conv, dict):
            continue
        cid = rcb._as_valid_cid(conv.get("id"))
        if not cid or cid == caller:
            continue
        meta = _as_dict(conv.get("metadata"))
        ann = _as_dict(conv.get("annotations"))
        state = _as_dict(conv.get("state"))
        # 即使呼叫端傳入含已封存對話的清單，也不得將其視為活躍葉節點回報或納入續跑
        if ann.get("archived"):
            continue
        run_state = str(state.get("runState") or "RUN_STATE_IDLE")
        is_active_running = run_state in {"RUN_STATE_RUNNING", "RUN_STATE_CANCELLING"}
        if meta.get("parentConversationId"):
            stats["subagent_skipped"] += 1
            if is_active_running and extra_running_out is not None:
                pid = str(meta.get("projectId") or "")
                own_relay = anchor_store.incoming_by_spawned.get(cid)
                relay_ws = str((own_relay or {}).get("workspace_path") or "").strip()
                cur_parent = str(meta.get("parentConversationId") or "").strip()
                seen_parents: Set[str] = set()
                # 向上追溯時同步繼承最近祖先的 relay workspace_path，避免 idle 父對話之執行中子代理誤用預設 projectId 目錄
                while cur_parent and cur_parent not in seen_parents and not (pid and relay_ws):
                    seen_parents.add(cur_parent)
                    if not relay_ws:
                        p_relay = anchor_store.incoming_by_spawned.get(cur_parent)
                        if p_relay and str(p_relay.get("workspace_path") or "").strip():
                            relay_ws = str(p_relay["workspace_path"]).strip()
                    parent_conv = convs_by_id.get(cur_parent) or {}
                    p_meta = _as_dict(parent_conv.get("metadata"))
                    if not pid:
                        pid = str(p_meta.get("projectId") or "")
                    cur_parent = str(p_meta.get("parentConversationId") or "").strip()
                proj_name, ws_path = projects_map.get(pid, (pid[:8] if pid else "global", ""))
                if relay_ws:
                    ws_path = relay_ws
                extra_running_out.append(
                    SessionAuditItem(
                        cid=cid,
                        title=str(ann.get("title") or f"Subagent {cid[:8]}"),
                        project_id=pid,
                        project_name=proj_name,
                        workspace_path=ws_path,
                        run_state=run_state,
                        category="RUNNING",
                        reason="執行中之子代理佔用工作目錄",
                        update_epoch=now,
                        step_count=0,
                    )
                )
            continue
        update_ts = parse_iso_epoch(state.get("updateTime") or meta.get("createTime"))
        # 仍在 RUNNING 中的長時對話不可因超過 max_age_hours 而被隱藏，否則工作目錄碰撞防護將產生盲區
        if cutoff_epoch and update_ts and update_ts < cutoff_epoch and not is_active_running:
            stats["age_skipped"] += 1
            continue

        ts_info = transcript_cache.get(cid) or inspect_transcript(brain_dir, cid)
        transcript_cache[cid] = ts_info
        # 若父對話仍在執行中、或交棒後使用者又回到原視窗輸入新指令（>10 秒寬限），不可將其視為已淘汰的舊節點
        if not is_active_running:
            if cid in older_lineage_siblings:
                tip_cid, tip_ts = older_lineage_tips.get(cid, ("", 0.0))
                eff_tip_ts = effective_supersession_epoch(
                    brain_dir,
                    tip_ts,
                    tip_cid,
                    source_cid=cid,
                    active_cids=active_cids,
                    transcript_cache=transcript_cache,
                    max_epoch=max_epoch,
                    inspect_fn=inspect_transcript,
                )
                if (eff_tip_ts > 0 or tip_ts <= 0) and ts_info.last_user_epoch <= (eff_tip_ts + 10.0):
                    stats["superseded_skipped"] += 1
                    continue

            eff_ts, dst = _best_supersession_target(
                brain_dir,
                cid,
                supersession_edges,
                active_cids=active_cids,
                transcript_cache=transcript_cache,
                max_epoch=max_epoch,
            )
            if eff_ts > 0 and dst and ts_info.last_user_epoch <= (eff_ts + 10.0):
                stats["superseded_skipped"] += 1
                continue

        pid = str(meta.get("projectId") or "")
        proj_name, ws_path = projects_map.get(pid, (pid[:8] if pid else "global", ""))
        item = classify_leaf_session(conv, ts_info, anchor_store, proj_name, ws_path, now_epoch=now)
        items.append(item)

    conflicts_map = rg.annotate_worktree_conflicts(
        items + (extra_running_out or []),
        auto_resumable_states=AUTO_RESUMABLE_STATES,
    )
    for it in items:
        it.worktree_conflicts = conflicts_map.get(it.cid, [])

    stats["stalled_loops"] = rcb.annotate_retry_depths(
        items,
        conversations=convs,
        brain_root=brain_dir,
        anchor_root=anc_dir,
        anchor_store=anchor_store,
        transcript_cache=transcript_cache,
        classify_fn=classify_leaf_session,
        inspect_fn=inspect_transcript,
        max_retries=eff_max_retries,
        max_epoch=max_epoch,
    )

    return items, stats


def synthesize_five_section_anchor(item: SessionAuditItem) -> str:
    """當暫停對話無既有 handoff 筆記時，自動合成合法五段式交接摘要，供 Compaction Guard 或原生提示詞接力。"""
    if item.incoming_relay:
        for key in ("anchor_path", "snapshot_path"):
            p = str(item.incoming_relay.get(key) or "")
            if p and os.path.isfile(p):
                try:
                    with open(p, "r", encoding="utf-8", errors="replace") as f:
                        text = f.read()
                    idx = text.find("## 1.")
                    if idx != -1:
                        return text[idx:].strip() + "\n"
                except OSError:
                    pass

    goal = item.last_user_text or item.title
    ws = item.workspace_path or "(use project default workspace)"
    tail = item.last_reply_tail or "(no final assistant output before interruption)"
    return (
        f"## 1. Goal and constraints\n"
        f"- Resume interrupted session `{item.cid}` (`{item.title}`).\n"
        f"- Latest authorized user request: {goal}\n"
        f"- Workspace: `{ws}`\n\n"
        f"## 2. Changed files and symbols\n"
        f"- Inspect `git status` and recent commits/worktrees in `{ws}` before making edits.\n\n"
        f"## 3. Open failures and checks\n"
        f"- Previous session stopped in state `{item.category}` ({item.reason}).\n"
        f"- Tail context: {tail}\n\n"
        f"## 4. Rejected approaches\n"
        f"- Do not redo already committed/merged work; verify current HEAD first.\n\n"
        f"## 5. Next steps and active files\n"
        f"- Verify current branch/PR state in `{ws}` and complete remaining authorized steps.\n"
    )


def resume_single_session(
    item: SessionAuditItem,
    *,
    prompt: str,
    model_override: str = "",
    dry_run: bool = False,
    archive_source: bool = True,
    cross_vendor_review: bool = False,
    drift_prefix: str = "",
    cg_scripts_dir: Optional[str] = None,
    rpc_fn: Optional[Callable[..., Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """優先透過 Compaction Guard execute_relay 保留完整 lineage，無安裝或跨目錄不符時自動降級為原生 CreateConversation。"""
    anchor_md = synthesize_five_section_anchor(item)
    # 必須在附加不可信的 git commit 漂移摘要前完成跨廠商意圖判定，防止 commit message 夾帶關鍵字誤觸複審政策
    instruction, cross_vendor_attached = build_effective_continue_prompt(
        item,
        prompt,
        cross_vendor_review=cross_vendor_review,
    )
    if drift_prefix:
        instruction = f"{drift_prefix}{instruction}"
    chosen_model = model_override.strip() or item.model or ""
    cg_dir = os.path.expanduser(
        cg_scripts_dir or "~/.gemini/config/plugins/compaction-guard/scripts"
    )

    # 路徑 A：若已安裝 Compaction Guard 且對話具備明確 workspace_path，優先走官方 execute_relay
    if os.path.isfile(os.path.join(cg_dir, "handoff_session.py")) and item.workspace_path and os.path.isdir(item.workspace_path):
        try:
            if cg_dir not in sys.path:
                sys.path.insert(0, cg_dir)
            import handoff_session  # type: ignore

            res = handoff_session.execute_relay(
                workspace_path=item.workspace_path,
                anchor_markdown=anchor_md,
                mode="continue",
                title=item.title,
                continue_prompt=instruction,
                model=chosen_model,
                task=str((item.incoming_relay or {}).get("task") or ""),
                source_cid=item.cid,
                project_id=item.project_id or None,
                dry_run=dry_run,
            )
            if res.get("ok"):
                source_archived = False
                if archive_source and not dry_run and item.run_state == "RUN_STATE_IDLE":
                    try:
                        arch_res = (
                            archive_conversation(item.cid)
                            if rpc_fn is None
                            else archive_conversation(item.cid, rpc_fn=rpc_fn)
                        )
                        source_archived = bool(arch_res.get("ok"))
                    except Exception:
                        source_archived = False
                out_a: Dict[str, Any] = {
                    "ok": True,
                    "source_cid": item.cid,
                    "title": item.title,
                    "project": item.project_name,
                    "via": "compaction-guard",
                    "dry_run": dry_run,
                    "source_archived": source_archived,
                    "cross_vendor_review": cross_vendor_attached,
                    "spawned_cid": res.get("spawned_cid", ""),
                    "spawned_title": res.get("spawned_title", item.title),
                }
                if drift_prefix:
                    out_a["drift_delta_injected"] = True
                return out_a
        except Exception:
            # 若因 worktree 切換導致 TARGET_MISMATCH 等限制，無縫降級至路徑 B 原生接力
            pass

    # 路徑 B：原生 ConversationService/CreateConversation 接力（加上 resumed-from:<cid> 標籤確保下次掃描自動去重）
    base_title = re.sub(r"\s*·\s*(?:续|續)\s*#\d+\s*$", "", item.title).strip() or item.title
    new_title = f"{base_title} · 續"
    composed_prompt = (
        f"{instruction}\n\n"
        f"---\n"
        f"### Handoff Summary (from `{item.cid[:8]}`)\n"
        f"{anchor_md}"
    )
    rpc_body: Dict[str, Any] = {
        "title": new_title,
        "tags": [f"{RESUMED_FROM_PREFIX}{item.cid}"],
        "prompt": [{"text": composed_prompt}],
    }
    if item.project_id:
        rpc_body["projectId"] = item.project_id
    if chosen_model:
        rpc_body["model"] = chosen_model

    if dry_run:
        out_dry: Dict[str, Any] = {
            "ok": True,
            "source_cid": item.cid,
            "title": item.title,
            "project": item.project_name,
            "via": "conversation-service",
            "dry_run": True,
            "cross_vendor_review": cross_vendor_attached,
            "spawned_cid": "(dry-run)",
            "spawned_title": new_title,
        }
        if drift_prefix:
            out_dry["drift_delta_injected"] = True
        return out_dry

    rpc = call_conversation_rpc if rpc_fn is None else rpc_fn
    resp = rpc("CreateConversation", rpc_body)
    created = resp.get("conversation") or {}
    spawned_id = str(created.get("id") or "")
    source_archived = False
    if spawned_id and archive_source and item.run_state == "RUN_STATE_IDLE":
        try:
            arch_res = (
                archive_conversation(item.cid)
                if rpc_fn is None
                else archive_conversation(item.cid, rpc_fn=rpc_fn)
            )
            source_archived = bool(arch_res.get("ok"))
        except Exception:
            source_archived = False
    out_b: Dict[str, Any] = {
        "ok": bool(spawned_id),
        "source_cid": item.cid,
        "title": item.title,
        "project": item.project_name,
        "via": "conversation-service",
        "dry_run": False,
        "source_archived": source_archived,
        "cross_vendor_review": cross_vendor_attached,
        "spawned_cid": spawned_id,
        "spawned_title": new_title,
    }
    if drift_prefix:
        out_b["drift_delta_injected"] = True
    return out_b


def format_markdown_report(
    items: List[SessionAuditItem],
    stats: Dict[str, int],
    elapsed_ms: float,
    include_done: bool = False,
) -> str:
    counts: Dict[str, int] = {}
    for it in items:
        counts[it.category] = counts.get(it.category, 0) + 1

    stalled_cnt = sum(1 for it in items if getattr(it, "stalled_loop", False) is True)
    stalled_summary = f" | **Stalled Loop (`STALLED_LOOP`)**: {stalled_cnt}" if stalled_cnt > 0 else ""
    stale_running_cnt = sum(1 for it in items if getattr(it, "stale_running", False) is True)
    stale_running_summary = f" | **Stale Running**: {stale_running_cnt}" if stale_running_cnt > 0 else ""
    lines = [
        f"### Session Radar ({elapsed_ms:.0f} ms | listed={stats['listed']}, superseded={stats['superseded_skipped']}, leaves={len(items)})",
        (
            f"- **Auto-Resumable (`PAUSED_*`)**: "
            f"{sum(counts.get(k, 0) for k in AUTO_RESUMABLE_STATES)} | "
            f"**Waiting/Gate**: {counts.get('WAITING_USER', 0) + counts.get('BLOCKED_GATE', 0)} | "
            f"**Running**: {counts.get('RUNNING', 0)} | "
            f"**Done**: {counts.get('DONE', 0)}"
            f"{stalled_summary}"
            f"{stale_running_summary}"
        ),
        "",
    ]

    visible = [
        it
        for it in items
        if include_done or it.category != "DONE"
    ]
    if not visible:
        lines.append("目前沒有任何暫停或待處理的對話（所有葉節點皆為 `DONE`）。")
        return "\n".join(lines)

    lines.append("| ID | State | Project | Steps | Title | Reason |")
    lines.append("| --- | --- | --- | ---: | --- | --- |")
    conflicts_fallback = rg.annotate_worktree_conflicts(items, auto_resumable_states=AUTO_RESUMABLE_STATES)
    for it in visible:
        safe_title = re.sub(r"\s+", " ", it.title).strip().replace("|", "\\|")[:44]
        safe_reason = re.sub(r"\s+", " ", it.reason).strip().replace("|", "\\|")[:48]
        peers = it.worktree_conflicts or conflicts_fallback.get(it.cid, [])
        if peers:
            peer_tag = ",".join(p[:8] for p in peers[:2])
            safe_reason = f"{safe_reason} ⚠️同目錄衝突:{peer_tag}"
        retry_badge = rcb.format_scan_retry_badge(it)
        if retry_badge:
            safe_reason = f"{safe_reason}{retry_badge}"
        lines.append(
            f"| `{it.cid[:8]}` | `{it.category}` | `{it.project_name[:18]}` | "
            f"{it.step_count} | [{safe_title}](conversation://{it.cid}) | {safe_reason} |"
        )
    return "\n".join(lines)


def _sanitize_mobile_text(text: str, max_len: int) -> str:
    # 先壓平所有空白／控制字元／Unicode 行分隔符並截斷，最後才跳脫反斜線，避免截斷劈開 \\ 導致連結毀損
    cleaned = _MOBILE_CONTROL_RE.sub(" ", text or "")
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    cleaned = cleaned.replace("[", "(").replace("]", ")").replace("|", "/")
    if len(cleaned) > max_len:
        cleaned = cleaned[: max(1, max_len - 1)] + "…"
    return cleaned.replace("\\", "\\\\")


def _md_inline_code(text: str) -> str:
    # 若內容含反引號，依 CommonMark 改用更長反引號圍欄，避免破壞手機版 Markdown 程式碼區塊
    runs = re.findall(r"`+", text)
    fence = "`" * (max((len(r) for r in runs), default=0) + 1)
    needs_pad = text.startswith("`") or text.endswith("`") or (
        bool(text) and text.startswith(" ") and text.endswith(" ")
    )
    if needs_pad:
        return f"{fence} {text} {fence}"
    return f"{fence}{text}{fence}"


def _format_mobile_cid_display(cid: str) -> str:
    compact = _MOBILE_CONTROL_RE.sub(" ", cid or "")
    compact = re.sub(r"\s+", " ", compact).strip()[:8] or "?"
    return _md_inline_code(compact)


def _sanitize_conversation_uri(cid: str) -> str:
    cleaned = _MOBILE_CONTROL_RE.sub("", cid or "").strip()
    return urllib.parse.quote(cleaned, safe="-_.~:")


def _is_valid_cid_for_cmd(cid: str) -> bool:
    # 含空白或控制字元（含換行）的 CID 一律拒絕產生指令，防止突破 15 行上限與複製貼上異常
    return bool(cid) and _MOBILE_SPACE_OR_CONTROL_RE.search(cid) is None


def _is_single_line_script_cmd(script_cmd: str) -> bool:
    return bool(script_cmd) and _MOBILE_CONTROL_RE.search(script_cmd) is None


def _format_scope_args(
    *,
    limit: int = DEFAULT_SCAN_LIMIT,
    max_age_hours: float = DEFAULT_MAX_AGE_HOURS,
    max_retries: int = rcb.DEFAULT_MAX_RETRIES,
) -> str:
    age_val = float(max_age_hours)
    if not math.isfinite(age_val):
        raise ValueError("max_age_hours must be finite")
    parts: List[str] = []
    lim_val = int(limit)
    if lim_val != DEFAULT_SCAN_LIMIT:
        lim_str = str(lim_val)
        parts.append(
            f"--limit={shlex.quote(lim_str)}" if lim_val < 0 else f"--limit {shlex.quote(lim_str)}"
        )
    if age_val != DEFAULT_MAX_AGE_HOURS:
        age_str = str(int(age_val)) if age_val.is_integer() else f"{age_val:g}"
        parts.append(
            f"--max-age-hours={shlex.quote(age_str)}"
            if age_val < 0
            else f"--max-age-hours {shlex.quote(age_str)}"
        )
    retries_val = int(max_retries)
    if retries_val != rcb.DEFAULT_MAX_RETRIES:
        retries_str = str(retries_val)
        parts.append(
            f"--max-retries={shlex.quote(retries_str)}"
            if retries_val < 0
            else f"--max-retries {shlex.quote(retries_str)}"
        )
    return (" " + " ".join(parts)) if parts else ""


def _enforce_mobile_line_cap(lines: List[str], max_lines: int) -> str:
    # 最後一層防線：壓平任何殘留行分隔符，確保實際物理行數嚴格不超過 max_lines
    flattened = [_MOBILE_CONTROL_RE.sub(" ", line) for line in lines]
    return "\n".join(flattened[: max(0, max_lines)])


def _classify_mobile_buckets(
    items: List[SessionAuditItem],
) -> Tuple[List[SessionAuditItem], List[SessionAuditItem], List[SessionAuditItem]]:
    running = sorted(
        (it for it in items if it.category == "RUNNING"),
        key=lambda it: -it.update_epoch,
    )
    # 待驗收優先把需人類拍板的 WAITING_USER 排在最近完成的 DONE 之前，避免被大量已完成對話洗掉
    review = sorted(
        (it for it in items if it.category in {"WAITING_USER", "DONE"}),
        key=lambda it: (0 if it.category == "WAITING_USER" else 1, -it.update_epoch),
    )
    blocked_order = {
        "BLOCKED_GATE": 0,
        "PAUSED_INTERRUPTED": 2,
        "PAUSED_PENDING_RELAY": 3,
        "PAUSED_UNSTARTED": 4,
    }
    # 卡住欄位優先顯示安全閘門與已觸發 STALLED_LOOP 的死迴圈對話，避免被一般待續跑對話淹沒
    blocked = sorted(
        (it for it in items if it.category in blocked_order),
        key=lambda it: (
            0
            if it.category == "BLOCKED_GATE"
            else (1 if getattr(it, "stalled_loop", False) is True else blocked_order[it.category]),
            -it.update_epoch,
        ),
    )
    return running, review, blocked


def _build_mobile_refresh_line(script_cmd: str, scope_suffix: str, note: str = "") -> str:
    if not _is_single_line_script_cmd(script_cmd):
        return "⚡ 指令路徑含控制字元，已略過自動指令"
    return f"⚡ 重整戰報：{_md_inline_code(f'{script_cmd} --scan --mobile{scope_suffix}')}{note}"


def _build_mobile_resume_commands(
    review: List[SessionAuditItem],
    blocked: List[SessionAuditItem],
    script_cmd: str,
    *,
    limit: int = DEFAULT_SCAN_LIMIT,
    max_age_hours: float = DEFAULT_MAX_AGE_HOURS,
    max_retries: int = rcb.DEFAULT_MAX_RETRIES,
) -> List[str]:
    scope_suffix = _format_scope_args(limit=limit, max_age_hours=max_age_hours, max_retries=max_retries)
    if not _is_single_line_script_cmd(script_cmd):
        return ["⚡ 指令路徑含控制字元，已略過自動指令"]

    # 將已觸發 STALLED_LOOP 的目標從一般一鍵批次續跑拆出，避免只剩死迴圈時給出實際續跑 0 筆的無效指令
    auto_resumable = [
        it for it in blocked if it.category in AUTO_RESUMABLE_STATES and not rcb.is_stalled_loop(it, max_retries=max_retries)
    ]
    stalled = [
        it for it in blocked if it.category in AUTO_RESUMABLE_STATES and rcb.is_stalled_loop(it, max_retries=max_retries)
    ]
    gated = [it for it in blocked if it.category == "BLOCKED_GATE"]
    waiting = [it for it in review if it.category == "WAITING_USER"]

    def _session_cmd(label: str, cid: str, tail: str) -> str:
        # 完整 CID + --cid=shlex.quote(cid) 可同時消除前綴撞碼、shell 注入與前導減號旗標注入
        if not _is_valid_cid_for_cmd(cid):
            return f"⚡ {label}：CID 含異常字元，已略過自動指令"
        quoted_cid = shlex.quote(cid)
        return f"⚡ {label}：{_md_inline_code(f'{script_cmd} --resume{scope_suffix} --cid={quoted_cid} {tail}')}"

    if auto_resumable:
        cmds = [f"⚡ 續跑卡住：{_md_inline_code(f'{script_cmd} --resume{scope_suffix}')}"]
        if gated:
            cmds.append(_session_cmd("閘門續修", gated[0].cid, '--cross-vendor-review --prompt "繼續修"'))
        elif stalled:
            cmds.append(_session_cmd("解鎖死迴圈", stalled[0].cid, '--allow-stalled-loop --prompt "<排除環境問題後重試>"'))
        elif waiting:
            cmds.append(_session_cmd("拍板續跑", waiting[0].cid, '--prompt "<決策>"'))
        return cmds
    if gated:
        cmds = [_session_cmd("授權續修", gated[0].cid, '--cross-vendor-review --prompt "繼續修"')]
        if stalled:
            cmds.append(_session_cmd("解鎖死迴圈", stalled[0].cid, '--allow-stalled-loop --prompt "<排除環境問題後重試>"'))
        return cmds
    if stalled:
        cmds = [_session_cmd("解鎖死迴圈", stalled[0].cid, '--allow-stalled-loop --prompt "<排除環境問題後重試>"')]
        if waiting:
            cmds.append(_session_cmd("拍板續跑", waiting[0].cid, '--prompt "<決策>"'))
        return cmds
    if waiting:
        return [_session_cmd("拍板續跑", waiting[0].cid, '--prompt "<決策>"')]
    return [_build_mobile_refresh_line(script_cmd, scope_suffix, note="（目前無需續跑）")]


def format_mobile_brief(
    items: List[SessionAuditItem],
    stats: Dict[str, int],
    elapsed_ms: float,
    *,
    max_lines: int = MOBILE_BRIEF_MAX_LINES,
    script_cmd: Optional[str] = None,
    limit: int = DEFAULT_SCAN_LIMIT,
    max_age_hours: float = DEFAULT_MAX_AGE_HOURS,
    max_retries: int = rcb.DEFAULT_MAX_RETRIES,
) -> str:
    """輸出 <=15 行的手機極簡戰報，依預算保留進行中／待驗收／卡住三欄與底部一鍵續跑指令。"""
    resolved_cmd = DEFAULT_MOBILE_SCRIPT_CMD if script_cmd is None else script_cmd
    running, review, blocked = _classify_mobile_buckets(items)
    cmd_lines = _build_mobile_resume_commands(
        review,
        blocked,
        resolved_cmd,
        limit=limit,
        max_age_hours=max_age_hours,
        max_retries=max_retries,
    )

    # 先扣掉表頭、三個區段標題與底部續跑指令的固定行數，確保一鍵指令絕不會被截斷
    fixed_lines = 1 + 3 + len(cmd_lines)
    non_empty_count = sum(1 for bucket in (running, review, blocked) if bucket)
    if len(cmd_lines) == 2 and (max_lines - fixed_lines) < non_empty_count:
        cmd_lines = cmd_lines[:1]
        fixed_lines = 1 + 3 + len(cmd_lines)

    item_budget = max(0, max_lines - fixed_lines)
    buckets = {"blocked": blocked, "review": review, "running": running}
    alloc = {"blocked": 0, "review": 0, "running": 0}
    priority_order = ("blocked", "review", "running")

    # 1. 先讓每個非空欄位至少顯示 1 筆，避免有資料卻完全看不見
    for key in priority_order:
        if item_budget <= 0:
            break
        if buckets[key]:
            alloc[key] = 1
            item_budget -= 1

    # 2. 再依卡住 > 待驗收 > 進行中的建議配額補足（預設上限 4 / 3 / 2）
    target_caps = {"blocked": 4, "review": 3, "running": 2}
    for key in priority_order:
        if item_budget <= 0:
            break
        cap = min(len(buckets[key]), target_caps[key])
        add = min(item_budget, max(0, cap - alloc[key]))
        alloc[key] += add
        item_budget -= add

    # 3. 若有欄位為空而仍有剩餘預算，順移給其他仍有未顯示項目的欄位
    while item_budget > 0:
        progressed = False
        for key in priority_order:
            if item_budget <= 0:
                break
            if alloc[key] < len(buckets[key]):
                alloc[key] += 1
                item_budget -= 1
                progressed = True
        if not progressed:
            break

    lines = [
        f"📡 Radar 戰報 ({elapsed_ms:.0f}ms)｜進行中 {len(running)}｜待驗收 {len(review)}｜卡住 {len(blocked)}"
    ]
    sections = (
        ("running", "▶", "進行中"),
        ("review", "✅", "待驗收"),
        ("blocked", "🚧", "卡住"),
    )
    for key, icon, label in sections:
        bucket = buckets[key]
        shown = alloc[key]
        if not bucket:
            lines.append(f"{icon} {label} (0)：無")
            continue
        if shown < len(bucket):
            lines.append(f"{icon} {label} ({len(bucket)}，前 {shown})")
        else:
            lines.append(f"{icon} {label} ({len(bucket)})")
        for it in bucket[:shown]:
            if rcb.is_stalled_loop(it, max_retries=max_retries):
                tag = f"死迴圈↻{rcb.get_retry_depth(it)}"
            else:
                tag = _MOBILE_STATUS_TAGS.get(it.category, _sanitize_mobile_text(it.category, 12))
            proj = _sanitize_mobile_text(it.project_name, 12)
            title = _sanitize_mobile_text(it.title, 24)
            cid_md = _format_mobile_cid_display(it.cid)
            uri_cid = _sanitize_conversation_uri(it.cid)
            lines.append(f"- {cid_md} [{tag}] {proj}｜[{title}](conversation://{uri_cid})")

    lines.extend(cmd_lines)
    return _enforce_mobile_line_cap(lines, max_lines)


def format_mobile_resume_results(
    results: List[Dict[str, Any]],
    elapsed_ms: float,
    *,
    skipped: Optional[Sequence[Dict[str, Any]]] = None,
    dry_run: bool = False,
    max_lines: int = MOBILE_BRIEF_MAX_LINES,
    script_cmd: Optional[str] = None,
    limit: int = DEFAULT_SCAN_LIMIT,
    max_age_hours: float = DEFAULT_MAX_AGE_HOURS,
    max_retries: int = rcb.DEFAULT_MAX_RETRIES,
) -> str:
    """輸出 <=15 行的手機極簡續跑結果，依 FAIL > SKIP > OK 優先排序，確保錯誤與斷路器攔截原因不被截斷。"""
    resolved_cmd = DEFAULT_MOBILE_SCRIPT_CMD if script_cmd is None else script_cmd
    scope_suffix = _format_scope_args(limit=limit, max_age_hours=max_age_hours, max_retries=max_retries)
    ok_cnt = sum(1 for r in results if r.get("ok"))
    fail_cnt = len(results) - ok_cnt
    skip_list = list(skipped or ())
    skip_cnt = len(skip_list)
    mode_tag = "DRY-RUN " if dry_run else ""
    skip_summary = f"｜略過 {skip_cnt}" if skip_cnt > 0 else ""

    entries: List[Tuple[int, str, Dict[str, Any]]] = []
    for r in results:
        entries.append((0 if not r.get("ok") else 2, "result", r))
    for sk in skip_list:
        entries.append((1, "skip", sk))
    ordered = sorted(entries, key=lambda pair: pair[0])

    header = f"📡 {mode_tag}續跑結果 ({elapsed_ms:.0f}ms)｜成功 {ok_cnt}｜失敗 {fail_cnt}{skip_summary}"
    refresh_line = _build_mobile_refresh_line(resolved_cmd, scope_suffix)
    if max_lines <= 1:
        return _enforce_mobile_line_cap([header], max_lines)

    item_slots = max(0, max_lines - 2)
    truncated = 0
    if len(ordered) > item_slots:
        visible_slots = max(0, item_slots - 1)
        truncated = len(ordered) - visible_slots
        visible = ordered[:visible_slots]
    else:
        visible = ordered

    lines = [header]
    for _, kind, rec in visible:
        if kind == "skip":
            cid_md = _format_mobile_cid_display(str(rec.get("cid") or ""))
            proj = _sanitize_mobile_text(str(rec.get("project") or ""), 12)
            sk_code = _sanitize_mobile_text(str(rec.get("skipped_reason") or "SKIPPED"), 24)
            sk_reason = _sanitize_mobile_text(str(rec.get("reason") or rec.get("title") or ""), 24)
            lines.append(f"- {cid_md} [SKIP:{sk_code}] {proj}｜{sk_reason}")
            continue
        cid_md = _format_mobile_cid_display(str(rec.get("source_cid") or ""))
        proj = _sanitize_mobile_text(str(rec.get("project") or ""), 12)
        if rec.get("ok"):
            scid = str(rec.get("spawned_cid") or "")
            stitle = _sanitize_mobile_text(str(rec.get("spawned_title") or rec.get("title") or ""), 20)
            if scid and scid != "(dry-run)":
                link = f"[{stitle}](conversation://{_sanitize_conversation_uri(scid)})"
            else:
                link = stitle
            via = _sanitize_mobile_text(str(rec.get("via") or ""), 16)
            lines.append(f"- {cid_md} [OK] {proj}｜{link} ({via})")
        else:
            err = _sanitize_mobile_text(str(rec.get("error") or "unknown error"), 28)
            lines.append(f"- {cid_md} [FAIL] {proj}｜{err}")
    if truncated > 0:
        lines.append(f"… 另有 {truncated} 筆已省略")
    lines.append(refresh_line)
    return _enforce_mobile_line_cap(lines, max_lines)


def filter_projects(items: List[SessionAuditItem], projects: List[str]) -> List[SessionAuditItem]:
    if not projects:
        return items
    names = {name.casefold() for name in projects}
    matched: List[SessionAuditItem] = []
    for item in items:
        proj_name = (item.project_name or "").casefold()
        # 去除結尾斜線避免 /repo/proj/ 的 basename 變空字串而漏配
        ws_stripped = (item.workspace_path or "").rstrip("/\\")
        ws_base = os.path.basename(ws_stripped).casefold() if ws_stripped else ""
        if proj_name in names or (ws_base and ws_base in names):
            matched.append(item)
    return matched


def select_targets(
    items: List[SessionAuditItem],
    cid_filters: List[str],
    include_waiting: bool,
) -> List[SessionAuditItem]:
    if cid_filters:
        prefixes = [c.strip().lower() for c in cid_filters if c.strip()]
        non_running = [it for it in items if it.category != "RUNNING"]
        selected: List[SessionAuditItem] = []
        seen: Set[str] = set()
        for prefix in prefixes:
            # 先嘗試完整 CID 精確匹配，否則前綴撞到多筆非執行中對話時必須 fail-closed
            exact = [it for it in non_running if it.cid.lower() == prefix]
            if len(exact) == 1:
                matched = exact
            else:
                matched = [it for it in non_running if it.cid.lower().startswith(prefix)]
                if len(matched) > 1:
                    raise AmbiguousCidError(prefix, matched)
            for it in matched:
                if it.cid not in seen:
                    seen.add(it.cid)
                    selected.append(it)
        return rs.order_resume_targets(selected)
    allowed = set(AUTO_RESUMABLE_STATES)
    selected_bulk = [it for it in items if it.category in allowed]
    if include_waiting:
        # 預設 fail-closed：批次 --include-waiting 僅放行非啟發式（如 Tier-2 EOF 契約）之 WAITING_USER，避免將誤判之 BLOCKED_GATE 喚醒
        selected_bulk.extend(
            it
            for it in items
            if it.category == "WAITING_USER"
            and getattr(it, "state_source", "") not in {"heuristic_fallback", "anchor_section5"}
        )
    return rs.order_resume_targets(selected_bulk)


def doctor(as_json: bool) -> int:
    root = os.path.expanduser("~/.gemini/config")
    scripts = ("scripts/resume_paused.py", "scripts/auto_archive_hook.py",
               "scripts/hook_adapter.py", "scripts/radar_guardrails.py", "scripts/radar_enrich.py",
               "scripts/radar_circuit_breaker.py", "scripts/radar_rpc.py", "scripts/radar_scheduler.py",
               "scripts/radar_telemetry.py", "scripts/radar_text_hygiene.py", "scripts/radar_transcript.py",
               "scripts/radar_watch.py", "scripts/radar_explain.py",
               "scripts/radar_html.py", "scripts/radar_notify.py")
    layouts = {
        "plugin": ("plugins/agy-session-radar", ("plugin.json", "hooks.json", "assets/logo.svg", "skills/resume-paused/SKILL.md")),
        "standalone": ("skills/resume-paused", ("SKILL.md",)),
    }
    missing = {}
    for mode, (folder, files) in layouts.items():
        missing[mode] = [name for name in files + scripts
                         if not os.path.isfile(os.path.join(root, folder, name))]

    # 驗證錯誤可能含有原始網址或憑證，只回報狀態。
    address = os.getenv("ANTIGRAVITY_LS_ADDRESS")
    status = "unset"
    if address and address.strip():
        try:
            validate_loopback_url(address)
            status = "loopback"
        except (LoopbackRpcError, ValueError):
            status = "invalid"

    anchor = os.path.expanduser(os.getenv("COMPACTION_GUARD_ANCHOR_ROOT") or "~/.antigravity-anchors")
    python_ok = sys.version_info >= (3, 9)
    report = {
        "ok": python_ok and status != "invalid" and any(not names for names in missing.values()),
        "python": sys.version.split()[0],
        "python_ok": python_ok,
        "missing_files": missing,
        "anchor_present": os.path.isdir(anchor),
        "address": status,
        "csrf_token_set": bool(os.getenv("ANTIGRAVITY_CSRF_TOKEN")),
    }
    if as_json:
        print(json.dumps(report, indent=2))
    else:
        print("Python", report["python"], "OK" if python_ok else "requires 3.9+")
        for mode, names in missing.items():
            print(mode + ":", "missing " + ", ".join(names) if names else "installed")
        print("Compaction Guard:", "present" if report["anchor_present"] else "warning: optional anchors absent")
        print("ANTIGRAVITY_LS_ADDRESS:", status)
        print("ANTIGRAVITY_CSRF_TOKEN set:", report["csrf_token_set"])
    return 0 if report["ok"] else 1


def main(argv: Optional[List[str]] = None) -> int:
    # 停用 argparse 旗標縮寫，避免 --older-than 等縮寫繞過 radar_explain 互斥診斷檢查而被靜默忽略
    parser = argparse.ArgumentParser(
        allow_abbrev=False,
        description="Sub-second deterministic scanner and parallel resumer for paused Antigravity sessions.",
    )
    parser.add_argument("--doctor", action="store_true", help="Check local installation and RPC settings offline.")
    parser.add_argument("--scan", action="store_true", help="Scan and classify active leaf sessions (default).")
    parser.add_argument("--resume", action="store_true", help="Resume matching paused leaf sessions in parallel.")
    parser.add_argument("--archive-superseded", action="store_true", help="Archive all IDLE conversations already superseded by a successor.")
    parser.add_argument("--archive-done", action="store_true", help="Archive completed IDLE DONE leaf conversations older than --older-than-hours.")
    parser.add_argument("--older-than-hours", default=None, metavar="HOURS", help="Minimum age in hours for --archive-done (default: 24.0).")
    parser.add_argument("--no-archive-source", action="store_true", help="Do not auto-archive the paused source conversation after --resume.")
    parser.add_argument("--archive-after-stop", default="", help="Internal background worker: archive source CID once IDLE and child exists.")
    parser.add_argument("--verify-child", default="", help="Internal background worker: child CID to verify before archiving source.")
    parser.add_argument("--project", action="append", default=[], help="Match a project name or workspace basename before --cid (case-insensitive, repeatable).")
    parser.add_argument("--cid", action="append", default=[], help="Target specific conversation ID or prefix (repeatable).")
    parser.add_argument("--include-waiting", action="store_true", help="Also resume WAITING_USER sessions during bulk --resume.")
    parser.add_argument("--include-done", action="store_true", help="Include DONE sessions in --scan output.")
    parser.add_argument("--prompt", default="", help="Custom continuation prompt.")
    parser.add_argument("--cross-vendor-review", action="store_true", help="Attach cross-vendor re-review and quota-limit fallback policy to continuation prompt.")
    parser.add_argument("--model", default="", help="Override model for spawned sessions.")
    parser.add_argument("--limit", type=int, default=DEFAULT_SCAN_LIMIT, help="Max conversations to fetch (default: 80).")
    parser.add_argument("--max-age-hours", type=float, default=DEFAULT_MAX_AGE_HOURS, help="Only inspect sessions updated within N hours (default: 72).")
    parser.add_argument("--max-resume", default=str(rs.DEFAULT_MAX_RESUME), metavar="INT", help="Max paused sessions to resume in one batch (default: 0 = unlimited).")
    parser.add_argument("--max-workers", default=str(rs.DEFAULT_MAX_WORKERS), metavar="INT", help="Parallel resume worker threads, clamped to 1..16 (default: 6).")
    parser.add_argument("--stagger-ms", default=str(rs.DEFAULT_STAGGER_MS), metavar="FLOAT", help="Monotonic launch delay in ms between worker submissions (default: 0.0; 0 in --dry-run).")
    parser.add_argument("--dry-run", action="store_true", help="Preview resume actions without creating conversations.")
    parser.add_argument("--max-retries", default=str(rcb.DEFAULT_MAX_RETRIES), help="Max consecutive unprogressed auto-resumes before STALLED_LOOP trips (default: 3; 0 disables).")
    parser.add_argument("--allow-stalled-loop", action="store_true", help="Override STALLED_LOOP retry budget when paired with explicit --cid.")
    parser.add_argument("--allow-worktree-collision", action="store_true", help="Override worktree collision guard during --resume.")
    parser.add_argument("--inject-git-delta", action="store_true", help="Prepend bounded git drift notice when resuming a single drifted --cid (soft drift only).")
    parser.add_argument("--allow-drift", action="store_true", help="Override DRIFTED_WORKTREE guard (including hard blocks) for a single explicit --cid.")
    parser.add_argument("--dispatch-cooldown-sec", type=float, default=30.0, help="Per-source dispatch lock cooldown seconds (default: 30).")
    parser.add_argument("--enrich", action="store_true", help="Opt-in read-only probe for git freshness, Compaction Guard .state-v4, and drift.")
    parser.add_argument("--with-reviewlatch", action="store_true", help="Opt-in read-only probe for GitHub PR status via local reviewlatch CLI (enables --enrich).")
    parser.add_argument("--export-svg", default="", help="Write dark-mode fleet overview SVG card to PATH.")
    parser.add_argument("--export-html", default="", help="Write offline interactive HTML fleet dashboard to PATH.")
    parser.add_argument("--mobile", action="store_true", help="Output a compact <=15-line mobile status brief with one-click resume command.")
    parser.add_argument("--since-last", action="store_true", help="Compare live scan against previous 0o600 state snapshot and highlight transitions.")
    parser.add_argument("--watch", default=None, metavar="SECONDS", help="Read-only periodic scan interval in seconds (> 0) emitting transition deltas.")
    parser.add_argument("--max-iterations", default=None, metavar="INT", help="Max polling iterations for --watch (default: 0 = until SIGINT).")
    parser.add_argument("--stats", action="store_true", help="Summarize privacy-safe local operational telemetry.")
    parser.add_argument("--stats-days", default="7.0", metavar="DAYS", help="Time window in days for --stats (default: 7.0).")
    parser.add_argument("--explain", default=None, metavar="CID", help="Read-only deterministic rule trace for a conversation ID or prefix.")
    parser.add_argument("--tree", action="store_true", help="Read-only ASCII/Markdown DAG lineage forest visualizer.")
    parser.add_argument("--json", action="store_true", help="Output machine-readable JSON.")
    # 依序串聯 --stats-days、--max-retries、--watch/--max-iterations、--explain 與 --older-than-hours 負號參數正規化
    norm_argv = rt.normalize_cli_argv(argv)
    norm_argv = rw.normalize_watch_argv(rcb.normalize_max_retries_argv(norm_argv, norm_argv))
    norm_argv = rx.normalize_explain_argv(norm_argv)
    norm_argv = _normalize_older_than_hours_argv(
        norm_argv,
        (set(rt._VALUE_TAKING_FLAGS) | {"--stats-days"}) - {"--older-than-hours"},
    )
    args = parser.parse_args(norm_argv)

    if args.doctor:
        # 離線診斷不接受其他操作或掃描選項，避免忽略使用者明確指定的旗標。
        if any(arg not in {"--doctor", "--json"} for arg in norm_argv):
            err_detail = "--doctor can only be combined with --json."
            if args.json:
                print(json.dumps({"ok": False, "error_code": "INVALID_ARGS", "detail": err_detail}, ensure_ascii=False, indent=2))
            else:
                print(f"ERROR [INVALID_ARGS]: {err_detail}", file=sys.stderr)
            return 2
        return doctor(args.json)

    if args.project:
        # 排除全域狀態快照與非掃描／續跑模式，避免子集覆寫全域基準或被靜默忽略
        if (
            args.archive_superseded
            or args.archive_after_stop
            or args.stats
            or args.since_last
            or args.watch is not None
            or args.explain is not None
            or args.tree
        ):
            err_detail = "--project only applies to --scan and --resume."
            if args.json:
                print(json.dumps({"ok": False, "error_code": "INVALID_ARGS", "detail": err_detail}, ensure_ascii=False, indent=2))
            else:
                print(f"ERROR [INVALID_ARGS]: {err_detail}", file=sys.stderr)
            return 2
        if any(not name.strip() or _MOBILE_CONTROL_RE.search(name) for name in args.project):
            err_detail = "--project requires a non-empty name without control characters."
            if args.json:
                print(json.dumps({"ok": False, "error_code": "INVALID_ARGS", "detail": err_detail}, ensure_ascii=False, indent=2))
            else:
                print(f"ERROR [INVALID_ARGS]: {err_detail}", file=sys.stderr)
            return 2

    if not math.isfinite(args.max_age_hours):
        err_detail = "--max-age-hours must be a finite number."
        if args.json:
            print(json.dumps({"ok": False, "error_code": "INVALID_ARGS", "detail": err_detail}, ensure_ascii=False, indent=2))
        else:
            print(f"ERROR [INVALID_ARGS]: {err_detail}", file=sys.stderr)
        return 2

    try:
        stats_days = rt.parse_stats_days(args.stats_days)
        older_than_hours_val = (
            DEFAULT_ARCHIVE_DONE_OLDER_THAN_HOURS
            if args.older_than_hours is None
            else parse_older_than_hours(args.older_than_hours)
        )
        schedule_cfg = rs.parse_schedule_config(
            max_resume=args.max_resume,
            max_workers=args.max_workers,
            stagger_ms=args.stagger_ms,
        )
        max_retries_val = rcb.validate_max_retries(args.max_retries)
    except (ValueError, rs.ScheduleConfigError, rcb.InvalidMaxRetriesError) as exc:
        err_detail = str(exc)
        if args.json:
            print(json.dumps({"ok": False, "error_code": "INVALID_ARGS", "detail": err_detail}, ensure_ascii=False, indent=2))
        else:
            print(f"ERROR [INVALID_ARGS]: {err_detail}", file=sys.stderr)
        return 2

    if args.older_than_hours is not None and not args.archive_done:
        err_detail = "--older-than-hours can only be used with --archive-done."
        if args.json:
            print(json.dumps({"ok": False, "error_code": "INVALID_ARGS", "detail": err_detail}, ensure_ascii=False, indent=2))
        else:
            print(f"ERROR [INVALID_ARGS]: {err_detail}", file=sys.stderr)
        return 2

    if args.archive_done and (args.resume or args.archive_superseded or args.archive_after_stop or args.cid):
        err_detail = "--archive-done cannot be combined with --resume, --archive-superseded, --archive-after-stop, or --cid."
        if args.json:
            print(json.dumps({"ok": False, "error_code": "INVALID_ARGS", "detail": err_detail}, ensure_ascii=False, indent=2))
        else:
            print(f"ERROR [INVALID_ARGS]: {err_detail}", file=sys.stderr)
        return 2

    if args.stats:
        if (
            args.resume
            or args.archive_superseded
            or args.archive_done
            or args.archive_after_stop
            or args.watch is not None
            or args.since_last
            or args.explain is not None
            or args.tree
        ):
            err_detail = (
                "--stats cannot be combined with --resume, --archive-superseded, "
                "--archive-done, --archive-after-stop, --watch, --since-last, --explain, or --tree."
            )
            if args.json:
                print(json.dumps({"ok": False, "error_code": "INVALID_ARGS", "detail": err_detail}, ensure_ascii=False, indent=2))
            else:
                print(f"ERROR [INVALID_ARGS]: {err_detail}", file=sys.stderr)
            return 2
        return rt.handle_stats_cli(stats_days, as_json=args.json)

    watch_cfg, watch_err = rw.validate_cli_options(
        since_last=args.since_last,
        raw_watch=args.watch,
        raw_max_iterations=args.max_iterations,
        resume=args.resume,
        archive_superseded=args.archive_superseded or args.archive_done,
        archive_after_stop=bool(args.archive_after_stop),
    )
    if watch_err:
        if args.json:
            print(json.dumps({"ok": False, "error_code": "INVALID_ARGS", "detail": watch_err}, ensure_ascii=False, indent=2))
        else:
            print(f"ERROR [INVALID_ARGS]: {watch_err}", file=sys.stderr)
        return 2

    t0 = time.perf_counter()
    # 唯讀診斷模式統一委派至 radar_explain，拒絕混用寫入／排程／統計旗標（含顯式帶預設值旗標）並將主檔衝突面降到最低
    if args.explain is not None or args.tree:
        return rx.run_diagnostic_cli(args, rp_mod=sys.modules[__name__], t0=t0, raw_argv=norm_argv)
    if args.archive_after_stop:
        res = archive_after_stop_worker(
            args.archive_after_stop,
            args.verify_child,
            dry_run=args.dry_run,
        )
        rt.record_from_archive_after_stop(res, (time.perf_counter() - t0) * 1000.0, dry_run=args.dry_run)
        if args.json:
            print(json.dumps(res, ensure_ascii=False))
        return 0 if res.get("ok") else 1

    if args.archive_done:
        try:
            archived = archive_done_sessions(
                older_than_hours=older_than_hours_val,
                limit=max(args.limit, 200),
                dry_run=args.dry_run,
            )
        except LoopbackRpcError as exc:
            err_payload = {"ok": False, "error_code": exc.code, "detail": exc.detail}
            if args.json:
                print(json.dumps(err_payload, ensure_ascii=False, indent=2))
            else:
                print(f"ERROR [{exc.code}]: {exc.detail}", file=sys.stderr)
            return 3
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        # 任一目標封存失敗即須回報 ok=False 與非零結束碼，避免自動化誤判全部成功
        all_ok = all(r.get("ok") for r in archived)
        if args.json:
            print(
                json.dumps(
                    {
                        "ok": all_ok,
                        "elapsed_ms": round(elapsed_ms, 1),
                        "older_than_hours": older_than_hours_val,
                        "count": len(archived),
                        "archived": archived,
                    },
                    ensure_ascii=False,
                    indent=2,
                )
            )
        else:
            tag = "DRY-RUN " if args.dry_run else ""
            ok_cnt = sum(1 for r in archived if r.get("ok"))
            print(
                f"### {tag}Archived {ok_cnt}/{len(archived)} Completed DONE Leaf Session(s) "
                f"(older than {older_than_hours_val:g}h | {elapsed_ms:.0f} ms)"
            )
            for r in archived:
                status = "OK" if r.get("ok") else f"ERR:{r.get('error')}"
                print(f"- `{r['cid'][:8]}` [{status}] {r['title'][:52]} ({r['reason']})")
        return 0 if all_ok else 1

    if args.archive_superseded:
        try:
            archived = archive_superseded_sessions(limit=max(args.limit, 200), dry_run=args.dry_run)
        except LoopbackRpcError as exc:
            print(f"ERROR [{exc.code}]: {exc.detail}", file=sys.stderr)
            return 3
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        rt.record_from_archive_superseded(archived, elapsed_ms, dry_run=args.dry_run)
        if args.json:
            print(json.dumps({"ok": True, "elapsed_ms": round(elapsed_ms, 1), "count": len(archived), "archived": archived}, ensure_ascii=False, indent=2))
        else:
            tag = "DRY-RUN " if args.dry_run else ""
            ok_cnt = sum(1 for r in archived if r.get("ok"))
            print(f"### {tag}Archived {ok_cnt}/{len(archived)} Superseded IDLE Session(s) ({elapsed_ms:.0f} ms)")
            for r in archived:
                status = "OK" if r.get("ok") else f"ERR:{r.get('error')}"
                print(f"- `{r['cid'][:8]}` [{status}] {r['title'][:52]} ({r['reason']})")
        return 0

    if watch_cfg.watch_seconds is not None:
        def _watch_scan_once() -> Tuple[List[SessionAuditItem], Dict[str, int], float]:
            tick_t0 = time.perf_counter()
            # 每輪獨立收集執行中子代理並傳入 audit_sessions，讓 --watch --export-svg 即時保留同 worktree 子代理佔用衝突警示且跨輪不殘留
            tick_running_subagents: List[SessionAuditItem] = []
            tick_items, tick_stats = audit_sessions(
                limit=args.limit,
                max_age_hours=args.max_age_hours,
                max_retries=max_retries_val,
                extra_running_out=tick_running_subagents,
            )
            tick_ms = (time.perf_counter() - tick_t0) * 1000.0
            if args.enrich or args.with_reviewlatch:
                re_enrich.enrich_sessions(
                    tick_items,
                    anchor_root=os.path.expanduser("~/.antigravity-anchors"),
                    with_reviewlatch=args.with_reviewlatch,
                )
            if args.export_svg:
                svg_dir = os.path.dirname(os.path.abspath(args.export_svg))
                if svg_dir:
                    os.makedirs(svg_dir, exist_ok=True)
                with open(args.export_svg, "w", encoding="utf-8") as svg_f:
                    svg_f.write(re_enrich.render_fleet_svg(tick_items, tick_stats, tick_ms))
            if args.export_html:
                # 讓 --watch --export-html 每輪同樣同步 stalled_loop 狀態並透過 0o600 原子替換更新，納入執行中子代理的同目錄衝突警示
                for it in tick_items:
                    if isinstance(it, SessionAuditItem):
                        it.stalled_loop = rcb.is_stalled_loop(it, max_retries=max_retries_val)
                tick_conflicts = rg.annotate_worktree_conflicts(
                    tick_items + tick_running_subagents,
                    auto_resumable_states=AUTO_RESUMABLE_STATES,
                )
                tick_html = rh.render_fleet_html(
                    tick_items,
                    tick_stats,
                    tick_ms,
                    script_cmd=DEFAULT_MOBILE_SCRIPT_CMD,
                    limit=args.limit,
                    max_age_hours=args.max_age_hours,
                    max_retries=max_retries_val,
                    conflicts_map=tick_conflicts,
                )
                try:
                    rh.write_fleet_html_atomic(args.export_html, tick_html)
                except (OSError, ValueError) as exc:
                    raise rw.SnapshotStateError(str(exc), code="EXPORT_HTML_FAILED") from exc
            return tick_items, tick_stats, tick_ms

        return rw.run_watch_loop(
            watch_seconds=watch_cfg.watch_seconds,
            max_iterations=watch_cfg.max_iterations,
            since_last=watch_cfg.since_last,
            dry_run=args.dry_run,
            json_output=args.json,
            mobile=args.mobile,
            scan_fn=_watch_scan_once,
        )

    running_subagents: List[SessionAuditItem] = []
    try:
        all_items, stats = audit_sessions(
            limit=args.limit,
            max_age_hours=args.max_age_hours,
            max_retries=max_retries_val,
            extra_running_out=running_subagents,
        )
    except LoopbackRpcError as exc:
        err_payload = {"ok": False, "error_code": exc.code, "detail": exc.detail}
        if args.json:
            print(json.dumps(err_payload, ensure_ascii=False, indent=2))
        else:
            print(f"ERROR [{exc.code}]: {exc.detail}", file=sys.stderr)
        return 3

    # 先對完整稽核集合標註斷路器狀態，再篩選專案並保留完整集合供 worktree 碰撞檢查。
    for it in all_items:
        if isinstance(it, SessionAuditItem):
            it.stalled_loop = rcb.is_stalled_loop(it, max_retries=max_retries_val)
    items = filter_projects(all_items, args.project)
    # 手機指令須保留專案範圍，否則複製續跑指令會誤派發到其他專案。
    mobile_cmd = DEFAULT_MOBILE_SCRIPT_CMD + "".join(
        f" --project={shlex.quote(name)}" for name in args.project
    )
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    if args.enrich or args.with_reviewlatch:
        re_enrich.enrich_sessions(
            items,
            anchor_root=os.path.expanduser("~/.antigravity-anchors"),
            with_reviewlatch=args.with_reviewlatch,
            peer_items=all_items,
        )

    if args.export_svg:
        svg_dir = os.path.dirname(os.path.abspath(args.export_svg))
        if svg_dir:
            os.makedirs(svg_dir, exist_ok=True)
        with open(args.export_svg, "w", encoding="utf-8") as svg_f:
            svg_f.write(re_enrich.render_fleet_svg(items, stats, elapsed_ms))

    conflicts_fallback = rg.annotate_worktree_conflicts(
        all_items + running_subagents,
        auto_resumable_states=AUTO_RESUMABLE_STATES,
    )

    if args.export_html:
        # 先於記憶體完成渲染再透過 0o600 原子暫存檔替換寫入，避免 /tmp 預置 symlink 覆寫任意檔案、FIFO 阻塞或預設 0o644 外洩路徑
        html_doc = rh.render_fleet_html(
            items,
            stats,
            elapsed_ms,
            script_cmd=mobile_cmd,
            limit=args.limit,
            max_age_hours=args.max_age_hours,
            max_retries=max_retries_val,
            conflicts_map=conflicts_fallback,
        )
        try:
            rh.write_fleet_html_atomic(args.export_html, html_doc)
        except (OSError, ValueError) as exc:
            err_payload = {"ok": False, "error_code": "EXPORT_HTML_FAILED", "detail": str(exc)}
            if args.json:
                print(json.dumps(err_payload, ensure_ascii=False, indent=2))
            else:
                print(f"ERROR [EXPORT_HTML_FAILED]: {exc}", file=sys.stderr)
            return 2

    if not args.resume:
        since_last_report: Optional[Dict[str, Any]] = None
        if args.since_last:
            try:
                since_last_report = rw.evaluate_since_last(items, dry_run=args.dry_run)
            except rw.SnapshotStateError as exc:
                if args.json:
                    print(json.dumps({"ok": False, "error_code": exc.code, "detail": exc.detail}, ensure_ascii=False, indent=2))
                else:
                    print(f"ERROR [{exc.code}]: {exc.detail}", file=sys.stderr)
                return 1
        rt.record_from_scan(items, elapsed_ms, dry_run=args.dry_run)
        if args.json:
            sessions_payload = []
            for it in items:
                if not (args.include_done or it.category != "DONE"):
                    continue
                entry: Dict[str, Any] = {
                    "cid": it.cid,
                    "title": it.title,
                    "project_id": it.project_id,
                    "project_name": it.project_name,
                    "workspace_path": it.workspace_path,
                    "category": it.category,
                    "state_source": getattr(it, "state_source", ""),
                    "reason": it.reason,
                    "step_count": it.step_count,
                    "model": it.model,
                    "retry_depth": rcb.get_retry_depth(it),
                    "stalled_loop": rcb.is_stalled_loop(it, max_retries=max_retries_val),
                    "circuit_breaker": "STALLED_LOOP" if rcb.is_stalled_loop(it, max_retries=max_retries_val) else "CLOSED",
                    "worktree_conflicts": it.worktree_conflicts or conflicts_fallback.get(it.cid, []),
                }
                if it.enrichment:
                    entry["enrichment"] = it.enrichment
                sessions_payload.append(entry)
            out_obj: Dict[str, Any] = {
                "ok": True,
                "elapsed_ms": round(elapsed_ms, 1),
                "stats": stats,
                "sessions": sessions_payload,
            }
            if since_last_report is not None:
                out_obj["since_last"] = since_last_report
            if args.export_svg:
                out_obj["svg_path"] = args.export_svg
            if args.export_html:
                out_obj["html_path"] = args.export_html
            if args.mobile:
                mobile_text = format_mobile_brief(
                    items,
                    stats,
                    elapsed_ms,
                    script_cmd=mobile_cmd,
                    limit=args.limit,
                    max_age_hours=args.max_age_hours,
                    max_retries=max_retries_val,
                )
                if since_last_report is not None:
                    mobile_text = rw.inject_mobile_since_last(mobile_text, since_last_report, max_lines=MOBILE_BRIEF_MAX_LINES)
                out_obj["mobile_brief"] = mobile_text
            print(json.dumps(out_obj, ensure_ascii=False, indent=2))
        elif args.mobile:
            mobile_text = format_mobile_brief(
                items,
                stats,
                elapsed_ms,
                script_cmd=mobile_cmd,
                limit=args.limit,
                max_age_hours=args.max_age_hours,
                max_retries=max_retries_val,
            )
            if since_last_report is not None:
                mobile_text = rw.inject_mobile_since_last(mobile_text, since_last_report, max_lines=MOBILE_BRIEF_MAX_LINES)
            print(mobile_text)
        else:
            if since_last_report is not None:
                print(rw.format_since_last_markdown(since_last_report, dry_run=args.dry_run))
                print()
            print(format_markdown_report(items, stats, elapsed_ms, include_done=args.include_done))
            if args.export_svg:
                print(f"\nSVG exported: `{args.export_svg}`")
            if args.export_html:
                print(f"\nHTML exported: `{args.export_html}`")
        return 0

    try:
        raw_targets = select_targets(items, args.cid, args.include_waiting)
    except AmbiguousCidError as exc:
        err_payload = {
            "ok": False,
            "error_code": "AMBIGUOUS_CID",
            "detail": str(exc),
            "prefix": exc.prefix,
            "matches": [it.cid for it in exc.matches],
        }
        if args.json:
            print(json.dumps(err_payload, ensure_ascii=False, indent=2))
        else:
            print(f"ERROR [AMBIGUOUS_CID]: {exc}", file=sys.stderr)
        return 2

    distinct_cids = {str(c).strip().lower() for c in args.cid if str(c).strip()}
    has_explicit_cid = bool(distinct_cids)
    # --allow-stalled-loop 僅授權單一明確 --cid 單點覆寫；傳入多組 --cid 時不得連坐解鎖多筆死迴圈（含鎖內單筆重驗）
    single_explicit_cid = len(distinct_cids) == 1 and len(raw_targets) == 1
    # 先過濾超過重試預算之死迴圈目標，避免已遭斷路器攔截的對話假性觸發同 worktree 共享衝突而阻塞其他健康目標
    budget_targets, skipped_stalled = rcb.filter_stalled_loops(
        raw_targets,
        max_retries=max_retries_val,
        explicit_cid_mode=single_explicit_cid,
        allow_stalled_loop=args.allow_stalled_loop,
    )
    targets, skipped_collisions = rg.detect_worktree_collisions(
        all_items + running_subagents,
        budget_targets,
        explicit_cid_mode=has_explicit_cid,
        allow_collision=args.allow_worktree_collision,
    )
    # 依序在斷路器（STALLED_LOOP）與 worktree 衝突防護之後套用優先序與 --max-resume，避免被攔截目標消耗單批配額
    targets, skipped_cap = rs.apply_max_resume_cap(targets, schedule_cfg.max_resume)
    pre_skipped = list(skipped_stalled) + list(skipped_collisions) + list(skipped_cap)
    if not targets and not pre_skipped:
        rt.record_from_resume(items, [], [], elapsed_ms, dry_run=args.dry_run)
        msg: Dict[str, Any] = {
            "ok": True,
            "elapsed_ms": round(elapsed_ms, 1),
            "resumed": [],
            "skipped": [],
            "message": "No matching paused sessions to resume.",
        }
        if args.json:
            if args.export_svg:
                msg["svg_path"] = args.export_svg
            if args.export_html:
                msg["html_path"] = args.export_html
            if args.mobile:
                msg["mobile_brief"] = format_mobile_brief(
                    items,
                    stats,
                    elapsed_ms,
                    script_cmd=mobile_cmd,
                    limit=args.limit,
                    max_age_hours=args.max_age_hours,
                    max_retries=max_retries_val,
                )
            print(json.dumps(msg, ensure_ascii=False, indent=2))
        elif args.mobile:
            print(
                format_mobile_brief(
                    items,
                    stats,
                    elapsed_ms,
                    script_cmd=mobile_cmd,
                    limit=args.limit,
                    max_age_hours=args.max_age_hours,
                    max_retries=max_retries_val,
                )
            )
        else:
            print(format_markdown_report(items, stats, elapsed_ms, include_done=False))
            print("\n無符合自動續跑條件的 `PAUSED_*` 對話（停在 `WAITING_USER` / `BLOCKED_GATE` 的對話已受安全保護略過；若要強制指定請加 `--cid <prefix> --prompt \"...\"`）。")
        return 0

    def _dispatch_with_lock(it: SessionAuditItem) -> Dict[str, Any]:
        with rg.WorktreeDispatchLock(
            it.workspace_path,
            cooldown_sec=args.dispatch_cooldown_sec,
            allow_collision=args.allow_worktree_collision,
            dry_run=args.dry_run,
        ) as wt_lock:
            if not wt_lock.acquired:
                return {
                    "_skipped": True,
                    "cid": it.cid,
                    "title": it.title,
                    "project": it.project_name,
                    "workspace_path": it.workspace_path,
                    "category": it.category,
                    "skipped_reason": wt_lock.reason,
                    "reason": "另一平行程序正對同一 worktree 派發續跑，已暫緩防止踩踏",
                }
            with rg.SourceDispatchLock(
                it.cid,
                cooldown_sec=args.dispatch_cooldown_sec,
                dry_run=args.dry_run,
            ) as lock:
                if not lock.acquired:
                    eff_cd = rg._sanitize_cooldown(args.dispatch_cooldown_sec)
                    detail = (
                        "其他程序正同步派發同一來源對話，已略過防重複"
                        if lock.reason == "ALREADY_DISPATCHING"
                        else f"來源對話於冷卻期 ({eff_cd:.0f}s) 內已派發過，已略過防重複"
                    )
                    return {
                        "_skipped": True,
                        "cid": it.cid,
                        "title": it.title,
                        "project": it.project_name,
                        "workspace_path": it.workspace_path,
                        "category": it.category,
                        "skipped_reason": lock.reason,
                        "reason": detail,
                    }
                dispatch_item = it
                if not args.dry_run:
                    # 取得雙層鎖後重新讀取即時狀態，防止 enrich 耗時或冷卻過期後拿過期快照重複派發／踩踏新 RUNNING 對話
                    live_running_subagents: List[SessionAuditItem] = []
                    try:
                        live_items, _ = audit_sessions(
                            limit=args.limit,
                            max_age_hours=args.max_age_hours,
                            max_retries=max_retries_val,
                            extra_running_out=live_running_subagents,
                        )
                    except LoopbackRpcError as exc:
                        return {
                            "ok": False,
                            "source_cid": it.cid,
                            "title": it.title,
                            "project": it.project_name,
                            "error": f"REVALIDATION_FAILED [{exc.code}]: {exc.detail}",
                        }

                    live_item = next((x for x in live_items if x.cid == it.cid), None)
                    if live_item is None:
                        return {
                            "_skipped": True,
                            "cid": it.cid,
                            "title": it.title,
                            "project": it.project_name,
                            "workspace_path": it.workspace_path,
                            "category": it.category,
                            "skipped_reason": "SUPERSEDED_OR_MISSING",
                            "reason": "取得派發鎖後重新確認，來源對話已被接力取代、封存或已不在清單中，已略過防重複",
                        }
                    if live_item.category == "RUNNING":
                        return {
                            "_skipped": True,
                            "cid": live_item.cid,
                            "title": live_item.title,
                            "project": live_item.project_name,
                            "workspace_path": live_item.workspace_path,
                            "category": live_item.category,
                            "skipped_reason": "ALREADY_RUNNING",
                            "reason": "取得派發鎖後重新確認，來源對話已轉為 RUNNING，已略過",
                        }
                    if rg._collision_key(live_item.workspace_path) != rg._collision_key(it.workspace_path):
                        return {
                            "_skipped": True,
                            "cid": live_item.cid,
                            "title": live_item.title,
                            "project": live_item.project_name,
                            "workspace_path": live_item.workspace_path,
                            "category": live_item.category,
                            "skipped_reason": "WORKTREE_CHANGED",
                            "reason": "取得派發鎖後來源對話之 worktree 已變更，未持有新目錄鎖故已暫緩",
                        }
                    if not select_targets(filter_projects([live_item], args.project), args.cid, args.include_waiting):
                        return {
                            "_skipped": True,
                            "cid": live_item.cid,
                            "title": live_item.title,
                            "project": live_item.project_name,
                            "workspace_path": live_item.workspace_path,
                            "category": live_item.category,
                            "skipped_reason": "STATE_CHANGED",
                            "reason": f"取得派發鎖後來源對話狀態已變更為 {live_item.category}，不再符合派發條件",
                        }
                    reval_budget_ok, reval_stalled = rcb.filter_stalled_loops(
                        [live_item],
                        max_retries=max_retries_val,
                        explicit_cid_mode=single_explicit_cid,
                        allow_stalled_loop=args.allow_stalled_loop,
                    )
                    if not reval_budget_ok:
                        sk = reval_stalled[0]
                        sk["_skipped"] = True
                        return sk
                    reval_allowed, reval_skipped = rg.detect_worktree_collisions(
                        live_items + live_running_subagents,
                        [live_item],
                        explicit_cid_mode=has_explicit_cid,
                        allow_collision=args.allow_worktree_collision,
                    )
                    if not reval_allowed:
                        sk = reval_skipped[0]
                        sk["_skipped"] = True
                        return sk
                    dispatch_item = live_item

                # 取得雙層鎖（與 live 重驗）後才執行唯讀 Git 漂移檢查；預設 --scan 與 Stop Hook 完全不呼叫
                drift_prefix = ""
                drift_report = rg.evaluate_worktree_drift(
                    dispatch_item.workspace_path,
                    incoming_relay=dispatch_item.incoming_relay,
                    pause_epoch=dispatch_item.update_epoch,
                )
                if drift_report.checked and not drift_report.ok:
                    if args.allow_drift and single_explicit_cid:
                        if args.inject_git_delta and not drift_report.hard_block:
                            drift_prefix = rg.build_drift_delta_prompt(drift_report)
                    elif args.inject_git_delta and single_explicit_cid and not drift_report.hard_block:
                        drift_prefix = rg.build_drift_delta_prompt(drift_report)
                    else:
                        override_hint = (
                            "請確認分支／環境後以單一 --cid <prefix> --allow-drift 明確覆寫"
                            if drift_report.hard_block
                            else "請以單一 --cid <prefix> --inject-git-delta 注入變更摘要後續跑，或加 --allow-drift 覆寫"
                        )
                        return {
                            "_skipped": True,
                            "cid": dispatch_item.cid,
                            "title": dispatch_item.title,
                            "project": dispatch_item.project_name,
                            "workspace_path": dispatch_item.workspace_path,
                            "category": dispatch_item.category,
                            "skipped_reason": "DRIFTED_WORKTREE",
                            "drift_reasons": list(drift_report.reasons),
                            "hard_block": drift_report.hard_block,
                            "reason": f"工作區於暫停期間發生漂移 ({', '.join(drift_report.reasons)})；{override_hint}",
                        }

                res = resume_single_session(
                    dispatch_item,
                    prompt=args.prompt,
                    model_override=args.model,
                    dry_run=args.dry_run,
                    archive_source=not args.no_archive_source,
                    cross_vendor_review=args.cross_vendor_review,
                    drift_prefix=drift_prefix,
                )
                if res.get("ok") and not args.dry_run:
                    spawned_id = str(res.get("spawned_cid") or "")
                    # 收據寫入失敗不可覆蓋已成功建立的子對話結果，改以 receipt_error 欄位單獨回報
                    receipt_errors: List[str] = []
                    for label, write_fn in (
                        ("source_lock", lambda: lock.record_dispatched(spawned_id)),
                        ("worktree_lock", lambda: wt_lock.record_dispatched(dispatch_item.cid, spawned_id)),
                    ):
                        try:
                            write_fn()
                        except Exception as exc:
                            receipt_errors.append(f"{label}: {exc}")
                    if receipt_errors:
                        res["receipt_error"] = "; ".join(receipt_errors)
                return res

    results, lock_skipped = rs.execute_scheduled_dispatches(
        targets,
        _dispatch_with_lock,
        max_workers=schedule_cfg.max_workers,
        stagger_ms=schedule_cfg.stagger_ms,
        dry_run=args.dry_run,
    )

    all_skipped = pre_skipped + lock_skipped
    total_ms = (time.perf_counter() - t0) * 1000.0
    rt.record_from_resume(items, results, all_skipped, total_ms, dry_run=args.dry_run)
    all_ok = all(r.get("ok") for r in results)
    if args.json:
        out_resume: Dict[str, Any] = {
            "ok": all_ok,
            "elapsed_ms": round(total_ms, 1),
            "resumed": results,
            "skipped": all_skipped,
        }
        if args.export_svg:
            out_resume["svg_path"] = args.export_svg
        if args.export_html:
            out_resume["html_path"] = args.export_html
        if args.mobile:
            out_resume["mobile_brief"] = format_mobile_resume_results(
                results,
                total_ms,
                skipped=all_skipped,
                dry_run=args.dry_run,
                script_cmd=mobile_cmd,
                limit=args.limit,
                max_age_hours=args.max_age_hours,
                max_retries=max_retries_val,
            )
        print(json.dumps(out_resume, ensure_ascii=False, indent=2))
    elif args.mobile:
        print(
            format_mobile_resume_results(
                results,
                total_ms,
                skipped=all_skipped,
                dry_run=args.dry_run,
                script_cmd=mobile_cmd,
                limit=args.limit,
                max_age_hours=args.max_age_hours,
                max_retries=max_retries_val,
            )
        )
    else:
        mode_tag = "DRY-RUN " if args.dry_run else ""
        print(f"### {mode_tag}Resumed {len(results)} Session(s) ({total_ms:.0f} ms)")
        for r in results:
            if r.get("ok"):
                scid = r.get("spawned_cid", "")
                link = f"[{r.get('spawned_title')}](conversation://{scid})" if scid and scid != "(dry-run)" else r.get("spawned_title")
                cv_note = ", cross-vendor-review" if r.get("cross_vendor_review") else ""
                warn_note = f" ⚠️ receipt_error={r['receipt_error']}" if r.get("receipt_error") else ""
                print(f"- `{r['source_cid'][:8]}` → {link} (`{r['project']}`, via `{r['via']}`{cv_note}){warn_note}")
            else:
                print(f"- `{r['source_cid'][:8]}` FAILED: {r.get('error')}")
        if all_skipped:
            print(f"\n### Skipped by Guardrails ({len(all_skipped)})")
            for sk in all_skipped:
                print(f"- `{sk['cid'][:8]}` [`{sk['skipped_reason']}`] {sk['title'][:48]} — {sk['reason']}")
    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
