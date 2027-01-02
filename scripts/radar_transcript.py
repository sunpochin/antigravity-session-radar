#!/usr/bin/env python3
"""
檔案用途：提供本機專案目錄對應表、Compaction Guard 選配交接庫（AnchorLineageStore）、輕量 transcript.jsonl 掃描與第五節閘門擷取。
設計邊界：僅依賴 Python 3.9+ 標準函式庫與下層 radar_rpc / radar_text_hygiene，絕不讀取巨型 transcript_full.jsonl，超長交接筆記一律 fail-closed。
"""

from __future__ import annotations

from dataclasses import dataclass, field
import glob
import hashlib
import json
import os
import re
import stat
import sys
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple
import unicodedata
import urllib.parse

_SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

from radar_rpc import MAX_RPC_BYTES, _as_dict, _finite_epoch, parse_iso_epoch  # noqa: E402
from radar_text_hygiene import (  # noqa: E402
    _IDLE_COMPLETED_DOUBLE_NEG_RE,
    _IDLE_COMPLETED_NEGATED_RE,
    _IDLE_COMPLETED_PATTERNS,
    _USER_CHOICE_PATTERNS,
    _strip_fenced_and_inline_code,
    _strip_fenced_code,
    matches_gate_pattern,
    parse_eof_state_contract,
)

__all__ = [
    "load_projects_map",
    "AnchorLineageStore",
    "load_anchor_store",
    "TranscriptSummary",
    "inspect_transcript",
    "extract_user_request_body",
    "_ANCHOR_TRUNCATED_SENTINEL",
    "_SEC5_COUNT_WORDS",
    "_SEC5_HEADING_RE",
    "extract_anchor_section5",
    "classify_anchor_section5",
    "read_anchor_section5",
    "_has_active_target",
    "effective_supersession_epoch",
]


def load_projects_map(config_root: str) -> Dict[str, Tuple[str, str]]:
    """讀取 ~/.gemini/config/projects/*.json，回傳 project_id -> (project_name, workspace_path)。"""
    projects_dir = os.path.join(config_root, "projects")
    mapping: Dict[str, Tuple[str, str]] = {}
    if not os.path.isdir(projects_dir):
        return mapping
    for fp in sorted(glob.glob(os.path.join(projects_dir, "*.json"))):
        try:
            with open(fp, "r", encoding="utf-8") as f:
                data = json.load(f)
            if not isinstance(data, dict):
                continue
            pid = str(data.get("id") or "").strip()
            if not pid:
                continue
            name = str(data.get("name") or pid[:8]).strip()
            ws_path = ""
            resources = _as_dict(data.get("projectResources")).get("resources")
            if isinstance(resources, list):
                for res in resources:
                    if not isinstance(res, dict):
                        continue
                    uri = res.get("folderUri") or _as_dict(res.get("gitFolder")).get("folderUri") or ""
                    if isinstance(uri, str) and uri.startswith("file://"):
                        ws_path = urllib.parse.unquote(urllib.parse.urlsplit(uri).path)
                        break
            mapping[pid] = (name, ws_path)
        except (OSError, ValueError, TypeError, RecursionError):
            continue
    return mapping


@dataclass
class AnchorLineageStore:
    available: bool = False
    outgoing_by_source: Dict[str, List[Dict[str, Any]]] = field(default_factory=dict)
    incoming_by_spawned: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    bindings_by_op: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    pending_ops_by_source: Dict[str, Dict[str, Any]] = field(default_factory=dict)


def load_anchor_store(anchor_root: str) -> AnchorLineageStore:
    """選配讀取 Compaction Guard 資料；若使用者未安裝該插件則自動回傳空結構，不產生耦合錯誤。"""
    store = AnchorLineageStore()
    if not os.path.isdir(anchor_root):
        return store
    store.available = True
    real_anchor_root = os.path.realpath(anchor_root)

    # 將檔案安全輔助封裝於函式內部，維持頂層 __all__ 與無環依賴契約不變，同時防堵 symlink、FIFO 阻塞與非字串 CID 強制轉型
    def _valid_cid(val: Any) -> str:
        if not isinstance(val, str):
            return ""
        s = val.strip()
        if not s or len(s) > 256 or s in {".", ".."} or s.startswith("-"):
            return ""
        if "/" in s or "\\" in s or ".." in s or (os.altsep and os.altsep in s):
            return ""
        if os.path.isabs(s) or os.path.splitdrive(s)[0]:
            return ""
        for ch in s:
            if ch.isspace() or unicodedata.category(ch) in {"Cc", "Cf", "Cs", "Zl", "Zp"}:
                return ""
        return s

    def _has_symlink(rel_parts: Sequence[str]) -> bool:
        cur = anchor_root
        for part in rel_parts:
            cur = os.path.join(cur, part)
            try:
                if stat.S_ISLNK(os.lstat(cur).st_mode):
                    return True
            except OSError:
                return False
        return False

    def _read_regular_json(fp: str, rel_parts: Sequence[str]) -> Optional[Dict[str, Any]]:
        if _has_symlink(rel_parts):
            return None
        try:
            real_fp = os.path.realpath(fp)
            if os.path.commonpath([real_anchor_root, real_fp]) != real_anchor_root or real_fp == real_anchor_root:
                return None
        except (OSError, ValueError):
            return None
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        try:
            fd = os.open(fp, flags)
        except OSError:
            return None
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_size < 0 or st.st_size > MAX_RPC_BYTES:
                return None
            chunks: List[bytes] = []
            total = 0
            while True:
                chunk = os.read(fd, min(65536, MAX_RPC_BYTES + 1 - total))
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_RPC_BYTES:
                    return None
                chunks.append(chunk)
            obj = json.loads(b"".join(chunks).decode("utf-8"))
            return obj if isinstance(obj, dict) else None
        except (OSError, UnicodeDecodeError, ValueError, RecursionError):
            return None
        finally:
            try:
                os.close(fd)
            except OSError:
                pass

    bindings_dir = os.path.join(anchor_root, ".bindings")
    if os.path.isdir(bindings_dir) and not _has_symlink((".bindings",)):
        for fp in sorted(glob.glob(os.path.join(bindings_dir, "*.json"))):
            b = _read_regular_json(fp, (".bindings", os.path.basename(fp)))
            if b is None:
                continue
            op_id = str(b.get("operation_id") or "").strip()
            if op_id:
                store.bindings_by_op[op_id] = b

    completed_ops: Set[Tuple[str, str]] = set()
    relays_dir = os.path.join(anchor_root, ".relays")
    if os.path.isdir(relays_dir) and not _has_symlink((".relays",)):
        for fp in sorted(glob.glob(os.path.join(relays_dir, "*.json"))):
            r = _read_regular_json(fp, (".relays", os.path.basename(fp)))
            if r is None:
                continue
            src = _valid_cid(r.get("source_cid"))
            dst = _valid_cid(r.get("spawned_cid"))
            op_id = str(r.get("operation_id") or "").strip()
            rel_ts = _finite_epoch(r.get("created_at"))
            # 排除自指 relay，防止偽造或異常紀錄覆蓋真正的父->子交棒紀錄
            if src and dst and src == dst:
                continue
            if src:
                store.outgoing_by_source.setdefault(src, []).append(r)
            if dst and rel_ts > 0:
                prev = store.incoming_by_spawned.get(dst)
                if not prev or rel_ts >= _finite_epoch(prev.get("created_at")):
                    store.incoming_by_spawned[dst] = r
                if src and op_id:
                    completed_ops.add((src, op_id))

    ops_dir = os.path.join(anchor_root, ".operations")
    if os.path.isdir(ops_dir) and not _has_symlink((".operations",)):
        for fp in sorted(glob.glob(os.path.join(ops_dir, "cid-*.json"))):
            op = _read_regular_json(fp, (".operations", os.path.basename(fp)))
            if op is None:
                continue
            src = _valid_cid(op.get("source_cid"))
            phase = str(op.get("phase") or "").strip()
            op_id = str(op.get("operation_id") or "").strip()
            # 若同筆 operation_id 已寫出完整 relay，視為當機殘留的孤兒交易檔，不應永久卡在 PAUSED_PENDING_RELAY
            if src and op_id and (src, op_id) in completed_ops:
                continue
            # 僅標記尚未完成綁定且未放棄的中途卡死交易；多檔併存時保留時間戳最新者
            if src and phase in {"writing", "prepared", "dispatching", "created"}:
                prev_op = store.pending_ops_by_source.get(src)
                op_ts = _finite_epoch(op.get("updated_at") or op.get("created_at"))
                prev_ts = (
                    _finite_epoch(prev_op.get("updated_at") or prev_op.get("created_at"))
                    if prev_op
                    else 0.0
                )
                if prev_op is None or op_ts >= prev_ts:
                    store.pending_ops_by_source[src] = op

    return store


@dataclass
class TranscriptSummary:
    exists: bool = False
    step_count: int = 0
    planner_count: int = 0
    last_user_epoch: float = 0.0
    last_user_text: str = ""
    last_type: str = ""
    last_status: str = ""
    last_content: str = ""
    last_model: str = ""
    truncated: bool = False
    saw_any_line: bool = False
    saw_activity: bool = False
    last_has_content: bool = False
    last_step_key: str = ""
    last_restart_key: str = ""
    last_restart_epoch: float = 0.0
    restart_active: bool = False
    size_bytes: int = 0
    mtime: float = 0.0
    # 保留 mtime_epoch 別名供 resume_paused 閒置 RUNNING 告警與 --archive-done 防護共用（零額外 syscall）
    mtime_epoch: float = 0.0


def inspect_transcript(
    brain_root: str,
    cid: str,
    *,
    max_scan_bytes: int = 16 * 1024 * 1024,
    now_epoch: float = 0.0,
    max_age_sec: float = 0.0,
    oversized_backscan_bytes: int = 0,
    restart_marker: str = "",
) -> TranscriptSummary:
    """
    單一來源掃描輕量 transcript.jsonl 取得尾端狀態、最新使用者發言與選配重啟／活動資訊。
    絕不載入巨型 transcript_full.jsonl；可選縮小尾端視窗（預設 16 MiB）、max_age_sec 早期略過與有界超大終端行回溯。
    """
    summary = TranscriptSummary()
    if not isinstance(cid, str) or not brain_root or max_scan_bytes <= 0 or not os.path.isdir(brain_root):
        return summary
    safe_cid = cid.strip()
    if (
        not safe_cid
        or len(safe_cid) > 256
        or safe_cid in {".", ".."}
        or safe_cid.startswith("-")
        or "/" in safe_cid
        or "\\" in safe_cid
        or ".." in safe_cid
        or (os.altsep and os.altsep in safe_cid)
        or os.path.isabs(safe_cid)
        or os.path.splitdrive(safe_cid)[0]
        or any(ch.isspace() or unicodedata.category(ch) in {"Cc", "Cf", "Cs", "Zl", "Zp"} for ch in safe_cid)
    ):
        return summary

    # 將內部檔案讀取與回溯輔助封裝於函式內，維持頂層 __all__ 與 resume_paused 轉匯契約不變
    def _hash16(raw: str) -> str:
        return hashlib.sha256(raw.encode("utf-8", errors="replace")).hexdigest()[:16]

    def _read_oversized_terminal_event(
        fd: int,
        *,
        file_size: int,
        tail_start: int,
        max_backscan: int,
    ) -> Dict[str, Any]:
        """對超過 max_scan_bytes 的終端 JSONL 事件執行有界向後搜尋並解析完整 JSON 行；失敗則 fail-closed。"""
        chunk_size = 65536
        min_offset = max(0, tail_start - max_backscan)
        pos = tail_start
        line_start: Optional[int] = None
        while pos > min_offset:
            read_start = max(min_offset, pos - chunk_size)
            read_len = pos - read_start
            os.lseek(fd, read_start, os.SEEK_SET)
            buf = os.read(fd, read_len)
            if not buf:
                break
            idx_nl = buf.rfind(b"\n")
            if idx_nl != -1:
                line_start = read_start + idx_nl + 1
                break
            pos = read_start
        if line_start is None and min_offset == 0:
            line_start = 0

        fallback = {
            "type": "OVERSIZED_TAIL_EVENT",
            "status": "TRUNCATED",
            "step_index": f"oversized:{file_size}",
            "content": "",
        }
        if line_start is None:
            return fallback

        line_len = file_size - line_start
        if line_len <= 0 or line_len > max_backscan:
            return fallback

        os.lseek(fd, line_start, os.SEEK_SET)
        parts: List[bytes] = []
        rem = line_len
        while rem > 0:
            chunk = os.read(fd, min(chunk_size, rem))
            if not chunk:
                break
            rem -= len(chunk)
            parts.append(chunk)
        raw_line = b"".join(parts).decode("utf-8", errors="replace").strip()
        if not raw_line:
            return fallback
        try:
            parsed = json.loads(raw_line)
        except (ValueError, RecursionError):
            return fallback
        return parsed if isinstance(parsed, dict) else fallback

    rel_parts = (safe_cid, ".system_generated", "logs", "transcript.jsonl")
    cur = brain_root
    for part in rel_parts:
        cur = os.path.join(cur, part)
        try:
            if stat.S_ISLNK(os.lstat(cur).st_mode):
                return summary
        except OSError:
            return summary

    tf = os.path.join(brain_root, *rel_parts)
    try:
        real_brain = os.path.realpath(brain_root)
        real_tf = os.path.realpath(tf)
        if os.path.commonpath([real_brain, real_tf]) != real_brain or real_tf == real_brain:
            return summary
    except (OSError, ValueError):
        return summary

    try:
        pre_st = os.lstat(tf)
    except OSError:
        return summary
    if not stat.S_ISREG(pre_st.st_mode) or pre_st.st_size < 0:
        return summary
    if max_age_sec > 0 and now_epoch - pre_st.st_mtime > max_age_sec:
        return summary

    # 以 O_NOFOLLOW | O_NONBLOCK + S_ISREG 開啟並限制讀取視窗上限，防堵 FIFO 掛死與超大檔案記憶體暴增
    backscan_limit = max(0, int(oversized_backscan_bytes))
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(tf, flags)
    except OSError:
        return summary
    oversized_last_obj: Optional[Dict[str, Any]] = None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size < 0:
            return summary
        mtime_val = _finite_epoch(st.st_mtime)
        if mtime_val > 0:
            summary.mtime_epoch = mtime_val
        set_blocking = getattr(os, "set_blocking", None)
        if set_blocking is not None:
            try:
                set_blocking(fd, True)
            except OSError:
                pass
        chunks: List[bytes] = []
        remaining = max_scan_bytes
        tail_start = max(0, st.st_size - remaining)
        truncated = st.st_size > remaining
        if truncated:
            os.lseek(fd, tail_start, os.SEEK_SET)
        while remaining > 0:
            chunk = os.read(fd, min(65536, remaining))
            if not chunk:
                break
            remaining -= len(chunk)
            chunks.append(chunk)
        raw_bytes = b"".join(chunks)
        if truncated:
            nl = raw_bytes.find(b"\n")
            raw_bytes = raw_bytes[nl + 1 :] if nl != -1 else b""
        lines = raw_bytes.decode("utf-8", errors="replace").splitlines()
        if backscan_limit > 0 and truncated and st.st_size > 0 and not any(ln.strip() for ln in lines):
            # 若單一終端 JSONL 事件超過視窗上限，丟棄首個不完整行後會遺失結尾事件；改以有界回溯補讀避免漏報中斷
            oversized_last_obj = _read_oversized_terminal_event(
                fd,
                file_size=st.st_size,
                tail_start=tail_start,
                max_backscan=backscan_limit,
            )
    except OSError:
        return summary
    finally:
        try:
            os.close(fd)
        except OSError:
            pass

    summary.exists = True
    summary.truncated = truncated
    summary.step_count = len(lines)
    summary.size_bytes = st.st_size
    summary.mtime = st.st_mtime

    marker_lower = restart_marker.lower() if restart_marker else ""
    last_obj: Optional[Dict[str, Any]] = None
    last_line_idx = 0
    last_restart_idx = -1
    last_done_planner_idx = -1
    last_restart_key = ""
    last_restart_epoch = 0.0

    def _consume_event(idx: int, obj: Dict[str, Any]) -> None:
        nonlocal last_obj, last_line_idx, last_restart_idx, last_done_planner_idx, last_restart_key, last_restart_epoch
        last_obj = obj
        last_line_idx = idx
        tp = str(obj.get("type") or "")
        status = str(obj.get("status") or "")
        content = obj.get("content")
        content_str = content if isinstance(content, str) else ""

        if tp == "PLANNER_RESPONSE":
            summary.planner_count += 1
            summary.saw_activity = True
            if obj.get("model"):
                summary.last_model = str(obj["model"])
            if status == "DONE" and content_str.strip():
                last_done_planner_idx = idx
        elif tp == "USER_INPUT" and obj.get("source") == "USER_EXPLICIT":
            ts = parse_iso_epoch(obj.get("created_at"))
            if ts >= summary.last_user_epoch:
                summary.last_user_epoch = ts
                summary.last_user_text = extract_user_request_body(str(content or ""))
        elif (
            marker_lower
            and tp == "SYSTEM_MESSAGE"
            and obj.get("source") == "SYSTEM"
            and marker_lower in content_str.lower()
        ):
            # 僅採信 SYSTEM_MESSAGE 且 source=SYSTEM，避免模型或工具回覆引用同一片語造成誤報；無 step_index 時採內容雜湊穩定鍵
            step_val = obj.get("step_index")
            step_part = (
                str(step_val)
                if isinstance(step_val, int) and not isinstance(step_val, bool)
                else f"content:{_hash16(content_str.strip())}"
            )
            created_raw = obj.get("created_at") if isinstance(obj.get("created_at"), str) else ""
            last_restart_idx = idx
            last_restart_epoch = parse_iso_epoch(created_raw)
            last_restart_key = _hash16(f"{step_part}:{created_raw}")
        elif tp and tp not in {"USER_INPUT", "SYSTEM_MESSAGE"}:
            summary.saw_activity = True

        summary.last_type = tp
        summary.last_status = status
        summary.last_content = str(content or "")
        summary.last_has_content = bool(content_str.strip())

    for idx, raw in enumerate(lines):
        if not raw.strip():
            continue
        summary.saw_any_line = True
        try:
            obj = json.loads(raw)
        except (ValueError, RecursionError):
            continue
        if not isinstance(obj, dict):
            continue
        _consume_event(idx, obj)

    if last_obj is None and oversized_last_obj is not None:
        summary.saw_any_line = True
        _consume_event(0, oversized_last_obj)

    if last_obj is not None:
        step_val = last_obj.get("step_index")
        summary.last_step_key = (
            str(step_val)
            if isinstance(step_val, int) and not isinstance(step_val, bool)
            else f"s{st.st_size}:l{last_line_idx}"
        )
        summary.last_restart_key = last_restart_key
        summary.last_restart_epoch = last_restart_epoch
        summary.restart_active = bool(last_restart_idx >= 0 and last_restart_idx > last_done_planner_idx)
    return summary


def extract_user_request_body(raw: str) -> str:
    # 兩段式線性搜尋取代跨行萬用字元，避免未閉合 <USER_REQUEST> 觸發 O(N^2) 回溯
    m_open = re.search(r"<USER_REQUEST(?:\s[^<>]*)?>", raw, re.IGNORECASE)
    if m_open is not None:
        m_close = re.search(r"</USER_REQUEST>", raw[m_open.end() :], re.IGNORECASE)
        body = raw[m_open.end() : m_open.end() + m_close.start()] if m_close is not None else raw
    else:
        body = raw
    return re.sub(r"\s+", " ", body).strip()


_ANCHOR_TRUNCATED_SENTINEL = (
    "Awaiting owner approval: handoff anchor exceeded read limit (fail-closed)."
)
_SEC5_COUNT_WORDS = r"(?:files|touched|changed|items|tests)"
_SEC5_HEADING_RE = re.compile(
    rf"(?m)^ {{0,3}}(#{{1,4}})\s*5\.?(?:\s+(?!{_SEC5_COUNT_WORDS}\b)|$)",
    re.IGNORECASE,
)


def extract_anchor_section5(
    raw_text: str,
    *,
    strip_fenced_fn: Any = None,
    heading_re: Any = _SEC5_HEADING_RE,
    count_words: str = _SEC5_COUNT_WORDS,
) -> str:
    """
    從原始交接筆記擷取最淺層第五節區塊，並保留切點前尚未閉合的頂層 CommonMark 圍欄上下文。
    原因：直接於標題處切片會丟棄前段未閉合的 ``` / ~~~，導致圍欄內的範例 <!-- radar-state:... --> 被誤判為有效契約。
    """
    if not raw_text:
        return ""
    raw_norm = (
        raw_text.replace("\r\n", "\n")
        .replace("\r", "\n")
        .replace("\u2028", "\n")
        .replace("\u2029", "\n")
    )
    stripper = _strip_fenced_code if strip_fenced_fn is None else strip_fenced_fn
    txt = stripper(raw_norm)
    if not txt.strip():
        return ""
    if heading_re is None:
        return txt
    headings = list(heading_re.finditer(txt))
    if not headings:
        return txt
    # 取最淺層級（如 ## 5.）的首個匹配，防止巢狀 ### 5. 或 #### 5. files changed 取代前面之安全閘門
    min_level = min(len(m.group(1)) for m in headings)
    chosen = next(m for m in headings if len(m.group(1)) == min_level)
    sec = txt[chosen.start() :]
    next_sec = re.search(
        rf"(?m)^ {{0,3}}#{{1,{min_level}}}\s*6\.?(?:\s+(?!{count_words}\b)|$)",
        sec[1:],
        re.IGNORECASE,
    )
    sec5 = sec[: next_sec.start() + 1] if next_sec else sec

    # 在原始未剝除行上重播至切點行號以確認頂層圍欄是否仍開啟（已閉合圍欄若因 info string 含閘門詞保留首行，於此仍能正確判定已閉合）
    chosen_line_idx = txt[: chosen.start()].count("\n")
    in_fence = False
    fence_char = ""
    fence_len = 0
    for raw_ln in raw_norm.split("\n")[:chosen_line_idx]:
        if not in_fence:
            m_open = re.match(r"^ {0,3}(`{3,}|~{3,})(.*)$", raw_ln)
            if m_open:
                marker = m_open.group(1)
                rest = m_open.group(2)
                if not (marker[0] == "`" and "`" in rest):
                    in_fence = True
                    fence_char = marker[0]
                    fence_len = len(marker)
        else:
            if re.match(rf"^ {{0,3}}{re.escape(fence_char)}{{{fence_len},}}\s*$", raw_ln):
                in_fence = False
    if in_fence:
        # 以雙換行隔離補回之未閉合圍欄首行，避免下游段落級行內反引號剝除與第五節內文反引號意外配對
        return f"{fence_char * fence_len}\n\n{sec5}"
    return sec5


def classify_anchor_section5(sec5: str) -> Optional[Tuple[str, str, str, str]]:
    """
    對交接筆記第五節執行單一來源分類（Tier-2 EOF 契約優先，其次凍結的閘門／選擇題或問號／已完工規則）。
    回傳 (category, reason, state_source, reply_tail)，若無明確停放語意則回傳 None。
    """
    if not sec5:
        return None
    tail = re.sub(r"\s+", " ", sec5)[:180]
    sec5_contract = parse_eof_state_contract(sec5)
    if sec5_contract is not None:
        detail = sec5_contract.gate or sec5_contract.reason
        reason = (
            f"Idle 交接筆記 EOF 契約: {sec5_contract.state} ({detail})"
            if detail
            else f"Idle 交接筆記 EOF 契約: {sec5_contract.state}"
        )
        return (sec5_contract.state, reason, "eof_contract", tail)

    sec5_non_fenced = _strip_fenced_code(sec5)
    sec5_clean = _strip_fenced_and_inline_code(sec5)
    sec5_clean_lines = [ln for ln in sec5_clean.splitlines() if ln.strip()]
    sec5_last_line = (
        re.sub(r"[*_~\"'」』）)]+$", "", sec5_clean_lines[-1].strip())
        if sec5_clean_lines
        else ""
    )
    if matches_gate_pattern(sec5_non_fenced):
        return (
            "BLOCKED_GATE",
            "Idle 交接筆記標明需擁有者／審查閘門核准後才可執行",
            "anchor_section5",
            tail,
        )
    if _USER_CHOICE_PATTERNS.search(sec5_clean) or sec5_last_line.endswith(("?", "？")):
        return (
            "WAITING_USER",
            "Idle 交接筆記列出多方案選項或待確認提問，待使用者拍板",
            "anchor_section5",
            tail,
        )
    sec5_for_neg = _IDLE_COMPLETED_DOUBLE_NEG_RE.sub(" ", sec5_clean)
    if _IDLE_COMPLETED_PATTERNS.search(sec5_clean) and not _IDLE_COMPLETED_NEGATED_RE.search(sec5_for_neg):
        return (
            "DONE",
            "Idle 交接筆記已標明任務 100% 完成無待辦",
            "anchor_section5",
            tail,
        )
    return None


def read_anchor_section5(relay: Optional[Dict[str, Any]]) -> str:
    """讀取 Compaction Guard 交接筆記第五節（優先不可變 snapshot_path、O_NOFOLLOW 防 symlink/FIFO、超長時 fail-closed）。"""
    if not isinstance(relay, dict):
        return ""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    for key in ("snapshot_path", "anchor_path"):
        p = str(relay.get(key) or "")
        if not p:
            continue
        try:
            fd = os.open(p, flags)
        except (OSError, ValueError):
            continue
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_size < 0:
                continue
            if st.st_size > MAX_RPC_BYTES:
                return _ANCHOR_TRUNCATED_SENTINEL
            set_blocking = getattr(os, "set_blocking", None)
            if set_blocking is not None:
                try:
                    set_blocking(fd, True)
                except OSError:
                    pass
            chunks: List[bytes] = []
            total = 0
            limit = MAX_RPC_BYTES + 1
            while total < limit:
                part = os.read(fd, min(65536, limit - total))
                if not part:
                    break
                chunks.append(part)
                total += len(part)
            if total > MAX_RPC_BYTES:
                return _ANCHOR_TRUNCATED_SENTINEL
            raw = b"".join(chunks).decode("utf-8", errors="replace")
        except OSError:
            continue
        finally:
            try:
                os.close(fd)
            except OSError:
                pass
        # 若交接筆記超過讀取上限，必須 fail-closed，避免靜默截斷位於 256 KB 之後的第五節核准閘門
        if len(raw) > MAX_RPC_BYTES:
            return _ANCHOR_TRUNCATED_SENTINEL
        sec5 = extract_anchor_section5(raw)
        if sec5:
            return sec5
    return ""


def _has_active_target(
    target_cid: str,
    active_cids: Set[str],
    edges: Dict[str, List[Tuple[float, str]]],
    *,
    source_cid: str = "",
) -> bool:
    """
    確認目標子對話或其後代中至少存在一個仍在活躍（未封存／未刪除）的會話，同時保留多跳接力鏈保護。
    若 source_cid 可被 target_cid 回達（形成循環），必須存在無法回達 source_cid 的活躍下游節點才可判定淘汰，避免純循環全滅。
    """
    seen: Set[str] = set()
    stack = [target_cid]
    while stack:
        cur = stack.pop()
        if not cur or cur in seen:
            continue
        seen.add(cur)
        for _, nxt in edges.get(cur, ()):
            if nxt not in seen:
                stack.append(nxt)
    active_reachable = [cid for cid in seen if cid in active_cids]
    if not active_reachable:
        return False
    src = (source_cid or "").strip()
    if src and src in seen:
        rev: Dict[str, List[str]] = {}
        for node in seen:
            for _, nxt in edges.get(node, ()):
                if nxt in seen:
                    rev.setdefault(nxt, []).append(node)
        can_reach_src: Set[str] = set()
        r_stack = [src]
        while r_stack:
            node = r_stack.pop()
            if node in can_reach_src:
                continue
            can_reach_src.add(node)
            for prev in rev.get(node, ()):
                if prev not in can_reach_src:
                    r_stack.append(prev)
        return any(cand not in can_reach_src for cand in active_reachable)
    return True


def effective_supersession_epoch(
    brain_dir: str,
    relay_ts: float,
    child_cid: str = "",
    *,
    source_cid: str = "",
    active_cids: Optional[Set[str]] = None,
    transcript_cache: Optional[Dict[str, TranscriptSummary]] = None,
    max_epoch: Optional[float] = None,
    inspect_fn: Any = None,
) -> float:
    """
    計算父對話被子對話接棒的有效時間點：取交棒時間與子對話最新使用者發言時間的較大值。
    原因：若使用者先在父對話補問一題、之後才點擊進入子對話繼續，Compaction Guard 重用冪等 relay
    時不會改寫 created_at；納入子對話最新使用者發言時間可避免誤判為 REACTIVATED_BY_USER 而漏封存，
    同時若使用者後來又回到父對話發言（時間更新），仍安全保留不封存。
    若指定 max_epoch，任何嚴重偏未來的時間戳皆 fail-closed 不得用來壓制父對話。
    """
    raw_relay_ts = _finite_epoch(relay_ts)
    if max_epoch is not None and raw_relay_ts > max_epoch:
        return 0.0
    eff = raw_relay_ts
    dst = (child_cid or "").strip()
    src = (source_cid or "").strip()
    # 阻擋自指接棒與已封存／不存在於活躍清單的子對話，避免誤讀過期磁碟紀錄而錯誤壓制父對話。
    if dst and dst != "tag-successor" and dst != src and (active_cids is None or dst in active_cids):
        if transcript_cache is not None and dst in transcript_cache:
            child_info = transcript_cache[dst]
        else:
            reader = inspect_transcript if inspect_fn is None else inspect_fn
            child_info = reader(brain_dir, dst)
            if transcript_cache is not None:
                transcript_cache[dst] = child_info
        child_epoch = _finite_epoch(child_info.last_user_epoch)
        # 子對話若因時鐘偏差出現未來時間戳，僅忽略該偏差值而不覆蓋正常的 relay_ts。
        if max_epoch is not None and child_epoch > max_epoch:
            child_epoch = 0.0
        if child_epoch > eff:
            eff = child_epoch
    return eff
