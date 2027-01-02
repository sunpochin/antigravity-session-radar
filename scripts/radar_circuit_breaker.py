#!/usr/bin/env python3
"""
檔案用途：提供自動續跑重試預算（Retry Budget）與無進展死迴圈斷路器（STALLED_LOOP Circuit Breaker）。
設計邊界：僅依賴 Python 3.9+ 標準函式庫，回溯 .relays、.bindings 與 resumed-from:<cid> 祖先鏈，攔截無新 USER_EXPLICIT 介入卻連續失敗之接力迴圈。
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
import glob
import hashlib
import json
import math
import os
import re
import stat
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple
import unicodedata

DEFAULT_MAX_RETRIES = 3
MAX_LINEAGE_WALK_HOPS = 256
MAX_CID_LEN = 256
MAX_ANCHOR_JSON_BYTES = 256 * 1024
MAX_TRANSCRIPT_SCAN_BYTES = 16 * 1024 * 1024
MAX_TRANSCRIPT_LINE_BYTES = 1024 * 1024
RESUMED_FROM_PREFIX = "resumed-from:"
PAUSED_LOOP_STATES = {
    "PAUSED_UNSTARTED",
    "PAUSED_INTERRUPTED",
    "PAUSED_PENDING_RELAY",
}

# 與 resume_paused.DEFAULT_CONTINUE_PROMPT 對齊，用來辨識系統自動派發的預設接力種子提示詞，避免誤判為真人新發言
_AUTO_CONTINUE_PROMPT_PREFIX = (
    "請接續前次未完成的已授權任務範圍，先確認目前分支／worktree 與相關檔案狀態，直接完成剩餘實作、驗證與交付回報；"
    "若遇到憲法安全閘門（如正式環境發布、破壞性操作或需擁有者決策之審查上限）則停下回報。"
)
_AUTO_CROSS_VENDOR_TAG = "[Cross-Vendor Re-Review Policy]"
_AUTO_HANDOFF_SUMMARY_MARKER = "--- ### Handoff Summary (from "
_BINDING_FILE_KEY_RE = re.compile(r"^binding-(cid-[0-9a-f]{24})\.json$")
# 強制使用 re.ASCII 僅接受 ASCII 數字，避免全形／非拉丁數字繞過字元檢查
_INT_LITERAL_RE = re.compile(r"^[+-]?[0-9]+$", re.ASCII)
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
# 以不含跨標籤回溯的單一開關標籤兩段式線性搜尋取代 [\s\S]*?，消除缺閉合標籤時的 O(N^2) 多項式回溯（CWE-1333）
_USER_REQ_OPEN_RE = re.compile(r"<USER_REQUEST(?:\s[^<>]*)?>", re.IGNORECASE)
_USER_REQ_CLOSE_RE = re.compile(r"</USER_REQUEST>", re.IGNORECASE)
# 僅在 Compaction Guard 固定三行標頭的第二行（長度受限）檢查 anchor.py read-ref <64hex>，完全避免跨行萬用字元回溯
_CG_ANCHOR_CMD_LINE_RE = re.compile(r"\banchor\.py['\"]?\s+read-ref\s+[0-9a-fA-F]{64}\b")
_CG_STEP_LABELS = frozenset(
    {
        "继续已授权的步骤：",
        "继续已授权的步骤:",
        "繼續已授權的步驟：",
        "繼續已授權的步驟:",
    }
)
MAX_CG_HEADER_LINE_CHARS = 8192
# 先在 C 層跳過所有可印 ASCII 與標準空白（[\t\n\r -~]），僅針對控制碼或非 ASCII 區段查詢 unicodedata，避免 ~1.5 MiB 輸入在 Python 迴圈逐字查表逾時
_NON_PRINTABLE_ASCII_RE = re.compile(r"[^\t\n\r -~]+")


class InvalidMaxRetriesError(ValueError):
    """--max-retries 非有限值、負數或非整數時拋出，供 CLI 統一轉為 exit code 2 (INVALID_ARGS)。"""


_OTHER_VALUE_FLAGS = frozenset(
    {
        "--archive-after-stop",
        "--verify-child",
        "--cid",
        "--prompt",
        "--model",
        "--limit",
        "--max-age-hours",
        "--min-age-minutes",
        "--max-resume",
        "--max-workers",
        "--stagger-ms",
        "--dispatch-cooldown-sec",
        "--export-svg",
        "--export-html",
        "--watch",
        "--max-iterations",
        "--stats-days",
        "--older-than-hours",
        "--explain",
    }
)


def normalize_max_retries_argv(argv: Optional[Sequence[str]], default_argv: Optional[Sequence[str]] = None) -> List[str]:
    """
    將 `--max-retries -inf` / `-nan` / `-1` 預先合併為 `--max-retries=<val>`。
    原因：Python argparse 預設會把 `-inf` 等非純數字負號參數誤判為未知短旗標並直接拋出 SystemExit，
    預先綁定可確保所有負數與非有限值都能統一進入 INVALID_ARGS（含 --json 結構化錯誤）回傳 exit code 2；
    同時略過其他帶值旗標，避免 `--explain --max-retries` 等查詢字串被誤改寫。
    """
    tokens = list(default_argv if argv is None else argv)
    out: List[str] = []
    idx = 0
    while idx < len(tokens):
        tok = tokens[idx]
        if tok == "--":
            out.extend(tokens[idx:])
            break
        if tok in _OTHER_VALUE_FLAGS:
            out.append(tok)
            if idx + 1 < len(tokens):
                out.append(tokens[idx + 1])
                idx += 2
                continue
            idx += 1
            continue
        if tok == "--max-retries" and idx + 1 < len(tokens):
            nxt = tokens[idx + 1]
            if nxt.startswith("-") and not nxt.startswith("--") and nxt != "-h":
                out.append(f"--max-retries={nxt}")
                idx += 2
                continue
        out.append(tok)
        idx += 1
    return out


def validate_max_retries(raw: Any) -> int:
    """
    嚴格驗證 --max-retries：僅接受 >= 0 之有限整數（0 代表停用斷路器）。
    Python 中 bool 為 int 子類別，必須顯式拒絕以免 True/False 靜默變成 1/0；
    同時攔截 Python 3.11+ 超長整數字串觸發的 int_max_str_digits ValueError，統一轉為 InvalidMaxRetriesError。
    """
    if isinstance(raw, bool) or raw is None:
        raise InvalidMaxRetriesError("--max-retries must be a non-negative integer (0 disables).")
    if isinstance(raw, int):
        if raw < 0:
            raise InvalidMaxRetriesError("--max-retries must be >= 0 (0 disables).")
        return raw
    if isinstance(raw, float):
        if not math.isfinite(raw) or not raw.is_integer() or raw < 0:
            raise InvalidMaxRetriesError("--max-retries must be a finite non-negative integer (0 disables).")
        return int(raw)
    if isinstance(raw, str):
        s = raw.strip()
        if not s or not _INT_LITERAL_RE.fullmatch(s):
            raise InvalidMaxRetriesError("--max-retries must be a finite non-negative integer (0 disables).")
        try:
            val = int(s, 10)
        except ValueError as exc:
            raise InvalidMaxRetriesError("--max-retries must be a finite non-negative integer (0 disables).") from exc
        if val < 0:
            raise InvalidMaxRetriesError("--max-retries must be >= 0 (0 disables).")
        return val
    raise InvalidMaxRetriesError("--max-retries must be a non-negative integer (0 disables).")


def _as_valid_cid(value: Any) -> str:
    """
    嚴格驗證對話 ID：僅接受純 str 且為單一路徑區段的安全識別碼。
    原因：parent_cid / spawned_cid 來自未受信任的 resumed-from:<cid> 標籤與磁碟 JSON，
    必須拒絕 bool/int/list/dict 型別轉字串，並防堵空白、控制／隱形字元、前導減號與路徑穿越（/、\\、..）。
    """
    if not isinstance(value, str):
        return ""
    s = value.strip()
    if not s or len(s) > MAX_CID_LEN or s in {".", ".."} or s.startswith("-"):
        return ""
    if "/" in s or "\\" in s or ".." in s or (os.altsep and os.altsep in s):
        return ""
    if os.path.isabs(s) or os.path.splitdrive(s)[0]:
        return ""
    for ch in s:
        if ch.isspace():
            return ""
        if unicodedata.category(ch) in {"Cc", "Cf", "Cs", "Zl", "Zp"}:
            return ""
    return s


def _pick_cid_field(mapping: Dict[str, Any], primary: str, fallback: str = "") -> str:
    """優先讀取 primary 欄位；僅在 primary 未提供或為空白字串時退回 fallback，若 primary 為非法型別／路徑穿越則直接拒絕。"""
    raw = mapping.get(primary)
    if raw is None or (isinstance(raw, str) and not raw.strip()):
        raw = mapping.get(fallback) if fallback else None
    return _as_valid_cid(raw)


def session_key_for_cid(cid: Any) -> str:
    """產生與 Compaction Guard 一致的 cid-<sha256[:24]> 雜湊鍵，供 O(1) 比對 binding-<key>.json。"""
    if not isinstance(cid, str):
        return ""
    c = cid.strip()
    if not c:
        return ""
    if c.startswith("cid-") and len(c) == 28 and re.fullmatch(r"cid-[0-9a-f]{24}", c):
        return c
    return "cid-" + hashlib.sha256(c.encode("utf-8")).hexdigest()[:24]


def _as_dict(value: Any) -> Dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _as_str_list(value: Any) -> List[str]:
    if not isinstance(value, list):
        return []
    return [x for x in value if isinstance(x, str)]


def _parse_iso_epoch(ts: Any) -> float:
    if not isinstance(ts, str) or not ts:
        return 0.0
    try:
        clean = ts[:-1] + "+00:00" if ts.endswith(("Z", "z")) else ts
        val = datetime.fromisoformat(clean).timestamp()
        return val if math.isfinite(val) and val > 0 else 0.0
    except (ValueError, OverflowError, OSError):
        return 0.0


def _validated_optional_epoch(raw: Any, *, max_epoch: Optional[float] = None) -> Optional[float]:
    """
    驗證選填時間戳：欄位未提供時回傳 0.0（允許純結構邊參與斷路器回溯）；
    若欄位存在卻為 bool/NaN/Inf/<=0 或超過未來容許上限，回傳 None 拒絕採信毀損紀錄。
    """
    if raw is None:
        return 0.0
    if isinstance(raw, bool):
        return None
    if isinstance(raw, str):
        s = raw.strip()
        if not s:
            return None
        iso_val = _parse_iso_epoch(s)
        if iso_val > 0:
            if max_epoch is not None and iso_val > max_epoch:
                return None
            return iso_val
    try:
        num = float(raw)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(num) or num <= 0:
        return None
    if max_epoch is not None and num > max_epoch:
        return None
    return num


def _is_within_real_root(real_root: str, candidate_path: str) -> bool:
    try:
        real_target = os.path.realpath(candidate_path)
        return os.path.commonpath([real_root, real_target]) == real_root and real_target != real_root
    except (OSError, ValueError):
        return False


def _has_symlink_component(root_dir: str, rel_parts: Sequence[str]) -> bool:
    """逐層檢查 root_dir 之下的相對路徑區段，攔截中間目錄符號連結跳脫（O_NOFOLLOW 僅保護最末層檔名）。"""
    cur = root_dir
    for part in rel_parts:
        cur = os.path.join(cur, part)
        try:
            st = os.lstat(cur)
        except OSError:
            return False
        if stat.S_ISLNK(st.st_mode):
            return True
    return False


def _open_regular_readonly_fd(path: str) -> Optional[Tuple[int, os.stat_result]]:
    """以 O_RDONLY | O_NOFOLLOW | O_NONBLOCK 安全開啟一般檔案，防堵 symlink 重導向與 FIFO 阻塞掛死。"""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size < 0:
            os.close(fd)
            return None
        return fd, st
    except OSError:
        try:
            os.close(fd)
        except OSError:
            pass
        return None


def _read_bounded_regular_json(
    path: str,
    *,
    root_dir: str,
    rel_parts: Sequence[str],
    real_root: str,
    max_bytes: int = MAX_ANCHOR_JSON_BYTES,
) -> Optional[Dict[str, Any]]:
    """安全讀取磁碟 .relays / .bindings JSON，拒絕 symlink、FIFO、超大檔案與非 dict 結構。"""
    if _has_symlink_component(root_dir, rel_parts) or not _is_within_real_root(real_root, path):
        return None
    opened = _open_regular_readonly_fd(path)
    if opened is None:
        return None
    fd, st = opened
    try:
        if st.st_size > max_bytes:
            return None
        chunks: List[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, min(65536, max_bytes + 1 - total))
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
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


def _clean_non_printable_match(match: re.Match[str]) -> str:
    out: List[str] = []
    for ch in match.group(0):
        cat = unicodedata.category(ch)
        if cat in {"Cf", "Cc", "Cs"}:
            continue
        if cat in {"Zl", "Zp"}:
            out.append("\n")
            continue
        out.append(ch)
    return "".join(out)


def _strip_invisible_chars(raw: str) -> str:
    """移除零寬字元、BOM、Bidi 控制符與非空白控制字元，防止隱形字元破壞自動種子提示詞比對。"""
    if not raw:
        return ""
    return _NON_PRINTABLE_ASCII_RE.sub(_clean_non_printable_match, raw)


def _unwrap_user_request_raw(raw: str) -> str:
    """以兩段式線性掃描擷取首組 <USER_REQUEST>...</USER_REQUEST> 內文，保證在 1 MiB 惡意無閉合輸入下仍維持嚴格 O(N)。"""
    m_open = _USER_REQ_OPEN_RE.search(raw)
    if m_open is None:
        return raw
    m_close = _USER_REQ_CLOSE_RE.search(raw, m_open.end())
    if m_close is None:
        return raw
    return raw[m_open.end() : m_close.start()].strip()


def _collapse_ws(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip()


def _extract_user_request_body(raw: str) -> str:
    cleaned = _strip_invisible_chars(raw)
    unwrapped = _unwrap_user_request_raw(cleaned)
    return _collapse_ws(unwrapped)


def _extract_compaction_guard_instruction(unwrapped_text: str) -> Optional[str]:
    """
    以固定三行切分（split('\\n', 3)）解析 Compaction Guard 標頭（Compaction Guard · ... / anchor.py read-ref / 继续已授权的步骤：），
    零跨行萬用字元回溯，在任意長度惡意輸入下皆為 O(1) 標頭檢查。
    """
    trimmed = unwrapped_text.lstrip()
    if not trimmed.startswith("Compaction Guard"):
        return None
    parts = trimmed.split("\n", 3)
    if len(parts) < 4:
        return None
    line0 = parts[0].rstrip("\r")
    line1 = parts[1].rstrip("\r")
    line2 = parts[2].strip()
    body = parts[3]
    if len(line0) > MAX_CG_HEADER_LINE_CHARS or "·" not in line0:
        return None
    if len(line1) > MAX_CG_HEADER_LINE_CHARS or _CG_ANCHOR_CMD_LINE_RE.search(line1) is None:
        return None
    if line2 not in _CG_STEP_LABELS or not body.strip():
        return None
    return body


def _matches_builtin_auto_continue_seed(norm_text: str) -> bool:
    if not norm_text:
        return True
    if norm_text == _AUTO_CONTINUE_PROMPT_PREFIX:
        return True
    if norm_text.startswith(_AUTO_CONTINUE_PROMPT_PREFIX + " " + _AUTO_HANDOFF_SUMMARY_MARKER):
        return True
    if norm_text.startswith(_AUTO_CONTINUE_PROMPT_PREFIX + " " + _AUTO_CROSS_VENDOR_TAG):
        return True
    if (
        _AUTO_CONTINUE_PROMPT_PREFIX in norm_text
        and ("handoff_session.py" in norm_text or ".antigravity-anchors" in norm_text)
    ):
        return True
    return False


@dataclass(frozen=True)
class LineageEdge:
    parent_cid: str
    child_cid: str
    source: str
    edge_epoch: float
    priority: int
    relay: Optional[Dict[str, Any]] = None
    binding: Optional[Dict[str, Any]] = None


class LineageIndex:
    """
    統一聚合 .relays、.bindings 與原生 resumed-from:<cid> 標籤的父節點回溯索引。
    即使中間父世代已封存（archived=True）或從 ListConversations 視窗滑出，仍能透過磁碟紀錄精準回溯。
    """

    def __init__(
        self,
        *,
        conversations: Optional[Sequence[Dict[str, Any]]] = None,
        anchor_root: Optional[str] = None,
        anchor_store: Any = None,
        max_epoch: Optional[float] = None,
    ) -> None:
        self.convs_by_id: Dict[str, Dict[str, Any]] = {}
        self._edges_by_child: Dict[str, List[LineageEdge]] = {}
        self._bindings_by_skey: Dict[str, List[Tuple[float, str, Dict[str, Any]]]] = {}
        self._relays_by_child: Dict[str, Dict[str, Any]] = {}
        self._bindings_by_child: Dict[str, Dict[str, Any]] = {}
        self._max_epoch = max_epoch

        self._index_conversations(conversations or ())
        self._index_anchor_store(anchor_store)
        if anchor_root:
            self._index_anchor_files(os.path.expanduser(anchor_root))

    def _add_edge(self, edge: LineageEdge) -> None:
        if not edge.parent_cid or not edge.child_cid or edge.parent_cid == edge.child_cid:
            return
        self._edges_by_child.setdefault(edge.child_cid, []).append(edge)
        if edge.relay and edge.child_cid not in self._relays_by_child:
            self._relays_by_child[edge.child_cid] = edge.relay
        if edge.binding and edge.child_cid not in self._bindings_by_child:
            self._bindings_by_child[edge.child_cid] = edge.binding

    def _index_conversations(self, conversations: Sequence[Dict[str, Any]]) -> None:
        # 對重複 ID 以更新時間與字典鍵排序做決定性合併，確保隨機打亂 conversations 順序時結果完全一致
        conv_rank: Dict[str, Tuple[float, float, str]] = {}
        for conv in conversations:
            if not isinstance(conv, dict):
                continue
            cid = _as_valid_cid(conv.get("id"))
            if not cid:
                continue
            meta = _as_dict(conv.get("metadata"))
            ann = _as_dict(conv.get("annotations"))
            state = _as_dict(conv.get("state"))
            c_ts = _parse_iso_epoch(meta.get("createTime"))
            u_ts = _parse_iso_epoch(state.get("updateTime")) or c_ts
            tags = _as_str_list(meta.get("tags")) + _as_str_list(ann.get("tags"))
            rank = (u_ts, c_ts, "|".join(sorted(tags)))
            prev_rank = conv_rank.get(cid)
            if prev_rank is None or rank >= prev_rank:
                conv_rank[cid] = rank
                self.convs_by_id[cid] = conv

            edge_ts = c_ts or u_ts
            if self._max_epoch is not None and edge_ts > self._max_epoch:
                continue
            for tag in sorted(set(tags)):
                if tag.startswith(RESUMED_FROM_PREFIX):
                    parent_cid = _as_valid_cid(tag[len(RESUMED_FROM_PREFIX) :])
                    if parent_cid and parent_cid != cid:
                        self._add_edge(
                            LineageEdge(
                                parent_cid=parent_cid,
                                child_cid=cid,
                                source="tag",
                                edge_epoch=edge_ts,
                                priority=1,
                            )
                        )

    def _index_relay_dict(self, rel: Dict[str, Any]) -> None:
        src = _pick_cid_field(rel, "source_cid", "parent_cid")
        dst = _as_valid_cid(rel.get("spawned_cid"))
        if not src or not dst or src == dst:
            return
        ts_opt = _validated_optional_epoch(rel.get("created_at"), max_epoch=self._max_epoch)
        if ts_opt is None:
            return
        prev_rel = self._relays_by_child.get(dst)
        prev_ts = _validated_optional_epoch(prev_rel.get("created_at"), max_epoch=self._max_epoch) if prev_rel else -1.0
        if prev_rel is None or ts_opt >= (prev_ts or 0.0):
            self._relays_by_child[dst] = rel
        self._add_edge(
            LineageEdge(
                parent_cid=src,
                child_cid=dst,
                source="relay",
                edge_epoch=ts_opt,
                priority=3,
                relay=rel,
            )
        )

    def _index_binding_dict(self, bnd: Dict[str, Any], *, file_skey: str = "") -> None:
        parent = _pick_cid_field(bnd, "parent_cid", "source_cid")
        if not parent:
            return
        ts_opt = _validated_optional_epoch(bnd.get("created_at"), max_epoch=self._max_epoch)
        if ts_opt is None:
            return
        raw_spawned = bnd.get("spawned_cid")
        if raw_spawned is None or (isinstance(raw_spawned, str) and not raw_spawned.strip()):
            raw_spawned = bnd.get("child_cid")
        if raw_spawned is not None and not (isinstance(raw_spawned, str) and not raw_spawned.strip()):
            spawned = _as_valid_cid(raw_spawned)
            if not spawned or spawned == parent:
                return
            # 若檔名為 binding-cid-<24hex>.json，必須與內文 spawned_cid 雜湊相符，防堵錯置綁定檔污染家譜
            if file_skey and session_key_for_cid(spawned) != file_skey:
                return
            self._bindings_by_child[spawned] = bnd
            self._add_edge(
                LineageEdge(
                    parent_cid=parent,
                    child_cid=spawned,
                    source="binding",
                    edge_epoch=ts_opt,
                    priority=2,
                    binding=bnd,
                )
            )
        elif file_skey:
            self._bindings_by_skey.setdefault(file_skey, []).append((ts_opt, parent, bnd))

    def _index_anchor_store(self, anchor_store: Any) -> None:
        if anchor_store is None:
            return
        inc_map = getattr(anchor_store, "incoming_by_spawned", None)
        if isinstance(inc_map, dict):
            for dst in sorted(inc_map.keys(), key=lambda k: str(k)):
                rel = inc_map.get(dst)
                if isinstance(rel, dict):
                    self._index_relay_dict(rel)
        out_map = getattr(anchor_store, "outgoing_by_source", None)
        if isinstance(out_map, dict):
            for src in sorted(out_map.keys(), key=lambda k: str(k)):
                rel_list = out_map.get(src)
                if isinstance(rel_list, list):
                    for rel in rel_list:
                        if isinstance(rel, dict):
                            self._index_relay_dict(rel)
        bnd_map = getattr(anchor_store, "bindings_by_op", None)
        if isinstance(bnd_map, dict):
            for op_id in sorted(bnd_map.keys(), key=lambda k: str(k)):
                bnd = bnd_map.get(op_id)
                if isinstance(bnd, dict):
                    self._index_binding_dict(bnd)

    def _index_anchor_files(self, anchor_root: str) -> None:
        if not os.path.isdir(anchor_root):
            return
        real_anchor_root = os.path.realpath(anchor_root)

        relays_dir = os.path.join(anchor_root, ".relays")
        if os.path.isdir(relays_dir) and not _has_symlink_component(anchor_root, (".relays",)):
            for fp in sorted(glob.glob(os.path.join(relays_dir, "*.json"))):
                rel = _read_bounded_regular_json(
                    fp,
                    root_dir=anchor_root,
                    rel_parts=(".relays", os.path.basename(fp)),
                    real_root=real_anchor_root,
                )
                if rel is not None:
                    self._index_relay_dict(rel)

        bindings_dir = os.path.join(anchor_root, ".bindings")
        if os.path.isdir(bindings_dir) and not _has_symlink_component(anchor_root, (".bindings",)):
            for fp in sorted(glob.glob(os.path.join(bindings_dir, "*.json"))):
                base_name = os.path.basename(fp)
                m_key = _BINDING_FILE_KEY_RE.match(base_name)
                file_skey = m_key.group(1) if m_key else ""
                bnd = _read_bounded_regular_json(
                    fp,
                    root_dir=anchor_root,
                    rel_parts=(".bindings", base_name),
                    real_root=real_anchor_root,
                )
                if bnd is not None:
                    self._index_binding_dict(bnd, file_skey=file_skey)

    def parent_edge_for(self, child_cid: str) -> Optional[LineageEdge]:
        """查詢 child_cid 最新的有效父節點邊，並補齊透過 binding-<cid_hash>.json 隱式關聯的父節點。"""
        cid = _as_valid_cid(child_cid)
        if not cid:
            return None
        candidates = list(self._edges_by_child.get(cid, ()))
        skey = session_key_for_cid(cid)
        for ts, parent, bnd in self._bindings_by_skey.get(skey, ()):
            if parent and parent != cid:
                candidates.append(
                    LineageEdge(
                        parent_cid=parent,
                        child_cid=cid,
                        source="binding",
                        edge_epoch=ts,
                        priority=2,
                        binding=bnd,
                    )
                )
        if not candidates:
            return None
        best = max(candidates, key=lambda e: (e.edge_epoch, e.priority, e.parent_cid))
        rel = best.relay or self._relays_by_child.get(cid)
        if rel is not None and _pick_cid_field(rel, "source_cid", "parent_cid") != best.parent_cid:
            rel = None
        bnd = best.binding or self._bindings_by_child.get(cid)
        if bnd is not None and _pick_cid_field(bnd, "parent_cid", "source_cid") != best.parent_cid:
            bnd = None
        return LineageEdge(
            parent_cid=best.parent_cid,
            child_cid=cid,
            source=best.source,
            edge_epoch=best.edge_epoch,
            priority=best.priority,
            relay=rel,
            binding=bnd,
        )


def _is_auto_resume_seed_prompt(raw_content: str, incoming_edge: LineageEdge) -> bool:
    """
    辨識由批次 --resume 或自動接力在建立子對話時注入的預設種子提示詞。
    原因：CreateConversation 與 Compaction Guard execute_relay (anchor.py read-ref + 继续已授权的步骤：)
    皆會在子對話首筆事件寫入 source="USER_EXPLICIT"；若其指令內容僅為系統預設 DEFAULT_CONTINUE_PROMPT
    （或 automatic=True relay 紀錄之 continue_prompt / instruction_sha256），代表真人並未介入提供新決策，
    不可誤將死迴圈計數歸零。反之，任何真人透過 --prompt 覆寫或後續追問皆視為新訊息並立即重置重試深度。
    """
    cleaned = _strip_invisible_chars(raw_content)
    unwrapped_clean = _unwrap_user_request_raw(cleaned)
    norm = _collapse_ws(unwrapped_clean)
    if _matches_builtin_auto_continue_seed(norm):
        return True

    cg_instr_clean = _extract_compaction_guard_instruction(unwrapped_clean)
    norm_cg_instr = _collapse_ws(cg_instr_clean) if cg_instr_clean is not None else ""
    if cg_instr_clean is not None and _matches_builtin_auto_continue_seed(norm_cg_instr):
        return True

    rel = incoming_edge.relay
    if isinstance(rel, dict) and rel.get("automatic") is True:
        raw_continue = rel.get("continue_prompt")
        if isinstance(raw_continue, str) and raw_continue.strip():
            rel_prompt = _extract_user_request_body(raw_continue)
            if rel_prompt and (
                norm == rel_prompt
                or norm_cg_instr == rel_prompt
                or norm.endswith(rel_prompt)
            ):
                return True

        raw_sha = rel.get("instruction_sha256")
        if isinstance(raw_sha, str):
            expected_sha = raw_sha.strip().lower()
            if _SHA256_HEX_RE.fullmatch(expected_sha):
                unwrapped_raw = _unwrap_user_request_raw(raw_content)
                cg_instr_raw = _extract_compaction_guard_instruction(unwrapped_raw)
                candidates = [
                    unwrapped_raw.strip(),
                    unwrapped_clean.strip(),
                ]
                if cg_instr_raw is not None:
                    candidates.append(cg_instr_raw.strip())
                if cg_instr_clean is not None:
                    candidates.append(cg_instr_clean.strip())
                for cand in candidates:
                    if cand and hashlib.sha256(cand.encode("utf-8")).hexdigest() == expected_sha:
                        return True
    return False


def _scan_transcript_window_for_user_explicit(
    fd: int,
    *,
    byte_budget: int,
    skip_partial_first_line: bool,
    events_out: List[Dict[str, Any]],
) -> bool:
    """於固定記憶體與位元組上限內串流掃描 transcript 區間；一旦累積 >= 2 筆真人 USER_EXPLICIT 立即提早結束。"""
    remaining = byte_budget
    buf = bytearray()
    discarding_oversized = False
    skipping_first = skip_partial_first_line

    def _consume_line(line_bytes: bytes) -> bool:
        if not line_bytes:
            return False
        cleaned = line_bytes.decode("utf-8", errors="replace").lstrip("\ufeff").strip()
        if not cleaned:
            return False
        try:
            obj = json.loads(cleaned)
        except (ValueError, RecursionError):
            return False
        if not isinstance(obj, dict):
            return False
        if obj.get("type") == "USER_INPUT" and obj.get("source") == "USER_EXPLICIT":
            if obj.get("auto_resume") is True:
                return False
            events_out.append(obj)
            if len(events_out) >= 2:
                return True
        return False

    while remaining > 0:
        chunk = os.read(fd, min(65536, remaining))
        if not chunk:
            break
        remaining -= len(chunk)
        start = 0
        while start < len(chunk):
            nl_idx = chunk.find(b"\n", start)
            if nl_idx == -1:
                piece = chunk[start:]
                if not skipping_first and not discarding_oversized:
                    if len(buf) + len(piece) > MAX_TRANSCRIPT_LINE_BYTES:
                        buf.clear()
                        discarding_oversized = True
                    else:
                        buf.extend(piece)
                break

            piece = chunk[start:nl_idx]
            start = nl_idx + 1
            if skipping_first:
                skipping_first = False
                buf.clear()
                continue
            if discarding_oversized:
                discarding_oversized = False
                buf.clear()
                continue
            if len(buf) + len(piece) > MAX_TRANSCRIPT_LINE_BYTES:
                buf.clear()
                continue
            line_bytes = bytes(buf) + piece if buf else piece
            buf.clear()
            if _consume_line(line_bytes):
                return True

    if not skipping_first and not discarding_oversized and buf:
        if _consume_line(bytes(buf)):
            return True
    return False


def _is_safe_transcript_target(brain_root: str, safe_cid: str) -> Optional[str]:
    """驗證 <brain_root>/<cid>/.system_generated/logs/transcript.jsonl 無路徑跳脫或中間層 symlink。"""
    if not brain_root or not safe_cid or not os.path.isdir(brain_root):
        return None
    rel_parts = (safe_cid, ".system_generated", "logs", "transcript.jsonl")
    if _has_symlink_component(brain_root, rel_parts):
        return None
    tf = os.path.join(brain_root, *rel_parts)
    real_brain = os.path.realpath(brain_root)
    if not _is_within_real_root(real_brain, tf):
        return None
    return tf


def has_new_user_explicit_message(
    brain_root: str,
    cid: str,
    incoming_edge: Optional[LineageEdge] = None,
) -> bool:
    """
    檢查該世代對話是否包含真人新增的 USER_EXPLICIT 訊息。
    - 0 筆 USER_EXPLICIT：無真人新訊息（False）。
    - >= 2 筆 USER_EXPLICIT：必有真人後續追問（True）。
    - 恰好 1 筆 USER_EXPLICIT：若無父節點邊則為起始對話（True）；若有父節點邊，排除未修改之自動接力種子提示詞後判定。
    """
    safe_cid = _as_valid_cid(cid)
    tf = _is_safe_transcript_target(brain_root, safe_cid)
    if tf is None:
        return False

    opened = _open_regular_readonly_fd(tf)
    if opened is None:
        return False
    fd, st = opened
    user_explicit_events: List[Dict[str, Any]] = []
    try:
        if st.st_size <= MAX_TRANSCRIPT_SCAN_BYTES:
            if _scan_transcript_window_for_user_explicit(
                fd,
                byte_budget=MAX_TRANSCRIPT_SCAN_BYTES,
                skip_partial_first_line=False,
                events_out=user_explicit_events,
            ):
                return True
        else:
            # 超大 transcript 採首尾雙視窗串流掃描，兼顧首筆種子提示詞與尾端最新真人追問，同時確保 O(1) 記憶體與讀取上限
            half_budget = MAX_TRANSCRIPT_SCAN_BYTES // 2
            if _scan_transcript_window_for_user_explicit(
                fd,
                byte_budget=half_budget,
                skip_partial_first_line=False,
                events_out=user_explicit_events,
            ):
                return True
            tail_offset = max(half_budget, st.st_size - half_budget)
            os.lseek(fd, tail_offset, os.SEEK_SET)
            if _scan_transcript_window_for_user_explicit(
                fd,
                byte_budget=half_budget,
                skip_partial_first_line=True,
                events_out=user_explicit_events,
            ):
                return True
    except OSError:
        return False
    finally:
        try:
            os.close(fd)
        except OSError:
            pass

    if not user_explicit_events:
        return False
    if incoming_edge is None:
        return True
    raw_first = user_explicit_events[0].get("content")
    first_content = raw_first if isinstance(raw_first, str) else ""
    return not _is_auto_resume_seed_prompt(first_content, incoming_edge)


def _resolve_default_classifiers() -> Tuple[Callable[..., Any], Callable[..., Any], Callable[[str], Any]]:
    import resume_paused as _rp  # 延遲匯入避免與 resume_paused 頂層雙向匯入循環

    return _rp.classify_leaf_session, _rp.inspect_transcript, _rp.load_anchor_store


def compute_retry_depth(
    leaf_cid: str,
    leaf_category: str,
    *,
    lineage_index: LineageIndex,
    brain_root: str,
    anchor_store: Any,
    classify_fn: Optional[Callable[..., Any]] = None,
    inspect_fn: Optional[Callable[..., Any]] = None,
    transcript_cache: Optional[Dict[str, Any]] = None,
    ancestor_category_cache: Optional[Dict[str, str]] = None,
    user_msg_cache: Optional[Dict[str, bool]] = None,
) -> int:
    """
    從 PAUSED_* 葉節點沿父邊逆向回溯，計算「連續無新 USER_EXPLICIT 且父子皆停在 PAUSED_*」的自動續跑代數。
    一旦遇到真人新發言、正常完工交棒（DONE）、安全閘門／等待拍板（BLOCKED_GATE / WAITING_USER）、
    執行中（RUNNING）、無父邊或圖循環，立即停止累加，避免誤傷健康的長對話 Compaction Guard 交棒鏈。
    """
    cid = _as_valid_cid(leaf_cid)
    if not cid or leaf_category not in PAUSED_LOOP_STATES:
        return 0

    if classify_fn is None or inspect_fn is None or anchor_store is None:
        def_classify, def_inspect, def_load_store = _resolve_default_classifiers()
        classify_fn = classify_fn or def_classify
        inspect_fn = inspect_fn or def_inspect
        if anchor_store is None:
            anchor_store = def_load_store("")

    ts_cache = transcript_cache if transcript_cache is not None else {}
    cat_cache = ancestor_category_cache if ancestor_category_cache is not None else {}
    umsg_cache = user_msg_cache if user_msg_cache is not None else {}

    def _category_for_ancestor(anc_cid: str) -> str:
        safe_anc = _as_valid_cid(anc_cid)
        if not safe_anc:
            return ""
        if safe_anc in cat_cache:
            return cat_cache[safe_anc]
        # 傳入外部 inspect_fn 前先攔截中間目錄 symlink 或越界路徑，防止惡意祖先 ID 引導 inspect_fn 讀取 brain_root 外部檔案
        if brain_root and os.path.isdir(brain_root):
            rel_parts = (safe_anc, ".system_generated", "logs", "transcript.jsonl")
            if _has_symlink_component(brain_root, rel_parts):
                cat_cache[safe_anc] = ""
                return ""
            cand_dir = os.path.join(brain_root, safe_anc)
            if os.path.lexists(cand_dir) and not _is_within_real_root(os.path.realpath(brain_root), cand_dir):
                cat_cache[safe_anc] = ""
                return ""
        conv = lineage_index.convs_by_id.get(safe_anc) or {
            "id": safe_anc,
            "state": {"runState": "RUN_STATE_IDLE"},
        }
        ts_info = ts_cache.get(safe_anc)
        if ts_info is None:
            ts_info = inspect_fn(brain_root, safe_anc)
            ts_cache[safe_anc] = ts_info
        anc_item = classify_fn(conv, ts_info, anchor_store, "", "")
        cat = str(getattr(anc_item, "category", ""))
        cat_cache[safe_anc] = cat
        return cat

    def _has_user_msg(node_cid: str, edge: Optional[LineageEdge]) -> bool:
        cache_key = f"{node_cid}<-{edge.parent_cid if edge else ''}"
        if cache_key in umsg_cache:
            return umsg_cache[cache_key]
        res = has_new_user_explicit_message(brain_root, node_cid, edge)
        umsg_cache[cache_key] = res
        return res

    depth = 0
    cur_cid = cid
    visited: Set[str] = {cur_cid}

    for _ in range(MAX_LINEAGE_WALK_HOPS):
        edge = lineage_index.parent_edge_for(cur_cid)
        if edge is None:
            break
        if _has_user_msg(cur_cid, edge):
            break
        parent_cid = _as_valid_cid(edge.parent_cid)
        if not parent_cid or parent_cid in visited:
            break
        parent_cat = _category_for_ancestor(parent_cid)
        if parent_cat not in PAUSED_LOOP_STATES:
            break
        depth += 1
        visited.add(parent_cid)
        cur_cid = parent_cid

    return depth


def annotate_retry_depths(
    items: Sequence[Any],
    *,
    conversations: Optional[Sequence[Dict[str, Any]]] = None,
    brain_root: str,
    anchor_root: Optional[str] = None,
    anchor_store: Any = None,
    transcript_cache: Optional[Dict[str, Any]] = None,
    classify_fn: Optional[Callable[..., Any]] = None,
    inspect_fn: Optional[Callable[..., Any]] = None,
    max_retries: int = DEFAULT_MAX_RETRIES,
    max_epoch: Optional[float] = None,
) -> int:
    """為所有掃描葉節點標註 retry_depth 與 stalled_loop，並回傳觸發 STALLED_LOOP 的對話數。"""
    eff_max = validate_max_retries(max_retries)
    brain_dir = os.path.expanduser(brain_root)
    anc_dir = os.path.expanduser(anchor_root) if anchor_root else ""

    if anchor_store is None and anc_dir:
        _, _, load_store_fn = _resolve_default_classifiers()
        anchor_store = load_store_fn(anc_dir)

    lineage_index = LineageIndex(
        conversations=conversations,
        anchor_root=anc_dir or None,
        anchor_store=anchor_store,
        max_epoch=max_epoch,
    )
    ts_cache = transcript_cache if transcript_cache is not None else {}
    cat_cache: Dict[str, str] = {}
    for it in items:
        safe_item_cid = _as_valid_cid(getattr(it, "cid", ""))
        if safe_item_cid:
            cat_cache[safe_item_cid] = str(getattr(it, "category", ""))
    umsg_cache: Dict[str, bool] = {}

    stalled_count = 0
    for it in items:
        cid = _as_valid_cid(getattr(it, "cid", ""))
        cat = str(getattr(it, "category", ""))
        depth = compute_retry_depth(
            cid,
            cat,
            lineage_index=lineage_index,
            brain_root=brain_dir,
            anchor_store=anchor_store,
            classify_fn=classify_fn,
            inspect_fn=inspect_fn,
            transcript_cache=ts_cache,
            ancestor_category_cache=cat_cache,
            user_msg_cache=umsg_cache,
        )
        tripped = bool(eff_max > 0 and cat in PAUSED_LOOP_STATES and depth >= eff_max)
        setattr(it, "retry_depth", depth)
        setattr(it, "stalled_loop", tripped)
        if tripped:
            stalled_count += 1
    return stalled_count


def get_retry_depth(item: Any) -> int:
    """安全讀取整數重試深度，排除 bool 與測試用 Mock 物件避免誤觸斷路器。"""
    raw = getattr(item, "retry_depth", 0)
    if isinstance(raw, bool) or not isinstance(raw, int):
        return 0
    return max(0, raw)


def _has_stalled_flag(item: Any) -> bool:
    return getattr(item, "stalled_loop", False) is True


def is_stalled_loop(item: Any, *, max_retries: int = DEFAULT_MAX_RETRIES) -> bool:
    """依據有效 max_retries 判定目標是否處於 STALLED_LOOP（max_retries == 0 時一律停用）。"""
    eff_max = validate_max_retries(max_retries)
    if eff_max == 0:
        return False
    if str(getattr(item, "category", "")) not in PAUSED_LOOP_STATES:
        return False
    depth = get_retry_depth(item)
    if depth >= eff_max:
        return True
    return bool(depth == 0 and _has_stalled_flag(item))


def format_scan_retry_badge(item: Any) -> str:
    """供 --scan Markdown 報表在 Reason 欄附加簡潔的重試深度與 STALLED_LOOP 警示標籤。"""
    depth = get_retry_depth(item)
    if _has_stalled_flag(item):
        return f" 🛑STALLED_LOOP(retries={depth})"
    if depth > 0:
        return f" ↻retries={depth}"
    return ""


def filter_stalled_loops(
    candidate_targets: Sequence[Any],
    *,
    max_retries: int = DEFAULT_MAX_RETRIES,
    explicit_cid_mode: bool = False,
    allow_stalled_loop: bool = False,
) -> Tuple[List[Any], List[Dict[str, Any]]]:
    """
    於 --resume 派發前攔截超過重試預算（retry_depth >= max_retries）的死迴圈對話：
    - max_retries == 0 時完全停用斷路器。
    - 僅當明確指定單一目標（explicit_cid_mode 且候選數為 1）並顯式加上 --allow-stalled-loop 時才放行單點覆寫，
      防止批次或多筆 --cid 無上限衍生接力鏈燒毀 Token。
    """
    eff_max = validate_max_retries(max_retries)

    deduped: List[Any] = []
    seen_keys: Set[str] = set()
    for cand in candidate_targets:
        raw_cid = getattr(cand, "cid", "")
        cid = raw_cid.strip() if isinstance(raw_cid, str) else ""
        dedup_key = f"cid:{cid.lower()}" if cid else f"obj:{id(cand)}"
        if dedup_key in seen_keys:
            continue
        seen_keys.add(dedup_key)
        deduped.append(cand)

    if eff_max == 0 or (explicit_cid_mode and allow_stalled_loop and len(deduped) == 1):
        return deduped, []

    allowed: List[Any] = []
    skipped: List[Dict[str, Any]] = []

    for cand in deduped:
        if not is_stalled_loop(cand, max_retries=eff_max):
            allowed.append(cand)
            continue

        raw_cid = getattr(cand, "cid", "")
        cid = raw_cid if isinstance(raw_cid, str) else str(raw_cid or "")
        depth = max(get_retry_depth(cand), eff_max)
        if allow_stalled_loop and not (explicit_cid_mode and len(deduped) == 1):
            reason_msg = (
                f"連續 {depth} 代自動續跑無進展（已達上限 max_retries={eff_max}，STALLED_LOOP），"
                "--allow-stalled-loop 僅允許搭配單一 --cid <prefix> 進行單點覆寫，或以 --max-retries 0 停用"
            )
        else:
            reason_msg = (
                f"連續 {depth} 代自動續跑無進展（已達上限 max_retries={eff_max}），"
                "已觸發 STALLED_LOOP 斷路器暫緩續跑；排除環境問題後可用 --cid <prefix> --allow-stalled-loop 覆寫"
            )
        skipped.append(
            {
                "cid": cid,
                "title": str(getattr(cand, "title", "")),
                "project": str(getattr(cand, "project_name", "")),
                "workspace_path": str(getattr(cand, "workspace_path", "")),
                "category": str(getattr(cand, "category", "")),
                "retry_depth": depth,
                "max_retries": eff_max,
                "stalled_loop": True,
                "circuit_breaker": "STALLED_LOOP",
                "skipped_reason": "RETRY_BUDGET_EXCEEDED",
                "reason": reason_msg,
            }
        )

    return allowed, skipped
