#!/usr/bin/env python3
"""
檔案用途：提供純本機、零 RPC、零憑證的唯讀偵測與 macOS 去重系統通知（供 launchd 定時呼叫第 3 層提醒）。
設計邊界：僅依賴 Python 3.9+ 標準函式庫與本倉下層模組；絕不讀取 ANTIGRAVITY_CSRF_TOKEN、絕不執行 --resume、狀態檔採 SHA-256 雜湊鍵與 0o600 原子寫入（零標題／零提示詞／零原始 CID／零工作區路徑）。
"""

from __future__ import annotations

import argparse
import contextlib
from dataclasses import dataclass
import errno
try:
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX fallback
    fcntl = None  # type: ignore[assignment]
import hashlib
import json
import math
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from typing import Any, Callable, Dict, Iterator, List, Optional, Sequence, Set, Tuple
import unicodedata

_SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

from radar_rpc import _finite_epoch  # noqa: E402
from radar_transcript import (  # noqa: E402
    AnchorLineageStore,
    TranscriptSummary,
    _has_active_target,
    classify_anchor_section5,
    effective_supersession_epoch,
    inspect_transcript,
    load_anchor_store,
    read_anchor_section5,
)
from radar_watch import SnapshotStateError, _sanitize_epoch, _validate_existing_regular_file  # noqa: E402

NOTIFY_SCHEMA_VERSION = 1
NOTIFY_STATE_ENV_VAR = "AGY_SESSION_RADAR_NOTIFY_STATE_FILE"
DEFAULT_BRAIN_DIR = "~/.gemini/antigravity/brain"
DEFAULT_ANCHOR_DIR = "~/.antigravity-anchors"
DEFAULT_NOTIFY_STATE_FILE = "~/.antigravity-anchors/.radar-notify-state.json"

DEFAULT_MAX_AGE_HOURS = 72.0
DEFAULT_MIN_IDLE_SEC = 120.0
DEFAULT_TAIL_BYTES = 262144
MAX_TAIL_BYTES = 4 * 1024 * 1024
MAX_OVERSIZED_LINE_BACKSCAN = 4 * 1024 * 1024
MAX_STATE_BYTES = 512 * 1024
MAX_STATE_ENTRIES = 5000
RETENTION_SECONDS = 30 * 86400.0
FUTURE_SKEW_GRACE_SEC = 300.0
OSASCRIPT_TIMEOUT_SEC = 5.0
SERVER_RESTART_MARKER = "stopped due to server restart"
NOTIFICATION_TITLE = "Antigravity Session Radar"
_DEFAULT_OSASCRIPT_PATH = "/usr/bin/osascript"


@dataclass(frozen=True)
class DetectedSessionEvent:
    """單一對話的純本機偵測結果（對外輸出與落盤僅使用 cid_hash，不外洩原始 CID 或對話內容）。"""

    cid_hash: str
    state_kind: str = ""
    state_key: str = ""
    restart_key: str = ""
    restart_active: bool = False
    pending_op_key: str = ""
    idle_elapsed: bool = True
    mtime: float = 0.0
    state_mtime: float = 0.0
    restart_mtime: float = 0.0
    pending_op_mtime: float = 0.0


@dataclass
class LoadedNotifyState:
    baseline_initialized: bool
    updated_epoch: float
    entries: Dict[str, Dict[str, Any]]
    corrupt_recovered: bool = False
    warning: str = ""
    evicted_through_epoch: float = 0.0


def _hash_token(raw: str, length: int = 24) -> str:
    return hashlib.sha256(raw.encode("utf-8", errors="replace")).hexdigest()[:length]


def _is_valid_cid(val: Any) -> bool:
    """驗證目錄／紀錄 CID，阻擋路徑穿越、符號前綴與控制字元。"""
    if not isinstance(val, str):
        return False
    s = val.strip()
    if not s or len(s) > 256 or s in {".", ".."} or s.startswith("-"):
        return False
    if "/" in s or "\\" in s or ".." in s or (os.altsep and os.altsep in s):
        return False
    if os.path.isabs(s) or os.path.splitdrive(s)[0]:
        return False
    for ch in s:
        if ch.isspace() or unicodedata.category(ch) in {"Cc", "Cf", "Cs", "Zl", "Zp"}:
            return False
    return True


def _resolve_notify_state_file(explicit_path: Optional[str] = None) -> str:
    if explicit_path is not None:
        raw = explicit_path.strip()
        if not raw:
            raise SnapshotStateError("Notify state file path cannot be empty.", code="STATE_FILE_ERROR")
    else:
        env_raw = os.getenv(NOTIFY_STATE_ENV_VAR, "")
        if env_raw.strip():
            raw = env_raw.strip()
        elif env_raw and not env_raw.strip():
            # 顯式設為全空白環境變數時拒絕退回預設家目錄，避免測試誤寫正式狀態檔
            raise SnapshotStateError(f"{NOTIFY_STATE_ENV_VAR} cannot be whitespace-only.", code="STATE_FILE_ERROR")
        else:
            raw = DEFAULT_NOTIFY_STATE_FILE

    expanded = os.path.expanduser(raw)
    if expanded.endswith(("/", "\\")) or (os.altsep and expanded.endswith(os.altsep)):
        raise SnapshotStateError(f"Notify state path must be a file, not a directory: {expanded}", code="STATE_FILE_ERROR")
    # 使用 abspath 而非 realpath，保留末端檔名以便 lstat 偵測並攔截符號連結
    resolved = os.path.abspath(expanded)
    if not os.path.basename(resolved) or os.path.basename(resolved) in (".", ".."):
        raise SnapshotStateError(f"Invalid notify state file path: {expanded}", code="STATE_FILE_ERROR")
    return resolved


def _try_parse_state_epoch(value: Any) -> Optional[float]:
    """解析狀態檔時間戳；拒絕 bool、非數值、NaN/Inf 與超大整數溢位。"""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    try:
        fval = float(value)
    except OverflowError:
        return None
    if not math.isfinite(fval):
        return None
    return round(fval, 3)


def _sanitize_state_entry(raw: Any) -> Optional[Dict[str, Any]]:
    """僅保留雜湊鍵與數值時間戳白名單欄位，防止任何非預期欄位混入狀態檔。"""
    if not isinstance(raw, dict):
        return None
    parsed_mtime = _try_parse_state_epoch(raw.get("mtime", 0.0))
    if parsed_mtime is None:
        return None
    state_key = raw.get("state_key")
    restart_key = raw.get("restart_key")
    pending_op_key = raw.get("pending_op_key")
    return {
        "state_key": state_key if isinstance(state_key, str) else "",
        "restart_key": restart_key if isinstance(restart_key, str) else "",
        "pending_op_key": pending_op_key if isinstance(pending_op_key, str) else "",
        "mtime": parsed_mtime,
    }


def _encode_state_payload(
    entries: Dict[str, Dict[str, Any]],
    *,
    baseline_initialized: bool,
    now_epoch: float,
    evicted_through_epoch: float = 0.0,
) -> bytes:
    payload: Dict[str, Any] = {
        "version": NOTIFY_SCHEMA_VERSION,
        "updated_epoch": _sanitize_epoch(now_epoch),
        "baseline_initialized": bool(baseline_initialized),
        "notified_events": {k: entries[k] for k in sorted(entries.keys())},
    }
    clean_watermark = _sanitize_epoch(evicted_through_epoch)
    if clean_watermark > 0.0:
        payload["evicted_through_epoch"] = clean_watermark
    return (json.dumps(payload, ensure_ascii=False, allow_nan=False, indent=2) + "\n").encode("utf-8")


def _prune_entries_with_watermark(
    entries: Dict[str, Dict[str, Any]],
    now_epoch: float,
    *,
    retention_sec: float = RETENTION_SECONDS,
    max_bytes: int = MAX_STATE_BYTES,
    baseline_initialized: bool = True,
    prev_evicted_through_epoch: float = 0.0,
) -> Tuple[Dict[str, Dict[str, Any]], float]:
    """依保存期限、筆數上限與序列化位元組預算修剪舊紀錄，並以水位線防止容量淘汰後重複提醒。"""
    eff_retention = max(RETENTION_SECONDS, _sanitize_epoch(retention_sec))
    cutoff = max(0.0, now_epoch - eff_retention)
    # 項目時間戳允許 FUTURE_SKEW_GRACE_SEC 容忍值，但水位線嚴格鉗制於 now_epoch 以防壓制當下真實警報
    max_entry_epoch = _sanitize_epoch(now_epoch + FUTURE_SKEW_GRACE_SEC)
    max_watermark_epoch = _sanitize_epoch(now_epoch)
    base_watermark = min(_sanitize_epoch(prev_evicted_through_epoch), max_watermark_epoch)
    kept: List[Tuple[str, Dict[str, Any]]] = []
    for k, v in entries.items():
        if not (
            isinstance(k, str)
            and len(k) == 24
            and all(ch in "0123456789abcdef" for ch in k)
        ):
            continue
        clamped_mtime = min(_sanitize_epoch(v.get("mtime", 0.0)), max_entry_epoch)
        if clamped_mtime < cutoff:
            continue
        if clamped_mtime != v.get("mtime"):
            v = dict(v)
            v["mtime"] = clamped_mtime
        kept.append((k, v))
    kept.sort(key=lambda pair: (-_sanitize_epoch(pair[1].get("mtime", 0.0)), pair[0]))

    def _watermark_for(keep_count: int) -> float:
        if keep_count >= len(kept):
            return base_watermark
        dropped_max = max(_sanitize_epoch(v.get("mtime", 0.0)) for _, v in kept[keep_count:])
        return max(base_watermark, min(dropped_max, max_watermark_epoch))

    hi = min(len(kept), MAX_STATE_ENTRIES)
    full_wm = _watermark_for(hi)
    candidate = {k: v for k, v in kept[:hi]}
    if (
        len(
            _encode_state_payload(
                candidate,
                baseline_initialized=baseline_initialized,
                now_epoch=now_epoch,
                evicted_through_epoch=full_wm,
            )
        )
        <= max_bytes
    ):
        return candidate, full_wm

    lo = 0
    best: Dict[str, Dict[str, Any]] = {}
    best_wm = _watermark_for(0)
    while lo <= hi:
        mid = (lo + hi) // 2
        trial = {k: v for k, v in kept[:mid]}
        trial_wm = _watermark_for(mid)
        encoded = _encode_state_payload(
            trial,
            baseline_initialized=baseline_initialized,
            now_epoch=now_epoch,
            evicted_through_epoch=trial_wm,
        )
        if len(encoded) <= max_bytes:
            best = trial
            best_wm = trial_wm
            lo = mid + 1
        else:
            hi = mid - 1
    return best, best_wm


def _prune_entries(
    entries: Dict[str, Dict[str, Any]],
    now_epoch: float,
    *,
    max_bytes: int = MAX_STATE_BYTES,
    baseline_initialized: bool = True,
) -> Dict[str, Dict[str, Any]]:
    pruned, _ = _prune_entries_with_watermark(
        entries,
        now_epoch,
        max_bytes=max_bytes,
        baseline_initialized=baseline_initialized,
    )
    return pruned


def load_notify_state(state_file: Optional[str] = None) -> LoadedNotifyState:
    """以 O_NOFOLLOW 安全讀取去重狀態檔；損毀 JSON 自動回復並重置基準以避免通知風暴。"""
    path = _resolve_notify_state_file(state_file)
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return LoadedNotifyState(baseline_initialized=False, updated_epoch=0.0, entries={})
    except OSError as exc:
        raise SnapshotStateError(f"Cannot stat notify state {path}: {exc}") from exc

    _validate_existing_regular_file(st, path)
    if st.st_size > MAX_STATE_BYTES:
        raise SnapshotStateError(f"Notify state exceeds {MAX_STATE_BYTES} bytes limit: {path}")

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        return LoadedNotifyState(baseline_initialized=False, updated_epoch=0.0, entries={})
    except OSError as exc:
        if exc.errno == getattr(errno, "ELOOP", None):
            raise SnapshotStateError(f"Refusing symlink notify state path: {path}") from exc
        raise SnapshotStateError(f"Cannot open notify state {path}: {exc}") from exc

    try:
        f_st = os.fstat(fd)
        _validate_existing_regular_file(f_st, path)
        if f_st.st_size > MAX_STATE_BYTES:
            raise SnapshotStateError(f"Notify state exceeds {MAX_STATE_BYTES} bytes limit: {path}")
        chunks: List[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_STATE_BYTES:
                raise SnapshotStateError(f"Notify state exceeds {MAX_STATE_BYTES} bytes limit: {path}")
            chunks.append(chunk)
        raw_bytes = b"".join(chunks)
    finally:
        try:
            os.close(fd)
        except OSError:
            pass

    try:
        parsed = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        return LoadedNotifyState(
            baseline_initialized=False,
            updated_epoch=0.0,
            entries={},
            corrupt_recovered=True,
            warning="Previous notify state contained invalid JSON and baseline was reset.",
        )

    if not isinstance(parsed, dict) or not isinstance(parsed.get("notified_events"), dict):
        return LoadedNotifyState(
            baseline_initialized=False,
            updated_epoch=0.0,
            entries={},
            corrupt_recovered=True,
            warning="Previous notify state had invalid schema and baseline was reset.",
        )

    updated_epoch = _try_parse_state_epoch(parsed.get("updated_epoch", 0.0))
    evicted_through_epoch = _try_parse_state_epoch(parsed.get("evicted_through_epoch", 0.0))
    if updated_epoch is None or evicted_through_epoch is None:
        return LoadedNotifyState(
            baseline_initialized=False,
            updated_epoch=0.0,
            entries={},
            corrupt_recovered=True,
            warning="Previous notify state had overflowing or invalid timestamp and baseline was reset.",
        )

    entries: Dict[str, Dict[str, Any]] = {}
    for raw_key, raw_val in parsed["notified_events"].items():
        if (
            isinstance(raw_key, str)
            and len(raw_key) == 24
            and all(ch in "0123456789abcdef" for ch in raw_key)
        ):
            sanitized = _sanitize_state_entry(raw_val)
            if sanitized is None:
                return LoadedNotifyState(
                    baseline_initialized=False,
                    updated_epoch=0.0,
                    entries={},
                    corrupt_recovered=True,
                    warning="Previous notify state had overflowing or invalid entry timestamp and baseline was reset.",
                )
            entries[raw_key] = sanitized

    return LoadedNotifyState(
        baseline_initialized=bool(parsed.get("baseline_initialized", False)),
        updated_epoch=updated_epoch,
        entries=entries,
        evicted_through_epoch=max(0.0, evicted_through_epoch),
    )


def save_notify_state(
    entries: Dict[str, Dict[str, Any]],
    *,
    baseline_initialized: bool = True,
    state_file: Optional[str] = None,
    now_epoch: Optional[float] = None,
    retention_sec: float = RETENTION_SECONDS,
    evicted_through_epoch: float = 0.0,
) -> str:
    """以同目錄 mkstemp + chmod 0o600 + fsync + os.replace() 原子保存雜湊去重狀態。"""
    target_path = _resolve_notify_state_file(state_file)
    parent_dir = os.path.dirname(target_path) or "."
    default_parent = os.path.dirname(os.path.abspath(os.path.expanduser(DEFAULT_NOTIFY_STATE_FILE)))

    try:
        if os.path.abspath(parent_dir) == default_parent and os.path.lexists(parent_dir):
            if stat.S_ISLNK(os.lstat(parent_dir).st_mode):
                raise SnapshotStateError(f"Refusing symlink default anchor directory: {parent_dir}")
        if os.path.lexists(parent_dir) and not os.path.isdir(parent_dir):
            raise SnapshotStateError(f"Notify state parent path is not a directory: {parent_dir}")
        existing_st = os.lstat(target_path)
    except FileNotFoundError:
        existing_st = None
    except SnapshotStateError:
        raise
    except OSError as exc:
        raise SnapshotStateError(f"Cannot inspect notify state path {target_path}: {exc}") from exc

    if existing_st is not None:
        _validate_existing_regular_file(existing_st, target_path)

    eff_now = _sanitize_epoch(time.time() if now_epoch is None else now_epoch)
    pruned, eff_watermark = _prune_entries_with_watermark(
        entries,
        eff_now,
        retention_sec=retention_sec,
        max_bytes=MAX_STATE_BYTES,
        baseline_initialized=baseline_initialized,
        prev_evicted_through_epoch=evicted_through_epoch,
    )
    encoded = _encode_state_payload(
        pruned,
        baseline_initialized=baseline_initialized,
        now_epoch=eff_now,
        evicted_through_epoch=eff_watermark,
    )
    if len(encoded) > MAX_STATE_BYTES:
        raise SnapshotStateError(
            f"Notify state payload ({len(encoded)} bytes) exceeds {MAX_STATE_BYTES} bytes limit: {target_path}"
        )

    try:
        os.makedirs(parent_dir, mode=0o700, exist_ok=True)
        p_st = os.stat(parent_dir)
        if not stat.S_ISDIR(p_st.st_mode):
            raise SnapshotStateError(f"Notify state parent path is not a directory: {parent_dir}")
        if os.path.abspath(parent_dir) == default_parent:
            if hasattr(os, "getuid") and p_st.st_uid != os.getuid():
                raise SnapshotStateError(f"Default anchor directory is not owned by current user: {parent_dir}")
            if (p_st.st_mode & 0o077) != 0:
                os.chmod(parent_dir, 0o700)
    except SnapshotStateError:
        raise
    except OSError as exc:
        raise SnapshotStateError(f"Cannot prepare notify state directory {parent_dir}: {exc}") from exc

    fd = -1
    tmp_path = ""
    try:
        fd, tmp_path = tempfile.mkstemp(prefix=".radar-notify-", suffix=".tmp", dir=parent_dir)
        os.chmod(tmp_path, 0o600)
        with os.fdopen(fd, "wb") as f:
            fd = -1
            f.write(encoded)
            f.flush()
            try:
                os.fsync(f.fileno())
            except OSError as fsync_exc:
                if fsync_exc.errno != errno.EINVAL:
                    raise
        os.chmod(tmp_path, 0o600)
        try:
            pre_replace_st = os.lstat(target_path)
        except FileNotFoundError:
            pre_replace_st = None
        if pre_replace_st is not None:
            _validate_existing_regular_file(pre_replace_st, target_path)
        os.replace(tmp_path, target_path)
        return target_path
    except SnapshotStateError:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        if tmp_path and os.path.lexists(tmp_path):
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
        raise
    except OSError as exc:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        if tmp_path and os.path.lexists(tmp_path):
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
        raise SnapshotStateError(f"Failed to persist notify state {target_path}: {exc}") from exc


def _build_relay_edges(
    anchor_store: AnchorLineageStore,
    *,
    now_epoch: float,
) -> Dict[str, List[Tuple[float, str]]]:
    """建立有效 relay 有向圖（過濾自環與非法未來時間戳），供 _has_active_target 偵測 sink 循環。"""
    edges: Dict[str, List[Tuple[float, str]]] = {}
    for src, relays in anchor_store.outgoing_by_source.items():
        if not _is_valid_cid(src):
            continue
        for relay in relays:
            dst = str(relay.get("spawned_cid") or "").strip()
            if not dst or dst == src or not _is_valid_cid(dst):
                continue
            ts = _finite_epoch(relay.get("created_at"))
            if ts <= 0.0 or ts > now_epoch + FUTURE_SKEW_GRACE_SEC:
                continue
            edges.setdefault(src, []).append((ts, dst))
    return edges


def _is_superseded_by_relay(
    cid: str,
    anchor_store: AnchorLineageStore,
    *,
    last_user_epoch: float,
    now_epoch: float,
    truncated: bool = False,
    transcript_mtime: float = 0.0,
    active_cids: Optional[Set[str]] = None,
    relay_edges: Optional[Dict[str, List[Tuple[float, str]]]] = None,
    brain_dir: str = "",
    transcript_cache: Optional[Dict[str, TranscriptSummary]] = None,
) -> bool:
    """檢查該對話是否已透過有效 relay 交棒給子對話；共用 effective_supersession_epoch，對純循環或截斷無可見發言採 fail-closed 不抑制。"""
    edges = relay_edges if relay_edges is not None else _build_relay_edges(anchor_store, now_epoch=now_epoch)
    max_epoch = now_epoch + FUTURE_SKEW_GRACE_SEC
    max_relay_ts = 0.0
    for ts, dst in edges.get(cid, ()):
        if active_cids is not None and not _has_active_target(
            dst,
            active_cids,
            edges,
            source_cid=cid,
        ):
            # 純 sink 循環（例如 A -> B -> A）無循環外活躍目標，不可將成員全部隱藏而漏報中斷
            continue
        eff_ts = (
            effective_supersession_epoch(
                brain_dir,
                ts,
                dst,
                source_cid=cid,
                active_cids=active_cids,
                transcript_cache=transcript_cache,
                max_epoch=max_epoch,
            )
            if brain_dir
            else ts
        )
        if eff_ts > max_relay_ts:
            max_relay_ts = eff_ts
    if max_relay_ts <= 0.0:
        return False
    if truncated and last_user_epoch <= 0.0 and transcript_mtime >= max_relay_ts:
        return False
    return last_user_epoch <= max_relay_ts


def _is_parked_idle_anchor(relay: Optional[Dict[str, Any]]) -> bool:
    """直接重用 radar_transcript.classify_anchor_section5，與 resume_paused.py 維持單一分類真相。"""
    if not isinstance(relay, dict):
        return False
    sec5 = read_anchor_section5(relay)
    return classify_anchor_section5(sec5) is not None


def scan_local_events(
    *,
    brain_dir: str,
    anchor_dir: str,
    now_epoch: float,
    max_age_hours: float = DEFAULT_MAX_AGE_HOURS,
    min_idle_sec: float = DEFAULT_MIN_IDLE_SEC,
    tail_bytes: int = DEFAULT_TAIL_BYTES,
) -> Tuple[Dict[str, DetectedSessionEvent], float]:
    """執行純本機零 RPC 偵測（不讀取 CSRF token、不啟動外部子行程）。"""
    t0 = time.perf_counter()
    max_age_sec = max_age_hours * 3600.0
    anchor_store = load_anchor_store(anchor_dir)
    relay_edges = _build_relay_edges(anchor_store, now_epoch=now_epoch)
    active_cids: Set[str] = {
        c
        for c in (
            set(anchor_store.pending_ops_by_source.keys())
            | set(anchor_store.incoming_by_spawned.keys())
        )
        if _is_valid_cid(c)
    }
    events: Dict[str, DetectedSessionEvent] = {}
    scanned_cids: Set[str] = set()
    tail_candidates: List[Tuple[str, TranscriptSummary]] = []
    # 供 effective_supersession_epoch 查閱子對話（採預設 16 MiB 視窗，與尾端通知視窗分離）
    transcript_cache: Dict[str, TranscriptSummary] = {}

    if os.path.isdir(brain_dir):
        try:
            with os.scandir(brain_dir) as it:
                entries = sorted(it, key=lambda e: e.name)
        except OSError:
            entries = []
        for entry in entries:
            try:
                if not entry.is_dir(follow_symlinks=False):
                    continue
            except OSError:
                continue
            cid = entry.name
            if not _is_valid_cid(cid):
                continue
            tail = inspect_transcript(
                brain_dir,
                cid,
                max_scan_bytes=tail_bytes,
                now_epoch=now_epoch,
                max_age_sec=max_age_sec,
                oversized_backscan_bytes=MAX_OVERSIZED_LINE_BACKSCAN,
                restart_marker=SERVER_RESTART_MARKER,
            )
            if not tail.exists:
                continue
            active_cids.add(cid)
            scanned_cids.add(cid)
            tail_candidates.append((cid, tail))

    for cid, tail in tail_candidates:
            if _is_superseded_by_relay(
                cid,
                anchor_store,
                last_user_epoch=tail.last_user_epoch,
                now_epoch=now_epoch,
                truncated=tail.truncated,
                transcript_mtime=tail.mtime,
                active_cids=active_cids,
                relay_edges=relay_edges,
                brain_dir=brain_dir,
                transcript_cache=transcript_cache,
            ):
                continue

            cid_hash = _hash_token(cid, length=24)
            max_valid_epoch = now_epoch + FUTURE_SKEW_GRACE_SEC
            restart_key = ""
            restart_active = False
            restart_ts = 0.0
            if tail.last_restart_key:
                raw_restart_ts = tail.last_restart_epoch
                if raw_restart_ts > max_valid_epoch:
                    raw_restart_ts = 0.0
                restart_recent = (
                    raw_restart_ts <= 0.0
                    or (now_epoch - raw_restart_ts <= max_age_sec)
                )
                if restart_recent:
                    restart_key = tail.last_restart_key
                    restart_active = tail.restart_active
                    restart_ts = raw_restart_ts

            state_kind = ""
            state_key = ""
            idle_sec = now_epoch - tail.mtime
            incoming_relay = anchor_store.incoming_by_spawned.get(cid)
            incoming_rel_ts = 0.0
            state_ts = tail.mtime
            relay_idle_ok = True
            # 若已有確認的 active restart，即使尚未逾越 min_idle_sec 也先記錄當下 state_key，避免逾寬限期後對同一事件重複通知
            if idle_sec >= min_idle_sec or restart_active:
                has_unstarted_transcript = (
                    not tail.truncated
                    and tail.planner_count == 0
                    and not tail.saw_activity
                    and (tail.saw_any_line or incoming_relay is not None)
                )
                if has_unstarted_transcript:
                    if not _is_parked_idle_anchor(incoming_relay):
                        raw_rel_ts = (
                            _finite_epoch(incoming_relay.get("created_at"))
                            if isinstance(incoming_relay, dict)
                            else 0.0
                        )
                        if 0.0 < raw_rel_ts <= max_valid_epoch:
                            incoming_rel_ts = raw_rel_ts
                        relay_idle_ok = incoming_rel_ts <= 0.0 or (now_epoch - incoming_rel_ts >= min_idle_sec)
                        if relay_idle_ok or restart_active:
                            state_kind = "PAUSED_UNSTARTED"
                            state_key = f"PAUSED_UNSTARTED:{_hash_token(f'{tail.size_bytes}:{tail.last_step_key}', 16)}"
                            state_ts = max(tail.mtime, incoming_rel_ts)
                elif tail.last_type and (
                    tail.last_type != "PLANNER_RESPONSE"
                    or tail.last_status != "DONE"
                    or not tail.last_has_content
                ):
                    state_kind = "PAUSED_INTERRUPTED"
                    raw_marker = f"{tail.last_step_key}:{tail.last_type}:{tail.last_status}"
                    state_key = f"PAUSED_INTERRUPTED:{_hash_token(raw_marker, 16)}"
                    state_ts = tail.mtime

            pending_op_key = ""
            pending_op_ts = 0.0
            op = anchor_store.pending_ops_by_source.get(cid)
            if isinstance(op, dict):
                op_ts = _finite_epoch(op.get("updated_at") or op.get("created_at"))
                if op_ts <= 0.0 or (min_idle_sec <= now_epoch - op_ts <= max_age_sec):
                    op_id = str(op.get("operation_id") or "")
                    phase = str(op.get("phase") or "")
                    pending_op_key = f"{_hash_token(op_id, 16)}:{phase}"
                    pending_op_ts = op_ts

            # 統一以 _sanitize_epoch 量化（對齊落盤與水位線精度，消除 APFS 亞毫秒捨入造成的無限重報）並鉗制於 max_valid_epoch
            safe_tail_mtime = _sanitize_epoch(min(tail.mtime, max_valid_epoch))
            safe_state_mtime = _sanitize_epoch(min(state_ts, max_valid_epoch))
            safe_restart_mtime = _sanitize_epoch(min(restart_ts if restart_ts > 0.0 else tail.mtime, max_valid_epoch))
            safe_op_mtime = _sanitize_epoch(min(pending_op_ts if pending_op_ts > 0.0 else tail.mtime, max_valid_epoch))
            event_mtime = max(safe_tail_mtime, safe_state_mtime, safe_restart_mtime, safe_op_mtime)
            events[cid_hash] = DetectedSessionEvent(
                cid_hash=cid_hash,
                state_kind=state_kind,
                state_key=state_key,
                restart_key=restart_key,
                restart_active=restart_active,
                pending_op_key=pending_op_key,
                idle_elapsed=(idle_sec >= min_idle_sec and relay_idle_ok),
                mtime=event_mtime,
                state_mtime=safe_state_mtime,
                restart_mtime=safe_restart_mtime,
                pending_op_mtime=safe_op_mtime,
            )

    # 補齊尚無 transcript.jsonl 的待接力交易與未啟動交接續集（如剛建立但未啟動的 --mode idle）
    for src, op in sorted(anchor_store.pending_ops_by_source.items()):
        if src in scanned_cids or not _is_valid_cid(src):
            continue
        if _is_superseded_by_relay(
            src,
            anchor_store,
            last_user_epoch=0.0,
            now_epoch=now_epoch,
            active_cids=active_cids,
            relay_edges=relay_edges,
            brain_dir=brain_dir,
            transcript_cache=transcript_cache,
        ):
            continue
        op_ts = _finite_epoch(op.get("updated_at") or op.get("created_at"))
        if op_ts <= 0.0 or not (min_idle_sec <= now_epoch - op_ts <= max_age_sec):
            continue
        safe_op_ts = _sanitize_epoch(op_ts)
        cid_hash = _hash_token(src, length=24)
        pending_op_key = f"{_hash_token(str(op.get('operation_id') or ''), 16)}:{str(op.get('phase') or '')}"
        prev = events.get(cid_hash)
        events[cid_hash] = DetectedSessionEvent(
            cid_hash=cid_hash,
            state_kind=prev.state_kind if prev else "",
            state_key=prev.state_key if prev else "",
            restart_key=prev.restart_key if prev else "",
            restart_active=prev.restart_active if prev else False,
            pending_op_key=pending_op_key,
            mtime=max(prev.mtime if prev else 0.0, safe_op_ts),
            state_mtime=prev.state_mtime if prev else 0.0,
            restart_mtime=prev.restart_mtime if prev else 0.0,
            pending_op_mtime=safe_op_ts,
        )

    for dst, relay in sorted(anchor_store.incoming_by_spawned.items()):
        if dst in scanned_cids or not _is_valid_cid(dst):
            continue
        if _is_superseded_by_relay(
            dst,
            anchor_store,
            last_user_epoch=0.0,
            now_epoch=now_epoch,
            active_cids=active_cids,
            relay_edges=relay_edges,
            brain_dir=brain_dir,
            transcript_cache=transcript_cache,
        ):
            continue
        rel_ts = _finite_epoch(relay.get("created_at"))
        if rel_ts <= 0.0 or not (min_idle_sec <= now_epoch - rel_ts <= max_age_sec):
            continue
        if _is_parked_idle_anchor(relay):
            continue
        safe_rel_ts = _sanitize_epoch(rel_ts)
        cid_hash = _hash_token(dst, length=24)
        prev = events.get(cid_hash)
        if prev and prev.state_key:
            continue
        state_key = f"PAUSED_UNSTARTED:{_hash_token(f'relay:{dst}:{int(rel_ts)}', 16)}"
        events[cid_hash] = DetectedSessionEvent(
            cid_hash=cid_hash,
            state_kind="PAUSED_UNSTARTED",
            state_key=state_key,
            restart_key=prev.restart_key if prev else "",
            restart_active=prev.restart_active if prev else False,
            pending_op_key=prev.pending_op_key if prev else "",
            mtime=max(prev.mtime if prev else 0.0, safe_rel_ts),
            state_mtime=safe_rel_ts,
            restart_mtime=prev.restart_mtime if prev else 0.0,
            pending_op_mtime=prev.pending_op_mtime if prev else 0.0,
        )

    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    return events, elapsed_ms


def _compute_diff_and_next_state(
    prev_state: LoadedNotifyState,
    current_events: Dict[str, DetectedSessionEvent],
    *,
    now_epoch: float,
    retention_sec: float = RETENTION_SECONDS,
) -> Tuple[List[Dict[str, Any]], Dict[str, Dict[str, Any]], bool, float]:
    """比對前次已通知鍵值與本次掃描結果；已復原對話清除 state_key 但保留 restart_key 避免舊重啟訊息重複洗版。"""
    next_entries: Dict[str, Dict[str, Any]] = {k: dict(v) for k, v in prev_state.entries.items()}
    new_alerts: List[Dict[str, Any]] = []
    state_changed = False

    max_entry_epoch = _sanitize_epoch(now_epoch + FUTURE_SKEW_GRACE_SEC)
    max_watermark_epoch = _sanitize_epoch(now_epoch)
    prev_watermark = _sanitize_epoch(prev_state.evicted_through_epoch)
    clamped_prev_wm = min(prev_watermark, max_watermark_epoch)

    for cid_hash in sorted(current_events.keys()):
        ev = current_events[cid_hash]
        wm = (
            clamped_prev_wm
            if (
                prev_state.baseline_initialized
                and cid_hash not in prev_state.entries
                and clamped_prev_wm > 0.0
            )
            else 0.0
        )
        if wm > 0.0 and ev.mtime <= wm:
            # 已於前次因筆數或位元組上限被淘汰且無更新訊號時間戳的舊對話，避免重複提醒與反覆擠出其他紀錄
            continue
        prev = prev_state.entries.get(cid_hash, {})
        prev_state_key = str(prev.get("state_key") or "")
        prev_restart_key = str(prev.get("restart_key") or "")
        prev_pending_key = str(prev.get("pending_op_key") or "")

        restart_ts_eff = ev.restart_mtime if ev.restart_mtime > 0.0 else ev.mtime
        op_ts_eff = ev.pending_op_mtime if ev.pending_op_mtime > 0.0 else ev.mtime
        state_ts_eff = ev.state_mtime if ev.state_mtime > 0.0 else ev.mtime

        emitted_active_restart = False
        if ev.restart_key and ev.restart_key != prev_restart_key:
            # 若對話曾遭容量淘汰，僅對時間戳晚於水位線的單一訊號發送通知，並靜默回填舊鍵值避免重複洗版
            if prev_state.baseline_initialized and (wm <= 0.0 or restart_ts_eff > wm):
                new_alerts.append(
                    {
                        "cid_hash": cid_hash[:12],
                        "kind": "SERVER_RESTART",
                        "active": ev.restart_active,
                    }
                )
                emitted_active_restart = ev.restart_active

        if ev.pending_op_key and ev.pending_op_key != prev_pending_key:
            if prev_state.baseline_initialized and (wm <= 0.0 or op_ts_eff > wm):
                new_alerts.append(
                    {
                        "cid_hash": cid_hash[:12],
                        "kind": "PAUSED_PENDING_RELAY",
                    }
                )

        effective_state_key = prev_state_key
        if not ev.state_key:
            # 對話已恢復為健康狀態，無論是否逾寬限期皆清除舊 state_key
            effective_state_key = ""
        elif ev.idle_elapsed or not prev_state.baseline_initialized or emitted_active_restart:
            # 僅於已逾寬限期、建立初始基準或剛送出 active SERVER_RESTART 時更新 state_key，避免重啟後復工之活躍工具步驟在寬限期內誤報中斷
            if ev.state_key != prev_state_key:
                if (
                    prev_state.baseline_initialized
                    and not emitted_active_restart
                    and ev.idle_elapsed
                    and (wm <= 0.0 or state_ts_eff > wm)
                ):
                    new_alerts.append(
                        {
                            "cid_hash": cid_hash[:12],
                            "kind": ev.state_kind,
                        }
                    )
                effective_state_key = ev.state_key

        has_signal = bool(effective_state_key or ev.restart_key or ev.pending_op_key)
        preserved_restart_key = ev.restart_key or prev_restart_key
        if not has_signal and not preserved_restart_key:
            # 健康且未曾觸發重啟的對話不寫入狀態檔，若先前曾有中斷紀錄則於復原後移除以維持檔案精簡
            if cid_hash in prev_state.entries:
                next_entries.pop(cid_hash, None)
                state_changed = True
            continue

        updated_entry = {
            "state_key": effective_state_key,
            "restart_key": preserved_restart_key,
            "pending_op_key": ev.pending_op_key,
            "mtime": min(_sanitize_epoch(max(ev.mtime, _sanitize_epoch(prev.get("mtime", 0.0)))), max_entry_epoch),
        }
        if updated_entry != prev:
            state_changed = True
        next_entries[cid_hash] = updated_entry

    pruned_entries, eff_watermark = _prune_entries_with_watermark(
        next_entries,
        now_epoch,
        retention_sec=retention_sec,
        baseline_initialized=True,
        prev_evicted_through_epoch=prev_state.evicted_through_epoch,
    )
    if pruned_entries != prev_state.entries or eff_watermark != prev_watermark:
        state_changed = True
    return new_alerts, pruned_entries, state_changed, eff_watermark


def format_notification_body(alerts: Sequence[Dict[str, Any]]) -> str:
    """產出純計數摘要通知內文（零標題、零提示詞、零路徑）。"""
    counts: Dict[str, int] = {}
    for al in alerts:
        kind = str(al.get("kind") or "")
        counts[kind] = counts.get(kind, 0) + 1
    labels = (
        ("SERVER_RESTART", "伺服器重啟"),
        ("PAUSED_PENDING_RELAY", "待接力"),
        ("PAUSED_INTERRUPTED", "中斷"),
        ("PAUSED_UNSTARTED", "未啟動"),
    )
    parts = [f"{label} {counts[key]}" for key, label in labels if counts.get(key, 0) > 0]
    summary = "、".join(parts) if parts else f"異常 {len(alerts)}"
    return f"發現新對話狀態：{summary}（未自動喚醒，請執行 --scan 檢視）"


def send_macos_notification(
    title: str,
    body: str,
    *,
    timeout_sec: float = OSASCRIPT_TIMEOUT_SEC,
) -> Tuple[bool, str]:
    """透過 osascript 的 on run argv 傳遞純計數通知，杜絕 shell 與 AppleScript 字串注入。"""
    osascript_bin = shutil.which("osascript")
    if not osascript_bin and os.path.isfile(_DEFAULT_OSASCRIPT_PATH):
        osascript_bin = _DEFAULT_OSASCRIPT_PATH
    if not osascript_bin:
        return False, "unavailable"
    try:
        proc = subprocess.run(
            [
                osascript_bin,
                "-e",
                "on run argv",
                "-e",
                "display notification (item 1 of argv) with title (item 2 of argv)",
                "-e",
                "end run",
                "--",
                body,
                title,
            ],
            check=False,
            timeout=timeout_sec,
            capture_output=True,
            text=True,
        )
    except FileNotFoundError:
        return False, "unavailable"
    except (subprocess.TimeoutExpired, OSError):
        return False, "failed"
    return (proc.returncode == 0, "sent" if proc.returncode == 0 else "failed")


def _parse_positive_float(raw: str, name: str, upper: float) -> Tuple[Optional[float], Optional[str]]:
    if not raw.strip():
        return None, f"{name} must be a finite number > 0 and <= {upper:g}."
    try:
        val = float(raw.strip())
    except ValueError:
        return None, f"{name} must be a valid number (got {raw!r})."
    if not math.isfinite(val) or val <= 0.0 or val > upper:
        return None, f"{name} must be a finite number > 0 and <= {upper:g}."
    return val, None


def _parse_nonneg_float(raw: str, name: str, upper: float) -> Tuple[Optional[float], Optional[str]]:
    if not raw.strip():
        return None, f"{name} must be a finite number >= 0 and <= {upper:g}."
    try:
        val = float(raw.strip())
    except ValueError:
        return None, f"{name} must be a valid number (got {raw!r})."
    if not math.isfinite(val) or val < 0.0 or val > upper:
        return None, f"{name} must be a finite number >= 0 and <= {upper:g}."
    return val, None


def _parse_tail_bytes(raw: str) -> Tuple[Optional[int], Optional[str]]:
    s = raw.strip()
    if not s or not s.isascii() or not s.isdigit():
        return None, f"--tail-bytes must be an integer between 4096 and {MAX_TAIL_BYTES}."
    val = int(s, 10)
    if val < 4096 or val > MAX_TAIL_BYTES:
        return None, f"--tail-bytes must be an integer between 4096 and {MAX_TAIL_BYTES}."
    return val, None


def _normalize_argv(argv: Optional[Sequence[str]]) -> List[str]:
    """將負數／-inf 數值旗標轉寫為 --flag=value，確保統一回傳結構化 INVALID_ARGS。"""
    target = list(sys.argv[1:]) if argv is None else list(argv)
    value_flags = {"--max-age-hours", "--min-idle-sec", "--tail-bytes", "--brain-dir", "--anchor-dir", "--state-file"}
    out: List[str] = []
    idx = 0
    while idx < len(target):
        tok = target[idx]
        if tok == "--":
            out.extend(target[idx:])
            break
        if tok in value_flags and idx + 1 < len(target):
            nxt = target[idx + 1]
            if nxt != "-h" and nxt.startswith("-") and not nxt.startswith("--"):
                out.append(f"{tok}={nxt}")
                idx += 2
                continue
        out.append(tok)
        idx += 1
    return out


@contextlib.contextmanager
def _notify_transaction_lock(state_file: Optional[str], *, enabled: bool) -> Iterator[None]:
    """以排他 flock 序列化讀取、偵測、通知與寫回流程；dry-run 模式嚴格不建立或觸碰鎖檔。"""
    if not enabled or fcntl is None:
        yield
        return
    target_path = _resolve_notify_state_file(state_file)
    parent_dir = os.path.dirname(target_path) or "."
    default_parent = os.path.dirname(os.path.abspath(os.path.expanduser(DEFAULT_NOTIFY_STATE_FILE)))
    lock_path = f"{target_path}.lock"
    try:
        if os.path.abspath(parent_dir) == default_parent and os.path.lexists(parent_dir):
            if stat.S_ISLNK(os.lstat(parent_dir).st_mode):
                raise SnapshotStateError(f"Refusing symlink default anchor directory: {parent_dir}")
        os.makedirs(parent_dir, mode=0o700, exist_ok=True)
        flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(lock_path, flags, 0o600)
    except SnapshotStateError:
        raise
    except OSError as exc:
        if exc.errno == getattr(errno, "ELOOP", None):
            raise SnapshotStateError(f"Refusing symlink notify lock path: {lock_path}") from exc
        raise SnapshotStateError(f"Cannot open notify lock {lock_path}: {exc}") from exc
    try:
        st = os.fstat(fd)
        _validate_existing_regular_file(st, lock_path)
        os.chmod(lock_path, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    except SnapshotStateError:
        raise
    except OSError as exc:
        raise SnapshotStateError(f"Cannot lock notify state {lock_path}: {exc}") from exc
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


def run_once(
    *,
    brain_dir: str,
    anchor_dir: str,
    state_file: Optional[str] = None,
    dry_run: bool = False,
    max_age_hours: float = DEFAULT_MAX_AGE_HOURS,
    min_idle_sec: float = DEFAULT_MIN_IDLE_SEC,
    tail_bytes: int = DEFAULT_TAIL_BYTES,
    now_fn: Optional[Callable[[], float]] = None,
    notify_fn: Optional[Callable[[str, str], Tuple[bool, str]]] = None,
) -> Dict[str, Any]:
    """執行單次唯讀偵測、去重與（非 dry-run 且有新異常時）通知。"""
    eff_now = _sanitize_epoch((time.time if now_fn is None else now_fn)())
    eff_notify = send_macos_notification if notify_fn is None else notify_fn
    retention_sec = max(RETENTION_SECONDS, max_age_hours * 3600.0)

    with _notify_transaction_lock(state_file, enabled=not dry_run):
        prev_state = load_notify_state(state_file=state_file)
        current_events, elapsed_ms = scan_local_events(
            brain_dir=brain_dir,
            anchor_dir=anchor_dir,
            now_epoch=eff_now,
            max_age_hours=max_age_hours,
            min_idle_sec=min_idle_sec,
            tail_bytes=tail_bytes,
        )
        new_alerts, next_entries, state_changed, eff_watermark = _compute_diff_and_next_state(
            prev_state,
            current_events,
            now_epoch=eff_now,
            retention_sec=retention_sec,
        )

        counts_by_kind: Dict[str, int] = {}
        for al in new_alerts:
            k = str(al.get("kind") or "")
            counts_by_kind[k] = counts_by_kind.get(k, 0) + 1

        notify_status = "none"
        notified = False
        state_updated = False
        event_label = "no_new_alerts"

        if not prev_state.baseline_initialized:
            event_label = "baseline_initialized"
            if not dry_run:
                save_notify_state(
                    next_entries,
                    baseline_initialized=True,
                    state_file=state_file,
                    now_epoch=eff_now,
                    retention_sec=retention_sec,
                    evicted_through_epoch=eff_watermark,
                )
                state_updated = True
        elif new_alerts:
            event_label = "new_alerts"
            body = format_notification_body(new_alerts)
            if dry_run:
                notify_status = "dry_run"
            else:
                ok, notify_status = eff_notify(NOTIFICATION_TITLE, body)
                notified = bool(ok)
                # 僅於系統通知成功送達時推進去重狀態，避免暫時性失敗導致漏報
                if ok:
                    save_notify_state(
                        next_entries,
                        baseline_initialized=True,
                        state_file=state_file,
                        now_epoch=eff_now,
                        retention_sec=retention_sec,
                        evicted_through_epoch=eff_watermark,
                    )
                    state_updated = True
        elif state_changed and not dry_run:
            save_notify_state(
                next_entries,
                baseline_initialized=True,
                state_file=state_file,
                now_epoch=eff_now,
                retention_sec=retention_sec,
                evicted_through_epoch=eff_watermark,
            )
            state_updated = True

    result: Dict[str, Any] = {
        "ok": True,
        "mode": "local_readonly_notify",
        "event": event_label,
        "dry_run": bool(dry_run),
        "elapsed_ms": round(elapsed_ms, 1),
        "tracked_count": len(next_entries),
        "scanned_active_count": len(current_events),
        "new_alert_count": len(new_alerts),
        "counts_by_kind": counts_by_kind,
        "notified": notified,
        "notify_status": notify_status,
        "state_updated": state_updated,
        "alerts": new_alerts,
    }
    if prev_state.corrupt_recovered:
        result["corrupt_recovered"] = True
        result["warning"] = prev_state.warning
    return result


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Pure-local read-only Antigravity session interrupt/restart notifier (zero RPC, zero credentials, never runs --resume)."
    )
    parser.add_argument("--once", action="store_true", help="Run a single read-only scan pass and exit (default behavior).")
    parser.add_argument("--dry-run", action="store_true", help="Report detected events without sending notification or writing state.")
    parser.add_argument("--json", action="store_true", help="Emit single-line zero-PII JSON summary.")
    parser.add_argument("--brain-dir", default=DEFAULT_BRAIN_DIR, help="Override ~/.gemini/antigravity/brain directory.")
    parser.add_argument("--anchor-dir", default=DEFAULT_ANCHOR_DIR, help="Override ~/.antigravity-anchors directory.")
    parser.add_argument("--state-file", default=None, help="Override 0o600 dedup state file path.")
    parser.add_argument("--max-age-hours", default=str(DEFAULT_MAX_AGE_HOURS), help="Ignore records older than this many hours.")
    parser.add_argument("--min-idle-sec", default=str(DEFAULT_MIN_IDLE_SEC), help="Grace period before flagging idle non-DONE tail as interrupted.")
    parser.add_argument("--tail-bytes", default=str(DEFAULT_TAIL_BYTES), help="Maximum transcript.jsonl tail bytes to scan per session.")

    args = parser.parse_args(_normalize_argv(argv))
    max_age_hours, err1 = _parse_positive_float(str(args.max_age_hours), "--max-age-hours", 8760.0)
    min_idle_sec, err2 = _parse_nonneg_float(str(args.min_idle_sec), "--min-idle-sec", 86400.0)
    tail_bytes, err3 = _parse_tail_bytes(str(args.tail_bytes))
    err_detail = err1 or err2 or err3
    if err_detail or max_age_hours is None or min_idle_sec is None or tail_bytes is None:
        if args.json:
            print(json.dumps({"ok": False, "error_code": "INVALID_ARGS", "detail": err_detail}, ensure_ascii=False))
        else:
            print(f"ERROR [INVALID_ARGS]: {err_detail}", file=sys.stderr)
        return 2

    brain_dir = os.path.abspath(os.path.expanduser(str(args.brain_dir)))
    anchor_dir = os.path.abspath(os.path.expanduser(str(args.anchor_dir)))
    try:
        report = run_once(
            brain_dir=brain_dir,
            anchor_dir=anchor_dir,
            state_file=args.state_file,
            dry_run=bool(args.dry_run),
            max_age_hours=max_age_hours,
            min_idle_sec=min_idle_sec,
            tail_bytes=tail_bytes,
        )
    except SnapshotStateError as exc:
        if args.json:
            print(json.dumps({"ok": False, "error_code": exc.code, "detail": exc.detail}, ensure_ascii=False))
        else:
            print(f"ERROR [{exc.code}]: {exc.detail}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(report, ensure_ascii=False))
    else:
        evt = report["event"]
        dry_tag = " [dry-run]" if report["dry_run"] else ""
        if evt == "baseline_initialized":
            print(
                f"[Radar Notify{dry_tag}] baseline initialized "
                f"(tracked={report['tracked_count']}, {report['elapsed_ms']:.1f} ms)"
            )
        elif evt == "new_alerts":
            print(
                f"[Radar Notify{dry_tag}] {report['new_alert_count']} new alert(s) "
                f"(notify={report['notify_status']}, {report['elapsed_ms']:.1f} ms): "
                f"{format_notification_body(report['alerts'])}"
            )
        else:
            print(
                f"[Radar Notify{dry_tag}] no new alerts "
                f"(tracked={report['tracked_count']}, {report['elapsed_ms']:.1f} ms)"
            )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
