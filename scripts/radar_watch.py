#!/usr/bin/env python3
"""
檔案用途：提供最小化 0o600 原子狀態快照差異比對（--since-last）與唯讀週期巡檢雷達（--watch / --max-iterations）。
設計邊界：零外部套件依賴；磁碟快照嚴格僅存 cid/category/run_state/step_count/project_id/update_epoch 六欄（零標題、零提示詞、零路徑），避免本機專案脈絡落盤外洩。
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import errno
import json
import math
import os
import re
import stat
import sys
import tempfile
import time
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple, Union
import urllib.parse

SNAPSHOT_SCHEMA_VERSION = 1
STATE_FILE_ENV_VAR = "AGY_SESSION_RADAR_STATE_FILE"
DEFAULT_STATE_FILE = "~/.antigravity-anchors/.radar-state.json"
MAX_SNAPSHOT_BYTES = 2 * 1024 * 1024
# 對齊 Windows Sleep 與防呆冷卻上限，避免超大浮點數在 time.sleep 觸發 OverflowError
MAX_WATCH_SECONDS = 86400.0
MAX_ITERATIONS_CAP = 1_000_000_000

ALLOWED_SNAPSHOT_KEYS = (
    "cid",
    "category",
    "run_state",
    "step_count",
    "project_id",
    "update_epoch",
)

HIGHLIGHT_TRANSITIONS = frozenset(
    {
        "RUNNING -> BLOCKED_GATE",
        "RUNNING -> WAITING_USER",
        "RUNNING -> PAUSED_INTERRUPTED",
        "RUNNING -> PAUSED_PENDING_RELAY",
        "RUNNING -> PAUSED_UNSTARTED",
        "RUNNING -> DONE",
    }
)

_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f\x85\u2028\u2029]+")
_STRICT_INT_RE = re.compile(r"^[+-]?\d+$")
_WATCH_VALUE_FLAGS = frozenset({"--watch", "--max-iterations"})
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
        "--max-retries",
        "--dispatch-cooldown-sec",
        "--export-svg",
        "--export-html",
        "--stats-days",
        "--older-than-hours",
        "--explain",
    }
)


class SnapshotStateError(OSError):
    """狀態快照路徑不安全（符號連結／目錄／非本人擁有）或原子寫入失敗時拋出，強制 fail-closed。"""

    def __init__(self, detail: str, code: str = "STATE_FILE_ERROR") -> None:
        super().__init__(detail)
        self.code = code
        self.detail = detail


@dataclass(frozen=True)
class SnapshotRecord:
    cid: str
    category: str
    run_state: str
    step_count: int
    project_id: str
    update_epoch: float

    def to_dict(self) -> Dict[str, Any]:
        # 嚴格白名單欄位輸出，確保任何執行期欄位（title / workspace_path / prompt）永遠不會寫入磁碟
        return {
            "cid": self.cid,
            "category": self.category,
            "run_state": self.run_state,
            "step_count": self.step_count,
            "project_id": self.project_id,
            "update_epoch": self.update_epoch,
        }


@dataclass
class LoadedSnapshot:
    records: Dict[str, SnapshotRecord]
    updated_epoch: float
    has_previous: bool
    corrupt_recovered: bool = False
    warning: str = ""


@dataclass(frozen=True)
class WatchCliConfig:
    since_last: bool
    watch_seconds: Optional[float]
    max_iterations: int


def normalize_watch_argv(argv: Optional[Sequence[str]]) -> Optional[List[str]]:
    """
    將 `--watch -inf` 或 `--max-iterations -1` 正規化為 `--flag=value`，
    避免 argparse 把 `-inf`/`-nan` 誤判為未知短旗標而直接觸發 SystemExit(2)，確保能統一輸出 JSON INVALID_ARGS。
    """
    target = list(sys.argv[1:]) if argv is None else list(argv)
    out: List[str] = []
    idx = 0
    total = len(target)
    while idx < total:
        tok = target[idx]
        if tok == "--":
            out.extend(target[idx:])
            break
        if tok in _OTHER_VALUE_FLAGS:
            out.append(tok)
            if idx + 1 < total:
                out.append(target[idx + 1])
                idx += 2
                continue
            idx += 1
            continue
        if tok in _WATCH_VALUE_FLAGS and idx + 1 < total:
            nxt = target[idx + 1]
            if nxt != "-h" and nxt.startswith("-") and not nxt.startswith("--"):
                out.append(f"{tok}={nxt}")
                idx += 2
                continue
        out.append(tok)
        idx += 1
    return out


def validate_cli_options(
    *,
    since_last: bool,
    raw_watch: Optional[Any],
    raw_max_iterations: Optional[Any],
    resume: bool = False,
    archive_superseded: bool = False,
    archive_after_stop: bool = False,
) -> Tuple[WatchCliConfig, Optional[str]]:
    """驗證 --since-last、--watch 與 --max-iterations 參數與互斥模式，回傳 (config, error_detail)。"""
    watch_seconds: Optional[float] = None
    if raw_watch is not None:
        if isinstance(raw_watch, bool):
            return WatchCliConfig(False, None, 0), "--watch must be a finite positive number of seconds."
        raw_watch_str = str(raw_watch).strip()
        if not raw_watch_str:
            return WatchCliConfig(False, None, 0), "--watch must be a finite positive number of seconds."
        try:
            parsed_watch = float(raw_watch_str)
        except ValueError:
            return WatchCliConfig(False, None, 0), f"--watch must be a valid number of seconds (got {raw_watch!r})."
        if not math.isfinite(parsed_watch) or parsed_watch <= 0.0 or parsed_watch > MAX_WATCH_SECONDS:
            return (
                WatchCliConfig(False, None, 0),
                f"--watch must be a finite number > 0 and <= {int(MAX_WATCH_SECONDS)} seconds.",
            )
        watch_seconds = parsed_watch

    max_iterations = 0
    if raw_max_iterations is not None:
        if isinstance(raw_max_iterations, bool):
            return WatchCliConfig(False, None, 0), "--max-iterations must be a non-negative integer."
        raw_iter_str = str(raw_max_iterations).strip()
        if not _STRICT_INT_RE.fullmatch(raw_iter_str):
            return (
                WatchCliConfig(False, None, 0),
                f"--max-iterations must be a non-negative integer (got {raw_max_iterations!r}).",
            )
        parsed_iter = int(raw_iter_str, 10)
        if parsed_iter < 0 or parsed_iter > MAX_ITERATIONS_CAP:
            return (
                WatchCliConfig(False, None, 0),
                f"--max-iterations must be between 0 and {MAX_ITERATIONS_CAP}.",
            )
        max_iterations = parsed_iter
        if watch_seconds is None and max_iterations != 0:
            return WatchCliConfig(False, None, 0), "--max-iterations requires --watch <seconds>."

    if watch_seconds is not None and (resume or archive_superseded or archive_after_stop):
        return (
            WatchCliConfig(False, None, 0),
            "--watch is strictly read-only and cannot be combined with --resume or archive modes.",
        )

    if since_last and (resume or archive_superseded or archive_after_stop):
        return (
            WatchCliConfig(False, None, 0),
            "--since-last is a scan option and cannot be combined with --resume or archive modes.",
        )

    return WatchCliConfig(
        since_last=bool(since_last),
        watch_seconds=watch_seconds,
        max_iterations=max_iterations,
    ), None


def resolve_state_file(explicit_path: Optional[str] = None) -> str:
    """解析狀態快照路徑：優先顯式參數，其次 AGY_SESSION_RADAR_STATE_FILE，預設 ~/.antigravity-anchors/.radar-state.json。"""
    if explicit_path is not None:
        raw = explicit_path.strip()
        if not raw:
            raise SnapshotStateError("State snapshot file path cannot be empty.")
    else:
        env_raw = os.getenv(STATE_FILE_ENV_VAR, "")
        if env_raw.strip():
            raw = env_raw.strip()
        elif env_raw and not env_raw.strip():
            # 顯式設定為全空白環境變數時拒絕退回預設家目錄，避免測試誤寫真實快照
            raise SnapshotStateError(f"{STATE_FILE_ENV_VAR} cannot be whitespace-only.")
        else:
            raw = DEFAULT_STATE_FILE

    expanded = os.path.expanduser(raw)
    if expanded.endswith(("/", "\\")) or (os.altsep and expanded.endswith(os.altsep)):
        raise SnapshotStateError(f"State snapshot path must be a file, not a directory: {expanded}")
    # 使用 abspath 而非 realpath，保留末端檔名以便 lstat 偵測並攔截惡意符號連結
    resolved = os.path.abspath(expanded)
    if not os.path.basename(resolved) or os.path.basename(resolved) in (".", ".."):
        raise SnapshotStateError(f"Invalid state snapshot file path: {expanded}")
    return resolved


def _sanitize_nonneg_int(value: Any) -> int:
    if isinstance(value, bool):
        return 0
    if isinstance(value, int):
        return max(0, value)
    if isinstance(value, float) and math.isfinite(value) and value.is_integer():
        return max(0, int(value))
    return 0


def _sanitize_epoch(value: Any) -> float:
    if isinstance(value, bool):
        return 0.0
    if isinstance(value, (int, float)):
        try:
            fval = float(value)
        except OverflowError:
            return 0.0
        if math.isfinite(fval):
            return round(fval, 3)
    return 0.0


def _record_from_mapping(raw: Dict[str, Any]) -> Optional[SnapshotRecord]:
    cid = raw.get("cid")
    category = raw.get("category")
    if not isinstance(cid, str) or not cid:
        return None
    if not isinstance(category, str) or not category.strip():
        return None
    run_state = raw.get("run_state")
    project_id = raw.get("project_id")
    return SnapshotRecord(
        cid=cid,
        category=category.strip(),
        run_state=run_state if isinstance(run_state, str) else "",
        step_count=_sanitize_nonneg_int(raw.get("step_count", 0)),
        project_id=project_id if isinstance(project_id, str) else "",
        update_epoch=_sanitize_epoch(raw.get("update_epoch", 0.0)),
    )


def build_snapshot_records(items: Sequence[Any]) -> Dict[str, SnapshotRecord]:
    """從 SessionAuditItem 序列或字典序列萃取出嚴格六欄位的最小化快照字典。"""
    records: Dict[str, SnapshotRecord] = {}
    for it in items:
        if isinstance(it, SnapshotRecord):
            if it.cid:
                records[it.cid] = it
            continue
        if isinstance(it, dict):
            rec = _record_from_mapping(it)
            if rec is not None:
                records[rec.cid] = rec
            continue
        cid = getattr(it, "cid", "")
        category = getattr(it, "category", "")
        if not isinstance(cid, str) or not cid or not isinstance(category, str) or not category.strip():
            continue
        run_state = getattr(it, "run_state", "")
        project_id = getattr(it, "project_id", "")
        records[cid] = SnapshotRecord(
            cid=cid,
            category=category.strip(),
            run_state=run_state if isinstance(run_state, str) else "",
            step_count=_sanitize_nonneg_int(getattr(it, "step_count", 0)),
            project_id=project_id if isinstance(project_id, str) else "",
            update_epoch=_sanitize_epoch(getattr(it, "update_epoch", 0.0)),
        )
    return records


def _validate_existing_regular_file(st: os.stat_result, path: str) -> None:
    if stat.S_ISLNK(st.st_mode):
        raise SnapshotStateError(f"Refusing symlink state snapshot path: {path}")
    if stat.S_ISDIR(st.st_mode):
        raise SnapshotStateError(f"State snapshot path is a directory: {path}")
    if not stat.S_ISREG(st.st_mode):
        raise SnapshotStateError(f"State snapshot path is not a regular file: {path}")
    if hasattr(os, "getuid") and st.st_uid != os.getuid():
        raise SnapshotStateError(f"State snapshot file is not owned by current user: {path}")


def load_state_snapshot(state_file: Optional[str] = None) -> LoadedSnapshot:
    """
    安全讀取前次狀態快照：
    - 檔案不存在時回傳 has_previous=False。
    - 符號連結、目錄、FIFO、他人檔案或超大檔案直接拋出 SnapshotStateError（fail-closed）。
    - 一般檔案若因意外斷電而 JSON 損毀，標記 corrupt_recovered=True 讓下次寫入自動修復。
    """
    path = resolve_state_file(state_file)
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return LoadedSnapshot(records={}, updated_epoch=0.0, has_previous=False)
    except OSError as exc:
        raise SnapshotStateError(f"Cannot stat state snapshot {path}: {exc}") from exc

    _validate_existing_regular_file(st, path)
    if st.st_size > MAX_SNAPSHOT_BYTES:
        raise SnapshotStateError(f"State snapshot exceeds {MAX_SNAPSHOT_BYTES} bytes limit: {path}")

    open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, open_flags)
    except FileNotFoundError:
        return LoadedSnapshot(records={}, updated_epoch=0.0, has_previous=False)
    except OSError as exc:
        if exc.errno == getattr(errno, "ELOOP", None):
            raise SnapshotStateError(f"Refusing symlink state snapshot path: {path}") from exc
        raise SnapshotStateError(f"Cannot open state snapshot {path}: {exc}") from exc

    try:
        f_st = os.fstat(fd)
        _validate_existing_regular_file(f_st, path)
        if f_st.st_size > MAX_SNAPSHOT_BYTES:
            raise SnapshotStateError(f"State snapshot exceeds {MAX_SNAPSHOT_BYTES} bytes limit: {path}")
        chunks: List[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_SNAPSHOT_BYTES:
                raise SnapshotStateError(f"State snapshot exceeds {MAX_SNAPSHOT_BYTES} bytes limit: {path}")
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
        return LoadedSnapshot(
            records={},
            updated_epoch=0.0,
            has_previous=False,
            corrupt_recovered=True,
            warning="Previous radar state snapshot contained invalid JSON and was reset.",
        )

    if not isinstance(parsed, dict):
        return LoadedSnapshot(
            records={},
            updated_epoch=0.0,
            has_previous=False,
            corrupt_recovered=True,
            warning="Previous radar state snapshot root was not an object and was reset.",
        )

    raw_sessions = parsed.get("sessions")
    records: Dict[str, SnapshotRecord] = {}
    if isinstance(raw_sessions, list):
        for entry in raw_sessions:
            if isinstance(entry, dict):
                rec = _record_from_mapping(entry)
                if rec is not None:
                    records[rec.cid] = rec
    elif isinstance(raw_sessions, dict):
        for key_cid, entry in raw_sessions.items():
            if isinstance(entry, dict):
                candidate = dict(entry)
                if "cid" not in candidate and isinstance(key_cid, str):
                    candidate["cid"] = key_cid
                rec = _record_from_mapping(candidate)
                if rec is not None:
                    records[rec.cid] = rec
    else:
        return LoadedSnapshot(
            records={},
            updated_epoch=0.0,
            has_previous=False,
            corrupt_recovered=True,
            warning="Previous radar state snapshot had invalid 'sessions' field and was reset.",
        )

    updated_epoch = _sanitize_epoch(parsed.get("updated_epoch", 0.0))
    return LoadedSnapshot(records=records, updated_epoch=updated_epoch, has_previous=True)


def save_state_snapshot(
    items_or_records: Union[Dict[str, SnapshotRecord], Sequence[Any]],
    *,
    state_file: Optional[str] = None,
    now_epoch: Optional[float] = None,
) -> str:
    """
    以同目錄暫存檔 + os.chmod(0o600) + fsync + os.replace() 原子寫入最小化狀態快照。
    絕不直接截斷目標檔，確保平行讀取或中途崩潰不會留下半寫檔案或過寬權限。
    """
    target_path = resolve_state_file(state_file)
    parent_dir = os.path.dirname(target_path) or "."
    default_parent = os.path.dirname(os.path.abspath(os.path.expanduser(DEFAULT_STATE_FILE)))

    try:
        # 若預設 ~/.antigravity-anchors 本身被替換成符號連結則直接拒絕，同時保留 macOS /tmp -> /private/tmp 覆寫相容性
        if os.path.abspath(parent_dir) == default_parent and os.path.lexists(parent_dir):
            p_lst = os.lstat(parent_dir)
            if stat.S_ISLNK(p_lst.st_mode):
                raise SnapshotStateError(f"Refusing symlink default anchor directory: {parent_dir}")
        if os.path.lexists(parent_dir) and not os.path.isdir(parent_dir):
            raise SnapshotStateError(f"Snapshot parent path is not a directory: {parent_dir}")
    except SnapshotStateError:
        raise
    except OSError as exc:
        raise SnapshotStateError(f"Cannot inspect snapshot directory {parent_dir}: {exc}") from exc

    # 取代前先以 lstat 攔截目標路徑上的符號連結或目錄，防止透過 os.replace 覆寫或移除不預期項目
    try:
        existing_st = os.lstat(target_path)
    except FileNotFoundError:
        existing_st = None
    except OSError as exc:
        raise SnapshotStateError(f"Cannot lstat target snapshot {target_path}: {exc}") from exc
    if existing_st is not None:
        _validate_existing_regular_file(existing_st, target_path)

    if isinstance(items_or_records, dict):
        records_map: Dict[str, SnapshotRecord] = {}
        for k, v in items_or_records.items():
            if isinstance(v, SnapshotRecord) and v.cid:
                records_map[v.cid] = v
            elif isinstance(v, dict):
                cand = dict(v)
                if "cid" not in cand and isinstance(k, str):
                    cand["cid"] = k
                rec = _record_from_mapping(cand)
                if rec is not None:
                    records_map[rec.cid] = rec
    else:
        records_map = build_snapshot_records(items_or_records)

    eff_now = _sanitize_epoch(time.time() if now_epoch is None else now_epoch)
    ordered_sessions = [records_map[cid].to_dict() for cid in sorted(records_map.keys())]
    payload = {
        "version": SNAPSHOT_SCHEMA_VERSION,
        "updated_epoch": eff_now,
        "sessions": ordered_sessions,
    }
    encoded = (json.dumps(payload, ensure_ascii=False, allow_nan=False, indent=2) + "\n").encode("utf-8")
    # 建目錄或覆寫既有基準前先驗證序列化位元組上限，避免寫出 load_state_snapshot 拒讀的超大檔案而鎖死後續 --since-last
    if len(encoded) > MAX_SNAPSHOT_BYTES:
        raise SnapshotStateError(
            f"State snapshot payload ({len(encoded)} bytes) exceeds {MAX_SNAPSHOT_BYTES} bytes limit: {target_path}"
        )

    try:
        os.makedirs(parent_dir, mode=0o700, exist_ok=True)
        p_st = os.stat(parent_dir)
        if not stat.S_ISDIR(p_st.st_mode):
            raise SnapshotStateError(f"Snapshot parent path is not a directory: {parent_dir}")
        if os.path.abspath(parent_dir) == default_parent:
            if hasattr(os, "getuid") and p_st.st_uid != os.getuid():
                raise SnapshotStateError(f"Default anchor directory is not owned by current user: {parent_dir}")
            if (p_st.st_mode & 0o077) != 0:
                os.chmod(parent_dir, 0o700)
    except SnapshotStateError:
        raise
    except OSError as exc:
        raise SnapshotStateError(f"Cannot prepare snapshot directory {parent_dir}: {exc}") from exc

    fd = -1
    tmp_path = ""
    try:
        fd, tmp_path = tempfile.mkstemp(prefix=".radar-state-", suffix=".tmp", dir=parent_dir)
        os.chmod(tmp_path, 0o600)
        with os.fdopen(fd, "wb") as f:
            fd = -1  # 交由檔案物件管理關閉，避免失敗路徑重複 close
            f.write(encoded)
            f.flush()
            try:
                os.fsync(f.fileno())
            except OSError as fsync_exc:
                if fsync_exc.errno != errno.EINVAL:
                    raise
        os.chmod(tmp_path, 0o600)
        # os.replace 前再次 lstat，縮小並攔截目標路徑被置換為符號連結或目錄的競態視窗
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
        raise SnapshotStateError(f"Failed to persist state snapshot {target_path}: {exc}") from exc


def _transition_priority(entry: Dict[str, Any]) -> Tuple[int, float, str]:
    """將需要人類介入或剛中斷的 RUNNING 轉移排在最前，確保多視窗巡檢一眼看到關鍵阻塞。"""
    trans = str(entry.get("transition") or "")
    curr_cat = str(entry.get("curr_category") or "")
    if trans == "RUNNING -> BLOCKED_GATE":
        rank = 0
    elif trans == "RUNNING -> WAITING_USER":
        rank = 1
    elif trans in {
        "RUNNING -> PAUSED_INTERRUPTED",
        "RUNNING -> PAUSED_PENDING_RELAY",
        "RUNNING -> PAUSED_UNSTARTED",
    }:
        rank = 2
    elif curr_cat in {"BLOCKED_GATE", "WAITING_USER"} and entry.get("kind") == "STATE_CHANGED":
        rank = 3
    elif curr_cat.startswith("PAUSED_") and entry.get("kind") == "STATE_CHANGED":
        rank = 4
    elif trans == "RUNNING -> DONE":
        rank = 5
    elif curr_cat == "DONE" and entry.get("kind") == "STATE_CHANGED":
        rank = 6
    elif curr_cat == "RUNNING" and entry.get("kind") == "STATE_CHANGED":
        rank = 7
    elif trans == "NEW":
        rank = 8 if curr_cat != "DONE" else 9
    elif trans == "DISAPPEARED_OR_ARCHIVED":
        rank = 10
    else:
        rank = 11

    epoch = entry.get("curr_update_epoch")
    if epoch is None:
        epoch = entry.get("prev_update_epoch")
    sort_epoch = float(epoch) if isinstance(epoch, (int, float)) and math.isfinite(float(epoch)) else 0.0
    return (rank, -sort_epoch, str(entry.get("cid") or ""))


def compute_state_diff(
    prev_snapshot: Optional[LoadedSnapshot],
    items: Sequence[Any],
    *,
    now_epoch: Optional[float] = None,
) -> Dict[str, Any]:
    """比對前次快照與本次活躍葉節點清單，產出結構化狀態轉移報告。"""
    eff_now = _sanitize_epoch(time.time() if now_epoch is None else now_epoch)
    curr_records = build_snapshot_records(items)
    live_by_cid: Dict[str, Any] = {}
    for it in items:
        cid = it.get("cid", "") if isinstance(it, dict) else getattr(it, "cid", "")
        if isinstance(cid, str) and cid:
            live_by_cid[cid] = it

    has_previous = bool(prev_snapshot is not None and prev_snapshot.has_previous)
    transitions: List[Dict[str, Any]] = []

    if has_previous and prev_snapshot is not None:
        prev_records = prev_snapshot.records
        for cid, curr_rec in curr_records.items():
            live_it = live_by_cid.get(cid)
            if isinstance(live_it, dict):
                live_title = str(live_it.get("title") or "")
                live_proj_name = str(live_it.get("project_name") or curr_rec.project_id)
            else:
                live_title = str(getattr(live_it, "title", "") or "")
                live_proj_name = str(getattr(live_it, "project_name", "") or curr_rec.project_id)

            prev_rec = prev_records.get(cid)
            if prev_rec is None:
                transitions.append(
                    {
                        "cid": cid,
                        "kind": "NEW",
                        "transition": "NEW",
                        "prev_category": None,
                        "curr_category": curr_rec.category,
                        "prev_run_state": None,
                        "curr_run_state": curr_rec.run_state,
                        "prev_step_count": None,
                        "curr_step_count": curr_rec.step_count,
                        "project_id": curr_rec.project_id,
                        "project_name": live_proj_name,
                        "title": live_title,
                        "prev_update_epoch": None,
                        "curr_update_epoch": curr_rec.update_epoch,
                    }
                )
            elif prev_rec.category != curr_rec.category:
                proj_id = curr_rec.project_id or prev_rec.project_id
                transitions.append(
                    {
                        "cid": cid,
                        "kind": "STATE_CHANGED",
                        "transition": f"{prev_rec.category} -> {curr_rec.category}",
                        "prev_category": prev_rec.category,
                        "curr_category": curr_rec.category,
                        "prev_run_state": prev_rec.run_state,
                        "curr_run_state": curr_rec.run_state,
                        "prev_step_count": prev_rec.step_count,
                        "curr_step_count": curr_rec.step_count,
                        "project_id": proj_id,
                        "project_name": live_proj_name or proj_id,
                        "title": live_title,
                        "prev_update_epoch": prev_rec.update_epoch,
                        "curr_update_epoch": curr_rec.update_epoch,
                    }
                )

        for cid, prev_rec in prev_records.items():
            if cid not in curr_records:
                transitions.append(
                    {
                        "cid": cid,
                        "kind": "DISAPPEARED_OR_ARCHIVED",
                        "transition": "DISAPPEARED_OR_ARCHIVED",
                        "prev_category": prev_rec.category,
                        "curr_category": None,
                        "prev_run_state": prev_rec.run_state,
                        "curr_run_state": None,
                        "prev_step_count": prev_rec.step_count,
                        "curr_step_count": None,
                        "project_id": prev_rec.project_id,
                        "project_name": prev_rec.project_id,
                        "title": "",
                        "prev_update_epoch": prev_rec.update_epoch,
                        "curr_update_epoch": None,
                    }
                )

    transitions.sort(key=_transition_priority)
    counts_by_transition: Dict[str, int] = {}
    for tr in transitions:
        label = str(tr["transition"])
        counts_by_transition[label] = counts_by_transition.get(label, 0) + 1

    report: Dict[str, Any] = {
        "has_previous": has_previous,
        "previous_updated_epoch": prev_snapshot.updated_epoch if (has_previous and prev_snapshot is not None) else None,
        "current_updated_epoch": eff_now,
        "snapshot_updated": False,
        "baseline_count": len(curr_records),
        "transition_count": len(transitions),
        "counts_by_transition": counts_by_transition,
        "transitions": transitions,
    }
    if prev_snapshot is not None and prev_snapshot.corrupt_recovered:
        report["corrupt_recovered"] = True
        report["warning"] = prev_snapshot.warning
    return report


def evaluate_since_last(
    items: Sequence[Any],
    *,
    dry_run: bool = False,
    state_file: Optional[str] = None,
    now_epoch: Optional[float] = None,
) -> Dict[str, Any]:
    """讀取前次快照、計算狀態轉移，並在非 --dry-run 時原子更新 0o600 狀態快照。"""
    eff_now = _sanitize_epoch(time.time() if now_epoch is None else now_epoch)
    prev = load_state_snapshot(state_file=state_file)
    report = compute_state_diff(prev, items, now_epoch=eff_now)
    if not dry_run:
        save_state_snapshot(items, state_file=state_file, now_epoch=eff_now)
        report["snapshot_updated"] = True
    return report


def _clean_single_line(text: str, max_len: int = 48) -> str:
    cleaned = _CONTROL_CHARS_RE.sub(" ", text or "")
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    if len(cleaned) > max_len:
        cleaned = cleaned[: max(1, max_len - 1)] + "…"
    return cleaned


def _escape_md_cell(text: str, max_len: int = 48) -> str:
    cleaned = _clean_single_line(text, max_len=max_len)
    return (
        cleaned.replace("\\", "\\\\")
        .replace("|", "\\|")
        .replace("[", "(")
        .replace("]", ")")
        .replace("`", "'")
    )


def _format_session_link(cid: str, title: str, *, fallback_note: str = "") -> str:
    clean_cid = _CONTROL_CHARS_RE.sub("", cid or "").strip()
    encoded_cid = urllib.parse.quote(clean_cid, safe="-._~")
    if title:
        safe_label = _escape_md_cell(title, max_len=44)
        if encoded_cid:
            return f"[{safe_label}](conversation://{encoded_cid})"
        return safe_label
    note = _escape_md_cell(fallback_note, max_len=44) if fallback_note else "session"
    if encoded_cid:
        return f"[{note}](conversation://{encoded_cid})"
    return note


def _format_transition_badge(entry: Dict[str, Any]) -> str:
    trans = str(entry.get("transition") or "")
    if trans == "NEW":
        curr = _escape_md_cell(str(entry.get("curr_category") or ""), max_len=28)
        return f"`NEW` (`{curr}`)" if curr else "`NEW`"
    if trans == "DISAPPEARED_OR_ARCHIVED":
        prev = _escape_md_cell(str(entry.get("prev_category") or ""), max_len=28)
        return f"`DISAPPEARED_OR_ARCHIVED` (was `{prev}`)" if prev else "`DISAPPEARED_OR_ARCHIVED`"
    if trans in HIGHLIGHT_TRANSITIONS:
        return f"**`{trans}`**"
    return f"`{trans}`"


def _format_steps_delta(entry: Dict[str, Any]) -> str:
    prev_steps = entry.get("prev_step_count")
    curr_steps = entry.get("curr_step_count")
    if prev_steps is None and curr_steps is not None:
        return str(curr_steps)
    if prev_steps is not None and curr_steps is None:
        return f"{prev_steps} -> -"
    if prev_steps == curr_steps:
        return str(curr_steps if curr_steps is not None else 0)
    return f"{prev_steps} -> {curr_steps}"


def format_since_last_markdown(report: Dict[str, Any], *, dry_run: bool = False) -> str:
    """將 --since-last 比對結果渲染為精簡 Markdown 區塊，置於主表上方供操作者一眼掌握狀態轉移。"""
    has_prev = bool(report.get("has_previous"))
    transitions: List[Dict[str, Any]] = list(report.get("transitions") or [])
    dry_note = " | dry-run: snapshot unchanged" if dry_run else ""

    if not has_prev:
        baseline_n = int(report.get("baseline_count") or 0)
        lines = [f"### State Transitions Since Last Scan (baseline initialized{dry_note})"]
        if report.get("corrupt_recovered"):
            lines.append("- 前次快照格式損毀，已安全略過並重新建立基準。")
        if dry_run:
            lines.append(f"- 尚無前次快照（目前共 {baseline_n} 筆活躍葉節點；`--dry-run` 未寫入磁碟）。")
        else:
            lines.append(f"- 已建立初始狀態快照（記錄 {baseline_n} 筆活躍葉節點），下次執行 `--since-last` 將顯示狀態變化。")
        return "\n".join(lines)

    lines = [f"### State Transitions Since Last Scan ({len(transitions)} transition(s){dry_note})"]
    if not transitions:
        lines.append("- 與前次快照相比無狀態變化。")
        return "\n".join(lines)

    lines.append("| ID | Transition | Project | Steps | Session |")
    lines.append("| --- | --- | --- | ---: | --- |")
    for tr in transitions:
        raw_cid = str(tr.get("cid") or "")
        short_id = _escape_md_cell(raw_cid[:8], max_len=12) or "-"
        badge = _format_transition_badge(tr)
        proj = _escape_md_cell(str(tr.get("project_name") or tr.get("project_id") or "-"), max_len=18) or "-"
        steps_str = _format_steps_delta(tr)
        fallback = f"was {tr.get('prev_category')}" if tr.get("kind") == "DISAPPEARED_OR_ARCHIVED" else raw_cid[:8]
        session_cell = _format_session_link(raw_cid, str(tr.get("title") or ""), fallback_note=fallback)
        lines.append(f"| `{short_id}` | {badge} | `{proj}` | {steps_str} | {session_cell} |")
    return "\n".join(lines)


def inject_mobile_since_last(mobile_brief: str, report: Dict[str, Any], *, max_lines: int = 15) -> str:
    """在不突破 --mobile <= 15 行硬上限的前提下，將狀態轉移摘要嵌入首行標題列。"""
    lines = (mobile_brief or "").splitlines()
    if not lines:
        return mobile_brief
    if not report.get("has_previous"):
        delta_tag = "Δbaseline"
    else:
        cnt = int(report.get("transition_count") or 0)
        delta_tag = f"Δ{cnt}"
    lines[0] = f"{lines[0]} · {delta_tag}"
    return "\n".join(lines[:max_lines])


def _summarize_category_counts(items: Sequence[Any]) -> Dict[str, int]:
    buckets = {
        "RUNNING": 0,
        "PAUSED_UNSTARTED": 0,
        "PAUSED_INTERRUPTED": 0,
        "PAUSED_PENDING_RELAY": 0,
        "WAITING_USER": 0,
        "BLOCKED_GATE": 0,
        "DONE": 0,
    }
    for it in items:
        cat = it.get("category", "") if isinstance(it, dict) else getattr(it, "category", "")
        if isinstance(cat, str) and cat:
            buckets[cat] = buckets.get(cat, 0) + 1
    return buckets


def format_watch_tick_markdown(
    *,
    iteration: int,
    iso_ts: str,
    elapsed_ms: float,
    counts: Dict[str, int],
    diff_report: Dict[str, Any],
    mobile: bool = False,
) -> str:
    """渲染 --watch 單輪輸出：無變化時僅輸出一行靜默心跳，有變化時僅聚焦列出轉移項目。"""
    paused_cnt = (
        counts.get("PAUSED_UNSTARTED", 0)
        + counts.get("PAUSED_INTERRUPTED", 0)
        + counts.get("PAUSED_PENDING_RELAY", 0)
    )
    summary_tail = (
        f"running={counts.get('RUNNING', 0)}, "
        f"paused={paused_cnt}, "
        f"gate={counts.get('BLOCKED_GATE', 0)}, "
        f"waiting={counts.get('WAITING_USER', 0)}, "
        f"done={counts.get('DONE', 0)}"
    )
    transitions: List[Dict[str, Any]] = list(diff_report.get("transitions") or [])
    has_prev = bool(diff_report.get("has_previous"))

    if not has_prev:
        leaves = sum(counts.values())
        return f"[Radar Watch #{iteration} {iso_ts} | {elapsed_ms:.0f} ms] baseline: leaves={leaves} ({summary_tail})"

    if not transitions:
        return f"[Radar Watch #{iteration} {iso_ts} | {elapsed_ms:.0f} ms] heartbeat: no transitions ({summary_tail})"

    lines = [f"### [Radar Watch #{iteration} {iso_ts} | {elapsed_ms:.0f} ms] {len(transitions)} transition(s) ({summary_tail})"]
    visible_transitions = transitions
    overflow = 0
    if mobile and len(transitions) > 14:
        # 搭配 --mobile 時維持單輪 <= 15 行契約，保留高優先權轉移並折疊尾端長尾
        visible_transitions = transitions[:13]
        overflow = len(transitions) - 13

    for tr in visible_transitions:
        raw_cid = str(tr.get("cid") or "")
        short_id = _escape_md_cell(raw_cid[:8], max_len=12) or "-"
        badge = _format_transition_badge(tr)
        proj = _escape_md_cell(str(tr.get("project_name") or tr.get("project_id") or "-"), max_len=18) or "-"
        steps_str = _format_steps_delta(tr)
        fallback = f"was {tr.get('prev_category')}" if tr.get("kind") == "DISAPPEARED_OR_ARCHIVED" else raw_cid[:8]
        session_link = _format_session_link(raw_cid, str(tr.get("title") or ""), fallback_note=fallback)
        lines.append(f"- `{short_id}` {badge} (`{proj}`, steps {steps_str}) — {session_link}")
    if overflow > 0:
        lines.append(f"- … (+{overflow} more transitions)")
    return "\n".join(lines)


def run_watch_loop(
    *,
    watch_seconds: float,
    max_iterations: int = 0,
    since_last: bool = False,
    dry_run: bool = False,
    json_output: bool = False,
    mobile: bool = False,
    scan_fn: Callable[[], Tuple[Sequence[Any], Dict[str, int], float]],
    state_file: Optional[str] = None,
    sleep_fn: Optional[Callable[[float], None]] = None,
    now_fn: Optional[Callable[[], float]] = None,
    out_stream: Any = None,
    err_stream: Any = None,
) -> int:
    """
    執行唯讀週期掃描迴圈：
    - 預設僅在記憶體維護前次快照（100% 零磁碟寫入）；若同時指定 --since-last 才同步讀寫磁碟快照（--dry-run 例外）。
    - --json 模式嚴格逐行輸出單行 NDJSON（每輪一行並立即 flush），確保串流消費者可即時解析。
    - 捕捉 KeyboardInterrupt 乾淨結束並回傳 exit code 0，不在 stdout 混入非 JSON 雜訊。
    """
    out = sys.stdout if out_stream is None else out_stream
    err = sys.stderr if err_stream is None else err_stream
    # 執行期動態解析 time.sleep / time.time，避免預設參數在函式定義期綁死舊參照而使 mock.patch 失效
    eff_sleep = time.sleep if sleep_fn is None else sleep_fn
    eff_now = time.time if now_fn is None else now_fn

    prev_snapshot: Optional[LoadedSnapshot] = None
    if since_last:
        try:
            prev_snapshot = load_state_snapshot(state_file=state_file)
        except SnapshotStateError as exc:
            if json_output:
                print(
                    json.dumps({"ok": False, "mode": "watch", "error_code": exc.code, "detail": exc.detail}, ensure_ascii=False),
                    file=out,
                    flush=True,
                )
            else:
                print(f"ERROR [{exc.code}]: {exc.detail}", file=err, flush=True)
            return 1

    iteration = 0
    try:
        while True:
            iteration += 1
            try:
                items, stats, elapsed_ms = scan_fn()
            except Exception as exc:
                code = getattr(exc, "code", "")
                detail = getattr(exc, "detail", str(exc))
                if code:
                    if json_output:
                        print(
                            json.dumps(
                                {
                                    "ok": False,
                                    "mode": "watch",
                                    "iteration": iteration,
                                    "error_code": str(code),
                                    "detail": str(detail),
                                },
                                ensure_ascii=False,
                            ),
                            file=out,
                            flush=True,
                        )
                    else:
                        print(f"ERROR [{code}]: {detail}", file=err, flush=True)
                    # 對齊單次掃描：匯出檔案安全檢查失敗（EXPORT_HTML_FAILED）回傳 2，Loopback RPC 連線錯誤維持回傳 3
                    return 2 if str(code) == "EXPORT_HTML_FAILED" else 3
                raise

            tick_epoch = _sanitize_epoch(eff_now())
            try:
                iso_ts = datetime.fromtimestamp(tick_epoch, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            except (OSError, OverflowError, ValueError):
                iso_ts = "1970-01-01T00:00:00Z"
            diff_report = compute_state_diff(prev_snapshot, items, now_epoch=tick_epoch)

            if since_last and not dry_run:
                try:
                    save_state_snapshot(items, state_file=state_file, now_epoch=tick_epoch)
                    diff_report["snapshot_updated"] = True
                except SnapshotStateError as exc:
                    if json_output:
                        print(
                            json.dumps(
                                {
                                    "ok": False,
                                    "mode": "watch",
                                    "iteration": iteration,
                                    "error_code": exc.code,
                                    "detail": exc.detail,
                                },
                                ensure_ascii=False,
                            ),
                            file=out,
                            flush=True,
                        )
                    else:
                        print(f"ERROR [{exc.code}]: {exc.detail}", file=err, flush=True)
                    return 1

            curr_records = build_snapshot_records(items)
            prev_snapshot = LoadedSnapshot(records=curr_records, updated_epoch=tick_epoch, has_previous=True)
            counts = _summarize_category_counts(items)
            transitions = diff_report["transitions"]

            if json_output:
                ndjson_record: Dict[str, Any] = {
                    "ok": True,
                    "mode": "watch",
                    "iteration": iteration,
                    "timestamp": iso_ts,
                    "elapsed_ms": round(float(elapsed_ms), 1),
                    "event": "transitions" if transitions else "heartbeat",
                    "has_previous": diff_report["has_previous"],
                    "stats": {**dict(stats), "leaves": len(items)},
                    "counts": counts,
                    "transition_count": diff_report["transition_count"],
                    "counts_by_transition": diff_report["counts_by_transition"],
                    "transitions": transitions,
                }
                if since_last:
                    ndjson_record["snapshot_updated"] = diff_report["snapshot_updated"]
                if diff_report.get("corrupt_recovered"):
                    ndjson_record["corrupt_recovered"] = True
                    ndjson_record["warning"] = diff_report.get("warning", "")
                print(json.dumps(ndjson_record, ensure_ascii=False), file=out, flush=True)
            else:
                md_tick = format_watch_tick_markdown(
                    iteration=iteration,
                    iso_ts=iso_ts,
                    elapsed_ms=elapsed_ms,
                    counts=counts,
                    diff_report=diff_report,
                    mobile=mobile,
                )
                print(md_tick, file=out, flush=True)

            if max_iterations > 0 and iteration >= max_iterations:
                return 0
            eff_sleep(watch_seconds)
    except KeyboardInterrupt:
        try:
            out.flush()
        except Exception:
            pass
        return 0
