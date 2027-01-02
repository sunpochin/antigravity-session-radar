#!/usr/bin/env python3
"""
檔案用途：提供零個資（Zero-PII）本機營運指標記錄與 --stats 統計報表（掃描延遲 p50/p95、續跑恢復數、舊父對話封存數、防撞鎖攔截數與推估省下之多輪探索 Tokens）。
設計邊界：僅依賴 Python 3.9+ 標準函式庫、嚴格白名單欄位（絕不記錄 CID／標題／提示詞／工作區路徑）、0o600 權限與雙重上限輪替（2,000 筆 / 512 KB），且任何寫入失敗均靜默降級不中斷主流程。
"""

from __future__ import annotations

import errno
import json
import math
import os
import stat
import sys
import tempfile
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple

try:
    import fcntl  # type: ignore[import-not-found]
except ImportError:
    fcntl = None  # type: ignore[assignment]

try:
    import msvcrt  # type: ignore[import-not-found]
except ImportError:
    msvcrt = None  # type: ignore[assignment]

DEFAULT_TELEMETRY_PATH = "~/.antigravity-anchors/.radar-telemetry.jsonl"
ENV_TELEMETRY_FILE = "AGY_SESSION_RADAR_TELEMETRY_FILE"
ENV_NO_TELEMETRY = "AGY_SESSION_RADAR_NO_TELEMETRY"

MAX_TELEMETRY_EVENTS = 2000
MAX_TELEMETRY_BYTES = 512 * 1024
DEFAULT_STATS_DAYS = 7.0
FUTURE_SKEW_TOLERANCE_SEC = 300.0

ALLOWED_ACTIONS: Tuple[str, ...] = (
    "scan",
    "resume",
    "archive_superseded",
    "archive_after_stop",
)
ALLOWED_CATEGORIES: Tuple[str, ...] = (
    "RUNNING",
    "PAUSED_UNSTARTED",
    "PAUSED_INTERRUPTED",
    "PAUSED_PENDING_RELAY",
    "WAITING_USER",
    "BLOCKED_GATE",
    "DONE",
)
ALLOWED_EVENT_KEYS = frozenset(
    {
        "epoch",
        "action",
        "elapsed_ms",
        "category_counts",
        "resumed_count",
        "archived_count",
        "guardrail_skip_count",
    }
)

# 對應 TECHNICAL.md 第 1 節多輪探索累積公式 sum_{t=1..T}(C_0 + t * dC)：
# 在 35 輪實測規模（T=35）下推估為 5,124,000 tokens（約 5.12M），並以單次上限 80 輪防止極端值溢位。
MODELED_BASE_TURN_TOKENS = 67200
MODELED_INCREMENTAL_TURN_TOKENS = 4400
MAX_MODELED_TURNS_PER_PASS = 80

_DISABLED_TRUTHY_VALUES = frozenset({"1", "true", "yes", "on"})
_INITIAL_REAL_HOME = os.path.realpath(os.path.expanduser("~"))


def is_telemetry_disabled(*, dry_run: bool = False) -> bool:
    """當處於 --dry-run 或環境變數顯式停用時，跳過所有磁碟建立與寫入動作。"""
    if dry_run:
        return True
    raw = os.getenv(ENV_NO_TELEMETRY, "").strip().lower()
    return raw in _DISABLED_TRUTHY_VALUES


def resolve_telemetry_path(telemetry_file: Optional[str] = None) -> str:
    """依序解析顯式參數、AGY_SESSION_RADAR_TELEMETRY_FILE 與預設錨點目錄路徑。"""
    if telemetry_file is not None and telemetry_file.strip():
        return os.path.normpath(os.path.expanduser(telemetry_file.strip()))
    env_override = os.getenv(ENV_TELEMETRY_FILE, "").strip()
    if env_override:
        return os.path.normpath(os.path.expanduser(env_override))
    return os.path.normpath(os.path.expanduser(DEFAULT_TELEMETRY_PATH))


def _should_skip_unisolated_unittest_write(telemetry_file: Optional[str]) -> bool:
    """
    防止既有單元測試在同行程直接呼叫 resume_paused.main() 時把合成假資料寫入開發者真實家目錄；
    若測試已指定 telemetry_file、設定 AGY_SESSION_RADAR_TELEMETRY_FILE 或重導向 HOME，則正常寫入。
    """
    if telemetry_file is not None and telemetry_file.strip():
        return False
    if os.getenv(ENV_TELEMETRY_FILE, "").strip():
        return False
    if "unittest" not in sys.modules:
        return False
    return os.path.realpath(os.path.expanduser("~")) == _INITIAL_REAL_HOME


def _require_nonneg_int(value: Any, field_name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"{field_name} must be a non-negative integer")
    return int(value)


def count_categories(items: Sequence[Any]) -> Dict[str, int]:
    """僅統計白名單六態/七分類計數，任何非預期字串一律丟棄以確保零個資外洩。"""
    counts: Dict[str, int] = {}
    allowed_set = set(ALLOWED_CATEGORIES)
    for item in items:
        cat = item.get("category") if isinstance(item, dict) else getattr(item, "category", "")
        if isinstance(cat, str) and cat in allowed_set:
            counts[cat] = counts.get(cat, 0) + 1
    return counts


def build_telemetry_event(
    action: str,
    *,
    elapsed_ms: float,
    category_counts: Optional[Dict[str, int]] = None,
    resumed_count: int = 0,
    archived_count: int = 0,
    guardrail_skip_count: int = 0,
    epoch: Optional[float] = None,
) -> Dict[str, Any]:
    """以嚴格白名單建構單筆指標事件，從源頭阻絕 CID、標題、提示詞或路徑進入序列化物件。"""
    if action not in ALLOWED_ACTIONS:
        raise ValueError(f"Unsupported telemetry action: {action!r}")

    ts = time.time() if epoch is None else epoch
    if isinstance(ts, bool) or not isinstance(ts, (int, float)) or not math.isfinite(ts) or ts <= 0.0:
        raise ValueError("epoch must be a positive finite number")

    if isinstance(elapsed_ms, bool) or not isinstance(elapsed_ms, (int, float)) or not math.isfinite(elapsed_ms):
        raise ValueError("elapsed_ms must be a finite number")
    clean_elapsed = round(max(0.0, float(elapsed_ms)), 2)

    clean_cats: Dict[str, int] = {}
    if category_counts is not None:
        if not isinstance(category_counts, dict):
            raise ValueError("category_counts must be a dict")
        # 僅走訪固定白名單鍵，忽略任何外部傳入的未知鍵名，徹底消除鍵名夾帶路徑或 CID 的風險
        for cat in ALLOWED_CATEGORIES:
            if cat in category_counts:
                cnt = _require_nonneg_int(category_counts[cat], f"category_counts[{cat}]")
                if cnt > 0:
                    clean_cats[cat] = cnt

    event: Dict[str, Any] = {
        "epoch": round(float(ts), 3),
        "action": action,
        "elapsed_ms": clean_elapsed,
        "category_counts": clean_cats,
        "resumed_count": _require_nonneg_int(resumed_count, "resumed_count"),
        "archived_count": _require_nonneg_int(archived_count, "archived_count"),
        "guardrail_skip_count": _require_nonneg_int(guardrail_skip_count, "guardrail_skip_count"),
    }
    if set(event.keys()) != ALLOWED_EVENT_KEYS:
        raise AssertionError("Telemetry schema invariant violated")
    return event


def parse_telemetry_event(raw_line: str) -> Optional[Dict[str, Any]]:
    """解析並驗證磁碟上的單行 JSONL；凡夾帶未知欄位、非法型別或損毀內容一律拒絕並回傳 None。"""
    text = (raw_line or "").strip()
    if not text:
        return None
    try:
        obj = json.loads(text)
    except (ValueError, RecursionError):
        return None
    if not isinstance(obj, dict):
        return None
    # 若檔案遭混入任何白名單外欄位（例如手動塞入 cid 或 title），直接拒絕並於下次輪替時清除
    if not set(obj.keys()).issubset(ALLOWED_EVENT_KEYS):
        return None
    if not {"epoch", "action", "elapsed_ms"}.issubset(obj.keys()):
        return None

    raw_cats = obj.get("category_counts", {})
    if not isinstance(raw_cats, dict):
        return None
    if not set(raw_cats.keys()).issubset(ALLOWED_CATEGORIES):
        return None

    try:
        return build_telemetry_event(
            str(obj["action"]),
            elapsed_ms=obj["elapsed_ms"],
            category_counts=raw_cats,
            resumed_count=obj.get("resumed_count", 0),
            archived_count=obj.get("archived_count", 0),
            guardrail_skip_count=obj.get("guardrail_skip_count", 0),
            epoch=obj["epoch"],
        )
    except (TypeError, ValueError):
        return None


def _encode_event_line(event: Dict[str, Any]) -> bytes:
    return (json.dumps(event, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")


def _verify_safe_regular_file_or_absent(path: str) -> Optional[os.stat_result]:
    """用 lstat 拒絕符號連結、FIFO、目錄與非本人持有的檔案，防止透過 symlink 覆寫任意檔案或阻塞讀取。"""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(st.st_mode):
        raise PermissionError(f"Refusing non-regular telemetry path: {path}")
    if hasattr(os, "getuid") and st.st_uid != os.getuid():
        raise PermissionError(f"Refusing telemetry file owned by another uid: {path}")
    return st


def _enforce_0600_fd(fd: int, fallback_path: str) -> None:
    """強制驗證開啟後之 fd 為本人持有的一般檔案並收緊權限為 0o600，阻絕 lstat->open 間之置換競爭。"""
    fst = os.fstat(fd)
    if not stat.S_ISREG(fst.st_mode):
        raise PermissionError(f"Opened descriptor is not a regular file: {fallback_path}")
    if hasattr(os, "getuid") and fst.st_uid != os.getuid():
        raise PermissionError(f"Opened descriptor owned by another uid: {fallback_path}")
    if (fst.st_mode & 0o777) != 0o600:
        if hasattr(os, "fchmod"):
            os.fchmod(fd, 0o600)
        else:
            os.chmod(fallback_path, 0o600)


def _acquire_lock_bounded(fd: int, timeout_sec: float = 0.25) -> bool:
    """以有界非阻塞重試取得跨行程檔案鎖，避免背景封存與前景掃描同時寫入時互卡或損毀輪替。"""
    deadline = time.monotonic() + max(0.0, timeout_sec)
    while True:
        if fcntl is not None:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return True
            except BlockingIOError:
                pass
            except OSError as exc:
                if exc.errno not in (errno.EAGAIN, errno.EACCES, errno.EWOULDBLOCK):
                    return False
        elif msvcrt is not None and sys.platform == "win32":
            try:
                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)  # type: ignore[attr-defined]
                return True
            except OSError:
                pass
        else:
            return False

        if time.monotonic() >= deadline:
            return False
        time.sleep(0.005)


def _release_lock_fd(fd: int) -> None:
    if fcntl is not None:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        except OSError:
            pass
    elif msvcrt is not None and sys.platform == "win32":
        try:
            os.lseek(fd, 0, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)  # type: ignore[attr-defined]
        except OSError:
            pass


def _write_all_bytes(fd: int, payload: bytes) -> None:
    view = memoryview(payload)
    written = 0
    while written < len(payload):
        n = os.write(fd, view[written:])
        if n <= 0:
            raise OSError("short write on telemetry file")
        written += n


def _read_bounded_tail(path: str, max_read_bytes: int) -> Tuple[bytes, bool]:
    """
    最多讀取尾端 max_read_bytes 位元組，防止異常超大檔案撐爆記憶體；
    回傳 (bytes_slice, truncated_head)，若從檔案中段切入則自動捨棄第一段殘缺行。
    """
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(path, flags)
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            raise PermissionError("Telemetry target is not a regular file")
        if hasattr(os, "getuid") and fst.st_uid != os.getuid():
            raise PermissionError("Telemetry target owned by another uid")
        size = fst.st_size
        if size <= 0:
            return b"", False
        offset = max(0, size - max_read_bytes)
        if offset > 0:
            os.lseek(fd, offset, os.SEEK_SET)
        chunks: List[bytes] = []
        remaining = size - offset
        while remaining > 0:
            chunk = os.read(fd, min(65536, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        raw = b"".join(chunks)
        if offset > 0:
            # 從中段 seek 切入時，第一個換行符號之前可能是半截 UTF-8 或半截 JSON，必須整段捨棄
            nl_idx = raw.find(b"\n")
            if nl_idx == -1:
                return b"", True
            return raw[nl_idx + 1 :], True
        return raw, False
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


def record_event(
    action: str,
    *,
    elapsed_ms: float,
    category_counts: Optional[Dict[str, int]] = None,
    resumed_count: int = 0,
    archived_count: int = 0,
    guardrail_skip_count: int = 0,
    epoch: Optional[float] = None,
    dry_run: bool = False,
    telemetry_file: Optional[str] = None,
    max_events: int = MAX_TELEMETRY_EVENTS,
    max_bytes: int = MAX_TELEMETRY_BYTES,
) -> bool:
    """
    以 best-effort fail-safe 方式寫入單筆零個資營運指標：
    任何檔案系統權限錯誤、磁碟滿載或鎖衝突皆靜默回傳 False，絕不拋出例外影響 --scan / --resume / --archive-*。
    """
    try:
        if is_telemetry_disabled(dry_run=dry_run):
            return False
        if _should_skip_unisolated_unittest_write(telemetry_file):
            return False
        if max_events <= 0 or max_bytes <= 0:
            return False

        event = build_telemetry_event(
            action,
            elapsed_ms=elapsed_ms,
            category_counts=category_counts,
            resumed_count=resumed_count,
            archived_count=archived_count,
            guardrail_skip_count=guardrail_skip_count,
            epoch=epoch,
        )
        new_line = _encode_event_line(event)
        if len(new_line) > max_bytes:
            return False

        target_path = resolve_telemetry_path(telemetry_file)
        # 建立父目錄或 .lock 伴隨檔前先預檢目標非符號連結／非目錄／非他人檔案，避免非法目標留下空鎖檔殘留
        _verify_safe_regular_file_or_absent(target_path)
        parent_dir = os.path.dirname(os.path.abspath(target_path))
        if parent_dir:
            parent_existed = os.path.exists(parent_dir)
            os.makedirs(parent_dir, mode=0o700, exist_ok=True)
            if not parent_existed:
                try:
                    pst = os.lstat(parent_dir)
                    if stat.S_ISDIR(pst.st_mode) and (not hasattr(os, "getuid") or pst.st_uid == os.getuid()):
                        os.chmod(parent_dir, 0o700)
                except OSError:
                    pass

        lock_path = f"{target_path}.lock"
        _verify_safe_regular_file_or_absent(lock_path)
        safe_open_flags = getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        lock_fd = os.open(lock_path, os.O_CREAT | os.O_RDWR | safe_open_flags, 0o600)
        locked = False
        try:
            _enforce_0600_fd(lock_fd, lock_path)
            locked = _acquire_lock_bounded(lock_fd)
            if not locked:
                return False

            st = _verify_safe_regular_file_or_absent(target_path)
            if st is None or st.st_size == 0:
                # 不於 os.open 直接帶 O_TRUNC，先以 fstat 驗明本人一般檔案後再 ftruncate，消除 lstat->open 截斷競爭
                fd = os.open(
                    target_path,
                    os.O_CREAT | os.O_RDWR | safe_open_flags,
                    0o600,
                )
                try:
                    _enforce_0600_fd(fd, target_path)
                    os.ftruncate(fd, 0)
                    os.lseek(fd, 0, os.SEEK_SET)
                    _write_all_bytes(fd, new_line)
                finally:
                    os.close(fd)
                return True

            max_read = max(max_bytes * 2, 64 * 1024)
            raw_existing, truncated_head = _read_bounded_tail(target_path, max_read)

            # 快速路徑：檔案未超界、尾端以換行完整收尾且最後一筆紀錄合法時，以 O(1) 檢查原地 O_APPEND，免去全檔逐行重解析
            if (
                not truncated_head
                and raw_existing.endswith(b"\n")
                and (st.st_size + len(new_line)) <= max_bytes
            ):
                line_count = raw_existing.count(b"\n")
                prev_nl = raw_existing.rfind(b"\n", 0, len(raw_existing) - 1)
                last_raw = raw_existing[prev_nl + 1 : -1]
                if (
                    line_count > 0
                    and (line_count + 1) <= max_events
                    and parse_telemetry_event(last_raw.decode("utf-8", errors="replace")) is not None
                ):
                    fd = os.open(
                        target_path,
                        os.O_WRONLY | os.O_APPEND | safe_open_flags,
                        0o600,
                    )
                    try:
                        _enforce_0600_fd(fd, target_path)
                        _write_all_bytes(fd, new_line)
                    finally:
                        os.close(fd)
                    return True

            # 輪替與自我修復路徑：過濾損毀/殘缺行後保留最新尾端，同時滿足筆數上限與位元組上限
            valid_encoded: List[bytes] = []
            for raw_ln in raw_existing.splitlines():
                parsed = parse_telemetry_event(raw_ln.decode("utf-8", errors="replace"))
                if parsed is not None:
                    enc = _encode_event_line(parsed)
                    if len(enc) <= max_bytes:
                        valid_encoded.append(enc)
            valid_encoded.append(new_line)

            if len(valid_encoded) > max_events:
                valid_encoded = valid_encoded[-max_events:]

            total_bytes = sum(len(x) for x in valid_encoded)
            drop_idx = 0
            while drop_idx < len(valid_encoded) and total_bytes > max_bytes:
                total_bytes -= len(valid_encoded[drop_idx])
                drop_idx += 1
            if drop_idx > 0:
                valid_encoded = valid_encoded[drop_idx:]

            tmp_fd, tmp_path = tempfile.mkstemp(
                prefix=".radar-telemetry-",
                suffix=".tmp",
                dir=parent_dir or None,
            )
            try:
                _enforce_0600_fd(tmp_fd, tmp_path)
                _write_all_bytes(tmp_fd, b"".join(valid_encoded))
                try:
                    os.fsync(tmp_fd)
                except OSError:
                    pass
                os.close(tmp_fd)
                tmp_fd = -1
                _verify_safe_regular_file_or_absent(target_path)
                os.replace(tmp_path, target_path)
                tmp_path = ""
            finally:
                if tmp_fd >= 0:
                    try:
                        os.close(tmp_fd)
                    except OSError:
                        pass
                if tmp_path:
                    try:
                        os.unlink(tmp_path)
                    except OSError:
                        pass
            return True
        finally:
            if locked:
                _release_lock_fd(lock_fd)
            try:
                os.close(lock_fd)
            except OSError:
                pass
    except Exception:
        return False


def record_from_scan(
    items: Sequence[Any],
    elapsed_ms: float,
    *,
    dry_run: bool = False,
    telemetry_file: Optional[str] = None,
    now_epoch: Optional[float] = None,
) -> bool:
    return record_event(
        "scan",
        elapsed_ms=elapsed_ms,
        category_counts=count_categories(items),
        epoch=now_epoch,
        dry_run=dry_run,
        telemetry_file=telemetry_file,
    )


def record_from_resume(
    items: Sequence[Any],
    results: Sequence[Dict[str, Any]],
    skipped: Sequence[Dict[str, Any]],
    elapsed_ms: float,
    *,
    dry_run: bool = False,
    telemetry_file: Optional[str] = None,
    now_epoch: Optional[float] = None,
) -> bool:
    resumed_ok = sum(1 for r in results if isinstance(r, dict) and r.get("ok"))
    archived_ok = sum(
        1 for r in results if isinstance(r, dict) and r.get("ok") and r.get("source_archived")
    )
    return record_event(
        "resume",
        elapsed_ms=elapsed_ms,
        category_counts=count_categories(items),
        resumed_count=resumed_ok,
        archived_count=archived_ok,
        guardrail_skip_count=len(skipped),
        epoch=now_epoch,
        dry_run=dry_run,
        telemetry_file=telemetry_file,
    )


def record_from_archive_superseded(
    archived_results: Sequence[Dict[str, Any]],
    elapsed_ms: float,
    *,
    dry_run: bool = False,
    telemetry_file: Optional[str] = None,
    now_epoch: Optional[float] = None,
) -> bool:
    archived_ok = sum(
        1
        for r in archived_results
        if isinstance(r, dict)
        and bool(r.get("ok"))
        and not bool(r.get("already_archived"))
        and not bool(r.get("dry_run"))
        and r.get("archived", True) is True
    )
    return record_event(
        "archive_superseded",
        elapsed_ms=elapsed_ms,
        archived_count=archived_ok,
        epoch=now_epoch,
        dry_run=dry_run,
        telemetry_file=telemetry_file,
    )


def record_from_archive_after_stop(
    worker_result: Dict[str, Any],
    elapsed_ms: float,
    *,
    dry_run: bool = False,
    telemetry_file: Optional[str] = None,
    now_epoch: Optional[float] = None,
) -> bool:
    # 父對話 Stop 與子對話 SessionStart 並發重疊時，archive_after_stop_worker 透過 ParentArchiveLock 序列化狀態轉換；
    # 僅真正完成未封存轉已封存（非 already_archived、非 dry_run）的那一個 worker 才計入 1 筆封存成功
    newly_archived = (
        1
        if isinstance(worker_result, dict)
        and bool(worker_result.get("ok"))
        and not bool(worker_result.get("already_archived"))
        and not bool(worker_result.get("dry_run"))
        and worker_result.get("archived", True) is True
        else 0
    )
    return record_event(
        "archive_after_stop",
        elapsed_ms=elapsed_ms,
        archived_count=newly_archived,
        epoch=now_epoch,
        dry_run=dry_run,
        telemetry_file=telemetry_file,
    )


_VALUE_TAKING_FLAGS = frozenset(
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
        "--watch",
        "--max-iterations",
        "--older-than-hours",
        "--explain",
    }
)


def normalize_cli_argv(argv: Optional[Sequence[str]]) -> List[str]:
    """將 `--stats-days -inf/-nan` 綁定為 `--stats-days=-inf`，避免 argparse 把負非有限字面值誤判為短旗標而跳過 JSON 錯誤格式。"""
    src = list(sys.argv[1:]) if argv is None else list(argv)
    out: List[str] = []
    idx = 0
    n = len(src)
    while idx < n:
        tok = src[idx]
        if tok == "--":
            out.extend(src[idx:])
            break
        if tok in _VALUE_TAKING_FLAGS and (idx + 1) < n:
            out.append(tok)
            out.append(src[idx + 1])
            idx += 2
            continue
        if tok == "--stats-days" and (idx + 1) < n and src[idx + 1].strip().lower() in {"-inf", "-infinity", "-nan"}:
            out.append(f"--stats-days={src[idx + 1]}")
            idx += 2
            continue
        out.append(tok)
        idx += 1
    return out


def parse_stats_days(raw_value: Any) -> float:
    """驗證 --stats-days：拒絕 bool、非數值字串、NaN/Inf、<= 0 或換算秒數溢位之輸入。"""
    if isinstance(raw_value, bool):
        raise ValueError("--stats-days must be a positive finite number.")
    if isinstance(raw_value, str):
        stripped = raw_value.strip()
        if not stripped:
            raise ValueError("--stats-days must be a positive finite number.")
        try:
            days = float(stripped)
        except ValueError as exc:
            raise ValueError("--stats-days must be a positive finite number.") from exc
    elif isinstance(raw_value, (int, float)):
        days = float(raw_value)
    else:
        raise ValueError("--stats-days must be a positive finite number.")

    if not math.isfinite(days) or days <= 0.0 or not math.isfinite(days * 86400.0):
        raise ValueError("--stats-days must be a positive finite number.")
    return days


def _percentile_sorted(sorted_values: Sequence[float], quantile: float) -> float:
    """對已排序樣本計算線性內插百分位數（樣本為空回傳 0.0，單一樣本回傳該值）。"""
    n = len(sorted_values)
    if n == 0:
        return 0.0
    if n == 1:
        return round(float(sorted_values[0]), 2)
    pos = (n - 1) * max(0.0, min(1.0, quantile))
    lo = int(math.floor(pos))
    hi = int(math.ceil(pos))
    if lo == hi:
        return round(float(sorted_values[lo]), 2)
    frac = pos - lo
    interp = sorted_values[lo] + (sorted_values[hi] - sorted_values[lo]) * frac
    return round(float(interp), 2)


def estimate_avoided_discovery_tokens(active_leaf_count: int) -> int:
    """
    依 TECHNICAL.md 第 1 節累積上下文模型推估單次確定性探索省下的多輪 LLM 輸入 Tokens：
    T = clamp(active_leaf_count, 1, 80)，Avoided = T * C_0 + T*(T+1)/2 * dC。
    """
    turns = max(1, min(int(active_leaf_count), MAX_MODELED_TURNS_PER_PASS))
    return int(
        turns * MODELED_BASE_TURN_TOKENS
        + (turns * (turns + 1) // 2) * MODELED_INCREMENTAL_TURN_TOKENS
    )


def summarize_telemetry(
    telemetry_file: Optional[str] = None,
    *,
    days: float = DEFAULT_STATS_DAYS,
    now_epoch: Optional[float] = None,
) -> Dict[str, Any]:
    """讀取本機營運指標並彙整指定時間視窗內之實測延遲、恢復/封存/攔截計數與推估省下之探索 Tokens。"""
    window_days = parse_stats_days(days)
    now = time.time() if now_epoch is None else now_epoch
    if isinstance(now, bool) or not isinstance(now, (int, float)) or not math.isfinite(now):
        raise ValueError("now_epoch must be a finite number.")

    cutoff_epoch = float(now) - (window_days * 86400.0)
    max_epoch = float(now) + FUTURE_SKEW_TOLERANCE_SEC

    target_path = resolve_telemetry_path(telemetry_file)
    file_exists = False
    events: List[Dict[str, Any]] = []
    try:
        st = _verify_safe_regular_file_or_absent(target_path)
        if st is not None:
            file_exists = True
            raw_bytes, _ = _read_bounded_tail(target_path, max(MAX_TELEMETRY_BYTES * 4, 2 * 1024 * 1024))
            for raw_ln in raw_bytes.splitlines():
                ev = parse_telemetry_event(raw_ln.decode("utf-8", errors="replace"))
                if ev is None:
                    continue
                if cutoff_epoch <= ev["epoch"] <= max_epoch:
                    events.append(ev)
    except OSError:
        # 檔案損毀、權限不符或為符號連結時安全退回空統計，不拋出例外亦不外洩路徑細節
        file_exists = False
        events = []

    action_counts: Dict[str, int] = {act: 0 for act in ALLOWED_ACTIONS}
    category_totals: Dict[str, int] = {cat: 0 for cat in ALLOWED_CATEGORIES}
    scan_latencies: List[float] = []
    paused_recovered = 0
    superseded_archived = 0
    guardrail_saves = 0
    discovery_passes = 0
    avoided_tokens = 0

    for ev in events:
        act = ev["action"]
        action_counts[act] = action_counts.get(act, 0) + 1
        paused_recovered += ev["resumed_count"]
        superseded_archived += ev["archived_count"]
        guardrail_saves += ev["guardrail_skip_count"]

        ev_cats = ev["category_counts"]
        ev_session_total = 0
        for cat, cnt in ev_cats.items():
            if cat in category_totals:
                category_totals[cat] += cnt
                ev_session_total += cnt

        if act == "scan":
            scan_latencies.append(float(ev["elapsed_ms"]))
        if act in ("scan", "resume"):
            discovery_passes += 1
            avoided_tokens += estimate_avoided_discovery_tokens(ev_session_total)

    scan_latencies.sort()
    p50 = _percentile_sorted(scan_latencies, 0.50)
    p95 = _percentile_sorted(scan_latencies, 0.95)
    min_lat = round(scan_latencies[0], 2) if scan_latencies else 0.0
    max_lat = round(scan_latencies[-1], 2) if scan_latencies else 0.0

    return {
        "ok": True,
        "window_days": window_days,
        "telemetry_enabled": not is_telemetry_disabled(dry_run=False),
        "telemetry_file_exists": file_exists,
        "total_events": len(events),
        "total_scans": action_counts["scan"],
        "discovery_passes": discovery_passes,
        "action_counts": action_counts,
        "scan_latency_ms": {
            "count": len(scan_latencies),
            "p50": p50,
            "p95": p95,
            "min": min_lat,
            "max": max_lat,
        },
        "scan_latency_p50_ms": p50,
        "scan_latency_p95_ms": p95,
        "paused_sessions_recovered": paused_recovered,
        "superseded_parents_archived": superseded_archived,
        "guardrail_saves": guardrail_saves,
        "estimated_discovery_tokens_avoided": avoided_tokens,
        "category_totals": category_totals,
    }


def _format_compact_tokens(tokens: int) -> str:
    if tokens >= 1_000_000:
        return f"~{tokens / 1_000_000:.2f}M"
    if tokens >= 1_000:
        return f"~{tokens / 1_000:.1f}K"
    return str(tokens)


def _format_days_label(days: float) -> str:
    if float(days).is_integer():
        return f"{int(days)}d"
    return f"{days:g}d"


def format_stats_markdown(summary: Dict[str, Any]) -> str:
    """輸出精簡且清楚區分「實測（Measured）」與「推估（Modeled）」之營運統計 Markdown。"""
    days_label = _format_days_label(float(summary.get("window_days", DEFAULT_STATS_DAYS)))
    total_scans = int(summary.get("total_scans", 0))
    total_events = int(summary.get("total_events", 0))
    act = summary.get("action_counts") or {}
    lat = summary.get("scan_latency_ms") or {}

    if total_scans > 0:
        lat_line = (
            f"p50 `{lat.get('p50', 0.0):.2f} ms` · p95 `{lat.get('p95', 0.0):.2f} ms` "
            f"(min `{lat.get('min', 0.0):.2f} ms`, max `{lat.get('max', 0.0):.2f} ms`)"
        )
    else:
        lat_line = "n/a (`0` scans recorded in window)"

    tokens = int(summary.get("estimated_discovery_tokens_avoided", 0))
    passes = int(summary.get("discovery_passes", 0))
    tok_compact = _format_compact_tokens(tokens)

    lines = [
        f"### Antigravity Session Radar — Local Operational Stats (Last {days_label})",
        (
            f"- **Total Scans**: `{total_scans}` "
            f"(total ops: `{total_events}` — scan=`{act.get('scan', 0)}`, "
            f"resume=`{act.get('resume', 0)}`, "
            f"archive_superseded=`{act.get('archive_superseded', 0)}`, "
            f"archive_after_stop=`{act.get('archive_after_stop', 0)}`)"
        ),
        f"- **Scan Latency (Measured)**: {lat_line}",
        f"- **Paused Sessions Recovered**: `{summary.get('paused_sessions_recovered', 0)}`",
        f"- **Superseded Parents Archived**: `{summary.get('superseded_parents_archived', 0)}`",
        f"- **Guardrail Collision / Lock Saves**: `{summary.get('guardrail_saves', 0)}`",
        (
            f"- **Est. Multi-Turn Discovery Tokens Avoided (Modeled)**: "
            f"`{tok_compact} tokens` (`{tokens:,}` tokens across `{passes}` discovery pass(es))"
        ),
    ]
    if not summary.get("telemetry_enabled", True):
        lines.append(f"> Note: Telemetry recording is currently disabled via `{ENV_NO_TELEMETRY}`.")
    return "\n".join(lines)


def handle_stats_cli(
    stats_days: float,
    *,
    as_json: bool = False,
    telemetry_file: Optional[str] = None,
    now_epoch: Optional[float] = None,
) -> int:
    summary = summarize_telemetry(telemetry_file, days=stats_days, now_epoch=now_epoch)
    if as_json:
        print(json.dumps(summary, ensure_ascii=False, indent=2))
    else:
        print(format_stats_markdown(summary))
    return 0
