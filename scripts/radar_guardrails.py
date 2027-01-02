#!/usr/bin/env python3
"""
檔案用途：提供工作目錄衝突防護（Worktree Collision Guard）、單來源視窗原子派發鎖（SourceDispatchLock）與單父對話封存轉換序列化鎖（ParentArchiveLock）。
設計邊界：僅依賴 Python 3.9+ 標準函式庫，跨平台支援 POSIX flock 與 Windows msvcrt，防止平行續跑踩踏同一工作區、重複派發或並發封存重複計數。
"""

from __future__ import annotations

from dataclasses import dataclass
import errno
import hashlib
import json
import math
import os
import re
import stat
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple
import unicodedata
import urllib.parse
import weakref

try:
    import fcntl  # type: ignore[import-not-found]
except ImportError:
    fcntl = None  # type: ignore[assignment]

try:
    import msvcrt  # type: ignore[import-not-found]
except ImportError:
    msvcrt = None  # type: ignore[assignment]

DEFAULT_AUTO_RESUMABLE_STATES = {
    "PAUSED_UNSTARTED",
    "PAUSED_INTERRUPTED",
    "PAUSED_PENDING_RELAY",
}


def session_key_for_cid(cid: str) -> str:
    """與 Compaction Guard 一致的 O(1) 雜湊鍵，讓鎖檔名稱定長且不含特殊字元。"""
    c = (cid or "").strip()
    if not c:
        return ""
    if c.startswith("cid-") and len(c) == 28 and re.fullmatch(r"cid-[0-9a-f]{24}", c):
        return c
    return "cid-" + hashlib.sha256(c.encode("utf-8")).hexdigest()[:24]


def _lock_key_for_cid(cid: str) -> str:
    """將 CID 正規化為小寫後產生鎖檔鍵，避免大小寫前綴差異繞過單來源鎖。"""
    return session_key_for_cid((cid or "").strip().lower())


def _realpath_expanded(path: str) -> str:
    """展開本機 file:// URI、~ 與 symlink 為原始實體路徑，不改寫 Unicode 正規化以免破壞 Linux 區分位元組的檔案系統查詢。"""
    raw = (path or "").strip()
    if not raw or "\x00" in raw:
        return ""
    if raw.lower().startswith("file://"):
        try:
            parsed = urllib.parse.urlsplit(raw)
        except ValueError:
            return ""
        if parsed.netloc.lower() not in ("", "localhost"):
            return ""
        raw = urllib.parse.unquote(parsed.path)
        if re.match(r"^/[A-Za-z]:/", raw):
            raw = raw[1:]
        if not raw or "\x00" in raw:
            return ""
    return os.path.realpath(os.path.expanduser(raw))


def normalize_worktree_key(path: str) -> str:
    """展開本機 file:// URI、~ 與 symlink 為標準絕對路徑；僅在 macOS/Windows 套用 NFC 以保留 Linux NFD 原始拼法。"""
    resolved = _realpath_expanded(path)
    if not resolved:
        return ""
    # Linux 檔案系統以位元組精確比對，強制 NFC 會把 NFD 目錄改寫成不存在的路徑而導致 .git 探測與鎖檔分裂
    if sys.platform in ("darwin", "win32"):
        return unicodedata.normalize("NFC", resolved)
    return resolved


def _resolve_git_worktree_root(norm_path: str) -> str:
    """沿原始實體路徑一路向上尋找最近 .git 邊界直到檔案系統根目錄，避免深層子目錄（>32 層）逃逸碰撞防護。"""
    if not norm_path:
        return norm_path
    cur = norm_path
    # 若末端路徑尚未建立或為檔案，先退回至存在的祖先目錄再向上搜尋 .git
    while cur and not os.path.isdir(cur):
        parent = os.path.dirname(cur)
        if not parent or parent == cur:
            return norm_path
        cur = parent
    while True:
        if os.path.exists(os.path.join(cur, ".git")):
            return cur
        parent = os.path.dirname(cur)
        if not parent or parent == cur:
            break
        cur = parent
    return norm_path


def _collision_key(path: str) -> str:
    """產生衝突比對鍵：先用原始實體路徑解析 git worktree 根目錄，再於 macOS/Windows 套用 NFC 與小寫摺疊。"""
    resolved = _realpath_expanded(path)
    if not resolved:
        return ""
    rooted = _resolve_git_worktree_root(resolved)
    if sys.platform in ("darwin", "win32"):
        return unicodedata.normalize("NFC", rooted).lower()
    return rooted


def _finite_epoch(value: Any) -> float:
    if isinstance(value, bool):
        return 0.0
    try:
        num = float(value or 0.0)
    except (TypeError, ValueError):
        return 0.0
    return num if math.isfinite(num) and num > 0 else 0.0


def annotate_worktree_conflicts(
    all_items: Sequence[Any],
    *,
    auto_resumable_states: Optional[Set[str]] = None,
) -> Dict[str, List[str]]:
    """
    在 --scan 階段標註同 worktree 潛在寫入衝突（涵蓋 RUNNING 與所有可自動續跑之 PAUSED_* 葉節點），
    讓操作者於派發 --resume 前即早看見並發風險。
    """
    resumable = set(auto_resumable_states) if auto_resumable_states is not None else DEFAULT_AUTO_RESUMABLE_STATES
    active_states = {"RUNNING"} | resumable

    by_worktree: Dict[str, List[Any]] = {}
    for it in all_items:
        if getattr(it, "category", "") not in active_states:
            continue
        wt_key = _collision_key(getattr(it, "workspace_path", ""))
        if not wt_key:
            continue
        by_worktree.setdefault(wt_key, []).append(it)

    conflicts: Dict[str, List[str]] = {}
    for group in by_worktree.values():
        if len(group) < 2:
            continue
        for it in group:
            cid = str(getattr(it, "cid", ""))
            cid_low = cid.lower()
            peers = [
                str(getattr(other, "cid", ""))
                for other in group
                if str(getattr(other, "cid", "")).lower() != cid_low
            ]
            if peers:
                conflicts[cid] = peers
    return conflicts


def detect_worktree_collisions(
    all_items: Sequence[Any],
    candidate_targets: Sequence[Any],
    *,
    explicit_cid_mode: bool,
    allow_collision: bool = False,
) -> Tuple[List[Any], List[Dict[str, Any]]]:
    """
    於 --resume 派發前阻擋同工作目錄並發寫入衝突：
    1. 若同一 worktree 已有 RUNNING 葉節點佔用，暫緩該目錄下所有待續跑目標（CONFLICT_RUNNING_WORKTREE）。
    2. 若同一批 candidate_targets 中有 >= 2 個目標共用同一 worktree，全數暫緩（CONFLICT_SHARED_WORKTREE）並提示用 --cid 擇一；
       當 explicit_cid_mode 僅選定其中 1 筆且無 RUNNING 佔用時，安全放行。
    """
    if allow_collision:
        return list(candidate_targets), []

    # 先依 cid（忽略大小寫；空 cid 改以物件識別）去重，防止重複候選物件或大小寫重複造成自我假衝突
    deduped_targets: List[Any] = []
    seen_keys: Set[str] = set()
    for cand in candidate_targets:
        cid = str(getattr(cand, "cid", ""))
        dedup_key = f"cid:{cid.lower()}" if cid else f"obj:{id(cand)}"
        if dedup_key in seen_keys:
            continue
        seen_keys.add(dedup_key)
        deduped_targets.append(cand)

    running_by_wt: Dict[str, List[Any]] = {}
    for it in all_items:
        if getattr(it, "category", "") != "RUNNING":
            continue
        wt_key = _collision_key(getattr(it, "workspace_path", ""))
        if wt_key:
            running_by_wt.setdefault(wt_key, []).append(it)

    candidates_by_wt: Dict[str, List[Any]] = {}
    for cand in deduped_targets:
        wt_key = _collision_key(getattr(cand, "workspace_path", ""))
        if wt_key:
            candidates_by_wt.setdefault(wt_key, []).append(cand)

    allowed: List[Any] = []
    skipped: List[Dict[str, Any]] = []

    for cand in deduped_targets:
        cid = str(getattr(cand, "cid", ""))
        cid_low = cid.lower()
        wt_key = _collision_key(getattr(cand, "workspace_path", ""))
        if not wt_key:
            allowed.append(cand)
            continue

        running_peers = [r for r in running_by_wt.get(wt_key, []) if str(getattr(r, "cid", "")).lower() != cid_low]
        if running_peers:
            peer_cids = [str(getattr(r, "cid", "")) for r in running_peers]
            peer_prefixes = ", ".join(c[:8] for c in peer_cids)
            skipped.append(
                {
                    "cid": cid,
                    "title": str(getattr(cand, "title", "")),
                    "project": str(getattr(cand, "project_name", "")),
                    "workspace_path": str(getattr(cand, "workspace_path", "")),
                    "worktree_key": normalize_worktree_key(getattr(cand, "workspace_path", "")),
                    "category": str(getattr(cand, "category", "")),
                    "skipped_reason": "CONFLICT_RUNNING_WORKTREE",
                    "peer_cids": peer_cids,
                    "reason": (
                        f"同 worktree 正由 RUNNING 對話 ({peer_prefixes}) 佔用中，"
                        "已暫緩續跑；若確認安全可加 --allow-worktree-collision 覆寫"
                    ),
                }
            )
            continue

        wt_cands = candidates_by_wt.get(wt_key, [])
        # explicit_cid_mode 僅選出單一目標時 len(wt_cands) == 1，可通過此檢查
        if len(wt_cands) >= 2:
            peer_cids = [str(getattr(p, "cid", "")) for p in wt_cands if str(getattr(p, "cid", "")).lower() != cid_low]
            peer_prefixes = ", ".join(c[:8] for c in peer_cids)
            mode_hint = "（目前為 --cid 多選模式）" if explicit_cid_mode else ""
            skipped.append(
                {
                    "cid": cid,
                    "title": str(getattr(cand, "title", "")),
                    "project": str(getattr(cand, "project_name", "")),
                    "workspace_path": str(getattr(cand, "workspace_path", "")),
                    "worktree_key": normalize_worktree_key(getattr(cand, "workspace_path", "")),
                    "category": str(getattr(cand, "category", "")),
                    "skipped_reason": "CONFLICT_SHARED_WORKTREE",
                    "peer_cids": peer_cids,
                    "reason": (
                        f"與同 worktree 目標 ({peer_prefixes}) 衝突{mode_hint}，"
                        "請用 --cid <prefix> 挑選單一對話，或加 --allow-worktree-collision 覆寫"
                    ),
                }
            )
            continue

        allowed.append(cand)

    return allowed, skipped


def _resolve_lock_dir(explicit_dir: Optional[str] = None) -> str:
    """
    解析並以 0o700 權限建立私有鎖目錄；
    顯式指定 lock_dir 或 AGY_SESSION_RADAR_LOCK_DIR 時失敗即關閉（避免分裂腦），僅預設路徑允許安全降級。
    """
    candidates: List[str] = []
    explicit_mode = False
    if explicit_dir and explicit_dir.strip():
        candidates.append(os.path.expanduser(explicit_dir.strip()))
        explicit_mode = True
    else:
        env_dir = os.getenv("AGY_SESSION_RADAR_LOCK_DIR", "").strip()
        if env_dir:
            candidates.append(os.path.expanduser(env_dir))
            explicit_mode = True
        else:
            candidates.append(os.path.expanduser("~/.antigravity-anchors/.radar-locks"))

    uid = getattr(os, "getuid", lambda: 0)()
    fallback_dir = os.path.join(tempfile.gettempdir(), f"agy-radar-locks-{uid}")
    if not explicit_mode and fallback_dir not in candidates:
        candidates.append(fallback_dir)

    last_err: Optional[OSError] = None
    for raw_path in candidates:
        # 去除結尾斜線，避免 POSIX lstat("symlink/") 跟隨符號連結而繞過權限檢查
        path = os.path.normpath(raw_path)
        try:
            os.makedirs(path, mode=0o700, exist_ok=True)
            st = os.lstat(path)
            if not stat.S_ISDIR(st.st_mode) or (hasattr(os, "getuid") and st.st_uid != os.getuid()):
                last_err = PermissionError(f"Unsafe lock directory: {path}")
                continue
            if (st.st_mode & 0o077) != 0:
                os.chmod(path, 0o700)
            return path
        except OSError as exc:
            last_err = exc
            continue
    raise last_err if last_err is not None else OSError("No safe lock directory available")


def _sanitize_cooldown(cooldown_sec: float) -> float:
    """正規化冷卻秒數：NaN/Inf 回復預設 30 秒，負數視為 0（停用冷卻），避免靜默繞過或永久鎖死。"""
    try:
        val = float(cooldown_sec)
    except (TypeError, ValueError):
        return 30.0
    if not math.isfinite(val):
        return 30.0
    return max(0.0, min(val, 86400.0))


def _acquire_nonblocking_lock(fd: int) -> bool:
    """跨平台非阻塞獨占鎖：優先 POSIX flock，Windows 降級使用 msvcrt.locking；無鎖機制時 fail-closed。"""
    if fcntl is not None:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return True
        except BlockingIOError:
            return False
        except OSError as exc:
            if exc.errno in (errno.EAGAIN, errno.EACCES, errno.EWOULDBLOCK):
                return False
            raise
    if msvcrt is not None and sys.platform == "win32":
        try:
            os.lseek(fd, 0, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)  # type: ignore[attr-defined]
            return True
        except OSError:
            return False
    return False


def _release_lock(fd: int) -> None:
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


def _write_all(fd: int, data: bytes) -> None:
    """確保短寫（short write）情況下仍完整寫入收據再截斷。"""
    os.lseek(fd, 0, os.SEEK_SET)
    view = memoryview(data)
    written = 0
    while written < len(data):
        n = os.write(fd, view[written:])
        if n <= 0:
            raise OSError("short write on lock receipt")
        written += n
    os.ftruncate(fd, len(data))


class SourceDispatchLock:
    """
    單來源對話原子派發鎖（Context Manager）：
    結合 OS 非阻塞檔案鎖與冷卻時間戳收據，防止多個平行終端機同時對同一 source_cid 建出重複續跑視窗。
    """

    def __init__(
        self,
        source_cid: str,
        *,
        lock_dir: Optional[str] = None,
        cooldown_sec: float = 30.0,
        dry_run: bool = False,
        now_epoch: Optional[float] = None,
    ) -> None:
        self.source_cid = (source_cid or "").strip()
        self.lock_dir_arg = lock_dir
        self.cooldown_sec = _sanitize_cooldown(cooldown_sec)
        self.dry_run = bool(dry_run)
        self._now_epoch = now_epoch
        self.acquired = False
        self.reason = ""
        self.lock_path = ""
        self.previous_receipt: Optional[Dict[str, Any]] = None
        self._fd: Optional[int] = None

    def _current_time(self) -> float:
        return self._now_epoch if self._now_epoch is not None else time.time()

    def __enter__(self) -> "SourceDispatchLock":
        if self.dry_run:
            self.acquired = True
            self.reason = ""
            return self
        if not self.source_cid:
            self.acquired = False
            self.reason = "INVALID_SOURCE_CID"
            return self

        resolved_dir = _resolve_lock_dir(self.lock_dir_arg)
        skey = _lock_key_for_cid(self.source_cid)
        self.lock_path = os.path.join(resolved_dir, f"dispatch-{skey}.lock")

        # 必須以 O_CREAT | O_RDWR (+ O_NOFOLLOW 防止符號連結置換) 開檔，不可先截斷檔案
        flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(self.lock_path, flags, 0o600)
        try:
            if not _acquire_nonblocking_lock(fd):
                os.close(fd)
                self.acquired = False
                self.reason = "ALREADY_DISPATCHING"
                return self

            self._fd = fd
            if self.cooldown_sec > 0:
                os.lseek(fd, 0, os.SEEK_SET)
                raw = os.read(fd, 8192).decode("utf-8", errors="replace").strip()
                if raw:
                    now = self._current_time()
                    try:
                        receipt = json.loads(raw)
                    except ValueError:
                        receipt = None
                    dispatched_at = (
                        _finite_epoch(receipt.get("dispatched_at"))
                        if isinstance(receipt, dict)
                        else 0.0
                    )
                    if dispatched_at > 0 and dispatched_at <= (now + 60.0):
                        if (now - dispatched_at) < self.cooldown_sec:
                            self.previous_receipt = receipt
                            self.acquired = False
                            self.reason = "RECENTLY_DISPATCHED"
                            self._cleanup_fd()
                            return self
                    else:
                        # 收據欄位毀損、缺失或時鐘回撥異常時，退回以檔案 mtime 檢查（同時避免未來 mtime 永久鎖死）
                        try:
                            mtime = os.fstat(fd).st_mtime
                            if 0 < mtime <= (now + 60.0) and (now - mtime) < self.cooldown_sec:
                                self.acquired = False
                                self.reason = "RECENTLY_DISPATCHED"
                                self._cleanup_fd()
                                return self
                        except OSError:
                            pass

            self.acquired = True
            self.reason = ""
            return self
        except Exception:
            self._fd = fd
            self._cleanup_fd()
            raise

    def record_dispatched(self, spawned_cid: str = "") -> None:
        """於非 dry-run 派發成功後寫入輕量收據並刷入磁碟，供冷卻期內之平行呼叫判別。"""
        if self.dry_run or not self.acquired or self._fd is None:
            return
        payload = {
            "source_cid": self.source_cid,
            "spawned_cid": (spawned_cid or "").strip(),
            "dispatched_at": self._current_time(),
        }
        encoded = (json.dumps(payload, ensure_ascii=False) + "\n").encode("utf-8")
        _write_all(self._fd, encoded)
        try:
            os.fsync(self._fd)
        except OSError:
            pass

    def _cleanup_fd(self) -> None:
        fd = self._fd
        self._fd = None
        if fd is not None:
            try:
                _release_lock(fd)
            finally:
                try:
                    os.close(fd)
                except OSError:
                    pass

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self._cleanup_fd()


class WorktreeDispatchLock:
    """
    跨行程 Worktree 併發鎖與冷卻收據：
    防止兩個平行終端機各自透過 `--cid A` 與 `--cid B` 同時或接連在狀態尚未同步前寫入同一個工作目錄。
    """

    def __init__(
        self,
        workspace_path: str,
        *,
        lock_dir: Optional[str] = None,
        cooldown_sec: float = 15.0,
        allow_collision: bool = False,
        dry_run: bool = False,
        now_epoch: Optional[float] = None,
    ) -> None:
        self.wt_key = _collision_key(workspace_path)
        self.lock_dir_arg = lock_dir
        self.cooldown_sec = _sanitize_cooldown(cooldown_sec)
        self.allow_collision = bool(allow_collision)
        self.dry_run = bool(dry_run)
        self._now_epoch = now_epoch
        self.acquired = False
        self.reason = ""
        self.previous_receipt: Optional[Dict[str, Any]] = None
        self._fd: Optional[int] = None

    def _current_time(self) -> float:
        return self._now_epoch if self._now_epoch is not None else time.time()

    def __enter__(self) -> "WorktreeDispatchLock":
        if self.dry_run or self.allow_collision or not self.wt_key:
            self.acquired = True
            self.reason = ""
            return self
        resolved_dir = _resolve_lock_dir(self.lock_dir_arg)
        wt_hash = hashlib.sha256(self.wt_key.encode("utf-8")).hexdigest()[:24]
        lock_path = os.path.join(resolved_dir, f"worktree-{wt_hash}.lock")
        flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(lock_path, flags, 0o600)
        try:
            if not _acquire_nonblocking_lock(fd):
                os.close(fd)
                self.acquired = False
                self.reason = "CONFLICT_CONCURRENT_WORKTREE"
                return self
            self._fd = fd
            if self.cooldown_sec > 0:
                os.lseek(fd, 0, os.SEEK_SET)
                raw = os.read(fd, 8192).decode("utf-8", errors="replace").strip()
                if raw:
                    now = self._current_time()
                    try:
                        receipt = json.loads(raw)
                    except ValueError:
                        receipt = None
                    dispatched_at = (
                        _finite_epoch(receipt.get("dispatched_at"))
                        if isinstance(receipt, dict)
                        else 0.0
                    )
                    if dispatched_at > 0 and dispatched_at <= (now + 60.0):
                        if (now - dispatched_at) < self.cooldown_sec:
                            self.previous_receipt = receipt
                            self.acquired = False
                            self.reason = "CONFLICT_CONCURRENT_WORKTREE"
                            self._cleanup_fd()
                            return self
                    else:
                        try:
                            mtime = os.fstat(fd).st_mtime
                            if 0 < mtime <= (now + 60.0) and (now - mtime) < self.cooldown_sec:
                                self.acquired = False
                                self.reason = "CONFLICT_CONCURRENT_WORKTREE"
                                self._cleanup_fd()
                                return self
                        except OSError:
                            pass
            self.acquired = True
            self.reason = ""
            return self
        except Exception:
            self._fd = fd
            self._cleanup_fd()
            raise

    def record_dispatched(self, source_cid: str = "", spawned_cid: str = "") -> None:
        if self.dry_run or self.allow_collision or not self.acquired or self._fd is None:
            return
        payload = {
            "worktree_key": self.wt_key,
            "source_cid": (source_cid or "").strip(),
            "spawned_cid": (spawned_cid or "").strip(),
            "dispatched_at": self._current_time(),
        }
        encoded = (json.dumps(payload, ensure_ascii=False) + "\n").encode("utf-8")
        _write_all(self._fd, encoded)
        try:
            os.fsync(self._fd)
        except OSError:
            pass

    def _cleanup_fd(self) -> None:
        fd = self._fd
        self._fd = None
        if fd is not None:
            try:
                _release_lock(fd)
            finally:
                try:
                    os.close(fd)
                except OSError:
                    pass

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self._cleanup_fd()


class _InProcLockSlot:
    """以輕量參考包裝 threading.Lock，讓 WeakValueDictionary 於無競爭者時自動回收。"""

    __slots__ = ("lock", "__weakref__")

    def __init__(self) -> None:
        self.lock = threading.Lock()


_INPROC_ARCHIVE_GUARD = threading.Lock()
_INPROC_ARCHIVE_LOCKS: "weakref.WeakValueDictionary[str, _InProcLockSlot]" = (
    weakref.WeakValueDictionary()
)


def _get_inproc_archive_slot(lock_key: str) -> _InProcLockSlot:
    with _INPROC_ARCHIVE_GUARD:
        slot = _INPROC_ARCHIVE_LOCKS.get(lock_key)
        if slot is None:
            slot = _InProcLockSlot()
            _INPROC_ARCHIVE_LOCKS[lock_key] = slot
        return slot


class ParentArchiveLock:
    """
    單父對話封存狀態轉換序列化鎖（Context Manager）：
    父對話的 Stop Hook 與子對話的 SessionStart Hook 會同時啟動背景封存 worker；
    透過同行程執行緒鎖加跨行程檔案鎖序列化「GetConversation 檢查 archived -> UpdateConversation 設為封存」臨界區，
    確保只有真正完成未封存轉已封存的那一個 worker 回傳首次轉換，後續 worker 皆於鎖釋放後讀到伺服器最新 archived=True，
    既防止重複計數也不與伺服器真實封存狀態產生分裂腦。鎖檔名僅用 SHA-256 雜湊鍵，零個資落地。
    """

    def __init__(
        self,
        source_cid: str,
        *,
        anchor_root: Optional[str] = None,
        lock_dir: Optional[str] = None,
        timeout_sec: float = 5.0,
        dry_run: bool = False,
    ) -> None:
        self.source_cid = (source_cid or "").strip()
        self.anchor_root = anchor_root
        self.lock_dir_arg = lock_dir
        self.timeout_sec = (
            max(0.05, min(float(timeout_sec), 30.0))
            if not isinstance(timeout_sec, bool)
            and isinstance(timeout_sec, (int, float))
            and math.isfinite(timeout_sec)
            else 5.0
        )
        self.dry_run = bool(dry_run)
        self.acquired = False
        self.reason = ""
        self.lock_path = ""
        self._skey = _lock_key_for_cid(self.source_cid)
        self._fd: Optional[int] = None
        self._os_locked = False
        self._slot: Optional[_InProcLockSlot] = None
        self._thread_locked = False

    def _resolve_archive_lock_dir(self) -> str:
        if self.lock_dir_arg and self.lock_dir_arg.strip():
            return _resolve_lock_dir(self.lock_dir_arg)
        if os.getenv("AGY_SESSION_RADAR_LOCK_DIR", "").strip():
            return _resolve_lock_dir(None)
        if self.anchor_root and self.anchor_root.strip():
            return _resolve_lock_dir(
                os.path.join(os.path.expanduser(self.anchor_root.strip()), ".radar-locks")
            )
        return _resolve_lock_dir(None)

    def __enter__(self) -> "ParentArchiveLock":
        if self.dry_run:
            self.acquired = True
            self.reason = ""
            return self
        if not self.source_cid or not self._skey:
            self.acquired = False
            self.reason = "INVALID_SOURCE_CID"
            return self

        deadline = time.monotonic() + self.timeout_sec
        resolved_dir = self._resolve_archive_lock_dir()
        self.lock_path = os.path.join(resolved_dir, f"archive-{self._skey}.lock")

        slot = _get_inproc_archive_slot(os.path.realpath(self.lock_path))
        rem = max(0.0, deadline - time.monotonic())
        if not slot.lock.acquire(timeout=rem):
            self.acquired = False
            self.reason = "ARCHIVE_LOCK_TIMEOUT"
            return self
        self._slot = slot
        self._thread_locked = True

        try:
            try:
                lst = os.lstat(self.lock_path)
            except FileNotFoundError:
                lst = None
            if lst is not None:
                if not stat.S_ISREG(lst.st_mode) or (
                    hasattr(os, "getuid") and lst.st_uid != os.getuid()
                ):
                    self.acquired = False
                    self.reason = "UNSAFE_ARCHIVE_LOCK"
                    self._cleanup()
                    return self

            # 搭配 O_NOFOLLOW | O_NONBLOCK 防止符號連結覆寫與 FIFO 開檔無限阻塞，開檔後再以 fstat 驗明正身
            flags = (
                os.O_CREAT
                | os.O_RDWR
                | getattr(os, "O_NOFOLLOW", 0)
                | getattr(os, "O_NONBLOCK", 0)
            )
            fd = os.open(self.lock_path, flags, 0o600)
            self._fd = fd
            fst = os.fstat(fd)
            if not stat.S_ISREG(fst.st_mode) or (
                hasattr(os, "getuid") and fst.st_uid != os.getuid()
            ):
                self.acquired = False
                self.reason = "UNSAFE_ARCHIVE_LOCK"
                self._cleanup()
                return self
            if (fst.st_mode & 0o777) != 0o600:
                if hasattr(os, "fchmod"):
                    os.fchmod(fd, 0o600)
                else:
                    os.chmod(self.lock_path, 0o600)

            while True:
                if _acquire_nonblocking_lock(fd):
                    self._os_locked = True
                    self.acquired = True
                    self.reason = ""
                    return self
                if time.monotonic() >= deadline:
                    self.acquired = False
                    self.reason = "ARCHIVE_LOCK_TIMEOUT"
                    self._cleanup()
                    return self
                time.sleep(0.01)
        except Exception:
            self._cleanup()
            raise

    def _cleanup(self) -> None:
        fd = self._fd
        was_os_locked = self._os_locked
        self._fd = None
        self._os_locked = False
        try:
            if fd is not None:
                try:
                    if was_os_locked:
                        _release_lock(fd)
                finally:
                    try:
                        os.close(fd)
                    except OSError:
                        pass
        finally:
            slot = self._slot
            was_thread_locked = self._thread_locked
            self._slot = None
            self._thread_locked = False
            if slot is not None and was_thread_locked:
                slot.lock.release()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self._cleanup()


MAX_ANCHOR_GIT_REF_BYTES = 64 * 1024
# 僅於單行去首尾空白後匹配且避免相鄰重疊空白量詞，防止大量連續空白行觸發跨行多項式回溯
_ANCHOR_BASE_COMMIT_RE = re.compile(
    r"^(?:[-+][ \t]*|\*[ \t]+)?\*{0,2}Base Commit\*{0,2}[ \t]*:[ \t]*`?([0-9a-fA-F]{7,40})`?",
    re.IGNORECASE,
)
_ANCHOR_BRANCH_RE = re.compile(
    r"^(?:[-+][ \t]*|\*[ \t]+)?\*{0,2}Branch\*{0,2}[ \t]*:[ \t]*`?([^\s`]+)`?",
    re.IGNORECASE,
)
_DRIFT_HEX_SHA_RE = re.compile(r"^[0-9a-fA-F]{7,40}$")
_DRIFT_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]+")
_DRIFT_DELTA_MAX_CHARS = 1800
# 移除父行程（如 git hook）繼承的儲存庫定位覆寫變數，避免 git -C <worktree> 被重導向至其他倉庫
_GIT_REPO_ENV_OVERRIDES = (
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_COMMON_DIR",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_CEILING_DIRECTORIES",
    "GIT_NAMESPACE",
    "GIT_PREFIX",
    "GIT_SUPER_PREFIX",
)


def sanitized_git_env(extra: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    """回傳移除 GIT_DIR / GIT_WORK_TREE 等倉庫重導向環境變數後的乾淨環境字典，確保 git 操作精準命中目標路徑。"""
    env = {k: v for k, v in os.environ.items() if k not in _GIT_REPO_ENV_OVERRIDES}
    env["GIT_OPTIONAL_LOCKS"] = "0"
    env["GIT_TERMINAL_PROMPT"] = "0"
    if extra:
        for k, v in extra.items():
            if k not in _GIT_REPO_ENV_OVERRIDES:
                env[k] = v
    return env


def _sanitize_drift_text(text: str, max_len: int) -> str:
    clean = _DRIFT_CTRL_RE.sub(" ", text or "").strip()
    if len(clean) > max_len:
        return clean[: max(0, max_len - 1)] + "…"
    return clean


def read_anchor_git_ref(incoming_relay: Optional[Dict[str, Any]]) -> Tuple[str, str]:
    """優先讀取不可變 snapshot_path（退回 anchor_path）取得交接時的 Base Commit 與 Branch（O_NOFOLLOW + 64 KiB 上限）。"""
    if not isinstance(incoming_relay, dict):
        return "", ""
    direct_commit = str(incoming_relay.get("base_commit") or incoming_relay.get("head_commit") or "").strip()
    if direct_commit and not _DRIFT_HEX_SHA_RE.fullmatch(direct_commit):
        direct_commit = ""
    direct_branch = str(incoming_relay.get("branch") or incoming_relay.get("git_branch") or "").strip()
    if direct_commit and direct_branch:
        return direct_commit, direct_branch

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    # 必須先讀不可變的 snapshot_path，再退回可變動的 anchor_path，避免後續覆寫掩蓋原始交接狀態。
    for key in ("snapshot_path", "anchor_path"):
        fp = str(incoming_relay.get(key) or "")
        if not fp:
            continue
        try:
            fd = os.open(fp, flags)
        except (OSError, ValueError):
            # 捕捉含嵌合 NUL 位元組等畸形路徑的 ValueError，使其繼續退回下一個有效候選檔案而非拋出未處理例外
            continue
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_size < 0 or st.st_size > MAX_ANCHOR_GIT_REF_BYTES:
                continue
            chunks: List[bytes] = []
            total = 0
            limit = MAX_ANCHOR_GIT_REF_BYTES + 1
            while total < limit:
                part = os.read(fd, min(16384, limit - total))
                if not part:
                    break
                chunks.append(part)
                total += len(part)
            if total > MAX_ANCHOR_GIT_REF_BYTES:
                continue
            txt = b"".join(chunks).decode("utf-8", errors="replace")
        except OSError:
            continue
        finally:
            try:
                os.close(fd)
            except OSError:
                pass
        file_commit = ""
        file_branch = ""
        for raw_line in txt.splitlines():
            line = raw_line.strip()
            if not line:
                continue
            if not file_commit:
                m_commit = _ANCHOR_BASE_COMMIT_RE.match(line)
                if m_commit:
                    file_commit = m_commit.group(1).strip()
            if not file_branch:
                m_branch = _ANCHOR_BRANCH_RE.match(line)
                if m_branch:
                    file_branch = m_branch.group(1).strip()
            if file_commit and file_branch:
                break
        if file_commit or file_branch:
            return direct_commit or file_commit, direct_branch or file_branch
    return direct_commit, direct_branch


@dataclass(frozen=True)
class GitDriftReport:
    checked: bool
    ok: bool
    hard_block: bool
    reasons: Tuple[str, ...]
    worktree_root: str = ""
    live_branch: str = ""
    live_head: str = ""
    baseline_branch: str = ""
    baseline_head: str = ""


def _run_git_readonly(
    worktree: str,
    args: Sequence[str],
    *,
    timeout_sec: float = 2.0,
) -> Tuple[int, bytes, bytes]:
    env = sanitized_git_env()
    proc = subprocess.run(
        ["git", "--no-optional-locks", "-C", worktree, *args],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        timeout=timeout_sec,
        check=False,
    )
    return proc.returncode, proc.stdout or b"", proc.stderr or b""


def _nearest_existing_dir_mtime(wt_root: str, target_dir: str) -> Optional[float]:
    """沿 worktree 範圍內向上尋找最近存在實體目錄的 lstat mtime；若逃逸邊界、遇 symlink/非目錄或讀取失敗則回傳 None 以 fail-closed。"""
    wt_norm = os.path.normpath(wt_root)
    cur = os.path.normpath(target_dir or wt_norm)
    while True:
        if cur != wt_norm and not cur.startswith(wt_norm + os.sep):
            return None
        try:
            st = os.lstat(cur)
            if not stat.S_ISDIR(st.st_mode):
                return None
            return st.st_mtime
        except FileNotFoundError:
            if cur == wt_norm:
                return None
            parent = os.path.dirname(cur)
            if not parent or parent == cur:
                return None
            cur = parent
        except OSError:
            return None


def evaluate_worktree_drift(
    workspace_path: str,
    *,
    incoming_relay: Optional[Dict[str, Any]] = None,
    pause_epoch: float = 0.0,
    clock_skew_grace_sec: float = 2.0,
    timeout_sec: float = 2.0,
) -> GitDriftReport:
    """
    於 --resume 取得 WorktreeDispatchLock 後執行唯讀 Git 漂移檢查（預設 --scan 與 Stop Hook 絕不呼叫）：
    - Mode A（有交接基線）：比對 Base Commit 與 Branch（含 detached HEAD），分支變更視為硬阻擋。
    - Mode B（閃退或無基線）：比對 HEAD commit 時間與 status -z 項目 lstat mtime 是否晚於 pause_epoch。
    """
    resolved = _realpath_expanded(workspace_path)
    if not resolved or not os.path.isdir(resolved):
        return GitDriftReport(checked=False, ok=True, hard_block=False, reasons=())
    wt_root = _resolve_git_worktree_root(resolved)
    if not os.path.exists(os.path.join(wt_root, ".git")):
        return GitDriftReport(checked=False, ok=True, hard_block=False, reasons=())

    def _fail(reason: str, live_branch: str = "", live_head: str = "") -> GitDriftReport:
        return GitDriftReport(
            checked=True, ok=False, hard_block=True, reasons=(reason,),
            worktree_root=wt_root, live_branch=live_branch, live_head=live_head,
        )

    def _run_text(args: Sequence[str]) -> Tuple[int, str]:
        rc, out, _ = _run_git_readonly(wt_root, args, timeout_sec=timeout_sec)
        return rc, out.decode("utf-8", errors="replace").strip()

    try:
        rc_wt, wt_txt = _run_text(["rev-parse", "--is-inside-work-tree"])
        if rc_wt != 0 or wt_txt.lower() != "true":
            return _fail("GIT_CHECK_FAILED:not_inside_work_tree")

        rc_br, br_txt = _run_text(["rev-parse", "--abbrev-ref", "HEAD"])
        if rc_br == 0:
            live_branch = br_txt or "UNKNOWN"
        else:
            rc_sym, sym_txt = _run_text(["symbolic-ref", "--short", "HEAD"])
            live_branch = (sym_txt or "UNKNOWN") if rc_sym == 0 else "UNKNOWN"

        rc_hd, hd_txt = _run_text(["rev-parse", "HEAD"])
        head_commit_epoch = 0
        if rc_hd == 0:
            live_head = hd_txt or "UNBORN_HEAD"
            rc_ep, ep_str = _run_text(["log", "-1", "--format=%ct", "HEAD"])
            if rc_ep == 0 and ep_str.isdigit():
                head_commit_epoch = int(ep_str)
        else:
            live_head = "UNBORN_HEAD"

        # 必須使用 -uall 展開未追蹤子目錄下的個別檔案，否則修改既有未追蹤目錄內的檔案不會更新外層目錄 mtime
        rc_st, out_st, _ = _run_git_readonly(
            wt_root, ["status", "--porcelain=v1", "-z", "-uall"], timeout_sec=timeout_sec
        )
        if rc_st != 0:
            return _fail("GIT_CHECK_FAILED:git_status_failed", live_branch, live_head)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return _fail(f"GIT_CHECK_FAILED:{type(exc).__name__}")

    reasons: List[str] = []
    hard_block = False

    # Mode A：既有交接快照 Base Commit / Branch 基線比對
    base_commit, base_branch = read_anchor_git_ref(incoming_relay)
    if base_branch:
        norm_base = "HEAD" if base_branch.lower() in {"head", "detached", "(detached)"} else base_branch
        if live_branch != norm_base:
            reasons.append(f"BRANCH_CHANGED:{_sanitize_drift_text(norm_base, 64)}->{_sanitize_drift_text(live_branch, 64)}")
            hard_block = True
    if base_commit:
        base_low, live_low = base_commit.lower(), live_head.lower()
        if live_head == "UNBORN_HEAD" or not (live_low.startswith(base_low) or base_low.startswith(live_low)):
            reasons.append(f"HEAD_MOVED:{base_commit[:8]}->{live_head[:8]}")

    # Mode B：暫停時間戳防呆（涵蓋無交接基線或閃退後的人類提交／編輯）
    clean_pause = _finite_epoch(pause_epoch)
    if clean_pause > 0:
        grace = (
            max(0.0, float(clock_skew_grace_sec))
            if not isinstance(clock_skew_grace_sec, bool)
            and isinstance(clock_skew_grace_sec, (int, float))
            and math.isfinite(clock_skew_grace_sec)
            else 2.0
        )
        cutoff = clean_pause + grace
        if not any(r.startswith("HEAD_MOVED:") for r in reasons) and head_commit_epoch > cutoff:
            reasons.append(f"COMMIT_AFTER_PAUSE:{live_head[:8]}")

        git_index_mtime: Optional[float] = None
        git_index_probed = False

        def _get_git_index_mtime() -> Optional[float]:
            nonlocal git_index_mtime, git_index_probed
            if git_index_probed:
                return git_index_mtime
            git_index_probed = True
            try:
                rc_idx, idx_rel = _run_text(["rev-parse", "--git-path", "index"])
            except (OSError, subprocess.TimeoutExpired):
                return None
            if rc_idx != 0 or not idx_rel:
                return None
            idx_path = idx_rel if os.path.isabs(idx_rel) else os.path.join(wt_root, idx_rel)
            try:
                git_index_mtime = os.lstat(idx_path).st_mtime
            except OSError:
                git_index_mtime = None
            return git_index_mtime

        entries = out_st.split(b"\0")
        idx = 0
        while idx < len(entries):
            entry = entries[idx]
            idx += 1
            if len(entry) <= 3:
                continue
            xy = entry[:2]
            full_path = os.path.join(wt_root, os.fsdecode(entry[3:]))
            # rename/copy 會多帶一個 NUL 分隔的舊路徑，且檔案內容 mtime 不會隨 rename 改變；必須一併檢查新舊父目錄 mtime 並在無法判定時 fail-closed
            if b"R" in xy or b"C" in xy:
                if idx >= len(entries) or not entries[idx]:
                    reasons.append("WORKTREE_MUTATED_AFTER_PAUSE")
                    break
                old_full_path = os.path.join(wt_root, os.fsdecode(entries[idx]))
                idx += 1
                new_dir_mt = _nearest_existing_dir_mtime(wt_root, os.path.dirname(full_path))
                old_dir_mt = _nearest_existing_dir_mtime(wt_root, os.path.dirname(old_full_path))
                if new_dir_mt is None or new_dir_mt > cutoff or old_dir_mt is None or old_dir_mt > cutoff:
                    reasons.append("WORKTREE_MUTATED_AFTER_PAUSE")
                    break
                if b"D" not in xy:
                    try:
                        if os.lstat(full_path).st_mtime > cutoff:
                            reasons.append("WORKTREE_MUTATED_AFTER_PAUSE")
                            break
                    except OSError:
                        reasons.append("WORKTREE_MUTATED_AFTER_PAUSE")
                        break
                continue
            # 刪除狀態下目標檔案已不存在（或為 git rm --cached 僅自 index 移除），不可吞掉 OSError 當作無漂移，須以最近存在父目錄與 index mtime 保守判定
            if b"D" in xy:
                dir_mt = _nearest_existing_dir_mtime(wt_root, os.path.dirname(full_path))
                if dir_mt is None or dir_mt > cutoff:
                    reasons.append("WORKTREE_MUTATED_AFTER_PAUSE")
                    break
                if os.path.lexists(full_path):
                    try:
                        file_mt = os.lstat(full_path).st_mtime
                    except OSError:
                        reasons.append("WORKTREE_MUTATED_AFTER_PAUSE")
                        break
                    idx_mt = _get_git_index_mtime()
                    if file_mt > cutoff or idx_mt is None or idx_mt > cutoff:
                        reasons.append("WORKTREE_MUTATED_AFTER_PAUSE")
                        break
                continue
            try:
                if os.lstat(full_path).st_mtime > cutoff:
                    reasons.append("WORKTREE_MUTATED_AFTER_PAUSE")
                    break
            except OSError:
                reasons.append("WORKTREE_MUTATED_AFTER_PAUSE")
                break

    return GitDriftReport(
        checked=True, ok=(not reasons), hard_block=hard_block, reasons=tuple(reasons),
        worktree_root=wt_root, live_branch=live_branch, live_head=live_head,
        baseline_branch=base_branch, baseline_head=base_commit,
    )


def build_drift_delta_prompt(report: GitDriftReport, *, timeout_sec: float = 2.0) -> str:
    """為單點 --inject-git-delta 產生有界（<= 1800 字元）且移除控制字元的工作區變更提醒區塊。"""
    sections = [
        "[SYSTEM WORKTREE DRIFT NOTICE]\n\n"
        "The repository changed while this session was paused. Re-verify assumptions before editing.\n\n"
        f"Reasons: {', '.join(report.reasons)}"
    ]

    def _git_text(args: Sequence[str]) -> str:
        rc, out, _ = _run_git_readonly(report.worktree_root, args, timeout_sec=timeout_sec)
        return out.decode("utf-8", errors="replace").strip() if rc == 0 else ""

    if report.worktree_root:
        try:
            has_base_hex = bool(report.baseline_head and _DRIFT_HEX_SHA_RE.fullmatch(report.baseline_head))
            has_live_hex = bool(report.live_head and _DRIFT_HEX_SHA_RE.fullmatch(report.live_head))
            if has_base_hex and has_live_hex and report.baseline_head.lower() != report.live_head.lower():
                rev_range = f"{report.baseline_head}..{report.live_head}"
                log_txt = _git_text(["log", "--oneline", "-n", "10", rev_range]) or _git_text(
                    ["log", "--oneline", "-n", "5", "HEAD"]
                )
                if log_txt:
                    sections.append("New commits:\n" + _sanitize_drift_text(log_txt, 500))
                stat_txt = _git_text(["diff", "--stat", rev_range])
                if stat_txt:
                    sections.append("Commit diff stat:\n" + _sanitize_drift_text(stat_txt, 400))
            elif has_live_hex and any(r.startswith("COMMIT_AFTER_PAUSE:") for r in report.reasons):
                log_txt = _git_text(["log", "--oneline", "-n", "5", "HEAD"])
                if log_txt:
                    sections.append("Recent commits:\n" + _sanitize_drift_text(log_txt, 500))

            st_txt = _git_text(["status", "--short", "-unormal"])
            if st_txt:
                sections.append("Current uncommitted status:\n" + _sanitize_drift_text(st_txt, 600))
        except (OSError, subprocess.TimeoutExpired):
            pass

    suffix = "\n\n---\n"
    return _sanitize_drift_text("\n\n".join(sections), _DRIFT_DELTA_MAX_CHARS - len(suffix)) + suffix

