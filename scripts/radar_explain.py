#!/usr/bin/env python3
"""
檔案用途：提供唯讀規則追蹤診斷（--explain <cid_or_prefix>）與多代交棒家譜 DAG 視覺化（--tree）。
設計邊界：嚴格唯讀、零外部套件依賴、零敏感憑證外洩與零無上限 transcript 傾印；分類優先序與去重規則完全對齊 resume_paused 狀態機。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import glob
import json
import math
import os
import re
import stat
import sys
import time
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple
import unicodedata

try:
    import radar_circuit_breaker as _rcb  # type: ignore[import-not-found]
except ImportError:
    _rcb = None

MAX_TAIL_SNIPPET_CHARS = 180
MAX_USER_SNIPPET_CHARS = 160
MAX_EXCERPT_CHARS = 96
MAX_TITLE_CHARS = 72
_REDACT_WINDOW_CHARS = 131072
# 對齊 radar_transcript.inspect_transcript() 的 16 MiB 尾端視窗，避免 >4 MiB 長對話出現頭尾分類分裂
_MAX_TRANSCRIPT_BYTES = 16 * 1024 * 1024
_EXPLAIN_OTHER_VALUE_FLAGS = frozenset(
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
        "--stats-days",
        "--older-than-hours",
    }
)
_EXPLAIN_DEFAULTED_FLAGS: Tuple[Tuple[str, str, Tuple[str, ...]], ...] = (
    ("min_age_minutes", "--min-age-minutes", ("0", "0.0")),
    ("max_resume", "--max-resume", ("0",)),
    ("max_workers", "--max-workers", ("6",)),
    ("stagger_ms", "--stagger-ms", ("0.0", "0")),
    ("max_retries", "--max-retries", ("3",)),
    ("stats_days", "--stats-days", ("7.0", "7")),
    ("dispatch_cooldown_sec", "--dispatch-cooldown-sec", ("30.0", "30")),
    ("export_svg", "--export-svg", ("",)),
    ("export_html", "--export-html", ("",)),
    ("older_than_hours", "--older-than-hours", ("24.0", "24")),
)
_MAX_TREE_INDENT_DEPTH = 32

# 一併清除 C1 控制碼（\x80-\x9f）、BiDi 覆寫字元與未配對 UTF-16 surrogate，避免終端機注入與 UTF-8 編碼崩潰
_CONTROL_OR_WS_RE = re.compile(
    r"[\x00-\x1f\x7f-\x9f\u2028\u2029\u202a-\u202e\u2066-\u2069\ud800-\udfff\s]+"
)
# 錨定第二分支於字串開頭（\A），避免缺少 END 標記時退化成 O(N^2) 回溯
_PEM_BLOCK_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----[\s\S]*?(?:-----END [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----|\Z)|"
    r"\A[\s\S]*?-----END [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----",
    re.IGNORECASE,
)
# 負向後行與 32 字元 scheme 上限，避免含 . / - 的長字串在尋找 :// 時退化為 O(N^2) 回溯
_URL_CRED_RE = re.compile(
    r"(?<![A-Za-z0-9+.-])([a-z][a-z0-9+.-]{0,31}://)(?:[^/\s:@]+(?::[^/\s@]*)?|:[^/\s@]+)@",
    re.IGNORECASE,
)
_URL_QUERY_SECRET_RE = re.compile(
    r"(?i)([?&](?:token|key|api[_-]?key|apikey|secret|sig|signature|code|"
    r"access[_-]?token|refresh[_-]?token|auth[_-]?token|password|passwd|"
    r"x-amz-signature|x-amz-security-token)=)[^&\s#'\"<>]+"
)
_COOKIE_HEADER_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])((?:set-)?cookie\s*:\s*)[^\r\n]+"
)
# 整行遮罩未加引號之 Authorization 標頭（涵蓋無 scheme raw key 與 Digest response="..." 等多參數形式）；已加引號之 JSON/dict 值由 _SECRET_KV_* 優先局部遮罩
_AUTH_HEADER_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])(authorization\s*[:=]\s*)(?!\[REDACTED\](?=[,}\]]|\s*$))[^\r\n]+"
)
_BEARER_TOKEN_RE = re.compile(r"(?i)(?<![A-Za-z0-9_-])(bearer\s+)[A-Za-z0-9._~+/=-]{12,}")
_CSRF_HEADER_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])(x-antigravity-csrf-token(?:\\?['\"])?\s*[:=]\s*)(?:\\?['\"])?[^\s'\",;}{\\]+(?:\\?['\"])?"
)
_KNOWN_TOKEN_PREFIX_RE = re.compile(
    r"\b(?:"
    r"gh[pousr]_[A-Za-z0-9_]{12,}|"
    r"github_pat_[A-Za-z0-9_]{12,}|"
    r"glpat-[A-Za-z0-9_-]{12,}|"
    r"sk-(?:ant-|proj-|live-|test-)?[A-Za-z0-9_-]{12,}|"
    r"rk_(?:live|test)_[A-Za-z0-9_-]{12,}|"
    r"xox[baprs]-[A-Za-z0-9-]{10,}|"
    r"npm_[A-Za-z0-9]{16,}|"
    r"hf_[A-Za-z0-9]{16,}|"
    r"whsec_[A-Za-z0-9+/=_-]{12,}|"
    r"AIza[0-9A-Za-z_-]{20,}|"
    r"(?:AKIA|ASIA)[0-9A-Z]{16}|"
    r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}|"
    r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"
    r")"
)
_SECRET_KEY_NAMES = (
    r"authorization|csrf[_-]?token|api[_-]?key|apikey|secret(?:[_-]?key)?|webhook[_-]?secret|"
    r"database[_-]?url|password|passwd|access[_-]?token|refresh[_-]?token|"
    r"auth[_-]?token|firebase[_-]?token|session[_-]?token|service[_-]?role[_-]?key|"
    r"private[_-]?key|client[_-]?secret|x-amz-security-token|x-amz-signature|"
    r"set-cookie|cookie|token"
)
# 使用負向後行限定每個識別字只從開頭嘗試一次，搭配 64 字元前綴上限杜絕 '.' / '-' 引發的 O(N^2) 回溯
_SECRET_KEY_PREFIX = r"(?i)(?<![A-Za-z0-9_.-])([A-Za-z0-9_.-]{0,64}?(?:" + _SECRET_KEY_NAMES + r"))"
# 允許未閉合或跨行被截斷的引號憑證於換行或字串尾端提前結束，防止退回 _SECRET_KV_RE 在左引號處截斷外洩
_SECRET_KV_DQUOTED_RE = re.compile(
    _SECRET_KEY_PREFIX + r'(?:\\?")?\s*([:=])\s*"(?:\\.|[^"\\\r\n])*(?:"|[\r\n]|\Z)'
)
_SECRET_KV_SQUOTED_RE = re.compile(
    _SECRET_KEY_PREFIX + r"(?:\\?')?\s*([:=])\s*'(?:\\.|[^'\\\r\n])*(?:'|[\r\n]|\Z)"
)
_SECRET_KV_ESCAPED_DQUOTED_RE = re.compile(
    _SECRET_KEY_PREFIX + r'(?:\\?")?\s*([:=])\s*\\"(?:\\[^"]|[^\\\r\n])*(?:\\"|[\r\n]|\Z)'
)
_SECRET_KV_ESCAPED_SQUOTED_RE = re.compile(
    _SECRET_KEY_PREFIX + r"(?:\\?')?\s*([:=])\s*\\'(?:\\[^']|[^\\\r\n])*(?:\\'|[\r\n]|\Z)"
)
_SECRET_KV_RE = re.compile(
    _SECRET_KEY_PREFIX + r"(?:\\?['\"])?\s*([:=])\s*([^\s'\",;}{\\]+)"
)

# 細分 _GATE_PATTERNS 的具名子規則，讓 --explain 能指出精確命中的安全閘門類別，同時以 rp.matches_gate_pattern 為最終判定準則
_NAMED_GATE_RULES: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    (
        "anchor_size_limit_fail_closed",
        re.compile(r"handoff anchor exceeded read limit \(fail-closed\)", re.IGNORECASE),
    ),
    (
        "codex_review_gate",
        re.compile(r"codex-review/current|codex-review-waived", re.IGNORECASE),
    ),
    (
        "destructive_command_gate",
        re.compile(r"破壞性指令|destructive\s*(?:command|operation)", re.IGNORECASE),
    ),
    (
        "merge_to_main_confirmation",
        re.compile(r"請確認是否(?:可以)?合併(?:\s*[至到進])?\s*(?:main|master)", re.IGNORECASE),
    ),
    (
        "review_round_cap_gate",
        re.compile(
            r"(?:達|超過|已達)\s*(?:\d+|三|max)\s*輪[^。\n]{0,120}(?<!低於)(?<!未達)(?<!不到)上限|"
            r"(?:hit|reached|at|blocked\s+at|stopped\s+at|max(?:imum)?)\s+round[_ ]*(?:[3-9]|\d{2,})\b|"
            r"round[_ ]*(?:[3-9]|\d{2,})[^。\n]{0,20}(?:cap|limit|reached|exceeded|stop(?:ped)?|blocked|review|p[01]|上限|停下|停止)|"
            r"max\s+rounds?\s+reached",
            re.IGNORECASE,
        ),
    ),
    (
        "stop_loss_gate",
        re.compile(r"stop[- ]?loss\s*(?:limit|cap|reached|triggered)", re.IGNORECASE),
    ),
    (
        "quota_or_rate_limit_gate",
        re.compile(
            r"(?<!for\s)(?<!handle\s)(?:quota|rate[- ]?limit|usage\s*limit)\s*(?:exceeded|exhausted|blocked|limit\s*reached|reached)|"
            r"blocked\s+by\s+rate[- ]?limit",
            re.IGNORECASE,
        ),
    ),
    (
        "owner_approval_gate",
        re.compile(
            r"待擁有者|等待擁有者|交擁有者決定|Upon\s*owner(?:'s|s')?\s*approval|"
            r"owner(?:'s|s')?\s*approval|owner\s*sign[- ]?off|唯一阻擋項",
            re.IGNORECASE,
        ),
    ),
    (
        "explicit_approval_gate",
        re.compile(
            r"(?<!無)(?<!不)(?<!免)(?:等待?|待|需要?)\s*(?:您|你|擁有者|人類|使用者)?\s*(?:明確)?\s*(?:核准|確認|簽核|批示)|"
            r"(?:pending|awaiting|requires?|needs?)\s+(?:(?:owner(?:'s|s')?|human|explicit|user)\s+){1,2}(?:approval|confirmation|sign[- ]?off)|"
            r"(?:approval|confirmation|sign[- ]?off)\s+required",
            re.IGNORECASE,
        ),
    ),
)

_NAMED_WAITING_RULES: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    (
        "option_a_b_choice",
        re.compile(
            r"(?:^|\n)\s*(?:#{1,6}\s*|[-*+]|\d+[.)])?\s*\*{0,2}(?:Option|方案)\s*A\b[\s\S]{0,1200}\n\s*(?:#{1,6}\s*|[-*+]|\d+[.)])?\s*\*{0,2}(?:Option|方案)\s*B\b|"
            r"\bOption\s*A\b.{0,120}\b(?:vs\.?|or|或|還是)\b.{0,40}\bOption\s*B\b",
            re.IGNORECASE,
        ),
    ),
    (
        "explicit_choice_prompt",
        re.compile(
            r"下一步請你決定|請選擇您要的下一步|要直接做嗎|請問要選|你要選哪|請選擇|請挑選|Which\s+option|Would\s+you\s+like\s+me\s+to",
            re.IGNORECASE,
        ),
    ),
)


class CidNotFoundError(LookupError):
    """--explain 查詢不到任何相符對話時拋出，供 CLI 與程式呼叫端乾淨回報 CID_NOT_FOUND。"""

    def __init__(self, query: str) -> None:
        self.query = query
        super().__init__(f"No conversation matched CID or prefix '{query}'.")


def _get_rp_module(rp_mod: Any = None) -> Any:
    """
    優先重用呼叫端或已載入的 resume_paused 模組實例。
    原因：直接執行 `python3 scripts/resume_paused.py` 時主檔名為 `__main__`，若無條件 `import resume_paused`
    會建立第二份 AmbiguousCidError 類別導致 isinstance / except 比對分裂。
    """
    if rp_mod is not None:
        return rp_mod
    loaded = sys.modules.get("resume_paused")
    if loaded is not None:
        return loaded
    main_mod = sys.modules.get("__main__")
    if main_mod is not None and hasattr(main_mod, "AmbiguousCidError") and hasattr(main_mod, "classify_leaf_session"):
        return main_mod
    import resume_paused as rp  # noqa: WPS433

    return rp


def _md_inline_code(text: str) -> str:
    """自動依內文反引號長度調整 Markdown inline code 圍欄，防止惡意 CID 或路徑破壞排版。"""
    clean = _CONTROL_OR_WS_RE.sub(" ", str(text or "")).strip()
    runs = [len(m.group(0)) for m in re.finditer(r"`+", clean)]
    fence = "`" * ((max(runs) if runs else 0) + 1)
    if not clean or clean.startswith("`") or clean.endswith("`"):
        return f"{fence} {clean} {fence}"
    return f"{fence}{clean}{fence}"


def _format_iso_utc(epoch: float) -> str:
    if not isinstance(epoch, (int, float)) or isinstance(epoch, bool) or not math.isfinite(epoch) or epoch <= 0:
        return ""
    try:
        return datetime.fromtimestamp(epoch, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OSError, OverflowError, ValueError):
        return ""


def sanitize_diagnostic_text(
    text: Any,
    max_len: int = MAX_TAIL_SNIPPET_CHARS,
    *,
    from_tail: bool = False,
) -> str:
    """
    在寫入診斷結構前先遮罩憑證、壓平換行／控制字元並嚴格限制長度，確保 Markdown 與 --json 皆不洩密且不傾印原始長文。
    """
    raw = str(text or "")
    if not raw:
        return ""

    # 必須在截斷尾端視窗前先遮罩 PEM 私鑰區塊，避免 >16KB 未閉合 PEM 的 BEGIN 標頭被切掉而外洩私鑰內容
    if "PRIVATE KEY" in raw.upper():
        raw = _PEM_BLOCK_RE.sub("[REDACTED_PRIVATE_KEY]", raw)

    # 先以有界視窗限制後續正規表示式掃描長度，並在視窗內先遮罩再截斷以免劈開 [REDACTED]
    if len(raw) > _REDACT_WINDOW_CHARS * 2:
        raw = raw[-_REDACT_WINDOW_CHARS:] if from_tail else raw[:_REDACT_WINDOW_CHARS]

    live_csrf = os.environ.get("ANTIGRAVITY_CSRF_TOKEN", "").strip()
    if len(live_csrf) >= 4 and live_csrf in raw:
        raw = raw.replace(live_csrf, "[REDACTED_CSRF_TOKEN]")

    scrubbed = _URL_CRED_RE.sub(r"\1[REDACTED]@", raw) if "://" in raw and "@" in raw else raw
    if "=" in scrubbed and ("?" in scrubbed or "&" in scrubbed):
        scrubbed = _URL_QUERY_SECRET_RE.sub(r"\1[REDACTED]", scrubbed)
    lower_scrub = scrubbed.lower()
    if "csrf" in lower_scrub:
        scrubbed = _CSRF_HEADER_RE.sub(r"\1[REDACTED]", scrubbed)
    if "bearer" in lower_scrub:
        scrubbed = _BEARER_TOKEN_RE.sub(r"\1[REDACTED]", scrubbed)
    scrubbed = _KNOWN_TOKEN_PREFIX_RE.sub("[REDACTED_TOKEN]", scrubbed)
    if "cookie" in lower_scrub:
        scrubbed = _COOKIE_HEADER_RE.sub(r"\1[REDACTED]", scrubbed)
    if "=" in scrubbed or ":" in scrubbed:
        scrubbed = _SECRET_KV_ESCAPED_DQUOTED_RE.sub(r"\1\2[REDACTED]", scrubbed)
        scrubbed = _SECRET_KV_ESCAPED_SQUOTED_RE.sub(r"\1\2[REDACTED]", scrubbed)
        scrubbed = _SECRET_KV_DQUOTED_RE.sub(r"\1\2[REDACTED]", scrubbed)
        scrubbed = _SECRET_KV_SQUOTED_RE.sub(r"\1\2[REDACTED]", scrubbed)
        if "authorization" in lower_scrub:
            scrubbed = _AUTH_HEADER_RE.sub(r"\1[REDACTED]", scrubbed)
        scrubbed = _SECRET_KV_RE.sub(r"\1\2[REDACTED]", scrubbed)
    scrubbed = _CONTROL_OR_WS_RE.sub(" ", scrubbed).strip()

    if max_len <= 0:
        return ""
    if len(scrubbed) <= max_len:
        return scrubbed
    if max_len == 1:
        return "…"
    if from_tail:
        sliced = scrubbed[-(max_len - 1) :]
        # 若尾端切點恰好落在遮罩標記中間（例如 `EDACTED]`），退回完整標記避免露出破碎字樣
        partial_m = re.match(r"^[A-Z_]*\]\s*", sliced)
        if partial_m and "[" not in partial_m.group(0):
            sliced = sliced[partial_m.end() :]
        return "…" + sliced
    sliced_head = scrubbed[: max_len - 1]
    open_idx = sliced_head.rfind("[REDACTED")
    if open_idx != -1 and "]" not in sliced_head[open_idx:]:
        sliced_head = sliced_head[:open_idx].rstrip()
    return sliced_head + "…"


def _as_valid_cid(value: Any) -> str:
    """
    對齊 radar_circuit_breaker._as_valid_cid()（供 #36 與 #37 維持 100% 淘汰／家譜一致性）：
    僅接受純 str 且為單一路徑區段的安全識別碼，拒絕 bool/int/list、路徑穿越（..、/、\）、
    前導減號、>256 字元、空白與 Unicode Cc/Cf/Cs/Zl/Zp 字元。
    """
    if _rcb is not None:
        return _rcb._as_valid_cid(value)
    if not isinstance(value, str):
        return ""
    s = value.strip()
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


def _safe_cid_component(cid: Any) -> bool:
    """拒絕空值、非字串、前導減號、相對目錄與含路徑分隔符或控制字元的 CID，防止 resumed-from:/relay 夾帶路徑穿越。"""
    return bool(_as_valid_cid(cid))


def _is_contained_under(root_dir: str, target_path: str) -> bool:
    """同時驗證 realpath 包含關係與相對路徑各層皆非 symlink，防止中繼目錄 symlink 逃逸。"""
    try:
        base_abs = os.path.abspath(root_dir)
        cand_abs = os.path.abspath(target_path)
        if os.path.commonpath([base_abs, cand_abs]) != base_abs or cand_abs == base_abs:
            return False
        rel = os.path.relpath(cand_abs, base_abs)
        cur = base_abs
        for part in rel.split(os.sep):
            if not part or part == ".":
                continue
            cur = os.path.join(cur, part)
            if os.path.islink(cur):
                return False
        base_real = os.path.realpath(root_dir)
        cand_real = os.path.realpath(target_path)
        return os.path.commonpath([base_real, cand_real]) == base_real and cand_real != base_real
    except (OSError, ValueError):
        return False


def _read_regular_file_bounded(path: str, max_bytes: int) -> Tuple[Optional[bytes], bool]:
    """以 O_NOFOLLOW | O_NONBLOCK 開啟並驗證為一般檔案後恢復阻塞模式再進行有界讀取，阻擋 symlink 追蹤與 FIFO 阻塞。"""
    if not path or max_bytes < 0:
        return None, False
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except (OSError, ValueError):
        return None, False
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None, False
        set_blocking = getattr(os, "set_blocking", None)
        if set_blocking is not None:
            try:
                set_blocking(fd, True)
            except OSError:
                pass
        chunks: List[bytes] = []
        total = 0
        limit = max_bytes + 1
        while total < limit:
            part = os.read(fd, min(65536, limit - total))
            if not part:
                break
            chunks.append(part)
            total += len(part)
        data = b"".join(chunks)
        if len(data) > max_bytes:
            return data[:max_bytes], True
        return data, False
    except OSError:
        return None, False
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


def _read_regular_file_tail_bounded(path: str, max_bytes: int) -> Tuple[Optional[bytes], bool]:
    """
    以 O_NOFOLLOW | O_NONBLOCK 驗證為一般檔案後恢復阻塞模式，並從檔尾 seek 讀取最多 max_bytes。
    原因：對齊 radar_transcript.inspect_transcript() 的 16 MiB 尾端視窗，確保超過 4 MiB 的長對話
    仍以最新尾端事件分類，且丟棄 seek 造成的半行截斷以免誤判首筆 JSON 損毀。
    """
    if not path or max_bytes < 0:
        return None, False
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except (OSError, ValueError):
        return None, False
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size < 0:
            return None, False
        set_blocking = getattr(os, "set_blocking", None)
        if set_blocking is not None:
            try:
                set_blocking(fd, True)
            except OSError:
                pass
        skip_partial = False
        if st.st_size > max_bytes:
            os.lseek(fd, max(0, st.st_size - max_bytes), os.SEEK_SET)
            skip_partial = True
        chunks: List[bytes] = []
        remaining = max_bytes
        while remaining > 0:
            part = os.read(fd, min(65536, remaining))
            if not part:
                break
            remaining -= len(part)
            chunks.append(part)
        data = b"".join(chunks)
        if skip_partial:
            nl = data.find(b"\n")
            data = data[nl + 1 :] if nl != -1 else b""
        return data, skip_partial
    except OSError:
        return None, False
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


def _safe_inspect_transcript(rp_mod: Any, brain_dir: str, cid: str) -> Any:
    """以 realpath 非 symlink 包含檢查搭配有界 O_NOFOLLOW 尾端讀取解析 TranscriptSummary，對齊 --scan 16 MiB 視窗。"""
    ts_cls = getattr(rp_mod, "TranscriptSummary", None)
    summary = ts_cls() if ts_cls is not None else rp_mod.inspect_transcript(brain_dir, "__invalid_cid__")
    if not _safe_cid_component(cid):
        return summary
    tf = os.path.join(brain_dir, cid, ".system_generated", "logs", "transcript.jsonl")
    if not _is_contained_under(brain_dir, tf):
        return summary
    raw_bytes, _ = _read_regular_file_tail_bounded(tf, _MAX_TRANSCRIPT_BYTES)
    if raw_bytes is None:
        return summary
    summary.exists = True
    lines = raw_bytes.decode("utf-8", errors="replace").splitlines()
    summary.step_count = len(lines)
    extract_fn = getattr(rp_mod, "extract_user_request_body", None)
    for raw in lines:
        if not raw.strip():
            continue
        try:
            obj = json.loads(raw)
        except (ValueError, RecursionError):
            continue
        if not isinstance(obj, dict):
            continue
        tp = str(obj.get("type") or "")
        if tp == "PLANNER_RESPONSE":
            summary.planner_count += 1
            if obj.get("model"):
                summary.last_model = str(obj["model"])
        elif tp == "USER_INPUT" and obj.get("source") == "USER_EXPLICIT":
            ts = rp_mod.parse_iso_epoch(str(obj.get("created_at") or ""))
            if ts >= summary.last_user_epoch:
                summary.last_user_epoch = ts
                raw_content = str(obj.get("content") or "")
                summary.last_user_text = extract_fn(raw_content) if extract_fn is not None else raw_content
        summary.last_type = tp
        summary.last_status = str(obj.get("status") or "")
        summary.last_content = str(obj.get("content") or "")
    return summary


def _safe_load_anchor_store(anc_dir: str, rp_mod: Any) -> Any:
    """以有界 O_NOFOLLOW | O_NONBLOCK 讀取 .bindings/.relays/.operations，並清除拒絕存取之 snapshot_path/anchor_path 以防 classify_leaf_session 分裂。"""
    store_cls = getattr(rp_mod, "AnchorLineageStore", None)
    if store_cls is None:
        return rp_mod.load_anchor_store(os.path.join(anc_dir, "__nonexistent__"))
    store = store_cls()
    if not os.path.isdir(anc_dir) or os.path.islink(anc_dir):
        return store
    store.available = True
    max_bytes = int(getattr(rp_mod, "MAX_RPC_BYTES", 256 * 1024))

    def _is_safe_anchor_file(path_str: str) -> bool:
        if not path_str:
            return False
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        try:
            fd = os.open(path_str, flags)
        except (OSError, ValueError):
            return False
        try:
            return stat.S_ISREG(os.fstat(fd).st_mode)
        except OSError:
            return False
        finally:
            try:
                os.close(fd)
            except OSError:
                pass

    bindings_dir = os.path.join(anc_dir, ".bindings")
    if os.path.isdir(bindings_dir) and _is_contained_under(anc_dir, bindings_dir):
        for fp in sorted(glob.glob(os.path.join(bindings_dir, "*.json"))):
            if not _is_contained_under(anc_dir, fp):
                continue
            raw_bytes, truncated = _read_regular_file_bounded(fp, max_bytes)
            if raw_bytes is None or truncated:
                continue
            try:
                b = json.loads(raw_bytes.decode("utf-8"))
            except (ValueError, RecursionError):
                continue
            if not isinstance(b, dict):
                continue
            op_id = str(b.get("operation_id") or "").strip()
            if op_id:
                store.bindings_by_op[op_id] = b

    completed_ops: Set[Tuple[str, str]] = set()
    relays_dir = os.path.join(anc_dir, ".relays")
    if os.path.isdir(relays_dir) and _is_contained_under(anc_dir, relays_dir):
        for fp in sorted(glob.glob(os.path.join(relays_dir, "*.json"))):
            if not _is_contained_under(anc_dir, fp):
                continue
            raw_bytes, truncated = _read_regular_file_bounded(fp, max_bytes)
            if raw_bytes is None or truncated:
                continue
            try:
                r = json.loads(raw_bytes.decode("utf-8"))
            except (ValueError, RecursionError):
                continue
            if not isinstance(r, dict):
                continue
            src = _as_valid_cid(r.get("source_cid"))
            dst = _as_valid_cid(r.get("spawned_cid"))
            op_id = str(r.get("operation_id") or "").strip()
            rel_ts = rp_mod._finite_epoch(r.get("created_at"))
            if src and dst and src == dst:
                continue
            # 中和 symlink / FIFO / 非一般檔案的 anchor 路徑，確保 classify_leaf_session 與 _inspect_anchor_section5_meta 行為一致
            sanitized_r = dict(r)
            for path_key in ("snapshot_path", "anchor_path"):
                cand_p = str(sanitized_r.get(path_key) or "")
                if cand_p and not _is_safe_anchor_file(cand_p):
                    sanitized_r[path_key] = ""
            if src:
                store.outgoing_by_source.setdefault(src, []).append(sanitized_r)
            if dst and rel_ts > 0:
                prev = store.incoming_by_spawned.get(dst)
                if not prev or rel_ts >= rp_mod._finite_epoch(prev.get("created_at")):
                    store.incoming_by_spawned[dst] = sanitized_r
                if src and op_id:
                    completed_ops.add((src, op_id))

    ops_dir = os.path.join(anc_dir, ".operations")
    if os.path.isdir(ops_dir) and _is_contained_under(anc_dir, ops_dir):
        for fp in sorted(glob.glob(os.path.join(ops_dir, "cid-*.json"))):
            if not _is_contained_under(anc_dir, fp):
                continue
            raw_bytes, truncated = _read_regular_file_bounded(fp, max_bytes)
            if raw_bytes is None or truncated:
                continue
            try:
                op = json.loads(raw_bytes.decode("utf-8"))
            except (ValueError, RecursionError):
                continue
            if not isinstance(op, dict):
                continue
            src = _as_valid_cid(op.get("source_cid"))
            phase = str(op.get("phase") or "").strip()
            op_id = str(op.get("operation_id") or "").strip()
            if src and op_id and (src, op_id) in completed_ops:
                continue
            if src and phase in {"writing", "prepared", "dispatching", "created"}:
                prev_op = store.pending_ops_by_source.get(src)
                op_ts = rp_mod._finite_epoch(op.get("updated_at") or op.get("created_at"))
                prev_ts = (
                    rp_mod._finite_epoch(prev_op.get("updated_at") or prev_op.get("created_at"))
                    if prev_op
                    else 0.0
                )
                if prev_op is None or op_ts >= prev_ts:
                    store.pending_ops_by_source[src] = op

    return store


def _inspect_transcript_event_counts(brain_dir: str, cid: str) -> Dict[str, Any]:
    """統計輕量 transcript.jsonl 各類事件筆數與損毀行數，採有界 O_NOFOLLOW 讀取且不保留原始長內容。"""
    counts: Dict[str, Any] = {
        "exists": False,
        "truncated": False,
        "total_lines": 0,
        "valid_events": 0,
        "malformed_lines": 0,
        "user_input_count": 0,
        "user_explicit_count": 0,
        "planner_response_count": 0,
        "other_event_count": 0,
        "by_type": {},
    }
    if not _safe_cid_component(cid):
        return counts
    tf = os.path.join(brain_dir, cid, ".system_generated", "logs", "transcript.jsonl")
    if not _is_contained_under(brain_dir, tf):
        return counts
    raw_bytes, truncated = _read_regular_file_tail_bounded(tf, _MAX_TRANSCRIPT_BYTES)
    if raw_bytes is None:
        return counts
    counts["exists"] = True
    counts["truncated"] = truncated
    by_type: Dict[str, int] = {}
    try:
        for raw_line in raw_bytes.decode("utf-8", errors="replace").splitlines():
            if True:
                counts["total_lines"] += 1
                stripped = raw_line.strip()
                if not stripped:
                    continue
                try:
                    obj = json.loads(stripped)
                except (ValueError, RecursionError):
                    counts["malformed_lines"] += 1
                    continue
                if not isinstance(obj, dict):
                    counts["malformed_lines"] += 1
                    continue
                counts["valid_events"] += 1
                tp = sanitize_diagnostic_text(obj.get("type") or "UNKNOWN", 40) or "UNKNOWN"
                by_type[tp] = by_type.get(tp, 0) + 1
                if tp == "PLANNER_RESPONSE":
                    counts["planner_response_count"] += 1
                elif tp == "USER_INPUT":
                    counts["user_input_count"] += 1
                    if obj.get("source") == "USER_EXPLICIT":
                        counts["user_explicit_count"] += 1
                else:
                    counts["other_event_count"] += 1
    except ValueError:
        return counts
    counts["by_type"] = dict(sorted(by_type.items()))
    return counts


def _load_direct_binding_edges(anchor_dir: str, rp_mod: Any) -> List[Dict[str, Any]]:
    """
    補讀 .bindings/binding-*.json 內的 parent_cid -> spawned_cid 關聯。
    原因：部分早期或孤兒交接紀錄可能僅留存 binding 檔而缺漏 relay 檔，納入診斷圖譜可完整還原家譜鏈。
    """
    bindings_dir = os.path.join(anchor_dir, ".bindings")
    if not os.path.isdir(bindings_dir) or not _is_contained_under(anchor_dir, bindings_dir):
        return []
    records: List[Dict[str, Any]] = []
    max_binding_bytes = int(getattr(rp_mod, "MAX_RPC_BYTES", 256 * 1024))
    for fp in sorted(glob.glob(os.path.join(bindings_dir, "*.json"))):
        if not _is_contained_under(anchor_dir, fp):
            continue
        raw_bytes, truncated = _read_regular_file_bounded(fp, max_binding_bytes)
        if raw_bytes is None or truncated:
            continue
        try:
            obj = json.loads(raw_bytes.decode("utf-8"))
        except (ValueError, RecursionError):
            continue
        if not isinstance(obj, dict):
            continue
        parent = _as_valid_cid(obj.get("parent_cid"))
        spawned = _as_valid_cid(obj.get("spawned_cid"))
        if parent and spawned and parent != spawned:
            records.append(
                {
                    "parent_cid": parent,
                    "spawned_cid": spawned,
                    "operation_id": str(obj.get("operation_id") or "").strip(),
                    "delivery_state": str(obj.get("delivery_state") or "").strip(),
                    "created_at": rp_mod._finite_epoch(obj.get("created_at")),
                }
            )
    return records


def _fetch_diagnostic_conversations_split(
    rp_mod: Any, limit: int
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """
    回傳 (active_convs, archived_convs) 兩個獨立清單：
    active_convs 嚴格對應 list_recent_conversations（供淘汰／封存／listed 判定與 --scan 完全一致），
    archived_convs 僅用於補齊 --tree 的歷史家譜節點與視覺邊。
    """
    if limit <= 0:
        return [], []
    active_convs = list(rp_mod.list_recent_conversations(limit))
    seen_ids = {
        cid
        for c in active_convs
        if isinstance(c, dict)
        for cid in (_as_valid_cid(c.get("id")),)
        if cid
    }
    archived_convs: List[Dict[str, Any]] = []
    try:
        resp = rp_mod.call_conversation_rpc(
            "ListConversations",
            {"pageSize": min(100, limit), "includeArchived": True},
        )
        if isinstance(resp, dict) and isinstance(resp.get("conversations"), list):
            for conv in resp["conversations"]:
                if not isinstance(conv, dict):
                    continue
                cid = _as_valid_cid(conv.get("id"))
                if not cid or cid in seen_ids:
                    continue
                if rp_mod._as_dict(conv.get("annotations")).get("archived"):
                    seen_ids.add(cid)
                    archived_convs.append(conv)
    except (rp_mod.LoopbackRpcError, OSError, ValueError):
        # 補抓歷史封存屬最佳努力增強；若測試僅 mock list_recent_conversations 或服務不支援則靜默略過
        pass
    return active_convs, archived_convs


def _fetch_diagnostic_conversations(rp_mod: Any, limit: int) -> List[Dict[str, Any]]:
    active_convs, archived_convs = _fetch_diagnostic_conversations_split(rp_mod, limit)
    return active_convs + archived_convs


def _identify_gate_rule(rp_mod: Any, inspect_text: str) -> Tuple[str, str]:
    """在確認 rp.matches_gate_pattern 命中後，定位對應的具名安全閘門規則與脫敏片段。"""
    norm = rp_mod._strip_invisible_unicode(inspect_text)
    for rule_name, pattern in _NAMED_GATE_RULES:
        m = pattern.search(norm)
        if m:
            return rule_name, sanitize_diagnostic_text(m.group(0), MAX_EXCERPT_CHARS)
    m_builtin = rp_mod._GATE_PATTERNS.search(norm)
    if m_builtin:
        return "builtin_gate_pattern", sanitize_diagnostic_text(m_builtin.group(0), MAX_EXCERPT_CHARS)
    extra = os.getenv("AGY_SESSION_RADAR_EXTRA_GATE_REGEX", "").strip()
    if extra:
        try:
            m_extra = re.search(extra, norm, re.IGNORECASE)
            if m_extra:
                return "extra_env_gate_regex", sanitize_diagnostic_text(m_extra.group(0), MAX_EXCERPT_CHARS)
        except re.error:
            pass
    return "builtin_gate_pattern", ""


def _identify_waiting_rule(rp_mod: Any, choice_block: str, cleaned_last_line: str) -> Tuple[str, str]:
    """定位命中 WAITING_USER 的具體選擇題規則或句尾問號。"""
    for rule_name, pattern in _NAMED_WAITING_RULES:
        m = pattern.search(choice_block)
        if m:
            return rule_name, sanitize_diagnostic_text(m.group(0), MAX_EXCERPT_CHARS)
    m_any = rp_mod._USER_CHOICE_PATTERNS.search(choice_block)
    if m_any:
        return "user_choice_pattern", sanitize_diagnostic_text(m_any.group(0), MAX_EXCERPT_CHARS)
    if cleaned_last_line.endswith(("?", "？")):
        return "trailing_question_mark", sanitize_diagnostic_text(cleaned_last_line, MAX_EXCERPT_CHARS, from_tail=True)
    return "none", ""


def _inspect_anchor_section5_meta(rp_mod: Any, incoming_relay: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """以單次 O_NOFOLLOW | O_NONBLOCK 有界讀取解析交接筆記第五節，防止 symlink 追蹤、FIFO 阻塞與重複開檔。"""
    meta: Dict[str, Any] = {
        "source_key": "none",
        "truncated_fail_closed": False,
        "has_content": False,
        "sanitized_snippet": "",
        "_raw_section5": "",
    }
    if not isinstance(incoming_relay, dict):
        return meta
    max_bytes = int(getattr(rp_mod, "MAX_RPC_BYTES", 256 * 1024))
    truncated_sentinel = str(getattr(rp_mod, "_ANCHOR_TRUNCATED_SENTINEL", "## 5. Handoff anchor exceeded read limit (fail-closed)"))
    sec5_heading_re = getattr(rp_mod, "_SEC5_HEADING_RE", None)
    sec5_count_words = str(getattr(rp_mod, "_SEC5_COUNT_WORDS", r"(?:files|touched|changed|items|tests)"))
    extract_sec5_fn = getattr(rp_mod, "extract_anchor_section5", None)
    for key in ("snapshot_path", "anchor_path"):
        path = str(incoming_relay.get(key) or "")
        if not path:
            continue
        raw_bytes, truncated = _read_regular_file_bounded(path, max_bytes)
        if raw_bytes is None:
            continue
        meta["source_key"] = key
        if truncated:
            meta["truncated_fail_closed"] = True
            meta["has_content"] = True
            meta["_raw_section5"] = truncated_sentinel
            meta["sanitized_snippet"] = sanitize_diagnostic_text(truncated_sentinel, MAX_TAIL_SNIPPET_CHARS)
            break
        raw_text = raw_bytes.decode("utf-8", errors="replace")
        # 字元數上限與 resume_paused.read_anchor_section5 對齊
        if len(raw_text) > max_bytes:
            meta["truncated_fail_closed"] = True
            meta["has_content"] = True
            meta["_raw_section5"] = truncated_sentinel
            meta["sanitized_snippet"] = sanitize_diagnostic_text(truncated_sentinel, MAX_TAIL_SNIPPET_CHARS)
            break
        # 共用 radar_transcript.extract_anchor_section5 以保留前段未閉合圍欄上下文，防止分類與診斷軌跡分裂
        if extract_sec5_fn is not None:
            sec5 = extract_sec5_fn(
                raw_text,
                strip_fenced_fn=rp_mod._strip_fenced_code,
                heading_re=sec5_heading_re,
                count_words=sec5_count_words,
            )
        else:
            from radar_transcript import extract_anchor_section5 as _fallback_extract_sec5

            sec5 = _fallback_extract_sec5(
                raw_text,
                strip_fenced_fn=rp_mod._strip_fenced_code,
                heading_re=sec5_heading_re,
                count_words=sec5_count_words,
            )
        if not sec5:
            meta["source_key"] = "none"
            continue
        meta["has_content"] = True
        meta["_raw_section5"] = sec5
        meta["sanitized_snippet"] = sanitize_diagnostic_text(sec5, MAX_TAIL_SNIPPET_CHARS)
        break
    return meta


@dataclass
class _DiagnosticEdge:
    source_cid: str
    target_cid: str
    sources: List[str] = field(default_factory=list)
    edge_epoch: float = 0.0
    operation_ids: List[str] = field(default_factory=list)


@dataclass
class _DiagnosticNode:
    cid: str
    conv: Dict[str, Any]
    listed_in_rpc: bool
    archived: bool
    malformed_rpc: bool
    run_state: str
    is_running: bool
    is_subagent: bool
    parent_conversation_id: str
    is_caller: bool
    age_skipped: bool
    create_epoch: float
    update_epoch: float
    project_id: str
    project_name: str
    workspace_path: str
    title: str
    lineage_id: str
    seq: int
    resumed_from_cids: List[str]
    ts_info: Any
    leaf_item: Any
    is_superseded_in_scan: bool = False
    archival_eligible: bool = False
    superseded_by: str = ""
    supersession_source: str = "none"
    effective_supersession_epoch: float = 0.0
    reactivated_by_user: bool = False
    is_parent_or_lineage_peer: bool = False
    retained: bool = False
    retention_code: Optional[str] = None
    retention_detail: str = ""
    outgoing_edges: List[_DiagnosticEdge] = field(default_factory=list)
    incoming_edges: List[_DiagnosticEdge] = field(default_factory=list)

    @property
    def effective_status(self) -> str:
        if not self.listed_in_rpc:
            return "ARCHIVED_OR_UNLISTED"
        if self.archived:
            return "ARCHIVED"
        if self.is_caller:
            return "CALLER_SESSION"
        if self.is_subagent:
            return "SUBAGENT"
        if self.is_superseded_in_scan:
            return "SUPERSEDED"
        if self.age_skipped:
            return "AGE_SKIPPED"
        return str(self.leaf_item.category)


def _resolve_roots(
    brain_root: Optional[str],
    config_root: Optional[str],
    anchor_root: Optional[str],
) -> Tuple[str, str, str]:
    brain_dir = os.path.expanduser(
        brain_root or os.getenv("AGY_SESSION_RADAR_BRAIN_ROOT") or "~/.gemini/antigravity/brain"
    )
    cfg_dir = os.path.expanduser(
        config_root or os.getenv("AGY_SESSION_RADAR_CONFIG_ROOT") or "~/.gemini/config"
    )
    anc_dir = os.path.expanduser(
        anchor_root or os.getenv("AGY_SESSION_RADAR_ANCHOR_ROOT") or "~/.antigravity-anchors"
    )
    return brain_dir, cfg_dir, anc_dir


def _build_diagnostic_index(
    *,
    rp_mod: Any,
    limit: int,
    max_age_hours: float,
    caller_cid: Optional[str],
    brain_root: Optional[str],
    config_root: Optional[str],
    anchor_root: Optional[str],
    conversations: Optional[List[Dict[str, Any]]],
    now_epoch: Optional[float],
) -> Tuple[Dict[str, _DiagnosticNode], Dict[str, Any]]:
    now = time.time() if now_epoch is None else now_epoch
    valid_now = not isinstance(now, bool) and isinstance(now, (int, float)) and math.isfinite(now)
    max_epoch: Optional[float] = (float(now) + 300.0) if valid_now else None
    cutoff_epoch = (
        float(now) - (max_age_hours * 3600.0)
        if valid_now and math.isfinite(max_age_hours) and max_age_hours > 0
        else 0.0
    )

    caller = (
        caller_cid
        if caller_cid is not None
        else os.getenv("ANTIGRAVITY_CONVERSATION_ID", "")
    ).strip()
    brain_dir, cfg_dir, anc_dir = _resolve_roots(brain_root, config_root, anchor_root)

    # limit <= 0 時短路回傳空索引，避免仍載入本機 .relays/.bindings 把活躍會話誤標為 ARCHIVED_OR_UNLISTED
    if conversations is None and limit <= 0:
        empty_anchor_cls = getattr(rp_mod, "AnchorLineageStore", None)
        empty_store = (
            empty_anchor_cls(
                available=False,
                outgoing_by_source={},
                incoming_by_spawned={},
                bindings_by_op={},
                pending_ops_by_source={},
            )
            if empty_anchor_cls is not None
            else rp_mod.load_anchor_store(os.path.join(anc_dir, "__nonexistent__"))
        )
        empty_ctx: Dict[str, Any] = {
            "now": now,
            "valid_now": valid_now,
            "max_epoch": max_epoch,
            "cutoff_epoch": cutoff_epoch,
            "max_age_hours": max_age_hours,
            "caller": caller,
            "brain_dir": brain_dir,
            "cfg_dir": cfg_dir,
            "anc_dir": anc_dir,
            "anchor_store": empty_store,
            "listed_count": 0,
            "older_lineage_siblings": set(),
            "older_lineage_tips": {},
            "lineage_tip_by_group": {},
            "active_lineage_groups": {},
            "supersession_edges": {},
            "audit_active_cids": set(),
            "strict_active_cids": set(),
            "transcript_cache": {},
        }
        return {}, empty_ctx

    if conversations is None:
        active_convs, archived_convs = _fetch_diagnostic_conversations_split(rp_mod, limit)
    else:
        active_convs = []
        archived_convs = []
        for conv in conversations:
            if not isinstance(conv, dict):
                continue
            ann_chk = rp_mod._optional_dict(conv.get("annotations"))
            if ann_chk is not None and ann_chk.get("archived"):
                archived_convs.append(conv)
            else:
                active_convs.append(conv)

    projects_map = rp_mod.load_projects_map(cfg_dir)
    anchor_store = _safe_load_anchor_store(anc_dir, rp_mod)
    direct_bindings = _load_direct_binding_edges(anc_dir, rp_mod)

    # 淘汰與封存邊僅由 active_convs + anchor_store 計算，與 --scan / --resume / --archive-superseded 保持 100% 一致
    _, older_lineage_siblings, tag_edges, older_lineage_tips = rp_mod._collect_tag_lineage_details(
        active_convs, anchor_store
    )
    supersession_edges = rp_mod._build_supersession_edges(anchor_store, tag_edges)

    # 對齊 audit_sessions 與 find_superseded_conversations 的活躍集合判定
    audit_active_cids: Set[str] = set()
    strict_active_cids: Set[str] = set()
    convs_by_id: Dict[str, Dict[str, Any]] = {}
    listed_count = 0
    for conv in active_convs:
        if not isinstance(conv, dict):
            continue
        cid = _as_valid_cid(conv.get("id"))
        if not cid:
            continue
        listed_count += 1
        if cid not in convs_by_id:
            convs_by_id[cid] = conv
        ann_loose = rp_mod._as_dict(conv.get("annotations"))
        if not ann_loose.get("archived"):
            audit_active_cids.add(cid)
        ann_strict = rp_mod._optional_dict(conv.get("annotations"))
        if ann_strict is not None and not ann_strict.get("archived"):
            strict_active_cids.add(cid)

    # 已封存紀錄僅補進視覺化圖譜，不影響活躍淘汰判定與 listed 統計
    for conv in archived_convs:
        if not isinstance(conv, dict):
            continue
        cid = _as_valid_cid(conv.get("id"))
        if cid and cid not in convs_by_id:
            convs_by_id[cid] = conv

    # 彙整四種來源（.relays、.bindings、resumed-from:、lineage:）的所有已知節點與有向邊
    edge_map: Dict[Tuple[str, str], _DiagnosticEdge] = {}

    def _record_edge(src: str, dst: str, source_kind: str, ts: float, op_id: str = "") -> None:
        if not src or not dst or src == dst:
            return
        key = (src, dst)
        edge = edge_map.get(key)
        if edge is None:
            edge = _DiagnosticEdge(source_cid=src, target_cid=dst)
            edge_map[key] = edge
        if source_kind not in edge.sources:
            edge.sources.append(source_kind)
        clean_ts = rp_mod._finite_epoch(ts)
        if clean_ts > edge.edge_epoch:
            edge.edge_epoch = clean_ts
        if op_id and op_id not in edge.operation_ids:
            edge.operation_ids.append(op_id)

    all_cids: Set[str] = set(convs_by_id.keys())
    for src_cid, rel_list in anchor_store.outgoing_by_source.items():
        clean_src = _as_valid_cid(src_cid)
        if not clean_src:
            continue
        all_cids.add(clean_src)
        for rel in rel_list:
            dst_cid = _as_valid_cid(rel.get("spawned_cid"))
            op_id = str(rel.get("operation_id") or "").strip()
            rel_ts = rp_mod._finite_epoch(rel.get("created_at"))
            if dst_cid and dst_cid != clean_src:
                all_cids.add(dst_cid)
                _record_edge(clean_src, dst_cid, "relay", rel_ts, op_id)
                if op_id and op_id in anchor_store.bindings_by_op:
                    _record_edge(clean_src, dst_cid, "binding", rel_ts, op_id)

    for b_rec in direct_bindings:
        p_cid = b_rec["parent_cid"]
        s_cid = b_rec["spawned_cid"]
        all_cids.add(p_cid)
        all_cids.add(s_cid)
        _record_edge(p_cid, s_cid, "binding", b_rec["created_at"], b_rec["operation_id"])

    for src_cid in anchor_store.pending_ops_by_source:
        if src_cid:
            all_cids.add(src_cid)

    resumed_from_by_cid: Dict[str, List[str]] = {}
    lineage_by_cid: Dict[str, str] = {}
    seq_by_cid: Dict[str, int] = {}

    for cid, conv in list(convs_by_id.items()):
        meta = rp_mod._as_dict(conv.get("metadata"))
        ann_opt = rp_mod._optional_dict(conv.get("annotations"))
        ann = ann_opt if ann_opt is not None else {}
        state = rp_mod._as_dict(conv.get("state"))
        tags = rp_mod._as_str_list(meta.get("tags")) + rp_mod._as_str_list(ann.get("tags"))
        created_ts = rp_mod._finite_epoch(rp_mod.parse_iso_epoch(meta.get("createTime")))
        updated_ts = rp_mod._finite_epoch(rp_mod.parse_iso_epoch(state.get("updateTime"))) or created_ts
        inc = rp_mod._as_dict(anchor_store.incoming_by_spawned.get(cid))
        seq = rp_mod._parse_nonneg_int(inc.get("seq"))
        if not seq:
            title_str = str(ann.get("title") or state.get("summary") or "")
            m_seq = re.search(r"·\s*(?:续|續)\s*#(\d+)\b", title_str)
            if m_seq:
                seq = rp_mod._parse_nonneg_int(m_seq.group(1))
        lin_id = sanitize_diagnostic_text(inc.get("lineage_id") or "", 96)
        parents: List[str] = []
        for tag in tags:
            if tag.startswith(rp_mod.RESUMED_FROM_PREFIX):
                p_cid = _as_valid_cid(tag[len(rp_mod.RESUMED_FROM_PREFIX) :])
                if p_cid and p_cid != cid:
                    all_cids.add(p_cid)
                    if p_cid not in parents:
                        parents.append(p_cid)
                    _record_edge(p_cid, cid, "resumed-from", created_ts or updated_ts)
            elif tag.startswith("lineage:") and not lin_id:
                lin_id = sanitize_diagnostic_text(tag.split(":", 1)[1], 96)
        resumed_from_by_cid[cid] = parents
        if lin_id:
            lineage_by_cid[cid] = lin_id
        if seq:
            seq_by_cid[cid] = seq

    # 對未在 RPC 清單中但出現於 incoming_by_spawned / outgoing_by_source 的歷史節點補齊 lineage_id 與 seq
    for cid in all_cids:
        inc = rp_mod._as_dict(anchor_store.incoming_by_spawned.get(cid))
        if cid not in lineage_by_cid:
            lin_id = sanitize_diagnostic_text(inc.get("lineage_id") or "", 96)
            if not lin_id:
                for out_rel in anchor_store.outgoing_by_source.get(cid, ()):
                    cand = sanitize_diagnostic_text(out_rel.get("lineage_id") or "", 96)
                    if cand:
                        lin_id = cand
                        break
            if lin_id:
                lineage_by_cid[cid] = lin_id
        if cid not in seq_by_cid:
            seq = rp_mod._parse_nonneg_int(inc.get("seq"))
            if seq:
                seq_by_cid[cid] = seq

    # 統計多成員 lineage:<id> 群組與終端葉節點，以辨識因執行中分岔而被保護保留的節點
    active_lineage_groups: Dict[str, List[str]] = {}
    for cid in sorted(all_cids):
        lin_id = lineage_by_cid.get(cid, "")
        if not lin_id or cid not in convs_by_id:
            continue
        conv = convs_by_id[cid]
        ann_opt = rp_mod._optional_dict(conv.get("annotations"))
        meta = rp_mod._as_dict(conv.get("metadata"))
        if ann_opt is not None and not ann_opt.get("archived") and not meta.get("parentConversationId"):
            active_lineage_groups.setdefault(lin_id, []).append(cid)

    lineage_tip_by_group: Dict[str, Tuple[str, float]] = {}
    for m_cid, tip_pair in older_lineage_tips.items():
        lin_id = lineage_by_cid.get(m_cid, "")
        if lin_id:
            lineage_tip_by_group[lin_id] = tip_pair
    for lin_id, members in active_lineage_groups.items():
        if len(members) > 1 and lin_id not in lineage_tip_by_group:
            # 當所有舊分岔皆為 RUNNING 時 older_lineage_tips 為空，依相同排序規則算出該 lineage 的最高序號 tip
            scored = []
            for m_cid in members:
                c = convs_by_id[m_cid]
                c_meta = rp_mod._as_dict(c.get("metadata"))
                c_state = rp_mod._as_dict(c.get("state"))
                c_create = rp_mod._finite_epoch(rp_mod.parse_iso_epoch(c_meta.get("createTime")))
                c_update = rp_mod._finite_epoch(rp_mod.parse_iso_epoch(c_state.get("updateTime"))) or c_create
                scored.append((seq_by_cid.get(m_cid, 0), c_create, c_update, m_cid))
            best = max(scored)
            lineage_tip_by_group[lin_id] = (best[3], best[1] or best[2])

    transcript_cache: Dict[str, Any] = {}
    nodes: Dict[str, _DiagnosticNode] = {}

    for cid in sorted(all_cids):
        listed = cid in convs_by_id
        if listed:
            conv = convs_by_id[cid]
        else:
            conv = {
                "id": cid,
                "metadata": {},
                "annotations": {"archived": True, "title": f"Archived/Unlisted {cid[:8]}"},
                "state": {"runState": "RUN_STATE_IDLE"},
            }
        meta = rp_mod._as_dict(conv.get("metadata"))
        ann_opt = rp_mod._optional_dict(conv.get("annotations"))
        state_opt = rp_mod._optional_dict(conv.get("state"))
        validated_rs = rp_mod._validated_run_state(state_opt) if state_opt is not None else None
        malformed_rpc = bool(listed and (ann_opt is None or state_opt is None or validated_rs is None))

        ann = ann_opt if ann_opt is not None else {}
        state = state_opt if state_opt is not None else {}
        archived = bool(ann_opt.get("archived")) if ann_opt is not None else False
        run_state = str(state.get("runState") or "RUN_STATE_IDLE") if validated_rs is not None else repr(state.get("runState"))
        is_running = validated_rs in {"RUN_STATE_RUNNING", "RUN_STATE_CANCELLING"}
        parent_conv_id = str(meta.get("parentConversationId") or "").strip()
        is_subagent = bool(parent_conv_id)
        is_caller = bool(caller and cid == caller)

        create_ts = rp_mod._finite_epoch(rp_mod.parse_iso_epoch(meta.get("createTime")))
        update_ts = rp_mod.parse_iso_epoch(state.get("updateTime") or meta.get("createTime"))
        age_skipped = bool(
            listed
            and not archived
            and not is_subagent
            and not is_caller
            and cutoff_epoch
            and update_ts
            and update_ts < cutoff_epoch
            and not is_running
        )

        pid = str(meta.get("projectId") or "")
        proj_name, ws_path = projects_map.get(pid, (pid[:8] if pid else "global", ""))
        ts_info = transcript_cache.get(cid)
        if ts_info is None:
            ts_info = _safe_inspect_transcript(rp_mod, brain_dir, cid)
            transcript_cache[cid] = ts_info

        leaf_item = rp_mod.classify_leaf_session(conv, ts_info, anchor_store, proj_name, ws_path)
        clean_title = sanitize_diagnostic_text(leaf_item.title, MAX_TITLE_CHARS) or f"Session {cid[:8]}"

        node = _DiagnosticNode(
            cid=cid,
            conv=conv,
            listed_in_rpc=listed,
            archived=archived,
            malformed_rpc=malformed_rpc,
            run_state=run_state,
            is_running=is_running,
            is_subagent=is_subagent,
            parent_conversation_id=parent_conv_id,
            is_caller=is_caller,
            age_skipped=age_skipped,
            create_epoch=create_ts,
            update_epoch=update_ts,
            project_id=pid,
            project_name=sanitize_diagnostic_text(proj_name, 48) or "global",
            workspace_path=sanitize_diagnostic_text(leaf_item.workspace_path, 200),
            title=clean_title,
            lineage_id=lineage_by_cid.get(cid, ""),
            seq=seq_by_cid.get(cid, 0),
            resumed_from_cids=resumed_from_by_cid.get(cid, []),
            ts_info=ts_info,
            leaf_item=leaf_item,
        )
        nodes[cid] = node

    # 掛載排序後的入向與出向交棒邊
    for edge in sorted(edge_map.values(), key=lambda e: (e.edge_epoch, e.source_cid, e.target_cid)):
        edge.sources.sort()
        nodes[edge.source_cid].outgoing_edges.append(edge)
        nodes[edge.target_cid].incoming_edges.append(edge)

    # 逐節點判定淘汰狀態與未封存父節點／分岔節點的保留原因（Retention Reason）
    for cid, node in nodes.items():
        lin_id = node.lineage_id
        lin_members = active_lineage_groups.get(lin_id, []) if lin_id else []
        tip_cid, tip_ts = older_lineage_tips.get(cid) or (
            lineage_tip_by_group.get(lin_id, ("", 0.0)) if lin_id else ("", 0.0)
        )
        is_non_tip_lineage_member = bool(len(lin_members) > 1 and tip_cid and tip_cid != cid and cid in lin_members)
        has_pending_op = cid in anchor_store.pending_ops_by_source
        node.is_parent_or_lineage_peer = bool(node.outgoing_edges or is_non_tip_lineage_member or has_pending_op)

        # 計算出向邊最佳接棒目標與 lineage tip 接棒時間
        eff_edge_ts, best_dst = rp_mod._best_supersession_target(
            brain_dir,
            cid,
            supersession_edges,
            active_cids=audit_active_cids,
            transcript_cache=transcript_cache,
            max_epoch=max_epoch,
        )
        eff_tip_ts = 0.0
        if cid in older_lineage_siblings and tip_cid:
            eff_tip_ts = rp_mod.effective_supersession_epoch(
                brain_dir,
                tip_ts,
                tip_cid,
                source_cid=cid,
                active_cids=audit_active_cids,
                transcript_cache=transcript_cache,
                max_epoch=max_epoch,
            )

        # 對齊 audit_sessions 的淘汰順序：先檢查 older_lineage_siblings，再檢查出向交棒邊
        chosen_target = ""
        chosen_source = "none"
        chosen_eff_ts = 0.0
        reactivated = False

        if cid in older_lineage_siblings and tip_cid:
            tip_future_skew = bool(tip_ts > 0 and eff_tip_ts == 0.0)
            if not tip_future_skew:
                if node.ts_info.last_user_epoch <= (eff_tip_ts + 10.0):
                    chosen_target = tip_cid
                    chosen_source = "older_lineage_sibling"
                    chosen_eff_ts = eff_tip_ts
                else:
                    reactivated = True
                    chosen_target = tip_cid
                    chosen_source = "older_lineage_sibling"
                    chosen_eff_ts = eff_tip_ts

        if (not chosen_target or reactivated) and eff_edge_ts > 0 and best_dst:
            if node.ts_info.last_user_epoch <= (eff_edge_ts + 10.0):
                reactivated = False
                chosen_target = best_dst
                chosen_source = "handoff_edge"
                chosen_eff_ts = eff_edge_ts
            elif not chosen_target:
                reactivated = True
                chosen_target = best_dst
                chosen_source = "handoff_edge"
                chosen_eff_ts = eff_edge_ts

        node.superseded_by = chosen_target
        node.supersession_source = chosen_source
        node.effective_supersession_epoch = chosen_eff_ts
        node.reactivated_by_user = reactivated

        if (
            node.listed_in_rpc
            and not node.archived
            and not node.is_caller
            and not node.is_subagent
            and not node.is_running
            and chosen_target
            and not reactivated
        ):
            node.is_superseded_in_scan = True

        # 檢查 find_superseded_conversations 的嚴格封存資格（必須 RUN_STATE_IDLE 且非畸形 payload 且在 strict_active_cids 有活躍後繼）
        if (
            valid_now
            and node.listed_in_rpc
            and not node.archived
            and not node.malformed_rpc
            and not node.is_caller
            and node.run_state == "RUN_STATE_IDLE"
        ):
            strict_sup = False
            if cid in older_lineage_siblings and tip_cid:
                s_tip_eff = rp_mod.effective_supersession_epoch(
                    brain_dir,
                    tip_ts,
                    tip_cid,
                    source_cid=cid,
                    active_cids=strict_active_cids,
                    transcript_cache=transcript_cache,
                    max_epoch=max_epoch,
                )
                if (s_tip_eff > 0 or tip_ts <= 0) and node.ts_info.last_user_epoch <= (s_tip_eff + 10.0):
                    strict_sup = True
            if not strict_sup:
                s_eff, s_dst = rp_mod._best_supersession_target(
                    brain_dir,
                    cid,
                    supersession_edges,
                    active_cids=strict_active_cids,
                    transcript_cache=transcript_cache,
                    max_epoch=max_epoch,
                )
                if s_eff > 0 and s_dst and node.ts_info.last_user_epoch <= (s_eff + 10.0):
                    strict_sup = True
            node.archival_eligible = strict_sup

        # 為每一個「未封存但具出向交棒／多成員 lineage／待完成交易」的節點標註確定性保留原因
        if node.listed_in_rpc and not node.archived and node.is_parent_or_lineage_peer:
            _assign_retention_reason(
                rp_mod=rp_mod,
                node=node,
                supersession_edges=supersession_edges,
                strict_active_cids=strict_active_cids,
                is_non_tip_lineage_member=is_non_tip_lineage_member,
                tip_cid=tip_cid,
                tip_ts=tip_ts,
                max_epoch=max_epoch,
                valid_now=valid_now,
                pending_op=anchor_store.pending_ops_by_source.get(cid),
            )
            node.retention_detail = sanitize_diagnostic_text(node.retention_detail, 140)

    ctx: Dict[str, Any] = {
        "now": now,
        "valid_now": valid_now,
        "max_epoch": max_epoch,
        "cutoff_epoch": cutoff_epoch,
        "max_age_hours": max_age_hours,
        "caller": caller,
        "brain_dir": brain_dir,
        "cfg_dir": cfg_dir,
        "anc_dir": anc_dir,
        "anchor_store": anchor_store,
        "listed_count": listed_count,
        "older_lineage_siblings": older_lineage_siblings,
        "older_lineage_tips": older_lineage_tips,
        "lineage_tip_by_group": lineage_tip_by_group,
        "active_lineage_groups": active_lineage_groups,
        "supersession_edges": supersession_edges,
        "audit_active_cids": audit_active_cids,
        "strict_active_cids": strict_active_cids,
        "transcript_cache": transcript_cache,
    }
    return nodes, ctx


def _assign_retention_reason(
    *,
    rp_mod: Any,
    node: _DiagnosticNode,
    supersession_edges: Dict[str, List[Tuple[float, str]]],
    strict_active_cids: Set[str],
    is_non_tip_lineage_member: bool,
    tip_cid: str,
    tip_ts: float,
    max_epoch: Optional[float],
    valid_now: bool,
    pending_op: Optional[Dict[str, Any]],
) -> None:
    """依實際封存與淘汰防護條件的嚴格優先序，標註未封存父節點或分岔節點為何被保留。"""
    cid = node.cid
    if not valid_now:
        node.retained = True
        node.retention_code = "INVALID_CLOCK_FAIL_CLOSED"
        node.retention_detail = "non-finite now_epoch rejected fail-closed"
        return

    if node.malformed_rpc:
        node.retained = True
        node.retention_code = "MALFORMED_RPC_STATE"
        node.retention_detail = "malformed annotations/state/runState prevented safe IDLE archival"
        return

    has_active_branch = any(
        rp_mod._has_active_target(e.target_cid, strict_active_cids, supersession_edges, source_cid=cid)
        for e in node.outgoing_edges
    )
    if node.is_running:
        node.retained = True
        if is_non_tip_lineage_member or has_active_branch:
            node.retention_code = "ACTIVE_FORK_PROTECTION"
            target_note = f"lineage:{node.lineage_id} (tip {tip_cid[:8]})" if is_non_tip_lineage_member else "active child branch"
            node.retention_detail = f"still {sanitize_diagnostic_text(node.run_state, 64)} alongside {target_note}"
        else:
            node.retention_code = "ACTIVE_RUNNING"
            node.retention_detail = f"conversation is currently {sanitize_diagnostic_text(node.run_state, 64)}"
        return

    if node.run_state != "RUN_STATE_IDLE":
        node.retained = True
        node.retention_code = "NON_IDLE_RUN_STATE"
        node.retention_detail = f"runState={sanitize_diagnostic_text(node.run_state, 64)} is not RUN_STATE_IDLE"
        return

    if node.is_caller:
        node.retained = True
        node.retention_code = "CALLER_PROTECTED"
        node.retention_detail = "active caller conversation is excluded from self-archival"
        return

    if node.reactivated_by_user and node.superseded_by:
        delta = node.ts_info.last_user_epoch - node.effective_supersession_epoch
        node.retained = True
        node.retention_code = "REACTIVATED_BY_USER"
        node.retention_detail = (
            f"user input +{delta:.0f}s after effective supersession (>10s grace; target {node.superseded_by[:8]})"
        )
        return

    if node.archival_eligible:
        # 狀態機已判定淘汰（--scan 會折疊隱藏），僅因尚未執行 --archive-superseded 或背景封存而暫留於未封存清單
        node.retained = False
        node.retention_code = "SUPERSEDED_PENDING_ARCHIVE"
        target_short = node.superseded_by[:8] if node.superseded_by else "tip"
        node.retention_detail = f"superseded by {target_short}; IDLE and eligible for --archive-superseded"
        return

    # 以下為具有出向邊或 lineage 關係、但因安全邊界 fail-closed 而未被判定淘汰的保護情境
    node.retained = True
    raw_sup_edges = supersession_edges.get(cid, [])
    if raw_sup_edges:
        any_reachable_without_cycle_guard = any(
            rp_mod._has_active_target(dst, strict_active_cids, supersession_edges, source_cid="")
            for _, dst in raw_sup_edges
        )
        any_reachable_with_cycle_guard = any(
            rp_mod._has_active_target(dst, strict_active_cids, supersession_edges, source_cid=cid)
            for _, dst in raw_sup_edges
        )
        if any_reachable_without_cycle_guard and not any_reachable_with_cycle_guard:
            node.retention_code = "SINK_CYCLE_PROTECTED"
            node.retention_detail = "handoff cycle has no active exit node outside cycle; fail-closed"
            return
        if not any_reachable_without_cycle_guard:
            node.retention_code = "NO_ACTIVE_SUCCESSOR"
            node.retention_detail = "all downstream successor sessions are archived, malformed, or absent"
            return
        if max_epoch is not None and any(ts > max_epoch for ts, _ in raw_sup_edges):
            node.retention_code = "FUTURE_TIMESTAMP_REJECTED"
            node.retention_detail = "handoff timestamp exceeded now + 300s clock-skew limit"
            return

    if is_non_tip_lineage_member and max_epoch is not None and tip_ts > max_epoch:
        node.retention_code = "FUTURE_TIMESTAMP_REJECTED"
        node.retention_detail = f"lineage tip {tip_cid[:8]} timestamp exceeded now + 300s clock-skew limit"
        return

    if node.outgoing_edges and not raw_sup_edges:
        any_binding_target_active = any(e.target_cid in strict_active_cids for e in node.outgoing_edges)
        if not any_binding_target_active:
            node.retention_code = "NO_ACTIVE_SUCCESSOR"
            node.retention_detail = "downstream binding target is archived or absent"
        else:
            node.retention_code = "MISSING_VALID_TIMESTAMP"
            node.retention_detail = "handoff edge lacks a positive finite timestamp; fail-closed"
        return

    if pending_op is not None:
        phase = sanitize_diagnostic_text(pending_op.get("phase") or "unknown", 24)
        node.retention_code = "PENDING_RELAY_INCOMPLETE"
        node.retention_detail = f"incomplete .operations transaction (phase={phase}) with no active successor"
        return

    node.retention_code = "NO_ACTIVE_SUCCESSOR"
    node.retention_detail = "no active successor target qualified for supersession"


def _resolve_explain_target(
    query: str,
    nodes: Dict[str, _DiagnosticNode],
    rp_mod: Any,
) -> _DiagnosticNode:
    """
    先嘗試完整 CID 不分大小寫精確匹配；否則前綴命中超過 1 筆時一律拋出 rp.AmbiguousCidError (fail-closed)。
    """
    clean_q = (query or "").strip()
    if not clean_q:
        raise ValueError("--explain requires a non-empty conversation ID or prefix.")
    q_low = clean_q.lower()
    ordered = [nodes[k] for k in sorted(nodes.keys())]

    exact = [n for n in ordered if n.cid.lower() == q_low]
    if len(exact) == 1:
        return exact[0]
    if len(exact) > 1:
        raise rp_mod.AmbiguousCidError(clean_q, [n.leaf_item for n in exact])

    matched = [n for n in ordered if n.cid.lower().startswith(q_low)]
    if len(matched) > 1:
        raise rp_mod.AmbiguousCidError(clean_q, [n.leaf_item for n in matched])
    if not matched:
        raise CidNotFoundError(clean_q)
    return matched[0]


def _build_leaf_rule_trace(
    rp_mod: Any,
    node: _DiagnosticNode,
    ctx: Dict[str, Any],
) -> Tuple[List[Dict[str, Any]], Dict[str, Any], Dict[str, Any]]:
    """
    依 classify_leaf_session 的六態嚴格優先序逐步產生規則判定軌跡，並回傳交接筆記第五節與最終命中規則摘要。
    """
    anchor_store = ctx["anchor_store"]
    cid = node.cid
    ts_info = node.ts_info
    leaf_cat = str(node.leaf_item.category)
    steps: List[Dict[str, Any]] = []

    # Step 0: 前置生命週期與去重過濾
    if node.effective_status != leaf_cat:
        s0_verdict = "FILTERED"
        if node.effective_status == "SUPERSEDED":
            safe_sup = sanitize_diagnostic_text(node.superseded_by, 80)
            s0_detail = (
                f"Filtered before --scan leaf table as SUPERSEDED "
                f"({node.supersession_source} -> {safe_sup})"
            )
        elif node.effective_status == "AGE_SKIPPED":
            s0_detail = f"Filtered by --max-age-hours={ctx['max_age_hours']} (updated before cutoff)"
        elif node.effective_status == "SUBAGENT":
            safe_parent = sanitize_diagnostic_text(node.parent_conversation_id, 80)
            s0_detail = f"Filtered subagent conversation (parentConversationId={safe_parent})"
        elif node.effective_status == "CALLER_SESSION":
            s0_detail = "Filtered active caller conversation (ANTIGRAVITY_CONVERSATION_ID)"
        else:
            s0_detail = f"Conversation status is {node.effective_status}"
    else:
        s0_verdict = "PASS"
        s0_detail = "Active non-superseded leaf session enters 6-state classifier"
    steps.append(
        {
            "step": 0,
            "rule": "lifecycle_and_supersession_filter",
            "verdict": s0_verdict,
            "detail": s0_detail,
        }
    )

    incoming_relay = node.leaf_item.incoming_relay
    incoming_binding = node.leaf_item.incoming_binding
    sec5_meta = _inspect_anchor_section5_meta(rp_mod, incoming_relay)
    matched_rule_summary: Dict[str, Any] = {
        "category": leaf_cat,
        "rule_id": "none",
        "matched_excerpt": "",
        "source": "none",
    }

    # Step 1: RUNNING
    r1_hit = node.run_state in {"RUN_STATE_RUNNING", "RUN_STATE_CANCELLING"}
    steps.append(
        {
            "step": 1,
            "rule": "RUNNING (runState check)",
            "verdict": "MATCH" if r1_hit else "PASS",
            "detail": f"runState={sanitize_diagnostic_text(node.run_state, 64)}" + (" (malformed RPC payload)" if node.malformed_rpc else ""),
        }
    )
    if r1_hit:
        matched_rule_summary.update({"rule_id": "active_run_state", "source": "rpc_state"})
        for skipped_idx, skipped_name in (
            (2, "PAUSED_PENDING_RELAY (.operations pending relay check)"),
            (3, "PAUSED_UNSTARTED & Anchor Section-5 Gate"),
            (4, "PAUSED_INTERRUPTED (final PLANNER_RESPONSE:DONE check)"),
            (5, "BLOCKED_GATE (safety/review gate regex)"),
            (6, "WAITING_USER vs DONE (choice/question check)"),
        ):
            steps.append({"step": skipped_idx, "rule": skipped_name, "verdict": "SKIP", "detail": "Short-circuited by earlier MATCH"})
        return steps, sec5_meta, matched_rule_summary

    # Step 2: PAUSED_PENDING_RELAY (.operations)
    pending_op = anchor_store.pending_ops_by_source.get(cid)
    if pending_op is not None:
        phase = sanitize_diagnostic_text(pending_op.get("phase") or "", 32)
        op_id = sanitize_diagnostic_text(pending_op.get("operation_id") or "", 64)
        steps.append(
            {
                "step": 2,
                "rule": "PAUSED_PENDING_RELAY (.operations pending relay check)",
                "verdict": "MATCH",
                "detail": f"Incomplete .operations transaction found (phase={phase}, operation_id={op_id})",
            }
        )
        matched_rule_summary.update({"rule_id": f"pending_op_phase_{phase or 'unknown'}", "source": "operations_journal"})
        for skipped_idx, skipped_name in (
            (3, "PAUSED_UNSTARTED & Anchor Section-5 Gate"),
            (4, "PAUSED_INTERRUPTED (final PLANNER_RESPONSE:DONE check)"),
            (5, "BLOCKED_GATE (safety/review gate regex)"),
            (6, "WAITING_USER vs DONE (choice/question check)"),
        ):
            steps.append({"step": skipped_idx, "rule": skipped_name, "verdict": "SKIP", "detail": "Short-circuited by earlier MATCH"})
        return steps, sec5_meta, matched_rule_summary

    steps.append(
        {
            "step": 2,
            "rule": "PAUSED_PENDING_RELAY (.operations pending relay check)",
            "verdict": "PASS",
            "detail": "No incomplete .operations entry for source CID",
        }
    )

    # Step 3: PAUSED_UNSTARTED + Section-5 Gate Inspection
    unconsumed_binding = bool(
        incoming_binding
        and incoming_binding.get("delivery_state") != "acknowledged"
        and not incoming_binding.get("consumed_at")
    )
    enter_unstarted = bool(
        (unconsumed_binding and ts_info.planner_count == 0)
        or (incoming_relay and ts_info.planner_count == 0)
        or (not ts_info.exists)
        or (ts_info.step_count > 0 and ts_info.planner_count == 0)
    )
    if enter_unstarted:
        raw_sec5 = sec5_meta.get("_raw_section5", "")
        s3_rule_id = "unstarted_no_planner_steps"
        s3_excerpt = ""
        s3_source = "transcript_unstarted"
        if raw_sec5:
            s3_source = "anchor_section5"
            eof_sec5 = rp_mod.parse_eof_state_contract(raw_sec5)
            if eof_sec5 is not None:
                s3_rule_id = f"section5_eof_contract_{eof_sec5.state.lower()}"
                s3_excerpt = sanitize_diagnostic_text(
                    eof_sec5.gate or eof_sec5.reason or eof_sec5.state,
                    MAX_EXCERPT_CHARS,
                )
                s3_source = "eof_contract"
            else:
                sec5_non_fenced = rp_mod._strip_fenced_code(raw_sec5)
                sec5_clean = rp_mod._strip_fenced_and_inline_code(raw_sec5)
                sec5_clean_lines = [ln for ln in sec5_clean.splitlines() if ln.strip()]
                sec5_last_line = (
                    re.sub(r"[*_~\"'」』）)]+$", "", sec5_clean_lines[-1].strip()) if sec5_clean_lines else ""
                )
                if rp_mod.matches_gate_pattern(sec5_non_fenced):
                    g_rule, g_exc = _identify_gate_rule(rp_mod, sec5_non_fenced)
                    s3_rule_id = f"section5_{g_rule}"
                    s3_excerpt = g_exc
                elif rp_mod._USER_CHOICE_PATTERNS.search(sec5_clean) or sec5_last_line.endswith(("?", "？")):
                    w_rule, w_exc = _identify_waiting_rule(rp_mod, sec5_clean, sec5_last_line)
                    s3_rule_id = f"section5_{w_rule}"
                    s3_excerpt = w_exc
                else:
                    sec5_for_neg = rp_mod._IDLE_COMPLETED_DOUBLE_NEG_RE.sub(" ", sec5_clean)
                    m_done = rp_mod._IDLE_COMPLETED_PATTERNS.search(sec5_clean)
                    if m_done and not rp_mod._IDLE_COMPLETED_NEGATED_RE.search(sec5_for_neg):
                        s3_rule_id = "section5_idle_completed_100pct"
                        s3_excerpt = sanitize_diagnostic_text(m_done.group(0), MAX_EXCERPT_CHARS)
                    else:
                        s3_source = "transcript_unstarted"

        s3_detail = (
            f"planner_count={ts_info.planner_count}, transcript_exists={ts_info.exists}, "
            f"unconsumed_binding={unconsumed_binding}, anchor_sec5_source={sec5_meta['source_key']} -> {leaf_cat} ({s3_rule_id})"
        )
        if s3_excerpt:
            s3_detail += f" [match: {s3_excerpt}]"
        steps.append(
            {
                "step": 3,
                "rule": "PAUSED_UNSTARTED & Anchor Section-5 Gate",
                "verdict": "MATCH",
                "detail": s3_detail,
            }
        )
        matched_rule_summary.update(
            {
                "rule_id": s3_rule_id,
                "matched_excerpt": s3_excerpt,
                "source": s3_source,
            }
        )
        for skipped_idx, skipped_name in (
            (4, "PAUSED_INTERRUPTED (final PLANNER_RESPONSE:DONE check)"),
            (5, "BLOCKED_GATE (safety/review gate regex)"),
            (6, "WAITING_USER vs DONE (choice/question check)"),
        ):
            steps.append({"step": skipped_idx, "rule": skipped_name, "verdict": "SKIP", "detail": "Short-circuited by earlier MATCH"})
        return steps, sec5_meta, matched_rule_summary

    steps.append(
        {
            "step": 3,
            "rule": "PAUSED_UNSTARTED & Anchor Section-5 Gate",
            "verdict": "PASS",
            "detail": f"planner_count={ts_info.planner_count} (>0 completed planner activity present)",
        }
    )

    # Step 4: PAUSED_INTERRUPTED
    last_nonempty = bool(ts_info.last_content.strip())
    r4_hit = (
        ts_info.last_type != "PLANNER_RESPONSE"
        or ts_info.last_status != "DONE"
        or not last_nonempty
    )
    safe_last_type = sanitize_diagnostic_text(ts_info.last_type, 40) or "EMPTY"
    safe_last_status = sanitize_diagnostic_text(ts_info.last_status, 40) or "NONE"
    steps.append(
        {
            "step": 4,
            "rule": "PAUSED_INTERRUPTED (final PLANNER_RESPONSE:DONE check)",
            "verdict": "MATCH" if r4_hit else "PASS",
            "detail": (
                f"last_type={safe_last_type}, "
                f"last_status={safe_last_status}, nonempty={last_nonempty}"
            ),
        }
    )
    if r4_hit:
        matched_rule_summary.update(
            {
                "rule_id": "non_terminal_tail_event",
                "matched_excerpt": f"{safe_last_type}:{safe_last_status}",
                "source": "transcript_tail",
            }
        )
        for skipped_idx, skipped_name in (
            (5, "BLOCKED_GATE (safety/review gate regex)"),
            (6, "WAITING_USER vs DONE (choice/question check)"),
        ):
            steps.append({"step": skipped_idx, "rule": skipped_name, "verdict": "SKIP", "detail": "Short-circuited by earlier MATCH"})
        return steps, sec5_meta, matched_rule_summary

    # Tier-2 顯式 EOF 狀態契約優先於 Tier-3 自然語言正則；必須傳入未 .strip() 原始文本以保留首行 4 空格縮排判斷
    eof_sig = rp_mod.parse_eof_state_contract(ts_info.last_content)
    if eof_sig is not None:
        safe_excerpt = sanitize_diagnostic_text(
            eof_sig.gate or eof_sig.reason or eof_sig.state,
            MAX_EXCERPT_CHARS,
        )
        steps.append(
            {
                "step": 5,
                "rule": "Tier-2 EOF state contract (<!-- radar-state -->)",
                "verdict": "MATCH",
                "detail": (
                    f"Matched explicit EOF contract state={eof_sig.state}"
                    + (f" gate={sanitize_diagnostic_text(eof_sig.gate, 64)}" if eof_sig.gate else "")
                    + (f" reason={sanitize_diagnostic_text(eof_sig.reason, 64)}" if eof_sig.reason else "")
                ),
            }
        )
        steps.append(
            {
                "step": 6,
                "rule": "WAITING_USER vs DONE (choice/question check)",
                "verdict": "SKIP",
                "detail": "Short-circuited by Tier-2 EOF contract",
            }
        )
        matched_rule_summary.update(
            {
                "rule_id": f"eof_contract_{eof_sig.state.lower()}",
                "matched_excerpt": safe_excerpt,
                "source": "eof_contract",
            }
        )
        return steps, sec5_meta, matched_rule_summary

    # Step 5: BLOCKED_GATE (完全鏡射 classify_leaf_session 的圍欄剝除、歷史引用過濾與 ### Done 行內碼豁免)
    last_text = ts_info.last_content.strip()
    non_fenced = rp_mod._strip_fenced_code(last_text)
    gate_full_lines = [ln for ln in non_fenced.splitlines() if ln.strip()]
    norm_full_lines = [rp_mod._strip_invisible_unicode(ln) for ln in gate_full_lines]
    gate_full_text = "\n".join(norm_full_lines)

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

    raw_gate_hit = rp_mod.matches_gate_pattern(gate_inspect_text)
    final_gate_text = gate_inspect_text
    doc_note_exempted = False
    if (
        raw_gate_hit
        and has_real_done_heading
        and re.search(r"(?m)^ {0,3}###\s+Done(?:\s*$|\s*\(|\s*[:—-])", non_fenced, re.IGNORECASE)
    ):
        in_done_section = False
        sanitized_lines: List[str] = []
        for ln_raw in gate_inspect_text.splitlines():
            ln_norm = rp_mod._strip_invisible_unicode(ln_raw)
            if re.match(r"^ {0,3}#{1,6}\s+", ln_raw):
                in_done_section = bool(
                    re.match(r"^ {0,3}###\s+Done(?:\s*$|\s*\(|\s*[:—-])", ln_raw, re.IGNORECASE)
                )
            is_doc_note = bool(
                in_done_section
                and re.search(
                    r"(?:文件|說明|更新|新增|修正|測試|\b(?:regex|pattern|docs?|readme|tests?|examples?|comments?)\b)",
                    ln_norm,
                    re.IGNORECASE,
                )
                and not re.search(
                    r"(?:需要|必須|需|狀態|等待|待|阻擋|暫停|確認|上限|達|觸發|尚未|還沒|未通過|請勿|禁止|勿|停|失敗|缺少|風險|仍|"
                    r"\b(?:status|blocked|pending|waiting|awaiting|upon|requires?|needed|needs|hit|reached|exceeded|triggered|limit|before|missing|failing|failed|not|don't|do\s+not|stop|stopped|halted|risk|warning|unapproved|unmerged|after|grant(?:ed)?|still)\b)",
                    ln_norm,
                    re.IGNORECASE,
                )
            )
            sanitized_lines.append(rp_mod._strip_inline_code_spans(ln_raw) if is_doc_note else ln_raw)
        final_gate_text = "\n".join(sanitized_lines)
        gate_hit = rp_mod.matches_gate_pattern(final_gate_text)
        doc_note_exempted = bool(raw_gate_hit and not gate_hit)
    else:
        gate_hit = raw_gate_hit

    if gate_hit or leaf_cat == "BLOCKED_GATE":
        g_rule, g_exc = _identify_gate_rule(rp_mod, final_gate_text)
        steps.append(
            {
                "step": 5,
                "rule": "BLOCKED_GATE (safety/review gate regex)",
                "verdict": "MATCH",
                "detail": (
                    f"Matched {g_rule} [excerpt: {g_exc}] "
                    f"(has_merged_done={has_merged_done}, doc_note_inline_exempted={doc_note_exempted})"
                ),
            }
        )
        steps.append(
            {
                "step": 6,
                "rule": "WAITING_USER vs DONE (choice/question check)",
                "verdict": "SKIP",
                "detail": "Short-circuited by earlier MATCH",
            }
        )
        matched_rule_summary.update(
            {
                "rule_id": g_rule,
                "matched_excerpt": g_exc,
                "source": "planner_reply",
            }
        )
        return steps, sec5_meta, matched_rule_summary

    steps.append(
        {
            "step": 5,
            "rule": "BLOCKED_GATE (safety/review gate regex)",
            "verdict": "PASS",
            "detail": (
                f"No safety gate matched "
                f"(has_merged_done={has_merged_done}, doc_note_inline_exempted={doc_note_exempted})"
            ),
        }
    )

    # Step 6: WAITING_USER vs DONE
    choice_text = rp_mod._strip_fenced_and_inline_code(last_text)
    choice_tail_lines = [ln for ln in choice_text.splitlines() if ln.strip()][-30:]
    choice_tail_block = "\n".join(choice_tail_lines)[-4000:]
    last_line_raw = choice_tail_lines[-1].strip() if choice_tail_lines else ""
    last_line = re.sub(r"[*_~\"'」』）)]+$", "", last_line_raw)
    done_markers = bool(rp_mod._DONE_MARKERS.search(unquoted_text))

    if leaf_cat == "WAITING_USER":
        w_rule, w_exc = _identify_waiting_rule(rp_mod, choice_tail_block, last_line)
        steps.append(
            {
                "step": 6,
                "rule": "WAITING_USER vs DONE (choice/question check)",
                "verdict": "MATCH",
                "detail": f"Matched WAITING_USER via {w_rule} [excerpt: {w_exc}]",
            }
        )
        matched_rule_summary.update(
            {
                "rule_id": w_rule,
                "matched_excerpt": w_exc,
                "source": "planner_reply_tail",
            }
        )
    else:
        steps.append(
            {
                "step": 6,
                "rule": "WAITING_USER vs DONE (choice/question check)",
                "verdict": "MATCH",
                "detail": f"No choice prompt or trailing question mark -> DONE (done_markers_detected={done_markers})",
            }
        )
        matched_rule_summary.update(
            {
                "rule_id": "completed_planner_turn",
                "matched_excerpt": "",
                "source": "planner_reply_tail",
            }
        )
    return steps, sec5_meta, matched_rule_summary


def explain_session(
    cid_or_prefix: str,
    *,
    limit: int = 80,
    max_age_hours: float = 72.0,
    caller_cid: Optional[str] = None,
    brain_root: Optional[str] = None,
    config_root: Optional[str] = None,
    anchor_root: Optional[str] = None,
    conversations: Optional[List[Dict[str, Any]]] = None,
    now_epoch: Optional[float] = None,
    rp_mod: Any = None,
) -> Dict[str, Any]:
    """
    對單一對話 CID 或唯一前綴執行唯讀逐步規則追蹤。
    若前綴撞到多筆已知對話，拋出 rp.AmbiguousCidError (fail-closed)；若無任何匹配則拋出 CidNotFoundError。
    """
    t0 = time.perf_counter()
    rp = _get_rp_module(rp_mod)
    nodes, ctx = _build_diagnostic_index(
        rp_mod=rp,
        limit=limit,
        max_age_hours=max_age_hours,
        caller_cid=caller_cid,
        brain_root=brain_root,
        config_root=config_root,
        anchor_root=anchor_root,
        conversations=conversations,
        now_epoch=now_epoch,
    )
    target = _resolve_explain_target(cid_or_prefix, nodes, rp)
    ev_counts = _inspect_transcript_event_counts(ctx["brain_dir"], target.cid)
    rule_steps, sec5_meta, matched_rule = _build_leaf_rule_trace(rp, target, ctx)

    inc_relay = target.leaf_item.incoming_relay
    inc_binding = target.leaf_item.incoming_binding
    pending_op = ctx["anchor_store"].pending_ops_by_source.get(target.cid)
    supersession_edges = ctx["supersession_edges"]
    strict_active_cids = ctx["strict_active_cids"]
    transcript_cache = ctx["transcript_cache"]

    outgoing_details: List[Dict[str, Any]] = []
    for edge in target.outgoing_edges:
        has_active = rp._has_active_target(
            edge.target_cid,
            strict_active_cids,
            supersession_edges,
            source_cid=target.cid,
        )
        eff_ts = (
            rp.effective_supersession_epoch(
                ctx["brain_dir"],
                edge.edge_epoch,
                edge.target_cid,
                source_cid=target.cid,
                active_cids=strict_active_cids,
                transcript_cache=transcript_cache,
                max_epoch=ctx["max_epoch"],
            )
            if edge.edge_epoch > 0
            else 0.0
        )
        child_ts_info = transcript_cache.get(edge.target_cid) or _safe_inspect_transcript(rp, ctx["brain_dir"], edge.target_cid)
        transcript_cache[edge.target_cid] = child_ts_info
        outgoing_details.append(
            {
                "target_cid": sanitize_diagnostic_text(edge.target_cid, 160),
                "sources": [sanitize_diagnostic_text(s, 128) for s in edge.sources],
                "operation_ids": [sanitize_diagnostic_text(op, 128) for op in edge.operation_ids],
                "edge_epoch": edge.edge_epoch,
                "edge_iso": _format_iso_utc(edge.edge_epoch),
                "child_last_user_epoch": child_ts_info.last_user_epoch,
                "child_last_user_iso": _format_iso_utc(child_ts_info.last_user_epoch),
                "effective_supersession_epoch": eff_ts,
                "effective_supersession_iso": _format_iso_utc(eff_ts),
                "has_active_target": has_active,
            }
        )

    parent_user_ts = target.ts_info.last_user_epoch
    eff_sup_ts = target.effective_supersession_epoch
    delta_sec: Optional[float] = (
        round(parent_user_ts - eff_sup_ts, 3) if parent_user_ts > 0 and eff_sup_ts > 0 else None
    )
    tip_cid, tip_ts = (
        ctx["lineage_tip_by_group"].get(target.lineage_id, ("", 0.0))
        if target.lineage_id
        else ("", 0.0)
    )

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 1)
    return {
        "ok": True,
        "mode": "explain",
        "elapsed_ms": elapsed_ms,
        "query": sanitize_diagnostic_text(cid_or_prefix or "", 160),
        "cid": sanitize_diagnostic_text(target.cid, 160),
        "title": target.title,
        "project_id": sanitize_diagnostic_text(target.project_id, 128),
        "project_name": target.project_name,
        "workspace_path": target.workspace_path,
        "model": sanitize_diagnostic_text(target.leaf_item.model, 64),
        "effective_status": target.effective_status,
        "leaf_category": str(target.leaf_item.category),
        "leaf_reason": sanitize_diagnostic_text(target.leaf_item.reason, 160),
        "rpc_state": {
            "listed_in_rpc": target.listed_in_rpc,
            "run_state": sanitize_diagnostic_text(target.run_state, 64),
            "archived": target.archived,
            "malformed_rpc": target.malformed_rpc,
            "is_subagent": target.is_subagent,
            "parent_conversation_id": sanitize_diagnostic_text(target.parent_conversation_id, 160),
            "is_caller": target.is_caller,
            "update_epoch": target.update_epoch,
            "update_iso": _format_iso_utc(target.update_epoch),
            "age_skipped": target.age_skipped,
        },
        "pending_relay_check": {
            "has_pending_op": pending_op is not None,
            "operation_id": sanitize_diagnostic_text((pending_op or {}).get("operation_id") or "", 64),
            "phase": sanitize_diagnostic_text((pending_op or {}).get("phase") or "", 32),
            "updated_at": rp._finite_epoch((pending_op or {}).get("updated_at") or (pending_op or {}).get("created_at")),
        },
        "transcript": {
            "exists": target.ts_info.exists,
            "step_count": target.ts_info.step_count,
            "planner_count": target.ts_info.planner_count,
            "event_counts": ev_counts,
            "last_type": sanitize_diagnostic_text(target.ts_info.last_type, 40),
            "last_status": sanitize_diagnostic_text(target.ts_info.last_status, 40),
            "last_content_nonempty": bool(target.ts_info.last_content.strip()),
            "last_user_epoch": parent_user_ts,
            "last_user_iso": _format_iso_utc(parent_user_ts),
            "sanitized_last_user_snippet": sanitize_diagnostic_text(
                target.ts_info.last_user_text, MAX_USER_SNIPPET_CHARS
            ),
            "sanitized_tail_snippet": sanitize_diagnostic_text(
                target.ts_info.last_content, MAX_TAIL_SNIPPET_CHARS, from_tail=True
            ),
        },
        "anchor_section5": {
            "has_incoming_relay": inc_relay is not None,
            "source_cid": sanitize_diagnostic_text((inc_relay or {}).get("source_cid") or "", 160),
            "operation_id": sanitize_diagnostic_text((inc_relay or {}).get("operation_id") or "", 128),
            "binding_delivery_state": sanitize_diagnostic_text((inc_binding or {}).get("delivery_state") or "", 32),
            "binding_consumed_at": rp._finite_epoch((inc_binding or {}).get("consumed_at")),
            "source_key": sec5_meta["source_key"],
            "truncated_fail_closed": sec5_meta["truncated_fail_closed"],
            "has_content": sec5_meta["has_content"],
            "sanitized_snippet": sec5_meta["sanitized_snippet"],
        },
        "matched_rule": matched_rule,
        "supersession": {
            "is_superseded": target.is_superseded_in_scan,
            "archival_eligible": target.archival_eligible,
            "superseded_by": sanitize_diagnostic_text(target.superseded_by, 160),
            "supersession_source": target.supersession_source,
            "lineage_id": sanitize_diagnostic_text(target.lineage_id, 96),
            "seq": target.seq,
            "is_older_lineage_sibling": target.cid in ctx["older_lineage_siblings"],
            "lineage_tip_cid": sanitize_diagnostic_text(tip_cid, 160),
            "lineage_tip_epoch": tip_ts,
            "resumed_from_tags": [sanitize_diagnostic_text(c, 160) for c in target.resumed_from_cids],
            "effective_supersession_epoch": eff_sup_ts,
            "effective_supersession_iso": _format_iso_utc(eff_sup_ts),
            "parent_last_user_epoch": parent_user_ts,
            "parent_last_user_iso": _format_iso_utc(parent_user_ts),
            "grace_window_sec": 10.0,
            "delta_after_supersession_sec": delta_sec,
            "reactivated_by_user": target.reactivated_by_user,
            "retained": target.retained,
            "retention_code": target.retention_code,
            "retention_detail": target.retention_detail,
            "outgoing_edges": outgoing_details,
        },
        "rule_trace": rule_steps,
    }


def format_explain_markdown(report: Dict[str, Any]) -> str:
    """將 explain_session 結果渲染為確定性、單行安全跳脫之 Markdown 診斷報告。"""
    rpc = report["rpc_state"]
    sup = report["supersession"]
    tr = report["transcript"]
    ev = tr["event_counts"]
    sec5 = report["anchor_section5"]
    mr = report["matched_rule"]

    lines: List[str] = [
        f"### Session Radar Rule Trace: {_md_inline_code(report['cid'])} ({report['elapsed_ms']:.1f} ms)",
        f"- **Title**: {report['title']}",
        f"- **Project / Workspace**: {_md_inline_code(report['project_name'])} ({_md_inline_code(report['workspace_path'] or '-')})",
        f"- **Effective Status**: {_md_inline_code(report['effective_status'])} "
        f"(Leaf 6-State: {_md_inline_code(report['leaf_category'])} — {report['leaf_reason']})",
        f"- **Matched Rule**: {_md_inline_code(mr['rule_id'])} (source={_md_inline_code(mr['source'])}"
        + (f", excerpt={_md_inline_code(mr['matched_excerpt'])}" if mr.get("matched_excerpt") else "")
        + ")",
        f"- **RPC State**: runState={_md_inline_code(rpc['run_state'])}, archived=`{rpc['archived']}`, "
        f"listed_in_rpc=`{rpc['listed_in_rpc']}`, subagent=`{rpc['is_subagent']}`, age_skipped=`{rpc['age_skipped']}`",
        "",
        "#### 1. Supersession & Reactivation Check",
    ]
    sup_target = _md_inline_code(sup["superseded_by"]) if sup["superseded_by"] else "`(none)`"
    lines.append(
        f"- **Supersession Verdict**: is_superseded=`{sup['is_superseded']}`, "
        f"archival_eligible=`{sup['archival_eligible']}`, target={sup_target} (source=`{sup['supersession_source']}`)"
    )
    eff_str = f"{sup['effective_supersession_epoch']:.0f} ({sup['effective_supersession_iso']})" if sup["effective_supersession_epoch"] > 0 else "0"
    usr_str = f"{sup['parent_last_user_epoch']:.0f} ({sup['parent_last_user_iso']})" if sup["parent_last_user_epoch"] > 0 else "0"
    delta_str = f"{sup['delta_after_supersession_sec']:+.1f}s" if sup["delta_after_supersession_sec"] is not None else "n/a"
    lines.append(
        f"- **Reactivation Timestamps**: parent_last_user={_md_inline_code(usr_str)}, "
        f"effective_supersession={_md_inline_code(eff_str)}, delta={_md_inline_code(delta_str)} "
        f"(grace=`+10.0s`), reactivated_by_user=`{sup['reactivated_by_user']}`"
    )
    if sup.get("retention_code"):
        lines.append(
            f"- **Parent / Fork Retention**: {_md_inline_code(sup['retention_code'])} — {sup['retention_detail']}"
        )
    if sup.get("lineage_id") or sup.get("resumed_from_tags"):
        tags_str = ", ".join(_md_inline_code(c) for c in sup["resumed_from_tags"]) or "`(none)`"
        lines.append(
            f"- **Lineage Metadata**: lineage_id={_md_inline_code(sup['lineage_id'] or '-')}, "
            f"seq=`{sup['seq']}`, tip={_md_inline_code(sup['lineage_tip_cid'] or '-')}, resumed_from={tags_str}"
        )
    for edge in sup.get("outgoing_edges", ()):
        srcs = "+".join(edge["sources"])
        lines.append(
            f"  - Outgoing `({srcs})` -> {_md_inline_code(edge['target_cid'])}: "
            f"edge_ts=`{edge['edge_epoch']:.0f}`, child_user_ts=`{edge['child_last_user_epoch']:.0f}`, "
            f"eff_ts=`{edge['effective_supersession_epoch']:.0f}`, active_target=`{edge['has_active_target']}`"
        )

    lines.extend(
        [
            "",
            "#### 2. Transcript & Anchor Section-5 Summary (Sanitized)",
            f"- **Transcript Counts**: exists=`{tr['exists']}`, lines=`{tr['step_count']}`, "
            f"USER_INPUT=`{ev['user_input_count']}` (USER_EXPLICIT=`{ev['user_explicit_count']}`), "
            f"PLANNER_RESPONSE=`{tr['planner_count']}`, OTHER=`{ev['other_event_count']}`, "
            f"malformed=`{ev['malformed_lines']}`, tail_event={_md_inline_code((tr['last_type'] or 'EMPTY') + ':' + (tr['last_status'] or 'NONE'))}",
            f"- **Sanitized Last User Prompt**: {tr['sanitized_last_user_snippet'] or '`(none)`'}",
            f"- **Sanitized Tail Snippet**: {tr['sanitized_tail_snippet'] or '`(empty)`'}",
            f"- **Anchor Section-5**: incoming_relay=`{sec5['has_incoming_relay']}`, "
            f"source={_md_inline_code(sec5['source_key'])}, "
            f"binding_state={_md_inline_code(sec5['binding_delivery_state'] or '-')}, "
            f"truncated_fail_closed=`{sec5['truncated_fail_closed']}`",
        ]
    )
    if sec5["sanitized_snippet"]:
        lines.append(f"  - Section-5 Snippet: {sec5['sanitized_snippet']}")

    lines.extend(["", "#### 3. Deterministic Precedence Trace"])
    for st in report["rule_trace"]:
        lines.append(f"{st['step']}. `[{st['verdict']}]` **{st['rule']}** — {st['detail']}")
    return "\n".join(lines)


def build_lineage_tree(
    *,
    limit: int = 80,
    max_age_hours: float = 72.0,
    caller_cid: Optional[str] = None,
    brain_root: Optional[str] = None,
    config_root: Optional[str] = None,
    anchor_root: Optional[str] = None,
    conversations: Optional[List[Dict[str, Any]]] = None,
    now_epoch: Optional[float] = None,
    rp_mod: Any = None,
) -> Dict[str, Any]:
    """
    建構多代交棒家譜 DAG 森林（涵蓋 .relays、.bindings、resumed-from: 與 lineage:），
    並對每個未封存父節點或分岔節點標註保留原因；時間與輸出空間嚴格為 O(V + E)。
    """
    t0 = time.perf_counter()
    rp = _get_rp_module(rp_mod)
    nodes, ctx = _build_diagnostic_index(
        rp_mod=rp,
        limit=limit,
        max_age_hours=max_age_hours,
        caller_cid=caller_cid,
        brain_root=brain_root,
        config_root=config_root,
        anchor_root=anchor_root,
        conversations=conversations,
        now_epoch=now_epoch,
    )

    # 若同一 lineage:<id> 內存在未直接以 relay/resumed-from 連通的獨立分岔節點，補上虛擬 lineage 群組邊以免家譜斷裂
    adj_undirected: Dict[str, Set[str]] = {cid: set() for cid in nodes}
    children_by_cid: Dict[str, List[_DiagnosticEdge]] = {
        cid: list(node.outgoing_edges) for cid, node in nodes.items()
    }
    in_degree: Dict[str, int] = {cid: len(node.incoming_edges) for cid, node in nodes.items()}

    for cid, node in nodes.items():
        for edge in node.outgoing_edges:
            adj_undirected[cid].add(edge.target_cid)
            adj_undirected[edge.target_cid].add(cid)

    def _component_of(start_cid: str) -> Set[str]:
        comp: Set[str] = set()
        stack = [start_cid]
        while stack:
            cur = stack.pop()
            if cur in comp:
                continue
            comp.add(cur)
            stack.extend(adj_undirected.get(cur, ()) - comp)
        return comp

    by_lineage: Dict[str, List[_DiagnosticNode]] = {}
    for node in nodes.values():
        # 子代理即使繼承父對話的 lineage 標籤也不屬於交棒世代，排除以免繪製虛假交棒邊
        if node.lineage_id and not node.is_subagent:
            by_lineage.setdefault(node.lineage_id, []).append(node)

    for lin_id, members in sorted(by_lineage.items()):
        if len(members) <= 1:
            continue
        ordered_members = sorted(
            members,
            key=lambda n: (n.seq or 0, n.create_epoch or n.update_epoch, n.cid),
        )
        anchor_root_node = ordered_members[0]
        base_comp = _component_of(anchor_root_node.cid)
        for peer in ordered_members[1:]:
            if peer.cid in base_comp:
                continue
            peer_comp = _component_of(peer.cid)
            # 挑該分岔子連通元件的根節點掛回同 lineage 最早祖先，標明 provenance 為 lineage:<id>
            peer_roots = sorted(
                (nodes[c] for c in peer_comp if in_degree.get(c, 0) == 0),
                key=lambda n: (n.seq or 0, n.create_epoch or n.update_epoch, n.cid),
            )
            attach_target = peer_roots[0] if peer_roots else peer
            synth_edge = _DiagnosticEdge(
                source_cid=anchor_root_node.cid,
                target_cid=attach_target.cid,
                sources=[f"lineage:{lin_id}"],
                edge_epoch=attach_target.create_epoch or attach_target.update_epoch,
            )
            children_by_cid[anchor_root_node.cid].append(synth_edge)
            in_degree[attach_target.cid] = in_degree.get(attach_target.cid, 0) + 1
            adj_undirected[anchor_root_node.cid].add(attach_target.cid)
            adj_undirected[attach_target.cid].add(anchor_root_node.cid)
            base_comp |= peer_comp

    # 切分連通元件：僅將具交棒邊、多成員 lineage 或未完成 .operations 的會話納入家譜森林，單世代獨立對話僅計數摘要
    visited_comp: Set[str] = set()
    trees: List[Dict[str, Any]] = []
    standalone_count = 0
    retained_parents_total = 0
    pending_archive_total = 0
    archived_nodes_total = 0
    lineage_nodes_total = 0

    for cid in sorted(nodes.keys()):
        if cid in visited_comp:
            continue
        comp = _component_of(cid)
        visited_comp |= comp
        if len(comp) == 1:
            only = nodes[cid]
            has_pending_handoff = cid in ctx["anchor_store"].pending_ops_by_source
            if not has_pending_handoff:
                if only.listed_in_rpc and not only.archived and not only.is_subagent and not only.is_caller:
                    standalone_count += 1
                continue

        comp_nodes = [nodes[c] for c in sorted(comp)]
        roots = sorted(
            (n for n in comp_nodes if in_degree.get(n.cid, 0) == 0),
            key=lambda n: (n.create_epoch or n.update_epoch, n.cid),
        )
        if not roots:
            # 純循環元件無 in_degree == 0 節點，決定性選取最早節點作為循環入口根，確保不遺漏任何循環鏈
            roots = [min(comp_nodes, key=lambda n: (n.create_epoch or n.update_epoch, n.cid))]

        rendered_in_comp: Set[str] = set()
        ascii_lines: List[str] = []
        max_depth = 1

        def _render_iterative(start_cid: str) -> None:
            nonlocal max_depth
            # 採顯式疊代堆疊搭配單一可變 path_set（enter/exit）與縮排上限，確保超長交接鏈維持嚴格 O(V+E) 且不觸發 RecursionError
            path_set: Set[str] = set()
            stack: List[Tuple[str, str, str, Optional[_DiagnosticEdge], bool, int]] = [
                ("enter", start_cid, "", None, True, 1)
            ]
            while stack:
                kind, cur_cid, prefix, incoming_edge, is_last, depth = stack.pop()
                if kind == "exit":
                    path_set.discard(cur_cid)
                    continue
                if depth > max_depth:
                    max_depth = depth
                cur = nodes[cur_cid]
                connector = "" if depth == 1 else ("└── " if is_last else "├── ")
                depth_tag = f"[d={depth}] " if depth > _MAX_TREE_INDENT_DEPTH else ""
                if incoming_edge is not None:
                    safe_srcs = "+".join(sanitize_diagnostic_text(s, 128) for s in incoming_edge.sources)
                    via_str = f"{_md_inline_code('(' + safe_srcs + ')')} {depth_tag}"
                else:
                    via_str = depth_tag

                safe_cur_full = sanitize_diagnostic_text(cur_cid, 160)
                safe_cur_short = sanitize_diagnostic_text(cur_cid[:8], 32)
                if cur_cid in path_set:
                    ascii_lines.append(
                        f"{prefix}{connector}{via_str}↻ {_md_inline_code(safe_cur_short)} [CYCLE_BACK_EDGE to {_md_inline_code(safe_cur_full)}]"
                    )
                    continue

                if cur_cid in rendered_in_comp:
                    ascii_lines.append(
                        f"{prefix}{connector}{via_str}↗ {_md_inline_code(safe_cur_short)} [SHARED_DAG_NODE — see above]"
                    )
                    continue

                rendered_in_comp.add(cur_cid)
                line = _format_tree_node_line(
                    cur,
                    prefix=prefix,
                    connector=connector,
                    via_str=via_str,
                    out_count=len(children_by_cid.get(cur_cid, ())),
                )
                ascii_lines.append(line)

                kids = sorted(
                    children_by_cid.get(cur_cid, ()),
                    key=lambda e: (e.edge_epoch, e.target_cid),
                )
                if kids:
                    if depth == 1 or depth >= _MAX_TREE_INDENT_DEPTH:
                        next_prefix = prefix
                    else:
                        next_prefix = prefix + ("    " if is_last else "│   ")
                    path_set.add(cur_cid)
                    stack.append(("exit", cur_cid, "", None, True, depth))
                    for idx in range(len(kids) - 1, -1, -1):
                        edge = kids[idx]
                        stack.append(("enter", edge.target_cid, next_prefix, edge, idx == len(kids) - 1, depth + 1))

        root_cids: List[str] = []
        for r_node in roots:
            if r_node.cid not in rendered_in_comp:
                root_cids.append(r_node.cid)
                _render_iterative(r_node.cid)

        # 若連通元件內仍有因局部雙向環而未由主要根到達的節點，逐一補齊入口確保 100% 節點覆蓋
        while len(rendered_in_comp) < len(comp_nodes):
            rem = min(
                (n for n in comp_nodes if n.cid not in rendered_in_comp),
                key=lambda n: (n.create_epoch or n.update_epoch, n.cid),
            )
            root_cids.append(rem.cid)
            _render_iterative(rem.cid)

        lin_ids = sorted({n.lineage_id for n in comp_nodes if n.lineage_id})
        proj_names = sorted({n.project_name for n in comp_nodes if n.project_name and n.project_name != "global"})
        primary_proj = proj_names[0] if proj_names else "global"
        sort_epoch = max((n.update_epoch or n.create_epoch for n in comp_nodes), default=0.0)

        serialized_nodes: List[Dict[str, Any]] = []
        for n in sorted(comp_nodes, key=lambda x: (x.create_epoch or x.update_epoch, x.cid)):
            lineage_nodes_total += 1
            if not n.listed_in_rpc or n.archived:
                archived_nodes_total += 1
            elif n.retained and n.retention_code:
                retained_parents_total += 1
            elif n.retention_code == "SUPERSEDED_PENDING_ARCHIVE":
                pending_archive_total += 1

            serialized_nodes.append(
                {
                    "cid": sanitize_diagnostic_text(n.cid, 160),
                    "title": n.title,
                    "project_name": n.project_name,
                    "run_state": sanitize_diagnostic_text(n.run_state, 64),
                    "listed_in_rpc": n.listed_in_rpc,
                    "archived": n.archived,
                    "effective_status": n.effective_status,
                    "leaf_category": str(n.leaf_item.category),
                    "lineage_id": sanitize_diagnostic_text(n.lineage_id, 96),
                    "seq": n.seq,
                    "is_parent": bool(children_by_cid.get(n.cid)),
                    "retained": n.retained,
                    "retention_code": n.retention_code,
                    "retention_detail": n.retention_detail,
                    "superseded_by": sanitize_diagnostic_text(n.superseded_by, 160),
                    "effective_supersession_epoch": n.effective_supersession_epoch,
                    "last_user_epoch": n.ts_info.last_user_epoch,
                    "outgoing_edges": [
                        {
                            "target_cid": sanitize_diagnostic_text(e.target_cid, 160),
                            "sources": [sanitize_diagnostic_text(s, 128) for s in e.sources],
                            "edge_epoch": e.edge_epoch,
                        }
                        for e in sorted(children_by_cid.get(n.cid, ()), key=lambda x: (x.edge_epoch, x.target_cid))
                    ],
                }
            )

        trees.append(
            {
                "_sort_key": (-sort_epoch, sanitize_diagnostic_text(root_cids[0], 160) if root_cids else ""),
                "root_cids": [sanitize_diagnostic_text(c, 160) for c in root_cids],
                "project_name": primary_proj,
                "lineage_ids": lin_ids,
                "max_depth": max_depth,
                "node_count": len(comp_nodes),
                "rendered_lines": ascii_lines,
                "nodes": serialized_nodes,
            }
        )

    trees.sort(key=lambda t: t.pop("_sort_key"))
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 1)
    return {
        "ok": True,
        "mode": "tree",
        "elapsed_ms": elapsed_ms,
        "stats": {
            "listed": ctx["listed_count"],
            "lineage_trees": len(trees),
            "lineage_nodes": lineage_nodes_total,
            "standalone_sessions": standalone_count,
            "retained_parents": retained_parents_total,
            "superseded_pending_archive": pending_archive_total,
            "archived_nodes": archived_nodes_total,
            "anchor_store": 1 if ctx["anchor_store"].available else 0,
        },
        "trees": trees,
    }


def _format_tree_node_line(
    node: _DiagnosticNode,
    *,
    prefix: str,
    connector: str,
    via_str: str,
    out_count: int,
) -> str:
    status = node.effective_status
    cat_note = f":{node.leaf_item.category}" if status in {"SUPERSEDED", "AGE_SKIPPED"} else ""
    seq_note = f" #{node.seq}" if node.seq else ""
    fork_note = f" (fork:{out_count})" if out_count >= 2 else ""
    badge_extra = ""
    if node.retained and node.retention_code:
        badge_extra = f" **[RETAINED:{node.retention_code} — {node.retention_detail}]**"
    elif node.retention_code == "SUPERSEDED_PENDING_ARCHIVE":
        target_short = _md_inline_code(node.superseded_by[:8]) if node.superseded_by else "`tip`"
        badge_extra = f" *[SUPERSEDED_PENDING_ARCHIVE -> {target_short}]*"
    # 將標題內的 Markdown 連結與粗體徽章符號轉義，防止偽造 [RETAINED:...] 或注入惡意超連結
    safe_title = node.title.replace("[", "(").replace("]", ")").replace("**", "").replace("`", "'")
    return (
        f"{prefix}{connector}{via_str}{_md_inline_code(node.cid[:8])}{seq_note} "
        f"`[{status}{cat_note}]` {safe_title}{fork_note}{badge_extra}"
    )


def format_tree_markdown(tree_report: Dict[str, Any]) -> str:
    """將 build_lineage_tree 結果渲染為 ASCII/Markdown 多代交棒家譜森林。"""
    st = tree_report["stats"]
    lines: List[str] = [
        f"### Session Radar Lineage DAG Forest ({tree_report['elapsed_ms']:.1f} ms)",
        (
            f"Listed: **{st['listed']}** | Lineage chains: **{st['lineage_trees']}** "
            f"(**{st['lineage_nodes']}** nodes) | Retained parents/forks: **{st['retained_parents']}** | "
            f"Pending archive: **{st['superseded_pending_archive']}** | Archived: **{st['archived_nodes']}** | "
            f"Standalone: **{st['standalone_sessions']}**"
        ),
    ]
    trees = tree_report.get("trees") or []
    if not trees:
        lines.append("")
        lines.append(f"No multi-generation handoff chains detected ({st['standalone_sessions']} standalone session(s)).")
        return "\n".join(lines)

    for idx, tree in enumerate(trees, 1):
        lin_part = f", lineage={','.join(_md_inline_code(x) for x in tree['lineage_ids'])}" if tree["lineage_ids"] else ""
        lines.append("")
        lines.append(
            f"#### Chain #{idx} — {_md_inline_code(tree['project_name'])} "
            f"(depth={tree['max_depth']}, nodes={tree['node_count']}{lin_part})"
        )
        lines.extend(tree["rendered_lines"])
    return "\n".join(lines)


def normalize_explain_argv(argv: Optional[Sequence[str]]) -> List[str]:
    """
    將 `--explain -badcid` 正規化為 `--explain=-badcid`，
    避免 argparse 把前導減號的無效 CID 查詢誤判為未知短旗標並直接拋出 SystemExit（遺失 JSON 錯誤輸出）。
    """
    tokens = list(sys.argv[1:]) if argv is None else list(argv)
    out: List[str] = []
    idx = 0
    total = len(tokens)
    while idx < total:
        tok = tokens[idx]
        if tok == "--":
            out.extend(tokens[idx:])
            break
        if tok in _EXPLAIN_OTHER_VALUE_FLAGS:
            out.append(tok)
            if idx + 1 < total:
                out.append(tokens[idx + 1])
                idx += 2
                continue
            idx += 1
            continue
        if tok == "--explain" and idx + 1 < total:
            nxt = tokens[idx + 1]
            if nxt != "-h" and nxt.startswith("-") and not nxt.startswith("--"):
                out.append(f"--explain={nxt}")
                idx += 2
                continue
        out.append(tok)
        idx += 1
    return out


def _collect_explicit_defaulted_flags(args: Any, raw_argv: Optional[Sequence[str]]) -> List[str]:
    """偵測使用者在 CLI 顯式傳入（含 --flag=... 形式）或程式端改寫為非預設值的衝突旗標。"""
    found: List[str] = []
    if raw_argv is not None:
        explicit: Set[str] = set()
        for tok in raw_argv:
            if tok == "--":
                break
            flag_name = tok.split("=", 1)[0]
            explicit.add(flag_name)
        for _attr, flag, _defaults in _EXPLAIN_DEFAULTED_FLAGS:
            if flag in explicit:
                found.append(flag)
    else:
        for attr, flag, defaults in _EXPLAIN_DEFAULTED_FLAGS:
            if not hasattr(args, attr):
                continue
            val = getattr(args, attr)
            if val is not None and str(val).strip() not in defaults:
                found.append(flag)
    return found


def run_diagnostic_cli(
    args: Any,
    *,
    rp_mod: Any = None,
    t0: Optional[float] = None,
    raw_argv: Optional[Sequence[str]] = None,
) -> int:
    """
    處理 resume_paused.py 的唯讀 --explain 與 --tree CLI 入口，強制阻擋與任何寫入／封存旗標混用。
    """
    rp = _get_rp_module(rp_mod)
    start_t = t0 if t0 is not None else time.perf_counter()

    def _emit_error(code: str, detail: str, exit_code: int, extra: Optional[Dict[str, Any]] = None) -> int:
        payload: Dict[str, Any] = {"ok": False, "error_code": code, "detail": detail}
        if extra:
            payload.update(extra)
        if getattr(args, "json", False):
            print(json.dumps(payload, ensure_ascii=False, indent=2))
        else:
            print(f"ERROR [{code}]: {detail}", file=sys.stderr)
        return exit_code

    if getattr(args, "explain", None) is not None and getattr(args, "tree", False):
        return _emit_error("INVALID_ARGS", "--explain and --tree cannot be used together.", 2)

    incompatible_flags = [
        flag
        for attr, flag in (
            ("resume", "--resume"),
            ("archive_superseded", "--archive-superseded"),
            ("archive_done", "--archive-done"),
            ("archive_after_stop", "--archive-after-stop"),
            ("verify_child", "--verify-child"),
            ("no_archive_source", "--no-archive-source"),
            ("include_waiting", "--include-waiting"),
            ("include_done", "--include-done"),
            ("scan", "--scan"),
            ("prompt", "--prompt"),
            ("cross_vendor_review", "--cross-vendor-review"),
            ("model", "--model"),
            ("dry_run", "--dry-run"),
            ("allow_worktree_collision", "--allow-worktree-collision"),
            ("allow_stalled_loop", "--allow-stalled-loop"),
            ("allow_drift", "--allow-drift"),
            ("inject_git_delta", "--inject-git-delta"),
            ("enrich", "--enrich"),
            ("with_reviewlatch", "--with-reviewlatch"),
            ("export_svg", "--export-svg"),
            ("export_html", "--export-html"),
            ("mobile", "--mobile"),
            ("since_last", "--since-last"),
            ("stats", "--stats"),
            ("cid", "--cid"),
        )
        if getattr(args, attr, None)
    ]
    # 獨立檢查 default=None 之字串旗標，避免使用者傳入空字串（例如 --watch ""）時被 truthiness 誤放行
    for attr, flag in (
        ("watch", "--watch"),
        ("max_iterations", "--max-iterations"),
    ):
        if getattr(args, attr, None) is not None:
            incompatible_flags.append(flag)
    for flag in _collect_explicit_defaulted_flags(args, raw_argv):
        if flag not in incompatible_flags:
            incompatible_flags.append(flag)
    if incompatible_flags:
        return _emit_error(
            "INVALID_ARGS",
            f"--explain and --tree are strictly read-only and cannot be combined with {', '.join(incompatible_flags)}.",
            2,
        )

    if getattr(args, "explain", None) is not None:
        raw_query = str(args.explain).strip()
        if not raw_query:
            return _emit_error("INVALID_ARGS", "--explain requires a non-empty conversation ID or prefix.", 2)
        if not _as_valid_cid(raw_query):
            return _emit_error("INVALID_ARGS", f"--explain received an invalid conversation ID or prefix: {sanitize_diagnostic_text(raw_query, 64)!r}.", 2)
        try:
            report = explain_session(
                raw_query,
                limit=args.limit,
                max_age_hours=args.max_age_hours,
                rp_mod=rp,
            )
        except rp.AmbiguousCidError as exc:
            return _emit_error(
                "AMBIGUOUS_CID",
                sanitize_diagnostic_text(str(exc), 240),
                2,
                extra={
                    "prefix": sanitize_diagnostic_text(exc.prefix, 160),
                    "matches": [sanitize_diagnostic_text(it.cid, 160) for it in exc.matches],
                },
            )
        except CidNotFoundError as exc:
            return _emit_error(
                "CID_NOT_FOUND",
                sanitize_diagnostic_text(str(exc), 240),
                1,
                extra={"query": sanitize_diagnostic_text(exc.query, 160)},
            )
        except rp.LoopbackRpcError as exc:
            return _emit_error(exc.code, sanitize_diagnostic_text(exc.detail, 240), 3)

        report["elapsed_ms"] = round((time.perf_counter() - start_t) * 1000.0, 1)
        if getattr(args, "json", False):
            print(json.dumps(report, ensure_ascii=False, indent=2))
        else:
            print(format_explain_markdown(report))
        return 0

    try:
        tree_report = build_lineage_tree(
            limit=args.limit,
            max_age_hours=args.max_age_hours,
            rp_mod=rp,
        )
    except rp.LoopbackRpcError as exc:
        return _emit_error(exc.code, sanitize_diagnostic_text(exc.detail, 240), 3)

    tree_report["elapsed_ms"] = round((time.perf_counter() - start_t) * 1000.0, 1)
    if getattr(args, "json", False):
        json_out = {
            **tree_report,
            "trees": [
                {k: v for k, v in t.items() if k != "rendered_lines"}
                for t in tree_report["trees"]
            ],
        }
        print(json.dumps(json_out, ensure_ascii=False, indent=2))
    else:
        print(format_tree_markdown(tree_report))
    return 0
