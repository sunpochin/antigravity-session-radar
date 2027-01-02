#!/usr/bin/env python3
"""
檔案用途：提供對話文字衛生清理（隱形 Unicode 正規化、CommonMark 圍欄／縮排／行內碼剝除、引用過濾）、繼續修復意圖判定與安全閘門正則匹配。
設計邊界：僅依賴 Python 3.9+ 標準函式庫，不反向依賴其他 radar_* 或 resume_paused 模組，確保先剝除原始 Markdown 圍欄再做 Unicode 正規化以防全形／零寬字元偽造結構。
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
import json
import os
import re
from typing import Any, Dict, List, Optional, Set, Tuple
import unicodedata

__all__ = [
    "DEFAULT_CONTINUE_PROMPT",
    "CROSS_VENDOR_REVIEW_TAG",
    "CROSS_VENDOR_REVIEW_POLICY_BODY",
    "CROSS_VENDOR_REVIEW_POLICY_PROMPT",
    "_CONTINUE_FIX_PATTERNS",
    "_CONTINUE_FIX_NEGATION_RE",
    "_CONTINUE_FIX_INTERROGATIVE_RE",
    "_CONTINUE_FIX_CONDITIONAL_RE",
    "_CONTINUE_FIX_SUFFIX_NEG_RE",
    "_URL_RE",
    "_CONFUSABLE_HOMOGLYPHS",
    "_BLANK_FILLERS_RE",
    "_EOF_CONTRACT_MAX_BYTES",
    "_EOF_CONTRACT_ALLOWED_STATES",
    "_EOF_CONTRACT_ALLOWED_KEYS",
    "_EOF_CONTRACT_RE",
    "EofStateContract",
    "parse_eof_state_contract",
    "_strip_invisible_unicode",
    "_strip_fenced_code",
    "_strip_indented_code_blocks",
    "_strip_inline_code_spans",
    "_strip_fenced_and_inline_code",
    "_strip_quoted_mentions",
    "_has_positive_continue_fix_intent",
    "build_cross_vendor_policy_text",
    "build_effective_continue_prompt",
    "_GATE_PATTERNS",
    "matches_gate_pattern",
    "_USER_CHOICE_PATTERNS",
    "_IDLE_COMPLETED_PATTERNS",
    "_IDLE_COMPLETED_DOUBLE_NEG_RE",
    "_IDLE_COMPLETED_NEGATED_RE",
    "_DONE_MARKERS",
]

DEFAULT_CONTINUE_PROMPT = (
    "請接續前次未完成的已授權任務範圍，先確認目前分支／worktree 與相關檔案狀態，直接完成剩餘實作、驗證與交付回報；"
    "若遇到憲法安全閘門（如正式環境發布、破壞性操作或需擁有者決策之審查上限）則停下回報。"
)

CROSS_VENDOR_REVIEW_TAG = "[Cross-Vendor Re-Review Policy]"
CROSS_VENDOR_REVIEW_POLICY_BODY = (
    "完成修正與測試後，必須先進行「跨公司／跨廠商」的獨立唯讀複審，禁止只在原本修 code 的同一脈絡下自己審自己：\n"
    "1. **跨廠商優先**：若開發主力為 Gemini，優先使用 OpenAI GPT（本機唯讀 `codex exec --sandbox read-only --ephemeral` / `codex exec review`），"
    "其次改用 Anthropic Claude（唯讀 `claude -p --permission-mode plan`）。"
    "若開發主力為 Claude 或 GPT，則優先換用另一家公司模型。\n"
    "2. **配額／速率限制降級（Quota Limit Fallback）**：若指定複審模型回報 quota limit / rate limit / 429 / usage limit / capacity 或 CLI 不可用，"
    "立即依序改用：① 次順位跨廠商模型 → ② 目前廠商的其他層級模型 → ③ **乾淨上下文的自身模型**（全新零歷史的 `research` subagent，`Model: \"inherit\"`）。\n"
    "3. **嚴格不變量與留痕**：外部複審僅限唯讀檢視，嚴禁改檔、commit 或於自動化審查 payload／回覆夾帶外部 PR 審查機器人觸發字樣（external PR bot-trigger mentions）；"
    "最終回報必須註明實際複審的模型與（若有）配額降級原因。"
)

# 僅在無否定詞且非疑問／條件推遲語氣的明確繼續修復動作時自動附加政策；保留「修正」以免誤傷「繼續修正錯誤」
_CONTINUE_FIX_PATTERNS = re.compile(
    r"(?:繼續修(?!(?:改|訂|建|飾|剪))|再修(?!(?:改|訂|建|飾|剪))|接著修|\bcontinue\s+fix(?:ing)?\b|\bkeep\s+fixing\b)",
    re.IGNORECASE,
)
_CONTINUE_FIX_NEGATION_RE = re.compile(
    r"(?:不要|不再|先不|別再|(?<![特個分區差類])別|不用|無需|無須|毋須|不需要|不必|不需|沒必要|沒有要|沒法|無法|取消|並非|而非|未授權|無授權|不是要|沒要|免|暫不|勿|切勿|切忌|莫|停止|暫停|暫緩|禁止|不可|不得|不能|不打算|不想|不應|不該|無意|忽略|略過|不(?!斷|錯|停)|"
    r"\bdo\s*not\b|\bdon't\b|\bdont\b|\bnot\b|\bno\s*need\b|\bno\s*longer\b|\bno(?!-)\b|"
    r"\b(?:skip|avoid)\s+(?:it|this|that|continuing|fixing|the\s+fix)\b|\bnever\b|\bstop\b|\bhalt\b|\bpause\b|"
    r"\bwithout\b|\bwon't\b|\bwouldn't\b|\bcannot\b|\bcan't\b|\bcouldn't\b|"
    r"\bshould\s*not\b|\bshouldn't\b|\bmust\s*not\b|\bmustn't\b|\bneed\s*not\b|\bneedn't\b|"
    r"\binstead\s+of\b|\brather\s+than\b|\bcancel\b|\bneither\b|"
    r"\brefrain\s+from\b|\bhold\s+off(?:\s+on)?\b|\bignore\b|\bdisregard\b)",
    re.IGNORECASE,
)
_CONTINUE_FIX_INTERROGATIVE_RE = re.compile(
    r"(?:要不要|是否|該不該|可不可以|能不能|嗎|呢|"
    r"\bshould\s+(?:we|i|you|they)\b|\bshall\s+(?:we|i)\b|\bwould\s+(?:we|you)\b|\bcould\s+(?:we|you)\b|"
    r"\bcan\s+(?:we|i|you)\b|\bdo\s+(?:we|you)\s+(?:want|need)\b|\bwant\s+(?:me|us)\s+to\b|"
    r"\bwhether\b|\bif\s+(?:we|i|you)\s+should\b)",
    re.IGNORECASE,
)
_CONTINUE_FIX_CONDITIONAL_RE = re.compile(
    r"(?:如果|要是|假如|除非|先別|別急著|暫緩|先停|還沒|尚未|"
    r"(?:明天|改天|稍後|待會|等下|tomorrow|later)\s*(?:再|then\b|to\b)?\s*(?:繼續修|再修|continue|keep)|"
    r"\bunless\b|\bwait\s+(?:before|to|until)\b|\bbefore\s+(?:we|continuing|continue|fixing)\b|"
    r"\bonly\s+(?:continue|keep|after|if)\b|\bonly\s+.*\bafter\b|\bpending\s+approval\b|"
    r"\bafter\s+(?:confirmation|approval)\b|\bonce\s+approved\b|\bif\s+(?:owner\s+approves|approved)\b)",
    re.IGNORECASE,
)
_CONTINUE_FIX_SUFFIX_NEG_RE = re.compile(
    r"(?:先不要|不要做|不要|尚未核准|未核准|暫緩|別做|不行|先等等|暫停|停止|取消|"
    r"\bdon't\b|\bdo\s*not\b|\bis\s+not\s+allowed\b|\bis\s+blocked\b|\bnot\s+approved\b|\bnot\s+allowed\b|\bnot\s+yet\b|\bhold\s+off\b|\bonly\s+if\b)",
    re.IGNORECASE,
)
_URL_RE = re.compile(r"https?://[A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%]+(?<![?.!,;:])", re.IGNORECASE)
_CONFUSABLE_HOMOGLYPHS = str.maketrans({
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c", "\u0443": "y", "\u0445": "x",
    "\u0456": "i", "\u0458": "j", "\u0455": "s", "\u04cf": "l", "\u0501": "d", "\u051d": "w", "\u04bb": "h",
    "\u0410": "A", "\u0412": "B", "\u0415": "E", "\u041a": "K", "\u041c": "M", "\u041d": "H", "\u041e": "O",
    "\u0420": "P", "\u0421": "C", "\u0422": "T", "\u0425": "X", "\u0406": "I",
    "\u03b1": "a", "\u03b5": "e", "\u03b7": "n", "\u03b9": "i", "\u03ba": "k", "\u03bd": "v", "\u03bf": "o", "\u03c1": "p", "\u03c4": "t", "\u03c5": "u",
    "\u0391": "A", "\u0392": "B", "\u0395": "E", "\u0399": "I", "\u039a": "K", "\u039c": "M", "\u039d": "N",
    "\u039f": "O", "\u03a1": "P", "\u03a4": "T", "\u03a7": "X",
    "\u0578": "n", "\u0585": "o", "\u0251": "a", "\u0261": "g",
})
_BLANK_FILLERS_RE = re.compile(r"[\u3164\u2800\u115f\u1160\uffa0]")

_EOF_CONTRACT_MAX_BYTES = 512
_EOF_CONTRACT_ALLOWED_STATES = frozenset({"DONE", "WAITING_USER", "BLOCKED_GATE"})
_EOF_CONTRACT_ALLOWED_KEYS = frozenset({"v", "state", "reason", "gate"})
_EOF_CONTRACT_RE = re.compile(r"^ {0,3}<!--\s*radar-state:(\{.*\})\s*-->[ \t]*$")


@dataclass(frozen=True)
class EofStateContract:
    state: str
    reason: str = ""
    gate: Optional[str] = None


def parse_eof_state_contract(text: str) -> Optional[EofStateContract]:
    """
    僅從原始文本中位於所有 CommonMark 圍欄程式碼區塊之外的最後一行非空行解析 Tier-2 EOF 狀態契約。
    原因：嚴格在未執行 NFKC 與隱形字元移除前追蹤圍欄狀態，並拒絕重複鍵、NaN/Inf、超長負載、
    未知欄位與 bool 版號，杜絕程式碼範例偽裝或畸形標記覆蓋安全狀態。
    """
    if not isinstance(text, str) or not text.strip():
        return None

    def _no_duplicate_keys(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
        obj: Dict[str, Any] = {}
        for k, v in pairs:
            if k in obj:
                raise ValueError(f"duplicate key: {k}")
            obj[k] = v
        return obj

    def _reject_constant(token: str) -> Any:
        raise ValueError(f"invalid JSON constant: {token}")

    def _has_disallowed_ctrl(val: str) -> bool:
        return any(unicodedata.category(ch) in {"Cc", "Cf", "Cs", "Zl", "Zp"} for ch in val)

    raw_norm = text.replace("\r\n", "\n").replace("\r", "\n").replace("\u2028", "\n").replace("\u2029", "\n")
    in_fence = False
    fence_char = ""
    fence_len = 0
    last_outside_line: Optional[str] = None

    for raw_line in raw_norm.split("\n"):
        if not in_fence:
            m_open = re.match(r"^ {0,3}(`{3,}|~{3,})(.*)$", raw_line)
            if m_open:
                marker = m_open.group(1)
                rest = m_open.group(2)
                if not (marker[0] == "`" and "`" in rest):
                    in_fence = True
                    fence_char = marker[0]
                    fence_len = len(marker)
                    continue
        else:
            if re.match(rf"^ {{0,3}}{re.escape(fence_char)}{{{fence_len},}}\s*$", raw_line):
                in_fence = False
            continue

        if raw_line.strip():
            last_outside_line = raw_line

    if in_fence or not last_outside_line:
        return None

    m = _EOF_CONTRACT_RE.match(last_outside_line)
    if not m:
        return None

    raw_json = m.group(1)
    # 外層 JSONL 可能將孤立 UTF-16 surrogate（如 \ud800）解碼進字串，直接 encode("utf-8") 會拋出 UnicodeEncodeError 中斷整批掃描
    try:
        raw_json_bytes = raw_json.encode("utf-8")
    except UnicodeEncodeError:
        return None
    if len(raw_json_bytes) > _EOF_CONTRACT_MAX_BYTES:
        return None

    try:
        payload = json.loads(
            raw_json,
            object_pairs_hook=_no_duplicate_keys,
            parse_constant=_reject_constant,
        )
    except (ValueError, RecursionError):
        return None

    if not isinstance(payload, dict):
        return None
    if not set(payload.keys()).issubset(_EOF_CONTRACT_ALLOWED_KEYS):
        return None
    v = payload.get("v")
    if type(v) is not int or v != 1:
        return None

    state = payload.get("state")
    if not isinstance(state, str) or state not in _EOF_CONTRACT_ALLOWED_STATES:
        return None

    clean_reason = ""
    if "reason" in payload and payload["reason"] is not None:
        raw_reason = payload["reason"]
        if not isinstance(raw_reason, str) or _has_disallowed_ctrl(raw_reason):
            return None
        clean_reason = raw_reason.strip()
        if len(clean_reason) > 64:
            return None

    clean_gate: Optional[str] = None
    if state == "BLOCKED_GATE":
        raw_gate = payload.get("gate")
        if not isinstance(raw_gate, str) or _has_disallowed_ctrl(raw_gate):
            return None
        clean_gate = raw_gate.strip()
        if not (1 <= len(clean_gate) <= 64):
            return None
    else:
        if payload.get("gate") is not None:
            return None

    return EofStateContract(state=state, reason=clean_reason, gate=clean_gate)


def _strip_invisible_unicode(text: str) -> str:
    """
    依正確順序執行退格疊字摺疊 -> NFKD -> 移除隱形結合符號(Mn/Cf/Cc) -> NFKC -> 清除填補符與同形字還原。
    僅當日文濁音記號 \\u3099/\\u309a 緊鄰假名後方時才保留，防止在拉丁/中文裡作為 Mn 拆字繞過。
    """
    if not text:
        return ""
    norm = re.sub(r"[^\n\x08]\x08", "", text)
    norm = norm.replace("\r\n", "\n").replace("\r", "\n").replace("\u2028", "\n").replace("\u2029", "\n")
    norm = unicodedata.normalize("NFKD", norm)
    out_chars: List[str] = []
    for ch in norm:
        cat = unicodedata.category(ch)
        if cat == "Cf":
            continue
        if cat == "Cc" and ch not in ("\n", "\t"):
            continue
        if cat == "Mn":
            if ch in ("\u3099", "\u309a") and out_chars and ("\u3040" <= out_chars[-1] <= "\u30ff"):
                out_chars.append(ch)
            continue
        out_chars.append(ch)
    norm = unicodedata.normalize("NFKC", "".join(out_chars))
    norm = norm.replace("\u2019", "'").replace("\u2018", "'").replace("\u201c", '"').replace("\u201d", '"')
    norm = _BLANK_FILLERS_RE.sub("", norm)
    return norm.translate(_CONFUSABLE_HOMOGLYPHS)


def _strip_fenced_code(text: str) -> str:
    """
    在原始換行文本（未做 NFKC 與 Cf 移除）上依 CommonMark 0–3 空格規則移除已閉合圍欄區塊：
    - 防止全形 ｀｀｀ / ～～～ 與零寬字元切開的反引號被誤當作真實 Markdown 圍欄。
    - 追蹤外層未閉合圍欄行號，禁止 Pass 2 引用區塊解析誤將其內部之 > ``` 剝除。
    - 若開頭圍欄之 info string 竟含安全閘門關鍵字（如 ```owner approval required），保留該行 fail-closed。
    """
    if not text:
        return ""
    raw_norm = text.replace("\r\n", "\n").replace("\r", "\n").replace("\u2028", "\n").replace("\u2029", "\n")

    def _strip_pass(lines: List[str], *, allow_blockquote_prefix: bool, skip_indices: Set[int]) -> Tuple[List[str], Set[int]]:
        out = list(lines)
        in_fence = False
        fence_char = ""
        fence_len = 0
        fence_start = -1
        for idx, line in enumerate(lines):
            if idx in skip_indices:
                continue
            work = line
            if allow_blockquote_prefix:
                m_bq = re.match(r"^ {0,3}>\s?(.*)$", work)
                if not m_bq:
                    if in_fence:
                        in_fence = False
                        fence_start = -1
                    continue
                work = m_bq.group(1)

            if not in_fence:
                m_open = re.match(r"^ {0,3}(`{3,}|~{3,})(.*)$", work)
                if m_open:
                    marker = m_open.group(1)
                    rest = m_open.group(2)
                    ch = marker[0]
                    if ch == "`" and "`" in rest:
                        continue
                    in_fence = True
                    fence_char = ch
                    fence_len = len(marker)
                    fence_start = idx
            else:
                m_close = re.match(rf"^ {{0,3}}({re.escape(fence_char)}{{{fence_len},}})\s*$", work)
                if m_close:
                    open_line = re.sub(r"^ {0,3}>\s?", "", lines[fence_start]) if allow_blockquote_prefix else lines[fence_start]
                    open_rest = re.sub(r"^ {0,3}(?:`{3,}|~{3,})", "", open_line)
                    start_k = fence_start + 1 if matches_gate_pattern(open_rest) else fence_start
                    for k in range(start_k, idx + 1):
                        out[k] = ""
                    in_fence = False
                    fence_start = -1
        unclosed_range: Set[int] = set()
        if in_fence and fence_start != -1:
            unclosed_range = set(range(fence_start, len(lines)))
        return out, unclosed_range

    lines = raw_norm.split("\n")
    lines, unclosed_top = _strip_pass(lines, allow_blockquote_prefix=False, skip_indices=set())
    lines, _ = _strip_pass(lines, allow_blockquote_prefix=True, skip_indices=unclosed_top)
    return "\n".join(lines)


def _strip_indented_code_blocks(text: str) -> str:
    """移除 CommonMark 4 空格／Tab 縮排程式碼區塊（先檢查縮排，僅於鬆散清單單空白行內保留續行）。"""
    lines = text.split("\n")
    out: List[str] = []
    in_indented = False
    blank_streak = 1
    after_list_item = False
    for line in lines:
        is_blank = not line.strip()
        is_indented = line.startswith("    ") or line.startswith("\t")
        if is_blank:
            blank_streak += 1
            if blank_streak >= 2:
                after_list_item = False
            out.append("" if in_indented else line)
            in_indented = False
            continue
        if is_indented:
            if after_list_item and blank_streak <= 1:
                in_indented = False
                blank_streak = 0
                out.append(line)
                continue
            if blank_streak > 0 or in_indented:
                in_indented = True
                blank_streak = 0
                out.append("")
                continue
        blank_streak = 0
        in_indented = False
        if re.match(r"^ {0,3}(?:[-*+]|\d+[.)])\s+", line):
            after_list_item = True
        else:
            after_list_item = False
        out.append(line)
    return "\n".join(out)


def _strip_inline_code_spans(text: str) -> str:
    """依 CommonMark 規則以 O(n) 移除未跳脫的反引號行內碼（碼內反斜線為字面值，且不可跨越空白行 \\n\\n）。"""
    if "`" not in text:
        return text
    out: List[str] = []
    n = len(text)
    para_start = 0
    while para_start < n:
        k = para_start
        para_end = n
        while k < n:
            if text[k] == "\n":
                p = k + 1
                while p < n and text[p] in (" ", "\t"):
                    p += 1
                if p < n and text[p] == "\n":
                    para_end = k
                    break
            k += 1

        seg = text[para_start:para_end]
        if "`" not in seg:
            out.append(seg)
        else:
            # 預先索引段落內所有連續反引號 run，讓未閉合 opener 查表即結束，避免長回覆 O(n * distinct_lengths)
            runs_by_len: Dict[int, Any] = {}
            s_len = len(seg)
            idx = 0
            while idx < s_len:
                if seg[idx] == "`":
                    end_idx = idx
                    while end_idx < s_len and seg[end_idx] == "`":
                        end_idx += 1
                    runs_by_len.setdefault(end_idx - idx, deque()).append((idx, end_idx))
                    idx = end_idx
                else:
                    idx += 1

            i = 0
            while i < s_len:
                ch = seg[i]
                # 行內碼外側之反斜線跳脫（含 \\` 與 \`）
                if ch == "\\" and i + 1 < s_len:
                    out.append(seg[i : i + 2])
                    i += 2
                    continue
                if ch == "`":
                    j = i
                    while j < s_len and seg[j] == "`":
                        j += 1
                    tick_len = j - i
                    q = runs_by_len.get(tick_len)
                    while q and q[0][0] < j:
                        q.popleft()
                    if q:
                        _, close_end = q.popleft()
                        out.append(" ")
                        i = close_end
                        continue
                    out.append(seg[i:j])
                    i = j
                    continue
                out.append(ch)
                i += 1

        if para_end < n:
            out.append(text[para_end : para_end + 1])
            para_start = para_end + 1
        else:
            break
    return "".join(out)


def _strip_fenced_and_inline_code(text: str) -> str:
    """移除圍欄區塊、縮排程式碼塊、行內反引號與 URL（最後正規化全形字元），防止範例選項或查詢參數誤觸 WAITING_USER。"""
    no_fence = _strip_fenced_code(text)
    if not no_fence:
        return ""
    no_indent = _strip_indented_code_blocks(no_fence)
    no_inline = _strip_inline_code_spans(no_indent)
    no_url = _URL_RE.sub(" ", no_inline)
    return _strip_invisible_unicode(no_url)


def _strip_quoted_mentions(text: str) -> str:
    """移除指令中以圍欄／引用區塊／引號／反引號／書名號包裹的引用詞條（保留 don't 等英文縮寫撇號）。"""
    s = _strip_fenced_code(text)
    s = re.sub(r"(?m)^ {0,3}>.*$", " ", s)
    s = _strip_inline_code_spans(s)
    s = re.sub(r"「[^」\n]{1,200}」", " ", s)
    s = re.sub(r"『[^』\n]{1,200}』", " ", s)
    s = re.sub(r'"[^"\n]{1,200}"', " ", s)
    s = re.sub(r"(?<![A-Za-z])'[^'\n]{2,200}'(?![A-Za-z])", " ", s)
    return s


def _has_positive_continue_fix_intent(prompt: str) -> bool:
    """檢查指令是否含未遭否定詞、疑問詞、引號引用或條件暫緩語氣修飾的明確繼續修復意圖。"""
    cleaned = _strip_invisible_unicode(prompt or "").replace(CROSS_VENDOR_REVIEW_TAG, "")
    cleaned = _strip_quoted_mentions(cleaned)
    cleaned = re.sub(r"\bdon't\s+forget\s+to\b", "please", cleaned, flags=re.IGNORECASE)
    masked = re.sub(r",?\s*\b(?:e\.g\.|i\.e\.)\s*,?", " eg ", cleaned, flags=re.IGNORECASE)
    for m in _CONTINUE_FIX_PATTERNS.finditer(masked):
        prefix = masked[:m.start()]
        suffix = masked[m.end():]
        clause_prefix = re.split(r"[，。；,.!?;\n—]|--", prefix)[-1]
        clause_suffix = re.split(r"[，。；,.!?;\n—]|--", suffix)[0]
        full_clause = f"{clause_prefix} {m.group(0)} {clause_suffix}"

        sentence_rest = re.split(r"[。!?\n]|(?<!\d)\.(?!\d)", suffix)[0]
        after_sentence = masked[m.end() + len(sentence_rest):]
        if after_sentence.startswith(("?", "？")):
            continue
        if _CONTINUE_FIX_NEGATION_RE.search(clause_prefix):
            continue
        if _CONTINUE_FIX_SUFFIX_NEG_RE.search(sentence_rest):
            continue
        if _CONTINUE_FIX_INTERROGATIVE_RE.search(full_clause):
            continue
        if _CONTINUE_FIX_CONDITIONAL_RE.search(full_clause):
            continue

        sentence_prefix = re.split(r"[。!?\n]|(?<!\d)\.(?!\d)", prefix)[-1]
        preceding_chunks = re.split(r"[，,；;:\n—]|--", prefix)
        prev_chunk = preceding_chunks[-2] if len(preceding_chunks) >= 2 else ""

        is_explicit_continue_clause = bool(re.match(r"^\s*(?:or\b|nor\b|and\b|或是?|還是|[-*•]|\d+[.)])?", clause_prefix, re.IGNORECASE))
        if prev_chunk and (_CONTINUE_FIX_INTERROGATIVE_RE.search(prev_chunk) or _CONTINUE_FIX_CONDITIONAL_RE.search(prev_chunk)):
            continue

        # 檢查同一句內的冒號／換行否定清單（"Do NOT:\ncontinue fixing"、"不要：\n- 推送\n- 繼續修"）
        sentence_no_period = re.split(r"[。!?]|(?<!\d)\.(?!\d)", prefix)[-1]
        lines_before = [ln.strip() for ln in sentence_no_period.split("\n") if ln.strip()]
        neg_carry = False
        if "\n" in prefix:
            # 取得換行前的最後一行非空行
            before_nl = prefix.rsplit("\n", 1)[0]
            non_empty_prev_lines = [ln.strip() for ln in before_nl.split("\n") if ln.strip()]
            if non_empty_prev_lines:
                prev_ln = non_empty_prev_lines[-1]
                if re.search(r"(?:不要|勿|禁止|do\s*not|don't)\s*[:：]?\s*$", prev_ln, re.IGNORECASE):
                    neg_carry = True
            if not neg_carry and len(lines_before) >= 2:
                header_ln = lines_before[0]
                if re.search(r"[:：]\s*$", header_ln) and _CONTINUE_FIX_NEGATION_RE.search(header_ln):
                    neg_carry = True
        if not neg_carry and re.search(r"(?:^|[，,;])\s*(?:or\b|nor\b|and\b|或是?|還是)(?:\s*(?:先|just|still))?\s*$", clause_prefix, re.IGNORECASE):
            if _CONTINUE_FIX_NEGATION_RE.search(sentence_prefix):
                neg_carry = True
        if not neg_carry and prev_chunk:
            stripped_prev = prev_chunk.strip()
            if re.fullmatch(r"(?:no|don't|do\s*not|不要|不行|別)", stripped_prev, re.IGNORECASE):
                neg_carry = True
            elif _CONTINUE_FIX_NEGATION_RE.search(sentence_prefix) and (
                re.search(r"(?:以下|包含|包括|following|such\s+as|including|eg)\s*$", prev_chunk, re.IGNORECASE)
                or re.search(r"[:：]\s*$", prev_chunk)
            ):
                neg_carry = True
        if neg_carry and is_explicit_continue_clause:
            continue

        return True
    return False


def build_cross_vendor_policy_text(category: str) -> str:
    """依來源對話狀態產生精準前言，避免非 BLOCKED_GATE 對話誤收 `BLOCKED_GATE` 字樣。"""
    if category == "BLOCKED_GATE":
        lead = "本對話是由使用者明確授權自 `BLOCKED_GATE` 繼續修復。"
    else:
        lead = "本對話已由使用者顯式啟用跨廠商獨立複審規範。"
    return f"{CROSS_VENDOR_REVIEW_TAG}\n{lead}{CROSS_VENDOR_REVIEW_POLICY_BODY}"


CROSS_VENDOR_REVIEW_POLICY_PROMPT = build_cross_vendor_policy_text("BLOCKED_GATE")


def build_effective_continue_prompt(
    item: Any,
    prompt: str,
    *,
    cross_vendor_review: bool = False,
) -> Tuple[str, bool]:
    """
    為授權繼續修復的 BLOCKED_GATE 對話附加跨廠商複審與配額降級規範。
    僅在使用者明確要求「繼續修」（且未遭否定）或顯式傳入 --cross-vendor-review 時注入，避免一般批次 --resume 誤改提示或繞過安全閘門。
    以 duck-typing 讀取 item.category，避免與上層 SessionAuditItem 產生循環匯入。
    """
    base = prompt.strip() or DEFAULT_CONTINUE_PROMPT
    should_attach = cross_vendor_review or (
        item.category == "BLOCKED_GATE" and _has_positive_continue_fix_intent(prompt)
    )
    already_has_policy = CROSS_VENDOR_REVIEW_POLICY_BODY in base
    if should_attach and not already_has_policy:
        policy_text = build_cross_vendor_policy_text(item.category)
        effective = f"{base}\n\n{policy_text}"
    else:
        effective = base
    attached = (CROSS_VENDOR_REVIEW_TAG in effective) and (CROSS_VENDOR_REVIEW_POLICY_BODY in effective)
    return effective, attached


# 命中安全閘門或審查阻斷的關鍵字必須優先攔截，避免自動續跑誤觸未授權合併或無限重試配額已滿的 bot
_GATE_PATTERNS = re.compile(
    r"(codex-review/current|codex-review-waived|待擁有者|等待擁有者|交擁有者決定|Upon\s*owner(?:'s|s')?\s*approval|"
    r"owner(?:'s|s')?\s*approval|owner\s*sign[- ]?off|唯一阻擋項|破壞性指令|destructive\s*(?:command|operation)|"
    r"請確認是否(?:可以)?合併(?:\s*[至到進])?\s*(?:main|master)|"
    r"(?:達|超過|已達)\s*(?:\d+|三|max)\s*輪[^。\n]*(?<!低於)(?<!未達)(?<!不到)上限|"
    r"(?:hit|reached|at|blocked\s+at|stopped\s+at|max(?:imum)?)\s+round[_ ]*(?:[3-9]|\d{2,})\b|"
    r"round[_ ]*(?:[3-9]|\d{2,})[^。\n]{0,20}(?:cap|limit|reached|exceeded|stop(?:ped)?|blocked|review|p[01]|上限|停下|停止)|"
    r"max\s+rounds?\s+reached|"
    r"(?<!無)(?<!不)(?<!免)(?:等待?|待|需要?)\s*(?:您|你|擁有者|人類|使用者)?\s*(?:明確)?\s*(?:核准|確認|簽核|批示)|"
    r"(?:pending|awaiting|requires?|needs?)\s+(?:(?:owner(?:'s|s')?|human|explicit|user)\s+){1,2}(?:approval|confirmation|sign[- ]?off)|"
    r"(?:approval|confirmation|sign[- ]?off)\s+required|"
    r"stop[- ]?loss\s*(?:limit|cap|reached|triggered)|"
    r"(?<!for\s)(?<!handle\s)(?:quota|rate[- ]?limit|usage\s*limit)\s*(?:exceeded|exhausted|blocked|limit\s*reached|reached)|"
    r"blocked\s+by\s+rate[- ]?limit)",
    re.IGNORECASE,
)


def matches_gate_pattern(text: str) -> bool:
    """檢查內文是否命中預設或透過環境變數擴充的安全閘門正則，先行移除隱形字元防止拆字繞過。"""
    norm = _strip_invisible_unicode(text)
    if _GATE_PATTERNS.search(norm):
        return True
    extra = os.getenv("AGY_SESSION_RADAR_EXTRA_GATE_REGEX", "").strip()
    if extra:
        try:
            return bool(re.search(extra, norm, re.IGNORECASE))
        except re.error:
            return False
    return False


# 尾段若是明確請使用者拍板選擇題，預設不可盲目續跑，以免替使用者亂選方案
_USER_CHOICE_PATTERNS = re.compile(
    r"(下一步請你決定|請選擇您要的下一步|要直接做嗎|請問要選|你要選哪|請選擇|請挑選|Which\s+option|Would\s+you\s+like\s+me\s+to|"
    r"(?:^|\n)\s*(?:#{1,6}\s*|[-*+]|\d+[.)])?\s*\*{0,2}(?:Option|方案)\s*A\b[\s\S]{0,1200}\n\s*(?:#{1,6}\s*|[-*+]|\d+[.)])?\s*\*{0,2}(?:Option|方案)\s*B\b|"
    r"\bOption\s*A\b.{0,120}\b(?:vs\.?|or|或|還是)\b.{0,40}\bOption\s*B\b)",
    re.IGNORECASE,
)

_IDLE_COMPLETED_PATTERNS = re.compile(
    r"(無剩餘待辦|已全部完成|100%\s*(?:完成|complete(?:d)?)|no\s+remaining\s+(?:work|steps|tasks)|all\s+authorized\s+steps\s+(?:are\s+)?complete)",
    re.IGNORECASE,
)
_IDLE_COMPLETED_DOUBLE_NEG_RE = re.compile(
    r"(?:nothing|no\s+steps(?:\s+are)?|none)\s+still\s+pending|(?:沒有任何|並無)\s*(?:尚未完成|仍需)",
    re.IGNORECASE,
)
_IDLE_COMPLETED_NEGATED_RE = re.compile(
    r"(?:not\s*all|not\s+(?:yet\s+)?complete|not\s*100%|不是\s*100%|並未|無法宣稱|Target\s*:|"
    r"still\s+pending|still\s+need(?:s)?\s+(?:to\s+be|to\s+run|fixing|work)|still\s+(?:todo|open|incomplete|failing)|"
    r"CI\s+is\s+failing|wait,\s*CI|except\s+\d+|once\s+we\s+fix|"
    r"並非|尚未完成|還沒|還需|仍需|未完成|還差|尚有\s*\d+|前提是|only\s+if)",
    re.IGNORECASE,
)

_DONE_MARKERS = re.compile(
    r"(###\s+Done\b|###\s+Git\b|Pull Request URL:|MERGED\b|已合併至)",
    re.IGNORECASE,
)
